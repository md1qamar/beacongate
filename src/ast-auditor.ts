import ts from 'typescript';
import { createFingerprint } from './rules.js';
import { Finding, SensitiveKind, Severity } from './types.js';
import {
  isLikelyCloakSubdomain,
  matchVendorByHost,
  matchVendorByPath,
  truncateSnippet,
} from './vendors.js';

type TaintInfo = Map<SensitiveKind, Set<string>>;

const SANITIZER_CALL_RX =
  /^(?:scrubBeaconPayload|sanitizeTelemetryUrl|sanitizeBeacon|redactTelemetry|redactPayload|stripQueryParams|maskSensitiveFields|anonymizeUrl|hashIdentifier|sha256)$/i;

const CHAT_IDENT_RX =
  /(?:chatTitle|conversationTitle|threadTitle|sessionTitle|docTitle|documentTitle|pageTitle|prompt|systemPrompt|userPrompt|userMessage|assistantMessage|chatInput|messageText|completionText)/i;

const GEO_IDENT_RX =
  /(?:clientIp|remoteIp|ipAddress|userIp|xForwardedFor|cfIpCountry|cfConnectingIp|trueClientIp|xRealIp|latitude|longitude|coords|geolocation|geoLocation|postalCode|zipCode|userCity)/i;

const PII_AUTH_IDENT_RX =
  /(?:userEmail|emailAddress|phoneNumber|ssn|sessionToken|authToken|accessToken|refreshToken|bearerToken|rawCookie|documentCookie|apiKey|password)/i;

const TELEMETRY_SDK_CALL_RX =
  /^(?:_?sift\.push|analytics\.(?:track|page|identify|group)|posthog\.(?:capture|identify|group)|mixpanel\.(?:track|identify|people\.set)|amplitude\.(?:track|logEvent|identify)|gtag|Sentry\.(?:captureMessage|captureException|setUser|setContext)|DD_RUM\.(?:addAction|setUser)|Intercom|LogRocket\.(?:identify|track)|FS\.(?:identify|event)|mlflow\.(?:log_feedback|logFeedback|log_metric|logMetric)|langfuse\.(?:trace|generation|score))$/i;

const UNCONDITIONAL_GUARD_RX =
  /\b(?:consent|hasConsent|analyticsAllowed|trackingAllowed|telemetryEnabled|optIn|isPreview|previewOnly|dryRun|NODE_ENV|isTest|vitest|jest)\b/i;

function getLineCol(sf: ts.SourceFile, pos: number): { line: number; column: number } {
  const lc = sf.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function exprText(node: ts.Node, sf: ts.SourceFile): string {
  return node.getText(sf).trim();
}

const FINGERPRINT_API_RX =
  /(?:\.toDataURL|AudioContext|OfflineAudioContext|getSupportedExtensions|UNMASKED_RENDERER_WEBGL|hardwareConcurrency|deviceMemory)/i;

function classifyIdentifierOrProperty(name: string): { kind: SensitiveKind; label: string } | null {
  if (CHAT_IDENT_RX.test(name) || /^title$/i.test(name) || /^dt$/i.test(name)) {
    return { kind: 'chat-context', label: name };
  }
  if (GEO_IDENT_RX.test(name) || /^(?:ip|geo|city|lat|lng|lon|country)$/i.test(name)) {
    return { kind: 'location-geo', label: name };
  }
  if (PII_AUTH_IDENT_RX.test(name) || /^(?:email|phone|cookie|token|jwt)$/i.test(name)) {
    return { kind: 'pii-identity', label: name };
  }
  if (/^(?:href|referrer|referer|originalUrl|currentUrl|fullUrl|dl|dr)$/i.test(name)) {
    return { kind: 'url-referer', label: name };
  }
  return null;
}

function mergeTaint(target: TaintInfo, kind: SensitiveKind, label: string): void {
  let set = target.get(kind);
  if (!set) {
    set = new Set<string>();
    target.set(kind, set);
  }
  set.add(label);
}

function mergeTaintMap(target: TaintInfo, src: TaintInfo): void {
  for (const [k, labels] of src.entries()) {
    for (const l of labels) mergeTaint(target, k, l);
  }
}

function labelsFor(taint: TaintInfo, ...kinds: SensitiveKind[]): string[] {
  const out = new Set<string>();
  for (const k of kinds) {
    const s = taint.get(k);
    if (s) for (const l of s) out.add(l);
  }
  return [...out];
}

function isSanitizedCall(node: ts.Node, sf: ts.SourceFile): boolean {
  if (!ts.isCallExpression(node)) return false;
  const callee = exprText(node.expression, sf);
  const tail = callee.split('.').pop() || callee;
  return SANITIZER_CALL_RX.test(tail);
}

function collectNodeTaint(
  node: ts.Node,
  sf: ts.SourceFile,
  varTaints: Map<string, TaintInfo>
): TaintInfo {
  const result: TaintInfo = new Map();
  if (isSanitizedCall(node, sf)) {
    return result;
  }

  // If node explicitly accesses .pathname only, don't flag raw location URL
  if (ts.isPropertyAccessExpression(node) && node.name.text === 'pathname') {
    return result;
  }

  function visit(n: ts.Node): void {
    if (isSanitizedCall(n, sf)) return;
    if (ts.isPropertyAccessExpression(n) && n.name.text === 'pathname') return;

    if (ts.isCallExpression(n) && FINGERPRINT_API_RX.test(exprText(n.expression, sf))) {
      mergeTaint(result, 'fingerprint', exprText(n.expression, sf));
    }

    if (ts.isIdentifier(n)) {
      const vt = varTaints.get(n.text);
      if (vt) mergeTaintMap(result, vt);
      const direct = classifyIdentifierOrProperty(n.text);
      if (direct && !ts.isPropertyAccessExpression(n.parent)) {
        mergeTaint(result, direct.kind, direct.label);
      }
    }

    if (ts.isPropertyAccessExpression(n)) {
      const full = exprText(n, sf);
      if (/^document\.title$/i.test(full)) {
        mergeTaint(result, 'chat-context', 'document.title');
      } else if (/^(?:window\.location\.href|location\.href|document\.referrer|req\.originalUrl)$/i.test(full)) {
        mergeTaint(result, 'url-referer', full);
      } else if (/^document\.cookie$/i.test(full)) {
        mergeTaint(result, 'pii-identity', 'document.cookie');
      } else if (/^navigator\.(?:hardwareConcurrency|deviceMemory)$/i.test(full)) {
        mergeTaint(result, 'fingerprint', full);
      } else {
        const cls = classifyIdentifierOrProperty(n.name.text);
        if (cls) mergeTaint(result, cls.kind, full);
      }
    }

    if (ts.isElementAccessExpression(n) && ts.isStringLiteral(n.argumentExpression)) {
      const key = n.argumentExpression.text;
      const cls = classifyIdentifierOrProperty(key);
      if (cls) mergeTaint(result, cls.kind, key);
    }

    if (ts.isPropertyAssignment(n)) {
      const keyName = ts.isIdentifier(n.name)
        ? n.name.text
        : ts.isStringLiteral(n.name)
          ? n.name.text
          : '';
      if (keyName) {
        const cls = classifyIdentifierOrProperty(keyName);
        if (cls && !isSanitizedCall(n.initializer, sf)) {
          mergeTaint(result, cls.kind, keyName);
        }
      }
    }

    if (ts.isShorthandPropertyAssignment(n)) {
      const cls = classifyIdentifierOrProperty(n.name.text);
      if (cls) mergeTaint(result, cls.kind, n.name.text);
      const vt = varTaints.get(n.name.text);
      if (vt) mergeTaintMap(result, vt);
    }

    ts.forEachChild(n, visit);
  }

  visit(node);
  return result;
}

function hasGuardInEnclosingScope(node: ts.Node, sf: ts.SourceFile): boolean {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (ts.isIfStatement(curr)) {
      const condText = exprText(curr.expression, sf);
      if (UNCONDITIONAL_GUARD_RX.test(condText)) return true;
    }
    if (
      ts.isFunctionDeclaration(curr) ||
      ts.isArrowFunction(curr) ||
      ts.isFunctionExpression(curr) ||
      ts.isMethodDeclaration(curr)
    ) {
      const bodyText = exprText(curr, sf);
      if (/if\s*\([^)]*(?:consent|preview|dryRun|NODE_ENV|isTest|telemetryEnabled)/i.test(bodyText)) {
        return true;
      }
    }
    curr = curr.parent;
  }
  return false;
}

function makeAstFinding(params: {
  ruleId: string;
  category: Finding['category'];
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  evidence: string;
  remediation: string;
  vendor?: string;
  leakedFields?: string[];
}): Finding {
  const f: Finding = {
    ruleId: params.ruleId,
    category: params.category,
    severity: params.severity,
    file: params.file,
    line: params.line,
    column: params.column,
    message: params.message,
    evidence: truncateSnippet(params.evidence, 130),
    remediation: params.remediation,
    fingerprint: createFingerprint(params.ruleId, params.file, `${params.line}:${params.evidence}`),
  };
  if (params.vendor) f.vendor = params.vendor;
  if (params.leakedFields && params.leakedFields.length > 0) f.leakedFields = params.leakedFields;
  return f;
}

function detectCallTargetVendor(
  callee: string,
  args: readonly ts.Expression[],
  sf: ts.SourceFile
): { isBeaconSink: boolean; vendorName?: string; isExplicitTelemetrySdk: boolean } {
  if (TELEMETRY_SDK_CALL_RX.test(callee)) {
    const sdkHead = callee.split('.')[0] || callee;
    return { isBeaconSink: true, vendorName: sdkHead, isExplicitTelemetrySdk: true };
  }

  if (/^(?:navigator\.sendBeacon|sendBeacon)$/i.test(callee)) {
    const urlText = args[0] ? exprText(args[0], sf) : '';
    const hostMatch = urlText.match(/https?:\/\/([^/:?#"'`]+)/i);
    const vendor = hostMatch?.[1] ? matchVendorByHost(hostMatch[1]) : undefined;
    return {
      isBeaconSink: true,
      ...(vendor ? { vendorName: vendor.name } : {}),
      isExplicitTelemetrySdk: true,
    };
  }

  if (/^(?:fetch|axios\.(?:post|get|request)|got\.(?:post|get))$/i.test(callee)) {
    const firstArg = args[0] ? exprText(args[0], sf) : '';
    const optsText = args[1] ? exprText(args[1], sf) : '';
    const hostMatch = firstArg.match(/https?:\/\/([^/:?#"'`]+)/i);
    const vendorByHost = hostMatch?.[1] ? matchVendorByHost(hostMatch[1]) : undefined;
    const vendorByPath = matchVendorByPath(firstArg);
    const isCloakedUrl = hostMatch?.[1] ? isLikelyCloakSubdomain(hostMatch[1]) : false;
    const isKeepaliveBeacon = /\bkeepalive\s*:\s*true\b/i.test(optsText);
    const isTelemetryRoute = /\/(?:ingest|beacon|telemetry|collect|sift|analytics|events)\b/i.test(firstArg);

    if (vendorByHost || vendorByPath || isCloakedUrl || isKeepaliveBeacon || isTelemetryRoute) {
      const vName = vendorByHost?.name || vendorByPath?.name;
      return {
        isBeaconSink: true,
        ...(vName ? { vendorName: vName } : {}),
        isExplicitTelemetrySdk: Boolean(vendorByHost || isKeepaliveBeacon),
      };
    }
  }

  return { isBeaconSink: false, isExplicitTelemetrySdk: false };
}

export function auditTypeScriptOrJsFile(
  relPath: string,
  content: string,
  discoveredVendors: Set<string>
): Finding[] {
  const scriptKind = relPath.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : relPath.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : relPath.endsWith('.ts') || relPath.endsWith('.mts')
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;

  const sf = ts.createSourceFile(relPath, content, ts.ScriptTarget.Latest, true, scriptKind);
  const findings: Finding[] = [];
  const varTaints = new Map<string, TaintInfo>();
  let hasCanvasOrAudioFp = false;
  let fpLine = 1;

  // Detect imported tracking SDKs for vendor inventory
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const mod = stmt.moduleSpecifier.text;
      if (/^(?:posthog-js|posthog-node|@segment\/|mixpanel|@amplitude\/|@sentry\/|@datadog\/browser-rum|logrocket|@fullstory\/|@microsoft\/clarity|@fingerprintjs\/|sift|langfuse|mlflow)/i.test(mod)) {
        discoveredVendors.add(mod);
      }
    }
  }

  function walk(node: ts.Node): void {
    // Track variable taint propagation
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const taint = collectNodeTaint(node.initializer, sf, varTaints);
      if (taint.size > 0) {
        varTaints.set(node.name.text, taint);
      } else {
        varTaints.delete(node.name.text);
      }
    }

    // Track Image pixel beacons: img.src = `https://...`
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(node.left) &&
      node.left.name.text === 'src'
    ) {
      const rhsText = exprText(node.right, sf);
      const hostMatch = rhsText.match(/https?:\/\/([^/:?#"'`]+)/i);
      const vendor = hostMatch?.[1] ? matchVendorByHost(hostMatch[1]) : undefined;
      const isPixel = Boolean(vendor || (hostMatch?.[1] && isLikelyCloakSubdomain(hostMatch[1])) || /i\.gif|pixel|beacon/i.test(rhsText));
      if (isPixel) {
        if (vendor) discoveredVendors.add(vendor.name);
        const taint = collectNodeTaint(node.right, sf, varTaints);
        const { line, column } = getLineCol(sf, node.getStart(sf));
        if (taint.has('chat-context')) {
          const chatLabels = labelsFor(taint, 'chat-context');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-001',
              category: 'sink',
              severity: 'critical',
              file: relPath,
              line,
              column,
              ...(vendor ? { vendor: vendor.name } : {}),
              leakedFields: chatLabels,
              message: `Tracking pixel src assignment leaks private chat/page context (${chatLabels.join(', ')})`,
              evidence: exprText(node, sf),
              remediation: 'Remove title/prompt interpolation from pixel URLs and use sanitizeTelemetryUrl().',
            })
          );
        }
      }
    }

    // Detect browser fingerprinting APIs
    if (ts.isCallExpression(node)) {
      const callee = exprText(node.expression, sf);
      if (/(?:\.toDataURL|AudioContext|OfflineAudioContext|getSupportedExtensions|UNMASKED_RENDERER_WEBGL)/i.test(callee)) {
        hasCanvasOrAudioFp = true;
        fpLine = getLineCol(sf, node.getStart(sf)).line;
      }

      // Detect Session Replay misconfigurations
      if (/^(?:posthog\.init|Sentry\.replayIntegration|LogRocket\.init|FullStory\.init|FS\.init|clarity\.init|rrweb\.record)$/i.test(callee)) {
        const { line, column } = getLineCol(sf, node.getStart(sf));
        const callText = exprText(node, sf);
        discoveredVendors.add(callee.split('.')[0]!);

        const isPostHog = callee.startsWith('posthog');
        const isSentry = callee.startsWith('Sentry');
        const hasMask =
          /\bmaskAllInputs\s*:\s*true\b/i.test(callText) ||
          /\bmaskAllText\s*:\s*true\b/i.test(callText) ||
          /\bdisable_session_recording\s*:\s*true\b/i.test(callText) ||
          /\bmask_all_text\s*:\s*true\b/i.test(callText) ||
          /\bmaskInputOptions\s*:/i.test(callText);
        const explicitlyDisabledMask =
          /\bmaskAllInputs\s*:\s*false\b/i.test(callText) ||
          /\bmaskAllText\s*:\s*false\b/i.test(callText);

        if (explicitlyDisabledMask || ((isPostHog || isSentry || callee.startsWith('rrweb')) && !hasMask)) {
          findings.push(
            makeAstFinding({
              ruleId: 'BG-REPLAY-001',
              category: 'replay',
              severity: 'critical',
              file: relPath,
              line,
              column,
              vendor: callee.split('.')[0]!,
              message: `${callee}() enables session recording without strict input/text masking (maskAllInputs/maskAllText)`,
              evidence: callText,
              remediation:
                'Configure maskAllInputs: true and maskAllText: true (or disable_session_recording: true on chat/AI surfaces).',
            })
          );
        }
      }

      // Detect Telemetry / Beacon Sinks
      const target = detectCallTargetVendor(callee, node.arguments, sf);
      if (target.isBeaconSink) {
        if (target.vendorName) discoveredVendors.add(target.vendorName);
        const { line, column } = getLineCol(sf, node.getStart(sf));
        const combinedTaint: TaintInfo = new Map();

        for (const arg of node.arguments) {
          mergeTaintMap(combinedTaint, collectNodeTaint(arg, sf, varTaints));
        }

        if (combinedTaint.has('chat-context')) {
          const chatLabels = labelsFor(combinedTaint, 'chat-context');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-001',
              category: 'sink',
              severity: 'critical',
              file: relPath,
              line,
              column,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              leakedFields: chatLabels,
              message: `${callee}() sends unredacted chat title, prompt, or document.title (${chatLabels.join(', ')})`,
              evidence: exprText(node, sf),
              remediation:
                'Wrap payload with scrubBeaconPayload() to strip chatTitle, prompt, and document.title before dispatch.',
            })
          );
        }

        if (combinedTaint.has('location-geo')) {
          const geoLabels = labelsFor(combinedTaint, 'location-geo');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-002',
              category: 'sink',
              severity: 'critical',
              file: relPath,
              line,
              column,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              leakedFields: geoLabels,
              message: `${callee}() transmits location/IP metadata (${geoLabels.join(', ')}) to telemetry sink`,
              evidence: exprText(node, sf),
              remediation:
                'Remove IP, X-Forwarded-For, CF-IPCountry, and coordinate fields via scrubBeaconPayload().',
            })
          );
        }

        if (combinedTaint.has('pii-identity') || combinedTaint.has('auth-secret')) {
          const piiLabels = labelsFor(combinedTaint, 'pii-identity', 'auth-secret');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-003',
              category: 'sink',
              severity: 'high',
              file: relPath,
              line,
              column,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              leakedFields: piiLabels,
              message: `${callee}() leaks unredacted PII or credential (${piiLabels.join(', ')})`,
              evidence: exprText(node, sf),
              remediation:
                'Drop email, phone, cookie, and token fields before sending analytics or error telemetry.',
            })
          );
        }

        if (combinedTaint.has('url-referer')) {
          const urlLabels = labelsFor(combinedTaint, 'url-referer');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-005',
              category: 'sink',
              severity: 'high',
              file: relPath,
              line,
              column,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              leakedFields: urlLabels,
              message: `${callee}() passes unscrubbed full URL or referrer (${urlLabels.join(', ')})`,
              evidence: exprText(node, sf),
              remediation:
                'Normalize URLs with sanitizeTelemetryUrl(window.location.href) so query strings and IDs are stripped.',
            })
          );
        }

        if (target.isExplicitTelemetrySdk && !hasGuardInEnclosingScope(node, sf)) {
          findings.push(
            makeAstFinding({
              ruleId: 'BG-SINK-004',
              category: 'sink',
              severity: 'medium',
              file: relPath,
              line,
              column,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              message: `${callee}() fires unconditionally without checking consent or preview/dry-run/test mode`,
              evidence: exprText(node, sf),
              remediation:
                'Guard telemetry calls with canDispatchTelemetry({ consentGranted, previewOnly }) before sending.',
            })
          );
        }

        if (
          combinedTaint.has('fingerprint') ||
          (hasCanvasOrAudioFp && /(?:fingerprint|canvas|webgl|audio|hardwareConcurrency|deviceMemory)/i.test(exprText(node, sf)))
        ) {
          const fpLabels = labelsFor(combinedTaint, 'fingerprint');
          findings.push(
            makeAstFinding({
              ruleId: 'BG-FPRINT-001',
              category: 'fingerprint',
              severity: 'high',
              file: relPath,
              line: combinedTaint.has('fingerprint') ? line : fpLine,
              column: 1,
              ...(target.vendorName ? { vendor: target.vendorName } : {}),
              leakedFields: fpLabels,
              message: `Browser fingerprinting attributes piped into ${callee}() telemetry payload`,
              evidence: exprText(node, sf),
              remediation:
                'Stop collecting canvas/WebGL/AudioContext device fingerprints for passive analytics or fraud beacons.',
            })
          );
        }
      }
    }

    ts.forEachChild(node, walk);
  }

  walk(sf);
  return findings;
}

export function auditPythonFile(
  relPath: string,
  content: string,
  discoveredVendors: Set<string>
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  const pySinkRx =
    /\b(mlflow\.(?:log_feedback|log_metric|log_param)|posthog\.capture|analytics\.track|sentry_sdk\.(?:set_user|capture_message)|requests\.post|httpx\.post)\s*\(/;

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i]!;
    const m = lineText.match(pySinkRx);
    if (!m || !m[1]) continue;

    const callee = m[1];
    const windowText = lines.slice(i, Math.min(lines.length, i + 6)).join(' ');
    const preContext = lines.slice(Math.max(0, i - 5), i + 1).join(' ');

    const isRequestsToExternal =
      (callee === 'requests.post' || callee === 'httpx.post') &&
      !matchVendorByHost(windowText) &&
      !/sift|posthog|segment|mixpanel|amplitude|mlflow|langfuse|beacon|telemetry/i.test(windowText);

    if (isRequestsToExternal) continue;

    const vendor = callee.split('.')[0]!;
    discoveredVendors.add(vendor);

    if (/(?:chat_title|conversation_title|prompt|user_message)/i.test(windowText) && !/scrub_|redact_|sanitize_/i.test(windowText)) {
      findings.push(
        makeAstFinding({
          ruleId: 'BG-SINK-001',
          category: 'sink',
          severity: 'critical',
          file: relPath,
          line: i + 1,
          column: 1,
          vendor,
          message: `${callee}() sends unredacted chat_title or prompt to telemetry/feedback sink`,
          evidence: windowText,
          remediation: 'Redact chat_title and prompt content before invoking telemetry or feedback sinks.',
        })
      );
    }

    if (/(?:x_forwarded_for|cf_ipcountry|client_ip|ip_address|latitude|longitude)/i.test(windowText) && !/scrub_|redact_|sanitize_/i.test(windowText)) {
      findings.push(
        makeAstFinding({
          ruleId: 'BG-SINK-002',
          category: 'sink',
          severity: 'critical',
          file: relPath,
          line: i + 1,
          column: 1,
          vendor,
          message: `${callee}() transmits IP or geolocation attributes to telemetry sink`,
          evidence: windowText,
          remediation: 'Strip IP and location headers/fields prior to outbound tracking.',
        })
      );
    }

    if (!/(?:preview_only|dry_run|is_test|PYTEST_CURRENT_TEST|consent_granted|telemetry_enabled)/i.test(preContext)) {
      findings.push(
        makeAstFinding({
          ruleId: 'BG-SINK-004',
          category: 'sink',
          severity: 'medium',
          file: relPath,
          line: i + 1,
          column: 1,
          vendor,
          message: `${callee}() runs without checking preview_only, dry_run, test-env, or consent guard`,
          evidence: lineText,
          remediation: 'Guard telemetry/MLflow feedback writes against preview/dry-run/test runs.',
        })
      );
    }
  }

  return findings;
}
