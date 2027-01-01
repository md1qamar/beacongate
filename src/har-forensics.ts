import { decodeRequestArtifacts } from './decode.js';
import { buildAuditSummary, createFingerprint, deduplicateFindings, TOOL_VERSION } from './rules.js';
import { DecodedField, Finding, HarTraceEntry, HarTraceSummary, Severity } from './types.js';
import {
  isLikelyCloakSubdomain,
  matchVendorByHost,
  matchVendorByPath,
  truncateSnippet,
} from './vendors.js';

interface RawTraceRequest {
  method: string;
  url: string;
  headers: Array<{ name: string; value: string }>;
  bodyText?: string;
}

export function resolveCnameChain(
  host: string,
  dnsMap: Record<string, string>
): string | undefined {
  const normalizedMap = new Map<string, string>();
  for (const [k, v] of Object.entries(dnsMap)) {
    normalizedMap.set(k.toLowerCase().replace(/\.$/, ''), v.toLowerCase().replace(/\.$/, ''));
  }

  let current = host.toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  const visited = new Set<string>([current]);
  let resolved: string | undefined;

  for (let hop = 0; hop < 8; hop++) {
    const next = normalizedMap.get(current);
    if (!next || visited.has(next)) break;
    visited.add(next);
    resolved = next;
    current = next;
  }

  return resolved;
}

function parseHarRequests(rawText: string): RawTraceRequest[] {
  const parsed = JSON.parse(rawText) as {
    log?: {
      entries?: Array<{
        request?: {
          method?: string;
          url?: string;
          headers?: Array<{ name?: string; value?: string }>;
          postData?: { text?: string };
        };
      }>;
    };
  };

  const entries = parsed.log?.entries || [];
  const out: RawTraceRequest[] = [];
  for (const entry of entries) {
    const req = entry.request;
    if (!req?.url) continue;
    const headers = (req.headers || [])
      .filter((h): h is { name: string; value: string } => typeof h.name === 'string' && typeof h.value === 'string');
    const item: RawTraceRequest = {
      method: (req.method || 'GET').toUpperCase(),
      url: req.url,
      headers,
    };
    if (typeof req.postData?.text === 'string') {
      item.bodyText = req.postData.text;
    }
    out.push(item);
  }
  return out;
}

function parseNdjsonRequests(rawText: string): RawTraceRequest[] {
  const lines = rawText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const out: RawTraceRequest[] = [];
  for (const line of lines) {
    try {
      const obj = JSON.parse(line) as {
        method?: string;
        url?: string;
        headers?: Record<string, string> | Array<{ name: string; value: string }>;
        body?: unknown;
        postData?: { text?: string } | string;
      };
      if (!obj.url) continue;
      let headers: Array<{ name: string; value: string }> = [];
      if (Array.isArray(obj.headers)) {
        headers = obj.headers.filter((h) => typeof h?.name === 'string' && typeof h?.value === 'string');
      } else if (obj.headers && typeof obj.headers === 'object') {
        headers = Object.entries(obj.headers).map(([name, value]) => ({ name, value: String(value) }));
      }
      let bodyText: string | undefined;
      if (typeof obj.body === 'string') bodyText = obj.body;
      else if (obj.body && typeof obj.body === 'object') bodyText = JSON.stringify(obj.body);
      else if (typeof obj.postData === 'string') bodyText = obj.postData;
      else if (obj.postData && typeof obj.postData === 'object' && typeof obj.postData.text === 'string') {
        bodyText = obj.postData.text;
      }

      const req: RawTraceRequest = {
        method: (obj.method || 'GET').toUpperCase(),
        url: obj.url,
        headers,
      };
      if (bodyText !== undefined) req.bodyText = bodyText;
      out.push(req);
    } catch {
      // Skip malformed line
    }
  }
  return out;
}

function isFirstPartyHost(host: string, firstPartyDomains: string[]): boolean {
  const clean = host.toLowerCase().replace(/:\d+$/, '');
  return firstPartyDomains.some((d) => {
    const base = d.toLowerCase().trim();
    return clean === base || clean.endsWith(`.${base}`);
  });
}

function addHarFinding(
  findings: Finding[],
  params: {
    ruleId: string;
    severity: Severity;
    file: string;
    entryIndex: number;
    message: string;
    evidence: string;
    remediation: string;
    vendor?: string;
    leakedFields?: string[];
  }
): void {
  const f: Finding = {
    ruleId: params.ruleId,
    category: 'har',
    severity: params.severity,
    file: params.file,
    line: params.entryIndex + 1,
    column: 1,
    message: params.message,
    evidence: truncateSnippet(params.evidence, 130),
    remediation: params.remediation,
    fingerprint: createFingerprint(params.ruleId, params.file, `${params.entryIndex}:${params.evidence}`),
  };
  if (params.vendor) f.vendor = params.vendor;
  if (params.leakedFields && params.leakedFields.length > 0) f.leakedFields = params.leakedFields;
  findings.push(f);
}

export function analyzeHarOrTrace(params: {
  traceFile: string;
  rawContent: string;
  dnsMap?: Record<string, string>;
  firstPartyDomains?: string[];
  failOn?: Severity | 'none';
  minScore?: number;
}): HarTraceSummary {
  const start = Date.now();
  const trimmed = params.rawContent.trim();
  const isHar = trimmed.startsWith('{') && /"entries"\s*:/.test(trimmed);
  const format: 'har' | 'ndjson' = isHar ? 'har' : 'ndjson';
  const requests = isHar ? parseHarRequests(trimmed) : parseNdjsonRequests(trimmed);
  const dnsMap = params.dnsMap || {};
  const firstPartyDomains = params.firstPartyDomains || [];

  const entries: HarTraceEntry[] = [];
  const findings: Finding[] = [];
  const cloakedHosts = new Set<string>();
  const vendorsDetected = new Set<string>();
  let beaconEntries = 0;

  for (let i = 0; i < requests.length; i++) {
    const req = requests[i]!;
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url);
    } catch {
      continue;
    }

    const host = parsedUrl.hostname.toLowerCase();
    const urlPath = parsedUrl.pathname;
    const cnameTarget = resolveCnameChain(host, dnsMap);

    const directVendor = matchVendorByHost(host);
    const cnameVendor = cnameTarget ? matchVendorByHost(cnameTarget) : undefined;
    const pathVendor = matchVendorByPath(parsedUrl.pathname + parsedUrl.search);
    const matchedVendor = directVendor || cnameVendor || pathVendor;

    const firstParty = isFirstPartyHost(host, firstPartyDomains);
    const isCloakedByCname = Boolean(cnameTarget && cnameVendor);
    const isCloakedBySignature = Boolean(!directVendor && (pathVendor || (isLikelyCloakSubdomain(host) && (firstParty || firstPartyDomains.length === 0))));
    const isFirstPartyCloakedHost = isCloakedByCname || (isCloakedBySignature && Boolean(pathVendor || isLikelyCloakSubdomain(host)));

    const decodedFields: DecodedField[] = decodeRequestArtifacts({
      url: req.url,
      headers: req.headers,
      ...(req.bodyText !== undefined ? { bodyText: req.bodyText } : {}),
    });

    const hasSensitiveFields = decodedFields.some((f) => f.sensitiveMatch !== undefined);
    const isBeacon = Boolean(matchedVendor || isFirstPartyCloakedHost || /beacon|telemetry|collect|ingest|events|pixel|track/i.test(urlPath));

    if (isBeacon) beaconEntries++;
    if (matchedVendor) vendorsDetected.add(matchedVendor.name);

    const entryFindingStart = findings.length;

    if (isFirstPartyCloakedHost) {
      cloakedHosts.add(host);
      addHarFinding(findings, {
        ruleId: 'BG-HAR-001',
        severity: 'critical',
        file: params.traceFile,
        entryIndex: i,
        ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
        message: cnameTarget
          ? `Entry #${i + 1}: First-party host "${host}" resolves via CNAME "${cnameTarget}" to "${matchedVendor?.name || cnameTarget}"`
          : `Entry #${i + 1}: Subdomain "${host}" matches third-party beacon signature (${matchedVendor?.name || urlPath})`,
        evidence: cnameTarget ? `${host} -> ${cnameTarget} (${req.method} ${urlPath})` : `${req.method} ${req.url}`,
        remediation:
          'Eliminate CNAME cloaking and remove first-party proxy tunnels to third-party fraud/analytics domains.',
      });
    }

    if (isBeacon || hasSensitiveFields) {
      // Group sensitive decoded fields by category
      const chatFields = decodedFields.filter((f) => f.sensitiveMatch?.kind === 'chat-context');
      const geoFields = decodedFields.filter((f) => f.sensitiveMatch?.kind === 'location-geo');
      const authFields = decodedFields.filter((f) => f.sensitiveMatch?.kind === 'auth-secret');
      const piiFields = decodedFields.filter((f) => f.sensitiveMatch?.kind === 'pii-identity');
      const urlFields = decodedFields.filter((f) => f.sensitiveMatch?.kind === 'url-referer');

      if (chatFields.length > 0) {
        const sample = chatFields[0]!;
        addHarFinding(findings, {
          ruleId: 'BG-HAR-002',
          severity: 'critical',
          file: params.traceFile,
          entryIndex: i,
          ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
          leakedFields: chatFields.map((f) => f.path),
          message: `Entry #${i + 1}: Decoded ${sample.location} payload to "${host}" leaks chat/page title or prompt context (${chatFields.map((f) => f.path).join(', ')})`,
          evidence: sample.sensitiveMatch!.snippet,
          remediation:
            'Scrub document.title, chatTitle, prompt, and decoded _1/dt/data properties before sending telemetry.',
        });
      }

      if (geoFields.length > 0) {
        const sample = geoFields[0]!;
        addHarFinding(findings, {
          ruleId: 'BG-HAR-003',
          severity: 'critical',
          file: params.traceFile,
          entryIndex: i,
          ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
          leakedFields: geoFields.map((f) => f.path),
          message: `Entry #${i + 1}: Outbound beacon to "${host}" leaks location/IP metadata (${geoFields.map((f) => f.path).join(', ')})`,
          evidence: sample.sensitiveMatch!.snippet,
          remediation:
            'Strip X-Forwarded-For, CF-IPCountry, CF-Connecting-IP, and payload geo/IP fields before external dispatch.',
        });
      }

      if (authFields.length > 0 && isBeacon) {
        const sample = authFields[0]!;
        addHarFinding(findings, {
          ruleId: 'BG-HAR-004',
          severity: 'critical',
          file: params.traceFile,
          entryIndex: i,
          ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
          leakedFields: authFields.map((f) => f.path),
          message: `Entry #${i + 1}: First-party Cookie or Authorization credential sent to "${host}"`,
          evidence: sample.sensitiveMatch!.snippet,
          remediation:
            'Send telemetry with credentials: "omit", use cookieless endpoints, and strip Cookie/Authorization headers in proxies.',
        });
      }

      if (piiFields.length > 0 && isBeacon) {
        const sample = piiFields[0]!;
        addHarFinding(findings, {
          ruleId: 'BG-SINK-003',
          severity: 'high',
          file: params.traceFile,
          entryIndex: i,
          ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
          leakedFields: piiFields.map((f) => f.path),
          message: `Entry #${i + 1}: Unredacted PII (${piiFields.map((f) => f.path).join(', ')}) sent in beacon to "${host}"`,
          evidence: sample.sensitiveMatch!.snippet,
          remediation:
            'Remove or irreversibly hash PII fields before telemetry serialization.',
        });
      }

      if (urlFields.length > 0 && isBeacon) {
        const sample = urlFields[0]!;
        addHarFinding(findings, {
          ruleId: 'BG-HAR-005',
          severity: 'high',
          file: params.traceFile,
          entryIndex: i,
          ...(matchedVendor ? { vendor: matchedVendor.name } : {}),
          leakedFields: urlFields.map((f) => f.path),
          message: `Entry #${i + 1}: Unscrubbed Referer or URL query params sent to "${host}" (${urlFields.map((f) => f.path).join(', ')})`,
          evidence: sample.sensitiveMatch!.snippet,
          remediation:
            'Set Referrer-Policy: strict-origin and normalize URLs to remove query params and resource identifiers.',
        });
      }
    }

    const entryFindingsCount = findings.length - entryFindingStart;
    const entryObj: HarTraceEntry = {
      index: i,
      method: req.method,
      url: req.url,
      host,
      path: urlPath,
      isFirstPartyCloakedHost,
      decodedFields,
      findingsCount: entryFindingsCount,
    };
    if (cnameTarget) entryObj.cnameTarget = cnameTarget;
    if (matchedVendor) entryObj.matchedVendor = matchedVendor.name;
    entries.push(entryObj);
  }

  const deduped = deduplicateFindings(findings);
  const summary = buildAuditSummary(
    deduped,
    params.failOn ?? 'high',
    params.minScore ?? 70,
    Date.now() - start
  );

  return {
    traceFile: params.traceFile,
    format,
    totalEntries: requests.length,
    beaconEntries,
    cloakedHosts: [...cloakedHosts].sort(),
    vendorsDetected: [...vendorsDetected].sort(),
    entries,
    findings: deduped,
    summary,
  };
}
