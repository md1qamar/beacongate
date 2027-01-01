import crypto from 'node:crypto';
import { AuditCounts, AuditSummary, Finding, RuleMetadata, Severity } from './types.js';

export const TOOL_VERSION = '0.1.0';

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
};

export const RULES: Record<string, RuleMetadata> = {
  'BG-CLOAK-001': {
    id: 'BG-CLOAK-001',
    title: 'CNAME-Cloaked Third-Party Tracking Subdomain',
    category: 'cloak',
    defaultSeverity: 'critical',
    summary:
      'A first-party DNS CNAME record points directly to a third-party fraud, analytics, or fingerprinting vendor, bypassing browser third-party cookie/CSP boundaries.',
    recommendation:
      'Remove the CNAME cloak or route telemetry exclusively through an authenticated server-side collector that strips cookies, Referer, and client IP headers.',
  },
  'BG-CLOAK-002': {
    id: 'BG-CLOAK-002',
    title: 'First-Party Reverse-Proxy Rewrite to Third-Party Tracker',
    category: 'cloak',
    defaultSeverity: 'high',
    summary:
      'An application or edge config (Next.js, Vercel, Netlify, Nginx, Wrangler) proxies a first-party path such as /ingest/* or /sift/* directly to a third-party telemetry domain.',
    recommendation:
      'Replace transparent pass-through rewrites with an explicit backend handler that allowlists minimal event fields and drops sensitive headers.',
  },
  'BG-CLOAK-003': {
    id: 'BG-CLOAK-003',
    title: 'Proxy Forwards Cookies, Auth, or Client IP Headers to Tracker',
    category: 'cloak',
    defaultSeverity: 'critical',
    summary:
      'A telemetry reverse proxy forwards Cookie, Authorization, Referer, X-Forwarded-For, or CF-Connecting-IP headers upstream to an external vendor.',
    recommendation:
      'Explicitly clear Cookie, Authorization, Referer, X-Forwarded-For, X-Real-IP, and CF-Connecting-IP before proxying telemetry requests.',
  },
  'BG-CLOAK-004': {
    id: 'BG-CLOAK-004',
    title: 'Third-Party Tracking Script or Pixel Without SRI / Strict Isolation',
    category: 'cloak',
    defaultSeverity: 'medium',
    summary:
      'HTML or template markup embeds a third-party analytics/fraud script or tracking pixel without integrity verification or CSP connect-src restrictions.',
    recommendation:
      'Pin subresource integrity hashes where possible, restrict CSP connect-src/script-src, and ensure no sensitive title or query parameters leak in Referer.',
  },
  'BG-SINK-001': {
    id: 'BG-SINK-001',
    title: 'Private Chat Title or Prompt Context Flows to Beacon Sink',
    category: 'sink',
    defaultSeverity: 'critical',
    summary:
      'A variable or property representing a conversation title, prompt, message, or document.title reaches a telemetry, fraud, or sendBeacon sink unredacted.',
    recommendation:
      'Scrub chat titles, prompts, and dynamic document titles before dispatching telemetry events; send only opaque route names and coarse event types.',
  },
  'BG-SINK-002': {
    id: 'BG-SINK-002',
    title: 'Location, Geolocation, or Client IP Sent to Telemetry Beacon',
    category: 'sink',
    defaultSeverity: 'critical',
    summary:
      'Client IP, X-Forwarded-For, CF-IPCountry, GPS coordinates, or city/postal metadata is forwarded to an external analytics or fraud-prevention sink.',
    recommendation:
      'Truncate or omit IP and fine-grained location metadata before calling telemetry SDKs or forwarding server requests.',
  },
  'BG-SINK-003': {
    id: 'BG-SINK-003',
    title: 'Unredacted PII or Auth Secret in Telemetry Payload',
    category: 'sink',
    defaultSeverity: 'high',
    summary:
      'Personally identifiable information (email, phone, SSN) or session tokens flow into an analytics, error-reporting, or beacon payload.',
    recommendation:
      'Hash or drop PII and never pass cookies, bearer tokens, or session secrets to telemetry SDKs.',
  },
  'BG-SINK-004': {
    id: 'BG-SINK-004',
    title: 'Unconditional Telemetry Outside Consent or Preview/Test Guard',
    category: 'sink',
    defaultSeverity: 'medium',
    summary:
      'Telemetry or feedback dispatch executes without checking user consent, preview/dry-run flags, or test/local-dev environment boundaries.',
    recommendation:
      'Gate analytics and feedback writes behind an explicit consent & non-preview/non-test guard before invoking network sinks.',
  },
  'BG-SINK-005': {
    id: 'BG-SINK-005',
    title: 'Unscrubbed Full URL or Referrer Sent to Telemetry Sink',
    category: 'sink',
    defaultSeverity: 'high',
    summary:
      'Raw window.location.href, req.originalUrl, or document.referrer is transmitted to a telemetry SDK without stripping query parameters or resource IDs.',
    recommendation:
      'Strip query strings, hash fragments, and sensitive path segments (such as /chat/:id) into normalized route templates before logging.',
  },
  'BG-REPLAY-001': {
    id: 'BG-REPLAY-001',
    title: 'Session Replay Enabled Without Input/Chat Content Masking',
    category: 'replay',
    defaultSeverity: 'critical',
    summary:
      'A session-replay SDK (PostHog, Sentry Replay, LogRocket, FullStory, Hotjar, Clarity, rrweb) is initialized without masking inputs or text containers.',
    recommendation:
      'Enable maskAllInputs: true and maskAllText: true (or add strict block/mask selectors on prompt, chat, and account elements).',
  },
  'BG-FPRINT-001': {
    id: 'BG-FPRINT-001',
    title: 'Browser/Device Fingerprinting Piped to Telemetry Beacon',
    category: 'fingerprint',
    defaultSeverity: 'high',
    summary:
      'Canvas, WebGL, AudioContext, or hardware/device entropy signals are collected and transmitted to a tracking or fraud-detection sink.',
    recommendation:
      'Remove covert browser fingerprinting probes and rely on server-issued opaque session tokens with explicit user notice.',
  },
  'BG-HAR-001': {
    id: 'BG-HAR-001',
    title: 'HAR/Network Trace Exposes CNAME-Cloaked Third-Party Beacon',
    category: 'har',
    defaultSeverity: 'critical',
    summary:
      'Captured network traffic contains requests to a first-party subdomain whose CNAME target or vendor path signature matches a third-party tracker.',
    recommendation:
      'Audit DNS CNAME records and terminate third-party beacon subdomains or replace them with a strict allowlisted telemetry relay.',
  },
  'BG-HAR-002': {
    id: 'BG-HAR-002',
    title: 'Captured Beacon Payload Leaks Chat Title, Prompt, or Page Title',
    category: 'har',
    defaultSeverity: 'critical',
    summary:
      'Decoded query, base64, or JSON fields inside a captured beacon request contain private chat titles, prompts, or sensitive document titles.',
    recommendation:
      'Remove title/prompt serialization from client beacon adapters and scrub document.title / dl / dt / _1 fields before dispatch.',
  },
  'BG-HAR-003': {
    id: 'BG-HAR-003',
    title: 'Captured Beacon Leaks Location, Geo, or IP Metadata',
    category: 'har',
    defaultSeverity: 'critical',
    summary:
      'Captured beacon headers or decoded payloads transmit IP addresses, CF-IPCountry/X-Forwarded-For values, or geographic coordinates.',
    recommendation:
      'Strip geo/IP headers at the edge and omit location properties from outbound analytics/fraud events.',
  },
  'BG-HAR-004': {
    id: 'BG-HAR-004',
    title: 'First-Party Cookie or Auth Header Sent to Tracking Beacon',
    category: 'har',
    defaultSeverity: 'critical',
    summary:
      'Outbound beacon requests carry first-party Cookie or Authorization headers, enabling cross-context session correlation.',
    recommendation:
      'Host third-party assets on cookieless domains, use credentials: "omit", and strip Cookie/Authorization in proxies.',
  },
  'BG-HAR-005': {
    id: 'BG-HAR-005',
    title: 'Captured Beacon Leaks Sensitive Query Params in Referer or URL',
    category: 'har',
    defaultSeverity: 'high',
    summary:
      'Captured Referer or URL payload fields include unredacted query strings, search terms, or tokens.',
    recommendation:
      'Set Referrer-Policy: strict-origin (or no-referrer) and normalize URLs to origin + sanitized path pattern.',
  },
};

export function createFingerprint(
  ruleId: string,
  file: string,
  evidence: string
): string {
  return crypto
    .createHash('sha256')
    .update(`${ruleId}\0${file.replace(/\\/g, '/')}\0${evidence.trim()}`)
    .digest('hex')
    .slice(0, 16);
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });
}

export function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}|${f.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return sortFindings(out);
}

export function countFindings(findings: Finding[]): AuditCounts {
  const counts: AuditCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    total: findings.length,
  };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return counts;
}

export function computeHealthScore(findings: Finding[]): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
} {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHT[f.severity];
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade =
    score >= 90
      ? 'A'
      : score >= 75
        ? 'B'
        : score >= 60
          ? 'C'
          : score >= 40
            ? 'D'
            : 'F';
  return { score, grade };
}

export function buildAuditSummary(
  findings: Finding[],
  failOn: Severity | 'none',
  minScore: number,
  durationMs: number
): AuditSummary {
  const counts = countFindings(findings);
  const { score, grade } = computeHealthScore(findings);

  let thresholdFailed = false;
  if (failOn !== 'none') {
    const minRank = SEVERITY_RANK[failOn];
    thresholdFailed = findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
  }

  const passed = !thresholdFailed && score >= minScore;

  return {
    passed,
    failOn,
    minScore,
    score,
    grade,
    counts,
    durationMs,
  };
}
