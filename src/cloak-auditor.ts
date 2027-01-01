import { createFingerprint } from './rules.js';
import { Finding } from './types.js';
import { isLikelyCloakSubdomain, matchVendorByHost, truncateSnippet } from './vendors.js';

function lineAtOffset(content: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function makeFinding(params: {
  ruleId: string;
  severity: Finding['severity'];
  file: string;
  line: number;
  column: number;
  message: string;
  evidence: string;
  remediation: string;
  vendor?: string;
}): Finding {
  const f: Finding = {
    ruleId: params.ruleId,
    category: 'cloak',
    severity: params.severity,
    file: params.file,
    line: params.line,
    column: params.column,
    message: params.message,
    evidence: truncateSnippet(params.evidence, 130),
    remediation: params.remediation,
    fingerprint: createFingerprint(params.ruleId, params.file, params.evidence),
  };
  if (params.vendor) f.vendor = params.vendor;
  return f;
}

function extractUrlHost(url: string): string | null {
  const m = url.match(/^https?:\/\/([^/:?#\s"']+)/i);
  return m && m[1] ? m[1].toLowerCase() : null;
}

function auditDnsJson(
  file: string,
  content: string,
  discoveredCloaks: Set<string>,
  discoveredVendors: Set<string>
): Finding[] {
  const findings: Finding[] = [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return findings;
  }

  const checkPair = (sourceHost: string, targetHost: string): void => {
    const cleanTarget = targetHost.trim().replace(/\.$/, '').toLowerCase();
    const vendor = matchVendorByHost(cleanTarget);
    if (!vendor) return;
    discoveredVendors.add(vendor.name);
    discoveredCloaks.add(`${sourceHost} -> ${cleanTarget}`);
    const idx = content.indexOf(targetHost);
    const line = idx >= 0 ? lineAtOffset(content, idx) : 1;
    findings.push(
      makeFinding({
        ruleId: 'BG-CLOAK-001',
        severity: 'critical',
        file,
        line,
        column: 1,
        vendor: vendor.name,
        message: `CNAME record "${sourceHost}" cloaks third-party vendor "${vendor.name}" (${cleanTarget})`,
        evidence: `${sourceHost} CNAME ${cleanTarget}`,
        remediation:
          'Remove the CNAME cloak or route telemetry strictly through a cookieless, header-scrubbing server endpoint.',
      })
    );
  };

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.records)) {
      for (const rec of obj.records) {
        if (rec && typeof rec === 'object') {
          const r = rec as Record<string, unknown>;
          if (String(r.type || '').toUpperCase() === 'CNAME' && r.name && r.value) {
            checkPair(String(r.name), String(r.value));
          }
        }
      }
    } else {
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === 'string') {
          checkPair(k, v);
        } else if (v && typeof v === 'object' && !Array.isArray(v)) {
          const inner = v as Record<string, unknown>;
          if (typeof inner.cname === 'string') checkPair(k, inner.cname);
          if (typeof inner.target === 'string') checkPair(k, inner.target);
        }
      }
    }
  } else if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (item && typeof item === 'object') {
        const r = item as Record<string, unknown>;
        const type = String(r.type || 'CNAME').toUpperCase();
        const name = r.name || r.host || r.domain;
        const target = r.value || r.target || r.cname;
        if (type === 'CNAME' && typeof name === 'string' && typeof target === 'string') {
          checkPair(name, target);
        }
      }
    }
  }

  return findings;
}

function auditZonefileOrTerraform(
  file: string,
  content: string,
  discoveredCloaks: Set<string>,
  discoveredVendors: Set<string>
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  // BIND zonefile style: s-cdn.example.com. 300 IN CNAME cdn.siftscience.com.
  const zoneRegex = /^\s*([A-Za-z0-9._-]+)\s+(?:\d+\s+)?(?:IN\s+)?CNAME\s+([A-Za-z0-9._-]+)/i;
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i]!;
    const m = lineText.match(zoneRegex);
    if (m && m[1] && m[2]) {
      const src = m[1].replace(/\.$/, '');
      const dst = m[2].replace(/\.$/, '').toLowerCase();
      const vendor = matchVendorByHost(dst);
      if (vendor) {
        discoveredVendors.add(vendor.name);
        discoveredCloaks.add(`${src} -> ${dst}`);
        findings.push(
          makeFinding({
            ruleId: 'BG-CLOAK-001',
            severity: 'critical',
            file,
            line: i + 1,
            column: 1,
            vendor: vendor.name,
            message: `DNS zone CNAME "${src}" points to third-party vendor "${vendor.name}" (${dst})`,
            evidence: `${src} IN CNAME ${dst}`,
            remediation:
              'Remove CNAME cloaking; first-party subdomains expose cookies, Referer, and client IP to third-party trackers.',
          })
        );
      }
    }
  }

  // Terraform CNAME blocks (aws_route53_record / cloudflare_record)
  const tfBlockRegex = /resource\s+"(?:aws_route53_record|cloudflare_record|google_dns_record_set)"\s+"[^"]+"\s*\{([\s\S]*?)\}/g;
  let tfMatch: RegExpExecArray | null;
  while ((tfMatch = tfBlockRegex.exec(content)) !== null) {
    const block = tfMatch[1] || '';
    if (!/type\s*=\s*"CNAME"/i.test(block)) continue;
    const nameMatch = block.match(/name\s*=\s*"([^"]+)"/);
    const targetMatch = block.match(/(?:value|content|records)\s*=\s*(?:\[\s*)?"([^"]+)"/);
    if (targetMatch && targetMatch[1]) {
      const target = targetMatch[1].replace(/\.$/, '').toLowerCase();
      const vendor = matchVendorByHost(target);
      if (vendor) {
        const src = nameMatch?.[1] || 'dns-record';
        discoveredVendors.add(vendor.name);
        discoveredCloaks.add(`${src} -> ${target}`);
        findings.push(
          makeFinding({
            ruleId: 'BG-CLOAK-001',
            severity: 'critical',
            file,
            line: lineAtOffset(content, tfMatch.index),
            column: 1,
            vendor: vendor.name,
            message: `Terraform CNAME "${src}" cloaks third-party vendor "${vendor.name}" (${target})`,
            evidence: `CNAME ${src} -> ${target}`,
            remediation:
              'Delete the CNAME cloak record and route only scrubbed, cookie-free events from your backend.',
          })
        );
      }
    }
  }

  return findings;
}

function auditReverseProxyConfigs(
  file: string,
  content: string,
  discoveredCloaks: Set<string>,
  discoveredVendors: Set<string>
): Finding[] {
  const findings: Finding[] = [];
  const lowerFile = file.toLowerCase();

  // Generic URL-destination matches in rewrites/proxies: next.config.*, vercel.json, netlify.toml, _redirects, wrangler.toml, nginx.conf
  const urlMatches = content.matchAll(/https?:\/\/([A-Za-z0-9.-]+)(?:\/[^\s"'`)]*)?/gi);
  for (const m of urlMatches) {
    const fullUrl = m[0];
    const host = (m[1] || '').toLowerCase();
    const vendor = matchVendorByHost(host);
    if (!vendor) continue;

    const offset = m.index ?? 0;
    const line = lineAtOffset(content, offset);
    const contextSlice = content.slice(Math.max(0, offset - 220), Math.min(content.length, offset + 220));
    const isProxyDirective =
      /(?:destination|proxy_pass|reverse_proxy|to\s*=|rewrite|target|upstream|tunnel|ingest)/i.test(contextSlice) ||
      /(?:vercel\.json|netlify\.toml|_redirects|nginx|caddy|next\.config|wrangler\.toml)/i.test(lowerFile);

    if (!isProxyDirective) continue;

    discoveredVendors.add(vendor.name);
    discoveredCloaks.add(host);

    findings.push(
      makeFinding({
        ruleId: 'BG-CLOAK-002',
        severity: 'high',
        file,
        line,
        column: 1,
        vendor: vendor.name,
        message: `First-party reverse-proxy rule forwards traffic to third-party vendor "${vendor.name}" (${host})`,
        evidence: fullUrl,
        remediation:
          'Avoid transparent pass-through rewrites to external telemetry vendors; use an explicit backend endpoint with field allowlisting.',
      })
    );

    // Check Nginx / Caddy / Proxy header stripping
    if (/proxy_pass/i.test(contextSlice)) {
      const stripsCookie = /proxy_set_header\s+Cookie\s+""/i.test(contextSlice);
      const stripsAuth = /proxy_set_header\s+Authorization\s+""/i.test(contextSlice);
      const stripsIp = /proxy_set_header\s+X-Forwarded-For\s+""/i.test(contextSlice) ||
        /proxy_set_header\s+X-Real-IP\s+""/i.test(contextSlice);
      const stripsReferer = /proxy_set_header\s+Referer\s+""/i.test(contextSlice);

      if (!stripsCookie || !stripsAuth || !stripsIp || !stripsReferer) {
        const missing: string[] = [];
        if (!stripsCookie) missing.push('Cookie');
        if (!stripsAuth) missing.push('Authorization');
        if (!stripsIp) missing.push('X-Forwarded-For/X-Real-IP');
        if (!stripsReferer) missing.push('Referer');
        findings.push(
          makeFinding({
            ruleId: 'BG-CLOAK-003',
            severity: 'critical',
            file,
            line,
            column: 1,
            vendor: vendor.name,
            message: `Reverse proxy to "${vendor.name}" does not clear sensitive headers (${missing.join(', ')})`,
            evidence: `proxy_pass ${fullUrl} (missing header clearing: ${missing.join(', ')})`,
            remediation:
              'Set proxy_set_header Cookie ""; proxy_set_header Authorization ""; proxy_set_header Referer ""; proxy_set_header X-Forwarded-For ""; in the proxy block.',
          })
        );
      }
    }
  }

  // Also check _redirects / netlify.toml splat rules with status 200 (silent proxy)
  if (lowerFile.endsWith('_redirects')) {
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]!.trim();
      if (!l || l.startsWith('#')) continue;
      const parts = l.split(/\s+/);
      if (parts.length >= 2 && /^https?:\/\//i.test(parts[1]!)) {
        const host = extractUrlHost(parts[1]!);
        const vendor = host ? matchVendorByHost(host) : undefined;
        if (vendor && (parts[2] === '200' || parts[2] === '200!')) {
          discoveredVendors.add(vendor.name);
          findings.push(
            makeFinding({
              ruleId: 'BG-CLOAK-003',
              severity: 'critical',
              file,
              line: i + 1,
              column: 1,
              vendor: vendor.name,
              message: `Netlify 200 rewrite "${parts[0]}" silently proxies client headers & cookies to "${vendor.name}"`,
              evidence: l,
              remediation:
                'Replace static 200 edge rewrites with a serverless/backend relay that strips Cookie, Authorization, Referer, and client IP headers.',
            })
          );
        }
      }
    }
  }

  return findings;
}

function auditHtmlTemplates(
  file: string,
  content: string,
  discoveredCloaks: Set<string>,
  discoveredVendors: Set<string>
): Finding[] {
  const findings: Finding[] = [];
  const tagRegex = /<(script|img|iframe)\b([^>]*)>/gi;
  let match: RegExpExecArray | null;

  while ((match = tagRegex.exec(content)) !== null) {
    const tagName = (match[1] || '').toLowerCase();
    const attrs = match[2] || '';
    const srcMatch = attrs.match(/\bsrc\s*=\s*["'](https?:\/\/[^"']+)["']/i);
    if (!srcMatch || !srcMatch[1]) continue;

    const src = srcMatch[1];
    const host = extractUrlHost(src);
    if (!host) continue;

    const vendor = matchVendorByHost(host);
    const likelyCloaked = !vendor && isLikelyCloakSubdomain(host);
    if (!vendor && !likelyCloaked) continue;

    const line = lineAtOffset(content, match.index);
    if (vendor) discoveredVendors.add(vendor.name);
    if (likelyCloaked) discoveredCloaks.add(host);

    const hasIntegrity = /\bintegrity\s*=/i.test(attrs);
    const hasNoReferrer = /\breferrerpolicy\s*=\s*["'](?:no-referrer|same-origin)["']/i.test(attrs);

    if (tagName === 'script' && !hasIntegrity) {
      findings.push(
        makeFinding({
          ruleId: 'BG-CLOAK-004',
          severity: 'medium',
          file,
          line,
          column: 1,
          ...(vendor ? { vendor: vendor.name } : {}),
          message: `External tracking script <script src="${host}"> loaded without Subresource Integrity (SRI) or referrer restriction`,
          evidence: `<script src="${src}">`,
          remediation:
            'Add Subresource Integrity (integrity="sha384-...") if pinned, add referrerpolicy="no-referrer", and restrict CSP script-src/connect-src.',
        })
      );
    } else if (tagName === 'img' && !hasNoReferrer) {
      findings.push(
        makeFinding({
          ruleId: 'BG-CLOAK-004',
          severity: 'medium',
          file,
          line,
          column: 1,
          ...(vendor ? { vendor: vendor.name } : {}),
          message: `Tracking pixel <img src="${host}"> omits referrerpolicy="no-referrer", leaking full path/query URLs`,
          evidence: `<img src="${src}">`,
          remediation:
            'Add referrerpolicy="no-referrer" and avoid embedding user or chat parameters in beacon pixel URLs.',
        })
      );
    }
  }

  return findings;
}

export function auditCloakAndConfigFile(
  relPath: string,
  content: string,
  discoveredCloaks: Set<string>,
  discoveredVendors: Set<string>
): Finding[] {
  const lower = relPath.toLowerCase();
  const findings: Finding[] = [];

  if (lower.endsWith('.json')) {
    if (/(?:dns|cname|records|zone)/i.test(lower)) {
      findings.push(...auditDnsJson(relPath, content, discoveredCloaks, discoveredVendors));
    }
    if (/(?:vercel\.json|firebase\.json|now\.json)/i.test(lower)) {
      findings.push(...auditReverseProxyConfigs(relPath, content, discoveredCloaks, discoveredVendors));
    }
    return findings;
  }

  if (lower.endsWith('.zone') || lower.endsWith('.db') || lower.endsWith('.tf')) {
    findings.push(...auditZonefileOrTerraform(relPath, content, discoveredCloaks, discoveredVendors));
  }

  if (
    /(?:next\.config\.|vite\.config\.|netlify\.toml|_redirects|nginx|caddy|wrangler\.toml)/i.test(lower)
  ) {
    findings.push(...auditReverseProxyConfigs(relPath, content, discoveredCloaks, discoveredVendors));
  }

  if (/\.(html|htm|tsx|jsx|astro|svelte|vue)$/i.test(lower)) {
    findings.push(...auditHtmlTemplates(relPath, content, discoveredCloaks, discoveredVendors));
  }

  return findings;
}
