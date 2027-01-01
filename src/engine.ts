import fs from 'node:fs';
import path from 'node:path';
import { auditPythonFile, auditTypeScriptOrJsFile } from './ast-auditor.js';
import { auditCloakAndConfigFile } from './cloak-auditor.js';
import { analyzeHarOrTrace } from './har-forensics.js';
import { buildAuditSummary, deduplicateFindings, TOOL_VERSION } from './rules.js';
import { AuditOptions, AuditReport, BaselineDiffResult, Finding } from './types.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.beacongate',
]);

const CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py']);
const HTML_EXTS = new Set(['.html', '.htm', '.astro', '.svelte', '.vue']);
const TRACE_EXTS = new Set(['.har', '.ndjson']);

function shouldIgnoreRel(relPath: string, ignorePatterns: string[], includeTests: boolean): boolean {
  const norm = relPath.replace(/\\/g, '/');
  if (!includeTests) {
    if (
      /(^|\/)(?:test|tests|__tests__|fixtures|__mocks__)\//i.test(norm) ||
      /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs|py)$/i.test(norm)
    ) {
      return true;
    }
  }
  return ignorePatterns.some((pat) => pat && norm.includes(pat));
}

function collectFiles(rootDir: string, ignorePatterns: string[], includeTests: boolean): string[] {
  const results: string[] = [];
  if (!fs.existsSync(rootDir)) return results;

  const stat = fs.statSync(rootDir);
  if (stat.isFile()) {
    return [rootDir];
  }

  function walk(dir: string): void {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const rel = path.relative(rootDir, fullPath).replace(/\\/g, '/');
      if (shouldIgnoreRel(rel, ignorePatterns, includeTests)) continue;

      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        results.push(fullPath);
      }
    }
  }

  walk(rootDir);
  return results.sort();
}

export function loadDnsMapFile(filePath?: string): Record<string, string> {
  if (!filePath || !fs.existsSync(filePath)) return {};
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
  const map: Record<string, string> = {};

  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.records)) {
      for (const rec of obj.records) {
        if (rec && typeof rec === 'object') {
          const r = rec as Record<string, unknown>;
          if (String(r.type || 'CNAME').toUpperCase() === 'CNAME' && r.name && r.value) {
            map[String(r.name)] = String(r.value);
          }
        }
      }
    } else {
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === 'string') map[k] = v;
        else if (v && typeof v === 'object' && typeof (v as Record<string, unknown>).cname === 'string') {
          map[k] = String((v as Record<string, unknown>).cname);
        }
      }
    }
  }
  return map;
}

export function auditProject(targetDir: string, options: AuditOptions = {}): AuditReport {
  const start = Date.now();
  const rootDir = path.resolve(targetDir);
  const failOn = options.failOn ?? 'high';
  const minScore = options.minScore ?? 70;
  const ignorePatterns = options.ignore ?? [];
  const includeTests = options.includeTests ?? false;

  const files = collectFiles(rootDir, ignorePatterns, includeTests);
  const allFindings: Finding[] = [];
  const discoveredVendors = new Set<string>();
  const discoveredCloaks = new Set<string>();
  const combinedDnsMap: Record<string, string> = { ...(options.dnsMap || {}) };

  let codeFiles = 0;
  let configFiles = 0;
  let htmlFiles = 0;
  let traceFiles = 0;

  // First pass: load any repo-local dns*.json / cname*.json into dnsMap for trace correlation
  for (const fullPath of files) {
    const rel = path.relative(rootDir, fullPath).replace(/\\/g, '/') || path.basename(fullPath);
    if (rel.toLowerCase().endsWith('.json') && /(?:dns|cname|records)/i.test(rel)) {
      Object.assign(combinedDnsMap, loadDnsMapFile(fullPath));
    }
  }

  for (const fullPath of files) {
    const rel = path.relative(rootDir, fullPath).replace(/\\/g, '/') || path.basename(fullPath);
    const ext = path.extname(fullPath).toLowerCase();
    const stat = fs.statSync(fullPath);
    if (stat.size > 2 * 1024 * 1024) continue;

    if (TRACE_EXTS.has(ext)) {
      traceFiles++;
      const content = fs.readFileSync(fullPath, 'utf8');
      const traceSummary = analyzeHarOrTrace({
        traceFile: rel,
        rawContent: content,
        dnsMap: combinedDnsMap,
        ...(options.firstPartyDomains ? { firstPartyDomains: options.firstPartyDomains } : {}),
        failOn,
        minScore,
      });
      for (const v of traceSummary.vendorsDetected) discoveredVendors.add(v);
      for (const c of traceSummary.cloakedHosts) discoveredCloaks.add(c);
      allFindings.push(...traceSummary.findings);
      continue;
    }

    const isConfig =
      ext === '.json' ||
      ext === '.tf' ||
      ext === '.toml' ||
      ext === '.zone' ||
      ext === '.db' ||
      /(?:next\.config\.|vite\.config\.|_redirects|nginx|caddy)/i.test(rel);

    if (!CODE_EXTS.has(ext) && !HTML_EXTS.has(ext) && !isConfig) {
      continue;
    }

    const content = fs.readFileSync(fullPath, 'utf8');

    if (isConfig || HTML_EXTS.has(ext)) {
      if (HTML_EXTS.has(ext)) htmlFiles++;
      else configFiles++;
      allFindings.push(...auditCloakAndConfigFile(rel, content, discoveredCloaks, discoveredVendors));
    }

    if (CODE_EXTS.has(ext)) {
      codeFiles++;
      if (ext === '.py') {
        allFindings.push(...auditPythonFile(rel, content, discoveredVendors));
      } else {
        allFindings.push(...auditTypeScriptOrJsFile(rel, content, discoveredVendors));
      }
    }
  }

  const deduped = deduplicateFindings(allFindings);
  const summary = buildAuditSummary(deduped, failOn, minScore, Date.now() - start);

  return {
    tool: 'beacongate',
    version: TOOL_VERSION,
    rootDir,
    generatedAt: new Date().toISOString(),
    scope: {
      filesScanned: codeFiles + configFiles + htmlFiles + traceFiles,
      codeFiles,
      configFiles,
      htmlFiles,
      traceFiles,
      vendorsDetected: [...discoveredVendors].sort(),
      cloakTargetsDetected: [...discoveredCloaks].sort(),
    },
    summary,
    findings: deduped,
  };
}

export function diffBaseline(
  baselinePath: string,
  targetDir: string,
  options: AuditOptions = {}
): BaselineDiffResult {
  const raw = JSON.parse(fs.readFileSync(baselinePath, 'utf8')) as {
    findings?: Array<{ fingerprint?: string }>;
  };
  const baselineSet = new Set(
    (raw.findings || []).map((f) => f.fingerprint).filter((fp): fp is string => typeof fp === 'string')
  );

  const currentReport = auditProject(targetDir, options);
  const currentSet = new Set(currentReport.findings.map((f) => f.fingerprint));

  const newFindings = currentReport.findings.filter((f) => !baselineSet.has(f.fingerprint));
  const unchangedCount = currentReport.findings.length - newFindings.length;
  let resolvedCount = 0;
  for (const fp of baselineSet) {
    if (!currentSet.has(fp)) resolvedCount++;
  }

  const failOn = options.failOn ?? 'high';
  let passed = true;
  if (failOn !== 'none') {
    const rankMap = { critical: 4, high: 3, medium: 2, low: 1 };
    const threshold = rankMap[failOn];
    passed = !newFindings.some((f) => rankMap[f.severity] >= threshold);
  }

  return {
    passed,
    baselinePath: path.resolve(baselinePath),
    newFindings,
    resolvedCount,
    unchangedCount,
    currentReport,
  };
}
