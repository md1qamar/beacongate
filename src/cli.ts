#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { runDemo } from './demo.js';
import { auditProject, diffBaseline, loadDnsMapFile } from './engine.js';
import { generateFixArtifacts } from './fixer.js';
import { analyzeHarOrTrace } from './har-forensics.js';
import { runLocalBeaconProbe } from './probe.js';
import {
  formatAuditText,
  formatDiffText,
  formatHtmlReport,
  formatProbeText,
  formatSarif,
  formatTraceText,
} from './report.js';
import { TOOL_VERSION } from './rules.js';
import { OutputFormat, Severity } from './types.js';

function printHelp(): void {
  console.log(`beacongate v${TOOL_VERSION} — Zero-LLM Telemetry Beacon, CNAME-Cloak & Context-Leak Gate

Usage:
  beacongate audit [dir] [options]          Audit TS/JS/Python code, DNS CNAMEs, proxy configs, HTML & HAR files
  beacongate trace <file.har|ndjson>        Decode & audit HAR 1.2 / NDJSON beacon traces + CNAME uncloaking
  beacongate fix [dir] [--out-dir <dir>]    Generate beaconSanitizer.ts, Nginx header-stripper, Next.js CSP & manifest
  beacongate probe [--target <http-url>]    Run live ephemeral 127.0.0.1 HTTP sink leak & scrubber verification
  beacongate diff <baseline.json> [dir]     Fail only on newly introduced findings vs baseline JSON
  beacongate demo [--no-color]              Run self-contained offline demonstration

Options:
  --format <text|json|sarif|html>           Output format (default: text)
  --out <path>                              Write output to file instead of stdout
  --out-dir <dir>                           Output directory for generated fix files
  --dns <dns-map.json>                      CNAME map JSON for unmasking first-party tracking subdomains
  --first-party <d1,d2>                     Comma-separated first-party domains for trace correlation
  --target <http://127.0.0.1:PORT/...>      Optional local target URL for probe command
  --fail-on <critical|high|medium|low|none> Severity threshold to fail (default: high)
  --min-score <0-100>                       Minimum health score to pass (default: 70)
  --ignore <pattern>                        Substring path pattern to skip (repeatable)
  --include-tests                           Include test/spec files during audit
  --no-color                                Disable ANSI colors
  -h, --help                                Show help
  -v, --version                             Show version`);
}

interface ParsedCli {
  command: string;
  positionals: string[];
  format: OutputFormat;
  out?: string;
  outDir?: string;
  dnsPath?: string;
  firstPartyDomains: string[];
  targetUrl?: string;
  failOn: Severity | 'none';
  minScore: number;
  ignore: string[];
  includeTests: boolean;
  noColor: boolean;
}

function parseArgs(argv: string[]): ParsedCli {
  const positionals: string[] = [];
  let format: OutputFormat = 'text';
  let out: string | undefined;
  let outDir: string | undefined;
  let dnsPath: string | undefined;
  let firstPartyDomains: string[] = [];
  let targetUrl: string | undefined;
  let failOn: Severity | 'none' = 'high';
  let minScore = 70;
  const ignore: string[] = [];
  let includeTests = false;
  let noColor = !process.stdout.isTTY;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '-h' || a === '--help') {
      printHelp();
      process.exit(0);
    } else if (a === '-v' || a === '--version') {
      console.log(TOOL_VERSION);
      process.exit(0);
    } else if (a === '--no-color') {
      noColor = true;
    } else if (a === '--include-tests') {
      includeTests = true;
    } else if (a === '--format') {
      const val = (argv[++i] || 'text').toLowerCase();
      if (val === 'text' || val === 'json' || val === 'sarif' || val === 'html') {
        format = val;
      } else {
        throw new Error(`Invalid --format value: ${val}`);
      }
    } else if (a === '--out') {
      out = argv[++i];
    } else if (a === '--out-dir') {
      outDir = argv[++i];
    } else if (a === '--dns') {
      dnsPath = argv[++i];
    } else if (a === '--first-party') {
      firstPartyDomains = (argv[++i] || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (a === '--target') {
      targetUrl = argv[++i];
    } else if (a === '--fail-on') {
      const val = (argv[++i] || 'high').toLowerCase();
      if (val === 'critical' || val === 'high' || val === 'medium' || val === 'low' || val === 'none') {
        failOn = val;
      } else {
        throw new Error(`Invalid --fail-on value: ${val}`);
      }
    } else if (a === '--min-score') {
      minScore = Number(argv[++i]);
      if (Number.isNaN(minScore) || minScore < 0 || minScore > 100) {
        throw new Error('--min-score must be between 0 and 100');
      }
    } else if (a === '--ignore') {
      const pat = argv[++i];
      if (pat) ignore.push(pat);
    } else if (!a.startsWith('-')) {
      positionals.push(a);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }

  const command = positionals[0] || 'audit';
  const rest = positionals.slice(1);
  return {
    command,
    positionals: rest,
    format,
    ...(out !== undefined ? { out } : {}),
    ...(outDir !== undefined ? { outDir } : {}),
    ...(dnsPath !== undefined ? { dnsPath } : {}),
    firstPartyDomains,
    ...(targetUrl !== undefined ? { targetUrl } : {}),
    failOn,
    minScore,
    ignore,
    includeTests,
    noColor,
  };
}

function writeOutput(content: string, outPath?: string): void {
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), content, 'utf8');
  } else {
    console.log(content);
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const dnsMap = loadDnsMapFile(args.dnsPath);

  if (args.command === 'demo') {
    const output = await runDemo(args.noColor);
    writeOutput(output, args.out);
    process.exit(0);
  }

  if (args.command === 'probe') {
    const probeReport = await runLocalBeaconProbe(
      args.targetUrl ? { targetUrl: args.targetUrl } : undefined
    );
    const rendered =
      args.format === 'json'
        ? JSON.stringify(probeReport, null, 2) + '\n'
        : formatProbeText(probeReport, args.noColor);
    writeOutput(rendered, args.out);
    process.exit(probeReport.passed ? 0 : 1);
  }

  if (args.command === 'trace') {
    const traceFile = args.positionals[0];
    if (!traceFile) {
      throw new Error('Usage: beacongate trace <file.har|ndjson> [--dns dns-map.json]');
    }
    const rawContent = fs.readFileSync(path.resolve(traceFile), 'utf8');
    const trace = analyzeHarOrTrace({
      traceFile,
      rawContent,
      dnsMap,
      firstPartyDomains: args.firstPartyDomains,
      failOn: args.failOn,
      minScore: args.minScore,
    });
    const rendered =
      args.format === 'json'
        ? JSON.stringify(trace, null, 2) + '\n'
        : args.format === 'sarif'
          ? formatSarif(trace.findings)
          : formatTraceText(trace, args.noColor);
    writeOutput(rendered, args.out);
    process.exit(trace.summary.passed ? 0 : 1);
  }

  if (args.command === 'fix') {
    const targetDir = args.positionals[0] || '.';
    const report = auditProject(targetDir, {
      failOn: args.failOn,
      minScore: args.minScore,
      ignore: args.ignore,
      includeTests: args.includeTests,
      dnsMap,
      firstPartyDomains: args.firstPartyDomains,
    });
    const artifacts = generateFixArtifacts(report);

    if (args.outDir) {
      const dest = path.resolve(args.outDir);
      fs.mkdirSync(dest, { recursive: true });
      fs.writeFileSync(path.join(dest, 'beaconSanitizer.ts'), artifacts.sanitizerTs, 'utf8');
      fs.writeFileSync(path.join(dest, 'nginx-telemetry.conf'), artifacts.nginxConf, 'utf8');
      fs.writeFileSync(path.join(dest, 'next-privacy-headers.js'), artifacts.nextConfigSnippet, 'utf8');
      fs.writeFileSync(path.join(dest, 'beacongate.manifest.json'), artifacts.privacyManifestJson, 'utf8');
      console.log(`Wrote 4 remediation artifacts to ${dest}`);
    } else if (args.format === 'json') {
      writeOutput(JSON.stringify(artifacts, null, 2) + '\n', args.out);
    } else {
      const bundle = [
        '=== 1. beaconSanitizer.ts ===',
        artifacts.sanitizerTs,
        '=== 2. nginx-telemetry.conf ===',
        artifacts.nginxConf,
        '=== 3. next-privacy-headers.js ===',
        artifacts.nextConfigSnippet,
        '=== 4. beacongate.manifest.json ===',
        artifacts.privacyManifestJson,
      ].join('\n');
      writeOutput(bundle, args.out);
    }
    process.exit(0);
  }

  if (args.command === 'diff') {
    const baselinePath = args.positionals[0];
    if (!baselinePath) {
      throw new Error('Usage: beacongate diff <baseline.json> [dir]');
    }
    const targetDir = args.positionals[1] || '.';
    const diff = diffBaseline(baselinePath, targetDir, {
      failOn: args.failOn,
      minScore: args.minScore,
      ignore: args.ignore,
      includeTests: args.includeTests,
      dnsMap,
      firstPartyDomains: args.firstPartyDomains,
    });
    const rendered =
      args.format === 'json'
        ? JSON.stringify(diff, null, 2) + '\n'
        : args.format === 'sarif'
          ? formatSarif(diff.newFindings)
          : formatDiffText(diff, args.noColor);
    writeOutput(rendered, args.out);
    process.exit(diff.passed ? 0 : 1);
  }

  // Default: audit
  const targetDir = args.command === 'audit' ? args.positionals[0] || '.' : args.command;
  const report = auditProject(targetDir, {
    failOn: args.failOn,
    minScore: args.minScore,
    ignore: args.ignore,
    includeTests: args.includeTests,
    dnsMap,
    firstPartyDomains: args.firstPartyDomains,
  });

  const rendered =
    args.format === 'json'
      ? JSON.stringify(report, null, 2) + '\n'
      : args.format === 'sarif'
        ? formatSarif(report.findings)
        : args.format === 'html'
          ? formatHtmlReport(report)
          : formatAuditText(report, args.noColor);

  writeOutput(rendered, args.out);
  process.exit(report.summary.passed ? 0 : 1);
}

main().catch((err) => {
  console.error('beacongate error:', err instanceof Error ? err.message : String(err));
  process.exit(2);
});
