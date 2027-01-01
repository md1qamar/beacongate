import { RULES, TOOL_VERSION } from './rules.js';
import {
  AuditReport,
  BaselineDiffResult,
  Finding,
  HarTraceSummary,
  ProbeReport,
  Severity,
} from './types.js';

function colorize(text: string, code: string, noColor: boolean): string {
  if (noColor) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function sevBadge(severity: Severity, noColor: boolean): string {
  const label = `[${severity.toUpperCase()}]`;
  if (noColor) return label;
  if (severity === 'critical') return colorize(label, '1;31', false);
  if (severity === 'high') return colorize(label, '31', false);
  if (severity === 'medium') return colorize(label, '33', false);
  return colorize(label, '36', false);
}

function renderFindingsList(findings: Finding[], noColor: boolean): string[] {
  const lines: string[] = [];
  if (findings.length === 0) {
    lines.push(colorize('No beacon, CNAME-cloak, or context-leak findings detected.', '32', noColor));
    return lines;
  }

  for (const f of findings) {
    lines.push(`${sevBadge(f.severity, noColor)} ${f.ruleId} ${f.file}:${f.line}:${f.column}`);
    lines.push(`  ${f.message}`);
    if (f.vendor) lines.push(`  Vendor: ${f.vendor}`);
    lines.push(`  Evidence: ${f.evidence}`);
    lines.push(`  Fix: ${f.remediation}`);
  }
  return lines;
}

export function formatAuditText(report: AuditReport, noColor = false): string {
  const s = report.summary;
  const status = s.passed
    ? colorize('PASS', '1;32', noColor)
    : colorize('FAIL', '1;31', noColor);

  const lines: string[] = [
    `beacongate v${report.version} :: ${status} (Health ${s.score}/100, Grade ${s.grade})`,
    `Scope: ${report.scope.filesScanned} file(s) [code=${report.scope.codeFiles}, config=${report.scope.configFiles}, html=${report.scope.htmlFiles}, traces=${report.scope.traceFiles}] | Time: ${s.durationMs}ms`,
    `Counts: critical=${s.counts.critical}, high=${s.counts.high}, medium=${s.counts.medium}, low=${s.counts.low} | failOn=${s.failOn}, minScore=${s.minScore}`,
  ];

  if (report.scope.vendorsDetected.length > 0) {
    lines.push(`Vendors: ${report.scope.vendorsDetected.join(', ')}`);
  }
  if (report.scope.cloakTargetsDetected.length > 0) {
    lines.push(`Cloaked/Proxy Targets: ${report.scope.cloakTargetsDetected.join(', ')}`);
  }

  lines.push('');
  lines.push(...renderFindingsList(report.findings, noColor));
  return lines.join('\n');
}

export function formatTraceText(trace: HarTraceSummary, noColor = false): string {
  const s = trace.summary;
  const status = s.passed
    ? colorize('PASS', '1;32', noColor)
    : colorize('FAIL', '1;31', noColor);

  const lines: string[] = [
    `beacongate trace v${TOOL_VERSION} :: ${status} (Health ${s.score}/100, Grade ${s.grade})`,
    `Trace: ${trace.traceFile} (${trace.format.toUpperCase()}) | Entries=${trace.totalEntries}, Beacons=${trace.beaconEntries} | Time: ${s.durationMs}ms`,
    `Counts: critical=${s.counts.critical}, high=${s.counts.high}, medium=${s.counts.medium}, low=${s.counts.low}`,
  ];

  if (trace.cloakedHosts.length > 0) {
    lines.push(`Unmasked CNAME/Proxy Hosts: ${trace.cloakedHosts.join(', ')}`);
  }
  if (trace.vendorsDetected.length > 0) {
    lines.push(`Vendors Matched: ${trace.vendorsDetected.join(', ')}`);
  }

  lines.push('');
  for (const entry of trace.entries) {
    if (entry.findingsCount === 0 && !entry.isFirstPartyCloakedHost) continue;
    const layers = [
      ...new Set(entry.decodedFields.flatMap((d) => d.encodingLayers)),
    ];
    const leaked = entry.decodedFields
      .filter((d) => d.sensitiveMatch)
      .map((d) => `${d.path} [${d.sensitiveMatch!.label}]`);
    lines.push(
      `Entry #${entry.index + 1}: ${entry.method} ${entry.host}${entry.path}` +
        (entry.cnameTarget ? ` (CNAME -> ${entry.cnameTarget})` : '')
    );
    if (layers.length > 0) lines.push(`  Decoded layers: ${layers.join(' -> ')}`);
    if (leaked.length > 0) lines.push(`  Sensitive fields: ${leaked.join(', ')}`);
  }

  lines.push('');
  lines.push(...renderFindingsList(trace.findings, noColor));
  return lines.join('\n');
}

export function formatProbeText(probe: ProbeReport, noColor = false): string {
  const status = probe.passed
    ? colorize('PASS', '1;32', noColor)
    : colorize('FAIL', '1;31', noColor);

  const lines: string[] = [
    `beacongate probe v${probe.version} :: ${status} (${probe.durationMs}ms)`,
    `Local Ephemeral Sink: ${probe.sinkUrl}`,
    '',
  ];

  for (const c of probe.cases) {
    const badge = c.passed
      ? colorize('[OK]', '32', noColor)
      : colorize('[FAIL]', '31', noColor);
    lines.push(`${badge} ${c.name} (HTTP ${c.statusCode})`);
    lines.push(`  Host header: ${c.receivedHostHeader}`);
    if (c.leakedFields.length > 0) {
      lines.push(`  Leaked fields captured: ${c.leakedFields.join('; ')}`);
    } else {
      lines.push('  Leaked fields captured: 0 (all chat titles, location headers, cookies, and PII scrubbed)');
    }
  }

  return lines.join('\n');
}

export function formatDiffText(diff: BaselineDiffResult, noColor = false): string {
  const status = diff.passed
    ? colorize('PASS', '1;32', noColor)
    : colorize('FAIL', '1;31', noColor);

  const lines: string[] = [
    `beacongate diff v${TOOL_VERSION} :: ${status}`,
    `Baseline: ${diff.baselinePath} | New=${diff.newFindings.length}, Unchanged=${diff.unchangedCount}, Resolved=${diff.resolvedCount}`,
    '',
    ...renderFindingsList(diff.newFindings, noColor),
  ];
  return lines.join('\n');
}

function toSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

export function formatSarif(findings: Finding[]): string {
  const uniqueRuleIds = [...new Set(findings.map((f) => f.ruleId))];
  const rules = uniqueRuleIds.map((id) => {
    const meta = RULES[id];
    return {
      id,
      name: meta?.title || id,
      shortDescription: { text: meta?.title || id },
      fullDescription: { text: meta?.summary || id },
      help: { text: meta?.recommendation || '' },
      defaultConfiguration: {
        level: toSarifLevel(meta?.defaultSeverity || 'medium'),
      },
    };
  });

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: { text: `${f.message}\nEvidence: ${f.evidence}\nFix: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file.replace(/\\/g, '/') },
          region: { startLine: Math.max(1, f.line), startColumn: Math.max(1, f.column) },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: f.fingerprint,
    },
  }));

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'beacongate',
            version: TOOL_VERSION,
            informationUri: 'https://github.com/md1qamar/beacongate',
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function formatHtmlReport(report: AuditReport): string {
  const s = report.summary;
  const badgeColor = s.passed ? '#059669' : '#dc2626';
  const rows = report.findings
    .map(
      (f) => `
      <tr>
        <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
        <td><code>${escapeHtml(f.ruleId)}</code></td>
        <td><code>${escapeHtml(f.file)}:${f.line}</code></td>
        <td><strong>${escapeHtml(f.message)}</strong><br/><small>Evidence: <code>${escapeHtml(f.evidence)}</code></small><br/><small>Fix: ${escapeHtml(f.remediation)}</small></td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>beacongate Forensic Audit Report</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
    .card { max-width: 1120px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 1.5rem 2rem; border: 1px solid #334155; }
    h1 { margin-top: 0; display: flex; justify-content: space-between; align-items: center; }
    .badge { padding: 0.35rem 0.8rem; border-radius: 999px; font-size: 0.9rem; background: ${badgeColor}; color: #fff; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin: 1.25rem 0; }
    .stat { background: #0f172a; padding: 0.9rem 1rem; border-radius: 8px; border: 1px solid #334155; }
    .stat label { display: block; font-size: 0.78rem; color: #94a3b8; }
    .stat span { font-size: 1.35rem; font-weight: 700; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
    th, td { text-align: left; padding: 0.75rem; border-bottom: 1px solid #334155; vertical-align: top; }
    th { color: #94a3b8; font-size: 0.85rem; }
    .sev { padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }
    .sev-critical { background: #991b1b; color: #fecaca; }
    .sev-high { background: #9a3412; color: #fed7aa; }
    .sev-medium { background: #854d0e; color: #fef08a; }
    .sev-low { background: #1e40af; color: #bfdbfe; }
    code { background: #0f172a; padding: 0.12rem 0.35rem; border-radius: 4px; font-size: 0.85rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>
      <span>beacongate Telemetry &amp; Cloak Forensic Report</span>
      <span class="badge">${s.passed ? 'PASS' : 'FAIL'} · ${s.score}/100 (${s.grade})</span>
    </h1>
    <div class="grid">
      <div class="stat"><label>Files Scanned</label><span>${report.scope.filesScanned}</span></div>
      <div class="stat"><label>Critical / High</label><span>${s.counts.critical} / ${s.counts.high}</span></div>
      <div class="stat"><label>Vendors Detected</label><span>${report.scope.vendorsDetected.length}</span></div>
      <div class="stat"><label>Cloak Targets</label><span>${report.scope.cloakTargetsDetected.length}</span></div>
    </div>
    <table>
      <thead>
        <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details &amp; Remediation</th></tr>
      </thead>
      <tbody>
        ${rows || '<tr><td colspan="4">Zero findings detected.</td></tr>'}
      </tbody>
    </table>
  </div>
</body>
</html>
`;
}
