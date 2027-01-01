import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  auditProject,
  diffBaseline,
  formatHtmlReport,
  formatSarif,
  generateFixArtifacts,
  runDemo,
  runLocalBeaconProbe,
  scrubBeaconPayloadRuntime,
} from '../src/index.js';

test('scrubBeaconPayloadRuntime drops sensitive fields, redacts inline secrets, and preserves safe metadata', () => {
  const dirty = {
    eventName: 'chat_opened',
    chatTitle: 'Private Health Query',
    prompt: 'Explain my lab results',
    ip: '198.51.100.12',
    cfIpCountry: 'US',
    email: 'alice@example.com',
    note: 'Contact bob@example.com from 10.0.0.5',
    url: 'https://app.example.com/chat/abc12345?title=Secret+Title',
    nested: {
      latitude: 37.7749,
      safeStep: 2,
    },
  };

  const clean = scrubBeaconPayloadRuntime(dirty);
  assert.equal(clean.eventName, 'chat_opened');
  assert.equal('chatTitle' in clean, false);
  assert.equal('prompt' in clean, false);
  assert.equal('ip' in clean, false);
  assert.equal('cfIpCountry' in clean, false);
  assert.equal('email' in clean, false);
  assert.equal(clean.url, 'https://app.example.com/chat/:id');
  assert.equal(clean.note, 'Contact [REDACTED_EMAIL] from [REDACTED_IP]');
  assert.deepEqual(clean.nested, { safeStep: 2 });
});

test('runLocalBeaconProbe verifies raw leak detection and scrubbed zero-leak delivery over 127.0.0.1 HTTP', async () => {
  const probe = await runLocalBeaconProbe();
  assert.equal(probe.passed, true);
  assert.equal(probe.cases.length, 2);
  assert.equal(probe.cases[0]!.kind, 'raw-unprotected');
  assert.ok(probe.cases[0]!.leakedFields.length > 0);
  assert.equal(probe.cases[1]!.kind, 'sanitized-guarded');
  assert.equal(probe.cases[1]!.leakedFields.length, 0);
});

test('auditProject, diffBaseline, generateFixArtifacts, SARIF, HTML, and demo workflow', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'beacongate-test-'));
  try {
    fs.mkdirSync(path.join(tmp, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'dns-map.json'),
      JSON.stringify({ 's-cdn.app.test': 'cdn.siftscience.com' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmp, 'src', 'app.ts'),
      `export function logEvent(chatTitle: string) {
  navigator.sendBeacon('https://s-cdn.app.test/i.gif', JSON.stringify({ chatTitle }));
}
`,
      'utf8'
    );

    const report = auditProject(tmp);
    assert.equal(report.summary.passed, false);
    assert.ok(report.findings.some((f) => f.ruleId === 'BG-CLOAK-001'));
    assert.ok(report.findings.some((f) => f.ruleId === 'BG-SINK-001'));

    const sarif = JSON.parse(formatSarif(report.findings)) as {
      version: string;
      runs: Array<{ results: unknown[]; tool: { driver: { name: string } } }>;
    };
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]!.tool.driver.name, 'beacongate');
    assert.equal(sarif.runs[0]!.results.length, report.findings.length);

    const html = formatHtmlReport(report);
    assert.match(html, /beacongate Telemetry &amp; Cloak Forensic Report/);
    assert.match(html, /BG-CLOAK-001/);

    const fixes = generateFixArtifacts(report);
    assert.match(fixes.sanitizerTs, /scrubBeaconPayload/);
    assert.match(fixes.nginxConf, /proxy_set_header Cookie ""/);
    assert.match(fixes.nextConfigSnippet, /Referrer-Policy/);

    const baselineFile = path.join(tmp, 'baseline.json');
    fs.writeFileSync(baselineFile, JSON.stringify(report), 'utf8');

    const diffSame = diffBaseline(baselineFile, tmp);
    assert.equal(diffSame.passed, true);
    assert.equal(diffSame.newFindings.length, 0);

    // Introduce new leak
    fs.writeFileSync(
      path.join(tmp, 'src', 'extra.ts'),
      `export function trackIp(clientIp: string) {
  navigator.sendBeacon('https://api.segment.io/v1/t', JSON.stringify({ clientIp }));
}
`,
      'utf8'
    );
    const diffRegressed = diffBaseline(baselineFile, tmp);
    assert.equal(diffRegressed.passed, false);
    assert.ok(diffRegressed.newFindings.some((f) => f.ruleId === 'BG-SINK-002'));

    const demoOut = await runDemo(true);
    assert.match(demoOut, /Health 100\/100, Grade A/);
    assert.match(demoOut, /Leaked fields captured: 0/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI executes demo and probe cleanly via node dist/cli.js', () => {
  const cliPath = path.resolve(process.cwd(), 'dist', 'cli.js');
  const probeJson = execFileSync(process.execPath, [cliPath, 'probe', '--format', 'json'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(probeJson) as { passed: boolean; cases: unknown[] };
  assert.equal(parsed.passed, true);
  assert.equal(parsed.cases.length, 2);
});
