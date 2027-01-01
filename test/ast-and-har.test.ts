import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeHarOrTrace,
  auditPythonFile,
  auditTypeScriptOrJsFile,
  resolveCnameChain,
} from '../src/index.js';

test('auditTypeScriptOrJsFile traces tainted chatTitle, IP, PII, URL, unmasked replay, and fingerprinting', () => {
  const vendors = new Set<string>();
  const leakyCode = `
import posthog from 'posthog-js';
import * as Sentry from '@sentry/browser';

export function boot() {
  posthog.init('phc_demo', { api_host: 'https://s-cdn.example.com' });
  Sentry.replayIntegration({ maskAllInputs: false, maskAllText: false });
}

export function trackChat(chatTitle: string, clientIp: string, userEmail: string) {
  const canvas = document.createElement('canvas');
  const fp = canvas.toDataURL();
  const body = {
    chatTitle,
    ip: clientIp,
    email: userEmail,
    url: window.location.href,
    fingerprint: fp,
  };
  navigator.sendBeacon('https://s-cdn.example.com/i.gif', JSON.stringify(body));
}
`;
  const findings = auditTypeScriptOrJsFile('src/telemetry.ts', leakyCode, vendors);
  const rules = new Set(findings.map((f) => f.ruleId));

  assert.ok(rules.has('BG-REPLAY-001'));
  assert.ok(rules.has('BG-SINK-001'));
  assert.ok(rules.has('BG-SINK-002'));
  assert.ok(rules.has('BG-SINK-003'));
  assert.ok(rules.has('BG-SINK-005'));
  assert.ok(rules.has('BG-SINK-004'));
  assert.ok(rules.has('BG-FPRINT-001'));
});

test('auditTypeScriptOrJsFile passes cleanly when sanitized and consent/preview guarded', () => {
  const vendors = new Set<string>();
  const cleanCode = `
import posthog from 'posthog-js';
import * as Sentry from '@sentry/browser';
import { canDispatchTelemetry, sanitizeTelemetryUrl, scrubBeaconPayload } from './beaconSanitizer.js';

export function boot() {
  posthog.init('phc_demo', { disable_session_recording: true });
  Sentry.replayIntegration({ maskAllInputs: true, maskAllText: true });
}

export function trackChat(rawUrl: string, consentGranted: boolean, previewOnly: boolean) {
  if (!canDispatchTelemetry({ consentGranted, previewOnly })) return;
  const payload = scrubBeaconPayload({
    eventName: 'chat_opened',
    routeTemplate: sanitizeTelemetryUrl(rawUrl),
  });
  navigator.sendBeacon('/telemetry-relay/events', JSON.stringify(payload));
}
`;
  const findings = auditTypeScriptOrJsFile('src/telemetry.ts', cleanCode, vendors);
  assert.equal(findings.length, 0);
});

test('auditPythonFile catches unguarded mlflow feedback and leaked prompt/IP, passes when guarded', () => {
  const vendors = new Set<string>();
  const badPy = `
import mlflow

def handle_preview(prompt, x_forwarded_for):
    mlflow.log_feedback(name="quality", value=prompt, client=x_forwarded_for)
`;
  const badFindings = auditPythonFile('agent/eval.py', badPy, vendors);
  const badRules = new Set(badFindings.map((f) => f.ruleId));
  assert.ok(badRules.has('BG-SINK-001'));
  assert.ok(badRules.has('BG-SINK-002'));
  assert.ok(badRules.has('BG-SINK-004'));

  const goodPy = `
import mlflow

def handle_preview(event_name, preview_only=True):
    if preview_only:
        return
    mlflow.log_feedback(name=event_name, value="ok")
`;
  const goodFindings = auditPythonFile('agent/eval.py', goodPy, vendors);
  assert.equal(goodFindings.length, 0);
});

test('analyzeHarOrTrace unmasks CNAME cloaks, decodes base64 beacon payloads, and guards cyclic CNAME chains', () => {
  // Cyclic CNAME must terminate cleanly
  assert.equal(resolveCnameChain('a.example.com', {
    'a.example.com': 'b.example.com',
    'b.example.com': 'a.example.com',
  }), 'b.example.com');

  const b64 = Buffer.from(
    JSON.stringify({ chatTitle: 'Private salary negotiation', cfIpCountry: 'DE' })
  ).toString('base64');

  const har = JSON.stringify({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: `https://s-cdn.example.com/i.gif?_1=${encodeURIComponent(b64)}`,
            headers: [
              { name: 'Cookie', value: 'auth_sess=demo_secret_token_42' },
              { name: 'Referer', value: 'https://app.example.com/chat/12?title=Salary+Notes' },
              { name: 'X-Forwarded-For', value: '203.0.113.88' },
            ],
            postData: {
              text: JSON.stringify({ email: 'dev@example.com' }),
            },
          },
        },
      ],
    },
  });

  const summary = analyzeHarOrTrace({
    traceFile: 'session.har',
    rawContent: har,
    dnsMap: { 's-cdn.example.com': 'cdn.siftscience.com' },
  });

  const rules = new Set(summary.findings.map((f) => f.ruleId));
  assert.ok(rules.has('BG-HAR-001'));
  assert.ok(rules.has('BG-HAR-002'));
  assert.ok(rules.has('BG-HAR-003'));
  assert.ok(rules.has('BG-HAR-004'));
  assert.ok(rules.has('BG-HAR-005'));
  assert.ok(rules.has('BG-SINK-003'));
  assert.equal(summary.cloakedHosts[0], 's-cdn.example.com');
  assert.equal(summary.summary.passed, false);
});

test('analyzeHarOrTrace parses NDJSON logs and detects vendor path signatures without DNS map', () => {
  const payload = Buffer.from(JSON.stringify({ documentTitle: 'Internal Roadmap Q1' })).toString('base64');
  const ndjson = JSON.stringify({
    method: 'POST',
    url: `https://metrics.mystartup.dev/v1/t?data=${encodeURIComponent(payload)}`,
    headers: { 'cf-ipcountry': 'GB' },
  });

  const summary = analyzeHarOrTrace({
    traceFile: 'capture.ndjson',
    rawContent: ndjson,
    firstPartyDomains: ['mystartup.dev'],
  });

  assert.equal(summary.format, 'ndjson');
  assert.ok(summary.findings.some((f) => f.ruleId === 'BG-HAR-001'));
  assert.ok(summary.findings.some((f) => f.ruleId === 'BG-HAR-002'));
  assert.ok(summary.findings.some((f) => f.ruleId === 'BG-HAR-003'));
});
