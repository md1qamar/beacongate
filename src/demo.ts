import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditProject } from './engine.js';
import { generateFixArtifacts } from './fixer.js';
import { analyzeHarOrTrace } from './har-forensics.js';
import { runLocalBeaconProbe } from './probe.js';
import { formatAuditText, formatProbeText, formatTraceText } from './report.js';

export async function runDemo(noColor = false): Promise<string> {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'beacongate-demo-'));
  const output: string[] = [];

  try {
    // 1. Seed realistic leaky application + CNAME DNS map + unsafe Nginx proxy + HAR trace
    fs.mkdirSync(path.join(tempRoot, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tempRoot, 'infra'), { recursive: true });
    fs.mkdirSync(path.join(tempRoot, 'traces'), { recursive: true });

    fs.writeFileSync(
      path.join(tempRoot, 'infra', 'dns-records.json'),
      JSON.stringify(
        {
          's-cdn.example.com': 'cdn.siftscience.com',
        },
        null,
        2
      ),
      'utf8'
    );

    fs.writeFileSync(
      path.join(tempRoot, 'infra', 'nginx.conf'),
      `location /ingest/ {
  proxy_pass https://us.i.posthog.com/;
}
`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(tempRoot, 'src', 'chatTelemetry.ts'),
      `import posthog from 'posthog-js';
import * as Sentry from '@sentry/browser';

export function initTelemetry(): void {
  posthog.init('phc_demo_project_key', { api_host: 'https://s-cdn.example.com' });
  Sentry.replayIntegration({ maskAllInputs: false, maskAllText: false });
}

export function trackConversationOpen(chatTitle: string, clientIp: string, userEmail: string): void {
  const payload = {
    chatTitle,
    ip: clientIp,
    email: userEmail,
    url: window.location.href,
  };
  navigator.sendBeacon('https://s-cdn.example.com/i.gif', JSON.stringify(payload));
}
`,
      'utf8'
    );

    const encodedSiftBlob = Buffer.from(
      JSON.stringify({
        dt: 'Side effects of migraine prescription',
        cfIpCountry: 'US',
      })
    ).toString('base64');

    const sampleHar = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: `https://s-cdn.example.com/i.gif?_1=${encodeURIComponent(encodedSiftBlob)}`,
              headers: [
                { name: 'Cookie', value: 'session_id=demo_session_7711' },
                { name: 'Referer', value: 'https://app.example.com/chat/42?title=Medical+Notes' },
                { name: 'X-Forwarded-For', value: '203.0.113.42' },
              ],
              postData: {
                text: JSON.stringify({
                  chatTitle: 'Side effects of migraine prescription',
                  email: 'alice.demo@example.com',
                }),
              },
            },
          },
        ],
      },
    };

    const harPath = path.join(tempRoot, 'traces', 'session.har');
    fs.writeFileSync(harPath, JSON.stringify(sampleHar, null, 2), 'utf8');

    output.push('=== 1. Baseline Project Audit (CNAME Cloak + Leaky Beacon + Unmasked Replay) ===');
    const baselineAudit = auditProject(tempRoot, { failOn: 'high', minScore: 70 });
    output.push(formatAuditText(baselineAudit, noColor));

    output.push('\n=== 2. HAR Beacon Forensics (Base64 Payload + CNAME Correlation) ===');
    const traceReport = analyzeHarOrTrace({
      traceFile: 'traces/session.har',
      rawContent: fs.readFileSync(harPath, 'utf8'),
      dnsMap: { 's-cdn.example.com': 'cdn.siftscience.com' },
    });
    output.push(formatTraceText(traceReport, noColor));

    output.push('\n=== 3. Synthesize Fixes & Re-Audit Remediated Project ===');
    const artifacts = generateFixArtifacts(baselineAudit);
    fs.writeFileSync(path.join(tempRoot, 'src', 'beaconSanitizer.ts'), artifacts.sanitizerTs, 'utf8');
    fs.writeFileSync(path.join(tempRoot, 'infra', 'nginx.conf'), artifacts.nginxConf, 'utf8');
    fs.writeFileSync(
      path.join(tempRoot, 'infra', 'dns-records.json'),
      JSON.stringify({ 'telemetry.internal.local': '127.0.0.1' }, null, 2),
      'utf8'
    );
    fs.unlinkSync(harPath);

    fs.writeFileSync(
      path.join(tempRoot, 'src', 'chatTelemetry.ts'),
      `import posthog from 'posthog-js';
import * as Sentry from '@sentry/browser';
import { canDispatchTelemetry, sanitizeTelemetryUrl, scrubBeaconPayload } from './beaconSanitizer.js';

export function initTelemetry(): void {
  posthog.init('phc_demo_project_key', { disable_session_recording: true });
  Sentry.replayIntegration({ maskAllInputs: true, maskAllText: true });
}

export function trackConversationOpen(
  routePath: string,
  consentGranted: boolean,
  previewOnly: boolean
): void {
  if (!canDispatchTelemetry({ consentGranted, previewOnly })) return;
  const payload = scrubBeaconPayload({
    eventName: 'chat_opened',
    routeTemplate: sanitizeTelemetryUrl(routePath),
  });
  navigator.sendBeacon('/telemetry-relay/events', JSON.stringify(payload));
}
`,
      'utf8'
    );

    const fixedAudit = auditProject(tempRoot, { failOn: 'high', minScore: 70 });
    output.push(formatAuditText(fixedAudit, noColor));

    output.push('\n=== 4. Live Ephemeral Local HTTP Sink Probe ===');
    const probeReport = await runLocalBeaconProbe();
    output.push(formatProbeText(probeReport, noColor));

    return output.join('\n');
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}
