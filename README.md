# beacongate

**Zero-LLM telemetry beacon privacy auditor, CNAME-cloak & tracking-proxy uncloaker, HAR/pixel payload forensics engine, and live local sink verifier for AI apps and web clients.**

[![CI](https://github.com/md1qamar/beacongate/actions/workflows/ci.yml/badge.svg)](https://github.com/md1qamar/beacongate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2563eb?style=flat-square)](./LICENSE)
[![Node >= 20](https://img.shields.io/badge/node-%3E%3D20-16a34a?style=flat-square)](https://nodejs.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0284c7?style=flat-square)](#ci-gate--sarif-integration)
[![SKILL.md](https://img.shields.io/badge/Agent_Skills-SKILL.md-111827?style=flat-square)](./SKILL.md)
[![Zero Paid APIs](https://img.shields.io/badge/paid_APIs-0_%C2%B7_100%25_local-059669?style=flat-square)](#architecture)

---

## Why `beacongate`?

Desktop AI clients, web apps, and coding-agent integrations routinely bundle fraud-prevention, analytics, session-replay, and observability SDKs (`Sift`, `Segment`, `PostHog`, `Mixpanel`, `Amplitude`, `Google Analytics`, `Sentry`, `Datadog RUM`, `MLflow`, `Langfuse`)—or hide them behind **CNAME-cloaked first-party subdomains** (`s-cdn.example.com`) and reverse-proxy rewrites (`/ingest/*`).

When those beacons fire unguarded, sensitive local context silently rides along:

| Silent Leak Pattern | What Ships to Production | How `beacongate` Stops It |
| --- | --- | --- |
| **CNAME-cloaked third-party beacons** | `s-cdn.example.com` CNAME'd to `cdn.siftscience.com` or `proxy_pass` rewrites forwarding `Cookie` and `X-Forwarded-For` | Audits DNS JSON, BIND zonefiles, Terraform CNAMEs, Next.js/Vercel/Netlify rewrites, Nginx proxies, and HTML tags (`BG-CLOAK-001` – `BG-CLOAK-004`) |
| **Chat titles & prompts in telemetry** | `chatTitle`, `prompt`, `document.title`, or base64 `_1` / `dt` / `data` pixel parameters leaking conversation subjects | Uses the TypeScript Compiler API AST taint tracker and recursive Base64/Gzip/URL decoder (`BG-SINK-001`, `BG-HAR-002`) |
| **Location, IP & PII bleed** | `X-Forwarded-For`, `CF-IPCountry`, `clientIp`, GPS coordinates, emails, or first-party session `Cookie` headers forwarded upstream | Flags location/IP/PII sinks in TS/JS/Python code and captured HAR/NDJSON traces (`BG-SINK-002`, `BG-SINK-003`, `BG-HAR-003`, `BG-HAR-004`) |
| **Unmasked session replay** | `PostHog`, `Sentry.replayIntegration`, `LogRocket`, `FullStory`, or `rrweb` recording chat inputs without masking | Enforces `maskAllInputs: true` / `maskAllText: true` or `disable_session_recording: true` (`BG-REPLAY-001`) |
| **Preview / test telemetry writes** | Analytics or `mlflow.log_feedback` firing during local unit tests, preview buttons, or before user consent | Requires consent and preview/dry-run/test guards (`BG-SINK-004`) |

**100% local execution. Zero network calls. Zero paid APIs or credentials.**

---

## Live Walkthrough

Run the self-contained offline demonstration (`node dist/cli.js demo --no-color`) to audit a project with a CNAME cloak, unguarded Nginx proxy, tainted `sendBeacon` + unmasked Replay code, and captured HAR trace—then synthesize fixes, re-audit to `100/100`, and verify over a live `127.0.0.1` HTTP sink:

```text
=== 1. Baseline Project Audit (CNAME Cloak + Leaky Beacon + Unmasked Replay) ===
beacongate v0.1.0 :: FAIL (Health 0/100, Grade F)
Scope: 4 file(s) [code=1, config=2, html=0, traces=1] | Time: 54ms
Counts: critical=10, high=5, medium=1, low=0 | failOn=high, minScore=70
Vendors: @sentry/browser, PostHog Product Analytics & Replay, Sentry, Sift Science (Fraud & Device Beacon), posthog, posthog-js
Cloaked/Proxy Targets: s-cdn.example.com, s-cdn.example.com -> cdn.siftscience.com, us.i.posthog.com

[CRITICAL] BG-CLOAK-001 infra/dns-records.json:2:1
  CNAME record "s-cdn.example.com" cloaks third-party vendor "Sift Science (Fraud & Device Beacon)" (cdn.siftscience.com)
[CRITICAL] BG-CLOAK-003 infra/nginx.conf:2:1
  Reverse proxy to "PostHog Product Analytics & Replay" does not clear sensitive headers (Cookie, Authorization, X-Forwarded-For/X-Real-IP, Referer)
[CRITICAL] BG-REPLAY-001 src/chatTelemetry.ts:6:3
  Sentry.replayIntegration() enables session recording without strict input/text masking (maskAllInputs/maskAllText)
[CRITICAL] BG-SINK-001 src/chatTelemetry.ts:16:3
  navigator.sendBeacon() sends unredacted chat title, prompt, or document.title (chatTitle)
[CRITICAL] BG-SINK-002 src/chatTelemetry.ts:16:3
  navigator.sendBeacon() transmits location/IP metadata (ip, clientIp) to telemetry sink

=== 2. HAR Beacon Forensics (Base64 Payload + CNAME Correlation) ===
beacongate trace v0.1.0 :: FAIL (Health 0/100, Grade F)
Trace: traces/session.har (HAR) | Entries=1, Beacons=1 | Time: 1ms
Counts: critical=4, high=2, medium=0, low=0
Unmasked CNAME/Proxy Hosts: s-cdn.example.com
Vendors Matched: Sift Science (Fraud & Device Beacon)

Entry #1: POST s-cdn.example.com/i.gif (CNAME -> cdn.siftscience.com)
  Decoded layers: base64 -> json -> url-param
  Sensitive fields: _1.dt [chat/page title], _1.cfIpCountry [IP/location metadata], body.chatTitle [chat/page title], body.email [PII identity field], cookie.session_id [auth credential/cookie], referer [raw URL/referrer], referer?title [chat/page title], x-forwarded-for [IP/location metadata]

=== 3. Synthesize Fixes & Re-Audit Remediated Project ===
beacongate v0.1.0 :: PASS (Health 100/100, Grade A)
Scope: 4 file(s) [code=2, config=2, html=0, traces=0] | Time: 33ms
Counts: critical=0, high=0, medium=0, low=0 | failOn=high, minScore=70
No beacon, CNAME-cloak, or context-leak findings detected.

=== 4. Live Ephemeral Local HTTP Sink Probe ===
beacongate probe v0.1.0 :: PASS (46ms)
[OK] Raw unprotected beacon (baseline canary) (HTTP 204)
  Leaked fields captured: query:dt (chat/page title); body:body.chatTitle (chat/page title); ...
[OK] Scrubbed & header-stripped beacon (beacongate guard) (HTTP 204)
  Leaked fields captured: 0 (all chat titles, location headers, cookies, and PII scrubbed)
```

---

## Quick Start & CLI Reference

```bash
npm install
npm run build

# 1. Audit an application repository (code, configs, DNS, HTML, and traces)
node dist/cli.js audit /path/to/repo --no-color

# 2. Decode and inspect a captured HAR 1.2 or NDJSON network trace with CNAME uncloaking
node dist/cli.js trace session.har --dns dns-records.json --no-color

# 3. Synthesize drop-in TypeScript scrubber, Nginx header-stripper, Next.js CSP & manifest
node dist/cli.js fix /path/to/repo --out-dir .beacongate-fixes

# 4. Run live ephemeral 127.0.0.1 HTTP sink verification
node dist/cli.js probe --no-color

# 5. Diff against a saved baseline (fail CI only on new privacy regressions)
node dist/cli.js diff .beacongate-baseline.json /path/to/repo

# 6. Export SARIF 2.1.0 or standalone HTML forensic report
node dist/cli.js audit /path/to/repo --format sarif --out beacongate.sarif
node dist/cli.js audit /path/to/repo --format html --out beacongate-report.html
```

---

## Rule Catalog

| Rule ID | Severity | Category | What It Detects |
| --- | --- | --- | --- |
| `BG-CLOAK-001` | Critical | Cloak | First-party DNS CNAME (JSON, zonefile, Terraform) pointing to a third-party tracker |
| `BG-CLOAK-002` | High | Cloak | Reverse-proxy rewrite (`next.config.*`, `vercel.json`, `netlify.toml`, `nginx.conf`) tunneling to tracker |
| `BG-CLOAK-003` | Critical | Cloak | Telemetry proxy forwards `Cookie`, `Authorization`, `Referer`, or `X-Forwarded-For` upstream |
| `BG-CLOAK-004` | Medium | Cloak | External tracking `<script>` or pixel `<img>` missing SRI `integrity` or `referrerpolicy="no-referrer"` |
| `BG-SINK-001` | Critical | Sink | `chatTitle`, `prompt`, or `document.title` flows into `sendBeacon`, `fetch`, or analytics SDK |
| `BG-SINK-002` | Critical | Sink | IP address, `X-Forwarded-For`, `CF-IPCountry`, or GPS coords sent to telemetry sink |
| `BG-SINK-003` | High | Sink | Unredacted email, phone, cookie, or token sent to telemetry or error-tracking sink |
| `BG-SINK-004` | Medium | Sink | Telemetry or feedback SDK fires without consent or preview/dry-run/test guard |
| `BG-SINK-005` | High | Sink | Raw `window.location.href` or `document.referrer` passed unscrubbed to telemetry |
| `BG-REPLAY-001` | Critical | Replay | Session replay initialized without `maskAllInputs: true` / `maskAllText: true` |
| `BG-FPRINT-001` | High | Fingerprint | Canvas `toDataURL`, WebGL, AudioContext, or hardware entropy piped into telemetry |
| `BG-HAR-001` | Critical | HAR | Captured request resolves via CNAME or vendor path signature to disguised third-party beacon |
| `BG-HAR-002` | Critical | HAR | Decoded HAR/NDJSON beacon field (`_1`, `dt`, `data`, body) leaks chat/page title or prompt |
| `BG-HAR-003` | Critical | HAR | Captured beacon headers or decoded payload expose IP or geo location |
| `BG-HAR-004` | Critical | HAR | First-party `Cookie` or `Authorization` header sent on tracking request |
| `BG-HAR-005` | High | HAR | Unscrubbed `Referer` or URL query string leaked on outbound beacon |

---

## CI Gate & SARIF Integration

```yaml
- name: Run beacongate privacy audit
  run: |
    npx beacongate audit . --format sarif --out beacongate.sarif --fail-on high --min-score 70
```

Upload `beacongate.sarif` via `github/codeql-action/upload-sarif@v3` or use `beacongate diff baseline.json .` to gate PRs strictly on newly introduced leaks.

---

## Programmatic API

```ts
import {
  auditProject,
  analyzeHarOrTrace,
  generateFixArtifacts,
  runLocalBeaconProbe,
  scrubBeaconPayloadRuntime,
} from 'beacongate';

const report = auditProject('./my-app', { failOn: 'high', minScore: 70 });
const fixes = generateFixArtifacts(report);
const probe = await runLocalBeaconProbe();
const safePayload = scrubBeaconPayloadRuntime({
  eventName: 'chat_opened',
  chatTitle: 'Private query',
  url: 'https://app.example.com/chat/42?title=secret',
});
```

---

## Architecture

```text
src/
  vendors.ts        Known tracker/fraud/replay domains, path signatures & sensitive field taxonomy
  decode.ts         Recursive multi-layer decoder (URI -> Base64/Base64URL -> Gzip -> JSON -> URL params)
  cloak-auditor.ts  CNAME DNS (JSON/zone/Terraform), Next/Vercel/Netlify/Nginx proxy & HTML tag auditor
  ast-auditor.ts    TypeScript Compiler API intra-procedural taint tracker + Python sink/guard auditor
  har-forensics.ts  HAR 1.2 & NDJSON trace parser with cyclic-safe CNAME chain uncloaking
  fixer.ts          Synthesizes beaconSanitizer.ts, Nginx header-stripper, Next.js CSP & privacy manifest
  probe.ts          100% local ephemeral 127.0.0.1 HTTP mock beacon sink & scrubber verification harness
  engine.ts         File discovery, orchestration, deduplication, health scoring & baseline diff
  report.ts         Text, JSON, SARIF 2.1.0 & standalone HTML report formatters
  demo.ts / cli.ts  Offline self-contained demonstration & full CLI entrypoint
```

---

## Agent Skills Integration

This repository ships a standard [`SKILL.md`](./SKILL.md) workflow for AI coding agents (`Claude Code`, `Codex`, `Cursor`, `Antigravity`).

---

## License

MIT License — Copyright (c) 2026 md1qamar. See [`LICENSE`](./LICENSE).
