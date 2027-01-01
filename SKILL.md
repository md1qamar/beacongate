---
name: beacongate
description: Audit applications, proxy configs, DNS records, and HAR/NDJSON traces for CNAME-cloaked trackers, third-party analytics/fraud beacons leaking chat titles, prompts, location/IP headers, PII, unmasked session replay, and preview/test telemetry leaks. Use whenever adding analytics, fraud SDKs, Sentry/PostHog replay, reverse proxies, or observability hooks.
---

# beacongate Skill

Run `beacongate` before shipping telemetry SDKs, reverse-proxy rewrites, session replay configs, or analytics/feedback hooks so private conversation titles, prompts, location headers, and cookies never leak to third parties.

## Core Workflow

1. **Audit Code, Proxies, DNS Maps & Traces**
   Scan TypeScript/JavaScript/Python source files, Next.js/Vercel/Netlify/Nginx/Terraform/DNS configs, HTML tags, and captured traces:
   ```bash
   npx beacongate audit . --no-color
   ```
   Export SARIF 2.1.0 for code scanning with `--format sarif --out beacongate.sarif`.

2. **Decode HAR 1.2 or NDJSON Beacon Traces**
   Unmask CNAME-cloaked hosts (`--dns dns-map.json`) and recursively decode URL, Base64, gzipped Base64, and JSON beacon payloads (`_1`, `dl`, `dt`, `data`):
   ```bash
   npx beacongate trace session.har --dns dns-records.json --no-color
   ```

3. **Generate Drop-In Sanitizer, Header-Stripper & Strict CSP**
   Synthesize `beaconSanitizer.ts`, `nginx-telemetry.conf`, `next-privacy-headers.js`, and `beacongate.manifest.json`:
   ```bash
   npx beacongate fix . --out-dir .beacongate-fixes
   ```

4. **Verify Against a Local Ephemeral Sink**
   Spin up a 100% local `127.0.0.1` mock beacon sink and verify that scrubbed payloads and stripped headers transmit zero leaks:
   ```bash
   npx beacongate probe --no-color
   ```

5. **Gate Pull Requests Against a Baseline**
   Fail CI only on newly introduced privacy or CNAME-cloak regressions:
   ```bash
   npx beacongate diff .beacongate-baseline.json .
   ```
