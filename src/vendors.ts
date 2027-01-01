import { SensitiveKind, SensitiveMatch, Severity, VendorSignature } from './types.js';

export const VENDOR_SIGNATURES: VendorSignature[] = [
  {
    id: 'sift',
    name: 'Sift Science (Fraud & Device Beacon)',
    category: 'fraud',
    domains: ['siftscience.com', 'sift.com', 'cdn.sift.com', 'beacon.sift.com'],
    pathPatterns: [/\/v3\/accounts\/[^/]+\/events/i, /\/i\.gif/i, /\/s\.js$/i],
    sdkPackages: ['sift'],
    sdkGlobals: ['_sift', 'Sift'],
    encodedQueryKeys: ['_1', '_2', '_3', 'bk', 't'],
    riskSummary: 'Fraud beacon commonly embeds document.title, full URL, browser fingerprint, and location headers.',
  },
  {
    id: 'segment',
    name: 'Segment Analytics',
    category: 'analytics',
    domains: ['segment.io', 'segment.com', 'api.segment.io', 'cdn.segment.com'],
    pathPatterns: [/\/v1\/(t|p|i|track|page|identify|screen|batch)/i],
    sdkPackages: ['@segment/analytics-next', '@segment/analytics-node', 'analytics-node'],
    sdkGlobals: ['analytics'],
    encodedQueryKeys: ['data'],
    riskSummary: 'Analytics track/page/identify calls often serialize context.page.title, context.ip, and user traits.',
  },
  {
    id: 'posthog',
    name: 'PostHog Product Analytics & Replay',
    category: 'replay',
    domains: ['posthog.com', 'us.i.posthog.com', 'eu.i.posthog.com', 'app.posthog.com'],
    pathPatterns: [/\/(e|s|decide|batch)\/?$/i, /\/ingest\//i],
    sdkPackages: ['posthog-js', 'posthog-node'],
    sdkGlobals: ['posthog'],
    encodedQueryKeys: ['data'],
    riskSummary: 'Captures $current_url, $title, $ip, and DOM session recordings unless explicitly masked.',
  },
  {
    id: 'mixpanel',
    name: 'Mixpanel Analytics',
    category: 'analytics',
    domains: ['mixpanel.com', 'api.mixpanel.com', 'api-js.mixpanel.com', 'cdn.mxpnl.com'],
    pathPatterns: [/\/(track|engage|import|record)\/?/i],
    sdkPackages: ['mixpanel', 'mixpanel-browser'],
    sdkGlobals: ['mixpanel'],
    encodedQueryKeys: ['data'],
    riskSummary: 'Mixpanel payloads often embed base64-encoded user properties, $current_url, and GeoIP metadata.',
  },
  {
    id: 'amplitude',
    name: 'Amplitude Analytics',
    category: 'analytics',
    domains: ['amplitude.com', 'api2.amplitude.com', 'api.eu.amplitude.com', 'cdn.amplitude.com'],
    pathPatterns: [/\/2\/httpapi/i, /\/batch/i],
    sdkPackages: ['@amplitude/analytics-browser', '@amplitude/analytics-node', 'amplitude-js'],
    sdkGlobals: ['amplitude'],
    encodedQueryKeys: ['e'],
    riskSummary: 'Amplitude events may attach unredacted title, ip, city, and custom prompt metadata.',
  },
  {
    id: 'google-analytics',
    name: 'Google Analytics / Tag Manager',
    category: 'analytics',
    domains: [
      'google-analytics.com',
      'googletagmanager.com',
      'analytics.google.com',
      'stats.g.doubleclick.net',
      'region1.google-analytics.com',
    ],
    pathPatterns: [/\/g\/collect/i, /\/collect/i, /\/gtm\.js/i, /\/gtag\/js/i],
    sdkPackages: ['react-ga4', '@next/third-parties'],
    sdkGlobals: ['gtag', 'ga', 'dataLayer'],
    encodedQueryKeys: ['dl', 'dt', 'dr', 'ep.title', 'ep.query'],
    riskSummary: 'GA4 collect beacons transmit document location (dl), document title (dt), and referrer (dr).',
  },
  {
    id: 'sentry',
    name: 'Sentry Error & Session Replay',
    category: 'observability',
    domains: ['sentry.io', 'ingest.sentry.io', 'ingest.us.sentry.io', 'ingest.de.sentry.io'],
    pathPatterns: [/\/api\/\d+\/envelope/i, /\/api\/\d+\/store/i, /\/sentry[-_]?tunnel/i],
    sdkPackages: ['@sentry/browser', '@sentry/node', '@sentry/nextjs', '@sentry/react', 'sentry-sdk'],
    sdkGlobals: ['Sentry'],
    encodedQueryKeys: [],
    riskSummary: 'Sentry envelopes and Replay can leak request headers, IP, prompts, and unmasked chat UI text.',
  },
  {
    id: 'datadog-rum',
    name: 'Datadog RUM / Logs',
    category: 'observability',
    domains: ['datadoghq.com', 'browser-intake-datadoghq.com', 'datadoghq.eu'],
    pathPatterns: [/\/api\/v2\/rum/i, /\/api\/v2\/logs/i],
    sdkPackages: ['@datadog/browser-rum', '@datadog/browser-logs'],
    sdkGlobals: ['DD_RUM', 'DD_LOGS'],
    encodedQueryKeys: [],
    riskSummary: 'Datadog RUM tracks view.url, user actions, and session replay inputs if privacy defaults are lowered.',
  },
  {
    id: 'logrocket',
    name: 'LogRocket Session Replay',
    category: 'replay',
    domains: ['logrocket.com', 'lr-ingest.io', 'lr-in.com', 'r.lr-in.com'],
    pathPatterns: [/\/i$/i, /\/v1\/ingest/i],
    sdkPackages: ['logrocket'],
    sdkGlobals: ['LogRocket'],
    encodedQueryKeys: [],
    riskSummary: 'DOM & network replay SDKs record chat transcripts and inputs without dom sanitization.',
  },
  {
    id: 'fullstory',
    name: 'FullStory Session Replay',
    category: 'replay',
    domains: ['fullstory.com', 'rs.fullstory.com', 'edge.fullstory.com'],
    pathPatterns: [/\/rec\/bundle/i, /\/rec\/page/i],
    sdkPackages: ['@fullstory/browser'],
    sdkGlobals: ['FS', 'FullStory'],
    encodedQueryKeys: [],
    riskSummary: 'FullStory captures text nodes and form state unless fs-exclude / fs-mask rules are configured.',
  },
  {
    id: 'clarity',
    name: 'Microsoft Clarity',
    category: 'replay',
    domains: ['clarity.ms', 'www.clarity.ms'],
    pathPatterns: [/\/collect$/i, /\/tag\//i],
    sdkPackages: ['@microsoft/clarity'],
    sdkGlobals: ['clarity'],
    encodedQueryKeys: [],
    riskSummary: 'Clarity session replay records DOM mutations unless clarity-mask attributes cover sensitive UI.',
  },
  {
    id: 'hotjar',
    name: 'Hotjar Replay & Heatmaps',
    category: 'replay',
    domains: ['hotjar.com', 'static.hotjar.com', 'in.hotjar.com'],
    pathPatterns: [/\/api\/v2\/client\/sites/i],
    sdkPackages: ['@hotjar/browser'],
    sdkGlobals: ['hj'],
    encodedQueryKeys: [],
    riskSummary: 'Captures DOM interactions and text unless data-hj-suppress is applied.',
  },
  {
    id: 'fingerprintjs',
    name: 'FingerprintJS / Fingerprint Pro',
    category: 'fingerprint',
    domains: ['fpjs.io', 'fingerprintjs.com', 'api.fpjs.io', 'fpcdn.io'],
    pathPatterns: [/\/v3\/[A-Za-z0-9]+/i],
    sdkPackages: ['@fingerprintjs/fingerprintjs', '@fingerprintjs/fingerprintjs-pro'],
    sdkGlobals: ['FingerprintJS'],
    encodedQueryKeys: [],
    riskSummary: 'Collects high-entropy hardware, canvas, WebGL, and audio fingerprints for cross-session tracking.',
  },
  {
    id: 'intercom',
    name: 'Intercom Messenger & Analytics',
    category: 'analytics',
    domains: ['intercom.io', 'intercomcdn.com', 'api-iam.intercom.io', 'nexus-websocket-a.intercom.io'],
    pathPatterns: [/\/messenger\/web\/ping/i, /\/messenger\/web\/metrics/i],
    sdkPackages: ['@intercom/messenger-js-sdk'],
    sdkGlobals: ['Intercom'],
    encodedQueryKeys: [],
    riskSummary: 'User updates often push email, location, and current page titles to external chat infrastructure.',
  },
  {
    id: 'meta-ads',
    name: 'Meta / TikTok Ad Pixels',
    category: 'ads',
    domains: ['connect.facebook.net', 'facebook.com', 'analytics.tiktok.com', 'ads-twitter.com'],
    pathPatterns: [/\/tr\/?$/i, /\/fbevents\.js/i, /\/i18n\/pixel/i],
    sdkPackages: ['react-facebook-pixel'],
    sdkGlobals: ['fbq', 'ttq'],
    encodedQueryKeys: ['dl', 'rl'],
    riskSummary: 'Ad pixels capture full URLs, referrers, and event params alongside user cookies.',
  },
  {
    id: 'llm-observability',
    name: 'LLM Observability / Feedback Sinks (MLflow / Langfuse)',
    category: 'observability',
    domains: ['cloud.langfuse.com', 'api.smith.langchain.com', 'api.braintrust.dev'],
    pathPatterns: [/\/api\/public\/ingestion/i, /\/api\/2\.0\/mlflow\/runs\/log-feedback/i, /\/runs\/log-metric/i],
    sdkPackages: ['langfuse', 'langsmith', 'mlflow'],
    sdkGlobals: ['mlflow', 'langfuse'],
    encodedQueryKeys: [],
    riskSummary: 'Agent observability SDKs must be gated during preview/dry-run/test modes and scrubbed for PII.',
  },
];

export const CLOAK_SUBDOMAIN_PREFIXES = [
  's-cdn',
  'sift',
  'beacon',
  'telemetry',
  'metrics',
  'ingest',
  'analytics',
  'track',
  'tracker',
  'collector',
  'fp',
  'fpjs',
  'px',
  'pixel',
  'rum',
  'replay',
  'events',
];

export const SENSITIVE_KEY_PATTERNS: Array<{
  regex: RegExp;
  kind: SensitiveKind;
  label: string;
  severity: Severity;
  reason: string;
}> = [
  {
    regex: /^(?:chat[_-]?title|conversation[_-]?title|thread[_-]?title|session[_-]?title|doc(?:ument)?[_-]?title|page[_-]?title|dt|title)$/i,
    kind: 'chat-context',
    label: 'chat/page title',
    severity: 'critical',
    reason: 'Private conversation or page title can disclose user queries, health topics, or proprietary document names.',
  },
  {
    regex: /^(?:prompt|system[_-]?prompt|user[_-]?prompt|user[_-]?message|assistant[_-]?reply|completion|query|search[_-]?query|chat[_-]?body|messages?)$/i,
    kind: 'chat-context',
    label: 'prompt/message text',
    severity: 'critical',
    reason: 'Raw AI prompt, search query, or conversation content must never be emitted to telemetry or fraud beacons.',
  },
  {
    regex: /^(?:ip|ip[_-]?address|client[_-]?ip|remote[_-]?ip|x[-_]?forwarded[-_]?for|x[-_]?real[-_]?ip|cf[-_]?connecting[-_]?ip|cf[-_]?ipcountry|true[-_]?client[-_]?ip|geo|geolocation|latitude|longitude|lat|lng|lon|coords|location|city|postal[_-]?code|zip[_-]?code|region|country[_-]?code)$/i,
    kind: 'location-geo',
    label: 'IP/location metadata',
    severity: 'critical',
    reason: 'IP address or geolocation field exposes user physical location to third-party trackers.',
  },
  {
    regex: /^(?:email|e[-_]?mail|user[_-]?email|phone|phone[_-]?number|mobile|ssn|tax[_-]?id|full[_-]?name|address|street[_-]?address|dob|birth[_-]?date)$/i,
    kind: 'pii-identity',
    label: 'PII identity field',
    severity: 'high',
    reason: 'Direct personal identifier transmitted in telemetry payload.',
  },
  {
    regex: /^(?:cookie|authorization|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|session[_-]?id|jwt|api[_-]?key|secret|password|passwd)$/i,
    kind: 'auth-secret',
    label: 'auth credential/cookie',
    severity: 'critical',
    reason: 'Authentication token, cookie, or secret transmitted to telemetry/tracking sink.',
  },
  {
    regex: /^(?:referer|referrer|dl|dr|url|current[_-]?url|\$current_url|page[_-]?url|href|origin[_-]?url)$/i,
    kind: 'url-referer',
    label: 'raw URL/referrer',
    severity: 'high',
    reason: 'Unscrubbed URL or referrer often embeds query tokens, conversation IDs, or embedded titles.',
  },
];

export const SENSITIVE_VALUE_PATTERNS: Array<{
  regex: RegExp;
  kind: SensitiveKind;
  label: string;
  severity: Severity;
  reason: string;
}> = [
  {
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/,
    kind: 'pii-identity',
    label: 'email address value',
    severity: 'high',
    reason: 'Literal email address detected inside outbound telemetry payload.',
  },
  {
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
    kind: 'auth-secret',
    label: 'JWT token value',
    severity: 'critical',
    reason: 'JWT bearer credential detected in outbound telemetry payload.',
  },
  {
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/,
    kind: 'location-geo',
    label: 'IPv4 address value',
    severity: 'critical',
    reason: 'Raw IPv4 client address detected in outbound telemetry payload.',
  },
  {
    regex: /(?:^|[?&#])(title|chatTitle|conversationTitle|prompt|q|query|token|email|code|session)=([^&#]+)/i,
    kind: 'url-referer',
    label: 'sensitive query parameter in URL',
    severity: 'critical',
    reason: 'Sensitive query parameter (title/prompt/token/email) embedded in transmitted URL or referrer.',
  },
  {
    regex: /(?:chat|conversation|thread)\/[A-Za-z0-9_-]{6,}.*(?:title|symptom|medical|diagnosis|medication|salary|confidential|private)/i,
    kind: 'chat-context',
    label: 'sensitive chat/title context in URL',
    severity: 'critical',
    reason: 'Private conversation path or sensitive topic text detected inside telemetry payload.',
  },
];

export function matchVendorByHost(host: string): VendorSignature | undefined {
  const cleanHost = host.toLowerCase().replace(/:\d+$/, '').trim();
  if (!cleanHost) return undefined;
  for (const vendor of VENDOR_SIGNATURES) {
    for (const domain of vendor.domains) {
      const d = domain.toLowerCase();
      if (cleanHost === d || cleanHost.endsWith(`.${d}`)) {
        return vendor;
      }
    }
  }
  return undefined;
}

export function matchVendorByPath(urlOrPath: string): VendorSignature | undefined {
  for (const vendor of VENDOR_SIGNATURES) {
    if (vendor.pathPatterns.some((rx) => rx.test(urlOrPath))) {
      return vendor;
    }
  }
  return undefined;
}

export function isLikelyCloakSubdomain(host: string): boolean {
  const cleanHost = host.toLowerCase().replace(/:\d+$/, '').trim();
  const firstLabel = cleanHost.split('.')[0] || '';
  return CLOAK_SUBDOMAIN_PREFIXES.some(
    (prefix) => firstLabel === prefix || firstLabel.startsWith(`${prefix}-`) || firstLabel.endsWith(`-${prefix}`)
  );
}

export function classifyKeyAndValue(
  key: string,
  value: string,
  extraContextSensitiveTitle?: boolean
): SensitiveMatch | undefined {
  const leafKey = key.split(/[.?#]/).pop()?.replace(/\[\d+\]$/, '') || key;

  for (const rule of SENSITIVE_KEY_PATTERNS) {
    if (rule.regex.test(leafKey)) {
      if (rule.kind === 'url-referer') {
        // Only escalate raw URL/referer if it actually has query/hash parameters or unmasked resource IDs
        const hasSensitiveUrlParts =
          /[?#]/.test(value) ||
          /\/(?:chat|conversation|thread|messages?|users?|account|billing)\/(?!:[A-Za-z_]|\[|\{)[A-Za-z0-9_-]{2,}/i.test(
            value
          ) ||
          extraContextSensitiveTitle === true;
        if (!hasSensitiveUrlParts) {
          continue;
        }
      }
      return {
        kind: rule.kind,
        label: rule.label,
        severity: rule.severity,
        reason: rule.reason,
        snippet: truncateSnippet(`${key}=${value}`),
      };
    }
  }

  for (const valRule of SENSITIVE_VALUE_PATTERNS) {
    if (valRule.regex.test(value)) {
      return {
        kind: valRule.kind,
        label: valRule.label,
        severity: valRule.severity,
        reason: valRule.reason,
        snippet: truncateSnippet(`${key}=${value}`),
      };
    }
  }

  return undefined;
}

export function truncateSnippet(text: string, maxLen = 110): string {
  const collapsed = text.replace(/\s+/g, ' ').trim();
  if (collapsed.length <= maxLen) return collapsed;
  return `${collapsed.slice(0, maxLen - 3)}...`;
}
