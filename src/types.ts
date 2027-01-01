export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type OutputFormat = 'text' | 'json' | 'sarif' | 'html';

export type RuleCategory = 'cloak' | 'sink' | 'replay' | 'fingerprint' | 'har';

export type SensitiveKind =
  | 'chat-context'
  | 'location-geo'
  | 'pii-identity'
  | 'auth-secret'
  | 'url-referer'
  | 'fingerprint';

export interface RuleMetadata {
  id: string;
  title: string;
  category: RuleCategory;
  defaultSeverity: Severity;
  summary: string;
  recommendation: string;
}

export interface Finding {
  ruleId: string;
  category: RuleCategory;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  message: string;
  evidence: string;
  remediation: string;
  vendor?: string;
  leakedFields?: string[];
  fingerprint: string;
}

export interface AuditCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface AuditScope {
  filesScanned: number;
  codeFiles: number;
  configFiles: number;
  htmlFiles: number;
  traceFiles: number;
  vendorsDetected: string[];
  cloakTargetsDetected: string[];
}

export interface AuditSummary {
  passed: boolean;
  failOn: Severity | 'none';
  minScore: number;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  counts: AuditCounts;
  durationMs: number;
}

export interface AuditReport {
  tool: 'beacongate';
  version: string;
  rootDir: string;
  generatedAt: string;
  scope: AuditScope;
  summary: AuditSummary;
  findings: Finding[];
}

export interface VendorSignature {
  id: string;
  name: string;
  category: 'fraud' | 'analytics' | 'replay' | 'ads' | 'fingerprint' | 'observability';
  domains: string[];
  pathPatterns: RegExp[];
  sdkPackages: string[];
  sdkGlobals: string[];
  encodedQueryKeys: string[];
  riskSummary: string;
}

export interface SensitiveMatch {
  kind: SensitiveKind;
  label: string;
  severity: Severity;
  reason: string;
  snippet: string;
}

export interface DecodedField {
  location: 'query' | 'body' | 'header' | 'cookie';
  path: string;
  rawValue: string;
  decodedValue: string;
  encodingLayers: string[];
  sensitiveMatch?: SensitiveMatch;
}

export interface HarTraceEntry {
  index: number;
  method: string;
  url: string;
  host: string;
  path: string;
  cnameTarget?: string;
  matchedVendor?: string;
  isFirstPartyCloakedHost: boolean;
  decodedFields: DecodedField[];
  findingsCount: number;
}

export interface HarTraceSummary {
  traceFile: string;
  format: 'har' | 'ndjson';
  totalEntries: number;
  beaconEntries: number;
  cloakedHosts: string[];
  vendorsDetected: string[];
  entries: HarTraceEntry[];
  findings: Finding[];
  summary: AuditSummary;
}

export interface BaselineDiffResult {
  passed: boolean;
  baselinePath: string;
  newFindings: Finding[];
  resolvedCount: number;
  unchangedCount: number;
  currentReport: AuditReport;
}

export interface FixArtifacts {
  sanitizerTs: string;
  nginxConf: string;
  nextConfigSnippet: string;
  cspPolicy: string;
  privacyManifestJson: string;
}

export interface ProbePayloadCase {
  name: string;
  kind: 'raw-unprotected' | 'sanitized-guarded';
  statusCode: number;
  receivedHostHeader: string;
  receivedHeaders: Record<string, string>;
  receivedBody: Record<string, unknown>;
  leakedFields: string[];
  passed: boolean;
}

export interface ProbeReport {
  tool: 'beacongate';
  version: string;
  sinkUrl: string;
  passed: boolean;
  durationMs: number;
  cases: ProbePayloadCase[];
}

export interface AuditOptions {
  failOn?: Severity | 'none';
  minScore?: number;
  ignore?: string[];
  includeTests?: boolean;
  dnsMap?: Record<string, string>;
  firstPartyDomains?: string[];
}
