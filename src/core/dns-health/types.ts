/**
 * [DESS] dns-health/types.ts — Phase 6K.3/6K.4 sustained host DNS resolver
 * health, including Phase 6K.4 semantic answer-variability evidence.
 *
 * Read-only diagnostic contracts. Nothing in this subsystem writes SQLite,
 * synchronizes sources, creates assessments or campaigns, sends SMTP, starts
 * the HTTP server, or changes host/network configuration.
 */

import type { MxRecord } from 'node:dns';

import type { DnsInspectionResult, DnsInspectionStatus } from '../engine/dns-intel';

/** Implementation identity persisted only in diagnostic output. */
export const DNS_HEALTH_IMPLEMENTATION_VERSION = 'dess-dns-health/2';

/** Fixed public control names required by the Phase 6K.3 directive. */
export const DNS_HEALTH_CONTROL_NAMES = ['example.com', 'iana.org', 'google.com'] as const;
export type DnsHealthControl = (typeof DNS_HEALTH_CONTROL_NAMES)[number];

/** Every record type tested through OS and direct-upstream paths. */
export const DNS_HEALTH_RECORD_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'DMARC'] as const;
export type DnsHealthRecordType = (typeof DNS_HEALTH_RECORD_TYPES)[number];

/** DnsIntel exposes A/MX/TXT/DMARC but deliberately has no AAAA query. */
export const DNS_INTEL_RECORD_TYPES = ['A', 'MX', 'TXT', 'DMARC'] as const;
export type DnsIntelRecordType = (typeof DNS_INTEL_RECORD_TYPES)[number];

export const DNS_HEALTH_DEFAULT_ROUNDS = 10;
export const DNS_HEALTH_MIN_ROUNDS = 1;
export const DNS_HEALTH_MAX_ROUNDS = 20;
export const DNS_HEALTH_QUERY_TIMEOUT_MS = 2_000;
export const DNS_HEALTH_OVERALL_DEADLINE_MS = 300_000;
export const DNS_HEALTH_CONCURRENCY = 3;
/** Existing DnsIntel deadline; never raised to make a health run pass. */
export const DNS_INTEL_BUDGET_MS = 800;

/** Outcome of one diagnostic query. */
export type DnsHealthOutcome =
  | 'ok'
  | 'nodata'
  | 'nxdomain'
  | 'servfail'
  | 'refused'
  | 'timeout'
  | 'cancelled'
  | 'resolver_error';

export type DnsHealthFailureOutcome = Exclude<DnsHealthOutcome, 'ok' | 'nodata' | 'nxdomain'>;
export type DnsHealthPathKind = 'os' | 'upstream' | 'dnsintel';
export type DnsHealthMetricsKind = DnsHealthPathKind | 'overall';
export type DnsHealthResolverRole =
  | 'os'
  | 'primary'
  | 'secondary'
  | 'additional'
  | 'dnsintel'
  | 'overall';
export type DnsHealthObservation = 'first' | 'repeated';

/* ------------------------------------------------------------------ */
/* Host discovery                                                      */
/* ------------------------------------------------------------------ */

export interface ResolvConfInfo {
  readonly path: string;
  readonly available: boolean;
  readonly nameservers: readonly string[];
  readonly invalidNameservers: readonly string[];
  readonly options: readonly string[];
  readonly search: readonly string[];
  /** True when resolv.conf points at a systemd-resolved stub address. */
  readonly stubActive: boolean;
  readonly readError: string | null;
}

export interface ResolvectlLink {
  readonly index: number;
  readonly interfaceName: string;
  readonly currentScopes: readonly string[];
  readonly currentDnsServer: string | null;
  readonly dnsServers: readonly string[];
  readonly dnsDomains: readonly string[];
  /** Heuristic: interface name or connection type looks VPN-associated. */
  readonly vpnAssociated: boolean;
}

export interface ResolvectlInfo {
  readonly available: boolean;
  readonly globalMode: string | null;
  readonly links: readonly ResolvectlLink[];
  readonly errorCode: string | null;
}

export interface NetworkManagerConnection {
  readonly name: string;
  readonly type: string;
  readonly device: string;
  readonly ipv4Dns: readonly string[];
  readonly ipv6Dns: readonly string[];
  readonly ipv4IgnoreAutoDns: boolean | null;
  readonly ipv6IgnoreAutoDns: boolean | null;
  readonly vpnAssociated: boolean;
  readonly dnsReadError: string | null;
}

export interface NetworkManagerInfo {
  readonly available: boolean;
  readonly activeConnections: readonly NetworkManagerConnection[];
  readonly errorCode: string | null;
}

export interface VpnResolverInfo {
  readonly observed: boolean;
  readonly interfaceNames: readonly string[];
  readonly note: string;
}

export type DnsHealthUpstreamSource = 'resolvectl' | 'resolv.conf' | 'networkmanager';

export interface DiscoveredUpstream {
  readonly address: string;
  readonly role: 'primary' | 'secondary' | 'additional';
  readonly interfaceName: string | null;
  readonly source: DnsHealthUpstreamSource;
  readonly vpnAssociated: boolean;
}

export interface HostDnsDiscovery {
  readonly resolvConf: ResolvConfInfo;
  readonly systemdResolved: ResolvectlInfo;
  readonly networkManager: NetworkManagerInfo;
  readonly vpn: VpnResolverInfo;
  readonly upstreams: readonly DiscoveredUpstream[];
  readonly stubActive: boolean;
  readonly limitations: readonly string[];
  readonly readOnly: true;
}

export interface DnsHealthCommandResult {
  readonly ok: boolean;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode: string | null;
}

export type DnsHealthCommandRunner = (
  command: string,
  args: readonly string[],
) => Promise<DnsHealthCommandResult>;

export interface HostDnsDiscoveryOptions {
  readonly resolvConfPath?: string;
  readonly readFile?: (path: string) => string;
  readonly runCommand?: DnsHealthCommandRunner;
}

/* ------------------------------------------------------------------ */
/* Query execution                                                     */
/* ------------------------------------------------------------------ */

/** One A/AAAA record with the TTL reported by the resolver, when available. */
export interface DnsHealthAddressRecord {
  readonly address: string;
  readonly ttl: number;
}

/**
 * Narrow promise-based resolver contract used by the diagnostic. The TTL and
 * CNAME methods are optional so a minimal resolver double can still exercise
 * the original matrix; the production resolver implements all of them.
 */
export interface DnsHealthResolver {
  resolve4(name: string): Promise<string[]>;
  resolve6(name: string): Promise<string[]>;
  resolveMx(name: string): Promise<MxRecord[]>;
  resolveTxt(name: string): Promise<string[][]>;
  cancel(): void;
  resolve4WithTtl?(name: string): Promise<readonly DnsHealthAddressRecord[]>;
  resolve6WithTtl?(name: string): Promise<readonly DnsHealthAddressRecord[]>;
  resolveCname?(name: string): Promise<readonly string[]>;
}

export type DnsHealthResolverFactory = (servers: readonly string[]) => DnsHealthResolver;

/** Narrow DnsIntel view; the real engine satisfies it. */
export interface DnsIntelLike {
  inspectDomain(domain: string): Promise<DnsInspectionResult>;
  close?(): void;
}

/** Single shared clock abstraction for deterministic unit tests. */
export interface DnsHealthClock {
  now(): number;
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

export type DnsHealthCnameStatus = 'present' | 'absent' | 'error' | 'unavailable';

/**
 * Evidence needed to distinguish semantic DNS changes from non-semantic ones.
 * `rawAnswers` preserves response order; `ttlSeconds` is aligned to it. CNAME
 * capture is best-effort and never replaces the primary A/AAAA outcome.
 */
export interface DnsHealthAnswerMetadata {
  readonly rawAnswers: readonly string[];
  readonly ttlSeconds: readonly (number | null)[];
  readonly cnameChain: readonly string[] | null;
  readonly cnameStatus: DnsHealthCnameStatus;
  readonly cnameErrorCode: string | null;
  readonly cnameDurationMs: number;
  readonly malformedAnswers: readonly string[];
}

export interface DnsHealthQueryRecord {
  readonly resolverId: string;
  readonly resolverKind: DnsHealthPathKind;
  readonly resolverRole: DnsHealthResolverRole;
  readonly upstreamAddress: string | null;
  readonly interfaceName: string | null;
  readonly control: string;
  readonly queryName: string;
  readonly recordType: DnsHealthRecordType;
  readonly round: number;
  readonly observation: DnsHealthObservation;
  readonly durationMs: number;
  readonly outcome: DnsHealthOutcome;
  readonly errorCode: string | null;
  readonly diagnostic: string | null;
  readonly answers: readonly string[];
  /** Present for A/AAAA observations; absent for other record types. */
  readonly answerMetadata?: DnsHealthAnswerMetadata | null;
}

export interface DnsIntelInspection {
  readonly control: string;
  readonly round: number;
  readonly durationMs: number;
  readonly latencyMs: number;
  readonly dnsStatus: DnsInspectionStatus;
  readonly withinBudget: boolean;
  readonly errorCode: string | null;
  readonly errors: readonly string[];
}

/* ------------------------------------------------------------------ */
/* Metrics, consistency and qualification                              */
/* ------------------------------------------------------------------ */

export interface DnsHealthLatencyStats {
  /** Number of definitive responses used for latency statistics. */
  readonly samples: number;
  readonly medianMs: number | null;
  readonly p95Ms: number | null;
  readonly maxMs: number | null;
}

export interface DnsHealthMetrics {
  readonly resolverId: string;
  readonly resolverKind: DnsHealthMetricsKind;
  readonly resolverRole: DnsHealthResolverRole;
  readonly upstreamAddress: string | null;
  readonly interfaceName: string | null;
  readonly total: number;
  readonly ok: number;
  readonly nodata: number;
  readonly nxdomain: number;
  readonly definitive: number;
  readonly servfail: number;
  readonly refused: number;
  readonly timeout: number;
  readonly cancelled: number;
  readonly resolverError: number;
  readonly failures: number;
  readonly answeredPercent: number;
  readonly definitiveAbsencePercent: number;
  readonly definitivePercent: number;
  readonly failurePercent: number;
  readonly latency: DnsHealthLatencyStats;
}

export type DnsHealthAnswerVariation =
  | 'stable'
  | 'valid_address_variation'
  | 'order_only'
  | 'ttl_only'
  | 'order_and_ttl_only'
  | 'cname_chain_change'
  | 'response_code_change'
  | 'content_change'
  | 'malformed_answer'
  | 'operational_failure'
  | 'mixed_outcome'
  | 'insufficient_data';

export interface DnsHealthAnswerFingerprint {
  readonly signature: string;
  readonly observations: number;
  readonly rounds: readonly number[];
}

export interface DnsHealthConsistencyCell {
  readonly resolverId: string;
  readonly control: string;
  readonly recordType: DnsHealthRecordType;
  readonly roundsWithDefinitive: number;
  readonly roundsWithFailure: number;
  readonly signatures: readonly string[];
  /** Exact canonical answer/status agreement, not the qualification signal. */
  readonly consistent: boolean | null;
  readonly classification: DnsHealthAnswerVariation;
  /** true = acceptable variation, false = blocks qualification, null = inconclusive. */
  readonly acceptable: boolean | null;
  readonly observedFingerprints: readonly DnsHealthAnswerFingerprint[];
  readonly ttlSeconds: readonly number[];
  readonly cnameChains: readonly string[];
  readonly cnameStatus: 'stable' | 'changed' | 'unavailable' | 'not_applicable';
  readonly detail: string;
}

export interface DnsHealthVariationSummary {
  readonly totalCells: number;
  readonly stable: number;
  readonly validAddressVariation: number;
  readonly orderOnly: number;
  readonly ttlOnly: number;
  readonly orderAndTtlOnly: number;
  readonly cnameChainChange: number;
  readonly responseCodeChange: number;
  readonly contentChange: number;
  readonly malformedAnswer: number;
  readonly operationalFailure: number;
  readonly mixedOutcome: number;
  readonly insufficientData: number;
  readonly acceptedVariableCells: number;
  readonly blockingCells: number;
  readonly inconclusiveCells: number;
}

export interface DnsHealthPathComparison {
  readonly control: string;
  readonly recordType: DnsHealthRecordType;
  readonly round: number;
  readonly observations: readonly {
    readonly resolverId: string;
    readonly outcome: DnsHealthOutcome;
    readonly comparisonSignature: string;
  }[];
  /** null when fewer than two paths produced a definitive answer. */
  readonly consistent: boolean | null;
  readonly detail: string;
}

export type DnsHealthQualificationResult = 'QUALIFIED' | 'NOT_QUALIFIED' | 'INCONCLUSIVE';

export interface DnsHealthCondition {
  readonly id: string;
  readonly description: string;
  /** null means the condition could not be evaluated. */
  readonly met: boolean | null;
  readonly detail: string;
}

export interface DnsHealthQualification {
  readonly result: DnsHealthQualificationResult;
  readonly conditions: readonly DnsHealthCondition[];
  readonly unmetReasons: readonly string[];
  readonly explanation: string;
}

export type DnsHealthRecommendationSeverity = 'critical' | 'high' | 'medium' | 'info';

export interface DnsHealthRecommendation {
  readonly code: string;
  readonly severity: DnsHealthRecommendationSeverity;
  readonly title: string;
  readonly message: string;
  readonly steps: readonly string[];
  readonly manualApprovalRequired: boolean;
}

export interface DnsHealthReadiness {
  readonly ready: boolean;
  readonly nextStep: string;
  readonly blocker: string | null;
}

export interface DnsHealthReport {
  readonly implementationVersion: typeof DNS_HEALTH_IMPLEMENTATION_VERSION;
  readonly generatedAt: number;
  readonly startedAt: number;
  readonly completedAt: number;
  readonly controls: readonly string[];
  readonly rounds: number;
  readonly queryTimeoutMs: number;
  readonly overallDeadlineMs: number;
  readonly concurrency: number;
  readonly discovery: HostDnsDiscovery;
  readonly queries: readonly DnsHealthQueryRecord[];
  readonly dnsIntelInspections: readonly DnsIntelInspection[];
  readonly metrics: {
    readonly byResolver: readonly DnsHealthMetrics[];
    readonly byPath: readonly DnsHealthMetrics[];
    readonly overall: DnsHealthMetrics;
  };
  readonly consistency: readonly DnsHealthConsistencyCell[];
  readonly variationSummary: DnsHealthVariationSummary;
  readonly pathComparisons: readonly DnsHealthPathComparison[];
  readonly qualification: DnsHealthQualification;
  readonly recommendations: readonly DnsHealthRecommendation[];
  readonly readiness: DnsHealthReadiness;
  readonly limitations: readonly string[];
  readonly overallDeadlineExceeded: boolean;
  readonly readOnly: true;
}

export interface DnsHealthRunOptions {
  readonly rounds?: number;
  readonly controls?: readonly string[];
  readonly discovery?: HostDnsDiscovery;
  readonly clock?: DnsHealthClock;
  readonly resolverFactory?: DnsHealthResolverFactory;
  readonly dnsIntelFactory?: () => DnsIntelLike;
  readonly queryTimeoutMs?: number;
  readonly overallDeadlineMs?: number;
}

export class DnsHealthUsageError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(`[DESS] ${message}`);
    this.name = 'DnsHealthUsageError';
    this.code = code;
  }
}
