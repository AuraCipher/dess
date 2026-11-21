/**
 * [DESS] reconcile/types.ts — typed contracts for the Phase 6D read-only
 * intelligence evidence reconciliation and classification-readiness report
 * (DESS_DECISIONS.md §8.19 and DESS_INTELLIGENCE_SOURCES.md §11).
 *
 * ARCHITECTURE BOUNDARY: this subsystem is a PURE READER. It consumes only
 * persisted source snapshots/evidence, registry lineage and DESS-owned
 * assessment history. It performs no network/DNS/SMTP work, no feed
 * synchronization, no evidence writes and no classification. It is never
 * invoked automatically (no scheduler, timer, startup hook, public API or
 * verification-path integration).
 *
 * Four dimensions stay explicitly separate in every result:
 *   1. source claims (what a publisher listed, with exact provenance);
 *   2. source freshness/reliability (whether that claim can be treated as
 *      current);
 *   3. DESS technical observations (what DESS's own components observed);
 *   4. evidence gaps and interpretation (what remains unknown, and why that
 *      is never suspicion).
 *
 * There is no `isDisposable`/`confirmedDisposable`/`permanentlyBlock` field,
 * no numeric confidence and no classification decision. Permanent
 * classification remains DISABLED; every readiness result says so.
 */

import type {
  DomainAssessmentDnsStatus,
  DomainAssessmentFreshness,
  DomainAssessmentOutcome,
  DomainAssessmentRecord,
  DomainAssessmentStatusSummary,
  DomainAssessmentQueryOptions,
  EvidenceLineageState,
  SourceEntryKind,
  SourceFreshnessQueryOptions,
  SourceFreshnessSnapshot,
  SourceSnapshotRecord,
  SourceSnapshotValidationState,
} from '../db/local-store';
import type {
  ClassificationSupport,
  EnforcementEligibility,
  IndependenceAssessment,
  IntelSourceId,
  QualificationStatus,
  SourceRole,
} from '../sync/types';

/** Documented reconciliation policy (semantics/version). */
export const RECONCILIATION_REPORT_VERSION = 'dess-intel-reconcile-report/1';
export const RECONCILIATION_POLICY_VERSION = 'dess-intel-reconcile-policy/1';
/** Implementation version recorded on every generated report. */
export const RECONCILIATION_IMPLEMENTATION_VERSION = 'dess-intel-reconcile/1';

/** Safe operator defaults: bounded, deterministic batches. */
export const DEFAULT_RECONCILE_LIMIT = 25;
export const MAX_RECONCILE_LIMIT = 500;
/** Bounded assessment history per hostname (truncation is reported). */
export const DEFAULT_ASSESSMENT_HISTORY_LIMIT = 20;
export const MAX_ASSESSMENT_HISTORY_LIMIT = 100;

/**
 * Per-source claim state for one exact hostname.
 *
 * Precedence is deliberately conservative: source availability (NEVER_SYNCED,
 * DEGRADED, STALE) is reported BEFORE a claim may be called current, so an old
 * or failed-feed observation is never treated as a current claim. A failed
 * sync is never a withdrawal, and an empty history means "never listed" only
 * while the source itself is fresh.
 */
export type SourceClaimState =
  | 'CURRENT_CLAIM'
  | 'WITHDRAWN_CLAIM'
  | 'NEVER_LISTED'
  | 'SOURCE_STALE'
  | 'SOURCE_DEGRADED'
  | 'SOURCE_NEVER_SYNCED';

/** Allowed per-source claim states, in stable reporting order. */
export const SOURCE_CLAIM_STATES: readonly SourceClaimState[] = [
  'CURRENT_CLAIM',
  'WITHDRAWN_CLAIM',
  'NEVER_LISTED',
  'SOURCE_STALE',
  'SOURCE_DEGRADED',
  'SOURCE_NEVER_SYNCED',
];

/** Whether the last-good snapshot lists the exact hostname. */
export type SourceClaimPresence =
  | 'LISTED_IN_LAST_GOOD'
  | 'ABSENT_FROM_LAST_GOOD'
  | 'NO_LAST_GOOD'
  /** A current-view row referenced a snapshot that is not the active one. */
  | 'LISTED_IN_LAST_GOOD_SNAPSHOT_MISMATCH';

/** Coarse evidence-summary category for one exact hostname. */
export type EvidenceSummaryCategory =
  | 'NO_SOURCE_EVIDENCE'
  | 'CURRENT_SOURCE_CANDIDATE'
  | 'HISTORICAL_SOURCE_EVIDENCE_ONLY'
  | 'MIXED_CURRENT_AND_HISTORICAL_EVIDENCE'
  | 'SOURCE_EVIDENCE_UNAVAILABLE';

export const EVIDENCE_SUMMARY_CATEGORIES: readonly EvidenceSummaryCategory[] = [
  'NO_SOURCE_EVIDENCE',
  'CURRENT_SOURCE_CANDIDATE',
  'HISTORICAL_SOURCE_EVIDENCE_ONLY',
  'MIXED_CURRENT_AND_HISTORICAL_EVIDENCE',
  'SOURCE_EVIDENCE_UNAVAILABLE',
];

/** Classification-readiness reasons (multiple may apply; always unavailable). */
export type ClassificationReadinessReason =
  | 'INSUFFICIENT_EVIDENCE'
  | 'STALE_EVIDENCE'
  | 'CONFLICTED_EVIDENCE'
  | 'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED'
  | 'PERMANENT_CLASSIFICATION_DISABLED';

export const CLASSIFICATION_READINESS_REASONS: readonly ClassificationReadinessReason[] = [
  'INSUFFICIENT_EVIDENCE',
  'STALE_EVIDENCE',
  'CONFLICTED_EVIDENCE',
  'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
  'PERMANENT_CLASSIFICATION_DISABLED',
];

/** Evidence-gap dimensions; missing evidence is a limitation, never suspicion. */
export type EvidenceGapDimension =
  | 'SOURCE_CLAIM'
  | 'SOURCE_FRESHNESS'
  | 'DESS_OBSERVATION'
  | 'INTERPRETATION';

/** Deterministic gap reason codes (no free-form hidden state). */
export type EvidenceGapCode =
  | 'SOURCE_NEVER_SYNCED'
  | 'SOURCE_STALE'
  | 'SOURCE_DEGRADED'
  | 'CURRENT_EVIDENCE_SNAPSHOT_MISMATCH'
  | 'SOURCE_WITHDRAWAL_OBSERVED'
  | 'SOURCE_NEVER_LISTED'
  | 'NO_CURRENT_SOURCE_CLAIM'
  | 'NO_SOURCE_EVIDENCE'
  | 'SOURCE_EVIDENCE_UNAVAILABLE'
  | 'SINGLE_SOURCE_EVIDENCE_ONLY'
  | 'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED'
  | 'NO_DESS_ASSESSMENT'
  | 'DESS_ASSESSMENT_STALE'
  | 'DESS_ASSESSMENT_FAILED'
  | 'DESS_DNS_UNAVAILABLE'
  | 'DESS_PARTIAL_OBSERVATION'
  | 'DESS_ASN_DATABASE_UNAVAILABLE'
  | 'SMTP_NOT_PROBED'
  | 'SMTP_UNAVAILABLE'
  | 'WITHDRAWAL_TIME_NOT_PERSISTED'
  | 'INTERMEDIATE_SNAPSHOT_HISTORY_NOT_RETAINED'
  | 'DESS_ASSESSMENT_HISTORY_TRUNCATED';

/** Conservative DESS mail-infrastructure interpretation (never disposability). */
export type DessMailInfrastructureState =
  | 'MX_PRESENT'
  | 'A_RECORD_FALLBACK_ONLY'
  | 'NULL_MX'
  | 'NO_MAIL_INFRASTRUCTURE'
  | 'UNKNOWN';

/** Tri-state catch-all interpretation. */
export type DessCatchAllState = 'CONFIRMED' | 'NOT_CONFIRMED' | 'UNAVAILABLE' | 'NOT_ATTEMPTED';

/** Whether a DESS observation may be treated as current. */
export type DessObservationAvailability = 'NONE' | 'CURRENT' | 'STALE' | 'FAILED';

/** Deterministic temporal change codes between consecutive assessments. */
export type DessObservationChangeCode =
  | 'ASSESSMENT_FAILED'
  | 'ASSESSMENT_RECOVERED'
  | 'MAIL_INFRASTRUCTURE_APPEARED'
  | 'MAIL_INFRASTRUCTURE_DISAPPEARED'
  | 'NULL_MX_APPEARED'
  | 'NULL_MX_CLEARED'
  | 'A_RECORD_FALLBACK_APPEARED'
  | 'A_RECORD_FALLBACK_CLEARED'
  | 'SPF_APPEARED'
  | 'SPF_DISAPPEARED'
  | 'DMARC_APPEARED'
  | 'DMARC_DISAPPEARED'
  | 'CATCH_ALL_CONFIRMED'
  | 'CATCH_ALL_NOT_CONFIRMED'
  | 'DNS_UNAVAILABLE'
  | 'DNS_RECOVERED';

/** The read-only store surface consumed by this subsystem. */
export interface ReconciliationStore {
  getActiveSourceSnapshot(sourceId: string): SourceSnapshotRecord | null;
  /** Phase 6D read-only lookup: one snapshot by ID, including inactive history. */
  getSourceSnapshot(snapshotId: string): SourceSnapshotRecord | null;
  getSourceFreshness(sourceId: string, options?: SourceFreshnessQueryOptions): SourceFreshnessSnapshot;
  getDomainSourceEvidence(hostname: string): readonly {
    id: number;
    canonicalHostname: string;
    registrableDomain: string;
    sourceId: string;
    snapshotId: string;
    sourceFirstSeen: number | null;
    sourceLastSeen: number | null;
    dessFirstObserved: number;
    dessLastObserved: number;
    entryKind: SourceEntryKind;
    lineageState: EvidenceLineageState;
    presentInCurrent: boolean;
    providers: string[] | null;
  }[];
  /**
   * Phase 6D read-only hostname listing. `includeWithdrawn = false` returns the
   * current view; `true` returns every distinct hostname in source history.
   */
  listSourceEvidenceHostnames(sourceId: string, includeWithdrawn?: boolean): string[];
  countCurrentSourceEvidence(sourceId: string): number;
  listDomainAssessmentsForHostname(hostname: string, limit?: number): DomainAssessmentRecord[];
  getDomainAssessment(assessmentId: string): DomainAssessmentRecord | null;
  getLatestDomainAssessment(hostname: string): DomainAssessmentRecord | null;
  getDomainAssessmentFreshness(
    hostname: string,
    options?: DomainAssessmentQueryOptions,
  ): DomainAssessmentFreshness;
  getDomainAssessmentStatusSummary(options?: DomainAssessmentQueryOptions): DomainAssessmentStatusSummary;
}

/** A persisted snapshot reference, preserving DESS retrieval time and hash. */
export interface ReconciledSnapshotReference {
  snapshotId: string;
  retrievedAt: number;
  validationState: SourceSnapshotValidationState;
  artifactSha256: string | null;
  artifactBytes: number | null;
  parsedCount: number;
  acceptedCount: number;
  rejectedCount: number;
  duplicateCount: number;
  /** RAW source units; never converted. */
  sourceGeneratedAt: number | null;
  parserVersion: string | null;
  importerVersion: string | null;
  activated: boolean;
}

/** One persisted source observation version / listing episode. */
export interface ReconciledSourceEvidenceEpisode {
  /** 1-based episode order (history is never rewritten). */
  episodeIndex: number;
  /** The snapshot that produced / last refreshed this episode, or null. */
  snapshot: ReconciledSnapshotReference | null;
  sourceFirstSeen: number | null;
  sourceLastSeen: number | null;
  dessFirstObserved: number;
  dessLastObserved: number;
  entryKind: SourceEntryKind;
  lineageState: EvidenceLineageState;
  presentInCurrent: boolean;
  /** true only when this current row references the source's active snapshot. */
  activeSnapshotMatch: boolean;
  providers: string[] | null;
}

/** One source's reconciled claim for the exact hostname. */
export interface ReconciledSourceClaim {
  sourceId: IntelSourceId;
  sourceName: string;
  role: SourceRole;
  qualification: QualificationStatus;
  classificationSupport: ClassificationSupport;
  enforcementEligibility: EnforcementEligibility;
  claimState: SourceClaimState;
  claimPresence: SourceClaimPresence;
  ledgerConsistent: boolean;
  hasHistoricalClaim: boolean;
  activeSnapshot: ReconciledSnapshotReference | null;
  freshness: SourceFreshnessSnapshot;
  independenceState: EvidenceLineageState;
  independenceAssessments: readonly IndependenceAssessment[];
  lineage: readonly string[];
  evidenceEpisodes: ReconciledSourceEvidenceEpisode[];
  withdrawnEpisodeCount: number;
  reappearanceCount: number;
  firstObservedAt: number | null;
  lastObservedAt: number | null;
  currentEpisodeIndex: number | null;
  temporalNotes: string[];
}

/** One pairwise independence observation (never a confidence score). */
export interface ReconciledIndependencePair {
  sourceIdA: IntelSourceId;
  sourceIdB: IntelSourceId;
  state: EvidenceLineageState;
  basis: string | null;
  countsAsIndependentConfirmation: boolean;
}

export interface ReconciledIndependence {
  selectedSourceIds: IntelSourceId[];
  pairwise: ReconciledIndependencePair[];
  /** Distinct current-claim source identities (snapshots never add to this). */
  currentClaimSourceCount: number;
  /** Distinct source identities with any persisted evidence episode. */
  evidenceSourceCount: number;
  independentCorroborationEstablished: boolean;
  explanation: string;
}

/** One DESS-owned observation summary. */
export interface DessObservationSummary {
  assessmentId: string;
  createdAt: number;
  completedAt: number | null;
  success: boolean;
  dnsStatus: DomainAssessmentDnsStatus;
  outcomes: DomainAssessmentOutcome[];
  mailInfrastructure: DessMailInfrastructureState;
  hasMx: boolean | null;
  nullMx: boolean | null;
  usedARecordFallback: boolean;
  primaryMxHost: string | null;
  primaryMxIp: string | null;
  mxHosts: string[];
  aRecordIps: string[];
  spfPresent: boolean | null;
  dmarcPresent: boolean | null;
  asn: {
    databaseAvailable: boolean;
    number: number | null;
    org: string | null;
    databaseBuildEpoch: number | null;
  };
  catchAll: DessCatchAllState;
  smtpOptIn: boolean;
  smtpAttempted: boolean;
  componentErrors: string[];
  policyVersion: string;
  implementationVersion: string;
  classificationState: 'NOT_CLASSIFIED';
  failureCode: string | null;
  failureMessage: string | null;
  /** Structurally always NONE: observations never infer disposability. */
  disposabilityInference: 'NONE';
  interpretationNotes: string[];
}

export interface DessObservationChange {
  fromAssessmentId: string;
  toAssessmentId: string;
  fromCreatedAt: number;
  toCreatedAt: number;
  codes: DessObservationChangeCode[];
}

export interface DessReconciliation {
  availability: DessObservationAvailability;
  freshness: DomainAssessmentFreshness;
  latestAttempt: DessObservationSummary | null;
  latestSuccessful: DessObservationSummary | null;
  /** true only for a fresh, successful latest observation. */
  currentObservation: boolean;
  observationChanges: DessObservationChange[];
  assessmentHistoryTruncated: boolean;
  interpretationNotes: string[];
}

/** One deterministic evidence gap / limitation. */
export interface EvidenceGap {
  code: EvidenceGapCode;
  dimension: EvidenceGapDimension;
  sourceId: string | null;
  explanation: string;
  affectsClassificationReadiness: boolean;
}

export interface ClassificationReadinessReasonDetail {
  code: ClassificationReadinessReason;
  explanation: string;
}

export interface ClassificationReadiness {
  /** Permanent classification is structurally unavailable in this phase. */
  state: 'UNAVAILABLE';
  classificationState: 'NOT_CLASSIFIED';
  permanentClassificationEnabled: false;
  reasons: ClassificationReadinessReason[];
  reasonDetails: ClassificationReadinessReasonDetail[];
}

export interface DomainTemporalSummary {
  sourceWithdrawalsObserved: number;
  sourceReappearancesObserved: number;
  sourceEvidenceSpan: {
    firstObservedAt: number | null;
    lastObservedAt: number | null;
  };
  assessmentChangesObserved: number;
  currentSourceClaimCount: number;
  historicalSourceClaimCount: number;
}

/** Full reconciliation for one exact hostname. */
export interface DomainReconciliation {
  canonicalHostname: string;
  /** PSL metadata only; never used to widen the exact hostname. */
  registrableDomain: string;
  evidenceSummary: EvidenceSummaryCategory;
  sourceClaims: ReconciledSourceClaim[];
  independence: ReconciledIndependence;
  observations: DessReconciliation;
  evidenceGaps: EvidenceGap[];
  classificationReadiness: ClassificationReadiness;
  temporal: DomainTemporalSummary;
}

/** One selected source's status in the report header. */
export interface ReconciledSourceStatus {
  sourceId: IntelSourceId;
  sourceName: string;
  role: SourceRole;
  qualification: QualificationStatus;
  classificationSupport: ClassificationSupport;
  enforcementEligibility: EnforcementEligibility;
  freshness: SourceFreshnessSnapshot;
  activeSnapshot: ReconciledSnapshotReference | null;
  currentEvidenceCount: number;
  currentHostnameCount: number;
  knownHostnameCount: number;
  withdrawnHostnameCount: number;
  independenceState: EvidenceLineageState;
  independenceAssessments: readonly IndependenceAssessment[];
}

export type ReconcileSelectionMode = 'SINGLE_EXACT_HOSTNAME' | 'BOUNDED_BATCH';

export interface ReconcileSelectionResult {
  mode: ReconcileSelectionMode;
  includeWithdrawn: boolean;
  availableCount: number;
  selectedCount: number;
  /** Explicit truncation count; never a silent skip. */
  truncatedCount: number;
  selectedHostnames: string[];
}

export interface ReconcileTotals {
  domainCount: number;
  evidenceSummaryCounts: Record<EvidenceSummaryCategory, number>;
  currentClaimDomainCount: number;
  historicalEvidenceDomainCount: number;
  noSourceEvidenceDomainCount: number;
  unavailableEvidenceDomainCount: number;
  classificationUnavailableDomainCount: number;
}

export interface ReconciliationReport {
  reportVersion: string;
  policyVersion: string;
  implementationVersion: string;
  generatedAt: number;
  nowMs: number;
  windows: {
    sourceFreshnessMs: number;
    assessmentFreshnessMs: number;
  };
  selection: ReconcileSelectionResult;
  sources: ReconciledSourceStatus[];
  domains: DomainReconciliation[];
  totals: ReconcileTotals;
  limitations: string[];
}

export interface ReconciliationStatusReport {
  reportVersion: string;
  policyVersion: string;
  implementationVersion: string;
  generatedAt: number;
  nowMs: number;
  windows: {
    sourceFreshnessMs: number;
    assessmentFreshnessMs: number;
  };
  sources: ReconciledSourceStatus[];
  assessments: DomainAssessmentStatusSummary;
  classificationReadiness: ClassificationReadiness;
  limitations: string[];
}

export interface ReconcileOptions {
  store: ReconciliationStore;
  /** Sources to reconcile (default: both registered sources). */
  sourceIds?: readonly IntelSourceId[];
  /** Exact hostname filter; normalized with the existing validator, never widened. */
  domain?: string;
  /** Bounded deterministic batch size (default 25; max 500). */
  limit?: number;
  /** Include hostnames that exist only in withdrawn history (batch mode). */
  includeWithdrawn?: boolean;
  /** Injectable clock (Unix ms); default Date.now(). */
  nowMs?: number;
  /** Operational source freshness window override (ms). */
  sourceFreshnessWindowMs?: number;
  /** Operational assessment freshness window override (ms). */
  assessmentFreshnessWindowMs?: number;
  /** Bounded per-hostname assessment history (default 20; max 100). */
  assessmentHistoryLimit?: number;
}

export interface ReconcileStatusOptions {
  store: ReconciliationStore;
  sourceIds?: readonly IntelSourceId[];
  nowMs?: number;
  sourceFreshnessWindowMs?: number;
  assessmentFreshnessWindowMs?: number;
}
