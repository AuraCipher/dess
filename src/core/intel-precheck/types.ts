/**
 * [DESS] intel-precheck/types.ts — typed contracts for the Phase 6G live
 * intelligence precheck (DESS_DECISIONS.md §8.23 and
 * DESS_INTELLIGENCE_SOURCES.md §14).
 *
 * ARCHITECTURE BOUNDARY: this subsystem is a READ-ONLY exact-hostname
 * projection over the already-persisted Phase 6B evidence ledger. It performs
 * no normalization of its own (callers supply the canonical hostname the
 * email normalizer produced), no feed synchronization, no network/DNS/SMTP
 * activity and no scoring. A source listing is a CLAIM, never proof: the
 * precheck may only cause the existing Phase-B investigation to run; it
 * never adds risk points, classifies, blocks, allows or restricts.
 *
 * The typed states preserve the Phase 6D claim/freshness distinctions:
 *   CURRENT_FRESH_CLAIM          — active snapshot, current row, 72 h FRESH;
 *   CURRENT_STALE_CLAIM          — current row, source older than 72 h;
 *   DEGRADED_LAST_GOOD_CLAIM     — last-good row, latest sync failed or the
 *                                  current view is inconsistent;
 *   WITHDRAWN_HISTORICAL_CLAIM   — listed in history, absent from the active
 *                                  snapshot;
 *   NEVER_LISTED                 — every eligible source answered with usable
 *                                  data and none lists the hostname;
 *   SOURCE_DATA_UNAVAILABLE      — no usable source data / query failure
 *                                  (never a legitimacy assertion);
 *   NO_ELIGIBLE_SOURCE_CLAIM     — the registry exposed no live-eligible
 *                                  source, so nothing could be assessed.
 */

import type {
  EvidenceLineageState,
  SourceDomainEvidenceRecord,
  SourceEntryKind,
  SourceFreshnessState,
} from '../db/local-store';
import type {
  ClassificationSupport,
  EnforcementEligibility,
  IntelSourceId,
  QualificationStatus,
  SourceDescriptor,
  SourceRole,
} from '../sync/types';

/** Aggregate live-precheck status for one exact hostname. */
export type IntelPrecheckState =
  | 'CURRENT_FRESH_CLAIM'
  | 'CURRENT_STALE_CLAIM'
  | 'DEGRADED_LAST_GOOD_CLAIM'
  | 'WITHDRAWN_HISTORICAL_CLAIM'
  | 'NEVER_LISTED'
  | 'SOURCE_DATA_UNAVAILABLE'
  | 'NO_ELIGIBLE_SOURCE_CLAIM';

/** Per-source status; identical vocabulary minus the registry-empty state. */
export type IntelPrecheckSourceState = Exclude<IntelPrecheckState, 'NO_ELIGIBLE_SOURCE_CLAIM'>;

/**
 * One source's exact-hostname claim, with provenance preserved verbatim from
 * the registry and the persisted evidence ledger. `state` is always derived
 * from the ACTIVE (validated + activated) snapshot, never from mere history.
 */
export interface IntelPrecheckSourceClaim {
  readonly sourceId: IntelSourceId;
  readonly sourceName: string;
  readonly role: SourceRole;
  readonly qualification: QualificationStatus;
  readonly classificationSupport: ClassificationSupport;
  readonly enforcementEligibility: EnforcementEligibility;
  /** Registry eligibility decision for this live precheck (true when listed). */
  readonly eligibleForLivePrecheck: boolean;
  readonly state: IntelPrecheckSourceState;
  /** The source's active validated/activated snapshot (last-good), or null. */
  readonly activeSnapshotId: string | null;
  readonly activeSnapshotSha256: string | null;
  /** DESS retrieval time (Unix ms) of the active snapshot, or null. */
  readonly activeSnapshotRetrievedAt: number | null;
  /** The evidence episode's own snapshot ID (may be historical). */
  readonly evidenceSnapshotId: string | null;
  /** Artifact hash ONLY when the evidence row references the active snapshot. */
  readonly artifactSha256: string | null;
  /** Retrieval time ONLY when the evidence row references the active snapshot. */
  readonly retrievedAt: number | null;
  readonly freshness: SourceFreshnessState | 'UNAVAILABLE';
  readonly lastGoodAgeMs: number | null;
  /** Typed independence of this evidence observation (null when never listed). */
  readonly lineageState: EvidenceLineageState | null;
  /** Registry-derived source pair state (FakeFilter ↔ Source C = POTENTIAL_CORRELATION). */
  readonly independenceState: EvidenceLineageState;
  readonly entryKind: SourceEntryKind | null;
  /** RAW source units; null when the source provides none (never converted). */
  readonly sourceFirstSeen: number | null;
  readonly sourceLastSeen: number | null;
  /** DESS observation times (Unix ms), distinct from source timestamps. */
  readonly dessFirstObserved: number | null;
  readonly dessLastObserved: number | null;
  readonly providers: readonly string[] | null;
}

/** Typed precheck result. Internal only — never returned by the public API. */
export interface IntelPrecheckResult {
  /** Canonical hostname that was looked up (null only for invalid input). */
  readonly hostname: string | null;
  readonly state: IntelPrecheckState;
  /**
   * true only when every eligible source had usable last-good data. A false
   * value means at least one source could not be assessed; absence of a claim
   * is then never treated as proof of legitimacy.
   */
  readonly allSourcesAvailable: boolean;
  /** Sources with a CURRENT_FRESH_CLAIM (at most one entry per source). */
  readonly matchedSourceIds: readonly IntelSourceId[];
  /** true when at least one eligible fresh current claim exists. */
  readonly eligibleCurrentClaim: boolean;
  /** true when the existing Phase-B investigation should run for this claim. */
  readonly triggerInvestigation: boolean;
  readonly evaluatedAt: number;
  readonly freshnessWindowMs: number;
  readonly sources: readonly IntelPrecheckSourceClaim[];
  /** Sanitized lookup diagnostic (null when the lookup completed normally). */
  readonly diagnostic: string | null;
}

/**
 * Pipeline seam. Implementations are synchronous read-only projections over
 * the SAME LocalStore; an absent/failing implementation must degrade to
 * `SOURCE_DATA_UNAVAILABLE`, never to suspicion or a negative decision.
 */
export interface IntelPrecheck {
  check(hostname: string, nowMs?: number): IntelPrecheckResult;
}

/** Registry-derived eligibility facts (exported for operator inspection/tests). */
export interface LivePrecheckSourceEligibility {
  readonly descriptor: SourceDescriptor;
  readonly eligible: boolean;
  readonly basis: string;
}

/** Re-exported for consumers that build typed fixtures. */
export type { SourceDescriptor, SourceDomainEvidenceRecord };
