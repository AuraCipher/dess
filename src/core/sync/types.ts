/**
 * [DESS] sync/types.ts — typed contracts for the controlled disposable-email
 * intelligence ingestion subsystem (Phase 6B; DESS_DECISIONS.md §8.17 and the
 * Phase 6A manifest `DESS_INTELLIGENCE_SOURCES.md`).
 *
 * ARCHITECTURE BOUNDARY (directive §3): this subsystem is an EVIDENCE ledger.
 * It is independent of permanent blocklists, MX lists, temporary restrictions,
 * allowlists, verification logs, risk scoring and verification outcomes.
 * Imported source entries NEVER enter enforcement structures and NEVER change
 * a verification result. Feed presence is never equivalent to confirmed
 * disposability — the design only supports a future REVIEWED classification
 * service consuming this evidence.
 *
 * Every policy-relevant field is a closed union of literals (never unvalidated
 * strings), so no configuration can silently upgrade a supporting-only source
 * or re-enable enforcement: the `EnforcementEligibility` type has no inhabitable
 * "eligible" value in this phase.
 */

import type { EvidenceLineageState } from '../db/local-store';

/** Canonical, stable source identity (aliases/mirrors map here, never beside it). */
export type IntelSourceId = 'DESS-SRC-002' | 'DESS-SRC-003';

/** Phase 6A qualification vocabulary (manifest §2). */
export type QualificationStatus = 'QUALIFIED' | 'SUPPORTING_ONLY' | 'REJECTED' | 'PENDING_REVIEW';

/** Typed source role in the DESS evidence model (directive §4). */
export type SourceRole = 'PRIMARY_EVIDENCE_FEED' | 'SUPPORTING_ONLY_FEED';

/**
 * Whether a source may SUPPORT a future reviewed classification service.
 * EVIDENCE_SUPPORT_ONLY — entries are evidence inputs for a future reviewed
 *   decision; feed presence alone never confirms disposability.
 * NONE — the source may not even contribute supporting evidence.
 * Neither value enables automatic classification.
 */
export type ClassificationSupport = 'EVIDENCE_SUPPORT_ONLY' | 'NONE';

/**
 * Enforcement eligibility. `INELIGIBLE` is the ONLY inhabitable value in this
 * phase: imported evidence cannot be wired to enforcement, and no
 * configuration option can change it (directive §3/§4).
 */
export type EnforcementEligibility = 'INELIGIBLE';

/**
 * Independence state of one source's observations relative to another
 * (directive §5; measured lineage facts in the Phase 6A manifest §5.3):
 *   INDEPENDENT          — verified distinct methodology AND disjoint lineage;
 *   SHARED_LINEAGE       — one underlying origin republished/derived;
 *   POTENTIAL_CORRELATION— methodologically distinct pipelines whose overlap
 *                          cannot be excluded (shared generator ecosystems);
 *   UNKNOWN              — independence cannot be established; zero certainty.
 * Re-exported from the storage layer (the evidence ledger stores this state).
 */
export type IndependenceState = EvidenceLineageState;

/** SPDX license verdict for the actual DATA artifact (never the code repo badge). */
export interface SourceLicense {
  readonly spdx: string;
  /** Where the license text lives (file in the source repository). */
  readonly reference: string;
}

/** One recorded pairwise independence assessment (Phase 6A measurement). */
export interface IndependenceAssessment {
  readonly otherSourceId: IntelSourceId | string;
  readonly state: IndependenceState;
  /** Recorded basis (manifest §5.3), kept short and factual. */
  readonly basis: string;
}

/** Fully typed registry descriptor for one selected intelligence source. */
export interface SourceDescriptor {
  readonly sourceId: IntelSourceId;
  readonly name: string;
  readonly publisher: string;
  readonly repositoryUrl: string;
  /** The single fixed, allowlisted artifact URL (no user-supplied URLs ever). */
  readonly artifactUrl: string;
  readonly qualification: QualificationStatus;
  readonly role: SourceRole;
  readonly license: SourceLicense;
  /** Published data format (parser-facing description). */
  readonly format: string;
  /** Per-domain source attribution exists (FakeFilter providers[]; Source C: none). */
  readonly hasDomainAttribution: boolean;
  /** Source-provided per-domain first-seen metadata exists (RAW epoch seconds). */
  readonly hasSourceFirstSeen: boolean;
  /** Source-provided per-domain last-seen metadata exists (RAW epoch seconds). */
  readonly hasSourceLastSeen: boolean;
  readonly classificationSupport: ClassificationSupport;
  readonly enforcementEligibility: EnforcementEligibility;
  /** Recorded lineage facts (aggregators/mirrors/derived datasets; manifest §5). */
  readonly lineage: readonly string[];
  readonly independenceAssessments: readonly IndependenceAssessment[];
}
