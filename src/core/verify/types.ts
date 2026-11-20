/**
 * [DESS] verify/types.ts — typed contracts for the DESS-owned candidate-domain
 * verification subsystem (Phase 6C; DESS_DECISIONS.md §8.18 and the assessment
 * model in DESS_INTELLIGENCE_SOURCES.md §10).
 *
 * ARCHITECTURE BOUNDARY (directive §2): this subsystem is an EVIDENCE-ONLY
 * observer. It is explicitly invoked by an operator (single domain or bounded
 * batch); it never runs during ordinary email verification, never starts a
 * scheduler/timer, and never touches permanent blocklists, allowlists,
 * temporary restrictions, risk scoring, signup velocity or verification
 * outcomes. Its persisted rows are separate from imported source evidence.
 *
 * The observation vocabulary is ADDITIVE: several outcomes may coexist (for
 * example MAIL_INFRASTRUCTURE_PRESENT + SMTP_CATCH_ALL_CONFIRMED). None of
 * them means CONFIRMED_DISPOSABLE, and no `isDisposable` field exists.
 */

import type {
  DomainAssessmentOutcome,
  DomainAssessmentRecord,
  EvidenceLineageState,
  SourceAssessmentRef,
} from '../db/local-store';
import type { DnsInspectionResult } from '../engine/dns-intel';
import type { SmtpProbeResult } from '../engine/smtp-prober';
import type { IntelSourceId, QualificationStatus, SourceRole } from '../sync/types';

/** Documented assessment policy (directive §7 requirement vocabulary/version). */
export const ASSESSMENT_POLICY_VERSION = 'dess-intel-assess-policy/1';
/** Implementation version persisted on every assessment row. */
export const ASSESSMENT_IMPLEMENTATION_VERSION = 'dess-intel-verify/1';

/** Safe operator defaults: bounded batches, never an unbounded feed sweep. */
export const DEFAULT_CANDIDATE_LIMIT = 25;
export const MAX_CANDIDATE_LIMIT = 500;
export const DEFAULT_ASSESSMENT_CONCURRENCY = 4;
export const MAX_ASSESSMENT_CONCURRENCY = 8;

/** One selected contributor source (latest valid activated snapshot only). */
export interface CandidateSourceStatus {
  sourceId: IntelSourceId;
  sourceName: string;
  role: SourceRole;
  qualification: QualificationStatus;
  /** Latest VALIDATED + ACTIVATED snapshot, or null when the source has none. */
  activeSnapshotId: string | null;
  /** DESS retrieval time of that snapshot (Unix ms; never a source timestamp). */
  activeSnapshotRetrievedAt: number | null;
  /** Current-view evidence rows in that active snapshot. */
  currentEvidenceCount: number;
  /**
   * Current rows whose snapshot_id did not match the active snapshot. Kept
   * visible rather than silently dropped (should always be 0 after an atomic
   * activation; a non-zero value signals an inconsistent ledger).
   */
  inconsistentEvidenceCount: number;
}

/** One exact candidate hostname, preserving every contributing source claim. */
export interface VerificationCandidate {
  /** Exact normalized hostname — never widened to a parent/child. */
  canonicalHostname: string;
  /** PSL registrable domain — metadata only; never used to broaden selection. */
  registrableDomain: string;
  /** Contributing source identities (one per source_ref). */
  sourceIds: string[];
  /** Snapshots that led to selection (one per source_ref). */
  sourceSnapshotIds: string[];
  /** Per-source claim provenance + snapshot/RAW timestamps + lineage. */
  sourceRefs: SourceAssessmentRef[];
  /** Conservative weakest lineage state across the contributing sources. */
  lineageState: EvidenceLineageState;
}

export interface CandidateSelectionOptions {
  store: {
    getActiveSourceSnapshot(sourceId: string): {
      snapshotId: string;
      retrievedAt: number;
      artifactSha256: string | null;
    } | null;
    getCurrentSourceEvidence(sourceId: string): readonly {
      canonicalHostname: string;
      registrableDomain: string;
      sourceId: string;
      snapshotId: string;
      sourceFirstSeen: number | null;
      sourceLastSeen: number | null;
      lineageState: EvidenceLineageState;
      presentInCurrent: boolean;
    }[];
  };
  /** Sources to read (default: both registered sources). Withdrawn rows never qualify. */
  sourceIds?: readonly IntelSourceId[];
  /** Exact hostname filter (normalized with the Phase 6B validator; no widening). */
  domain?: string;
  /** Bounded batch size (default 25; max 500). Applied after deterministic sorting. */
  limit?: number;
}

export interface CandidateSelectionResult {
  candidates: VerificationCandidate[];
  /** Candidates available before the bounded limit. */
  availableCount: number;
  selectedCount: number;
  /** Explicitly reported truncation — never a silent skip. */
  truncatedCount: number;
  sources: CandidateSourceStatus[];
  /** Normalized exact-hostname filter, when one was supplied. */
  domain: string | null;
}

/** The existing DnsIntel surface consumed by this subsystem (no duplicate DNS). */
export interface VerificationDnsInspector {
  inspectDomain(domain: string): Promise<DnsInspectionResult>;
}

/** The existing SmtpProber surface consumed by this subsystem (no duplicate SMTP). */
export interface VerificationSmtpProbeExecutor {
  probe(target: { domain: string; primaryMxHost: string | null }): Promise<SmtpProbeResult>;
}

/** Per-assessment options (explicit operator invocation; SMTP disabled by default). */
export interface CandidateAssessmentOptions {
  store: {
    recordDomainAssessment(input: DomainAssessmentRecord): void;
  };
  dns: VerificationDnsInspector;
  /** Required only when smtpProbe === true. */
  smtp?: VerificationSmtpProbeExecutor | null;
  /** DEFAULT FALSE. Only an explicit operator opt-in enables SMTP. */
  smtpProbe?: boolean;
  /** Operator-owned HELO FQDN; required when smtpProbe === true. Never invented. */
  smtpHeloDomain?: string | null;
  /** Injectable clock (Unix ms); default Date.now(). */
  clock?: () => number;
  /** Injectable assessment ID factory; default crypto.randomUUID(). */
  assessmentIdFactory?: () => string;
  policyVersion?: string;
  implementationVersion?: string;
}

export interface AssessmentBatchOptions extends CandidateAssessmentOptions {
  /** Bounded concurrency (default 4; max 8). */
  concurrency?: number;
  /** Cooperative shutdown: no NEW candidate starts after abort; in-flight work finishes. */
  signal?: AbortSignal;
}

export interface CandidateAssessmentResult {
  candidate: VerificationCandidate;
  assessmentId: string;
  /** Persisted assessment, or null when persistence itself failed. */
  assessment: DomainAssessmentRecord | null;
  persisted: boolean;
  /** True only when every configured observation completed (persistence included). */
  success: boolean;
  outcomes: DomainAssessmentOutcome[];
  /** Sanitized batch-level failure (never raw remote text). */
  errorCode: string | null;
  errorMessage: string | null;
}

export interface AssessmentBatchReport {
  /** Candidates the batch started (completed attempts; equals results.length). */
  attempted: number;
  /** Completed AND persisted without an unexpected component failure. */
  succeeded: number;
  failed: number;
  dnsUnavailable: number;
  mailInfrastructurePresent: number;
  nullMx: number;
  noMailInfrastructure: number;
  smtpProbed: number;
  smtpCatchAllConfirmed: number;
  /** Candidates not started because the cooperative shutdown signal fired. */
  unprocessed: number;
  results: CandidateAssessmentResult[];
}
