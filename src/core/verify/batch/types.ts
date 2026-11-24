/**
 * [DESS] verify/batch/types.ts — typed contracts for resumable assessment
 * campaigns (Phase 6I).
 *
 * A campaign FREEZES its candidate set at creation. These contracts describe
 * the one-time selection boundary only: selection is read-only (no DNS, no
 * SMTP, no database writes), and the resulting candidates are copied verbatim
 * into the campaign by the runner/store. Freshness projection is a read-only
 * preview of which frozen candidates may be reused without re-assessment.
 */

import type {
  AssessmentCampaignProgress,
  DomainAssessmentFreshness,
  DomainAssessmentFreshnessState,
} from '../../db/local-store';
import type {
  OperatorInputFatalError,
  OperatorInputFormat,
  OperatorInputRecordError,
  OperatorInputStats,
} from '../../operator-input/types';
import type { IntelSourceId } from '../../sync/types';
import type {
  CandidateSourceStatus,
  VerificationCandidate,
  VerificationDnsInspector,
} from '../types';

/** Planned default campaign bound; `--all` is required for a larger run. */
export const DEFAULT_CAMPAIGN_LIMIT = 500;

/** Runner defaults (Phase 6I directive): conservative, no SMTP, no retries. */
export const DEFAULT_CAMPAIGN_CONCURRENCY = 2;
export const MAX_CAMPAIGN_CONCURRENCY = 4;
export const DEFAULT_CAMPAIGN_LEASE_MS = 10 * 60 * 1000;
export const MAX_CAMPAIGN_LEASE_MS = 6 * 60 * 60 * 1000;
/** Documented cooperative-interruption process exit code. */
export const CAMPAIGN_INTERRUPTED_EXIT_CODE = 130;

/** Campaign origin, matching the persisted schema vocabulary. */
export type CampaignSelectionOrigin = 'SOURCE_SNAPSHOT' | 'OPERATOR_INPUT';

/** One frozen candidate selection, ready for atomic campaign creation. */
export interface CampaignSelection {
  readonly origin: CampaignSelectionOrigin;
  readonly candidates: readonly VerificationCandidate[];
  /** Unique exact hostnames available before the selection limit. */
  readonly availableCount: number;
  readonly selectedCount: number;
  /** Explicitly reported truncation — never a silent drop. */
  readonly truncatedCount: number;
  /** Requested limit; null means the operator explicitly requested `--all`. */
  readonly selectionLimit: number | null;
  /** Contributing identities (operator input carries its single origin marker). */
  readonly sourceIds: readonly string[];
  /** Contributing snapshots (always empty for operator input). */
  readonly sourceSnapshotIds: readonly string[];
  /** Exact operator-input bytes identity; null for source snapshots. */
  readonly inputFileSha256: string | null;
  readonly inputFilePath: string | null;
  readonly inputFileBytes: number | null;
  /** Source statuses for previews; empty for operator input. */
  readonly sourceStatuses: readonly CandidateSourceStatus[];
  /** Normalized exact-hostname filter, when one was supplied. */
  readonly domain: string | null;
}

export interface CampaignSourceSelectionOptions {
  /** Sources to read (default: all registered sources). */
  readonly sourceIds?: readonly IntelSourceId[];
  /** Exact hostname filter (never widened to parent/child). */
  readonly domain?: string;
  /** Requested candidate limit; omit for DEFAULT_CAMPAIGN_LIMIT, null for `--all`. */
  readonly limit?: number | null;
  /** Hard selection cap; defaults to MAX_CAMPAIGN_ITEMS. */
  readonly maxItems?: number;
}

/** Value-free report over the operator's file; never contains raw records. */
export interface CampaignOperatorFileReport {
  readonly filePath: string;
  readonly fileBytes: number | null;
  readonly fileSha256: string | null;
  readonly format: OperatorInputFormat | null;
  readonly stats: OperatorInputStats;
  readonly errors: readonly OperatorInputRecordError[];
  readonly fatalError: OperatorInputFatalError | null;
  readonly strict: boolean;
  readonly strictRejected: boolean;
}

export interface CampaignOperatorSelectionOptions {
  /** Requested candidate limit; omit for DEFAULT_CAMPAIGN_LIMIT, null for `--all`. */
  readonly limit?: number | null;
  /** Reject the whole file when any record is invalid. */
  readonly strict?: boolean;
  /** Hard selection cap; defaults to MAX_CAMPAIGN_ITEMS. */
  readonly maxItems?: number;
}

/**
 * Operator selection is a discriminated result because a rejected file is an
 * expected operator outcome (with diagnostics), not an internal failure.
 * Policy violations (invalid limit, duplicate hostnames, oversized selection)
 * remain VerificationUsageError throws.
 */
export type CampaignOperatorSelectionResult =
  | {
      readonly ok: true;
      readonly selection: CampaignSelection;
      readonly file: CampaignOperatorFileReport;
    }
  | {
      readonly ok: false;
      readonly file: CampaignOperatorFileReport;
      readonly code: string;
      readonly message: string;
    };

export interface CampaignFreshnessOptions {
  /** Clock override (Unix ms); default Date.now(). */
  readonly nowMs?: number;
  /** Freshness window; default DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS (24 h). */
  readonly freshnessWindowMs?: number;
  /** When true, no existing assessment is eligible for reuse. */
  readonly forceReassess?: boolean;
}

/** One frozen hostname's read-only freshness preview. */
export interface CampaignFreshnessEntry {
  readonly canonicalHostname: string;
  readonly state: DomainAssessmentFreshnessState;
  readonly lastSuccessfulAssessmentId: string | null;
  readonly lastSuccessfulCompletedAt: number | null;
  readonly lastGoodAgeMs: number | null;
  /**
   * Non-null ONLY when the campaign may mark SKIPPED_FRESH with this exact
   * persisted assessment. Failed attempts are never fresh; `--force-reassess`
   * disables every reuse.
   */
  readonly freshAssessmentId: string | null;
}

export interface CampaignFreshnessProjection {
  readonly nowMs: number;
  readonly freshnessWindowMs: number;
  readonly forceReassess: boolean;
  readonly total: number;
  readonly freshCount: number;
  readonly staleCount: number;
  readonly neverAssessedCount: number;
  readonly failedCount: number;
  /** Candidates that would actually be skipped under the current policy. */
  readonly eligibleToSkipCount: number;
  readonly entries: readonly CampaignFreshnessEntry[];
}

/** Minimal read-only store surface used by the freshness projection. */
export interface CampaignFreshnessStore {
  getDomainAssessmentFreshness(
    hostname: string,
    options?: { nowMs?: number; freshnessWindowMs?: number },
  ): DomainAssessmentFreshness;
}

/**
 * Campaign runner configuration. SMTP is intentionally absent: bulk campaigns
 * can never probe port 25; that stays in the explicit single/batch Phase 6C
 * command. There is also no retry option — failures wait for an explicit
 * operator `--retry-failed`.
 */
export interface CampaignRunnerOptions {
  readonly dns: VerificationDnsInspector;
  /** Bounded in-flight assessments (default 2; max 4). */
  readonly concurrency?: number;
  /** Lease duration for one claimed candidate (default 10 min). */
  readonly leaseMs?: number;
  /** Injectable clock (Unix ms); default Date.now(). */
  readonly clock?: () => number;
  /** Cooperative shutdown: no NEW candidates start; active work finishes. */
  readonly signal?: AbortSignal;
  readonly policyVersion?: string;
  readonly implementationVersion?: string;
  /** Called with a PERSISTENT progress projection after every item. */
  readonly onProgress?: (progress: AssessmentCampaignProgress) => void;
}

/** What happened during ONE runner invocation (resume included). */
export interface CampaignRunReport {
  readonly campaignId: string;
  readonly interrupted: boolean;
  /** Campaign-level fatal failure (claim/checkpoint machinery), if any. */
  readonly fatalErrorCode: string | null;
  /** Expired IN_PROGRESS checkpoints reclaimed before scheduling. */
  readonly recoveredClaims: number;
  /** Assessments started in this invocation. */
  readonly attempted: number;
  /** Successful assessment checkpoints committed in this invocation. */
  readonly completed: number;
  /** Failed item checkpoints committed in this invocation. */
  readonly failed: number;
  /** Candidates reused via SKIPPED_FRESH in this invocation. */
  readonly skippedFresh: number;
  /** Assessment rows (successful or not) committed with a checkpoint. */
  readonly assessmentsPersisted: number;
  /** Final persistent progress, never an in-memory guess. */
  readonly progress: AssessmentCampaignProgress;
}
