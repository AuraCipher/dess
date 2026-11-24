/**
 * [DESS] verify/batch/runner.ts — resumable, checkpointed campaign execution
 * (Phase 6I.3).
 *
 * Orchestration only: it reuses Phase 6C's `assessCandidate` and Phase 6F's
 * frozen candidates. There is no second DNS engine and no second assessment
 * schema.
 *
 * Safety properties:
 *   - the assessment is captured before persistence and written together with
 *     its item checkpoint in ONE store transaction (no crash window);
 *   - claims use expiring leases and short transactions; no DB transaction is
 *     ever held across DNS;
 *   - fresh candidates are skipped only with the latest SUCCESSFUL persisted
 *     assessment within 24 h (failed attempts are never fresh);
 *   - concurrency is bounded (default 2, max 4), SMTP is structurally absent,
 *     and failed items are never retried automatically;
 *   - SIGINT/SIGTERM (cooperative AbortSignal) stops NEW claims, lets active
 *     work finish and persist, then marks the campaign PAUSED;
 *   - final status derives from persistent item counts, never from in-memory
 *     counters alone.
 */

import type {
  AssessmentCampaignItemRecord,
  AssessmentCampaignProgress,
  DomainAssessmentRecord,
  LocalStore,
} from '../../db/local-store';
import { DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS } from '../../db/local-store';
import { assessCandidate } from '../assessment';
import { VerificationUsageError } from '../errors';
import type { CandidateAssessmentResult, VerificationCandidate } from '../types';
import {
  DEFAULT_CAMPAIGN_CONCURRENCY,
  DEFAULT_CAMPAIGN_LEASE_MS,
  MAX_CAMPAIGN_CONCURRENCY,
  MAX_CAMPAIGN_LEASE_MS,
  type CampaignRunReport,
  type CampaignRunnerOptions,
} from './types';

function assertRunnerOptions(options: CampaignRunnerOptions): void {
  if (options === null || typeof options !== 'object') {
    throw new VerificationUsageError('INVALID_OPTIONS', 'campaign runner options must be an object');
  }
  if (options.dns === null || typeof options.dns?.inspectDomain !== 'function') {
    throw new VerificationUsageError('INVALID_DNS', 'an existing DomainInspector (DnsIntel) is required');
  }
}
function resolveConcurrency(value: number | undefined): number {
  const concurrency = value ?? DEFAULT_CAMPAIGN_CONCURRENCY;
  if (!Number.isInteger(concurrency) || concurrency <= 0) {
    throw new VerificationUsageError('INVALID_CONCURRENCY', 'concurrency must be a positive integer');
  }
  if (concurrency > MAX_CAMPAIGN_CONCURRENCY) {
    throw new VerificationUsageError(
      'INVALID_CONCURRENCY',
      `concurrency must not exceed the campaign maximum of ${MAX_CAMPAIGN_CONCURRENCY}`,
    );
  }
  return concurrency;
}

function resolveLeaseMs(value: number | undefined): number {
  const leaseMs = value ?? DEFAULT_CAMPAIGN_LEASE_MS;
  if (!Number.isInteger(leaseMs) || leaseMs <= 0 || leaseMs > MAX_CAMPAIGN_LEASE_MS) {
    throw new VerificationUsageError(
      'INVALID_LEASE',
      `leaseMs must be an integer between 1 and ${MAX_CAMPAIGN_LEASE_MS} milliseconds`,
    );
  }
  return leaseMs;
}

function candidateFromItem(item: AssessmentCampaignItemRecord): VerificationCandidate {
  return {
    canonicalHostname: item.canonicalHostname,
    registrableDomain: item.registrableDomain,
    sourceIds: [...item.sourceIds],
    sourceSnapshotIds: [...item.sourceSnapshotIds],
    sourceRefs: item.sourceRefs.map((ref) => ({ ...ref })),
    lineageState: item.lineageState,
  };
}

/**
 * The 24 h reuse rule, enforced again here (the store also verifies the ID is
 * still the latest successful assessment at skip time).
 */
function freshAssessmentId(
  freshness: ReturnType<LocalStore['getDomainAssessmentFreshness']>,
  nowMs: number,
  windowMs: number,
): string | null {
  if (freshness.state !== 'FRESH') return null;
  if (freshness.lastAttemptFailed) return null;
  if (freshness.lastAssessmentSuccess !== true) return null;
  if (freshness.lastSuccessfulAssessmentId === null) return null;
  const completedAt = freshness.lastSuccessfulCompletedAt;
  if (completedAt === null) return null;
  if (completedAt > nowMs) return null;
  if (nowMs - completedAt > windowMs) return null;
  return freshness.lastSuccessfulAssessmentId;
}

/**
 * Runs or resumes ONE frozen campaign. The caller creates the campaign (and
 * freezes its candidates) in a separate committed transaction first.
 */
export async function runAssessmentCampaign(
  store: LocalStore,
  campaignId: string,
  options: CampaignRunnerOptions,
): Promise<CampaignRunReport> {
  assertRunnerOptions(options);
  const concurrency = resolveConcurrency(options.concurrency);
  const leaseMs = resolveLeaseMs(options.leaseMs);
  const clock = options.clock ?? Date.now;
  if (typeof campaignId !== 'string' || campaignId.length === 0) {
    throw new VerificationUsageError('INVALID_CAMPAIGN_ID', 'campaignId must be a non-empty string');
  }

  const campaign = store.getAssessmentCampaign(campaignId);
  if (campaign === null) {
    throw new VerificationUsageError('CAMPAIGN_NOT_FOUND', `unknown campaign "${campaignId}"`);
  }
  if (
    campaign.status === 'COMPLETED' ||
    campaign.status === 'COMPLETED_WITH_ERRORS' ||
    campaign.status === 'FAILED'
  ) {
    throw new VerificationUsageError(
      'CAMPAIGN_TERMINAL',
      `campaign "${campaignId}" is terminal (${campaign.status})`,
    );
  }

  const startedAt = clock();
  const recoveredClaims = store.recoverExpiredAssessmentCampaignClaims(campaignId, startedAt);
  const started = store.markAssessmentCampaignRunning(campaignId, startedAt);
  const forceReassess = started.forceReassess;

  const counters = {
    attempted: 0,
    completed: 0,
    failed: 0,
    skippedFresh: 0,
    assessmentsPersisted: 0,
  };
  let fatal: Error | null = null;

  const publish = (): void => {
    if (options.onProgress === undefined) return;
    try {
      options.onProgress(
        store.getAssessmentCampaignProgress(campaignId, { nowMs: clock() }),
      );
    } catch {
      // A progress observer must never break persistence or shutdown.
    }
  };

  const failItem = async (
    claim: { item: AssessmentCampaignItemRecord; claimToken: string },
    failureCode: string,
  ): Promise<void> => {
    try {
      store.failAssessmentCampaignItem({
        campaignId,
        canonicalHostname: claim.item.canonicalHostname,
        claimToken: claim.claimToken,
        failureCode,
        nowMs: clock(),
      });
    } catch (error) {
      fatal = fatal ?? (error instanceof Error ? error : new Error(String(error)));
    }
  };

  const processClaim = async (claim: {
    item: AssessmentCampaignItemRecord;
    claimToken: string;
    correlationId: string;
  }): Promise<void> => {
    const candidate = candidateFromItem(claim.item);

    if (!forceReassess) {
      const nowMs = clock();
      const freshness = store.getDomainAssessmentFreshness(candidate.canonicalHostname, {
        nowMs,
        freshnessWindowMs: DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
      });
      const reuseId = freshAssessmentId(
        freshness,
        nowMs,
        DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
      );
      if (reuseId !== null) {
        try {
          store.skipAssessmentCampaignItemFresh({
            campaignId,
            canonicalHostname: candidate.canonicalHostname,
            claimToken: claim.claimToken,
            freshAssessmentId: reuseId,
            nowMs: clock(),
          });
          counters.skippedFresh += 1;
        } catch {
          counters.failed += 1;
          await failItem(claim, 'CAMPAIGN_FRESH_SKIP_FAILED');
        }
        publish();
        return;
      }
    }

    counters.attempted += 1;
    let captured: DomainAssessmentRecord | null = null;
    let result: CandidateAssessmentResult;
    try {
      result = await assessCandidate(candidate, {
        dns: options.dns,
        store: {
          recordDomainAssessment(input: DomainAssessmentRecord): void {
            // Capture only. The ledger row is inserted by the atomic
            // assessment-plus-checkpoint transaction below.
            captured = input;
          },
        },
        smtpProbe: false,
        clock,
        assessmentIdFactory: () => claim.correlationId,
        policyVersion: options.policyVersion,
        implementationVersion: options.implementationVersion,
      });
    } catch {
      counters.failed += 1;
      await failItem(claim, 'ASSESSMENT_INTERNAL_FAILED');
      publish();
      return;
    }

    // TypeScript cannot observe the assignment performed inside the capture
    // callback; a function boundary with an explicit return type keeps the
    // post-check type sound.
    const readCaptured = (): DomainAssessmentRecord | null => captured;
    const capturedRecord = readCaptured();
    if (capturedRecord === null) {
      counters.failed += 1;
      await failItem(claim, result.errorCode ?? 'ASSESSMENT_NOT_CAPTURED');
      publish();
      return;
    }

    try {
      store.completeAssessmentCampaignItem({
        campaignId,
        canonicalHostname: candidate.canonicalHostname,
        claimToken: claim.claimToken,
        assessment: capturedRecord,
        nowMs: clock(),
      });
      counters.assessmentsPersisted += 1;
      if (capturedRecord.success) counters.completed += 1;
      else counters.failed += 1;
    } catch {
      counters.failed += 1;
      await failItem(claim, 'CAMPAIGN_CHECKPOINT_FAILED');
    }
    publish();
  };

  const worker = async (): Promise<void> => {
    while (fatal === null && options.signal?.aborted !== true) {
      let claim;
      try {
        claim = store.claimNextAssessmentCampaignItem(campaignId, {
          leaseMs,
          nowMs: clock(),
        });
      } catch (error) {
        fatal = fatal ?? (error instanceof Error ? error : new Error(String(error)));
        return;
      }
      if (claim === null) return;
      await processClaim(claim);
    }
  };

  const workers = Array.from(
    { length: Math.min(concurrency, started.selectedCount) },
    () => worker(),
  );
  await Promise.all(workers);

  const interrupted = options.signal?.aborted === true;
  const endedAt = clock();
  let fatalErrorCode: string | null = null;
  if (fatal !== null) {
    fatalErrorCode = 'CAMPAIGN_RUNNER_FAILED';
    try {
      store.markAssessmentCampaignFailed(campaignId, fatalErrorCode, endedAt);
    } catch {
      // Best effort: the original failure is reported even when the store is
      // no longer writable. No in-memory status is presented as persisted.
    }
  } else if (interrupted) {
    store.markAssessmentCampaignPaused(campaignId, endedAt);
  } else {
    const current = store.getAssessmentCampaignProgress(campaignId, { nowMs: endedAt });
    if (current.pending === 0 && current.inProgress === 0) {
      if (current.status === 'RUNNING') {
        store.finalizeAssessmentCampaign(campaignId, endedAt);
      }
    } else if (current.status === 'RUNNING') {
      // Active leases held elsewhere (or not yet expired) are never stolen.
      // The campaign returns to PAUSED so an explicit resume can recover them.
      store.markAssessmentCampaignPaused(campaignId, endedAt);
    }
  }

  const progress: AssessmentCampaignProgress = store.getAssessmentCampaignProgress(campaignId, {
    nowMs: clock(),
  });
  return {
    campaignId,
    interrupted,
    fatalErrorCode,
    recoveredClaims,
    ...counters,
    progress,
  };
}
