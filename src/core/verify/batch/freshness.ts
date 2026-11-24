/**
 * [DESS] verify/batch/freshness.ts — read-only 24 h freshness projection for
 * a frozen campaign candidate set (Phase 6I).
 *
 * Policy (DESS_DECISIONS.md §8.25):
 *   - reuse the latest SUCCESSFUL persisted assessment when it is within the
 *     documented window (default 24 h);
 *   - a failed latest attempt is NEVER fresh, even when older successful
 *     history exists;
 *   - `--force-reassess` disables every reuse;
 *   - nothing is fabricated: the retained assessment ID is the exact ID read
 *     back from the append-only ledger.
 *
 * Pure read-only: no DNS, no SMTP, no database write.
 */

import {
  DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
  type DomainAssessmentFreshnessState,
} from '../../db/local-store';
import type {
  CampaignFreshnessEntry,
  CampaignFreshnessOptions,
  CampaignFreshnessProjection,
  CampaignFreshnessStore,
} from './types';

export function projectCampaignFreshness(
  store: CampaignFreshnessStore,
  candidates: readonly { canonicalHostname: string }[],
  options: CampaignFreshnessOptions = {},
): CampaignFreshnessProjection {
  const nowMs = options.nowMs ?? Date.now();
  const freshnessWindowMs =
    options.freshnessWindowMs ?? DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS;
  const forceReassess = options.forceReassess === true;
  if (!Number.isInteger(nowMs) || nowMs < 0) {
    throw new TypeError('[DESS] nowMs must be a non-negative integer');
  }
  if (!Number.isInteger(freshnessWindowMs) || freshnessWindowMs <= 0) {
    throw new TypeError('[DESS] freshnessWindowMs must be a positive integer (milliseconds)');
  }

  let freshCount = 0;
  let staleCount = 0;
  let neverAssessedCount = 0;
  let failedCount = 0;
  let eligibleToSkipCount = 0;

  const entries: CampaignFreshnessEntry[] = candidates.map((candidate) => {
    const freshness = store.getDomainAssessmentFreshness(candidate.canonicalHostname, {
      nowMs,
      freshnessWindowMs,
    });
    const state: DomainAssessmentFreshnessState = freshness.state;
    if (state === 'FRESH') freshCount += 1;
    else if (state === 'STALE') staleCount += 1;
    else if (state === 'FAILED') failedCount += 1;
    else neverAssessedCount += 1;

    const completedAt = freshness.lastSuccessfulCompletedAt;
    const withinWindow =
      completedAt !== null && nowMs - completedAt <= freshnessWindowMs && completedAt <= nowMs;
    const freshAssessmentId =
      !forceReassess &&
      state === 'FRESH' &&
      withinWindow &&
      freshness.lastSuccessfulAssessmentId !== null
        ? freshness.lastSuccessfulAssessmentId
        : null;
    if (freshAssessmentId !== null) eligibleToSkipCount += 1;

    return {
      canonicalHostname: candidate.canonicalHostname,
      state,
      lastSuccessfulAssessmentId: freshness.lastSuccessfulAssessmentId,
      lastSuccessfulCompletedAt: completedAt,
      lastGoodAgeMs: freshness.lastGoodAgeMs,
      freshAssessmentId,
    };
  });

  return {
    nowMs,
    freshnessWindowMs,
    forceReassess,
    total: entries.length,
    freshCount,
    staleCount,
    neverAssessedCount,
    failedCount,
    eligibleToSkipCount,
    entries,
  };
}
