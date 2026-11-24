/**
 * [DESS] sync/status.ts — read-only operational status for the selected
 * intelligence sources (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * This projects the EXISTING snapshot/freshness ledger. It writes nothing,
 * performs no network/DNS/SMTP work and is never called by verification,
 * startup or the public API. All values are local operator diagnostics.
 */

import {
  type LocalStore,
  type SourceFreshnessState,
  type SourceSnapshotRecord,
} from '../db/local-store';
import {
  describeIndependenceFor,
  getIntelligenceSource,
  listIntelligenceSourceIds,
} from './source-registry';
import type {
  ClassificationSupport,
  EnforcementEligibility,
  IntelSourceId,
  QualificationStatus,
  SourceRole,
} from './types';

export interface SourceLastFailure {
  /** Failed snapshot/attempt ID (not activated as last-good). */
  readonly snapshotId: string;
  /** DESS retrieval time of the failed attempt (Unix ms). */
  readonly at: number;
  /** Sanitized machine-readable code parsed from the bounded diagnostic. */
  readonly code: string;
  /** Sanitized single-line diagnostic (bounded by the importer). */
  readonly diagnostic: string;
}

export interface IntelligenceSourceStatus {
  readonly sourceId: IntelSourceId;
  readonly name: string;
  readonly role: SourceRole;
  readonly qualification: QualificationStatus;
  readonly classificationSupport: ClassificationSupport;
  readonly enforcementEligibility: EnforcementEligibility;
  readonly independenceState: string;
  /** Existing Phase 6B freshness state; semantics unchanged. */
  readonly state: SourceFreshnessState;
  readonly lastAttemptedAt: number | null;
  readonly lastSuccessAt: number | null;
  readonly lastGoodAgeMs: number | null;
  readonly lastGoodAgeHours: number | null;
  readonly lastGoodSnapshotId: string | null;
  readonly lastGoodSha256: string | null;
  readonly lastAttemptFailed: boolean;
  /** true when a validated + activated snapshot still exists. */
  readonly lastGoodAvailable: boolean;
  /** Current evidence rows (present_in_current = 1) for this source. */
  readonly currentEntryCount: number;
  /** Most recent FAILED attempt in bounded snapshot history, when any. */
  readonly lastFailure: SourceLastFailure | null;
}

export interface IntelligenceStatusReport {
  readonly now: number;
  /** Local diagnostics only; never exposed by the public verification API. */
  readonly databasePath: string;
  readonly sources: readonly IntelligenceSourceStatus[];
  readonly allSourcesAvailable: boolean;
}

/** Parse the importer's sanitized `CODE: message` diagnostic prefix. */
function failureCodeFrom(diagnostic: string | null): string {
  if (diagnostic === null) return 'UNSPECIFIED_FAILURE';
  const match = /^([A-Z][A-Z0-9_]{1,63}):/.exec(diagnostic.trim());
  return match?.[1] ?? 'UNSPECIFIED_FAILURE';
}

function latestFailure(store: LocalStore, sourceId: IntelSourceId): SourceLastFailure | null {
  const attempts = store.listSourceSnapshots(sourceId, 20);
  const failed: SourceSnapshotRecord | undefined = attempts.find(
    (snapshot) => snapshot.validationState === 'failed',
  );
  if (failed === undefined) return null;
  return {
    snapshotId: failed.snapshotId,
    at: failed.retrievedAt,
    code: failureCodeFrom(failed.diagnostics),
    diagnostic: failed.diagnostics ?? 'no diagnostic recorded',
  };
}

/**
 * Read the operational status of the selected sources. `sourceIds` defaults to
 * the closed registry order; independent freshness is never derived from
 * another source's state.
 */
export function collectIntelligenceStatus(
  store: LocalStore,
  options: { nowMs?: number; sourceIds?: readonly IntelSourceId[] } = {},
): IntelligenceStatusReport {
  const now = options.nowMs ?? Date.now();
  const sourceIds = options.sourceIds ?? listIntelligenceSourceIds();
  const registryIds = listIntelligenceSourceIds();
  const sources = sourceIds.map((sourceId): IntelligenceSourceStatus => {
    const descriptor = getIntelligenceSource(sourceId);
    const freshness = store.getSourceFreshness(sourceId, { nowMs: now });
    return {
      sourceId,
      name: descriptor.name,
      role: descriptor.role,
      qualification: descriptor.qualification,
      classificationSupport: descriptor.classificationSupport,
      enforcementEligibility: descriptor.enforcementEligibility,
      independenceState: describeIndependenceFor(sourceId, registryIds),
      state: freshness.state,
      lastAttemptedAt: freshness.lastAttemptedAt,
      lastSuccessAt: freshness.lastSuccessAt,
      lastGoodAgeMs: freshness.lastGoodAgeMs,
      lastGoodAgeHours:
        freshness.lastGoodAgeMs === null
          ? null
          : Math.round((freshness.lastGoodAgeMs / 3_600_000) * 10) / 10,
      lastGoodSnapshotId: freshness.lastGoodSnapshotId,
      lastGoodSha256: freshness.lastGoodSha256,
      lastAttemptFailed: freshness.lastAttemptFailed,
      lastGoodAvailable: freshness.lastGoodSnapshotId !== null,
      currentEntryCount: store.countCurrentSourceEvidence(sourceId),
      lastFailure: latestFailure(store, sourceId),
    };
  });
  return {
    now,
    databasePath: store.databasePath,
    sources,
    /* "Available" means every selected source has usable last-good evidence;
     * this is operational status, never a legitimacy or enforcement signal. */
    allSourcesAvailable: sources.every((source) => source.lastGoodAvailable),
  };
}
