/**
 * [DESS] sync/scheduled-sync.ts — bounded scheduled synchronization runner
 * (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * The runner reuses the EXISTING Phase 6B importer exactly once per selected
 * registry source. It does not re-implement retrieval, parsing, validation,
 * snapshot activation, withdrawal or last-good preservation. Its only job is:
 *
 *   1. acquire a bounded per-source lock (manual/scheduled overlap protection);
 *   2. call `runIntelSourceImport` for FakeFilter;
 *   3. release that lock;
 *   4. call `runIntelSourceImport` for Source C — regardless of FakeFilter's
 *      result;
 *   5. report one structured, sanitized result per source plus a run summary.
 *
 * One attempt per source per run: no retry loop, no jitter loop, no second
 * import. A failure never erases evidence, never withdraws all domains and
 * never replaces last-good data with an empty feed (the importer's atomicity
 * and last-good rules remain authoritative).
 *
 * The runner never runs during verification, `EmailShield` construction or
 * startup. It writes no classification/enforcement/velocity rows and has no
 * MaxMind or SMTP dependency.
 */

import { randomUUID } from 'node:crypto';

import type { LocalStore, SourceFreshnessState } from '../db/local-store';
import {
  runIntelSourceImport,
  type IntelImportResult,
  type IntelSourceImportOptions,
} from './importer';
import { listIntelligenceSourceIds } from './source-registry';
import {
  acquireSyncLock,
  type AcquireSyncLockOptions,
  type SyncLockResult,
} from './sync-lock';
import type { IntelSourceId } from './types';

/** Closed runner status vocabulary (directive §7). */
export type ScheduledSourceStatus = 'SUCCEEDED' | 'UNCHANGED' | 'FAILED' | 'SKIPPED' | 'LOCKED';

export interface ScheduledSourceResult {
  readonly sourceId: IntelSourceId;
  readonly status: ScheduledSourceStatus;
  /** Unix ms (DESS clock, injectable in tests). */
  readonly startedAt: number;
  readonly endedAt: number;
  readonly durationMs: number;
  /** Committed last-good snapshot ID (null for failed/locked/skipped attempts). */
  readonly snapshotId: string | null;
  /** SHA-256 of the exact attempted artifact when it was acquired. */
  readonly artifactSha256: string | null;
  readonly artifactBytes: number | null;
  /** Current evidence rows after the attempt (null when the read failed). */
  readonly entryCount: number | null;
  /** Sanitized machine-readable failure code (null on success/skip). */
  readonly failureCode: string | null;
  /** Sanitized single-line failure message (local diagnostics only). */
  readonly failureMessage: string | null;
  /** Existing 72-hour freshness state after the attempt (null when unreadable). */
  readonly freshness: SourceFreshnessState | null;
  /** true when a validated + activated snapshot remains available. */
  readonly lastGoodAvailable: boolean;
  readonly lastGoodSnapshotId: string | null;
  /** Warning codes only — never raw feed content. */
  readonly warnings: readonly string[];
  /** Lock identity used for this attempt (local diagnostics). */
  readonly lockPath: string | null;
}

export interface ScheduledRunResult {
  readonly runId: string;
  readonly startedAt: number;
  readonly endedAt: number;
  readonly durationMs: number;
  /** Local diagnostics only; never exposed by the public verification API. */
  readonly databasePath: string;
  readonly sources: readonly ScheduledSourceResult[];
  /** true only when every required source SUCCEEDED, was UNCHANGED or SKIPPED. */
  readonly ok: boolean;
  readonly failedSources: readonly IntelSourceId[];
}

export type SyncLockAcquirer = (options: AcquireSyncLockOptions) => Promise<SyncLockResult>;

export interface RunScheduledSyncOptions {
  readonly store: LocalStore;
  /** Defaults to the closed registry order (FakeFilter, then Source C). */
  readonly sourceIds?: readonly IntelSourceId[];
  /** Injectable DESS clock (Unix ms); default Date.now. */
  readonly now?: () => number;
  /** Injectable run ID; default random UUID. */
  readonly runId?: string;
  /** Offline fixtures for controlled/manual runs; omitted in production. */
  readonly fixturePaths?: Partial<Record<IntelSourceId, string>>;
  /** Never used by the scheduled unit; present for deterministic tests. */
  readonly dryRun?: boolean;
  /** Importer seam (defaults to the authoritative Phase 6B importer). */
  readonly importSource?: (options: IntelSourceImportOptions) => Promise<IntelImportResult>;
  /** Lock seam (defaults to flock-backed `acquireSyncLock`). */
  readonly acquireLock?: SyncLockAcquirer;
  readonly lockRoot?: string;
  readonly flockPath?: string;
  readonly lockTimeoutMs?: number;
  /** Structured, sanitized event sink; local journal diagnostics only. */
  readonly logger?: (event: ScheduledSyncLogEvent) => void;
}

export interface ScheduledSyncRunStartEvent {
  readonly event: 'run_start';
  readonly runId: string;
  readonly startedAt: number;
  readonly databasePath: string;
  readonly sourceIds: readonly IntelSourceId[];
}

export interface ScheduledSyncSourceEvent {
  readonly event: 'source_result';
  readonly runId: string;
  readonly sourceId: IntelSourceId;
  readonly startedAt: number;
  readonly endedAt: number;
  readonly durationMs: number;
  readonly status: ScheduledSourceStatus;
  readonly snapshotId: string | null;
  readonly artifactSha256: string | null;
  readonly artifactBytes: number | null;
  readonly entryCount: number | null;
  readonly failureCode: string | null;
  readonly freshness: SourceFreshnessState | null;
  readonly lastGoodAvailable: boolean;
  readonly lastGoodSnapshotId: string | null;
  readonly warnings: readonly string[];
}

export interface ScheduledSyncRunEndEvent {
  readonly event: 'run_end';
  readonly runId: string;
  readonly startedAt: number;
  readonly endedAt: number;
  readonly durationMs: number;
  readonly ok: boolean;
  readonly failedSources: readonly IntelSourceId[];
  readonly statuses: readonly { readonly sourceId: IntelSourceId; readonly status: ScheduledSourceStatus }[];
}

export type ScheduledSyncLogEvent =
  | ScheduledSyncRunStartEvent
  | ScheduledSyncSourceEvent
  | ScheduledSyncRunEndEvent;

function sanitizeMessage(value: unknown): string {
  const text = value instanceof Error ? value.message : String(value);
  return text.replace(/[\r\n]+/g, ' ').replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 240);
}

function readPostAttemptState(
  store: LocalStore,
  sourceId: IntelSourceId,
  now: number,
): Pick<ScheduledSourceResult, 'entryCount' | 'freshness' | 'lastGoodAvailable' | 'lastGoodSnapshotId'> {
  try {
    const freshness = store.getSourceFreshness(sourceId, { nowMs: now });
    return {
      entryCount: store.countCurrentSourceEvidence(sourceId),
      freshness: freshness.state,
      lastGoodAvailable: freshness.lastGoodSnapshotId !== null,
      lastGoodSnapshotId: freshness.lastGoodSnapshotId,
    };
  } catch {
    /* A status read failure must not turn a successful import into a false
     * failure or hide the other source's attempt. */
    return {
      entryCount: null,
      freshness: null,
      lastGoodAvailable: false,
      lastGoodSnapshotId: null,
    };
  }
}

function statusFromImport(result: IntelImportResult): ScheduledSourceStatus {
  if (!result.ok) return 'FAILED';
  switch (result.status) {
    case 'imported':
      return 'SUCCEEDED';
    case 'unchanged':
      return 'UNCHANGED';
    case 'dry_run':
      return 'SKIPPED';
    default:
      return 'FAILED';
  }
}

/**
 * Execute exactly one attempt for one source. Exported for focused tests; the
 * public entry point is `runScheduledSync`.
 */
export async function runScheduledSourceAttempt(
  sourceId: IntelSourceId,
  options: RunScheduledSyncOptions,
  runId: string,
): Promise<ScheduledSourceResult> {
  const store = options.store;
  const now = options.now ?? Date.now;
  const importSource = options.importSource ?? runIntelSourceImport;
  const acquireLock = options.acquireLock ?? acquireSyncLock;
  const startedAt = now();

  const lockResult = await acquireLock({
    scope: 'source',
    databasePath: store.databasePath,
    sourceId,
    ...(options.lockRoot === undefined ? {} : { lockRoot: options.lockRoot }),
    ...(options.flockPath === undefined ? {} : { flockPath: options.flockPath }),
    ...(options.lockTimeoutMs === undefined ? {} : { timeoutMs: options.lockTimeoutMs }),
  });

  if (lockResult.status !== 'ACQUIRED' || lockResult.handle === null) {
    const endedAt = now();
    const state = readPostAttemptState(store, sourceId, endedAt);
    return {
      sourceId,
      status: lockResult.status === 'BUSY' ? 'LOCKED' : 'FAILED',
      startedAt,
      endedAt,
      durationMs: Math.max(0, endedAt - startedAt),
      snapshotId: null,
      artifactSha256: null,
      artifactBytes: null,
      entryCount: state.entryCount,
      failureCode: lockResult.status === 'BUSY' ? 'SOURCE_LOCKED' : 'LOCK_UNAVAILABLE',
      failureMessage: sanitizeMessage(lockResult.message ?? 'synchronization lock unavailable'),
      freshness: state.freshness,
      lastGoodAvailable: state.lastGoodAvailable,
      lastGoodSnapshotId: state.lastGoodSnapshotId,
      warnings: [],
      lockPath: lockResult.lockPath,
    };
  }

  let importResult: IntelImportResult | null = null;
  let failureCode: string | null = null;
  let failureMessage: string | null = null;
  let status: ScheduledSourceStatus;
  try {
    importResult = await importSource({
      sourceId,
      store,
      ...(options.dryRun === undefined ? {} : { dryRun: options.dryRun }),
      ...(options.fixturePaths?.[sourceId] === undefined
        ? {}
        : { fixturePath: options.fixturePaths[sourceId] }),
      nowMs: startedAt,
    });
    status = statusFromImport(importResult);
    failureCode = importResult.errorCode;
    failureMessage = importResult.errorMessage;
  } catch (error) {
    /* The importer is contractually total, but an unexpected throw must stay
     * isolated to this source and must never prevent the other attempt. */
    status = 'FAILED';
    failureCode = 'RUNNER_ERROR';
    failureMessage = sanitizeMessage(error);
  } finally {
    await lockResult.handle.release();
  }

  const endedAt = now();
  const state = readPostAttemptState(store, sourceId, endedAt);
  const committed = importResult !== null && importResult.ok ? importResult : null;
  return {
    sourceId,
    status,
    startedAt,
    endedAt,
    durationMs: Math.max(0, endedAt - startedAt),
    snapshotId: committed?.snapshotId ?? null,
    artifactSha256: importResult?.artifactSha256 ?? null,
    artifactBytes: importResult?.artifactBytes ?? null,
    entryCount: state.entryCount,
    failureCode,
    failureMessage: failureMessage === null ? null : sanitizeMessage(failureMessage),
    freshness: state.freshness,
    lastGoodAvailable: state.lastGoodAvailable,
    lastGoodSnapshotId: state.lastGoodSnapshotId,
    warnings: importResult?.warnings.map((warning) => warning.code) ?? [],
    lockPath: lockResult.lockPath,
  };
}

/**
 * Run the complete scheduled synchronization. Sources are attempted strictly
 * in registry order, each with its own lock and its own result. An overall
 * failure (FAILED or LOCKED for any required source) returns `ok: false` but
 * never prevents the remaining sources from being attempted.
 */
export async function runScheduledSync(options: RunScheduledSyncOptions): Promise<ScheduledRunResult> {
  const now = options.now ?? Date.now;
  const runId = options.runId ?? randomUUID();
  const sourceIds = options.sourceIds ?? listIntelligenceSourceIds();
  const startedAt = now();
  const logger = options.logger;

  logger?.({
    event: 'run_start',
    runId,
    startedAt,
    databasePath: options.store.databasePath,
    sourceIds,
  });

  const sources: ScheduledSourceResult[] = [];
  for (const sourceId of sourceIds) {
    const result = await runScheduledSourceAttempt(sourceId, options, runId);
    sources.push(result);
    logger?.({
      event: 'source_result',
      runId,
      sourceId: result.sourceId,
      startedAt: result.startedAt,
      endedAt: result.endedAt,
      durationMs: result.durationMs,
      status: result.status,
      snapshotId: result.snapshotId,
      artifactSha256: result.artifactSha256,
      artifactBytes: result.artifactBytes,
      entryCount: result.entryCount,
      failureCode: result.failureCode,
      freshness: result.freshness,
      lastGoodAvailable: result.lastGoodAvailable,
      lastGoodSnapshotId: result.lastGoodSnapshotId,
      warnings: result.warnings,
    });
  }

  const endedAt = now();
  const failedSources = sources
    .filter((source) => source.status === 'FAILED' || source.status === 'LOCKED')
    .map((source) => source.sourceId);
  const ok = failedSources.length === 0;
  const result: ScheduledRunResult = {
    runId,
    startedAt,
    endedAt,
    durationMs: Math.max(0, endedAt - startedAt),
    databasePath: options.store.databasePath,
    sources,
    ok,
    failedSources,
  };
  logger?.({
    event: 'run_end',
    runId,
    startedAt,
    endedAt,
    durationMs: result.durationMs,
    ok,
    failedSources,
    statuses: sources.map((source) => ({ sourceId: source.sourceId, status: source.status })),
  });
  return result;
}
