/**
 * [DESS] scheduled-sync-intelligence.ts — one-shot scheduled/manual runner
 * entry point (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * The systemd user timer executes the COMPILED form of this script:
 *
 *   node <project>/dist/scripts/scheduled-sync-intelligence.js
 *
 * It resolves the canonical database path independently of the current
 * working directory, takes a run-level lock, then calls the existing importer
 * once per selected registry source through `runScheduledSync`. It never
 * starts the HTTP API, never verifies email, never touches MaxMind and never
 * enables anything.
 *
 * Usage:
 *   tsx scripts/scheduled-sync-intelligence.ts [--db <path>]
 *       [--source all|fakefilter|sourcec] [--fixture <path>] [--json]
 *
 * Exit codes: 0 = every required source succeeded/unchanged; 1 = any source
 * failed, was locked, or the run could not start; 2 = usage error.
 */

import { randomUUID } from 'node:crypto';

import { LocalStore } from '../src/core/db/local-store';
import {
  prepareDatabaseParent,
  resolveDatabasePath,
} from '../src/core/db/database-path';
import {
  runScheduledSync,
  type ScheduledRunResult,
  type ScheduledSyncLogEvent,
  type ScheduledSourceResult,
} from '../src/core/sync/scheduled-sync';
import { collectIntelligenceStatus } from '../src/core/sync/status';
import { acquireSyncLock } from '../src/core/sync/sync-lock';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: tsx scripts/scheduled-sync-intelligence.ts [options]',
  '  --db <path>        SQLite database file (default: canonical project database)',
  '  --source <name>    fakefilter | sourcec | all (default: all)',
  '  --fixture <path>   offline artifact for exactly one selected source (testing/manual)',
  '  --json             print the final run summary as pretty JSON',
].join('\n');

export interface ParsedScheduledCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly dbPath?: string;
  readonly sourceIds: readonly IntelSourceId[];
  readonly fixturePath?: string;
  readonly json: boolean;
}

function usage(message: string): ParsedScheduledCliArgs {
  return {
    ok: false,
    usage: message,
    sourceIds: listIntelligenceSourceIds(),
    json: false,
  };
}

/** Pure argument mapping (exported for tests): no I/O, no side effects. */
export function parseScheduledCliArgs(argv: readonly string[]): ParsedScheduledCliArgs {
  let dbPath: string | undefined;
  let sourceSpec = 'all';
  let fixturePath: string | undefined;
  let json = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case '--db':
        dbPath = argv[(index += 1)];
        if (dbPath === undefined || dbPath.length === 0) return usage('missing value for --db');
        break;
      case '--source':
        sourceSpec = argv[(index += 1)] ?? '';
        if (sourceSpec.length === 0) return usage('missing value for --source');
        break;
      case '--fixture':
        fixturePath = argv[(index += 1)];
        if (fixturePath === undefined || fixturePath.length === 0) {
          return usage('missing value for --fixture');
        }
        break;
      case '--json':
        json = true;
        break;
      default:
        return usage(`unknown argument "${arg ?? ''}"`);
    }
  }

  let sourceIds: IntelSourceId[];
  switch (sourceSpec) {
    case 'all':
      sourceIds = [...listIntelligenceSourceIds()];
      break;
    case 'fakefilter':
      sourceIds = [FAKEFILTER_SOURCE_ID];
      break;
    case 'sourcec':
    case 'source-c':
      sourceIds = [SOURCEC_SOURCE_ID];
      break;
    case 'DESS-SRC-002':
    case 'DESS-SRC-003':
      sourceIds = [sourceSpec as IntelSourceId];
      break;
    default:
      return usage(`unknown source "${sourceSpec}" (expected fakefilter | sourcec | all)`);
  }
  if (fixturePath !== undefined && sourceIds.length !== 1) {
    return usage('--fixture applies to exactly one selected source, not "all"');
  }
  return {
    ok: true,
    usage: null,
    ...(dbPath === undefined ? {} : { dbPath }),
    sourceIds,
    ...(fixturePath === undefined ? {} : { fixturePath }),
    json,
  };
}

function emit(event: ScheduledSyncLogEvent): void {
  console.log(JSON.stringify(event));
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Structured, sanitized fallback when the run lock itself is unavailable. */
function lockedRunResult(
  runId: string,
  databasePath: string,
  sourceIds: readonly IntelSourceId[],
  now: number,
  reason: string,
): ScheduledRunResult {
  const statuses: ScheduledSourceResult[] = sourceIds.map((sourceId) => ({
    sourceId,
    status: 'LOCKED',
    startedAt: now,
    endedAt: now,
    durationMs: 0,
    snapshotId: null,
    artifactSha256: null,
    artifactBytes: null,
    entryCount: null,
    failureCode: 'RUN_LOCKED',
    failureMessage: reason,
    freshness: null,
    lastGoodAvailable: false,
    lastGoodSnapshotId: null,
    warnings: [],
    lockPath: null,
  }));
  return {
    runId,
    startedAt: now,
    endedAt: now,
    durationMs: 0,
    databasePath,
    sources: statuses,
    ok: false,
    failedSources: [...sourceIds],
  };
}

async function main(): Promise<number> {
  const parsed = parseScheduledCliArgs(process.argv.slice(2));
  if (!parsed.ok) {
    console.error(`${LOG_TAG} ${parsed.usage}\n${USAGE_TEXT}`);
    return 2;
  }

  let databasePath: string;
  try {
    databasePath = resolveDatabasePath(parsed.dbPath);
    if (parsed.dbPath !== undefined) {
      /* Explicit paths must be usable now; the canonical default may create
       * its own project data directory. */
      prepareDatabaseParent(databasePath);
    }
  } catch (error) {
    console.error(`${LOG_TAG} database path rejected: ${messageOf(error)}`);
    return 1;
  }

  const runId = randomUUID();
  const lock = await acquireSyncLock({ scope: 'run', databasePath });
  if (lock.status !== 'ACQUIRED' || lock.handle === null) {
    const now = Date.now();
    const reason = lock.message ?? 'another scheduled synchronization already holds the run lock';
    const result = lockedRunResult(runId, databasePath, parsed.sourceIds, now, reason);
    emit({
      event: 'run_start',
      runId,
      startedAt: now,
      databasePath,
      sourceIds: parsed.sourceIds,
    });
    for (const source of result.sources) {
      emit({
        event: 'source_result',
        runId,
        sourceId: source.sourceId,
        startedAt: source.startedAt,
        endedAt: source.endedAt,
        durationMs: source.durationMs,
        status: source.status,
        snapshotId: null,
        artifactSha256: null,
        artifactBytes: null,
        entryCount: null,
        failureCode: source.failureCode,
        freshness: null,
        lastGoodAvailable: false,
        lastGoodSnapshotId: null,
        warnings: [],
      });
    }
    console.error(`${LOG_TAG} run ${runId} LOCKED: ${reason}`);
    return 1;
  }

  try {
    /* Read-only status is safe after the run lock: no source import has begun
     * in this process yet. A brand-new database is created canonically, never
     * in the shell's working directory. */
    const store = new LocalStore({ databasePath });
    try {
      const sourceStatuses = collectIntelligenceStatus(store, {
        sourceIds: parsed.sourceIds,
      });
      for (const source of sourceStatuses.sources) {
        console.log(
          `${LOG_TAG} pre-run ${source.sourceId}: state=${source.state} entries=${source.currentEntryCount} lastGood=${source.lastGoodAvailable}`,
        );
      }
      const result = await runScheduledSync({
        store,
        sourceIds: parsed.sourceIds,
        runId,
        ...(parsed.fixturePath === undefined
          ? {}
          : { fixturePaths: { [parsed.sourceIds[0]]: parsed.fixturePath } }),
        logger: emit,
      });
      if (parsed.json) {
        console.log(JSON.stringify(result, null, 2));
      }
      console.log(
        `${LOG_TAG} run ${result.runId} ${result.ok ? 'OK' : 'FAILED'} ` +
          `duration=${result.durationMs}ms database=${result.databasePath} ` +
          `sources=${result.sources.map((source) => `${source.sourceId}:${source.status}`).join(',')}`,
      );
      return result.ok ? 0 : 1;
    } finally {
      store.close();
    }
  } catch (error) {
    console.error(`${LOG_TAG} run ${runId} failed: ${messageOf(error)}`);
    return 1;
  } finally {
    await lock.handle.release();
  }
}

/* CLI entry (only when executed directly; never on import from tests). */
const invokedDirectly = typeof require !== 'undefined' && require.main === module;
if (invokedDirectly) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(`${LOG_TAG} unexpected failure: ${messageOf(error)}`);
      process.exitCode = 1;
    });
}
