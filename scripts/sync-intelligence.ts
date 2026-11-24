/**
 * [DESS] sync-intelligence CLI — the controlled, operator-driven entry point
 * for provenance-aware disposable intelligence ingestion (Phase 6B §11).
 *
 * An operator must execute synchronization EXPLICITLY. This script:
 *   - NEVER runs at application startup, in the verification path, or on a
 *     schedule (no timers, no background jobs);
 *   - requires NO HTTP API and NO credentials;
 *   - supports explicit source selection (one source or both), dry-run,
 *     offline fixture import, a freshness/status view, and clear import
 *     statistics with sanitized failure reports;
 *   - imports sources SEQUENTIALLY (bounded concurrency = 1) so one source's
 *     failure can never destroy another source's last-good snapshot.
 *
 * EVIDENCE ONLY (directive §3): imported entries never enter permanent
 * blocklists, temporary restrictions, risk scoring or verification outcomes.
 *
 * Usage:
 *   tsx scripts/sync-intelligence.ts [--db <path>] [--source fakefilter|sourcec|all]
 *                                    [--dry-run] [--fixture <path>] [--status] [--json]
 *
 * Exit codes: 0 = requested work completed (including warnings); 1 = at least
 * one import failed; 2 = usage error.
 */

import { resolve } from 'node:path';

import { LocalStore } from '../src/core/db/local-store';
import { runIntelSourceImport, type IntelImportResult } from '../src/core/sync/importer';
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
  'Usage: tsx scripts/sync-intelligence.ts [options]',
  '  --db <path>        SQLite database file (default: <project>/src/core/data/dess.sqlite)',
  '  --source <name>    fakefilter | sourcec | all (default: all)',
  '  --dry-run          validate everything, persist nothing',
  '  --fixture <path>   import a local artifact file instead of retrieving over the network',
  '  --status           print per-source snapshot freshness and exit (no import)',
  '  --json             machine-readable JSON output',
].join('\n');

export interface ParsedIntelCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly dbPath?: string;
  readonly sourceIds: readonly IntelSourceId[] | null;
  readonly dryRun: boolean;
  readonly fixturePath?: string;
  readonly statusOnly: boolean;
  readonly json: boolean;
}

/** Pure arg mapping (exported for tests): no I/O, no side effects. */
export function parseIntelCliArgs(argv: readonly string[]): ParsedIntelCliArgs {
  let dbPath: string | undefined;
  let sourceSpec = 'all';
  let dryRun = false;
  let fixturePath: string | undefined;
  let statusOnly = false;
  let json = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case '--db':
        dbPath = argv[(index += 1)];
        if (dbPath === undefined) return usage('missing value for --db');
        break;
      case '--source':
        sourceSpec = argv[(index += 1)];
        if (sourceSpec === undefined) return usage('missing value for --source');
        break;
      case '--dry-run':
        dryRun = true;
        break;
      case '--fixture':
        fixturePath = argv[(index += 1)];
        if (fixturePath === undefined) return usage('missing value for --fixture');
        break;
      case '--status':
        statusOnly = true;
        break;
      case '--json':
        json = true;
        break;
      default:
        return usage(`unknown argument "${arg ?? ''}"`);
    }
  }

  let sourceIds: readonly IntelSourceId[];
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
    dbPath: dbPath === undefined ? undefined : resolve(dbPath),
    sourceIds,
    dryRun,
    fixturePath: fixturePath === undefined ? undefined : resolve(fixturePath),
    statusOnly,
    json,
  };

  function usage(message: string): ParsedIntelCliArgs {
    return { ok: false, usage: message, sourceIds: null, dryRun: false, statusOnly: false, json: false };
  }
}

/** Imports the selected sources sequentially against one store. */
export async function importSelectedSources(
  sourceIds: readonly IntelSourceId[],
  store: LocalStore,
  options: { dryRun: boolean; fixturePath?: string; nowMs?: number },
): Promise<IntelImportResult[]> {
  const results: IntelImportResult[] = [];
  for (const sourceId of sourceIds) {
    // Sequential (bounded concurrency = 1): a source's failure can never
    // interfere with another source's import or last-good snapshot.
    results.push(
      await runIntelSourceImport({
        sourceId,
        store,
        dryRun: options.dryRun,
        fixturePath: options.fixturePath,
        nowMs: options.nowMs,
      }),
    );
  }
  return results;
}

export interface LockedSourceImportOutcome {
  readonly sourceId: IntelSourceId;
  /** null when the lock was not acquired (no importer call happened). */
  readonly result: IntelImportResult | null;
  readonly lockStatus: 'ACQUIRED' | 'BUSY' | 'UNAVAILABLE';
  readonly lockMessage: string | null;
}

/**
 * Operator-CLI execution: every source attempt is protected by the same
 * process-level source/database lock used by the scheduled runner. A busy lock
 * is reported as LOCKED and the remaining sources are still attempted.
 */
export async function importSelectedSourcesLocked(
  sourceIds: readonly IntelSourceId[],
  store: LocalStore,
  options: {
    dryRun: boolean;
    fixturePath?: string;
    nowMs?: number;
    lockRoot?: string;
    flockPath?: string;
    lockTimeoutMs?: number;
    importSource?: (options: {
      sourceId: IntelSourceId;
      store: LocalStore;
      dryRun?: boolean;
      fixturePath?: string;
      nowMs?: number;
    }) => Promise<IntelImportResult>;
  },
): Promise<LockedSourceImportOutcome[]> {
  const outcomes: LockedSourceImportOutcome[] = [];
  const importSource = options.importSource ?? runIntelSourceImport;
  for (const sourceId of sourceIds) {
    const lock = await acquireSyncLock({
      scope: 'source',
      databasePath: store.databasePath,
      sourceId,
      ...(options.lockRoot === undefined ? {} : { lockRoot: options.lockRoot }),
      ...(options.flockPath === undefined ? {} : { flockPath: options.flockPath }),
      ...(options.lockTimeoutMs === undefined ? {} : { timeoutMs: options.lockTimeoutMs }),
    });
    if (lock.status !== 'ACQUIRED' || lock.handle === null) {
      outcomes.push({
        sourceId,
        result: null,
        lockStatus: lock.status,
        lockMessage: lock.message,
      });
      continue;
    }
    try {
      const result = await importSource({
        sourceId,
        store,
        dryRun: options.dryRun,
        fixturePath: options.fixturePath,
        nowMs: options.nowMs,
      });
      outcomes.push({ sourceId, result, lockStatus: 'ACQUIRED', lockMessage: null });
    } finally {
      await lock.handle.release();
    }
  }
  return outcomes;
}

function printLockOutcome(outcome: LockedSourceImportOutcome): void {
  if (outcome.lockStatus === 'BUSY') {
    console.log(
      `${LOG_TAG} ${outcome.sourceId}: LOCKED — another manual or scheduled synchronization holds this source/database lock`,
    );
  } else if (outcome.lockStatus === 'UNAVAILABLE') {
    console.error(
      `${LOG_TAG} ${outcome.sourceId}: FAILED — LOCK_UNAVAILABLE: ${outcome.lockMessage ?? 'OS lock facility unavailable'}`,
    );
  }
}

function printResults(results: readonly IntelImportResult[]): void {
  for (const result of results) {
    const s = result.stats;
    const head = result.ok
      ? `${LOG_TAG} ${result.sourceId}: ${result.status.toUpperCase()}${result.dryRun ? ' (dry-run — nothing persisted)' : ''}`
      : `${LOG_TAG} ${result.sourceId}: FAILED — ${result.errorCode}: ${result.errorMessage ?? ''}`;
    console.log(head);
    console.log(
      `    parsed=${s.parsedCount} accepted=${s.acceptedCount} rejected=${s.rejectedCount} duplicates=${s.duplicateCount}` +
        (s.removedCount === null ? '' : ` | removed=${s.removedCount} added=${s.addedCount} continuing=${s.continuingCount}`) +
        (result.artifactSha256 === null ? '' : ` | sha256=${result.artifactSha256} bytes=${result.artifactBytes ?? 0}`),
    );
    for (const warning of result.warnings) {
      console.warn(`${LOG_TAG} WARNING ${result.sourceId} ${warning.code}: ${warning.message}`);
    }
  }
}

async function main(): Promise<number> {
  const parsed = parseIntelCliArgs(process.argv.slice(2));
  if (!parsed.ok) {
    console.error(`${LOG_TAG} ${parsed.usage}\n${USAGE_TEXT}`);
    return 2;
  }

  const store = new LocalStore(parsed.dbPath === undefined ? {} : { databasePath: parsed.dbPath });
  try {
    if (parsed.statusOnly) {
      const report = collectIntelligenceStatus(store, { nowMs: Date.now() });
      if (parsed.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`${LOG_TAG} database: ${report.databasePath}`);
        for (const entry of report.sources) {
          const lastSuccess =
            entry.lastSuccessAt === null
              ? 'never'
              : `${new Date(entry.lastSuccessAt).toISOString()} (age ${entry.lastGoodAgeHours} h)`;
          const lastAttempt =
            entry.lastAttemptedAt === null ? 'never' : new Date(entry.lastAttemptedAt).toISOString();
          const failure =
            entry.lastFailure === null
              ? 'none'
              : `${entry.lastFailure.code} at ${new Date(entry.lastFailure.at).toISOString()}`;
          console.log(
            `${LOG_TAG} ${entry.sourceId} (${entry.name}): ${entry.state}` +
              ` | entries=${entry.currentEntryCount}` +
              ` | lastSuccess=${lastSuccess}` +
              ` | lastAttempt=${lastAttempt}` +
              ` | snapshot=${entry.lastGoodSnapshotId ?? 'none'}` +
              ` | sha256=${entry.lastGoodSha256 ?? 'none'}` +
              ` | lastGood=${entry.lastGoodAvailable ? 'yes' : 'no'}` +
              ` | lastFailure=${failure}` +
              ` | independence=${entry.independenceState}` +
              ` | enforcement=${entry.enforcementEligibility}`,
          );
        }
        console.log(`${LOG_TAG} enforcement eligibility: INELIGIBLE for every source (evidence ledger only)`);
      }
      return 0;
    }

    const outcomes = await importSelectedSourcesLocked(parsed.sourceIds ?? [], store, {
      dryRun: parsed.dryRun,
      fixturePath: parsed.fixturePath,
    });
    const results = outcomes.flatMap((outcome) => (outcome.result === null ? [] : [outcome.result]));

    if (parsed.json) {
      console.log(
        JSON.stringify(
          {
            databasePath: store.databasePath,
            results,
            locked: outcomes
              .filter((outcome) => outcome.lockStatus !== 'ACQUIRED')
              .map((outcome) => ({
                sourceId: outcome.sourceId,
                lockStatus: outcome.lockStatus,
                message: outcome.lockMessage,
              })),
          },
          null,
          2,
        ),
      );
    } else {
      for (const outcome of outcomes) printLockOutcome(outcome);
      printResults(results);
    }
    return outcomes.every(
      (outcome) => outcome.lockStatus === 'ACQUIRED' && outcome.result?.ok === true,
    )
      ? 0
      : 1;
  } finally {
    store.close();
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
      console.error(`${LOG_TAG} unexpected failure:`, error);
      process.exitCode = 1;
    });
}
