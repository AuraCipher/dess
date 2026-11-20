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
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  describeIndependenceFor,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: tsx scripts/sync-intelligence.ts [options]',
  '  --db <path>        SQLite database file (default: the LocalStore module default)',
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
      const now = Date.now();
      const status = listIntelligenceSourceIds().map((sourceId) => {
        const freshness = store.getSourceFreshness(sourceId);
        return {
          sourceId,
          state: freshness.state,
          lastAttemptedAt: freshness.lastAttemptedAt,
          lastSuccessAt: freshness.lastSuccessAt,
          lastGoodAgeHours: freshness.lastGoodAgeMs === null ? null : Math.round((freshness.lastGoodAgeMs / 3_600_000) * 10) / 10,
          lastGoodSnapshotId: freshness.lastGoodSnapshotId,
          lastGoodSha256: freshness.lastGoodSha256,
          lastAttemptFailed: freshness.lastAttemptFailed,
          lineageState: describeIndependenceFor(sourceId, listIntelligenceSourceIds()),
          enforcementEligibility: 'INELIGIBLE' as const,
        };
      });
      if (parsed.json) {
        console.log(JSON.stringify({ now, sources: status }, null, 2));
      } else {
        for (const entry of status) {
          console.log(
            `${LOG_TAG} ${entry.sourceId}: ${entry.state}` +
              (entry.lastSuccessAt === null ? '' : ` (last good: ${new Date(entry.lastSuccessAt).toISOString()}, age ${entry.lastGoodAgeHours} h)`) +
              (entry.lastAttemptFailed ? ' — last attempt FAILED, last-good evidence retained' : ''),
          );
        }
        console.log(`${LOG_TAG} enforcement eligibility: INELIGIBLE for every source (evidence ledger only)`);
      }
      return 0;
    }

    const results = await importSelectedSources(parsed.sourceIds ?? [], store, {
      dryRun: parsed.dryRun,
      fixturePath: parsed.fixturePath,
    });

    if (parsed.json) {
      console.log(JSON.stringify({ results }, null, 2));
    } else {
      printResults(results);
    }
    return results.every((result) => result.ok) ? 0 : 1;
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
