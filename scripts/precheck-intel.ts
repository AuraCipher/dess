/**
 * [DESS] precheck-intel CLI — Phase 6G read-only live intelligence precheck.
 *
 *   npm run precheck:intel -- --domain example.com [--json] [--db <path>]
 *
 * This command answers ONE question for ONE exact hostname: does the
 * persisted Phase 6B evidence ledger currently carry an eligible claim from
 * the registry-selected sources (FakeFilter / Source C), and would ordinary
 * email verification therefore trigger the existing Phase-B investigation?
 *
 * It NEVER runs at startup, in the verification path, on a schedule or as a
 * feed synchronizer. It performs NO network request, NO DNS lookup, NO SMTP
 * probe and NO feed import, and it writes NO evidence, classifications,
 * restrictions or permanent-list entries. The output is EVIDENCE ONLY: a
 * source claim is a candidate investigation trigger, never proof of
 * disposability and never an enforcement decision. Permanent automatic
 * classification remains DISABLED (OD-02/OD-03 unresolved).
 *
 * Exit codes: 0 = precheck produced; 2 = usage error; 1 = unexpected failure.
 */

import { resolve } from 'node:path';

import { LocalStore } from '../src/core/db/local-store';
import {
  LiveIntelPrecheck,
  describeLivePrecheckSourceEligibility,
} from '../src/core/intel-precheck/precheck';
import type { IntelPrecheckResult } from '../src/core/intel-precheck/types';
import { validateSourceHostname } from '../src/core/sync/domain-validation';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: tsx scripts/precheck-intel.ts --domain <hostname> [options]',
  '  --domain <hostname>  exact hostname to precheck (required; no parent/root matching)',
  '  --db <path>          SQLite database file (default: <project>/src/core/data/dess.sqlite)',
  '  --json               machine-readable JSON output',
].join('\n');

export interface ParsedPrecheckCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly domain?: string;
  readonly dbPath?: string;
  readonly json: boolean;
}

function usage(message: string): ParsedPrecheckCliArgs {
  return { ok: false, usage: message, json: false };
}

/** Pure argument mapping (exported for tests): no I/O, no side effects. */
export function parsePrecheckCliArgs(argv: readonly string[]): ParsedPrecheckCliArgs {
  let dbPath: string | undefined;
  let domain: string | undefined;
  let json = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case '--db':
        dbPath = argv[(index += 1)];
        if (dbPath === undefined || dbPath.length === 0) return usage('missing value for --db');
        break;
      case '--domain':
        if (domain !== undefined) return usage('--domain may be provided only once');
        domain = argv[(index += 1)];
        if (domain === undefined || domain.length === 0) return usage('missing value for --domain');
        break;
      case '--json':
        json = true;
        break;
      default:
        return usage(`unknown argument "${arg ?? ''}"`);
    }
  }

  if (domain === undefined) return usage('missing required --domain');
  const validated = validateSourceHostname(domain);
  if (!validated.valid) return usage(`invalid --domain value: ${validated.errorCode}`);

  return {
    ok: true,
    usage: null,
    domain: validated.canonicalHostname,
    dbPath: dbPath === undefined ? undefined : resolve(dbPath),
    json,
  };
}

function formatAge(ageMs: number | null): string {
  if (ageMs === null) return 'never';
  return `${Math.round((ageMs / 3_600_000) * 10) / 10} h`;
}

function printHuman(result: IntelPrecheckResult): void {
  console.log(`${LOG_TAG} hostname: ${result.hostname ?? 'invalid'}`);
  console.log(
    `${LOG_TAG} state: ${result.state} ` +
      `eligibleCurrentClaim=${result.eligibleCurrentClaim} ` +
      `investigationTrigger=${result.triggerInvestigation} ` +
      `allSourcesAvailable=${result.allSourcesAvailable} ` +
      `freshnessWindow=${result.freshnessWindowMs / 3_600_000} h`,
  );
  for (const source of result.sources) {
    console.log(
      `${LOG_TAG}   ${source.sourceId} (${source.sourceName}; ${source.role}; ${source.qualification}; ` +
        `${source.enforcementEligibility}): state=${source.state} freshness=${source.freshness} ` +
        `lastGoodAge=${formatAge(source.lastGoodAgeMs)} ` +
        `activeSnapshot=${source.activeSnapshotId ?? 'none'} ` +
        `evidenceSnapshot=${source.evidenceSnapshotId ?? 'none'} ` +
        `independence=${source.independenceState}`,
    );
  }
  if (result.diagnostic !== null) console.log(`${LOG_TAG} diagnostic: ${result.diagnostic}`);
  console.log(
    `${LOG_TAG} evidence only: zero risk points, no classification, no enforcement, ` +
      `no blocklist/allowlist/restriction/outcome change`,
  );
  console.log(`${LOG_TAG} read-only precheck: no network, DNS, SMTP, sync or evidence mutation`);
}

async function main(): Promise<number> {
  const parsed = parsePrecheckCliArgs(process.argv.slice(2));
  if (!parsed.ok || parsed.domain === undefined) {
    console.error(`${LOG_TAG} ${parsed.usage}\n${USAGE_TEXT}`);
    return 2;
  }

  const store = new LocalStore(
    parsed.dbPath === undefined
      ? { autoSeedIfEmpty: false }
      : { databasePath: parsed.dbPath, autoSeedIfEmpty: false },
  );
  try {
    if (!parsed.json) {
      for (const source of describeLivePrecheckSourceEligibility()) {
        console.log(
          `${LOG_TAG} source ${source.descriptor.sourceId}: ` +
            `livePrecheckEligible=${source.eligible} (${source.basis})`,
        );
      }
    }
    const precheck = new LiveIntelPrecheck({ store });
    const result = precheck.check(parsed.domain);
    if (parsed.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printHuman(result);
    }
    return 0;
  } finally {
    store.close();
  }
}

if (require.main === module) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(`${LOG_TAG} precheck failed: ${error instanceof Error ? error.message : String(error)}`);
      process.exitCode = 1;
    });
}
