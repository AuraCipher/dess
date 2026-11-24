/**
 * [DESS] reconcile-intelligence CLI — Phase 6D read-only evidence
 * reconciliation and classification-readiness report.
 *
 *   npm run reconcile:intel -- [options]
 *
 * This command NEVER runs at startup, in the verification path, or on a
 * schedule. It performs NO network request, NO DNS lookup, NO SMTP probe and
 * NO feed synchronization, and it writes NOTHING: the report is derived only
 * from persisted source snapshots/evidence, registry lineage and DESS-owned
 * assessment history. Permanent classification remains DISABLED.
 *
 * Exit codes: 0 = report generated; 2 = usage error; 1 = unexpected failure.
 */

import { resolve } from 'node:path';

import { LocalStore } from '../src/core/db/local-store';
import { validateSourceHostname } from '../src/core/sync/domain-validation';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';
import {
  buildReconciliationReport,
  buildReconciliationStatus,
} from '../src/core/reconcile/reconcile';
import {
  DEFAULT_RECONCILE_LIMIT,
  MAX_RECONCILE_LIMIT,
  type DomainReconciliation,
  type ReconciliationReport,
  type ReconciliationStatusReport,
} from '../src/core/reconcile/types';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: tsx scripts/reconcile-intelligence.ts [options]',
  '  --db <path>          SQLite database file (default: <project>/src/core/data/dess.sqlite)',
  '  --source <name>      fakefilter | sourcec | all (default: all)',
  '  --domain <host>      reconcile ONE exact hostname (even when never listed)',
  `  --limit <n>          bounded batch size (default ${DEFAULT_RECONCILE_LIMIT}; max ${MAX_RECONCILE_LIMIT})`,
  '  --include-withdrawn  include hostnames that exist only in withdrawn history',
  '  --status             show source/assessment status and exit (no hostname report)',
  '  --json               machine-readable JSON output',
].join('\n');

export interface ParsedReconcileCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly dbPath?: string;
  readonly sourceIds: readonly IntelSourceId[] | null;
  readonly domain?: string;
  readonly limit: number;
  readonly includeWithdrawn: boolean;
  readonly statusOnly: boolean;
  readonly json: boolean;
}

function usage(message: string): ParsedReconcileCliArgs {
  return {
    ok: false,
    usage: message,
    sourceIds: null,
    limit: DEFAULT_RECONCILE_LIMIT,
    includeWithdrawn: false,
    statusOnly: false,
    json: false,
  };
}

/** Pure argument mapping (exported for tests): no I/O, no side effects. */
export function parseReconcileCliArgs(argv: readonly string[]): ParsedReconcileCliArgs {
  let dbPath: string | undefined;
  let sourceSpec = 'all';
  let domain: string | undefined;
  let limit = DEFAULT_RECONCILE_LIMIT;
  let limitProvided = false;
  let includeWithdrawn = false;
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
        sourceSpec = argv[(index += 1)] ?? '';
        if (sourceSpec.length === 0) return usage('missing value for --source');
        break;
      case '--domain':
        domain = argv[(index += 1)];
        if (domain === undefined) return usage('missing value for --domain');
        break;
      case '--limit': {
        const raw = argv[(index += 1)];
        if (raw === undefined) return usage('missing value for --limit');
        if (!/^[0-9]+$/.test(raw)) return usage('--limit must be a positive integer');
        limit = Number.parseInt(raw, 10);
        limitProvided = true;
        break;
      }
      case '--include-withdrawn':
        includeWithdrawn = true;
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

  if (limit <= 0) return usage('--limit must be a positive integer');
  if (limit > MAX_RECONCILE_LIMIT) {
    return usage(`--limit must not exceed ${MAX_RECONCILE_LIMIT} hostnames`);
  }
  if (domain !== undefined) {
    const validated = validateSourceHostname(domain);
    if (!validated.valid) return usage(`invalid --domain value: ${validated.errorCode}`);
  }
  if (statusOnly) {
    if (domain !== undefined) return usage('--status cannot be combined with --domain');
    if (limitProvided) return usage('--status cannot be combined with --limit');
    if (includeWithdrawn) return usage('--status cannot be combined with --include-withdrawn');
  }
  if (domain !== undefined && limitProvided) {
    return usage('--domain selects one exact hostname and cannot be combined with --limit');
  }

  return {
    ok: true,
    usage: null,
    dbPath: dbPath === undefined ? undefined : resolve(dbPath),
    sourceIds,
    domain,
    limit,
    includeWithdrawn,
    statusOnly,
    json,
  };
}

function formatAge(ageMs: number | null): string {
  if (ageMs === null) return 'never';
  return `${Math.round((ageMs / 3_600_000) * 10) / 10} h`;
}

function printStatus(report: ReconciliationStatusReport): void {
  for (const source of report.sources) {
    console.log(
      `${LOG_TAG} ${source.sourceId} (${source.role}, ${source.qualification}, ${source.enforcementEligibility}): ` +
        `freshness=${source.freshness.state} lastGoodAge=${formatAge(source.freshness.lastGoodAgeMs)} ` +
        `active=${source.activeSnapshot?.snapshotId ?? 'none'} current=${source.currentEvidenceCount} ` +
        `knownHostnames=${source.knownHostnameCount} withdrawnOnly=${source.withdrawnHostnameCount} ` +
        `independence=${source.independenceState}`,
    );
  }
  const assessments = report.assessments;
  console.log(
    `${LOG_TAG} assessments: total=${assessments.totalAssessments} succeeded=${assessments.successfulAssessments} ` +
      `failed=${assessments.failedAssessments} hostnames=${assessments.assessedHostnames} ` +
      `fresh=${assessments.fresh} stale=${assessments.stale} failedHostnames=${assessments.failed} ` +
      `window=${assessments.windowMs / 3_600_000} h`,
  );
  console.log(
    `${LOG_TAG} classification readiness: ${report.classificationReadiness.state} ` +
      `(${report.classificationReadiness.reasons.join(', ')})`,
  );
  console.log(`${LOG_TAG} read-only status: no network, DNS, SMTP, sync or evidence mutation`);
}

function printDomain(domain: DomainReconciliation): void {
  console.log(`${LOG_TAG} ${domain.canonicalHostname}: ${domain.evidenceSummary}`);
  for (const claim of domain.sourceClaims) {
    console.log(
      `${LOG_TAG}   ${claim.sourceId} claim=${claim.claimState} presence=${claim.claimPresence} ` +
        `freshness=${claim.freshness.state} independence=${claim.independenceState} ` +
        `episodes=${claim.evidenceEpisodes.length} withdrawals=${claim.withdrawnEpisodeCount} ` +
        `reappearances=${claim.reappearanceCount}`,
    );
  }
  const observation = domain.observations;
  console.log(
    `${LOG_TAG}   DESS observation: availability=${observation.availability} ` +
      `freshness=${observation.freshness.state} ` +
      `mail=${observation.latestSuccessful?.mailInfrastructure ?? 'NONE'} ` +
      `dns=${observation.latestSuccessful?.dnsStatus ?? 'NONE'} ` +
      `catchAll=${observation.latestSuccessful?.catchAll ?? 'NONE'} ` +
      `changes=${observation.observationChanges.length}`,
  );
  if (domain.evidenceGaps.length > 0) {
    console.log(
      `${LOG_TAG}   gaps: ${domain.evidenceGaps.map((gap) => gap.code).join(', ')}`,
    );
  }
  console.log(
    `${LOG_TAG}   classification readiness: ${domain.classificationReadiness.state} ` +
      `(${domain.classificationReadiness.reasons.join(', ')})`,
  );
}

function printReport(report: ReconciliationReport): void {
  for (const source of report.sources) {
    console.log(
      `${LOG_TAG} ${source.sourceId} (${source.role}, ${source.qualification}): ` +
        `freshness=${source.freshness.state} lastGoodAge=${formatAge(source.freshness.lastGoodAgeMs)} ` +
        `active=${source.activeSnapshot?.snapshotId ?? 'none'} current=${source.currentEvidenceCount} ` +
        `independence=${source.independenceState}`,
    );
  }
  console.log(
    `${LOG_TAG} selected ${report.selection.selectedCount} of ${report.selection.availableCount} exact hostname(s)` +
      (report.selection.truncatedCount > 0
        ? ` — ${report.selection.truncatedCount} not selected by the explicit --limit bound`
        : '') +
      (report.selection.includeWithdrawn ? ' (withdrawn history included)' : ''),
  );
  for (const domain of report.domains) printDomain(domain);
  console.log(
    `${LOG_TAG} summary: domains=${report.totals.domainCount} ` +
      `current=${report.totals.currentClaimDomainCount} historical=${report.totals.historicalEvidenceDomainCount} ` +
      `noEvidence=${report.totals.noSourceEvidenceDomainCount} unavailable=${report.totals.unavailableEvidenceDomainCount} ` +
      `classificationUnavailable=${report.totals.classificationUnavailableDomainCount}`,
  );
  console.log(
    `${LOG_TAG} evidence only: no classification, no enforcement, no blocklist/allowlist/restriction/outcome change`,
  );
  console.log(`${LOG_TAG} read-only reconciliation: no network, DNS, SMTP, sync or evidence mutation`);
}

async function main(): Promise<number> {
  const parsed = parseReconcileCliArgs(process.argv.slice(2));
  if (!parsed.ok) {
    console.error(`${LOG_TAG} ${parsed.usage}\n${USAGE_TEXT}`);
    return 2;
  }

  const store = new LocalStore(
    parsed.dbPath === undefined
      ? { autoSeedIfEmpty: false }
      : { databasePath: parsed.dbPath, autoSeedIfEmpty: false },
  );
  try {
    const nowMs = Date.now();
    if (parsed.statusOnly) {
      const status = buildReconciliationStatus({
        store,
        sourceIds: parsed.sourceIds ?? [],
        nowMs,
      });
      if (parsed.json) console.log(JSON.stringify({ status }, null, 2));
      else printStatus(status);
      return 0;
    }

    const report = buildReconciliationReport({
      store,
      sourceIds: parsed.sourceIds ?? [],
      domain: parsed.domain,
      limit: parsed.limit,
      includeWithdrawn: parsed.includeWithdrawn,
      nowMs,
    });
    if (parsed.json) console.log(JSON.stringify({ report }, null, 2));
    else printReport(report);
    return 0;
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
