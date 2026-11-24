/**
 * [DESS] verify-intelligence CLI — explicit, operator-driven candidate-domain
 * verification (Phase 6C §9). Evidence only.
 *
 *   npm run verify:intel -- [options]
 *
 * This command NEVER runs at startup, in the verification path, or on a
 * schedule. It performs NO feed synchronization and NO HTTP request. DNS uses
 * the existing DnsIntel engine; SMTP uses the existing SmtpProber and stays
 * DISABLED unless the operator supplies BOTH `--smtp-probe` and a valid
 * `--helo` FQDN. Batches are bounded (default 25, max 500) and concurrency is
 * bounded (default 4, max 8).
 *
 * Exit codes: 0 = requested work completed; 1 = at least one assessment failed
 * or no candidate was selected for an actual run; 2 = usage error.
 */

import { resolve } from 'node:path';

import { LocalStore } from '../src/core/db/local-store';
import { DnsIntel } from '../src/core/engine/dns-intel';
import { SmtpProber, validateHeloDomain } from '../src/core/engine/smtp-prober';
import { toVerificationCandidate } from '../src/core/operator-input/assessment';
import { selectOperatorInputBatch } from '../src/core/operator-input/parser';
import { readOperatorInputFile, type OperatorInputFileResult } from '../src/core/operator-input/reader';
import {
  OPERATOR_INPUT_ORIGIN,
  type OperatorInputBatch,
  type OperatorInputStats,
} from '../src/core/operator-input/types';
import { validateSourceHostname } from '../src/core/sync/domain-validation';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';
import { runAssessmentBatch } from '../src/core/verify/assessment';
import { selectVerificationCandidates } from '../src/core/verify/candidate-selection';
import {
  MAX_CANDIDATE_LIMIT,
  type AssessmentBatchReport,
  type CandidateSelectionResult,
} from '../src/core/verify/types';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: tsx scripts/verify-intelligence.ts [options]',
  '  --db <path>        SQLite database file (default: <project>/src/core/data/dess.sqlite)',
  '  --source <name>    fakefilter | sourcec | all (default: all)',
  '  --domain <host>    assess ONE exact hostname listed in a current snapshot',
  '  --input-file <p>   read operator-supplied domains/emails (default: dry-run)',
  `  --limit <n>        candidate batch bound (default 25; max ${MAX_CANDIDATE_LIMIT})`,
  '  --offset <n>       skip the first n unique operator-input candidates (default 0)',
  '  --strict           reject the whole input when any record is invalid',
  '  --execute          actually assess the selected operator-input batch (explicit opt-in)',
  '  --dry-run          preview the selection only (no DNS, no SMTP, no persistence)',
  '  --smtp-probe       enable SMTP catch-all probing (requires --helo and --execute)',
  '  --helo <fqdn>      operator-owned HELO identity (required with --smtp-probe)',
  '  --status           show assessment freshness and exit (no network work)',
  '  --json             machine-readable JSON output',
].join('\n');

export interface ParsedVerifyCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly dbPath?: string;
  readonly sourceIds: readonly IntelSourceId[] | null;
  readonly domain?: string;
  readonly inputFile?: string;
  readonly inputMode: boolean;
  readonly offset: number;
  readonly strict: boolean;
  readonly execute: boolean;
  readonly limit: number;
  readonly dryRun: boolean;
  readonly smtpProbe: boolean;
  readonly heloDomain?: string;
  readonly statusOnly: boolean;
  readonly json: boolean;
}

function usage(message: string): ParsedVerifyCliArgs {
  return {
    ok: false,
    usage: message,
    sourceIds: null,
    inputMode: false,
    offset: 0,
    strict: false,
    execute: false,
    limit: 0,
    dryRun: false,
    smtpProbe: false,
    statusOnly: false,
    json: false,
  };
}

/** Pure argument mapping (exported for tests): no I/O, no side effects. */
export function parseVerifyCliArgs(argv: readonly string[]): ParsedVerifyCliArgs {
  let dbPath: string | undefined;
  let sourceSpec = 'all';
  let sourceProvided = false;
  let domain: string | undefined;
  let inputFile: string | undefined;
  let offset = 0;
  let offsetProvided = false;
  let strict = false;
  let execute = false;
  let limit = 25;
  let limitProvided = false;
  let dryRunProvided = false;
  let dryRun = false;
  let smtpProbe = false;
  let heloDomain: string | undefined;
  let heloProvided = false;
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
        sourceProvided = true;
        sourceSpec = argv[(index += 1)] ?? '';
        if (sourceSpec.length === 0) return usage('missing value for --source');
        break;
      case '--domain':
        domain = argv[(index += 1)];
        if (domain === undefined) return usage('missing value for --domain');
        break;
      case '--input-file':
        inputFile = argv[(index += 1)];
        if (inputFile === undefined || inputFile.trim().length === 0) {
          return usage('missing value for --input-file');
        }
        break;
      case '--offset': {
        const raw = argv[(index += 1)];
        if (raw === undefined) return usage('missing value for --offset');
        if (!/^[0-9]+$/.test(raw)) return usage('--offset must be a non-negative integer');
        offset = Number.parseInt(raw, 10);
        if (!Number.isSafeInteger(offset)) return usage('--offset is too large');
        offsetProvided = true;
        break;
      }
      case '--strict':
        strict = true;
        break;
      case '--execute':
        execute = true;
        break;
      case '--limit': {
        const raw = argv[(index += 1)];
        if (raw === undefined) return usage('missing value for --limit');
        if (!/^[0-9]+$/.test(raw)) return usage('--limit must be a positive integer');
        limit = Number.parseInt(raw, 10);
        limitProvided = true;
        break;
      }
      case '--dry-run':
        dryRunProvided = true;
        dryRun = true;
        break;
      case '--smtp-probe':
        smtpProbe = true;
        break;
      case '--helo':
        heloProvided = true;
        heloDomain = argv[(index += 1)];
        if (heloDomain === undefined) return usage('missing value for --helo');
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
  if (limit > MAX_CANDIDATE_LIMIT) {
    return usage(`--limit must not exceed ${MAX_CANDIDATE_LIMIT} candidates`);
  }

  const inputMode = inputFile !== undefined;
  if (inputMode) {
    if (sourceProvided) return usage('--input-file cannot be combined with --source');
    if (domain !== undefined) return usage('--input-file cannot be combined with --domain');
    if (statusOnly) return usage('--input-file cannot be combined with --status');
    if (execute && dryRunProvided) {
      return usage('--dry-run and --execute are mutually exclusive');
    }
    if (execute) {
      dryRun = false;
    } else {
      // SAFE DEFAULT: operator input is parsed and previewed only.
      dryRun = true;
      if (smtpProbe || heloProvided) {
        return usage('--smtp-probe requires explicit --execute for operator-input assessment');
      }
    }
  } else {
    if (strict) return usage('--strict requires --input-file');
    if (offsetProvided) return usage('--offset requires --input-file');
    if (execute) return usage('--execute requires --input-file');
  }

  if (statusOnly) {
    if (dryRun) return usage('--status cannot be combined with --dry-run');
    if (smtpProbe || heloProvided) return usage('--status cannot be combined with SMTP options');
    if (limitProvided) return usage('--status cannot be combined with --limit');
    if (sourceProvided) return usage('--status cannot be combined with --source');
  }
  if (dryRun && (smtpProbe || heloProvided)) {
    return usage('--dry-run performs no DNS/SMTP work and cannot be combined with SMTP options');
  }
  if (smtpProbe && !heloProvided) {
    return usage('--smtp-probe requires an explicit --helo <fqdn>');
  }
  if (!smtpProbe && heloProvided) {
    return usage('--helo is only valid together with --smtp-probe');
  }
  if (heloDomain !== undefined) {
    const checked = validateHeloDomain(heloDomain);
    if (!checked.valid) return usage(`invalid --helo value: ${checked.reason}`);
  }
  if (domain !== undefined && limitProvided) {
    return usage('--domain selects one exact hostname and cannot be combined with --limit');
  }
  if (domain !== undefined) {
    const validated = validateSourceHostname(domain);
    if (!validated.valid) return usage(`invalid --domain value: ${validated.errorCode}`);
  }

  return {
    ok: true,
    usage: null,
    dbPath: dbPath === undefined ? undefined : resolve(dbPath),
    sourceIds: inputMode ? [] : sourceIds,
    domain,
    inputFile: inputFile === undefined ? undefined : resolve(inputFile),
    inputMode,
    offset,
    strict,
    execute,
    limit,
    dryRun,
    smtpProbe,
    heloDomain,
    statusOnly,
    json,
  };
}

function formatAge(ageMs: number | null): string {
  if (ageMs === null) return 'never';
  return `${Math.round((ageMs / 3_600_000) * 10) / 10} h`;
}

function printSelection(selection: CandidateSelectionResult): void {
  for (const source of selection.sources) {
    console.log(
      `${LOG_TAG} ${source.sourceId} (${source.role}, ${source.qualification}): ` +
        (source.activeSnapshotId === null
          ? 'NO ACTIVE SNAPSHOT'
          : `snapshot=${source.activeSnapshotId} retrieved=${new Date(source.activeSnapshotRetrievedAt ?? 0).toISOString()} current=${source.currentEvidenceCount}`),
    );
    if (source.inconsistentEvidenceCount > 0) {
      console.warn(
        `${LOG_TAG} WARNING ${source.sourceId}: ${source.inconsistentEvidenceCount} current evidence rows do not match the active snapshot; excluded`,
      );
    }
  }
  console.log(
    `${LOG_TAG} selected ${selection.selectedCount} of ${selection.availableCount} candidate(s)` +
      (selection.truncatedCount > 0
        ? ` — ${selection.truncatedCount} not selected by the explicit --limit bound`
        : ''),
  );
}

function reportSummary(report: AssessmentBatchReport): string {
  return (
    `assessed=${report.attempted} succeeded=${report.succeeded} failed=${report.failed} ` +
    `dnsUnavailable=${report.dnsUnavailable} mailPresent=${report.mailInfrastructurePresent} ` +
    `nullMx=${report.nullMx} noMail=${report.noMailInfrastructure} ` +
    `smtpProbed=${report.smtpProbed} catchAllConfirmed=${report.smtpCatchAllConfirmed} ` +
    `unprocessed=${report.unprocessed}`
  );
}

function operatorStatsText(stats: OperatorInputStats): string {
  return (
    `detected=${stats.totalRecordsDetected} validDomains=${stats.validDomainRecords} ` +
    `validEmails=${stats.validEmailRecords} unique=${stats.uniqueCandidateDomains} ` +
    `duplicateDomains=${stats.duplicateDomainRecords} duplicateEmails=${stats.duplicateEmailRecords} ` +
    `emailDerived=${stats.emailDerivedCandidateDomains} invalid=${stats.invalidRecords} ` +
    `unsupported=${stats.unsupportedRecords} rejected=${stats.rejectedRecords} ` +
    `ipLiterals=${stats.rejectedIpLiterals} urls=${stats.rejectedUrls} ` +
    `wildcards=${stats.rejectedWildcards} publicSuffixes=${stats.rejectedPublicSuffixes} ` +
    `blankLines=${stats.blankLines} comments=${stats.commentLines}`
  );
}

function printOperatorDiagnostics(result: OperatorInputFileResult): void {
  for (const error of result.errors) {
    const location =
      error.line === null ? `record ${error.record}` : `record ${error.record} (line ${error.line})`;
    console.warn(`${LOG_TAG} rejected ${location}: ${error.errorCode}`);
  }
  if (result.stats.errorDetailsTruncated) {
    console.warn(`${LOG_TAG} additional rejected records omitted from diagnostics (counts remain complete)`);
  }
}

function operatorInputPayload(
  parsed: ParsedVerifyCliArgs,
  result: OperatorInputFileResult,
  batch: OperatorInputBatch | null,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    mode: 'operator-input',
    origin: OPERATOR_INPUT_ORIGIN,
    dryRun: parsed.dryRun,
    inputFile: result.filePath,
    fileBytes: result.fileBytes,
    format: result.format,
    strict: result.strict,
    stats: result.stats,
    errors: result.errors,
    fatalError: result.fatalError,
  };
  if (batch !== null) {
    payload.batch = {
      availableCount: batch.availableCount,
      selectedCount: batch.selectedCount,
      offset: batch.offset,
      limit: batch.limit,
      remainingCount: batch.remainingCount,
    };
    payload.candidates = batch.selected;
  }
  return payload;
}

/**
 * Operator-input mode. DRY-RUN (the default) never constructs LocalStore and
 * performs no DNS/SMTP/DB work. Execution only starts after explicit
 * `--execute`, with a non-empty selected batch, and uses the EXISTING Phase 6C
 * assessment engine with its bounded concurrency.
 */
async function runOperatorInputMode(parsed: ParsedVerifyCliArgs): Promise<number> {
  const result = readOperatorInputFile(parsed.inputFile!, { strict: parsed.strict });
  const batch = result.ok
    ? selectOperatorInputBatch(result.candidates, { offset: parsed.offset, limit: parsed.limit })
    : null;

  if (!result.ok) {
    if (parsed.json) {
      console.log(JSON.stringify(operatorInputPayload(parsed, result, batch), null, 2));
    } else {
      console.error(
        `${LOG_TAG} operator input rejected: ${result.fatalError?.code ?? 'UNKNOWN'} — ` +
          `${result.fatalError?.message ?? 'unsupported input'}`,
      );
      console.log(`${LOG_TAG} input: ${result.filePath} (${result.fileBytes ?? 'unknown'} bytes)`);
      console.log(`${LOG_TAG} records: ${operatorStatsText(result.stats)}`);
      printOperatorDiagnostics(result);
      console.log(`${LOG_TAG} no DNS, SMTP or database work was started`);
    }
    return 2;
  }

  if (batch === null) return 2; // defensive; result.ok implies a batch

  if (parsed.dryRun) {
    if (parsed.json) {
      console.log(JSON.stringify(operatorInputPayload(parsed, result, batch), null, 2));
    } else {
      console.log(
        `${LOG_TAG} operator input: ${result.filePath} (${result.fileBytes ?? 'unknown'} bytes, format=${result.format})`,
      );
      console.log(`${LOG_TAG} records: ${operatorStatsText(result.stats)}`);
      printOperatorDiagnostics(result);
      console.log(
        `${LOG_TAG} batch: available=${batch.availableCount} selected=${batch.selectedCount} ` +
          `offset=${batch.offset} limit=${batch.limit} remaining=${batch.remainingCount}`,
      );
      for (const candidate of batch.selected) {
        console.log(
          `${LOG_TAG} candidate ${candidate.canonicalHostname} (registrable=${candidate.registrableDomain}` +
            `${candidate.emailDerived ? ', email-derived hostname only' : ''})`,
        );
      }
      console.log(
        `${LOG_TAG} email records were used for domain extraction only; local parts were discarded, ` +
          `nothing was persisted, and no DNS/SMTP work was performed (dry-run)`,
      );
    }
    return 0;
  }

  if (batch.selectedCount === 0) {
    const message =
      batch.availableCount === 0
        ? 'no valid candidates — nothing was assessed'
        : `offset ${batch.offset} is beyond the ${batch.availableCount} available candidate(s) — nothing was assessed`;
    if (parsed.json) {
      console.log(JSON.stringify({ ...operatorInputPayload(parsed, result, batch), error: message }, null, 2));
    } else {
      console.error(`${LOG_TAG} ${message}`);
    }
    return 1;
  }

  const store = new LocalStore(parsed.dbPath === undefined ? {} : { databasePath: parsed.dbPath });
  let dns: DnsIntel | null = null;
  let smtp: SmtpProber | null = null;
  const abortController = new AbortController();
  const onSignal = (signal: NodeJS.Signals): void => {
    if (abortController.signal.aborted) return;
    abortController.abort();
    console.error(`${LOG_TAG} ${signal} received — no new candidates will start; in-flight assessments will finish`);
  };
  const sigint = (): void => onSignal('SIGINT');
  const sigterm = (): void => onSignal('SIGTERM');

  try {
    dns = new DnsIntel({ diagnostics: (message) => console.error(message) });
    if (parsed.smtpProbe) {
      smtp = new SmtpProber({
        enableSmtpProbe: true,
        smtpHeloDomain: parsed.heloDomain,
        diagnostics: (message) => console.error(message),
      });
    }

    if (!parsed.json) {
      console.log(`${LOG_TAG} records: ${operatorStatsText(result.stats)}`);
      printOperatorDiagnostics(result);
      console.log(
        `${LOG_TAG} batch: available=${batch.availableCount} selected=${batch.selectedCount} ` +
          `offset=${batch.offset} limit=${batch.limit} remaining=${batch.remainingCount}`,
      );
      console.log(
        `${LOG_TAG} operator candidates are technical assessment subjects only ` +
          `(${OPERATOR_INPUT_ORIGIN}); they are not an external intelligence source`,
      );
    }

    process.once('SIGINT', sigint);
    process.once('SIGTERM', sigterm);

    const report = await runAssessmentBatch(batch.selected.map(toVerificationCandidate), {
      store,
      dns,
      smtp,
      smtpProbe: parsed.smtpProbe,
      smtpHeloDomain: parsed.heloDomain,
      signal: abortController.signal,
    });

    if (parsed.json) {
      console.log(
        JSON.stringify(
          { ...operatorInputPayload(parsed, result, batch), candidates: undefined, report },
          null,
          2,
        ),
      );
    } else {
      for (const assessment of report.results) {
        const head = assessment.persisted
          ? `${LOG_TAG} ${assessment.candidate.canonicalHostname}: ${assessment.outcomes.join(', ')} [assessment ${assessment.assessmentId}]`
          : `${LOG_TAG} ${assessment.candidate.canonicalHostname}: NOT PERSISTED — ${assessment.errorCode ?? 'unknown error'}`;
        console.log(head);
        if (!assessment.success) {
          console.warn(
            `${LOG_TAG} ${assessment.candidate.canonicalHostname}: ${assessment.errorCode ?? 'FAILED'} — ${assessment.errorMessage ?? 'unspecified failure'}`,
          );
        }
      }
      console.log(`${LOG_TAG} batch: ${reportSummary(report)}`);
      console.log(`${LOG_TAG} evidence only: no blocklist/allowlist/restriction/scoring/outcome was changed`);
    }

    return report.failed > 0 || report.unprocessed > 0 ? 1 : 0;
  } finally {
    process.removeListener('SIGINT', sigint);
    process.removeListener('SIGTERM', sigterm);
    if (smtp !== null) smtp.close();
    if (dns !== null) dns.close();
    store.close();
  }
}

async function main(): Promise<number> {
  const parsed = parseVerifyCliArgs(process.argv.slice(2));
  if (!parsed.ok) {
    console.error(`${LOG_TAG} ${parsed.usage}\n${USAGE_TEXT}`);
    return 2;
  }

  if (parsed.inputMode) {
    return runOperatorInputMode(parsed);
  }

  const store = new LocalStore(parsed.dbPath === undefined ? {} : { databasePath: parsed.dbPath });
  let dns: DnsIntel | null = null;
  let smtp: SmtpProber | null = null;
  const abortController = new AbortController();
  const onSignal = (signal: NodeJS.Signals): void => {
    if (abortController.signal.aborted) return;
    abortController.abort();
    console.error(`${LOG_TAG} ${signal} received — no new candidates will start; in-flight assessments will finish`);
  };
  const sigint = (): void => onSignal('SIGINT');
  const sigterm = (): void => onSignal('SIGTERM');

  try {
    if (parsed.statusOnly) {
      const now = Date.now();
      if (parsed.domain !== undefined) {
        const freshness = store.getDomainAssessmentFreshness(parsed.domain, { nowMs: now });
        if (parsed.json) {
          console.log(JSON.stringify({ now, freshness }, null, 2));
        } else {
          console.log(
            `${LOG_TAG} ${freshness.hostname}: ${freshness.state} — last attempt=${
              freshness.lastAttemptedAt === null ? 'never' : new Date(freshness.lastAttemptedAt).toISOString()
            }, last good age=${formatAge(freshness.lastGoodAgeMs)}` +
              (freshness.lastAttemptFailed ? ' (latest attempt FAILED; prior successful history retained)' : ''),
          );
        }
      } else {
        const summary = store.getDomainAssessmentStatusSummary({ nowMs: now });
        if (parsed.json) {
          console.log(JSON.stringify({ summary }, null, 2));
        } else {
          console.log(
            `${LOG_TAG} assessments: total=${summary.totalAssessments} succeeded=${summary.successfulAssessments} ` +
              `failed=${summary.failedAssessments} hostnames=${summary.assessedHostnames} ` +
              `fresh=${summary.fresh} stale=${summary.stale} failedHostnames=${summary.failed} ` +
              `window=${summary.windowMs / 3_600_000} h (operational indicator only)`,
          );
        }
      }
      return 0;
    }

    const selection = selectVerificationCandidates({
      store,
      sourceIds: parsed.sourceIds ?? [],
      domain: parsed.domain,
      limit: parsed.limit,
    });
    printSelection(selection);

    if (parsed.dryRun) {
      if (parsed.json) {
        console.log(JSON.stringify({ dryRun: true, selection }, null, 2));
      } else {
        for (const candidate of selection.candidates) {
          console.log(`${LOG_TAG} candidate ${candidate.canonicalHostname} (registrable=${candidate.registrableDomain})`);
        }
        console.log(`${LOG_TAG} dry-run complete — no DNS, no SMTP, nothing persisted`);
      }
      return 0;
    }

    if (selection.selectedCount === 0) {
      console.error(`${LOG_TAG} no candidates selected — nothing was assessed`);
      return 1;
    }

    dns = new DnsIntel({ diagnostics: (message) => console.error(message) });
    if (parsed.smtpProbe) {
      smtp = new SmtpProber({
        enableSmtpProbe: true,
        smtpHeloDomain: parsed.heloDomain,
        diagnostics: (message) => console.error(message),
      });
    }

    process.once('SIGINT', sigint);
    process.once('SIGTERM', sigterm);

    const report = await runAssessmentBatch(selection.candidates, {
      store,
      dns,
      smtp,
      smtpProbe: parsed.smtpProbe,
      smtpHeloDomain: parsed.heloDomain,
      signal: abortController.signal,
    });

    if (parsed.json) {
      console.log(JSON.stringify({ selection, report }, null, 2));
    } else {
      for (const result of report.results) {
        const head = result.persisted
          ? `${LOG_TAG} ${result.candidate.canonicalHostname}: ${result.outcomes.join(', ')} [assessment ${result.assessmentId}]`
          : `${LOG_TAG} ${result.candidate.canonicalHostname}: NOT PERSISTED — ${result.errorCode ?? 'unknown error'}`;
        console.log(head);
        if (!result.success) {
          console.warn(
            `${LOG_TAG} ${result.candidate.canonicalHostname}: ${result.errorCode ?? 'FAILED'} — ${result.errorMessage ?? 'unspecified failure'}`,
          );
        }
      }
      console.log(`${LOG_TAG} batch: ${reportSummary(report)}`);
      console.log(`${LOG_TAG} evidence only: no blocklist/allowlist/restriction/scoring/outcome was changed`);
    }

    return report.failed > 0 || report.unprocessed > 0 ? 1 : 0;
  } finally {
    process.removeListener('SIGINT', sigint);
    process.removeListener('SIGTERM', sigterm);
    if (smtp !== null) smtp.close();
    if (dns !== null) dns.close();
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
