/**
 * [DESS] verify-intel-batch CLI — resumable, checkpointed assessment campaigns
 * (Phase 6I §8.25).
 *
 *   npm run verify:intel:batch -- [options]
 *
 * Orchestration only: source/operator candidate freezing reuses Phase 6C/6F,
 * DNS reuses the existing DnsIntel engine, and assessments reuse the existing
 * Phase 6C engine. SMTP is structurally unavailable here; the explicit
 * single/batch Phase 6C command remains the only SMTP entry point.
 *
 * SAFE DEFAULT: without `--execute` this command only previews a selection or
 * reads persistent campaign progress. It performs no DNS, creates no campaign,
 * applies no schema (read-only connections) and writes no database row.
 *
 * Exit codes: 0 = requested work succeeded; 1 = campaign finished with failed
 * items / orchestration failure; 2 = usage, input or campaign-state error;
 * 130 = SIGINT/SIGTERM interrupted the run after checkpoints were persisted and
 * the campaign was marked PAUSED (resume it explicitly).
 */

import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

import {
  DEFAULT_DATABASE_PATH,
  LocalStore,
  MAX_CAMPAIGN_ITEMS,
  type AssessmentCampaignProgress,
} from '../src/core/db/local-store';
import { DnsIntel } from '../src/core/engine/dns-intel';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';
import { projectCampaignFreshness } from '../src/core/verify/batch/freshness';
import {
  APPROVED_MANIFEST_APPROVAL,
  APPROVED_REVIEW_SHA256,
  loadApprovedManifest,
  type ManifestApproval,
} from '../src/core/verify/batch/manifest';
import {
  createManifestBoundCampaign,
  inspectManifestCampaign,
  type ManifestCampaignInspection,
} from '../src/core/verify/batch/manifest-campaign';
import { runAssessmentCampaign } from '../src/core/verify/batch/runner';
import {
  MAX_SAMPLE_SIZE,
  SAMPLE_EXCLUSION_REASONS,
  planSampleFromStore,
  type SamplePlanManifest,
  type SampleScope,
} from '../src/core/verify/batch/sample-plan';
import {
  selectCampaignOperatorCandidates,
  selectCampaignSourceCandidates,
} from '../src/core/verify/batch/selection';
import {
  CAMPAIGN_INTERRUPTED_EXIT_CODE,
  DEFAULT_CAMPAIGN_CONCURRENCY,
  DEFAULT_CAMPAIGN_LIMIT,
  type CampaignFreshnessProjection,
  type CampaignOperatorFileReport,
  type CampaignSelection,
} from '../src/core/verify/batch/types';
import { VerificationUsageError } from '../src/core/verify/errors';
import type { VerificationDnsInspector } from '../src/core/verify/types';

const LOG_TAG = '[DESS]';

const USAGE_TEXT = [
  'Usage: npm run verify:intel:batch -- [options]',
  '  --db <path>          SQLite database file (default: <project>/src/core/data/dess.sqlite)',
  '  --source <name>      NEW campaign: sourcec (default) | fakefilter | all',
  '  --input-file <path>  NEW campaign: operator-supplied domains/emails (not an external source)',
  `  --limit <n>          NEW campaign candidate bound (default ${DEFAULT_CAMPAIGN_LIMIT}; max ${MAX_CAMPAIGN_ITEMS})`,
  '  --all                NEW campaign: freeze every available candidate (explicit)',
  '  --force-reassess     NEW campaign: assess even when a fresh assessment exists',
  '  --execute            create/resume the campaign and perform DNS work',
  '  --resume <id>        preview (no --execute) or resume an existing campaign',
  '  --retry-failed       with --resume: explicitly reset FAILED items (bounded, no automatic retry)',
  '  --status <id>        read-only persistent progress for one campaign',
  '  --dry-run            explicit preview (the default)',
  '  --json               machine-readable JSON output',
  '',
  'Frozen manifest (Phase 6M.2, mutually exclusive with all other input modes):',
  `  --manifest <path>    approved Phase 6L.4 manifest (SHA-256 ${APPROVED_MANIFEST_APPROVAL.sha256.slice(0, 16)}…)`,
  '  --create-campaign    with --manifest: persist ONE READY campaign + 100 items',
  '                       (no runner, claims, DNS, SMTP or assessments)',
  '                       Execution requires separate operator authorization.',
  '',
  'Auditable sample plan (Phase 6L.2, PREVIEW ONLY — never creates a campaign):',
  `  --sample-size <n>    eligible candidates to select (max ${MAX_SAMPLE_SIZE})`,
  '  --sample-seed <s>    required with --sample-size; preserved verbatim',
  '  --sample-scope <s>   all (default) | root | exact; an explicit view, no inference',
  '                       Excludes previously assessed hostnames and reports every',
  '                       exclusion by reason. Cannot be combined with --execute.',
  '',
  'SMTP is unavailable in bulk campaigns. Freshness reuse is 24 h and never',
  'applies to a failed latest attempt. Exit 130 means interrupted and PAUSED.',
].join('\n');

export type BatchSourceSpec = 'sourcec' | 'fakefilter' | 'all';

/** Opt-in auditable sample plan; preview only, never a campaign request. */
export interface SampleCliOptions {
  readonly size: number;
  readonly seed: string;
  readonly scope: SampleScope;
}

export interface ParsedBatchCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly dbPath?: string;
  readonly sourceSpec: BatchSourceSpec;
  readonly sourceIds: readonly IntelSourceId[];
  readonly inputFile?: string;
  readonly inputMode: boolean;
  /** Candidate bound for a NEW campaign; null means explicit `--all`. */
  readonly limit: number | null;
  readonly all: boolean;
  readonly limitProvided: boolean;
  readonly execute: boolean;
  readonly dryRun: boolean;
  /** Non-null only when the operator requested an auditable sample plan. */
  readonly sample: SampleCliOptions | null;
  /** Frozen Phase 6M.2 manifest path (mutually exclusive with other modes). */
  readonly manifestPath?: string;
  /** Explicit READY campaign materialization for --manifest (never executes). */
  readonly createCampaign: boolean;
  readonly resumeId?: string;
  readonly statusId?: string;
  readonly retryFailed: boolean;
  readonly forceReassess: boolean;
  readonly json: boolean;
}

function usage(message: string): ParsedBatchCliArgs {
  return {
    ok: false,
    usage: message,
    sourceSpec: 'sourcec',
    sourceIds: [],
    inputMode: false,
    limit: DEFAULT_CAMPAIGN_LIMIT,
    all: false,
    limitProvided: false,
    execute: false,
    dryRun: true,
    sample: null,
    createCampaign: false,
    retryFailed: false,
    forceReassess: false,
    json: false,
  };
}

function sourceIdsFor(spec: BatchSourceSpec): readonly IntelSourceId[] {
  switch (spec) {
    case 'fakefilter':
      return [FAKEFILTER_SOURCE_ID];
    case 'sourcec':
      return [SOURCEC_SOURCE_ID];
    case 'all':
      return [...listIntelligenceSourceIds()];
  }
}

function requireCampaignId(value: string | undefined): string | null {
  if (value === undefined || value.trim().length === 0) return null;
  if (value.length > 128) return null;
  return value;
}

/**
 * Pure argument mapping (exported for tests): no I/O, no side effects.
 *
 * A NEW campaign defaults to Source C, the supporting feed that carries the
 * existing 10,400-domain dataset. `--source all` remains available explicitly.
 * `--all` is required to freeze more than the bounded default.
 */
export function parseBatchCliArgs(argv: readonly string[]): ParsedBatchCliArgs {
  let dbPath: string | undefined;
  let sourceSpec: BatchSourceSpec = 'sourcec';
  let sourceProvided = false;
  let inputFile: string | undefined;
  let limit: number | null = DEFAULT_CAMPAIGN_LIMIT;
  let limitProvided = false;
  let all = false;
  let execute = false;
  let dryRunProvided = false;
  let resumeId: string | undefined;
  let statusId: string | undefined;
  let retryFailed = false;
  let forceReassess = false;
  let json = false;
  let sampleSize: number | null = null;
  let sampleSeed: string | undefined;
  let sampleScope: SampleScope = 'all';
  let sampleScopeProvided = false;
  let manifestPath: string | undefined;
  let createCampaign = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case '--db':
        dbPath = argv[(index += 1)];
        if (dbPath === undefined || dbPath.trim().length === 0) return usage('missing value for --db');
        break;
      case '--source': {
        const raw = argv[(index += 1)];
        if (raw === undefined || raw.length === 0) return usage('missing value for --source');
        sourceProvided = true;
        switch (raw) {
          case 'sourcec':
          case 'source-c':
            sourceSpec = 'sourcec';
            break;
          case 'fakefilter':
            sourceSpec = 'fakefilter';
            break;
          case 'all':
            sourceSpec = 'all';
            break;
          default:
            return usage(`unknown source "${raw}" (expected sourcec | fakefilter | all)`);
        }
        break;
      }
      case '--input-file':
        inputFile = argv[(index += 1)];
        if (inputFile === undefined || inputFile.trim().length === 0) {
          return usage('missing value for --input-file');
        }
        break;
      case '--limit': {
        const raw = argv[(index += 1)];
        if (raw === undefined) return usage('missing value for --limit');
        if (!/^[0-9]+$/.test(raw)) return usage('--limit must be a positive integer');
        const parsed = Number.parseInt(raw, 10);
        if (!Number.isSafeInteger(parsed) || parsed <= 0) {
          return usage('--limit must be a positive integer');
        }
        if (parsed > MAX_CAMPAIGN_ITEMS) {
          return usage(`--limit must not exceed ${MAX_CAMPAIGN_ITEMS} campaign candidates`);
        }
        limit = parsed;
        limitProvided = true;
        break;
      }
      case '--all':
        all = true;
        limit = null;
        break;
      case '--execute':
        execute = true;
        break;
      case '--dry-run':
        dryRunProvided = true;
        break;
      case '--resume':
        resumeId = requireCampaignId(argv[(index += 1)]) ?? undefined;
        if (resumeId === undefined) return usage('missing or invalid value for --resume');
        break;
      case '--status':
        statusId = requireCampaignId(argv[(index += 1)]) ?? undefined;
        if (statusId === undefined) return usage('missing or invalid value for --status');
        break;
      case '--retry-failed':
        retryFailed = true;
        break;
      case '--force-reassess':
        forceReassess = true;
        break;
      case '--json':
        json = true;
        break;
      case '--sample-size': {
        const raw = argv[(index += 1)];
        if (raw === undefined) return usage('missing value for --sample-size');
        if (!/^[0-9]+$/.test(raw)) return usage('--sample-size must be a positive integer');
        const parsed = Number.parseInt(raw, 10);
        if (!Number.isSafeInteger(parsed) || parsed <= 0) {
          return usage('--sample-size must be a positive integer');
        }
        if (parsed > MAX_SAMPLE_SIZE) {
          return usage(`--sample-size must not exceed ${MAX_SAMPLE_SIZE} candidates`);
        }
        sampleSize = parsed;
        break;
      }
      case '--sample-seed': {
        const raw = argv[(index += 1)];
        if (raw === undefined || raw.trim().length === 0) {
          return usage('missing value for --sample-seed');
        }
        sampleSeed = raw;
        break;
      }
      case '--sample-scope': {
        const raw = argv[(index += 1)];
        if (raw === undefined || raw.length === 0) return usage('missing value for --sample-scope');
        sampleScopeProvided = true;
        switch (raw) {
          case 'all':
            sampleScope = 'all';
            break;
          case 'root':
          case 'root-domain':
          case 'root_domain':
            sampleScope = 'root_domain';
            break;
          case 'exact':
          case 'exact-host':
          case 'exact_host':
            sampleScope = 'exact_host';
            break;
          default:
            return usage(`unknown sample scope "${raw}" (expected all | root | exact)`);
        }
        break;
      }
      case '--manifest': {
        const raw = argv[(index += 1)];
        if (raw === undefined || raw.trim().length === 0) return usage('missing value for --manifest');
        manifestPath = raw;
        break;
      }
      case '--create-campaign':
        createCampaign = true;
        break;
      default:
        return usage(`unknown argument "${arg ?? ''}"`);
    }
  }

  if (manifestPath !== undefined) {
    if (execute) {
      return usage(
        '--manifest cannot be combined with --execute; --create-campaign only materializes READY items and execution requires separate authorization',
      );
    }
    const conflicting = [
      sourceProvided ? '--source' : null,
      inputFile !== undefined ? '--input-file' : null,
      limitProvided ? '--limit' : null,
      all ? '--all' : null,
      sampleSize !== null || sampleSeed !== undefined || sampleScopeProvided ? '--sample-*' : null,
      resumeId !== undefined ? '--resume' : null,
      statusId !== undefined ? '--status' : null,
      retryFailed ? '--retry-failed' : null,
      forceReassess ? '--force-reassess' : null,
      dryRunProvided ? '--dry-run' : null,
    ].filter((flag): flag is string => flag !== null);
    if (conflicting.length > 0) {
      return usage(`--manifest is mutually exclusive with ${conflicting.join(', ')}`);
    }
  } else if (createCampaign) {
    return usage('--create-campaign requires --manifest');
  }

  if (execute && dryRunProvided) {
    return usage('--dry-run and --execute are mutually exclusive');
  }
  if (limitProvided && all) {
    return usage('--limit and --all are mutually exclusive');
  }
  if (inputFile !== undefined && sourceProvided) {
    return usage('--input-file cannot be combined with --source');
  }
  if (retryFailed && resumeId === undefined) {
    return usage('--retry-failed requires an existing campaign (--resume <id>)');
  }
  if (resumeId !== undefined && statusId !== undefined) {
    return usage('--resume and --status are mutually exclusive');
  }

  const sampleRequested = sampleSize !== null || sampleSeed !== undefined || sampleScopeProvided;
  if (sampleRequested) {
    if (sampleSize === null) return usage('--sample-size is required for an auditable sample plan');
    if (sampleSeed === undefined) return usage('--sample-seed is required for an auditable sample plan');
    if (execute) return usage('sample planning is preview-only and cannot be combined with --execute');
    if (retryFailed) return usage('sample planning cannot be combined with --retry-failed');
    if (resumeId !== undefined) return usage('sample planning cannot be combined with --resume');
    if (statusId !== undefined) return usage('sample planning cannot be combined with --status');
    if (forceReassess) {
      return usage('sample planning excludes previously assessed hostnames; --force-reassess is contradictory');
    }
    if (inputFile !== undefined) return usage('sample planning reads source snapshots and cannot use --input-file');
    if (limitProvided || all) {
      return usage('sample planning uses --sample-size; it cannot be combined with --limit/--all');
    }
  }

  if (statusId !== undefined) {
    if (execute) return usage('--status is read-only and cannot be combined with --execute');
    if (resumeId !== undefined) return usage('--status cannot be combined with --resume');
    if (retryFailed) return usage('--status cannot be combined with --retry-failed');
    if (forceReassess) return usage('--status cannot be combined with --force-reassess');
    if (sourceProvided) return usage('--status cannot be combined with --source');
    if (inputFile !== undefined) return usage('--status cannot be combined with --input-file');
    if (limitProvided || all) return usage('--status cannot be combined with selection bounds');
    if (dryRunProvided) return usage('--status cannot be combined with --dry-run');
  }

  if (resumeId !== undefined) {
    if (sourceProvided) return usage('--resume uses the FROZEN campaign candidates and cannot change --source');
    if (inputFile !== undefined) return usage('--resume uses the FROZEN campaign candidates and cannot add --input-file');
    if (limitProvided || all) return usage('--resume uses the FROZEN campaign candidates and cannot change selection bounds');
    if (forceReassess) {
      return usage('--force-reassess creates a NEW campaign; it cannot override a frozen campaign');
    }
    if (dryRunProvided && execute) return usage('--dry-run and --execute are mutually exclusive');
  }

  return {
    ok: true,
    usage: null,
    dbPath: dbPath === undefined ? undefined : resolve(dbPath),
    sourceSpec,
    sourceIds: inputFile === undefined ? sourceIdsFor(sourceSpec) : [],
    inputFile: inputFile === undefined ? undefined : resolve(inputFile),
    inputMode: inputFile !== undefined,
    limit,
    all,
    limitProvided,
    execute,
    dryRun: !execute,
    sample: sampleRequested
      ? { size: sampleSize!, seed: sampleSeed!, scope: sampleScope }
      : null,
    manifestPath: manifestPath === undefined ? undefined : resolve(manifestPath),
    createCampaign,
    resumeId,
    statusId,
    retryFailed,
    forceReassess,
    json,
  };
}

/* ------------------------------------------------------------------ */
/* Output helpers                                                      */
/* ------------------------------------------------------------------ */

export interface BatchCliIo {
  out(line: string): void;
  err(line: string): void;
}

const defaultIo: BatchCliIo = {
  out: (line) => console.log(line),
  err: (line) => console.error(line),
};

type BatchDns = VerificationDnsInspector & { close?: () => void };

export interface BatchCliDependencies {
  readonly io?: BatchCliIo;
  readonly clock?: () => number;
  readonly campaignIdFactory?: (nowMs: number) => string;
  readonly createDns?: () => BatchDns;
  /** External cooperative-shutdown signal (entrypoint installs SIGINT/SIGTERM). */
  readonly signal?: AbortSignal;
  /** Test/observability hook; the runner calls it after every checkpoint. */
  readonly onProgress?: (progress: AssessmentCampaignProgress) => void;
  /**
   * Deterministic fixture seam for offline tests ONLY. The production CLI
   * entrypoint never supplies this; authorization remains pinned in code.
   */
  readonly manifestApproval?: ManifestApproval;
}

function formatElapsed(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${Math.round(ms / 100) / 10} s`;
  if (ms < 3_600_000) return `${Math.round(ms / 6000) / 10} min`;
  return `${Math.round(ms / 360_000) / 10} h`;
}

function progressText(progress: AssessmentCampaignProgress): string {
  const snapshots =
    progress.sourceSnapshotIds.length === 0 ? 'none' : progress.sourceSnapshotIds.join(',');
  return (
    `${LOG_TAG} campaign ${progress.campaignId} [${progress.status}] origin=${progress.origin} ` +
    `total=${progress.totalItems} pending=${progress.pending} inProgress=${progress.inProgress} ` +
    `completed=${progress.completed} failed=${progress.failed} skippedFresh=${progress.skippedFresh} ` +
    `activeLeases=${progress.activeLeases} expiredLeases=${progress.expiredLeases} ` +
    `elapsed=${formatElapsed(progress.elapsedMs)} latestFailure=${progress.latestFailureCode ?? 'none'} ` +
    `retryGeneration=${progress.retryGeneration} forceReassess=${progress.forceReassess} ` +
    `snapshots=${snapshots}`
  );
}

function printProgress(progress: AssessmentCampaignProgress, io: BatchCliIo): void {
  io.out(progressText(progress));
}

function selectionSummary(selection: CampaignSelection): Record<string, unknown> {
  const sampleLimit = 20;
  return {
    origin: selection.origin,
    availableCount: selection.availableCount,
    selectedCount: selection.selectedCount,
    truncatedCount: selection.truncatedCount,
    selectionLimit: selection.selectionLimit,
    sourceIds: selection.sourceIds,
    sourceSnapshotIds: selection.sourceSnapshotIds,
    inputFileSha256: selection.inputFileSha256,
    inputFilePath: selection.inputFilePath,
    inputFileBytes: selection.inputFileBytes,
    domain: selection.domain,
    sourceStatuses: selection.sourceStatuses,
    sampleCandidates: selection.candidates.slice(0, sampleLimit).map((candidate) => ({
      canonicalHostname: candidate.canonicalHostname,
      registrableDomain: candidate.registrableDomain,
      sourceIds: candidate.sourceIds,
      sourceSnapshotIds: candidate.sourceSnapshotIds,
      lineageState: candidate.lineageState,
    })),
    sampleCandidatesTruncated: Math.max(0, selection.selectedCount - sampleLimit),
  };
}

function freshnessSummary(
  freshness: CampaignFreshnessProjection | null,
): Record<string, unknown> | null {
  if (freshness === null) return null;
  return {
    checkedAt: freshness.nowMs,
    freshnessWindowMs: freshness.freshnessWindowMs,
    forceReassess: freshness.forceReassess,
    total: freshness.total,
    freshCount: freshness.freshCount,
    staleCount: freshness.staleCount,
    neverAssessedCount: freshness.neverAssessedCount,
    failedCount: freshness.failedCount,
    eligibleToSkipCount: freshness.eligibleToSkipCount,
  };
}

function operatorFilePayload(file: CampaignOperatorFileReport): Record<string, unknown> {
  return {
    filePath: file.filePath,
    fileBytes: file.fileBytes,
    fileSha256: file.fileSha256,
    format: file.format,
    stats: file.stats,
    errors: file.errors,
    fatalError: file.fatalError,
    strict: file.strict,
    strictRejected: file.strictRejected,
  };
}

function printSelectionPreview(
  selection: CampaignSelection,
  freshness: CampaignFreshnessProjection | null,
  io: BatchCliIo,
): void {
  io.out(
    `${LOG_TAG} origin=${selection.origin} available=${selection.availableCount} ` +
      `selected=${selection.selectedCount} truncated=${selection.truncatedCount} ` +
      `limit=${selection.selectionLimit === null ? 'all' : selection.selectionLimit}`,
  );
  if (selection.sourceSnapshotIds.length > 0) {
    io.out(`${LOG_TAG} frozen snapshots: ${selection.sourceSnapshotIds.join(', ')}`);
  }
  if (selection.inputFilePath !== null) {
    io.out(
      `${LOG_TAG} operator input: ${selection.inputFilePath} ` +
        `(${selection.inputFileBytes ?? 'unknown'} bytes, sha256=${selection.inputFileSha256 ?? 'unknown'})`,
    );
    io.out(
      `${LOG_TAG} operator candidates are technical assessment subjects only; ` +
        'no source identity, snapshot or independence claim was created',
    );
  }
  if (freshness !== null) {
    io.out(
      `${LOG_TAG} freshness (${freshness.freshnessWindowMs / 3_600_000} h): fresh=${freshness.freshCount} ` +
        `stale=${freshness.staleCount} never=${freshness.neverAssessedCount} failed=${freshness.failedCount} ` +
        `wouldSkip=${freshness.eligibleToSkipCount}` +
        (freshness.forceReassess ? ' (--force-reassess disables reuse)' : ''),
    );
  } else {
    io.out(`${LOG_TAG} freshness: not checked (no existing database; no database was created)`);
  }
  for (const candidate of selection.candidates.slice(0, 20)) {
    io.out(`${LOG_TAG} candidate ${candidate.canonicalHostname}`);
  }
  if (selection.selectedCount > 20) {
    io.out(`${LOG_TAG} ... ${selection.selectedCount - 20} more candidate(s) not printed`);
  }
  io.out(
    `${LOG_TAG} dry-run preview only — no campaign, no DNS, no SMTP, no database write; ` +
      'add --execute to create and run this campaign',
  );
}

function errorText(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function databasePathFor(parsed: ParsedBatchCliArgs): string {
  return resolve(parsed.dbPath ?? DEFAULT_DATABASE_PATH);
}

function requireExistingDatabase(dbPath: string): void {
  if (!existsSync(dbPath)) {
    throw new VerificationUsageError(
      'DATABASE_NOT_FOUND',
      `database "${dbPath}" does not exist; run an explicit source synchronization/import first (this command never imports evidence)`,
    );
  }
}

function openReadOnly(dbPath: string): LocalStore {
  requireExistingDatabase(dbPath);
  return new LocalStore({
    databasePath: dbPath,
    autoSeedIfEmpty: false,
    readonly: true,
  });
}

function openWritable(dbPath: string): LocalStore {
  return new LocalStore({
    databasePath: dbPath,
    autoSeedIfEmpty: false,
    // A campaign must never purge verification logs or velocity observations
    // as an unrelated open-time side effect (Phase 6I isolation rule).
    maintenance: false,
  });
}

function newCampaignId(nowMs: number): string {
  const stamp = new Date(nowMs).toISOString().replace(/[-:.TZ]/g, '');
  return `campaign-${stamp}-${randomBytes(6).toString('hex')}`;
}

function manifestSummaryPayload(inspection: ManifestCampaignInspection): Record<string, unknown> {
  const { manifest, existingCampaign, freshness, subjects } = inspection;
  return {
    manifest: {
      path: manifest.manifestPath,
      sidecarPath: manifest.sidecarPath,
      sha256: manifest.sha256,
      bytes: manifest.bytes,
      manifestFingerprint: manifest.manifestFingerprint,
      schemaVersion: manifest.schemaVersion,
      phase: manifest.phase,
      generationTimestampMs: manifest.generationTimestampMs,
      reviewedArtifactSha256: APPROVED_REVIEW_SHA256,
      source: manifest.source,
      sampling: manifest.sampling,
      selectedCount: manifest.selectedCount,
      selectedKindCounts: manifest.selectedKindCounts,
      sourceIsolation: manifest.sourceIsolation,
      warnings: manifest.warnings,
      policyNotes: manifest.policyNotes,
      limitations: manifest.limitations,
    },
    snapshotFreshness: freshness,
    existingCampaign:
      existingCampaign === null
        ? null
        : {
            campaignId: existingCampaign.campaignId,
            status: existingCampaign.status,
            manifestSha256: existingCampaign.manifestSha256,
            selectedCount: existingCampaign.selectedCount,
          },
    sampleSubjects: subjects.slice(0, 10).map((subject) => ({
      hostname: subject.candidate.hostname,
      subjectKind: subject.candidate.subjectKind,
      evidenceRef: subject.evidenceRef,
      snapshotId: subject.candidate.snapshotId,
    })),
    sampleSubjectsTruncated: Math.max(0, subjects.length - 10),
  };
}

async function runManifestPreview(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const clock = deps.clock ?? Date.now;
  const dbPath = databasePathFor(parsed);
  requireExistingDatabase(dbPath);
  // Pure byte/sidecar/schema validation before any database connection.
  const loaded = loadApprovedManifest(parsed.manifestPath!, {
    approval: deps.manifestApproval,
  });
  const store = openReadOnly(dbPath);
  try {
    const inspection = inspectManifestCampaign(store, loaded, { nowMs: clock() });
    const payload = {
      mode: 'manifest-preview',
      execute: false,
      createCampaign: false,
      databasePath: dbPath,
      ...manifestSummaryPayload(inspection),
      action: inspection.existingCampaign === null ? 'would-create-ready-campaign' : 'idempotent-existing-campaign',
      executionAuthorized: false,
      sideEffects: 'none',
    };
    if (parsed.json) {
      io.out(JSON.stringify(payload, null, 2));
    } else {
      const m = inspection.manifest;
      io.out(
        `${LOG_TAG} manifest ${m.sha256} (${m.bytes} bytes, fingerprint=${m.manifestFingerprint})`,
      );
      io.out(
        `${LOG_TAG} frozen source=${m.source.sourceId} snapshot=${m.source.snapshotId} ` +
          `artifact=${m.source.artifactSha256} seed=${m.sampling.seed} scope=${m.sampling.scope}`,
      );
      io.out(
        `${LOG_TAG} exact subjects=${inspection.subjects.length} ` +
          `root_domain=${m.selectedKindCounts.root_domain} exact_host=${m.selectedKindCounts.exact_host} ` +
          `exclusions=${m.sampling.exclusionCount} warnings=${m.warnings.length}`,
      );
      io.out(
        `${LOG_TAG} frozen snapshot freshness=${inspection.freshness.state} ` +
          `age=${(inspection.freshness.ageMs / 3_600_000).toFixed(2)}h ` +
          `window=${(inspection.freshness.windowMs / 3_600_000).toFixed(0)}h`,
      );
      io.out(
        `${LOG_TAG} ${payload.action}` +
          (inspection.existingCampaign === null
            ? ' if --create-campaign is explicitly authorized'
            : ` (campaign ${inspection.existingCampaign.campaignId} already materialized)`),
      );
      io.out(
        `${LOG_TAG} dry-run preview only — no campaign, no DNS, no SMTP, no assessment, no database write; ` +
          'execution requires separate authorization',
      );
    }
    return 0;
  } finally {
    store.close();
  }
}

async function runManifestCreate(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const clock = deps.clock ?? Date.now;
  const dbPath = databasePathFor(parsed);
  requireExistingDatabase(dbPath);
  const nowMs = clock();
  // Pure byte/sidecar/schema validation before opening a writable connection.
  const loaded = loadApprovedManifest(parsed.manifestPath!, {
    approval: deps.manifestApproval,
  });
  const store = openWritable(dbPath);
  try {
    const result = createManifestBoundCampaign(store, loaded, {
      nowMs,
      campaignId: (deps.campaignIdFactory ?? newCampaignId)(nowMs),
    });
    const progress = store.getAssessmentCampaignProgress(result.campaign.campaignId, { nowMs });
    const payload = {
      mode: 'manifest-create',
      execute: false,
      created: result.created,
      action: result.created ? 'created-ready-campaign' : 'idempotent-existing-campaign',
      campaignId: result.campaign.campaignId,
      status: result.campaign.status,
      ...manifestSummaryPayload(result.inspection),
      progress,
      executionAuthorized: false,
      executed: false,
      dnsPerformed: false,
      smtpAttempted: false,
      assessmentsPersisted: 0,
    };
    if (parsed.json) {
      io.out(JSON.stringify(payload, null, 2));
    } else {
      io.out(
        `${LOG_TAG} ${result.created ? 'created' : 'reused'} manifest campaign ${result.campaign.campaignId} ` +
          `[${result.campaign.status}] with ${result.inspection.subjects.length} PENDING item(s)` +
          ` (${loaded.selectedKindCounts.root_domain} root_domain / ${loaded.selectedKindCounts.exact_host} exact_host)`,
      );
      printProgress(progress, io);
      io.out(
        `${LOG_TAG} manifest ${loaded.sha256} fingerprint=${loaded.manifestFingerprint} ` +
          `snapshot=${loaded.source.snapshotId} artifact=${loaded.source.artifactSha256}`,
      );
      io.out(
        `${LOG_TAG} READY/PENDING only — no runner, no claim, no DNS, no SMTP, no assessment; ` +
          'execution requires separate operator authorization',
      );
    }
    return 0;
  } finally {
    store.close();
  }
}

/* ------------------------------------------------------------------ */
/* Preview and read-only commands                                      */
/* ------------------------------------------------------------------ */

interface PreviewSelection {
  /** Null only when the operator file was rejected before a selection existed. */
  readonly selection: CampaignSelection | null;
  readonly freshness: CampaignFreshnessProjection | null;
  readonly freshnessError: string | null;
  readonly operatorFile: Record<string, unknown> | null;
  readonly operatorFailure: { code: string; message: string } | null;
}

function previewSelection(
  parsed: ParsedBatchCliArgs,
  clock: () => number,
  dbPath: string,
): PreviewSelection {
  if (parsed.inputMode) {
    const result = selectCampaignOperatorCandidates(parsed.inputFile!, {
      limit: parsed.limit,
    });
    const file = operatorFilePayload(result.file);
    if (!result.ok) {
      return {
        selection: null,
        freshness: null,
        freshnessError: null,
        operatorFile: file,
        operatorFailure: { code: result.code, message: result.message },
      };
    }
    let freshness: CampaignFreshnessProjection | null = null;
    let freshnessError: string | null = null;
    if (existsSync(dbPath)) {
      let store: LocalStore | null = null;
      try {
        store = openReadOnly(dbPath);
        freshness = projectCampaignFreshness(store, result.selection.candidates, {
          nowMs: clock(),
          forceReassess: parsed.forceReassess,
        });
      } catch (error) {
        // The operator file can still be previewed honestly when the existing
        // database cannot serve the freshness projection. No write occurs.
        freshnessError = errorText(error);
      } finally {
        store?.close();
      }
    }
    return {
      selection: result.selection,
      freshness,
      freshnessError,
      operatorFile: file,
      operatorFailure: null,
    };
  }

  const store = openReadOnly(dbPath);
  try {
    const selection = selectCampaignSourceCandidates(store, {
      sourceIds: parsed.sourceIds,
      limit: parsed.limit,
    });
    const freshness = projectCampaignFreshness(store, selection.candidates, {
      nowMs: clock(),
      forceReassess: parsed.forceReassess,
    });
    return {
      selection,
      freshness,
      freshnessError: null,
      operatorFile: null,
      operatorFailure: null,
    };
  } finally {
    store.close();
  }
}

async function runCreatePreview(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const clock = deps.clock ?? Date.now;
  const dbPath = databasePathFor(parsed);
  const preview = previewSelection(parsed, clock, dbPath);

  if (preview.operatorFailure !== null) {
    if (parsed.json) {
      io.out(
        JSON.stringify(
          {
            mode: 'create-preview',
            execute: false,
            campaignId: null,
            selection: null,
            freshness: null,
            freshnessError: null,
            operatorFile: preview.operatorFile,
            error: preview.operatorFailure,
          },
          null,
          2,
        ),
      );
    } else {
      io.err(
        `${LOG_TAG} operator input rejected: ${preview.operatorFailure.code} — ` +
          `${preview.operatorFailure.message}`,
      );
      const file = preview.operatorFile;
      if (file !== null) {
        io.out(`${LOG_TAG} input: ${String(file.filePath)} (${String(file.fileBytes ?? 'unknown')} bytes)`);
      }
      io.out(`${LOG_TAG} no DNS, SMTP, campaign or database write was started`);
    }
    return 2;
  }

  const selection = preview.selection!;
  if (selection.selectedCount === 0) {
    const message =
      selection.availableCount === 0
        ? 'no candidates are available in the selected source(s) — nothing would be assessed'
        : 'the selection bound produced no candidates — nothing would be assessed';
    if (parsed.json) {
      io.out(
        JSON.stringify(
          {
            mode: 'create-preview',
            execute: false,
            campaignId: null,
            selection: selectionSummary(selection),
            freshness: freshnessSummary(preview.freshness),
            freshnessError: preview.freshnessError,
            error: message,
          },
          null,
          2,
        ),
      );
    } else {
      io.err(`${LOG_TAG} ${message}`);
    }
    return 1;
  }

  if (parsed.json) {
    io.out(
      JSON.stringify(
        {
          mode: 'create-preview',
          execute: false,
          campaignId: null,
          selection: selectionSummary(selection),
          freshness: freshnessSummary(preview.freshness),
          freshnessError: preview.freshnessError,
          operatorFile: preview.operatorFile,
        },
        null,
        2,
      ),
    );
    return 0;
  }

  printSelectionPreview(selection, preview.freshness, io);
  if (preview.freshnessError !== null) {
    io.err(`${LOG_TAG} freshness unavailable: ${preview.freshnessError}`);
  }
  return 0;
}

function formatAge(ms: number | null): string {
  if (ms === null) return 'n/a';
  return `${Math.round((ms / 3_600_000) * 10) / 10} h`;
}

function printSamplePlan(manifest: SamplePlanManifest, io: BatchCliIo): void {
  io.out(
    `${LOG_TAG} sample plan (preview only) scope=${manifest.scope} requested=${manifest.requestedSize} ` +
      `selected=${manifest.selectedCount} eligible=${manifest.eligibility.eligibleCandidates} ` +
      `excluded=${manifest.eligibility.excludedRows} shortfall=${manifest.shortfallCount} ` +
      `truncated=${manifest.truncatedCount}`,
  );
  io.out(
    `${LOG_TAG} seed=${JSON.stringify(manifest.seed)} algorithm=${manifest.algorithm} ` +
      `policy=${manifest.eligibilityPolicy}`,
  );
  for (const source of manifest.sources) {
    const snapshot = source.snapshot;
    io.out(
      `${LOG_TAG} source ${source.sourceId} role=${source.role} qualification=${source.qualification} ` +
        `support=${source.classificationSupport} enforcement=${source.enforcementEligibility} ` +
        `snapshot=${snapshot?.snapshotId ?? 'none'} ` +
        `retrieved=${snapshot === null ? 'never' : new Date(snapshot.retrievedAt).toISOString()} ` +
        `age=${formatAge(source.snapshotAgeMs)} freshness=${source.freshnessState} ` +
        `sha256=${snapshot?.artifactSha256 ?? 'none'} rows=${source.currentRows} eligible=${source.eligibleRows}`,
    );
  }
  io.out(
    `${LOG_TAG} eligibility: current=${manifest.eligibility.currentRowsEvaluated} ` +
      `notCurrentIgnored=${manifest.eligibility.notCurrentRowsIgnored} ` +
      `excluded=${manifest.eligibility.excludedRows} eligible=${manifest.eligibility.eligibleCandidates}`,
  );
  const reasons = SAMPLE_EXCLUSION_REASONS.filter(
    (reason) => manifest.eligibility.excludedByReason[reason] > 0,
  );
  io.out(
    `${LOG_TAG} excluded by reason: ` +
      (reasons.length === 0
        ? 'none'
        : reasons.map((reason) => `${reason}=${manifest.eligibility.excludedByReason[reason]}`).join(' ')),
  );
  io.out(
    `${LOG_TAG} previously assessed: total=${manifest.previouslyAssessed.totalAssessedHostnames} ` +
      `canonical=${manifest.previouslyAssessed.canonicalAssessedHostnames} ` +
      `inPool=${manifest.previouslyAssessed.intersectingPoolCount} ` +
      `fingerprint=${manifest.previouslyAssessed.fingerprint}`,
  );
  io.out(
    `${LOG_TAG} fingerprints: candidateSet=${manifest.fingerprints.candidateSet} ` +
      `exclusionSet=${manifest.fingerprints.exclusionSet} population=${manifest.fingerprints.population} ` +
      `selection=${manifest.fingerprints.selection} manifest=${manifest.fingerprints.manifest}`,
  );
  for (const warning of manifest.warnings) {
    io.out(`${LOG_TAG} warning ${warning.code}: ${warning.message}`);
  }
  for (const note of manifest.policyNotes) {
    io.out(`${LOG_TAG} policy: ${note}`);
  }
  for (const candidate of manifest.selected.slice(0, 20)) {
    io.out(
      `${LOG_TAG} selected ${candidate.canonicalHostname} kind=${candidate.entryKind} ` +
        `domain=${candidate.registrableDomain} sources=${candidate.sourceIds.join(',')} ` +
        `snapshots=${candidate.sourceSnapshotIds.join(',')}`,
    );
  }
  if (manifest.selectedCount > 20) {
    io.out(`${LOG_TAG} ... ${manifest.selectedCount - 20} more selected candidate(s) not printed`);
  }
  if (manifest.exclusions.length > 0) {
    io.out(
      `${LOG_TAG} ${manifest.exclusions.length} exclusion(s) are reported in full in --json output`,
    );
  }
  io.out(
    `${LOG_TAG} preview only — no campaign, no sample file, no DNS, no SMTP, no database write; ` +
      'sample generation is not authorized by this command',
  );
}

async function runSamplePreview(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const dbPath = databasePathFor(parsed);
  const store = openReadOnly(dbPath);
  try {
    const manifest = planSampleFromStore(store, {
      sourceIds: parsed.sourceIds,
      seed: parsed.sample!.seed,
      size: parsed.sample!.size,
      scope: parsed.sample!.scope,
      nowMs: (deps.clock ?? Date.now)(),
    });
    const error =
      manifest.selectedCount === 0
        ? 'no eligible candidates — nothing can be sampled from this snapshot'
        : null;
    if (parsed.json) {
      io.out(
        JSON.stringify(
          {
            mode: 'sample-preview',
            execute: false,
            campaignId: null,
            manifest,
            error,
          },
          null,
          2,
        ),
      );
    } else {
      if (error !== null) io.err(`${LOG_TAG} ${error}`);
      printSamplePlan(manifest, io);
    }
    return manifest.selectedCount === 0 ? 1 : 0;
  } finally {
    store.close();
  }
}

async function runStatus(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const dbPath = databasePathFor(parsed);
  const store = openReadOnly(dbPath);
  try {
    const campaign = store.getAssessmentCampaign(parsed.statusId!);
    if (campaign === null) {
      throw new VerificationUsageError(
        'CAMPAIGN_NOT_FOUND',
        `unknown campaign "${parsed.statusId}" in "${dbPath}"`,
      );
    }
    const progress = store.getAssessmentCampaignProgress(parsed.statusId!, {
      nowMs: (deps.clock ?? Date.now)(),
    });
    if (parsed.json) {
      io.out(JSON.stringify({ mode: 'status', campaignId: campaign.campaignId, progress }, null, 2));
    } else {
      printProgress(progress, io);
      io.out(
        `${LOG_TAG} created=${new Date(progress.createdAt).toISOString()} ` +
          `started=${progress.startedAt === null ? 'never' : new Date(progress.startedAt).toISOString()} ` +
          `paused=${progress.pausedAt === null ? 'never' : new Date(progress.pausedAt).toISOString()} ` +
          `completed=${progress.completedAt === null ? 'no' : new Date(progress.completedAt).toISOString()}`,
      );
      io.out(`${LOG_TAG} read-only status — no DNS, no SMTP and no database write`);
    }
    return 0;
  } finally {
    store.close();
  }
}

async function runResumePreview(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  const dbPath = databasePathFor(parsed);
  const store = openReadOnly(dbPath);
  try {
    const campaign = store.getAssessmentCampaign(parsed.resumeId!);
    if (campaign === null) {
      throw new VerificationUsageError(
        'CAMPAIGN_NOT_FOUND',
        `unknown campaign "${parsed.resumeId}" in "${dbPath}"`,
      );
    }
    if (campaign.manifestSha256 !== null) {
      throw new VerificationUsageError(
        'MANIFEST_CAMPAIGN_EXECUTION_LOCKED',
        `manifest-bound campaign "${campaign.campaignId}" cannot be resumed; use --status; execution requires separate authorization`,
      );
    }
    const progress = store.getAssessmentCampaignProgress(parsed.resumeId!, {
      nowMs: (deps.clock ?? Date.now)(),
    });
    if (parsed.json) {
      io.out(
        JSON.stringify(
          {
            mode: 'resume-preview',
            execute: false,
            campaignId: campaign.campaignId,
            retryFailed: parsed.retryFailed,
            failedEligibleForRetry: parsed.retryFailed ? progress.failed : 0,
            progress,
          },
          null,
          2,
        ),
      );
      return 0;
    }
    printProgress(progress, io);
    if (parsed.retryFailed) {
      io.out(
        `${LOG_TAG} preview: ${progress.failed} FAILED item(s) would be reset for an explicit retry; ` +
          'no database row was changed',
      );
    }
    io.out(
      `${LOG_TAG} dry-run preview only — add --execute to resume this campaign` +
        (parsed.retryFailed ? ' with --retry-failed' : ''),
    );
    return 0;
  } finally {
    store.close();
  }
}

/* ------------------------------------------------------------------ */
/* Execution                                                           */
/* ------------------------------------------------------------------ */

interface ExecutionResult {
  readonly campaignId: string;
  readonly report: Awaited<ReturnType<typeof runAssessmentCampaign>>;
  readonly retryResetItems: number;
  readonly selection: CampaignSelection | null;
  readonly operatorFile: Record<string, unknown> | null;
}

function createCampaignFromSelection(
  store: LocalStore,
  parsed: ParsedBatchCliArgs,
  selection: CampaignSelection,
  campaignId: string,
  nowMs: number,
): void {
  store.createAssessmentCampaign({
    campaignId,
    origin: selection.origin,
    candidates: selection.candidates,
    availableCount: selection.availableCount,
    selectionLimit: selection.selectionLimit,
    forceReassess: parsed.forceReassess,
    inputFileSha256: selection.inputFileSha256,
    nowMs,
  });
}

async function executeNewCampaign(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<ExecutionResult & { exitCode: number }> {
  const clock = deps.clock ?? Date.now;
  const dbPath = databasePathFor(parsed);
  const nowMs = clock();
  let store: LocalStore | null = null;
  let dns: BatchDns | null = null;
  let campaignId = '';
  let selection: CampaignSelection | null = null;
  let operatorFile: Record<string, unknown> | null = null;

  // Operator input is selected before any database is created; an empty or
  // rejected file can never leave a half-created campaign behind.
  if (parsed.inputMode) {
    const selected = selectCampaignOperatorCandidates(parsed.inputFile!, {
      limit: parsed.limit,
    });
    if (!selected.ok) {
      throw new VerificationUsageError(
        selected.code,
        `${selected.code}: ${selected.message} (${selected.file.filePath})`,
      );
    }
    selection = selected.selection;
    operatorFile = {
      filePath: selected.file.filePath,
      fileBytes: selected.file.fileBytes,
      fileSha256: selected.file.fileSha256,
      format: selected.file.format,
      stats: selected.file.stats,
    };
    if (selection.selectedCount === 0) {
      throw new VerificationUsageError('EMPTY_SELECTION', 'the operator file selected no candidates');
    }
  } else {
    // Source candidates require existing activated evidence. Opening writable
    // would silently create an empty canonical database; refuse instead.
    requireExistingDatabase(dbPath);
  }

  try {
    store = openWritable(dbPath);
    if (selection === null) {
      selection = selectCampaignSourceCandidates(store, {
        sourceIds: parsed.sourceIds,
        limit: parsed.limit,
      });
      if (selection.selectedCount === 0) {
        throw new VerificationUsageError(
          'EMPTY_SELECTION',
          'no candidates are available in the selected source(s)',
        );
      }
    }

    campaignId = (deps.campaignIdFactory ?? newCampaignId)(nowMs);
    createCampaignFromSelection(store, parsed, selection, campaignId, nowMs);

    if (!parsed.json) {
      io.out(
        `${LOG_TAG} campaign ${campaignId} created with ${selection.selectedCount} frozen checkpoint(s)` +
          (selection.truncatedCount > 0
            ? ` (${selection.truncatedCount} candidate(s) not selected by the explicit bound)`
            : ''),
      );
      printProgress(
        store.getAssessmentCampaignProgress(campaignId, { nowMs }),
        io,
      );
    }

    dns = (deps.createDns ?? (() => new DnsIntel({ diagnostics: (message) => io.err(message) })))();
    const report = await runAssessmentCampaign(store, campaignId, {
      dns,
      concurrency: DEFAULT_CAMPAIGN_CONCURRENCY,
      clock,
      signal: deps.signal,
      onProgress: (progress) => {
        deps.onProgress?.(progress);
        if (!parsed.json) printProgress(progress, io);
      },
    });

    const interrupted = report.interrupted || deps.signal?.aborted === true;
    let exitCode: number;
    if (interrupted) exitCode = CAMPAIGN_INTERRUPTED_EXIT_CODE;
    else if (report.fatalErrorCode !== null) exitCode = 1;
    else if (report.progress.status === 'COMPLETED') exitCode = 0;
    else exitCode = 1;

    return { campaignId, report, retryResetItems: 0, selection, operatorFile, exitCode };
  } finally {
    dns?.close?.();
    store?.close();
  }
}

async function executeResume(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<ExecutionResult & { exitCode: number }> {
  const clock = deps.clock ?? Date.now;
  const dbPath = databasePathFor(parsed);
  requireExistingDatabase(dbPath);
  let store: LocalStore | null = null;
  let dns: BatchDns | null = null;
  let retryResetItems = 0;

  try {
    store = openWritable(dbPath);
    const campaign = store.getAssessmentCampaign(parsed.resumeId!);
    if (campaign === null) {
      throw new VerificationUsageError(
        'CAMPAIGN_NOT_FOUND',
        `unknown campaign "${parsed.resumeId}" in "${dbPath}"`,
      );
    }
    if (campaign.manifestSha256 !== null) {
      throw new VerificationUsageError(
        'MANIFEST_CAMPAIGN_EXECUTION_LOCKED',
        `manifest-bound campaign "${campaign.campaignId}" cannot be resumed or retried; execution requires separate authorization`,
      );
    }

    if (parsed.retryFailed) {
      const retry = store.prepareAssessmentCampaignRetry({
        campaignId: campaign.campaignId,
        nowMs: clock(),
      });
      retryResetItems = retry.resetItems;
      if (!parsed.json) {
        io.out(
          `${LOG_TAG} explicit retry generation ${retry.campaign.retryGeneration}: ` +
            `${retryResetItems} FAILED checkpoint(s) reset to PENDING (completed/skipped work is never repeated)`,
        );
      }
    }

    if (!parsed.json) {
      printProgress(store.getAssessmentCampaignProgress(campaign.campaignId, { nowMs: clock() }), io);
    }

    dns = (deps.createDns ?? (() => new DnsIntel({ diagnostics: (message) => io.err(message) })))();
    const report = await runAssessmentCampaign(store, campaign.campaignId, {
      dns,
      concurrency: DEFAULT_CAMPAIGN_CONCURRENCY,
      clock,
      signal: deps.signal,
      onProgress: (progress) => {
        deps.onProgress?.(progress);
        if (!parsed.json) printProgress(progress, io);
      },
    });

    const interrupted = report.interrupted || deps.signal?.aborted === true;
    let exitCode: number;
    if (interrupted) exitCode = CAMPAIGN_INTERRUPTED_EXIT_CODE;
    else if (report.fatalErrorCode !== null) exitCode = 1;
    else if (report.progress.status === 'COMPLETED') exitCode = 0;
    else exitCode = 1;

    return {
      campaignId: campaign.campaignId,
      report,
      retryResetItems,
      selection: null,
      operatorFile: null,
      exitCode,
    };
  } finally {
    dns?.close?.();
    store?.close();
  }
}

function executionPayload(
  mode: 'execute' | 'resume',
  result: ExecutionResult & { exitCode: number },
): Record<string, unknown> {
  const report = result.report;
  return {
    mode,
    execute: true,
    campaignId: result.campaignId,
    exitCode: result.exitCode,
    interrupted: report.interrupted,
    retryResetItems: result.retryResetItems,
    selection: result.selection === null ? null : selectionSummary(result.selection),
    operatorFile: result.operatorFile,
    report: {
      fatalErrorCode: report.fatalErrorCode,
      recoveredClaims: report.recoveredClaims,
      attempted: report.attempted,
      completed: report.completed,
      failed: report.failed,
      skippedFresh: report.skippedFresh,
      assessmentsPersisted: report.assessmentsPersisted,
    },
    progress: report.progress,
  };
}

function printExecutionResult(
  mode: 'execute' | 'resume',
  result: ExecutionResult & { exitCode: number },
  io: BatchCliIo,
): void {
  const report = result.report;
  if (result.exitCode === CAMPAIGN_INTERRUPTED_EXIT_CODE) {
    io.err(
      `${LOG_TAG} interrupted — no new candidates were scheduled; active checkpoints were persisted; ` +
        `campaign ${result.campaignId} is ${report.progress.status}. Resume with ` +
        `--resume ${result.campaignId} --execute (exit ${CAMPAIGN_INTERRUPTED_EXIT_CODE})`,
    );
  } else if (report.fatalErrorCode !== null) {
    io.err(`${LOG_TAG} campaign ${result.campaignId} FAILED: ${report.fatalErrorCode}`);
  }
  io.out(
    `${LOG_TAG} ${mode === 'resume' ? 'resumed' : 'created'} campaign ${result.campaignId}: ` +
      `attempted=${report.attempted} completed=${report.completed} failed=${report.failed} ` +
      `skippedFresh=${report.skippedFresh} assessmentsPersisted=${report.assessmentsPersisted} ` +
      `recoveredClaims=${report.recoveredClaims}` +
      (result.retryResetItems > 0 ? ` retryResetItems=${result.retryResetItems}` : ''),
  );
  printProgress(report.progress, io);
  io.out(
    `${LOG_TAG} evidence only: no blocklist/allowlist/restriction/verification-log/velocity/` +
      'scoring/outcome/classification state was changed by this campaign',
  );
  io.out(`${LOG_TAG} SMTP was not used; bulk campaigns structurally disable SMTP probing`);
}

/* ------------------------------------------------------------------ */
/* Command dispatch                                                    */
/* ------------------------------------------------------------------ */

async function dispatch(
  parsed: ParsedBatchCliArgs,
  deps: BatchCliDependencies,
  io: BatchCliIo,
): Promise<number> {
  if (parsed.manifestPath !== undefined) {
    return parsed.createCampaign
      ? runManifestCreate(parsed, deps, io)
      : runManifestPreview(parsed, deps, io);
  }
  if (parsed.statusId !== undefined) {
    return runStatus(parsed, deps, io);
  }
  if (parsed.resumeId !== undefined) {
    if (!parsed.execute) return runResumePreview(parsed, deps, io);
    const result = await executeResume(parsed, deps, io);
    if (parsed.json) io.out(JSON.stringify(executionPayload('resume', result), null, 2));
    else printExecutionResult('resume', result, io);
    return result.exitCode;
  }
  if (parsed.sample !== null) {
    return runSamplePreview(parsed, deps, io);
  }
  if (!parsed.execute) {
    return runCreatePreview(parsed, deps, io);
  }
  const result = await executeNewCampaign(parsed, deps, io);
  if (parsed.json) io.out(JSON.stringify(executionPayload('execute', result), null, 2));
  else printExecutionResult('execute', result, io);
  return result.exitCode;
}

/**
 * Runs the CLI without touching `process.argv`/global console. Exported for
 * deterministic tests; the entrypoint below supplies real I/O and signals.
 */
export async function runBatchCli(
  argv: readonly string[],
  deps: BatchCliDependencies = {},
): Promise<number> {
  const io = deps.io ?? defaultIo;
  const parsed = parseBatchCliArgs(argv);
  if (!parsed.ok) {
    io.err(`${LOG_TAG} ${parsed.usage ?? 'invalid arguments'}\n${USAGE_TEXT}`);
    return 2;
  }
  try {
    return await dispatch(parsed, deps, io);
  } catch (error) {
    const isUsage = error instanceof VerificationUsageError;
    const code = isUsage ? 2 : 1;
    io.err(
      `${LOG_TAG} batch command failed` +
        (isUsage ? ` (${(error as VerificationUsageError).code})` : '') +
        `: ${errorText(error)}`,
    );
    return code;
  }
}

/* CLI entry (only when executed directly; never on import from tests). */
const invokedDirectly = typeof require !== 'undefined' && require.main === module;
if (invokedDirectly) {
  const abortController = new AbortController();
  let interrupted = false;
  const onSignal = (signal: NodeJS.Signals): void => {
    if (abortController.signal.aborted) return;
    interrupted = true;
    abortController.abort();
    console.error(
      `${LOG_TAG} ${signal} received — no new candidates will start; in-flight checkpoints will finish and persist, then the campaign will be PAUSED`,
    );
  };
  const sigint = (): void => onSignal('SIGINT');
  const sigterm = (): void => onSignal('SIGTERM');
  process.once('SIGINT', sigint);
  process.once('SIGTERM', sigterm);

  runBatchCli(process.argv.slice(2), { signal: abortController.signal })
    .then((code) => {
      process.exitCode = interrupted ? CAMPAIGN_INTERRUPTED_EXIT_CODE : code;
    })
    .catch((error: unknown) => {
      console.error(`${LOG_TAG} unexpected failure:`, error);
      process.exitCode = 1;
    })
    .finally(() => {
      process.removeListener('SIGINT', sigint);
      process.removeListener('SIGTERM', sigterm);
    });
}
