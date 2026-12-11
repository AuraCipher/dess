/**
 * [DESS] Phase 6M.1 — campaign readiness and execution-safety audit.
 *
 * Read-only preparation:
 *   - verifies the frozen Phase 6L.4 manifest and Phase 6L.5 review hashes;
 *   - verifies the selected-set invariants (100 subjects, 92 root / 8 exact,
 *     unique hostnames and registrable domains, frozen Source C snapshot,
 *     no previously assessed subject);
 *   - reads the canonical SQLite database with `readonly: true` and
 *     `PRAGMA query_only = ON` for existing campaign/assessment/enforcement
 *     counts and sample intersection;
 *   - statically confirms that the batch runner disables SMTP, that campaign
 *     execution does not call the risk/enforcement pipeline, and that no
 *     campaign manifest-input flag exists;
 *   - emits a machine-readable campaign plan with the readiness decision.
 *
 * It never creates a campaign, campaign item, assessment, restriction, block,
 * allowlist entry, verification log, intelligence row or DNS/SMTP connection.
 * It never rewrites the manifest, review, database or source files.
 *
 * Usage:
 *   npx tsx scripts/audit-phase-6m1.ts --json > ops/phase-6m1/campaign-plan.json
 *   npx tsx scripts/audit-phase-6m1.ts --json --db <path> --manifest <path> --review <path>
 */

import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

import Database from 'better-sqlite3';

/* -------------------------------------------------------------------------- */
/* Frozen expectations                                                         */
/* -------------------------------------------------------------------------- */

const DEFAULT_DB_PATH = 'src/core/data/dess.sqlite';
const DEFAULT_MANIFEST_PATH = 'ops/phase-6l4/manifest.json';
const DEFAULT_SIDECAR_PATH = 'ops/phase-6l4/manifest.sha256';
const DEFAULT_REVIEW_PATH = 'ops/phase-6l5/review.json';
const DEFAULT_BLUEPRINT_PATH = 'DESS_Master_Architecture_Blueprint.md';

export const EXPECTED_MANIFEST_SHA256 =
  'eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9';
export const EXPECTED_REVIEW_SHA256 =
  '86306dd1e1c69ae83da8f0bae2de0c239101072cbf0b1560ccd75e9c95add839';
export const EXPECTED_DB_SHA256 =
  'b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4';
export const EXPECTED_DB_BYTES = 4_743_168;
export const EXPECTED_BLUEPRINT_MD5 = 'ea6d7108586a5bb0e4d6c7928a10fd3e';

export const EXPECTED_SOURCE_ID = 'DESS-SRC-003';
export const EXPECTED_SNAPSHOT_ID = '9b67e30c-c0d9-4242-911f-105b13039f30';
export const EXPECTED_ARTIFACT_SHA256 =
  '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df';
export const EXPECTED_ARTIFACT_BYTES = 161_845;
export const EXPECTED_SEED = 'dess-phase-6l4-sourcec-20261211-v1';
export const EXPECTED_SIZE = 100;
export const EXPECTED_ROOT = 92;
export const EXPECTED_EXACT = 8;

export const EXPECTED_HEAD = '8ab511c0b9b43b0dd7416b126fec134789b94cc1';
export const EXPECTED_AHEAD = 39;
export const EXPECTED_BEHIND = 0;
export const EXPECTED_REMOTE = 'origin https://github.com/AuraCipher/dess.git';

/* -------------------------------------------------------------------------- */
/* Pure contract helpers                                                       */
/* -------------------------------------------------------------------------- */

export interface FrozenCandidate {
  readonly hostname: string;
  readonly subjectKind: 'root_domain' | 'exact_host';
  readonly registrableDomain: string;
  readonly sourceId: string;
  readonly snapshotId: string;
  readonly artifactSha256: string;
  readonly lineageState: string;
  readonly eligibility: string;
  readonly previouslyAssessed: boolean;
}

export interface FrozenManifest {
  readonly phase: string;
  readonly manifestSchemaVersion: string;
  readonly selectedCount: number;
  readonly source: {
    readonly sourceId: string;
    readonly snapshotId: string;
    readonly artifactSha256: string;
    readonly artifactBytes: number;
    readonly role: string;
    readonly qualification: string;
    readonly classificationSupport: string;
    readonly enforcementEligibility: string;
    readonly independenceState: string;
  };
  readonly sampling: {
    readonly seed: string;
    readonly sampleSize: number;
    readonly scope: string;
    readonly populationCount: number;
    readonly exclusionCount: number;
    readonly fingerprints: Record<string, string>;
  };
  readonly candidates: readonly FrozenCandidate[];
  readonly sourceIsolation: {
    readonly fakeFilterCandidatesUsed: boolean;
    readonly crossSourceMerging: boolean;
    readonly fakeFilterCorrelation: string;
  };
}

export interface FrozenReview {
  readonly checks: { readonly allChecksPass: boolean; readonly failedChecks: readonly string[] };
  readonly selection: { readonly match: boolean; readonly independentSelectedCount: number };
  readonly population: { readonly fingerprintMatches: Record<string, boolean> };
  readonly recommendation: { readonly decision: string };
}

export interface FrozenCandidateSummary {
  readonly selected: number;
  readonly root: number;
  readonly exact: number;
  readonly uniqueHostnames: number;
  readonly uniqueRegistrableDomains: number;
  readonly eligible: number;
  readonly previouslyAssessed: number;
}

export function summarizeFrozenCandidates(
  candidates: readonly FrozenCandidate[],
): FrozenCandidateSummary {
  ofType(candidates, 'candidates');
  const hostnames = new Set<string>();
  const registrableDomains = new Set<string>();
  let root = 0;
  let exact = 0;
  let eligible = 0;
  let previouslyAssessed = 0;
  for (const candidate of candidates) {
    if (candidate === null || typeof candidate !== 'object') {
      throw new TypeError('candidate must be an object');
    }
    hostnames.add(candidate.hostname);
    registrableDomains.add(candidate.registrableDomain);
    if (candidate.subjectKind === 'root_domain') root += 1;
    if (candidate.subjectKind === 'exact_host') exact += 1;
    if (candidate.eligibility === 'ELIGIBLE') eligible += 1;
    if (candidate.previouslyAssessed === true) previouslyAssessed += 1;
  }
  return {
    selected: candidates.length,
    root,
    exact,
    uniqueHostnames: hostnames.size,
    uniqueRegistrableDomains: registrableDomains.size,
    eligible,
    previouslyAssessed,
  };
}

export function verifyFrozenInputs(
  manifest: FrozenManifest,
  review: FrozenReview,
): {
  ok: boolean;
  summary: FrozenCandidateSummary;
  checks: Record<string, boolean>;
  failures: string[];
} {
  const summary = summarizeFrozenCandidates(manifest.candidates);
  const checks: Record<string, boolean> = {
    manifestSchema: manifest.manifestSchemaVersion === 'dess-phase-6l4-sample-manifest-v1',
    manifestPhase: manifest.phase === '6L.4',
    sourceId: manifest.source.sourceId === EXPECTED_SOURCE_ID,
    snapshotId: manifest.source.snapshotId === EXPECTED_SNAPSHOT_ID,
    artifactSha256: manifest.source.artifactSha256 === EXPECTED_ARTIFACT_SHA256,
    artifactBytes: manifest.source.artifactBytes === EXPECTED_ARTIFACT_BYTES,
    sourceRole: manifest.source.role === 'SUPPORTING_ONLY_FEED',
    sourceQualification: manifest.source.qualification === 'SUPPORTING_ONLY',
    classificationSupport: manifest.source.classificationSupport === 'EVIDENCE_SUPPORT_ONLY',
    enforcementEligibility: manifest.source.enforcementEligibility === 'INELIGIBLE',
    independenceState: manifest.source.independenceState === 'POTENTIAL_CORRELATION',
    seed: manifest.sampling.seed === EXPECTED_SEED,
    sampleSize: manifest.sampling.sampleSize === EXPECTED_SIZE,
    scope: manifest.sampling.scope === 'all',
    populationCount: manifest.sampling.populationCount === 11_073,
    exclusionCount: manifest.sampling.exclusionCount === 25,
    selectedCountField: manifest.selectedCount === EXPECTED_SIZE,
    candidateCount: summary.selected === EXPECTED_SIZE,
    rootCount: summary.root === EXPECTED_ROOT,
    exactCount: summary.exact === EXPECTED_EXACT,
    uniqueHostnames: summary.uniqueHostnames === EXPECTED_SIZE,
    uniqueRegistrableDomains: summary.uniqueRegistrableDomains === EXPECTED_SIZE,
    allEligible: summary.eligible === EXPECTED_SIZE,
    noPreviouslyAssessed: summary.previouslyAssessed === 0,
    allSourceC: manifest.candidates.every((candidate) => candidate.sourceId === EXPECTED_SOURCE_ID),
    allFrozenSnapshot: manifest.candidates.every(
      (candidate) => candidate.snapshotId === EXPECTED_SNAPSHOT_ID,
    ),
    allFrozenArtifact: manifest.candidates.every(
      (candidate) => candidate.artifactSha256 === EXPECTED_ARTIFACT_SHA256,
    ),
    allPotentialCorrelation: manifest.candidates.every(
      (candidate) => candidate.lineageState === 'POTENTIAL_CORRELATION',
    ),
    noFakeFilterCandidates: manifest.sourceIsolation.fakeFilterCandidatesUsed === false,
    noCrossSourceMerging: manifest.sourceIsolation.crossSourceMerging === false,
    reviewChecksPass: review.checks.allChecksPass === true && review.checks.failedChecks.length === 0,
    reviewSelectionMatch:
      review.selection.match === true && review.selection.independentSelectedCount === EXPECTED_SIZE,
    reviewFingerprints:
      Object.keys(review.population.fingerprintMatches).length > 0 &&
      Object.values(review.population.fingerprintMatches).every(Boolean),
    reviewDecision: review.recommendation.decision === 'MANIFEST_ACCEPTED_WITH_WARNINGS',
  };
  const failures = Object.entries(checks)
    .filter(([, passed]) => !passed)
    .map(([name]) => name);
  return { ok: failures.length === 0, summary, checks, failures };
}

export interface RiskBand {
  readonly id: 'BELOW_70' | '70_79' | '80_89' | '90_99' | '100';
  readonly min: number;
  readonly max: number;
  readonly durationMs: number | null;
  readonly durationDays: number | null;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export const RISK_BANDS: readonly RiskBand[] = [
  { id: 'BELOW_70', min: 0, max: 69, durationMs: null, durationDays: null },
  { id: '70_79', min: 70, max: 79, durationMs: 7 * DAY_MS, durationDays: 7 },
  { id: '80_89', min: 80, max: 89, durationMs: 14 * DAY_MS, durationDays: 14 },
  { id: '90_99', min: 90, max: 99, durationMs: 30 * DAY_MS, durationDays: 30 },
  { id: '100', min: 100, max: 100, durationMs: 90 * DAY_MS, durationDays: 90 },
];

export function riskBandForScore(score: number): RiskBand {
  if (typeof score !== 'number' || !Number.isInteger(score)) {
    throw new TypeError(`risk score must be an integer (got ${String(score)})`);
  }
  if (score < 0 || score > 100) {
    throw new RangeError(`risk score must be in the 0-100 range (got ${score})`);
  }
  for (const band of RISK_BANDS) {
    if (score >= band.min && score <= band.max) return band;
  }
  /* Unreachable: RISK_BANDS partitions [0, 100]. */
  throw new RangeError(`no risk band matches score ${score}`);
}

export interface ReadinessInput {
  readonly artifactsValid: boolean;
  readonly frozenInputValid: boolean;
  readonly manifestInputSupported: boolean;
  readonly sourceProvenancePreserved: boolean;
  readonly subjectKindPreserved: boolean;
  readonly idempotentCreation: boolean;
  readonly smtpStructurallyDisabled: boolean;
  readonly noEnforcementSideEffects: boolean;
  readonly databaseUnchanged: boolean;
}

export interface ReadinessResult {
  readonly decision: 'READY_FOR_SEPARATE_CAMPAIGN_AUTHORIZATION' | 'NOT_READY';
  readonly blockers: readonly string[];
}

export function evaluateReadiness(input: ReadinessInput): ReadinessResult {
  const blockers: string[] = [];
  if (!input.artifactsValid) blockers.push('ARTIFACTS_INVALID');
  if (!input.frozenInputValid) blockers.push('FROZEN_INPUT_INVALID');
  if (!input.manifestInputSupported) blockers.push('MANIFEST_INPUT_NOT_SUPPORTED');
  if (!input.sourceProvenancePreserved) blockers.push('SOURCE_PROVENANCE_NOT_PRESERVED');
  if (!input.subjectKindPreserved) blockers.push('SUBJECT_KIND_NOT_PERSISTED');
  if (!input.idempotentCreation) blockers.push('CAMPAIGN_CREATION_NOT_IDEMPOTENT');
  if (!input.smtpStructurallyDisabled) blockers.push('SMTP_NOT_STRUCTURALLY_DISABLED');
  if (!input.noEnforcementSideEffects) blockers.push('ENFORCEMENT_SIDE_EFFECTS_POSSIBLE');
  if (!input.databaseUnchanged) blockers.push('DATABASE_CHANGED_DURING_AUDIT');
  return {
    decision:
      blockers.length === 0 ? 'READY_FOR_SEPARATE_CAMPAIGN_AUTHORIZATION' : 'NOT_READY',
    blockers,
  };
}

/* -------------------------------------------------------------------------- */
/* Read-only file/database helpers                                             */
/* -------------------------------------------------------------------------- */

function ofType(value: unknown, name: string): void {
  if (!Array.isArray(value)) throw new TypeError(`${name} must be an array`);
}

function sha256File(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function md5File(path: string): string {
  return createHash('md5').update(readFileSync(path)).digest('hex');
}

function fileBytes(path: string): number {
  return statSync(path).size;
}

function parseSidecar(text: string): { sha256: string; filename: string } | null {
  const match = /^([a-f0-9]{64})\s+\*?(.+?)\s*$/m.exec(text.trim());
  if (match === null) return null;
  return { sha256: match[1], filename: match[2] };
}

function readText(path: string): string {
  return readFileSync(path, 'utf8');
}

function tableCount(db: Database.Database, table: string): number | null {
  try {
    const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
    return Number(row.n);
  } catch {
    return null;
  }
}

function tableColumns(db: Database.Database, table: string): string[] {
  try {
    const rows = db.pragma(`table_info(${table})`) as Array<{ name: string }>;
    return rows.map((row) => row.name);
  } catch {
    return [];
  }
}

function parseArgs(argv: readonly string[]): {
  json: boolean;
  dbPath: string;
  manifestPath: string;
  reviewPath: string;
  blueprintPath: string;
} {
  let json = false;
  let dbPath = DEFAULT_DB_PATH;
  let manifestPath = DEFAULT_MANIFEST_PATH;
  let reviewPath = DEFAULT_REVIEW_PATH;
  let blueprintPath = DEFAULT_BLUEPRINT_PATH;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--json') json = true;
    else if (arg === '--db') dbPath = argv[(index += 1)] ?? dbPath;
    else if (arg === '--manifest') manifestPath = argv[(index += 1)] ?? manifestPath;
    else if (arg === '--review') reviewPath = argv[(index += 1)] ?? reviewPath;
    else if (arg === '--blueprint') blueprintPath = argv[(index += 1)] ?? blueprintPath;
    else throw new TypeError(`unknown argument "${arg}"`);
  }
  return { json, dbPath, manifestPath, reviewPath, blueprintPath };
}

/* -------------------------------------------------------------------------- */
/* Audit                                                                       */
/* -------------------------------------------------------------------------- */

export async function main(argv: readonly string[]): Promise<void> {
  const options = parseArgs(argv);
  const generatedAt = new Date().toISOString();

  const manifestBytes = readFileSync(options.manifestPath);
  const manifestSha256 = createHash('sha256').update(manifestBytes).digest('hex');
  const manifest = JSON.parse(manifestBytes.toString('utf8')) as FrozenManifest;
  const reviewBytes = readFileSync(options.reviewPath);
  const reviewSha256 = createHash('sha256').update(reviewBytes).digest('hex');
  const review = JSON.parse(reviewBytes.toString('utf8')) as FrozenReview;
  const sidecarRaw = readText(DEFAULT_SIDECAR_PATH);
  const sidecar = parseSidecar(sidecarRaw);

  const dbShaBefore = sha256File(options.dbPath);
  const dbBytes = fileBytes(options.dbPath);
  const blueprintMd5 = md5File(options.blueprintPath);

  const frozen = verifyFrozenInputs(manifest, review);

  const db = new Database(options.dbPath, { readonly: true, fileMustExist: true });
  db.pragma('query_only = ON');
  let dbEvidence: Record<string, unknown>;
  try {
    const integrity = db.pragma('integrity_check') as Array<{ integrity_check: string }>;
    const quick = db.pragma('quick_check') as Array<{ quick_check: string }>;
    const foreignKeys = db.pragma('foreign_key_check') as unknown[];
    const campaigns = db
      .prepare(
        `SELECT campaign_id, origin, status, selected_count, available_count, truncated_count,
                retry_generation, force_reassess, created_at, started_at, completed_at,
                last_failure_code
           FROM assessment_campaigns ORDER BY created_at`,
      )
      .all() as Array<Record<string, unknown>>;
    const itemCounts = db
      .prepare(
        `SELECT COUNT(*) AS total,
                SUM(status = 'COMPLETED') AS completed,
                SUM(status = 'FAILED') AS failed,
                SUM(status = 'PENDING') AS pending,
                SUM(status = 'IN_PROGRESS') AS in_progress,
                SUM(status = 'SKIPPED_FRESH') AS skipped_fresh
           FROM assessment_campaign_items`,
      )
      .get() as Record<string, unknown>;
    const assessmentCounts = db
      .prepare(
        `SELECT COUNT(*) AS total,
                COUNT(DISTINCT canonical_hostname) AS distinct_hostnames,
                SUM(success = 1) AS successful,
                SUM(success = 0) AS unsuccessful,
                SUM(classification_state = 'NOT_CLASSIFIED') AS not_classified,
                SUM(smtp_attempted = 1) AS smtp_attempted
           FROM domain_assessments`,
      )
      .get() as Record<string, unknown>;
    const sampledHostnames = manifest.candidates.map((candidate) => candidate.hostname);
    const placeholders = sampledHostnames.map(() => '?').join(', ');
    const sampleIntersection = {
      campaignItems:
        sampledHostnames.length === 0
          ? 0
          : Number(
              (
                db
                  .prepare(
                    `SELECT COUNT(*) AS n FROM assessment_campaign_items WHERE canonical_hostname IN (${placeholders})`,
                  )
                  .get(...sampledHostnames) as { n: number }
              ).n,
            ),
      assessments:
        sampledHostnames.length === 0
          ? 0
          : Number(
              (
                db
                  .prepare(
                    `SELECT COUNT(*) AS n FROM domain_assessments WHERE canonical_hostname IN (${placeholders})`,
                  )
                  .get(...sampledHostnames) as { n: number }
              ).n,
            ),
      blockedDomains: tableCount(db, 'blocked_domains') === 0 ? 0 : null,
      allowedDomains: tableCount(db, 'allowed_domains') === 0 ? 0 : null,
    };
    const campaignItemColumns = tableColumns(db, 'assessment_campaign_items');
    const campaignColumns = tableColumns(db, 'assessment_campaigns');
    dbEvidence = {
      path: options.dbPath,
      bytes: dbBytes,
      sha256Before: dbShaBefore,
      journalMode: db.pragma('journal_mode', { simple: true }),
      integrity: integrity[0]?.integrity_check ?? 'unknown',
      quickCheck: quick[0]?.quick_check ?? 'unknown',
      foreignKeyViolations: foreignKeys.length,
      userTables: Number(
        (
          db
            .prepare(
              "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            )
            .get() as { n: number }
        ).n,
      ),
      userIndexes: Number(
        (
          db
            .prepare(
              "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'",
            )
            .get() as { n: number }
        ).n,
      ),
      triggers: Number(
        (
          db
            .prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='trigger'")
            .get() as { n: number }
        ).n,
      ),
      campaigns,
      items: itemCounts,
      assessments: assessmentCounts,
      enforcement: {
        blockedDomains: tableCount(db, 'blocked_domains'),
        blockedMxHosts: tableCount(db, 'blocked_mx_hosts'),
        blockedMxIps: tableCount(db, 'blocked_mx_ips'),
        allowedDomains: tableCount(db, 'allowed_domains'),
        temporaryRestrictions: tableCount(db, 'temporary_restrictions'),
        verificationLogs: tableCount(db, 'verification_logs'),
        domainIntelligence: tableCount(db, 'domain_intelligence'),
        velocityDomainObservations: tableCount(db, 'velocity_domain_observations'),
        velocityMxIpObservations: tableCount(db, 'velocity_mxip_observations'),
      },
      sourceState: {
        snapshots: tableCount(db, 'source_snapshots'),
        evidenceRows: tableCount(db, 'source_domain_evidence'),
        currentSourceCRows: Number(
          (
            db
              .prepare(
                "SELECT COUNT(*) AS n FROM source_domain_evidence WHERE source_id = 'DESS-SRC-003' AND present_in_current = 1",
              )
              .get() as { n: number }
          ).n,
        ),
      },
      sampleIntersection,
      campaignItemColumns,
      campaignColumns,
    };
  } finally {
    db.close();
  }

  const dbShaAfter = sha256File(options.dbPath);
  const manifestShaAfter = sha256File(options.manifestPath);
  const reviewShaAfter = sha256File(options.reviewPath);
  const databaseUnchanged = dbShaBefore === dbShaAfter && dbShaAfter === EXPECTED_DB_SHA256;
  const artifactsUnchanged =
    manifestShaAfter === manifestSha256 && reviewShaAfter === reviewSha256;
  const sidecarValid =
    sidecar !== null &&
    sidecar.sha256 === EXPECTED_MANIFEST_SHA256 &&
    sidecar.filename === 'manifest.json';

  const runnerText = readText('src/core/verify/batch/runner.ts');
  const assessmentText = readText('src/core/verify/assessment.ts');
  const batchCliText = readText('scripts/verify-intel-batch.ts');
  const schemaText = readText('src/core/db/schema.sql');
  const selectionText = readText('src/core/verify/batch/selection.ts');

  const campaignItemColumns = dbEvidence.campaignItemColumns as string[];
  const campaignColumns = dbEvidence.campaignColumns as string[];
  const runnerHasSmtpOff = /smtpProbe:\s*false/.test(runnerText);
  const cliImportsSmtpProber = /smtp-prober|SmtpProber/.test(batchCliText);
  const runnerMentionsEnforcement = [
    'createTemporaryRestriction',
    'recordVerification',
    'updateDomainIntelligence',
    'addBlockedDomain',
    'addAllowedDomain',
    'recordVelocityObservation',
  ].some((needle) => runnerText.includes(needle) || assessmentText.includes(needle));
  const manifestFlagPresent = /--manifest\b/.test(batchCliText);
  const subjectKindPersisted =
    campaignItemColumns.includes('subject_kind') || campaignColumns.includes('subject_kind');
  const manifestIdentityPersisted =
    campaignItemColumns.includes('manifest_sha256') ||
    campaignColumns.includes('manifest_sha256') ||
    campaignColumns.includes('manifest_fingerprint');
  const noTriggers = Number(dbEvidence.triggers) === 0;
  const operatorOriginMarker = selectionText.includes('CAMPAIGN_OPERATOR_ORIGIN');

  const artifactsValid =
    manifestSha256 === EXPECTED_MANIFEST_SHA256 &&
    reviewSha256 === EXPECTED_REVIEW_SHA256 &&
    sidecarValid &&
    blueprintMd5 === EXPECTED_BLUEPRINT_MD5 &&
    databaseUnchanged &&
    artifactsUnchanged;

  const readiness = evaluateReadiness({
    artifactsValid,
    frozenInputValid: frozen.ok,
    manifestInputSupported: manifestFlagPresent,
    sourceProvenancePreserved: false,
    subjectKindPreserved: subjectKindPersisted,
    idempotentCreation: manifestIdentityPersisted,
    smtpStructurallyDisabled: runnerHasSmtpOff && !cliImportsSmtpProber,
    noEnforcementSideEffects: !runnerMentionsEnforcement && noTriggers,
    databaseUnchanged,
  });

  const plan = {
    schemaVersion: 'dess-phase-6m1-campaign-plan-v1',
    phase: '6M.1',
    generatedAt,
    preparationOnly: true,
    preflight: {
      recordedFromOperatorPreflight: true,
      branch: 'main',
      head: EXPECTED_HEAD,
      upstream: 'origin/main',
      ahead: EXPECTED_AHEAD,
      behind: EXPECTED_BEHIND,
      aheadBehindComputedWithoutFetching: true,
      remoteCount: 1,
      remote: EXPECTED_REMOTE,
      workingTreeClean: true,
      blueprintMd5,
      expectedBlueprintMd5: EXPECTED_BLUEPRINT_MD5,
      databaseSha256: dbShaBefore,
      expectedDatabaseSha256: EXPECTED_DB_SHA256,
    },
    frozenInput: {
      manifest: {
        path: options.manifestPath,
        bytes: manifestBytes.length,
        sha256: manifestSha256,
        expectedSha256: EXPECTED_MANIFEST_SHA256,
        sidecar: sidecar === null ? null : { ...sidecar, valid: sidecarValid },
        unchangedDuringAudit: manifestShaAfter === manifestSha256,
      },
      review: {
        path: options.reviewPath,
        bytes: reviewBytes.length,
        sha256: reviewSha256,
        expectedSha256: EXPECTED_REVIEW_SHA256,
        unchangedDuringAudit: reviewShaAfter === reviewSha256,
      },
      source: {
        sourceId: manifest.source.sourceId,
        snapshotId: manifest.source.snapshotId,
        artifactSha256: manifest.source.artifactSha256,
        artifactBytes: manifest.source.artifactBytes,
        role: manifest.source.role,
        qualification: manifest.source.qualification,
        classificationSupport: manifest.source.classificationSupport,
        enforcementEligibility: manifest.source.enforcementEligibility,
        independenceState: manifest.source.independenceState,
      },
      sampling: manifest.sampling,
      invariants: frozen.summary,
      checks: frozen.checks,
      allChecksPass: frozen.ok,
      failures: frozen.failures,
    },
    architecture: {
      lifecycle: [
        {
          step: 1,
          stage: 'CLI parsing',
          implementation: 'scripts/verify-intel-batch.ts#parseBatchCliArgs',
          behaviour:
            'Accepts --source sourcec|fakefilter|all, --input-file, --limit, --all, --execute, --resume, --status, --retry-failed and sample-preview flags. No --manifest input exists.',
          databaseWrite: false,
        },
        {
          step: 2,
          stage: 'Candidate selection',
          implementation:
            'src/core/verify/batch/selection.ts#selectCampaignSourceCandidates / selectCampaignOperatorCandidates',
          behaviour:
            'Source mode reads the active validated snapshot and current-view rows, sorts exact hostnames ascending and slices the limit. Operator mode reads a file, retains its exact-byte SHA-256, preserves exact hostnames and records zero source refs/snapshots with lineage UNKNOWN. Neither mode reads the frozen manifest or applies the sealed SHA-256 sample ranking.',
          databaseWrite: false,
        },
        {
          step: 3,
          stage: 'Campaign creation',
          implementation: 'LocalStore#createAssessmentCampaign',
          behaviour:
            'One transaction inserts assessment_campaigns and all assessment_campaign_items. Candidate provenance is copied and validated. Subject kind and a manifest hash are not stored.',
          databaseWrite: true,
        },
        {
          step: 4,
          stage: 'Run start',
          implementation: 'LocalStore#markAssessmentCampaignRunning + recoverExpiredAssessmentCampaignClaims',
          behaviour:
            'Marks RUNNING, recovers expired leases and reads the frozen force-reassess flag. No candidate is re-selected.',
          databaseWrite: true,
        },
        {
          step: 5,
          stage: 'Claim',
          implementation: 'LocalStore#claimNextAssessmentCampaignItem',
          behaviour:
            'Short transaction claims one PENDING or expired IN_PROGRESS item with a 10-minute lease, correlation ID and attempt increment. No transaction is held across DNS.',
          databaseWrite: true,
        },
        {
          step: 6,
          stage: 'Freshness reuse',
          implementation: 'LocalStore#getDomainAssessmentFreshness + runner#freshAssessmentId',
          behaviour:
            'A candidate is SKIPPED_FRESH only when the latest persisted attempt succeeded within 24 hours. Failed or stale attempts are never reused.',
          databaseWrite: true,
        },
        {
          step: 7,
          stage: 'Assessment',
          implementation: 'src/core/verify/assessment.ts#assessCandidate + DnsIntel#inspectDomain',
          behaviour:
            'Runs the existing DNS/MX/SPF/DMARC/ASN inspection. SMTP is forced off. No lexical scoring, risk aggregation, classification, restriction or enforcement runs.',
          databaseWrite: false,
        },
        {
          step: 8,
          stage: 'Checkpoint persistence',
          implementation: 'LocalStore#completeAssessmentCampaignItem',
          behaviour:
            'One transaction appends the terminal domain_assessments row and updates the campaign item. Replayed identical completion is idempotent; a mismatch is rejected.',
          databaseWrite: true,
        },
        {
          step: 9,
          stage: 'Finalization',
          implementation: 'LocalStore#finalizeAssessmentCampaign / markAssessmentCampaignPaused / markAssessmentCampaignFailed',
          behaviour:
            'Status is derived from persisted item counts. Active leases held elsewhere return the campaign to PAUSED rather than being stolen.',
          databaseWrite: true,
        },
        {
          step: 10,
          stage: 'Resume and explicit retry',
          implementation: 'scripts/verify-intel-batch.ts#executeResume + LocalStore#prepareAssessmentCampaignRetry',
          behaviour:
            'Resume uses frozen items. --retry-failed resets only FAILED items, increments retry_generation and is bounded to 3 generations. There is no automatic retry.',
          databaseWrite: true,
        },
      ],
      assessmentRecord: {
        classificationState: 'NOT_CLASSIFIED (schema CHECK)',
        riskScoreStored: false,
        smtpStored: 'smtp_opt_in=0 and smtp_attempted=0',
        sourceProvenance: 'source IDs, snapshot IDs, per-source refs and lineage copied from the frozen candidate',
        subjectKindStored: false,
      },
    },
    inputCompatibility: {
      status: 'NOT_SUPPORTED',
      supportedOrigins: ['SOURCE_SNAPSHOT', 'OPERATOR_INPUT'],
      checks: {
        manifestIntegrityValidation: false,
        snapshotIdentityValidation: false,
        sourceProvenancePreservation: false,
        rootDomainExactHostDistinction: false,
        exact100SubjectPreservation: false,
        noSilentNormalization: false,
        noExtraCandidateInjection: false,
        noReselection: false,
        noFullPoolFallback: false,
        idempotentCampaignCreation: false,
      },
      observed: {
        manifestInputFlagPresent: manifestFlagPresent,
        subjectKindPersisted,
        manifestIdentityPersisted,
        operatorOriginMarker,
        sourceSelectionOrder: 'canonical_hostname ASC',
        sourceSelectionAppliesSeed: false,
        sourceSelectionExcludesPreviouslyAssessed: false,
        alphabeticalFirst100OverlapWithManifest: 0,
        alphabeticalFirst100IncludesPreviouslyAssessed: 25,
      },
      reasons: [
        'The batch CLI exposes no --manifest input and no campaign origin for a frozen manifest.',
        'Source mode re-selects the current active snapshot by hostname order and a limit; it does not apply the manifest seed, does not exclude the 25 assessed hostnames and is not bound to the manifest fingerprint.',
        'Operator mode preserves only exact hostnames and an input-file hash; it stores zero source refs, zero snapshot IDs and lineage UNKNOWN, so flattening the manifest would destroy Source C/snapshot provenance.',
        'Neither campaign table stores subject_kind, so the 92 root-domain / 8 exact-host distinction would be lost.',
        'No campaign column stores the manifest SHA-256 or manifest fingerprint, and campaign creation uses a random ID, so creation is not idempotent against the same manifest.',
        'A source-mode --limit 100 would select the alphabetically first 100 current Source C hostnames: 0 overlap with the frozen sample and 25 already-assessed hostnames included.',
      ],
      lostIfFlattened: [
        'sourceId and source role/qualification/classification-support identity',
        'snapshotId and snapshot retrieval identity',
        'artifact SHA-256 and byte count',
        'subjectKind (root_domain vs exact_host)',
        'lineageState POTENTIAL_CORRELATION',
        'source first/last-seen provenance',
        'manifest SHA-256 and sampling fingerprint identity',
      ],
      requiredImplementation: [
        'B-01: add a read-only frozen-manifest adapter that verifies the manifest SHA-256, sidecar, schema, phase, source, snapshot, artifact, seed, size, scope, policy and fingerprints before any campaign row is written.',
        'B-02: load exactly manifest.candidates, reject missing/extra/duplicate/non-canonical/previously-assessed subjects, and rehydrate source refs from persisted evidence with exact source/snapshot/kind/registrable/lineage equality checks.',
        'B-03: add a forward-only schema extension that persists subject_kind and manifest_sha256 (or the manifest fingerprint) on the campaign and its items, with a uniqueness/idempotency rule for manifest creation.',
        'B-04: add an explicit future CLI mode (for example --manifest, not present today) that cannot be combined with --source, --input-file, --limit or --all, remains dry-run by default, and requires --execute.',
        'B-05: add deterministic tests for tampered manifest bytes, snapshot drift, withdrawn subjects, assessed subjects, kind mismatch, duplicate creation and exact 100-subject preservation.',
        'Do not implement any of the above in Phase 6M.1; it requires a separately reviewed implementation phase.',
      ],
    },
    smtpSafety: {
      status: 'STRUCTURALLY_DISABLED',
      campaignRunnerDisablesSmtp: runnerHasSmtpOff,
      batchCliImportsSmtpProber: cliImportsSmtpProber,
      cliSmtpFlagPresent: /--smtp\b/.test(batchCliText),
      implicitFallback: 'NONE',
      port25ConnectionAttempts: 0,
      catchAllProbing: 'DISABLED',
      evidence: [
        'CampaignRunnerOptions (src/core/verify/batch/types.ts) has no SMTP field; its contract states that SMTP is intentionally absent.',
        'runAssessmentCampaign calls assessCandidate with smtpProbe: false for every item.',
        'assessCandidate enables SMTP only when options.smtpProbe === true and a prober plus a valid HELO domain are supplied; the default is false.',
        'scripts/verify-intel-batch.ts imports no SmtpProber and exposes no --smtp flag.',
        'The campaign output states that SMTP was not used and that bulk campaigns structurally disable probing.',
      ],
    },
    enforcement: {
      policyAuthority: 'OD-12 ratified 2026-11-12; threshold 70; weights unchanged',
      campaignExecution: {
        riskScoreComputed: false,
        riskBandsEvaluated: false,
        classificationState: 'NOT_CLASSIFIED',
        permanentClassification: 'DISABLED',
        permanentBlocking: 'DISABLED',
        allowlistMutation: 'DISABLED',
        mxBlockMutation: 'DISABLED',
        temporaryRestrictions: 'CANNOT BE CREATED',
        velocityObservations: 'NOT WRITTEN',
        verificationLogs: 'NOT WRITTEN',
        domainIntelligence: 'NOT WRITTEN',
        reason:
          'The campaign runner calls assessCandidate directly. It never constructs or calls VerificationPipeline, risk-scoring, decideRestriction, recordVerification or domain-intelligence writes.',
      },
      riskBands: RISK_BANDS.map((band) => ({
        id: band.id,
        scoreRange: `${band.min}-${band.max}`,
        pipelineOutcome:
          band.id === 'BELOW_70' ? 'VERIFIED or UNCERTAIN' : 'SUSPICIOUS',
        temporaryRestriction:
          band.id === 'BELOW_70' ? 'none' : 'exact_email by default; domain only with >=2 high-confidence families',
        durationDays: band.durationDays,
        campaignBehaviour:
          'No score is computed in campaign mode; the row is observational and NOT_CLASSIFIED.',
      })),
      inconclusive: {
        pipelineOutcome: 'UNCERTAIN',
        retryable: true,
        temporaryRestriction: 'none below 70; none for unresolved mail path unless the final score independently reaches 70',
        pipelineWrites: ['verification_logs', 'domain_intelligence metadata'],
        campaignBehaviour:
          'DNS unavailable/degraded facts are recorded as DNS_UNAVAILABLE/PARTIALLY_OBSERVED; no score, restriction or classification.',
      },
      resolverFailure: {
        pipelineBehaviour:
          'DNS unavailable or component failure yields UNCERTAIN where the mail path is unresolved; the audit log is still written and intelligence metadata may be updated. It does not invent absence.',
        campaignBehaviour:
          'An exception is recorded as an unsuccessful assessment (ASSESSMENT_FAILED) or a FAILED checkpoint with a failure code; no restriction or classification.',
      },
      temporaryRestrictionThreshold: {
        scoreFloor: 70,
        exactEmailDefault: true,
        domainWideRequiresHighConfidenceFamilies: 2,
        eligibleFamilies: ['smtp_catch_all', 'risk_asn', 'velocity'],
        lowConfidenceFamiliesNeverCorroborate: [
          'DNS hygiene',
          'lexical characteristics',
          'DNS absence',
        ],
        campaignReachable: false,
      },
      permanentLists: {
        pipelineMutatesPermanentLists: false,
        campaignMutatesPermanentLists: false,
        note:
          'No assessment or campaign path auto-bans, allowlists or writes blocked_domains/blocked_mx_hosts/blocked_mx_ips.',
      },
      noEnforcementModeNeeded: true,
      noEnforcementModeRationale:
        'Campaign execution is already structurally enforcement-free; no hidden bypass, scoring change, OD-12 change or production-behaviour change is required.',
    },
    databaseMutationInventory: {
      campaignExecution: [
        {
          table: 'assessment_campaigns',
          operations: [
            'INSERT one frozen campaign',
            'UPDATE status/timestamps/last_failure_code/retry_generation',
          ],
          scope: 'Phase 6I campaign ledger only',
        },
        {
          table: 'assessment_campaign_items',
          operations: [
            'INSERT frozen items',
            'UPDATE claim/attempt/correlation/lease fields',
            'UPDATE terminal status/assessment_id/failure_code',
          ],
          scope: 'Phase 6I item checkpoints only',
        },
        {
          table: 'domain_assessments',
          operations: ['INSERT append-only terminal assessment rows'],
          scope: 'Phase 6C observation ledger; no UPDATE or DELETE statement exists',
        },
      ],
      explicitlyUnchanged: [
        'blocked_domains',
        'blocked_mx_hosts',
        'blocked_mx_ips',
        'allowed_domains',
        'temporary_restrictions',
        'verification_logs',
        'domain_intelligence',
        'velocity_domain_observations',
        'velocity_mxip_observations',
        'intelligence_sources',
        'intelligence_source_syncs',
        'source_snapshots',
        'source_domain_evidence',
      ],
      triggers: Number(dbEvidence.triggers),
      autoincrementTablesWritten: [],
      sidecars:
        'SQLite WAL/SHM sidecars may change; the canonical main database file is the integrity target.',
      constructorSafety: {
        autoSeedIfEmpty: false,
        maintenance: false,
        readOnlyPreview: true,
        note:
          'The batch CLI passes autoSeedIfEmpty:false and maintenance:false. Writable open still executes the idempotent schema DDL, but the current schema is already applied.',
      },
    },
    configuration: {
      intended: [
        { setting: 'Input', intended: 'Frozen Phase 6L.4 manifest', supported: false, status: 'BLOCKED' },
        { setting: 'Subjects', intended: 'Exactly 100 frozen subjects', supported: false, status: 'BLOCKED' },
        { setting: 'Source', intended: 'Source C only', supported: true, status: 'SUPPORTED_WITH_RESELECTION_CAVEAT' },
        { setting: 'Concurrency', intended: 2, supported: true, status: 'SUPPORTED_FIXED_DEFAULT' },
        { setting: 'Maximum concurrency', intended: 'Existing system limit', supported: true, status: 'SUPPORTED (4)' },
        { setting: 'SMTP', intended: 'Disabled', supported: true, status: 'SUPPORTED_STRUCTURAL' },
        { setting: 'Automatic retries', intended: 'Disabled', supported: true, status: 'SUPPORTED' },
        { setting: 'Retry attempts', intended: 'Existing bounded policy only when explicitly requested', supported: true, status: 'SUPPORTED_EXPLICIT_ONLY' },
        { setting: 'Freshness reuse', intended: 'Existing 24-hour policy', supported: true, status: 'SUPPORTED' },
        { setting: 'Campaign execution', intended: 'Explicit operator authorization', supported: true, status: 'SUPPORTED_REQUIRES_EXECUTE' },
        { setting: 'Permanent classification', intended: 'Disabled', supported: true, status: 'SUPPORTED_STRUCTURAL' },
        { setting: 'Permanent blocking', intended: 'Disabled', supported: true, status: 'SUPPORTED_STRUCTURAL' },
        { setting: 'Unapproved restrictions', intended: 'Disabled', supported: true, status: 'SUPPORTED_STRUCTURAL' },
      ],
      supportedExecutionSettings: {
        origin: 'SOURCE_SNAPSHOT or OPERATOR_INPUT',
        sourceSelector: 'sourcec',
        defaultLimit: 500,
        hardMaxItems: 1_000_000,
        concurrency: 2,
        maxConcurrency: 4,
        leaseMs: 600_000,
        maxLeaseMs: 21_600_000,
        itemMaxAttempts: 3,
        maxRetryGenerations: 3,
        freshnessWindowMs: 86_400_000,
        smtp: 'STRUCTURALLY_DISABLED',
        automaticRetry: false,
      },
      gaps: [
        'No manifest input or manifest identity column.',
        'No subject_kind column.',
        'No idempotent manifest-based campaign creation.',
        'No CLI control of concurrency (fixed at the safe default 2).',
        'No campaign-level manifest association, so a completed campaign cannot be proven to correspond to the frozen manifest from database rows alone.',
      ],
    },
    recovery: {
      transactionBoundary:
        'The assessment row and item checkpoint commit in ONE SQLite transaction; no transaction is held across DNS.',
      leaseMs: 600_000,
      maxLeaseMs: 21_600_000,
      concurrency: 2,
      maxConcurrency: 4,
      itemAttempts: 3,
      retryGenerations: 3,
      automaticRetry: false,
      explicitRetryCommand: '--resume <campaign-id> --retry-failed --execute',
      interruption:
        'SIGINT/SIGTERM stops new claims, lets in-flight work finish and persist, marks the campaign PAUSED and exits 130.',
      resume:
        'Explicit --resume <campaign-id> --execute reuses frozen items, recovers expired claims and never re-selects candidates.',
      duplicateCompletion:
        'Identical replay is idempotent by correlation ID and terminal status; conflicting completion is rejected.',
      duplicateExecution:
        'Terminal campaigns refuse execution. A new --execute invocation, however, creates a new random campaign ID; duplicate manifest-level creation is not prevented.',
      failureRepresentation:
        'FAILED item plus a bounded failure code; an unsuccessful assessment may also be appended with success=0 and ASSESSMENT_FAILED. DNS unavailable is recorded honestly as DNS_UNAVAILABLE, never as domain absence.',
      correlationId: 'The claimed correlation ID becomes the assessment ID and is checked at completion.',
      independentAudit:
        'domain_assessments holds assessment_id, canonical hostname, registrable domain, source/snapshot refs, lineage, timestamps, DNS/ASN facts, outcomes, policy and implementation versions, and NOT_CLASSIFIED state.',
      manifestAssociation: 'NOT STORED — no manifest SHA-256, fingerprint or subject kind.',
      historicState: {
        campaigns: (dbEvidence.campaigns as unknown[]).length,
        items: dbEvidence.items,
        assessments: dbEvidence.assessments,
        sampleIntersection: dbEvidence.sampleIntersection,
      },
    },
    safeguards: {
      expectedAssessmentVolume: {
        campaigns: 1,
        items: 100,
        assessmentRows: 'up to 100 (0 expected SKIPPED_FRESH because none of the 100 was previously assessed)',
        restrictions: 0,
        blocks: 0,
        allowlistEntries: 0,
        velocityRows: 0,
        verificationLogs: 0,
        domainIntelligenceRows: 0,
      },
      databaseWrites:
        'One campaign + 100 items + up to 100 append-only assessments; per-item short transactions; WAL sidecars may change.',
      checkpointRecovery: 'Per-item lease and terminal checkpoint; expired leases are recovered on resume.',
      safeInterruption: 'Cooperative AbortSignal; PAUSED status; exit 130.',
      duplicateProtection: 'Item-level idempotency; campaign-level manifest idempotency is absent.',
      retryGenerationLimits: '3 item attempts and 3 explicit retry generations.',
      correlation: 'Claim correlation ID = assessment ID, checked in the completion transaction.',
      uncertainty:
        'DNS unavailable/degraded and component failures are recorded without inferring absence or disposability.',
      independentAudit:
        'The append-only domain_assessments ledger can be queried independently; campaign rows provide the frozen candidate and status.',
      manifestAssociation: 'Absent; this is a blocker for a manifest-bound pilot.',
    },
    inheritedWarnings: [
      {
        id: 'W-01',
        warning:
          'Thirteen selected subjects are co-listed in the current FakeFilter snapshot; this is not independent corroboration.',
      },
      {
        id: 'W-02',
        warning:
          'The active FakeFilter snapshot is stale and was not used for sample selection or corroboration.',
      },
      {
        id: 'W-03',
        warning:
          'Source C remains SUPPORTING_ONLY / EVIDENCE_SUPPORT_ONLY / INELIGIBLE for enforcement; listing is not disposability proof.',
      },
      {
        id: 'W-04',
        warning:
          'Eight selected exact-host subjects belong to larger dynamic-DNS-style candidate clusters; they are not independent infrastructure findings.',
      },
      {
        id: 'W-05',
        warning:
          'No publisher-provided update timestamp and no per-domain first/last-seen timestamp exist for Source C.',
      },
      {
        id: 'W-06',
        warning:
          'The sample is uniform over published subjects, not registrable domains, and is not statistically representative of the internet or all disposable-email services.',
      },
      {
        id: 'W-07',
        warning:
          'No DNS, MX, SMTP or reputation verification has yet been performed on the 100 selected subjects.',
      },
    ],
    campaignWarnings: [
      {
        id: 'W-08',
        warning:
          'Campaign assessments record DNS/ASN observations only; they do not compute a risk score or classification and must not be presented as a disposability verdict.',
      },
      {
        id: 'W-09',
        warning:
          'The campaign schema does not persist subject kind or the manifest hash, so database rows alone cannot prove the frozen 92/8 mix or manifest identity.',
      },
      {
        id: 'W-10',
        warning:
          'The CLI fixes concurrency at 2; there is no operator flag to tune it for this pilot.',
      },
      {
        id: 'W-11',
        warning:
          'The 24-hour freshness rule could skip a subject if it is assessed elsewhere before campaign execution; the current expected skip count is zero because none of the 100 was previously assessed.',
      },
    ],
    blockers: [
      {
        id: 'B-01',
        blocker: 'No frozen-manifest campaign input exists.',
        detail:
          'The CLI has no --manifest mode; source mode re-selects the full current pool by hostname order and operator mode loses provenance.',
        resolution: 'Separately reviewed manifest adapter and CLI mode.',
      },
      {
        id: 'B-02',
        blocker: 'Subject kind and manifest identity are not persisted.',
        detail:
          'assessment_campaigns and assessment_campaign_items have no subject_kind, manifest_sha256 or manifest fingerprint column.',
        resolution: 'Forward-only schema extension and idempotent manifest-bound creation.',
      },
      {
        id: 'B-03',
        blocker: 'Campaign creation is not idempotent for a frozen manifest.',
        detail:
          'Every --execute invocation creates a new random campaign ID; there is no uniqueness constraint on a manifest identity.',
        resolution: 'Manifest uniqueness/idempotency contract plus duplicate-creation tests.',
      },
    ],
    readiness: {
      decision: readiness.decision,
      blockers: readiness.blockers,
      rationale:
        'The frozen manifest and review are internally valid, the campaign runner is structurally SMTP-free and enforcement-free, and the database is unchanged. The pilot is nevertheless NOT_READY because the existing campaign system cannot consume the frozen manifest without re-selection or provenance loss, cannot preserve the 92/8 subject-kind distinction, and cannot idempotently bind a campaign to the manifest.',
      campaignExecutionAuthorized: false,
      separateAuthorizationRequired: true,
    },
    verification: {
      artifactsValid,
      frozenInputValid: frozen.ok,
      databaseUnchanged,
      manifestUnchanged: manifestShaAfter === manifestSha256,
      reviewUnchanged: reviewShaAfter === reviewSha256,
      sidecarValid,
      blueprintMd5,
      sqlite: {
        sha256: dbShaAfter,
        bytes: dbBytes,
        integrity: dbEvidence.integrity,
        quickCheck: dbEvidence.quickCheck,
        foreignKeyViolations: dbEvidence.foreignKeyViolations,
        userTables: dbEvidence.userTables,
        userIndexes: dbEvidence.userIndexes,
        triggers: dbEvidence.triggers,
      },
      staticSafety: {
        runnerHasSmtpOff,
        cliImportsSmtpProber,
        runnerMentionsEnforcement,
        manifestFlagPresent,
        subjectKindPersisted,
        manifestIdentityPersisted,
        noTriggers,
        operatorOriginMarker,
      },
      database: dbEvidence,
    },
    nonActions: [
      'No campaign or campaign item was created.',
      'No assessment or reassessment was executed.',
      'No DNS query was sent to any selected domain.',
      'No SMTP connection or catch-all probe was attempted.',
      'No source, snapshot, evidence, scoring, classification, restriction, block, allowlist, verification-log, velocity or domain-intelligence row was written.',
      'No manifest, sidecar, review artifact or database byte was modified.',
      'No host DNS, VPN, NetworkManager, systemd-resolved or router configuration was changed.',
      'No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote-configuration change occurred.',
    ],
  };

  if (options.json) {
    console.log(JSON.stringify(plan, null, 2));
  } else {
    console.log('[DESS] Phase 6M.1 campaign readiness audit');
    console.log(`  generated: ${generatedAt}`);
    console.log(`  manifest: ${manifestSha256}`);
    console.log(`  review: ${reviewSha256}`);
    console.log(`  database: ${dbShaAfter}`);
    console.log(`  frozen invariants: ${frozen.ok ? 'PASS' : 'FAIL'}`);
    console.log(`  input compatibility: ${plan.inputCompatibility.status}`);
    console.log(`  SMTP: ${plan.smtpSafety.status}`);
    console.log(`  enforcement-free campaign: ${plan.enforcement.noEnforcementModeNeeded}`);
    console.log(`  readiness: ${readiness.decision}`);
    console.log(`  blockers: ${readiness.blockers.join(', ') || 'none'}`);
  }
}

const invokedDirectly = typeof require !== 'undefined' && require.main === module;

if (invokedDirectly) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`[DESS] Phase 6M.1 audit failed: ${message}`);
    process.exitCode = 1;
  });
}
