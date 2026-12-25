/**
 * [DESS] verify/batch/manifest.ts — frozen Phase 6M.2 manifest input contract
 * (Phase 6L.4 sample manifest / Phase 6L.5 accepted review).
 *
 * This is a MANIFEST-NATIVE input path: it loads the exact approved byte
 * sequence, verifies its checksum sidecar, validates the complete schema,
 * identity, sampling metadata and all six sampling fingerprints, and returns
 * the exact 100 published subjects. It NEVER:
 *   - normalizes, reorders, reselects or repairs a subject;
 *   - substitutes the current Source C snapshot or current pool;
 *   - flattens manifest provenance into operator input;
 *   - writes a database row, performs DNS/SMTP or creates a campaign.
 *
 * The approved SHA-256 is pinned in CODE (not in an operator input file), so
 * an arbitrary manifest cannot become authorized by presenting its own
 * expected hash. Test fixtures may inject an explicit approval object;
 * production CLI callers always use APPROVED_MANIFEST_APPROVAL.
 */

import { createHash } from 'node:crypto';
import { basename, dirname, join } from 'node:path';
import { readFileSync, statSync } from 'node:fs';

import { VerificationUsageError } from '../errors';
import { validateSourceHostname } from '../../sync/domain-validation';
import {
  SAMPLE_ELIGIBILITY_POLICY,
  SAMPLE_PLAN_VERSION,
} from './sample-plan';
import { DISTRIBUTED_SAMPLE_ALGORITHM } from './sampling';

/** Immutable Phase 6L.4 manifest identity approved by the Phase 6L.5 review. */
export interface ManifestApproval {
  readonly sha256: string;
  readonly bytes: number;
  readonly schemaVersion: string;
  readonly phase: string;
  readonly generationTimestampMs: number;
  readonly sourceId: string;
  readonly sourceName: string;
  readonly sourceSelector: string;
  readonly role: string;
  readonly qualification: string;
  readonly classificationSupport: string;
  readonly enforcementEligibility: string;
  readonly independenceState: string;
  readonly correlationWithFakeFilter: string;
  readonly snapshotId: string;
  readonly artifactSha256: string;
  readonly artifactBytes: number;
  readonly retrievedAt: number;
  readonly parserVersion: string;
  readonly importerVersion: string;
  readonly seed: string;
  readonly sampleSize: number;
  readonly scope: 'all' | 'root_domain' | 'exact_host';
  readonly populationCount: number;
  readonly exclusionCount: number;
  readonly shortfallCount: number;
  readonly truncatedCount: number;
  readonly rootCount: number;
  readonly exactCount: number;
  readonly fingerprints: {
    readonly candidateSet: string;
    readonly exclusionSet: string;
    readonly population: string;
    readonly selection: string;
    readonly manifest: string;
    readonly previouslyAssessed: string;
  };
}

/** Pinned authorization: exact approved manifest bytes and audited identity. */
export const APPROVED_MANIFEST_APPROVAL: ManifestApproval = {
  sha256: 'eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9',
  bytes: 80_047,
  schemaVersion: 'dess-phase-6l4-sample-manifest-v1',
  phase: '6L.4',
  generationTimestampMs: 1_797_006_751_168,
  sourceId: 'DESS-SRC-003',
  sourceName: 'disposable-email-domains blocklist (disposable_email_blocklist.conf)',
  sourceSelector: 'sourcec',
  role: 'SUPPORTING_ONLY_FEED',
  qualification: 'SUPPORTING_ONLY',
  classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
  enforcementEligibility: 'INELIGIBLE',
  independenceState: 'POTENTIAL_CORRELATION',
  correlationWithFakeFilter: 'POTENTIAL_CORRELATION',
  snapshotId: '9b67e30c-c0d9-4242-911f-105b13039f30',
  artifactSha256: '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df',
  artifactBytes: 161_845,
  retrievedAt: 1_797_006_305_646,
  parserVersion: 'sourcec-conf/1',
  importerVersion: 'dess-intel-import/1',
  seed: 'dess-phase-6l4-sourcec-20261211-v1',
  sampleSize: 100,
  scope: 'all',
  populationCount: 11_073,
  exclusionCount: 25,
  shortfallCount: 0,
  truncatedCount: 10_973,
  rootCount: 92,
  exactCount: 8,
  fingerprints: {
    candidateSet: 'fb0014d6182f2094ec1755b8b4abffe40972fe1be8b46a0c782a85a5cabc2450',
    exclusionSet: '4ca88b0130f9c2f326c1dfe3a39e491f340865a5b6fed283e9338ae13f815fd1',
    population: '9c44e28e51504376497e7eb75571ff41a4e719d2ad4867c4be57ccee6b57aab5',
    selection: 'befab8bdaeea7e1652ded96245c5bf8673b008d1f621ff08cbf7692373164a1a',
    manifest: '7ad0d732a55b817ca562a601d389615727831f52abf893d1c072512fbb54b82f',
    previouslyAssessed: 'ba070282e54a8cc6bf8e922e4ba917f99cbf941c0c4bcf722912f9ae5c12fc22',
  },
};

/** SHA-256 of the independent Phase 6L.5 accepted review artifact. */
export const APPROVED_REVIEW_SHA256 =
  '86306dd1e1c69ae83da8f0bae2de0c239101072cbf0b1560ccd75e9c95add839';

export const MANIFEST_EXCLUSION_REASON = 'PREVIOUSLY_ASSESSED';
export const MANIFEST_EXCLUSION_DETAIL = 'an assessment attempt already exists for this hostname';
export const MANIFEST_RANKING_ALGORITHM =
  'SHA-256(seed + NUL + canonicalHostname), ascending digest, lowest sampleSize subjects';
export const MANIFEST_SELECTION_RULE =
  'Rank every eligible canonical hostname by SHA-256(seed + NUL + canonicalHostname) ascending and select the lowest sampleSize digests; selected subjects are listed sorted by canonical hostname.';

export type ManifestSubjectKind = 'root_domain' | 'exact_host';
export type ManifestScope = 'all' | 'root_domain' | 'exact_host';
export type ManifestLineageState =
  | 'INDEPENDENT'
  | 'SHARED_LINEAGE'
  | 'POTENTIAL_CORRELATION'
  | 'UNKNOWN';

export interface ManifestCandidate {
  readonly hostname: string;
  readonly subjectKind: ManifestSubjectKind;
  readonly registrableDomain: string;
  readonly sourceId: string;
  readonly sourceName: string;
  readonly sourceRole: string;
  readonly sourceQualification: string;
  readonly snapshotId: string;
  readonly artifactSha256: string;
  readonly lineageState: ManifestLineageState;
  readonly sourceFirstSeen: null;
  readonly sourceLastSeen: null;
  readonly eligibility: 'ELIGIBLE';
  readonly previouslyAssessed: false;
}

export interface ManifestExclusion {
  readonly hostname: string;
  readonly subjectKind: ManifestSubjectKind;
  readonly sourceId: string;
  readonly snapshotId: string;
  readonly reason: string;
  readonly detail: string;
}

export interface ManifestWarning {
  readonly code: string;
  readonly message: string;
}

export interface LoadedSampleManifest {
  readonly manifestPath: string;
  readonly sidecarPath: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly schemaVersion: string;
  readonly phase: string;
  readonly generationTimestampMs: number;
  readonly generationTimestamp: string;
  readonly source: Readonly<{
    sourceId: string;
    sourceName: string;
    sourceSelector: string;
    role: string;
    qualification: string;
    classificationSupport: string;
    enforcementEligibility: string;
    independenceState: string;
    correlationWithFakeFilter: string;
    snapshotId: string;
    artifactSha256: string;
    artifactBytes: number;
    retrievedAt: number;
    retrievedAtIso: string;
    sourceGeneratedAt: null;
    parserVersion: string;
    importerVersion: string;
    freshnessState: 'FRESH';
    freshnessWindowHours: 72;
    snapshotAgeMsAtGeneration: number;
    snapshotAgeHoursAtGeneration: number;
    publisherUpdateTimestampAvailable: false;
    perDomainFirstSeenLastSeenAvailable: false;
    recentRetrievalStatement: string;
  }>;
  readonly sampling: Readonly<{
    seed: string;
    sampleSize: number;
    scope: ManifestScope;
    rankingAlgorithm: string;
    populationCount: number;
    exclusionCount: number;
    exclusionCounts: Readonly<{
      totalAssessedHostnames: number;
      matchedInCurrentPool: number;
      unmatchedNotInCurrentPool: number;
      samplerUnmatchedExclusions: number;
    }>;
    shortfallCount: number;
    truncatedCount: number;
    fingerprints: ManifestApproval['fingerprints'];
  }>;
  readonly selectedCount: number;
  readonly selectedKindCounts: Readonly<{ root_domain: number; exact_host: number }>;
  readonly candidates: readonly ManifestCandidate[];
  readonly exclusions: readonly ManifestExclusion[];
  readonly sourceIsolation: Readonly<{
    fakeFilterCandidatesUsed: false;
    crossSourceMerging: false;
    fakeFilterCorrelation: string;
  }>;
  readonly warnings: readonly ManifestWarning[];
  readonly policyNotes: readonly string[];
  readonly limitations: readonly string[];
  readonly manifestFingerprint: string;
}

export interface LoadSampleManifestOptions {
  /** Defaults to the pinned approved manifest; never supplied by the CLI. */
  readonly approval?: ManifestApproval;
  /** Defaults to `<manifest-without-.json>.sha256` next to the manifest. */
  readonly sidecarPath?: string;
}

/* ---------------------------------------------------------------------- */
/* Pure helpers (also used by fixture tests)                               */
/* ---------------------------------------------------------------------- */

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function sidecarPathFor(manifestPath: string): string {
  return manifestPath.endsWith('.json')
    ? `${manifestPath.slice(0, -'.json'.length)}.sha256`
    : `${manifestPath}.sha256`;
}

export function parseSidecar(text: string): { sha256: string; filename: string } {
  const match = /^([0-9a-f]{64})[ \t]+\*?([^\s]+)[ \t]*$/u.exec(text.trim());
  if (match === null) {
    throw new VerificationUsageError(
      'MANIFEST_SIDECAR_INVALID',
      'manifest sidecar must be a single "<64-hex-sha256>  <filename>" line',
    );
  }
  return { sha256: match[1], filename: match[2] };
}

export function fingerprintExclusions(exclusions: readonly ManifestExclusion[]): string {
  const line = (exclusion: ManifestExclusion): string =>
    [
      exclusion.reason,
      exclusion.sourceId,
      exclusion.snapshotId,
      exclusion.hostname,
      exclusion.subjectKind,
      exclusion.detail,
    ].join('\t');
  return sha256Hex(
    [...exclusions]
      .sort(
        (a, b) =>
          (a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : 0) ||
          (a.sourceId < b.sourceId ? -1 : a.sourceId > b.sourceId ? 1 : 0) ||
          (a.hostname < b.hostname ? -1 : a.hostname > b.hostname ? 1 : 0) ||
          (a.snapshotId < b.snapshotId ? -1 : a.snapshotId > b.snapshotId ? 1 : 0) ||
          (a.subjectKind < b.subjectKind ? -1 : a.subjectKind > b.subjectKind ? 1 : 0) ||
          (a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0),
      )
      .map(line)
      .join('\n'),
  );
}

export function fingerprintPreviouslyAssessedHostnames(hostnames: readonly string[]): string {
  return sha256Hex([...hostnames].sort(compareStrings).join('\n'));
}

export function fingerprintSelection(input: {
  readonly algorithm: string;
  readonly seed: string;
  readonly size: number;
  readonly populationFingerprint: string;
  readonly selectedHostnames: readonly string[];
}): string {
  const selectedHostnames = [...input.selectedHostnames].sort(compareStrings);
  return sha256Hex(
    [
      input.algorithm,
      input.seed,
      String(input.size),
      `population:${input.populationFingerprint}`,
      ...selectedHostnames.map((hostname) => `select:${hostname}`),
    ].join('\n'),
  );
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/* ---------------------------------------------------------------------- */
/* Strict manifest validation                                              */
/* ---------------------------------------------------------------------- */

const TOP_LEVEL_KEYS = [
  'phase', 'manifestSchemaVersion', 'generationTimestamp', 'generationTimestampMs',
  'sampler', 'eligibilityPolicy', 'source', 'sampling', 'selectedCount',
  'selectedKindCounts', 'candidates', 'exclusions', 'sourceIsolation',
  'warnings', 'policyNotes', 'limitations',
];
const SOURCE_KEYS = [
  'sourceId', 'sourceName', 'sourceSelector', 'role', 'qualification',
  'classificationSupport', 'enforcementEligibility', 'independenceState',
  'correlationWithFakeFilter', 'snapshotId', 'artifactSha256', 'artifactBytes',
  'retrievedAt', 'retrievedAtIso', 'sourceGeneratedAt', 'parserVersion',
  'importerVersion', 'freshnessState', 'freshnessWindowHours',
  'snapshotAgeMsAtGeneration', 'snapshotAgeHoursAtGeneration',
  'publisherUpdateTimestampAvailable', 'perDomainFirstSeenLastSeenAvailable',
  'recentRetrievalStatement',
];
const SAMPLING_KEYS = [
  'seed', 'sampleSize', 'scope', 'rankingAlgorithm', 'populationCount',
  'exclusionCount', 'exclusionCounts', 'shortfallCount', 'truncatedCount',
  'fingerprints',
];
const FINGERPRINT_KEYS = [
  'candidateSet', 'exclusionSet', 'population', 'selection', 'manifest',
  'previouslyAssessed',
];
const CANDIDATE_KEYS = [
  'hostname', 'subjectKind', 'registrableDomain', 'sourceId', 'sourceName',
  'sourceRole', 'sourceQualification', 'snapshotId', 'artifactSha256',
  'lineageState', 'sourceFirstSeen', 'sourceLastSeen', 'eligibility',
  'previouslyAssessed',
];
const EXCLUSION_KEYS = [
  'hostname', 'subjectKind', 'sourceId', 'snapshotId', 'reason', 'detail',
];

function fail(code: string, message: string): never {
  throw new VerificationUsageError(code, message);
}

function requireObject(value: unknown, label: string, keys?: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a JSON object`);
  }
  const object = value as Record<string, unknown>;
  if (keys !== undefined) {
    const actual = Object.keys(object).sort(compareStrings);
    const expected = [...keys].sort(compareStrings);
    if (JSON.stringify(actual) !== JSON.stringify(expected)) {
      fail('MANIFEST_SCHEMA_INVALID', `${label} fields do not match the approved schema`);
    }
  }
  return object;
}

function requireString(value: unknown, label: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a non-empty string (max ${maxLength})`);
  }
  return value;
}

function requireInteger(value: unknown, label: string, min: number, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function requireFiniteNumber(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < min || value > max) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a finite number between ${min} and ${max}`);
  }
  return value;
}

function requireHex64(value: unknown, label: string): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a lowercase 64-character hex digest`);
  }
  return value;
}

function requireEq(actual: unknown, expected: unknown, label: string, code: string): void {
  if (actual !== expected) {
    fail(code, `${label} does not match the approved frozen manifest`);
  }
}

function requireIsoTimestamp(iso: unknown, ms: number, label: string): void {
  if (typeof iso !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/u.test(iso)) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a microsecond ISO-8601 UTC timestamp`);
  }
  if (Date.parse(iso) !== ms) {
    fail('MANIFEST_IDENTITY_MISMATCH', `${label} does not match its Unix millisecond value`);
  }
}

function requireSubjectKind(value: unknown, label: string): ManifestSubjectKind {
  if (value === 'root_domain' || value === 'exact_host') return value;
  fail('MANIFEST_SUBJECT_KIND_INVALID', `${label} must be root_domain or exact_host`);
}

function requireLineage(value: unknown, label: string): ManifestLineageState {
  if (
    value === 'INDEPENDENT' ||
    value === 'SHARED_LINEAGE' ||
    value === 'POTENTIAL_CORRELATION' ||
    value === 'UNKNOWN'
  ) {
    return value;
  }
  fail('MANIFEST_SCHEMA_INVALID', `${label} is not a known lineage state`);
}

function requireStringArray(value: unknown, label: string, maxEntries: number): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > maxEntries) {
    fail('MANIFEST_SCHEMA_INVALID', `${label} must be a non-empty array (max ${maxEntries})`);
  }
  return value.map((entry) => requireString(entry, `${label}[]`, 2048));
}

/**
 * Loads and validates the approved manifest. Any mismatch rejects the entire
 * input before a caller can inspect candidates or touch a database.
 */
export function loadApprovedManifest(
  manifestPath: string,
  options: LoadSampleManifestOptions = {},
): LoadedSampleManifest {
  const approval = options.approval ?? APPROVED_MANIFEST_APPROVAL;
  if (typeof manifestPath !== 'string' || manifestPath.trim().length === 0) {
    fail('MANIFEST_PATH_INVALID', 'manifest path is required');
  }
  let bytes: Buffer;
  let stat: ReturnType<typeof statSync>;
  try {
    stat = statSync(manifestPath);
    if (!stat.isFile()) fail('MANIFEST_PATH_INVALID', 'manifest path must be a regular file');
    bytes = readFileSync(manifestPath);
  } catch (cause) {
    if (cause instanceof VerificationUsageError) throw cause;
    fail('MANIFEST_READ_FAILED', `cannot read manifest "${manifestPath}"`);
  }
  const sha256 = sha256Hex(bytes);
  requireEq(sha256, approval.sha256, 'manifest SHA-256', 'MANIFEST_HASH_NOT_APPROVED');
  requireEq(bytes.length, approval.bytes, 'manifest byte count', 'MANIFEST_BYTES_MISMATCH');

  const sidecarPath = options.sidecarPath ?? sidecarPathFor(manifestPath);
  let sidecar: { sha256: string; filename: string };
  try {
    sidecar = parseSidecar(readFileSync(sidecarPath, 'utf8'));
  } catch (cause) {
    if (cause instanceof VerificationUsageError) {
      fail('MANIFEST_SIDECAR_INVALID', `invalid sidecar "${sidecarPath}": ${cause.message}`);
    }
    fail('MANIFEST_SIDECAR_MISSING', `manifest sidecar "${sidecarPath}" is missing or unreadable`);
  }
  requireEq(sidecar.filename, basename(manifestPath), 'sidecar filename', 'MANIFEST_SIDECAR_INVALID');
  requireEq(sidecar.sha256, sha256, 'sidecar digest', 'MANIFEST_SIDECAR_MISMATCH');

  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    fail('MANIFEST_JSON_INVALID', 'manifest is not valid UTF-8 JSON');
  }
  const root = requireObject(parsed, 'manifest', TOP_LEVEL_KEYS);

  requireEq(root.phase, approval.phase, 'phase', 'MANIFEST_IDENTITY_MISMATCH');
  requireEq(
    root.manifestSchemaVersion,
    approval.schemaVersion,
    'manifestSchemaVersion',
    'MANIFEST_IDENTITY_MISMATCH',
  );
  const generationTimestampMs = requireInteger(
    root.generationTimestampMs,
    'generationTimestampMs',
    1,
  );
  requireEq(
    generationTimestampMs,
    approval.generationTimestampMs,
    'generationTimestampMs',
    'MANIFEST_IDENTITY_MISMATCH',
  );
  requireIsoTimestamp(root.generationTimestamp, generationTimestampMs, 'generationTimestamp');

  const sampler = requireObject(root.sampler, 'sampler', [
    'implementation', 'algorithm', 'selectionRule', 'deterministic',
  ]);
  requireEq(sampler.implementation, SAMPLE_PLAN_VERSION, 'sampler.implementation', 'MANIFEST_SAMPLER_MISMATCH');
  requireEq(
    sampler.algorithm,
    DISTRIBUTED_SAMPLE_ALGORITHM,
    'sampler.algorithm',
    'MANIFEST_SAMPLER_MISMATCH',
  );
  requireEq(sampler.selectionRule, MANIFEST_SELECTION_RULE, 'sampler.selectionRule', 'MANIFEST_SAMPLER_MISMATCH');
  requireEq(sampler.deterministic, true, 'sampler.deterministic', 'MANIFEST_SAMPLER_MISMATCH');

  const eligibilityPolicy = requireObject(root.eligibilityPolicy, 'eligibilityPolicy', ['id', 'version']);
  requireEq(
    eligibilityPolicy.id,
    SAMPLE_ELIGIBILITY_POLICY,
    'eligibilityPolicy.id',
    'MANIFEST_POLICY_MISMATCH',
  );
  requireEq(
    eligibilityPolicy.version,
    SAMPLE_ELIGIBILITY_POLICY,
    'eligibilityPolicy.version',
    'MANIFEST_POLICY_MISMATCH',
  );

  const src = requireObject(root.source, 'source', SOURCE_KEYS);
  requireEq(src.sourceId, approval.sourceId, 'source.sourceId', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(src.sourceName, approval.sourceName, 'source.sourceName', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(src.sourceSelector, approval.sourceSelector, 'source.sourceSelector', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(src.role, approval.role, 'source.role', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(src.qualification, approval.qualification, 'source.qualification', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(
    src.classificationSupport,
    approval.classificationSupport,
    'source.classificationSupport',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireEq(
    src.enforcementEligibility,
    approval.enforcementEligibility,
    'source.enforcementEligibility',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireEq(
    src.independenceState,
    approval.independenceState,
    'source.independenceState',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireEq(
    src.correlationWithFakeFilter,
    approval.correlationWithFakeFilter,
    'source.correlationWithFakeFilter',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireEq(src.snapshotId, approval.snapshotId, 'source.snapshotId', 'MANIFEST_SNAPSHOT_MISMATCH');
  requireEq(
    src.artifactSha256,
    approval.artifactSha256,
    'source.artifactSha256',
    'MANIFEST_SNAPSHOT_MISMATCH',
  );
  requireEq(
    src.artifactBytes,
    approval.artifactBytes,
    'source.artifactBytes',
    'MANIFEST_SNAPSHOT_MISMATCH',
  );
  const retrievedAt = requireInteger(src.retrievedAt, 'source.retrievedAt', 1);
  requireEq(retrievedAt, approval.retrievedAt, 'source.retrievedAt', 'MANIFEST_SNAPSHOT_MISMATCH');
  requireIsoTimestamp(src.retrievedAtIso, retrievedAt, 'source.retrievedAtIso');
  requireEq(src.sourceGeneratedAt, null, 'source.sourceGeneratedAt', 'MANIFEST_SOURCE_MISMATCH');
  requireEq(src.parserVersion, approval.parserVersion, 'source.parserVersion', 'MANIFEST_SNAPSHOT_MISMATCH');
  requireEq(src.importerVersion, approval.importerVersion, 'source.importerVersion', 'MANIFEST_SNAPSHOT_MISMATCH');
  requireEq(src.freshnessState, 'FRESH', 'source.freshnessState', 'MANIFEST_FRESHNESS_MISMATCH');
  requireEq(src.freshnessWindowHours, 72, 'source.freshnessWindowHours', 'MANIFEST_FRESHNESS_MISMATCH');
  const snapshotAgeMsAtGeneration = requireInteger(
    src.snapshotAgeMsAtGeneration,
    'source.snapshotAgeMsAtGeneration',
    0,
  );
  requireEq(
    snapshotAgeMsAtGeneration,
    generationTimestampMs - retrievedAt,
    'source.snapshotAgeMsAtGeneration',
    'MANIFEST_FRESHNESS_MISMATCH',
  );
  requireFiniteNumber(
    src.snapshotAgeHoursAtGeneration,
    'source.snapshotAgeHoursAtGeneration',
    0,
    72,
  );
  requireEq(
    src.publisherUpdateTimestampAvailable,
    false,
    'source.publisherUpdateTimestampAvailable',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireEq(
    src.perDomainFirstSeenLastSeenAvailable,
    false,
    'source.perDomainFirstSeenLastSeenAvailable',
    'MANIFEST_SOURCE_MISMATCH',
  );
  requireString(src.recentRetrievalStatement, 'source.recentRetrievalStatement', 2048);

  const sampling = requireObject(root.sampling, 'sampling', SAMPLING_KEYS);
  requireEq(sampling.seed, approval.seed, 'sampling.seed', 'MANIFEST_SAMPLING_MISMATCH');
  requireEq(sampling.sampleSize, approval.sampleSize, 'sampling.sampleSize', 'MANIFEST_SAMPLING_MISMATCH');
  requireEq(sampling.scope, approval.scope, 'sampling.scope', 'MANIFEST_SAMPLING_MISMATCH');
  requireEq(
    sampling.rankingAlgorithm,
    MANIFEST_RANKING_ALGORITHM,
    'sampling.rankingAlgorithm',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    sampling.populationCount,
    approval.populationCount,
    'sampling.populationCount',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    sampling.exclusionCount,
    approval.exclusionCount,
    'sampling.exclusionCount',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  const exclusionCounts = requireObject(sampling.exclusionCounts, 'sampling.exclusionCounts', [
    'totalAssessedHostnames', 'matchedInCurrentPool', 'unmatchedNotInCurrentPool',
    'samplerUnmatchedExclusions',
  ]);
  requireEq(
    exclusionCounts.totalAssessedHostnames,
    approval.exclusionCount,
    'exclusionCounts.totalAssessedHostnames',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    exclusionCounts.matchedInCurrentPool,
    approval.exclusionCount,
    'exclusionCounts.matchedInCurrentPool',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    exclusionCounts.unmatchedNotInCurrentPool,
    0,
    'exclusionCounts.unmatchedNotInCurrentPool',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    exclusionCounts.samplerUnmatchedExclusions,
    0,
    'exclusionCounts.samplerUnmatchedExclusions',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    sampling.shortfallCount,
    approval.shortfallCount,
    'sampling.shortfallCount',
    'MANIFEST_SAMPLING_MISMATCH',
  );
  requireEq(
    sampling.truncatedCount,
    approval.truncatedCount,
    'sampling.truncatedCount',
    'MANIFEST_SAMPLING_MISMATCH',
  );

  const fingerprintsRaw = requireObject(sampling.fingerprints, 'sampling.fingerprints', FINGERPRINT_KEYS);
  const fingerprints = {
    candidateSet: requireHex64(fingerprintsRaw.candidateSet, 'fingerprints.candidateSet'),
    exclusionSet: requireHex64(fingerprintsRaw.exclusionSet, 'fingerprints.exclusionSet'),
    population: requireHex64(fingerprintsRaw.population, 'fingerprints.population'),
    selection: requireHex64(fingerprintsRaw.selection, 'fingerprints.selection'),
    manifest: requireHex64(fingerprintsRaw.manifest, 'fingerprints.manifest'),
    previouslyAssessed: requireHex64(fingerprintsRaw.previouslyAssessed, 'fingerprints.previouslyAssessed'),
  };
  for (const key of FINGERPRINT_KEYS) {
    requireEq(
      fingerprints[key as keyof typeof fingerprints],
      approval.fingerprints[key as keyof typeof fingerprints],
      `sampling.fingerprints.${key}`,
      'MANIFEST_FINGERPRINT_MISMATCH',
    );
  }

  requireEq(root.selectedCount, approval.sampleSize, 'selectedCount', 'MANIFEST_COUNT_MISMATCH');
  const kindCounts = requireObject(root.selectedKindCounts, 'selectedKindCounts', [
    'root_domain', 'exact_host',
  ]);
  requireEq(kindCounts.root_domain, approval.rootCount, 'selectedKindCounts.root_domain', 'MANIFEST_COUNT_MISMATCH');
  requireEq(kindCounts.exact_host, approval.exactCount, 'selectedKindCounts.exact_host', 'MANIFEST_COUNT_MISMATCH');

  if (!Array.isArray(root.candidates) || root.candidates.length !== approval.sampleSize) {
    fail('MANIFEST_CANDIDATE_COUNT_MISMATCH', 'manifest must contain exactly the approved subject count');
  }
  const candidates: ManifestCandidate[] = [];
  const seenHostnames = new Set<string>();
  let rootCount = 0;
  let exactCount = 0;
  for (let index = 0; index < root.candidates.length; index += 1) {
    const raw = requireObject(root.candidates[index], `candidates[${index}]`, CANDIDATE_KEYS);
    const hostname = requireString(raw.hostname, `candidates[${index}].hostname`, 253);
    const checked = validateSourceHostname(hostname);
    if (!checked.valid || checked.canonicalHostname !== hostname) {
      fail('MANIFEST_NON_CANONICAL_HOSTNAME', `candidates[${index}].hostname is not canonical`);
    }
    const subjectKind = requireSubjectKind(raw.subjectKind, `candidates[${index}].subjectKind`);
    if (checked.entryKind !== subjectKind) {
      fail('MANIFEST_SUBJECT_KIND_MISMATCH', `candidates[${index}].subjectKind disagrees with published hostname`);
    }
    if (checked.registrableDomain !== raw.registrableDomain) {
      fail('MANIFEST_REGISTRABLE_DOMAIN_MISMATCH', `candidates[${index}].registrableDomain disagrees with hostname`);
    }
    if (subjectKind === 'root_domain') rootCount += 1;
    else exactCount += 1;
    if (seenHostnames.has(hostname)) {
      fail('MANIFEST_DUPLICATE_SUBJECT', `duplicate candidate hostname at index ${index}`);
    }
    if (index > 0 && candidates[index - 1].hostname >= hostname) {
      fail('MANIFEST_ORDER_INVALID', 'candidates must be sorted by exact canonical hostname');
    }
    seenHostnames.add(hostname);
    requireEq(raw.sourceId, approval.sourceId, `candidates[${index}].sourceId`, 'MANIFEST_SOURCE_MISMATCH');
    requireEq(raw.sourceName, approval.sourceName, `candidates[${index}].sourceName`, 'MANIFEST_SOURCE_MISMATCH');
    requireEq(raw.sourceRole, approval.role, `candidates[${index}].sourceRole`, 'MANIFEST_SOURCE_MISMATCH');
    requireEq(
      raw.sourceQualification,
      approval.qualification,
      `candidates[${index}].sourceQualification`,
      'MANIFEST_SOURCE_MISMATCH',
    );
    requireEq(raw.snapshotId, approval.snapshotId, `candidates[${index}].snapshotId`, 'MANIFEST_SNAPSHOT_MISMATCH');
    requireEq(
      raw.artifactSha256,
      approval.artifactSha256,
      `candidates[${index}].artifactSha256`,
      'MANIFEST_SNAPSHOT_MISMATCH',
    );
    const lineageState = requireLineage(raw.lineageState, `candidates[${index}].lineageState`);
    requireEq(
      lineageState,
      approval.independenceState,
      `candidates[${index}].lineageState`,
      'MANIFEST_LINEAGE_MISMATCH',
    );
    requireEq(raw.sourceFirstSeen, null, `candidates[${index}].sourceFirstSeen`, 'MANIFEST_TIMESTAMP_MISMATCH');
    requireEq(raw.sourceLastSeen, null, `candidates[${index}].sourceLastSeen`, 'MANIFEST_TIMESTAMP_MISMATCH');
    requireEq(raw.eligibility, 'ELIGIBLE', `candidates[${index}].eligibility`, 'MANIFEST_ELIGIBILITY_MISMATCH');
    requireEq(
      raw.previouslyAssessed,
      false,
      `candidates[${index}].previouslyAssessed`,
      'MANIFEST_PREVIOUSLY_ASSESSED_CONTRADICTION',
    );
    candidates.push({
      hostname,
      subjectKind,
      registrableDomain: checked.registrableDomain,
      sourceId: approval.sourceId,
      sourceName: approval.sourceName,
      sourceRole: approval.role,
      sourceQualification: approval.qualification,
      snapshotId: approval.snapshotId,
      artifactSha256: approval.artifactSha256,
      lineageState,
      sourceFirstSeen: null,
      sourceLastSeen: null,
      eligibility: 'ELIGIBLE',
      previouslyAssessed: false,
    });
  }
  if (rootCount !== approval.rootCount || exactCount !== approval.exactCount) {
    fail('MANIFEST_KIND_COUNT_MISMATCH', 'candidate subject-kind counts do not match the approved mix');
  }
  if (approval.sampleSize + approval.truncatedCount !== approval.populationCount) {
    fail('MANIFEST_SAMPLING_MISMATCH', 'sample size, truncation and population counts are inconsistent');
  }

  if (!Array.isArray(root.exclusions) || root.exclusions.length !== approval.exclusionCount) {
    fail('MANIFEST_EXCLUSION_COUNT_MISMATCH', 'manifest exclusion count does not match the approved set');
  }
  const exclusions: ManifestExclusion[] = [];
  const seenExclusions = new Set<string>();
  for (let index = 0; index < root.exclusions.length; index += 1) {
    const raw = requireObject(root.exclusions[index], `exclusions[${index}]`, EXCLUSION_KEYS);
    const hostname = requireString(raw.hostname, `exclusions[${index}].hostname`, 253);
    const checked = validateSourceHostname(hostname);
    if (!checked.valid || checked.canonicalHostname !== hostname) {
      fail('MANIFEST_NON_CANONICAL_HOSTNAME', `exclusions[${index}].hostname is not canonical`);
    }
    const subjectKind = requireSubjectKind(raw.subjectKind, `exclusions[${index}].subjectKind`);
    if (checked.entryKind !== subjectKind) {
      fail('MANIFEST_SUBJECT_KIND_MISMATCH', `exclusions[${index}].subjectKind disagrees with hostname`);
    }
    if (seenExclusions.has(hostname)) {
      fail('MANIFEST_DUPLICATE_EXCLUSION', `duplicate exclusion hostname at index ${index}`);
    }
    if (seenHostnames.has(hostname)) {
      fail('MANIFEST_EXCLUSION_CONFLICT', `exclusion "${hostname}" also appears in selected candidates`);
    }
    seenExclusions.add(hostname);
    requireEq(raw.sourceId, approval.sourceId, `exclusions[${index}].sourceId`, 'MANIFEST_SOURCE_MISMATCH');
    requireEq(raw.snapshotId, approval.snapshotId, `exclusions[${index}].snapshotId`, 'MANIFEST_SNAPSHOT_MISMATCH');
    requireEq(raw.reason, MANIFEST_EXCLUSION_REASON, `exclusions[${index}].reason`, 'MANIFEST_EXCLUSION_MISMATCH');
    requireEq(raw.detail, MANIFEST_EXCLUSION_DETAIL, `exclusions[${index}].detail`, 'MANIFEST_EXCLUSION_MISMATCH');
    exclusions.push({
      hostname,
      subjectKind,
      sourceId: approval.sourceId,
      snapshotId: approval.snapshotId,
      reason: MANIFEST_EXCLUSION_REASON,
      detail: MANIFEST_EXCLUSION_DETAIL,
    });
  }
  requireEq(
    fingerprintExclusions(exclusions),
    fingerprints.exclusionSet,
    'derived exclusion-set fingerprint',
    'MANIFEST_FINGERPRINT_MISMATCH',
  );
  requireEq(
    fingerprintPreviouslyAssessedHostnames(exclusions.map((entry) => entry.hostname)),
    fingerprints.previouslyAssessed,
    'derived previously-assessed fingerprint',
    'MANIFEST_FINGERPRINT_MISMATCH',
  );
  requireEq(
    fingerprintSelection({
      algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
      seed: approval.seed,
      size: approval.sampleSize,
      populationFingerprint: fingerprints.population,
      selectedHostnames: candidates.map((candidate) => candidate.hostname),
    }),
    fingerprints.selection,
    'derived selection fingerprint',
    'MANIFEST_FINGERPRINT_MISMATCH',
  );

  const isolation = requireObject(root.sourceIsolation, 'sourceIsolation', [
    'fakeFilterCandidatesUsed', 'crossSourceMerging', 'fakeFilterCorrelation',
  ]);
  requireEq(isolation.fakeFilterCandidatesUsed, false, 'sourceIsolation.fakeFilterCandidatesUsed', 'MANIFEST_ISOLATION_MISMATCH');
  requireEq(isolation.crossSourceMerging, false, 'sourceIsolation.crossSourceMerging', 'MANIFEST_ISOLATION_MISMATCH');
  requireEq(
    isolation.fakeFilterCorrelation,
    approval.correlationWithFakeFilter,
    'sourceIsolation.fakeFilterCorrelation',
    'MANIFEST_ISOLATION_MISMATCH',
  );

  if (!Array.isArray(root.warnings) || root.warnings.length === 0 || root.warnings.length > 64) {
    fail('MANIFEST_SCHEMA_INVALID', 'warnings must be a non-empty array (max 64)');
  }
  const warnings: ManifestWarning[] = root.warnings.map((entry, index) => {
    const warning = requireObject(entry, `warnings[${index}]`, ['code', 'message']);
    return {
      code: requireString(warning.code, `warnings[${index}].code`, 128),
      message: requireString(warning.message, `warnings[${index}].message`, 1024),
    };
  });

  return {
    manifestPath,
    sidecarPath,
    sha256,
    bytes: bytes.length,
    schemaVersion: approval.schemaVersion,
    phase: approval.phase,
    generationTimestampMs,
    generationTimestamp: root.generationTimestamp as string,
    source: {
      sourceId: approval.sourceId,
      sourceName: approval.sourceName,
      sourceSelector: approval.sourceSelector,
      role: approval.role,
      qualification: approval.qualification,
      classificationSupport: approval.classificationSupport,
      enforcementEligibility: approval.enforcementEligibility,
      independenceState: approval.independenceState,
      correlationWithFakeFilter: approval.correlationWithFakeFilter,
      snapshotId: approval.snapshotId,
      artifactSha256: approval.artifactSha256,
      artifactBytes: approval.artifactBytes,
      retrievedAt,
      retrievedAtIso: src.retrievedAtIso as string,
      sourceGeneratedAt: null,
      parserVersion: approval.parserVersion,
      importerVersion: approval.importerVersion,
      freshnessState: 'FRESH',
      freshnessWindowHours: 72,
      snapshotAgeMsAtGeneration,
      snapshotAgeHoursAtGeneration: src.snapshotAgeHoursAtGeneration as number,
      publisherUpdateTimestampAvailable: false,
      perDomainFirstSeenLastSeenAvailable: false,
      recentRetrievalStatement: src.recentRetrievalStatement as string,
    },
    sampling: {
      seed: approval.seed,
      sampleSize: approval.sampleSize,
      scope: approval.scope,
      rankingAlgorithm: MANIFEST_RANKING_ALGORITHM,
      populationCount: approval.populationCount,
      exclusionCount: approval.exclusionCount,
      exclusionCounts: {
        totalAssessedHostnames: exclusionCounts.totalAssessedHostnames as number,
        matchedInCurrentPool: exclusionCounts.matchedInCurrentPool as number,
        unmatchedNotInCurrentPool: exclusionCounts.unmatchedNotInCurrentPool as number,
        samplerUnmatchedExclusions: exclusionCounts.samplerUnmatchedExclusions as number,
      },
      shortfallCount: approval.shortfallCount,
      truncatedCount: approval.truncatedCount,
      fingerprints,
    },
    selectedCount: candidates.length,
    selectedKindCounts: {
      root_domain: rootCount,
      exact_host: exactCount,
    },
    candidates,
    exclusions,
    sourceIsolation: {
      fakeFilterCandidatesUsed: false,
      crossSourceMerging: false,
      fakeFilterCorrelation: approval.correlationWithFakeFilter,
    },
    warnings,
    policyNotes: requireStringArray(root.policyNotes, 'policyNotes', 64),
    limitations: requireStringArray(root.limitations, 'limitations', 64),
    manifestFingerprint: fingerprints.manifest,
  };
}

/** Resolve the sibling checksum sidecar path for diagnostics. */
export function siblingSidecarPath(manifestPath: string): string {
  return join(dirname(manifestPath), basename(sidecarPathFor(manifestPath)));
}
