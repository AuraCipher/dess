/**
 * [DESS] Phase 6L.5 — independent audit of the frozen Phase 6L.4 sample.
 *
 * This tool is deliberately independent of the Phase 6L.2 sample-plan
 * implementation: it reads the canonical SQLite database and the committed
 * manifest directly, reconstructs the documented ranking with node:crypto,
 * and recomputes every documented fingerprint from raw rows. It never imports
 * `buildSamplePlan`, `planSampleFromStore`, `selectDistributedSample` or any
 * other sampler helper.
 *
 * Read-only by construction:
 *   - the database is opened with `readonly: true` and `PRAGMA query_only=ON`;
 *   - no INSERT/UPDATE/DELETE/DDL/VACUUM/checkpoint is issued;
 *   - no DNS, SMTP, HTTP, source sync or campaign work is performed;
 *   - the manifest and sidecar are read as bytes and never rewritten.
 *
 * Usage:
 *   npx tsx scripts/audit-phase-6l5.ts --json
 *   npx tsx scripts/audit-phase-6l5.ts --json --db <path> --manifest <path>
 *
 * The `--json` output is the reproducible audit evidence persisted as
 * `ops/phase-6l5/review.json`.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { relative, resolve } from 'node:path';

import Database from 'better-sqlite3';
import { parse as parsePublicSuffix } from 'tldts';

import { validateSourceHostname } from '../src/core/sync/domain-validation';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  getIntelligenceSource,
} from '../src/core/sync/source-registry';

/* -------------------------------------------------------------------------- */
/* Frozen expectations (Phase 6L.4 identity)                                   */
/* -------------------------------------------------------------------------- */

const DEFAULT_DB_PATH = 'src/core/data/dess.sqlite';
const DEFAULT_MANIFEST_PATH = 'ops/phase-6l4/manifest.json';
const DEFAULT_SIDECAR_PATH = 'ops/phase-6l4/manifest.sha256';

const EXPECTED_MANIFEST_SHA256 =
  'eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9';
const EXPECTED_DB_SHA256 =
  'b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4';
const EXPECTED_DB_BYTES = 4_743_168;

const EXPECTED_SOURCE_ID = 'DESS-SRC-003';
const EXPECTED_SNAPSHOT_ID = '9b67e30c-c0d9-4242-911f-105b13039f30';
const EXPECTED_ARTIFACT_SHA256 =
  '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df';
const EXPECTED_ARTIFACT_BYTES = 161_845;
const EXPECTED_SEED = 'dess-phase-6l4-sourcec-20261211-v1';
const EXPECTED_SIZE = 100;
const EXPECTED_SCOPE = 'all';
const EXPECTED_POLICY = 'dess-sample-eligibility-v1';
const EXPECTED_PLAN_VERSION = 'dess-sample-plan-v1';
const EXPECTED_ALGORITHM = 'dess-distributed-sample-v1';
const EXPECTED_MANIFEST_SCHEMA = 'dess-phase-6l4-sample-manifest-v1';
const EXPECTED_PHASE = '6L.4';

const EXPECTED_POPULATION = 11_073;
const EXPECTED_CURRENT_ROWS = 11_098;
const EXPECTED_WITHDRAWN_ROWS = 6;
const EXPECTED_ASSESSED_ROWS = 35;
const EXPECTED_ASSESSED_HOSTNAMES = 25;
const EXPECTED_EXCLUSIONS = 25;
const EXPECTED_ROOT_ELIGIBLE = 10_086;
const EXPECTED_EXACT_ELIGIBLE = 987;
const EXPECTED_ROOT_CURRENT = 10_099;
const EXPECTED_EXACT_CURRENT = 999;
const EXPECTED_ROOT_EXCLUDED = 13;
const EXPECTED_EXACT_EXCLUDED = 12;
const EXPECTED_SELECTED_ROOT = 92;
const EXPECTED_SELECTED_EXACT = 8;

const EXPECTED_FAKEFILTER_SNAPSHOT_ID =
  '50b2bac1-4701-4eb5-a19e-cc80fce66236';
const EXPECTED_FAKEFILTER_ARTIFACT_SHA256 =
  '82b4f7d99b365c2b9f464b4f435f15443933adfaced4bc1707c4ea2709390a3e';
const EXPECTED_FAKEFILTER_CURRENT_ROWS = 4_767;

const FRESHNESS_WINDOW_MS = 72 * 60 * 60 * 1000;

/**
 * Phase 6L.2 documented exclusion-reason order. Duplicated here on purpose so
 * this audit does not depend on the sampler module for its fingerprint contract.
 */
const EXCLUSION_REASON_ORDER = [
  'UNKNOWN_SOURCE',
  'SOURCE_NOT_ACTIVATED',
  'SNAPSHOT_MISMATCH',
  'INVALID_CANONICAL_HOSTNAME',
  'NON_CANONICAL_HOSTNAME',
  'METADATA_MISMATCH',
  'DUPLICATE_HOSTNAME',
  'CONFLICTING_DUPLICATE',
  'OUT_OF_SCOPE',
  'PREVIOUSLY_ASSESSED',
] as const;

type EntryKind = 'root_domain' | 'exact_host';

/* -------------------------------------------------------------------------- */
/* Database row types                                                          */
/* -------------------------------------------------------------------------- */

interface EvidenceRow {
  canonical_hostname: string;
  registrable_domain: string;
  source_id: string;
  snapshot_id: string;
  source_first_seen: number | null;
  source_last_seen: number | null;
  entry_kind: EntryKind;
  lineage_state: string;
  present_in_current: number;
  providers: string | null;
}

interface SnapshotRow {
  snapshot_id: string;
  source_id: string;
  retrieved_at: number;
  validation_state: string;
  artifact_sha256: string | null;
  artifact_bytes: number | null;
  parsed_count: number;
  accepted_count: number;
  rejected_count: number;
  duplicate_count: number;
  source_generated_at: number | null;
  parser_version: string | null;
  importer_version: string | null;
  activated: number;
}

/* -------------------------------------------------------------------------- */
/* Manifest types (the persisted Phase 6L.4 schema)                            */
/* -------------------------------------------------------------------------- */

interface ManifestCandidate {
  hostname: string;
  subjectKind: EntryKind;
  registrableDomain: string;
  sourceId: string;
  sourceName: string;
  sourceRole: string;
  sourceQualification: string;
  snapshotId: string;
  artifactSha256: string;
  lineageState: string;
  sourceFirstSeen: number | null;
  sourceLastSeen: number | null;
  eligibility: string;
  previouslyAssessed: boolean;
}

interface ManifestExclusion {
  hostname: string;
  subjectKind: EntryKind;
  sourceId: string;
  snapshotId: string;
  reason: string;
  detail: string;
}

interface FrozenManifest {
  phase: string;
  manifestSchemaVersion: string;
  generationTimestamp: string;
  generationTimestampMs: number;
  sampler: {
    implementation: string;
    algorithm: string;
    selectionRule: string;
    deterministic: boolean;
  };
  eligibilityPolicy: {
    id: string;
    version: string;
  };
  source: {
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
    sourceGeneratedAt: number | null;
    parserVersion: string;
    importerVersion: string;
    freshnessState: string;
    freshnessWindowHours: number;
    snapshotAgeMsAtGeneration: number;
    snapshotAgeHoursAtGeneration: number;
    publisherUpdateTimestampAvailable: boolean;
    perDomainFirstSeenLastSeenAvailable: boolean;
    recentRetrievalStatement: string;
  };
  sampling: {
    seed: string;
    sampleSize: number;
    scope: string;
    rankingAlgorithm: string;
    populationCount: number;
    exclusionCount: number;
    exclusionCounts: {
      totalAssessedHostnames: number;
      matchedInCurrentPool: number;
      unmatchedNotInCurrentPool: number;
      samplerUnmatchedExclusions: number;
    };
    shortfallCount: number;
    truncatedCount: number;
    fingerprints: {
      candidateSet: string;
      exclusionSet: string;
      population: string;
      selection: string;
      manifest: string;
      previouslyAssessed: string;
    };
  };
  selectedCount: number;
  selectedKindCounts: {
    root_domain: number;
    exact_host: number;
  };
  candidates: ManifestCandidate[];
  exclusions: ManifestExclusion[];
  sourceIsolation: {
    fakeFilterCandidatesUsed: boolean;
    crossSourceMerging: boolean;
    fakeFilterCorrelation: string;
  };
  warnings: Array<{ code: string; message: string }>;
  policyNotes: string[];
  limitations: string[];
}

/* -------------------------------------------------------------------------- */
/* Fingerprint contracts (re-implemented, not imported)                        */
/* -------------------------------------------------------------------------- */

export interface SnapshotFingerprintInput {
  snapshotId: string;
  retrievedAt: number;
  artifactSha256: string | null;
  artifactBytes: number | null;
  parsedCount: number;
  acceptedCount: number;
  rejectedCount: number;
  duplicateCount: number;
  sourceGeneratedAt: number | null;
  parserVersion: string | null;
  importerVersion: string | null;
}

export interface CandidateFingerprintRow {
  canonicalHostname: string;
  entryKind: string;
  registrableDomain: string;
  sourceIds: readonly string[];
  sourceSnapshotIds: readonly string[];
  lineageState: string;
}

export interface ExclusionFingerprintRow {
  reason: string;
  sourceId: string;
  snapshotId: string;
  canonicalHostname: string;
  entryKind: string | null;
  detail: string | null;
}

export interface ManifestSourceFingerprint {
  sourceId: string;
  role: string;
  qualification: string;
  classificationSupport: string;
  enforcementEligibility: string;
  snapshotInput: string;
}

export interface ManifestFingerprintInput {
  planVersion: string;
  eligibilityPolicy: string;
  algorithm: string;
  seed: string;
  size: number;
  scope: string;
  sources: readonly ManifestSourceFingerprint[];
  evaluated: number;
  notCurrentIgnored: number;
  eligible: number;
  excluded: number;
  excludedByReason: Readonly<Record<string, number>>;
  previouslyAssessed: {
    intersectingPoolCount: number;
    canonicalAssessedHostnames: number;
    totalAssessedHostnames: number;
    invalidAssessedHostnames: number;
    fingerprint: string;
  };
  candidateSet: string;
  exclusionSet: string;
  population: string;
  selection: string;
  selected: readonly CandidateFingerprintRow[];
}

export interface SubjectKindCounts {
  root_domain: number;
  exact_host: number;
  total: number;
}

export interface RegistrableConcentration {
  uniqueRegistrableDomains: number;
  largestCluster: number;
  multiSubjectClusterCount: number;
  clusterSizeDistribution: Record<string, number>;
  clusters: Array<{ registrableDomain: string; count: number }>;
}

export interface TldSummary {
  tld: string;
  selected: number;
  population: number;
  selectedPct: number;
  populationPct: number;
  expectedSelected: number;
  deltaPct: number;
}

export interface SuffixCount {
  suffix: string;
  count: number;
}

export interface NamingPatterns {
  containsMailToken: number;
  containsTempToken: number;
  containsFakeToken: number;
  containsDisposableToken: number;
  containsTrashToken: number;
  containsSpamToken: number;
  numericFirstLabel: number;
  punycode: number;
  nonAscii: number;
  maxHostnameLength: number;
  maxLabelCount: number;
  labelCountDistribution: Record<string, number>;
}

export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function round(value: number, digits = 4): number {
  return Number(value.toFixed(digits));
}

function percentage(part: number, total: number): number {
  return total === 0 ? 0 : round((part / total) * 100, 4);
}

function tldOf(hostname: string): string {
  const labels = hostname.split('.');
  return labels.length > 0 && labels[labels.length - 1] !== ''
    ? labels[labels.length - 1]!
    : '(none)';
}

export function snapshotInputLine(snapshot: SnapshotFingerprintInput): string {
  return [
    snapshot.snapshotId,
    String(snapshot.retrievedAt),
    snapshot.artifactSha256 ?? 'none',
    String(snapshot.artifactBytes ?? 0),
    String(snapshot.parsedCount),
    String(snapshot.acceptedCount),
    String(snapshot.rejectedCount),
    String(snapshot.duplicateCount),
    snapshot.sourceGeneratedAt === null ? 'none' : String(snapshot.sourceGeneratedAt),
    snapshot.parserVersion ?? 'none',
    snapshot.importerVersion ?? 'none',
  ].join('\t');
}

export function rankSubjectHostnames(
  hostnames: readonly string[],
  seed: string,
  size: number,
): string[] {
  if (!Number.isInteger(size) || size < 0) {
    throw new TypeError('size must be a non-negative integer');
  }
  return hostnames
    .map((hostname) => ({
      hostname,
      digest: sha256Hex(`${seed}\u0000${hostname}`),
    }))
    .sort(
      (a, b) =>
        compareStrings(a.digest, b.digest) ||
        compareStrings(a.hostname, b.hostname),
    )
    .slice(0, size)
    .map((entry) => entry.hostname);
}

export function fingerprintPopulation(hostnames: readonly string[]): string {
  return sha256Hex([...hostnames].sort(compareStrings).join('\n'));
}

export function fingerprintSelection(input: {
  algorithm: string;
  seed: string;
  size: number;
  matchedExclusions?: readonly string[];
  populationFingerprint: string;
  selectedHostnames: readonly string[];
}): string {
  const matchedExclusions = [...(input.matchedExclusions ?? [])].sort(compareStrings);
  const selectedHostnames = [...input.selectedHostnames].sort(compareStrings);
  return sha256Hex(
    [
      input.algorithm,
      input.seed,
      String(input.size),
      ...matchedExclusions.map((hostname) => `exclude:${hostname}`),
      `population:${input.populationFingerprint}`,
      ...selectedHostnames.map((hostname) => `select:${hostname}`),
    ].join('\n'),
  );
}

export function candidateLine(row: CandidateFingerprintRow): string {
  return [
    row.canonicalHostname,
    row.entryKind,
    row.registrableDomain,
    row.sourceIds.join(','),
    row.sourceSnapshotIds.join(','),
    row.lineageState,
  ].join('\t');
}

export function fingerprintCandidateSet(
  rows: readonly CandidateFingerprintRow[],
): string {
  return sha256Hex(
    [...rows]
      .sort((a, b) => compareStrings(a.canonicalHostname, b.canonicalHostname))
      .map(candidateLine)
      .join('\n'),
  );
}

export function exclusionLine(row: ExclusionFingerprintRow): string {
  return [
    row.reason,
    row.sourceId,
    row.snapshotId,
    row.canonicalHostname,
    row.entryKind ?? '-',
    row.detail ?? '-',
  ].join('\t');
}

export function fingerprintExclusionSet(
  rows: readonly ExclusionFingerprintRow[],
): string {
  const sorted = [...rows].sort(
    (a, b) =>
      EXCLUSION_REASON_ORDER.indexOf(
        a.reason as (typeof EXCLUSION_REASON_ORDER)[number],
      ) -
        EXCLUSION_REASON_ORDER.indexOf(
          b.reason as (typeof EXCLUSION_REASON_ORDER)[number],
        ) ||
      compareStrings(a.sourceId, b.sourceId) ||
      compareStrings(a.canonicalHostname, b.canonicalHostname) ||
      compareStrings(a.snapshotId, b.snapshotId) ||
      compareStrings(a.entryKind ?? '', b.entryKind ?? '') ||
      compareStrings(a.detail ?? '', b.detail ?? ''),
  );
  return sha256Hex(sorted.map(exclusionLine).join('\n'));
}

export function buildManifestFingerprintLines(
  input: ManifestFingerprintInput,
): string[] {
  const sourceLines = [...input.sources]
    .sort((a, b) => compareStrings(a.sourceId, b.sourceId))
    .map((source) =>
      [
        'source',
        source.sourceId,
        source.role,
        source.qualification,
        source.classificationSupport,
        source.enforcementEligibility,
        source.snapshotInput,
      ].join('\t'),
    );
  const selectedLines = [...input.selected]
    .sort((a, b) => compareStrings(a.canonicalHostname, b.canonicalHostname))
    .map((candidate) => `selected=${candidateLine(candidate)}`);

  return [
    'DESS-SAMPLE-MANIFEST',
    input.planVersion,
    input.eligibilityPolicy,
    input.algorithm,
    `seed=${input.seed}`,
    `size=${input.size}`,
    `scope=${input.scope}`,
    ...sourceLines,
    `evaluated=${input.evaluated}`,
    `not_current_ignored=${input.notCurrentIgnored}`,
    `eligible=${input.eligible}`,
    `excluded=${input.excluded}`,
    ...EXCLUSION_REASON_ORDER.map(
      (reason) => `excluded_reason=${reason}\t${input.excludedByReason[reason] ?? 0}`,
    ),
    `previously_assessed=${input.previouslyAssessed.intersectingPoolCount}\t${input.previouslyAssessed.canonicalAssessedHostnames}\t${input.previouslyAssessed.totalAssessedHostnames}\t${input.previouslyAssessed.invalidAssessedHostnames}\t${input.previouslyAssessed.fingerprint}`,
    `candidate_set=${input.candidateSet}`,
    `exclusion_set=${input.exclusionSet}`,
    `population=${input.population}`,
    `selection=${input.selection}`,
    ...selectedLines,
  ];
}

export function fingerprintManifest(input: ManifestFingerprintInput): string {
  return sha256Hex(buildManifestFingerprintLines(input).join('\n'));
}

export function countSubjectKinds(
  subjects: readonly { subjectKind: string }[],
): SubjectKindCounts {
  let root = 0;
  let exact = 0;
  for (const subject of subjects) {
    if (subject.subjectKind === 'root_domain') root += 1;
    else if (subject.subjectKind === 'exact_host') exact += 1;
  }
  return { root_domain: root, exact_host: exact, total: root + exact };
}

export function summarizeRegistrableConcentration(
  subjects: readonly { registrableDomain: string }[],
): RegistrableConcentration {
  const counts = new Map<string, number>();
  for (const subject of subjects) {
    counts.set(subject.registrableDomain, (counts.get(subject.registrableDomain) ?? 0) + 1);
  }
  const clusters = [...counts.entries()]
    .map(([registrableDomain, count]) => ({ registrableDomain, count }))
    .sort(
      (a, b) =>
        b.count - a.count ||
        compareStrings(a.registrableDomain, b.registrableDomain),
    );
  const sizeCounts = new Map<number, number>();
  for (const cluster of clusters) {
    sizeCounts.set(cluster.count, (sizeCounts.get(cluster.count) ?? 0) + 1);
  }
  const clusterSizeDistribution: Record<string, number> = {};
  for (const size of [...sizeCounts.keys()].sort((a, b) => a - b)) {
    clusterSizeDistribution[String(size)] = sizeCounts.get(size)!;
  }
  return {
    uniqueRegistrableDomains: clusters.length,
    largestCluster: clusters.length > 0 ? clusters[0]!.count : 0,
    multiSubjectClusterCount: clusters.filter((cluster) => cluster.count > 1).length,
    clusterSizeDistribution,
    clusters,
  };
}

export function summarizeTlds(
  selectedHostnames: readonly string[],
  populationHostnames: readonly string[],
): TldSummary[] {
  const selectedCounts = new Map<string, number>();
  const populationCounts = new Map<string, number>();
  for (const hostname of selectedHostnames) {
    const tld = tldOf(hostname);
    selectedCounts.set(tld, (selectedCounts.get(tld) ?? 0) + 1);
  }
  for (const hostname of populationHostnames) {
    const tld = tldOf(hostname);
    populationCounts.set(tld, (populationCounts.get(tld) ?? 0) + 1);
  }
  const tlds = new Set([...selectedCounts.keys(), ...populationCounts.keys()]);
  return [...tlds]
    .map((tld) => {
      const selected = selectedCounts.get(tld) ?? 0;
      const population = populationCounts.get(tld) ?? 0;
      const selectedPct = percentage(selected, selectedHostnames.length);
      const populationPct = percentage(population, populationHostnames.length);
      return {
        tld,
        selected,
        population,
        selectedPct,
        populationPct,
        expectedSelected: round(
          (population / populationHostnames.length) * selectedHostnames.length,
        ),
        deltaPct: round(selectedPct - populationPct),
      };
    })
    .sort(
      (a, b) =>
        b.selected - a.selected ||
        b.population - a.population ||
        compareStrings(a.tld, b.tld),
    );
}

export function countPublicSuffixes(
  hostnames: readonly string[],
): SuffixCount[] {
  const counts = new Map<string, number>();
  for (const hostname of hostnames) {
    const suffix = parsePublicSuffix(hostname).publicSuffix ?? '(none)';
    counts.set(suffix, (counts.get(suffix) ?? 0) + 1);
  }
  return [...counts.entries()]
    .map(([suffix, count]) => ({ suffix, count }))
    .sort((a, b) => b.count - a.count || compareStrings(a.suffix, b.suffix));
}

function asciiOnly(value: string): boolean {
  return /^[\x00-\x7F]*$/.test(value);
}

export function summarizeNamingPatterns(
  hostnames: readonly string[],
): NamingPatterns {
  const lower = hostnames.map((hostname) => hostname.toLowerCase());
  const labelCounts = new Map<number, number>();
  for (const hostname of hostnames) {
    const labels = hostname.split('.').length;
    labelCounts.set(labels, (labelCounts.get(labels) ?? 0) + 1);
  }
  const labelCountDistribution: Record<string, number> = {};
  for (const labels of [...labelCounts.keys()].sort((a, b) => a - b)) {
    labelCountDistribution[String(labels)] = labelCounts.get(labels)!;
  }
  return {
    containsMailToken: lower.filter((hostname) => hostname.includes('mail')).length,
    containsTempToken: lower.filter((hostname) => hostname.includes('temp')).length,
    containsFakeToken: lower.filter((hostname) => hostname.includes('fake')).length,
    containsDisposableToken: lower.filter((hostname) => hostname.includes('disposable'))
      .length,
    containsTrashToken: lower.filter((hostname) => hostname.includes('trash')).length,
    containsSpamToken: lower.filter((hostname) => hostname.includes('spam')).length,
    numericFirstLabel: hostnames.filter((hostname) =>
      /^\d+$/.test(hostname.split('.')[0] ?? ''),
    ).length,
    punycode: hostnames.filter((hostname) => hostname.includes('xn--')).length,
    nonAscii: hostnames.filter((hostname) => !asciiOnly(hostname)).length,
    maxHostnameLength:
      hostnames.length === 0 ? 0 : Math.max(...hostnames.map((hostname) => hostname.length)),
    maxLabelCount:
      hostnames.length === 0
        ? 0
        : Math.max(...hostnames.map((hostname) => hostname.split('.').length)),
    labelCountDistribution,
  };
}

/* -------------------------------------------------------------------------- */
/* CLI and audit                                                               */
/* -------------------------------------------------------------------------- */

interface CliOptions {
  dbPath: string;
  manifestPath: string;
  sidecarPath: string;
  json: boolean;
}

const USAGE = [
  'Usage: npx tsx scripts/audit-phase-6l5.ts [options]',
  `  --db <path>        SQLite database (default: ${DEFAULT_DB_PATH})`,
  `  --manifest <path>  frozen manifest (default: ${DEFAULT_MANIFEST_PATH})`,
  `  --sidecar <path>   checksum sidecar (default: ${DEFAULT_SIDECAR_PATH})`,
  '  --json             emit the full audit evidence as JSON',
  '  --help             show this help',
].join('\n');

function parseArgs(argv: readonly string[]): CliOptions {
  const options: CliOptions = {
    dbPath: DEFAULT_DB_PATH,
    manifestPath: DEFAULT_MANIFEST_PATH,
    sidecarPath: DEFAULT_SIDECAR_PATH,
    json: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index]!;
    if (argument === '--json') {
      options.json = true;
    } else if (argument === '--db') {
      const value = argv[index + 1];
      if (value === undefined) throw new Error('--db requires a value');
      options.dbPath = value;
      index += 1;
    } else if (argument === '--manifest') {
      const value = argv[index + 1];
      if (value === undefined) throw new Error('--manifest requires a value');
      options.manifestPath = value;
      index += 1;
    } else if (argument === '--sidecar') {
      const value = argv[index + 1];
      if (value === undefined) throw new Error('--sidecar requires a value');
      options.sidecarPath = value;
      index += 1;
    } else if (argument === '--help' || argument === '-h') {
      console.log(USAGE);
      process.exitCode = 0;
    } else {
      throw new Error(`unknown argument: ${argument}`);
    }
  }
  return options;
}

function displayPath(path: string): string {
  const resolved = resolve(path);
  const relativePath = relative(process.cwd(), resolved);
  return relativePath.startsWith('..') ? path : relativePath;
}

function hashFile(path: string): { sha256: string; bytes: number } {
  const bytes = readFileSync(path);
  return {
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
  };
}

function roundHours(milliseconds: number): number {
  return round(milliseconds / 3_600_000, 2);
}

function pragmaValue(rows: unknown): string {
  if (
    !Array.isArray(rows) ||
    rows.length !== 1 ||
    typeof rows[0] !== 'object' ||
    rows[0] === null
  ) {
    return JSON.stringify(rows);
  }
  return String(Object.values(rows[0] as Record<string, unknown>)[0]);
}

function allTrue(checks: Record<string, boolean>): boolean {
  return Object.values(checks).every(Boolean);
}

function failedChecks(checks: Record<string, boolean>): string[] {
  return Object.entries(checks)
    .filter(([, value]) => !value)
    .map(([key]) => key);
}

function sourceIndependenceState(
  sourceId: string,
  otherSourceId: string,
): string {
  const source = getIntelligenceSource(sourceId);
  return (
    source.independenceAssessments.find(
      (assessment) => assessment.otherSourceId === otherSourceId,
    )?.state ?? 'MISSING'
  );
}

export async function main(argv: readonly string[]): Promise<void> {
  const options = parseArgs(argv);
  if (process.exitCode === 0 && argv.includes('--help')) {
    return;
  }

  const nowMs = Date.now();
  const manifestPath = resolve(options.manifestPath);
  const sidecarPath = resolve(options.sidecarPath);
  const dbPath = resolve(options.dbPath);

  for (const [label, path] of [
    ['manifest', manifestPath],
    ['sidecar', sidecarPath],
    ['database', dbPath],
  ] as const) {
    if (!existsSync(path)) throw new Error(`${label} not found: ${displayPath(path)}`);
  }

  const manifestBytesBefore = readFileSync(manifestPath);
  const manifestSha256 = createHash('sha256')
    .update(manifestBytesBefore)
    .digest('hex');
  const manifestBytes = manifestBytesBefore.length;
  const manifest = JSON.parse(
    manifestBytesBefore.toString('utf8'),
  ) as FrozenManifest;

  const sidecarText = readFileSync(sidecarPath, 'utf8');
  const sidecarMatch = /^([0-9a-f]{64}) {2}manifest\.json\n?$/.exec(sidecarText);
  const sidecarSha256 = sidecarMatch?.[1] ?? null;
  const sidecarFormatValid = sidecarMatch !== null;
  const sidecarFileMatches = sidecarSha256 === manifestSha256;

  const dbBefore = hashFile(dbPath);
  const dbStatBefore = statSync(dbPath);
  const walPath = `${dbPath}-wal`;
  const shmPath = `${dbPath}-shm`;
  const walExistsBefore = existsSync(walPath);
  const shmExistsBefore = existsSync(shmPath);
  const walBytesBefore = walExistsBefore ? statSync(walPath).size : 0;
  const shmBytesBefore = shmExistsBefore ? statSync(shmPath).size : 0;

  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  db.pragma('query_only = ON');

  let review: Record<string, unknown>;
  try {
    const currentRows = db
      .prepare(
        `SELECT canonical_hostname, registrable_domain, source_id, snapshot_id,
                source_first_seen, source_last_seen, entry_kind, lineage_state,
                present_in_current, providers
           FROM source_domain_evidence
          WHERE source_id = ? AND present_in_current = 1
          ORDER BY canonical_hostname ASC`,
      )
      .all(EXPECTED_SOURCE_ID) as EvidenceRow[];

    const withdrawnRows = db
      .prepare(
        `SELECT canonical_hostname, registrable_domain, source_id, snapshot_id,
                source_first_seen, source_last_seen, entry_kind, lineage_state,
                present_in_current, providers
           FROM source_domain_evidence
          WHERE source_id = ? AND present_in_current = 0
          ORDER BY canonical_hostname ASC`,
      )
      .all(EXPECTED_SOURCE_ID) as EvidenceRow[];

    const assessedRows = db
      .prepare(
        `SELECT DISTINCT canonical_hostname
           FROM domain_assessments
          ORDER BY canonical_hostname ASC`,
      )
      .all() as Array<{ canonical_hostname: string }>;
    const assessedHostnames = assessedRows.map((row) => row.canonical_hostname);
    const assessedSet = new Set(assessedHostnames);

    const snapshots = db
      .prepare(
        `SELECT snapshot_id, source_id, retrieved_at, validation_state,
                artifact_sha256, artifact_bytes, parsed_count, accepted_count,
                rejected_count, duplicate_count, source_generated_at,
                parser_version, importer_version, activated
           FROM source_snapshots
          ORDER BY source_id ASC, retrieved_at ASC`,
      )
      .all() as SnapshotRow[];
    const activeSnapshots = snapshots.filter((snapshot) => snapshot.activated === 1);
    const activeSourceC =
      activeSnapshots.find((snapshot) => snapshot.source_id === EXPECTED_SOURCE_ID) ??
      null;
    const activeFakeFilter =
      activeSnapshots.find(
        (snapshot) => snapshot.source_id === FAKEFILTER_SOURCE_ID,
      ) ?? null;
    if (activeSourceC === null) {
      throw new Error('Source C has no active snapshot');
    }
    if (activeFakeFilter === null) {
      throw new Error('FakeFilter has no active snapshot');
    }

    const fakeFilterRows = db
      .prepare(
        `SELECT canonical_hostname, entry_kind
           FROM source_domain_evidence
          WHERE source_id = ? AND present_in_current = 1
          ORDER BY canonical_hostname ASC`,
      )
      .all(FAKEFILTER_SOURCE_ID) as Array<{
      canonical_hostname: string;
      entry_kind: EntryKind;
    }>;
    const fakeFilterSet = new Set(
      fakeFilterRows.map((row) => row.canonical_hostname),
    );

    const campaignRows = db
      .prepare(
        `SELECT campaign_id, status
           FROM assessment_campaigns
          ORDER BY created_at ASC`,
      )
      .all() as Array<{ campaign_id: string; status: string }>;
    const campaignItemRows = db
      .prepare(
        `SELECT DISTINCT canonical_hostname
           FROM assessment_campaign_items
          ORDER BY canonical_hostname ASC`,
      )
      .all() as Array<{ canonical_hostname: string }>;
    const verificationRows = db
      .prepare(
        `SELECT DISTINCT root_domain
           FROM verification_logs
          ORDER BY root_domain ASC`,
      )
      .all() as Array<{ root_domain: string }>;
    const intelligenceRows = db
      .prepare(
        `SELECT domain
           FROM domain_intelligence
          ORDER BY domain ASC`,
      )
      .all() as Array<{ domain: string }>;
    const blockedRows = db
      .prepare('SELECT domain FROM blocked_domains ORDER BY domain ASC')
      .all() as Array<{ domain: string }>;
    const allowedRows = db
      .prepare('SELECT domain FROM allowed_domains ORDER BY domain ASC')
      .all() as Array<{ domain: string }>;
    const restrictionRows = db
      .prepare(
        `SELECT subject_label
           FROM temporary_restrictions
          WHERE subject_type = 'domain' AND active = 1 AND subject_label IS NOT NULL
          ORDER BY subject_label ASC`,
      )
      .all() as Array<{ subject_label: string }>;

    const count = (sql: string, ...params: unknown[]): number => {
      const row = db.prepare(sql).get(...params) as { n: number } | undefined;
      return row?.n ?? 0;
    };

    const currentSourceCRows = currentRows.length;
    const withdrawnSourceCRows = withdrawnRows.length;
    const totalSourceCEvidenceRows = currentSourceCRows + withdrawnSourceCRows;
    const assessedTotalRows = count(
      'SELECT COUNT(*) AS n FROM domain_assessments',
    );
    const campaignItemCount = count(
      'SELECT COUNT(*) AS n FROM assessment_campaign_items',
    );
    const campaignCount = count('SELECT COUNT(*) AS n FROM assessment_campaigns');
    const totalEvidenceRows = count(
      'SELECT COUNT(*) AS n FROM source_domain_evidence',
    );
    const currentEvidenceRows = count(
      'SELECT COUNT(*) AS n FROM source_domain_evidence WHERE present_in_current = 1',
    );
    const userTables = count(
      "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    );
    const userIndexes = count(
      "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'",
    );
    const allTables = count(
      "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table'",
    );

    const integrityCheck = pragmaValue(db.pragma('integrity_check'));
    const quickCheck = pragmaValue(db.pragma('quick_check'));
    const foreignKeyViolations = (
      db.pragma('foreign_key_check') as unknown[]
    ).length;
    const journalMode = pragmaValue(db.pragma('journal_mode'));

    const sourceDescriptor = getIntelligenceSource(SOURCEC_SOURCE_ID);
    const fakeFilterDescriptor = getIntelligenceSource(FAKEFILTER_SOURCE_ID);
    const sourceCIndependence = sourceIndependenceState(
      SOURCEC_SOURCE_ID,
      FAKEFILTER_SOURCE_ID,
    );
    const fakeFilterIndependence = sourceIndependenceState(
      FAKEFILTER_SOURCE_ID,
      SOURCEC_SOURCE_ID,
    );

    const currentRowsByHostname = new Map(
      currentRows.map((row) => [row.canonical_hostname, row]),
    );
    const eligibleRows = currentRows.filter(
      (row) => !assessedSet.has(row.canonical_hostname),
    );
    const eligibleHostnames = eligibleRows.map((row) => row.canonical_hostname);
    const selectedRanked = rankSubjectHostnames(
      eligibleHostnames,
      EXPECTED_SEED,
      EXPECTED_SIZE,
    );
    const selectedHostnames = [...selectedRanked].sort(compareStrings);
    const selectedSet = new Set(selectedHostnames);

    const manifestSelectedHostnames = manifest.candidates.map(
      (candidate) => candidate.hostname,
    );
    const manifestSelectedSet = new Set(manifestSelectedHostnames);
    const missingFromManifest = selectedHostnames.filter(
      (hostname) => !manifestSelectedSet.has(hostname),
    );
    const extraInManifest = [...manifestSelectedHostnames]
      .filter((hostname) => !selectedSet.has(hostname))
      .sort(compareStrings);

    const dbExclusions: ExclusionFingerprintRow[] = currentRows
      .filter((row) => assessedSet.has(row.canonical_hostname))
      .map((row) => ({
        reason: 'PREVIOUSLY_ASSESSED',
        sourceId: row.source_id,
        snapshotId: row.snapshot_id,
        canonicalHostname: row.canonical_hostname,
        entryKind: row.entry_kind,
        detail: 'an assessment attempt already exists for this hostname',
      }));
    const assessedInPool = dbExclusions.length;
    const assessedNotInPool = assessedHostnames.filter(
      (hostname) => !currentRowsByHostname.has(hostname),
    );
    const invalidAssessedHostnames = assessedHostnames.filter((hostname) => {
      const validated = validateSourceHostname(hostname);
      return !validated.valid || validated.canonicalHostname !== hostname;
    });

    const currentRowFailures = currentRows.filter((row) => {
      const validated = validateSourceHostname(row.canonical_hostname);
      return (
        !validated.valid ||
        validated.canonicalHostname !== row.canonical_hostname ||
        validated.registrableDomain !== row.registrable_domain ||
        validated.entryKind !== row.entry_kind ||
        row.source_id !== EXPECTED_SOURCE_ID ||
        row.snapshot_id !== EXPECTED_SNAPSHOT_ID ||
        row.present_in_current !== 1
      );
    });
    const duplicateCurrentHostnames =
      new Set(currentRows.map((row) => row.canonical_hostname)).size !==
      currentRows.length;

    const currentKinds = countSubjectKinds(
      currentRows.map((row) => ({ subjectKind: row.entry_kind })),
    );
    const withdrawnKinds = countSubjectKinds(
      withdrawnRows.map((row) => ({ subjectKind: row.entry_kind })),
    );
    const eligibleKinds = countSubjectKinds(
      eligibleRows.map((row) => ({ subjectKind: row.entry_kind })),
    );
    const excludedKinds = countSubjectKinds(
      dbExclusions.map((exclusion) => ({
        subjectKind: exclusion.entryKind ?? '',
      })),
    );

    const excludedByReason: Record<string, number> = {};
    for (const reason of EXCLUSION_REASON_ORDER) excludedByReason[reason] = 0;
    excludedByReason.PREVIOUSLY_ASSESSED = assessedInPool;

    const candidateRows: CandidateFingerprintRow[] = eligibleRows.map((row) => ({
      canonicalHostname: row.canonical_hostname,
      entryKind: row.entry_kind,
      registrableDomain: row.registrable_domain,
      sourceIds: [row.source_id],
      sourceSnapshotIds: [row.snapshot_id],
      lineageState: row.lineage_state,
    }));
    const selectedRows = eligibleRows
      .filter((row) => selectedSet.has(row.canonical_hostname))
      .map((row) => ({
        canonicalHostname: row.canonical_hostname,
        entryKind: row.entry_kind,
        registrableDomain: row.registrable_domain,
        sourceIds: [row.source_id],
        sourceSnapshotIds: [row.snapshot_id],
        lineageState: row.lineage_state,
      }));

    const assessedFingerprint = sha256Hex(
      [...assessedSet].sort(compareStrings).join('\n'),
    );
    const populationFingerprint = fingerprintPopulation(eligibleHostnames);
    const candidateSetFingerprint = fingerprintCandidateSet(candidateRows);
    const exclusionSetFingerprint = fingerprintExclusionSet(dbExclusions);
    const selectionFingerprint = fingerprintSelection({
      algorithm: EXPECTED_ALGORITHM,
      seed: EXPECTED_SEED,
      size: EXPECTED_SIZE,
      populationFingerprint,
      selectedHostnames,
    });

    const sourceSnapshotInput: SnapshotFingerprintInput = {
      snapshotId: activeSourceC.snapshot_id,
      retrievedAt: activeSourceC.retrieved_at,
      artifactSha256: activeSourceC.artifact_sha256,
      artifactBytes: activeSourceC.artifact_bytes,
      parsedCount: activeSourceC.parsed_count,
      acceptedCount: activeSourceC.accepted_count,
      rejectedCount: activeSourceC.rejected_count,
      duplicateCount: activeSourceC.duplicate_count,
      sourceGeneratedAt: activeSourceC.source_generated_at,
      parserVersion: activeSourceC.parser_version,
      importerVersion: activeSourceC.importer_version,
    };
    const sourceSnapshotLine = snapshotInputLine(sourceSnapshotInput);
    const manifestSourceFingerprint: ManifestSourceFingerprint = {
      sourceId: sourceDescriptor.sourceId,
      role: sourceDescriptor.role,
      qualification: sourceDescriptor.qualification,
      classificationSupport: sourceDescriptor.classificationSupport,
      enforcementEligibility: sourceDescriptor.enforcementEligibility,
      snapshotInput: sourceSnapshotLine,
    };

    const manifestFingerprintCommon = {
      planVersion: EXPECTED_PLAN_VERSION,
      eligibilityPolicy: EXPECTED_POLICY,
      algorithm: EXPECTED_ALGORITHM,
      seed: EXPECTED_SEED,
      size: EXPECTED_SIZE,
      scope: EXPECTED_SCOPE,
      sources: [manifestSourceFingerprint],
      evaluated: currentSourceCRows,
      notCurrentIgnored: 0,
      eligible: eligibleRows.length,
      excluded: dbExclusions.length,
      excludedByReason,
      previouslyAssessed: {
        intersectingPoolCount: assessedInPool,
        canonicalAssessedHostnames: assessedSet.size,
        totalAssessedHostnames: assessedHostnames.length,
        invalidAssessedHostnames: invalidAssessedHostnames.length,
        fingerprint: assessedFingerprint,
      },
      candidateSet: candidateSetFingerprint,
      exclusionSet: exclusionSetFingerprint,
      population: populationFingerprint,
      selection: selectionFingerprint,
    } satisfies Omit<ManifestFingerprintInput, 'selected'>;
    const manifestFingerprintFromDb = fingerprintManifest({
      ...manifestFingerprintCommon,
      selected: selectedRows,
    });
    const manifestFingerprintFromManifest = fingerprintManifest({
      ...manifestFingerprintCommon,
      selected: manifest.candidates.map((candidate) => ({
        canonicalHostname: candidate.hostname,
        entryKind: candidate.subjectKind,
        registrableDomain: candidate.registrableDomain,
        sourceIds: [candidate.sourceId],
        sourceSnapshotIds: [candidate.snapshotId],
        lineageState: candidate.lineageState,
      })),
    });

    const fingerprintChecks = {
      candidateSet:
        candidateSetFingerprint ===
        manifest.sampling.fingerprints.candidateSet,
      exclusionSet:
        exclusionSetFingerprint ===
        manifest.sampling.fingerprints.exclusionSet,
      population:
        populationFingerprint === manifest.sampling.fingerprints.population,
      selection:
        selectionFingerprint === manifest.sampling.fingerprints.selection,
      manifest:
        manifestFingerprintFromDb ===
        manifest.sampling.fingerprints.manifest,
      previouslyAssessed:
        assessedFingerprint ===
        manifest.sampling.fingerprints.previouslyAssessed,
      manifestSelfConsistent:
        manifestFingerprintFromManifest ===
        manifest.sampling.fingerprints.manifest,
    };

    const identityChecks = {
      phase: manifest.phase === EXPECTED_PHASE,
      schema: manifest.manifestSchemaVersion === EXPECTED_MANIFEST_SCHEMA,
      planVersion: manifest.sampler.implementation === EXPECTED_PLAN_VERSION,
      algorithm: manifest.sampler.algorithm === EXPECTED_ALGORITHM,
      selectionRule:
        typeof manifest.sampler.selectionRule === 'string' &&
        manifest.sampler.selectionRule.includes('SHA-256'),
      deterministic: manifest.sampler.deterministic === true,
      eligibilityPolicyId: manifest.eligibilityPolicy.id === EXPECTED_POLICY,
      eligibilityPolicyVersion:
        manifest.eligibilityPolicy.version === EXPECTED_POLICY,
      sourceId: manifest.source.sourceId === EXPECTED_SOURCE_ID,
      sourceName: manifest.source.sourceName === sourceDescriptor.name,
      sourceSelector: manifest.source.sourceSelector === 'sourcec',
      snapshotId: manifest.source.snapshotId === EXPECTED_SNAPSHOT_ID,
      snapshotDatabaseMatch:
        activeSourceC.snapshot_id === EXPECTED_SNAPSHOT_ID &&
        activeSourceC.validation_state === 'validated' &&
        activeSourceC.activated === 1,
      artifactSha256:
        manifest.source.artifactSha256 === EXPECTED_ARTIFACT_SHA256 &&
        activeSourceC.artifact_sha256 === EXPECTED_ARTIFACT_SHA256,
      artifactBytes:
        manifest.source.artifactBytes === EXPECTED_ARTIFACT_BYTES &&
        activeSourceC.artifact_bytes === EXPECTED_ARTIFACT_BYTES,
      retrievedAt:
        manifest.source.retrievedAt === activeSourceC.retrieved_at,
      retrievedAtIso:
        Date.parse(manifest.source.retrievedAtIso) ===
        activeSourceC.retrieved_at,
      sourceGeneratedAt:
        manifest.source.sourceGeneratedAt === null &&
        activeSourceC.source_generated_at === null,
      parserVersion:
        manifest.source.parserVersion === activeSourceC.parser_version,
      importerVersion:
        manifest.source.importerVersion === activeSourceC.importer_version,
      freshnessState: manifest.source.freshnessState === 'FRESH',
      freshnessWindow: manifest.source.freshnessWindowHours === 72,
      generationTimestamp:
        Date.parse(manifest.generationTimestamp) ===
        manifest.generationTimestampMs,
      snapshotAge:
        manifest.generationTimestampMs - manifest.source.retrievedAt ===
        manifest.source.snapshotAgeMsAtGeneration,
      snapshotAgeHours:
        Math.abs(
          manifest.source.snapshotAgeMsAtGeneration / 3_600_000 -
            manifest.source.snapshotAgeHoursAtGeneration,
        ) < 0.001,
      freshAtGeneration:
        manifest.source.snapshotAgeMsAtGeneration >= 0 &&
        manifest.source.snapshotAgeMsAtGeneration <= FRESHNESS_WINDOW_MS,
      seed: manifest.sampling.seed === EXPECTED_SEED,
      size:
        manifest.sampling.sampleSize === EXPECTED_SIZE &&
        manifest.selectedCount === EXPECTED_SIZE,
      scope: manifest.sampling.scope === EXPECTED_SCOPE,
      population:
        manifest.sampling.populationCount === EXPECTED_POPULATION,
      exclusions:
        manifest.sampling.exclusionCount === EXPECTED_EXCLUSIONS &&
        manifest.exclusions.length === EXPECTED_EXCLUSIONS,
      exclusionCounts:
        manifest.sampling.exclusionCounts.totalAssessedHostnames ===
          EXPECTED_ASSESSED_HOSTNAMES &&
        manifest.sampling.exclusionCounts.matchedInCurrentPool ===
          EXPECTED_EXCLUSIONS &&
        manifest.sampling.exclusionCounts.unmatchedNotInCurrentPool === 0 &&
        manifest.sampling.exclusionCounts.samplerUnmatchedExclusions === 0,
      shortfall: manifest.sampling.shortfallCount === 0,
      truncated:
        manifest.sampling.truncatedCount ===
        EXPECTED_POPULATION - EXPECTED_SIZE,
      kindCounts:
        manifest.selectedKindCounts.root_domain === EXPECTED_SELECTED_ROOT &&
        manifest.selectedKindCounts.exact_host === EXPECTED_SELECTED_EXACT,
      candidateCount: manifest.candidates.length === EXPECTED_SIZE,
      candidateUniqueness:
        new Set(manifestSelectedHostnames).size === EXPECTED_SIZE,
      candidateSorted:
        JSON.stringify(manifestSelectedHostnames) ===
        JSON.stringify([...manifestSelectedHostnames].sort(compareStrings)),
      exclusionReasons: manifest.exclusions.every(
        (exclusion) => exclusion.reason === 'PREVIOUSLY_ASSESSED',
      ),
      exclusionSorted:
        JSON.stringify(manifest.exclusions.map((exclusion) => exclusion.hostname)) ===
        JSON.stringify(
          manifest.exclusions
            .map((exclusion) => exclusion.hostname)
            .sort(compareStrings),
        ),
      policyRole: manifest.source.role === sourceDescriptor.role,
      policyQualification:
        manifest.source.qualification === sourceDescriptor.qualification,
      policyClassificationSupport:
        manifest.source.classificationSupport ===
        sourceDescriptor.classificationSupport,
      policyEnforcementEligibility:
        manifest.source.enforcementEligibility ===
        sourceDescriptor.enforcementEligibility,
      independence:
        manifest.source.independenceState === 'POTENTIAL_CORRELATION' &&
        manifest.source.correlationWithFakeFilter ===
          'POTENTIAL_CORRELATION' &&
        sourceCIndependence === 'POTENTIAL_CORRELATION' &&
        fakeFilterIndependence === 'POTENTIAL_CORRELATION',
      noPublisherTimestamp:
        manifest.source.publisherUpdateTimestampAvailable === false &&
        manifest.source.sourceGeneratedAt === null,
      noPerDomainTimestamp:
        manifest.source.perDomainFirstSeenLastSeenAvailable === false &&
        manifest.candidates.every(
          (candidate) =>
            candidate.sourceFirstSeen === null &&
            candidate.sourceLastSeen === null,
        ),
      sourceIsolation:
        manifest.sourceIsolation.fakeFilterCandidatesUsed === false &&
        manifest.sourceIsolation.crossSourceMerging === false &&
        manifest.sourceIsolation.fakeFilterCorrelation ===
          'POTENTIAL_CORRELATION',
      warnings:
        manifest.warnings.some(
          (warning) => warning.code === 'PREVIOUSLY_ASSESSED_EXCLUDED',
        ) &&
        manifest.warnings.some(
          (warning) => warning.code === 'SAMPLE_TRUNCATED',
        ) &&
        !manifest.warnings.some((warning) =>
          [
            'SAMPLE_SHORTFALL',
            'SOURCE_SNAPSHOT_STALE',
            'SOURCE_SNAPSHOT_DEGRADED',
            'SOURCE_NEVER_SYNCED',
            'SOURCE_NOT_ACTIVATED',
            'INVALID_ASSESSED_HOSTNAME',
            'UNMATCHED_EXCLUSIONS',
            'NO_ELIGIBLE_CANDIDATES',
          ].includes(warning.code),
        ),
      policyNotes:
        manifest.policyNotes.length > 0 &&
        manifest.policyNotes.some((note) => note.includes('SUPPORTING_ONLY')),
      limitations:
        manifest.limitations.length >= 8 &&
        manifest.limitations.every(
          (limitation) =>
            typeof limitation === 'string' && limitation.length > 0,
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('supporting-only'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('independent'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('publisher update'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('first-seen'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('registrable'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('dynamic-dns'),
        ) &&
        manifest.limitations.some((limitation) =>
          limitation.toLowerCase().includes('representative'),
        ),
      recentRetrievalStatement:
        typeof manifest.source.recentRetrievalStatement === 'string' &&
        manifest.source.recentRetrievalStatement
          .toLowerCase()
          .includes('does not establish'),
    };

    const candidateChecks = manifest.candidates.map((candidate) => {
      const validated = validateSourceHostname(candidate.hostname);
      const row = currentRowsByHostname.get(candidate.hostname);
      const canonical =
        validated.valid &&
        validated.canonicalHostname === candidate.hostname;
      const registryKindMatches =
        validated.valid && validated.entryKind === candidate.subjectKind;
      const registryRegistrableMatches =
        validated.valid &&
        validated.registrableDomain === candidate.registrableDomain;
      const inSnapshot =
        row !== undefined &&
        row.source_id === EXPECTED_SOURCE_ID &&
        row.snapshot_id === EXPECTED_SNAPSHOT_ID &&
        row.present_in_current === 1;
      const kindMatches =
        row !== undefined && row.entry_kind === candidate.subjectKind;
      const registrableMatches =
        row !== undefined &&
        row.registrable_domain === candidate.registrableDomain;
      const lineageMatches =
        row !== undefined &&
        row.lineage_state === 'POTENTIAL_CORRELATION' &&
        candidate.lineageState === 'POTENTIAL_CORRELATION';
      const provenanceOk =
        candidate.sourceId === EXPECTED_SOURCE_ID &&
        candidate.sourceName === sourceDescriptor.name &&
        candidate.sourceRole === sourceDescriptor.role &&
        candidate.sourceQualification === sourceDescriptor.qualification &&
        candidate.snapshotId === EXPECTED_SNAPSHOT_ID &&
        candidate.artifactSha256 === EXPECTED_ARTIFACT_SHA256 &&
        candidate.sourceFirstSeen === null &&
        candidate.sourceLastSeen === null &&
        lineageMatches;
      const previouslyAssessed = assessedSet.has(candidate.hostname);
      const eligible =
        candidate.eligibility === 'ELIGIBLE' &&
        candidate.previouslyAssessed === false &&
        !previouslyAssessed;
      const ok =
        canonical &&
        registryKindMatches &&
        registryRegistrableMatches &&
        inSnapshot &&
        kindMatches &&
        registrableMatches &&
        provenanceOk &&
        eligible;
      return {
        hostname: candidate.hostname,
        subjectKind: candidate.subjectKind,
        registrableDomain: candidate.registrableDomain,
        canonical,
        registryKindMatches,
        registryRegistrableMatches,
        inSnapshot,
        kindMatches,
        registrableMatches,
        provenanceOk,
        eligible,
        previouslyAssessed,
        ok,
      };
    });

    const exclusionChecks = manifest.exclusions.map((exclusion) => {
      const row = currentRowsByHostname.get(exclusion.hostname);
      const assessed = assessedSet.has(exclusion.hostname);
      const reason = exclusion.reason === 'PREVIOUSLY_ASSESSED';
      const source =
        exclusion.sourceId === EXPECTED_SOURCE_ID &&
        exclusion.snapshotId === EXPECTED_SNAPSHOT_ID;
      const kind = row !== undefined && row.entry_kind === exclusion.subjectKind;
      const detail =
        exclusion.detail ===
        'an assessment attempt already exists for this hostname';
      return {
        hostname: exclusion.hostname,
        subjectKind: exclusion.subjectKind,
        reason: exclusion.reason,
        assessed,
        reasonMatches: reason,
        sourceMatches: source,
        kindMatches: kind,
        detailMatches: detail,
        ok: assessed && reason && source && kind && detail,
      };
    });
    const manifestExclusionSet = new Set(
      manifest.exclusions.map((exclusion) => exclusion.hostname),
    );
    const exclusionSetMatchesAssessed =
      manifestExclusionSet.size === assessedSet.size &&
      [...manifestExclusionSet].every((hostname) => assessedSet.has(hostname)) &&
      [...assessedSet].every((hostname) => manifestExclusionSet.has(hostname));

    const selectedSubjects = manifest.candidates.map((candidate) => ({
      hostname: candidate.hostname,
      subjectKind: candidate.subjectKind,
      registrableDomain: candidate.registrableDomain,
    }));
    const populationSubjects = eligibleRows.map((row) => ({
      hostname: row.canonical_hostname,
      subjectKind: row.entry_kind,
      registrableDomain: row.registrable_domain,
    }));
    const selectedKinds = countSubjectKinds(selectedSubjects);
    const selectedConcentration =
      summarizeRegistrableConcentration(selectedSubjects);
    const populationConcentration =
      summarizeRegistrableConcentration(populationSubjects);

    const exactHostCounts = new Map<string, number>();
    for (const row of eligibleRows) {
      if (row.entry_kind !== 'exact_host') continue;
      exactHostCounts.set(
        row.registrable_domain,
        (exactHostCounts.get(row.registrable_domain) ?? 0) + 1,
      );
    }
    const selectedExactHosts = selectedSubjects.filter(
      (subject) => subject.subjectKind === 'exact_host',
    );
    const exactHostClusters = selectedExactHosts.map((subject) => ({
      hostname: subject.hostname,
      registrableDomain: subject.registrableDomain,
      eligibleExactHostsUnderRegistrableDomain:
        exactHostCounts.get(subject.registrableDomain) ?? 0,
      selectedExactHostsUnderRegistrableDomain: selectedExactHosts.filter(
        (candidate) =>
          candidate.registrableDomain === subject.registrableDomain,
      ).length,
      registrableDomainSelectedAsRoot: selectedSubjects.some(
        (candidate) =>
          candidate.subjectKind === 'root_domain' &&
          candidate.hostname === subject.registrableDomain,
      ),
      registrableDomainPresentAsRootInSource: eligibleRows.some(
        (row) =>
          row.entry_kind === 'root_domain' &&
          row.canonical_hostname === subject.registrableDomain,
      ),
    }));
    const selectedExactHostsWithSelectedRoot = exactHostClusters.filter(
      (cluster) => cluster.registrableDomainSelectedAsRoot,
    ).length;
    const selectedExactHostsWithSourceRoot = exactHostClusters.filter(
      (cluster) => cluster.registrableDomainPresentAsRootInSource,
    ).length;
    const selectedRootsWithSelectedExactChild = selectedSubjects.filter(
      (subject) =>
        subject.subjectKind === 'root_domain' &&
        selectedExactHosts.some(
          (candidate) => candidate.registrableDomain === subject.hostname,
        ),
    ).length;

    const tldSummaries = summarizeTlds(
      selectedSubjects.map((subject) => subject.hostname),
      populationSubjects.map((subject) => subject.hostname),
    );
    const selectedSuffixCounts = countPublicSuffixes(
      selectedSubjects.map((subject) => subject.hostname),
    );
    const populationSuffixCounts = countPublicSuffixes(
      populationSubjects.map((subject) => subject.hostname),
    );
    const populationSuffixMap = new Map(
      populationSuffixCounts.map((suffix) => [suffix.suffix, suffix.count]),
    );
    const topPublicSuffixes = selectedSuffixCounts
      .slice(0, 15)
      .map((suffix) => ({
        suffix: suffix.suffix,
        selected: suffix.count,
        population: populationSuffixMap.get(suffix.suffix) ?? 0,
      }));
    const namingPatterns = summarizeNamingPatterns(
      selectedSubjects.map((subject) => subject.hostname),
    );
    const providerRows = currentRows.filter(
      (row) => row.providers !== null,
    ).length;
    const sourceFirstSeenRows = currentRows.filter(
      (row) => row.source_first_seen !== null,
    ).length;
    const sourceLastSeenRows = currentRows.filter(
      (row) => row.source_last_seen !== null,
    ).length;

    const selectedOverlapWithFakeFilter = manifest.candidates.filter(
      (candidate) => fakeFilterSet.has(candidate.hostname),
    );
    const populationOverlapWithFakeFilter = eligibleRows.filter((row) =>
      fakeFilterSet.has(row.canonical_hostname),
    );
    const selectedWithFakeFilterProvenance = manifest.candidates.filter(
      (candidate) =>
        candidate.sourceId !== EXPECTED_SOURCE_ID ||
        candidate.sourceRole !== sourceDescriptor.role ||
        candidate.sourceQualification !== sourceDescriptor.qualification ||
        candidate.artifactSha256 !== EXPECTED_ARTIFACT_SHA256,
    );
    const fakeFilterAgeHours = roundHours(
      nowMs - activeFakeFilter.retrieved_at,
    );
    const fakeFilterFreshness =
      fakeFilterAgeHours <= 72 ? 'FRESH' : 'STALE';
    const sourceCAgeHours = roundHours(nowMs - activeSourceC.retrieved_at);
    const sourceCFreshness =
      sourceCAgeHours <= 72 ? 'FRESH' : 'STALE';

    const campaignItemSet = new Set(
      campaignItemRows.map((row) => row.canonical_hostname),
    );
    const verificationSet = new Set(
      verificationRows.map((row) => row.root_domain),
    );
    const intelligenceSet = new Set(intelligenceRows.map((row) => row.domain));
    const blockedSet = new Set(blockedRows.map((row) => row.domain));
    const allowedSet = new Set(allowedRows.map((row) => row.domain));
    const restrictionSet = new Set(
      restrictionRows.map((row) => row.subject_label),
    );
    const activeCampaigns = campaignRows.filter((campaign) =>
      ['READY', 'RUNNING', 'PAUSED'].includes(campaign.status),
    );
    const selectedInCampaignItems = selectedHostnames.filter((hostname) =>
      campaignItemSet.has(hostname),
    );
    const selectedInAssessments = selectedHostnames.filter((hostname) =>
      assessedSet.has(hostname),
    );
    const selectedInBlocked = selectedHostnames.filter((hostname) =>
      blockedSet.has(hostname),
    );
    const selectedInAllowed = selectedHostnames.filter((hostname) =>
      allowedSet.has(hostname),
    );
    const selectedInRestrictions = selectedHostnames.filter((hostname) =>
      restrictionSet.has(hostname),
    );
    const selectedInIntelligence = selectedHostnames.filter((hostname) =>
      intelligenceSet.has(hostname),
    );
    const selectedInVerificationLogs = selectedHostnames.filter((hostname) =>
      verificationSet.has(hostname),
    );

    const sourcePolicyChecks = {
      registryRole: sourceDescriptor.role === 'SUPPORTING_ONLY_FEED',
      registryQualification:
        sourceDescriptor.qualification === 'SUPPORTING_ONLY',
      registryClassificationSupport:
        sourceDescriptor.classificationSupport === 'EVIDENCE_SUPPORT_ONLY',
      registryEnforcementEligibility:
        sourceDescriptor.enforcementEligibility === 'INELIGIBLE',
      registryIndependence:
        sourceCIndependence === 'POTENTIAL_CORRELATION' &&
        fakeFilterIndependence === 'POTENTIAL_CORRELATION',
      manifestRole: manifest.source.role === sourceDescriptor.role,
      manifestQualification:
        manifest.source.qualification === sourceDescriptor.qualification,
      manifestClassificationSupport:
        manifest.source.classificationSupport ===
        sourceDescriptor.classificationSupport,
      manifestEnforcementEligibility:
        manifest.source.enforcementEligibility ===
        sourceDescriptor.enforcementEligibility,
      manifestIndependence:
        manifest.source.independenceState === 'POTENTIAL_CORRELATION' &&
        manifest.source.correlationWithFakeFilter ===
          'POTENTIAL_CORRELATION',
      databaseActivated: activeSourceC.activated === 1,
      databaseValidated: activeSourceC.validation_state === 'validated',
      databaseSnapshot: activeSourceC.snapshot_id === EXPECTED_SNAPSHOT_ID,
      databaseArtifact:
        activeSourceC.artifact_sha256 === EXPECTED_ARTIFACT_SHA256 &&
        activeSourceC.artifact_bytes === EXPECTED_ARTIFACT_BYTES,
      allLineagePotential:
        currentRows.every(
          (row) => row.lineage_state === 'POTENTIAL_CORRELATION',
        ),
      noSourceTimestamps:
        sourceFirstSeenRows === 0 && sourceLastSeenRows === 0,
      noProviderAttribution: providerRows === 0,
      noPublisherTimestamp: activeSourceC.source_generated_at === null,
    };

    const fakeFilterChecks = {
      activeSnapshot:
        activeFakeFilter.snapshot_id === EXPECTED_FAKEFILTER_SNAPSHOT_ID,
      artifact:
        activeFakeFilter.artifact_sha256 ===
        EXPECTED_FAKEFILTER_ARTIFACT_SHA256,
      currentRows:
        fakeFilterRows.length === EXPECTED_FAKEFILTER_CURRENT_ROWS,
      noFakeFilterProvenance:
        selectedWithFakeFilterProvenance.length === 0 &&
        manifest.candidates.every(
          (candidate) => candidate.sourceId === EXPECTED_SOURCE_ID,
        ),
      noCrossSourceMerging:
        manifest.sourceIsolation.crossSourceMerging === false &&
        manifest.sourceIsolation.fakeFilterCandidatesUsed === false,
      correlationUnchanged:
        manifest.source.correlationWithFakeFilter ===
          'POTENTIAL_CORRELATION' &&
        manifest.source.independenceState === 'POTENTIAL_CORRELATION' &&
        sourceCIndependence === 'POTENTIAL_CORRELATION',
      noCampaignItems:
        selectedInCampaignItems.length === 0,
      noAssessments:
        selectedInAssessments.length === 0,
    };

    const operationalChecks = {
      noActiveCampaigns: activeCampaigns.length === 0,
      campaignsCompleted:
        campaignRows.length === 2 &&
        campaignRows.every((campaign) => campaign.status === 'COMPLETED'),
      campaignItems:
        campaignItemCount === EXPECTED_ASSESSED_ROWS &&
        campaignItemCount === 35,
      assessments:
        assessedTotalRows === EXPECTED_ASSESSED_ROWS &&
        assessedTotalRows === 35,
      noBlocked: blockedRows.length === 0 && selectedInBlocked.length === 0,
      noAllowed: allowedRows.length === 0 && selectedInAllowed.length === 0,
      noTemporaryRestrictions:
        restrictionRows.length === 0 && selectedInRestrictions.length === 0,
      noDomainIntelligence:
        intelligenceRows.length === 0 && selectedInIntelligence.length === 0,
      noVerificationLogs:
        verificationRows.length === 0 &&
        selectedInVerificationLogs.length === 0,
    };

    const dbAfter = hashFile(dbPath);
    const dbStatAfter = statSync(dbPath);
    const walExistsAfter = existsSync(walPath);
    const shmExistsAfter = existsSync(shmPath);
    const walBytesAfter = walExistsAfter ? statSync(walPath).size : 0;
    const shmBytesAfter = shmExistsAfter ? statSync(shmPath).size : 0;
    const manifestBytesAfter = readFileSync(manifestPath);
    const manifestSha256After = createHash('sha256')
      .update(manifestBytesAfter)
      .digest('hex');

    const sqliteChecks = {
      hashBefore: dbBefore.sha256 === EXPECTED_DB_SHA256,
      hashAfter: dbAfter.sha256 === EXPECTED_DB_SHA256,
      hashUnchanged: dbBefore.sha256 === dbAfter.sha256,
      bytesBefore: dbBefore.bytes === EXPECTED_DB_BYTES,
      bytesAfter: dbAfter.bytes === EXPECTED_DB_BYTES,
      integrity: integrityCheck === 'ok',
      quick: quickCheck === 'ok',
      foreignKeys: foreignKeyViolations === 0,
      sourceCCurrentRows: currentSourceCRows === EXPECTED_CURRENT_ROWS,
      sourceCWithdrawnRows:
        withdrawnSourceCRows === EXPECTED_WITHDRAWN_ROWS,
      sourceCTotalRows:
        totalSourceCEvidenceRows ===
        EXPECTED_CURRENT_ROWS + EXPECTED_WITHDRAWN_ROWS,
      assessedRows: assessedTotalRows === EXPECTED_ASSESSED_ROWS,
      assessedHostnames:
        assessedHostnames.length === EXPECTED_ASSESSED_HOSTNAMES,
      population: eligibleRows.length === EXPECTED_POPULATION,
      exclusions: assessedInPool === EXPECTED_EXCLUSIONS,
      rootEligible: eligibleKinds.root_domain === EXPECTED_ROOT_ELIGIBLE,
      exactEligible: eligibleKinds.exact_host === EXPECTED_EXACT_ELIGIBLE,
      rootCurrent: currentKinds.root_domain === EXPECTED_ROOT_CURRENT,
      exactCurrent: currentKinds.exact_host === EXPECTED_EXACT_CURRENT,
      rootExcluded: excludedKinds.root_domain === EXPECTED_ROOT_EXCLUDED,
      exactExcluded: excludedKinds.exact_host === EXPECTED_EXACT_EXCLUDED,
      activeSnapshots: activeSnapshots.length === 2,
      sourceCActive: activeSourceC.snapshot_id === EXPECTED_SNAPSHOT_ID,
      fakeFilterActive:
        activeFakeFilter.snapshot_id === EXPECTED_FAKEFILTER_SNAPSHOT_ID,
      campaigns: campaignCount === 2,
      campaignItems: campaignItemCount === 35,
      assessments: assessedTotalRows === 35,
      tables: userTables === 16,
      indexes: userIndexes === 23,
      noDuplicateCurrentHostnames: !duplicateCurrentHostnames,
      allCurrentValid: currentRowFailures.length === 0,
      allAssessedCanonical: invalidAssessedHostnames.length === 0,
    };

    const manifestChecks = {
      sha256: manifestSha256 === EXPECTED_MANIFEST_SHA256,
      sidecarFormat: sidecarFormatValid,
      sidecarMatches: sidecarFileMatches,
      bytes: manifestBytes > 0,
      unchanged: manifestSha256 === manifestSha256After,
      identity: allTrue(identityChecks),
      fingerprints: allTrue(fingerprintChecks),
      selectedCount: manifest.candidates.length === EXPECTED_SIZE,
      selectedUnique:
        new Set(manifestSelectedHostnames).size === EXPECTED_SIZE,
      exclusions: manifest.exclusions.length === EXPECTED_EXCLUSIONS,
      exclusionSet: exclusionSetMatchesAssessed,
      kindCounts:
        selectedKinds.root_domain === EXPECTED_SELECTED_ROOT &&
        selectedKinds.exact_host === EXPECTED_SELECTED_EXACT &&
        selectedKinds.total === EXPECTED_SIZE,
    };

    const populationChecks = {
      currentRows: currentSourceCRows === EXPECTED_CURRENT_ROWS,
      withdrawnRows: withdrawnSourceCRows === EXPECTED_WITHDRAWN_ROWS,
      assessedRows: assessedTotalRows === EXPECTED_ASSESSED_ROWS,
      assessedHostnames:
        assessedHostnames.length === EXPECTED_ASSESSED_HOSTNAMES,
      assessedCanonical: invalidAssessedHostnames.length === 0,
      assessedInPool: assessedInPool === EXPECTED_EXCLUSIONS,
      assessedNotInPool: assessedNotInPool.length === 0,
      eligible: eligibleRows.length === EXPECTED_POPULATION,
      rootEligible: eligibleKinds.root_domain === EXPECTED_ROOT_ELIGIBLE,
      exactEligible: eligibleKinds.exact_host === EXPECTED_EXACT_ELIGIBLE,
      currentValid: currentRowFailures.length === 0,
      uniqueCurrent: !duplicateCurrentHostnames,
      allEligibleUnassessed: eligibleRows.every(
        (row) => !assessedSet.has(row.canonical_hostname),
      ),
    };

    const selectionChecks = {
      selectedCount: selectedHostnames.length === EXPECTED_SIZE,
      manifestCount: manifestSelectedHostnames.length === EXPECTED_SIZE,
      sameSelection:
        missingFromManifest.length === 0 && extraInManifest.length === 0,
      selectedUnique: new Set(selectedHostnames).size === EXPECTED_SIZE,
      selectedSubsetOfEligible: selectedHostnames.every(
        (hostname) => !assessedSet.has(hostname) && currentRowsByHostname.has(hostname),
      ),
      manifestSubsetOfEligible: manifestSelectedHostnames.every(
        (hostname) => !assessedSet.has(hostname) && currentRowsByHostname.has(hostname),
      ),
    };

    const provenanceChecks = {
      allCanonical: candidateChecks.every((check) => check.canonical),
      allRegistryKinds: candidateChecks.every(
        (check) => check.registryKindMatches,
      ),
      allRegistryRegistrable: candidateChecks.every(
        (check) => check.registryRegistrableMatches,
      ),
      allInSnapshot: candidateChecks.every((check) => check.inSnapshot),
      allKindMatches: candidateChecks.every((check) => check.kindMatches),
      allRegistrableMatches: candidateChecks.every(
        (check) => check.registrableMatches,
      ),
      allProvenanceFields: candidateChecks.every(
        (check) => check.provenanceOk,
      ),
      allEligible: candidateChecks.every((check) => check.eligible),
      nonePreviouslyAssessed: candidateChecks.every(
        (check) => !check.previouslyAssessed,
      ),
      allOk: candidateChecks.every((check) => check.ok),
    };

    const exclusionChecksSummary = {
      count: exclusionChecks.length === EXPECTED_EXCLUSIONS,
      setMatches: exclusionSetMatchesAssessed,
      allAssessed: exclusionChecks.every((check) => check.assessed),
      allReasons: exclusionChecks.every((check) => check.reasonMatches),
      allSources: exclusionChecks.every((check) => check.sourceMatches),
      allKinds: exclusionChecks.every((check) => check.kindMatches),
      allDetails: exclusionChecks.every((check) => check.detailMatches),
      allOk: exclusionChecks.every((check) => check.ok),
      noneSelected: manifest.exclusions.every(
        (exclusion) => !selectedSet.has(exclusion.hostname),
      ),
    };

    const sourcePolicyCheckSummary = {
      ...sourcePolicyChecks,
      sourceCActiveFresh:
        sourceCFreshness === 'FRESH' &&
        activeSourceC.retrieved_at <= nowMs,
      sourceCNoPublisherTimestamp:
        activeSourceC.source_generated_at === null,
      sourceCNoPerDomainTimestamp:
        sourceFirstSeenRows === 0 && sourceLastSeenRows === 0,
      sourceCNoProviderAttribution: providerRows === 0,
      noFakeFilterCandidates: selectedWithFakeFilterProvenance.length === 0,
    };

    const checks = {
      manifestChecksum: manifestChecks.sha256 && manifestChecks.sidecarMatches,
      manifestUnchanged: manifestChecks.unchanged,
      manifestSchemaAndIdentity: manifestChecks.identity,
      manifestFingerprints: manifestChecks.fingerprints,
      populationReconstructed: allTrue(populationChecks),
      selectionReproducible: allTrue(selectionChecks),
      perSubjectProvenance: allTrue(provenanceChecks),
      exclusionsMatch: allTrue(exclusionChecksSummary),
      sourcePolicyUnchanged: allTrue(sourcePolicyCheckSummary),
      fakeFilterIsolation: allTrue(fakeFilterChecks),
      sqliteUnchanged:
        sqliteChecks.hashBefore &&
        sqliteChecks.hashAfter &&
        sqliteChecks.hashUnchanged &&
        sqliteChecks.bytesBefore &&
        sqliteChecks.bytesAfter,
      sqliteIntegrity:
        sqliteChecks.integrity &&
        sqliteChecks.quick &&
        sqliteChecks.foreignKeys,
      sqliteCounts: allTrue(sqliteChecks),
      existingOperationalState: allTrue(operationalChecks),
    };
    const allChecksPass = allTrue(checks);

    const findings: Array<{
      id: string;
      category: string;
      status: 'PASS' | 'WARN' | 'FAIL';
      statement: string;
    }> = [
      {
        id: 'F-01',
        category: 'structural',
        status:
          manifestChecks.sha256 &&
          manifestChecks.sidecarMatches &&
          manifestChecks.identity
            ? 'PASS'
            : 'FAIL',
        statement:
          'The manifest SHA-256 matches the sidecar and the frozen Phase 6L.4 expectation; the manifest schema and identity fields match the approved sample parameters.',
      },
      {
        id: 'F-02',
        category: 'structural',
        status: allTrue(populationChecks) ? 'PASS' : 'FAIL',
        statement:
          'The eligible population independently reconstructs to 11,073 subjects (10,086 root-domain, 987 exact-host) from 11,098 current Source C rows minus the 25 previously assessed hostnames.',
      },
      {
        id: 'F-03',
        category: 'structural',
        status: allTrue(selectionChecks) ? 'PASS' : 'FAIL',
        statement:
          'The documented SHA-256 ranking independently selects exactly the same 100 subjects as the frozen manifest, with no missing or extra subject.',
      },
      {
        id: 'F-04',
        category: 'structural',
        status: allTrue(fingerprintChecks) ? 'PASS' : 'FAIL',
        statement:
          'Candidate-set, exclusion-set, population, selection, previously-assessed and manifest fingerprints were independently recomputed and all match the frozen manifest.',
      },
      {
        id: 'F-05',
        category: 'provenance',
        status: allTrue(provenanceChecks) ? 'PASS' : 'FAIL',
        statement:
          'All 100 subjects are unique, canonical, bound to Source C snapshot 9b67e30c, and carry the stored kind, registrable-domain and supporting-only provenance.',
      },
      {
        id: 'F-06',
        category: 'eligibility',
        status: allTrue(exclusionChecksSummary) ? 'PASS' : 'FAIL',
        statement:
          'The 25 manifest exclusions exactly equal the 25 distinct assessed hostnames; no selected subject is previously assessed and no exclusion is missing or extra.',
      },
      {
        id: 'F-07',
        category: 'source-policy',
        status: allTrue(sourcePolicyCheckSummary) ? 'PASS' : 'FAIL',
        statement:
          'Source C remains SUPPORTING_ONLY / SUPPORTING_ONLY_FEED / EVIDENCE_SUPPORT_ONLY / INELIGIBLE with POTENTIAL_CORRELATION independence; no qualification was promoted.',
      },
      {
        id: 'F-08',
        category: 'provenance',
        status: allTrue(fakeFilterChecks) ? 'PASS' : 'FAIL',
        statement:
          'No candidate carries FakeFilter provenance, no FakeFilter candidate was selected, and no cross-source merging occurred; all 100 candidates are Source C only.',
      },
      {
        id: 'F-09',
        category: 'operational',
        status:
          sqliteChecks.hashBefore &&
          sqliteChecks.hashAfter &&
          sqliteChecks.hashUnchanged &&
          sqliteChecks.integrity &&
          sqliteChecks.quick &&
          sqliteChecks.foreignKeys
            ? 'PASS'
            : 'FAIL',
        statement:
          'The canonical SQLite file remained byte-identical at b4dd222d… during the audit, with integrity/quick checks ok and no foreign-key violations.',
      },
      {
        id: 'F-10',
        category: 'operational',
        status: allTrue(operationalChecks) ? 'PASS' : 'FAIL',
        statement:
          'Both existing campaigns are COMPLETED; no active campaign, blocked/allowed domain, temporary restriction, domain-intelligence row or verification log intersects the sample.',
      },
      {
        id: 'W-01',
        category: 'source-intelligence',
        status: 'WARN',
        statement: `13 of 100 selected subjects also occur in the current FakeFilter view (${percentage(
          selectedOverlapWithFakeFilter.length,
          selectedHostnames.length,
        )}% of the sample; ${percentage(
          populationOverlapWithFakeFilter.length,
          eligibleRows.length,
        )}% of the eligible population). This is hostname co-listing, not FakeFilter provenance or mixing, but it weakens independent attribution for those subjects.`,
      },
      {
        id: 'W-02',
        category: 'distribution',
        status: 'WARN',
        statement: `All eight selected exact hosts belong to registrable domains that contain multiple eligible exact hosts (largest: dynv6.net with ${exactHostCounts.get(
          'dynv6.net',
        ) ?? 0} eligible exact hosts). Uniform subject-level sampling makes this expected, but exact-host results will over-represent dynamic-DNS-style suffixes relative to registrable domains.`,
      },
      {
        id: 'W-03',
        category: 'distribution',
        status: 'WARN',
        statement: `Selected TLDs include .xyz 10/100 versus ${tldSummaries.find(
          (tld) => tld.tld === 'xyz',
        )?.populationPct ?? 0}% of the eligible population (+${
          tldSummaries.find((tld) => tld.tld === 'xyz')?.deltaPct ?? 0
        } pp) and .com 23/100 versus ${
          tldSummaries.find((tld) => tld.tld === 'com')?.populationPct ?? 0
        }% (${tldSummaries.find((tld) => tld.tld === 'com')?.deltaPct ?? 0} pp). These deviations are reported for transparency; with 100 draws they are not evidence of sampler bias.`,
      },
      {
        id: 'W-04',
        category: 'source-intelligence',
        status: 'WARN',
        statement:
          'Source C provides no publisher update timestamp and no per-domain first-seen/last-seen timestamps. The FRESH snapshot state reflects recent retrieval only and does not establish recent per-domain verification.',
      },
      {
        id: 'W-05',
        category: 'source-intelligence',
        status: 'WARN',
        statement:
          'Source C remains supporting-only, non-independent evidence. Selection is candidate discovery, not proof of disposability, maliciousness, inactivity or shared infrastructure.',
      },
      {
        id: 'W-06',
        category: 'operational',
        status: 'WARN',
        statement: `The active FakeFilter snapshot remains ${fakeFilterFreshness.toLowerCase()} at approximately ${fakeFilterAgeHours} h old and was not used. Any future corroboration requires a separately authorized refresh; this sample cannot supply independent FakeFilter confirmation.`,
      },
      {
        id: 'W-07',
        category: 'operational',
        status: 'WARN',
        statement:
          'This audit performed no DNS, MX, SMTP or reputation verification. Dynamic-DNS exact hosts and all other selected names may change resolution or availability before a campaign runs; the frozen manifest is a point-in-time selection, not a live state.',
      },
      {
        id: 'W-08',
        category: 'source-intelligence',
        status: 'WARN',
        statement:
          'The 100-subject all-scope sample is not a statistically representative estimate of the internet or of all disposable-email services, and it is not stratified by registrable domain.',
      },
    ];

    const blockingFindings = findings
      .filter((finding) => finding.status === 'FAIL')
      .map((finding) => finding.id);
    const warningFindings = findings
      .filter((finding) => finding.status === 'WARN')
      .map((finding) => finding.id);
    const decision =
      blockingFindings.length > 0
        ? 'MANIFEST_REVIEW_FAILED'
        : warningFindings.length > 0
          ? 'MANIFEST_ACCEPTED_WITH_WARNINGS'
          : 'MANIFEST_ACCEPTED_FOR_CAMPAIGN_REVIEW';

    const limitations = [
      'Source C is supporting-only evidence; a selected hostname is not proof of disposability, maliciousness, inactivity or abandonment.',
      'Source C is not independent corroboration of FakeFilter; the recorded independence state remains POTENTIAL_CORRELATION.',
      'Source C provides no publisher update timestamp; source_generated_at is null.',
      'Source C provides no per-domain publisher first-seen or last-seen timestamps; DESS observation times are not publisher claims.',
      'All-scope sampling is uniform over eligible published subjects, not over registrable domains; dynamic-DNS-style exact hosts can be over-represented.',
      'The 100-subject sample is not statistically representative of the internet or of all disposable-email services.',
      'The raw source artifact is not persisted in the repository; the artifact hash is verified against the canonical snapshot record, not by re-downloading the artifact.',
      'The active FakeFilter snapshot is stale and was not used; the 13 co-listed subjects cannot isolate Source C from FakeFilter ecosystem overlap.',
      'No DNS, MX, SMTP or reputation verification was performed; a Source C listing does not establish that a domain currently resolves or accepts mail.',
      'The frozen sample is a point-in-time selection; later source drift or dynamic-DNS changes are outside this audit.',
    ];

    const nonActions = [
      'No manifest regeneration, modification or replacement.',
      'No seed, size, scope or eligibility-policy change.',
      'No new sample generation.',
      'No campaign creation, resumption or execution.',
      'No domain assessment or reassessment.',
      'No DNS query or SMTP probe against any sample member.',
      'No Source C or FakeFilter synchronization or refresh.',
      'No scoring, classification, restriction, allowlist or enforcement change.',
      'No host DNS, VPN, NetworkManager, systemd-resolved or router change.',
      'No SQLite write, schema change, checkpoint or VACUUM.',
    ];

    review = {
      audit: {
        phase: '6L.5',
        schemaVersion: 'dess-phase-6l5-sample-review-v1',
        generatedAt: new Date(nowMs).toISOString(),
        generatedAtMs: nowMs,
        tool: 'scripts/audit-phase-6l5.ts',
        mode: 'independent read-only reconstruction; sampler helpers are not imported',
        inputs: {
          manifest: displayPath(manifestPath),
          sidecar: displayPath(sidecarPath),
          database: displayPath(dbPath),
          sourceId: EXPECTED_SOURCE_ID,
          snapshotId: EXPECTED_SNAPSHOT_ID,
          seed: EXPECTED_SEED,
          sampleSize: EXPECTED_SIZE,
          scope: EXPECTED_SCOPE,
          eligibilityPolicy: EXPECTED_POLICY,
          algorithm: EXPECTED_ALGORITHM,
        },
      },
      manifestArtifact: {
        path: displayPath(manifestPath),
        bytes: manifestBytes,
        sha256: manifestSha256,
        expectedSha256: EXPECTED_MANIFEST_SHA256,
        checksumValid:
          manifestSha256 === EXPECTED_MANIFEST_SHA256 &&
          sidecarFileMatches,
        sidecar: {
          path: displayPath(sidecarPath),
          sha256: sidecarSha256,
          formatValid: sidecarFormatValid,
          matchesManifest: sidecarFileMatches,
          filename: sidecarMatch ? 'manifest.json' : null,
        },
        unchangedDuringAudit: manifestSha256 === manifestSha256After,
        schemaVersion: manifest.manifestSchemaVersion,
        phase: manifest.phase,
        generationTimestamp: manifest.generationTimestamp,
        generationTimestampMs: manifest.generationTimestampMs,
        identityChecks,
        identityChecksPass: allTrue(identityChecks),
        identityChecksFailed: failedChecks(identityChecks),
      },
      source: {
        sourceId: manifest.source.sourceId,
        sourceName: manifest.source.sourceName,
        sourceSelector: manifest.source.sourceSelector,
        role: manifest.source.role,
        qualification: manifest.source.qualification,
        classificationSupport: manifest.source.classificationSupport,
        enforcementEligibility: manifest.source.enforcementEligibility,
        independenceState: manifest.source.independenceState,
        correlationWithFakeFilter:
          manifest.source.correlationWithFakeFilter,
        registryIndependenceState: sourceCIndependence,
        fakeFilterRegistryIndependenceState: fakeFilterIndependence,
        snapshotId: manifest.source.snapshotId,
        artifactSha256: manifest.source.artifactSha256,
        artifactBytes: manifest.source.artifactBytes,
        retrievedAt: manifest.source.retrievedAt,
        retrievedAtIso: manifest.source.retrievedAtIso,
        sourceGeneratedAt: manifest.source.sourceGeneratedAt,
        parserVersion: manifest.source.parserVersion,
        importerVersion: manifest.source.importerVersion,
        freshnessStateAtGeneration: manifest.source.freshnessState,
        freshnessWindowHours: manifest.source.freshnessWindowHours,
        snapshotAgeMsAtGeneration: manifest.source.snapshotAgeMsAtGeneration,
        snapshotAgeHoursAtGeneration:
          manifest.source.snapshotAgeHoursAtGeneration,
        snapshotAgeHoursAtAudit: sourceCAgeHours,
        freshnessAtAudit: sourceCFreshness,
        publisherUpdateTimestampAvailable:
          manifest.source.publisherUpdateTimestampAvailable,
        perDomainFirstSeenLastSeenAvailable:
          manifest.source.perDomainFirstSeenLastSeenAvailable,
        database: {
          snapshotId: activeSourceC.snapshot_id,
          validationState: activeSourceC.validation_state,
          activated: activeSourceC.activated === 1,
          retrievedAt: activeSourceC.retrieved_at,
          artifactSha256: activeSourceC.artifact_sha256,
          artifactBytes: activeSourceC.artifact_bytes,
          parsedCount: activeSourceC.parsed_count,
          acceptedCount: activeSourceC.accepted_count,
          rejectedCount: activeSourceC.rejected_count,
          duplicateCount: activeSourceC.duplicate_count,
          sourceGeneratedAt: activeSourceC.source_generated_at,
          parserVersion: activeSourceC.parser_version,
          importerVersion: activeSourceC.importer_version,
        },
        checks: sourcePolicyCheckSummary,
      },
      population: {
        sourceId: EXPECTED_SOURCE_ID,
        snapshotId: EXPECTED_SNAPSHOT_ID,
        currentRows: currentSourceCRows,
        withdrawnRows: withdrawnSourceCRows,
        totalEvidenceRows: totalSourceCEvidenceRows,
        currentKinds,
        withdrawnKinds,
        eligibleKinds,
        excludedKinds,
        assessedTotalRows,
        assessedDistinctHostnames: assessedHostnames.length,
        invalidAssessedHostnames: invalidAssessedHostnames.length,
        assessedInPool,
        assessedNotInPool: assessedNotInPool.length,
        eligiblePopulation: eligibleRows.length,
        excludedByReason,
        shortfall: manifest.sampling.shortfallCount,
        truncated: manifest.sampling.truncatedCount,
        currentRowFailures: currentRowFailures.length,
        duplicateCurrentHostnames,
        fingerprints: {
          candidateSet: candidateSetFingerprint,
          exclusionSet: exclusionSetFingerprint,
          population: populationFingerprint,
          selection: selectionFingerprint,
          manifest: manifestFingerprintFromDb,
          previouslyAssessed: assessedFingerprint,
        },
        manifestFingerprints: manifest.sampling.fingerprints,
        fingerprintMatches: fingerprintChecks,
        checks: populationChecks,
      },
      selection: {
        algorithm: EXPECTED_ALGORITHM,
        seed: EXPECTED_SEED,
        size: EXPECTED_SIZE,
        scope: EXPECTED_SCOPE,
        independentSelectedCount: selectedHostnames.length,
        manifestSelectedCount: manifestSelectedHostnames.length,
        match: missingFromManifest.length === 0 && extraInManifest.length === 0,
        missingFromManifest,
        extraInManifest,
        selectedKindCounts: selectedKinds,
        manifestSelectedKindCounts: manifest.selectedKindCounts,
        rankedFirstTen: selectedRanked.slice(0, 10),
        manifestFirstTen: manifestSelectedHostnames.slice(0, 10),
        selectedHostnames,
        checks: selectionChecks,
      },
      distribution: {
        subjectKinds: {
          selected: {
            rootDomain: selectedKinds.root_domain,
            exactHost: selectedKinds.exact_host,
            total: selectedKinds.total,
            rootDomainPct: percentage(
              selectedKinds.root_domain,
              selectedKinds.total,
            ),
            exactHostPct: percentage(
              selectedKinds.exact_host,
              selectedKinds.total,
            ),
          },
          population: {
            rootDomain: eligibleKinds.root_domain,
            exactHost: eligibleKinds.exact_host,
            total: eligibleKinds.total,
            rootDomainPct: percentage(
              eligibleKinds.root_domain,
              eligibleKinds.total,
            ),
            exactHostPct: percentage(
              eligibleKinds.exact_host,
              eligibleKinds.total,
            ),
          },
          percentagePointDelta: {
            rootDomain: round(
              percentage(selectedKinds.root_domain, selectedKinds.total) -
                percentage(eligibleKinds.root_domain, eligibleKinds.total),
            ),
            exactHost: round(
              percentage(selectedKinds.exact_host, selectedKinds.total) -
                percentage(eligibleKinds.exact_host, eligibleKinds.total),
            ),
          },
        },
        registrableConcentration: {
          selected: {
            uniqueRegistrableDomains:
              selectedConcentration.uniqueRegistrableDomains,
            largestCluster: selectedConcentration.largestCluster,
            multiSubjectClusterCount:
              selectedConcentration.multiSubjectClusterCount,
            clusterSizeDistribution:
              selectedConcentration.clusterSizeDistribution,
            topClusters: selectedConcentration.clusters.slice(0, 10),
          },
          population: {
            uniqueRegistrableDomains:
              populationConcentration.uniqueRegistrableDomains,
            largestCluster: populationConcentration.largestCluster,
            multiSubjectClusterCount:
              populationConcentration.multiSubjectClusterCount,
            clusterSizeDistribution:
              populationConcentration.clusterSizeDistribution,
            topClusters: populationConcentration.clusters.slice(0, 10),
          },
        },
        exactHostClusters,
        rootExactRelationship: {
          selectedExactHostsWithSelectedRoot,
          selectedExactHostsWithSourceRoot,
          selectedRootsWithSelectedExactChild,
        },
        dynamicDnsProviderClusters: {
          providerMetadataAvailable: providerRows > 0,
          providerAttributionIdentified: [],
          note:
            'Source C stores no provider attribution (providers is NULL for every row); the suffix clusters below are hostname patterns, not proven provider identities.',
        },
        namespace: {
          uniqueTldsSelected: new Set(
            selectedSubjects.map((subject) => tldOf(subject.hostname)),
          ).size,
          uniqueTldsPopulation: new Set(
            populationSubjects.map((subject) => tldOf(subject.hostname)),
          ).size,
          topTlds: tldSummaries.slice(0, 15),
          uniquePublicSuffixesSelected: selectedSuffixCounts.length,
          uniquePublicSuffixesPopulation: populationSuffixCounts.length,
          topPublicSuffixes,
          multiLabelPublicSuffixes: selectedSuffixCounts
            .filter((suffix) => suffix.suffix.includes('.'))
            .map((suffix) => ({
              suffix: suffix.suffix,
              selected: suffix.count,
              population: populationSuffixMap.get(suffix.suffix) ?? 0,
            })),
          namingPatterns,
        },
        samplingLimitations: [
          'Uniform sampling over published subjects gives every eligible hostname the same inclusion probability, whether it is a root-domain entry or one of many exact hosts under one registrable domain.',
          'Uniform sampling over registrable domains would give each registrable domain one inclusion probability; that is a different design and would require separate authorization and a new frozen sample identity.',
          'The observed exact-host suffix clusters are consistent with subject-level sampling of dynamic-DNS-style names; they are not evidence that a provider, domain or host is disposable.',
        ],
      },
      provenance: {
        subjectsVerified: candidateChecks.length,
        failures: candidateChecks.filter((check) => !check.ok),
        checks: provenanceChecks,
        subjects: candidateChecks.map((check) => ({
          hostname: check.hostname,
          subjectKind: check.subjectKind,
          registrableDomain: check.registrableDomain,
          canonical: check.canonical,
          registryKindMatches: check.registryKindMatches,
          registryRegistrableMatches: check.registryRegistrableMatches,
          inSnapshot: check.inSnapshot,
          kindMatches: check.kindMatches,
          registrableMatches: check.registrableMatches,
          provenanceOk: check.provenanceOk,
          eligible: check.eligible,
          previouslyAssessed: check.previouslyAssessed,
          ok: check.ok,
        })),
      },
      exclusions: {
        count: manifest.exclusions.length,
        assessedSetCount: assessedSet.size,
        setMatchesAssessed: exclusionSetMatchesAssessed,
        failures: exclusionChecks.filter((check) => !check.ok),
        checks: exclusionChecksSummary,
        entries: exclusionChecks,
      },
      sourcePolicy: {
        expected: {
          qualification: 'SUPPORTING_ONLY',
          role: 'SUPPORTING_ONLY_FEED',
          classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
          enforcementEligibility: 'INELIGIBLE',
          independenceState: 'POTENTIAL_CORRELATION',
        },
        registry: {
          sourceId: sourceDescriptor.sourceId,
          name: sourceDescriptor.name,
          qualification: sourceDescriptor.qualification,
          role: sourceDescriptor.role,
          classificationSupport: sourceDescriptor.classificationSupport,
          enforcementEligibility: sourceDescriptor.enforcementEligibility,
          independenceWithFakeFilter: sourceCIndependence,
        },
        fakeFilterRegistry: {
          sourceId: fakeFilterDescriptor.sourceId,
          qualification: fakeFilterDescriptor.qualification,
          role: fakeFilterDescriptor.role,
          classificationSupport: fakeFilterDescriptor.classificationSupport,
          enforcementEligibility: fakeFilterDescriptor.enforcementEligibility,
          independenceWithSourceC: fakeFilterIndependence,
        },
        database: {
          sourceRegistryRows: count(
            'SELECT COUNT(*) AS n FROM intelligence_sources',
          ),
          currentSourceCRows,
          lineageStates: Object.fromEntries(
            [...new Set(currentRows.map((row) => row.lineage_state))]
              .sort(compareStrings)
              .map((state) => [
                state,
                currentRows.filter((row) => row.lineage_state === state).length,
              ]),
          ),
          sourceFirstSeenRows,
          sourceLastSeenRows,
          providerRows,
          snapshotSourceGeneratedAt: activeSourceC.source_generated_at,
        },
        checks: sourcePolicyCheckSummary,
      },
      fakeFilterIsolation: {
        activeSnapshotId: activeFakeFilter.snapshot_id,
        artifactSha256: activeFakeFilter.artifact_sha256,
        currentRows: fakeFilterRows.length,
        snapshotAgeHoursAtAudit: fakeFilterAgeHours,
        freshnessAtAudit: fakeFilterFreshness,
        selectedWithFakeFilterProvenance:
          selectedWithFakeFilterProvenance.map(
            (candidate) => candidate.hostname,
          ),
        selectedInFakeFilterCurrentEvidence: {
          count: selectedOverlapWithFakeFilter.length,
          pctOfSample: percentage(
            selectedOverlapWithFakeFilter.length,
            selectedHostnames.length,
          ),
          hostnames: selectedOverlapWithFakeFilter.map((candidate) => ({
            hostname: candidate.hostname,
            subjectKind: candidate.subjectKind,
            registrableDomain: candidate.registrableDomain,
          })),
        },
        populationOverlapWithFakeFilter: {
          count: populationOverlapWithFakeFilter.length,
          pctOfPopulation: percentage(
            populationOverlapWithFakeFilter.length,
            eligibleRows.length,
          ),
        },
        selectedInCampaignItems,
        selectedInAssessments,
        note:
          'Hostname co-listing is not provenance mixing: every manifest candidate is Source C only. FakeFilter was not used for selection, qualification or corroboration.',
        checks: fakeFilterChecks,
      },
      existingOperationalState: {
        campaigns: campaignRows.map((campaign) => ({
          campaignId: campaign.campaign_id,
          status: campaign.status,
        })),
        activeCampaignCount: activeCampaigns.length,
        campaignItems: campaignItemCount,
        assessments: assessedTotalRows,
        blockedDomains: blockedRows.length,
        allowedDomains: allowedRows.length,
        temporaryRestrictions: restrictionRows.length,
        domainIntelligenceRows: intelligenceRows.length,
        verificationLogs: verificationRows.length,
        selectedInBlocked,
        selectedInAllowed,
        selectedInRestrictions,
        selectedInIntelligence,
        selectedInVerificationLogs,
        checks: operationalChecks,
      },
      sqlite: {
        path: displayPath(dbPath),
        bytesBefore: dbBefore.bytes,
        bytesAfter: dbAfter.bytes,
        expectedBytes: EXPECTED_DB_BYTES,
        sha256Before: dbBefore.sha256,
        sha256After: dbAfter.sha256,
        expectedSha256: EXPECTED_DB_SHA256,
        unchangedBeforeAfterAudit: dbBefore.sha256 === dbAfter.sha256,
        journalMode,
        wal: {
          existsBefore: walExistsBefore,
          existsAfter: walExistsAfter,
          bytesBefore: walBytesBefore,
          bytesAfter: walBytesAfter,
        },
        shm: {
          existsBefore: shmExistsBefore,
          existsAfter: shmExistsAfter,
          bytesBefore: shmBytesBefore,
          bytesAfter: shmBytesAfter,
        },
        integrityCheck,
        quickCheck,
        foreignKeyViolations,
        userTables,
        userIndexes,
        allTables,
        totalEvidenceRows,
        currentEvidenceRows,
        sourceCTotalEvidenceRows: totalSourceCEvidenceRows,
        fakeFilterCurrentRows: fakeFilterRows.length,
        snapshots: snapshots.length,
        activeSnapshots: activeSnapshots.map((snapshot) => ({
          sourceId: snapshot.source_id,
          snapshotId: snapshot.snapshot_id,
          retrievedAt: snapshot.retrieved_at,
        })),
        checks: sqliteChecks,
        sidecarNote:
          'WAL/SHM files are SQLite shared-memory sidecars and are gitignored; the canonical main database file is the SHA-256 target above.',
      },
      checks: {
        ...checks,
        allChecksPass,
        failedChecks: failedChecks(checks),
      },
      findings,
      limitations,
      recommendation: {
        decision,
        rationale:
          decision === 'MANIFEST_REVIEW_FAILED'
            ? 'One or more blocking audit checks failed; the manifest must not proceed to campaign review until resolved.'
            : decision === 'MANIFEST_ACCEPTED_WITH_WARNINGS'
              ? 'Every structural, provenance, eligibility, fingerprint, policy and database-integrity check passed. The warnings are inherent sampling and source-intelligence limitations that must be carried into campaign design; they do not invalidate the frozen manifest.'
              : 'Every audit check passed with no recorded warnings; the manifest may proceed to separate campaign-review authorization.',
        blockingFindings,
        warnings: warningFindings,
        conditions: [
          'This audit does not authorize campaign creation or execution; a separate explicit operator authorization is required.',
          'Carry the FakeFilter co-listing and dynamic-DNS suffix-clustering warnings into campaign design and attribution analysis.',
          'Do not treat Source C listing, selection, clustering or naming as disposability, maliciousness, inactivity or shared-infrastructure proof.',
          'Re-verify the manifest SHA-256 and sidecar before any campaign creation; the manifest is immutable and must not be regenerated.',
          'Keep Source C at SUPPORTING_ONLY / EVIDENCE_SUPPORT_ONLY / INELIGIBLE and preserve POTENTIAL_CORRELATION with FakeFilter.',
        ],
      },
      nonActions,
    };
  } finally {
    db.close();
  }

  if (options.json) {
    console.log(JSON.stringify(review, null, 2));
  } else {
    const summary = review as {
      audit: { phase: string; generatedAt: string };
      selection: { independentSelectedCount: number; match: boolean };
      population: { eligiblePopulation: number };
      recommendation: { decision: string; warnings: string[] };
      checks: { allChecksPass: boolean; failedChecks: string[] };
    };
    console.log(`[DESS] Phase ${summary.audit.phase} audit`);
    console.log(`  generated: ${summary.audit.generatedAt}`);
    console.log(`  eligible population: ${summary.population.eligiblePopulation}`);
    console.log(`  selected: ${summary.selection.independentSelectedCount}`);
    console.log(`  selection match: ${summary.selection.match}`);
    console.log(`  all checks pass: ${summary.checks.allChecksPass}`);
    console.log(`  failed checks: ${summary.checks.failedChecks.join(', ') || 'none'}`);
    console.log(`  decision: ${summary.recommendation.decision}`);
    console.log(`  warnings: ${summary.recommendation.warnings.join(', ') || 'none'}`);
  }
}

const invokedDirectly =
  typeof require !== 'undefined' && require.main === module;

if (invokedDirectly) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`[DESS] Phase 6L.5 audit failed: ${message}`);
    process.exitCode = 1;
  });
}
