/**
 * [DESS] deterministic offline fixtures for Phase 6M.2 manifest tests.
 *
 * All hostnames use `.test` and are synthetic; no canonical database, DNS,
 * SMTP or external network is touched.
 */
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { validateSourceHostname } from '../src/core/sync/domain-validation';
import {
  MANIFEST_EXCLUSION_DETAIL,
  MANIFEST_EXCLUSION_REASON,
  MANIFEST_RANKING_ALGORITHM,
  MANIFEST_SELECTION_RULE,
  sha256Hex,
  fingerprintExclusions,
  fingerprintPreviouslyAssessedHostnames,
  fingerprintSelection,
  type ManifestApproval,
} from '../src/core/verify/batch/manifest';
import { SAMPLE_ELIGIBILITY_POLICY, SAMPLE_PLAN_VERSION } from '../src/core/verify/batch/sample-plan';
import { DISTRIBUTED_SAMPLE_ALGORITHM } from '../src/core/verify/batch/sampling';
import { SOURCEC_SOURCE_ID } from '../src/core/sync/source-registry';
import { Database } from 'better-sqlite3';
import { cleanupTempDir, makeTempDir } from './helpers';

export const makeM2Dir = (): string => makeTempDir('dess-phase-6m2-');
export const cleanupM2Dir = (directory: string): void => cleanupTempDir(directory);

export const M2_NOW = 1_800_000_000_000;
export const M2_HOUR = 3_600_000;
export const M2_SNAPSHOT = 'm2-fixture-snapshot';
export const M2_ARTIFACT = 'a'.repeat(64);
export const M2_ARTIFACT_BYTES = 4242;
export const M2_SEED = 'dess-m2-fixture-seed';
export const M2_SOURCE_NAME = 'disposable-email-domains blocklist (disposable_email_blocklist.conf)';

function isoMicros(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/u, '.000000Z');
}

export function m2RootHostname(index: number): string {
  return `m2root${String(index).padStart(3, '0')}.test`;
}

export function m2ExactHostname(index: number): string {
  return `sub${String(index).padStart(3, '0')}.m2cluster.test`;
}

export function m2ExclusionHostname(index: number): string {
  return `m2excl${String(index).padStart(3, '0')}.test`;
}

export interface FixtureManifestBundle {
  readonly raw: Record<string, unknown>;
  readonly bytes: Buffer;
  readonly sha256: string;
  readonly sidecar: string;
  readonly approval: ManifestApproval;
  readonly hostnames: readonly string[];
  readonly exclusionHostnames: readonly string[];
}

/**
 * Builds a complete 100-subject (92 root / 8 exact) fixture with 25 exclusions.
 * An optional mutation runs before serialization so tests can target any
 * validation layer; `approvalForMutated` adapts the approval when needed.
 */
export function buildFixtureManifest(options: {
  readonly rootCount?: number;
  readonly exactCount?: number;
  readonly exclusionCount?: number;
  readonly retrievedAt?: number;
  readonly generationTimestampMs?: number;
  readonly mutate?: (raw: Record<string, unknown>) => void;
  readonly overrideSelected?: (candidates: Record<string, unknown>[]) => void;
  readonly overrideExclusions?: (exclusions: Record<string, unknown>[]) => void;
} = {}): FixtureManifestBundle {
  const rootCount = options.rootCount ?? 92;
  const exactCount = options.exactCount ?? 8;
  const exclusionCount = options.exclusionCount ?? 25;
  const retrievedAt = options.retrievedAt ?? M2_NOW - 1000;
  const generationTimestampMs = options.generationTimestampMs ?? M2_NOW;
  const selectedNames = [
    ...Array.from({ length: rootCount }, (_, index) => m2RootHostname(index)),
    ...Array.from({ length: exactCount }, (_, index) => m2ExactHostname(index)),
  ].sort();

  const candidates = selectedNames.map((hostname) => {
    const checked = validateSourceHostname(hostname);
    if (!checked.valid) throw new Error(`bad fixture hostname: ${hostname}`);
    return {
      hostname,
      subjectKind: checked.entryKind,
      registrableDomain: checked.registrableDomain,
      sourceId: SOURCEC_SOURCE_ID,
      sourceName: M2_SOURCE_NAME,
      sourceRole: 'SUPPORTING_ONLY_FEED',
      sourceQualification: 'SUPPORTING_ONLY',
      snapshotId: M2_SNAPSHOT,
      artifactSha256: M2_ARTIFACT,
      lineageState: 'POTENTIAL_CORRELATION',
      sourceFirstSeen: null,
      sourceLastSeen: null,
      eligibility: 'ELIGIBLE',
      previouslyAssessed: false,
    };
  });
  options.overrideSelected?.(candidates);

  const exclusionHostnames = Array.from({ length: exclusionCount }, (_, index) =>
    m2ExclusionHostname(index),
  );
  const exclusions = exclusionHostnames.map((hostname) => {
    const checked = validateSourceHostname(hostname);
    if (!checked.valid) throw new Error(`bad fixture exclusion: ${hostname}`);
    return {
      hostname,
      subjectKind: checked.entryKind,
      sourceId: SOURCEC_SOURCE_ID,
      snapshotId: M2_SNAPSHOT,
      reason: MANIFEST_EXCLUSION_REASON,
      detail: MANIFEST_EXCLUSION_DETAIL,
    };
  });
  options.overrideExclusions?.(exclusions);

  const fingerprintSources = {
    candidateSet: sha256Hex('fixture-candidate-set'),
    exclusionSet: fingerprintExclusions(
      exclusions as Parameters<typeof fingerprintExclusions>[0],
    ),
    population: sha256Hex(selectedNames.join('\n')),
    selection: fingerprintSelection({
      algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
      seed: M2_SEED,
      size: candidates.length,
      populationFingerprint: sha256Hex(selectedNames.join('\n')),
      selectedHostnames: candidates.map((entry) => String(entry.hostname)),
    }),
    manifest: sha256Hex('fixture-manifest-fingerprint'),
    previouslyAssessed: fingerprintPreviouslyAssessedHostnames(
      exclusions.map((entry) => String(entry.hostname)),
    ),
  };

  const raw: Record<string, unknown> = {
    phase: '6L.4',
    manifestSchemaVersion: 'dess-phase-6l4-sample-manifest-v1',
    generationTimestamp: isoMicros(generationTimestampMs),
    generationTimestampMs,
    sampler: {
      implementation: SAMPLE_PLAN_VERSION,
      algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
      selectionRule: MANIFEST_SELECTION_RULE,
      deterministic: true,
    },
    eligibilityPolicy: {
      id: SAMPLE_ELIGIBILITY_POLICY,
      version: SAMPLE_ELIGIBILITY_POLICY,
    },
    source: {
      sourceId: SOURCEC_SOURCE_ID,
      sourceName: M2_SOURCE_NAME,
      sourceSelector: 'sourcec',
      role: 'SUPPORTING_ONLY_FEED',
      qualification: 'SUPPORTING_ONLY',
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
      enforcementEligibility: 'INELIGIBLE',
      independenceState: 'POTENTIAL_CORRELATION',
      correlationWithFakeFilter: 'POTENTIAL_CORRELATION',
      snapshotId: M2_SNAPSHOT,
      artifactSha256: M2_ARTIFACT,
      artifactBytes: M2_ARTIFACT_BYTES,
      retrievedAt,
      retrievedAtIso: isoMicros(retrievedAt),
      sourceGeneratedAt: null,
      parserVersion: 'sourcec-conf/1',
      importerVersion: 'dess-intel-import/1',
      freshnessState: 'FRESH',
      freshnessWindowHours: 72,
      snapshotAgeMsAtGeneration: generationTimestampMs - retrievedAt,
      snapshotAgeHoursAtGeneration: (generationTimestampMs - retrievedAt) / M2_HOUR,
      publisherUpdateTimestampAvailable: false,
      perDomainFirstSeenLastSeenAvailable: false,
      recentRetrievalStatement: 'A FRESH snapshot means recent retrieval, not recent publisher verification.',
    },
    sampling: {
      seed: M2_SEED,
      sampleSize: candidates.length,
      scope: 'all',
      rankingAlgorithm: MANIFEST_RANKING_ALGORITHM,
      populationCount: candidates.length,
      exclusionCount: exclusions.length,
      exclusionCounts: {
        totalAssessedHostnames: exclusions.length,
        matchedInCurrentPool: exclusions.length,
        unmatchedNotInCurrentPool: 0,
        samplerUnmatchedExclusions: 0,
      },
      shortfallCount: 0,
      truncatedCount: 0,
      fingerprints: fingerprintSources,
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
      fakeFilterCorrelation: 'POTENTIAL_CORRELATION',
    },
    warnings: [
      { code: 'SAMPLE_TRUNCATED', message: 'fixture warning retained verbatim' },
    ],
    policyNotes: ['Source C is supporting-only; listing is not disposability proof.'],
    limitations: ['The sample is not statistically representative.'],
  };
  options.mutate?.(raw);

  const bytes = Buffer.from(`${JSON.stringify(raw, null, 2)}\n`, 'utf8');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const approval: ManifestApproval = {
    sha256,
    bytes: bytes.length,
    schemaVersion: 'dess-phase-6l4-sample-manifest-v1',
    phase: '6L.4',
    generationTimestampMs,
    sourceId: SOURCEC_SOURCE_ID,
    sourceName: M2_SOURCE_NAME,
    sourceSelector: 'sourcec',
    role: 'SUPPORTING_ONLY_FEED',
    qualification: 'SUPPORTING_ONLY',
    classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
    enforcementEligibility: 'INELIGIBLE',
    independenceState: 'POTENTIAL_CORRELATION',
    correlationWithFakeFilter: 'POTENTIAL_CORRELATION',
    snapshotId: M2_SNAPSHOT,
    artifactSha256: M2_ARTIFACT,
    artifactBytes: M2_ARTIFACT_BYTES,
    retrievedAt,
    parserVersion: 'sourcec-conf/1',
    importerVersion: 'dess-intel-import/1',
    seed: M2_SEED,
    sampleSize: candidates.length,
    scope: 'all',
    populationCount: candidates.length,
    exclusionCount: exclusions.length,
    shortfallCount: 0,
    truncatedCount: 0,
    rootCount,
    exactCount,
    fingerprints: fingerprintSources,
  };
  return {
    raw,
    bytes,
    sha256,
    sidecar: `${sha256}  manifest.json\n`,
    approval,
    hostnames: selectedNames,
    exclusionHostnames,
  };
}

export function writeFixtureManifest(
  dir: string,
  bundle: FixtureManifestBundle,
  options: { sidecar?: string; sidecarPath?: string } = {},
): { manifestPath: string; sidecarPath: string } {
  const manifestPath = join(dir, 'manifest.json');
  const sidecarPath = options.sidecarPath ?? join(dir, 'manifest.sha256');
  writeFileSync(manifestPath, bundle.bytes);
  writeFileSync(sidecarPath, options.sidecar ?? bundle.sidecar);
  return { manifestPath, sidecarPath };
}

/** Activates the exact frozen snapshot plus its exclusion rows in a temp DB. */
export function activateFixtureSnapshot(
  store: LocalStore,
  bundle: FixtureManifestBundle,
  options: { retrievedAt?: number } = {},
): void {
  const allNames = [...bundle.hostnames, ...bundle.exclusionHostnames];
  const retrievedAt = options.retrievedAt ?? bundle.approval.retrievedAt;
  store.activateSourceSnapshot({
    snapshotId: M2_SNAPSHOT,
    sourceId: SOURCEC_SOURCE_ID,
    retrievedAt,
    artifactSha256: M2_ARTIFACT,
    artifactBytes: M2_ARTIFACT_BYTES,
    parsedCount: allNames.length,
    acceptedCount: allNames.length,
    rejectedCount: 0,
    duplicateCount: 0,
    sourceGeneratedAt: null,
    parserVersion: 'sourcec-conf/1',
    importerVersion: 'dess-intel-import/1',
    entries: allNames.map((hostname) => {
      const checked = validateSourceHostname(hostname);
      if (!checked.valid) throw new Error(`bad fixture evidence hostname: ${hostname}`);
      return {
        canonicalHostname: hostname,
        registrableDomain: checked.registrableDomain,
        entryKind: checked.entryKind,
        sourceFirstSeen: null,
        sourceLastSeen: null,
        providers: null,
      };
    }),
    observedAt: retrievedAt,
    lineageState: 'POTENTIAL_CORRELATION',
  });
}

/** Marks one exact snapshot evidence row withdrawn (current-view flag only). */
export function withdrawFixtureEvidence(dbPath: string, hostname: string): void {
  const raw = new Database(dbPath);
  try {
    raw.prepare(
      'UPDATE source_domain_evidence SET present_in_current = 0 WHERE snapshot_id = ? AND canonical_hostname = ?',
    ).run(M2_SNAPSHOT, hostname);
  } finally {
    raw.close();
  }
}
