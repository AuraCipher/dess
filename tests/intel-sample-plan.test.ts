/**
 * [DESS] Phase 6L.2 — auditable sample-plan eligibility, provenance and
 * manifest fingerprint tests.
 *
 * Pure/offline: fixture descriptors, fixture evidence rows, fixture snapshots
 * and temporary SQLite files only. No DNS, no SMTP, no source sync and no real
 * sample generation. The store-backed case proves the planner refuses writes
 * and leaves evidence/assessment/campaign counts unchanged.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { join } from 'node:path';

import {
  LocalStore,
  type DomainAssessmentRecord,
  type SourceEntryKind,
} from '../src/core/db/local-store';
import { SOURCEC_SOURCE_ID } from '../src/core/sync/source-registry';
import type { SourceDescriptor } from '../src/core/sync/types';
import { VerificationUsageError } from '../src/core/verify/errors';
import {
  MAX_SAMPLE_SIZE,
  SAMPLE_ELIGIBILITY_POLICY,
  SAMPLE_EXCLUSION_REASONS,
  SAMPLE_PLAN_POLICY_NOTES,
  SAMPLE_PLAN_VERSION,
  buildSamplePlan,
  planSampleFromStore,
  type SamplePlanEvidenceRow,
  type SamplePlanManifest,
  type SamplePlanSnapshotInput,
  type SamplePlanSourceInput,
  type SamplePlanStore,
} from '../src/core/verify/batch/sample-plan';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SNAPSHOT_ID = 'snap-6l2-sourcec';

function descriptor(overrides: Partial<SourceDescriptor> = {}): SourceDescriptor {
  return {
    sourceId: 'DESS-SRC-003',
    name: 'fixture supporting feed',
    publisher: 'fixture',
    repositoryUrl: 'https://example.invalid/repository',
    artifactUrl: 'https://example.invalid/artifact',
    qualification: 'SUPPORTING_ONLY',
    role: 'SUPPORTING_ONLY_FEED',
    license: { spdx: 'CC0-1.0', reference: 'LICENSE.txt' },
    format: 'one domain per line',
    hasDomainAttribution: false,
    hasSourceFirstSeen: false,
    hasSourceLastSeen: false,
    classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
    enforcementEligibility: 'INELIGIBLE',
    lineage: ['fixture lineage'],
    independenceAssessments: [],
    ...overrides,
  };
}

const SNAPSHOT: SamplePlanSnapshotInput = {
  snapshotId: SNAPSHOT_ID,
  retrievedAt: NOW - 2 * HOUR,
  artifactSha256: 'a'.repeat(64),
  artifactBytes: 1000,
  parsedCount: 19,
  acceptedCount: 19,
  rejectedCount: 0,
  duplicateCount: 0,
  sourceGeneratedAt: null,
  parserVersion: 'fixture/1',
  importerVersion: 'fixture/1',
};

function source(overrides: Partial<SamplePlanSourceInput> = {}): SamplePlanSourceInput {
  return {
    descriptor: descriptor(),
    activeSnapshot: SNAPSHOT,
    freshnessState: 'FRESH',
    ...overrides,
  };
}

function root(
  canonicalHostname: string,
  overrides: Partial<SamplePlanEvidenceRow> = {},
): SamplePlanEvidenceRow {
  return {
    sourceId: SOURCEC_SOURCE_ID,
    snapshotId: SNAPSHOT_ID,
    canonicalHostname,
    registrableDomain: canonicalHostname,
    entryKind: 'root_domain',
    lineageState: 'POTENTIAL_CORRELATION',
    sourceFirstSeen: null,
    sourceLastSeen: null,
    presentInCurrent: true,
    ...overrides,
  };
}

function exact(
  canonicalHostname: string,
  registrableDomain: string,
  overrides: Partial<SamplePlanEvidenceRow> = {},
): SamplePlanEvidenceRow {
  return root(canonicalHostname, {
    registrableDomain,
    entryKind: 'exact_host',
    ...overrides,
  });
}

function expectUsageCode(fn: () => unknown, code: string): void {
  try {
    fn();
    throw new Error('expected a VerificationUsageError');
  } catch (error) {
    expect(error).toBeInstanceOf(VerificationUsageError);
    expect((error as VerificationUsageError).code).toBe(code);
  }
}

function hostnames(manifest: SamplePlanManifest): string[] {
  return manifest.selected.map((candidate) => candidate.canonicalHostname);
}

function warningCodes(manifest: SamplePlanManifest): string[] {
  return manifest.warnings.map((warning) => warning.code);
}

/**
 * 18 current rows + 1 withdrawn row covering every eligibility reason.
 * With scope=root_domain: 14 exclusions and 4 eligible candidates.
 */
function eligibilityFixture(): SamplePlanEvidenceRow[] {
  return [
    root('alpha.example'),
    root('beta.example'),
    root('gamma.example'),
    exact('sub.alpha.example', 'alpha.example'),
    root('assessed.example'),
    root('Upper.Example', { registrableDomain: 'upper.example' }),
    root('trailing.example.', { registrableDomain: 'trailing.example' }),
    root('bücher.example', { registrableDomain: 'xn--bcher-kva.example' }),
    root(' spaced.example ', { registrableDomain: 'spaced.example' }),
    root('bad..example', { registrableDomain: 'bad..example' }),
    root('old-snapshot.example', { snapshotId: 'snap-old' }),
    root('meta.example', { registrableDomain: 'wrong.example' }),
    exact('sub.meta.example', 'meta.example', { entryKind: 'root_domain' }),
    root('dup.example'),
    root('dup.example'),
    root('conflict.example', { lineageState: 'UNKNOWN' }),
    root('conflict.example', { lineageState: 'POTENTIAL_CORRELATION' }),
    root('withdrawn.example', { presentInCurrent: false }),
    root('unknown.example', { sourceId: 'DESS-SRC-999' }),
  ];
}

function eligibilityManifest(overrides: {
  evidence?: readonly SamplePlanEvidenceRow[];
  assessedHostnames?: readonly string[];
  size?: number;
  seed?: string;
  scope?: 'all' | 'root_domain' | 'exact_host';
  sources?: readonly SamplePlanSourceInput[];
} = {}): SamplePlanManifest {
  return buildSamplePlan({
    sources: overrides.sources ?? [source()],
    evidence: overrides.evidence ?? eligibilityFixture(),
    assessedHostnames: overrides.assessedHostnames ?? ['assessed.example', 'not-in-pool.example'],
    options: {
      seed: overrides.seed ?? 'phase-6l2-fixture',
      size: overrides.size ?? 50,
      scope: overrides.scope ?? 'root_domain',
      nowMs: NOW,
    },
  });
}

describe('Phase 6L.2 — auditable eligibility policy', () => {
  it('accounts for every current row by one explicit reason', () => {
    const manifest = eligibilityManifest();

    expect(manifest.manifestVersion).toBe(SAMPLE_PLAN_VERSION);
    expect(manifest.eligibilityPolicy).toBe(SAMPLE_ELIGIBILITY_POLICY);
    expect(manifest.eligibility.currentRowsEvaluated).toBe(18);
    expect(manifest.eligibility.notCurrentRowsIgnored).toBe(1);
    expect(manifest.eligibility.excludedRows).toBe(14);
    expect(manifest.eligibility.eligibleCandidates).toBe(4);
    expect(manifest.eligibility.excludedByReason).toEqual({
      UNKNOWN_SOURCE: 1,
      SOURCE_NOT_ACTIVATED: 0,
      SNAPSHOT_MISMATCH: 1,
      INVALID_CANONICAL_HOSTNAME: 1,
      NON_CANONICAL_HOSTNAME: 4,
      METADATA_MISMATCH: 2,
      DUPLICATE_HOSTNAME: 1,
      CONFLICTING_DUPLICATE: 2,
      OUT_OF_SCOPE: 1,
      PREVIOUSLY_ASSESSED: 1,
    });
    expect(manifest.eligibility.excludedRows + manifest.eligibility.eligibleCandidates).toBe(
      manifest.eligibility.currentRowsEvaluated,
    );
    expect(hostnames(manifest)).toEqual(['alpha.example', 'beta.example', 'dup.example', 'gamma.example']);
    expect(manifest.shortfallCount).toBe(46);
    expect(manifest.truncatedCount).toBe(0);
    expect(warningCodes(manifest)).toContain('PREVIOUSLY_ASSESSED_EXCLUDED');
    expect(warningCodes(manifest)).toContain('SAMPLE_SHORTFALL');
    expect(warningCodes(manifest)).not.toContain('SAMPLE_TRUNCATED');
    expect(manifest.unmatchedExclusions).toEqual([]);

    const selectedHostnames = new Set(hostnames(manifest));
    for (const exclusion of manifest.exclusions) {
      if (
        exclusion.reason === 'PREVIOUSLY_ASSESSED' ||
        exclusion.reason === 'OUT_OF_SCOPE' ||
        exclusion.reason === 'CONFLICTING_DUPLICATE'
      ) {
        expect(selectedHostnames.has(exclusion.canonicalHostname)).toBe(false);
      }
    }
    // A duplicate row is excluded, but the surviving row keeps the hostname
    // eligible exactly once. This is reported, never silently collapsed.
    expect(manifest.exclusions.filter((entry) => entry.reason === 'DUPLICATE_HOSTNAME')).toHaveLength(1);
    expect(selectedHostnames.has('dup.example')).toBe(true);
    for (const reason of SAMPLE_EXCLUSION_REASONS) {
      const reported = manifest.exclusions.filter((exclusion) => exclusion.reason === reason).length;
      expect(reported).toBe(manifest.eligibility.excludedByReason[reason]);
    }
  });

  it('reports a source without an active snapshot instead of failing silently', () => {
    const other = descriptor({
      sourceId: 'DESS-SRC-002',
      name: 'fixture primary feed',
      role: 'PRIMARY_EVIDENCE_FEED',
      qualification: 'QUALIFIED',
    });
    const manifest = eligibilityManifest({
      sources: [
        source(),
        { descriptor: other, activeSnapshot: null, freshnessState: 'NEVER_SYNCED' },
      ],
      evidence: [root('alpha.example'), root('ff.example', { sourceId: 'DESS-SRC-002' })],
      assessedHostnames: [],
      scope: 'all',
      size: 10,
    });

    expect(manifest.eligibility.excludedByReason.SOURCE_NOT_ACTIVATED).toBe(1);
    expect(hostnames(manifest)).toEqual(['alpha.example']);
    expect(warningCodes(manifest)).toContain('SOURCE_NOT_ACTIVATED');
  });

  it('keeps root domains and exact hosts separate without parent/child inference', () => {
    const manifest = eligibilityManifest({
      evidence: [
        root('parent.example'),
        exact('child.parent.example', 'parent.example'),
      ],
      assessedHostnames: [],
      scope: 'all',
      size: 10,
    });

    expect(hostnames(manifest)).toEqual(['child.parent.example', 'parent.example']);
    expect(manifest.eligibility.eligibleCandidates).toBe(2);
    expect(manifest.selected.map((candidate) => candidate.entryKind)).toEqual([
      'exact_host',
      'root_domain',
    ]);
  });

  it('excludes every previously assessed hostname, including failed attempts', () => {
    const manifest = eligibilityManifest({
      evidence: [
        root('fresh-success.test'),
        root('failed-attempt.test'),
        root('never-assessed.test'),
      ],
      assessedHostnames: ['fresh-success.test', 'failed-attempt.test'],
      scope: 'all',
      size: 10,
    });

    expect(hostnames(manifest)).toEqual(['never-assessed.test']);
    expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(2);
    expect(manifest.previouslyAssessed).toMatchObject({
      totalAssessedHostnames: 2,
      canonicalAssessedHostnames: 2,
      intersectingPoolCount: 2,
      invalidAssessedHostnames: 0,
    });
    expect(manifest.previouslyAssessed.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  it('canonicalizes assessed hostnames only for exclusion and reports invalid ones', () => {
    const manifest = eligibilityManifest({
      evidence: [root('example.com'), root('other.test'), root('spared.test')],
      assessedHostnames: ['Example.COM.', 'not a host', 'other.test'],
      scope: 'all',
      size: 10,
    });

    expect(hostnames(manifest)).toEqual(['spared.test']);
    expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(2);
    expect(manifest.previouslyAssessed).toMatchObject({
      totalAssessedHostnames: 3,
      canonicalAssessedHostnames: 2,
      intersectingPoolCount: 2,
      invalidAssessedHostnames: 1,
    });
    expect(warningCodes(manifest)).toContain('INVALID_ASSESSED_HOSTNAME');
    expect(manifest.exclusions.every((exclusion) => exclusion.reason === 'PREVIOUSLY_ASSESSED')).toBe(
      true,
    );
  });

  it('merges a hostname listed by two sources instead of treating it as a duplicate', () => {
    const primary = descriptor({
      sourceId: 'DESS-SRC-002',
      name: 'fixture primary feed',
      role: 'PRIMARY_EVIDENCE_FEED',
      qualification: 'QUALIFIED',
    });
    const manifest = eligibilityManifest({
      sources: [
        source(),
        {
          descriptor: primary,
          activeSnapshot: { ...SNAPSHOT, snapshotId: 'snap-primary' },
          freshnessState: 'FRESH',
        },
      ],
      evidence: [
        root('shared.test'),
        root('shared.test', {
          sourceId: 'DESS-SRC-002',
          snapshotId: 'snap-primary',
          lineageState: 'SHARED_LINEAGE',
        }),
      ],
      assessedHostnames: [],
      scope: 'all',
      size: 10,
    });

    expect(hostnames(manifest)).toEqual(['shared.test']);
    expect(manifest.eligibility.eligibleCandidates).toBe(1);
    expect(manifest.eligibility.excludedByReason.DUPLICATE_HOSTNAME).toBe(0);
    expect(manifest.eligibility.excludedByReason.CONFLICTING_DUPLICATE).toBe(0);
    expect(manifest.selected[0].sourceIds).toEqual(['DESS-SRC-002', SOURCEC_SOURCE_ID]);
    expect(manifest.selected[0].sourceSnapshotIds).toEqual(['snap-primary', SNAPSHOT_ID]);
    // Conservative weakest lineage is preserved across the merge.
    expect(manifest.selected[0].lineageState).toBe('POTENTIAL_CORRELATION');
  });

  it('never repairs a non-canonical or invalid hostname into eligibility', () => {
    const manifest = eligibilityManifest({
      evidence: [
        root('Example.COM', { registrableDomain: 'example.com' }),
        root('example.com.', { registrableDomain: 'example.com' }),
        root('bad..example', { registrableDomain: 'bad..example' }),
        root('valid.example'),
      ],
      assessedHostnames: [],
      scope: 'all',
      size: 10,
    });

    expect(hostnames(manifest)).toEqual(['valid.example']);
    expect(manifest.eligibility.excludedByReason.NON_CANONICAL_HOSTNAME).toBe(2);
    expect(manifest.eligibility.excludedByReason.INVALID_CANONICAL_HOSTNAME).toBe(1);
    expect(
      manifest.exclusions
        .filter((exclusion) => exclusion.reason === 'NON_CANONICAL_HOSTNAME')
        .map((exclusion) => exclusion.detail),
    ).toEqual(['canonical=example.com', 'canonical=example.com']);
  });

  it('never fills a shortfall from excluded or out-of-scope rows', () => {
    const manifest = eligibilityManifest({
      evidence: [root('one.example'), root('two.example'), exact('sub.two.example', 'two.example')],
      assessedHostnames: ['one.example'],
      scope: 'root_domain',
      size: 100,
    });

    expect(hostnames(manifest)).toEqual(['two.example']);
    expect(manifest.requestedSize).toBe(100);
    expect(manifest.selectedCount).toBe(1);
    expect(manifest.shortfallCount).toBe(99);
    expect(warningCodes(manifest)).toContain('SAMPLE_SHORTFALL');
    expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(1);
    expect(manifest.eligibility.excludedByReason.OUT_OF_SCOPE).toBe(1);
  });

  it('reports explicit truncation when the size bound is smaller than eligibility', () => {
    const manifest = eligibilityManifest({ size: 2 });
    expect(manifest.selectedCount).toBe(2);
    expect(manifest.eligibility.eligibleCandidates).toBe(4);
    expect(manifest.truncatedCount).toBe(2);
    expect(manifest.shortfallCount).toBe(0);
    expect(warningCodes(manifest)).toContain('SAMPLE_TRUNCATED');
    expect(warningCodes(manifest)).not.toContain('SAMPLE_SHORTFALL');
  });

  it('preserves the supporting-only policy in every manifest', () => {
    const manifest = eligibilityManifest();
    expect(manifest.policyNotes).toEqual(
      expect.arrayContaining([...SAMPLE_PLAN_POLICY_NOTES]),
    );
    expect(manifest.policyNotes.join(' ')).toContain('SUPPORTING_ONLY');
    expect(manifest.policyNotes.join(' ')).toContain('never proof of disposability');
    expect(manifest.policyNotes.join(' ')).toContain('Scope root_domain');
    expect(manifest.sources[0]).toMatchObject({
      sourceId: SOURCEC_SOURCE_ID,
      role: 'SUPPORTING_ONLY_FEED',
      qualification: 'SUPPORTING_ONLY',
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
      enforcementEligibility: 'INELIGIBLE',
    });
  });

  it('rejects invalid options, duplicate sources and oversized requests', () => {
    const base = {
      sources: [source()],
      evidence: [root('alpha.example')],
      assessedHostnames: [],
      options: { seed: 'x', size: 1, nowMs: NOW },
    } as const;
    expectUsageCode(() => buildSamplePlan({ ...base, sources: [] }), 'INVALID_SAMPLE_SOURCES');
    expectUsageCode(
      () => buildSamplePlan({ ...base, sources: [source(), source()] }),
      'INVALID_SAMPLE_SOURCES',
    );
    expectUsageCode(
      () => buildSamplePlan({ ...base, options: { ...base.options, size: 0 } }),
      'INVALID_SAMPLE_SIZE',
    );
    expectUsageCode(
      () =>
        buildSamplePlan({
          ...base,
          options: { ...base.options, size: MAX_SAMPLE_SIZE + 1 },
        }),
      'INVALID_SAMPLE_SIZE',
    );
    expectUsageCode(
      () =>
        buildSamplePlan({
          ...base,
          options: { ...base.options, scope: 'wildcard' as never },
        }),
      'INVALID_SAMPLE_SCOPE',
    );
  });
});

describe('Phase 6L.2 — scope and determinism', () => {
  it('is deterministic and independent of evidence/source order', () => {
    const baseline = eligibilityManifest();
    const reversed = eligibilityManifest({
      evidence: [...eligibilityFixture()].reverse(),
    });

    expect(reversed.fingerprints).toEqual(baseline.fingerprints);
    expect(hostnames(reversed)).toEqual(hostnames(baseline));
    expect(reversed.exclusions).toEqual(baseline.exclusions);
    expect(reversed.eligibility).toEqual(baseline.eligibility);
  });

  it('changes membership and fingerprints when the seed changes', () => {
    const evidence = Array.from({ length: 60 }, (_, index) =>
      root(`n${String(index).padStart(3, '0')}.test`),
    );
    const first = eligibilityManifest({ evidence, assessedHostnames: [], scope: 'all', seed: 'seed-a', size: 10 });
    const second = eligibilityManifest({ evidence, assessedHostnames: [], scope: 'all', seed: 'seed-b', size: 10 });

    expect(first.fingerprints.selection).not.toBe(second.fingerprints.selection);
    expect(first.fingerprints.manifest).not.toBe(second.fingerprints.manifest);
    expect(hostnames(first)).not.toEqual(hostnames(second));
  });

  it('reproduces exactly for the same seed, size, scope and snapshot', () => {
    const first = eligibilityManifest({ seed: 'reproducible', size: 3 });
    const second = eligibilityManifest({ seed: 'reproducible', size: 3 });
    expect(second).toEqual(first);
  });

  it('preserves the explicit root/exact scope without inventing stratification', () => {
    const fixture = eligibilityFixture();
    const all = eligibilityManifest({ evidence: fixture, scope: 'all' });
    const roots = eligibilityManifest({ evidence: fixture, scope: 'root_domain' });
    const exacts = eligibilityManifest({ evidence: fixture, scope: 'exact_host' });

    expect(all.eligibility.eligibleCandidates).toBe(5);
    expect(all.eligibility.excludedByReason.OUT_OF_SCOPE).toBe(0);
    expect(roots.eligibility.eligibleCandidates).toBe(4);
    expect(roots.exclusions.every((entry) => entry.entryKind !== null)).toBe(true);
    expect(exacts.selected.every((candidate) => candidate.entryKind === 'exact_host')).toBe(true);
    expect(exacts.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(0);
    expect(exacts.eligibility.excludedByReason.OUT_OF_SCOPE).toBeGreaterThan(0);
    expect(all.fingerprints.candidateSet).not.toBe(roots.fingerprints.candidateSet);
    expect(all.fingerprints.candidateSet).not.toBe(exacts.fingerprints.candidateSet);
  });

  it('fingerprints snapshot provenance and changes when it changes', () => {
    const baseline = eligibilityManifest();
    const hashChanged = eligibilityManifest({
      sources: [source({ activeSnapshot: { ...SNAPSHOT, artifactSha256: 'b'.repeat(64) } })],
    });
    const snapshotChanged = eligibilityManifest({
      evidence: eligibilityFixture().map((row) => ({ ...row, snapshotId: 'snap-other' })),
      sources: [source({ activeSnapshot: { ...SNAPSHOT, snapshotId: 'snap-other' } })],
    });

    expect(hashChanged.fingerprints.candidateSet).toBe(baseline.fingerprints.candidateSet);
    expect(hashChanged.fingerprints.selection).toBe(baseline.fingerprints.selection);
    expect(hashChanged.fingerprints.manifest).not.toBe(baseline.fingerprints.manifest);

    expect(snapshotChanged.fingerprints.candidateSet).not.toBe(baseline.fingerprints.candidateSet);
    expect(snapshotChanged.fingerprints.manifest).not.toBe(baseline.fingerprints.manifest);
  });

  it('changes the manifest fingerprint when assessment history changes but selection does not', () => {
    const baseline = eligibilityManifest();
    const extraHistory = eligibilityManifest({
      assessedHostnames: ['assessed.example', 'not-in-pool.example', 'another-outside-pool.example'],
    });
    const intersecting = eligibilityManifest({
      assessedHostnames: ['assessed.example', 'not-in-pool.example', 'alpha.example'],
    });

    expect(extraHistory.fingerprints.candidateSet).toBe(baseline.fingerprints.candidateSet);
    expect(extraHistory.fingerprints.exclusionSet).toBe(baseline.fingerprints.exclusionSet);
    expect(extraHistory.fingerprints.selection).toBe(baseline.fingerprints.selection);
    expect(extraHistory.fingerprints.manifest).not.toBe(baseline.fingerprints.manifest);

    expect(intersecting.fingerprints.candidateSet).not.toBe(baseline.fingerprints.candidateSet);
    expect(intersecting.fingerprints.population).not.toBe(baseline.fingerprints.population);
    expect(intersecting.fingerprints.manifest).not.toBe(baseline.fingerprints.manifest);
    expect(hostnames(intersecting)).not.toContain('alpha.example');
  });

  it('reports stale snapshots as warnings without hiding or syncing them', () => {
    const stale = source({
      freshnessState: 'STALE',
      activeSnapshot: { ...SNAPSHOT, retrievedAt: NOW - 11 * 24 * HOUR },
    });
    const manifest = eligibilityManifest({ sources: [stale] });

    expect(manifest.sources[0].freshnessState).toBe('STALE');
    expect(manifest.sources[0].snapshotAgeMs).toBe(264 * HOUR);
    expect(warningCodes(manifest)).toContain('SOURCE_SNAPSHOT_STALE');
    expect(manifest.warnings.find((warning) => warning.code === 'SOURCE_SNAPSHOT_STALE')?.message).toContain(
      '264 h',
    );
  });

  it('computes all five fingerprints as stable SHA-256 values', () => {
    const manifest = eligibilityManifest();
    for (const value of Object.values(manifest.fingerprints)) {
      expect(value).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(new Set(Object.values(manifest.fingerprints)).size).toBeGreaterThan(1);
  });
});

/* ------------------------------------------------------------------ */
/* Store-backed read-only planning                                    */
/* ------------------------------------------------------------------ */

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-sample-plan-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function assessmentFor(hostname: string, assessmentId: string, completedAt: number): DomainAssessmentRecord {
  return {
    assessmentId,
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [SOURCEC_SOURCE_ID],
    sourceSnapshotIds: ['snap-store'],
    sourceRefs: [
      {
        sourceId: SOURCEC_SOURCE_ID,
        sourceName: 'fixture supporting feed',
        role: 'SUPPORTING_ONLY_FEED',
        qualification: 'SUPPORTING_ONLY',
        snapshotId: 'snap-store',
        snapshotRetrievedAt: NOW - 264 * HOUR,
        artifactSha256: 'd'.repeat(64),
        sourceFirstSeen: null,
        sourceLastSeen: null,
        lineageState: 'POTENTIAL_CORRELATION',
      },
    ],
    lineageState: 'POTENTIAL_CORRELATION',
    createdAt: completedAt - 1000,
    completedAt,
    success: true,
    dnsStatus: 'ok',
    hasMx: true,
    nullMx: false,
    usedARecordFallback: false,
    primaryMxHost: 'mx.example.test',
    primaryMxIp: '203.0.113.10',
    hasSpf: true,
    hasDmarc: false,
    mxHosts: ['mx.example.test'],
    aRecordIps: ['203.0.113.10'],
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    smtpOptIn: false,
    smtpAttempted: false,
    smtpStatus: null,
    smtpReason: null,
    smtpCode: null,
    smtpReply: null,
    smtpErrorCode: null,
    smtpDurationMs: null,
    smtpCatchAll: null,
    outcomes: ['MAIL_INFRASTRUCTURE_PRESENT'],
    componentErrors: [],
    policyVersion: 'dess-intel-assess-policy/1',
    implementationVersion: 'dess-intel-verify/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: null,
    failureMessage: null,
  };
}

function activate(
  store: LocalStore,
  snapshotId: string,
  hostnames: readonly string[],
  retrievedAt: number,
): void {
  store.activateSourceSnapshot({
    snapshotId,
    sourceId: SOURCEC_SOURCE_ID,
    retrievedAt,
    artifactSha256: 'd'.repeat(64),
    artifactBytes: 2048,
    parsedCount: hostnames.length,
    acceptedCount: hostnames.length,
    rejectedCount: 0,
    duplicateCount: 0,
    sourceGeneratedAt: null,
    parserVersion: 'fixture/1',
    importerVersion: 'fixture/1',
    entries: hostnames.map((hostname) => ({
      canonicalHostname: hostname,
      registrableDomain: hostname,
      entryKind: 'root_domain' as SourceEntryKind,
      sourceFirstSeen: null,
      sourceLastSeen: null,
      providers: null,
    })),
    observedAt: retrievedAt,
    lineageState: 'POTENTIAL_CORRELATION',
  });
}

describe('Phase 6L.2 — store-backed read-only planning', () => {
  it('refuses a writable store before reading anything', () => {
    let reads = 0;
    const writable: SamplePlanStore = {
      isReadOnly: () => false,
      getActiveSourceSnapshot: () => {
        reads += 1;
        return null;
      },
      getCurrentSourceEvidence: () => {
        reads += 1;
        return [];
      },
      getSourceFreshness: () => {
        reads += 1;
        return {
          sourceId: SOURCEC_SOURCE_ID,
          state: 'NEVER_SYNCED',
          lastAttemptedAt: null,
          lastSuccessAt: null,
          lastGoodAgeMs: null,
          lastGoodSnapshotId: null,
          lastGoodSha256: null,
          lastAttemptFailed: false,
        };
      },
      listAssessedHostnames: () => {
        reads += 1;
        return [];
      },
    };

    expectUsageCode(
      () => planSampleFromStore(writable, { seed: 'preview', size: 10, nowMs: NOW }),
      'SAMPLE_PLAN_REQUIRES_READ_ONLY',
    );
    expect(reads).toBe(0);
  });

  it('excludes a hostname whose only persisted assessment attempt failed', () => {
    const path = join(tempDir, 'dess.sqlite');
    const writer = new LocalStore({ databasePath: path, autoSeedIfEmpty: false, maintenance: false });
    try {
      activate(writer, 'snap-store', ['alpha-store.test', 'beta-store.test', 'gamma-store.test'], NOW - 2 * HOUR);
      writer.recordDomainAssessment({
        ...assessmentFor('alpha-store.test', 'assessment-failed', NOW - DAY),
        success: false,
        dnsStatus: 'unavailable',
        hasMx: null,
        nullMx: null,
        primaryMxHost: null,
        primaryMxIp: null,
        hasSpf: null,
        hasDmarc: null,
        mxHosts: [],
        aRecordIps: [],
        outcomes: ['DNS_UNAVAILABLE', 'ASSESSMENT_FAILED'],
        failureCode: 'DNS_UNAVAILABLE',
        failureMessage: 'fixture unavailable resolver',
      });
    } finally {
      writer.close();
    }

    const reader = new LocalStore({
      databasePath: path,
      autoSeedIfEmpty: false,
      maintenance: false,
      readonly: true,
    });
    try {
      const manifest = planSampleFromStore(reader, {
        sourceIds: [SOURCEC_SOURCE_ID],
        seed: 'failed-attempt-preview',
        size: 10,
        nowMs: NOW,
      });

      expect(hostnames(manifest)).toEqual(['beta-store.test', 'gamma-store.test']);
      expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(1);
      expect(manifest.previouslyAssessed).toMatchObject({
        totalAssessedHostnames: 1,
        canonicalAssessedHostnames: 1,
        intersectingPoolCount: 1,
      });
      expect(manifest.previouslyAssessed.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      reader.close();
    }
  });

  it('reads the active Source C view, reports provenance and writes nothing', () => {
    const path = join(tempDir, 'dess.sqlite');
    const writer = new LocalStore({ databasePath: path, autoSeedIfEmpty: false, maintenance: false });
    try {
      activate(writer, 'snap-store', ['alpha-store.test', 'beta-store.test', 'gamma-store.test'], NOW - 264 * HOUR);
      writer.recordDomainAssessment(
        assessmentFor('alpha-store.test', 'assessment-store-alpha', NOW - 30 * 24 * HOUR),
      );
    } finally {
      writer.close();
    }

    const reader = new LocalStore({
      databasePath: path,
      autoSeedIfEmpty: false,
      maintenance: false,
      readonly: true,
    });
    try {
      const manifest = planSampleFromStore(reader, {
        sourceIds: [SOURCEC_SOURCE_ID],
        seed: 'store-preview',
        size: 10,
        nowMs: NOW,
      });

      expect(hostnames(manifest)).toEqual(['beta-store.test', 'gamma-store.test']);
      expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(1);
      expect(manifest.previouslyAssessed).toMatchObject({
        totalAssessedHostnames: 1,
        intersectingPoolCount: 1,
      });
      expect(manifest.sources[0]).toMatchObject({
        sourceId: SOURCEC_SOURCE_ID,
        role: 'SUPPORTING_ONLY_FEED',
        qualification: 'SUPPORTING_ONLY',
        classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
        enforcementEligibility: 'INELIGIBLE',
        freshnessState: 'STALE',
        currentRows: 3,
        eligibleRows: 2,
        snapshot: {
          snapshotId: 'snap-store',
          artifactSha256: 'd'.repeat(64),
          artifactBytes: 2048,
          parsedCount: 3,
          acceptedCount: 3,
          rejectedCount: 0,
          duplicateCount: 0,
        },
      });
      expect(warningCodes(manifest)).toContain('SOURCE_SNAPSHOT_STALE');
      expect(manifest.selected[0].sourceRefs[0]).toMatchObject({
        sourceId: SOURCEC_SOURCE_ID,
        snapshotId: 'snap-store',
        artifactSha256: 'd'.repeat(64),
        lineageState: 'POTENTIAL_CORRELATION',
      });

      // Plan twice: deterministic even against a real persisted snapshot.
      const again = planSampleFromStore(reader, {
        sourceIds: [SOURCEC_SOURCE_ID],
        seed: 'store-preview',
        size: 10,
        nowMs: NOW,
      });
      expect(again.fingerprints).toEqual(manifest.fingerprints);
    } finally {
      reader.close();
    }

    const db = inspectDatabase(path);
    try {
      const count = (table: string): number =>
        (db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
      expect(count('domain_assessments')).toBe(1);
      expect(count('source_domain_evidence')).toBe(3);
      expect(count('source_snapshots')).toBe(1);
      expect(count('assessment_campaigns')).toBe(0);
      expect(count('assessment_campaign_items')).toBe(0);
      expect(count('verification_logs')).toBe(0);
      expect(count('blocked_domains')).toBe(0);
      expect(count('allowed_domains')).toBe(0);
      expect(count('temporary_restrictions')).toBe(0);
    } finally {
      db.close();
    }
  });
});
