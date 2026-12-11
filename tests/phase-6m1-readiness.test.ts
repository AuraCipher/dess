/**
 * [DESS] Phase 6M.1 — deterministic offline tests for campaign readiness
 * audit helpers.
 *
 * These tests use fixed in-memory fixtures only. They never open the canonical
 * database, read the frozen manifest/review, perform DNS/SMTP work, or create
 * a campaign or assessment.
 */
import { describe, expect, it } from 'vitest';

import {
  RISK_BANDS,
  evaluateReadiness,
  riskBandForScore,
  summarizeFrozenCandidates,
  verifyFrozenInputs,
  type FrozenCandidate,
  type FrozenManifest,
  type FrozenReview,
  type ReadinessInput,
} from '../scripts/audit-phase-6m1';

function candidates(): FrozenCandidate[] {
  const root: FrozenCandidate[] = Array.from({ length: 92 }, (_, index) => ({
    hostname: `root${index}.test`,
    subjectKind: 'root_domain',
    registrableDomain: `root${index}.test`,
    sourceId: 'DESS-SRC-003',
    snapshotId: '9b67e30c-c0d9-4242-911f-105b13039f30',
    artifactSha256: '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df',
    lineageState: 'POTENTIAL_CORRELATION',
    eligibility: 'ELIGIBLE',
    previouslyAssessed: false,
  }));
  const exact: FrozenCandidate[] = Array.from({ length: 8 }, (_, index) => ({
    hostname: `mail${index}.dyn${index}.test`,
    subjectKind: 'exact_host',
    registrableDomain: `dyn${index}.test`,
    sourceId: 'DESS-SRC-003',
    snapshotId: '9b67e30c-c0d9-4242-911f-105b13039f30',
    artifactSha256: '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df',
    lineageState: 'POTENTIAL_CORRELATION',
    eligibility: 'ELIGIBLE',
    previouslyAssessed: false,
  }));
  return [...root, ...exact];
}

function manifest(overrides: Partial<FrozenManifest> = {}): FrozenManifest {
  return {
    phase: '6L.4',
    manifestSchemaVersion: 'dess-phase-6l4-sample-manifest-v1',
    selectedCount: 100,
    source: {
      sourceId: 'DESS-SRC-003',
      snapshotId: '9b67e30c-c0d9-4242-911f-105b13039f30',
      artifactSha256: '24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df',
      artifactBytes: 161_845,
      role: 'SUPPORTING_ONLY_FEED',
      qualification: 'SUPPORTING_ONLY',
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
      enforcementEligibility: 'INELIGIBLE',
      independenceState: 'POTENTIAL_CORRELATION',
    },
    sampling: {
      seed: 'dess-phase-6l4-sourcec-20261211-v1',
      sampleSize: 100,
      scope: 'all',
      populationCount: 11_073,
      exclusionCount: 25,
      fingerprints: {
        candidateSet: 'fb0014d6182f2094ec1755b8b4abffe40972fe1be8b46a0c782a85a5cabc2450',
        exclusionSet: '4ca88b0130f9c2f326c1dfe3a39e491f340865a5b6fed283e9338ae13f815fd1',
        population: '9c44e28e51504376497e7eb75571ff41a4e719d2ad4867c4be57ccee6b57aab5',
        selection: 'befab8bdaeea7e1652ded96245c5bf8673b008d1f621ff08cbf7692373164a1a',
        manifest: '7ad0d732a55b817ca562a601d389615727831f52abf893d1c072512fbb54b82f',
        previouslyAssessed: 'ba070282e54a8cc6bf8e922e4ba917f99cbf941c0c4bcf722912f9ae5c12fc22',
      },
    },
    candidates: candidates(),
    sourceIsolation: {
      fakeFilterCandidatesUsed: false,
      crossSourceMerging: false,
      fakeFilterCorrelation: 'POTENTIAL_CORRELATION',
    },
    ...overrides,
  };
}

function review(overrides: Partial<FrozenReview> = {}): FrozenReview {
  return {
    checks: { allChecksPass: true, failedChecks: [] },
    selection: { match: true, independentSelectedCount: 100 },
    population: {
      fingerprintMatches: {
        candidateSet: true,
        exclusionSet: true,
        population: true,
        selection: true,
        manifest: true,
        previouslyAssessed: true,
      },
    },
    recommendation: { decision: 'MANIFEST_ACCEPTED_WITH_WARNINGS' },
    ...overrides,
  };
}

function readiness(overrides: Partial<ReadinessInput> = {}): ReadinessInput {
  return {
    artifactsValid: true,
    frozenInputValid: true,
    manifestInputSupported: true,
    sourceProvenancePreserved: true,
    subjectKindPreserved: true,
    idempotentCreation: true,
    smtpStructurallyDisabled: true,
    noEnforcementSideEffects: true,
    databaseUnchanged: true,
    ...overrides,
  };
}

describe('Phase 6M.1 audit — frozen candidate summary', () => {
  it('counts exactly 100 subjects as 92 root and 8 exact', () => {
    const summary = summarizeFrozenCandidates(candidates());
    expect(summary).toEqual({
      selected: 100,
      root: 92,
      exact: 8,
      uniqueHostnames: 100,
      uniqueRegistrableDomains: 100,
      eligible: 100,
      previouslyAssessed: 0,
    });
  });

  it('does not mutate the input array', () => {
    const input = candidates();
    const snapshot = input.map((candidate) => candidate.hostname);
    summarizeFrozenCandidates(input);
    expect(input.map((candidate) => candidate.hostname)).toEqual(snapshot);
  });

  it('detects duplicate hostnames without collapsing them', () => {
    const input = candidates();
    input[99] = { ...input[98] };
    const summary = summarizeFrozenCandidates(input);
    expect(summary.selected).toBe(100);
    expect(summary.uniqueHostnames).toBe(99);
    expect(verifyFrozenInputs(manifest({ candidates: input }), review()).checks.uniqueHostnames).toBe(false);
  });

  it('rejects a non-array candidate input', () => {
    expect(() => summarizeFrozenCandidates(null as unknown as FrozenCandidate[])).toThrow(TypeError);
  });
});

describe('Phase 6M.1 audit — frozen input verification', () => {
  it('accepts the valid 100-subject fixture', () => {
    const result = verifyFrozenInputs(manifest(), review());
    expect(result.ok).toBe(true);
    expect(result.failures).toEqual([]);
    expect(result.summary.selected).toBe(100);
  });

  it('rejects the wrong subject kind mix', () => {
    const input = candidates();
    input[0] = { ...input[0], subjectKind: 'exact_host' };
    input[1] = { ...input[1], subjectKind: 'exact_host' };
    const result = verifyFrozenInputs(manifest({ candidates: input }), review());
    expect(result.ok).toBe(false);
    expect(result.failures).toContain('rootCount');
    expect(result.failures).toContain('exactCount');
  });

  it('rejects a wrong source, snapshot or artifact identity', () => {
    const result = verifyFrozenInputs(
      manifest({
        source: {
          ...manifest().source,
          sourceId: 'DESS-SRC-002',
          snapshotId: 'wrong',
          artifactSha256: '0'.repeat(64),
        },
      }),
      review(),
    );
    expect(result.failures).toContain('sourceId');
    expect(result.failures).toContain('snapshotId');
    expect(result.failures).toContain('artifactSha256');
  });

  it('rejects a previously assessed selected subject', () => {
    const input = candidates();
    input[0] = { ...input[0], previouslyAssessed: true };
    const result = verifyFrozenInputs(manifest({ candidates: input }), review());
    expect(result.ok).toBe(false);
    expect(result.failures).toContain('noPreviouslyAssessed');
  });

  it('rejects FakeFilter candidate mixing', () => {
    const result = verifyFrozenInputs(
      manifest({
        sourceIsolation: {
          fakeFilterCandidatesUsed: true,
          crossSourceMerging: true,
          fakeFilterCorrelation: 'POTENTIAL_CORRELATION',
        },
      }),
      review(),
    );
    expect(result.failures).toContain('noFakeFilterCandidates');
    expect(result.failures).toContain('noCrossSourceMerging');
  });

  it('rejects a review that did not pass or did not match the selection', () => {
    const result = verifyFrozenInputs(
      manifest(),
      review({
        checks: { allChecksPass: false, failedChecks: ['selectionReproducible'] },
        selection: { match: false, independentSelectedCount: 99 },
        recommendation: { decision: 'MANIFEST_REVIEW_FAILED' },
      }),
    );
    expect(result.failures).toContain('reviewChecksPass');
    expect(result.failures).toContain('reviewSelectionMatch');
    expect(result.failures).toContain('reviewDecision');
  });
});

describe('Phase 6M.1 audit — risk bands', () => {
  it('partitions 0-100 into the approved OD-12 duration tiers', () => {
    expect(RISK_BANDS.map((band) => band.id)).toEqual([
      'BELOW_70',
      '70_79',
      '80_89',
      '90_99',
      '100',
    ]);
    expect(riskBandForScore(0).durationDays).toBeNull();
    expect(riskBandForScore(69).durationDays).toBeNull();
    expect(riskBandForScore(70).durationDays).toBe(7);
    expect(riskBandForScore(79).durationDays).toBe(7);
    expect(riskBandForScore(80).durationDays).toBe(14);
    expect(riskBandForScore(89).durationDays).toBe(14);
    expect(riskBandForScore(90).durationDays).toBe(30);
    expect(riskBandForScore(99).durationDays).toBe(30);
    expect(riskBandForScore(100).durationDays).toBe(90);
  });

  it('rejects non-integers and out-of-range scores', () => {
    expect(() => riskBandForScore(-1)).toThrow(RangeError);
    expect(() => riskBandForScore(101)).toThrow(RangeError);
    expect(() => riskBandForScore(70.5)).toThrow(TypeError);
  });
});

describe('Phase 6M.1 audit — readiness decision', () => {
  it('is READY only when every structural condition holds', () => {
    expect(evaluateReadiness(readiness())).toEqual({
      decision: 'READY_FOR_SEPARATE_CAMPAIGN_AUTHORIZATION',
      blockers: [],
    });
  });

  it('is NOT_READY when the manifest cannot be consumed', () => {
    const result = evaluateReadiness(readiness({ manifestInputSupported: false }));
    expect(result.decision).toBe('NOT_READY');
    expect(result.blockers).toContain('MANIFEST_INPUT_NOT_SUPPORTED');
  });

  it('is NOT_READY when provenance or subject kind would be lost', () => {
    const result = evaluateReadiness(
      readiness({ sourceProvenancePreserved: false, subjectKindPreserved: false }),
    );
    expect(result.blockers).toContain('SOURCE_PROVENANCE_NOT_PRESERVED');
    expect(result.blockers).toContain('SUBJECT_KIND_NOT_PERSISTED');
  });

  it('is NOT_READY without idempotent creation or SMTP isolation', () => {
    const result = evaluateReadiness(
      readiness({ idempotentCreation: false, smtpStructurallyDisabled: false }),
    );
    expect(result.blockers).toContain('CAMPAIGN_CREATION_NOT_IDEMPOTENT');
    expect(result.blockers).toContain('SMTP_NOT_STRUCTURALLY_DISABLED');
  });

  it('is NOT_READY when enforcement side effects are possible', () => {
    const result = evaluateReadiness(readiness({ noEnforcementSideEffects: false }));
    expect(result.blockers).toContain('ENFORCEMENT_SIDE_EFFECTS_POSSIBLE');
  });

  it('is NOT_READY when artifacts or the database changed', () => {
    const result = evaluateReadiness(
      readiness({ artifactsValid: false, frozenInputValid: false, databaseUnchanged: false }),
    );
    expect(result.blockers).toContain('ARTIFACTS_INVALID');
    expect(result.blockers).toContain('FROZEN_INPUT_INVALID');
    expect(result.blockers).toContain('DATABASE_CHANGED_DURING_AUDIT');
  });
});
