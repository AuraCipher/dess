/**
 * [DESS] deterministic distributed campaign sampler tests (Phase 6K; audited
 * and hardened in Phase 6L.2).
 *
 * Pure/offline: no DNS, no database, no source mutation. The sampler is the
 * selection primitive for a future 100-domain pilot; Phase 6L.2 adds order
 * independence, canonicality rejection, explicit matched/unmatched exclusions
 * and seed ambiguity checks. No real sample is generated here.
 */
import { describe, expect, it } from 'vitest';

import { VerificationUsageError } from '../src/core/verify/errors';
import {
  DISTRIBUTED_SAMPLE_ALGORITHM,
  selectDistributedSample,
  type DistributedSampleCandidate,
} from '../src/core/verify/batch/sampling';

interface Candidate extends DistributedSampleCandidate {
  readonly marker: number;
  readonly sourceRefs?: readonly { sourceId: string; snapshotId: string }[];
}

function population(size: number): Candidate[] {
  return Array.from({ length: size }, (_, index) => ({
    canonicalHostname: `n${String(index).padStart(3, '0')}.example`,
    marker: index,
  }));
}

function hostnames(candidates: readonly DistributedSampleCandidate[]): string[] {
  return candidates.map((candidate) => candidate.canonicalHostname);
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

describe('Deterministic distributed sampler', () => {
  it('is repeatable for the same population, seed and limit', () => {
    const source = population(400);
    const first = selectDistributedSample(source, { seed: 'phase-6k-readiness', limit: 40 });
    const second = selectDistributedSample(source, { seed: 'phase-6k-readiness', limit: 40 });

    expect(first.candidates).toEqual(second.candidates);
    expect(first.fingerprint).toBe(second.fingerprint);
    expect(first.populationFingerprint).toBe(second.populationFingerprint);
    expect(first.selectedCount).toBe(40);
    expect(first.eligibleCount).toBe(400);
    expect(first.excludedCount).toBe(0);
  });

  it('is distributed rather than the lexicographically first N', () => {
    const source = population(400);
    const result = selectDistributedSample(source, { seed: 'phase-6k-readiness', limit: 40 });
    const selectedMarkers = result.candidates.map((candidate) => candidate.marker);
    const firstForty = source.slice(0, 40).map((candidate) => candidate.marker);

    expect(selectedMarkers).not.toEqual(firstForty);
    expect(Math.min(...selectedMarkers)).toBeLessThan(100);
    expect(Math.max(...selectedMarkers)).toBeGreaterThan(300);
    // Canonical-hostname order is restored for stable campaign item order.
    expect(hostnames(result.candidates)).toEqual([...hostnames(result.candidates)].sort());
  });

  it('changes membership and fingerprint when the seed changes', () => {
    const source = population(400);
    const first = selectDistributedSample(source, { seed: 'seed-a', limit: 40 });
    const second = selectDistributedSample(source, { seed: 'seed-b', limit: 40 });

    expect(first.fingerprint).not.toBe(second.fingerprint);
    expect(hostnames(first.candidates)).not.toEqual(hostnames(second.candidates));
  });

  it('applies exact exclusions before ranking and reports them', () => {
    const source = population(100);
    const excluded = source.slice(0, 10).map((candidate) => candidate.canonicalHostname);
    const result = selectDistributedSample(source, {
      seed: 'phase-6k-readiness',
      limit: 25,
      excludeHostnames: excluded,
    });

    expect(result.eligibleCount).toBe(90);
    expect(result.excludedCount).toBe(10);
    expect(result.selectedCount).toBe(25);
    for (const hostname of excluded) {
      expect(hostnames(result.candidates)).not.toContain(hostname);
    }
  });

  it('preserves exact hostname semantics and candidate provenance', () => {
    const refs = [{ sourceId: 'DESS-SRC-003', snapshotId: 'snapshot-1' }];
    const source: Candidate[] = [
      { canonicalHostname: 'example.com', marker: 1, sourceRefs: refs },
      { canonicalHostname: 'sub.example.com', marker: 2, sourceRefs: refs },
    ];
    const result = selectDistributedSample(source, { seed: 'exact', limit: 2 });

    expect(hostnames(result.candidates)).toEqual(['example.com', 'sub.example.com']);
    expect(result.candidates.map((candidate) => candidate.sourceRefs)).toEqual([refs, refs]);
  });

  it('bounds the sample when the limit exceeds the eligible population', () => {
    const result = selectDistributedSample(population(7), { seed: 'bounded', limit: 1000 });
    expect(result.selectedCount).toBe(7);
    expect(result.candidates).toHaveLength(7);
  });

  it('does not mutate the candidate population', () => {
    const source = population(30);
    const before = JSON.stringify(source);
    selectDistributedSample(source, { seed: 'no-mutation', limit: 10, excludeHostnames: ['n000.example'] });
    expect(JSON.stringify(source)).toBe(before);
  });

  it('fingerprints the population and is sensitive to population changes', () => {
    const full = selectDistributedSample(population(30), { seed: 'fingerprint', limit: 10 });
    const smaller = selectDistributedSample(population(29), { seed: 'fingerprint', limit: 10 });
    expect(full.populationFingerprint).not.toBe(smaller.populationFingerprint);
    expect(full.fingerprint).not.toBe(smaller.fingerprint);
    expect(full.algorithm).toBe(DISTRIBUTED_SAMPLE_ALGORITHM);
    expect(full.seed).toBe('fingerprint');
  });

  it('rejects invalid options, malformed candidates and duplicate hostnames', () => {
    expectUsageCode(() => selectDistributedSample(population(3), { seed: '   ', limit: 1 }), 'INVALID_SAMPLE_SEED');
    expectUsageCode(() => selectDistributedSample(population(3), { seed: 'x', limit: 0 }), 'INVALID_SAMPLE_LIMIT');
    expectUsageCode(
      () => selectDistributedSample(population(3), { seed: 'x', limit: 1.5 }),
      'INVALID_SAMPLE_LIMIT',
    );
    expectUsageCode(
      () => selectDistributedSample(population(3), { seed: 'x', limit: 1, excludeHostnames: [''] }),
      'INVALID_SAMPLE_EXCLUSIONS',
    );
    expectUsageCode(
      () =>
        selectDistributedSample(
          [{ canonicalHostname: 'same.example' }, { canonicalHostname: 'same.example' }],
          { seed: 'x', limit: 1 },
        ),
      'DUPLICATE_CANDIDATE_HOSTNAME',
    );
    expectUsageCode(
      () => selectDistributedSample([{ canonicalHostname: '' }], { seed: 'x', limit: 1 }),
      'INVALID_CANDIDATE',
    );
  });

  it('is independent of candidate input order', () => {
    const source = population(400);
    const options = { seed: 'order-independence', limit: 40 } as const;
    const baseline = selectDistributedSample(source, options);
    const variants = [
      [...source].reverse(),
      [...source.slice(157), ...source.slice(0, 157)],
      [...source].sort((a, b) => (a.canonicalHostname < b.canonicalHostname ? 1 : -1)),
    ];

    for (const variant of variants) {
      const result = selectDistributedSample(variant, options);
      expect(hostnames(result.candidates)).toEqual(hostnames(baseline.candidates));
      expect(result.fingerprint).toBe(baseline.fingerprint);
      expect(result.populationFingerprint).toBe(baseline.populationFingerprint);
      expect(result.matchedExclusions).toEqual(baseline.matchedExclusions);
    }
  });

  it('requires canonical hostnames instead of silently repairing them', () => {
    for (const hostname of ['Example.COM', ' example.com ', 'bücher.example']) {
      expectUsageCode(
        () => selectDistributedSample([{ canonicalHostname: hostname }], { seed: 'x', limit: 1 }),
        'NON_CANONICAL_CANDIDATE',
      );
    }
    for (const hostname of ['example.com.', 'bad..example', '-bad.example', '192.0.2.1', 'localhost']) {
      expectUsageCode(
        () => selectDistributedSample([{ canonicalHostname: hostname }], { seed: 'x', limit: 1 }),
        'INVALID_CANDIDATE',
      );
    }
  });

  it('reports matched and unmatched exclusions separately', () => {
    const result = selectDistributedSample(population(10), {
      seed: 'exclusion-reporting',
      limit: 3,
      excludeHostnames: ['n000.example', 'missing.example', 'n000.example'],
    });

    expect(result.eligibleCount).toBe(9);
    expect(result.excludedCount).toBe(1);
    expect(result.matchedExclusions).toEqual(['n000.example']);
    expect(result.unmatchedExclusions).toEqual(['missing.example']);
    expect(result.unmatchedExclusionCount).toBe(1);
    expect(hostnames(result.candidates)).not.toContain('n000.example');
  });

  it('rejects non-canonical exclusions', () => {
    expectUsageCode(
      () =>
        selectDistributedSample(population(3), {
          seed: 'x',
          limit: 1,
          excludeHostnames: ['N000.example'],
        }),
      'NON_CANONICAL_EXCLUSION',
    );
  });

  it('rejects seeds that would make the hashed input ambiguous', () => {
    for (const seed of ['a\u0000b', 'line\nbreak', 'tab\tseed', 'lone\uD800surrogate', 'x'.repeat(257)]) {
      expectUsageCode(
        () => selectDistributedSample(population(3), { seed, limit: 1 }),
        'INVALID_SAMPLE_SEED',
      );
    }
    const printable = selectDistributedSample(population(3), { seed: 'phase 6l.2 pilot', limit: 1 });
    expect(printable.seed).toBe('phase 6l.2 pilot');
  });

  it('keeps root-domain and exact-host entries as separate subjects', () => {
    const source: Candidate[] = [
      { canonicalHostname: 'example.com', marker: 1 },
      { canonicalHostname: 'mail.example.com', marker: 2 },
      { canonicalHostname: 'other.example.net', marker: 3 },
    ];
    const result = selectDistributedSample(source, { seed: 'kinds', limit: 3 });
    expect(hostnames(result.candidates)).toEqual([
      'example.com',
      'mail.example.com',
      'other.example.net',
    ]);
  });
});
