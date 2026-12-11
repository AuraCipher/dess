/**
 * [DESS] Phase 6L.5 — deterministic offline tests for the independent sample
 * audit helpers.
 *
 * These tests cover the audit's own re-implementations of the documented
 * fingerprint and distribution contracts. They use fixed string fixtures and
 * fixed SHA-256 expectations computed independently, so they do not import the
 * Phase 6L.2 sampler and do not touch the canonical database, the manifest or
 * the network.
 */
import { describe, expect, it } from 'vitest';

import {
  buildManifestFingerprintLines,
  candidateLine,
  compareStrings,
  countPublicSuffixes,
  countSubjectKinds,
  exclusionLine,
  fingerprintCandidateSet,
  fingerprintExclusionSet,
  fingerprintManifest,
  fingerprintPopulation,
  fingerprintSelection,
  rankSubjectHostnames,
  sha256Hex,
  snapshotInputLine,
  summarizeNamingPatterns,
  summarizeRegistrableConcentration,
  summarizeTlds,
  type ManifestFingerprintInput,
} from '../scripts/audit-phase-6l5';

describe('Phase 6L.5 audit — independent ranking', () => {
  it('orders by SHA-256(seed + NUL + hostname), not by hostname', () => {
    const ranked = rankSubjectHostnames(
      ['alpha.test', 'beta.test', 'gamma.test', 'delta.test', 'epsilon.test'],
      'audit-seed',
      3,
    );
    expect(ranked).toEqual(['gamma.test', 'alpha.test', 'beta.test']);
  });

  it('returns every hostname when the size exceeds the pool and does not mutate input', () => {
    const pool = ['b.test', 'a.test', 'c.test'];
    const snapshot = [...pool];
    const ranked = rankSubjectHostnames(pool, 'seed', 10);
    expect(ranked).toHaveLength(3);
    expect([...ranked].sort()).toEqual(['a.test', 'b.test', 'c.test']);
    expect(pool).toEqual(snapshot);
  });

  it('rejects invalid size bounds', () => {
    expect(() => rankSubjectHostnames(['a.test'], 'seed', -1)).toThrow(TypeError);
    expect(() => rankSubjectHostnames(['a.test'], 'seed', 1.5)).toThrow(TypeError);
  });

  it('is deterministic for the same seed and pool', () => {
    const first = rankSubjectHostnames(['a.test', 'b.test', 'c.test'], 'seed', 2);
    const second = rankSubjectHostnames(['c.test', 'a.test', 'b.test'], 'seed', 2);
    expect(first).toEqual(second);
  });
});

describe('Phase 6L.5 audit — fingerprint contracts', () => {
  it('hashes the sorted population joined by newlines', () => {
    expect(fingerprintPopulation(['b.test', 'a.test', 'c.test'])).toBe(
      'a5a53814b90cc0e66dce362ac26e46c2f49e6d69603d91736ab33d9fb9de3f2c',
    );
    expect(fingerprintPopulation(['a.test', 'c.test', 'b.test'])).toBe(
      fingerprintPopulation(['c.test', 'b.test', 'a.test']),
    );
  });

  it('hashes the documented selection lines, sorting exclusions and selections', () => {
    expect(
      fingerprintSelection({
        algorithm: 'alg',
        seed: 'seed',
        size: 3,
        matchedExclusions: ['z.test'],
        populationFingerprint: 'pop',
        selectedHostnames: ['c.test', 'a.test'],
      }),
    ).toBe(
      'c8337fa6a97826312d71e6dbd61f939a4716c89f8ed2309e44075d2a33d1cb1b',
    );
  });

  it('hashes candidate lines with comma-joined source and snapshot IDs', () => {
    const rows = [
      {
        canonicalHostname: 'b.test',
        entryKind: 'exact_host',
        registrableDomain: 'test',
        sourceIds: ['DESS-SRC-003'],
        sourceSnapshotIds: ['snap'],
        lineageState: 'POTENTIAL_CORRELATION',
      },
      {
        canonicalHostname: 'a.test',
        entryKind: 'root_domain',
        registrableDomain: 'a.test',
        sourceIds: ['DESS-SRC-003'],
        sourceSnapshotIds: ['snap'],
        lineageState: 'POTENTIAL_CORRELATION',
      },
    ];
    expect(candidateLine(rows[0]!)).toBe(
      'b.test\texact_host\ttest\tDESS-SRC-003\tsnap\tPOTENTIAL_CORRELATION',
    );
    expect(fingerprintCandidateSet(rows)).toBe(
      '6e6cb03a9b7311f3176b154acb6272ed364e676bf9c4d934bbaca0312bddfcb7',
    );
  });

  it('orders exclusion lines by the documented reason order', () => {
    const exclusions = [
      {
        reason: 'PREVIOUSLY_ASSESSED',
        sourceId: 'DESS-SRC-003',
        snapshotId: 'snap',
        canonicalHostname: 'b.test',
        entryKind: 'root_domain',
        detail: 'assessed',
      },
      {
        reason: 'OUT_OF_SCOPE',
        sourceId: 'DESS-SRC-003',
        snapshotId: 'snap',
        canonicalHostname: 'a.test',
        entryKind: 'exact_host',
        detail: null,
      },
    ];
    expect(exclusionLine(exclusions[1]!)).toBe(
      'OUT_OF_SCOPE\tDESS-SRC-003\tsnap\ta.test\texact_host\t-',
    );
    expect(fingerprintExclusionSet(exclusions)).toBe(
      '11f4227c30678204351bdeeaa2a5c166d370148a59645b56db7fedd4fdbda7b2',
    );
  });

  it('builds the manifest fingerprint line sequence in the frozen order', () => {
    const input: ManifestFingerprintInput = {
      planVersion: 'dess-sample-plan-v1',
      eligibilityPolicy: 'dess-sample-eligibility-v1',
      algorithm: 'dess-distributed-sample-v1',
      seed: 'seed',
      size: 2,
      scope: 'all',
      sources: [
        {
          sourceId: 'DESS-SRC-003',
          role: 'SUPPORTING_ONLY_FEED',
          qualification: 'SUPPORTING_ONLY',
          classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
          enforcementEligibility: 'INELIGIBLE',
          snapshotInput: snapshotInputLine({
            snapshotId: 'snap',
            retrievedAt: 123,
            artifactSha256: 'artifact',
            artifactBytes: 10,
            parsedCount: 2,
            acceptedCount: 2,
            rejectedCount: 0,
            duplicateCount: 0,
            sourceGeneratedAt: null,
            parserVersion: 'parser',
            importerVersion: 'importer',
          }),
        },
      ],
      evaluated: 3,
      notCurrentIgnored: 1,
      eligible: 2,
      excluded: 1,
      excludedByReason: { PREVIOUSLY_ASSESSED: 1 },
      previouslyAssessed: {
        intersectingPoolCount: 1,
        canonicalAssessedHostnames: 1,
        totalAssessedHostnames: 1,
        invalidAssessedHostnames: 0,
        fingerprint: 'assessed-fp',
      },
      candidateSet: 'cand',
      exclusionSet: 'excl',
      population: 'pop',
      selection: 'sel',
      selected: [
        {
          canonicalHostname: 'b.test',
          entryKind: 'exact_host',
          registrableDomain: 'test',
          sourceIds: ['DESS-SRC-003'],
          sourceSnapshotIds: ['snap'],
          lineageState: 'POTENTIAL_CORRELATION',
        },
        {
          canonicalHostname: 'a.test',
          entryKind: 'root_domain',
          registrableDomain: 'a.test',
          sourceIds: ['DESS-SRC-003'],
          sourceSnapshotIds: ['snap'],
          lineageState: 'POTENTIAL_CORRELATION',
        },
      ],
    };

    const lines = buildManifestFingerprintLines(input);
    expect(lines[0]).toBe('DESS-SAMPLE-MANIFEST');
    expect(lines[1]).toBe('dess-sample-plan-v1');
    expect(lines[2]).toBe('dess-sample-eligibility-v1');
    expect(lines[3]).toBe('dess-distributed-sample-v1');
    expect(lines).toContain('seed=seed');
    expect(lines).toContain('size=2');
    expect(lines).toContain('scope=all');
    expect(lines).toContain(
      'source\tDESS-SRC-003\tSUPPORTING_ONLY_FEED\tSUPPORTING_ONLY\tEVIDENCE_SUPPORT_ONLY\tINELIGIBLE\tsnap\t123\tartifact\t10\t2\t2\t0\t0\tnone\tparser\timporter',
    );
    expect(lines).toContain('evaluated=3');
    expect(lines).toContain('not_current_ignored=1');
    expect(lines).toContain('eligible=2');
    expect(lines).toContain('excluded=1');
    expect(lines).toContain('excluded_reason=PREVIOUSLY_ASSESSED\t1');
    expect(lines).toContain('excluded_reason=UNKNOWN_SOURCE\t0');
    expect(
      lines.indexOf('excluded_reason=UNKNOWN_SOURCE\t0'),
    ).toBeLessThan(lines.indexOf('excluded_reason=PREVIOUSLY_ASSESSED\t1'));
    expect(lines).toContain('previously_assessed=1\t1\t1\t0\tassessed-fp');
    expect(lines).toContain('candidate_set=cand');
    expect(lines).toContain('exclusion_set=excl');
    expect(lines).toContain('population=pop');
    expect(lines).toContain('selection=sel');
    expect(lines.slice(-2)).toEqual([
      'selected=a.test\troot_domain\ta.test\tDESS-SRC-003\tsnap\tPOTENTIAL_CORRELATION',
      'selected=b.test\texact_host\ttest\tDESS-SRC-003\tsnap\tPOTENTIAL_CORRELATION',
    ]);
    expect(fingerprintManifest(input)).toBe(
      'bc75f4ec5b6308de3e237ec2bd81ae2b9f4a61732990721934702efaba77449d',
    );
  });

  it('treats null snapshot metadata exactly as the frozen contract does', () => {
    expect(
      snapshotInputLine({
        snapshotId: 'snap',
        retrievedAt: 1,
        artifactSha256: null,
        artifactBytes: null,
        parsedCount: 0,
        acceptedCount: 0,
        rejectedCount: 0,
        duplicateCount: 0,
        sourceGeneratedAt: null,
        parserVersion: null,
        importerVersion: null,
      }),
    ).toBe('snap\t1\tnone\t0\t0\t0\t0\t0\tnone\tnone\tnone');
  });
});

describe('Phase 6L.5 audit — distribution summaries', () => {
  it('counts subject kinds without widening or inference', () => {
    expect(
      countSubjectKinds([
        { subjectKind: 'root_domain' },
        { subjectKind: 'exact_host' },
        { subjectKind: 'root_domain' },
        { subjectKind: 'other' },
      ]),
    ).toEqual({ root_domain: 2, exact_host: 1, total: 3 });
  });

  it('summarizes registrable-domain concentration', () => {
    const summary = summarizeRegistrableConcentration([
      { registrableDomain: 'a.com' },
      { registrableDomain: 'a.com' },
      { registrableDomain: 'b.org' },
    ]);
    expect(summary.uniqueRegistrableDomains).toBe(2);
    expect(summary.largestCluster).toBe(2);
    expect(summary.multiSubjectClusterCount).toBe(1);
    expect(summary.clusterSizeDistribution).toEqual({ '1': 1, '2': 1 });
    expect(summary.clusters).toEqual([
      { registrableDomain: 'a.com', count: 2 },
      { registrableDomain: 'b.org', count: 1 },
    ]);
  });

  it('compares selected TLDs with the eligible population', () => {
    const summary = summarizeTlds(
      ['a.com', 'b.com', 'c.xyz'],
      ['a.com', 'b.com', 'c.xyz', 'd.xyz', 'e.org', 'f.org'],
    );
    const com = summary.find((entry) => entry.tld === 'com')!;
    expect(com).toMatchObject({
      selected: 2,
      population: 2,
      selectedPct: 66.6667,
      populationPct: 33.3333,
      expectedSelected: 1,
      deltaPct: 33.3334,
    });
    const org = summary.find((entry) => entry.tld === 'org')!;
    expect(org).toMatchObject({
      selected: 0,
      population: 2,
      expectedSelected: 1,
      deltaPct: -33.3333,
    });
    expect(summary.map((entry) => entry.tld)).toEqual(['com', 'xyz', 'org']);
  });

  it('uses the bundled PSL for multi-label public suffixes', () => {
    expect(countPublicSuffixes(['a.com', 'x.co.uk', 'y.co.uk'])).toEqual([
      { suffix: 'co.uk', count: 2 },
      { suffix: 'com', count: 1 },
    ]);
  });

  it('reports naming patterns as observations only', () => {
    const summary = summarizeNamingPatterns([
      'mail.example.com',
      '123.xyz',
      'xn--bcher-kva.de',
      'témail.example',
    ]);
    expect(summary).toEqual({
      containsMailToken: 2,
      containsTempToken: 0,
      containsFakeToken: 0,
      containsDisposableToken: 0,
      containsTrashToken: 0,
      containsSpamToken: 0,
      numericFirstLabel: 1,
      punycode: 1,
      nonAscii: 1,
      maxHostnameLength: 16,
      maxLabelCount: 3,
      labelCountDistribution: { '2': 3, '3': 1 },
    });
  });
});

describe('Phase 6L.5 audit — primitives', () => {
  it('sorts strings by code unit with a stable total order', () => {
    expect(['b', 'a', 'c'].sort(compareStrings)).toEqual(['a', 'b', 'c']);
    expect(compareStrings('a', 'a')).toBe(0);
    expect(compareStrings('a', 'b')).toBe(-1);
    expect(compareStrings('b', 'a')).toBe(1);
  });

  it('uses SHA-256 over UTF-8 input', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});
