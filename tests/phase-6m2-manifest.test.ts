/**
 * [DESS] Phase 6M.2.1 — frozen manifest loader and integrity contract.
 *
 * Fully offline: uses temp fixture files plus the read-only approved manifest
 * artifact. Never creates a database, campaign, assessment, DNS or SMTP work.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { VerificationUsageError } from '../src/core/verify/errors';
import {
  APPROVED_MANIFEST_APPROVAL,
  fingerprintExclusions,
  fingerprintPreviouslyAssessedHostnames,
  fingerprintSelection,
  loadApprovedManifest,
  parseSidecar,
  sha256Hex,
  sidecarPathFor,
  type ManifestApproval,
} from '../src/core/verify/batch/manifest';
import { DISTRIBUTED_SAMPLE_ALGORITHM } from '../src/core/verify/batch/sampling';
import {
  buildFixtureManifest,
  cleanupM2Dir,
  makeM2Dir,
  writeFixtureManifest,
  type FixtureManifestBundle,
} from './phase-6m2-fixture';

let dir = '';

beforeEach(() => {
  dir = makeM2Dir();
});

afterEach(() => {
  cleanupM2Dir(dir);
});

function loadFixture(
  bundle: FixtureManifestBundle,
  options: {
    approval?: ManifestApproval;
    sidecar?: string;
    noSidecar?: boolean;
    sidecarFilename?: string;
    rawBytes?: Buffer;
  } = {},
): ReturnType<typeof loadApprovedManifest> {
  const paths = writeFixtureManifest(dir, bundle, {
    sidecar: options.sidecar ?? bundle.sidecar,
    sidecarPath: options.sidecarFilename
      ? join(dir, options.sidecarFilename)
      : join(dir, 'manifest.sha256'),
  });
  if (options.rawBytes !== undefined) {
    writeFileSync(paths.manifestPath, options.rawBytes);
  }
  if (options.noSidecar && existsSync(paths.sidecarPath)) {
    unlinkSync(paths.sidecarPath);
  }
  return loadApprovedManifest(paths.manifestPath, {
    approval: options.approval ?? bundle.approval,
    sidecarPath: paths.sidecarPath,
  });
}

function writeMutated(
  mutate: (raw: Record<string, unknown>) => void,
  adaptApproval?: (approval: ManifestApproval, bundle: FixtureManifestBundle) => ManifestApproval,
): { paths: { manifestPath: string; sidecarPath: string }; approval: ManifestApproval } {
  const bundle = buildFixtureManifest({ mutate });
  const approval = adaptApproval ? adaptApproval(bundle.approval, bundle) : bundle.approval;
  const paths = writeFixtureManifest(dir, bundle);
  return { paths, approval };
}

function expectUsageCode(fn: () => unknown, code: string): void {
  try {
    fn();
    throw new Error(`expected VerificationUsageError(${code})`);
  } catch (error) {
    expect(error).toBeInstanceOf(VerificationUsageError);
    expect((error as VerificationUsageError).code).toBe(code);
  }
}

describe('Phase 6M.2.1 — frozen manifest integrity', () => {
  it('loads the exact approved 100-subject manifest with sidecar and all fingerprints', () => {
    const manifestPath = join(process.cwd(), 'ops/phase-6l4/manifest.json');
    const loaded = loadApprovedManifest(manifestPath);
    expect(loaded.sha256).toBe(APPROVED_MANIFEST_APPROVAL.sha256);
    expect(loaded.bytes).toBe(80_047);
    expect(loaded.candidates).toHaveLength(100);
    expect(loaded.selectedKindCounts).toEqual({ root_domain: 92, exact_host: 8 });
    expect(loaded.exclusions).toHaveLength(25);
    expect(loaded.manifestFingerprint).toBe(APPROVED_MANIFEST_APPROVAL.fingerprints.manifest);
    expect(loaded.warnings.map((warning) => warning.code)).toEqual([
      'PREVIOUSLY_ASSESSED_EXCLUDED',
      'SAMPLE_TRUNCATED',
    ]);
    expect(loaded.source.snapshotId).toBe(APPROVED_MANIFEST_APPROVAL.snapshotId);
    expect(loaded.sampling.seed).toBe(APPROVED_MANIFEST_APPROVAL.seed);
    expect(loaded.policyNotes.length).toBeGreaterThan(0);
    expect(loaded.limitations.length).toBeGreaterThan(0);
  });

  it('reproduces independent derived fingerprints for the approved manifest', () => {
    const raw = JSON.parse(readFileSync(join(process.cwd(), 'ops/phase-6l4/manifest.json'), 'utf8'));
    const exclusions = raw.exclusions.map((e: Record<string, unknown>) => ({
      hostname: String(e.hostname),
      subjectKind: String(e.subjectKind),
      sourceId: String(e.sourceId),
      snapshotId: String(e.snapshotId),
      reason: String(e.reason),
      detail: String(e.detail),
    }));
    expect(fingerprintExclusions(exclusions as never)).toBe(
      APPROVED_MANIFEST_APPROVAL.fingerprints.exclusionSet,
    );
    expect(
      fingerprintPreviouslyAssessedHostnames(exclusions.map((e) => e.hostname)),
    ).toBe(APPROVED_MANIFEST_APPROVAL.fingerprints.previouslyAssessed);
    expect(
      fingerprintSelection({
        algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
        seed: APPROVED_MANIFEST_APPROVAL.seed,
        size: 100,
        populationFingerprint: APPROVED_MANIFEST_APPROVAL.fingerprints.population,
        selectedHostnames: raw.candidates.map((c: Record<string, unknown>) => String(c.hostname)),
      }),
    ).toBe(APPROVED_MANIFEST_APPROVAL.fingerprints.selection);
  });

  it('loads a deterministic fixture without normalizing, reselecting or dropping subjects', () => {
    const bundle = buildFixtureManifest();
    const loaded = loadFixture(bundle);
    expect(loaded.candidates.map((candidate) => candidate.hostname)).toEqual(bundle.hostnames);
    expect(loaded.exclusions.map((entry) => entry.hostname)).toEqual(bundle.exclusionHostnames);
    expect(loaded.candidates.every((candidate) => candidate.previouslyAssessed === false)).toBe(true);
    expect(loaded.candidates.every((candidate) => candidate.eligibility === 'ELIGIBLE')).toBe(true);
    expect(loaded.warnings[0].message).toBe('fixture warning retained verbatim');
  });

  it('parses strict checksum sidecars and rejects malformed formats', () => {
    expect(parseSidecar(`${'b'.repeat(64)}  manifest.json\n`)).toEqual({
      sha256: 'b'.repeat(64),
      filename: 'manifest.json',
    });
    expect(sidecarPathFor('ops/phase-6l4/manifest.json')).toBe('ops/phase-6l4/manifest.sha256');
    expect(() => parseSidecar('not a sidecar')).toThrow(VerificationUsageError);
    expect(() => parseSidecar(`${'B'.repeat(64)}  manifest.json`)).toThrow(VerificationUsageError);
  });

  it('rejects a missing sidecar', () => {
    const bundle = buildFixtureManifest();
    expectUsageCode(() => loadFixture(bundle, { noSidecar: true }), 'MANIFEST_SIDECAR_MISSING');
  });

  it('rejects a sidecar digest mismatch', () => {
    const bundle = buildFixtureManifest();
    expectUsageCode(
      () => loadFixture(bundle, { sidecar: `${'c'.repeat(64)}  manifest.json\n` }),
      'MANIFEST_SIDECAR_MISMATCH',
    );
  });

  it('rejects a sidecar filename mismatch', () => {
    const bundle = buildFixtureManifest();
    expectUsageCode(
      () => loadFixture(bundle, { sidecar: `${bundle.sha256}  other.json\n` }),
      'MANIFEST_SIDECAR_INVALID',
    );
  });

  it('rejects a manifest whose SHA-256 is not the pinned approved hash', () => {
    const bundle = buildFixtureManifest();
    expectUsageCode(
      () => loadFixture(bundle, { approval: APPROVED_MANIFEST_APPROVAL }),
      'MANIFEST_HASH_NOT_APPROVED',
    );
  });

  it('rejects a byte-count contradiction even with a matching digest', () => {
    const bundle = buildFixtureManifest();
    expectUsageCode(
      () => loadFixture(bundle, { approval: { ...bundle.approval, bytes: bundle.bytes.length + 1 } }),
      'MANIFEST_BYTES_MISMATCH',
    );
  });

  it('rejects malformed JSON bytes', () => {
    const bundle = buildFixtureManifest();
    const rawBytes = Buffer.from('{not json', 'utf8');
    const paths = writeFixtureManifest(dir, bundle, {
      sidecar: `${sha256Hex(rawBytes)}  manifest.json\n`,
    });
    writeFileSync(paths.manifestPath, rawBytes);
    expectUsageCode(
      () =>
        loadApprovedManifest(paths.manifestPath, {
          approval: { ...bundle.approval, sha256: sha256Hex(rawBytes), bytes: rawBytes.length },
        }),
      'MANIFEST_JSON_INVALID',
    );
  });

  it('rejects a wrong schema version', () => {
    const { paths, approval } = writeMutated((raw) => {
      raw.manifestSchemaVersion = 'dess-phase-6l4-sample-manifest-v2';
    });
    expectUsageCode(
      () => loadApprovedManifest(paths.manifestPath, { approval }),
      'MANIFEST_IDENTITY_MISMATCH',
    );
  });

  it('rejects a wrong phase', () => {
    const { paths, approval } = writeMutated((raw) => {
      raw.phase = '6L.5';
    });
    expectUsageCode(
      () => loadApprovedManifest(paths.manifestPath, { approval }),
      'MANIFEST_IDENTITY_MISMATCH',
    );
  });

  it('rejects extra top-level fields', () => {
    const { paths, approval } = writeMutated((raw) => {
      raw.unexpected = 'extra';
    });
    expectUsageCode(
      () => loadApprovedManifest(paths.manifestPath, { approval }),
      'MANIFEST_SCHEMA_INVALID',
    );
  });

  it('rejects missing required fields', () => {
    const { paths, approval } = writeMutated((raw) => {
      delete raw.policyNotes;
    });
    expectUsageCode(
      () => loadApprovedManifest(paths.manifestPath, { approval }),
      'MANIFEST_SCHEMA_INVALID',
    );
  });

  it('rejects contradictory source identity and snapshot metadata', () => {
    const cases: Array<{ mutate: (raw: Record<string, unknown>) => void; code: string }> = [
      {
        mutate: (raw) => {
          (raw.source as Record<string, unknown>).sourceId = 'DESS-SRC-002';
        },
        code: 'MANIFEST_SOURCE_MISMATCH',
      },
      {
        mutate: (raw) => {
          (raw.source as Record<string, unknown>).snapshotId = 'some-other-snapshot';
        },
        code: 'MANIFEST_SNAPSHOT_MISMATCH',
      },
      {
        mutate: (raw) => {
          (raw.source as Record<string, unknown>).artifactSha256 = 'd'.repeat(64);
        },
        code: 'MANIFEST_SNAPSHOT_MISMATCH',
      },
      {
        mutate: (raw) => {
          (raw.source as Record<string, unknown>).retrievedAtIso = '2026-12-11T00:00:00.000000Z';
        },
        code: 'MANIFEST_IDENTITY_MISMATCH',
      },
    ];
    for (const testCase of cases) {
      const { paths, approval } = writeMutated(testCase.mutate);
      expectUsageCode(
        () => loadApprovedManifest(paths.manifestPath, { approval }),
        testCase.code,
      );
    }
  });

  it('rejects sampling seed, scope and truncated-count contradictions', () => {
    const cases: Array<{ mutate: (raw: Record<string, unknown>) => void; code: string }> = [
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).seed = 'other-seed';
        },
        code: 'MANIFEST_SAMPLING_MISMATCH',
      },
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).scope = 'exact_host';
        },
        code: 'MANIFEST_SAMPLING_MISMATCH',
      },
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).truncatedCount = 7;
        },
        code: 'MANIFEST_SAMPLING_MISMATCH',
      },
    ];
    for (const testCase of cases) {
      const { paths, approval } = writeMutated(testCase.mutate);
      expectUsageCode(
        () => loadApprovedManifest(paths.manifestPath, { approval }),
        testCase.code,
      );
    }
  });

  it('rejects fingerprint mismatches (pinned and derived)', () => {
    const cases: Array<{ mutate: (raw: Record<string, unknown>) => void }> = [
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).fingerprints = {
            ...(raw.sampling as Record<string, unknown>).fingerprints as Record<string, unknown>,
            manifest: 'e'.repeat(64),
          };
        },
      },
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).fingerprints = {
            ...(raw.sampling as Record<string, unknown>).fingerprints as Record<string, unknown>,
            exclusionSet: 'f'.repeat(64),
          };
        },
      },
      {
        mutate: (raw) => {
          (raw.sampling as Record<string, unknown>).fingerprints = {
            ...(raw.sampling as Record<string, unknown>).fingerprints as Record<string, unknown>,
            selection: '1'.repeat(64),
          };
        },
      },
    ];
    for (const testCase of cases) {
      const { paths, approval } = writeMutated(testCase.mutate, (base, bundle) => ({
        ...base,
        // Only the pinned manifest fingerprint is allowed to change; derived
        // fingerprints must still agree with the object's own contents.
        fingerprints: {
          ...base.fingerprints,
          manifest: sha256Hex('fixture-manifest-fingerprint'),
          exclusionSet: (bundle.raw.sampling as Record<string, Record<string, string>>).fingerprints.exclusionSet,
          selection: (bundle.raw.sampling as Record<string, Record<string, string>>).fingerprints.selection,
          previouslyAssessed: (bundle.raw.sampling as Record<string, Record<string, string>>).fingerprints.previouslyAssessed,
        },
      }));
      expectUsageCode(
        () => loadApprovedManifest(paths.manifestPath, { approval }),
        'MANIFEST_FINGERPRINT_MISMATCH',
      );
    }
  });

  it('rejects fewer or more than the approved 100 subjects', () => {
    const missing = buildFixtureManifest({
      overrideSelected: (candidates) => {
        candidates.pop();
      },
    });
    expectUsageCode(
      () => loadFixture(missing),
      'MANIFEST_KIND_COUNT_MISMATCH',
    );
    const extraBundle = buildFixtureManifest();
    const extraPaths = writeFixtureManifest(dir, extraBundle);
    const extraCandidates = extraBundle.raw.candidates as Record<string, unknown>[];
    extraCandidates.push({
      ...extraCandidates[0],
      hostname: 'm2root999.test',
      registrableDomain: 'm2root999.test',
    });
    const extraBytes = Buffer.from(`${JSON.stringify(extraBundle.raw, null, 2)}\n`, 'utf8');
    const extraSha = sha256Hex(extraBytes);
    writeFileSync(extraPaths.manifestPath, extraBytes);
    writeFileSync(extraPaths.sidecarPath, `${extraSha}  manifest.json\n`);
    expectUsageCode(
      () =>
        loadApprovedManifest(extraPaths.manifestPath, {
          approval: { ...extraBundle.approval, sha256: extraSha, bytes: extraBytes.length },
        }),
      'MANIFEST_CANDIDATE_COUNT_MISMATCH',
    );
  });

  it('rejects duplicate, non-canonical and unsorted candidate subjects', () => {
    const duplicate = buildFixtureManifest({
      overrideSelected: (candidates) => {
        candidates[1] = { ...candidates[0] };
        candidates.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
      },
    });
    expectUsageCode(
      () => loadFixture(duplicate, { approval: duplicate.approval }),
      'MANIFEST_DUPLICATE_SUBJECT',
    );
    const nonCanonical = buildFixtureManifest({
      overrideSelected: (candidates) => {
        candidates[0] = { ...candidates[0], hostname: 'M2ROOT000.test' };
        candidates.sort((a, b) => String(a.hostname).localeCompare(String(b.hostname)));
      },
    });
    expectUsageCode(
      () => loadFixture(nonCanonical, { approval: nonCanonical.approval }),
      'MANIFEST_NON_CANONICAL_HOSTNAME',
    );
    const unsorted = buildFixtureManifest({
      overrideSelected: (candidates) => {
        const first = candidates[0];
        candidates[0] = candidates[1];
        candidates[1] = first;
      },
    });
    expectUsageCode(
      () => loadFixture(unsorted, { approval: unsorted.approval }),
      'MANIFEST_ORDER_INVALID',
    );
  });

  it('rejects subject-kind, registrable-domain, lineage and eligibility contradictions', () => {
    const cases: Array<{
      mutate?: (candidates: Record<string, unknown>[]) => void;
      raw?: (raw: Record<string, unknown>) => void;
      code: string;
    }> = [
      {
        mutate: (candidates) => {
          candidates[0].subjectKind = 'exact_host';
        },
        code: 'MANIFEST_SUBJECT_KIND_MISMATCH',
      },
      {
        mutate: (candidates) => {
          candidates[0].registrableDomain = 'wrong.test';
        },
        code: 'MANIFEST_REGISTRABLE_DOMAIN_MISMATCH',
      },
      {
        mutate: (candidates) => {
          candidates[0].lineageState = 'INDEPENDENT';
        },
        code: 'MANIFEST_LINEAGE_MISMATCH',
      },
      {
        mutate: (candidates) => {
          candidates[0].previouslyAssessed = true;
        },
        code: 'MANIFEST_PREVIOUSLY_ASSESSED_CONTRADICTION',
      },
      {
        mutate: (candidates) => {
          candidates[0].eligibility = 'OUT_OF_SCOPE';
        },
        code: 'MANIFEST_ELIGIBILITY_MISMATCH',
      },
      {
        mutate: (candidates) => {
          candidates[0].sourceFirstSeen = 123;
        },
        code: 'MANIFEST_TIMESTAMP_MISMATCH',
      },
      {
        raw: (raw) => {
          (raw.sourceIsolation as Record<string, unknown>).fakeFilterCandidatesUsed = true;
        },
        code: 'MANIFEST_ISOLATION_MISMATCH',
      },
      {
        raw: (raw) => {
          (raw.sourceIsolation as Record<string, unknown>).crossSourceMerging = true;
        },
        code: 'MANIFEST_ISOLATION_MISMATCH',
      },
    ];
    for (const testCase of cases) {
      const bundle = buildFixtureManifest({
        overrideSelected: testCase.mutate,
        mutate: testCase.raw,
      });
      expectUsageCode(() => loadFixture(bundle), testCase.code);
    }
  });

  it('rejects duplicate, overlapping and contradictory exclusions', () => {
    const duplicate = buildFixtureManifest({
      overrideExclusions: (exclusions) => {
        exclusions[1] = { ...exclusions[0] };
      },
    });
    expectUsageCode(
      () => loadFixture(duplicate),
      'MANIFEST_DUPLICATE_EXCLUSION',
    );
    const overlap = buildFixtureManifest({
      overrideExclusions: (exclusions) => {
        exclusions[0] = { ...exclusions[0], hostname: 'm2root000.test' };
      },
    });
    expectUsageCode(
      () => loadFixture(overlap),
      'MANIFEST_EXCLUSION_CONFLICT',
    );
    const wrongReason = buildFixtureManifest({
      overrideExclusions: (exclusions) => {
        exclusions[0] = { ...exclusions[0], reason: 'SOME_OTHER_REASON' };
      },
    });
    expectUsageCode(
      () => loadFixture(wrongReason),
      'MANIFEST_EXCLUSION_MISMATCH',
    );
  });

  it('rejects malformed warnings and provenance arrays', () => {
    const badWarning = writeMutated((raw) => {
      raw.warnings = [{ code: 'W-1' }];
    });
    expectUsageCode(
      () => loadApprovedManifest(badWarning.paths.manifestPath, { approval: badWarning.approval }),
      'MANIFEST_SCHEMA_INVALID',
    );
    const badNote = writeMutated((raw) => {
      raw.policyNotes = [42];
    });
    expectUsageCode(
      () => loadApprovedManifest(badNote.paths.manifestPath, { approval: badNote.approval }),
      'MANIFEST_SCHEMA_INVALID',
    );
  });
});
