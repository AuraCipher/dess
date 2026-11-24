/**
 * [DESS] Phase 6I.2 — campaign candidate freezing and freshness projection.
 *
 * Every test is offline: sources are activated from deterministic fixtures,
 * operator files live in a temporary directory, and no DNS/SMTP runs.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
  LocalStore,
  type DomainAssessmentRecord,
  type EvidenceLineageState,
  type SourceAssessmentRef,
  type SourceEvidenceEntry,
} from '../src/core/db/local-store';
import { OPERATOR_INPUT_ORIGIN } from '../src/core/operator-input/types';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
} from '../src/core/sync/source-registry';
import { selectVerificationCandidates } from '../src/core/verify/candidate-selection';
import { VerificationUsageError } from '../src/core/verify/errors';
import { projectCampaignFreshness } from '../src/core/verify/batch/freshness';
import {
  selectCampaignOperatorCandidates,
  selectCampaignSourceCandidates,
} from '../src/core/verify/batch/selection';
import { cleanupTempDir, makeTempDir } from './helpers';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const FAKE_SNAPSHOT = 'snap-fake-1';
const SOURCEC_SNAPSHOT = 'snap-sourcec-1';

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-campaign-selection-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

interface FakeEvidenceRow {
  canonicalHostname: string;
  registrableDomain: string;
  sourceId: string;
  snapshotId: string;
  sourceFirstSeen: number | null;
  sourceLastSeen: number | null;
  lineageState: EvidenceLineageState;
  presentInCurrent: boolean;
}

interface FakeSource {
  snapshotId: string;
  retrievedAt: number;
  artifactSha256: string | null;
  rows: FakeEvidenceRow[];
}

function fakeStore(sources: Record<string, FakeSource>) {
  return {
    getActiveSourceSnapshot(sourceId: string) {
      const source = sources[sourceId];
      return source
        ? {
            snapshotId: source.snapshotId,
            retrievedAt: source.retrievedAt,
            artifactSha256: source.artifactSha256,
          }
        : null;
    },
    getCurrentSourceEvidence(sourceId: string) {
      return sources[sourceId]?.rows ?? [];
    },
  };
}

function row(
  hostname: string,
  options: {
    sourceId?: string;
    snapshotId?: string;
    lineageState?: EvidenceLineageState;
    presentInCurrent?: boolean;
  } = {},
): FakeEvidenceRow {
  return {
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceId: options.sourceId ?? FAKEFILTER_SOURCE_ID,
    snapshotId: options.snapshotId ?? FAKE_SNAPSHOT,
    sourceFirstSeen: null,
    sourceLastSeen: null,
    lineageState: options.lineageState ?? 'UNKNOWN',
    presentInCurrent: options.presentInCurrent ?? true,
  };
}

function largeFakeSource(count: number, prefix = 'host'): FakeSource {
  return {
    snapshotId: FAKE_SNAPSHOT,
    retrievedAt: NOW - HOUR,
    artifactSha256: 'a'.repeat(64),
    rows: Array.from({ length: count }, (_, index) =>
      row(`${prefix}${String(index).padStart(5, '0')}.example.test`),
    ),
  };
}

describe('Phase 6I.2 — source candidate freezing', () => {
  it('keeps the interactive Phase 6C selection bounded while the campaign pool can select all', () => {
    const store = fakeStore({ [FAKEFILTER_SOURCE_ID]: largeFakeSource(510) });

    const interactive = selectVerificationCandidates({
      store,
      sourceIds: [FAKEFILTER_SOURCE_ID],
      limit: 25,
    });
    expect(interactive).toMatchObject({ availableCount: 510, selectedCount: 25, truncatedCount: 485 });
    expect(() =>
      selectVerificationCandidates({ store, sourceIds: [FAKEFILTER_SOURCE_ID], limit: 501 }),
    ).toThrow(VerificationUsageError);

    const bounded = selectCampaignSourceCandidates(store, {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      limit: 500,
    });
    expect(bounded).toMatchObject({
      origin: 'SOURCE_SNAPSHOT',
      availableCount: 510,
      selectedCount: 500,
      truncatedCount: 10,
      selectionLimit: 500,
    });

    const all = selectCampaignSourceCandidates(store, {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      limit: null,
      maxItems: 1000,
    });
    expect(all).toMatchObject({
      availableCount: 510,
      selectedCount: 510,
      truncatedCount: 0,
      selectionLimit: null,
    });
  });

  it('rejects an unbounded selection above the campaign cap instead of truncating it silently', () => {
    const store = fakeStore({ [FAKEFILTER_SOURCE_ID]: largeFakeSource(10) });
    expect(() =>
      selectCampaignSourceCandidates(store, {
        sourceIds: [FAKEFILTER_SOURCE_ID],
        limit: null,
        maxItems: 5,
      }),
    ).toThrow(/above the campaign cap/);
    expect(() =>
      selectCampaignSourceCandidates(store, {
        sourceIds: [FAKEFILTER_SOURCE_ID],
        limit: 6,
        maxItems: 5,
      }),
    ).toThrow(/must not exceed 5 campaign candidates/);
  });

  it('merges sources only by exact hostname and preserves every claim and snapshot', () => {
    const store = fakeStore({
      [FAKEFILTER_SOURCE_ID]: {
        snapshotId: FAKE_SNAPSHOT,
        retrievedAt: NOW - HOUR,
        artifactSha256: 'a'.repeat(64),
        rows: [
          row('example.test', { lineageState: 'INDEPENDENT' }),
          row('sub.example.test'),
          row('withdrawn.example.test', { presentInCurrent: false }),
        ],
      },
      [SOURCEC_SOURCE_ID]: {
        snapshotId: SOURCEC_SNAPSHOT,
        retrievedAt: NOW - 2 * HOUR,
        artifactSha256: 'b'.repeat(64),
        rows: [
          row('example.test', {
            sourceId: SOURCEC_SOURCE_ID,
            snapshotId: SOURCEC_SNAPSHOT,
            lineageState: 'POTENTIAL_CORRELATION',
          }),
          row('other.example.test', {
            sourceId: SOURCEC_SOURCE_ID,
            snapshotId: SOURCEC_SNAPSHOT,
          }),
        ],
      },
    });

    const selection = selectCampaignSourceCandidates(store, { limit: null });
    expect(selection.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'example.test',
      'other.example.test',
      'sub.example.test',
    ]);
    const shared = selection.candidates[0];
    expect(shared.sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(shared.sourceSnapshotIds).toEqual([FAKE_SNAPSHOT, SOURCEC_SNAPSHOT]);
    expect(shared.sourceRefs).toHaveLength(2);
    expect(shared.lineageState).toBe('POTENTIAL_CORRELATION');
    expect(selection.sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(selection.sourceSnapshotIds).toEqual([FAKE_SNAPSHOT, SOURCEC_SNAPSHOT]);
    expect(selection.truncatedCount).toBe(0);
  });

  it('ignores withdrawn rows and exact-host filters never widen to subdomains', () => {
    const store = fakeStore({
      [FAKEFILTER_SOURCE_ID]: {
        snapshotId: FAKE_SNAPSHOT,
        retrievedAt: NOW - HOUR,
        artifactSha256: 'a'.repeat(64),
        rows: [
          row('parent.example.test'),
          row('child.parent.example.test'),
          row('gone.example.test', { presentInCurrent: false }),
        ],
      },
    });

    const filtered = selectCampaignSourceCandidates(store, {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      domain: 'parent.example.test',
      limit: null,
    });
    expect(filtered.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'parent.example.test',
    ]);
    expect(filtered.availableCount).toBe(1);
  });
});

/* ------------------------------------------------------------------ */
/* Frozen campaign survives later source activation                    */
/* ------------------------------------------------------------------ */

function evidence(hostname: string): SourceEvidenceEntry {
  return {
    canonicalHostname: hostname,
    registrableDomain: hostname,
    entryKind: 'root_domain',
    sourceFirstSeen: null,
    sourceLastSeen: null,
    providers: null,
  };
}

function activate(
  store: LocalStore,
  snapshotId: string,
  hostnames: readonly string[],
): void {
  store.activateSourceSnapshot({
    snapshotId,
    sourceId: SOURCEC_SOURCE_ID,
    retrievedAt: NOW,
    artifactSha256: 'c'.repeat(64),
    artifactBytes: 1000,
    parsedCount: hostnames.length,
    acceptedCount: hostnames.length,
    rejectedCount: 0,
    duplicateCount: 0,
    sourceGeneratedAt: null,
    parserVersion: 'fixture/1',
    importerVersion: 'fixture/1',
    entries: hostnames.map(evidence),
    observedAt: NOW,
    lineageState: 'UNKNOWN',
  });
}

describe('Phase 6I.2 — campaign candidate set is frozen', () => {
  it('does not change when a later source snapshot is activated', () => {
    const store = new LocalStore({
      databasePath: join(tempDir, 'dess.sqlite'),
      autoSeedIfEmpty: false,
    });
    try {
      activate(store, SOURCEC_SNAPSHOT, [
        'alpha.freeze.test',
        'beta.freeze.test',
        'sub.alpha.freeze.test',
      ]);
      const selection = selectCampaignSourceCandidates(store, {
        sourceIds: [SOURCEC_SOURCE_ID],
        limit: 2,
      });
      expect(selection.selectedCount).toBe(2);
      expect(selection.truncatedCount).toBe(1);
      expect(selection.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
        'alpha.freeze.test',
        'beta.freeze.test',
      ]);

      store.createAssessmentCampaign({
        campaignId: 'frozen-campaign',
        origin: 'SOURCE_SNAPSHOT',
        candidates: selection.candidates,
        availableCount: selection.availableCount,
        selectionLimit: selection.selectionLimit,
        forceReassess: false,
        nowMs: NOW,
      });

      activate(store, 'snap-sourcec-2', ['gamma.freeze.test']);
      const current = selectCampaignSourceCandidates(store, {
        sourceIds: [SOURCEC_SOURCE_ID],
        limit: null,
      });
      expect(current.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
        'gamma.freeze.test',
      ]);

      const frozen = store.listAssessmentCampaignItems('frozen-campaign');
      expect(frozen.map((item) => item.canonicalHostname)).toEqual([
        'alpha.freeze.test',
        'beta.freeze.test',
      ]);
      for (const item of frozen) {
        expect(item.sourceSnapshotIds).toEqual([SOURCEC_SNAPSHOT]);
        expect(item.sourceRefs[0]).toMatchObject({ snapshotId: SOURCEC_SNAPSHOT });
        expect(item.status).toBe('PENDING');
      }
      expect(store.getAssessmentCampaign('frozen-campaign')).toMatchObject({
        sourceSnapshotIds: [SOURCEC_SNAPSHOT],
        selectedCount: 2,
        truncatedCount: 1,
      });
    } finally {
      store.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* Operator input                                                      */
/* ------------------------------------------------------------------ */

function operatorPath(name = 'candidates.txt'): string {
  return join(tempDir, name);
}

describe('Phase 6I.2 — operator-file freezing', () => {
  it('hashes the exact bytes, dedupes exact hostnames and never retains email local parts', () => {
    const bytes = Buffer.from(
      '\uFEFF# operator candidates\r\nalpha.input.test\r\nperson@Example.ORG\r\n' +
        'sub.alpha.input.test\r\nALPHA.input.test\r\nperson@example.org\r\n',
      'utf8',
    );
    writeFileSync(operatorPath(), bytes);
    const expectedHash = createHash('sha256').update(bytes).digest('hex');

    const result = selectCampaignOperatorCandidates(operatorPath(), { limit: 2 });
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.file.fileSha256).toBe(expectedHash);
    expect(result.file.fileBytes).toBe(bytes.byteLength);
    expect(result.selection).toMatchObject({
      origin: 'OPERATOR_INPUT',
      availableCount: 3,
      selectedCount: 2,
      truncatedCount: 1,
      selectionLimit: 2,
      inputFileSha256: expectedHash,
      sourceSnapshotIds: [],
      sourceStatuses: [],
    });
    expect(result.selection.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'alpha.input.test',
      'example.org',
    ]);
    for (const candidate of result.selection.candidates) {
      expect(candidate.sourceIds).toEqual([OPERATOR_INPUT_ORIGIN]);
      expect(candidate.sourceSnapshotIds).toEqual([]);
      expect(candidate.sourceRefs).toEqual([]);
      expect(candidate.lineageState).toBe('UNKNOWN');
    }

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('person@');
    expect(serialized).not.toContain('"person"');
    expect(serialized.toLowerCase()).not.toContain('person@example');
  });

  it('selects every unique hostname only with an explicit unbounded request', () => {
    writeFileSync(
      operatorPath(),
      ['one.input.test', 'two.input.test', 'mail.one.input.test'].join('\n'),
      'utf8',
    );
    const bounded = selectCampaignOperatorCandidates(operatorPath());
    expect(bounded.ok && bounded.selection).toMatchObject({
      availableCount: 3,
      selectedCount: 3,
      selectionLimit: 500,
    });

    const all = selectCampaignOperatorCandidates(operatorPath(), { limit: null });
    expect(all.ok && all.selection.selectedCount).toBe(3);
    if (all.ok) expect(all.selection.truncatedCount).toBe(0);
  });

  it('returns structured diagnostics for a rejected file but still reports its exact hash', () => {
    writeFileSync(operatorPath('empty.txt'), '');
    const empty = selectCampaignOperatorCandidates(operatorPath('empty.txt'));
    expect(empty.ok).toBe(false);
    expect(empty.code).toBe('EMPTY_INPUT');
    expect(empty.file.fileSha256).toBe(createHash('sha256').update('').digest('hex'));

    writeFileSync(operatorPath('strict.txt'), 'good.input.test\nnot a hostname\n');
    const strict = selectCampaignOperatorCandidates(operatorPath('strict.txt'), { strict: true });
    expect(strict.ok).toBe(false);
    expect(strict.code).toBe('STRICT_REJECTED_RECORDS');
    expect(strict.file.fileSha256).not.toBeNull();
  });

  it('changes the frozen file identity when the exact bytes change', () => {
    writeFileSync(operatorPath(), 'first.input.test\n');
    const first = selectCampaignOperatorCandidates(operatorPath());
    writeFileSync(operatorPath(), 'second.input.test\n');
    const second = selectCampaignOperatorCandidates(operatorPath());
    expect(first.ok && first.file.fileSha256).not.toBe(second.ok && second.file.fileSha256);
  });
});

/* ------------------------------------------------------------------ */
/* Freshness projection                                                */
/* ------------------------------------------------------------------ */

function operatorAssessment(
  hostname: string,
  assessmentId: string,
  completedAt: number,
  options: { success?: boolean; createdAt?: number } = {},
): DomainAssessmentRecord {
  const success = options.success ?? true;
  return {
    assessmentId,
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [OPERATOR_INPUT_ORIGIN],
    sourceSnapshotIds: [],
    sourceRefs: [] as SourceAssessmentRef[],
    lineageState: 'UNKNOWN',
    createdAt: options.createdAt ?? completedAt - 1000,
    completedAt,
    success,
    dnsStatus: success ? 'ok' : 'unavailable',
    hasMx: success ? true : null,
    nullMx: success ? false : null,
    usedARecordFallback: false,
    primaryMxHost: success ? 'mx.example.test' : null,
    primaryMxIp: success ? '203.0.113.10' : null,
    hasSpf: success ? true : null,
    hasDmarc: success ? false : null,
    mxHosts: success ? ['mx.example.test'] : [],
    aRecordIps: success ? ['203.0.113.10'] : [],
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
    outcomes: success ? ['MAIL_INFRASTRUCTURE_PRESENT'] : ['DNS_UNAVAILABLE', 'ASSESSMENT_FAILED'],
    componentErrors: [],
    policyVersion: 'dess-intel-assess-policy/1',
    implementationVersion: 'dess-intel-verify/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: success ? null : 'DNS_COMPONENT_FAILED',
    failureMessage: success ? null : 'DNS inspection failed (sanitized)',
  };
}

describe('Phase 6I.2 — 24 h freshness projection', () => {
  it('retains the exact fresh assessment ID and never treats failed attempts as fresh', () => {
    const store = new LocalStore({
      databasePath: join(tempDir, 'freshness.sqlite'),
      autoSeedIfEmpty: false,
    });
    try {
      store.recordDomainAssessment(
        operatorAssessment('fresh.input.test', 'fresh-good', NOW - HOUR),
      );
      store.recordDomainAssessment(
        operatorAssessment('stale.input.test', 'stale-good', NOW - 2 * DAY, {
          createdAt: NOW - 2 * DAY - 1000,
        }),
      );
      store.recordDomainAssessment(
        operatorAssessment('failed.input.test', 'failed-old-good', NOW - 3 * HOUR),
      );
      store.recordDomainAssessment(
        operatorAssessment('failed.input.test', 'failed-latest', NOW - HOUR, {
          success: false,
          createdAt: NOW - 2 * HOUR,
        }),
      );

      const candidates = [
        { canonicalHostname: 'fresh.input.test' },
        { canonicalHostname: 'stale.input.test' },
        { canonicalHostname: 'failed.input.test' },
        { canonicalHostname: 'never.input.test' },
      ];
      const projection = projectCampaignFreshness(store, candidates, {
        nowMs: NOW,
        freshnessWindowMs: DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
      });
      expect(projection).toMatchObject({
        total: 4,
        freshCount: 1,
        staleCount: 1,
        failedCount: 1,
        neverAssessedCount: 1,
        eligibleToSkipCount: 1,
        forceReassess: false,
      });

      const fresh = projection.entries.find((entry) => entry.canonicalHostname === 'fresh.input.test');
      expect(fresh).toMatchObject({
        state: 'FRESH',
        lastSuccessfulAssessmentId: 'fresh-good',
        freshAssessmentId: 'fresh-good',
      });
      expect(fresh?.lastSuccessfulCompletedAt).toBe(NOW - HOUR);

      const failed = projection.entries.find((entry) => entry.canonicalHostname === 'failed.input.test');
      expect(failed).toMatchObject({
        state: 'FAILED',
        lastSuccessfulAssessmentId: 'failed-old-good',
        freshAssessmentId: null,
      });

      const forced = projectCampaignFreshness(store, candidates, {
        nowMs: NOW,
        forceReassess: true,
      });
      expect(forced.eligibleToSkipCount).toBe(0);
      expect(forced.entries.every((entry) => entry.freshAssessmentId === null)).toBe(true);
      expect(forced.freshCount).toBe(1);
    } finally {
      store.close();
    }
  });

  it('becomes non-fresh exactly after the 24 h window', () => {
    const store = new LocalStore({
      databasePath: join(tempDir, 'boundary.sqlite'),
      autoSeedIfEmpty: false,
    });
    try {
      store.recordDomainAssessment(
        operatorAssessment('boundary.input.test', 'boundary-good', NOW - DAY, {
          createdAt: NOW - DAY - 1000,
        }),
      );
      const candidates = [{ canonicalHostname: 'boundary.input.test' }];
      expect(projectCampaignFreshness(store, candidates, { nowMs: NOW }).eligibleToSkipCount).toBe(1);
      expect(
        projectCampaignFreshness(store, candidates, { nowMs: NOW + 1 }).eligibleToSkipCount,
      ).toBe(0);
    } finally {
      store.close();
    }
  });
});
