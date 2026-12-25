/**
 * [DESS] Phase 6I.1 — campaign schema, frozen checkpoints, leases and the
 * atomic assessment-plus-checkpoint transaction.
 *
 * Every test uses an isolated temporary SQLite file and a deterministic clock;
 * no DNS, SMTP, network or operator file is read.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { LocalStore } from '../src/core/db/local-store';
import type {
  AssessmentCampaignCandidateInput,
  DomainAssessmentRecord,
  EvidenceLineageState,
  SourceAssessmentRef,
} from '../src/core/db/local-store';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SOURCE_ID = 'DESS-SRC-003';
const SNAPSHOT_ID = 'snap-sourcec-1';
const FILE_SHA = createHash('sha256').update('fixture-input').digest('hex');

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-campaign-store-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function dbPath(): string {
  return join(tempDir, 'dess.sqlite');
}

function makeStore(overrides: Parameters<typeof LocalStore>[0] = {}): LocalStore {
  return new LocalStore({ databasePath: dbPath(), autoSeedIfEmpty: false, ...overrides });
}

function sourceRef(hostname: string): SourceAssessmentRef {
  return {
    sourceId: SOURCE_ID,
    sourceName: 'disposable-email-domains',
    role: 'SUPPORTING_ONLY',
    qualification: 'QUALIFIED',
    snapshotId: SNAPSHOT_ID,
    snapshotRetrievedAt: NOW - DAY,
    artifactSha256: 'a'.repeat(64),
    sourceFirstSeen: null,
    sourceLastSeen: null,
    lineageState: 'UNKNOWN',
  };
}

function sourceCandidate(hostname: string, snapshotId = SNAPSHOT_ID): AssessmentCampaignCandidateInput {
  const ref = { ...sourceRef(hostname), snapshotId };
  return {
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [SOURCE_ID],
    sourceSnapshotIds: [snapshotId],
    sourceRefs: [ref],
    lineageState: 'UNKNOWN',
  };
}

function operatorCandidate(hostname: string): AssessmentCampaignCandidateInput {
  return {
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: ['OPERATOR_PROVIDED_CANDIDATE_INPUT'],
    sourceSnapshotIds: [],
    sourceRefs: [],
    lineageState: 'UNKNOWN',
  };
}

function createSourceCampaign(
  store: LocalStore,
  candidates: AssessmentCampaignCandidateInput[],
  options: { campaignId?: string; limit?: number | null; available?: number } = {},
) {
  return store.createAssessmentCampaign({
    campaignId: options.campaignId ?? 'campaign-1',
    origin: 'SOURCE_SNAPSHOT',
    candidates,
    availableCount: options.available ?? candidates.length,
    selectionLimit: options.limit === undefined ? candidates.length : options.limit,
    forceReassess: false,
    nowMs: NOW,
  });
}

function assessmentFor(
  item: {
    canonicalHostname: string;
    registrableDomain: string;
    sourceIds: string[];
    sourceSnapshotIds: string[];
    sourceRefs: SourceAssessmentRef[];
    lineageState: EvidenceLineageState;
  },
  overrides: Partial<DomainAssessmentRecord> = {},
): DomainAssessmentRecord {
  return {
    assessmentId: overrides.assessmentId ?? 'assessment-1',
    canonicalHostname: item.canonicalHostname,
    registrableDomain: item.registrableDomain,
    sourceIds: [...item.sourceIds],
    sourceSnapshotIds: [...item.sourceSnapshotIds],
    sourceRefs: item.sourceRefs.map((ref) => ({ ...ref })),
    lineageState: item.lineageState,
    createdAt: NOW,
    completedAt: NOW + 100,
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
    ...overrides,
  };
}

describe('Phase 6I.1 — campaign schema and frozen creation', () => {
  it('creates campaign and items atomically with exact columns and no extra tables', () => {
    const store = makeStore();
    try {
      const campaign = createSourceCampaign(store, [
        sourceCandidate('b.example.test'),
        sourceCandidate('a.example.test'),
        sourceCandidate('sub.a.example.test'),
      ]);
      expect(campaign).toMatchObject({
        campaignId: 'campaign-1',
        origin: 'SOURCE_SNAPSHOT',
        status: 'READY',
        selectedCount: 3,
        availableCount: 3,
        truncatedCount: 0,
        retryGeneration: 0,
        forceReassess: false,
      });
      expect(campaign.sourceIds).toEqual([SOURCE_ID]);
      expect(campaign.sourceSnapshotIds).toEqual([SNAPSHOT_ID]);

      const items = store.listAssessmentCampaignItems('campaign-1');
      expect(items.map((item) => item.canonicalHostname)).toEqual([
        'a.example.test',
        'b.example.test',
        'sub.a.example.test',
      ]);
      expect(items.map((item) => item.position)).toEqual([0, 1, 2]);
      expect(items.every((item) => item.status === 'PENDING' && item.attempts === 0)).toBe(true);
      expect(items.every((item) => item.sourceSnapshotIds[0] === SNAPSHOT_ID)).toBe(true);

      const progress = store.getAssessmentCampaignProgress('campaign-1', { nowMs: NOW });
      expect(progress).toMatchObject({
        totalItems: 3,
        pending: 3,
        inProgress: 0,
        completed: 0,
        failed: 0,
        skippedFresh: 0,
        elapsedMs: 0,
      });

      const raw = inspectDatabase(dbPath());
      try {
        expect(
          (raw.prepare("PRAGMA table_info('assessment_campaigns')").all() as Array<{ name: string }>).map(
            (column) => column.name,
          ),
        ).toEqual([
          'campaign_id', 'origin', 'status', 'source_ids', 'source_snapshot_ids',
          'input_file_sha256', 'selection_limit', 'available_count', 'selected_count',
          'truncated_count', 'force_reassess', 'retry_generation', 'created_at',
          'started_at', 'paused_at', 'completed_at', 'updated_at', 'last_failure_code',
          // Phase 6M.2 additive manifest identity (nullable for legacy campaigns).
          'manifest_sha256', 'manifest_fingerprint', 'manifest_schema_version',
          'manifest_source_id', 'manifest_snapshot_id', 'manifest_artifact_sha256',
          'manifest_scope', 'manifest_seed', 'manifest_expected_count',
        ]);
        expect(
          (raw.prepare("PRAGMA table_info('assessment_campaign_items')").all() as Array<{ name: string }>).map(
            (column) => column.name,
          ),
        ).toEqual([
          'campaign_id', 'canonical_hostname', 'position', 'registrable_domain', 'origin',
          'source_ids', 'source_snapshot_ids', 'source_refs', 'lineage_state', 'status',
          'attempts', 'correlation_id', 'assessment_id', 'failure_code', 'claimed_at',
          'lease_expires_at', 'claim_token', 'created_at', 'updated_at', 'completed_at',
          // Phase 6M.2 additive per-item manifest provenance.
          'subject_kind', 'manifest_sha256', 'evidence_ref',
        ]);
      } finally {
        raw.close();
      }
    } finally {
      store.close();
    }
  });

  it('preserves parent and child hostnames as separate exact checkpoints', () => {
    const store = makeStore();
    try {
      const campaign = createSourceCampaign(store, [
        sourceCandidate('example.test'),
        sourceCandidate('sub.example.test'),
      ]);
      expect(campaign.selectedCount).toBe(2);
      expect(store.listAssessmentCampaignItems('campaign-1').map((item) => item.canonicalHostname)).toEqual([
        'example.test',
        'sub.example.test',
      ]);
      expect(() =>
        createSourceCampaign(store, [sourceCandidate('EXAMPLE.test'), sourceCandidate('example.test')], {
          campaignId: 'case-duplicate',
        }),
      ).toThrow(/unique by exact hostname/);
    } finally {
      store.close();
    }
  });

  it('rejects duplicate frozen candidates and leaves no partial campaign', () => {
    const store = makeStore();
    try {
      expect(() =>
        createSourceCampaign(store, [
          sourceCandidate('same.example.test'),
          sourceCandidate('same.example.test'),
        ]),
      ).toThrow(/unique by exact hostname/);
      expect(store.getAssessmentCampaign('campaign-1')).toBeNull();
    } finally {
      store.close();
    }
  });

  it('freezes provenance verbatim and survives close/reopen', () => {
    const store = makeStore();
    createSourceCampaign(store, [sourceCandidate('frozen.example.test')]);
    store.close();

    const reopened = makeStore();
    try {
      const item = reopened.getAssessmentCampaignItem('campaign-1', 'frozen.example.test');
      expect(item?.sourceRefs[0]).toMatchObject({
        sourceId: SOURCE_ID,
        snapshotId: SNAPSHOT_ID,
        snapshotRetrievedAt: NOW - DAY,
        artifactSha256: 'a'.repeat(64),
      });
      expect(item?.sourceIds).toEqual([SOURCE_ID]);
      expect(item?.sourceSnapshotIds).toEqual([SNAPSHOT_ID]);
    } finally {
      reopened.close();
    }
  });

  it('persists truncation and the requested selection limit explicitly', () => {
    const store = makeStore();
    try {
      const campaign = createSourceCampaign(
        store,
        [sourceCandidate('a.example.test'), sourceCandidate('b.example.test')],
        { available: 10, limit: 2 },
      );
      expect(campaign).toMatchObject({ availableCount: 10, selectedCount: 2, truncatedCount: 8, selectionLimit: 2 });
      const all = createSourceCampaign(store, [sourceCandidate('c.example.test')], {
        campaignId: 'campaign-all',
        available: 1,
        limit: null,
      });
      expect(all.selectionLimit).toBeNull();
    } finally {
      store.close();
    }
  });

  it('enforces operator origin provenance and requires the input hash', () => {
    const store = makeStore();
    try {
      const campaign = store.createAssessmentCampaign({
        campaignId: 'operator-1',
        origin: 'OPERATOR_INPUT',
        candidates: [operatorCandidate('operator.example.test'), operatorCandidate('second.example.test')],
        availableCount: 2,
        selectionLimit: 2,
        forceReassess: false,
        inputFileSha256: FILE_SHA,
        nowMs: NOW,
      });
      expect(campaign).toMatchObject({ origin: 'OPERATOR_INPUT', inputFileSha256: FILE_SHA });
      expect(campaign.sourceIds).toEqual(['OPERATOR_PROVIDED_CANDIDATE_INPUT']);
      expect(campaign.sourceSnapshotIds).toEqual([]);
      const item = store.getAssessmentCampaignItem('operator-1', 'operator.example.test');
      expect(item).toMatchObject({
        origin: 'OPERATOR_INPUT',
        sourceIds: ['OPERATOR_PROVIDED_CANDIDATE_INPUT'],
        sourceSnapshotIds: [],
        sourceRefs: [],
        lineageState: 'UNKNOWN',
      });

      expect(() =>
        store.createAssessmentCampaign({
          campaignId: 'operator-missing-hash',
          origin: 'OPERATOR_INPUT',
          candidates: [operatorCandidate('no-hash.example.test')],
          availableCount: 1,
          selectionLimit: 1,
          forceReassess: false,
          nowMs: NOW,
        }),
      ).toThrow(/require the input file SHA-256/);

      expect(() =>
        store.createAssessmentCampaign({
          campaignId: 'operator-fake',
          origin: 'OPERATOR_INPUT',
          candidates: [
            {
              ...operatorCandidate('fake.example.test'),
              sourceIds: [SOURCE_ID],
              lineageState: 'UNKNOWN',
            },
          ],
          availableCount: 1,
          selectionLimit: 1,
          forceReassess: false,
          inputFileSha256: FILE_SHA,
          nowMs: NOW,
        }),
      ).toThrow(/explicit operator origin marker/);
    } finally {
      store.close();
    }
  });

  it('rejects fabricated or partial source provenance', () => {
    const store = makeStore();
    try {
      expect(() =>
        store.createAssessmentCampaign({
          campaignId: 'mixed',
          origin: 'SOURCE_SNAPSHOT',
          candidates: [
            {
              ...operatorCandidate('mixed.example.test'),
              sourceIds: [SOURCE_ID, 'OPERATOR_PROVIDED_CANDIDATE_INPUT'],
            },
          ],
          availableCount: 1,
          selectionLimit: 1,
          forceReassess: false,
          nowMs: NOW,
        }),
      ).toThrow(/must be the only source identity/);

      expect(() =>
        store.createAssessmentCampaign({
          campaignId: 'missing-ref',
          origin: 'SOURCE_SNAPSHOT',
          candidates: [
            {
              ...sourceCandidate('missing-ref.example.test'),
              sourceRefs: [],
            },
          ],
          availableCount: 1,
          selectionLimit: 1,
          forceReassess: false,
          nowMs: NOW,
        }),
      ).toThrow(/source_refs must be a non-empty array/);
      expect(store.getAssessmentCampaign('mixed')).toBeNull();
      expect(store.getAssessmentCampaign('missing-ref')).toBeNull();
    } finally {
      store.close();
    }
  });
});

describe('Phase 6I.1 — leases, claims and recovery', () => {
  function readyCampaign(store: LocalStore, hostnames = ['lease.example.test']): void {
    createSourceCampaign(store, hostnames.map((hostname) => sourceCandidate(hostname)));
    store.markAssessmentCampaignRunning('campaign-1', NOW);
  }

  it('claims only from RUNNING campaigns and issues expiring leases', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('lease.example.test')]);
      expect(() => store.claimNextAssessmentCampaignItem('campaign-1', { leaseMs: HOUR, nowMs: NOW })).toThrow(
        /not running/,
      );

      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        claimToken: 'claim-token-1',
        correlationId: 'correlation-1',
      });
      expect(claimed).not.toBeNull();
      expect(claimed?.claimToken).toBe('claim-token-1');
      expect(claimed?.correlationId).toBe('correlation-1');
      expect(claimed?.item).toMatchObject({
        status: 'IN_PROGRESS',
        attempts: 1,
        claimToken: 'claim-token-1',
        correlationId: 'correlation-1',
        claimedAt: NOW,
      });

      expect(
        store.claimNextAssessmentCampaignItem('campaign-1', { leaseMs: HOUR, nowMs: NOW + 10 * 60_000 }),
      ).toBeNull();
      const progress = store.getAssessmentCampaignProgress('campaign-1', { nowMs: NOW + 10 * 60_000 });
      expect(progress).toMatchObject({ inProgress: 1, activeLeases: 1, expiredLeases: 0 });
    } finally {
      store.close();
    }
  });

  it('recovers an expired lease without losing completed work', () => {
    const store = makeStore();
    try {
      readyCampaign(store, ['a.example.test', 'b.example.test']);
      const first = store.claimNextAssessmentCampaignItem('campaign-1', { leaseMs: HOUR, nowMs: NOW });
      store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: first!.item.canonicalHostname,
        claimToken: first!.claimToken,
        assessment: assessmentFor(first!.item, { assessmentId: first!.correlationId }),
        nowMs: NOW + 1000,
      });
      const second = store.claimNextAssessmentCampaignItem('campaign-1', { leaseMs: HOUR, nowMs: NOW + 2000 });
      expect(second?.item.canonicalHostname).toBe('b.example.test');

      expect(store.recoverExpiredAssessmentCampaignClaims('campaign-1', NOW + 2000)).toBe(0);
      expect(store.recoverExpiredAssessmentCampaignClaims('campaign-1', NOW + HOUR + 2000)).toBe(1);
      const recovered = store.getAssessmentCampaignItem('campaign-1', 'b.example.test');
      expect(recovered).toMatchObject({
        status: 'PENDING',
        attempts: 1,
        claimToken: null,
        correlationId: null,
        claimedAt: null,
        leaseExpiresAt: null,
      });
      expect(store.getAssessmentCampaignItem('campaign-1', 'a.example.test')?.status).toBe('COMPLETED');

      const reclaimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW + HOUR + 3000,
        claimToken: 'claim-token-2',
        correlationId: 'correlation-2',
      });
      expect(reclaimed?.item).toMatchObject({ attempts: 2, claimToken: 'claim-token-2' });
    } finally {
      store.close();
    }
  });

  it('bounds crash/reclaim attempts and fails exhausted checkpoints explicitly', () => {
    const store = makeStore();
    try {
      readyCampaign(store);
      let now = NOW;
      for (let attempt = 1; attempt <= 3; attempt += 1) {
        const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
          leaseMs: HOUR,
          nowMs: now,
          maxAttempts: 3,
        });
        expect(claimed?.item.attempts).toBe(attempt);
        now += HOUR + 1;
        store.recoverExpiredAssessmentCampaignClaims('campaign-1', now);
      }
      const exhausted = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: now,
        maxAttempts: 3,
      });
      expect(exhausted).toBeNull();
      expect(store.getAssessmentCampaignItem('campaign-1', 'lease.example.test')).toMatchObject({
        status: 'FAILED',
        failureCode: 'ATTEMPTS_EXHAUSTED',
        attempts: 3,
      });
      expect(store.getAssessmentCampaignProgress('campaign-1', { nowMs: now }).latestFailureCode).toBe(
        'ATTEMPTS_EXHAUSTED',
      );
    } finally {
      store.close();
    }
  });

  it('rejects a stale claim token and a mismatched correlation ID', () => {
    const store = makeStore();
    try {
      readyCampaign(store);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        claimToken: 'right-token',
        correlationId: 'right-correlation',
      });
      expect(() =>
        store.completeAssessmentCampaignItem({
          campaignId: 'campaign-1',
          canonicalHostname: claimed!.item.canonicalHostname,
          claimToken: 'wrong-token',
          assessment: assessmentFor(claimed!.item, { assessmentId: 'right-correlation' }),
          nowMs: NOW + 100,
        }),
      ).toThrow(/not held by this claim/);
      expect(() =>
        store.completeAssessmentCampaignItem({
          campaignId: 'campaign-1',
          canonicalHostname: claimed!.item.canonicalHostname,
          claimToken: 'right-token',
          assessment: assessmentFor(claimed!.item, { assessmentId: 'different-correlation' }),
          nowMs: NOW + 100,
        }),
      ).toThrow(/correlation ID does not match/);
      expect(store.getAssessmentCampaignItem('campaign-1', claimed!.item.canonicalHostname)?.status).toBe(
        'IN_PROGRESS',
      );
    } finally {
      store.close();
    }
  });
});

describe('Phase 6I.1 — atomic completion, freshness skip and retries', () => {
  it('commits the assessment row and checkpoint together and is idempotent', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('atomic.example.test')]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        claimToken: 'atomic-claim',
        correlationId: 'atomic-assessment',
      });
      const record = assessmentFor(claimed!.item, { assessmentId: 'atomic-assessment' });
      const completed = store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'atomic.example.test',
        claimToken: 'atomic-claim',
        assessment: record,
        nowMs: NOW + 100,
      });
      expect(completed.idempotent).toBe(false);
      expect(completed.item).toMatchObject({
        status: 'COMPLETED',
        assessmentId: 'atomic-assessment',
        attempts: 1,
        claimToken: null,
        completedAt: record.completedAt,
      });
      expect(store.getDomainAssessment('atomic-assessment')?.canonicalHostname).toBe('atomic.example.test');
      expect(store.getLatestDomainAssessment('atomic.example.test')?.assessmentId).toBe('atomic-assessment');

      const replay = store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'atomic.example.test',
        claimToken: 'atomic-claim',
        assessment: record,
        nowMs: NOW + 200,
      });
      expect(replay.idempotent).toBe(true);
      expect(store.listDomainAssessmentsForHostname('atomic.example.test')).toHaveLength(1);
    } finally {
      store.close();
    }
  });

  it('rolls back BOTH the assessment and checkpoint when frozen provenance differs', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('provenance.example.test')]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        claimToken: 'claim',
        correlationId: 'assessment-x',
      });
      const drifted = assessmentFor(claimed!.item, {
        assessmentId: 'assessment-x',
        sourceRefs: [{ ...claimed!.item.sourceRefs[0], snapshotId: 'different-snapshot' }],
        sourceSnapshotIds: ['different-snapshot'],
      });
      expect(() =>
        store.completeAssessmentCampaignItem({
          campaignId: 'campaign-1',
          canonicalHostname: 'provenance.example.test',
          claimToken: 'claim',
          assessment: drifted,
          nowMs: NOW + 100,
        }),
      ).toThrow(/differ from the frozen checkpoint/);
      expect(store.getDomainAssessment('assessment-x')).toBeNull();
      expect(store.getAssessmentCampaignItem('campaign-1', 'provenance.example.test')?.status).toBe(
        'IN_PROGRESS',
      );
      expect(store.listDomainAssessmentsForHostname('provenance.example.test')).toHaveLength(0);
    } finally {
      store.close();
    }
  });

  it('records an unsuccessful assessment as a FAILED checkpoint', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('fail.example.test')]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        correlationId: 'failed-assessment',
      });
      const result = store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'fail.example.test',
        claimToken: claimed!.claimToken,
        assessment: assessmentFor(claimed!.item, {
          assessmentId: 'failed-assessment',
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
          failureCode: 'DNS_COMPONENT_FAILED',
          failureMessage: 'DNS inspection failed (sanitized)',
        }),
        nowMs: NOW + 100,
      });
      expect(result.item).toMatchObject({
        status: 'FAILED',
        assessmentId: 'failed-assessment',
        failureCode: 'DNS_COMPONENT_FAILED',
      });
      expect(store.getDomainAssessment('failed-assessment')?.success).toBe(false);
      expect(store.getAssessmentCampaignProgress('campaign-1', { nowMs: NOW + 100 }).latestFailureCode).toBe(
        'DNS_COMPONENT_FAILED',
      );
    } finally {
      store.close();
    }
  });

  it('skips fresh candidates only with the latest persisted successful assessment', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [
        sourceCandidate('fresh.example.test'),
        sourceCandidate('stale.example.test'),
        sourceCandidate('fake.example.test'),
      ]);
      store.recordDomainAssessment(
        assessmentFor(
          {
            canonicalHostname: 'fresh.example.test',
            registrableDomain: 'fresh.example.test',
            sourceIds: [SOURCE_ID],
            sourceSnapshotIds: [SNAPSHOT_ID],
            sourceRefs: [sourceRef('fresh.example.test')],
            lineageState: 'UNKNOWN',
          },
          { assessmentId: 'fresh-good', createdAt: NOW - 2 * HOUR, completedAt: NOW - HOUR },
        ),
      );
      store.recordDomainAssessment(
        assessmentFor(
          {
            canonicalHostname: 'stale.example.test',
            registrableDomain: 'stale.example.test',
            sourceIds: [SOURCE_ID],
            sourceSnapshotIds: [SNAPSHOT_ID],
            sourceRefs: [sourceRef('stale.example.test')],
            lineageState: 'UNKNOWN',
          },
          { assessmentId: 'stale-good', createdAt: NOW - 3 * DAY, completedAt: NOW - 2 * DAY },
        ),
      );
      store.markAssessmentCampaignRunning('campaign-1', NOW);

      const freshClaim = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        claimToken: 'fresh-claim',
      });
      expect(freshClaim?.item.canonicalHostname).toBe('fake.example.test');

      expect(() =>
        store.skipAssessmentCampaignItemFresh({
          campaignId: 'campaign-1',
          canonicalHostname: 'fake.example.test',
          claimToken: 'fresh-claim',
          freshAssessmentId: 'fabricated-id',
          nowMs: NOW + 10,
        }),
      ).toThrow(/not the latest successful assessment/);
      expect(store.getAssessmentCampaignItem('campaign-1', 'fake.example.test')?.status).toBe('IN_PROGRESS');

      const fresh = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW + 20,
        claimToken: 'fresh-claim-2',
      });
      expect(fresh?.item.canonicalHostname).toBe('fresh.example.test');
      const skipped = store.skipAssessmentCampaignItemFresh({
        campaignId: 'campaign-1',
        canonicalHostname: 'fresh.example.test',
        claimToken: 'fresh-claim-2',
        freshAssessmentId: 'fresh-good',
        nowMs: NOW + 30,
      });
      expect(skipped.idempotent).toBe(false);
      expect(skipped.item).toMatchObject({
        status: 'SKIPPED_FRESH',
        assessmentId: 'fresh-good',
        claimToken: null,
        correlationId: null,
      });
      expect(store.getDomainAssessment('fresh-good')?.canonicalHostname).toBe('fresh.example.test');

      const stale = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW + 40,
        claimToken: 'stale-claim',
      });
      expect(stale?.item.canonicalHostname).toBe('stale.example.test');
      expect(() =>
        store.skipAssessmentCampaignItemFresh({
          campaignId: 'campaign-1',
          canonicalHostname: 'stale.example.test',
          claimToken: 'stale-claim',
          freshAssessmentId: 'stale-good',
          nowMs: NOW + 50,
        }),
      ).toThrow(/outside the 24 h freshness window/);
    } finally {
      store.close();
    }
  });

  it('retries only FAILED items, explicitly and with a bounded generation count', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [
        sourceCandidate('completed.example.test'),
        sourceCandidate('failed.example.test'),
      ]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);

      const completed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        correlationId: 'completed-assessment',
      });
      expect(completed?.item.canonicalHostname).toBe('completed.example.test');
      store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'completed.example.test',
        claimToken: completed!.claimToken,
        assessment: assessmentFor(completed!.item, { assessmentId: 'completed-assessment' }),
        nowMs: NOW + 100,
      });

      const failed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW + 200,
        claimToken: 'failed-claim',
      });
      expect(failed?.item.canonicalHostname).toBe('failed.example.test');
      store.failAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'failed.example.test',
        claimToken: 'failed-claim',
        failureCode: 'ASSESSMENT_INTERNAL_FAILED',
        nowMs: NOW + 300,
      });
      const finalized = store.finalizeAssessmentCampaign('campaign-1', NOW + 400);
      expect(finalized.status).toBe('COMPLETED_WITH_ERRORS');

      expect(() => store.prepareAssessmentCampaignRetry({ campaignId: 'campaign-1', maxRetryGenerations: 0 })).toThrow(
        /positive integer/,
      );
      const retry = store.prepareAssessmentCampaignRetry({ campaignId: 'campaign-1', maxRetryGenerations: 1, nowMs: NOW + 500 });
      expect(retry.resetItems).toBe(1);
      expect(retry.campaign).toMatchObject({ status: 'READY', retryGeneration: 1, completedAt: null });
      expect(store.getAssessmentCampaignItem('campaign-1', 'failed.example.test')).toMatchObject({
        status: 'PENDING',
        attempts: 0,
        assessmentId: null,
        failureCode: null,
      });
      expect(store.getAssessmentCampaignItem('campaign-1', 'completed.example.test')?.status).toBe('COMPLETED');

      /* Exhaust the single allowed retry generation again. */
      store.markAssessmentCampaignRunning('campaign-1', NOW + 600);
      const again = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW + 700,
        claimToken: 'again-claim',
      });
      expect(again?.item.canonicalHostname).toBe('failed.example.test');
      store.failAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'failed.example.test',
        claimToken: 'again-claim',
        failureCode: 'ASSESSMENT_INTERNAL_FAILED',
        nowMs: NOW + 800,
      });
      store.finalizeAssessmentCampaign('campaign-1', NOW + 1100);
      expect(() =>
        store.prepareAssessmentCampaignRetry({ campaignId: 'campaign-1', maxRetryGenerations: 1 }),
      ).toThrow(/retry generation limit/);
    } finally {
      store.close();
    }
  });

  it('finalizes COMPLETED only when no item failed', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('ok.example.test')]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const claimed = store.claimNextAssessmentCampaignItem('campaign-1', {
        leaseMs: HOUR,
        nowMs: NOW,
        correlationId: 'ok-assessment',
      });
      store.completeAssessmentCampaignItem({
        campaignId: 'campaign-1',
        canonicalHostname: 'ok.example.test',
        claimToken: claimed!.claimToken,
        assessment: assessmentFor(claimed!.item, { assessmentId: 'ok-assessment' }),
        nowMs: NOW + 100,
      });
      const finalized = store.finalizeAssessmentCampaign('campaign-1', NOW + 200);
      expect(finalized).toMatchObject({ status: 'COMPLETED', completedAt: NOW + 200 });
      expect(store.finalizeAssessmentCampaign('campaign-1', NOW + 300).status).toBe('COMPLETED');
      expect(() => store.markAssessmentCampaignRunning('campaign-1', NOW + 400)).toThrow(/terminal campaign/);
    } finally {
      store.close();
    }
  });

  it('pauses a running campaign and permits an explicit resume', () => {
    const store = makeStore();
    try {
      createSourceCampaign(store, [sourceCandidate('pause.example.test')]);
      store.markAssessmentCampaignRunning('campaign-1', NOW);
      const paused = store.markAssessmentCampaignPaused('campaign-1', NOW + 10);
      expect(paused).toMatchObject({ status: 'PAUSED', pausedAt: NOW + 10 });
      expect(() =>
        store.claimNextAssessmentCampaignItem('campaign-1', { leaseMs: HOUR, nowMs: NOW + 20 }),
      ).toThrow(/not running/);
      const resumed = store.markAssessmentCampaignRunning('campaign-1', NOW + 30);
      expect(resumed).toMatchObject({ status: 'RUNNING', pausedAt: null });
    } finally {
      store.close();
    }
  });
});

describe('Phase 6I.1 — read-only store', () => {
  it('opens an existing database without maintenance or writes', () => {
    const writable = makeStore();
    writable.addBlockedDomain('keep.example.test', 'manual');
    writable.close();

    const readonly = makeStore({ readonly: true });
    try {
      expect(readonly.isReadOnly()).toBe(true);
      expect(readonly.isBlockedDomain('keep.example.test')).toBe(true);
      expect(() => readonly.addBlockedDomain('new.example.test', 'manual')).toThrow();
      expect(() =>
        readonly.recordDomainAssessment(
          assessmentFor({
            canonicalHostname: 'readonly.example.test',
            registrableDomain: 'readonly.example.test',
            sourceIds: [SOURCE_ID],
            sourceSnapshotIds: [SNAPSHOT_ID],
            sourceRefs: [sourceRef('readonly.example.test')],
            lineageState: 'UNKNOWN',
          }),
        ),
      ).toThrow(/read-only/);
    } finally {
      readonly.close();
    }
  });

  it('refuses to create a missing database in read-only mode', () => {
    expect(
      () =>
        new LocalStore({
          databasePath: join(tempDir, 'missing.sqlite'),
          autoSeedIfEmpty: false,
          readonly: true,
        }),
    ).toThrow(/failed to initialize the SQLite store/);
  });
});
