/**
 * [DESS] Phase 6M.2.2 — provenance rehydration, drift rejection, additive
 * persistence, idempotency and execution-lock contract.
 *
 * All databases are temporary fixtures; no canonical DB, DNS, SMTP or
 * assessment campaign execution is performed.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';

import {
  LocalStore,
  type AssessmentCampaignCandidateInput,
  type DomainAssessmentRecord,
  type SourceAssessmentRef,
} from '../src/core/db/local-store';
import { loadApprovedManifest } from '../src/core/verify/batch/manifest';
import {
  createManifestBoundCampaign,
  inspectManifestCampaign,
} from '../src/core/verify/batch/manifest-campaign';
import { VerificationUsageError } from '../src/core/verify/errors';
import { SOURCEC_SOURCE_ID } from '../src/core/sync/source-registry';
import { inspectDatabase } from './helpers';
import {
  activateFixtureSnapshot,
  buildFixtureManifest,
  cleanupM2Dir,
  makeM2Dir,
  M2_ARTIFACT,
  M2_HOUR,
  M2_NOW,
  M2_SNAPSHOT,
  withdrawFixtureEvidence,
  writeFixtureManifest,
  type FixtureManifestBundle,
} from './phase-6m2-fixture';

let dir = '';
let dbPath = '';
let store: LocalStore;
let bundle: FixtureManifestBundle;
let manifestPath: string;

function openStore(): LocalStore {
  return new LocalStore({
    databasePath: dbPath,
    autoSeedIfEmpty: false,
    maintenance: false,
  });
}

function raw(): Database.Database {
  return new Database(dbPath);
}

function readRaw(): Database.Database {
  return inspectDatabase(dbPath);
}

function expectCode(fn: () => unknown, code: string): void {
  try {
    fn();
    throw new Error(`expected VerificationUsageError(${code})`);
  } catch (error) {
    expect(error).toBeInstanceOf(VerificationUsageError);
    expect((error as VerificationUsageError).code).toBe(code);
  }
}

function fixtureAssessment(
  hostname: string,
  assessmentId: string,
  createdAt: number,
  sourceRefs: readonly SourceAssessmentRef[],
): DomainAssessmentRecord {
  return {
    assessmentId,
    canonicalHostname: hostname,
    registrableDomain: hostname.split('.').slice(-2).join('.'),
    sourceIds: [SOURCEC_SOURCE_ID],
    sourceSnapshotIds: [M2_SNAPSHOT],
    sourceRefs: [...sourceRefs],
    lineageState: 'POTENTIAL_CORRELATION',
    createdAt,
    completedAt: createdAt + 100,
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

beforeEach(() => {
  dir = makeM2Dir();
  dbPath = join(dir, 'dess.sqlite');
  bundle = buildFixtureManifest();
  const paths = writeFixtureManifest(dir, bundle);
  manifestPath = paths.manifestPath;
  store = openStore();
  activateFixtureSnapshot(store, bundle);
});

afterEach(() => {
  try {
    store.close();
  } catch { /* already closed */ }
  cleanupM2Dir(dir);
});

function load(): ReturnType<typeof loadApprovedManifest> {
  return loadApprovedManifest(manifestPath, { approval: bundle.approval });
}

function inspect(nowMs = M2_NOW): ReturnType<typeof inspectManifestCampaign> {
  return inspectManifestCampaign(store, load(), { nowMs });
}

function createReady(campaignId = 'campaign-m2-ready'): ReturnType<typeof createManifestBoundCampaign> {
  return createManifestBoundCampaign(store, load(), { nowMs: M2_NOW, campaignId });
}

describe('Phase 6M.2.2 — rehydration and drift rejection', () => {
  it('rehydrates exact 100-subject provenance from the frozen snapshot', () => {
    const result = inspect();
    expect(result.subjects).toHaveLength(100);
    expect(result.freshness).toMatchObject({ state: 'FRESH', ageMs: 1000, windowMs: 72 * M2_HOUR });
    expect(result.subjects.filter((s) => s.candidate.subjectKind === 'root_domain')).toHaveLength(92);
    expect(result.subjects.filter((s) => s.candidate.subjectKind === 'exact_host')).toHaveLength(8);
    for (const subject of result.subjects) {
      expect(subject.evidenceRef).toMatch(/^source_domain_evidence:[1-9][0-9]*$/u);
      expect(subject.sourceRef).toMatchObject({
        sourceId: SOURCEC_SOURCE_ID,
        snapshotId: M2_SNAPSHOT,
        artifactSha256: M2_ARTIFACT,
        lineageState: 'POTENTIAL_CORRELATION',
      });
      expect(subject.campaignCandidate.subjectKind).toBe(subject.candidate.subjectKind);
      expect(subject.campaignCandidate.sourceSnapshotIds).toEqual([M2_SNAPSHOT]);
    }
    expect(new Set(result.subjects.map((s) => s.evidenceRef)).size).toBe(100);
  });

  it('enforces the 72 h freshness gate with no stale override, and accepts its boundary', () => {
    expect(inspect(bundle.approval.retrievedAt + 72 * M2_HOUR).freshness.ageMs).toBe(72 * M2_HOUR);
    expectCode(
      () => inspect(bundle.approval.retrievedAt + 72 * M2_HOUR + 1),
      'MANIFEST_SNAPSHOT_STALE',
    );
  });

  it('rejects a missing frozen snapshot', () => {
    const db = raw();
    try {
      db.prepare('DELETE FROM source_snapshots WHERE snapshot_id = ?').run(M2_SNAPSHOT);
    } finally {
      db.close();
    }
    expectCode(() => inspect(), 'MANIFEST_SNAPSHOT_NOT_FOUND');
  });

  it('rejects an unvalidated frozen snapshot', () => {
    const db = raw();
    try {
      db.prepare("UPDATE source_snapshots SET validation_state = 'failed' WHERE snapshot_id = ?").run(M2_SNAPSHOT);
    } finally {
      db.close();
    }
    expectCode(() => inspect(), 'MANIFEST_SNAPSHOT_NOT_VALIDATED');
  });

  it('rejects frozen snapshot artifact, source, retrieval and parser drift', () => {
    const cases: Array<{ sql: string; code: string }> = [
      {
        sql: `UPDATE source_snapshots SET artifact_sha256 = '${'b'.repeat(64)}' WHERE snapshot_id = '${M2_SNAPSHOT}'`,
        code: 'MANIFEST_SNAPSHOT_ARTIFACT_MISMATCH',
      },
      {
        sql: `UPDATE source_snapshots SET source_id = 'DESS-SRC-002' WHERE snapshot_id = '${M2_SNAPSHOT}'`,
        code: 'MANIFEST_SNAPSHOT_SOURCE_MISMATCH',
      },
      {
        sql: `UPDATE source_snapshots SET retrieved_at = ${bundle.approval.retrievedAt + 1} WHERE snapshot_id = '${M2_SNAPSHOT}'`,
        code: 'MANIFEST_SNAPSHOT_RETRIEVAL_MISMATCH',
      },
      {
        sql: `UPDATE source_snapshots SET parser_version = 'other/1' WHERE snapshot_id = '${M2_SNAPSHOT}'`,
        code: 'MANIFEST_SNAPSHOT_PARSER_MISMATCH',
      },
    ];
    for (const testCase of cases) {
      const db = raw();
      try {
        db.prepare(testCase.sql).run();
      } finally {
        db.close();
      }
      expectCode(() => inspect(), testCase.code);
      const restore = raw();
      try {
        restore.prepare(
          `UPDATE source_snapshots SET artifact_sha256 = ?, source_id = ?, retrieved_at = ?, parser_version = ? WHERE snapshot_id = ?`,
        ).run(M2_ARTIFACT, SOURCEC_SOURCE_ID, bundle.approval.retrievedAt, 'sourcec-conf/1', M2_SNAPSHOT);
      } finally {
        restore.close();
      }
    }
  });

  it('rejects a missing evidence row for one subject without partial substitution', () => {
    const db = raw();
    try {
      db.prepare(
        'UPDATE source_domain_evidence SET snapshot_id = ? WHERE snapshot_id = ? AND canonical_hostname = ?',
      ).run('other-snapshot', M2_SNAPSHOT, bundle.hostnames[0]);
    } finally {
      db.close();
    }
    expectCode(() => inspect(), 'MANIFEST_EVIDENCE_MISSING');
    expect(store.getAssessmentCampaignByManifestSha256(bundle.sha256)).toBeNull();
  });

  it('rejects a withdrawn subject from the current view', () => {
    withdrawFixtureEvidence(dbPath, bundle.hostnames[7]);
    expectCode(() => inspect(), 'MANIFEST_EVIDENCE_WITHDRAWN');
  });

  it('rejects subject-kind, registrable-domain and lineage drift in evidence', () => {
    const cases: Array<{ sql: string; code: string }> = [
      {
        sql: `UPDATE source_domain_evidence SET entry_kind = 'exact_host' WHERE snapshot_id = '${M2_SNAPSHOT}' AND canonical_hostname = '${bundle.hostnames[0]}'`,
        code: 'MANIFEST_SUBJECT_KIND_MISMATCH',
      },
      {
        sql: `UPDATE source_domain_evidence SET registrable_domain = 'wrong.test' WHERE snapshot_id = '${M2_SNAPSHOT}' AND canonical_hostname = '${bundle.hostnames[0]}'`,
        code: 'MANIFEST_REGISTRABLE_DOMAIN_MISMATCH',
      },
      {
        sql: `UPDATE source_domain_evidence SET lineage_state = 'UNKNOWN' WHERE snapshot_id = '${M2_SNAPSHOT}' AND canonical_hostname = '${bundle.hostnames[0]}'`,
        code: 'MANIFEST_LINEAGE_MISMATCH',
      },
    ];
    for (const testCase of cases) {
      const db = raw();
      try {
        db.prepare(testCase.sql).run();
      } finally {
        db.close();
      }
      expectCode(() => inspect(), testCase.code);
      const restore = raw();
      try {
        restore
          .prepare('UPDATE source_domain_evidence SET entry_kind = ?, registrable_domain = ?, lineage_state = ? WHERE snapshot_id = ? AND canonical_hostname = ?')
          .run('root_domain', bundle.hostnames[0], 'POTENTIAL_CORRELATION', M2_SNAPSHOT, bundle.hostnames[0]);
      } finally {
        restore.close();
      }
    }
  });

  it('rejects post-manifest assessments and pre-manifest contradiction', () => {
    const first = bundle.hostnames[0];
    const second = bundle.hostnames[1];
    const provenance = inspect().subjects[0].sourceRef;
    store.recordDomainAssessment(
      fixtureAssessment(first, 'assessment-post-manifest', M2_NOW + 1000, [provenance]),
    );
    expectCode(() => inspect(), 'POST_MANIFEST_ASSESSMENT');
    expect(store.getAssessmentCampaignByManifestSha256(bundle.sha256)).toBeNull();

    store.recordDomainAssessment(
      fixtureAssessment(second, 'assessment-pre-manifest', M2_NOW - 10_000, [provenance]),
    );
    expectCode(() => inspect(), 'POST_MANIFEST_ASSESSMENT');
  });

  it('rejects active-pointer drift instead of substituting a newer snapshot', () => {
    // A newer active snapshot of the same source exists; rehydration must look
    // up the manifest's frozen snapshot explicitly and refuse to substitute.
    store.activateSourceSnapshot({
      snapshotId: 'm2-newer-snapshot',
      sourceId: SOURCEC_SOURCE_ID,
      retrievedAt: M2_NOW - 10,
      artifactSha256: 'c'.repeat(64),
      artifactBytes: 100,
      parsedCount: 2,
      acceptedCount: 2,
      rejectedCount: 0,
      duplicateCount: 0,
      sourceGeneratedAt: null,
      parserVersion: 'sourcec-conf/1',
      importerVersion: 'dess-intel-import/1',
      entries: [
        {
          canonicalHostname: 'm2root000.test',
          registrableDomain: 'm2root000.test',
          entryKind: 'root_domain',
          sourceFirstSeen: null,
          sourceLastSeen: null,
          providers: null,
        },
        {
          canonicalHostname: 'm2root001.test',
          registrableDomain: 'm2root001.test',
          entryKind: 'root_domain',
          sourceFirstSeen: null,
          sourceLastSeen: null,
          providers: null,
        },
      ],
      observedAt: M2_NOW - 10,
      lineageState: 'POTENTIAL_CORRELATION',
    });
    expect(store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)?.snapshotId).toBe('m2-newer-snapshot');
    expectCode(() => inspect(), 'MANIFEST_SNAPSHOT_NOT_ACTIVE');
    expect(store.getAssessmentCampaignByManifestSha256(bundle.sha256)).toBeNull();
  });
});

describe('Phase 6M.2.3 — additive persistence, idempotency and locks', () => {
  it('creates ONE READY campaign and exactly 100 PENDING items with full provenance', () => {
    const result = createReady();
    expect(result.created).toBe(true);
    const campaign = result.campaign;
    expect(campaign).toMatchObject({
      campaignId: 'campaign-m2-ready',
      origin: 'SOURCE_SNAPSHOT',
      status: 'READY',
      selectedCount: 100,
      availableCount: 100,
      truncatedCount: 0,
      selectionLimit: 100,
      forceReassess: false,
      manifestSha256: bundle.sha256,
      manifestFingerprint: bundle.approval.fingerprints.manifest,
      manifestSchemaVersion: 'dess-phase-6l4-sample-manifest-v1',
      manifestSourceId: SOURCEC_SOURCE_ID,
      manifestSnapshotId: M2_SNAPSHOT,
      manifestArtifactSha256: M2_ARTIFACT,
      manifestScope: 'all',
      manifestSeed: bundle.approval.seed,
      manifestExpectedCount: 100,
      sourceIds: [SOURCEC_SOURCE_ID],
      sourceSnapshotIds: [M2_SNAPSHOT],
      inputFileSha256: null,
    });
    const items = store.listAssessmentCampaignItems(campaign.campaignId, 1000);
    expect(items).toHaveLength(100);
    expect(items.every((item) => item.status === 'PENDING' && item.attempts === 0)).toBe(true);
    expect(items.every((item) => item.assessmentId === null && item.claimToken === null)).toBe(true);
    expect(items.every((item) => item.manifestSha256 === bundle.sha256)).toBe(true);
    expect(items.filter((item) => item.subjectKind === 'root_domain')).toHaveLength(92);
    expect(items.filter((item) => item.subjectKind === 'exact_host')).toHaveLength(8);
    expect(items.map((item) => item.canonicalHostname)).toEqual(bundle.hostnames);
    expect(items.map((item) => item.position)).toEqual(Array.from({ length: 100 }, (_, i) => i));
    expect(new Set(items.map((item) => item.evidenceRef)).size).toBe(100);
    expect(items[0].sourceRefs[0]).toMatchObject({
      sourceId: SOURCEC_SOURCE_ID,
      snapshotId: M2_SNAPSHOT,
      artifactSha256: M2_ARTIFACT,
      lineageState: 'POTENTIAL_CORRELATION',
    });
    const progress = store.getAssessmentCampaignProgress(campaign.campaignId, { nowMs: M2_NOW });
    expect(progress).toMatchObject({
      status: 'READY',
      totalItems: 100,
      pending: 100,
      manifestSha256: bundle.sha256,
    });
  });

  it('enforces DB manifest uniqueness with a partial unique index and nullable history', () => {
    createReady();
    const db = raw();
    try {
      const indexes = db
        .prepare("PRAGMA index_list('assessment_campaigns')")
        .all() as Array<{ name: string; unique: number; partial: number }>;
      expect(indexes).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            name: 'idx_campaigns_manifest_sha256',
            unique: 1,
            partial: 1,
          }),
        ]),
      );
      const column = db
        .prepare("PRAGMA table_info('assessment_campaigns')")
        .all() as Array<{ name: string; notnull: number }>;
      expect(column.find((c) => c.name === 'manifest_sha256')?.notnull).toBe(0);
    } finally {
      db.close();
    }
  });

  it('repeats return the existing campaign without creating new items', () => {
    const first = createReady('campaign-m2-first');
    const second = createReady('campaign-m2-second');
    expect(first.created).toBe(true);
    expect(second.created).toBe(false);
    expect(second.campaign.campaignId).toBe('campaign-m2-first');
    const db = raw();
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(1);
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(100);
      expect((db.prepare('SELECT COUNT(*) AS n FROM domain_assessments').get() as { n: number }).n).toBe(0);
    } finally {
      db.close();
    }
  });

  it('handles concurrent duplicate creation with one committed campaign/100 items', () => {
    const secondStore = openStore();
    try {
      const loaded = load();
      const now = M2_NOW;
      const identity = {
        manifestSha256: loaded.sha256,
        manifestFingerprint: loaded.manifestFingerprint,
        schemaVersion: loaded.schemaVersion,
        sourceId: loaded.source.sourceId,
        snapshotId: loaded.source.snapshotId,
        artifactSha256: loaded.source.artifactSha256,
        scope: loaded.sampling.scope,
        seed: loaded.sampling.seed,
        expectedCount: loaded.selectedCount,
      };
      const candidates = inspect(now).subjects.map((subject) => subject.campaignCandidate);
      const a = store.createManifestAssessmentCampaign({
        campaignId: 'campaign-concurrent-a',
        manifest: identity,
        candidates,
        availableCount: loaded.sampling.populationCount,
        selectionLimit: loaded.sampling.sampleSize,
        nowMs: now,
      });
      const b = secondStore.createManifestAssessmentCampaign({
        campaignId: 'campaign-concurrent-b',
        manifest: identity,
        candidates,
        availableCount: loaded.sampling.populationCount,
        selectionLimit: loaded.sampling.sampleSize,
        nowMs: now,
      });
      expect(a.created).toBe(true);
      expect(b.created).toBe(false);
      expect(b.campaign.campaignId).toBe(a.campaign.campaignId);
      const db = raw();
      try {
        expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(1);
        expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(100);
      } finally {
        db.close();
      }
    } finally {
      secondStore.close();
    }
  });

  it('fails on conflicting persisted metadata for the same manifest hash', () => {
    createReady('campaign-conflict');
    const db = new Database(dbPath);
    try {
      db.prepare('UPDATE assessment_campaigns SET manifest_seed = ?').run('tampered-seed');
    } finally {
      db.close();
    }
    expect(() => createReady('campaign-conflict-again')).toThrow(/conflicts on manifestSeed/u);
  });

  it('distinct manifest hashes produce distinct campaigns', () => {
    createReady('campaign-m2-a');
    const variant = buildFixtureManifest({
      mutate: (raw) => {
        (raw.warnings as unknown[]).push({ code: 'VARIANT_ONLY', message: 'distinct approved bytes' });
      },
    });
    const variantPath = join(dir, 'variant.json');
    const variantSidecar = join(dir, 'variant.sha256');
    writeFileSync(variantPath, variant.bytes);
    writeFileSync(variantSidecar, `${variant.sha256}  variant.json\n`);
    const loaded = loadApprovedManifest(variantPath, {
      approval: variant.approval,
      sidecarPath: variantSidecar,
    });
    const result = createManifestBoundCampaign(store, loaded, {
      nowMs: M2_NOW,
      campaignId: 'campaign-m2-b',
    });
    expect(result.created).toBe(true);
    expect(result.campaign.manifestSha256).toBe(variant.sha256);
    expect(result.campaign.manifestSchemaVersion).toBe('dess-phase-6l4-sample-manifest-v1');
    const db = raw();
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(2);
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(200);
    } finally {
      db.close();
    }
  });

  it('rolls back the campaign and all items on a mid-transaction failure', () => {
    const db = new Database(dbPath);
    try {
      db.exec(
        `CREATE TRIGGER fail_mid_campaign BEFORE INSERT ON assessment_campaign_items
         WHEN NEW.position = 50 BEGIN SELECT RAISE(ABORT, 'simulated-fixture-failure'); END;`,
      );
    } finally {
      db.close();
    }
    let caught: unknown = null;
    try {
      createReady('campaign-rollback');
    } catch (error) {
      caught = error;
    } finally {
      const cleanup = raw();
      try {
        cleanup.exec('DROP TRIGGER IF EXISTS fail_mid_campaign;');
      } finally {
        cleanup.close();
      }
    }
    expect(String(caught)).toMatch(/simulated-fixture-failure/u);
    const check = raw();
    try {
      expect((check.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(0);
      expect((check.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(0);
    } finally {
      check.close();
    }
  });

  it('locks READY manifest campaigns against all default execution, recovery and retry paths', () => {
    const { campaign } = createReady();
    expect(() => store.markAssessmentCampaignRunning(campaign.campaignId, M2_NOW)).toThrow(/execution-locked/u);
    expect(() =>
      store.claimNextAssessmentCampaignItem(campaign.campaignId, { leaseMs: M2_HOUR, nowMs: M2_NOW }),
    ).toThrow(/execution-locked/u);
    expect(() => store.recoverExpiredAssessmentCampaignClaims(campaign.campaignId, M2_NOW)).toThrow(/execution-locked/u);
    expect(() => store.prepareAssessmentCampaignRetry({ campaignId: campaign.campaignId, nowMs: M2_NOW })).toThrow(
      /execution-locked/u,
    );
    expect(store.getAssessmentCampaign(campaign.campaignId)?.status).toBe('READY');
    expect(store.listAssessmentCampaignItems(campaign.campaignId, 1000).every((item) => item.status === 'PENDING')).toBe(
      true,
    );
  });

  it('preserves assessment traceability through the item manifest binding', () => {
    const { campaign } = createReady();
    const hostname = bundle.hostnames[0];
    const item = store.getAssessmentCampaignItem(campaign.campaignId, hostname)!;
    const db = new Database(dbPath);
    try {
      store.recordDomainAssessment(fixtureAssessment(hostname, 'trace-assessment-1', M2_NOW, item.sourceRefs));
      db.prepare(
        'UPDATE assessment_campaign_items SET status = ?, assessment_id = ?, completed_at = ? WHERE campaign_id = ? AND canonical_hostname = ?',
      )
        .run('COMPLETED', 'trace-assessment-1', M2_NOW + 200, campaign.campaignId, hostname);
      const row = db
        .prepare(
          `SELECT i.manifest_sha256, i.subject_kind, i.evidence_ref, a.assessment_id,
                  a.classification_state, a.smtp_attempted, a.source_snapshot_ids
           FROM assessment_campaign_items i
           JOIN domain_assessments a ON a.assessment_id = i.assessment_id
           WHERE i.campaign_id = ? AND i.canonical_hostname = ?`,
        )
        .get(campaign.campaignId, hostname) as Record<string, unknown>;
      expect(row).toMatchObject({
        manifest_sha256: bundle.sha256,
        subject_kind: item.subjectKind,
        evidence_ref: item.evidenceRef,
        assessment_id: 'trace-assessment-1',
        classification_state: 'NOT_CLASSIFIED',
        smtp_attempted: 0,
      });
    } finally {
      db.close();
    }
  });

  it('keeps legacy campaigns and their execution unchanged after the additive migration', () => {
    const legacySource: AssessmentCampaignCandidateInput = {
      canonicalHostname: 'legacy.example.test',
      registrableDomain: 'legacy.example.test',
      sourceIds: [SOURCEC_SOURCE_ID],
      sourceSnapshotIds: [M2_SNAPSHOT],
      sourceRefs: [inspect().subjects[0].sourceRef],
      lineageState: 'POTENTIAL_CORRELATION',
    };
    store.createAssessmentCampaign({
      campaignId: 'campaign-legacy',
      origin: 'SOURCE_SNAPSHOT',
      candidates: [legacySource],
      availableCount: 1,
      selectionLimit: 1,
      forceReassess: false,
      nowMs: M2_NOW,
    });
    const { campaign } = createReady();
    expect(campaign.manifestSha256).toBe(bundle.sha256);
    const legacy = store.getAssessmentCampaign('campaign-legacy')!;
    expect(legacy.manifestSha256).toBeNull();
    expect(legacy.manifestFingerprint).toBeNull();
    expect(legacy.manifestSourceId).toBeNull();
    expect(store.listAssessmentCampaignItems('campaign-legacy')[0].subjectKind).toBeNull();
    expect(store.listAssessmentCampaignItems('campaign-legacy')[0].manifestSha256).toBeNull();
    expect(store.markAssessmentCampaignRunning('campaign-legacy', M2_NOW).status).toBe('RUNNING');
    expect(
      store.claimNextAssessmentCampaignItem('campaign-legacy', { leaseMs: M2_HOUR, nowMs: M2_NOW }),
    ).not.toBeNull();
  });

  it('is repeatable across close/reopen without rewriting historical rows', () => {
    const first = createReady('campaign-reopen');
    const createdAt = first.campaign.createdAt;
    store.close();
    store = openStore();
    const again = createReady('campaign-reopen-again');
    expect(again.created).toBe(false);
    expect(again.campaign.createdAt).toBe(createdAt);
    expect(store.listAssessmentCampaignItems(again.campaign.campaignId, 1000)).toHaveLength(100);
  });
});
