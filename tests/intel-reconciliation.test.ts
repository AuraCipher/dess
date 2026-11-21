/**
 * [DESS] Phase 6D test suite — read-only intelligence evidence reconciliation
 * and classification-readiness reporting (DESS_DECISIONS.md §8.19).
 *
 * Proves:
 *   - per-source claim states keep current, withdrawn, never-listed, stale,
 *     degraded and never-synced evidence distinct; a failed sync is never a
 *     withdrawal and an empty history is not suspicion;
 *   - exact hostnames, snapshot IDs/retrieval times/hashes, RAW timestamps,
 *     roles, qualifications and lineage are preserved; snapshots from one
 *     source never count as independent corroboration;
 *   - DESS observations are interpreted conservatively (MX/A fallback, Null
 *     MX, no-mail, SPF/DMARC, ASN, catch-all never prove disposability; DNS
 *     failure stays unknown);
 *   - temporal history (withdrawals, reappearances, assessment changes,
 *     source/assessment freshness) is never rewritten or promoted to current;
 *   - classification readiness always remains UNAVAILABLE with multiple
 *     reasons, and permanent classification stays disabled;
 *   - reconciliation is read-only across instances and enforcement tables.
 *
 * Fully offline: local fixtures, direct assessment rows, no DNS/SMTP/HTTP.
 */
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  LocalStore,
  type DomainAssessmentRecord,
} from '../src/core/db/local-store';
import {
  buildReconciliationReport,
  buildReconciliationStatus,
  reconcileDomain,
} from '../src/core/reconcile/reconcile';
import type {
  ClassificationReadinessReason,
  DomainReconciliation,
  ReconciliationReport,
} from '../src/core/reconcile/types';
import { runIntelSourceImport } from '../src/core/sync/importer';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
} from '../src/core/sync/source-registry';
import { parseReconcileCliArgs } from '../scripts/reconcile-intelligence';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures and helpers                                                */
/* ------------------------------------------------------------------ */

const T0 = 1_790_000_000_000; // fixed DESS clock (Unix ms)
const HOUR = 60 * 60 * 1000;
const FF_T = 1_760_000_000; // FakeFilter generation time (RAW epoch seconds)
const FF_FIRST = 1_700_000_001;
const FF_LAST = 1_760_000_001;

let tempDir = '';
let dbPath = '';
let store: LocalStore;

beforeEach(() => {
  tempDir = makeTempDir('dess-intel-reconcile-');
  dbPath = join(tempDir, 'dess.sqlite');
  store = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
});

afterEach(() => {
  try {
    store.close();
  } catch {
    // already closed by a lifecycle test
  }
  cleanupTempDir(tempDir);
});

function writeFixture(name: string, content: string): string {
  const path = join(tempDir, name);
  writeFileSync(path, content);
  return path;
}

interface FakeFilterFixtureEntry {
  readonly hosts: readonly string[];
  readonly providers?: readonly string[];
}

function fakeFilterArtifact(
  entries: Readonly<Record<string, FakeFilterFixtureEntry>>,
  t: number = FF_T,
): string {
  const domains: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(entries)) {
    const hosts: Record<string, unknown> = {};
    for (const host of value.hosts) {
      hosts[host] = { firstseen: FF_FIRST, lastseen: FF_LAST };
    }
    domains[key] = { providers: value.providers ?? ['temp-mail.io'], hosts };
  }
  return JSON.stringify({ version: 2, t, domains });
}

function sourceCText(hosts: readonly string[]): string {
  return `${hosts.join('\n')}\n`;
}

async function importFakeFilter(
  entries: Readonly<Record<string, FakeFilterFixtureEntry>>,
  nowMs: number = T0,
) {
  const fixture = writeFixture(
    `fakefilter-${nowMs}-${randomUUID()}.json`,
    fakeFilterArtifact(entries),
  );
  const result = await runIntelSourceImport({
    sourceId: FAKEFILTER_SOURCE_ID,
    store,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
  return result;
}

async function importSourceC(hosts: readonly string[], nowMs: number = T0) {
  const fixture = writeFixture(`sourcec-${nowMs}-${randomUUID()}.conf`, sourceCText(hosts));
  const result = await runIntelSourceImport({
    sourceId: SOURCEC_SOURCE_ID,
    store,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
  return result;
}

async function importBothSources(): Promise<{
  ff: Awaited<ReturnType<typeof importFakeFilter>>;
  sc: Awaited<ReturnType<typeof importSourceC>>;
}> {
  const ff = await importFakeFilter({
    'alpha-reconcile.com': {
      hosts: ['alpha-reconcile.com', 'mail.alpha-reconcile.com'],
    },
    'beta-reconcile.com': { hosts: ['beta-reconcile.com'] },
    'shared-reconcile.com': { hosts: ['shared-reconcile.com'] },
    'parent-reconcile.com': {
      hosts: ['parent-reconcile.com', 'child.parent-reconcile.com'],
    },
  });
  const sc = await importSourceC([
    'alpha-reconcile.com',
    'shared-reconcile.com',
    'sourcec-only-reconcile.com',
  ]);
  return { ff, sc };
}

async function importFailedFakeFilter(nowMs: number) {
  const fixture = writeFixture(`fakefilter-bad-${nowMs}-${randomUUID()}.json`, '{"version":3}');
  const result = await runIntelSourceImport({
    sourceId: FAKEFILTER_SOURCE_ID,
    store,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(false);
  return result;
}

function activeSnapshot(sourceId: string = FAKEFILTER_SOURCE_ID) {
  const snapshot = store.getActiveSourceSnapshot(sourceId);
  if (!snapshot) throw new Error(`missing active snapshot for ${sourceId}`);
  return snapshot;
}

function makeAssessmentRecord(
  hostname: string,
  overrides: Partial<DomainAssessmentRecord> = {},
): DomainAssessmentRecord {
  const snapshot = activeSnapshot();
  const createdAt = overrides.createdAt ?? T0;
  const completedAt = overrides.completedAt ?? createdAt + 100;
  return {
    assessmentId: randomUUID(),
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [FAKEFILTER_SOURCE_ID],
    sourceSnapshotIds: [snapshot.snapshotId],
    sourceRefs: [
      {
        sourceId: FAKEFILTER_SOURCE_ID,
        sourceName: 'FakeFilter (offline JSON v2 artifact)',
        role: 'PRIMARY_EVIDENCE_FEED',
        qualification: 'QUALIFIED',
        snapshotId: snapshot.snapshotId,
        snapshotRetrievedAt: snapshot.retrievedAt,
        artifactSha256: snapshot.artifactSha256,
        sourceFirstSeen: FF_FIRST,
        sourceLastSeen: FF_LAST,
        lineageState: 'POTENTIAL_CORRELATION',
      },
    ],
    lineageState: 'POTENTIAL_CORRELATION',
    createdAt,
    completedAt,
    success: true,
    dnsStatus: 'ok',
    hasMx: true,
    nullMx: false,
    usedARecordFallback: false,
    primaryMxHost: 'mx.alpha-reconcile.com',
    primaryMxIp: '192.0.2.10',
    hasSpf: true,
    hasDmarc: true,
    mxHosts: ['mx.alpha-reconcile.com'],
    aRecordIps: ['192.0.2.10'],
    asnDatabaseAvailable: true,
    asnNumber: 24940,
    asnOrg: 'Hetzner Online GmbH',
    asnDatabaseBuildEpoch: 1_700_000_000_000,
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
    policyVersion: 'test-reconcile-policy/1',
    implementationVersion: 'test-reconcile-impl/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: null,
    failureMessage: null,
    ...overrides,
  };
}

function insertAssessment(
  targetStore: LocalStore,
  hostname: string,
  overrides: Partial<DomainAssessmentRecord> = {},
): DomainAssessmentRecord {
  const record = makeAssessmentRecord(hostname, overrides);
  targetStore.recordDomainAssessment(record);
  return record;
}

function failedAssessment(hostname: string, createdAt: number): DomainAssessmentRecord {
  return insertAssessment(store, hostname, {
    createdAt,
    completedAt: createdAt + 50,
    success: false,
    dnsStatus: 'unavailable',
    hasMx: null,
    nullMx: null,
    hasSpf: null,
    hasDmarc: null,
    primaryMxHost: null,
    primaryMxIp: null,
    mxHosts: [],
    aRecordIps: [],
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    outcomes: ['ASSESSMENT_FAILED'],
    failureCode: 'DNS_COMPONENT_FAILED',
    failureMessage: 'synthetic assessment failure',
  });
}

function reportFor(
  hostname: string,
  overrides: Partial<Parameters<typeof reconcileDomain>[0]> = {},
): DomainReconciliation {
  return reconcileDomain({
    store,
    hostname,
    nowMs: T0 + HOUR,
    ...overrides,
  });
}

function claimOf(domain: DomainReconciliation, sourceId: string) {
  const claim = domain.sourceClaims.find((entry) => entry.sourceId === sourceId);
  if (!claim) throw new Error(`missing source claim: ${sourceId}`);
  return claim;
}

function readinessReasons(domain: DomainReconciliation): ClassificationReadinessReason[] {
  return domain.classificationReadiness.reasons;
}

function captureDatabase(path: string): {
  tables: string[];
  rows: Record<string, string[]>;
} {
  const db = inspectDatabase(path);
  try {
    const tables = (
      db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .all() as { name: string }[]
    ).map((row) => row.name);
    const rows: Record<string, string[]> = {};
    for (const table of tables) {
      const tableRows = db.prepare(`SELECT * FROM "${table}"`).all() as Record<string, unknown>[];
      rows[table] = tableRows.map((row) => JSON.stringify(row)).sort();
    }
    return { tables, rows };
  } finally {
    db.close();
  }
}

function collectKeys(value: unknown, keys: Set<string>): Set<string> {
  if (Array.isArray(value)) {
    for (const entry of value) collectKeys(entry, keys);
  } else if (value !== null && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      keys.add(key);
      collectKeys(entry, keys);
    }
  }
  return keys;
}

/* ------------------------------------------------------------------ */
/* Source claims, provenance and independence                          */
/* ------------------------------------------------------------------ */

describe('Phase 6D — source claims and provenance', () => {
  it('keeps current claims from both sources separate and preserves provenance', async () => {
    const { ff, sc } = await importBothSources();
    const domain = reportFor('alpha-reconcile.com');

    expect(domain.canonicalHostname).toBe('alpha-reconcile.com');
    expect(domain.registrableDomain).toBe('alpha-reconcile.com');
    expect(domain.evidenceSummary).toBe('CURRENT_SOURCE_CANDIDATE');
    expect(domain.sourceClaims).toHaveLength(2);

    const fakeFilter = claimOf(domain, FAKEFILTER_SOURCE_ID);
    const sourceC = claimOf(domain, SOURCEC_SOURCE_ID);
    expect(fakeFilter.claimState).toBe('CURRENT_CLAIM');
    expect(fakeFilter.claimPresence).toBe('LISTED_IN_LAST_GOOD');
    expect(fakeFilter.role).toBe('PRIMARY_EVIDENCE_FEED');
    expect(fakeFilter.qualification).toBe('QUALIFIED');
    expect(fakeFilter.classificationSupport).toBe('EVIDENCE_SUPPORT_ONLY');
    expect(fakeFilter.enforcementEligibility).toBe('INELIGIBLE');
    expect(fakeFilter.activeSnapshot?.snapshotId).toBe(ff.snapshotId);
    expect(fakeFilter.activeSnapshot?.artifactSha256).toBe(ff.artifactSha256);
    expect(fakeFilter.activeSnapshot?.retrievedAt).toBe(T0);
    expect(fakeFilter.evidenceEpisodes).toHaveLength(1);
    expect(fakeFilter.evidenceEpisodes[0].entryKind).toBe('root_domain');
    expect(fakeFilter.evidenceEpisodes[0].sourceFirstSeen).toBe(FF_FIRST);
    expect(fakeFilter.evidenceEpisodes[0].sourceLastSeen).toBe(FF_LAST);
    expect(fakeFilter.evidenceEpisodes[0].lineageState).toBe('POTENTIAL_CORRELATION');
    expect(fakeFilter.evidenceEpisodes[0].snapshot?.snapshotId).toBe(ff.snapshotId);
    expect(fakeFilter.evidenceEpisodes[0].snapshot?.artifactSha256).toBe(ff.artifactSha256);
    expect(fakeFilter.lineage.length).toBeGreaterThan(0);

    expect(sourceC.claimState).toBe('CURRENT_CLAIM');
    expect(sourceC.role).toBe('SUPPORTING_ONLY_FEED');
    expect(sourceC.qualification).toBe('SUPPORTING_ONLY');
    expect(sourceC.activeSnapshot?.snapshotId).toBe(sc.snapshotId);
    expect(sourceC.evidenceEpisodes[0].sourceFirstSeen).toBeNull();
    expect(sourceC.evidenceEpisodes[0].sourceLastSeen).toBeNull();
  });

  it('preserves exact-host identity and never widens parent/child claims', async () => {
    await importBothSources();

    const child = reportFor('child.parent-reconcile.com');
    expect(child.canonicalHostname).toBe('child.parent-reconcile.com');
    expect(child.registrableDomain).toBe('parent-reconcile.com');
    expect(claimOf(child, FAKEFILTER_SOURCE_ID).claimState).toBe('CURRENT_CLAIM');
    expect(claimOf(child, SOURCEC_SOURCE_ID).claimState).toBe('NEVER_LISTED');
    expect(child.evidenceSummary).toBe('CURRENT_SOURCE_CANDIDATE');

    const parent = reportFor('parent-reconcile.com');
    expect(claimOf(parent, FAKEFILTER_SOURCE_ID).claimState).toBe('CURRENT_CLAIM');
    expect(claimOf(parent, FAKEFILTER_SOURCE_ID).evidenceEpisodes).toHaveLength(1);
    expect(child.registrableDomain).toBe(parent.canonicalHostname);
    expect(child.canonicalHostname).not.toBe(parent.canonicalHostname);
  });

  it('reports a neutral NEVER_LISTED when a fresh source has no history', async () => {
    await importBothSources();
    const domain = reportFor('absent-reconcile.com');

    expect(domain.evidenceSummary).toBe('NO_SOURCE_EVIDENCE');
    expect(claimOf(domain, FAKEFILTER_SOURCE_ID).claimState).toBe('NEVER_LISTED');
    expect(claimOf(domain, SOURCEC_SOURCE_ID).claimState).toBe('NEVER_LISTED');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SOURCE_NEVER_LISTED');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('NO_SOURCE_EVIDENCE');
    expect(
      domain.evidenceGaps.find((gap) => gap.code === 'NO_SOURCE_EVIDENCE')?.explanation,
    ).toContain('not suspicion');
  });

  it('reports SOURCE_NEVER_SYNCED when no source has ever synced', () => {
    const domain = reportFor('never-synced-reconcile.com');

    expect(domain.evidenceSummary).toBe('SOURCE_EVIDENCE_UNAVAILABLE');
    expect(claimOf(domain, FAKEFILTER_SOURCE_ID).claimState).toBe('SOURCE_NEVER_SYNCED');
    expect(claimOf(domain, SOURCEC_SOURCE_ID).claimState).toBe('SOURCE_NEVER_SYNCED');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SOURCE_EVIDENCE_UNAVAILABLE');
    expect(readinessReasons(domain)).toContain('INSUFFICIENT_EVIDENCE');
  });

  it('distinguishes WITHDRAWN_CLAIM from failed sync and preserves the history row', async () => {
    await importFakeFilter({
      'withdrawn-reconcile.com': { hosts: ['withdrawn-reconcile.com'] },
      'kept-reconcile.com': { hosts: ['kept-reconcile.com'] },
    });
    await importFakeFilter({
      'kept-reconcile.com': { hosts: ['kept-reconcile.com'] },
    }, T0 + HOUR);

    const domain = reportFor('withdrawn-reconcile.com', { nowMs: T0 + 2 * HOUR });
    const claim = claimOf(domain, FAKEFILTER_SOURCE_ID);
    expect(claim.claimState).toBe('WITHDRAWN_CLAIM');
    expect(claim.claimPresence).toBe('ABSENT_FROM_LAST_GOOD');
    expect(claim.evidenceEpisodes).toHaveLength(1);
    expect(claim.evidenceEpisodes[0].presentInCurrent).toBe(false);
    expect(claim.withdrawnEpisodeCount).toBe(1);
    expect(claim.reappearanceCount).toBe(0);
    expect(domain.evidenceSummary).toBe('HISTORICAL_SOURCE_EVIDENCE_ONLY');
    expect(domain.temporal.sourceWithdrawalsObserved).toBe(1);
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SOURCE_WITHDRAWAL_OBSERVED');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('WITHDRAWAL_TIME_NOT_PERSISTED');
  });

  it('never treats a failed sync as a withdrawal and retains last-good evidence', async () => {
    await importBothSources();
    await importFailedFakeFilter(T0 + HOUR);

    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2 * HOUR }).state).toBe(
      'DEGRADED',
    );
    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 2 * HOUR });
    const fakeFilter = claimOf(domain, FAKEFILTER_SOURCE_ID);
    expect(fakeFilter.claimState).toBe('SOURCE_DEGRADED');
    expect(fakeFilter.claimPresence).toBe('LISTED_IN_LAST_GOOD');
    expect(fakeFilter.evidenceEpisodes).toHaveLength(1);
    expect(fakeFilter.evidenceEpisodes[0].presentInCurrent).toBe(true);
    expect(fakeFilter.withdrawnEpisodeCount).toBe(0);
    expect(claimOf(domain, SOURCEC_SOURCE_ID).claimState).toBe('CURRENT_CLAIM');
    expect(domain.evidenceSummary).toBe('MIXED_CURRENT_AND_HISTORICAL_EVIDENCE');
    expect(domain.temporal.currentSourceClaimCount).toBe(1);
    expect(domain.temporal.historicalSourceClaimCount).toBe(1);
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SOURCE_DEGRADED');
    expect(readinessReasons(domain)).toContain('STALE_EVIDENCE');
  });

  it('reports SOURCE_STALE before a claim can be treated as current', async () => {
    await importBothSources();
    const listed = reportFor('alpha-reconcile.com', { nowMs: T0 + 73 * HOUR });
    expect(claimOf(listed, FAKEFILTER_SOURCE_ID).claimState).toBe('SOURCE_STALE');
    expect(claimOf(listed, SOURCEC_SOURCE_ID).claimState).toBe('SOURCE_STALE');
    expect(listed.evidenceSummary).toBe('HISTORICAL_SOURCE_EVIDENCE_ONLY');
    expect(readinessReasons(listed)).toContain('STALE_EVIDENCE');
    expect(readinessReasons(listed)).toContain('INSUFFICIENT_EVIDENCE');

    const absent = reportFor('absent-reconcile.com', { nowMs: T0 + 73 * HOUR });
    expect(claimOf(absent, FAKEFILTER_SOURCE_ID).claimState).toBe('SOURCE_STALE');
    expect(absent.evidenceSummary).toBe('NO_SOURCE_EVIDENCE');
  });

  it('counts one source identity once across multiple snapshots', async () => {
    await importFakeFilter({ 'repeat-reconcile.com': { hosts: ['repeat-reconcile.com'] } });
    await importFakeFilter(
      {
        'repeat-reconcile.com': { hosts: ['repeat-reconcile.com'] },
        'other-reconcile.com': { hosts: ['other-reconcile.com'] },
      },
      T0 + HOUR,
    );

    const domain = reportFor('repeat-reconcile.com', {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      nowMs: T0 + 2 * HOUR,
    });
    const claim = claimOf(domain, FAKEFILTER_SOURCE_ID);
    expect(claim.claimState).toBe('CURRENT_CLAIM');
    expect(claim.evidenceEpisodes).toHaveLength(1);
    expect(claim.evidenceEpisodes[0].snapshot?.retrievedAt).toBe(T0 + HOUR);
    expect(claim.firstObservedAt).toBe(T0);
    expect(claim.lastObservedAt).toBe(T0 + HOUR);
    expect(domain.independence.evidenceSourceCount).toBe(1);
    expect(domain.independence.currentClaimSourceCount).toBe(1);
    expect(domain.independence.independentCorroborationEstablished).toBe(false);
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID, 10)).toHaveLength(2);
  });

  it('records FakeFilter↔Source C as POTENTIAL_CORRELATION, never independent confirmation', async () => {
    await importBothSources();
    const domain = reportFor('shared-reconcile.com');

    expect(domain.independence.pairwise).toHaveLength(1);
    expect(domain.independence.pairwise[0].state).toBe('POTENTIAL_CORRELATION');
    expect(domain.independence.pairwise[0].countsAsIndependentConfirmation).toBe(false);
    expect(domain.independence.independentCorroborationEstablished).toBe(false);
    expect(claimOf(domain, FAKEFILTER_SOURCE_ID).independenceState).toBe(
      'POTENTIAL_CORRELATION',
    );
    expect(claimOf(domain, SOURCEC_SOURCE_ID).independenceState).toBe('POTENTIAL_CORRELATION');
    expect(domain.independence.explanation).toContain('not established');
  });
});

/* ------------------------------------------------------------------ */
/* DESS observation interpretation                                     */
/* ------------------------------------------------------------------ */

describe('Phase 6D — conservative DESS observation interpretation', () => {
  it('observes MX/SPF/DMARC/ASN/catch-all without inferring disposability', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      smtpOptIn: true,
      smtpAttempted: true,
      smtpStatus: 'catch_all',
      smtpReason: 'rcpt_accepted',
      smtpCode: 250,
      smtpReply: '250 2.1.5 Ok',
      smtpErrorCode: null,
      smtpDurationMs: 12,
      smtpCatchAll: true,
      outcomes: ['MAIL_INFRASTRUCTURE_PRESENT', 'SMTP_CATCH_ALL_CONFIRMED'],
    });

    const domain = reportFor('alpha-reconcile.com');
    const observations = domain.observations;
    expect(observations.availability).toBe('CURRENT');
    expect(observations.currentObservation).toBe(true);
    expect(observations.latestSuccessful?.mailInfrastructure).toBe('MX_PRESENT');
    expect(observations.latestSuccessful?.spfPresent).toBe(true);
    expect(observations.latestSuccessful?.dmarcPresent).toBe(true);
    expect(observations.latestSuccessful?.asn.number).toBe(24940);
    expect(observations.latestSuccessful?.catchAll).toBe('CONFIRMED');
    expect(observations.latestSuccessful?.disposabilityInference).toBe('NONE');
    expect(observations.latestSuccessful?.classificationState).toBe('NOT_CLASSIFIED');
    expect(observations.latestSuccessful?.interpretationNotes.join(' ')).toContain(
      'never independently establishes disposability',
    );
    expect(domain.classificationReadiness.state).toBe('UNAVAILABLE');
    expect(domain.classificationReadiness.permanentClassificationEnabled).toBe(false);
  });

  it('interprets RFC 5321 A-record fallback as the same mail-infrastructure family', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      hasMx: false,
      nullMx: false,
      usedARecordFallback: true,
      primaryMxHost: null,
      primaryMxIp: '192.0.2.10',
      aRecordIps: ['192.0.2.10'],
      outcomes: ['MAIL_INFRASTRUCTURE_PRESENT'],
    });

    const observation = reportFor('alpha-reconcile.com').observations.latestSuccessful;
    expect(observation?.mailInfrastructure).toBe('A_RECORD_FALLBACK_ONLY');
    expect(observation?.interpretationNotes.join(' ')).toContain('same mail-infrastructure family');
    expect(observation?.disposabilityInference).toBe('NONE');
  });

  it('interprets Null MX as no mail acceptance, not disposability', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      hasMx: false,
      nullMx: true,
      primaryMxHost: null,
      primaryMxIp: null,
      mxHosts: [],
      outcomes: ['NULL_MX'],
    });

    const observation = reportFor('alpha-reconcile.com').observations.latestSuccessful;
    expect(observation?.mailInfrastructure).toBe('NULL_MX');
    expect(observation?.interpretationNotes.join(' ')).toContain('does not establish disposability');
  });

  it('interprets no current mail infrastructure without turning absence into suspicion', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      hasMx: false,
      nullMx: false,
      primaryMxHost: null,
      primaryMxIp: null,
      mxHosts: [],
      hasSpf: false,
      hasDmarc: false,
      outcomes: ['NO_CURRENT_MAIL_INFRASTRUCTURE'],
    });

    const observation = reportFor('alpha-reconcile.com').observations.latestSuccessful;
    expect(observation?.mailInfrastructure).toBe('NO_MAIL_INFRASTRUCTURE');
    expect(observation?.interpretationNotes.join(' ')).toContain('does not establish disposability');
    expect(observation?.interpretationNotes.join(' ')).toContain('not disposability evidence');
  });

  it('keeps DNS failure unavailable and unknown, never absence', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      dnsStatus: 'unavailable',
      hasMx: null,
      nullMx: null,
      hasSpf: null,
      hasDmarc: null,
      primaryMxHost: null,
      primaryMxIp: null,
      mxHosts: [],
      aRecordIps: [],
      asnDatabaseAvailable: false,
      asnNumber: null,
      asnOrg: null,
      asnDatabaseBuildEpoch: null,
      outcomes: ['DNS_UNAVAILABLE'],
    });

    const domain = reportFor('alpha-reconcile.com');
    expect(domain.observations.latestSuccessful?.mailInfrastructure).toBe('UNKNOWN');
    expect(domain.observations.latestSuccessful?.interpretationNotes.join(' ')).toContain(
      'never evidence of absence',
    );
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('DESS_DNS_UNAVAILABLE');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('DESS_ASN_DATABASE_UNAVAILABLE');
  });

  it('reports SPF/DMARC absence as DNS hygiene, not disposability evidence', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com', {
      hasSpf: false,
      hasDmarc: false,
    });

    const observation = reportFor('alpha-reconcile.com').observations.latestSuccessful;
    expect(observation?.spfPresent).toBe(false);
    expect(observation?.dmarcPresent).toBe(false);
    expect(observation?.interpretationNotes.join(' ')).toContain('DNS-hygiene observation');
    expect(observation?.disposabilityInference).toBe('NONE');
  });

  it('reports SMTP not probed and SMTP unavailable as explicit gaps', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    let domain = reportFor('alpha-reconcile.com');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SMTP_NOT_PROBED');

    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + 2 * HOUR,
      completedAt: T0 + 2 * HOUR + 100,
      smtpOptIn: true,
      smtpAttempted: true,
      smtpStatus: 'unavailable',
      smtpReason: 'timeout',
      smtpCode: null,
      smtpReply: null,
      smtpErrorCode: 'TIMEOUT',
      smtpDurationMs: 30_000,
      smtpCatchAll: null,
      outcomes: ['MAIL_INFRASTRUCTURE_PRESENT', 'SMTP_UNAVAILABLE'],
    });
    domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 3 * HOUR });
    expect(domain.observations.latestSuccessful?.catchAll).toBe('UNAVAILABLE');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('SMTP_UNAVAILABLE');
  });
});

/* ------------------------------------------------------------------ */
/* Temporal history                                                    */
/* ------------------------------------------------------------------ */

describe('Phase 6D — temporal history', () => {
  it('preserves withdrawal and reappearance as separate episodes', async () => {
    await importFakeFilter({
      'reappear-reconcile.com': { hosts: ['reappear-reconcile.com'] },
    });
    await importFakeFilter({ 'other-reconcile.com': { hosts: ['other-reconcile.com'] } }, T0 + HOUR);
    await importFakeFilter({
      'reappear-reconcile.com': { hosts: ['reappear-reconcile.com'] },
    }, T0 + 2 * HOUR);

    const domain = reportFor('reappear-reconcile.com', {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      nowMs: T0 + 3 * HOUR,
    });
    const claim = claimOf(domain, FAKEFILTER_SOURCE_ID);
    expect(claim.claimState).toBe('CURRENT_CLAIM');
    expect(claim.evidenceEpisodes).toHaveLength(2);
    expect(claim.evidenceEpisodes[0].presentInCurrent).toBe(false);
    expect(claim.evidenceEpisodes[1].presentInCurrent).toBe(true);
    expect(claim.withdrawnEpisodeCount).toBe(1);
    expect(claim.reappearanceCount).toBe(1);
    expect(claim.currentEpisodeIndex).toBe(2);
    expect(domain.evidenceSummary).toBe('MIXED_CURRENT_AND_HISTORICAL_EVIDENCE');
    expect(domain.temporal.sourceWithdrawalsObserved).toBe(1);
    expect(domain.temporal.sourceReappearancesObserved).toBe(1);
    expect(domain.temporal.currentSourceClaimCount).toBe(1);
    expect(domain.temporal.historicalSourceClaimCount).toBe(1);
    expect(readinessReasons(domain)).not.toContain('CONFLICTED_EVIDENCE');
    expect(readinessReasons(domain)).toContain('INDEPENDENT_CORROBORATION_NOT_ESTABLISHED');
  });

  it('preserves a prior successful assessment after a later failure', async () => {
    await importBothSources();
    const success = insertAssessment(store, 'alpha-reconcile.com');
    const failure = failedAssessment('alpha-reconcile.com', T0 + 2 * HOUR);

    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 3 * HOUR });
    expect(domain.observations.freshness.state).toBe('FAILED');
    expect(domain.observations.availability).toBe('FAILED');
    expect(domain.observations.currentObservation).toBe(false);
    expect(domain.observations.latestAttempt?.assessmentId).toBe(failure.assessmentId);
    expect(domain.observations.latestAttempt?.success).toBe(false);
    expect(domain.observations.latestSuccessful?.assessmentId).toBe(success.assessmentId);
    expect(domain.observations.observationChanges[0].codes).toContain('ASSESSMENT_FAILED');
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('DESS_ASSESSMENT_FAILED');
    expect(readinessReasons(domain)).toContain('STALE_EVIDENCE');
  });

  it('reports changed observations over time without treating old ones as current', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + HOUR,
      completedAt: T0 + HOUR + 100,
      hasMx: false,
      nullMx: true,
      primaryMxHost: null,
      primaryMxIp: null,
      mxHosts: [],
      outcomes: ['NULL_MX'],
    });

    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 2 * HOUR });
    expect(domain.observations.currentObservation).toBe(true);
    expect(domain.observations.latestSuccessful?.mailInfrastructure).toBe('NULL_MX');
    expect(domain.observations.observationChanges).toHaveLength(1);
    expect(domain.observations.observationChanges[0].codes).toEqual(
      expect.arrayContaining(['MAIL_INFRASTRUCTURE_DISAPPEARED', 'NULL_MX_APPEARED']),
    );
    expect(domain.temporal.assessmentChangesObserved).toBe(1);
  });

  it('never reports lost infrastructure when a later DNS observation is unavailable', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + HOUR,
      completedAt: T0 + HOUR + 100,
      dnsStatus: 'unavailable',
      hasMx: null,
      nullMx: null,
      primaryMxHost: null,
      primaryMxIp: null,
      mxHosts: [],
      aRecordIps: [],
      hasSpf: null,
      hasDmarc: null,
      asnDatabaseAvailable: false,
      asnNumber: null,
      asnOrg: null,
      asnDatabaseBuildEpoch: null,
      outcomes: ['DNS_UNAVAILABLE'],
    });

    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 2 * HOUR });
    expect(domain.observations.latestSuccessful?.mailInfrastructure).toBe('UNKNOWN');
    expect(domain.observations.observationChanges).toHaveLength(1);
    expect(domain.observations.observationChanges[0].codes).toEqual(['DNS_UNAVAILABLE']);
    expect(domain.observations.observationChanges[0].codes).not.toContain(
      'MAIL_INFRASTRUCTURE_DISAPPEARED',
    );
    expect(domain.observations.observationChanges[0].codes).not.toContain('SPF_DISAPPEARED');
    expect(domain.observations.observationChanges[0].codes).not.toContain('DMARC_DISAPPEARED');
  });

  it('reports stale assessments as historical, not current', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');

    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 25 * HOUR });
    expect(domain.observations.freshness.state).toBe('STALE');
    expect(domain.observations.availability).toBe('STALE');
    expect(domain.observations.currentObservation).toBe(false);
    expect(domain.observations.latestSuccessful).not.toBeNull();
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain('DESS_ASSESSMENT_STALE');
    expect(readinessReasons(domain)).toContain('STALE_EVIDENCE');
  });

  it('reports bounded assessment history truncation explicitly', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + HOUR,
      completedAt: T0 + HOUR + 100,
    });
    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + 2 * HOUR,
      completedAt: T0 + 2 * HOUR + 100,
    });

    const domain = reportFor('alpha-reconcile.com', {
      nowMs: T0 + 3 * HOUR,
      assessmentHistoryLimit: 2,
    });
    expect(domain.observations.assessmentHistoryTruncated).toBe(true);
    expect(domain.evidenceGaps.map((gap) => gap.code)).toContain(
      'DESS_ASSESSMENT_HISTORY_TRUNCATED',
    );
    expect(domain.observations.interpretationNotes.join(' ')).toContain('bounded');
  });
});

/* ------------------------------------------------------------------ */
/* Evidence summary, gaps and classification readiness                 */
/* ------------------------------------------------------------------ */

describe('Phase 6D — evidence summary and classification readiness', () => {
  it('reports insufficient evidence without suspicion when there is no evidence', async () => {
    await importBothSources();
    const domain = reportFor('unknown-reconcile.com');

    expect(domain.evidenceSummary).toBe('NO_SOURCE_EVIDENCE');
    expect(readinessReasons(domain)).toEqual([
      'INSUFFICIENT_EVIDENCE',
      'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
      'PERMANENT_CLASSIFICATION_DISABLED',
    ]);
    expect(domain.classificationReadiness.state).toBe('UNAVAILABLE');
    expect(domain.classificationReadiness.classificationState).toBe('NOT_CLASSIFIED');
    expect(domain.classificationReadiness.permanentClassificationEnabled).toBe(false);
  });

  it('keeps current evidence with a fresh assessment unavailable pending independent corroboration', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    const domain = reportFor('alpha-reconcile.com');

    expect(domain.evidenceSummary).toBe('CURRENT_SOURCE_CANDIDATE');
    expect(readinessReasons(domain)).toEqual([
      'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
      'PERMANENT_CLASSIFICATION_DISABLED',
    ]);
    expect(domain.classificationReadiness.reasonDetails.map((detail) => detail.code)).toEqual(
      readinessReasons(domain),
    );
  });

  it('reports CONFLICTED_EVIDENCE when one source is current and another withdrew', async () => {
    await importBothSources();
    await importSourceC(['shared-reconcile.com', 'sourcec-only-reconcile.com'], T0 + HOUR);
    insertAssessment(store, 'alpha-reconcile.com', {
      createdAt: T0 + HOUR,
      completedAt: T0 + HOUR + 100,
    });

    const domain = reportFor('alpha-reconcile.com', { nowMs: T0 + 2 * HOUR });
    expect(claimOf(domain, FAKEFILTER_SOURCE_ID).claimState).toBe('CURRENT_CLAIM');
    expect(claimOf(domain, SOURCEC_SOURCE_ID).claimState).toBe('WITHDRAWN_CLAIM');
    expect(domain.evidenceSummary).toBe('MIXED_CURRENT_AND_HISTORICAL_EVIDENCE');
    expect(readinessReasons(domain)).toContain('CONFLICTED_EVIDENCE');
    expect(readinessReasons(domain)).toContain('PERMANENT_CLASSIFICATION_DISABLED');
  });

  it('always keeps permanent classification disabled and exposes no forbidden fields', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    const report: ReconciliationReport = buildReconciliationReport({
      store,
      nowMs: T0 + HOUR,
      includeWithdrawn: true,
    });

    const keys = collectKeys(report, new Set<string>());
    for (const forbidden of [
      'isDisposable',
      'confirmedDisposable',
      'permanentlyBlock',
      'confidence',
      'disposableRegistry',
      'riskScore',
      'isAllowed',
    ]) {
      expect(keys.has(forbidden)).toBe(false);
    }
    expect(JSON.stringify(report)).not.toContain('CONFIRMED_DISPOSABLE');
    expect(report.totals.classificationUnavailableDomainCount).toBe(report.totals.domainCount);
    for (const domain of report.domains) {
      expect(domain.classificationReadiness.state).toBe('UNAVAILABLE');
      expect(domain.classificationReadiness.permanentClassificationEnabled).toBe(false);
      expect(domain.observations.latestSuccessful?.classificationState ?? 'NOT_CLASSIFIED').toBe(
        'NOT_CLASSIFIED',
      );
    }
  });

  it('does not report a conflict for same-source reappearance', async () => {
    await importFakeFilter({ 'reappear2-reconcile.com': { hosts: ['reappear2-reconcile.com'] } });
    await importFakeFilter({ 'other2-reconcile.com': { hosts: ['other2-reconcile.com'] } }, T0 + HOUR);
    await importFakeFilter(
      { 'reappear2-reconcile.com': { hosts: ['reappear2-reconcile.com'] } },
      T0 + 2 * HOUR,
    );

    const domain = reportFor('reappear2-reconcile.com', {
      sourceIds: [FAKEFILTER_SOURCE_ID],
      nowMs: T0 + 3 * HOUR,
    });
    expect(claimOf(domain, FAKEFILTER_SOURCE_ID).withdrawnEpisodeCount).toBe(1);
    expect(readinessReasons(domain)).not.toContain('CONFLICTED_EVIDENCE');
  });
});

/* ------------------------------------------------------------------ */
/* Batch selection and status                                          */
/* ------------------------------------------------------------------ */

describe('Phase 6D — deterministic batch selection and status', () => {
  it('sorts exact hostnames, reports truncation and includes withdrawn history only on request', async () => {
    await importFakeFilter({
      'c-reconcile.com': { hosts: ['c-reconcile.com'] },
      'a-reconcile.com': { hosts: ['a-reconcile.com'] },
      'b-reconcile.com': { hosts: ['b-reconcile.com'] },
    });
    await importSourceC(['d-reconcile.com', 'e-reconcile.com']);
    await importSourceC(['e-reconcile.com'], T0 + HOUR);

    const currentOnly = buildReconciliationReport({
      store,
      nowMs: T0 + 2 * HOUR,
      limit: 10,
    });
    expect(currentOnly.selection.selectedHostnames).toEqual([
      'a-reconcile.com',
      'b-reconcile.com',
      'c-reconcile.com',
      'e-reconcile.com',
    ]);
    expect(currentOnly.selection.availableCount).toBe(4);
    expect(currentOnly.selection.includeWithdrawn).toBe(false);

    const withWithdrawn = buildReconciliationReport({
      store,
      nowMs: T0 + 2 * HOUR,
      limit: 10,
      includeWithdrawn: true,
    });
    expect(withWithdrawn.selection.selectedHostnames).toEqual([
      'a-reconcile.com',
      'b-reconcile.com',
      'c-reconcile.com',
      'd-reconcile.com',
      'e-reconcile.com',
    ]);
    expect(withWithdrawn.selection.availableCount).toBe(5);

    const bounded = buildReconciliationReport({
      store,
      nowMs: T0 + 2 * HOUR,
      limit: 2,
      includeWithdrawn: true,
    });
    expect(bounded.selection.selectedHostnames).toEqual(['a-reconcile.com', 'b-reconcile.com']);
    expect(bounded.selection.availableCount).toBe(5);
    expect(bounded.selection.truncatedCount).toBe(3);
  });

  it('reconciles one exact hostname even when it was never listed', async () => {
    await importBothSources();
    const report = buildReconciliationReport({
      store,
      domain: 'never-listed-exact-reconcile.com',
      nowMs: T0 + HOUR,
    });
    expect(report.selection.mode).toBe('SINGLE_EXACT_HOSTNAME');
    expect(report.selection.availableCount).toBe(1);
    expect(report.selection.truncatedCount).toBe(0);
    expect(report.domains[0].evidenceSummary).toBe('NO_SOURCE_EVIDENCE');
  });

  it('builds a status report without hostname reconciliation or mutation', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    const before = captureDatabase(dbPath);

    const status = buildReconciliationStatus({ store, nowMs: T0 + HOUR });
    expect(status.sources).toHaveLength(2);
    expect(status.sources[0].sourceId).toBe(FAKEFILTER_SOURCE_ID);
    expect(status.sources[0].currentHostnameCount).toBeGreaterThan(0);
    expect(status.assessments.totalAssessments).toBe(1);
    expect(status.classificationReadiness.state).toBe('UNAVAILABLE');
    expect(status.classificationReadiness.permanentClassificationEnabled).toBe(false);
    expect('domains' in status).toBe(false);

    const singleSource = buildReconciliationStatus({
      store,
      nowMs: T0 + HOUR,
      sourceIds: [FAKEFILTER_SOURCE_ID],
    });
    expect(singleSource.sources).toHaveLength(1);
    expect(singleSource.classificationReadiness.reasonDetails[0].explanation).toContain(
      'single source',
    );

    const after = captureDatabase(dbPath);
    expect(after).toEqual(before);
  });
});

/* ------------------------------------------------------------------ */
/* Read-only, cross-instance and CLI guarantees                        */
/* ------------------------------------------------------------------ */

describe('Phase 6D — read-only and cross-instance guarantees', () => {
  it('does not mutate any table or create a reconciliation table', async () => {
    await importBothSources();
    insertAssessment(store, 'alpha-reconcile.com');
    const before = captureDatabase(dbPath);

    buildReconciliationReport({
      store,
      nowMs: T0 + 2 * HOUR,
      includeWithdrawn: true,
      limit: 500,
    });
    buildReconciliationStatus({ store, nowMs: T0 + 2 * HOUR });

    const after = captureDatabase(dbPath);
    expect(after.tables).toEqual(before.tables);
    expect(after.rows).toEqual(before.rows);
    expect(after.tables).not.toContain('intelligence_reconciliations');
    expect(store.getDomainAssessment(
      store.listDomainAssessmentsForHostname('alpha-reconcile.com', 1)[0].assessmentId,
    )?.classificationState).toBe('NOT_CLASSIFIED');
  });

  it('reads committed evidence across store instances without in-memory caches', async () => {
    await importBothSources();
    const reader = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
    try {
      const before = reconcileDomain({
        store: reader,
        hostname: 'alpha-reconcile.com',
        nowMs: T0 + HOUR,
      });
      expect(before.observations.latestSuccessful).toBeNull();

      insertAssessment(store, 'alpha-reconcile.com', {
        createdAt: T0 + HOUR,
        completedAt: T0 + HOUR + 100,
      });

      const after = reconcileDomain({
        store: reader,
        hostname: 'alpha-reconcile.com',
        nowMs: T0 + 2 * HOUR,
      });
      expect(after.observations.latestSuccessful?.assessmentId).not.toBeNull();
      expect(after.observations.currentObservation).toBe(true);
    } finally {
      reader.close();
    }
  });
});

describe('Phase 6D — CLI argument contract', () => {
  it('parses safe defaults and all supported options', () => {
    const defaults = parseReconcileCliArgs([]);
    expect(defaults.ok).toBe(true);
    expect(defaults.sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(defaults.limit).toBe(25);
    expect(defaults.includeWithdrawn).toBe(false);
    expect(defaults.statusOnly).toBe(false);
    expect(defaults.json).toBe(false);

    const fakeFilter = parseReconcileCliArgs(['--source', 'fakefilter', '--json']);
    expect(fakeFilter.ok).toBe(true);
    expect(fakeFilter.sourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
    expect(fakeFilter.json).toBe(true);

    const sourceC = parseReconcileCliArgs(['--source', 'source-c']);
    expect(sourceC.ok).toBe(true);
    expect(sourceC.sourceIds).toEqual([SOURCEC_SOURCE_ID]);

    const exact = parseReconcileCliArgs([
      '--domain',
      'alpha-reconcile.com',
      '--include-withdrawn',
    ]);
    expect(exact.ok).toBe(true);
    expect(exact.domain).toBe('alpha-reconcile.com');
    expect(exact.includeWithdrawn).toBe(true);

    const bounded = parseReconcileCliArgs(['--limit', '2']);
    expect(bounded.ok).toBe(true);
    expect(bounded.limit).toBe(2);

    const status = parseReconcileCliArgs(['--status', '--source', 'all', '--json']);
    expect(status.ok).toBe(true);
    expect(status.statusOnly).toBe(true);
  });

  it('rejects invalid flags and ambiguous combinations', () => {
    for (const argv of [
      ['--limit', '0'],
      ['--limit', '501'],
      ['--limit', 'x'],
      ['--domain', 'not a domain'],
      ['--domain', 'alpha-reconcile.com', '--limit', '2'],
      ['--status', '--domain', 'alpha-reconcile.com'],
      ['--status', '--limit', '2'],
      ['--status', '--include-withdrawn'],
      ['--source', 'unknown'],
      ['--unknown'],
      ['--db'],
      ['--domain'],
    ]) {
      const parsed = parseReconcileCliArgs(argv);
      expect(parsed.ok, `argv=${argv.join(' ')}`).toBe(false);
      expect(parsed.usage).not.toBeNull();
    }
  });
});
