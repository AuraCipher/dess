/**
 * [DESS] Phase 6C test suite — DESS-owned candidate-domain verification and
 * independent infrastructure evidence (DESS_DECISIONS.md §8.18).
 *
 * Proves (directive §12):
 *   - candidate selection only reads latest VALIDATED + ACTIVATED snapshots,
 *     excludes withdrawn rows, keeps exact hostnames separate, preserves
 *     per-source lineage/snapshot provenance and enforces a bounded batch;
 *   - DNS/MX/ASN observations pass through the existing DnsIntel semantics:
 *     valid MX, A-record fallback, Null MX, no mail infrastructure, SPF/DMARC,
 *     timeouts/degradation, unavailable/corrupt MMDB — with no invented data;
 *   - SMTP is disabled by default, requires explicit opt-in + valid HELO,
 *     only ever targets {registrable domain, primary MX host}, and preserves
 *     tri-state catch-all evidence;
 *   - assessments persist append-only, survive restart/cross-instance reads,
 *     record partial failures honestly and expose a 24 h freshness indicator;
 *   - provenance keeps imported source claims separate from DESS observations;
 *   - enforcement tables, verification outcomes and CONFIRMED_DISPOSABLE stay
 *     untouched and unreachable.
 *
 * Fully offline: fixture imports, fake DNS/SMTP seams and a corrupt local MMDB
 * file. No public DNS, SMTP or HTTP traffic.
 */
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { EmailShield } from '../src/core/index';
import {
  DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
  LocalStore,
  type DomainAssessmentRecord,
} from '../src/core/db/local-store';
import { DnsIntel, type DnsInspectionResult } from '../src/core/engine/dns-intel';
import type { SmtpProbeResult } from '../src/core/engine/smtp-prober';
import { runIntelSourceImport } from '../src/core/sync/importer';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
} from '../src/core/sync/source-registry';
import { assessCandidate, runAssessmentBatch } from '../src/core/verify/assessment';
import { selectVerificationCandidates } from '../src/core/verify/candidate-selection';
import { VerificationUsageError } from '../src/core/verify/errors';
import type {
  CandidateAssessmentOptions,
  VerificationCandidate,
  VerificationDnsInspector,
  VerificationSmtpProbeExecutor,
} from '../src/core/verify/types';
import { parseVerifyCliArgs } from '../scripts/verify-intelligence';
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
  tempDir = makeTempDir('dess-intel-verify-');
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
): Promise<string> {
  const fixture = writeFixture(`fakefilter-${nowMs}-${Math.random().toString(16).slice(2)}.json`, fakeFilterArtifact(entries));
  const result = await runIntelSourceImport({
    sourceId: FAKEFILTER_SOURCE_ID,
    store,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
  expect(result.snapshotId).not.toBeNull();
  return result.snapshotId as string;
}

async function importSourceC(hosts: readonly string[], nowMs: number = T0): Promise<string> {
  const fixture = writeFixture(`sourcec-${nowMs}-${Math.random().toString(16).slice(2)}.conf`, sourceCText(hosts));
  const result = await runIntelSourceImport({
    sourceId: SOURCEC_SOURCE_ID,
    store,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
  expect(result.snapshotId).not.toBeNull();
  return result.snapshotId as string;
}

/** Standard fixture used by most tests (FakeFilter + Source C overlap). */
async function importBothSources(): Promise<{ ffSnapshot: string; scSnapshot: string }> {
  const ffSnapshot = await importFakeFilter({
    'alpha-verify.com': { hosts: ['alpha-verify.com', 'mail.alpha-verify.com'] },
    'beta-verify.com': { hosts: ['beta-verify.com'] },
    'shared-verify.com': { hosts: ['shared-verify.com'] },
    'parent-verify.com': { hosts: ['parent-verify.com', 'child.parent-verify.com'] },
  });
  const scSnapshot = await importSourceC([
    'alpha-verify.com',
    'shared-verify.com',
    'sourcec-only-verify.com',
  ]);
  return { ffSnapshot, scSnapshot };
}

function baseDnsResult(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return {
    domain: 'alpha-verify.com',
    dnsStatus: 'ok',
    hasMx: true,
    mxRecords: [{ exchange: 'mx.alpha-verify.com', priority: 10 }],
    mxHosts: ['mx.alpha-verify.com'],
    primaryMxHost: 'mx.alpha-verify.com',
    primaryMxIp: '192.0.2.10',
    primaryMxIps: ['192.0.2.10'],
    primaryMxIpStatus: 'ok',
    hasARecord: true,
    aRecordIps: ['192.0.2.10'],
    usedARecordFallback: false,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: true,
    hasDmarc: true,
    asnDatabaseAvailable: true,
    asnNumber: 24940,
    asnOrg: 'Hetzner Online GmbH',
    asnDatabaseBuildEpoch: 1_700_000_000_000,
    latencyMs: 4,
    errors: [],
    ...overrides,
  };
}

function dnsInspector(
  result: DnsInspectionResult | ((domain: string) => Promise<DnsInspectionResult> | DnsInspectionResult),
): VerificationDnsInspector & { inspectDomain: ReturnType<typeof vi.fn> } {
  const inspectDomain =
    typeof result === 'function'
      ? vi.fn(async (domain: string) => result(domain))
      : vi.fn(async () => result);
  return { inspectDomain };
}

function baseSmtpResult(overrides: Partial<SmtpProbeResult> = {}): SmtpProbeResult {
  return {
    status: 'catch_all',
    isCatchAll: true,
    domain: 'alpha-verify.com',
    primaryMxHost: 'mx.alpha-verify.com',
    smtpCode: 250,
    reason: 'rcpt_accepted',
    smtpReply: '250 2.1.5 Ok',
    errorCode: null,
    durationMs: 12,
    breakerOpen: false,
    attempted: true,
    ...overrides,
  };
}

function smtpExecutor(
  result: SmtpProbeResult,
): VerificationSmtpProbeExecutor & { probe: ReturnType<typeof vi.fn> } {
  return { probe: vi.fn(async () => result) };
}

function makeClock(start: number = T0): () => number {
  let current = start;
  return () => {
    current += 1;
    return current;
  };
}

function assessOptions(overrides: Partial<CandidateAssessmentOptions> = {}): CandidateAssessmentOptions {
  return {
    store,
    dns: dnsInspector(baseDnsResult()),
    clock: makeClock(),
    ...overrides,
  };
}

function select(overrides: Partial<Parameters<typeof selectVerificationCandidates>[0]> = {}) {
  return selectVerificationCandidates({
    store,
    limit: 100,
    ...overrides,
  });
}

function candidateFor(hostname: string): VerificationCandidate {
  const candidate = select().candidates.find((entry) => entry.canonicalHostname === hostname);
  if (!candidate) throw new Error(`fixture candidate missing: ${hostname}`);
  return candidate;
}

function makeAssessmentRecord(overrides: Partial<DomainAssessmentRecord> = {}): DomainAssessmentRecord {
  const completedAt = overrides.completedAt === undefined ? T0 + 100 : overrides.completedAt;
  return {
    assessmentId: randomUUID(),
    canonicalHostname: 'fresh-verify.com',
    registrableDomain: 'fresh-verify.com',
    sourceIds: [FAKEFILTER_SOURCE_ID],
    sourceSnapshotIds: ['snapshot-test-1'],
    sourceRefs: [
      {
        sourceId: FAKEFILTER_SOURCE_ID,
        sourceName: 'FakeFilter (offline JSON v2 artifact)',
        role: 'PRIMARY_EVIDENCE_FEED',
        qualification: 'QUALIFIED',
        snapshotId: 'snapshot-test-1',
        snapshotRetrievedAt: T0,
        artifactSha256: 'a'.repeat(64),
        sourceFirstSeen: FF_FIRST,
        sourceLastSeen: FF_LAST,
        lineageState: 'POTENTIAL_CORRELATION',
      },
    ],
    lineageState: 'POTENTIAL_CORRELATION',
    createdAt: T0,
    completedAt,
    success: true,
    dnsStatus: 'ok',
    hasMx: true,
    nullMx: false,
    usedARecordFallback: false,
    primaryMxHost: 'mx.fresh-verify.com',
    primaryMxIp: '192.0.2.10',
    hasSpf: true,
    hasDmarc: true,
    mxHosts: ['mx.fresh-verify.com'],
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
    policyVersion: 'dess-intel-assess-policy/1',
    implementationVersion: 'dess-intel-verify/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: null,
    failureMessage: null,
    ...overrides,
  };
}

function enforcementCounts(databasePath: string): Record<string, number> {
  const db = inspectDatabase(databasePath);
  try {
    const counts: Record<string, number> = {};
    for (const table of [
      'blocked_domains',
      'allowed_domains',
      'blocked_mx_hosts',
      'blocked_mx_ips',
      'temporary_restrictions',
      'domain_intelligence',
      'velocity_domain_observations',
      'velocity_mxip_observations',
      'verification_logs',
    ]) {
      const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
      counts[table] = row.n;
    }
    return counts;
  } finally {
    db.close();
  }
}

/* ------------------------------------------------------------------ */
/* A. Candidate selection (§3)                                         */
/* ------------------------------------------------------------------ */

describe('Phase 6C — candidate selection (§3)', () => {
  it('selects FakeFilter candidates only from its latest activated snapshot', async () => {
    const { ffSnapshot } = await importBothSources();
    const result = select({ sourceIds: [FAKEFILTER_SOURCE_ID] });

    expect(result.selectedCount).toBe(6);
    expect(result.candidates.map((entry) => entry.canonicalHostname)).toEqual([
      'alpha-verify.com',
      'beta-verify.com',
      'child.parent-verify.com',
      'mail.alpha-verify.com',
      'parent-verify.com',
      'shared-verify.com',
    ]);
    for (const candidate of result.candidates) {
      expect(candidate.sourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
      expect(candidate.sourceSnapshotIds).toEqual([ffSnapshot]);
      expect(candidate.sourceRefs).toHaveLength(1);
      expect(candidate.sourceRefs[0]).toMatchObject({
        sourceId: FAKEFILTER_SOURCE_ID,
        role: 'PRIMARY_EVIDENCE_FEED',
        qualification: 'QUALIFIED',
        snapshotId: ffSnapshot,
        snapshotRetrievedAt: T0,
        sourceFirstSeen: FF_FIRST,
        sourceLastSeen: FF_LAST,
        lineageState: 'POTENTIAL_CORRELATION',
      });
    }
    expect(result.sources[0]).toMatchObject({
      sourceId: FAKEFILTER_SOURCE_ID,
      activeSnapshotId: ffSnapshot,
      currentEvidenceCount: 6,
      inconsistentEvidenceCount: 0,
    });
  });

  it('selects Source C candidates as supporting-only evidence with no invented timestamps', async () => {
    const { scSnapshot } = await importBothSources();
    const result = select({ sourceIds: [SOURCEC_SOURCE_ID] });

    expect(result.candidates.map((entry) => entry.canonicalHostname)).toEqual([
      'alpha-verify.com',
      'shared-verify.com',
      'sourcec-only-verify.com',
    ]);
    for (const candidate of result.candidates) {
      expect(candidate.sourceIds).toEqual([SOURCEC_SOURCE_ID]);
      expect(candidate.sourceSnapshotIds).toEqual([scSnapshot]);
      expect(candidate.sourceRefs[0]).toMatchObject({
        sourceId: SOURCEC_SOURCE_ID,
        role: 'SUPPORTING_ONLY_FEED',
        qualification: 'SUPPORTING_ONLY',
        snapshotId: scSnapshot,
        sourceFirstSeen: null,
        sourceLastSeen: null,
        lineageState: 'POTENTIAL_CORRELATION',
      });
    }
    expect(result.sources[0]).toMatchObject({
      sourceId: SOURCEC_SOURCE_ID,
      role: 'SUPPORTING_ONLY_FEED',
      qualification: 'SUPPORTING_ONLY',
      activeSnapshotId: scSnapshot,
      currentEvidenceCount: 3,
    });
  });

  it('groups both-source overlap on the exact hostname and preserves every source reference', async () => {
    const { ffSnapshot, scSnapshot } = await importBothSources();
    const result = select();
    const shared = result.candidates.find((entry) => entry.canonicalHostname === 'shared-verify.com');

    expect(shared).toBeDefined();
    expect(shared?.sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(shared?.sourceSnapshotIds).toEqual([ffSnapshot, scSnapshot]);
    expect(shared?.sourceRefs.map((ref) => ref.sourceId)).toEqual([
      FAKEFILTER_SOURCE_ID,
      SOURCEC_SOURCE_ID,
    ]);
    expect(shared?.sourceRefs.map((ref) => ref.role)).toEqual([
      'PRIMARY_EVIDENCE_FEED',
      'SUPPORTING_ONLY_FEED',
    ]);
    /* Two feeds are NOT two independent confirmations. */
    expect(shared?.lineageState).toBe('POTENTIAL_CORRELATION');
    expect(shared?.registrableDomain).toBe('shared-verify.com');
  });

  it('selects one exact hostname without collapsing or inheriting parent/child claims', async () => {
    await importBothSources();
    const exact = select({ domain: 'mail.alpha-verify.com' });
    expect(exact.selectedCount).toBe(1);
    expect(exact.domain).toBe('mail.alpha-verify.com');
    expect(exact.candidates[0].canonicalHostname).toBe('mail.alpha-verify.com');
    expect(exact.candidates[0].registrableDomain).toBe('alpha-verify.com');
    expect(exact.candidates[0].sourceIds).toEqual([FAKEFILTER_SOURCE_ID]);

    const parent = select({ domain: 'alpha-verify.com' });
    expect(parent.selectedCount).toBe(1);
    expect(parent.candidates[0].sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(parent.candidates[0].canonicalHostname).not.toBe('mail.alpha-verify.com');
  });

  it('keeps parent and child hostnames as separate candidates', async () => {
    await importBothSources();
    const result = select({ domain: 'parent-verify.com' });
    expect(result.candidates.map((entry) => entry.canonicalHostname)).toEqual(['parent-verify.com']);

    const all = select();
    expect(all.candidates.map((entry) => entry.canonicalHostname)).toContain('child.parent-verify.com');
    expect(all.candidates.map((entry) => entry.canonicalHostname)).toContain('parent-verify.com');
    expect(
      all.candidates.filter((entry) =>
        ['child.parent-verify.com', 'parent-verify.com'].includes(entry.canonicalHostname),
      ),
    ).toHaveLength(2);
  });

  it('excludes withdrawn entries from active candidates while retaining history', async () => {
    const first = await importFakeFilter({
      'withdrawn-verify.com': { hosts: ['withdrawn-verify.com'] },
      'keep-verify.com': { hosts: ['keep-verify.com'] },
    });
    expect(first).not.toBeNull();

    await importFakeFilter({ 'keep-verify.com': { hosts: ['keep-verify.com'] } }, T0 + 1000);

    const result = select({ sourceIds: [FAKEFILTER_SOURCE_ID] });
    const hostnames = result.candidates.map((entry) => entry.canonicalHostname);
    expect(hostnames).toEqual(['keep-verify.com']);
    expect(hostnames).not.toContain('withdrawn-verify.com');

    const history = store.getDomainSourceEvidence('withdrawn-verify.com');
    expect(history.length).toBeGreaterThan(0);
    expect(history.at(-1)).toMatchObject({ presentInCurrent: false });
  });

  it('applies a bounded batch and reports truncation explicitly', async () => {
    await importBothSources();
    const result = select({ limit: 2 });
    expect(result.availableCount).toBeGreaterThan(2);
    expect(result.selectedCount).toBe(2);
    expect(result.truncatedCount).toBe(result.availableCount - 2);
    expect(result.candidates.map((entry) => entry.canonicalHostname)).toEqual([
      'alpha-verify.com',
      'beta-verify.com',
    ]);
  });

  it('preserves UNKNOWN lineage exactly when the ledger records it', async () => {
    store.activateSourceSnapshot({
      snapshotId: 'unknown-lineage-snapshot',
      sourceId: FAKEFILTER_SOURCE_ID,
      retrievedAt: T0,
      artifactSha256: 'b'.repeat(64),
      artifactBytes: 10,
      parsedCount: 1,
      acceptedCount: 1,
      rejectedCount: 0,
      duplicateCount: 0,
      sourceGeneratedAt: FF_T,
      parserVersion: 'test',
      importerVersion: 'test',
      entries: [
        {
          canonicalHostname: 'unknown-verify.com',
          registrableDomain: 'unknown-verify.com',
          entryKind: 'root_domain',
          sourceFirstSeen: null,
          sourceLastSeen: null,
          providers: null,
        },
      ],
      observedAt: T0,
      lineageState: 'UNKNOWN',
    });
    const candidate = select({ sourceIds: [FAKEFILTER_SOURCE_ID] }).candidates[0];
    expect(candidate.lineageState).toBe('UNKNOWN');
    expect(candidate.sourceRefs[0].lineageState).toBe('UNKNOWN');
  });

  it('reports a source with no activated snapshot instead of inventing candidates', () => {
    const result = select();
    expect(result.selectedCount).toBe(0);
    expect(result.sources.map((source) => source.activeSnapshotId)).toEqual([null, null]);
  });

  it('rejects unknown sources, invalid limits and invalid exact hostnames', () => {
    expect(() => select({ sourceIds: ['DESS-SRC-999' as never] })).toThrow(VerificationUsageError);
    expect(() => select({ limit: 0 })).toThrow(VerificationUsageError);
    expect(() => select({ limit: 501 })).toThrow(VerificationUsageError);
    expect(() => select({ domain: '*.example.com' })).toThrow(VerificationUsageError);
  });
});

/* ------------------------------------------------------------------ */
/* B. DNS / MX / ASN observations (§4)                                 */
/* ------------------------------------------------------------------ */

describe('Phase 6C — DNS/MX/ASN observations (§4)', () => {
  it('records valid MX, routing host/IP, SPF, DMARC and existing ASN metadata', async () => {
    await importBothSources();
    const candidate = candidateFor('alpha-verify.com');
    const result = await assessCandidate(candidate, assessOptions());

    expect(result.persisted).toBe(true);
    expect(result.success).toBe(true);
    const record = result.assessment;
    expect(record).not.toBeNull();
    expect(record).toMatchObject({
      canonicalHostname: 'alpha-verify.com',
      registrableDomain: 'alpha-verify.com',
      dnsStatus: 'ok',
      hasMx: true,
      nullMx: false,
      usedARecordFallback: false,
      primaryMxHost: 'mx.alpha-verify.com',
      primaryMxIp: '192.0.2.10',
      hasSpf: true,
      hasDmarc: true,
      asnDatabaseAvailable: true,
      asnNumber: 24940,
      asnOrg: 'Hetzner Online GmbH',
      asnDatabaseBuildEpoch: 1_700_000_000_000,
      classificationState: 'NOT_CLASSIFIED',
    });
    expect(record?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
    expect(record?.mxHosts).toEqual(['mx.alpha-verify.com']);
    expect(record?.aRecordIps).toEqual(['192.0.2.10']);
  });

  it('treats the A-record fallback as the SAME mail-infrastructure family (single outcome)', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            hasMx: false,
            mxRecords: [],
            mxHosts: [],
            primaryMxHost: 'alpha-verify.com',
            usedARecordFallback: true,
            hasARecord: true,
            aRecordIps: ['192.0.2.11'],
            primaryMxIp: '192.0.2.11',
          }),
        ),
      }),
    );
    expect(result.assessment?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
    expect(result.assessment?.usedARecordFallback).toBe(true);
    expect(result.assessment?.outcomes.filter((o) => o === 'MAIL_INFRASTRUCTURE_PRESENT')).toHaveLength(1);
  });

  it('records Null MX distinctly from ordinary mail presence', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            hasMx: false,
            nullMx: true,
            mxRecords: [{ exchange: '.', priority: 0 }],
            mxHosts: [],
            primaryMxHost: null,
            primaryMxIp: null,
            asnDatabaseAvailable: false,
            asnNumber: null,
            asnOrg: null,
            asnDatabaseBuildEpoch: null,
          }),
        ),
      }),
    );
    expect(result.assessment?.outcomes).toEqual(['NULL_MX']);
    expect(result.assessment?.nullMx).toBe(true);
    expect(result.assessment?.dnsStatus).toBe('ok');
  });

  it('records definitive absence of MX and A records as NO_CURRENT_MAIL_INFRASTRUCTURE', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            hasMx: false,
            mxRecords: [],
            mxHosts: [],
            primaryMxHost: null,
            primaryMxIp: null,
            hasARecord: false,
            aRecordIps: [],
            usedARecordFallback: false,
            noMailInfrastructure: true,
            hasSpf: false,
            hasDmarc: false,
            asnDatabaseAvailable: false,
            asnNumber: null,
            asnOrg: null,
            asnDatabaseBuildEpoch: null,
          }),
        ),
      }),
    );
    expect(result.assessment?.outcomes).toEqual(['NO_CURRENT_MAIL_INFRASTRUCTURE']);
    expect(result.assessment?.hasMx).toBe(false);
    /* The derived noMailInfrastructure flag is represented by the outcome;
     * the persisted row deliberately stores only the underlying MX/A facts. */
    expect(Object.keys(result.assessment ?? {})).not.toContain('noMailInfrastructure');
  });

  it('never converts resolver timeouts into absence (degraded → PARTIALLY_OBSERVED)', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            dnsStatus: 'degraded',
            hasMx: null,
            mxRecords: [],
            mxHosts: [],
            primaryMxHost: null,
            primaryMxIp: null,
            hasARecord: null,
            aRecordIps: [],
            usedARecordFallback: false,
            nullMx: null,
            noMailInfrastructure: null,
            hasSpf: null,
            hasDmarc: false,
            asnNumber: null,
            asnOrg: null,
            errors: ['mx: ETIMEOUT — resolver deadline expired'],
          }),
        ),
      }),
    );
    expect(result.assessment?.dnsStatus).toBe('degraded');
    expect(result.assessment?.hasMx).toBeNull();
    expect(result.assessment?.nullMx).toBeNull();
    expect(result.assessment?.outcomes).toEqual(['PARTIALLY_OBSERVED']);
    expect(result.assessment?.outcomes).not.toContain('NO_CURRENT_MAIL_INFRASTRUCTURE');
    expect(result.assessment?.componentErrors).toContain('mx: ETIMEOUT — resolver deadline expired');
  });

  it('records unavailable DNS as DNS_UNAVAILABLE with no fabricated records', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            dnsStatus: 'unavailable',
            hasMx: null,
            mxRecords: [],
            mxHosts: [],
            primaryMxHost: null,
            primaryMxIp: null,
            primaryMxIpStatus: null,
            hasARecord: null,
            aRecordIps: [],
            nullMx: null,
            noMailInfrastructure: null,
            hasSpf: null,
            hasDmarc: null,
            asnDatabaseAvailable: false,
            asnNumber: null,
            asnOrg: null,
            asnDatabaseBuildEpoch: null,
            errors: ['mx: ESERVFAIL — nameserver failure'],
          }),
        ),
      }),
    );
    expect(result.assessment?.outcomes).toEqual(['DNS_UNAVAILABLE']);
    expect(result.assessment?.mxHosts).toEqual([]);
    expect(result.assessment?.aRecordIps).toEqual([]);
    expect(result.assessment?.primaryMxHost).toBeNull();
    expect(result.assessment?.asnNumber).toBeNull();
  });

  it('records unavailable ASN evidence without inventing values or a risk registry', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: dnsInspector(
          baseDnsResult({
            asnDatabaseAvailable: false,
            asnNumber: null,
            asnOrg: null,
            asnDatabaseBuildEpoch: null,
            errors: ['asn: GeoLite2-ASN.mmdb unavailable — ASN lookup skipped (non-fatal)'],
          }),
        ),
      }),
    );
    expect(result.assessment).toMatchObject({
      asnDatabaseAvailable: false,
      asnNumber: null,
      asnOrg: null,
      asnDatabaseBuildEpoch: null,
    });
    expect(result.assessment?.componentErrors.join(' ')).not.toMatch(/risk/i);
    expect(result.assessment?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
  });

  it('uses the REAL DnsIntel engine and degrades safely on a corrupt MMDB', async () => {
    const corruptMmdb = join(tempDir, 'corrupt.mmdb');
    writeFileSync(corruptMmdb, 'not an mmdb');
    const resolver = {
      resolveMx: (_name: string, callback: (err: NodeJS.ErrnoException | null, records: unknown[]) => void) =>
        callback(null, [{ exchange: 'mx.alpha-verify.com', priority: 10 }]),
      resolve4: (_name: string, callback: (err: NodeJS.ErrnoException | null, records: string[]) => void) =>
        callback(null, ['192.0.2.10']),
      resolveTxt: (name: string, callback: (err: NodeJS.ErrnoException | null, records: string[][]) => void) =>
        callback(null, name.startsWith('_dmarc.') ? [['v=DMARC1; p=none']] : [['v=spf1 -all']]),
      cancel: () => undefined,
    };
    const engine = new DnsIntel({ mmdbPath: corruptMmdb, resolverFactory: () => resolver });
    try {
      await importBothSources();
      const result = await assessCandidate(
        candidateFor('alpha-verify.com'),
        assessOptions({ dns: engine }),
      );
      expect(result.assessment).toMatchObject({
        dnsStatus: 'ok',
        hasMx: true,
        primaryMxHost: 'mx.alpha-verify.com',
        asnDatabaseAvailable: false,
        asnNumber: null,
        asnOrg: null,
        asnDatabaseBuildEpoch: null,
      });
      expect(result.assessment?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
    } finally {
      engine.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* C. Optional SMTP (§4)                                               */
/* ------------------------------------------------------------------ */

describe('Phase 6C — optional SMTP behavior and safeguards (§4)', () => {
  it('is disabled by default: no prober call, no SMTP fields, no SMTP outcome', async () => {
    await importBothSources();
    const prober = smtpExecutor(baseSmtpResult());
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({ smtp: prober }),
    );

    expect(prober.probe).not.toHaveBeenCalled();
    expect(result.assessment).toMatchObject({
      smtpOptIn: false,
      smtpAttempted: false,
      smtpStatus: null,
      smtpCatchAll: null,
    });
    expect(result.assessment?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
  });

  it('probes only with explicit opt-in + valid HELO and targets the registrable domain/MX only', async () => {
    await importBothSources();
    const prober = smtpExecutor(baseSmtpResult());
    const result = await assessCandidate(
      candidateFor('mail.alpha-verify.com'),
      assessOptions({
        smtp: prober,
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
      }),
    );

    expect(prober.probe).toHaveBeenCalledTimes(1);
    const target = prober.probe.mock.calls[0][0] as Record<string, unknown>;
    expect(Object.keys(target).sort()).toEqual(['domain', 'primaryMxHost']);
    expect(target).toEqual({
      domain: 'alpha-verify.com',
      primaryMxHost: 'mx.alpha-verify.com',
    });
    expect(JSON.stringify(target)).not.toContain('@');
    expect(JSON.stringify(target)).not.toContain('person@');
    expect(result.assessment).toMatchObject({
      smtpOptIn: true,
      smtpAttempted: true,
      smtpStatus: 'catch_all',
      smtpReason: 'rcpt_accepted',
      smtpCode: 250,
      smtpCatchAll: true,
    });
    expect(result.assessment?.outcomes).toEqual([
      'MAIL_INFRASTRUCTURE_PRESENT',
      'SMTP_CATCH_ALL_CONFIRMED',
    ]);
  });

  it('rejects invalid HELO safely before any probe or persistence', async () => {
    await importBothSources();
    const prober = smtpExecutor(baseSmtpResult());
    const before = store.listDomainAssessmentsForHostname('alpha-verify.com');

    await expect(
      assessCandidate(
        candidateFor('alpha-verify.com'),
        assessOptions({ smtp: prober, smtpProbe: true, smtpHeloDomain: 'localhost' }),
      ),
    ).rejects.toBeInstanceOf(VerificationUsageError);

    expect(prober.probe).not.toHaveBeenCalled();
    expect(store.listDomainAssessmentsForHostname('alpha-verify.com')).toHaveLength(before.length);
  });

  it('rejects opt-in without an available prober', async () => {
    await importBothSources();
    await expect(
      assessCandidate(
        candidateFor('alpha-verify.com'),
        assessOptions({ smtpProbe: true, smtpHeloDomain: 'verify.dess.example.com' }),
      ),
    ).rejects.toBeInstanceOf(VerificationUsageError);
  });

  it('keeps a confirmed catch-all as supporting evidence, never a classification', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        smtp: smtpExecutor(baseSmtpResult()),
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
        dns: dnsInspector(
          baseDnsResult({ asnNumber: 64500, asnOrg: 'Risk-Looking Hosting LLC' }),
        ),
      }),
    );
    expect(result.assessment?.outcomes).toContain('SMTP_CATCH_ALL_CONFIRMED');
    expect(result.assessment?.outcomes).toContain('MAIL_INFRASTRUCTURE_PRESENT');
    expect(result.assessment?.classificationState).toBe('NOT_CLASSIFIED');
    expect(result.assessment?.outcomes).not.toContain('ASSESSMENT_FAILED');
    expect(Object.keys(result.assessment ?? {})).not.toContain('isDisposable');
  });

  it('records an unavailable SMTP result as inconclusive, not as a rejection', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        smtp: smtpExecutor(
          baseSmtpResult({
            status: 'unavailable',
            isCatchAll: null,
            smtpCode: null,
            reason: 'connect_timeout',
            smtpReply: null,
            errorCode: 'ETIMEDOUT',
            attempted: true,
          }),
        ),
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
      }),
    );
    expect(result.assessment?.outcomes).toEqual([
      'MAIL_INFRASTRUCTURE_PRESENT',
      'SMTP_UNAVAILABLE',
    ]);
    expect(result.assessment?.outcomes).not.toContain('SMTP_NOT_CONFIRMED');
  });

  it('records a definitive recipient rejection as SMTP_NOT_CONFIRMED', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        smtp: smtpExecutor(
          baseSmtpResult({
            status: 'rejected',
            isCatchAll: false,
            smtpCode: 550,
            reason: 'rcpt_rejected',
            smtpReply: '550 5.1.1 User unknown',
          }),
        ),
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
      }),
    );
    expect(result.assessment?.outcomes).toEqual([
      'MAIL_INFRASTRUCTURE_PRESENT',
      'SMTP_NOT_CONFIRMED',
    ]);
  });

  it('skips SMTP safely when no MX host exists (no socket, no fabricated catch-all)', async () => {
    await importBothSources();
    const prober = smtpExecutor(
      baseSmtpResult({
        status: 'skipped',
        isCatchAll: null,
        smtpCode: null,
        reason: 'missing_primary_mx',
        smtpReply: null,
        errorCode: null,
        durationMs: 0,
        attempted: false,
      }),
    );
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        smtp: prober,
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
        dns: dnsInspector(
          baseDnsResult({
            hasMx: false,
            mxRecords: [],
            mxHosts: [],
            primaryMxHost: null,
            primaryMxIp: null,
            hasARecord: false,
            aRecordIps: [],
            noMailInfrastructure: true,
          }),
        ),
      }),
    );
    expect(prober.probe).toHaveBeenCalledWith({
      domain: 'alpha-verify.com',
      primaryMxHost: null,
    });
    expect(result.assessment).toMatchObject({
      smtpAttempted: false,
      smtpStatus: 'skipped',
      smtpReason: 'missing_primary_mx',
      smtpCatchAll: null,
      smtpDurationMs: null,
    });
    expect(result.assessment?.outcomes).toEqual([
      'NO_CURRENT_MAIL_INFRASTRUCTURE',
      'SMTP_UNAVAILABLE',
    ]);
  });
});

/* ------------------------------------------------------------------ */
/* D. Persistence, append-only history and failure honesty (§7)        */
/* ------------------------------------------------------------------ */

describe('Phase 6C — assessment persistence, history and failure honesty (§7)', () => {
  it('persists a completed assessment and exposes it by id and exact hostname', async () => {
    await importBothSources();
    const result = await assessCandidate(candidateFor('alpha-verify.com'), assessOptions());

    const byId = store.getDomainAssessment(result.assessmentId);
    expect(byId).toEqual(result.assessment);
    expect(store.getLatestDomainAssessment('alpha-verify.com')).toEqual(result.assessment);
    expect(store.listDomainAssessmentsForHostname('alpha-verify.com')).toHaveLength(1);
    expect(store.listDomainAssessmentsForHostname('alpha-verify.com')[0].classificationState).toBe(
      'NOT_CLASSIFIED',
    );
  });

  it('is append-only: reassessment inserts a new row and retains the earlier one', async () => {
    await importBothSources();
    const candidate = candidateFor('alpha-verify.com');
    const first = await assessCandidate(candidate, assessOptions({ clock: makeClock(T0) }));
    const second = await assessCandidate(candidate, assessOptions({ clock: makeClock(T0 + HOUR) }));

    expect(first.assessmentId).not.toBe(second.assessmentId);
    const history = store.listDomainAssessmentsForHostname('alpha-verify.com');
    expect(history).toHaveLength(2);
    expect(history.map((entry) => entry.assessmentId)).toEqual([
      second.assessmentId,
      first.assessmentId,
    ]);
    expect(store.getDomainAssessment(first.assessmentId)).not.toBeNull();
  });

  it('does not promote a component failure to a successful assessment (DNS throw)', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        dns: { inspectDomain: vi.fn(async () => Promise.reject(new Error('simulated DNS crash'))) },
      }),
    );
    expect(result.persisted).toBe(true);
    expect(result.success).toBe(false);
    expect(result.assessment).toMatchObject({
      success: false,
      dnsStatus: 'unavailable',
      failureCode: 'DNS_COMPONENT_FAILED',
      classificationState: 'NOT_CLASSIFIED',
    });
    expect(result.assessment?.outcomes).toEqual(['ASSESSMENT_FAILED']);
    expect(result.assessment?.failureMessage).toContain('simulated DNS crash');
    expect(result.assessment?.componentErrors.join('\n')).not.toContain('\n');
  });

  it('retains valid DNS observations while recording an SMTP component failure honestly', async () => {
    await importBothSources();
    const result = await assessCandidate(
      candidateFor('alpha-verify.com'),
      assessOptions({
        smtp: { probe: vi.fn(async () => Promise.reject(new Error('simulated SMTP crash'))) },
        smtpProbe: true,
        smtpHeloDomain: 'verify.dess.example.com',
      }),
    );
    expect(result.success).toBe(false);
    expect(result.assessment).toMatchObject({
      success: false,
      dnsStatus: 'ok',
      hasMx: true,
      primaryMxHost: 'mx.alpha-verify.com',
      smtpOptIn: true,
      smtpAttempted: false,
      failureCode: 'SMTP_COMPONENT_FAILED',
    });
    expect(result.assessment?.outcomes).toEqual([
      'MAIL_INFRASTRUCTURE_PRESENT',
      'SMTP_UNAVAILABLE',
      'ASSESSMENT_FAILED',
    ]);
  });

  it('survives restart and is visible across store instances', async () => {
    await importBothSources();
    const result = await assessCandidate(candidateFor('alpha-verify.com'), assessOptions());

    store.close();
    store = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
    expect(store.getDomainAssessment(result.assessmentId)).toEqual(result.assessment);

    const second = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
    try {
      expect(second.getLatestDomainAssessment('alpha-verify.com')?.assessmentId).toBe(
        result.assessmentId,
      );
    } finally {
      second.close();
    }
  });

  it('keeps one domain failure from destroying earlier batch history', async () => {
    await importBothSources();
    const selection = select({ limit: 3 });
    const report = await runAssessmentBatch(selection.candidates, {
      store,
      dns: dnsInspector((domain) => {
        if (domain === selection.candidates[1].canonicalHostname) {
          return Promise.reject(new Error('simulated second-domain failure'));
        }
        return baseDnsResult({ domain });
      }),
      clock: makeClock(),
      concurrency: 1,
    });

    expect(report.attempted).toBe(3);
    expect(report.failed).toBe(1);
    expect(report.succeeded).toBe(2);
    for (const result of report.results) {
      expect(store.getDomainAssessment(result.assessmentId)).not.toBeNull();
    }
  });

  it('rejects invalid assessment records at the persistence boundary', async () => {
    const invalidSuccess = makeAssessmentRecord({
      success: true,
      outcomes: ['MAIL_INFRASTRUCTURE_PRESENT', 'ASSESSMENT_FAILED'],
    });
    expect(() => store.recordDomainAssessment(invalidSuccess)).toThrow(/ASSESSMENT_FAILED/);

    const invalidFailure = makeAssessmentRecord({
      success: false,
      outcomes: ['MAIL_INFRASTRUCTURE_PRESENT'],
      failureCode: null,
      failureMessage: null,
    });
    expect(() => store.recordDomainAssessment(invalidFailure)).toThrow(/ASSESSMENT_FAILED/);

    const invalidSmtp = makeAssessmentRecord({
      smtpAttempted: true,
      smtpOptIn: false,
      smtpStatus: 'catch_all',
      smtpCatchAll: true,
    });
    expect(() => store.recordDomainAssessment(invalidSmtp)).toThrow(/opt-in/);
  });

  it('stores no cleartext email address anywhere in an assessment row', async () => {
    await importBothSources();
    await assessCandidate(candidateFor('alpha-verify.com'), assessOptions());

    const db = inspectDatabase(dbPath);
    try {
      const rows = db.prepare('SELECT * FROM domain_assessments').all();
      const serialized = JSON.stringify(rows);
      expect(serialized).not.toContain('@');
      expect(serialized).not.toContain('person@');
      expect(serialized).not.toContain('user@');
    } finally {
      db.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* E. Freshness and reassessment (§8)                                  */
/* ------------------------------------------------------------------ */

describe('Phase 6C — assessment freshness indicator (§8)', () => {
  it('computes FRESH/STALE/NEVER_ASSESSED/FAILED at the documented 24 h boundary', () => {
    const now = T0 + 100 * HOUR;
    const exactlyFresh = makeAssessmentRecord({
      assessmentId: 'fresh-boundary',
      completedAt: now - DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
    });
    store.recordDomainAssessment(exactlyFresh);
    expect(store.getDomainAssessmentFreshness('fresh-verify.com', { nowMs: now }).state).toBe('FRESH');

    const stale = makeAssessmentRecord({
      assessmentId: 'stale-boundary',
      canonicalHostname: 'stale-verify.com',
      registrableDomain: 'stale-verify.com',
      completedAt: now - DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS - 1,
    });
    store.recordDomainAssessment(stale);
    expect(store.getDomainAssessmentFreshness('stale-verify.com', { nowMs: now }).state).toBe('STALE');

    expect(store.getDomainAssessmentFreshness('never-verify.com', { nowMs: now })).toMatchObject({
      state: 'NEVER_ASSESSED',
      lastAttemptedAt: null,
      lastSuccessfulAssessmentId: null,
    });
  });

  it('reports FAILED for the latest failed attempt while retaining prior successful history', () => {
    const now = T0 + 100 * HOUR;
    const good = makeAssessmentRecord({
      assessmentId: 'prior-good',
      canonicalHostname: 'failed-verify.com',
      registrableDomain: 'failed-verify.com',
      createdAt: now - 2 * HOUR,
      completedAt: now - 2 * HOUR,
    });
    store.recordDomainAssessment(good);

    const failed = makeAssessmentRecord({
      assessmentId: 'latest-failed',
      canonicalHostname: 'failed-verify.com',
      registrableDomain: 'failed-verify.com',
      createdAt: now - HOUR,
      completedAt: now - HOUR,
      success: false,
      outcomes: ['ASSESSMENT_FAILED'],
      failureCode: 'DNS_COMPONENT_FAILED',
      failureMessage: 'simulated failure',
    });
    store.recordDomainAssessment(failed);

    expect(store.getDomainAssessmentFreshness('failed-verify.com', { nowMs: now })).toMatchObject({
      state: 'FAILED',
      lastAssessmentId: 'latest-failed',
      lastAssessmentSuccess: false,
      lastAttemptFailed: true,
      lastSuccessfulAssessmentId: 'prior-good',
      lastSuccessfulCompletedAt: now - 2 * HOUR,
      lastGoodAgeMs: 2 * HOUR,
    });
    /* Prior successful history is never erased. */
    expect(store.listDomainAssessmentsForHostname('failed-verify.com')).toHaveLength(2);
  });

  it('summarizes fresh/stale/failed hostnames operationally', () => {
    const now = T0 + 100 * HOUR;
    store.recordDomainAssessment(
      makeAssessmentRecord({
        assessmentId: 'summary-fresh',
        completedAt: now - HOUR,
      }),
    );
    store.recordDomainAssessment(
      makeAssessmentRecord({
        assessmentId: 'summary-stale',
        canonicalHostname: 'stale-summary-verify.com',
        registrableDomain: 'stale-summary-verify.com',
        completedAt: now - 30 * HOUR,
      }),
    );
    store.recordDomainAssessment(
      makeAssessmentRecord({
        assessmentId: 'summary-failed',
        canonicalHostname: 'failed-summary-verify.com',
        registrableDomain: 'failed-summary-verify.com',
        completedAt: now - HOUR,
        success: false,
        outcomes: ['ASSESSMENT_FAILED'],
        failureCode: 'DNS_COMPONENT_FAILED',
        failureMessage: 'simulated failure',
      }),
    );

    expect(store.getDomainAssessmentStatusSummary({ nowMs: now })).toMatchObject({
      totalAssessments: 3,
      successfulAssessments: 2,
      failedAssessments: 1,
      assessedHostnames: 3,
      fresh: 1,
      stale: 1,
      failed: 1,
      windowMs: DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS,
    });
  });
});

/* ------------------------------------------------------------------ */
/* F. Provenance (§6)                                                  */
/* ------------------------------------------------------------------ */

describe('Phase 6C — provenance model (§6)', () => {
  it('keeps imported source claims distinct from DESS-owned observations and timestamps', async () => {
    const { ffSnapshot } = await importBothSources();
    /* beta-verify.com is listed only by FakeFilter, so its claim provenance is
     * exactly one imported source snapshot (no overlap with Source C). */
    const candidate = candidateFor('beta-verify.com');
    const result = await assessCandidate(candidate, assessOptions({ dns: dnsInspector(baseDnsResult({ domain: 'beta-verify.com' })) }));

    const record = result.assessment;
    expect(record).not.toBeNull();
    expect(record?.sourceSnapshotIds).toEqual([ffSnapshot]);
    expect(record?.sourceRefs[0]).toMatchObject({
      sourceId: FAKEFILTER_SOURCE_ID,
      snapshotId: ffSnapshot,
      snapshotRetrievedAt: T0,
      sourceFirstSeen: FF_FIRST,
      sourceLastSeen: FF_LAST,
    });
    /* RAW source epoch seconds are never converted into DESS milliseconds. */
    expect(record?.sourceRefs[0].sourceFirstSeen).toBe(FF_FIRST);
    expect(record?.sourceRefs[0].snapshotRetrievedAt).toBe(T0);
    expect(record?.createdAt).toBeGreaterThanOrEqual(T0);
    expect(record?.completedAt).toBeGreaterThanOrEqual(record?.createdAt ?? 0);

    const imported = store.getDomainSourceEvidence('beta-verify.com');
    expect(imported.some((entry) => entry.snapshotId === ffSnapshot)).toBe(true);
    /* The assessment is a separate table/row, not a mutation of source history. */
    expect(store.getDomainAssessment(result.assessmentId)?.assessmentId).not.toBe(
      imported[0].id.toString(),
    );
  });

  it('never mutates imported source snapshots or evidence history', async () => {
    await importBothSources();
    const candidate = candidateFor('shared-verify.com');
    const evidenceBefore = store.getDomainSourceEvidence('shared-verify.com');
    const fakeFilterSnapshotsBefore = store.listSourceSnapshots(FAKEFILTER_SOURCE_ID, 10);
    const sourceCSnapshotsBefore = store.listSourceSnapshots(SOURCEC_SOURCE_ID, 10);

    await assessCandidate(
      candidate,
      assessOptions({ dns: dnsInspector(baseDnsResult({ domain: 'shared-verify.com' })) }),
    );

    /* The assessment is a NEW table row; imported claims remain byte-for-byte
     * unchanged and both source ledgers keep their existing snapshot history. */
    expect(store.getDomainSourceEvidence('shared-verify.com')).toEqual(evidenceBefore);
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID, 10)).toEqual(fakeFilterSnapshotsBefore);
    expect(store.listSourceSnapshots(SOURCEC_SOURCE_ID, 10)).toEqual(sourceCSnapshotsBefore);
  });

  it('never counts two feeds as invented independent confirmations', async () => {
    await importBothSources();
    const shared = candidateFor('shared-verify.com');
    const result = await assessCandidate(shared, assessOptions());

    expect(result.assessment?.sourceIds).toHaveLength(2);
    expect(result.assessment?.sourceRefs).toHaveLength(2);
    expect(result.assessment?.lineageState).toBe('POTENTIAL_CORRELATION');
    expect(result.assessment?.outcomes).toEqual(['MAIL_INFRASTRUCTURE_PRESENT']);
    expect(result.assessment?.classificationState).toBe('NOT_CLASSIFIED');

    const db = inspectDatabase(dbPath);
    try {
      const columns = db
        .prepare("PRAGMA table_info('domain_assessments')")
        .all() as { name: string }[];
      expect(columns.map((column) => column.name)).not.toContain('is_disposable');
      expect(columns.map((column) => column.name)).not.toContain('confidence');
    } finally {
      db.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* G. Enforcement isolation (§11) — mandatory                          */
/* ------------------------------------------------------------------ */

describe('Phase 6C — enforcement isolation (§11)', () => {
  it('assessing a source-listed, MX-backed, catch-all domain with a risk-looking ASN changes nothing', async () => {
    await importBothSources();
    const before = enforcementCounts(dbPath);

    const report = await runAssessmentBatch(select().candidates, {
      store,
      dns: dnsInspector(
        baseDnsResult({
          asnNumber: 16276,
          asnOrg: 'OVH SAS',
          asnDatabaseAvailable: true,
        }),
      ),
      smtp: smtpExecutor(baseSmtpResult()),
      smtpProbe: true,
      smtpHeloDomain: 'verify.dess.example.com',
      clock: makeClock(),
      concurrency: 2,
    });

    expect(report.succeeded).toBe(report.attempted);
    expect(report.smtpCatchAllConfirmed).toBe(report.attempted);
    const after = enforcementCounts(dbPath);
    expect(after).toEqual(before);

    const db = inspectDatabase(dbPath);
    try {
      const outcome = db
        .prepare('SELECT classification_state FROM domain_assessments WHERE canonical_hostname = ?')
        .get('shared-verify.com') as { classification_state: string } | undefined;
      expect(outcome?.classification_state).toBe('NOT_CLASSIFIED');
      expect(
        (db.prepare('SELECT COUNT(*) AS n FROM domain_assessments').get() as { n: number }).n,
      ).toBe(report.attempted);
    } finally {
      db.close();
    }
  });

  it('does not change the verification outcome for an assessed domain', async () => {
    await importBothSources();
    const cleanDns = {
      inspectDomain: async (domain: string) =>
        baseDnsResult({
          domain,
          hasSpf: true,
          hasDmarc: true,
          asnNumber: null,
          asnOrg: null,
        }),
    };

    const shieldBefore = new EmailShield({ dbPath, dnsIntel: cleanDns, silentLogs: true });
    let before;
    try {
      before = await shieldBefore.verify('person@alpha-verify.com');
    } finally {
      shieldBefore.close();
    }

    await runAssessmentBatch(select({ domain: 'alpha-verify.com' }).candidates, {
      store,
      dns: dnsInspector(
        baseDnsResult({ asnNumber: 16276, asnOrg: 'OVH SAS' }),
      ),
      smtp: smtpExecutor(baseSmtpResult()),
      smtpProbe: true,
      smtpHeloDomain: 'verify.dess.example.com',
      clock: makeClock(),
    });

    const shieldAfter = new EmailShield({ dbPath, dnsIntel: cleanDns, silentLogs: true });
    let after;
    try {
      after = await shieldAfter.verify('second@alpha-verify.com');
    } finally {
      shieldAfter.close();
    }

    expect(after.outcome).toBe(before.outcome);
    expect(after.riskScore).toBe(before.riskScore);
    expect(after.blockReason).toBe(before.blockReason);
    expect(after.restriction).toBeNull();
    expect(after.outcome).not.toBe('CONFIRMED_DISPOSABLE');
  });

  it('keeps CONFIRMED_DISPOSABLE unreachable without an injected verified source', async () => {
    await importBothSources();
    await runAssessmentBatch(select().candidates, {
      store,
      dns: dnsInspector(baseDnsResult({ asnNumber: 16276, asnOrg: 'OVH SAS' })),
      smtp: smtpExecutor(baseSmtpResult()),
      smtpProbe: true,
      smtpHeloDomain: 'verify.dess.example.com',
      clock: makeClock(),
    });

    const shield = new EmailShield({
      dbPath,
      dnsIntel: {
        inspectDomain: async (domain: string) => baseDnsResult({ domain }),
      },
      silentLogs: true,
    });
    try {
      const result = await shield.verify('person@shared-verify.com');
      expect(result.outcome).not.toBe('CONFIRMED_DISPOSABLE');
      expect(result.restriction).toBeNull();
    } finally {
      shield.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* H. CLI argument contract (§9)                                       */
/* ------------------------------------------------------------------ */

describe('Phase 6C — verify:intel CLI arguments (§9)', () => {
  it('maps safe defaults and both sources', () => {
    const parsed = parseVerifyCliArgs([]);
    expect(parsed).toMatchObject({
      ok: true,
      sourceIds: [FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID],
      limit: 25,
      dryRun: false,
      smtpProbe: false,
      statusOnly: false,
      json: false,
    });
  });

  it('supports one source, one exact domain, bounded limit, dry-run, JSON and status', () => {
    expect(parseVerifyCliArgs(['--source', 'fakefilter']).sourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
    expect(parseVerifyCliArgs(['--source', 'sourcec']).sourceIds).toEqual([SOURCEC_SOURCE_ID]);
    expect(parseVerifyCliArgs(['--source', 'all']).sourceIds).toEqual([
      FAKEFILTER_SOURCE_ID,
      SOURCEC_SOURCE_ID,
    ]);
    expect(parseVerifyCliArgs(['--domain', 'mail.alpha-verify.com'])).toMatchObject({
      ok: true,
      domain: 'mail.alpha-verify.com',
      limit: 25,
    });
    expect(parseVerifyCliArgs(['--limit', '7']).limit).toBe(7);
    expect(parseVerifyCliArgs(['--dry-run']).dryRun).toBe(true);
    expect(parseVerifyCliArgs(['--json']).json).toBe(true);
    expect(parseVerifyCliArgs(['--status']).statusOnly).toBe(true);
    expect(parseVerifyCliArgs(['--status', '--domain', 'alpha-verify.com'])).toMatchObject({
      ok: true,
      statusOnly: true,
      domain: 'alpha-verify.com',
    });
  });

  it('accepts SMTP only with both explicit opt-in and a valid HELO', () => {
    const parsed = parseVerifyCliArgs([
      '--smtp-probe',
      '--helo',
      'verify.dess.example.com',
    ]);
    expect(parsed).toMatchObject({
      ok: true,
      smtpProbe: true,
      heloDomain: 'verify.dess.example.com',
    });
    expect(parseVerifyCliArgs(['--smtp-probe']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--smtp-probe', '--helo', 'localhost']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--helo', 'verify.dess.example.com']).ok).toBe(false);
    expect(
      parseVerifyCliArgs(['--dry-run', '--smtp-probe', '--helo', 'verify.dess.example.com']).ok,
    ).toBe(false);
  });

  it('rejects incompatible and invalid arguments', () => {
    expect(parseVerifyCliArgs(['--status', '--dry-run']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--status', '--limit', '2']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--status', '--source', 'fakefilter']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--domain', 'alpha-verify.com', '--limit', '2']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--limit', '0']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--limit', '501']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--limit', 'abc']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--source', 'unknown']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--domain', '*.example.com']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--unknown']).ok).toBe(false);
  });
});
