/**
 * [DESS] Phase 6G test suite — live exact-hostname intelligence precheck
 * (DESS_DECISIONS.md §8.23; DESS_INTELLIGENCE_SOURCES.md §14).
 *
 * Proves:
 *   - only EXACT canonical hostnames match (no parent/root/child/sibling
 *     inheritance, no wildcards, IDN input normalized once by the existing
 *     validator);
 *   - typed claim states preserve current/fresh, stale, degraded, withdrawn,
 *     never-listed and unavailable distinctions, including 72-hour boundary
 *     and inconsistent-ledger behavior;
 *   - a CURRENT_FRESH_CLAIM is the ONLY claim state that triggers the existing
 *     Phase-B investigation; it contributes ZERO risk points, never enables
 *     SMTP by itself, never creates restrictions and never changes the score or
 *     outcome vocabulary;
 *   - the public response boundary cannot leak source IDs, claim states,
 *     hostnames or internal precheck metadata;
 *   - precheck reads are bounded/indexed, write nothing, and stay consistent
 *     across independent LocalStore instances (no result cache);
 *   - the operator CLI is read-only and validates exact hostnames.
 *
 * Fully offline: local fixtures, real temp-dir SQLite, fake DNS/SMTP seams.
 */
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { LocalStore } from '../src/core/db/local-store';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import type { SmtpProbeResult, SmtpProbeStatus } from '../src/core/engine/smtp-prober';
import {
  DEFAULT_BLOCK_THRESHOLD,
  type VelocityRiskEvidence,
} from '../src/core/engine/risk-scoring';
import {
  VerificationPipeline,
  type AsnClassificationRegistry,
  type DomainInspector,
  type EnterpriseMxRegistry,
  type SmtpProbeExecutor,
  type VelocityEvidenceProvider,
} from '../src/core/engine/pipeline';
import {
  LiveIntelPrecheck,
  aggregatePrecheckState,
  describeLivePrecheckSourceEligibility,
  listLivePrecheckSourceIds,
} from '../src/core/intel-precheck/precheck';
import type { IntelPrecheck } from '../src/core/intel-precheck/types';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
} from '../src/core/sync/source-registry';
import { runIntelSourceImport } from '../src/core/sync/importer';
import { mapOutcomeToPublic } from '../standalone/api';
import { parsePrecheckCliArgs } from '../scripts/precheck-intel';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures and helpers                                                */
/* ------------------------------------------------------------------ */

const T0 = 1_790_000_000_000;
const HOUR = 60 * 60 * 1000;
const WINDOW = 72 * HOUR;
const FF_T = 1_760_000_000;
const FF_FIRST = 1_700_000_001;
const FF_LAST = 1_760_000_001;

let tempDir = '';
let dbPath = '';
let store: LocalStore;
let currentNow = T0;

beforeEach(() => {
  tempDir = makeTempDir('dess-intel-precheck-');
  dbPath = join(tempDir, 'dess.sqlite');
  store = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
  currentNow = T0;
});

afterEach(() => {
  try {
    store.close();
  } catch {
    // already closed by a cross-instance test
  }
  cleanupTempDir(tempDir);
});

function writeFixture(name: string, content: string): string {
  const path = join(tempDir, name);
  writeFileSync(path, content);
  return path;
}

function fakeFilterArtifact(domains: Readonly<Record<string, readonly string[]>>): string {
  const payload: Record<string, unknown> = {};
  for (const [key, hosts] of Object.entries(domains)) {
    const hostEntries: Record<string, unknown> = {};
    for (const host of hosts) {
      hostEntries[host] = { firstseen: FF_FIRST, lastseen: FF_LAST };
    }
    payload[key] = { providers: ['temp-mail.test'], hosts: hostEntries };
  }
  return JSON.stringify({ version: 2, t: FF_T, domains: payload });
}

async function importFakeFilter(
  target: LocalStore,
  domains: Readonly<Record<string, readonly string[]>>,
  nowMs: number = T0,
): Promise<void> {
  const fixture = writeFixture(
    `fakefilter-${nowMs}-${randomUUID()}.json`,
    fakeFilterArtifact(domains),
  );
  const result = await runIntelSourceImport({
    sourceId: FAKEFILTER_SOURCE_ID,
    store: target,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
}

async function importSourceC(
  target: LocalStore,
  hosts: readonly string[],
  nowMs: number = T0,
): Promise<void> {
  const fixture = writeFixture(
    `sourcec-${nowMs}-${randomUUID()}.txt`,
    `${hosts.join('\n')}\n`,
  );
  const result = await runIntelSourceImport({
    sourceId: SOURCEC_SOURCE_ID,
    store: target,
    fixturePath: fixture,
    nowMs,
  });
  expect(result.ok).toBe(true);
}

/** Both sources usable; only FakeFilter lists the supplied hostnames. */
async function importBothSources(
  target: LocalStore,
  fakeFilterDomains: Readonly<Record<string, readonly string[]>>,
  sourceCHosts: readonly string[] = ['unrelated.test'],
  nowMs: number = T0,
): Promise<void> {
  await importFakeFilter(target, fakeFilterDomains, nowMs);
  await importSourceC(target, sourceCHosts, nowMs);
}

function precheckOf(target: LocalStore = store): LiveIntelPrecheck {
  return new LiveIntelPrecheck({ store: target });
}

function sourceClaim(result: ReturnType<LiveIntelPrecheck['check']>, sourceId: string) {
  const claim = result.sources.find((source) => source.sourceId === sourceId);
  if (claim === undefined) throw new Error(`missing source claim ${sourceId}`);
  return claim;
}

/* ---- Pipeline fakes (offline) ------------------------------------ */

const DOMAIN = 'example.com';
const EMAIL = 'someone@example.com';

function okInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return {
    domain: DOMAIN,
    dnsStatus: 'ok',
    mxRecords: [{ exchange: 'mx1.example.com', priority: 10 }],
    mxHosts: ['mx1.example.com'],
    primaryMxHost: 'mx1.example.com',
    primaryMxIp: '192.0.2.10',
    primaryMxIps: ['192.0.2.10'],
    primaryMxIpStatus: 'ok',
    hasMx: true,
    hasARecord: true,
    aRecordIps: ['192.0.2.10'],
    usedARecordFallback: false,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: true,
    hasDmarc: true,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 5,
    errors: [],
    ...overrides,
  };
}

function probeResult(status: SmtpProbeStatus): SmtpProbeResult {
  return {
    status,
    isCatchAll: status === 'catch_all' ? true : status === 'rejected' ? false : null,
    domain: DOMAIN,
    primaryMxHost: 'mx1.example.com',
    smtpCode: status === 'catch_all' ? 250 : status === 'rejected' ? 550 : null,
    reason: null,
    smtpReply: null,
    errorCode: null,
    durationMs: 10,
    breakerOpen: false,
    attempted: status === 'catch_all' || status === 'rejected' || status === 'indeterminate',
  };
}

class FakeDnsIntel implements DomainInspector {
  public calls: string[] = [];
  public constructor(private readonly result: DnsInspectionResult) {}
  public inspectDomain(domain: string): Promise<DnsInspectionResult> {
    this.calls.push(domain);
    return Promise.resolve(this.result);
  }
}

class FakeProber implements SmtpProbeExecutor {
  public calls: Array<{ domain: string; primaryMxHost: string | null }> = [];
  public constructor(private readonly result: SmtpProbeResult) {}
  public probe(target: { domain: string; primaryMxHost: string | null }): Promise<SmtpProbeResult> {
    this.calls.push(target);
    return Promise.resolve(this.result);
  }
}

class FakeAsnRegistry implements AsnClassificationRegistry {
  public constructor(private readonly answer: boolean | null) {}
  public isRiskAssociated(): boolean | null {
    return this.answer;
  }
}

class FakeEnterpriseRegistry implements EnterpriseMxRegistry {
  public calls = 0;
  public constructor(private readonly answer: boolean | null) {}
  public isVerifiedEnterpriseMx(): boolean | null {
    this.calls += 1;
    return this.answer;
  }
}

class FakeVelocityProvider implements VelocityEvidenceProvider {
  public calls: Array<{ domain: string; primaryMxIp: string | null }> = [];
  public constructor(private readonly evidence: VelocityRiskEvidence) {}
  public getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence> {
    this.calls.push({ domain, primaryMxIp });
    return Promise.resolve(this.evidence);
  }
}

interface PipelineHarness {
  readonly pipeline: VerificationPipeline;
  readonly dns: FakeDnsIntel;
  readonly prober: FakeProber;
  readonly enterprise: FakeEnterpriseRegistry;
  readonly velocity: FakeVelocityProvider;
}

function makePipeline(options: {
  inspection?: DnsInspectionResult;
  asn?: boolean | null;
  velocity?: VelocityRiskEvidence;
  withProber?: boolean;
  intelPrecheck?: IntelPrecheck;
} = {}): PipelineHarness {
  const dns = new FakeDnsIntel(options.inspection ?? okInspection());
  const prober = new FakeProber(probeResult('rejected'));
  const enterprise = new FakeEnterpriseRegistry(false);
  const velocity = new FakeVelocityProvider(
    options.velocity ?? { domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' },
  );
  const pipeline = new VerificationPipeline({
    store,
    dnsIntel: dns,
    ...(options.withProber === false ? {} : { smtpProber: prober }),
    asnRegistry: new FakeAsnRegistry(options.asn ?? false),
    enterpriseRegistry: enterprise,
    velocityProvider: velocity,
    ...(options.intelPrecheck === undefined ? {} : { intelPrecheck: options.intelPrecheck }),
    now: () => currentNow,
  });
  return { pipeline, dns, prober, enterprise, velocity };
}

function riskyInspection(): DnsInspectionResult {
  return okInspection({
    hasMx: false,
    hasSpf: false,
    hasDmarc: false,
    usedARecordFallback: true,
    primaryMxHost: DOMAIN,
    primaryMxIp: '192.0.2.99',
    primaryMxIps: ['192.0.2.99'],
    mxRecords: [],
    mxHosts: [],
    asnDatabaseAvailable: true,
    asnNumber: 64512,
    asnOrg: 'Fake VPS LLC',
  });
}

const BOTH_SPIKES: VelocityRiskEvidence = { domainSpike: 'confirmed', mxIpSpike: 'confirmed' };

/* ------------------------------------------------------------------ */
/* A. Exact-hostname matching                                          */
/* ------------------------------------------------------------------ */

describe('exact canonical hostname matching (never widened)', () => {
  it('matches only the exact listed hostname — not root, parent, child or sibling', async () => {
    await importBothSources(store, { 'example.test': ['mail.example.test'] });
    const precheck = precheckOf();

    const exact = precheck.check('mail.example.test', T0);
    expect(exact.state).toBe('CURRENT_FRESH_CLAIM');
    expect(exact.eligibleCurrentClaim).toBe(true);
    expect(exact.matchedSourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
    expect(sourceClaim(exact, FAKEFILTER_SOURCE_ID).state).toBe('CURRENT_FRESH_CLAIM');
    expect(sourceClaim(exact, SOURCEC_SOURCE_ID).state).toBe('NEVER_LISTED');

    for (const variant of ['example.test', 'other.example.test', 'deep.mail.example.test', 'mail.example.test.']) {
      const result = precheck.check(variant, T0);
      expect(result.eligibleCurrentClaim, variant).toBe(false);
      expect(result.state, variant).not.toBe('CURRENT_FRESH_CLAIM');
    }
  });

  it('normalizes internationalized input with the existing validator (punycode exact match)', async () => {
    await importBothSources(
      store,
      { 'example.test': ['example.test'] },
      ['unrelated.test', 'xn--bcher-kva.test'],
    );
    const result = precheckOf().check('BÜCHER.test', T0);
    expect(result.hostname).toBe('xn--bcher-kva.test');
    expect(result.state).toBe('CURRENT_FRESH_CLAIM');
    expect(result.matchedSourceIds).toEqual([SOURCEC_SOURCE_ID]);
  });

  it('treats a wildcard/operator-style pattern as invalid input, never as a lookup', async () => {
    await importBothSources(store, { 'example.test': ['example.test'] });
    const result = precheckOf().check('*.example.test', T0);
    expect(result.hostname).toBeNull();
    expect(result.state).toBe('SOURCE_DATA_UNAVAILABLE');
    expect(result.matchedSourceIds).toEqual([]);
    expect(result.sources).toEqual([]);
  });
});

/* ------------------------------------------------------------------ */
/* B. Typed claim states and precedence                                */
/* ------------------------------------------------------------------ */

describe('typed claim states (Phase 6D conversation preserved)', () => {
  it('treats exactly 72 hours as FRESH and 72 hours + 1 ms as STALE', async () => {
    await importBothSources(store, { 'boundary.test': ['boundary.test'] });
    const precheck = precheckOf();

    const atBoundary = precheck.check('boundary.test', T0 + WINDOW);
    expect(atBoundary.state).toBe('CURRENT_FRESH_CLAIM');
    expect(atBoundary.eligibleCurrentClaim).toBe(true);
    expect(sourceClaim(atBoundary, FAKEFILTER_SOURCE_ID).freshness).toBe('FRESH');

    const afterBoundary = precheck.check('boundary.test', T0 + WINDOW + 1);
    expect(afterBoundary.state).toBe('CURRENT_STALE_CLAIM');
    expect(afterBoundary.eligibleCurrentClaim).toBe(false);
    expect(afterBoundary.triggerInvestigation).toBe(false);
    expect(sourceClaim(afterBoundary, FAKEFILTER_SOURCE_ID).state).toBe('CURRENT_STALE_CLAIM');
    expect(sourceClaim(afterBoundary, FAKEFILTER_SOURCE_ID).freshness).toBe('STALE');
  });

  it('reports DEGRADED_LAST_GOOD_CLAIM when the latest sync failed, without triggering', async () => {
    await importBothSources(store, { 'degraded.test': ['degraded.test'] });
    const failedFixture = writeFixture(
      `fakefilter-bad-${randomUUID()}.json`,
      '{"version":3}',
    );
    const failed = await runIntelSourceImport({
      sourceId: FAKEFILTER_SOURCE_ID,
      store,
      fixturePath: failedFixture,
      nowMs: T0 + HOUR,
    });
    expect(failed.ok).toBe(false);

    const result = precheckOf().check('degraded.test', T0 + 2 * HOUR);
    expect(result.state).toBe('DEGRADED_LAST_GOOD_CLAIM');
    expect(result.eligibleCurrentClaim).toBe(false);
    expect(result.triggerInvestigation).toBe(false);
    const claim = sourceClaim(result, FAKEFILTER_SOURCE_ID);
    expect(claim.state).toBe('DEGRADED_LAST_GOOD_CLAIM');
    expect(claim.freshness).toBe('DEGRADED');
    expect(claim.activeSnapshotId).not.toBeNull();
    expect(claim.evidenceSnapshotId).toBe(claim.activeSnapshotId);
  });

  it('reports WITHDRAWN_HISTORICAL_CLAIM after removal from the active snapshot', async () => {
    await importBothSources(store, { 'withdrawn.test': ['withdrawn.test'] });
    await importFakeFilter(store, { 'still.test': ['still.test'] }, T0 + HOUR);

    const result = precheckOf().check('withdrawn.test', T0 + 2 * HOUR);
    expect(result.state).toBe('WITHDRAWN_HISTORICAL_CLAIM');
    expect(result.eligibleCurrentClaim).toBe(false);
    expect(result.triggerInvestigation).toBe(false);
    expect(sourceClaim(result, FAKEFILTER_SOURCE_ID).state).toBe('WITHDRAWN_HISTORICAL_CLAIM');
    expect(sourceClaim(result, FAKEFILTER_SOURCE_ID).lineageState).not.toBeNull();

    /* History is preserved; the withdrawal is not a deletion or a block. */
    const history = store.getDomainSourceEvidence('withdrawn.test');
    expect(history.length).toBeGreaterThan(0);
    expect(history.every((row) => !row.presentInCurrent)).toBe(true);
  });

  it('reports DEGRADED_LAST_GOOD_CLAIM (never current) when the current row references another snapshot', async () => {
    await importBothSources(store, { 'mismatch.test': ['mismatch.test'] });
    const writer = new Database(dbPath);
    try {
      writer
        .prepare(
          `UPDATE source_domain_evidence
              SET snapshot_id = 'inconsistent-snapshot'
            WHERE canonical_hostname = ? AND source_id = ? AND present_in_current = 1`,
        )
        .run('mismatch.test', FAKEFILTER_SOURCE_ID);
    } finally {
      writer.close();
    }

    const result = precheckOf().check('mismatch.test', T0);
    const claim = sourceClaim(result, FAKEFILTER_SOURCE_ID);
    expect(claim.state).toBe('DEGRADED_LAST_GOOD_CLAIM');
    expect(claim.evidenceSnapshotId).toBe('inconsistent-snapshot');
    expect(claim.activeSnapshotId).not.toBe('inconsistent-snapshot');
    expect(claim.artifactSha256).toBeNull();
    expect(claim.retrievedAt).toBeNull();
    expect(result.eligibleCurrentClaim).toBe(false);
  });

  it('distinguishes never-listed from unavailable source data', async () => {
    const empty = precheckOf().check('nobody.test', T0);
    expect(empty.state).toBe('SOURCE_DATA_UNAVAILABLE');
    expect(empty.allSourcesAvailable).toBe(false);
    expect(empty.eligibleCurrentClaim).toBe(false);
    expect(empty.sources.map((source) => source.state)).toEqual([
      'SOURCE_DATA_UNAVAILABLE',
      'SOURCE_DATA_UNAVAILABLE',
    ]);

    await importBothSources(store, { 'listed.test': ['listed.test'] });
    const absent = precheckOf().check('absent.test', T0);
    expect(absent.state).toBe('NEVER_LISTED');
    expect(absent.allSourcesAvailable).toBe(true);
    expect(absent.sources.map((source) => source.state)).toEqual([
      'NEVER_LISTED',
      'NEVER_LISTED',
    ]);

    /* One usable source that does not list the hostname cannot outvote a
     * source with no usable data — absence stays unavailable, never proof. */
    await importFakeFilter(store, { 'other.test': ['other.test'] }, T0 + HOUR);
    const partialStore = new LocalStore({ databasePath: join(tempDir, 'partial.sqlite'), autoSeedIfEmpty: false });
    try {
      await importFakeFilter(partialStore, { 'other.test': ['other.test'] }, T0);
      const partial = precheckOf(partialStore).check('absent.test', T0);
      expect(partial.state).toBe('SOURCE_DATA_UNAVAILABLE');
      expect(partial.allSourcesAvailable).toBe(false);
      expect(sourceClaim(partial, FAKEFILTER_SOURCE_ID).state).toBe('NEVER_LISTED');
      expect(sourceClaim(partial, SOURCEC_SOURCE_ID).state).toBe('SOURCE_DATA_UNAVAILABLE');
    } finally {
      partialStore.close();
    }
  });

  it('exposes NO_ELIGIBLE_SOURCE_CLAIM only when the registry has no live-eligible source', () => {
    expect(aggregatePrecheckState([])).toBe('NO_ELIGIBLE_SOURCE_CLAIM');
    expect(listLivePrecheckSourceIds()).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    const eligibility = describeLivePrecheckSourceEligibility();
    expect(eligibility).toHaveLength(2);
    for (const entry of eligibility) {
      expect(entry.eligible).toBe(true);
      expect(entry.descriptor.enforcementEligibility).toBe('INELIGIBLE');
      expect(entry.descriptor.classificationSupport).toBe('EVIDENCE_SUPPORT_ONLY');
    }
  });
});

/* ------------------------------------------------------------------ */
/* C. Pipeline integration — trigger only, zero points                 */
/* ------------------------------------------------------------------ */

describe('pipeline integration (claim triggers Phase-B; zero points)', () => {
  it('a fresh claim triggers the existing investigation without changing score, outcome or restriction', async () => {
    const harness = makePipeline();

    const baseline = await harness.pipeline.verify(EMAIL);
    expect(baseline.preliminaryScore).toBe(0);
    expect(baseline.riskScore).toBe(0);
    expect(baseline.investigation.trigger).toBe('NONE');
    expect(baseline.investigation.triggered).toBe(false);
    expect(harness.prober.calls).toHaveLength(0);

    await importBothSources(store, { 'example.com': ['example.com'] });
    const claimed = await harness.pipeline.verify(EMAIL);

    expect(claimed.preliminaryScore).toBe(baseline.preliminaryScore);
    expect(claimed.riskScore).toBe(0);
    expect(claimed.threshold).toBe(DEFAULT_BLOCK_THRESHOLD);
    expect(claimed.outcome).toBe('VERIFIED');
    expect(claimed.restriction).toBeNull();
    expect(claimed.blockReason).toBe('cleared');
    expect(claimed.signals.map((finding) => finding.signal)).toEqual(
      baseline.signals.map((finding) => finding.signal),
    );
    expect(claimed.investigation).toMatchObject({
      triggered: true,
      completed: true,
      trigger: 'CURRENT_INTELLIGENCE_CLAIM',
      smtpAttempted: true,
    });
    expect(harness.prober.calls).toHaveLength(1);
    expect(claimed.intelPrecheck?.state).toBe('CURRENT_FRESH_CLAIM');
    expect(claimed.intelPrecheck?.matchedSourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
  });

  it('never enables SMTP by itself: a claim triggers investigation but no session when the prober is not configured', async () => {
    await importBothSources(store, { 'example.com': ['example.com'] });
    const harness = makePipeline({ withProber: false });
    const outcome = await harness.pipeline.verify(EMAIL);

    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.completed).toBe(true);
    expect(outcome.investigation.trigger).toBe('CURRENT_INTELLIGENCE_CLAIM');
    expect(outcome.investigation.smtpAttempted).toBe(false);
    expect(outcome.investigation.unavailable).toContain('SMTP_CATCH_ALL');
    expect(outcome.riskScore).toBe(0);
  });

  it('stale and withdrawn claims never trigger Phase-B', async () => {
    await importBothSources(store, { 'example.com': ['example.com'] });
    const staleHarness = makePipeline();
    currentNow = T0 + WINDOW + 1;
    const stale = await staleHarness.pipeline.verify(EMAIL);
    expect(stale.investigation.triggered).toBe(false);
    expect(stale.investigation.trigger).toBe('NONE');
    expect(stale.intelPrecheck?.state).toBe('CURRENT_STALE_CLAIM');
    expect(staleHarness.prober.calls).toHaveLength(0);

    await importFakeFilter(store, { 'still.test': ['still.test'] }, T0 + WINDOW + 2);
    currentNow = T0 + WINDOW + HOUR;
    const withdrawnHarness = makePipeline();
    const withdrawn = await withdrawnHarness.pipeline.verify(EMAIL);
    expect(withdrawn.investigation.triggered).toBe(false);
    expect(withdrawn.investigation.trigger).toBe('NONE');
    expect(withdrawn.intelPrecheck?.state).toBe('WITHDRAWN_HISTORICAL_CLAIM');
    expect(withdrawnHarness.prober.calls).toHaveLength(0);
  });

  it('reports BOTH when the risk threshold and a fresh claim coincide', async () => {
    await importBothSources(store, { 'example.com': ['example.com'] });
    const harness = makePipeline({
      inspection: riskyInspection(),
      asn: true,
      velocity: BOTH_SPIKES,
    });
    const outcome = await harness.pipeline.verify(EMAIL);

    expect(outcome.preliminaryScore).toBeGreaterThanOrEqual(DEFAULT_BLOCK_THRESHOLD);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.trigger).toBe('BOTH');
    expect(harness.prober.calls).toHaveLength(1);
  });

  it('the public API boundary cannot leak precheck metadata', async () => {
    await importBothSources(store, { 'example.com': ['example.com'] });
    const harness = makePipeline();
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.intelPrecheck).not.toBeNull();

    const mapped = mapOutcomeToPublic({ ...outcome, message: 'verification complete' }, currentNow);
    expect(mapped.status).toBe('verified');
    expect(Object.keys(mapped).sort()).toEqual([
      'accepted',
      'message',
      'retryable',
      'status',
      'statusCode',
    ]);
    const serialized = JSON.stringify(mapped);
    for (const forbidden of [
      'DESS-SRC',
      'CURRENT_FRESH_CLAIM',
      'intelPrecheck',
      'example.com',
      'someone@example.com',
    ]) {
      expect(serialized).not.toContain(forbidden);
    }
  });

  it('a failing precheck seam degrades to unavailable and cannot trigger or score', async () => {
    const harness = makePipeline({
      intelPrecheck: {
        check: () => {
          throw new Error('precheck storage failure');
        },
      },
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.intelPrecheck?.state).toBe('SOURCE_DATA_UNAVAILABLE');
    expect(outcome.intelPrecheck?.eligibleCurrentClaim).toBe(false);
    expect(outcome.investigation.triggered).toBe(false);
    expect(outcome.investigation.trigger).toBe('NONE');
    expect(outcome.riskScore).toBe(0);
    expect(outcome.restriction).toBeNull();
    expect(harness.prober.calls).toHaveLength(0);
  });
});

/* ------------------------------------------------------------------ */
/* D. Read-only behavior, bounded lookup and cross-instance views      */
/* ------------------------------------------------------------------ */

describe('read-only, bounded and cross-instance behavior', () => {
  it('performs no writes and reflects withdrawals across independent instances', async () => {
    await importBothSources(store, { 'cross.test': ['cross.test'] });

    const rawBefore = inspectDatabase(dbPath);
    const countsBefore = {
      evidence: rawBefore.prepare('SELECT COUNT(*) AS n FROM source_domain_evidence').get(),
      snapshots: rawBefore.prepare('SELECT COUNT(*) AS n FROM source_snapshots').get(),
      restrictions: rawBefore.prepare('SELECT COUNT(*) AS n FROM temporary_restrictions').get(),
      blocked: rawBefore.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get(),
      allowed: rawBefore.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get(),
    };
    rawBefore.close();

    const first = precheckOf();
    expect(first.check('cross.test', T0).state).toBe('CURRENT_FRESH_CLAIM');

    const rawAfter = inspectDatabase(dbPath);
    const countsAfter = {
      evidence: rawAfter.prepare('SELECT COUNT(*) AS n FROM source_domain_evidence').get(),
      snapshots: rawAfter.prepare('SELECT COUNT(*) AS n FROM source_snapshots').get(),
      restrictions: rawAfter.prepare('SELECT COUNT(*) AS n FROM temporary_restrictions').get(),
      blocked: rawAfter.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get(),
      allowed: rawAfter.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get(),
    };
    rawAfter.close();
    expect(countsAfter).toEqual(countsBefore);

    const secondStore = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
    try {
      const second = precheckOf(secondStore);
      expect(second.check('cross.test', T0).state).toBe('CURRENT_FRESH_CLAIM');

      /* A withdrawal written after the first check is visible to BOTH
       * instances on the very next check: no result cache, no per-instance
       * snapshot, no N+1 snapshot-per-episode query. */
      await importFakeFilter(store, { 'other.test': ['other.test'] }, T0 + HOUR);
      expect(first.check('cross.test', T0 + 2 * HOUR).state).toBe('WITHDRAWN_HISTORICAL_CLAIM');
      expect(second.check('cross.test', T0 + 2 * HOUR).state).toBe('WITHDRAWN_HISTORICAL_CLAIM');
    } finally {
      secondStore.close();
    }
  });

  it('uses the indexed exact-hostname lookup and honors the bounded episode limit', async () => {
    await importBothSources(store, { 'history.test': ['history.test'] }, ['unrelated.test'], T0);
    let offset = 1;
    for (const listed of [false, true, false, true]) {
      await importFakeFilter(
        store,
        listed ? { 'history.test': ['history.test'] } : { 'other.test': ['other.test'] },
        T0 + offset * HOUR,
      );
      offset += 1;
    }

    const all = store.getDomainSourceEvidence('history.test');
    expect(all.filter((row) => row.sourceId === FAKEFILTER_SOURCE_ID).length).toBeGreaterThan(2);

    const bounded = store.getSourceEvidenceForHostname('history.test', [FAKEFILTER_SOURCE_ID], 2);
    expect(bounded).toHaveLength(2);
    expect(bounded[0].presentInCurrent).toBe(true);

    /* One row per (source, snapshot, hostname); different source-ID arity
     * must not corrupt or reuse another statement's bound values. */
    const singleSource = store.getSourceEvidenceForHostname('history.test', [FAKEFILTER_SOURCE_ID], 64);
    const bothSources = store.getSourceEvidenceForHostname(
      'history.test',
      [FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID],
      64,
    );
    expect(singleSource.every((row) => row.sourceId === FAKEFILTER_SOURCE_ID)).toBe(true);
    expect(bothSources.every((row) => row.sourceId === FAKEFILTER_SOURCE_ID)).toBe(true);

    const raw = new Database(dbPath, { readonly: true });
    try {
      const plan = raw
        .prepare(
          `EXPLAIN QUERY PLAN
             SELECT rowid AS id, * FROM source_domain_evidence
            WHERE canonical_hostname = ? AND source_id IN (?, ?)
            ORDER BY present_in_current DESC, dess_first_observed DESC, rowid DESC
            LIMIT ?`,
        )
        .all('history.test', FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID, 64) as Array<{ detail: string }>;
      expect(plan.some((row) => row.detail.includes('idx_source_evidence_hostname'))).toBe(true);
    } finally {
      raw.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* E. Operator CLI parser                                              */
/* ------------------------------------------------------------------ */

describe('precheck:intel CLI parser', () => {
  it('requires exactly one valid exact hostname and accepts --json/--db', () => {
    const parsed = parsePrecheckCliArgs([
      '--domain',
      'Mail.Example.COM',
      '--json',
      '--db',
      './tmp/dess.sqlite',
    ]);
    expect(parsed.ok).toBe(true);
    expect(parsed.domain).toBe('mail.example.com');
    expect(parsed.json).toBe(true);
    expect(parsed.dbPath?.endsWith(join('tmp', 'dess.sqlite'))).toBe(true);

    expect(parsePrecheckCliArgs([]).ok).toBe(false);
    expect(parsePrecheckCliArgs(['--domain']).ok).toBe(false);
    expect(parsePrecheckCliArgs(['--domain', '*.example.com']).ok).toBe(false);
    expect(parsePrecheckCliArgs(['--domain', 'example.com', '--domain', 'other.com']).ok).toBe(false);
    expect(parsePrecheckCliArgs(['--domain', 'example.com', '--db']).ok).toBe(false);
    expect(parsePrecheckCliArgs(['--domain', 'example.com', '--unknown']).ok).toBe(false);
  });
});
