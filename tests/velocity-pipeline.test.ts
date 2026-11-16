/**
 * [DESS] Phase 5F-C test suite — EX-16 internal velocity integration in the
 * verification pipeline (DESS_DECISIONS.md §8.13).
 *
 * Coverage (directive §11 pipeline/outcomes list):
 *   - velocity observations are inserted at the correct pipeline stages:
 *     after normalization/permanent-lists/hot-path (domain observation,
 *     BEFORE its own determination), and after database-first DNS when a
 *     valid primary routing IP exists (MX-IP observation, BEFORE the MX
 *     block checks);
 *   - permanent blocks, allowlists, active restrictions and invalid input
 *     preserve precedence and record NOTHING (rejected repeat traffic
 *     cannot generate velocity evidence);
 *   - MX-host/MX-IP-blocked assessments still record (§8.13 event ordering:
 *     the observation is a fact recorded before the block decision);
 *   - the REAL InternalVelocityProvider (wired here by the test composition
 *     root behind a spy) turns committed observations into determinations;
 *     the 30th/100th distinct submission is counted ON its own assessment;
 *   - scoring: +30/+30/+60 with the two velocity signals as ONE
 *     corroboration family; exact-email default without a second family;
 *     risk_asn + velocity ⇒ domain-wide; dynamic durations unchanged;
 *   - a resolver outage is UNCERTAIN, never suspicion, even when submission
 *     events exist (no MX-IP observation without a valid routing IP);
 *   - recording failures are diagnosed and swallowed — no phantom evidence,
 *     verification proceeds;
 *   - observations accumulate even when NO provider is wired (absent seam
 *     ⇒ both signals unavailable, zero points).
 *
 * Fully offline: DNS/SMTP are fakes; the store is a real temp-dir SQLite and
 * the velocity provider is the REAL InternalVelocityProvider over it. The
 * clock is injected (no real time, no races).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import { LocalStore, type LocalStoreOptions } from '../src/core/db/local-store';
import type { DnsInspectionResult, DnsInspectionStatus, MxRecordInfo } from '../src/core/engine/dns-intel';
import type { SmtpProbeResult, SmtpProbeStatus } from '../src/core/engine/smtp-prober';
import {
  restrictionDurationForScore,
  type VelocityRiskEvidence,
} from '../src/core/engine/risk-scoring';
import {
  VerificationPipeline,
  type AsnClassificationRegistry,
  type DomainInspector,
  type EnterpriseMxRegistry,
  type SmtpProbeExecutor,
  type VelocityEvidenceProvider,
  type VerificationOutcome,
} from '../src/core/engine/pipeline';
import { InternalVelocityProvider } from '../src/core/engine/velocity-intel';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures & fakes (modeled on pipeline.test.ts)                      */
/* ------------------------------------------------------------------ */

const T0 = 1_700_000_000_000;
const EMAIL = 'burner.user@example.com';
const DOMAIN = 'example.com';
/** Local part `x7k92mqz`: 8 chars, zero vowels → HIGH_ENTROPY_LOCAL +10. */
const RISKY_EMAIL = 'x7k92mqz@example.com';
const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');

let tempDir = '';
let currentNow = T0;
let diagnosticMessages: string[] = [];

beforeEach(() => {
  tempDir = makeTempDir('dess-velocity-pipeline-');
  currentNow = T0;
  diagnosticMessages = [];
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function dbPath(): string {
  return join(tempDir, 'dess.sqlite');
}

function makeStore(overrides: Partial<LocalStoreOptions> = {}): LocalStore {
  return new LocalStore({ databasePath: dbPath(), autoSeedIfEmpty: false, ...overrides });
}

const MX_RECORDS: MxRecordInfo[] = [{ exchange: 'mx1.example.com', priority: 10 }];

function okInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return {
    domain: DOMAIN,
    dnsStatus: 'ok',
    mxRecords: MX_RECORDS,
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

/** A resolver outage: nothing definitive, no mail path, no routing IP. */
function outageInspection(): DnsInspectionResult {
  return okInspection({
    dnsStatus: 'unavailable' satisfies DnsInspectionStatus,
    hasMx: null,
    hasSpf: null,
    hasDmarc: null,
    primaryMxHost: null,
    primaryMxIp: null,
    primaryMxIps: [],
    primaryMxIpStatus: 'resolver_error',
  });
}

/** No-MX inspection with A-fallback routing: +10 +5 +5 phase-A (+15 ASN when available). */
function riskyInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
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
    ...overrides,
  });
}

function probeResult(status: SmtpProbeStatus, overrides: Partial<SmtpProbeResult> = {}): SmtpProbeResult {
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
    ...overrides,
  };
}

class FakeDnsIntel implements DomainInspector {
  public calls: string[] = [];
  constructor(public result: DnsInspectionResult) {}
  public inspectDomain(domain: string): Promise<DnsInspectionResult> {
    this.calls.push(domain);
    return Promise.resolve(this.result);
  }
}

class FakeProber implements SmtpProbeExecutor {
  public calls: Array<{ domain: string; primaryMxHost: string | null }> = [];
  constructor(public result: SmtpProbeResult) {}
  public probe(target: { domain: string; primaryMxHost: string | null }): Promise<SmtpProbeResult> {
    this.calls.push(target);
    return Promise.resolve(this.result);
  }
}

class FakeAsnRegistry implements AsnClassificationRegistry {
  public calls = 0;
  constructor(public answer: boolean | null) {}
  public isRiskAssociated(_asnNumber: number, _asnOrg: string | null): boolean | null {
    this.calls += 1;
    return this.answer;
  }
}

class FakeEnterpriseRegistry implements EnterpriseMxRegistry {
  public calls = 0;
  constructor(public answer: boolean | null) {}
  public isVerifiedEnterpriseMx(_mxHost: string): boolean | null {
    this.calls += 1;
    return this.answer;
  }
}

/** Spy decorator around the REAL provider: records seam invocations. */
class SpyVelocityProvider implements VelocityEvidenceProvider {
  public calls: Array<{ domain: string; primaryMxIp: string | null }> = [];
  constructor(private readonly inner: InternalVelocityProvider) {}
  public getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence> {
    this.calls.push({ domain, primaryMxIp });
    return this.inner.getVelocityEvidence(domain, primaryMxIp);
  }
}

interface Harness {
  store: LocalStore;
  dns: FakeDnsIntel;
  prober: FakeProber;
  asn: FakeAsnRegistry;
  enterprise: FakeEnterpriseRegistry;
  velocity: SpyVelocityProvider;
  pipeline: VerificationPipeline;
}

/** Builds the pipeline with the REAL internal velocity provider (spied). */
function makeHarness(options: {
  inspection?: DnsInspectionResult;
  probe?: SmtpProbeResult;
  asn?: boolean | null;
  enterprise?: boolean | null;
  withDns?: boolean;
  withProber?: boolean;
  withAsn?: boolean;
  withEnterprise?: boolean;
  withVelocity?: boolean;
  store?: LocalStore;
} = {}): Harness {
  const store = options.store ?? makeStore();
  const dns = new FakeDnsIntel(options.inspection ?? okInspection());
  const prober = new FakeProber(options.probe ?? probeResult('rejected'));
  const asn = new FakeAsnRegistry(options.asn ?? false);
  const enterprise = new FakeEnterpriseRegistry(options.enterprise ?? false);
  const velocity = new SpyVelocityProvider(
    new InternalVelocityProvider({
      store,
      now: () => currentNow,
      diagnostics: (message) => diagnosticMessages.push(`provider: ${message}`),
    }),
  );
  const pipeline = new VerificationPipeline({
    store,
    ...(options.withDns === false ? {} : { dnsIntel: dns }),
    ...(options.withProber === false ? {} : { smtpProber: prober }),
    ...(options.withAsn === false ? {} : { asnRegistry: asn }),
    ...(options.withEnterprise === false ? {} : { enterpriseRegistry: enterprise }),
    ...(options.withVelocity === false ? {} : { velocityProvider: velocity }),
    now: () => currentNow,
    diagnostics: (message) => diagnosticMessages.push(message),
  });
  return { store, dns, prober, asn, enterprise, velocity, pipeline };
}

function rows(db: Database.Database, sql: string, ...params: unknown[]): Array<Record<string, unknown>> {
  return db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
}

/** Pre-seeds `count` distinct committed domain observations (direct store writes). */
function seedDomainVelocity(store: LocalStore, domain: string, count: number, observedAt: number): void {
  for (let index = 0; index < count; index += 1) {
    expect(
      store.recordDomainVelocityObservation({ subject: `seed${index}@${domain}`, domain, observedAt }).counted,
    ).toBe(true);
  }
}

/** Pre-seeds `addresses` distinct emails over exactly `domains` domains behind one IP. */
function seedMxIpVelocity(store: LocalStore, ip: string, domains: number, addresses: number, observedAt: number): void {
  const base = Math.floor(addresses / domains);
  const remainder = addresses % domains;
  let index = 0;
  for (let d = 0; d < domains; d += 1) {
    for (let a = 0; a < base + (d < remainder ? 1 : 0); a += 1) {
      expect(
        store
          .recordMxIpVelocityObservation({ subject: `seed${index}@domain${d}.example`, domain: `domain${d}.example`, ip, observedAt })
          .counted,
      ).toBe(true);
      index += 1;
    }
  }
  expect(index).toBe(addresses);
}

function finding(outcome: VerificationOutcome, signal: string): { signal: string; status: string; points: number } | undefined {
  return outcome.signals.find((f) => f.signal === signal) as { signal: string; status: string; points: number } | undefined;
}

/* ------------------------------------------------------------------ */
/* A. Short-circuits record nothing                                    */
/* ------------------------------------------------------------------ */

describe('velocity observations are NOT recorded on short-circuits', () => {
  it('invalid input records nothing', async () => {
    const harness = makeHarness();
    await harness.pipeline.verify('not-an-email');
    expect(harness.velocity.calls).toHaveLength(0);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0);
    raw.close();
  });

  it('an explicitly allowed domain records nothing (allowlist precedence preserved)', async () => {
    const harness = makeHarness();
    harness.store.addAllowedDomain(DOMAIN, 'operator allowlist');
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('allowed_domain');
    expect(harness.velocity.calls).toHaveLength(0);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0);
    raw.close();
  });

  it('a permanently blocked domain records nothing (no velocity evidence from blocked traffic)', async () => {
    const harness = makeHarness();
    harness.store.addBlockedDomain(DOMAIN, 'manual');
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('blocked_domain');
    expect(harness.velocity.calls).toHaveLength(0);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0);
    raw.close();
  });

  it('an ACTIVE temporary restriction records nothing (hot path, no re-investigation)', async () => {
    const harness = makeHarness();
    harness.store.createTemporaryRestriction({
      subjectType: 'domain',
      subject: DOMAIN,
      reasonCodes: ['DOMAIN_WIDE_CORROBORATED'],
      riskScore: 90,
      riskThreshold: 70,
      policyVersion: 'test-policy',
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    const outcome = await harness.pipeline.verify('innocent.user@example.com');
    expect(outcome.blockReason).toBe('temporary_restriction');
    expect(harness.dns.calls).toHaveLength(0); // hot path: no checks at all
    expect(harness.velocity.calls).toHaveLength(0);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0);
    raw.close();
  });

  it('an MX-HOST-blocked assessment still records both observations (§8.13 event ordering), velocity never consulted', async () => {
    const harness = makeHarness();
    harness.store.addBlockedMxHost('mx1.example.com', 'manual');
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('blocked_mx_host');
    expect(outcome.outcome).toBeNull();
    expect(harness.velocity.calls).toHaveLength(0); // blocked before the evidence stage
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    const domainRows = rows(raw, 'SELECT * FROM velocity_domain_observations');
    const mxIpRows = rows(raw, 'SELECT * FROM velocity_mxip_observations');
    expect(domainRows).toHaveLength(1);
    expect(mxIpRows).toHaveLength(1); // recorded BEFORE the MX block checks
    expect(mxIpRows[0].ip).toBe('192.0.2.10');
    raw.close();
  });

  it('an MX-IP-blocked assessment still records both observations', async () => {
    const harness = makeHarness();
    harness.store.addBlockedMxIp('192.0.2.10', 'manual');
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('blocked_mx_ip');
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(1);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(1);
    raw.close();
  });
});

/* ------------------------------------------------------------------ */
/* B. Eligible assessments record at the right stages                  */
/* ------------------------------------------------------------------ */

describe('eligible assessments record velocity observations', () => {
  it('records the domain observation BEFORE DNS and the MX-IP observation only with a valid routing IP', async () => {
    const harness = makeHarness();
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('cleared');
    expect(harness.velocity.calls).toEqual([{ domain: DOMAIN, primaryMxIp: '192.0.2.10' }]);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    const domainRows = rows(raw, 'SELECT * FROM velocity_domain_observations');
    expect(domainRows).toHaveLength(1);
    expect(domainRows[0]).toEqual({ email_hash: sha256(EMAIL), domain: DOMAIN, observed_at: T0 });
    const mxIpRows = rows(raw, 'SELECT * FROM velocity_mxip_observations');
    expect(mxIpRows).toHaveLength(1);
    expect(mxIpRows[0]).toEqual({ email_hash: sha256(EMAIL), domain: DOMAIN, ip: '192.0.2.10', observed_at: T0 });
    raw.close();
  });

  it('records NO MX-IP observation when no valid primary routing IP exists', async () => {
    const harness = makeHarness({ inspection: outageInspection() });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('UNCERTAIN'); // grounding rule preserved
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(1); // the submission happened
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0); // but there was no routing IP
    raw.close();
  });

  it('duplicate verifications of the same subject do not inflate the observation history', async () => {
    const harness = makeHarness();
    await harness.pipeline.verify(EMAIL);
    currentNow = T0 + 60_000;
    await harness.pipeline.verify(EMAIL); // a retry of the same address
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(1);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(1);
    raw.close();
  });

  it('different addresses from the same domain count independently', async () => {
    const harness = makeHarness();
    await harness.pipeline.verify(EMAIL);
    currentNow = T0 + 60_000;
    await harness.pipeline.verify('other.user@example.com');
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(2);
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(2);
    raw.close();
  });

  it('observations accumulate even when NO velocity provider is wired (absent seam ⇒ unavailable, zero points)', async () => {
    const harness = makeHarness({ withVelocity: false });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('cleared');
    const velocitySignals = outcome.zeroPointFindings.filter(
      (f) => f.signal === 'DOMAIN_VELOCITY_SPIKE' || f.signal === 'MX_IP_VELOCITY_SPIKE',
    );
    expect(velocitySignals).toHaveLength(2);
    expect(velocitySignals.every((f) => f.status === 'unavailable' && f.points === 0)).toBe(true);
    expect(outcome.riskScore).toBe(0);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(1); // history persists
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(1);
    raw.close();
  });
});

/* ------------------------------------------------------------------ */
/* C. The current submission counts in its own assessment              */
/* ------------------------------------------------------------------ */

describe('the real provider determinates from committed observations', () => {
  it('the 30th distinct address (the current submission) confirms the domain spike on its own assessment (+30 exactly)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
    });
    seedDomainVelocity(harness.store, DOMAIN, 29, T0 - 60_000); // 29 committed submissions
    currentNow = T0;
    const outcome = await harness.pipeline.verify(EMAIL); // the 30th distinct address
    expect(outcome.preliminaryScore).toBe(50); // no-MX 10 + SPF 5 + DMARC 5 + domain spike 30
    const spike = finding(outcome, 'DOMAIN_VELOCITY_SPIKE');
    expect(spike?.status).toBe('applied');
    expect(spike?.points).toBe(30);
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    expect(harness.velocity.calls).toHaveLength(1); // consulted exactly once, AFTER the observation was recorded
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(30); // 29 seeded + this one
    raw.close();
  });

  it('29 distinct addresses stay one below the threshold (not confirmed, zero points)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
    });
    seedDomainVelocity(harness.store, DOMAIN, 28, T0 - 60_000); // + the submission itself = 29
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.preliminaryScore).toBe(20); // no-MX 10 + SPF 5 + DMARC 5, spike NOT confirmed
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    harness.store.close();
  });

  it('the 100th address across the 20th domain confirms the MX-IP spike on its own assessment (+30 exactly)', async () => {
    const harness = makeHarness({ inspection: okInspection(), asn: false });
    seedMxIpVelocity(harness.store, '192.0.2.10', 20, 99, T0 - 60_000); // 99 emails, 20 domains
    currentNow = T0;
    const outcome = await harness.pipeline.verify(EMAIL); // 100th email, 21st domain — both thresholds met
    expect(outcome.preliminaryScore).toBe(30); // healthy domain + MX-IP spike only
    const spike = finding(outcome, 'MX_IP_VELOCITY_SPIKE');
    expect(spike?.status).toBe('applied');
    expect(spike?.points).toBe(30);
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(100);
    raw.close();
  });

  it('99 addresses across 20 domains stay one below the email threshold', async () => {
    const harness = makeHarness({ inspection: okInspection(), asn: false });
    seedMxIpVelocity(harness.store, '192.0.2.10', 20, 98, T0 - 60_000); // + the submission = 99
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(0);
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* D. Velocity-driven restriction decisions (real provider)            */
/* ------------------------------------------------------------------ */

describe('velocity-driven restrictions (final score only, one velocity family)', () => {
  it('both spikes confirmed by REAL observations: +60, ONE velocity family, conservative EXACT-EMAIL scope', async () => {
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
    });
    seedDomainVelocity(harness.store, DOMAIN, 29, T0 - 60_000);
    seedMxIpVelocity(harness.store, '192.0.2.99', 20, 99, T0 - 60_000); // + this submission = 100 emails
    currentNow = T0;
    const outcome = await harness.pipeline.verify(EMAIL); // 30th address AND 100th MX-IP email
    expect(outcome.preliminaryScore).toBe(80); // no-MX/SPF/DMARC 20 + both velocity spikes 60
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.completed).toBe(true);
    expect(harness.prober.calls).toHaveLength(1); // investigation completed exactly once
    expect(outcome.riskScore).toBe(80);
    expect(outcome.outcome).toBe('SUSPICIOUS'); // velocity never yields CONFIRMED_DISPOSABLE
    expect(outcome.restriction?.scope).toBe('exact_email'); // ONE family ⇒ exact-email default
    expect(outcome.restriction?.corroboration?.families).toEqual(['velocity']);
    expect(outcome.restriction?.subjectHash).toBe(sha256(EMAIL));
    expect(outcome.restriction?.durationMs).toBe(restrictionDurationForScore(80)); // dynamic durations unchanged
    expect(outcome.restriction?.record?.subjectLabel).toBeNull(); // no cleartext email at rest
    harness.store.close();
  });

  it('velocity (real) + risk-ASN corroboration creates the DOMAIN-WIDE restriction', async () => {
    const harness = makeHarness({ inspection: riskyInspection(), asn: true });
    seedDomainVelocity(harness.store, DOMAIN, 29, T0 - 60_000);
    currentNow = T0;
    const outcome = await harness.pipeline.verify(RISKY_EMAIL); // 30th address
    expect(outcome.preliminaryScore).toBe(75); // 35 phase-A + entropy 10 + spike 30
    expect(outcome.riskScore).toBe(75);
    expect(outcome.restriction?.scope).toBe('domain'); // TWO independent families
    expect(outcome.restriction?.corroboration?.families).toEqual(['risk_asn', 'velocity']);
    expect(outcome.restriction?.subjectHash).toBe(sha256(DOMAIN));
    expect(outcome.restriction?.record?.subjectLabel).toBe(DOMAIN);
    harness.store.close();
  });

  it('both spikes + risk-ASN + entropy reach the top tier with the domain scope and 90-day duration', async () => {
    const harness = makeHarness({ inspection: riskyInspection(), asn: true });
    seedDomainVelocity(harness.store, DOMAIN, 29, T0 - 60_000);
    seedMxIpVelocity(harness.store, '192.0.2.99', 20, 99, T0 - 60_000);
    currentNow = T0;
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.preliminaryScore).toBe(100); // 45 + 60 = 105, clamped
    expect(outcome.riskScore).toBe(100);
    expect(outcome.restriction?.scope).toBe('domain');
    expect(outcome.restriction?.corroboration?.families).toEqual(['risk_asn', 'velocity']);
    expect(outcome.restriction?.durationMs).toBe(restrictionDurationForScore(100)); // 90-day tier unchanged
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* E. DNS outage handling                                              */
/* ------------------------------------------------------------------ */

describe('DNS outage + velocity observations (§8.13 item H)', () => {
  it('a resolver outage stays UNCERTAIN even when submissions exist; the confirmed domain spike is zero-point-suppressed, never suspicion', async () => {
    const harness = makeHarness({ inspection: outageInspection() });
    seedDomainVelocity(harness.store, DOMAIN, 29, T0 - 60_000); // the verify makes it 30 → confirmed spike
    currentNow = T0;
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.retryable).toBe(true);
    expect(outcome.blockReason).toBe('uncertain');
    expect(outcome.restriction).toBeNull();
    expect(outcome.riskScore).toBe(30); // the domain spike still scores +30 — but cannot manufacture suspicion
    expect(outcome.preliminaryScore).toBe(30); // 30 < 70 ⇒ no investigation, no restriction
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('applied');
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('unavailable'); // no routing IP ⇒ unavailable
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(30); // recorded through the outage
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0); // never fabricated
    raw.close();
  });

  it('an outage WITHOUT prior submissions fabricates nothing: not_confirmed everywhere, zero points', async () => {
    const harness = makeHarness({ inspection: outageInspection() });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.riskScore).toBe(0);
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('unavailable');
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* F. Recording-failure resilience                                     */
/* ------------------------------------------------------------------ */

describe('recording failures never create evidence and never fail verification', () => {
  it('a failed domain recording is not an event: the spike stays unconfirmed, verification proceeds, failure diagnosed', async () => {
    class FlipFlopDomainRecorder extends LocalStore {
      public failRecording = false;
      public override recordDomainVelocityObservation(input: { subject: string; domain: string; observedAt?: number }): { counted: boolean } {
        if (this.failRecording) throw new Error('injected domain recorder failure');
        return super.recordDomainVelocityObservation(input);
      }
    }
    const store = new FlipFlopDomainRecorder({ databasePath: dbPath(), autoSeedIfEmpty: false });
    seedDomainVelocity(store, DOMAIN, 29, T0 - 60_000); // 29 committed submissions
    store.failRecording = true; // the pipeline's 30th recording will FAIL
    const harness = makeHarness({
      store,
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
    });
    const outcome = await harness.pipeline.verify(EMAIL); // would have been the 30th distinct address
    expect(outcome.blockReason).toBe('cleared'); // verification proceeded
    expect(outcome.riskScore).toBe(20); // DNS signals only — the failed write created NO evidence
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('not_triggered'); // 29 < 30: not confirmed
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.points).toBe(0);
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('not_triggered');
    expect(diagnosticMessages.some((message) => message.includes('domain velocity observation recording failed'))).toBe(true);
    expect(diagnosticMessages.some((message) => message.includes('injected domain recorder failure'))).toBe(true);
    expect(outcome.restriction).toBeNull();
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(29); // exactly the seeds — no phantom 30th
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(1); // the other recorder still worked
    raw.close();
  });

  it('a failing MX-IP recorder is diagnosed; the independent domain determination is unaffected', async () => {
    class FailingMxIpRecorder extends LocalStore {
      public override recordMxIpVelocityObservation(): { counted: boolean } {
        throw new Error('injected MX-IP recorder failure');
      }
    }
    const store = new FailingMxIpRecorder({ databasePath: dbPath(), autoSeedIfEmpty: false });
    seedDomainVelocity(store, DOMAIN, 29, T0 - 60_000); // domain seeding/recording unaffected
    currentNow = T0;
    const harness = makeHarness({
      store,
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
    });
    const outcome = await harness.pipeline.verify(EMAIL); // the 30th domain submission (recording WORKS)
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.riskScore).toBe(50); // DNS 20 + confirmed domain spike 30
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.status).toBe('applied'); // the other signal still counts
    expect(finding(outcome, 'DOMAIN_VELOCITY_SPIKE')?.points).toBe(30);
    expect(finding(outcome, 'MX_IP_VELOCITY_SPIKE')?.status).toBe('not_triggered'); // nothing was ever recorded for it
    expect(diagnosticMessages.some((message) => message.includes('MX-IP velocity observation recording failed'))).toBe(true);
    expect(outcome.restriction).toBeNull(); // 50 < 70
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM velocity_domain_observations')).toHaveLength(30); // 29 seeds + this submission
    expect(rows(raw, 'SELECT * FROM velocity_mxip_observations')).toHaveLength(0); // nothing recorded for MX-IP
    raw.close();
  });
});
