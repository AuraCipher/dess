/**
 * [DESS] verification-pipeline test suite (Phase 5F-A integration).
 *
 * Coverage (phase directive §10 — Investigation / Restriction decisions /
 * pipeline integration):
 *   - normalization, permanent-list short-circuits (allowlist precedence,
 *     domain blocks, MX host/IP blocks) preserve existing behavior;
 *   - the active-restriction hot path honors restrictions WITHOUT any
 *     re-investigation; expired restrictions are ignored and a FRESH
 *     assessment runs (which may create a new 7-day restriction);
 *   - below-threshold verifications make NO outbound SMTP and do not
 *     trigger the investigation phase;
 *   - a preliminary score of 70+ TRIGGERS the completion phase: every
 *     remaining applicable check runs exactly once (enterprise registry,
 *     then the opt-in SMTP probe unless EX-14 skipping applies); a valid
 *     negative deduction can bring the FINAL score below the threshold;
 *   - restriction decisions use the FINAL score: exact-email is the
 *     conservative default; domain-wide requires ≥2 independent
 *     high-confidence families; correlated velocity spikes collapse into
 *     one family; persistence failure is reported honestly;
 *   - explicitly allowed domains are protected; permanent operator lists
 *     are never mutated by restriction decisions;
 *   - DNS-outage evidence is never read as missing records;
 *   - in-flight dedup: concurrent verifications of the same domain share
 *     one live DNS inspection; no check repeats within an investigation;
 *   - audit log and domain-intelligence metadata are written.
 *
 * Fully offline: DNS/SMTP are fakes; the store is a real temp-dir SQLite.
 * The clock is injected (no real time, no races).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import {
  TEMPORARY_RESTRICTION_DURATION_MS,
  LocalStore,
  type LocalStoreOptions,
} from '../src/core/db/local-store';
import type { DnsInspectionResult, DnsInspectionStatus } from '../src/core/engine/dns-intel';
import type { MxRecordInfo } from '../src/core/engine/dns-intel';
import type { SmtpProbeResult, SmtpProbeStatus } from '../src/core/engine/smtp-prober';
import {
  DEFAULT_BLOCK_THRESHOLD,
  POLICY_VERSION,
  restrictionDurationForScore,
  type VelocityRiskEvidence,
} from '../src/core/engine/risk-scoring';
import {
  VerificationPipeline,
  type AsnClassificationRegistry,
  type DomainInspector,
  type EnterpriseMxRegistry,
  type SmtpProbeExecutor,
  type VerificationOutcome,
  type VelocityEvidenceProvider,
} from '../src/core/engine/pipeline';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures & fakes                                                    */
/* ------------------------------------------------------------------ */

const T0 = 1_700_000_000_000;
const HOUR_MS = 3_600_000;
const EMAIL = 'burner.user@example.com';
const DOMAIN = 'example.com';
/** Local part `x7k92mqz`: 8 chars, zero vowels → HIGH_ENTROPY_LOCAL +10 (zero-vowel branch). */
const RISKY_EMAIL = 'x7k92mqz@example.com';
const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');

let tempDir = '';
let currentNow = T0;

beforeEach(() => {
  tempDir = makeTempDir('dess-pipeline-');
  currentNow = T0;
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

/** A healthy inspection for example.com (MX present, SPF/DMARC present, no ASN data). */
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
  constructor(public answer: boolean | null | Error) {}
  public isRiskAssociated(_asnNumber: number, _asnOrg: string | null): boolean | null {
    this.calls += 1;
    if (this.answer instanceof Error) throw this.answer;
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

class FakeVelocityProvider implements VelocityEvidenceProvider {
  public calls: Array<{ domain: string; primaryMxIp: string | null }> = [];
  constructor(public evidence: VelocityRiskEvidence | Error) {}
  public getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence> {
    this.calls.push({ domain, primaryMxIp });
    if (this.evidence instanceof Error) return Promise.reject(this.evidence);
    return Promise.resolve(this.evidence);
  }
}

interface Harness {
  store: LocalStore;
  dns: FakeDnsIntel;
  prober: FakeProber;
  asn: FakeAsnRegistry;
  enterprise: FakeEnterpriseRegistry;
  velocity: FakeVelocityProvider;
  pipeline: VerificationPipeline;
}

/** Builds a pipeline with every seam injected; individual seams can be disabled. */
function makeHarness(options: {
  inspection?: DnsInspectionResult;
  probe?: SmtpProbeResult;
  asn?: boolean | null;
  enterprise?: boolean | null;
  velocity?: VelocityRiskEvidence;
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
  const velocity = new FakeVelocityProvider(
    options.velocity ?? { domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' },
  );
  const pipeline = new VerificationPipeline({
    store,
    ...(options.withDns === false ? {} : { dnsIntel: dns }),
    ...(options.withProber === false ? {} : { smtpProber: prober }),
    ...(options.withAsn === false ? {} : { asnRegistry: asn }),
    ...(options.withEnterprise === false ? {} : { enterpriseRegistry: enterprise }),
    ...(options.withVelocity === false ? {} : { velocityProvider: velocity }),
    now: () => currentNow,
  });
  return { store, dns, prober, asn, enterprise, velocity, pipeline };
}

/** An inspection with every approved phase-A positive signal present except velocity. */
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

function rows(db: Database.Database, sql: string, ...params: unknown[]): Array<Record<string, unknown>> {
  return db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
}

/** Standard "everything bad" phase-A evidence: +10 no-MX, +5 SPF, +5 DMARC, +15 ASN, +10 entropy = 45. */
const BOTH_SPIKES: VelocityRiskEvidence = { domainSpike: 'confirmed', mxIpSpike: 'confirmed' };
const DOMAIN_SPIKE: VelocityRiskEvidence = { domainSpike: 'confirmed', mxIpSpike: 'not_confirmed' };

/* ------------------------------------------------------------------ */
/* A. Short-circuits preserve existing behavior                        */
/* ------------------------------------------------------------------ */

describe('short-circuits (normalization & permanent lists)', () => {
  it('rejects invalid input without DNS, scoring or audit writes', async () => {
    const { store, dns, pipeline } = makeHarness();
    const outcome = await pipeline.verify('not-an-email');
    expect(outcome.isValid).toBe(false);
    expect(outcome.blockReason).toBe('invalid_input');
    expect(outcome.normalizedEmail).toBeNull();
    expect(outcome.riskScore).toBe(0);
    expect(outcome.threshold).toBe(DEFAULT_BLOCK_THRESHOLD);
    expect(dns.calls).toHaveLength(0);
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM verification_logs')).toHaveLength(0); // no valid subject identity to log
    raw.close();
  });

  it('an explicitly allowed domain short-circuits everything — trusted, no checks, no restriction', async () => {
    const { store, dns, prober, velocity, pipeline } = makeHarness();
    store.addAllowedDomain(DOMAIN, 'operator allowlist');
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(true);
    expect(outcome.blockReason).toBe('allowed_domain');
    expect(outcome.riskScore).toBe(0);
    expect(outcome.restriction).toBeNull();
    expect(dns.calls).toHaveLength(0);
    expect(prober.calls).toHaveLength(0);
    expect(velocity.calls).toHaveLength(0); // velocity is never even consulted
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM domain_intelligence')).toHaveLength(0); // no metadata for trusted domains
    raw.close();
  });

  it('a permanently blocked domain short-circuits without re-running checks or creating restrictions', async () => {
    const { store, dns, pipeline } = makeHarness();
    store.addBlockedDomain(DOMAIN, 'manual');
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(false);
    expect(outcome.blockReason).toBe('blocked_domain');
    expect(outcome.restriction).toBeNull();
    expect(dns.calls).toHaveLength(0);
    /* The permanent list is untouched by the verification. */
    expect(store.isBlockedDomain(DOMAIN)).toBe(true);
    store.close();
  });

  it('a blocked MX host short-circuits after DNS', async () => {
    const { store, prober, pipeline } = makeHarness();
    store.addBlockedMxHost('mx1.example.com', 'manual');
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(false);
    expect(outcome.blockReason).toBe('blocked_mx_host');
    expect(outcome.infrastructure?.primaryMxHost).toBe('mx1.example.com');
    expect(prober.calls).toHaveLength(0);
    expect(outcome.restriction).toBeNull();
    store.close();
  });

  it('a blocked MX IP short-circuits after DNS', async () => {
    const { store, prober, pipeline } = makeHarness();
    store.addBlockedMxIp('192.0.2.10', 'manual');
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(false);
    expect(outcome.blockReason).toBe('blocked_mx_ip');
    expect(outcome.infrastructure?.primaryMxIp).toBe('192.0.2.10');
    expect(prober.calls).toHaveLength(0);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* B. Active-restriction hot path                                      */
/* ------------------------------------------------------------------ */

describe('active temporary restriction hot path', () => {
  it('honors an exact-email restriction WITHOUT re-running any check', async () => {
    const { store, dns, prober, velocity, pipeline } = makeHarness();
    store.createTemporaryRestriction({
      subjectType: 'exact_email',
      subject: EMAIL,
      reasonCodes: ['DOMAIN_VELOCITY_SPIKE', 'EXACT_EMAIL_DEFAULT'],
      riskScore: 95,
      riskThreshold: DEFAULT_BLOCK_THRESHOLD,
      policyVersion: POLICY_VERSION,
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(false);
    expect(outcome.blockReason).toBe('temporary_restriction');
    expect(outcome.activeRestriction).not.toBeNull();
    expect(outcome.activeRestriction?.subjectHash).toBe(sha256(EMAIL));
    expect(outcome.restriction).toBeNull(); // no NEW restriction
    expect(dns.calls).toHaveLength(0);
    expect(prober.calls).toHaveLength(0);
    expect(velocity.calls).toHaveLength(0);
    store.close();
  });

  it('a domain restriction covers a different address at the same domain', async () => {
    const { store, dns, pipeline } = makeHarness();
    store.createTemporaryRestriction({
      subjectType: 'domain',
      subject: DOMAIN,
      reasonCodes: ['DOMAIN_WIDE_CORROBORATED'],
      riskScore: 90,
      riskThreshold: DEFAULT_BLOCK_THRESHOLD,
      policyVersion: POLICY_VERSION,
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    const outcome = await pipeline.verify('other.user@sub.example.com');
    expect(outcome.blockReason).toBe('temporary_restriction');
    expect(outcome.activeRestriction?.subjectType).toBe('domain');
    expect(outcome.activeRestriction?.subjectLabel).toBe(DOMAIN);
    expect(dns.calls).toHaveLength(0);
    store.close();
  });

  it('an expired restriction is ignored and a FRESH assessment runs', async () => {
    const { store, dns, pipeline } = makeHarness();
    store.createTemporaryRestriction({
      subjectType: 'exact_email',
      subject: EMAIL,
      reasonCodes: ['EXACT_EMAIL_DEFAULT'],
      riskScore: 75, // 70–79 tier ⇒ the 7-day duration the clock math below assumes
      riskThreshold: DEFAULT_BLOCK_THRESHOLD,
      policyVersion: POLICY_VERSION,
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    currentNow = T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS; // beyond expiry
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('cleared'); // fresh, current-evidence assessment
    expect(outcome.isValid).toBe(true);
    expect(outcome.activeRestriction).toBeNull();
    expect(dns.calls).toHaveLength(1); // DNS actually ran again
    store.close();
  });

  it('after expiry a fresh qualifying assessment creates a NEW restriction with the FINAL-score duration (80 → 14 days)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES, // 20 (no-MX/SPF/DMARC) + 60 (both spikes, ONE family) = 80 ≥ 70 (no ASN → exact-email scope)
      asn: false,
      probe: probeResult('rejected'),
    });
    harness.store.createTemporaryRestriction({
      subjectType: 'exact_email',
      subject: EMAIL,
      reasonCodes: ['EXACT_EMAIL_DEFAULT'],
      riskScore: 75, // 70–79 tier ⇒ 7-day duration, matching the clock math below
      riskThreshold: DEFAULT_BLOCK_THRESHOLD,
      policyVersion: POLICY_VERSION,
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    currentNow = T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS;
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    expect(outcome.restriction?.created).toBe(true);
    /* Phase 5F-B: the NEW duration comes from the NEW final score (80),
     * not from the expired restriction and not from a fixed default. */
    expect(outcome.riskScore).toBe(80);
    expect(outcome.restriction?.durationMs).toBe(restrictionDurationForScore(80));
    expect(outcome.restriction?.expiresAt).toBe(currentNow + restrictionDurationForScore(80));
    expect(outcome.activeRestriction).toBeNull(); // the NEW restriction was created this run
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    const states = rows(raw, 'SELECT active, expires_at FROM temporary_restrictions ORDER BY id');
    expect(states).toHaveLength(2);
    expect(states[0].active).toBe(0); // old restriction expired & swept
    expect(states[1].active).toBe(1);
    raw.close();
  });
});

/* ------------------------------------------------------------------ */
/* C. Below-threshold behavior (no investigation, no outbound SMTP)    */
/* ------------------------------------------------------------------ */

describe('below-threshold verifications', () => {
  it('clean evidence clears with zero score and makes NO outbound SMTP', async () => {
    const { store, prober, pipeline } = makeHarness();
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.isValid).toBe(true);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.preliminaryScore).toBe(0);
    expect(outcome.riskScore).toBe(0);
    expect(outcome.investigation).toEqual({
      triggered: false,
      completed: false,
      unavailable: [],
      trigger: 'NONE',
      smtpAttempted: false,
    });
    expect(prober.calls).toHaveLength(0);
    /* All signals were evaluated and recorded, none applied. */
    expect(outcome.signals.map((finding) => finding.status)).not.toContain('applied');
    expect(outcome.zeroPointFindings.length).toBeGreaterThan(0);
    store.close();
  });

  it('a confirmed single velocity spike stays below 70 with low-confidence signals alone (velocity alone never qualifies)', async () => {
    const harness = makeHarness({
      inspection: okInspection({
        hasMx: false,
        hasSpf: false,
        hasDmarc: false,
        usedARecordFallback: true,
        primaryMxHost: DOMAIN,
        primaryMxIps: ['192.0.2.99'],
        primaryMxIp: '192.0.2.99',
        mxRecords: [],
        mxHosts: [],
      }),
      velocity: DOMAIN_SPIKE, // +30
      asn: false,
    });
    /* 10 + 5 + 5 + 30 = 50 < 70 → no trigger, no restriction, no probe. */
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.preliminaryScore).toBe(50);
    expect(outcome.riskScore).toBe(50);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.isValid).toBe(true);
    expect(outcome.restriction).toBeNull();
    expect(harness.prober.calls).toHaveLength(0);
    harness.store.close();
  });

  it('an unavailable velocity provider contributes zero and never blocks', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: { domainSpike: 'unavailable', mxIpSpike: 'unavailable' },
      asn: true,
    });
    /* no-MX 10 + SPF 5 + DMARC 5 + ASN 15 = 35 < 70 → cleared (EMAIL has no entropy bonus). */
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.preliminaryScore).toBe(35);
    expect(outcome.riskScore).toBe(35);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('a throwing velocity provider degrades to unavailable (never suspicion)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: new Error('velocity backend down') as unknown as VelocityRiskEvidence,
      asn: true,
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(35);
    expect(outcome.blockReason).toBe('cleared');
    harness.store.close();
  });

  it('a DNS outage is never interpreted as missing records (no DNS-derived points)', async () => {
    const harness = makeHarness({
      inspection: okInspection({
        dnsStatus: 'unavailable' satisfies DnsInspectionStatus,
        hasMx: false,
        hasSpf: false,
        hasDmarc: false, // a hostile/outage scenario must NOT score these as absence
        usedARecordFallback: false,
        primaryMxHost: null,
        primaryMxIp: null,
        mxRecords: [],
        mxHosts: [],
      }),
      asn: null,
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(0);
    /* Phase 5F-B: a resolver outage is UNCERTAIN, not 'cleared' — the
     * decision could not be grounded. No restriction, retryable, and the
     * DNS-derived signals stay zero-point unavailable evidence. */
    expect(outcome.blockReason).toBe('uncertain');
    expect(outcome.isValid).toBe(false);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.retryable).toBe(true);
    expect(outcome.outcomeReasons).toContain('DNS_STAGE_UNAVAILABLE');
    expect(outcome.restriction).toBeNull();
    const spf = outcome.signals.find((finding) => finding.signal === 'MISSING_SPF');
    const dmarc = outcome.signals.find((finding) => finding.signal === 'MISSING_DMARC');
    expect(spf?.status).toBe('unavailable');
    expect(dmarc?.status).toBe('unavailable');
    harness.store.close();
  });

  it('degraded DNS keeps per-field uncertainty: definitive absence scores, unknown does not', async () => {
    const harness = makeHarness({
      inspection: okInspection({ dnsStatus: 'degraded', hasSpf: false, hasDmarc: null }),
      asn: false,
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(5);
    const spf = outcome.signals.find((finding) => finding.signal === 'MISSING_SPF');
    const dmarc = outcome.signals.find((finding) => finding.signal === 'MISSING_DMARC');
    expect(spf?.status).toBe('applied');
    expect(dmarc?.status).toBe('unavailable');
    expect(outcome.blockReason).toBe('cleared');
    /* Phase 5F-B: degraded DNS with a DEFINITIVE mail path (MX confirmed)
     * does NOT manufacture uncertainty — the assessment completes as VERIFIED. */
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.retryable).toBe(false);
    expect(outcome.outcomeReasons).toEqual(['RISK_BELOW_THRESHOLD']);
    harness.store.close();
  });

  it('ASN classification comes only from the injected registry; without it the signal is unavailable', async () => {
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: true, asnNumber: 64512, asnOrg: 'Fake VPS LLC' }),
      withAsn: false, // no registry injected
      velocity: { domainSpike: 'unavailable', mxIpSpike: 'unavailable' },
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    const asnFinding = outcome.signals.find((finding) => finding.signal === 'VPS_HOSTING_ASN');
    expect(asnFinding?.status).toBe('unavailable');
    expect(asnFinding?.points).toBe(0);
    /* no-MX 10 + SPF 5 + DMARC 5 = 20 < 70 (no entropy on EMAIL). */
    expect(outcome.riskScore).toBe(20);
    expect(outcome.blockReason).toBe('cleared');
    harness.store.close();
  });

  it('a generic-VPS-only classification can never reach the threshold (no velocity, no catch-all)', async () => {
    const harness = makeHarness({ inspection: riskyInspection(), asn: true });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(35);
    expect(outcome.restriction).toBeNull();
    expect(outcome.isValid).toBe(true);
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* D. Investigation trigger at 70                                      */
/* ------------------------------------------------------------------ */

describe('investigation trigger (70 = investigate, not block)', () => {
  it('preliminary ≥70 completes EVERY remaining check exactly once and uses the FINAL score', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(), // 10+5+5+15 = 35 phase-A non-velocity
      velocity: DOMAIN_SPIKE, // +30 → 65... plus entropy below
      asn: true,
      probe: probeResult('catch_all'),
      enterprise: false,
    });
    /* Full phase-A total: 35 + entropy 10 (lexical) + velocity 30 = 75. */
    const email = RISKY_EMAIL; // high-entropy local part
    const outcome = await harness.pipeline.verify(email);
    expect(outcome.preliminaryScore).toBe(75);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.completed).toBe(true);
    expect(harness.prober.calls).toHaveLength(1); // exactly one probe
    expect(harness.enterprise.calls).toBe(1); // enterprise registry consulted once
    expect(harness.velocity.calls).toHaveLength(1); // velocity consulted EXACTLY once (phase A)
    /* Final: 75 + catch-all 20 = 95, clamped ≤ 100. */
    expect(outcome.riskScore).toBe(95);
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    expect(outcome.isValid).toBe(false);
    harness.store.close();
  });

  it('a probe that cannot run (disabled/breaker) records unavailable and contributes zero', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: DOMAIN_SPIKE,
      asn: true,
      probe: probeResult('disabled'),
    });
    const email = RISKY_EMAIL;
    const outcome = await harness.pipeline.verify(email);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.unavailable).toContain('SMTP_CATCH_ALL');
    expect(outcome.riskScore).toBe(75); // no catch-all points
    expect(outcome.restriction?.persisted).toBe(true);
    harness.store.close();
  });

  it('a rejected probe does NOT add catch-all points (supporting evidence only)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: DOMAIN_SPIKE,
      asn: true,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.investigation.triggered).toBe(true);
    const catchAll = outcome.signals.find((finding) => finding.signal === 'SMTP_CATCH_ALL');
    expect(catchAll?.status).toBe('not_triggered');
    expect(catchAll?.points).toBe(0);
    expect(outcome.riskScore).toBe(75);
    harness.store.close();
  });

  it('EX-14: a verified enterprise MX host is NEVER probed, and the −20 deduction applies', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: DOMAIN_SPIKE,
      asn: true,
      probe: probeResult('catch_all'), // would be +20 if (wrongly) executed
      enterprise: true,
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.investigation.triggered).toBe(true);
    expect(harness.prober.calls).toHaveLength(0); // skipped per EX-14
    expect(outcome.investigation.unavailable).toContain('SMTP_CATCH_ALL');
    expect(outcome.riskScore).toBe(55); // 75 − 20
    expect(outcome.blockReason).toBe('cleared'); // negative deduction brought it below 70
    expect(outcome.isValid).toBe(true);
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('a valid negative deduction from the remaining checks brings the FINAL score below 70', async () => {
    /* Both spikes (60) + no-MX 10 + SPF 5 + DMARC 5 = 80 ≥ 70 → trigger;
     * enterprise verified (−20) → final 60 < 70 → NO restriction. */
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
      velocity: BOTH_SPIKES,
      enterprise: true,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.preliminaryScore).toBe(80);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.riskScore).toBe(60);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.restriction).toBeNull();
    expect(outcome.isValid).toBe(true);
    harness.store.close();
  });

  it('below-threshold verifications never run the remaining checks (no probe, no enterprise lookup)', async () => {
    const harness = makeHarness({ inspection: okInspection(), probe: probeResult('catch_all'), asn: false });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.preliminaryScore).toBe(0);
    expect(outcome.investigation).toEqual({
      triggered: false,
      completed: false,
      unavailable: [],
      trigger: 'NONE',
      smtpAttempted: false,
    });
    expect(harness.prober.calls).toHaveLength(0);
    expect(harness.enterprise.calls).toBe(0);
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* E. Restriction decisions                                            */
/* ------------------------------------------------------------------ */

describe('restriction decisions (final score only)', () => {
  it('final <70 creates NO new temporary restriction', async () => {
    const { store, pipeline } = makeHarness();
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.restriction).toBeNull();
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();
  });

  it('final ≥70 without a second high-confidence family creates the conservative EXACT-EMAIL restriction', async () => {
    /* Both velocity spikes (ONE family, 60) + no-MX/SPF/DMARC (20) + entropy
     * (10) = 90; probe rejected (no family); ASN unavailable → only 'velocity'
     * qualifies → conservative EXACT-EMAIL default. */
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
      velocity: BOTH_SPIKES,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(80);
    expect(outcome.restriction?.scope).toBe('exact_email');
    expect(outcome.restriction?.created).toBe(true);
    expect(outcome.restriction?.persisted).toBe(true);
    expect(outcome.restriction?.subjectHash).toBe(sha256(EMAIL));
    expect(outcome.restriction?.durationMs).toBe(restrictionDurationForScore(80)); // 14-day tier
    expect(outcome.restriction?.expiresAt).toBe(currentNow + restrictionDurationForScore(80));
    expect(outcome.restriction?.corroboration?.families).toEqual(['velocity']);
    expect(outcome.restriction?.record?.subjectLabel).toBeNull(); // no cleartext email at rest
    expect(outcome.restriction?.record?.reasonCodes).toContain('EXACT_EMAIL_DEFAULT');
    expect(outcome.restriction?.record?.reasonCodes).toContain('DOMAIN_VELOCITY_SPIKE');
    expect(outcome.restriction?.record?.policyVersion).toBe(POLICY_VERSION);
    expect(outcome.restriction?.record?.riskScore).toBe(80);
    expect(outcome.restriction?.record?.outcome).toBe('SUSPICIOUS'); // score-based restriction ⇒ SUSPICIOUS
    expect(outcome.restriction?.record?.evidenceDigest).toMatch(/^[0-9a-f]{64}$/);
    harness.store.close();
  });

  it('two independent high-confidence families (velocity + risk-ASN) create a DOMAIN-WIDE restriction', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.riskScore).toBe(75);
    expect(outcome.restriction?.scope).toBe('domain');
    expect(outcome.restriction?.created).toBe(true);
    expect(outcome.restriction?.subjectHash).toBe(sha256(DOMAIN));
    expect(outcome.restriction?.corroboration?.families).toEqual(['risk_asn', 'velocity']);
    expect(outcome.restriction?.record?.subjectLabel).toBe(DOMAIN);
    expect(outcome.restriction?.record?.reasonCodes).toContain('DOMAIN_WIDE_CORROBORATED');
    harness.store.close();
  });

  it('a domain restriction affects a DIFFERENT address at the same domain (hot path)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    await harness.pipeline.verify(RISKY_EMAIL); // creates the domain restriction
    const inspectionsBefore = harness.dns.calls.length;
    const second = await harness.pipeline.verify('innocent.user@example.com');
    expect(second.blockReason).toBe('temporary_restriction');
    expect(second.activeRestriction?.subjectType).toBe('domain');
    expect(harness.dns.calls.length).toBe(inspectionsBefore); // hot path added NO inspection
    harness.store.close();
  });

  it('catch-all confirmed together with velocity corroborates a domain-wide decision (final clamped at 100)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('catch_all'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    /* 75 + 20 = 95; families: velocity + risk_asn + smtp_catch_all. */
    expect(outcome.riskScore).toBe(95);
    expect(outcome.restriction?.scope).toBe('domain');
    expect(outcome.restriction?.corroboration?.families).toEqual(['smtp_catch_all', 'risk_asn', 'velocity']);
    harness.store.close();
  });

  it('persistence failure is reported HONESTLY: block stands, nothing claimed as applied', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    const storeAsAny = harness.store as unknown as Record<string, unknown>;
    const original = storeAsAny.createTemporaryRestriction;
    storeAsAny.createTemporaryRestriction = () => {
      throw new Error('disk full');
    };
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    storeAsAny.createTemporaryRestriction = original;
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    expect(outcome.isValid).toBe(false);
    expect(outcome.restriction?.created).toBe(false);
    expect(outcome.restriction?.persisted).toBe(false);
    expect(outcome.restriction?.record).toBeNull();
    expect(outcome.restriction?.subjectHash).toBeNull();
    expect(outcome.restriction?.diagnostic).toContain('disk full');
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0); // nothing persisted
    raw.close();
  });

  it('restrictions never mutate the permanent operator lists', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('catch_all'),
    });
    harness.store.addBlockedDomain('seeded.example', 'seed');
    const statsBefore = harness.store.getStats();
    await harness.pipeline.verify(RISKY_EMAIL);
    const statsAfter = harness.store.getStats();
    expect(statsAfter.blockedDomains).toBe(statsBefore.blockedDomains);
    expect(statsAfter.blockedMxHosts).toBe(statsBefore.blockedMxHosts);
    expect(statsAfter.blockedMxIps).toBe(statsBefore.blockedMxIps);
    expect(statsAfter.allowedDomains).toBe(statsBefore.allowedDomains);
    expect(harness.store.isBlockedDomain(DOMAIN)).toBe(false); // no auto-ban
    expect(harness.store.isBlockedDomain('seeded.example')).toBe(true); // seed intact
    harness.store.close();
  });

  it('an explicitly allowed domain is protected even with fully qualifying risk evidence', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('catch_all'),
    });
    harness.store.addAllowedDomain(DOMAIN, 'operator allowlist');
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.blockReason).toBe('allowed_domain');
    expect(outcome.restriction).toBeNull();
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0); // no restriction for allowed domains
    raw.close();
  });

  it('an allowed domain does not assume past legitimacy — the allowlist entry itself decides', async () => {
    const harness = makeHarness({ inspection: okInspection() });
    /* Previously verified fine — but WITHOUT an allowlist entry it is
     * still fully assessed (no "trusted because it cleared once" rule). */
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* F. Dedup, single-pass investigation, audit & metadata               */
/* ------------------------------------------------------------------ */

describe('dedup, audit and intelligence metadata', () => {
  it('the FRESH intelligence short-circuit prevents re-running DNS on every verification', async () => {
    const { store, dns, pipeline } = makeHarness();
    await pipeline.verify(EMAIL);
    await pipeline.verify(EMAIL);
    expect(dns.calls).toHaveLength(1);
    store.close();
  });

  it('concurrent verifications of the same domain share ONE live DNS inspection', async () => {
    const { store, dns, pipeline } = makeHarness();
    const [a, b] = await Promise.all([pipeline.verify(EMAIL), pipeline.verify(EMAIL)]);
    expect(dns.calls).toHaveLength(1);
    expect(a.riskScore).toBe(b.riskScore);
    store.close();
  });

  it('the investigation never repeats a check within a verification', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('indeterminate'),
    });
    await harness.pipeline.verify(RISKY_EMAIL);
    expect(harness.prober.calls).toHaveLength(1);
    expect(harness.enterprise.calls).toBe(1);
    expect(harness.velocity.calls).toHaveLength(1);
    expect(harness.asn.calls).toBe(1);
    harness.store.close();
  });

  it('writes the audit log with the verdict (cleared)', async () => {
    const { store, pipeline } = makeHarness();
    await pipeline.verify(EMAIL, { clientIp: '198.51.100.7' });
    store.close();
    const raw = inspectDatabase(dbPath());
    const logs = rows(raw, 'SELECT * FROM verification_logs');
    expect(logs).toHaveLength(1);
    expect(logs[0].normalized_email).toBe(EMAIL);
    expect(logs[0].root_domain).toBe(DOMAIN);
    expect(logs[0].is_valid).toBe(1);
    expect(logs[0].risk_score).toBe(0);
    expect(logs[0].block_reason).toBe('cleared');
    expect(logs[0].client_ip).toBe('198.51.100.7');
    raw.close();
  });

  it('writes the audit log for threshold-reached verdicts with the final score', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    await harness.pipeline.verify(RISKY_EMAIL);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    const logs = rows(raw, 'SELECT * FROM verification_logs');
    expect(logs).toHaveLength(1);
    expect(logs[0].is_valid).toBe(0);
    expect(logs[0].risk_score).toBe(75);
    expect(logs[0].block_reason).toBe('risk_threshold_reached');
    raw.close();
  });

  it('updates domain-intelligence metadata with the final risk score and classification', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    await harness.pipeline.verify(RISKY_EMAIL);
    harness.store.close();
    const raw = inspectDatabase(dbPath());
    const intel = rows(raw, 'SELECT risk_score, classification FROM domain_intelligence WHERE domain = ?', DOMAIN);
    expect(intel).toHaveLength(1);
    expect(intel[0].risk_score).toBe(75);
    expect(intel[0].classification).toBe('high_risk');
    raw.close();
  });

  it('classifies below-threshold domains as low_risk', async () => {
    const { store, pipeline } = makeHarness();
    await pipeline.verify(EMAIL);
    store.close();
    const raw = inspectDatabase(dbPath());
    const intel = rows(raw, 'SELECT risk_score, classification FROM domain_intelligence WHERE domain = ?', DOMAIN);
    expect(intel).toHaveLength(1);
    expect(intel[0].risk_score).toBe(0);
    expect(intel[0].classification).toBe('low_risk');
    raw.close();
  });

  it('rejects a malformed clientIp fast (programming error)', async () => {
    const { pipeline } = makeHarness();
    await expect(pipeline.verify(EMAIL, { clientIp: 'not-an-ip' })).rejects.toThrow(TypeError);
  });

  it('reports non-negative latency and echoes infrastructure facts', async () => {
    const harness = makeHarness({ probe: probeResult('catch_all') });
    const outcome: VerificationOutcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.latencyMs).toBeGreaterThanOrEqual(0);
    expect(outcome.infrastructure?.dnsStatus).toBe('ok');
    expect(outcome.infrastructure?.primaryMxHost).toBe('mx1.example.com');
    expect(outcome.infrastructure?.primaryMxIp).toBe('192.0.2.10');
    expect(outcome.infrastructure?.usedARecordFallback).toBe(false);
    expect(outcome.infrastructure?.isCatchAll).toBeNull(); // no probe ran below the threshold
    expect(outcome.infrastructure?.smtpProbeStatus).toBeNull();
    harness.store.close();
  });

  it('a throwing prober degrades to unavailable evidence without crashing the verification', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE,
    });
    (harness.prober as unknown as { probe: () => Promise<SmtpProbeResult> }).probe = () =>
      Promise.reject(new Error('prober exploded'));
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.unavailable).toContain('SMTP_CATCH_ALL');
    expect(outcome.riskScore).toBe(75);
    expect(outcome.restriction?.persisted).toBe(true);
    harness.store.close();
  });

  it('a pipeline without DNS intelligence degrades the whole DNS stage to unavailable', async () => {
    const { store, pipeline } = makeHarness({ withDns: false });
    const outcome = await pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(0);
    expect(outcome.infrastructure?.dnsStatus).toBe('unavailable');
    const spf = outcome.signals.find((finding) => finding.signal === 'MISSING_SPF');
    expect(spf?.status).toBe('unavailable');
    /* Phase 5F-B: no DNS stage ⇒ no groundable decision ⇒ UNCERTAIN. */
    expect(outcome.blockReason).toBe('uncertain');
    expect(outcome.isValid).toBe(false);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.retryable).toBe(true);
    expect(outcome.outcomeReasons).toContain('DNS_STAGE_UNAVAILABLE');
    expect(outcome.restriction).toBeNull();
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* G. Velocity grounding & threshold reachability (audit regressions)  */
/* ------------------------------------------------------------------ */

describe('velocity grounding & threshold reachability (audit 2026-11-13)', () => {
  it('mxIpSpike confirmed by the provider is clamped to unavailable when the inspection produced NO primary MX IP', async () => {
    /* MX host resolved but its IP lookup timed out: primaryMxIp is null.
     * A provider answering 'confirmed' for BOTH spikes would otherwise add
     * +60; only the domain spike is grounded. Unclamped this evidence would
     * reach 10 + 60 = 70 and trigger — the clamp keeps it at 10 + 30 = 40. */
    const harness = makeHarness({
      inspection: okInspection({
        dnsStatus: 'degraded',
        hasSpf: false,
        hasDmarc: false,
        primaryMxIpStatus: 'timeout',
        primaryMxIp: null,
        primaryMxIps: [],
      }),
      velocity: BOTH_SPIKES,
      asn: false,
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(harness.velocity.calls).toHaveLength(1);
    expect(harness.velocity.calls[0].primaryMxIp).toBeNull(); // the provider still sees the missing IP
    const domainSpike = outcome.signals.find((finding) => finding.signal === 'DOMAIN_VELOCITY_SPIKE');
    const mxIpSpike = outcome.signals.find((finding) => finding.signal === 'MX_IP_VELOCITY_SPIKE');
    expect(domainSpike).toMatchObject({ status: 'applied', points: 30 }); // domain velocity is still measurable
    expect(mxIpSpike).toMatchObject({ status: 'unavailable', points: 0 });
    expect(outcome.preliminaryScore).toBe(40); // SPF 5 + DMARC 5 + domain spike 30 — NOT 70
    expect(outcome.riskScore).toBe(40);
    expect(outcome.investigation.triggered).toBe(false);
    expect(outcome.restriction).toBeNull();
    expect(outcome.blockReason).toBe('cleared');
    harness.store.close();
  });

  it('the grounding invariant also holds when the whole DNS stage is unavailable (no dnsIntel)', async () => {
    const harness = makeHarness({ withDns: false, velocity: BOTH_SPIKES, asn: false });
    const outcome = await harness.pipeline.verify(EMAIL);
    const domainSpike = outcome.signals.find((finding) => finding.signal === 'DOMAIN_VELOCITY_SPIKE');
    const mxIpSpike = outcome.signals.find((finding) => finding.signal === 'MX_IP_VELOCITY_SPIKE');
    expect(domainSpike).toMatchObject({ status: 'applied', points: 30 });
    expect(mxIpSpike).toMatchObject({ status: 'unavailable', points: 0 });
    expect(outcome.riskScore).toBe(30);
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('a confirmed mxIpSpike counts normally when a primary MX IP exists (+30, and +60 with the domain spike)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
      velocity: BOTH_SPIKES,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    const domainSpike = outcome.signals.find((finding) => finding.signal === 'DOMAIN_VELOCITY_SPIKE');
    const mxIpSpike = outcome.signals.find((finding) => finding.signal === 'MX_IP_VELOCITY_SPIKE');
    expect(domainSpike).toMatchObject({ status: 'applied', points: 30 });
    expect(mxIpSpike).toMatchObject({ status: 'applied', points: 30 });
    /* no-MX 10 + SPF 5 + DMARC 5 + entropy 10 + both spikes 60 = 90. */
    expect(outcome.riskScore).toBe(90);
    expect(outcome.restriction?.scope).toBe('exact_email');
    expect(outcome.restriction?.corroboration?.families).toEqual(['velocity']); // ONE family despite BOTH spikes
    expect(outcome.restriction?.corroboration?.families).toHaveLength(1);
    harness.store.close();
  });

  it('one velocity spike WITHOUT a risk-ASN classification caps at 60 — below the trigger, no investigation', async () => {
    /* Phase-A non-velocity max without ASN: no-MX 10 + SPF 5 + DMARC 5 +
     * entropy 10 = 30; one spike 30 → 60 < 70. Catch-all is phase-B-gated
     * and therefore unreachable — the verification can never trigger. */
    const harness = makeHarness({
      inspection: riskyInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null }),
      asn: false,
      velocity: DOMAIN_SPIKE,
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.preliminaryScore).toBe(60);
    expect(outcome.riskScore).toBe(60);
    expect(outcome.investigation).toEqual({
      triggered: false,
      completed: false,
      unavailable: [],
      trigger: 'NONE',
      smtpAttempted: false,
    });
    expect(harness.prober.calls).toHaveLength(0);
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('one velocity spike WITH compatible non-velocity evidence reaches exactly 70, triggers, and still completes the investigation', async () => {
    /* no-MX 10 + SPF 5 + ASN 15 + entropy 10 + domain spike 30 = 70 — the
     * boundary case. The trigger must NOT block phase-B evidence: the probe
     * runs exactly once even though the threshold was already reached. */
    const harness = makeHarness({
      inspection: okInspection({
        hasMx: false,
        hasSpf: false,
        hasDmarc: true,
        usedARecordFallback: true,
        primaryMxHost: DOMAIN,
        primaryMxIp: '192.0.2.99',
        primaryMxIps: ['192.0.2.99'],
        mxRecords: [],
        mxHosts: [],
        asnDatabaseAvailable: true,
        asnNumber: 64512,
        asnOrg: 'Fake VPS LLC',
      }),
      asn: true,
      velocity: DOMAIN_SPIKE,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.preliminaryScore).toBe(70);
    expect(outcome.investigation.triggered).toBe(true);
    expect(outcome.investigation.completed).toBe(true);
    expect(harness.prober.calls).toHaveLength(1); // evidence collected AFTER the trigger
    expect(harness.velocity.calls).toHaveLength(1); // velocity was consulted BEFORE the trigger (phase A)
    expect(outcome.riskScore).toBe(70); // rejected probe adds nothing
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    /* velocity + risk_asn = two independent families → DOMAIN-WIDE. */
    expect(outcome.restriction?.scope).toBe('domain');
    expect(outcome.restriction?.corroboration?.families).toEqual(['risk_asn', 'velocity']);
    harness.store.close();
  });

  it('velocity is consulted BEFORE the preliminary score — a future provider feeds the trigger without circularity', async () => {
    /* Ordering proof: the provider call happens during phase A (before
     * scoring), so a preliminary ≥70 that REQUIRES velocity is reachable —
     * the trigger can never gate its own evidence. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      asn: true,
      velocity: DOMAIN_SPIKE, // 35 + 10 entropy + 30 = 75 ≥ 70 ONLY because of velocity
      probe: probeResult('catch_all'),
      enterprise: false,
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.preliminaryScore).toBe(75);
    expect(outcome.investigation.triggered).toBe(true);
    expect(harness.velocity.calls).toHaveLength(1);
    expect(harness.velocity.calls[0]).toEqual({ domain: DOMAIN, primaryMxIp: '192.0.2.99' });
    expect(outcome.riskScore).toBe(95); // 75 + catch-all 20
    harness.store.close();
  });
});
