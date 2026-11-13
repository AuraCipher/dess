/**
 * [DESS] verification-outcomes test suite (Phase 5F-B §8.12).
 *
 * Coverage (phase directive §10 — Outcomes, dynamic durations, scope and
 * protection, retry and expiry):
 *   - the four machine-readable outcome categories (VERIFIED / UNCERTAIN /
 *     SUSPICIOUS / CONFIRMED_DISPOSABLE) and their structured reasons;
 *   - CONFIRMED_DISPOSABLE is UNAVAILABLE without a qualifying verified,
 *     attributable source — a high score (even 100) is never proof, no
 *     source is invented, malformed registry answers are ignored;
 *   - a 'disposable' source answer labels the outcome ONLY: no block, no
 *     restriction, no permanent-list mutation (block policy unapproved);
 *   - unknown domain ≠ new domain: unfamiliarity alone stays VERIFIED and
 *     DESS's first-seen timestamp is never read as domain age;
 *   - resolver outage / unresolvable mail path ⇒ UNCERTAIN (retryable,
 *     no restriction, reassessable), while degraded DNS with a DEFINITIVE
 *     mail path still completes as VERIFIED;
 *   - unavailable evidence contributes zero (never suspicion);
 *   - dynamic restriction durations from the FINAL score (7/14/30/90-day
 *     tiers; exact ms; preliminary score never decides the duration);
 *   - allowlist protection and permanent operator lists are untouched.
 *
 * Fully offline: DNS/SMTP are fakes; the store is a real temp-dir SQLite;
 * the clock is injected (no real time, no races).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import {
  LocalStore,
  type LocalStoreOptions,
} from '../src/core/db/local-store';
import { RESTRICTION_DURATION_TIERS, restrictionDurationForScore } from '../src/core/engine/risk-scoring';
import type { DnsInspectionResult, MxRecordInfo } from '../src/core/engine/dns-intel';
import type { SmtpProbeResult, SmtpProbeStatus } from '../src/core/engine/smtp-prober';
import {
  VerificationPipeline,
  type AsnClassificationRegistry,
  type DisposableClassificationRegistry,
  type DisposableSourceClassification,
  type DomainInspector,
  type EnterpriseMxRegistry,
  type SmtpProbeExecutor,
  type VelocityEvidenceProvider,
} from '../src/core/engine/pipeline';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');
const T0 = 1_700_000_000_000;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const EMAIL = 'burner.user@example.com';
const RISKY_EMAIL = 'x7k92mqz@example.com'; // high-entropy local part (+10)
const DOMAIN = 'example.com';

let tempDir = '';
let currentNow = T0;

beforeEach(() => {
  tempDir = makeTempDir('dess-outcomes-');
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

function rows(db: ReturnType<ReturnType<typeof inspectDatabase>['prepare']>, sql: string): Array<Record<string, unknown>> {
  return db.prepare(sql).all() as Array<Record<string, unknown>>;
}

/* ---- Fixtures (mirroring the pipeline suite's shapes) --------------- */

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

/** RFC 5321 A-fallback domain with absent SPF/DMARC and VPS ASN data. */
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

function probeResult(status: SmtpProbeStatus): SmtpProbeResult {
  return {
    status,
    isCatchAll: status === 'catch_all' ? true : status === 'rejected' ? false : null,
    domain: DOMAIN,
    primaryMxHost: DOMAIN,
    smtpCode: status === 'catch_all' ? 250 : status === 'rejected' ? 550 : null,
    reason: null,
    smtpReply: null,
    errorCode: null,
    durationMs: 10,
    breakerOpen: false,
    attempted: status !== 'skipped',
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
  constructor(public answer: boolean | null) {}
  public isRiskAssociated(): boolean | null {
    return this.answer;
  }
}

class FakeEnterpriseRegistry implements EnterpriseMxRegistry {
  constructor(public answer: boolean | null) {}
  public isVerifiedEnterpriseMx(): boolean | null {
    return this.answer;
  }
}

class FakeVelocityProvider implements VelocityEvidenceProvider {
  public calls: Array<{ domain: string; primaryMxIp: string | null }> = [];
  constructor(public answer: { domainSpike: 'confirmed' | 'not_confirmed' | 'unavailable'; mxIpSpike: 'confirmed' | 'not_confirmed' | 'unavailable' }) {}
  public getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<{ domainSpike: 'confirmed' | 'not_confirmed' | 'unavailable'; mxIpSpike: 'confirmed' | 'not_confirmed' | 'unavailable' }> {
    this.calls.push({ domain, primaryMxIp });
    return Promise.resolve(this.answer);
  }
}

class FakeDisposableRegistry implements DisposableClassificationRegistry {
  public calls: string[] = [];
  constructor(
    public answer:
      | DisposableSourceClassification
      | null
      | Error
      | unknown,
  ) {}
  public getDisposableClassification(domain: string): Promise<DisposableSourceClassification | null> {
    this.calls.push(domain);
    if (this.answer instanceof Error) return Promise.reject(this.answer);
    return Promise.resolve(this.answer as DisposableSourceClassification | null);
  }
}

const CLEAN_VELOCITY = { domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' } as const;
const BOTH_SPIKES = { domainSpike: 'confirmed', mxIpSpike: 'confirmed' } as const;
const DOMAIN_SPIKE = { domainSpike: 'confirmed', mxIpSpike: 'not_confirmed' } as const;

/** A verified, attributable disposable-provider classification (§8.12). */
function sourceClassification(overrides: Partial<DisposableSourceClassification> = {}): DisposableSourceClassification {
  return { sourceId: 'approved-disposable-source', classification: 'disposable', observedAt: T0 - HOUR_MS, ...overrides };
}

function makeHarness(options: {
  inspection?: DnsInspectionResult;
  probe?: SmtpProbeResult;
  asn?: boolean | null;
  withAsn?: boolean;
  enterprise?: boolean | null;
  withEnterprise?: boolean;
  velocity?: { domainSpike: 'confirmed' | 'not_confirmed' | 'unavailable'; mxIpSpike: 'confirmed' | 'not_confirmed' | 'unavailable' };
  withVelocity?: boolean;
  disposable?: DisposableSourceClassification | null | Error | unknown;
  withDisposable?: boolean;
} = {}): {
  store: LocalStore;
  dns: FakeDnsIntel;
  prober: FakeProber;
  velocity: FakeVelocityProvider;
  disposable: FakeDisposableRegistry;
  diagnostics: string[];
  pipeline: VerificationPipeline;
} {
  const store = makeStore();
  const dns = new FakeDnsIntel(options.inspection ?? okInspection());
  const prober = new FakeProber(options.probe ?? probeResult('rejected'));
  const velocity = new FakeVelocityProvider(options.velocity ?? CLEAN_VELOCITY);
  const disposable = new FakeDisposableRegistry(options.disposable ?? null);
  const diagnostics: string[] = [];
  const pipeline = new VerificationPipeline({
    store,
    dnsIntel: dns,
    smtpProber: prober,
    ...(options.withAsn === false ? {} : { asnRegistry: new FakeAsnRegistry(options.asn ?? false) }),
    ...(options.withEnterprise === false ? {} : { enterpriseRegistry: new FakeEnterpriseRegistry(options.enterprise ?? false) }),
    ...(options.withVelocity === false ? {} : { velocityProvider: velocity }),
    ...(options.withDisposable === false ? {} : { disposableRegistry: disposable }),
    now: () => currentNow,
    diagnostics: (message) => diagnostics.push(message),
  });
  return { store, dns, prober, velocity, disposable, diagnostics, pipeline };
}

/* ------------------------------------------------------------------ */
/* A. Outcome classification                                           */
/* ------------------------------------------------------------------ */

describe('verification outcome classification (§8.12)', () => {
  it('a clean, sufficiently complete assessment is VERIFIED — unknown to DESS does not prevent it', async () => {
    const harness = makeHarness();
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.isValid).toBe(true);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.retryable).toBe(false);
    expect(outcome.outcomeReasons).toEqual(['RISK_BELOW_THRESHOLD']);
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('an unknown domain is never automatically classified as disposable (no source exists, none is invented)', async () => {
    /* First-ever sighting of the domain: no intelligence row, no first-seen
     * history that could be read as domain age, no registry configured. */
    const harness = makeHarness();
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.outcomeReasons).not.toContain('CONFIRMED_DISPOSABLE_SOURCE');
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(0); // no auto permanent classification
    raw.close();
    harness.store.close();
  });

  it('a resolver outage is UNCERTAIN, not suspicious: retryable, no restriction, zero points', async () => {
    const harness = makeHarness({
      inspection: okInspection({
        dnsStatus: 'unavailable',
        hasMx: null,
        hasSpf: null,
        hasDmarc: null,
        primaryMxHost: null,
        primaryMxIp: null,
        primaryMxIps: [],
        primaryMxIpStatus: 'resolver_error',
      }),
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.retryable).toBe(true);
    expect(outcome.blockReason).toBe('uncertain');
    expect(outcome.isValid).toBe(false);
    expect(outcome.riskScore).toBe(0); // unavailable evidence contributes ZERO — never suspicion
    expect(outcome.outcomeReasons).toContain('DNS_STAGE_UNAVAILABLE');
    expect(outcome.restriction).toBeNull();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0); // uncertainty never restricts
    raw.close();
    harness.store.close();
  });

  it('degraded DNS with an unresolvable mail path is UNCERTAIN (MX unknown, no A-fallback anchor)', async () => {
    const harness = makeHarness({
      inspection: okInspection({
        dnsStatus: 'degraded',
        hasMx: null,
        hasSpf: true,
        hasDmarc: true,
        primaryMxHost: null,
        primaryMxIp: null,
        primaryMxIps: [],
        mxRecords: [],
        mxHosts: [],
      }),
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('UNCERTAIN');
    expect(outcome.retryable).toBe(true);
    expect(outcome.outcomeReasons).toContain('DNS_DEGRADED_MAIL_PATH_UNRESOLVED');
    expect(outcome.restriction).toBeNull();
    harness.store.close();
  });

  it('degraded DNS with a DEFINITIVE mail path does NOT manufacture uncertainty (MX anchor survives the per-section merge)', async () => {
    /* Degraded with MX known but SPF/DMARC unknown: the mail path is
     * grounded, so the assessment completes as VERIFIED while the unknown
     * sections stay zero-point unavailable evidence. (When MX presence
     * itself is unknown, the store's per-section merge keeps the mail host
     * unknown too — the preceding test covers that UNCERTAIN case.) */
    const harness = makeHarness({
      inspection: okInspection({
        dnsStatus: 'degraded',
        hasSpf: null,
        hasDmarc: null,
      }),
    });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.retryable).toBe(false);
    expect(outcome.blockReason).toBe('cleared');
    const spf = outcome.signals.find((finding) => finding.signal === 'MISSING_SPF');
    expect(spf?.status).toBe('unavailable');
    expect(outcome.riskScore).toBe(0);
    harness.store.close();
  });

  it('unavailable non-DNS sources (velocity, probe, ASN, enterprise) stay zero-point evidence — never UNCERTAIN', async () => {
    /* No velocity provider, no ASN registry, no enterprise registry, and a
     * prober that is never consulted below the threshold: the assessment is
     * still VERIFIED — unavailable sources never manufacture uncertainty by
     * themselves (§8.10 safeguards preserved). */
    const harness = makeHarness({ withVelocity: false, withAsn: false, withEnterprise: false });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.riskScore).toBe(0);
    harness.store.close();
  });

  it('a threshold-reaching final score is SUSPICIOUS with the evidence as reason codes', async () => {
    /* no-MX 10 + SPF 5 + DMARC 5 + entropy 10 + both spikes 60 = 90;
     * ASN registry absent → velocity is the ONLY corroboration family →
     * conservative exact-email scope. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.outcome).toBe('SUSPICIOUS');
    expect(outcome.retryable).toBe(false);
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    expect(outcome.isValid).toBe(false);
    expect(outcome.riskScore).toBe(90);
    expect(outcome.outcomeReasons).toContain('RISK_THRESHOLD_REACHED');
    expect(outcome.outcomeReasons).toContain('DOMAIN_VELOCITY_SPIKE');
    expect(outcome.outcomeReasons).toContain('MX_IP_VELOCITY_SPIKE');
    expect(outcome.restriction?.scope).toBe('exact_email');
    expect(outcome.restriction?.record?.outcome).toBe('SUSPICIOUS');
    harness.store.close();
  });

  it('CONFIRMED_DISPOSABLE stays UNAVAILABLE without a qualifying source — even at score 100', async () => {
    /* Maximum score (both spikes + catch-all confirmed, clamped from 125),
     * every corroborating family present — and still only SUSPICIOUS with a
     * score-based TEMPORARY restriction. Score 100 is never proof. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('catch_all'),
      withDisposable: false,
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.riskScore).toBe(100);
    expect(outcome.outcome).toBe('SUSPICIOUS');
    expect(outcome.outcome).not.toBe('CONFIRMED_DISPOSABLE');
    expect(outcome.restriction?.created).toBe(true);
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(0); // no automatic permanent classification
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(1); // the temporary restriction exists
    raw.close();
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* B. Disposable-source seam (architecture preparation only)           */
/* ------------------------------------------------------------------ */

describe('disposable-source classification seam (§8.12)', () => {
  it('a verified, attributable "disposable" answer labels the outcome ONLY — no block, no restriction, no list mutation', async () => {
    const harness = makeHarness({ disposable: sourceClassification() });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('CONFIRMED_DISPOSABLE');
    expect(outcome.retryable).toBe(false);
    expect(outcome.outcomeReasons).toContain('CONFIRMED_DISPOSABLE_SOURCE');
    expect(outcome.outcomeReasons).toContain('SOURCE_ID:approved-disposable-source');
    /* The classification does NOT change blocking behavior: no approved
     * block policy exists, so the assessment still clears. */
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.isValid).toBe(true);
    expect(outcome.restriction).toBeNull();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM blocked_mx_hosts')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM blocked_mx_ips')).toHaveLength(0);
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();
    harness.store.close();
  });

  it('the score-based restriction machinery still runs independently when the score itself reaches the threshold', async () => {
    /* CONFIRMED_DISPOSABLE (source) + score 90 (risk engine): the outcome
     * label takes precedence, but the risk policy still creates its
     * score-based TEMPORARY restriction — permanent lists remain untouched
     * and the restriction row is honestly marked SUSPICIOUS. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('rejected'),
      disposable: sourceClassification(),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.outcome).toBe('CONFIRMED_DISPOSABLE');
    expect(outcome.blockReason).toBe('risk_threshold_reached');
    expect(outcome.riskScore).toBe(90);
    expect(outcome.restriction?.created).toBe(true);
    expect(outcome.restriction?.record?.outcome).toBe('SUSPICIOUS');
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(0);
    raw.close();
    harness.store.close();
  });

  it('a "not_disposable" answer does not affect the outcome (no approved override policy)', async () => {
    const harness = makeHarness({ disposable: sourceClassification({ classification: 'not_disposable' }) });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.outcomeReasons).not.toContain('CONFIRMED_DISPOSABLE_SOURCE');
    harness.store.close();
  });

  it('a registry with no determination (null) changes nothing', async () => {
    const harness = makeHarness({ disposable: null });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(harness.disposable.calls).toEqual([DOMAIN]); // consulted exactly once
    harness.store.close();
  });

  it.each([
    ['a non-object answer', 'garbage'],
    ['an answer without a sourceId', { classification: 'disposable', observedAt: T0 }],
    ['an answer with an unknown classification label', { sourceId: 'src', classification: 'maybe', observedAt: T0 }],
    ['an answer without a valid observedAt', { sourceId: 'src', classification: 'disposable', observedAt: 'yesterday' }],
  ])('a malformed answer (%s) is IGNORED — never suspicion, never a block', async (_label, answer) => {
    const harness = makeHarness({ disposable: answer });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.blockReason).toBe('cleared');
    expect(outcome.restriction).toBeNull();
    expect(harness.diagnostics.length).toBeGreaterThan(0); // the ignoring is diagnosed
    harness.store.close();
  });

  it('a failing registry degrades to no classification without failing the verification', async () => {
    const harness = makeHarness({ disposable: new Error('source exploded') });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(harness.diagnostics.some((entry) => entry.includes('disposable registry failed'))).toBe(true);
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* C. Bypassed paths (no assessment ran)                               */
/* ------------------------------------------------------------------ */

describe('outcome is null when no assessment ran', () => {
  it('an explicitly allowed domain reports VERIFIED via the operator allowlist and is protected from restrictions', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('catch_all'),
    });
    harness.store.addAllowedDomain(DOMAIN, 'operator allowlist');
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.blockReason).toBe('allowed_domain');
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.outcomeReasons).toEqual(['operator_allowlist']);
    expect(outcome.restriction).toBeNull(); // allowlist protection intact
    expect(harness.dns.calls).toHaveLength(0); // trusted: no checks ran at all
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();
    harness.store.close();
  });

  it('a permanently blocked domain reports no outcome (the block reason explains it)', async () => {
    const harness = makeHarness();
    harness.store.addBlockedDomain(DOMAIN, 'manual');
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('blocked_domain');
    expect(outcome.outcome).toBeNull();
    expect(outcome.outcomeReasons).toEqual([]);
    expect(outcome.retryable).toBe(false);
    harness.store.close();
  });

  it('the active-restriction hot path reports SUSPICIOUS without re-running any check or extending the restriction', async () => {
    const harness = makeHarness();
    const created = harness.store.createTemporaryRestriction({
      subjectType: 'exact_email',
      subject: EMAIL,
      reasonCodes: ['EXACT_EMAIL_DEFAULT'],
      riskScore: 85,
      riskThreshold: 70,
      policyVersion: 'dess-risk-policy-2',
      evidenceDigest: sha256('prior evidence'),
      now: T0,
    });
    currentNow = T0 + 2 * HOUR_MS;
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.blockReason).toBe('temporary_restriction');
    expect(outcome.outcome).toBe('SUSPICIOUS');
    expect(outcome.outcomeReasons).toEqual(['active_temporary_restriction']);
    expect(outcome.activeRestriction?.expiresAt).toBe(created.restriction.expiresAt); // NOT extended
    expect(harness.dns.calls).toHaveLength(0); // no re-assessment, no accumulated points
    const raw = inspectDatabase(dbPath());
    const stored = rows(raw, 'SELECT * FROM temporary_restrictions');
    expect(stored).toHaveLength(1); // repeated attempt created no second row
    expect(stored[0].expires_at).toBe(created.restriction.expiresAt);
    raw.close();
    harness.store.close();
  });
});

/* ------------------------------------------------------------------ */
/* D. Retry and reassessment (uncertainty is never a verdict)          */
/* ------------------------------------------------------------------ */

describe('uncertainty and retry behavior (§8.12)', () => {
  it('an UNCERTAIN assessment can be retried and the retry is a FRESH assessment (nothing cached)', async () => {
    const dns = new FakeDnsIntel(
      okInspection({ dnsStatus: 'unavailable', hasMx: null, hasSpf: null, hasDmarc: null, primaryMxHost: null, primaryMxIp: null, primaryMxIps: [] }),
    );
    const store = makeStore();
    const pipeline = new VerificationPipeline({
      store,
      dnsIntel: dns,
      velocityProvider: new FakeVelocityProvider(CLEAN_VELOCITY),
      asnRegistry: new FakeAsnRegistry(false),
      enterpriseRegistry: new FakeEnterpriseRegistry(false),
      now: () => currentNow,
    });
    const first = await pipeline.verify(EMAIL);
    expect(first.outcome).toBe('UNCERTAIN');
    expect(first.retryable).toBe(true);
    expect(first.blockReason).toBe('uncertain');

    /* The resolver recovers; the SAME email is reassessed from scratch. */
    dns.result = okInspection();
    const second = await pipeline.verify(EMAIL);
    expect(second.outcome).toBe('VERIFIED');
    expect(second.retryable).toBe(false);
    expect(second.blockReason).toBe('cleared');
    expect(second.riskScore).toBe(0); // the earlier outage left NO negative evidence behind

    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0); // neither run restricted
    expect(rows(raw, 'SELECT COUNT(*) AS n FROM verification_logs')[0].n).toBe(2); // both assessments audited
    raw.close();
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* E. Dynamic restriction durations (pipeline level)                    */
/* ------------------------------------------------------------------ */

describe('dynamic temporary-restriction durations from the FINAL score (§8.12)', () => {
  it('final 75 ⇒ exactly 7 days (604800000 ms)', async () => {
    /* no-MX 10 + SPF 5 + DMARC 5 + ASN 15 + entropy 10 + domain spike 30 = 75. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: DOMAIN_SPIKE,
      asn: true,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.riskScore).toBe(75);
    expect(outcome.restriction?.durationMs).toBe(RESTRICTION_DURATION_TIERS[0].durationMs);
    expect(outcome.restriction?.durationMs).toBe(7 * DAY_MS);
    expect(outcome.restriction!.expiresAt! - outcome.restriction!.record!.createdAt).toBe(7 * DAY_MS);
    harness.store.close();
  });

  it('final 90 ⇒ exactly 30 days (2592000000 ms)', async () => {
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.riskScore).toBe(90);
    expect(outcome.restriction?.durationMs).toBe(30 * DAY_MS);
    expect(outcome.restriction!.expiresAt! - outcome.restriction!.record!.createdAt).toBe(30 * DAY_MS);
    harness.store.close();
  });

  it('final 100 ⇒ exactly 90 days (7776000000 ms) — and still only a TEMPORARY restriction', async () => {
    /* both spikes 60 + no-MX 10 + SPF 5 + DMARC 5 + entropy 10 = 90, + catch-all 20 = 110 → clamped 100. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      withAsn: false,
      probe: probeResult('catch_all'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.riskScore).toBe(100);
    expect(outcome.restriction?.durationMs).toBe(90 * DAY_MS);
    expect(outcome.restriction!.expiresAt! - outcome.restriction!.record!.createdAt).toBe(90 * DAY_MS);
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(0); // never auto-permanent
    raw.close();
    harness.store.close();
  });

  it('the PRELIMINARY score never decides the duration (preliminary 100 → final 85 ⇒ 14 days, not 90)', async () => {
    /* Preliminary: 45 (no-MX/SPF/DMARC/ASN/entropy) + 60 (both spikes) = 105
     * → clamped 100. Phase B: verified enterprise MX −20, rejected probe +0
     * → final 85. If the duration followed the preliminary score it would
     * be 90 days; it must be the 14-day tier. */
    const harness = makeHarness({
      inspection: riskyInspection(),
      velocity: BOTH_SPIKES,
      asn: true,
      enterprise: true,
      probe: probeResult('rejected'),
    });
    const outcome = await harness.pipeline.verify(RISKY_EMAIL);
    expect(outcome.preliminaryScore).toBe(100);
    expect(outcome.riskScore).toBe(85);
    expect(outcome.restriction?.durationMs).toBe(14 * DAY_MS);
    expect(outcome.restriction?.durationMs).not.toBe(restrictionDurationForScore(100));
    expect(outcome.restriction!.expiresAt! - outcome.restriction!.record!.createdAt).toBe(14 * DAY_MS);
    harness.store.close();
  });

  it('below 70 there is NO score-based restriction (clean infrastructure with a velocity spike still clears)', async () => {
    /* SPF/DMARC/MX all present ⇒ 0 points; one domain spike +30 = 30 < 70. */
    const harness = makeHarness({ velocity: DOMAIN_SPIKE });
    const outcome = await harness.pipeline.verify(EMAIL);
    expect(outcome.riskScore).toBe(30);
    expect(outcome.outcome).toBe('VERIFIED');
    expect(outcome.restriction).toBeNull();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();
    harness.store.close();
  });
});
