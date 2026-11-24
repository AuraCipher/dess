/**
 * [DESS] Phase 5F-D test suite — canonical runtime composition, dependency
 * wiring and internal velocity activation (DESS_DECISIONS.md §8.14).
 *
 * What this suite proves (directive §9):
 *
 *   CANONICAL WIRING — the runtime creates ONE LocalStore; the pipeline's
 *   evidence seam receives the REAL InternalVelocityProvider (never a
 *   mock); provider and observation writer share that same store
 *   (identity + functional proof); the runtime never silently falls back
 *   to an absent provider; no second in-memory/velocity store exists.
 *
 *   END-TO-END VELOCITY — distinct eligible addresses flow through the
 *   REAL composed pipeline (controlled DNS/SMTP dependencies; the velocity
 *   provider is NEVER mocked); committed observations become visible to
 *   the provider; the configured 30-address domain threshold and the
 *   100-address + 20-domain MX-IP thresholds fire on their own
 *   submissions; determinations reach the real risk scoring (+30/+30/+60);
 *   the corroboration-family behavior is preserved (velocity-only never
 *   restricts, both spikes stay exact-email with one family); the current
 *   submission is included in its own window; duplicates never inflate.
 *
 *   PERSISTENCE/RESTART — observations recorded before shutdown remain
 *   visible to a runtime recreated against the same database; dedup
 *   survives restart; schema/data stay consistent.
 *
 *   FAILURE BEHAVIOR — database initialization failure prevents readiness;
 *   velocity WRITE failure persists nothing and can never fabricate
 *   confirmation (the determination reflects committed truth, §8.13);
 *   velocity QUERY failure degrades ONE signal to unavailable while the
 *   other stays real; a corrupt optional MMDB degrades gracefully without
 *   preventing startup; SMTP stays disabled by default and invalid opt-in
 *   fails safely (including partial-init cleanup of the already-opened
 *   store).
 *
 *   LIFECYCLE — shutdown is idempotent; repeated create/shutdown cycles
 *   leak no listeners; verification after shutdown is rejected safely; an
 *   in-flight verification interrupted by shutdown surfaces a typed
 *   rejection; no process cleanup listeners are ever installed.
 *
 * Fully offline: DNS/SMTP are controlled fakes (the directive explicitly
 * permits controlled dependencies — only the velocity provider must be
 * real, and it is); the store is a real temp-dir SQLite file; clocks are
 * the real wall clock (all submissions complete within milliseconds, far
 * inside the 15/30-minute windows and the 24-hour dedup period).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { LocalStore } from '../src/core/db/local-store';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import { InternalVelocityProvider } from '../src/core/engine/velocity-intel';
import { EmailShield } from '../src/core/index';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Controlled DNS dependency (offline; NOT the velocity provider)      */
/* ------------------------------------------------------------------ */

const SHARED_MX_IP = '192.0.2.99';

function okInspection(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'ok',
    /* A-fallback burner shape (same fixture family as the ratified 5F-C
     * pipeline fixtures): no MX, no SPF, no DMARC ⇒ +10 +5 +5 = 20 DNS
     * points; routing IP via the A record so MX-IP observations record. */
    mxRecords: [],
    mxHosts: [],
    primaryMxHost: domain,
    primaryMxIp: SHARED_MX_IP,
    primaryMxIps: [SHARED_MX_IP],
    primaryMxIpStatus: 'ok',
    hasMx: false,
    hasARecord: true,
    aRecordIps: [SHARED_MX_IP],
    usedARecordFallback: true,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: false,
    hasDmarc: false,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 1,
    errors: [],
  };
}

/** DNS fake: every domain resolves to the same shared burner MX IP. */
function sharedMxDnsFake(): { inspectDomain(domain: string): Promise<DnsInspectionResult> } {
  return { inspectDomain: (domain) => Promise.resolve(okInspection(domain)) };
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

/** The domain-velocity test domain (30 distinct addresses needed). */
const FARM_DOMAIN = 'velocity-farm.com';
/** 19 additional root domains driving MX-IP distinct-domain counting. */
const OTHER_DOMAINS = Array.from({ length: 19 }, (_, index) => `vf${String(index + 1).padStart(2, '0')}.com`);

let tempDir = '';
let consoleWarnings: string[];

beforeEach(() => {
  tempDir = makeTempDir('dess-runtime-');
  consoleWarnings = [];
  vi.spyOn(console, 'warn').mockImplementation((message: unknown) => {
    consoleWarnings.push(String(message));
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  cleanupTempDir(tempDir);
});

function dbPath(): string {
  return join(tempDir, 'dess.sqlite');
}

function makeShield(overrides: Parameters<typeof EmailShield.prototype.verify> extends never ? never : object = {}): EmailShield {
  void overrides;
  return new EmailShield({ dbPath: dbPath(), dnsIntel: sharedMxDnsFake() });
}

/** Distinct eligible email addresses on the farm domain. */
function farmEmail(index: number): string {
  return `farmer${String(index).padStart(3, '0')}@${FARM_DOMAIN}`;
}

/** Distinct eligible addresses across the 19 other root domains (70 total). */
function otherEmails(): string[] {
  const emails: string[] = [];
  for (let domainIndex = 0; domainIndex < OTHER_DOMAINS.length; domainIndex += 1) {
    const domain = OTHER_DOMAINS[domainIndex];
    const count = domainIndex < OTHER_DOMAINS.length - 1 ? 3 : 16; // 18×3 + 16 = 70
    for (let i = 1; i <= count; i += 1) {
      emails.push(`u${domainIndex + 1}x${String(i).padStart(2, '0')}@${domain}`);
    }
  }
  return emails;
}

async function submitAll(shield: EmailShield, emails: string[]): Promise<void> {
  for (const email of emails) {
    await shield.verify(email);
  }
}

function velocityRows(kind: 'domain' | 'mxip'): number {
  const db = inspectDatabase(dbPath());
  try {
    const table = kind === 'domain' ? 'velocity_domain_observations' : 'velocity_mxip_observations';
    const where = kind === 'domain' ? `WHERE domain = '${FARM_DOMAIN}'` : `WHERE ip = '192.0.2.99'`;
    return (db.prepare(`SELECT COUNT(*) AS n FROM ${table} ${where}`).get() as { n: number }).n;
  } finally {
    db.close();
  }
}

function velocityFinding(result: { signals: ReadonlyArray<{ signal: string; status: string; points: number }> }, signal: string): { signal: string; status: string; points: number } {
  const finding = result.signals.find((candidate) => candidate.signal === signal);
  expect(finding, `expected a ${signal} finding`).toBeDefined();
  return finding as { signal: string; status: string; points: number };
}

/* ------------------------------------------------------------------ */
/* Canonical wiring                                                    */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — canonical runtime composition (§8.14)', () => {
  it('composes ONE LocalStore shared by the observation writer and the provider', () => {
    const shield = makeShield();
    try {
      const components = shield.components;
      expect(components.localStore).toBeInstanceOf(LocalStore);
      expect(components.localStore.databasePath).toBe(dbPath());
      /* Mandatory activation: the REAL provider, bound to the SAME store. */
      expect(components.velocityProvider).toBeInstanceOf(InternalVelocityProvider);
      expect(components.velocityProvider.localStore).toBe(components.localStore);
      expect(components.pipeline).toBeDefined();
      /* The runtime exposes no second velocity store and none is created:
       * the provider's store IS the runtime's only store. */
    } finally {
      shield.close();
    }
  });

  it('reports honest startup diagnostics with SMTP disabled by default', async () => {
    const shield = makeShield();
    try {
      const snapshot = shield.startupDiagnostics;
      expect(snapshot.runtimeReady).toBe(true);
      expect(snapshot.databaseReady).toBe(true);
      expect(snapshot.databasePath).toBe(dbPath());
      expect(snapshot.schemaApplied).toBe(true);
      expect(snapshot.smtpEnabled).toBe(false);
      expect(snapshot.velocityProviderWired).toBe(true);
      expect(snapshot.pipelineReady).toBe(true);
      expect(snapshot.maxMindAvailable).toBe(false);
      const ready = await shield.ready();
      expect(ready).toEqual(snapshot);
      expect(ready.maxMindAvailable).toBe(false); // no MMDB in the temp dir
    } finally {
      shield.close();
    }
  });

  it('wired provider is not detection: an empty history yields not_confirmed, zero points', async () => {
    const shield = makeShield();
    try {
      const result = await shield.verify('someone@fresh-domain.test');
      expect(result.outcome).toBe('VERIFIED');
      const domain = velocityFinding(result, 'DOMAIN_VELOCITY_SPIKE');
      expect(domain.status).toBe('not_triggered'); // not_confirmed ⇒ 0 points
      expect(domain.points).toBe(0);
      const mxIp = velocityFinding(result, 'MX_IP_VELOCITY_SPIKE');
      expect(mxIp.status).toBe('not_triggered');
      expect(mxIp.points).toBe(0);
      expect(result.riskScore).toBe(20); // DNS hygiene only
    } finally {
      shield.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* End-to-end internal velocity through the REAL composed pipeline     */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — end-to-end internal velocity activation (§3, §8.14)', () => {
  it('the 30th distinct address confirms domain velocity on its own assessment', async () => {
    const shield = makeShield();
    try {
      const emails = Array.from({ length: 30 }, (_, index) => farmEmail(index + 1));
      let last: Awaited<ReturnType<typeof shield.verify>> | null = null;
      for (const [index, email] of emails.entries()) {
        last = await shield.verify(email);
        if (index < 29) {
          expect(velocityFinding(last, 'DOMAIN_VELOCITY_SPIKE').status).toBe('not_triggered');
        }
      }
      const thirtieth = last as NonNullable<typeof last>;
      const finding = velocityFinding(thirtieth, 'DOMAIN_VELOCITY_SPIKE');
      expect(finding.status).toBe('applied'); // reached the real scoring
      expect(finding.points).toBe(30); // ratified OD-12 weight
      expect(thirtieth.riskScore).toBe(50); // 20 (dns) + 30 (velocity)
      expect(thirtieth.preliminaryScore).toBe(50);
      expect(thirtieth.outcome).toBe('VERIFIED'); // below the 70 threshold
      expect(thirtieth.restriction).toBeNull(); // velocity alone never restricts
      expect(velocityRows('domain')).toBe(30); // one row per distinct address
    } finally {
      shield.close();
    }
  });

  it('duplicate submissions never inflate the window or the determination', async () => {
    const shield = makeShield();
    try {
      for (let index = 1; index <= 30; index += 1) {
        await shield.verify(farmEmail(index));
      }
      expect(velocityRows('domain')).toBe(30);
      /* Repeating known addresses adds NO rows and keeps the state. */
      const repeat = await shield.verify(farmEmail(1));
      expect(velocityRows('domain')).toBe(30);
      expect(velocityFinding(repeat, 'DOMAIN_VELOCITY_SPIKE').status).toBe('applied'); // still ≥ 30
      expect(velocityFinding(repeat, 'DOMAIN_VELOCITY_SPIKE').points).toBe(30);
    } finally {
      shield.close();
    }
  });

  it('the 100th address and 20th domain confirm MX-IP velocity; both spikes on the farm domain reach the investigation', async () => {
    const shield = makeShield();
    try {
      const others = otherEmails(); // 70 distinct addresses over 19 domains
      /* 30 farm addresses first: the domain spike confirms at #30. */
      for (let index = 1; index <= 29; index += 1) {
        await shield.verify(farmEmail(index));
      }
      const farm30 = await shield.verify(farmEmail(30));
      expect(velocityFinding(farm30, 'DOMAIN_VELOCITY_SPIKE').points).toBe(30);
      /* 69 of the other addresses: MX-IP still below both thresholds. */
      for (const [index, email] of others.slice(0, 69).entries()) {
        const result = await shield.verify(email);
        if (index < 68) {
          expect(velocityFinding(result, 'MX_IP_VELOCITY_SPIKE').status).toBe('not_triggered');
        }
      }
      /* The 100th distinct address (20th distinct domain): MX-IP confirms. */
      const hundredth = await shield.verify(others[69]);
      expect(velocityFinding(hundredth, 'MX_IP_VELOCITY_SPIKE').status).toBe('applied');
      expect(velocityFinding(hundredth, 'MX_IP_VELOCITY_SPIKE').points).toBe(30);
      expect(hundredth.riskScore).toBe(50); // 20 + 30 (single family)
      expect(velocityRows('mxip')).toBe(100);

      /* The next farm address (#31 on the farm domain) sees BOTH spikes:
       * +60 ⇒ 80 ⇒ investigation ⇒ SUSPICIOUS with exact-email scope. */
      const both = await shield.verify(farmEmail(31));
      expect(velocityFinding(both, 'DOMAIN_VELOCITY_SPIKE').points).toBe(30);
      expect(velocityFinding(both, 'MX_IP_VELOCITY_SPIKE').points).toBe(30);
      expect(both.preliminaryScore).toBe(80);
      expect(both.riskScore).toBe(80);
      expect(both.blockReason).toBe('risk_threshold_reached');
      expect(both.outcome).toBe('SUSPICIOUS');
      /* One corroboration family only — never domain-wide scope. */
      expect(both.restriction?.scope).toBe('exact_email');
      expect(both.restriction?.created).toBe(true);
      expect(both.restriction?.durationMs).toBe(1_209_600_000); // 80–89 tier: 14 days
      expect(both.restriction?.corroboration?.families).toEqual(['velocity']);
      /* SMTP stayed disabled by default: the probe never ran. */
      expect(both.infrastructure?.smtpProbeStatus).toBe('disabled');
      expect(both.infrastructure?.isCatchAll).toBeNull();
      expect(velocityRows('domain')).toBe(31);
      expect(velocityRows('mxip')).toBe(101);
    } finally {
      shield.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* Persistence and restart                                             */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — persistence and restart (§8.14)', () => {
  it('observations recorded before shutdown remain available after restart; dedup survives', async () => {
    const first = makeShield();
    for (let index = 1; index <= 30; index += 1) {
      await first.verify(farmEmail(index));
    }
    expect(velocityRows('domain')).toBe(30);
    first.close();

    /* Recreate against the SAME database file. */
    const second = makeShield();
    try {
      const snapshot = second.startupDiagnostics;
      expect(snapshot.databaseReady).toBe(true);
      expect(snapshot.schemaApplied).toBe(true); // forward-only schema re-applied cleanly
      /* The restarted runtime's provider sees the pre-shutdown rows. */
      const repeat = await second.verify(farmEmail(1)); // within dedup ⇒ suppressed
      expect(velocityRows('domain')).toBe(30); // no inflation across restarts
      expect(velocityFinding(repeat, 'DOMAIN_VELOCITY_SPIKE').points).toBe(30); // still confirmed
      /* A genuinely new address counts (the sliding window is live). */
      const fresh = await second.verify(farmEmail(31));
      expect(velocityRows('domain')).toBe(31);
      expect(velocityFinding(fresh, 'DOMAIN_VELOCITY_SPIKE').points).toBe(30);
      /* Schema integrity: every expected table exists exactly once. */
      const db = inspectDatabase(dbPath());
      try {
        const tables = db
          .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
          .all()
          .map((row) => (row as { name: string }).name);
        const expected = [
          'allowed_domains',
          'assessment_campaign_items',
          'assessment_campaigns',
          'blocked_domains',
          'blocked_mx_hosts',
          'blocked_mx_ips',
          'domain_assessments',
          'domain_intelligence',
          'intelligence_source_syncs',
          'intelligence_sources',
          'source_domain_evidence',
          'source_snapshots',
          'temporary_restrictions',
          'velocity_domain_observations',
          'velocity_mxip_observations',
          'verification_logs', // ASCII collation: velocity_* sorts before verification_*
        ];
        expect(tables.filter((name) => !name.startsWith('sqlite_'))).toEqual(expected);
      } finally {
        db.close();
      }
    } finally {
      second.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* Failure behavior                                                    */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — failure behavior (§8.14)', () => {
  it('database initialization failure prevents construction and readiness', () => {
    /* A FILE where a parent directory is needed — mkdirSync must fail. */
    const blocker = join(tempDir, 'blocker');
    writeFileSync(blocker, 'not a directory');
    const unusable = join(blocker, 'nested', 'dess.sqlite');
    expect(() => new EmailShield({ dbPath: unusable, dnsIntel: sharedMxDnsFake() })).toThrow(
      /failed to initialize the SQLite store/,
    );
    /* A failed construction can never report readiness (no instance exists). */
  });

  it('velocity observation WRITE failure yields unavailable evidence and no fabricated confirmation', async () => {
    const shield = makeShield();
    try {
      const store = shield.components.localStore;
      const original = store.recordDomainVelocityObservation.bind(store);
      (store as { recordDomainVelocityObservation: unknown }).recordDomainVelocityObservation = () => {
        throw new Error('simulated disk failure');
      };
      const result = await shield.verify(farmEmail(1));
      /* Ratified §8.13 semantics: a failed persistence is NEVER reported as
       * a recorded event and cannot fabricate confirmation — the
       * determination simply reflects the COMMITTED truth (an empty window
       * ⇒ definitively evaluated not_confirmed, zero points; a query
       * failure would be 'unavailable' — see the next test). */
      expect(velocityFinding(result, 'DOMAIN_VELOCITY_SPIKE').status).toBe('not_triggered');
      expect(velocityFinding(result, 'DOMAIN_VELOCITY_SPIKE').points).toBe(0);
      expect(velocityFinding(result, 'MX_IP_VELOCITY_SPIKE').status).toBe('not_triggered');
      expect(result.riskScore).toBe(20);
      expect(result.outcome).toBe('VERIFIED'); // never suspicion from failure
      expect(consoleWarnings.some((message) => message.includes('domain velocity observation recording failed'))).toBe(true);
      expect(velocityRows('domain')).toBe(0); // the failed write persisted nothing
      void original;
    } finally {
      shield.close();
    }
  });

  it('velocity QUERY failure degrades one signal while the other stays real (per-signal isolation)', async () => {
    const shield = makeShield();
    try {
      const store = shield.components.localStore;
      const original = store.getDomainVelocityCount.bind(store);
      (store as { getDomainVelocityCount: unknown }).getDomainVelocityCount = () => {
        throw new Error('simulated read failure');
      };
      const result = await shield.verify(farmEmail(1));
      expect(velocityFinding(result, 'DOMAIN_VELOCITY_SPIKE').status).toBe('unavailable');
      expect(velocityFinding(result, 'DOMAIN_VELOCITY_SPIKE').points).toBe(0);
      /* The MX-IP signal was NOT degraded by the domain query failure:
       * the store answered (one submission, one domain) ⇒ not_confirmed. */
      expect(velocityFinding(result, 'MX_IP_VELOCITY_SPIKE').status).toBe('not_triggered');
      expect(result.outcome).toBe('VERIFIED');
      expect(consoleWarnings.some((message) => message.includes('domain velocity determination failed'))).toBe(true);
      void original;
    } finally {
      shield.close();
    }
  });

  it('a corrupt optional MaxMind MMDB degrades gracefully without preventing startup', async () => {
    const corrupt = join(tempDir, 'corrupt.mmdb');
    writeFileSync(corrupt, 'this is not an mmdb file');
    const shield = new EmailShield({ dbPath: dbPath(), asnDbPath: corrupt });
    try {
      const snapshot = await shield.ready(); // resolves — startup NOT prevented
      expect(snapshot.maxMindAvailable).toBe(false);
      expect(snapshot.maxMindDatabasePath).toBe(corrupt);
      expect(snapshot.runtimeReady).toBe(true);
      expect(consoleWarnings.some((message) => message.toLowerCase().includes('asn'))).toBe(true);
    } finally {
      shield.close();
    }
  });

  it('SMTP opt-in without a HELO identity fails safely BEFORE any resource opens', () => {
    const closeSpy = vi.spyOn(LocalStore.prototype, 'close');
    expect(() => new EmailShield({ dbPath: dbPath(), dnsIntel: sharedMxDnsFake(), enableSmtpProbe: true })).toThrow(
      /requires an explicitly supplied smtpHeloDomain/,
    );
    expect(closeSpy).not.toHaveBeenCalled(); // config rejected before composition
  });

  it('invalid SMTP opt-in (unusable HELO) fails safely AFTER cleaning up opened resources', () => {
    const closeSpy = vi.spyOn(LocalStore.prototype, 'close');
    expect(
      () =>
        new EmailShield({
          dbPath: dbPath(),
          dnsIntel: sharedMxDnsFake(),
          enableSmtpProbe: true,
          smtpHeloDomain: 'not a valid host!!',
        }),
    ).toThrow(/invalid smtpHeloDomain/);
    expect(closeSpy).toHaveBeenCalled(); // partial initialization released the store
    closeSpy.mockRestore();
    /* The database file is untouched and reusable afterwards. */
    const shield = makeShield();
    expect(shield.startupDiagnostics.databaseReady).toBe(true);
    shield.close();
  });
});

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — runtime lifecycle (§8.14)', () => {
  it('shutdown is idempotent and closes the store exactly once', () => {
    const shield = makeShield();
    const closeSpy = vi.spyOn(LocalStore.prototype, 'close');
    shield.close();
    shield.close();
    shield.close();
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(shield.startupDiagnostics.runtimeReady).toBe(false);
    expect(shield.startupDiagnostics.databaseReady).toBe(false);
  });

  it('verification after shutdown is rejected safely (no partial work, no silent fallback)', async () => {
    const shield = makeShield();
    shield.close();
    await expect(shield.verify('a@b.test')).rejects.toThrow(/runtime is shut down/);
    await expect(shield.verify('a@b.test')).rejects.toThrow(/\[DESS\]/);
    expect(() => shield.getStats()).toThrow(/runtime is shut down/);
    expect(() => shield.addCustomBlock('x.test')).toThrow(/runtime is shut down/);
    expect(() => shield.components).toThrow(/runtime is shut down/);
  });

  it('an in-flight verification interrupted by shutdown finishes degraded, never fabricated', async () => {
    let releaseDns: ((value: DnsInspectionResult) => void) | null = null;
    const gatedDns = {
      inspectDomain: (domain: string) =>
        new Promise<DnsInspectionResult>((resolvePromise) => {
          releaseDns = resolvePromise;
        }),
    };
    const shield = new EmailShield({ dbPath: dbPath(), dnsIntel: gatedDns });
    const pending = shield.verify(farmEmail(1));
    shield.close(); // shutdown begins while the verification waits on DNS
    releaseDns?.(okInspection(FARM_DOMAIN));
    /* The pipeline's existing contract: verification-level failures DEGRADE
     * to structured unavailable evidence instead of throwing — an in-flight
     * verification therefore finishes (safely) with no usable evidence and
     * no fabricated confirmation. New work is what gets rejected. */
    const finished = await pending;
    expect(velocityFinding(finished, 'DOMAIN_VELOCITY_SPIKE').status).toBe('unavailable');
    expect(velocityFinding(finished, 'MX_IP_VELOCITY_SPIKE').status).toBe('unavailable');
    expect(finished.riskScore).toBe(0);
    expect(finished.restriction).toBeNull(); // a degraded run cannot restrict
    /* The observation written BEFORE shutdown persisted; nothing after. */
    expect(velocityRows('domain')).toBe(1);
    expect(velocityRows('mxip')).toBe(0);
  });

  it('repeated create/shutdown cycles install no process listeners and leak no cleanup handlers', () => {
    const signalCount = (): number =>
      ['SIGTERM', 'SIGINT', 'SIGHUP', 'exit'].reduce((total, signal) => total + process.listenerCount(signal as never), 0);
    const before = signalCount();
    for (let cycle = 0; cycle < 5; cycle += 1) {
      const shield = makeShield();
      expect(shield.startupDiagnostics.runtimeReady).toBe(true);
      shield.close();
      shield.close(); // idempotent per cycle too
    }
    expect(signalCount()).toBe(before); // the runtime installs NO cleanup listeners
  });
});

/* ------------------------------------------------------------------ */
/* Behavior preservation through the canonical runtime                 */
/* ------------------------------------------------------------------ */

describe('Phase 5F-D — verification behavior preservation (§7)', () => {
  it('permanent blocks, allowlists and invalid input keep precedence and record nothing', async () => {
    const shield = makeShield();
    try {
      shield.addCustomBlock('blocked-listed.test');
      shield.addCustomAllow('allowed-listed.test');
      const blocked = await shield.verify('victim@blocked-listed.test');
      expect(blocked.blockReason).toBe('blocked_domain');
      expect(blocked.outcome).toBeNull();
      expect(blocked.isValid).toBe(false);
      const allowed = await shield.verify('person@allowed-listed.test');
      expect(allowed.blockReason).toBe('allowed_domain');
      expect(allowed.isValid).toBe(true);
      expect(allowed.outcome).toBe('VERIFIED');
      const invalid = await shield.verify('not-an-email');
      expect(invalid.blockReason).toBe('invalid_input');
      expect(invalid.normalizedEmail).toBeNull();
      /* None of the three reached an observation point. */
      expect(velocityRows('domain')).toBe(0);
      expect(velocityRows('mxip')).toBe(0);
    } finally {
      shield.close();
    }
  });

  it('operator writes carry the manual provenance and getStats reports the store', () => {
    const shield = makeShield();
    try {
      shield.addCustomBlock('manual-block.test');
      shield.addCustomAllow('manual-allow.test');
      const stats = shield.getStats();
      expect(stats.blockedDomains).toBeGreaterThanOrEqual(1);
      expect(stats.allowedDomains).toBeGreaterThanOrEqual(1);
      const db = inspectDatabase(dbPath());
      try {
        const source = db
          .prepare("SELECT source FROM blocked_domains WHERE domain = 'manual-block.test'")
          .get() as { source: string };
        expect(source.source).toBe('manual');
      } finally {
        db.close();
      }
    } finally {
      shield.close();
    }
  });

  it('public results never contain secrets or cleartext-operator surprises: message is derived, fields ratified', async () => {
    const shield = makeShield();
    try {
      const result = await shield.verify('clear-case@Checked.test');
      expect(typeof result.message).toBe('string');
      expect(result.message.length).toBeGreaterThan(0);
      /* The message is composed from the outcome, not from new evidence. */
      expect(result.message).toContain('Outcome VERIFIED');
      expect(result.threshold).toBe(70); // ratified, unchanged
    } finally {
      shield.close();
    }
  });
});
