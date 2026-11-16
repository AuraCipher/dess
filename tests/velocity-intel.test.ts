/**
 * [DESS] Phase 5F-C test suite — internal velocity observation storage and
 * the real InternalVelocityProvider (EX-16, DESS_DECISIONS.md §8.13).
 *
 * Coverage: policy exactness/frozenness; domain and MX-IP velocity windows,
 * thresholds and distinct-counting; the 24 h sliding dedup; window/purge
 * boundary handling; IP canonicalization; privacy (hash-only identity);
 * duplicate suppression under repetition and across store instances;
 * lifecycle/invalid-input rejection; retention purge (explicit + open
 * sweep + timer contract); restart persistence; provider tri-state
 * determinations incl. per-signal failure isolation and no-fabrication;
 * provider determinations scoring +30/+60/0 through scoreRiskEvidence.
 * Every test runs against an isolated temporary SQLite file; no network.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { LocalStore, type LocalStoreOptions } from '../src/core/db/local-store';
import { InternalVelocityProvider } from '../src/core/engine/velocity-intel';
import {
  VELOCITY_POLICY,
  VELOCITY_POLICY_VERSION,
} from '../src/core/engine/velocity-policy';
import {
  scoreRiskEvidence,
  type DnsRiskEvidence,
  type RiskEvidence,
  type VelocityRiskEvidence,
} from '../src/core/engine/risk-scoring';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const DAY_MS = 86_400_000;
/**
 * Test epoch: minute-aligned wall clock. All boundary math in this suite is
 * RELATIVE (T0 ± windowMs/dedup/retention), and the store's constructor runs
 * a wall-clock retention sweep at open — so T0 must be "now", not a fixed
 * ancient epoch, or reopened stores would (correctly) purge the fixtures.
 */
const T0 = Math.floor(Date.now() / 60_000) * 60_000;
const DOMAIN_WINDOW_MS = VELOCITY_POLICY.domain.windowMs;
const MXIP_WINDOW_MS = VELOCITY_POLICY.mxIp.windowMs;
const DEDUP_MS = VELOCITY_POLICY.dedupWindowMs;

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-velocity-');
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

/**
 * Store on its OWN database file (tests that create several RECORDING stores
 * within one test need isolated histories; makeStore() deliberately shares
 * one file for cross-instance/ restart tests).
 */
function makeIsolatedStore(suffix: string): LocalStore {
  return new LocalStore({ databasePath: join(tempDir, `dess${suffix}.sqlite`), autoSeedIfEmpty: false });
}

type NamedRow = { name: string };

/** Number of physical rows in an observation table (out-of-band, read-only). */
function rawRowCount(path: string, table: 'velocity_domain_observations' | 'velocity_mxip_observations'): number {
  const raw = inspectDatabase(path);
  const row = raw.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
  raw.close();
  return row.n;
}

/**
 * Records `count` distinct subjects for one domain, ALL at the same instant
 * (distinct identities dedup independently; a shared instant keeps every
 * window/boundary expectation exact).
 */
function recordDistinctDomainSubjects(
  store: LocalStore,
  domain: string,
  count: number,
  observedAt: number,
): void {
  for (let index = 0; index < count; index += 1) {
    const result = store.recordDomainVelocityObservation({
      subject: `user${index}@${domain}`,
      domain,
      observedAt,
    });
    expect(result.counted).toBe(true);
  }
}

/**
 * Records `addresses` distinct email subjects spread EXACTLY over `domains`
 * distinct domains behind one IP (base distribution + remainder), so both
 * MX-IP thresholds can be probed at their exact boundaries.
 */
function recordSpread(
  store: LocalStore,
  ip: string,
  domains: number,
  addresses: number,
  observedAt: number,
): void {
  const base = Math.floor(addresses / domains);
  const remainder = addresses % domains;
  let index = 0;
  for (let d = 0; d < domains; d += 1) {
    const perDomain = base + (d < remainder ? 1 : 0);
    for (let a = 0; a < perDomain; a += 1) {
      const result = store.recordMxIpVelocityObservation({
        subject: `user${index}@domain${d}.example`,
        domain: `domain${d}.example`,
        ip,
        observedAt,
      });
      expect(result.counted).toBe(true);
      index += 1;
    }
  }
  expect(index).toBe(addresses);
}

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');

/* ------------------------------------------------------------------ */
/* Policy                                                              */
/* ------------------------------------------------------------------ */

describe('VELOCITY_POLICY (EX-16 §8.13 initial policy)', () => {
  it('carries exactly the approved initial windows and thresholds', () => {
    expect(VELOCITY_POLICY.version).toBe(VELOCITY_POLICY_VERSION);
    expect(VELOCITY_POLICY.domain).toEqual({ windowMs: 15 * 60 * 1000, thresholdDistinctEmails: 30 });
    expect(VELOCITY_POLICY.mxIp).toEqual({
      windowMs: 30 * 60 * 1000,
      thresholdDistinctEmails: 100,
      thresholdDistinctDomains: 20,
    });
    expect(VELOCITY_POLICY.dedupWindowMs).toBe(DAY_MS);
    expect(VELOCITY_POLICY.retentionMs).toBe(DAY_MS);
  });

  it('is deeply frozen and stays valid after mutation attempts', () => {
    expect(Object.isFrozen(VELOCITY_POLICY)).toBe(true);
    expect(Object.isFrozen(VELOCITY_POLICY.domain)).toBe(true);
    expect(Object.isFrozen(VELOCITY_POLICY.mxIp)).toBe(true);
    const tampered = VELOCITY_POLICY as unknown as Record<string, unknown>;
    expect(() => {
      tampered.domain = { windowMs: 1, thresholdDistinctEmails: 1 };
    }).toThrow();
    expect(() => {
      (VELOCITY_POLICY.mxIp as unknown as Record<string, unknown>).thresholdDistinctEmails = 1;
    }).toThrow();
    expect(VELOCITY_POLICY.domain.thresholdDistinctEmails).toBe(30);
    expect(VELOCITY_POLICY.mxIp.thresholdDistinctEmails).toBe(100);
  });
});

/* ------------------------------------------------------------------ */
/* Domain velocity storage                                             */
/* ------------------------------------------------------------------ */

describe('Domain velocity observation storage', () => {
  it('counts 29 distinct addresses → not confirmed, 30 → confirmed, 31 → confirmed', () => {
    const store = makeIsolatedStore('-29');
    recordDistinctDomainSubjects(store, 'burner.example', 29, T0);
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 1000 })).toBe(29);

    const store2 = makeIsolatedStore('-30');
    recordDistinctDomainSubjects(store2, 'burner.example', 30, T0);
    expect(store2.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 1000 })).toBe(30);

    const store3 = makeIsolatedStore('-31');
    recordDistinctDomainSubjects(store3, 'burner.example', 31, T0);
    expect(store3.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 1000 })).toBe(31);
    store.close();
    store2.close();
    store3.close();
  });

  it('counts 30 submissions of the SAME address as ONE distinct address (retries never inflate)', () => {
    const store = makeStore();
    for (let index = 0; index < 30; index += 1) {
      const counted = store.recordDomainVelocityObservation({
        subject: 'same.user@burner.example',
        domain: 'burner.example',
        observedAt: T0 + index,
      });
      // Exactly the first submission advances the distinct history.
      expect(counted.counted).toBe(index === 0);
    }
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 1000 })).toBe(1);
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(1);
    store.close();
  });

  it('makes the same address eligible again after the full 24 h dedup period (sliding, boundary exact)', () => {
    const store = makeStore();
    expect(store.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 }).counted).toBe(true);
    // One millisecond BEFORE the boundary is still deduplicated.
    expect(store.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 + DEDUP_MS - 1 }).counted).toBe(false);
    // Exactly 24 h later the dedup period has fully elapsed → counted again.
    expect(store.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 + DEDUP_MS }).counted).toBe(true);
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(1); // upsert refreshed, never duplicated
    store.close();
  });

  it('excludes observations exactly windowMs old from the rolling window (conservative boundary)', () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 5, T0);
    // 1 ms before the boundary: every observation is strictly inside the window.
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + DOMAIN_WINDOW_MS - 1 })).toBe(5);
    // Exactly windowMs old: EXCLUDED (observed_at > now - windowMs is strict).
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + DOMAIN_WINDOW_MS })).toBe(0);
    store.close();
  });

  it('includes the current submission in its own assessment and isolates different domains', () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 30, T0);
    // The 30th submission was persisted; a query at the same instant sees it.
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 29 })).toBe(30);
    // A different domain shares nothing.
    expect(store.getDomainVelocityCount({ domain: 'other.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 29 })).toBe(0);
    store.close();
  });

  it('normalizes the domain consistently for storage and queries', () => {
    const store = makeStore();
    store.recordDomainVelocityObservation({ subject: 'user@burner.example', domain: 'Burner.Example ', observedAt: T0 });
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toBe(1);
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(1);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* MX-IP velocity storage                                              */
/* ------------------------------------------------------------------ */

describe('MX-IP velocity observation storage', () => {
  const IP = '192.0.2.10';

  it('99 distinct addresses across 20 domains → below the email threshold', () => {
    const store = makeStore();
    recordSpread(store, IP, 20, 99, T0);
    expect(store.getMxIpVelocityCounts({ ip: IP, windowMs: MXIP_WINDOW_MS, now: T0 + 1000 })).toEqual({
      distinctEmails: 99,
      distinctDomains: 20,
    });
    store.close();
  });

  it('100 distinct addresses from only 19 domains → below the domain threshold', () => {
    const store = makeStore();
    recordSpread(store, IP, 19, 100, T0);
    expect(store.getMxIpVelocityCounts({ ip: IP, windowMs: MXIP_WINDOW_MS, now: T0 + 1000 })).toEqual({
      distinctEmails: 100,
      distinctDomains: 19,
    });
    store.close();
  });

  it('100 distinct addresses across 20 distinct domains → both thresholds met', () => {
    const store = makeStore();
    recordSpread(store, IP, 20, 100, T0);
    expect(store.getMxIpVelocityCounts({ ip: IP, windowMs: MXIP_WINDOW_MS, now: T0 + 1000 })).toEqual({
      distinctEmails: 100,
      distinctDomains: 20,
    });
    store.close();
  });

  it('repeated (email, domain, IP) submissions inflate NEITHER count; repeated one-domain traffic inflates neither', () => {
    const store = makeStore();
    for (let index = 0; index < 30; index += 1) {
      const counted = store.recordMxIpVelocityObservation({
        subject: 'same.user@burner.example',
        domain: 'burner.example',
        ip: IP,
        observedAt: T0 + index,
      });
      expect(counted.counted).toBe(index === 0);
    }
    expect(store.getMxIpVelocityCounts({ ip: IP, windowMs: MXIP_WINDOW_MS, now: T0 + 1000 })).toEqual({
      distinctEmails: 1,
      distinctDomains: 1,
    });
    expect(rawRowCount(dbPath(), 'velocity_mxip_observations')).toBe(1);
    store.close();
  });

  it('handles the same email behind different IPs independently', () => {
    const store = makeStore();
    store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 });
    store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.11', observedAt: T0 });
    expect(store.getMxIpVelocityCounts({ ip: '192.0.2.10', windowMs: MXIP_WINDOW_MS, now: T0 })).toEqual({ distinctEmails: 1, distinctDomains: 1 });
    expect(store.getMxIpVelocityCounts({ ip: '192.0.2.11', windowMs: MXIP_WINDOW_MS, now: T0 })).toEqual({ distinctEmails: 1, distinctDomains: 1 });
    expect(rawRowCount(dbPath(), 'velocity_mxip_observations')).toBe(2);
    store.close();
  });

  it('unifies every accepted IPv4/IPv6 spelling of an address to one dedup key', () => {
    const store = makeStore();
    // IPv4: exact decimal form only (leading zeros are rejected by Node's parser).
    store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 });
    expect(store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 + 1 }).counted).toBe(false);
    expect(store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: ' 192.0.2.10 ', observedAt: T0 + 2 }).counted).toBe(false);

    // IPv6: upper/lower, padded, compressed, and embedded-quad spellings unify.
    store.recordMxIpVelocityObservation({ subject: 'b@burner.example', domain: 'burner.example', ip: '2001:0DB8:0:0:0:0:0:1', observedAt: T0 });
    expect(store.recordMxIpVelocityObservation({ subject: 'b@burner.example', domain: 'burner.example', ip: '2001:db8::1', observedAt: T0 + 1 }).counted).toBe(false);
    expect(store.recordMxIpVelocityObservation({ subject: 'b@burner.example', domain: 'burner.example', ip: '2001:0db8:0000:0000:0000:0000:0000:0001', observedAt: T0 + 2 }).counted).toBe(false);

    store.recordMxIpVelocityObservation({ subject: 'c@burner.example', domain: 'burner.example', ip: '::ffff:192.0.2.1', observedAt: T0 });
    expect(store.recordMxIpVelocityObservation({ subject: 'c@burner.example', domain: 'burner.example', ip: '::ffff:c000:201', observedAt: T0 + 1 }).counted).toBe(false);
    expect(store.recordMxIpVelocityObservation({ subject: 'c@burner.example', domain: 'burner.example', ip: '0:0:0:0:0:ffff:192.0.2.1', observedAt: T0 + 2 }).counted).toBe(false);
    expect(store.recordMxIpVelocityObservation({ subject: 'c@burner.example', domain: 'burner.example', ip: '::FFFF:C000:201', observedAt: T0 + 3 }).counted).toBe(false);

    // The full IPv6 expansion is one canonical stored value.
    const raw = inspectDatabase(dbPath());
    const ips = (raw.prepare('SELECT ip FROM velocity_mxip_observations ORDER BY ip').all() as Array<{ ip: string }>).map((r) => r.ip);
    raw.close();
    expect(ips).toEqual(['0:0:0:0:0:ffff:c000:201', '192.0.2.10', '2001:db8:0:0:0:0:0:1']);
    store.close();
  });

  it('rejects anything that is not a valid routing IP and stores nothing', () => {
    const store = makeStore();
    for (const bad of ['mail.burner.example', '', '192.0.2', '192.000.002.010', 'fe80::1%eth0', ':::']) {
      expect(() => store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: bad, observedAt: T0 })).toThrow();
      expect(() => store.getMxIpVelocityCounts({ ip: bad, windowMs: MXIP_WINDOW_MS, now: T0 })).toThrow();
    }
    expect(rawRowCount(dbPath(), 'velocity_mxip_observations')).toBe(0);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* Privacy, persistence, concurrency, lifecycle                        */
/* ------------------------------------------------------------------ */

describe('Velocity observation privacy and identity', () => {
  it('stores ONLY SHA-256 subject hashes — never the cleartext email', () => {
    const store = makeStore();
    const email = 'secret.person@burner.example';
    store.recordDomainVelocityObservation({ subject: email, domain: 'burner.example', observedAt: T0 });
    store.recordMxIpVelocityObservation({ subject: email, domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 });
    store.close();

    const raw = inspectDatabase(dbPath());
    for (const table of ['velocity_domain_observations', 'velocity_mxip_observations']) {
      const rows = raw.prepare(`SELECT email_hash FROM ${table}`).all() as Array<{ email_hash: string }>;
      expect(rows).toHaveLength(table === 'velocity_domain_observations' ? 1 : 1);
      for (const row of rows) {
        expect(row.email_hash).toMatch(/^[0-9a-f]{64}$/);
        expect(row.email_hash).toBe(sha256(email));
        // The cleartext must appear nowhere in the stored bytes.
        const bytes = raw.prepare(`SELECT * FROM ${table}`).all();
        expect(JSON.stringify(bytes)).not.toContain('secret.person');
        expect(JSON.stringify(bytes)).not.toContain('secret');
      }
    }
    raw.close();
  });

  it('prevents duplicates under repetition via the database constraint (50 inserts → 1 row)', () => {
    const store = makeStore();
    let countedTrue = 0;
    for (let index = 0; index < 50; index += 1) {
      if (store.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 + index }).counted) {
        countedTrue += 1;
      }
    }
    expect(countedTrue).toBe(1);
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(1);
    store.close();
  });

  it('shares observations and dedup across store instances on the same database', () => {
    const storeA = makeStore();
    expect(storeA.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 }).counted).toBe(true);
    storeA.close();

    const storeB = makeStore(); // new instance, same file
    expect(storeB.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toBe(1);
    // Same database-level dedup invariant: B does not double-count.
    expect(storeB.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 + 1000 }).counted).toBe(false);
    // ...while a genuinely new subject counts.
    expect(storeB.recordDomainVelocityObservation({ subject: 'b@burner.example', domain: 'burner.example', observedAt: T0 + 1000 }).counted).toBe(true);
    expect(storeB.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + 1000 })).toBe(2);
    storeB.close();
  });

  it('keeps unexpired observation history across a process restart', () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 10, T0);
    store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 });
    store.close();

    const reopened = makeStore();
    expect(reopened.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 + DOMAIN_WINDOW_MS - 1 })).toBe(10);
    expect(reopened.getMxIpVelocityCounts({ ip: '192.0.2.10', windowMs: MXIP_WINDOW_MS, now: T0 + MXIP_WINDOW_MS - 1 })).toEqual({ distinctEmails: 1, distinctDomains: 1 });
    reopened.close();
  });

  it('throws on closed-store use and on invalid input, persisting nothing', () => {
    const store = makeStore();
    store.close();
    expect(() => store.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: T0 })).toThrow();
    expect(() => store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 })).toThrow();
    expect(() => store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toThrow();
    expect(() => store.getMxIpVelocityCounts({ ip: '192.0.2.10', windowMs: MXIP_WINDOW_MS, now: T0 })).toThrow();
    expect(() => store.purgeExpiredVelocityObservations({ now: T0 })).toThrow();

    const open = makeStore();
    expect(() => open.recordDomainVelocityObservation({ subject: '', domain: 'burner.example', observedAt: T0 })).toThrow();
    expect(() => open.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'not a domain', observedAt: T0 })).toThrow();
    expect(() => open.recordDomainVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', observedAt: 1.5 })).toThrow();
    expect(() => open.getDomainVelocityCount({ domain: 'burner.example', windowMs: 0, now: T0 })).toThrow();
    expect(() => open.getDomainVelocityCount({ domain: 'burner.example', windowMs: -1, now: T0 })).toThrow();
    expect(() => open.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: 1.5 })).toThrow();
    expect(() => open.getMxIpVelocityCounts({ ip: '192.0.2.10', windowMs: 0, now: T0 })).toThrow();
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(0);
    expect(rawRowCount(dbPath(), 'velocity_mxip_observations')).toBe(0);
    open.close();
  });
});

/* ------------------------------------------------------------------ */
/* Retention and correctness independent of cleanup                    */
/* ------------------------------------------------------------------ */

describe('Velocity observation retention', () => {
  it('purges rows at or beyond the 24 h retention boundary and keeps the rest', () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 3, T0);
    recordDistinctDomainSubjects(store, 'old.example', 2, T0 - DAY_MS); // exactly retentionMs old
    recordDistinctDomainSubjects(store, 'older.example', 2, T0 - DAY_MS - 1);
    store.recordMxIpVelocityObservation({ subject: 'a@burner.example', domain: 'burner.example', ip: '192.0.2.10', observedAt: T0 - DAY_MS });

    const purged = store.purgeExpiredVelocityObservations({ now: T0 });
    expect(purged).toEqual({ domain: 4, mxIp: 1 }); // <= cutoff removed (exact-boundary row included)
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toBe(3);
    expect(store.getDomainVelocityCount({ domain: 'old.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toBe(0);
    store.close();
  });

  it('excludes expired rows from windows even when physical cleanup has not run', () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 3, T0);
    // 24 h later, with the rows still physically present (no purge yet),
    // nothing may count in a fresh 15-min window — the cutoff filter owns this.
    const later = T0 + DAY_MS + 60_000;
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(3);
    expect(store.getDomainVelocityCount({ domain: 'burner.example', windowMs: DOMAIN_WINDOW_MS, now: later })).toBe(0);
    expect(store.purgeExpiredVelocityObservations({ now: later })).toEqual({ domain: 3, mxIp: 0 });
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(0);
    store.close();
  });

  it('runs the bounded sweep once at open (constructor) and keeps counts correct afterwards', () => {
    // Seed an expired row, close, reopen: the open sweep removes it.
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'stale.example', 2, T0 - DAY_MS - 60_000);
    store.close();

    const reopened = makeStore();
    expect(rawRowCount(dbPath(), 'velocity_domain_observations')).toBe(0);
    expect(reopened.getDomainVelocityCount({ domain: 'stale.example', windowMs: DOMAIN_WINDOW_MS, now: T0 })).toBe(0);
    reopened.close();
  });
});

/* ------------------------------------------------------------------ */
/* The real InternalVelocityProvider                                   */
/* ------------------------------------------------------------------ */

describe('InternalVelocityProvider (EX-16 §8.13)', () => {
  function makeProvider(store: LocalStore, now: () => number, diagnostics?: (message: string) => void): InternalVelocityProvider {
    return new InternalVelocityProvider({ store, now, diagnostics });
  }

  it('requires a real LocalStore and rejects substitutes', () => {
    const fake = { getDomainVelocityCount: () => 999, getMxIpVelocityCounts: () => ({ distinctEmails: 999, distinctDomains: 999 }) };
    expect(() => new InternalVelocityProvider({ store: fake as unknown as LocalStore })).toThrow(TypeError);
    expect(() => new InternalVelocityProvider({ store: null as unknown as LocalStore })).toThrow(TypeError);
    expect(() => new InternalVelocityProvider({ store: makeStore(), now: 'x' as unknown as () => number })).toThrow(TypeError);
  });

  it('returns not_confirmed for BOTH signals on an empty store — absence is never evidence', async () => {
    const store = makeStore();
    const provider = makeProvider(store, () => T0);
    await expect(provider.getVelocityEvidence('burner.example', '192.0.2.10')).resolves.toEqual({
      domainSpike: 'not_confirmed',
      mxIpSpike: 'not_confirmed',
    });
    store.close();
  });

  it('confirms the domain spike exactly at 30 distinct addresses and not below', async () => {
    const store = makeIsolatedStore('-d29');
    recordDistinctDomainSubjects(store, 'burner.example', 29, T0);
    const provider = makeProvider(store, () => T0 + 1000);
    await expect(provider.getVelocityEvidence('burner.example', null)).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'unavailable' });

    const store2 = makeIsolatedStore('-d30');
    recordDistinctDomainSubjects(store2, 'burner.example', 30, T0);
    const provider2 = makeProvider(store2, () => T0 + 1000);
    await expect(provider2.getVelocityEvidence('burner.example', null)).resolves.toEqual({ domainSpike: 'confirmed', mxIpSpike: 'unavailable' });
    store.close();
    store2.close();
  });

  it('confirms the MX-IP spike only when BOTH thresholds hold in the same window', async () => {
    const belowEmails = makeIsolatedStore('-m99');
    recordSpread(belowEmails, '192.0.2.10', 20, 99, T0); // 99 emails, 20 domains
    const belowDomains = makeIsolatedStore('-m19');
    recordSpread(belowDomains, '192.0.2.10', 19, 100, T0); // 100 emails, 19 domains
    const both = makeIsolatedStore('-m20');
    recordSpread(both, '192.0.2.10', 20, 100, T0); // 100 emails, 20 domains
    const provider = makeProvider(belowEmails, () => T0 + 1000);
    const provider2 = makeProvider(belowDomains, () => T0 + 1000);
    const provider3 = makeProvider(both, () => T0 + 1000);
    await expect(provider.getVelocityEvidence('domain0.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' });
    await expect(provider2.getVelocityEvidence('domain0.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' });
    await expect(provider3.getVelocityEvidence('domain0.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'confirmed' });
    belowEmails.close();
    belowDomains.close();
    both.close();
  });

  it('windows roll: a spike outside the window is not confirmed at a later instant', async () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 30, T0);
    const provider = makeProvider(store, () => T0 + DOMAIN_WINDOW_MS); // exactly windowMs old → excluded
    await expect(provider.getVelocityEvidence('burner.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' });
    store.close();
  });

  it('treats a missing routing IP as mxIpSpike unavailable while still evaluating the domain spike', async () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 30, T0);
    const provider = makeProvider(store, () => T0 + 1000);
    await expect(provider.getVelocityEvidence('burner.example', null)).resolves.toEqual({ domainSpike: 'confirmed', mxIpSpike: 'unavailable' });
    store.close();
  });

  it('isolates per-signal storage failures: unavailable + diagnostic, never fabricated, other signal intact', async () => {
    const failingDomain = new (class extends LocalStore {
      public override getDomainVelocityCount(): number {
        throw new Error('injected domain count failure');
      }
    })({ databasePath: dbPath(), autoSeedIfEmpty: false });

    const diagnostics: string[] = [];
    const provider = makeProvider(failingDomain, () => T0, (message) => diagnostics.push(message));
    await expect(provider.getVelocityEvidence('burner.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'unavailable', mxIpSpike: 'not_confirmed' });
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]).toContain('domain velocity determination failed');
    expect(diagnostics[0]).toContain('injected domain count failure');
    failingDomain.close();

    const failingMxIp = new (class extends LocalStore {
      public override getMxIpVelocityCounts(): { distinctEmails: number; distinctDomains: number } {
        throw new Error('injected MX-IP count failure');
      }
    })({ databasePath: dbPath(), autoSeedIfEmpty: false });
    const diagnostics2: string[] = [];
    const provider2 = makeProvider(failingMxIp, () => T0, (message) => diagnostics2.push(message));
    await expect(provider2.getVelocityEvidence('burner.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'not_confirmed', mxIpSpike: 'unavailable' });
    expect(diagnostics2).toHaveLength(1);
    expect(diagnostics2[0]).toContain('MX-IP velocity determination failed');
    failingMxIp.close();
  });

  it('never lets a failing store masquerade as confirmed (closed store → both unavailable)', async () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 40, T0); // above threshold while open
    store.close();

    const diagnostics: string[] = [];
    const provider = makeProvider(store, () => T0, (message) => diagnostics.push(message));
    await expect(provider.getVelocityEvidence('burner.example', '192.0.2.10')).resolves.toEqual({ domainSpike: 'unavailable', mxIpSpike: 'unavailable' });
    expect(diagnostics).toHaveLength(2);
    expect(diagnostics.every((message) => message.includes('determination failed'))).toBe(true);
  });

  it('uses the injected clock for both determinations of one answer (consistent snapshot)', async () => {
    const store = makeStore();
    recordDistinctDomainSubjects(store, 'burner.example', 30, T0);
    const clock = vi.fn(() => T0 + 1000);
    const provider = makeProvider(store, clock as unknown as () => number);
    await provider.getVelocityEvidence('burner.example', '192.0.2.10');
    expect(clock).toHaveBeenCalledTimes(1); // one clock reading shared by both signals
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* Provider determinations score through scoreRiskEvidence             */
/* ------------------------------------------------------------------ */

describe('Velocity determinations → risk scoring deltas', () => {
  const baseDns: DnsRiskEvidence = {
    dnsStatus: 'ok',
    hasMx: true,
    usedARecordFallback: false,
    hasSpf: false,
    hasDmarc: false,
  };

  function evidence(velocity: VelocityRiskEvidence): RiskEvidence {
    return {
      dns: baseDns,
      asn: { riskAssociated: false },
      smtp: { catchAll: 'unavailable' },
      lexical: { highEntropyLocal: null, keyboardWalk: null, sequentialDigits: null },
      velocity,
      enterprise: { verifiedEnterpriseMx: null },
    };
  }

  it('scores confirmed domain spike at exactly +30', () => {
    const none = scoreRiskEvidence(evidence({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' }));
    const domain = scoreRiskEvidence(evidence({ domainSpike: 'confirmed', mxIpSpike: 'not_confirmed' }));
    expect(domain.score - none.score).toBe(30);
  });

  it('scores confirmed MX-IP spike at exactly +30', () => {
    const none = scoreRiskEvidence(evidence({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' }));
    const mxIp = scoreRiskEvidence(evidence({ domainSpike: 'not_confirmed', mxIpSpike: 'confirmed' }));
    expect(mxIp.score - none.score).toBe(30);
  });

  it('scores both confirmed spikes at exactly +60 — one velocity family, additive points', () => {
    const none = scoreRiskEvidence(evidence({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' }));
    const both = scoreRiskEvidence(evidence({ domainSpike: 'confirmed', mxIpSpike: 'confirmed' }));
    expect(both.score - none.score).toBe(60);
  });

  it('scores unknown and unavailable velocity at zero', () => {
    const none = scoreRiskEvidence(evidence({ domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed' }));
    // Both signals degraded/unknown ⇒ the velocity family contributes nothing.
    const degraded = scoreRiskEvidence(evidence({ domainSpike: 'unavailable', mxIpSpike: 'unavailable' }));
    expect(degraded.score).toBe(none.score);
    expect(degraded.findings.filter((f) => f.signal === 'DOMAIN_VELOCITY_SPIKE' || f.signal === 'MX_IP_VELOCITY_SPIKE').every((f) => f.points === 0)).toBe(true);
    // One unavailable signal never suppresses the OTHER confirmed signal:
    // exactly the confirmed one contributes its +30.
    const mixed1 = scoreRiskEvidence(evidence({ domainSpike: 'confirmed', mxIpSpike: 'unavailable' }));
    const mixed2 = scoreRiskEvidence(evidence({ domainSpike: 'unavailable', mxIpSpike: 'confirmed' }));
    expect(mixed1.score - none.score).toBe(30);
    expect(mixed2.score - none.score).toBe(30);
  });
});
