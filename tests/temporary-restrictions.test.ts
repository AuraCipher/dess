/**
 * [DESS] temporary-restrictions test suite (Phase 5F-A storage).
 *
 * Coverage (phase directive §10 — Expiry and persistence):
 *   - schema shape, fixed 168-hour duration, idempotent DDL;
 *   - exact-email vs domain scope semantics (hash-only subject identity,
 *     no cleartext email at rest, subject labels);
 *   - duplicate-active prevention as a DATABASE invariant (partial unique
 *     index) under sequential and concurrent creators;
 *   - activity judged by expiresAt against the clock — expired rows are
 *     inactive even while active=1, expired cache entries never enforce;
 *   - lazy subject sweep inside the creation transaction (fresh
 *     reassessment can create a new 7-day restriction after expiry);
 *   - explicit expireDueRestrictions() maintenance + cache eviction;
 *   - cross-instance visibility and refreshCaches() re-sync;
 *   - failed transactions never mutate the RAM cache or the database;
 *   - permanent operator lists are never touched by restriction writes;
 *   - strict input validation (fail loudly before any transaction opens).
 *
 * Fully offline and deterministic: every timestamp is controlled through
 * the `now` option (no clock racing); no network access of any kind.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import {
  TEMPORARY_RESTRICTION_DURATION_MS,
  LocalStore,
  type CreateTemporaryRestrictionInput,
  type LocalStoreOptions,
  type TemporaryRestrictionRecord,
} from '../src/core/db/local-store';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/** Fixed base time (Unix ms) — all timestamps derive from this. */
const T0 = 1_700_000_000_000;
const HOUR_MS = 3_600_000;
const EMAIL = 'burner.user@example.com';
const DOMAIN = 'example.com';
const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex');

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-restrictions-');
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

function baseInput(overrides: Partial<CreateTemporaryRestrictionInput> = {}): CreateTemporaryRestrictionInput {
  return {
    subjectType: 'exact_email',
    subject: EMAIL,
    reasonCodes: ['DOMAIN_VELOCITY_SPIKE', 'EXACT_EMAIL_DEFAULT'],
    riskScore: 95,
    riskThreshold: 70,
    policyVersion: 'dess-risk-policy-1',
    evidenceDigest: sha256('evidence'),
    now: T0,
    ...overrides,
  };
}

function rows(db: Database.Database, sql: string, ...params: unknown[]): Array<Record<string, unknown>> {
  return db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
}

/* ------------------------------------------------------------------ */
/* A. Creation semantics                                               */
/* ------------------------------------------------------------------ */

describe('temporary restriction creation', () => {
  it('uses the FIXED approved duration of exactly 168 hours', () => {
    expect(TEMPORARY_RESTRICTION_DURATION_MS).toBe(168 * HOUR_MS);
    const store = makeStore();
    const { created, restriction } = store.createTemporaryRestriction(baseInput());
    expect(created).toBe(true);
    expect(restriction.expiresAt - restriction.createdAt).toBe(TEMPORARY_RESTRICTION_DURATION_MS);
    store.close();
  });

  it('persists the exact-email subject as a SHA-256 hash only — no cleartext email at rest', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput());
    store.close();
    const raw = inspectDatabase(dbPath());
    const stored = rows(raw, 'SELECT * FROM temporary_restrictions');
    expect(stored).toHaveLength(1);
    expect(stored[0].subject_hash).toBe(sha256(EMAIL));
    expect(String(stored[0].subject_hash)).toMatch(/^[0-9a-f]{64}$/);
    expect(stored[0].subject_label).toBeNull();
    /* The raw email must not appear anywhere in the restriction row. */
    for (const value of Object.values(stored[0])) {
      expect(String(value)).not.toContain(EMAIL);
    }
    expect(stored[0].reason_codes).toBe(JSON.stringify(['DOMAIN_VELOCITY_SPIKE', 'EXACT_EMAIL_DEFAULT']));
    expect(stored[0].active).toBe(1);
    raw.close();
  });

  it('domain scope stores the normalized domain label and hashes the domain', () => {
    const store = makeStore();
    const { restriction } = store.createTemporaryRestriction(
      baseInput({ subjectType: 'domain', subject: 'Sub.Example.COM' }),
    );
    expect(restriction.subjectLabel).toBe('sub.example.com'); // requireDomain normalization
    expect(restriction.subjectHash).toBe(sha256('sub.example.com'));
    store.close();
  });

  it('prevents duplicate ACTIVE restrictions for the same subject and scope', () => {
    const store = makeStore();
    const first = store.createTemporaryRestriction(baseInput());
    const second = store.createTemporaryRestriction(baseInput({ riskScore: 75 }));
    expect(first.created).toBe(true);
    expect(second.created).toBe(false);
    expect(second.restriction.id).toBe(first.restriction.id);
    expect(second.restriction.riskScore).toBe(95); // the ORIGINAL row is returned untouched
    expect(second.restriction.createdAt).toBe(T0);
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE active = 1')).toHaveLength(1);
    raw.close();
  });

  it('the same email under a domain restriction stays separately eligible (scope isolation)', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ subjectType: 'exact_email', subject: EMAIL }));
    /* A different address at the same domain is NOT restricted. */
    expect(store.findActiveRestriction('exact_email', 'other.user@example.com', { now: T0 })).toBeNull();
    /* A domain restriction is a different subject than the exact email. */
    store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: DOMAIN }));
    const records = store.listActiveTemporaryRestrictions({ now: T0 });
    expect(records).toHaveLength(2);
    expect(new Set(records.map((record) => record.subjectType))).toEqual(new Set(['exact_email', 'domain']));
    store.close();
  });

  it('exact-email restriction blocks ONLY the exact normalized email (other domain addresses unaffected)', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ subjectType: 'exact_email', subject: EMAIL }));
    expect(store.findActiveRestriction('domain', DOMAIN, { now: T0 })).toBeNull();
    expect(store.findActiveRestriction('exact_email', 'someone.else@example.com', { now: T0 })).toBeNull();
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 })).not.toBeNull();
    store.close();
  });

  it('domain restriction affects every address at the same domain', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: DOMAIN }));
    expect(store.findActiveRestriction('domain', DOMAIN, { now: T0 })).not.toBeNull();
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 })).toBeNull();
    store.close();
  });

  it('is idempotent on reopen (existing database keeps restrictions and schema)', () => {
    const first = makeStore();
    first.createTemporaryRestriction(baseInput());
    first.close();
    const second = makeStore();
    expect(second.findActiveRestriction('exact_email', EMAIL, { now: T0 })).not.toBeNull();
    second.close();
  });
});

/* ------------------------------------------------------------------ */
/* B. Input validation (fail loudly BEFORE any transaction)            */
/* ------------------------------------------------------------------ */

describe('creation input validation', () => {
  it.each([
    ['invalid subjectType', { subjectType: 'mx' as unknown as 'exact_email' }],
    ['empty subject', { subject: '   ' }],
    ['non-string subject', { subject: 42 as unknown as string }],
    ['empty reasonCodes', { reasonCodes: [] }],
    ['non-string reason code', { reasonCodes: [7 as unknown as string] }],
    ['riskScore below range', { riskScore: -1 }],
    ['riskScore above range', { riskScore: 101 }],
    ['non-integer riskScore', { riskScore: 95.5 }],
    ['non-positive threshold', { riskThreshold: 0 }],
    ['empty policyVersion', { policyVersion: ' ' }],
    ['oversized policyVersion', { policyVersion: 'v'.repeat(65) }],
    ['short evidence digest', { evidenceDigest: 'abc123' }],
    ['non-hex evidence digest', { evidenceDigest: 'z'.repeat(64) }],
    ['non-integer now', { now: 1.5 }],
    ['negative now', { now: -1 }],
  ])('rejects %s without persisting anything', (_label, overrides) => {
    const store = makeStore();
    expect(() => store.createTemporaryRestriction(baseInput(overrides))).toThrow();
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();
  });
});

/* ------------------------------------------------------------------ */
/* C. Expiry semantics (clock-judged, never cleanup-dependent)         */
/* ------------------------------------------------------------------ */

describe('expiry and reassessment', () => {
  it('a restriction is active before expiry and INACTIVE after it, even with the row still active=1', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ now: T0 }));
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 })).not.toBeNull();
    const justBefore = store.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS - 1 });
    expect(justBefore).not.toBeNull();
    /* Exactly at expiry (expires_at <= now) the restriction is inactive. */
    const atExpiry = store.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS });
    expect(atExpiry).toBeNull();
    /* The row still lingers as active=1 (audit trail; no cleanup required). */
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE active = 1')).toHaveLength(1);
    raw.close();
  });

  it('expired CACHE entries do not remain active (same instance, warmed cache)', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ now: T0 }));
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 })).not.toBeNull(); // warms cache
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS })).toBeNull();
    store.close();
  });

  it('after expiry the same email is eligible again and a fresh 7-day restriction can be created', () => {
    const store = makeStore();
    const first = store.createTemporaryRestriction(baseInput({ now: T0 }));
    const later = T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS;
    const second = store.createTemporaryRestriction(baseInput({ now: later, evidenceDigest: sha256('fresh evidence') }));
    expect(second.created).toBe(true); // the lazy subject sweep freed the unique index
    expect(second.restriction.id).not.toBe(first.restriction.id);
    expect(second.restriction.createdAt).toBe(later);
    expect(second.restriction.expiresAt).toBe(later + TEMPORARY_RESTRICTION_DURATION_MS);
    store.close();
    const raw = inspectDatabase(dbPath());
    const states = rows(raw, 'SELECT id, active FROM temporary_restrictions ORDER BY id');
    expect(states).toHaveLength(2);
    expect(states[0].active).toBe(0); // old row deactivated
    expect(states[1].active).toBe(1); // new restriction active
    raw.close();
  });

  it('a domain-wide restriction also expires and permits fresh reassessment', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: DOMAIN, now: T0 }));
    const later = T0 + TEMPORARY_RESTRICTION_DURATION_MS + 2 * HOUR_MS;
    expect(store.findActiveRestriction('domain', DOMAIN, { now: later })).toBeNull();
    const renewed = store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: DOMAIN, now: later }));
    expect(renewed.created).toBe(true);
    expect(renewed.restriction.expiresAt).toBe(later + TEMPORARY_RESTRICTION_DURATION_MS);
    store.close();
  });

  it('expireDueRestrictions() deactivates only due rows and evicts the cache', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ now: T0 }));
    const stillActive = store.createTemporaryRestriction(
      baseInput({ subject: 'future@example.com', now: T0 + 10 * HOUR_MS }),
    );
    expect(store.expireDueRestrictions({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toBe(1);
    /* The due restriction is gone from the same instance's cache... */
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toBeNull();
    /* ...while the not-yet-due one remains. */
    expect(store.findActiveRestriction('exact_email', 'future@example.com', { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toEqual(
      stillActive.restriction,
    );
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE subject_hash = ?', sha256(EMAIL))[0].active).toBe(0);
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE subject_hash = ?', sha256('future@example.com'))[0].active).toBe(1);
    raw.close();
  });

  it('expiring a temporary restriction never touches a separate permanent block', () => {
    const store = makeStore();
    store.addBlockedDomain(DOMAIN, 'manual');
    store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: DOMAIN, now: T0 }));
    store.expireDueRestrictions({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS });
    expect(store.isBlockedDomain(DOMAIN)).toBe(true); // permanent block intact
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM blocked_domains')).toHaveLength(1);
    expect(rows(raw, 'SELECT * FROM blocked_domains')[0].source).toBe('manual');
    raw.close();
  });

  it('listActiveTemporaryRestrictions returns only active AND unexpired rows', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ now: T0 - 200 * HOUR_MS })); // already expired
    const live = store.createTemporaryRestriction(baseInput({ subject: 'live@example.com', now: T0 }));
    expect(store.listActiveTemporaryRestrictions({ now: T0 })).toHaveLength(1);
    expect(store.listActiveTemporaryRestrictions({ now: T0 })[0].id).toBe(live.restriction.id);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* D. Concurrency, cross-instance visibility, cache consistency        */
/* ------------------------------------------------------------------ */

describe('concurrency and cross-instance consistency', () => {
  it('concurrent creation creates no duplicate active restrictions', async () => {
    const store = makeStore();
    const results = await Promise.all([
      Promise.resolve(store.createTemporaryRestriction(baseInput({ now: T0 }))),
      Promise.resolve(store.createTemporaryRestriction(baseInput({ now: T0 }))),
      Promise.resolve(store.createTemporaryRestriction(baseInput({ now: T0 }))),
    ]);
    const created = results.filter((result) => result.created);
    expect(created).toHaveLength(1);
    const ids = new Set(results.map((result) => result.restriction.id));
    expect(ids.size).toBe(1); // everyone sees the SAME restriction
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE active = 1')).toHaveLength(1);
    raw.close();
  });

  it('concurrent creation for different subjects creates both', async () => {
    const store = makeStore();
    const results = await Promise.all([
      Promise.resolve(store.createTemporaryRestriction(baseInput({ now: T0 }))),
      Promise.resolve(store.createTemporaryRestriction(baseInput({ subject: 'other@example.com', now: T0 }))),
    ]);
    expect(results.map((result) => result.created)).toEqual([true, true]);
    store.close();
  });

  it('cross-instance: a restriction created by instance B is found by instance A (DB fallback on cache miss)', () => {
    const storeA = makeStore();
    const storeB = makeStore();
    const created = storeB.createTemporaryRestriction(baseInput({ now: T0 }));
    expect(storeA.findActiveRestriction('exact_email', EMAIL, { now: T0 })).toEqual(created.restriction);
    /* And B's duplicate creation returns A-visible existing state. */
    const duplicate = storeA.createTemporaryRestriction(baseInput({ now: T0 }));
    expect(duplicate.created).toBe(false);
    expect(duplicate.restriction.id).toBe(created.restriction.id);
    storeA.close();
    storeB.close();
  });

  it('refreshCaches() reflects another instance\'s changes and drops stale cache entries', () => {
    const storeA = makeStore();
    const storeB = makeStore();
    const created = storeB.createTemporaryRestriction(baseInput({ now: T0 }));
    storeA.findActiveRestriction('exact_email', EMAIL, { now: T0 }); // warms A's cache
    /* Another instance (B) expires the due restriction; A's cache still
     * holds the record but must not enforce it beyond expiry... */
    expect(storeB.expireDueRestrictions({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toBe(1);
    expect(storeA.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toBeNull();
    /* ...and refreshCaches() re-syncs A with the database state wholesale. */
    storeA.refreshCaches();
    expect(storeA.listActiveTemporaryRestrictions({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS })).toHaveLength(0);
    /* A brand-new restriction from B becomes visible to A after refresh. */
    const renewed = storeB.createTemporaryRestriction(baseInput({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS }));
    storeA.refreshCaches();
    expect(storeA.findActiveRestriction('exact_email', EMAIL, { now: T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS })).toEqual(
      renewed.restriction,
    );
    storeA.close();
    storeB.close();
  });

  it('a failed database transaction never mutates the RAM cache', () => {
    const store = makeStore();
    /* White-box: force the INSERT inside the transaction to fail. */
    const storeAsAny = store as unknown as { stmtInsertTemporaryRestriction: { run: (...args: unknown[]) => never } };
    const original = storeAsAny.stmtInsertTemporaryRestriction;
    storeAsAny.stmtInsertTemporaryRestriction = {
      run: () => {
        throw new Error('forced insert failure');
      },
    };
    expect(() => store.createTemporaryRestriction(baseInput({ now: T0 }))).toThrow('forced insert failure');
    storeAsAny.stmtInsertTemporaryRestriction = original;

    /* No cache entry was created, no row exists, and the lazy sweep that ran
     * inside the failed transaction was rolled back. */
    expect(store.findActiveRestriction('exact_email', EMAIL, { now: T0 })).toBeNull();
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions')).toHaveLength(0);
    raw.close();

    /* The store keeps working normally afterwards. */
    const reopened = makeStore();
    expect(reopened.createTemporaryRestriction(baseInput({ now: T0 })).created).toBe(true);
    reopened.close();
  });

  it('a failed transaction rolls back the lazy subject sweep (expired row stays active=1)', () => {
    const store = makeStore();
    store.createTemporaryRestriction(baseInput({ now: T0 }));
    const later = T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS;
    const storeAsAny = store as unknown as { stmtInsertTemporaryRestriction: { run: (...args: unknown[]) => never } };
    const original = storeAsAny.stmtInsertTemporaryRestriction;
    storeAsAny.stmtInsertTemporaryRestriction = {
      run: () => {
        throw new Error('forced insert failure');
      },
    };
    expect(() => store.createTemporaryRestriction(baseInput({ now: later }))).toThrow('forced insert failure');
    storeAsAny.stmtInsertTemporaryRestriction = original;
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(rows(raw, 'SELECT * FROM temporary_restrictions WHERE active = 1')).toHaveLength(1); // sweep rolled back
    raw.close();
  });
});

/* ------------------------------------------------------------------ */
/* E. Separation from permanent operator lists                         */
/* ------------------------------------------------------------------ */

describe('separation from permanent operator lists', () => {
  it('creating and expiring restrictions never mutates the four EX-21 tables', () => {
    const store = makeStore();
    store.addBlockedDomain('burner.example', 'seed');
    store.addBlockedMxHost('mx.burner.example', 'manual');
    store.addBlockedMxIp('203.0.113.9', 'manual');
    store.addAllowedDomain('legit.example', 'operator allowlist');

    const before = store.getStats();
    store.createTemporaryRestriction(baseInput({ subjectType: 'domain', subject: 'burner.example', now: T0 }));
    store.createTemporaryRestriction(baseInput({ subject: EMAIL, now: T0 }));
    store.expireDueRestrictions({ now: T0 + TEMPORARY_RESTRICTION_DURATION_MS + HOUR_MS });
    const after = store.getStats();

    expect(after).toEqual(before); // permanent lists + logs untouched
    expect(store.isBlockedDomain('burner.example')).toBe(true);
    expect(store.isBlockedMxHost('mx.burner.example')).toBe(true);
    expect(store.isBlockedMxIp('203.0.113.9')).toBe(true);
    expect(store.isAllowedDomain('legit.example')).toBe(true);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* F. Record shape                                                     */
/* ------------------------------------------------------------------ */

describe('record shape', () => {
  it('exposes the complete auditable record', () => {
    const store = makeStore();
    const { restriction }: { restriction: TemporaryRestrictionRecord } = store.createTemporaryRestriction(
      baseInput({
        subjectType: 'domain',
        subject: DOMAIN,
        reasonCodes: ['DOMAIN_VELOCITY_SPIKE', 'SMTP_CATCH_ALL', 'DOMAIN_WIDE_CORROBORATED'],
        now: T0,
      }),
    );
    expect(restriction).toEqual({
      id: expect.any(Number),
      subjectType: 'domain',
      subjectHash: sha256(DOMAIN),
      subjectLabel: DOMAIN,
      reasonCodes: ['DOMAIN_VELOCITY_SPIKE', 'SMTP_CATCH_ALL', 'DOMAIN_WIDE_CORROBORATED'],
      riskScore: 95,
      riskThreshold: 70,
      policyVersion: 'dess-risk-policy-1',
      evidenceDigest: sha256('evidence'),
      createdAt: T0,
      expiresAt: T0 + TEMPORARY_RESTRICTION_DURATION_MS,
      active: true,
    } satisfies Partial<TemporaryRestrictionRecord>);
    store.close();
  });
});
