/**
 * [DESS] domain-intelligence test suite (Phase 5C).
 *
 * Coverage (phase directive §12):
 *   A. intelligence persistence & merge rules (ok/degraded/unavailable,
 *      tri-states, ASN preservation, check-count, validation)
 *   B. TTL policies, expiry/staleness windows, ASN-section expiry,
 *      purge grace, expired/stale scans
 *   C. blocklist bulk imports (stats, duplicates, source preservation,
 *      transaction rollback, cache consistency)
 *   D. allowlist bulk imports
 *   E. intelligence source registry & sync history
 *   F. maintenance (statistics, integrity check, backup/restore, purge)
 *   G. concurrency & cross-instance consistency
 *   H. regression: existing suites keep passing (run via `npm test`).
 *
 * Fully offline and deterministic: every timestamp is controlled through
 * the `now` option (no clock racing); no DNS, HTTP or SMTP traffic occurs.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import Database from 'better-sqlite3';
import { existsSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  DEFAULT_INTELLIGENCE_TTL,
  LocalStore,
  type DomainIntelligenceRecord,
  type LocalStoreOptions,
} from '../src/core/db/local-store';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const DAY_MS = 86_400_000;
/** Fixed base time (Unix ms) — all saves/lookups derive from this. */
const T0 = 1_700_000_000_000;

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-intel-');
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

/* ------------------------------------------------------------------ */
/* DnsInspectionResult fixtures (deterministic, offline)               */
/* ------------------------------------------------------------------ */

/** Fully healthy 'ok' inspection for example.com. */
function okInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return {
    domain: 'example.com',
    dnsStatus: 'ok',
    hasMx: true,
    mxRecords: [
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 },
    ],
    mxHosts: ['mx1.example.com', 'mx2.example.com'],
    primaryMxHost: 'mx1.example.com',
    primaryMxIp: '198.51.100.7',
    primaryMxIps: ['198.51.100.7', '198.51.100.8'],
    primaryMxIpStatus: 'ok',
    hasARecord: false,
    aRecordIps: [],
    usedARecordFallback: false,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: true,
    hasDmarc: false,
    asnDatabaseAvailable: true,
    asnNumber: 64496,
    asnOrg: 'Example Hosting, Inc.',
    asnDatabaseBuildEpoch: 1_600_000_000_000,
    latencyMs: 12,
    errors: [],
    ...overrides,
  };
}

/** Partially successful inspection: MX definitive, TXT + primary-IP unknown. */
function degradedInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return okInspection({
    dnsStatus: 'degraded',
    hasSpf: null,
    hasDmarc: null,
    primaryMxIpStatus: 'timeout',
    primaryMxIp: null,
    primaryMxIps: [],
    noMailInfrastructure: null,
    errors: ['txt: ETIMEOUT: query timed out or was cancelled', 'primary-mx-ip: ETIMEOUT: query timed out'],
    ...overrides,
  });
}

/** No definitive information at all. */
function unavailableInspection(overrides: Partial<DnsInspectionResult> = {}): DnsInspectionResult {
  return okInspection({
    domain: 'down.example',
    dnsStatus: 'unavailable',
    hasMx: null,
    hasARecord: null,
    nullMx: null,
    mxRecords: [],
    mxHosts: [],
    primaryMxHost: null,
    primaryMxIp: null,
    primaryMxIps: [],
    primaryMxIpStatus: null,
    usedARecordFallback: false,
    noMailInfrastructure: null,
    hasSpf: null,
    hasDmarc: null,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    errors: [
      'mx: ESERVFAIL: nameserver temporary failure',
      'a: ETIMEOUT: query timed out or was cancelled',
      'txt: ETIMEOUT: query timed out or was cancelled',
      'dmarc: ETIMEOUT: query timed out or was cancelled',
    ],
    ...overrides,
  });
}

function countRows(table: string): number {
  const raw = inspectDatabase(dbPath());
  const row = raw.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
  raw.close();
  return row.n;
}

/* ------------------------------------------------------------------ */
/* A. Intelligence persistence & merge                                 */
/* ------------------------------------------------------------------ */

describe('A. domain intelligence — save, read, merge', () => {
  it('saves an ok inspection and reads it back with full fidelity', () => {
    const store = makeStore();
    const saved = store.saveDomainIntelligence(okInspection(), { now: T0 });

    expect(saved.domain).toBe('example.com');
    expect(saved.dnsStatus).toBe('ok');
    expect(saved.intelligenceStatus).toBe('fresh');
    expect(saved.hasMx).toBe(true);
    expect(saved.hasARecord).toBe(false);
    expect(saved.nullMx).toBe(false);
    expect(saved.hasSpf).toBe(true);
    expect(saved.hasDmarc).toBe(false);
    expect(saved.usedARecordFallback).toBe(false);
    expect(saved.mxRecords).toEqual([
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 },
    ]);
    expect(saved.mxHosts).toEqual(['mx1.example.com', 'mx2.example.com']);
    expect(saved.primaryMxHost).toBe('mx1.example.com');
    expect(saved.primaryMxIp).toBe('198.51.100.7');
    expect(saved.primaryMxIps).toEqual(['198.51.100.7', '198.51.100.8']);
    expect(saved.asnDatabaseAvailable).toBe(true);
    expect(saved.asnNumber).toBe(64496);
    expect(saved.asnOrg).toBe('Example Hosting, Inc.');
    expect(saved.asnDatabaseBuildEpoch).toBe(1_600_000_000_000);
    expect(saved.checkCount).toBe(1);
    expect(saved.firstSeenAt).toBe(T0);
    expect(saved.createdAt).toBe(T0);
    expect(saved.lastCheckedAt).toBe(T0);
    expect(saved.lastSuccessfulCheckAt).toBe(T0);
    expect(saved.lastError).toBeNull();
    expect(saved.riskScore).toBeNull(); // scoring not implemented yet
    expect(saved.classification).toBeNull();

    const lookup = store.getDomainIntelligence('EXAMPLE.COM', { now: T0 }); // case-insensitive key
    expect(lookup.found).toBe(true);
    expect(lookup.status).toBe('FRESH');
    expect(lookup.freshness).toBe('FRESH');
    expect(lookup.shouldRefresh).toBe(false);
    expect(lookup.asnSectionExpired).toBe(false);
    expect(lookup.intelligence).toEqual(saved);
    // Intelligence storage must not touch the four hot-path RAM Sets.
    expect(store.exportCaches().blockedDomains.size).toBe(0);
    store.close();
  });

  it('computes expires_at as the minimum of the overall cap and every section TTL', () => {
    const store = makeStore();
    const saved = store.saveDomainIntelligence(okInspection(), { now: T0 });
    // Defaults: mx 7d, a 3d, spf 7d, dmarc 7d, overall 7d → min = a (3d).
    expect(saved.expiresAt).toBe(T0 + 3 * DAY_MS);
    expect(saved.sectionExpiries).toEqual({
      mx: T0 + 7 * DAY_MS,
      a: T0 + 3 * DAY_MS,
      spf: T0 + 7 * DAY_MS,
      dmarc: T0 + 7 * DAY_MS,
    });
    expect(saved.asnExpiresAt).toBe(T0 + 30 * DAY_MS); // independent ASN horizon
    expect(store.getIntelligenceTtlConfig()).toEqual({ ...DEFAULT_INTELLIGENCE_TTL });
    store.close();
  });

  it('keeps a single row per domain: check_count increments, first_seen/created preserved', () => {
    const store = makeStore();
    const first = store.saveDomainIntelligence(okInspection(), { now: T0 });
    const second = store.saveDomainIntelligence(okInspection(), { now: T0 + DAY_MS });

    expect(second.id).toBe(first.id);
    expect(second.checkCount).toBe(2);
    expect(second.firstSeenAt).toBe(T0);
    expect(second.createdAt).toBe(T0);
    expect(second.lastCheckedAt).toBe(T0 + DAY_MS);
    expect(second.updatedAt).toBe(T0 + DAY_MS);
    expect(countRows('domain_intelligence')).toBe(1);
    store.close();
  });

  it('returns NEVER_CHECKED for unknown domains and marks them eligible', () => {
    const store = makeStore();
    const lookup = store.getDomainIntelligence('never-seen.example', { now: T0 });
    expect(lookup.found).toBe(false);
    expect(lookup.intelligence).toBeNull();
    expect(lookup.status).toBe('NEVER_CHECKED');
    expect(lookup.freshness).toBe('NEVER_CHECKED');
    expect(lookup.expiresAt).toBeNull();
    expect(lookup.lastCheckedAt).toBeNull();
    expect(lookup.shouldRefresh).toBe(true);
    expect(lookup.asnSectionExpired).toBe(false);
    store.close();
  });

  it('degraded merge: unknown sections keep last-known-good values AND old expiry', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const t1 = T0 + DAY_MS;
    const merged = store.saveDomainIntelligence(degradedInspection(), { now: t1 });

    // Unknown in the new result → preserved with the OLD (t0) expiry.
    expect(merged.hasSpf).toBe(true);
    expect(merged.hasDmarc).toBe(false);
    expect(merged.sectionExpiries.spf).toBe(T0 + 7 * DAY_MS);
    expect(merged.sectionExpiries.dmarc).toBe(T0 + 7 * DAY_MS);
    // Definitive sections updated with the NEW (t1) expiry.
    expect(merged.sectionExpiries.mx).toBe(t1 + 7 * DAY_MS);
    expect(merged.sectionExpiries.a).toBe(t1 + 3 * DAY_MS);
    // Same primary host + indeterminate IP resolution → last-known-good IP kept.
    expect(merged.primaryMxHost).toBe('mx1.example.com');
    expect(merged.primaryMxIp).toBe('198.51.100.7');
    expect(merged.primaryMxIps).toEqual(['198.51.100.7', '198.51.100.8']);
    // expires_at = min(all known section expiries) capped by overall → a-section (t1+3d).
    expect(merged.expiresAt).toBe(t1 + 3 * DAY_MS);
    expect(merged.dnsStatus).toBe('degraded');
    expect(merged.intelligenceStatus).toBe('degraded');
    expect(merged.lastSuccessfulCheckAt).toBe(T0); // unchanged — not a fully successful check
    expect(merged.lastError).toContain('ETIMEOUT');
    expect(merged.lastErrorAt).toBe(t1);
    expect(merged.checkCount).toBe(2);

    const lookup = store.getDomainIntelligence('example.com', { now: t1 });
    expect(lookup.status).toBe('DEGRADED'); // fresh data, last refresh partial
    expect(lookup.shouldRefresh).toBe(true);
    store.close();
  });

  it('degraded merge: a changed primary host never inherits the old IP', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const merged = store.saveDomainIntelligence(
      degradedInspection({
        mxRecords: [{ exchange: 'mx9.example.com', priority: 10 }],
        mxHosts: ['mx9.example.com'],
        primaryMxHost: 'mx9.example.com',
      }),
      { now: T0 + DAY_MS },
    );
    expect(merged.primaryMxHost).toBe('mx9.example.com');
    expect(merged.primaryMxIp).toBeNull(); // old IP belonged to mx1 — cleared, not preserved
    expect(merged.primaryMxIps).toEqual([]);
    store.close();
  });

  it('unavailable save preserves last-known-good data and never invents freshness', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const t1 = T0 + DAY_MS;
    const failed = store.saveDomainIntelligence(unavailableInspection({ domain: 'example.com' }), { now: t1 });

    // Data columns untouched:
    expect(failed.hasMx).toBe(true);
    expect(failed.mxRecords).toEqual([
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 },
    ]);
    expect(failed.hasSpf).toBe(true);
    expect(failed.asnNumber).toBe(64496);
    // Bookkeeping updated:
    expect(failed.dnsStatus).toBe('unavailable');
    expect(failed.intelligenceStatus).toBe('unavailable');
    expect(failed.lastError).toContain('ESERVFAIL');
    expect(failed.lastErrorAt).toBe(t1);
    expect(failed.lastSuccessfulCheckAt).toBe(T0);
    expect(failed.checkCount).toBe(2);
    // Critically: expires_at unchanged — no silent freshness extension.
    expect(failed.expiresAt).toBe(T0 + 3 * DAY_MS);

    const lookup = store.getDomainIntelligence('example.com', { now: t1 });
    // Usable, unexpired last-known-good data → still FRESH; the failed
    // attempt stays visible via dnsStatus/lastError (no DNS hammering).
    expect(lookup.status).toBe('FRESH');
    expect(lookup.shouldRefresh).toBe(false);
    expect(lookup.intelligence?.dnsStatus).toBe('unavailable');
    store.close();
  });

  it('unavailable save on an unknown domain creates an immediately refresh-eligible row', () => {
    const store = makeStore();
    const t1 = T0 + DAY_MS;
    const record = store.saveDomainIntelligence(unavailableInspection({ domain: 'down.example' }), { now: t1 });

    expect(record.hasMx).toBeNull();
    expect(record.hasSpf).toBeNull();
    expect(record.mxRecords).toEqual([]);
    expect(record.asnNumber).toBeNull();
    expect(record.asnDatabaseAvailable).toBe(false);
    expect(record.expiresAt).toBe(t1); // expires NOW → refresh-eligible
    expect(record.lastError).toContain('ESERVFAIL');

    const lookup = store.getDomainIntelligence('down.example', { now: t1 });
    expect(lookup.found).toBe(true);
    expect(lookup.status).toBe('UNAVAILABLE'); // no usable data
    expect(lookup.shouldRefresh).toBe(true);
    store.close();
  });

  it('ASN columns update only on a real hit and are preserved otherwise', () => {
    const store = makeStore();
    // (a) ok save with a hit.
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    // (b) degraded save without a hit → everything preserved.
    const afterDegraded = store.saveDomainIntelligence(
      degradedInspection({ asnDatabaseAvailable: false, asnNumber: null, asnOrg: null, asnDatabaseBuildEpoch: null }),
      { now: T0 + DAY_MS },
    );
    expect(afterDegraded.asnNumber).toBe(64496);
    expect(afterDegraded.asnOrg).toBe('Example Hosting, Inc.');
    expect(afterDegraded.asnDatabaseBuildEpoch).toBe(1_600_000_000_000);
    expect(afterDegraded.asnExpiresAt).toBe(T0 + 30 * DAY_MS);
    // (c) ok save with the DB available but the IP not found → "looked up
    // but absent" (available=1, number preserved, no fabricated values).
    const afterAbsent = store.saveDomainIntelligence(
      okInspection({ asnNumber: null, asnOrg: null, asnDatabaseBuildEpoch: null }),
      { now: T0 + 2 * DAY_MS },
    );
    expect(afterAbsent.asnDatabaseAvailable).toBe(true);
    expect(afterAbsent.asnNumber).toBe(64496);
    expect(afterAbsent.asnOrg).toBe('Example Hosting, Inc.');
    expect(afterAbsent.asnDatabaseBuildEpoch).toBe(1_600_000_000_000);
    // (d) fresh domain, ok save, no ASN hit → nulls, never invented.
    const freshNoAsn = store.saveDomainIntelligence(
      okInspection({ domain: 'no-asn.example', asnNumber: null, asnOrg: null, asnDatabaseBuildEpoch: null }),
      { now: T0 },
    );
    expect(freshNoAsn.asnNumber).toBeNull();
    expect(freshNoAsn.asnOrg).toBeNull();
    expect(freshNoAsn.asnDatabaseBuildEpoch).toBeNull();
    expect(freshNoAsn.asnExpiresAt).toBeNull();
    store.close();
  });

  it('rejects invalid inputs without creating rows', () => {
    const store = makeStore();
    const badInputs: Array<{ label: string; match: RegExp; input: unknown; options?: { now?: number } }> = [
      { label: 'invalid domain', match: /invalid domain/, input: okInspection({ domain: 'not a domain' }) },
      {
        label: 'bad dnsStatus',
        match: /dnsStatus must be one of/,
        input: { ...okInspection(), dnsStatus: 'bogus' } as unknown as DnsInspectionResult,
      },
      { label: 'ok with unknown spf', match: /must carry definitive/, input: okInspection({ hasSpf: null }) },
      {
        label: 'degraded with no definitive section',
        match: /at least one definitive DNS section/,
        input: {
          ...okInspection(),
          dnsStatus: 'degraded',
          hasMx: null,
          hasARecord: null,
          hasSpf: null,
          hasDmarc: null,
          nullMx: null,
        } as unknown as DnsInspectionResult,
      },
      { label: 'bad mx host', match: /invalid mxHosts/, input: okInspection({ mxHosts: ['bad_host!'] }) },
      {
        label: 'bad mx record priority',
        match: /MX priority must be a finite number/,
        input: okInspection({ mxRecords: [{ exchange: 'mx.example.com', priority: Number.NaN }] }),
      },
      { label: 'bad primary ip', match: /invalid primary MX IP/, input: okInspection({ primaryMxIp: '999.999.1.1' }) },
      {
        label: 'nullMx unknown while hasMx definitive',
        match: /nullMx must be non-null/,
        input: okInspection({ nullMx: null }),
      },
      {
        label: 'non-boolean flag',
        match: /usedARecordFallback must be a boolean/,
        input: { ...okInspection(), usedARecordFallback: 'yes' } as unknown as DnsInspectionResult,
      },
      { label: 'negative asn', match: /ASN number must be a non-negative integer/, input: okInspection({ asnNumber: -5 }) },
      {
        label: 'non-string errors',
        match: /errors must contain only strings/,
        input: { ...okInspection(), errors: [42] } as unknown as DnsInspectionResult,
      },
      {
        label: 'negative now override',
        match: /now override must be a non-negative Unix-ms integer/,
        input: okInspection(),
        options: { now: -1 },
      },
    ];
    for (const { label, match, input, options } of badInputs) {
      expect(() => store.saveDomainIntelligence(input as DnsInspectionResult, options), label).toThrow(match);
    }
    expect(store.getMaintenanceStatistics({ now: T0 }).intelligence.total).toBe(0);
    store.close();
  });

  it('persists operator-owned risk/classification via updateDomainIntelligence, untouched by saves', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const patched = store.updateDomainIntelligence('example.com', { riskScore: 87, classification: 'suspicious' }, { now: T0 + DAY_MS });
    expect(patched?.riskScore).toBe(87);
    expect(patched?.classification).toBe('suspicious');
    expect(patched?.checkCount).toBe(1); // metadata patch is not a check attempt
    expect(patched?.updatedAt).toBe(T0 + DAY_MS);

    // A later DNS save preserves the operator fields.
    const resaved = store.saveDomainIntelligence(okInspection(), { now: T0 + 2 * DAY_MS });
    expect(resaved.riskScore).toBe(87);
    expect(resaved.classification).toBe('suspicious');
    // Clearing works; unknown domains yield null; invalid patches throw.
    expect(store.updateDomainIntelligence('example.com', { riskScore: null, classification: null })?.riskScore).toBeNull();
    expect(store.updateDomainIntelligence('ghost.example', { riskScore: 1 })).toBeNull();
    expect(() => store.updateDomainIntelligence('example.com', {})).toThrow(/at least one field/);
    expect(() => store.updateDomainIntelligence('example.com', { riskScore: 101 })).toThrow(/0–100/);
    expect(() => store.updateDomainIntelligence('example.com', { classification: 'x'.repeat(65) })).toThrow(/64/);
    expect(() => store.updateDomainIntelligence('example.com', { bogus: 1 } as never)).toThrow(/unknown patch field/);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* B. TTL & expiration                                                 */
/* ------------------------------------------------------------------ */

describe('B. TTL, expiry and staleness', () => {
  it('honors a custom per-field TTL policy', () => {
    const store = makeStore({
      intelligenceTtl: { mxMs: 1000, aMs: 500, spfMs: 800, dmarcMs: 800, overallMs: 900, asnMs: 4000 },
    });
    const saved = store.saveDomainIntelligence(okInspection(), { now: T0 });
    expect(saved.expiresAt).toBe(T0 + 500); // min(overall 900, a 500)
    expect(saved.sectionExpiries).toEqual({ mx: T0 + 1000, a: T0 + 500, spf: T0 + 800, dmarc: T0 + 800 });
    expect(saved.asnExpiresAt).toBe(T0 + 4000);
    store.close();
  });

  it('merges partial TTL overrides over the defaults and validates them', () => {
    const store = makeStore({ intelligenceTtl: { aMs: 500 } });
    expect(store.getIntelligenceTtlConfig()).toEqual({ ...DEFAULT_INTELLIGENCE_TTL, aMs: 500 });
    store.close();
    for (const bad of [{ aMs: 0 }, { mxMs: -1 }, { spfMs: 1.5 }]) {
      expect(() => makeStore({ intelligenceTtl: bad })).toThrow(/intelligenceTtl/);
    }
  });

  it('expired records report STALE with the cached data still available', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const later = store.getDomainIntelligence('example.com', { now: T0 + 3 * DAY_MS + 1 });
    expect(later.found).toBe(true);
    expect(later.status).toBe('STALE');
    expect(later.shouldRefresh).toBe(true);
    expect(later.expiresAt).toBe(T0 + 3 * DAY_MS);
    expect(later.intelligence?.hasMx).toBe(true); // data still served
    // A fresh save inside the window stays FRESH.
    expect(store.getDomainIntelligence('example.com', { now: T0 + 3 * DAY_MS - 1 }).status).toBe('FRESH');
    store.close();
  });

  it('flags an expired ASN section independently and supports forced refresh', async () => {
    const store = makeStore({ intelligenceTtl: { asnMs: 1000 } });
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const later = T0 + 2000;
    const lookup = store.getDomainIntelligence('example.com', { now: later });
    expect(lookup.status).toBe('FRESH'); // DNS sections still valid
    expect(lookup.asnSectionExpired).toBe(true);

    const calls: string[] = [];
    const inspect = async (domain: string): Promise<DnsInspectionResult> => {
      calls.push(domain);
      return okInspection({ domain });
    };
    // Rule A: unforced refresh short-circuits FRESH records.
    const unforced = await store.refreshDomainIntelligence('example.com', inspect, { now: later });
    expect(calls).toEqual([]);
    expect(unforced.checkCount).toBe(1);
    // force bypasses the short-circuit (e.g. to re-evaluate ASN data).
    const forced = await store.refreshDomainIntelligence('example.com', inspect, { now: later, force: true });
    expect(calls).toEqual(['example.com']);
    expect(forced.checkCount).toBe(2);
    expect(forced.asnExpiresAt).toBe(later + 1000);
    store.close();
  });

  it('a degraded refresh cannot resurrect expired data (stays STALE)', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    const t2 = T0 + 8 * DAY_MS; // every section expiry (3d/7d) has passed
    const merged = store.saveDomainIntelligence(degradedInspection(), { now: t2 });
    // Unknown spf/dmarc sections keep their OLD (expired) expiry → the
    // merged expires_at is still in the past.
    expect(merged.sectionExpiries.spf).toBe(T0 + 7 * DAY_MS);
    expect(merged.expiresAt).toBe(T0 + 7 * DAY_MS);
    const lookup = store.getDomainIntelligence('example.com', { now: t2 });
    expect(lookup.status).toBe('STALE');
    expect(lookup.shouldRefresh).toBe(true);
    store.close();
  });

  it('purge respects the grace period and only removes long-expired rows', () => {
    const store = makeStore();
    for (const domain of ['a.example', 'b.example', 'c.example']) {
      store.saveDomainIntelligence(okInspection({ domain }), { now: T0 });
    }
    store.saveDomainIntelligence(okInspection({ domain: 'd.example' }), { now: T0 + 31 * DAY_MS });

    // At T0+31d the three rows expired ≤28d ago — inside the 30d grace.
    expect(store.purgeDomainIntelligence({ now: T0 + 31 * DAY_MS })).toBe(0);
    expect(store.getMaintenanceStatistics({ now: T0 + 31 * DAY_MS }).intelligence.total).toBe(4);
    // Zero grace purges everything whose data has expired.
    expect(store.purgeDomainIntelligence({ now: T0 + 31 * DAY_MS, graceMs: 0 })).toBe(3);
    // Default grace again: d.example (expires T0+34d) survives.
    expect(store.getDomainIntelligence('d.example', { now: T0 + 31 * DAY_MS }).found).toBe(true);
    store.close();
  });

  it('getExpiredDomains and getStaleDomains expose ordered, well-defined populations', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection({ domain: 'a.example' }), { now: T0 }); // expires T0+3d
    store.saveDomainIntelligence(degradedInspection({ domain: 'b.example' }), { now: T0 + DAY_MS }); // expires T0+4d
    store.saveDomainIntelligence(unavailableInspection({ domain: 'c.example' }), { now: T0 }); // expires T0
    const now = T0 + 5 * DAY_MS;

    expect(store.getExpiredDomains({ now })).toEqual(['c.example', 'a.example', 'b.example']);
    // Strict STALE = expired AND still holding usable last-known-good data.
    expect(store.getStaleDomains({ now })).toEqual(['a.example', 'b.example']);
    expect(store.getExpiredDomains({ now, limit: 2 })).toEqual(['c.example', 'a.example']);
    expect(store.getStaleDomains({ now, limit: 1 })).toEqual(['a.example']);
    expect(() => store.getExpiredDomains({ now, limit: -2 })).toThrow(/limit/);
    store.close();
  });

  it('deleteDomainIntelligence removes a single record', () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    expect(store.deleteDomainIntelligence('example.com')).toBe(true);
    expect(store.getDomainIntelligence('example.com', { now: T0 }).found).toBe(false);
    expect(store.deleteDomainIntelligence('example.com')).toBe(false);
    expect(store.deleteDomainIntelligence('bad domain')).toBe(false); // unparseable → cannot exist
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* C. Blocklist bulk imports                                           */
/* ------------------------------------------------------------------ */

describe('C. blocklist bulk imports', () => {
  it('addBlockedDomains: exact stats, persistence, cache sync and source preservation', () => {
    const store = makeStore();
    store.addBlockedDomain('existing.example', 'manual');
    const stats = store.addBlockedDomains(
      ['Spam.io', 'spam.io', 'bad_domain!', 42, 'fresh.example', 'existing.example'],
      'unit-test-source',
    );
    expect(stats).toEqual({ provided: 6, valid: 4, invalid: 2, duplicates: 1, alreadyPresent: 1, inserted: 2 });
    expect(store.isBlockedDomain('SPAM.IO')).toBe(true); // case-insensitive, cache-backed
    expect(store.isBlockedDomain('fresh.example')).toBe(true);
    expect(countRows('blocked_domains')).toBe(3);
    const raw = inspectDatabase(dbPath());
    expect(raw.prepare("SELECT source FROM blocked_domains WHERE domain = 'existing.example'").get()).toEqual({
      source: 'manual',
    }); // pre-existing rows keep their original source
    expect(raw.prepare("SELECT source FROM blocked_domains WHERE domain = 'spam.io'").get()).toEqual({
      source: 'unit-test-source',
    });
    raw.close();
    store.close();
  });

  it('addBlockedMxHosts and addBlockedMxIps: stats, validation and hot-path checks', () => {
    const store = makeStore();
    const hostStats = store.addBlockedMxHosts(['mx.evil.example', 'mx.evil.example', 'single-label', 7], 'src');
    expect(hostStats).toEqual({ provided: 4, valid: 2, invalid: 2, duplicates: 1, alreadyPresent: 0, inserted: 1 });
    const ipStats = store.addBlockedMxIps(['198.51.100.7', 'not-an-ip', '::1'], 'src');
    expect(ipStats).toEqual({ provided: 3, valid: 2, invalid: 1, duplicates: 0, alreadyPresent: 0, inserted: 2 });
    expect(store.isBlockedMxHost('MX.EVIL.EXAMPLE')).toBe(true);
    expect(store.isBlockedMxIp('198.51.100.7')).toBe(true);
    expect(store.isBlockedMxIp('::1')).toBe(true);
    store.close();
  });

  it('a failed bulk transaction rolls back completely and leaves RAM caches untouched', () => {
    const store = makeStore();
    const saboteur = new Database(dbPath());
    saboteur.pragma('busy_timeout = 5000');
    saboteur.exec(
      "CREATE TRIGGER abort_blocked_domain_insert BEFORE INSERT ON blocked_domains BEGIN SELECT RAISE(ABORT, 'test-trigger-abort'); END;",
    );
    expect(() => store.addBlockedDomains(['a.example', 'b.example'], 'sync')).toThrow(/test-trigger-abort/);
    // Neither the database nor the RAM cache saw a partial write.
    expect(store.isBlockedDomain('a.example')).toBe(false);
    expect(store.isBlockedDomain('b.example')).toBe(false);
    expect(store.exportCaches().blockedDomains.size).toBe(0);
    expect(countRows('blocked_domains')).toBe(0);
    saboteur.exec('DROP TRIGGER abort_blocked_domain_insert');
    saboteur.close();
    // The store remains fully usable after the failed transaction.
    expect(store.addBlockedDomains(['a.example', 'b.example'], 'sync')).toEqual({
      provided: 2,
      valid: 2,
      invalid: 0,
      duplicates: 0,
      alreadyPresent: 0,
      inserted: 2,
    });
    store.close();
  });

  it('an all-invalid batch is a clean no-op', () => {
    const store = makeStore();
    const stats = store.addBlockedDomains(['x!', 5, null, undefined], 'src');
    expect(stats).toEqual({ provided: 4, valid: 0, invalid: 4, duplicates: 0, alreadyPresent: 0, inserted: 0 });
    expect(store.exportCaches().blockedDomains.size).toBe(0);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* D. Allowlist bulk imports                                           */
/* ------------------------------------------------------------------ */

describe('D. allowlist bulk imports', () => {
  it('addAllowedDomains: stats, duplicates, precedence and removal', () => {
    const store = makeStore();
    store.addAllowedDomain('vip.example');
    store.addBlockedDomain('vip.example', 'manual'); // both present → allow overrides
    const stats = store.addAllowedDomains(['vip.example', 'ok.example', 'OK.EXAMPLE', 'bad!']);
    expect(stats).toEqual({ provided: 4, valid: 3, invalid: 1, duplicates: 1, alreadyPresent: 1, inserted: 1 });
    expect(store.isAllowedDomain('ok.example')).toBe(true);
    const verdict = store.checkDomain('vip.example');
    expect(verdict).toMatchObject({ domain: 'vip.example', allowed: true, blocked: true, allowOverridesBlock: true });
    expect(store.removeAllowedDomain('ok.example')).toBe(true);
    expect(store.isAllowedDomain('ok.example')).toBe(false);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* E. Intelligence source registry                                     */
/* ------------------------------------------------------------------ */

describe('E. intelligence source management', () => {
  it('registers sources with full metadata and rejects duplicates without clobbering', () => {
    const store = makeStore();
    expect(
      store.registerIntelligenceSource({
        sourceId: 'test-list',
        sourceName: 'Test List',
        sourceType: 'blocklist',
        trustLevel: 'community',
        licenseInformation: 'MIT',
      }),
    ).toBe(true);
    const record = store.getIntelligenceSource('test-list');
    expect(record).toMatchObject({
      sourceId: 'test-list',
      sourceName: 'Test List',
      sourceType: 'blocklist',
      enabled: true,
      trustLevel: 'community',
      licenseInformation: 'MIT',
      sourceStatus: 'registered',
      importedCount: 0,
      rejectedCount: 0,
    });
    expect(record?.sourceUrl).toBeNull();
    // Duplicate registration is refused and preserves the original.
    expect(store.registerIntelligenceSource({ sourceId: 'test-list', sourceName: 'Other Name', sourceType: 'x' })).toBe(false);
    expect(store.getIntelligenceSource('test-list')?.sourceName).toBe('Test List');
    expect(() => store.registerIntelligenceSource({ sourceId: '  ', sourceName: 'x', sourceType: 'x' })).toThrow(/sourceId/);
    store.close();
  });

  it('activates and deactivates sources', () => {
    const store = makeStore();
    store.registerIntelligenceSource({ sourceId: 'list', sourceName: 'List', sourceType: 'blocklist' });
    expect(store.setIntelligenceSourceEnabled('list', false)).toBe(true);
    expect(store.getIntelligenceSource('list')).toMatchObject({ enabled: false, sourceStatus: 'disabled' });
    expect(store.setIntelligenceSourceEnabled('list', true)).toBe(true);
    expect(store.getIntelligenceSource('list')).toMatchObject({ enabled: true, sourceStatus: 'active' });
    expect(store.setIntelligenceSourceEnabled('ghost', true)).toBe(false);
    store.close();
  });

  it('records sync attempts: cumulative counters, success timestamps and failure reporting', () => {
    const store = makeStore();
    store.registerIntelligenceSource({ sourceId: 'list-a', sourceName: 'List A', sourceType: 'blocklist' });
    expect(store.recordIntelligenceSourceSync('list-a', { successful: true, importedCount: 3, rejectedCount: 1, syncStatus: 'ok' }, { now: T0 })).toBe(true);
    expect(store.recordIntelligenceSourceSync('list-a', { successful: false, rejectedCount: 2, syncStatus: 'failed', error: 'network unreachable' }, { now: T0 + DAY_MS })).toBe(true);
    expect(store.recordIntelligenceSourceSync('list-a', { successful: true, importedCount: 5, syncStatus: 'ok' }, { now: T0 + 2 * DAY_MS })).toBe(true);

    const record = store.getIntelligenceSource('list-a');
    expect(record).toMatchObject({
      importedCount: 8, // 3 + 5 cumulative
      rejectedCount: 3, // 1 + 2 cumulative
      lastAttemptedAt: T0 + 2 * DAY_MS,
      lastSuccessfulSyncAt: T0 + 2 * DAY_MS, // failure did not clobber it
    });

    const history = store.getIntelligenceSourceSyncHistory('list-a');
    expect(history).toHaveLength(3);
    expect(history[0]).toMatchObject({ sourceId: 'list-a', successful: true, importedCount: 5, syncStatus: 'ok', error: null });
    expect(history[1]).toMatchObject({ successful: false, rejectedCount: 2, syncStatus: 'failed', error: 'network unreachable' });
    expect(history.map((row) => row.attemptedAt)).toEqual([T0 + 2 * DAY_MS, T0 + DAY_MS, T0]); // newest first
    store.close();
  });

  it('rejects sync records for unknown sources and validates outcomes', () => {
    const store = makeStore();
    expect(store.recordIntelligenceSourceSync('ghost', { successful: true, syncStatus: 'ok' })).toBe(false);
    store.registerIntelligenceSource({ sourceId: 'list', sourceName: 'L', sourceType: 'blocklist' });
    expect(() => store.recordIntelligenceSourceSync('list', { successful: true, syncStatus: 'ok', importedCount: -1 })).toThrow(/importedCount/);
    expect(() => store.recordIntelligenceSourceSync('list', { successful: true, syncStatus: '' })).toThrow(/syncStatus/);
    expect(store.getIntelligenceSourceSyncHistory('list')).toEqual([]);
    store.close();
  });

  it('removes registrations while preserving the sync audit trail', () => {
    const store = makeStore();
    store.registerIntelligenceSource({ sourceId: 'list', sourceName: 'L', sourceType: 'blocklist' });
    store.recordIntelligenceSourceSync('list', { successful: true, importedCount: 2, syncStatus: 'ok' }, { now: T0 });
    expect(store.removeIntelligenceSource('list')).toBe(true);
    expect(store.getIntelligenceSource('list')).toBeNull();
    expect(store.listIntelligenceSources()).toEqual([]);
    expect(store.removeIntelligenceSource('list')).toBe(false);
    expect(store.getIntelligenceSourceSyncHistory('list')).toHaveLength(1); // audit trail kept
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* F. Maintenance                                                      */
/* ------------------------------------------------------------------ */

describe('F. database maintenance', () => {
  function seedActivity(store: LocalStore): void {
    store.saveDomainIntelligence(okInspection(), { now: T0 });
    store.saveDomainIntelligence(degradedInspection({ domain: 'b.example' }), { now: T0 + DAY_MS });
    store.saveDomainIntelligence(unavailableInspection({ domain: 'c.example' }), { now: T0 });
    store.addBlockedDomain('spam.example', 'manual');
    store.addBlockedMxHost('mx.spam.example', 'manual');
    store.addBlockedMxIp('198.51.100.7', 'manual');
    store.addAllowedDomain('vip.example');
    store.registerIntelligenceSource({ sourceId: 'on', sourceName: 'On', sourceType: 'blocklist' });
    store.registerIntelligenceSource({ sourceId: 'off', sourceName: 'Off', sourceType: 'blocklist', enabled: false });
    store.recordIntelligenceSourceSync('on', { successful: true, importedCount: 4, syncStatus: 'ok' }, { now: T0 });
    store.recordVerification({
      normalizedEmail: 'user@example.com',
      rootDomain: 'example.com',
      isValid: false,
      riskScore: 42,
      blockReason: 'unit-test',
      createdAt: T0,
    });
  }

  it('getMaintenanceStatistics counts every managed table and reports file facts', () => {
    const store = makeStore();
    seedActivity(store);
    const stats = store.getMaintenanceStatistics({ now: T0 + 10 * DAY_MS });
    expect(stats.intelligence).toEqual({ total: 3, fresh: 1, degraded: 1, unavailable: 1, withAsn: 2, expired: 3 });
    expect(stats.blocklists).toEqual({ domains: 1, mxHosts: 1, mxIps: 1 });
    expect(stats.allowlist).toEqual({ domains: 1 });
    expect(stats.sources).toEqual({ total: 2, enabled: 1 });
    expect(stats.syncHistory).toEqual({ total: 1 });
    expect(stats.verificationLogs).toBe(1);
    expect(stats.database.bytes).toBeGreaterThan(0);
    expect(stats.database.journalMode).toBe('wal');
    store.close();
  });

  it('integrityCheck reports a healthy database', () => {
    const store = makeStore();
    seedActivity(store);
    expect(store.integrityCheck()).toEqual({ ok: true, message: 'ok' });
    store.close();
  });

  it('backupDatabase produces a restorable snapshot and refuses self-overwrite', async () => {
    const store = makeStore();
    store.saveDomainIntelligence(okInspection({ domain: 'backed-up.example' }), { now: T0 });
    const backupPath = join(tempDir, 'backup.sqlite');
    const result = await store.backupDatabase(backupPath);
    expect(result.destination).toBe(backupPath);
    expect(result.bytes).toBeGreaterThan(0);
    expect(existsSync(backupPath)).toBe(true);
    expect(statSync(backupPath).isFile()).toBe(true);

    // The snapshot is restorable: a new store over it sees the intelligence.
    const restored = new LocalStore({ databasePath: backupPath, autoSeedIfEmpty: false });
    const lookup = restored.getDomainIntelligence('backed-up.example', { now: T0 + DAY_MS });
    expect(lookup.found).toBe(true);
    expect(lookup.status).toBe('FRESH');
    expect(lookup.intelligence?.asnNumber).toBe(64496);
    restored.close();

    await expect(store.backupDatabase(dbPath())).rejects.toThrow(/onto itself/);
    await expect(store.backupDatabase('')).rejects.toThrow(/destinationPath/);
    store.close();
  });
});

/* ------------------------------------------------------------------ */
/* G. Concurrency & cross-instance consistency                         */
/* ------------------------------------------------------------------ */

describe('G. concurrency and cache consistency', () => {
  it('simultaneous saves for one domain serialize into a single row with N attempts', async () => {
    const store = makeStore();
    const attempts = Array.from({ length: 10 }, (_, index) => async () =>
      store.saveDomainIntelligence(
        index % 2 === 0 ? okInspection() : degradedInspection(),
        { now: T0 + index * 1000 },
      ),
    );
    const records = await Promise.all(attempts.map((run) => run()));
    const ids = new Set(records.map((record) => record.id));
    expect(ids.size).toBe(1); // exactly one row
    expect(countRows('domain_intelligence')).toBe(1);
    const final = store.getDomainIntelligence('example.com', { now: T0 });
    expect(final.intelligence?.checkCount).toBe(10);
    expect(final.intelligence?.firstSeenAt).toBe(T0);
    store.close();
  });

  it('independent domains never interfere with each other', async () => {
    const store = makeStore();
    const domains = Array.from({ length: 8 }, (_, index) => `d${index}.example`);
    await Promise.all(
      domains.map((domain) => store.saveDomainIntelligence(okInspection({ domain }), { now: T0 })),
    );
    const stats = store.getMaintenanceStatistics({ now: T0 + DAY_MS });
    expect(stats.intelligence.total).toBe(8);
    for (const domain of domains) {
      expect(store.getDomainIntelligence(domain, { now: T0 }).intelligence?.checkCount).toBe(1);
    }
    store.close();
  });

  it('cross-instance visibility: SQLite is the source of truth, caches refresh explicitly', () => {
    const store1 = makeStore();
    const store2 = makeStore(); // second connection over the same file
    store1.saveDomainIntelligence(okInspection({ domain: 'shared.example' }), { now: T0 });
    // Intelligence reads hit SQLite directly — visible immediately.
    expect(store2.getDomainIntelligence('shared.example', { now: T0 }).found).toBe(true);
    // RAM-cached sets need the documented explicit refresh after external writes.
    store1.addBlockedDomains(['x.example'], 'sync');
    expect(store2.isBlockedDomain('x.example')).toBe(false);
    store2.refreshCaches();
    expect(store2.isBlockedDomain('x.example')).toBe(true);
    store1.close();
    store2.close();
  });
});
