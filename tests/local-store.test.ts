/**
 * [DESS] LocalStore test suite (Phase 4).
 *
 * Coverage: initialization & schema, persistence across reopen, statistics,
 * blocklist operations & normalization, allowlist (exact matching +
 * precedence), RAM cache synchronization & snapshots, transactional bulk
 * replacement & rollback, verification logs, 30-day retention, lifecycle.
 * Every test runs against an isolated temporary SQLite file; no network.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { LocalStore, type LocalStoreOptions } from '../src/core/db/local-store';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const DAY_MS = 86_400_000;

const EXPECTED_TABLES = [
  'allowed_domains',
  'assessment_campaign_items', // Phase 6I: frozen per-candidate campaign checkpoints
  'assessment_campaigns', // Phase 6I: resumable campaign metadata
  'blocked_domains',
  'blocked_mx_hosts',
  'blocked_mx_ips',
  'domain_assessments', // Phase 6C: DESS-owned append-only assessment history
  'domain_intelligence',
  'intelligence_source_syncs',
  'intelligence_sources',
  'source_domain_evidence', // Phase 6B: provenance evidence ledger (append-only history)
  'source_snapshots', // Phase 6B: validated/failed snapshot ledger
  'temporary_restrictions',
  'velocity_domain_observations',
  'velocity_mxip_observations',
  'verification_logs',
]; // Phase 5C + Phase 5F-A + Phase 5F-C + Phase 6B additions included; kept alphabetically sorted (test sorts the DB side).

const EXPECTED_INDEXES = [
  'idx_campaign_items_campaign_status', // Phase 6I: eligible-claim scans/status counts
  'idx_campaign_items_claim', // Phase 6I: expired-lease recovery
  'idx_campaign_items_manifest', // Phase 6M.2: manifest-bound item membership
  'idx_campaign_items_position', // Phase 6I: frozen deterministic order
  'idx_campaigns_manifest_sha256', // Phase 6M.2: DB-enforced manifest uniqueness
  'idx_campaigns_status_updated', // Phase 6I: campaign status listing
  'idx_domain_assessments_created_at', // Phase 6C: assessment-order scans
  'idx_domain_assessments_hostname_time', // Phase 6C: exact-host latest/history lookup
  'idx_intelligence_asn_expires_at',
  'idx_intelligence_expires_at',
  'idx_intelligence_status',
  'idx_logs_domain_time',
  'idx_logs_mxip_time',
  'idx_source_evidence_hostname', // Phase 6B: per-host history lookup
  'idx_source_evidence_identity', // Phase 6B: one observation version per (source, snapshot, host)
  'idx_source_evidence_source_current', // Phase 6B: current-view scans + withdrawal diffing
  'idx_source_snapshots_source_activated', // Phase 6B: exactly-one-active lookup
  'idx_source_snapshots_source_time', // Phase 6B: newest-attempt lookup
  'idx_source_syncs_source_time',
  'idx_temp_restrictions_active_subject',
  'idx_temp_restrictions_expires_at',
  'idx_velocity_domain_subject',
  'idx_velocity_domain_window',
  'idx_velocity_mxip_subject',
  'idx_velocity_mxip_window',
]; // Phase 5C + Phase 5F-A + Phase 5F-C + Phase 6B additions included; kept alphabetically sorted (test sorts the DB side).

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-store-');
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

type NamedRow = { name: string };

describe('LocalStore — initialization & schema', () => {
  it('creates the database file and opens cleanly', () => {
    const store = makeStore();
    expect(store.isClosed()).toBe(false);
    expect(existsSync(dbPath())).toBe(true);
    store.close();
    expect(store.isClosed()).toBe(true);
  });

  it('auto-creates the five EX-21 tables plus the Phase 5C/5F-A/6B tables with the exact columns', () => {
    makeStore().close();
    const raw = inspectDatabase(dbPath());
    const tables = (
      raw.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all() as NamedRow[]
    )
      .map((row) => row.name)
      .sort();
    expect(tables).toEqual(EXPECTED_TABLES);
    expect(
      (raw.prepare('PRAGMA table_info(verification_logs)').all() as Array<{ name: string }>).map((c) => c.name),
    ).toEqual([
      'id',
      'normalized_email',
      'root_domain',
      'primary_mx_ip',
      'is_valid',
      'risk_score',
      'block_reason',
      'client_ip',
      'created_at',
    ]);
    raw.close();
  });

  it('creates exactly the blueprint + Phase 5C/5F-A/6B indexes and no extra user objects', () => {
    makeStore().close();
    const raw = inspectDatabase(dbPath());
    const indexes = (
      raw.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'").all() as NamedRow[]
    )
      .map((row) => row.name)
      .sort();
    expect(indexes).toEqual(EXPECTED_INDEXES);
    raw.close();
  });

  it('is idempotent on reopen (IF NOT EXISTS) and persists records across close/reopen', () => {
    const store = makeStore();
    store.addBlockedDomain('burner.example', 'manual');
    store.addBlockedMxHost('mx.burner.example', 'manual');
    store.addBlockedMxIp('203.0.113.9', 'manual');
    store.addAllowedDomain('trusted.example', 'partner');
    store.recordVerification({
      normalizedEmail: 'u@burner.example',
      rootDomain: 'burner.example',
      isValid: false,
      riskScore: 70,
      blockReason: 'blocked_domain',
    });
    store.close();

    const reopened = makeStore();
    expect(reopened.isBlockedDomain('burner.example')).toBe(true);
    expect(reopened.isBlockedMxHost('mx.burner.example')).toBe(true);
    expect(reopened.isBlockedMxIp('203.0.113.9')).toBe(true);
    expect(reopened.isAllowedDomain('trusted.example')).toBe(true);
    expect(reopened.getStats()).toEqual({
      blockedDomains: 1,
      blockedMxHosts: 1,
      blockedMxIps: 1,
      allowedDomains: 1,
      verificationLogs: 1,
    });
    reopened.close();
  });

  it('reports statistics for every table', () => {
    const store = makeStore();
    store.addBlockedDomain('a.example', 'manual');
    store.addBlockedDomain('b.example', 'manual');
    store.addBlockedMxHost('mx1.evil.example', 'manual');
    store.addBlockedMxIp('198.51.100.1', 'manual');
    store.addBlockedMxIp('198.51.100.2', 'manual', { asnNumber: 64512, asnOrg: 'Test Org' });
    store.addAllowedDomain('safe.example', 'partner');
    store.recordVerification({ normalizedEmail: 'u@a.example', rootDomain: 'a.example', isValid: false, riskScore: 70, blockReason: 'blocked_domain' });
    store.recordVerification({ normalizedEmail: 'v@safe.example', rootDomain: 'safe.example', isValid: true, riskScore: 0, blockReason: 'allowlisted' });
    store.recordVerification({ normalizedEmail: 'w@b.example', rootDomain: 'b.example', isValid: true, riskScore: 5, blockReason: 'clean' });
    expect(store.getStats()).toEqual({
      blockedDomains: 2,
      blockedMxHosts: 1,
      blockedMxIps: 2,
      allowedDomains: 1,
      verificationLogs: 3,
    });
    store.close();
  });

  it('behaves sensibly on an empty database', () => {
    const store = makeStore();
    expect(store.getStats()).toEqual({ blockedDomains: 0, blockedMxHosts: 0, blockedMxIps: 0, allowedDomains: 0, verificationLogs: 0 });
    expect(store.exportCaches()).toEqual({
      blockedDomains: new Set(),
      blockedMxHosts: new Set(),
      blockedMxIps: new Set(),
      allowedDomains: new Set(),
    });
    expect(store.isBlockedDomain('anything.example')).toBe(false);
    expect(store.isBlockedMxHost('mx.anything.example')).toBe(false);
    expect(store.isBlockedMxIp('192.0.2.1')).toBe(false);
    expect(store.isAllowedDomain('anything.example')).toBe(false);
    expect(store.checkDomain('anything.example')).toEqual({
      domain: 'anything.example',
      allowed: false,
      blocked: false,
      allowOverridesBlock: false,
    });
    expect(store.removeBlockedDomain('missing.example')).toBe(false);
    store.close();
  });
});

describe('LocalStore — blocklist', () => {
  it('adds blocked domains', () => {
    const store = makeStore();
    expect(store.addBlockedDomain('burner.example', 'manual')).toBe(true);
    expect(store.isBlockedDomain('burner.example')).toBe(true);
    expect(store.getStats().blockedDomains).toBe(1);
    store.close();
  });

  it('removes blocked domains', () => {
    const store = makeStore();
    store.addBlockedDomain('burner.example', 'manual');
    expect(store.removeBlockedDomain('burner.example')).toBe(true);
    expect(store.isBlockedDomain('burner.example')).toBe(false);
    expect(store.removeBlockedDomain('burner.example')).toBe(false);
    expect(store.getStats().blockedDomains).toBe(0);
    store.close();
  });

  it('adds blocked MX hosts', () => {
    const store = makeStore();
    expect(store.addBlockedMxHost('mx.burner.example', 'manual')).toBe(true);
    expect(store.isBlockedMxHost('mx.burner.example')).toBe(true);
    expect(store.getStats().blockedMxHosts).toBe(1);
    store.close();
  });

  it('adds blocked MX IPs with optional ASN metadata', () => {
    const store = makeStore();
    expect(store.addBlockedMxIp('198.51.100.7', 'manual')).toBe(true);
    expect(store.addBlockedMxIp('2001:DB8::1', 'manual', { asnNumber: 64512, asnOrg: 'Test Org' })).toBe(true);
    expect(store.isBlockedMxIp('2001:db8::1')).toBe(true);
    store.close();
    const raw = inspectDatabase(dbPath());
    const rows = raw
      .prepare('SELECT mx_ip, asn_number, asn_org, source FROM blocked_mx_ips ORDER BY mx_ip')
      .all() as Array<{ mx_ip: string; asn_number: number | null; asn_org: string | null; source: string }>;
    expect(rows).toEqual([
      { mx_ip: '198.51.100.7', asn_number: null, asn_org: null, source: 'manual' },
      { mx_ip: '2001:db8::1', asn_number: 64512, asn_org: 'Test Org', source: 'manual' },
    ]);
    raw.close();
  });

  it('normalizes case and whitespace for domains, hosts and IPs', () => {
    const store = makeStore();
    expect(store.addBlockedDomain('  BURNER.Example  ', 'manual')).toBe(true);
    expect(store.addBlockedMxHost(' MX.Evil.Example ', 'manual')).toBe(true);
    expect(store.addBlockedMxIp('2001:DB8::FF', 'manual')).toBe(true);
    expect(store.isBlockedDomain('burner.example')).toBe(true);
    expect(store.isBlockedMxHost('mx.evil.example')).toBe(true);
    expect(store.isBlockedMxIp('2001:db8::ff')).toBe(true);
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(raw.prepare('SELECT domain FROM blocked_domains').get()).toEqual({ domain: 'burner.example' });
    expect(raw.prepare('SELECT mx_host FROM blocked_mx_hosts').get()).toEqual({ mx_host: 'mx.evil.example' });
    expect(raw.prepare('SELECT mx_ip FROM blocked_mx_ips').get()).toEqual({ mx_ip: '2001:db8::ff' });
    raw.close();
  });

  it('treats duplicate insertion as a no-op that preserves the original row', () => {
    const store = makeStore();
    expect(store.addBlockedDomain('dup.example', 'manual')).toBe(true);
    expect(store.addBlockedDomain('dup.example', 'github_sync')).toBe(false);
    expect(store.addBlockedMxHost('mx.dup.example', 'manual')).toBe(true);
    expect(store.addBlockedMxHost('mx.dup.example', 'github_sync')).toBe(false);
    expect(store.getStats().blockedDomains).toBe(1);
    expect(store.getStats().blockedMxHosts).toBe(1);
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(raw.prepare('SELECT source FROM blocked_domains WHERE domain = ?').get('dup.example')).toEqual({ source: 'manual' });
    raw.close();
  });

  it('rejects malformed entries without touching storage', () => {
    const store = makeStore();
    expect(() => store.addBlockedDomain('bad_label', 'manual')).toThrow(/invalid domain/i);
    expect(() => store.addBlockedDomain('a..b.example', 'manual')).toThrow(/invalid domain/i);
    expect(() => store.addBlockedDomain('-lead.example', 'manual')).toThrow(/invalid domain/i);
    expect(() => store.addBlockedDomain('singlelabel', 'manual')).toThrow(/invalid domain/i);
    expect(() => store.addBlockedMxIp('999.999.1.1', 'manual')).toThrow(/invalid MX IP/i);
    expect(() => store.addBlockedDomain('ok.example', '  ')).toThrow(/source/i);
    expect(store.getStats()).toEqual({ blockedDomains: 0, blockedMxHosts: 0, blockedMxIps: 0, allowedDomains: 0, verificationLogs: 0 });
    store.close();
  });
});

describe('LocalStore — allowlist', () => {
  it('adds allowed domains with notes', () => {
    const store = makeStore();
    expect(store.addAllowedDomain('trusted.example', 'long-time partner')).toBe(true);
    expect(store.isAllowedDomain('trusted.example')).toBe(true);
    expect(store.getStats().allowedDomains).toBe(1);
    store.close();
    const raw = inspectDatabase(dbPath());
    expect(raw.prepare('SELECT domain, notes FROM allowed_domains').get()).toEqual({
      domain: 'trusted.example',
      notes: 'long-time partner',
    });
    raw.close();
  });

  it('removes allowed domains', () => {
    const store = makeStore();
    store.addAllowedDomain('trusted.example');
    expect(store.removeAllowedDomain('trusted.example')).toBe(true);
    expect(store.isAllowedDomain('trusted.example')).toBe(false);
    expect(store.removeAllowedDomain('trusted.example')).toBe(false);
    expect(store.getStats().allowedDomains).toBe(0);
    store.close();
  });

  it('matches exact domains only (no subdomain inheritance)', () => {
    const store = makeStore();
    store.addAllowedDomain('exact.example', 'operator');
    store.addBlockedDomain('blocked.example', 'manual');
    expect(store.isAllowedDomain('sub.exact.example')).toBe(false);
    expect(store.isBlockedDomain('sub.blocked.example')).toBe(false);
    expect(store.checkDomain('sub.exact.example')).toEqual({
      domain: 'sub.exact.example',
      allowed: false,
      blocked: false,
      allowOverridesBlock: false,
    });
    store.close();
  });

  it('lets the allowlist override blocking for the same exact domain', () => {
    const store = makeStore();
    store.addBlockedDomain('contested.example', 'manual');
    store.addAllowedDomain('contested.example', 'operator override');
    expect(store.checkDomain('contested.example')).toEqual({
      domain: 'contested.example',
      allowed: true,
      blocked: true,
      allowOverridesBlock: true,
    });
    store.close();
  });
});

describe('LocalStore — RAM caches', () => {
  it('loads existing records into caches at initialization', () => {
    const writer = makeStore();
    writer.addBlockedDomain('cold.example', 'manual');
    writer.addBlockedMxHost('mx.cold.example', 'manual');
    writer.addBlockedMxIp('198.51.100.9', 'manual');
    writer.addAllowedDomain('warm.example');
    writer.close();

    const reopened = makeStore();
    const caches = reopened.exportCaches();
    expect([...caches.blockedDomains]).toEqual(['cold.example']);
    expect([...caches.blockedMxHosts]).toEqual(['mx.cold.example']);
    expect([...caches.blockedMxIps]).toEqual(['198.51.100.9']);
    expect([...caches.allowedDomains]).toEqual(['warm.example']);
    reopened.close();
  });

  it('updates caches only after successful transactions and never on failed writes', () => {
    const store = makeStore();
    const initial = store.exportCaches();
    expect(() => store.addBlockedDomain('bad_label', 'manual')).toThrow(/invalid domain/i);
    expect(() => store.addBlockedMxIp('not-an-ip', 'manual')).toThrow(/invalid MX IP/i);
    expect(store.exportCaches()).toEqual(initial);

    store.addBlockedDomain('ok.example', 'manual');
    expect(store.exportCaches().blockedDomains.has('ok.example')).toBe(true);
    store.removeBlockedDomain('ok.example');
    expect(store.exportCaches().blockedDomains.has('ok.example')).toBe(false);
    store.close();
  });

  it('exported caches are snapshots — mutating them cannot corrupt store state', () => {
    const store = makeStore();
    store.addBlockedDomain('real.example', 'manual');
    const snapshot = store.exportCaches();
    snapshot.blockedDomains.add('ghost.example');
    expect(store.isBlockedDomain('ghost.example')).toBe(false);
    expect(store.exportCaches().blockedDomains.has('ghost.example')).toBe(false);
    expect(store.isBlockedDomain('real.example')).toBe(true);
    store.close();
  });

  it('refreshes caches from SQLite after external writes', () => {
    const first = makeStore();
    const second = makeStore();
    second.addBlockedDomain('late.example', 'manual');
    expect(first.exportCaches().blockedDomains.has('late.example')).toBe(false);
    first.refreshCaches();
    expect(first.exportCaches().blockedDomains.has('late.example')).toBe(true);
    first.close();
    second.close();
  });

  it('rolls back failed bulk replacement transactions completely', () => {
    const store = makeStore();
    store.addBlockedDomain('manual.example', 'manual');
    store.addBlockedDomain('keep.example', 'other');
    const before = store.exportCaches();

    // Cross-source PK conflict: 'manual.example' already exists under 'manual'.
    expect(() => store.replaceBlockedDomains('github_sync', ['new.example', 'manual.example'])).toThrow();
    // Duplicate input inside one call.
    expect(() => store.replaceBlockedDomains('github_sync', ['dup.example', 'dup.example'])).toThrow();
    // Invalid input is rejected before the transaction opens at all.
    expect(() => store.replaceBlockedDomains('other', ['fine.example', '!!bad!!'])).toThrow();

    expect(store.isBlockedDomain('manual.example')).toBe(true);
    expect(store.isBlockedDomain('keep.example')).toBe(true);
    expect(store.isBlockedDomain('new.example')).toBe(false);
    expect(store.isBlockedDomain('dup.example')).toBe(false);
    expect(store.isBlockedDomain('fine.example')).toBe(false);
    expect(store.exportCaches()).toEqual(before);
    expect(store.getStats().blockedDomains).toBe(2);
    store.close();
  });

  it('replaces all rows of one source atomically and preserves other sources', () => {
    const store = makeStore();
    store.addBlockedDomain('old1.example', 'github_sync');
    store.addBlockedDomain('old2.example', 'github_sync');
    store.addBlockedDomain('manual.example', 'manual');

    expect(store.replaceBlockedDomains('github_sync', ['fresh1.example', 'fresh2.example'])).toEqual({ removed: 2, inserted: 2 });
    expect(store.isBlockedDomain('old1.example')).toBe(false);
    expect(store.isBlockedDomain('old2.example')).toBe(false);
    expect(store.isBlockedDomain('fresh1.example')).toBe(true);
    expect(store.isBlockedDomain('fresh2.example')).toBe(true);
    expect(store.isBlockedDomain('manual.example')).toBe(true);
    expect(store.exportCaches().blockedDomains.has('fresh2.example')).toBe(true);
    store.close();
  });
});

describe('LocalStore — verification logs & retention', () => {
  it('records verification results with all blueprint fields', () => {
    const store = makeStore();
    const id = store.recordVerification({
      normalizedEmail: 'u@burner.example',
      rootDomain: 'burner.example',
      primaryMxIp: '203.0.113.9',
      isValid: false,
      riskScore: 70,
      blockReason: 'blocked_domain',
      clientIp: '192.0.2.50',
    });
    expect(Number.isInteger(id)).toBe(true);
    store.close();
    const raw = inspectDatabase(dbPath());
    const row = raw
      .prepare('SELECT * FROM verification_logs WHERE id = ?')
      .get(id) as
      | {
          normalized_email: string;
          root_domain: string;
          primary_mx_ip: string | null;
          is_valid: number;
          risk_score: number;
          block_reason: string;
          client_ip: string | null;
          created_at: number;
        }
      | undefined;
    expect(row).toBeDefined();
    expect(row?.normalized_email).toBe('u@burner.example');
    expect(row?.root_domain).toBe('burner.example');
    expect(row?.primary_mx_ip).toBe('203.0.113.9');
    expect(row?.is_valid).toBe(0);
    expect(row?.risk_score).toBe(70);
    expect(row?.block_reason).toBe('blocked_domain');
    expect(row?.client_ip).toBe('192.0.2.50');
    expect(Number.isInteger(row?.created_at)).toBe(true);
    raw.close();
  });

  it('rejects invalid log entries without writing anything', () => {
    const store = makeStore();
    expect(() =>
      store.recordVerification({ normalizedEmail: '', rootDomain: 'x.example', isValid: true, riskScore: 0, blockReason: 'clean' }),
    ).toThrow(/normalizedEmail/i);
    expect(() =>
      store.recordVerification({ normalizedEmail: 'a@x.example', rootDomain: 'bad_label', isValid: true, riskScore: 0, blockReason: 'clean' }),
    ).toThrow(/root domain/i);
    expect(() =>
      store.recordVerification({ normalizedEmail: 'a@x.example', rootDomain: 'x.example', isValid: true, riskScore: 101, blockReason: 'clean' }),
    ).toThrow(/riskScore/i);
    expect(() =>
      store.recordVerification({ normalizedEmail: 'a@x.example', rootDomain: 'x.example', isValid: true, riskScore: 0, blockReason: '' }),
    ).toThrow(/blockReason/i);
    expect(() =>
      store.recordVerification({
        normalizedEmail: 'a@x.example',
        rootDomain: 'x.example',
        primaryMxIp: 'nope',
        isValid: true,
        riskScore: 0,
        blockReason: 'clean',
      }),
    ).toThrow(/primary MX IP/i);
    expect(store.getStats().verificationLogs).toBe(0);
    store.close();
  });

  it('deletes only logs older than the retention window', () => {
    const store = makeStore();
    const now = Date.now();
    store.recordVerification({
      normalizedEmail: 'a@ancient.example', rootDomain: 'ancient.example',
      isValid: false, riskScore: 70, blockReason: 'blocked_domain', createdAt: now - 40 * DAY_MS,
    });
    store.recordVerification({
      normalizedEmail: 'b@old.example', rootDomain: 'old.example',
      isValid: false, riskScore: 70, blockReason: 'blocked_domain', createdAt: now - 31 * DAY_MS,
    });
    store.recordVerification({
      normalizedEmail: 'c@inside.example', rootDomain: 'inside.example',
      isValid: true, riskScore: 0, blockReason: 'clean', createdAt: now - 29 * DAY_MS,
    });
    store.recordVerification({
      normalizedEmail: 'd@recent.example', rootDomain: 'recent.example',
      isValid: true, riskScore: 0, blockReason: 'clean', createdAt: now - DAY_MS,
    });

    expect(store.purgeExpiredLogs(30)).toBe(2);
    expect(store.getStats().verificationLogs).toBe(2);
    store.close();

    const raw = inspectDatabase(dbPath());
    const emails = (raw.prepare('SELECT normalized_email FROM verification_logs').all() as Array<{ normalized_email: string }>)
      .map((row) => row.normalized_email)
      .sort();
    expect(emails).toEqual(['c@inside.example', 'd@recent.example']);
    raw.close();
  });

  it('purges nothing when everything is within the window', () => {
    const store = makeStore();
    store.recordVerification({ normalizedEmail: 'a@fresh.example', rootDomain: 'fresh.example', isValid: true, riskScore: 0, blockReason: 'clean' });
    expect(store.purgeExpiredLogs(30)).toBe(0);
    expect(store.getStats().verificationLogs).toBe(1);
    store.close();
  });

  it('never touches blocklist, allowlist or MX intelligence rows', () => {
    const store = makeStore();
    store.addBlockedDomain('keep.example', 'manual');
    store.addBlockedMxHost('mx.keep.example', 'manual');
    store.addBlockedMxIp('198.51.100.3', 'manual');
    store.addAllowedDomain('allowed.example');
    store.recordVerification({
      normalizedEmail: 'a@old.example', rootDomain: 'old.example',
      isValid: false, riskScore: 99, blockReason: 'blocked_domain', createdAt: Date.now() - 90 * DAY_MS,
    });
    expect(store.purgeExpiredLogs(30)).toBe(1);
    expect(store.getStats()).toEqual({ blockedDomains: 1, blockedMxHosts: 1, blockedMxIps: 1, allowedDomains: 1, verificationLogs: 0 });
    store.close();
  });

  it('rejects a non-finite retention window', () => {
    const store = makeStore();
    expect(() => store.purgeExpiredLogs(Number.NaN)).toThrow(/retentionDays/i);
    expect(() => store.purgeExpiredLogs(-1)).toThrow(/retentionDays/i);
    store.close();
  });
});

describe('LocalStore — lifecycle', () => {
  it('close() is idempotent and every operation afterwards throws', () => {
    const store = makeStore();
    store.addBlockedDomain('x.example', 'manual');
    store.close();
    expect(store.isClosed()).toBe(true);
    expect(() => store.close()).not.toThrow();
    expect(() => store.addBlockedDomain('y.example', 'manual')).toThrow(/closed/i);
    expect(() => store.removeBlockedDomain('x.example')).toThrow(/closed/i);
    expect(() => store.addBlockedMxHost('mx.x.example', 'manual')).toThrow(/closed/i);
    expect(() => store.addBlockedMxIp('198.51.100.4', 'manual')).toThrow(/closed/i);
    expect(() => store.addAllowedDomain('z.example')).toThrow(/closed/i);
    expect(() => store.isBlockedDomain('x.example')).toThrow(/closed/i);
    expect(() => store.checkDomain('x.example')).toThrow(/closed/i);
    expect(() => store.getStats()).toThrow(/closed/i);
    expect(() => store.exportCaches()).toThrow(/closed/i);
    expect(() => store.refreshCaches()).toThrow(/closed/i);
    expect(() =>
      store.recordVerification({ normalizedEmail: 'a@x.example', rootDomain: 'x.example', isValid: true, riskScore: 0, blockReason: 'clean' }),
    ).toThrow(/closed/i);
    expect(() => store.purgeExpiredLogs(30)).toThrow(/closed/i);
    expect(() => store.seedDomains()).toThrow(/closed/i);
    expect(() => store.replaceBlockedDomains('manual', ['q.example'])).toThrow(/closed/i);
  });

  it('reports initialization failures clearly (missing schema file)', () => {
    expect(() => new LocalStore({ databasePath: dbPath(), schemaPath: join(tempDir, 'nope.sql'), autoSeedIfEmpty: false })).toThrow(
      /failed to initialize the SQLite store/,
    );
  });

  it('creates parent directories for nested database paths', () => {
    const nested = join(tempDir, 'deep', 'nested', 'dess.sqlite');
    const store = new LocalStore({ databasePath: nested, autoSeedIfEmpty: false });
    expect(existsSync(nested)).toBe(true);
    store.close();
  });

  it('rejects invalid retention options at construction', () => {
    expect(() => new LocalStore({ databasePath: dbPath(), retentionDays: Number.NaN })).toThrow(/retentionDays/i);
    expect(() => new LocalStore({ databasePath: dbPath(), retentionIntervalMs: 0 })).toThrow(/retentionIntervalMs/i);
  });
});

describe('LocalStore — auto-seed (blueprint §5 item 11)', () => {
  it('seeds an empty blocked_domains table from the configured seed file', () => {
    const seedPath = join(tempDir, 'seed.txt');
    writeFileSync(seedPath, 'seed1.example\nseed2.example\n', 'utf8');
    const store = new LocalStore({ databasePath: dbPath(), seedPath });
    expect(store.getStats().blockedDomains).toBe(2);
    expect(store.isBlockedDomain('seed1.example')).toBe(true);
    store.close();
  });

  it('skips auto-seeding when records already exist', () => {
    const seedPath = join(tempDir, 'seed.txt');
    writeFileSync(seedPath, 'seed1.example\n', 'utf8');
    const first = new LocalStore({ databasePath: dbPath(), seedPath, autoSeedIfEmpty: false });
    first.addBlockedDomain('manual.example', 'manual');
    first.close();

    const second = new LocalStore({ databasePath: dbPath(), seedPath });
    expect(second.getStats().blockedDomains).toBe(1);
    expect(second.isBlockedDomain('seed1.example')).toBe(false);
    second.close();
  });

  it('tolerates a missing seed file (clean no-op, storage stays usable)', () => {
    const store = new LocalStore({ databasePath: dbPath(), seedPath: join(tempDir, 'missing.txt') });
    expect(store.getStats().blockedDomains).toBe(0);
    expect(store.addBlockedDomain('ok.example', 'manual')).toBe(true);
    store.close();
  });
});
