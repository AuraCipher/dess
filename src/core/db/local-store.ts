/**
 * [DESS] LocalStore — SQLite persistence engine for the DESS core.
 *
 * Implements blueprint §5 item 11, §7 (schema) and §14 item 5 (retention):
 *   - Persistent storage for the five EX-21 tables, created from schema.sql
 *     (WAL, synchronous=NORMAL, foreign_keys=ON, busy_timeout=5000 — OD-14
 *     tuning stays open).
 *   - Synchronized RAM Set caches (`blockedDomains`, `blockedMxHosts`,
 *     `blockedMxIps`, `allowedDomains`) — the blueprint hot path: verification
 *     reads hit the Sets, SQLite is the cold path. Caches are mutated only
 *     AFTER a successful database write, so a failed write can never leave
 *     RAM and disk inconsistent.
 *   - Allowlist precedence: exact-domain allowlist entries override block
 *     entries (blueprint: "Custom Operator Allowlist (Overrides all blocks)").
 *     Exact-domain matching is the only storage primitive here — no
 *     subdomain-inference rules (that is engine territory, later phases).
 *   - Seed-domain loader for src/core/data/seed-domains.txt (OD-03 open:
 *     the shipped file is comments-only; a missing file is a clean no-op).
 *   - Auto-seed of an empty `blocked_domains` table at construction
 *     (blueprint §5 item 11).
 *   - 30-day verification-log retention: parameterized DELETE + daily
 *     unreferenced timer with an overlap guard; the timer is stopped on
 *     close() and can never keep the Node.js process alive.
 *
 * Phase 4 scope ONLY. Explicitly out of scope: email normalization, DNS
 * resolution, ASN lookups, SMTP probing, risk scoring, auto-ban logic,
 * threat-intelligence synchronization, API/CLI surfaces.
 */

import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { isIP } from 'node:net';
import Database from 'better-sqlite3';

/* ------------------------------------------------------------------ */
/* Locked project constants                                            */
/* ------------------------------------------------------------------ */

/** Locked DESS log tag (DESS_DECISIONS.md §1.2). */
const LOG_TAG = '[DESS]';
const MS_PER_DAY = 86_400_000;
/** Blueprint EX-24 / §14 item 5: purge audit logs older than 30 days. */
const DEFAULT_RETENTION_DAYS = 30;
/** Blueprint §14 item 5: the cleanup runs daily. */
const DEFAULT_RETENTION_INTERVAL_MS = MS_PER_DAY;
/** Implementation default (OD-14 open): how long a write waits on a lock. */
const BUSY_TIMEOUT_MS = 5_000;
/** Blueprint §7 source vocabulary for seed-loaded rows. */
const SEED_SOURCE = 'seed';

/**
 * Directory of this module at runtime. The compiled build (CommonJS) provides
 * `__dirname`; some ESM-only runners (e.g. Vitest) do not, in which case the
 * project-layout path relative to the current working directory is used so
 * that the default asset paths keep resolving in both source and dist
 * execution.
 */
const MODULE_DIR: string =
  typeof __dirname === 'string' && __dirname.length > 0
    ? __dirname
    : resolve(process.cwd(), 'src', 'core', 'db');

/** Default schema.sql location (beside this module in source and dist layouts). */
export const DEFAULT_SCHEMA_PATH: string = join(MODULE_DIR, 'schema.sql');
/** Default database path: src/core/data/dess.sqlite (locked name, §1.2). */
export const DEFAULT_DATABASE_PATH: string = join(MODULE_DIR, '..', 'data', 'dess.sqlite');
/** Default seed list: src/core/data/seed-domains.txt (OD-03 open: comments-only). */
export const DEFAULT_SEED_PATH: string = join(MODULE_DIR, '..', 'data', 'seed-domains.txt');

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

export interface LocalStoreOptions {
  /** Path of the SQLite database file (default: module-relative src/core/data/dess.sqlite). */
  databasePath?: string;
  /** Path of schema.sql (default: beside this module). */
  schemaPath?: string;
  /** Default seed-list path used by seedDomains() and the auto-seed step. */
  seedPath?: string;
  /** Retention window for verification_logs in days (blueprint: 30). */
  retentionDays?: number;
  /** Interval between automatic retention sweeps in ms (blueprint: daily). */
  retentionIntervalMs?: number;
  /** Auto-seed blocked_domains from the seed file when the table is empty (blueprint §5 item 11). Default: true. */
  autoSeedIfEmpty?: boolean;
}

/** Row counts for the five EX-21 tables. */
export interface StoreStats {
  blockedDomains: number;
  blockedMxHosts: number;
  blockedMxIps: number;
  allowedDomains: number;
  verificationLogs: number;
}

/** Snapshot copies of the four RAM caches (blueprint §7 hot-path sets). */
export interface ExportedCaches {
  blockedDomains: ReadonlySet<string>;
  blockedMxHosts: ReadonlySet<string>;
  blockedMxIps: ReadonlySet<string>;
  allowedDomains: ReadonlySet<string>;
}

/** A verification result to append to the audit log (Stage 6 writes this). */
export interface VerificationLogEntry {
  normalizedEmail: string;
  rootDomain: string;
  primaryMxIp?: string | null;
  isValid: boolean;
  /** Integer 0–100 (EX-17); storage validates, the engine owns scoring. */
  riskScore: number;
  blockReason: string;
  clientIp?: string | null;
  /** Unix-ms timestamp override; defaults to the current time. */
  createdAt?: number;
}

/** Statistics returned by seedDomains(). */
export interface SeedStats {
  /** false when the seed file does not exist (a clear result, not a crash). */
  fileFound: boolean;
  totalLines: number;
  /** Unique valid domains found in the file. */
  validDomains: number;
  /** Duplicate lines (after case/whitespace normalization) within the file. */
  duplicates: number;
  /** Non-comment lines that failed domain validation. */
  invalidEntries: number;
  /** Rows newly inserted into blocked_domains. */
  inserted: number;
  /** Valid domains already present (preserved untouched via INSERT OR IGNORE). */
  alreadyPresent: number;
}

/** Exact-domain membership verdict, with allowlist precedence exposed. */
export interface DomainVerdict {
  domain: string;
  allowed: boolean;
  blocked: boolean;
  /** true when the allowlist entry overrides a block entry for this exact domain. */
  allowOverridesBlock: boolean;
}

/** Optional ASN metadata stored alongside a blocked MX IP (filled by later phases). */
export interface AsnMetadata {
  asnNumber?: number | null;
  asnOrg?: string | null;
}

/* ------------------------------------------------------------------ */
/* Validation helpers (exact-domain storage primitives)                */
/* ------------------------------------------------------------------ */

const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DOMAIN_LENGTH = 253;

function isNormalizedDomain(value: string): boolean {
  if (value.length === 0 || value.length > MAX_DOMAIN_LENGTH) return false;
  const labels = value.split('.');
  if (labels.length < 2) return false; // require a registrable domain, not a bare label
  return labels.every((label) => DOMAIN_LABEL_PATTERN.test(label));
}

/** Throws unless `input` normalizes (trim + lowercase) to a valid domain. */
function requireDomain(input: string, kind: string): string {
  if (typeof input !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must be a string`);
  const normalized = input.trim().toLowerCase();
  if (!isNormalizedDomain(normalized)) {
    throw new Error(`${LOG_TAG} invalid ${kind}: ${JSON.stringify(input)}`);
  }
  return normalized;
}

/** Non-throwing variant for membership lookups; null ⇒ cannot exist in storage. */
function domainLookupKey(input: string): string | null {
  if (typeof input !== 'string') return null;
  const normalized = input.trim().toLowerCase();
  return isNormalizedDomain(normalized) ? normalized : null;
}

function requireIp(input: string, kind: string): string {
  if (typeof input !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must be a string`);
  const trimmed = input.trim();
  if (isIP(trimmed) === 0) throw new Error(`${LOG_TAG} invalid ${kind}: ${JSON.stringify(input)}`);
  return trimmed.toLowerCase(); // canonicalize IPv6 hex digits
}

function ipLookupKey(input: string): string | null {
  if (typeof input !== 'string') return null;
  const trimmed = input.trim();
  if (isIP(trimmed) === 0) return null;
  return trimmed.toLowerCase();
}

function requireSource(input: string): string {
  if (typeof input !== 'string') throw new TypeError(`${LOG_TAG} source must be a string`);
  const trimmed = input.trim();
  if (trimmed.length === 0) throw new Error(`${LOG_TAG} source must be a non-empty string`);
  return trimmed;
}

function normalizeAsnNumber(value: number | null | undefined): number | null {
  if (value === undefined || value === null) return null;
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`${LOG_TAG} ASN number must be a non-negative integer`);
  }
  return value;
}

function normalizeAsnOrg(value: string | null | undefined): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new TypeError(`${LOG_TAG} ASN organization must be a string`);
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeNotes(value: string | null | undefined): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new TypeError(`${LOG_TAG} notes must be a string`);
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/* ------------------------------------------------------------------ */
/* LocalStore                                                          */
/* ------------------------------------------------------------------ */

export class LocalStore {
  /* Paths (public readonly for diagnostics and tests). */
  public readonly databasePath: string;
  public readonly schemaPath: string;
  public readonly seedPath: string;

  /* Retention configuration (blueprint §14 item 5). */
  private readonly retentionDays: number;
  private readonly retentionIntervalMs: number;

  private retentionTimer: NodeJS.Timeout | null = null;
  private retentionSweepRunning = false;
  private closed = false;

  /**
   * RAM mirror of the four persistent sets — the blueprint hot path: lookups
   * are Set-membership tests; SQLite is the cold path. Mutated only AFTER a
   * successful database write, never speculatively.
   */
  private readonly blockedDomainsCache = new Set<string>();
  private readonly blockedMxHostsCache = new Set<string>();
  private readonly blockedMxIpsCache = new Set<string>();
  private readonly allowedDomainsCache = new Set<string>();

  private readonly db: Database.Database;

  /* Prepared statements (bound once per connection in prepareStatements()). */
  private stmtInsertBlockedDomain!: Database.Statement;
  private stmtInsertBlockedDomainStrict!: Database.Statement;
  private stmtDeleteBlockedDomain!: Database.Statement;
  private stmtDeleteBlockedDomainsBySource!: Database.Statement;
  private stmtInsertBlockedMxHost!: Database.Statement;
  private stmtInsertBlockedMxIp!: Database.Statement;
  private stmtInsertAllowedDomain!: Database.Statement;
  private stmtDeleteAllowedDomain!: Database.Statement;
  private stmtCountBlockedDomains!: Database.Statement;
  private stmtCountBlockedMxHosts!: Database.Statement;
  private stmtCountBlockedMxIps!: Database.Statement;
  private stmtCountAllowedDomains!: Database.Statement;
  private stmtCountVerificationLogs!: Database.Statement;
  private stmtSelectAllBlockedDomains!: Database.Statement;
  private stmtSelectAllBlockedMxHosts!: Database.Statement;
  private stmtSelectAllBlockedMxIps!: Database.Statement;
  private stmtSelectAllAllowedDomains!: Database.Statement;
  private stmtInsertVerificationLog!: Database.Statement;
  private stmtPurgeVerificationLogs!: Database.Statement;

  constructor(options: LocalStoreOptions = {}) {
    const opts = {
      retentionDays: DEFAULT_RETENTION_DAYS,
      retentionIntervalMs: DEFAULT_RETENTION_INTERVAL_MS,
      autoSeedIfEmpty: true,
      ...options,
    };

    if (!Number.isFinite(opts.retentionDays) || opts.retentionDays < 0) {
      throw new TypeError(`${LOG_TAG} retentionDays must be a finite non-negative number`);
    }
    if (!Number.isInteger(opts.retentionIntervalMs) || opts.retentionIntervalMs <= 0) {
      throw new TypeError(`${LOG_TAG} retentionIntervalMs must be a positive integer (milliseconds)`);
    }

    this.databasePath = resolve(opts.databasePath ?? DEFAULT_DATABASE_PATH);
    this.schemaPath = resolve(opts.schemaPath ?? DEFAULT_SCHEMA_PATH);
    this.seedPath = resolve(opts.seedPath ?? DEFAULT_SEED_PATH);
    this.retentionDays = opts.retentionDays;
    this.retentionIntervalMs = opts.retentionIntervalMs;

    let db: Database.Database | undefined;
    try {
      mkdirSync(dirname(this.databasePath), { recursive: true });
      db = new Database(this.databasePath);
      const journalMode = db.pragma('journal_mode = WAL', { simple: true });
      if (journalMode !== 'wal') {
        console.warn(`${LOG_TAG} WAL journal mode unavailable (got "${String(journalMode)}"); continuing`);
      }
      db.pragma('synchronous = NORMAL');
      db.pragma('foreign_keys = ON');
      db.pragma(`busy_timeout = ${BUSY_TIMEOUT_MS}`);
      db.exec(readFileSync(this.schemaPath, 'utf8'));
    } catch (cause) {
      try { db?.close(); } catch { /* best effort during failure handling */ }
      throw new Error(
        `${LOG_TAG} failed to initialize the SQLite store at "${this.databasePath}" (schema: "${this.schemaPath}")`,
        { cause },
      );
    }
    this.db = db;

    try {
      this.prepareStatements();
      this.reloadCachesFromDb();

      // Blueprint §5 item 11: seed blocked_domains when the table is empty.
      // A missing/empty/comments-only seed file is a clean no-op (OD-03).
      if (opts.autoSeedIfEmpty && this.countRows(this.stmtCountBlockedDomains) === 0) {
        this.seedDomains();
      }

      // Blueprint §14 item 5: run an initial retention sweep at open.
      this.purgeExpiredLogs(this.retentionDays);
      this.startRetentionTimer();
    } catch (cause) {
      try { this.db.close(); } catch { /* best effort during failure handling */ }
      throw new Error(`${LOG_TAG} failed to initialize LocalStore state for "${this.databasePath}"`, { cause });
    }
  }

  /* ---------------------------------------------------------------- */
  /* Lifecycle                                                         */
  /* ---------------------------------------------------------------- */

  /** true once close() has run; every other operation then throws. */
  public isClosed(): boolean {
    return this.closed;
  }

  /**
   * Closes the database connection and stops the retention timer.
   * Idempotent: calling it again is a safe no-op.
   */
  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopRetentionTimer();
    this.blockedDomainsCache.clear();
    this.blockedMxHostsCache.clear();
    this.blockedMxIpsCache.clear();
    this.allowedDomainsCache.clear();
    this.db.close();
  }

  private assertOpen(): void {
    if (this.closed) throw new Error(`${LOG_TAG} LocalStore is closed`);
  }

  /* ---------------------------------------------------------------- */
  /* RAM caches (blueprint §7 hot path)                                */
  /* ---------------------------------------------------------------- */

  /**
   * Returns snapshot copies of the four RAM caches. The copies are fresh Set
   * objects — mutating them never touches the store's internal state.
   */
  public exportCaches(): ExportedCaches {
    this.assertOpen();
    return {
      blockedDomains: new Set(this.blockedDomainsCache),
      blockedMxHosts: new Set(this.blockedMxHostsCache),
      blockedMxIps: new Set(this.blockedMxIpsCache),
      allowedDomains: new Set(this.allowedDomainsCache),
    };
  }

  /** Re-reads all four persistent sets from SQLite (e.g. after external writes). */
  public refreshCaches(): void {
    this.assertOpen();
    this.reloadCachesFromDb();
  }

  private reloadCachesFromDb(): void {
    this.blockedDomainsCache.clear();
    for (const row of this.stmtSelectAllBlockedDomains.all() as Array<{ domain: string }>) {
      this.blockedDomainsCache.add(row.domain);
    }
    this.blockedMxHostsCache.clear();
    for (const row of this.stmtSelectAllBlockedMxHosts.all() as Array<{ mx_host: string }>) {
      this.blockedMxHostsCache.add(row.mx_host);
    }
    this.blockedMxIpsCache.clear();
    for (const row of this.stmtSelectAllBlockedMxIps.all() as Array<{ mx_ip: string }>) {
      this.blockedMxIpsCache.add(row.mx_ip);
    }
    this.allowedDomainsCache.clear();
    for (const row of this.stmtSelectAllAllowedDomains.all() as Array<{ domain: string }>) {
      this.allowedDomainsCache.add(row.domain);
    }
  }

  /* ---------------------------------------------------------------- */
  /* Blocklist: domains                                                */
  /* ---------------------------------------------------------------- */

  /**
   * Adds an exact domain to the persistent blocklist. Input is trimmed and
   * lowercased before validation and storage (case-insensitive matching).
   *
   * @returns true when a new row was inserted; false when the domain was
   *          already present (the existing row — including its original
   *          source — is preserved untouched).
   */
  public addBlockedDomain(domain: string, source: string): boolean {
    this.assertOpen();
    const normalized = requireDomain(domain, 'domain');
    const src = requireSource(source);
    const result = this.stmtInsertBlockedDomain.run(normalized, src, Date.now());
    const inserted = result.changes === 1;
    if (inserted) this.blockedDomainsCache.add(normalized); // cache only after a successful write
    return inserted;
  }

  /** Removes an exact domain from the persistent blocklist. */
  public removeBlockedDomain(domain: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(domain);
    if (key === null) return false;
    const result = this.stmtDeleteBlockedDomain.run(key);
    const removed = result.changes === 1;
    if (removed) this.blockedDomainsCache.delete(key);
    return removed;
  }

  /** Fast hot-path membership test (exact domain, case-insensitive). */
  public isBlockedDomain(domain: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(domain);
    return key !== null && this.blockedDomainsCache.has(key);
  }

  /* ---------------------------------------------------------------- */
  /* Blocklist: MX hosts & MX IPs                                      */
  /* ---------------------------------------------------------------- */

  /** Adds an exact MX hostname. @returns true when newly inserted. */
  public addBlockedMxHost(host: string, source: string): boolean {
    this.assertOpen();
    const normalized = requireDomain(host, 'MX host');
    const src = requireSource(source);
    const result = this.stmtInsertBlockedMxHost.run(normalized, src, Date.now());
    const inserted = result.changes === 1;
    if (inserted) this.blockedMxHostsCache.add(normalized);
    return inserted;
  }

  /** Fast hot-path membership test for an MX hostname. */
  public isBlockedMxHost(host: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(host);
    return key !== null && this.blockedMxHostsCache.has(key);
  }

  /**
   * Adds an exact MX IP address (IPv4 or IPv6, `node:net`-validated and
   * lowercased for IPv6 canonicalization). The `asn` metadata is stored as
   * provided — this phase performs NO ASN lookups.
   *
   * @returns true when newly inserted.
   */
  public addBlockedMxIp(ip: string, source: string, asn?: AsnMetadata): boolean {
    this.assertOpen();
    const normalized = requireIp(ip, 'MX IP');
    const src = requireSource(source);
    const asnNumber = normalizeAsnNumber(asn?.asnNumber);
    const asnOrg = normalizeAsnOrg(asn?.asnOrg);
    const result = this.stmtInsertBlockedMxIp.run(normalized, asnNumber, asnOrg, src, Date.now());
    const inserted = result.changes === 1;
    if (inserted) this.blockedMxIpsCache.add(normalized);
    return inserted;
  }

  /** Fast hot-path membership test for an MX IP. */
  public isBlockedMxIp(ip: string): boolean {
    this.assertOpen();
    const key = ipLookupKey(ip);
    return key !== null && this.blockedMxIpsCache.has(key);
  }

  /* ---------------------------------------------------------------- */
  /* Allowlist (blueprint: "Overrides all blocks")                     */
  /* ---------------------------------------------------------------- */

  /**
   * Adds an exact domain to the operator allowlist. Allowlist entries take
   * precedence over block entries for the same exact domain (see
   * checkDomain()); matching is exact — no subdomain inheritance.
   *
   * @returns true when newly inserted; existing rows are preserved.
   */
  public addAllowedDomain(domain: string, notes?: string | null): boolean {
    this.assertOpen();
    const normalized = requireDomain(domain, 'domain');
    const note = normalizeNotes(notes);
    const result = this.stmtInsertAllowedDomain.run(normalized, note, Date.now());
    const inserted = result.changes === 1;
    if (inserted) this.allowedDomainsCache.add(normalized);
    return inserted;
  }

  /** Removes an allowlist entry. @returns true when a row was deleted. */
  public removeAllowedDomain(domain: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(domain);
    if (key === null) return false;
    const result = this.stmtDeleteAllowedDomain.run(key);
    const removed = result.changes === 1;
    if (removed) this.allowedDomainsCache.delete(key);
    return removed;
  }

  /** Fast hot-path membership test for the allowlist. */
  public isAllowedDomain(domain: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(domain);
    return key !== null && this.allowedDomainsCache.has(key);
  }

  /**
   * Exact-domain membership verdict with allowlist precedence exposed
   * explicitly: when a domain is both allowed and blocked,
   * `allowOverridesBlock` is true and the engine (later phase) must treat
   * the domain as trusted.
   */
  public checkDomain(domain: string): DomainVerdict {
    this.assertOpen();
    const key = domainLookupKey(domain);
    if (key === null) {
      return {
        domain: typeof domain === 'string' ? domain.trim().toLowerCase() : '',
        allowed: false,
        blocked: false,
        allowOverridesBlock: false,
      };
    }
    const allowed = this.allowedDomainsCache.has(key);
    const blocked = this.blockedDomainsCache.has(key);
    return { domain: key, allowed, blocked, allowOverridesBlock: allowed && blocked };
  }

  /* ---------------------------------------------------------------- */
  /* Bulk replacement (used later by the sync list-updater)            */
  /* ---------------------------------------------------------------- */

  /**
   * Atomically replaces every blocked_domains row belonging to ONE source
   * (blueprint §5 item 11: "atomic RAM Set replacement when ListUpdater
   * completes a background fetch").
   *
   * Semantics:
   *   - ALL inputs are validated before the transaction opens, so an invalid
   *     entry never deletes anything;
   *   - the insert is strict (no OR IGNORE): a duplicate — a domain already
   *     blocked by any other source, or repeated inside `domains` — raises a
   *     UNIQUE constraint error that rolls the whole transaction back,
   *     preserving rows belonging to other sources;
   *   - RAM caches are reloaded only after a successful commit.
   *
   * @returns `{ removed, inserted }` row counts.
   */
  public replaceBlockedDomains(
    source: string,
    domains: readonly string[],
  ): { removed: number; inserted: number } {
    this.assertOpen();
    const src = requireSource(source);
    const normalized = domains.map((entry) => requireDomain(entry, 'domain'));
    const addedAt = Date.now();

    const applyReplacement = this.db.transaction((rows: readonly string[]) => {
      const deletion = this.stmtDeleteBlockedDomainsBySource.run(src);
      let inserted = 0;
      for (const row of rows) {
        this.stmtInsertBlockedDomainStrict.run(row, src, addedAt);
        inserted += 1;
      }
      return { removed: deletion.changes, inserted };
    });

    const result = applyReplacement(normalized); // throws → full rollback by better-sqlite3
    this.reloadCachesFromDb();
    return result;
  }

  /* ---------------------------------------------------------------- */
  /* Statistics                                                        */
  /* ---------------------------------------------------------------- */

  /** Row counts for all five EX-21 tables. */
  public getStats(): StoreStats {
    this.assertOpen();
    return {
      blockedDomains: this.countRows(this.stmtCountBlockedDomains),
      blockedMxHosts: this.countRows(this.stmtCountBlockedMxHosts),
      blockedMxIps: this.countRows(this.stmtCountBlockedMxIps),
      allowedDomains: this.countRows(this.stmtCountAllowedDomains),
      verificationLogs: this.countRows(this.stmtCountVerificationLogs),
    };
  }

  /* ---------------------------------------------------------------- */
  /* Verification logs (Stage 6 audit; velocity uses this table later) */
  /* ---------------------------------------------------------------- */

  /**
   * Appends one verification result to the audit log. Storage only: the
   * caller (engine, later phase) owns normalization and scoring.
   *
   * @returns the inserted row id.
   */
  public recordVerification(entry: VerificationLogEntry): number {
    this.assertOpen();
    if (typeof entry.normalizedEmail !== 'string' || entry.normalizedEmail.trim().length === 0) {
      throw new Error(`${LOG_TAG} normalizedEmail must be a non-empty string`);
    }
    if (typeof entry.isValid !== 'boolean') {
      throw new TypeError(`${LOG_TAG} isValid must be a boolean`);
    }
    const rootDomain = requireDomain(entry.rootDomain, 'root domain');
    if (typeof entry.blockReason !== 'string' || entry.blockReason.trim().length === 0) {
      throw new Error(`${LOG_TAG} blockReason must be a non-empty string`);
    }
    if (!Number.isInteger(entry.riskScore) || entry.riskScore < 0 || entry.riskScore > 100) {
      throw new Error(`${LOG_TAG} riskScore must be an integer in the 0–100 range (EX-17)`);
    }
    if (entry.primaryMxIp != null) requireIp(entry.primaryMxIp, 'primary MX IP');
    if (entry.clientIp != null) requireIp(entry.clientIp, 'client IP');
    const createdAt = entry.createdAt ?? Date.now();
    if (!Number.isInteger(createdAt) || createdAt < 0) {
      throw new Error(`${LOG_TAG} createdAt must be a non-negative Unix-ms timestamp`);
    }

    const result = this.stmtInsertVerificationLog.run(
      entry.normalizedEmail,
      rootDomain,
      entry.primaryMxIp != null ? entry.primaryMxIp.trim().toLowerCase() : null,
      entry.isValid ? 1 : 0,
      entry.riskScore,
      entry.blockReason,
      entry.clientIp != null ? entry.clientIp.trim().toLowerCase() : null,
      createdAt,
    );
    return Number(result.lastInsertRowid);
  }

  /* ---------------------------------------------------------------- */
  /* Seed loader (blueprint §5 item 11; OD-03 open: provenance)        */
  /* ---------------------------------------------------------------- */

  /**
   * Loads the seed-domain list into blocked_domains.
   *
   * Behavior:
   *   - a missing file returns `{ fileFound: false, …zeros }` — a clear
   *     result, never a crash of the storage engine;
   *   - blank lines and '#' comment lines are ignored;
   *   - entries are trimmed + lowercased; duplicates within the file are
   *     counted and skipped; malformed entries are counted and skipped;
   *   - valid unique entries are inserted in ONE transaction with
   *     INSERT OR IGNORE, so pre-existing rows keep their original source
   *     and added_at ("preserve existing records");
   *   - RAM caches are refreshed after a successful commit.
   */
  public seedDomains(filePath?: string): SeedStats {
    this.assertOpen();
    const path = resolve(filePath ?? this.seedPath);

    const zeros: SeedStats = {
      fileFound: false,
      totalLines: 0,
      validDomains: 0,
      duplicates: 0,
      invalidEntries: 0,
      inserted: 0,
      alreadyPresent: 0,
    };
    if (!existsSync(path) || !statSync(path).isFile()) return zeros;

    let raw: string;
    try {
      raw = readFileSync(path, 'utf8');
    } catch (cause) {
      throw new Error(`${LOG_TAG} failed to read the seed file "${path}"`, { cause });
    }

    const lines = raw.split(/\r?\n/);
    // A trailing newline terminates the last line — it does not add an extra one.
    if (lines.length > 0 && lines[lines.length - 1] === '') {
      lines.pop();
    }
    const totalLines = lines.length;

    const seenInFile = new Set<string>();
    const uniqueValid: string[] = [];
    let duplicates = 0;
    let invalidEntries = 0;

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
      const candidate = trimmed.toLowerCase();
      if (!isNormalizedDomain(candidate)) {
        invalidEntries += 1;
        continue;
      }
      if (seenInFile.has(candidate)) {
        duplicates += 1;
        continue;
      }
      seenInFile.add(candidate);
      uniqueValid.push(candidate);
    }

    let inserted = 0;
    let alreadyPresent = 0;
    const insertAll = this.db.transaction((rows: readonly string[]) => {
      for (const row of rows) {
        const result = this.stmtInsertBlockedDomain.run(row, SEED_SOURCE, Date.now());
        if (result.changes === 1) inserted += 1;
        else alreadyPresent += 1;
      }
    });
    insertAll(uniqueValid);
    this.reloadCachesFromDb();

    return {
      fileFound: true,
      totalLines,
      validDomains: uniqueValid.length,
      duplicates,
      invalidEntries,
      inserted,
      alreadyPresent,
    };
  }

  /* ---------------------------------------------------------------- */
  /* Retention (blueprint §14 item 5, EX-24)                           */
  /* ---------------------------------------------------------------- */

  /**
   * Deletes verification_logs rows strictly older than the retention window
   * (parameterized DELETE on created_at, per blueprint §14 item 5). Only the
   * audit log is touched — blocklist, allowlist and MX intelligence rows are
   * never removed by retention.
   *
   * @returns the number of deleted rows.
   */
  public purgeExpiredLogs(retentionDays?: number): number {
    this.assertOpen();
    const days = retentionDays ?? this.retentionDays;
    if (typeof days !== 'number' || !Number.isFinite(days) || days < 0) {
      throw new Error(`${LOG_TAG} retentionDays must be a finite non-negative number`);
    }
    const cutoff = Date.now() - days * MS_PER_DAY;
    return this.stmtPurgeVerificationLogs.run(cutoff).changes;
  }

  /**
   * Starts the daily retention sweep. The timer is unreferenced: it can
   * never keep the Node.js process alive, and it is stopped by close().
   */
  private startRetentionTimer(): void {
    this.retentionTimer = setInterval(() => {
      if (this.retentionSweepRunning || this.closed) return; // overlap + post-close guard
      this.retentionSweepRunning = true;
      try {
        this.purgeExpiredLogs();
      } catch (cause) {
        // A background sweep must never crash the host process.
        console.warn(`${LOG_TAG} background retention sweep failed:`, cause instanceof Error ? cause.message : cause);
      } finally {
        this.retentionSweepRunning = false;
      }
    }, this.retentionIntervalMs);
    this.retentionTimer.unref();
  }

  private stopRetentionTimer(): void {
    if (this.retentionTimer !== null) {
      clearInterval(this.retentionTimer);
      this.retentionTimer = null;
    }
  }

  /* ---------------------------------------------------------------- */
  /* Internals                                                         */
  /* ---------------------------------------------------------------- */

  private prepareStatements(): void {
    this.stmtInsertBlockedDomain = this.db.prepare(
      'INSERT OR IGNORE INTO blocked_domains (domain, source, added_at) VALUES (?, ?, ?)',
    );
    this.stmtInsertBlockedDomainStrict = this.db.prepare(
      'INSERT INTO blocked_domains (domain, source, added_at) VALUES (?, ?, ?)',
    );
    this.stmtDeleteBlockedDomain = this.db.prepare('DELETE FROM blocked_domains WHERE domain = ?');
    this.stmtDeleteBlockedDomainsBySource = this.db.prepare('DELETE FROM blocked_domains WHERE source = ?');
    this.stmtInsertBlockedMxHost = this.db.prepare(
      'INSERT OR IGNORE INTO blocked_mx_hosts (mx_host, source, added_at) VALUES (?, ?, ?)',
    );
    this.stmtInsertBlockedMxIp = this.db.prepare(
      'INSERT OR IGNORE INTO blocked_mx_ips (mx_ip, asn_number, asn_org, source, added_at) VALUES (?, ?, ?, ?, ?)',
    );
    this.stmtInsertAllowedDomain = this.db.prepare(
      'INSERT OR IGNORE INTO allowed_domains (domain, notes, added_at) VALUES (?, ?, ?)',
    );
    this.stmtDeleteAllowedDomain = this.db.prepare('DELETE FROM allowed_domains WHERE domain = ?');
    this.stmtCountBlockedDomains = this.db.prepare('SELECT COUNT(*) AS n FROM blocked_domains');
    this.stmtCountBlockedMxHosts = this.db.prepare('SELECT COUNT(*) AS n FROM blocked_mx_hosts');
    this.stmtCountBlockedMxIps = this.db.prepare('SELECT COUNT(*) AS n FROM blocked_mx_ips');
    this.stmtCountAllowedDomains = this.db.prepare('SELECT COUNT(*) AS n FROM allowed_domains');
    this.stmtCountVerificationLogs = this.db.prepare('SELECT COUNT(*) AS n FROM verification_logs');
    this.stmtSelectAllBlockedDomains = this.db.prepare('SELECT domain FROM blocked_domains');
    this.stmtSelectAllBlockedMxHosts = this.db.prepare('SELECT mx_host FROM blocked_mx_hosts');
    this.stmtSelectAllBlockedMxIps = this.db.prepare('SELECT mx_ip FROM blocked_mx_ips');
    this.stmtSelectAllAllowedDomains = this.db.prepare('SELECT domain FROM allowed_domains');
    this.stmtInsertVerificationLog = this.db.prepare(
      'INSERT INTO verification_logs (normalized_email, root_domain, primary_mx_ip, is_valid, risk_score, block_reason, client_ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    );
    this.stmtPurgeVerificationLogs = this.db.prepare('DELETE FROM verification_logs WHERE created_at < ?');
  }

  private countRows(stmt: Database.Statement): number {
    const row = stmt.get() as { n: number } | undefined;
    return row?.n ?? 0;
  }
}
