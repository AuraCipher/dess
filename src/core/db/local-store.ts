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
 *   - Phase 5C: persistent domain intelligence — the `domain_intelligence`
 *     table (database-first lookups, per-section TTL expiry, last-known-good
 *     preservation under degraded/unavailable refreshes), the
 *     `intelligence_sources` registry + sync history, additive blocklist /
 *     allowlist bulk imports, and explicitly-callable maintenance
 *     (statistics, integrity check, WAL-aware online backup, purge with
 *     grace). Intelligence operations read SQLite directly and never touch
 *     the four hot-path RAM Sets; no extra caching layer is introduced.
 *   - Phase 5F-A: automated temporary restrictions with an active-per-subject
 *     database invariant (partial unique index), a RAM hot-path cache and
 *     lazy subject sweeps inside the creation transaction.
 *   - Phase 5F-B: confidence-aware verification and dynamic restriction
 *     durations (score-selected duration policy, persisted outcome category).
 *   - Phase 5F-C: internal velocity observation storage (EX-16, §8.13) —
 *     two narrow observation tables keyed by SHA-256 subject hash
 *     (never cleartext emails), atomic single-statement 24 h sliding-dedup
 *     upserts, indexed rolling-window counts with explicit cutoffs, and a
 *     bounded 24 h retention purge on the retention timer. Windows and
 *     thresholds live in ../engine/velocity-policy (§8.13), not here.
 *
 * Phase 4 + Phase 5C/5F-A/5F-B/5F-C scope. Explicitly out of scope: email
 * normalization, DNS/ASN/SMTP execution (the store only PERSISTS inspection
 * results; refreshDomainIntelligence() takes the engine as an injected
 * callback), risk scoring, auto-ban logic, threat-intelligence fetching
 * (sources are registered metadata only — no providers/URLs are invented,
 * OD-02/OD-03 stay open), velocity DETERMINATIONS (the store only stores
 * observations and returns counts; the provider interprets them), API/CLI
 * surfaces.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isIP } from 'node:net';
import { createHash, randomUUID } from 'node:crypto';
import Database from 'better-sqlite3';
import {
  DEFAULT_DATABASE_PATH,
  prepareDatabaseParent,
} from './database-path';
import type { DnsInspectionResult, DnsQueryStatus, MxRecordInfo } from '../engine/dns-intel';
import {
  VERIFICATION_OUTCOME_CATEGORIES,
  restrictionDurationForScore,
  type VerificationOutcomeCategory,
} from '../engine/risk-scoring';
import { VELOCITY_POLICY } from '../engine/velocity-policy';
import { OPERATOR_INPUT_ORIGIN } from '../operator-input/types';
import { validateSourceHostname } from '../sync/domain-validation';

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
/**
 * Canonical database path (Phase 6H): project-root-resolved
 * `<project>/src/core/data/dess.sqlite` from BOTH source and compiled layouts.
 * Re-exported here for existing callers; the resolver lives in
 * `./database-path.ts`.
 */
export { DEFAULT_DATABASE_PATH };
/** Default seed list: src/core/data/seed-domains.txt (OD-03 open: comments-only). */
export const DEFAULT_SEED_PATH: string = join(MODULE_DIR, '..', 'data', 'seed-domains.txt');

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

export interface LocalStoreOptions {
  /** Path of the SQLite database file (default: project-root src/core/data/dess.sqlite). */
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
  /**
   * Phase 6I: open an EXISTING database without applying the schema, seeding,
   * retention/velocity sweeps or starting the retention timer. Used by the
   * batch CLI's dry-run/status paths so a preview performs no database write
   * and no database file is created as a side effect. Every write method still
   * fails through SQLite's read-only connection. Default: false.
   */
  readonly?: boolean;
  /**
   * Phase 6I: keep the writable connection but skip the open-time retention
   * and velocity sweeps and the background retention timer. The batch campaign
   * command sets this so campaign execution can never delete verification logs
   * or velocity observations as a side effect. Explicit `purgeExpiredLogs()` /
   * `purgeExpiredVelocityObservations()` calls remain available. Default: true.
   */
  maintenance?: boolean;
  /**
   * Per-field TTL policy for domain intelligence (Phase 5C). Partial: every
   * missing field keeps its DEFAULT_INTELLIGENCE_TTL value. All values must
   * be positive integers (milliseconds).
   */
  intelligenceTtl?: Partial<IntelligenceTtlConfig>;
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
/* Phase 5C types: domain intelligence, sources, maintenance           */
/* ------------------------------------------------------------------ */

/**
 * Per-field TTL policy for persisted domain intelligence (§6: different
 * information has different lifetimes). All values are positive integers
 * in milliseconds. The `overallMs` cap bounds the DNS-side freshness
 * window (`expires_at`); ASN data expires independently (`asn_expires_at`)
 * because it is bound to the resolved IP and the MMDB build.
 */
export interface IntelligenceTtlConfig {
  /** MX records, MX hosts and the primary MX hostname. */
  mxMs: number;
  /** Domain A records. */
  aMs: number;
  /** SPF presence flag. */
  spfMs: number;
  /** DMARC presence flag. */
  dmarcMs: number;
  /** Cap for the overall DNS-side freshness window (expires_at). */
  overallMs: number;
  /** ASN data (independent: IP- and MMDB-build-bound). */
  asnMs: number;
}

/** Implementation defaults (rationale in DESS_DECISIONS.md §8.7; OD-14-style tuning stays open). */
export const DEFAULT_INTELLIGENCE_TTL: Readonly<IntelligenceTtlConfig> = {
  mxMs: 7 * MS_PER_DAY,
  aMs: 3 * MS_PER_DAY,
  spfMs: 7 * MS_PER_DAY,
  dmarcMs: 7 * MS_PER_DAY,
  overallMs: 7 * MS_PER_DAY,
  asnMs: 30 * MS_PER_DAY,
};

/** Last inspection outcome stored verbatim on the record. */
export type StoredDnsStatus = 'ok' | 'degraded' | 'unavailable';

/** Stored last-refresh outcome; the LOOKUP state is computed in getDomainIntelligence(). */
export type StoredIntelligenceStatus = 'fresh' | 'degraded' | 'unavailable';

/**
 * Computed lookup state (Phase 5C status model; §3/§4). Precedence:
 * UNAVAILABLE (no usable data) > STALE (validity period passed) >
 * DEGRADED (fresh data, last refresh partially failed) > FRESH; a missing
 * row is NEVER_CHECKED.
 */
export type DomainIntelligenceState = 'FRESH' | 'STALE' | 'DEGRADED' | 'UNAVAILABLE' | 'NEVER_CHECKED';

/** Per-DNS-section expiry timestamps (Unix ms). Absent keys ⇒ section unknown. */
export interface SectionExpiries {
  mx?: number;
  a?: number;
  spf?: number;
  dmarc?: number;
}

/** One persisted domain-intelligence record (mirrors a domain_intelligence row). */
export interface DomainIntelligenceRecord {
  id: number;
  domain: string;
  /** Normalized, deterministically sorted records (Null MX kept as "."). */
  mxRecords: MxRecordInfo[];
  /** Real MX hostnames only — the Null MX "." entry is not a hostname. */
  mxHosts: string[];
  primaryMxHost: string | null;
  primaryMxIp: string | null;
  primaryMxIps: string[];
  /** Tri-state: null = unknown (indeterminate query) — never "confirmed absent". */
  hasMx: boolean | null;
  hasARecord: boolean | null;
  usedARecordFallback: boolean;
  /** RFC 7508 Null MX; null = unknown. */
  nullMx: boolean | null;
  hasSpf: boolean | null;
  hasDmarc: boolean | null;
  /** true when the last data-writing inspection had the ASN database available. */
  asnDatabaseAvailable: boolean;
  asnNumber: number | null;
  asnOrg: string | null;
  /** MMDB build epoch (Unix ms) used for the stored ASN hit; null = unknown, never invented. */
  asnDatabaseBuildEpoch: number | null;
  dnsStatus: StoredDnsStatus;
  intelligenceStatus: StoredIntelligenceStatus;
  /** Nullable until scoring is implemented (EX-17); owned by updateDomainIntelligence(). */
  riskScore: number | null;
  classification: string | null;
  sectionExpiries: SectionExpiries;
  firstSeenAt: number;
  lastCheckedAt: number;
  expiresAt: number;
  asnExpiresAt: number | null;
  lastSuccessfulCheckAt: number | null;
  lastErrorAt: number | null;
  lastError: string | null;
  checkCount: number;
  createdAt: number;
  updatedAt: number;
}

/** Result of getDomainIntelligence() — the database-first lookup contract (§4). */
export interface IntelligenceLookup {
  found: boolean;
  /** The stored record; null when found === false. */
  intelligence: DomainIntelligenceRecord | null;
  /** Computed lookup state (alias of `status`, for readability). */
  freshness: DomainIntelligenceState;
  status: DomainIntelligenceState;
  /** Record validity horizon (Unix ms); null when not found. */
  expiresAt: number | null;
  /** Time of the last inspection attempt (any outcome); null when not found. */
  lastCheckedAt: number | null;
  /** false only for FRESH lookups; true otherwise (including NEVER_CHECKED). */
  shouldRefresh: boolean;
  /**
   * true when stored ASN data has outlived its own (longer) TTL while the
   * DNS sections may still be fresh. Not part of the `status` precedence;
   * callers may pass `force: true` to refreshDomainIntelligence() to
   * re-evaluate it.
   */
  asnSectionExpired: boolean;
}

/** Explicit non-DNS metadata update (§5): operator/pipeline-owned fields. */
export interface IntelligencePatch {
  /** Integer 0–100 (EX-17) or null to clear. */
  riskScore?: number | null;
  /** Classification label (≤64 chars after trim) or null to clear. */
  classification?: string | null;
}

/** Deterministic timestamp override (Unix ms) for tests; defaults to Date.now(). */
export interface SaveIntelligenceOptions {
  now?: number;
}

/** Options for getExpiredDomains() / getStaleDomains(). */
export interface IntelligenceScanOptions {
  now?: number;
  /** Maximum number of domains returned; default: all. */
  limit?: number;
}

/** Options for purgeDomainIntelligence(). */
export interface PurgeIntelligenceOptions {
  now?: number;
  /** Grace period past expiry before a row is purgeable (default 30 days). */
  graceMs?: number;
}

/** Counters for the additive bulk-import helpers (§7). */
export interface BulkInsertStats {
  /** Entries provided. */
  provided: number;
  /** Entries that passed validation (each occurrence counted). */
  valid: number;
  /** Entries rejected by validation (provided − valid); counted, never written. */
  invalid: number;
  /** Valid entries repeated within the input batch. */
  duplicates: number;
  /** Valid entries already persisted (first occurrence). */
  alreadyPresent: number;
  /** New rows written. */
  inserted: number;
}

/** Registration spec for a threat-intelligence source (§8 — metadata only). */
export interface IntelligenceSourceSpec {
  /** Stable unique identifier; primary key. */
  sourceId: string;
  sourceName: string;
  /** Optional URL. DESS invents no provider URLs (OD-02). */
  sourceUrl?: string | null;
  /** Free-form source kind (operator vocabulary; semantics open, OD-02/OD-03). */
  sourceType: string;
  /** Default: true. */
  enabled?: boolean;
  /** Default 'unverified' (OD-02). */
  trustLevel?: string;
  licenseInformation?: string | null;
}

export interface IntelligenceSourceRecord {
  sourceId: string;
  sourceName: string;
  sourceUrl: string | null;
  sourceType: string;
  enabled: boolean;
  trustLevel: string;
  licenseInformation: string | null;
  lastAttemptedAt: number | null;
  lastSuccessfulSyncAt: number | null;
  /** Running totals across all sync attempts; per-attempt numbers live in the history. */
  importedCount: number;
  rejectedCount: number;
  sourceStatus: string;
  createdAt: number;
  updatedAt: number;
}

/** One synchronization attempt to record (§8). */
export interface IntelligenceSourceSyncOutcome {
  successful: boolean;
  importedCount?: number;
  rejectedCount?: number;
  /** Free-form per-attempt status (e.g. 'ok' | 'failed' | 'partial'). */
  syncStatus: string;
  error?: string | null;
}

export interface IntelligenceSourceSyncRecord {
  id: number;
  sourceId: string;
  attemptedAt: number;
  successful: boolean;
  importedCount: number;
  rejectedCount: number;
  syncStatus: string;
  error: string | null;
}

/** Maintenance snapshot (§9). The intelligence status counts are STORED
 * values (last refresh outcome), not computed lookup states. */
export interface MaintenanceStatistics {
  intelligence: {
    total: number;
    fresh: number;
    degraded: number;
    unavailable: number;
    /** Rows holding a real ASN number. */
    withAsn: number;
    /** Rows with expires_at <= now (time-based STALE candidates). */
    expired: number;
  };
  blocklists: { domains: number; mxHosts: number; mxIps: number };
  allowlist: { domains: number };
  sources: { total: number; enabled: number };
  syncHistory: { total: number };
  verificationLogs: number;
  database: { bytes: number; journalMode: string };
}

/** Result of integrityCheck(). */
export interface IntegrityCheckResult {
  ok: boolean;
  /** 'ok' or the joined integrity_check messages. */
  message: string;
}

/** Result of backupDatabase(). */
export interface DatabaseBackupResult {
  destination: string;
  bytes: number;
}

/* ------------------------------------------------------------------ */
/* Validation helpers (exact-domain storage primitives)                */
/* ------------------------------------------------------------------ */

const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DOMAIN_LENGTH = 253;

/**
 * Curated-seed gate (Phase 6F): one exact hostname only. Emails are rejected
 * outright — the seed loader never extracts or inserts their domain. URLs,
 * wildcards and malformed/punyless structures are rejected too, and
 * canonicalization reuses the intelligence validator (IDNA + PSL) so a seed
 * can never be widened to a parent or collapsed to a registrable root.
 */
function validateSeedDomainEntry(input: string): string | null {
  if (input.includes('@') || input.includes('*')) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(input)) return null;
  if (input.startsWith('//') || input.startsWith('\\\\')) return null;
  if (/[/\\?#]/.test(input)) return null;
  const validated = validateSourceHostname(input);
  return validated.valid ? validated.canonicalHostname : null;
}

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

/**
 * Canonical identity for a velocity-observation IP (EX-16): every textual
 * representation of the same address maps to exactly one stored key.
 * IPv4: Node's isIP rejects leading-zero octets, so a validated dotted
 * address is already canonical (lowercase is a no-op for digits).
 * IPv6: expanded to the full 8-hextet lowercase form — `2001:0DB8:0::1`,
 * `2001:db8::1` and `0:0:0:0:0:0:0:1` become the same string — including
 * IPv4-mapped tails in every accepted spelling (`::ffff:192.0.2.1` ≡
 * `::ffff:c000:201` ≡ `0:0:0:0:0:ffff:192.0.2.1`). The input is lowercased
 * before validation because isIP accepts uppercase hex. Hostnames are never
 * accepted (isIP gates), and IPv6 zone identifiers (`fe80::1%eth0`) are
 * rejected: a scoped address is not a global mail-routing identity and its
 * text is ambiguous.
 */
function canonicalizeIp(input: string, kind: string): string {
  if (typeof input !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must be a string`);
  const trimmed = input.trim().toLowerCase();
  const version = isIP(trimmed);
  if (version === 0) throw new Error(`${LOG_TAG} invalid ${kind}: ${JSON.stringify(input)}`);
  if (trimmed.includes('%')) {
    throw new Error(`${LOG_TAG} ${kind} must not carry an IPv6 zone identifier: ${JSON.stringify(input)}`);
  }
  if (version === 4) return trimmed;
  return expandIpv6Hextets(trimmed)
    .map((hextet) => hextet.toString(16))
    .join(':');
}

/**
 * Expands a validated (isIP === 6) IPv6 address into its eight 16-bit
 * hextet values so every accepted textual spelling maps to one canonical
 * form. Handles `::` compression (at most one, per RFC 4291) and the
 * embedded dotted-quad IPv4 tail in every position Node accepts it
 * (compressed `::ffff:192.0.2.1` and fully written `0:0:0:0:0:ffff:192.0.2.1`).
 * The input must already be lowercase (canonicalizeIp normalizes it).
 */
function expandIpv6Hextets(address: string): number[] {
  const invalid = (): Error => new Error(`${LOG_TAG} invalid IPv6 address: ${JSON.stringify(address)}`);

  /**
   * Parses one side of the address (the text before, or after, `::`; the
   * whole address when uncompressed). Empty side => no groups; every other
   * colon-separated group is a hex hextet, and a dotted quad — which always
   * replaces the final TWO hextets — may only be the last group of a side.
   */
  const parseSide = (text: string): number[] => {
    if (text === '') return [];
    const parts = text.split(':');
    // An empty part inside a side is always a leftover `::` artifact
    // (`1:::2`) — unreachable for isIP-validated input, rejected defensively.
    if (parts.some((part, index) => index < parts.length - 1 && part === '')) throw invalid();
    const groups: number[] = [];
    for (let index = 0; index < parts.length; index += 1) {
      const part = parts[index];
      if (part.includes('.')) {
        if (index !== parts.length - 1) throw invalid();
        const octets = part.split('.').map((octet) => Number(octet));
        if (octets.length !== 4 || octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
          throw invalid();
        }
        groups.push(((octets[0] << 8) | octets[1]) >>> 0, ((octets[2] << 8) | octets[3]) >>> 0);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(part)) throw invalid();
        groups.push(parseInt(part, 16));
      }
    }
    return groups;
  };

  const doubleColonIndex = address.indexOf('::');
  if (doubleColonIndex !== -1 && address.indexOf('::', doubleColonIndex + 1) !== -1) throw invalid();
  const headGroups = parseSide(doubleColonIndex === -1 ? address : address.slice(0, doubleColonIndex));
  const tailGroups = doubleColonIndex === -1 ? [] : parseSide(address.slice(doubleColonIndex + 2));

  const missing = 8 - headGroups.length - tailGroups.length;
  if (missing < 0) throw invalid();
  // Without `::` every hextet must be written out; with `::` the run it
  // stands for must contain at least one hextet (Node rejects `1:2:3:4:5:6:7:8::`).
  if (doubleColonIndex === -1 && missing !== 0) throw invalid();
  if (doubleColonIndex !== -1 && missing === 0) throw invalid();
  const middle = doubleColonIndex === -1 ? [] : new Array<number>(missing).fill(0);
  return [...headGroups, ...middle, ...tailGroups];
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
/* Phase 5C validation helpers                                         */
/* ------------------------------------------------------------------ */

/**
 * MX exchange hostnames may legitimately be single-label (e.g. "mailrelay")
 * — unlike registrable domains, which require ≥2 labels. Intelligence MX
 * host fields therefore use this lenient primitive.
 */
function isHostname(value: string): boolean {
  if (value.length === 0 || value.length > MAX_DOMAIN_LENGTH) return false;
  return value.split('.').every((label) => DOMAIN_LABEL_PATTERN.test(label));
}

function requireHostname(input: string, kind: string): string {
  if (typeof input !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must be a string`);
  const normalized = input.trim().toLowerCase();
  if (!isHostname(normalized)) throw new Error(`${LOG_TAG} invalid ${kind}: ${JSON.stringify(input)}`);
  return normalized;
}

/** Deterministic timestamp override (tests); defaults to the current time. */
function resolveNow(input: number | undefined, kind: string): number {
  if (input === undefined) return Date.now();
  if (!Number.isInteger(input) || input < 0) {
    throw new Error(`${LOG_TAG} ${kind} must be a non-negative Unix-ms integer`);
  }
  return input;
}

function requireNonEmptyString(value: unknown, kind: string, maxLength: number): string {
  if (typeof value !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must be a string`);
  const trimmed = value.trim();
  if (trimmed.length === 0) throw new Error(`${LOG_TAG} ${kind} must be a non-empty string`);
  if (trimmed.length > maxLength) throw new Error(`${LOG_TAG} ${kind} must not exceed ${maxLength} characters`);
  return trimmed;
}

function requireNonNegativeInteger(value: unknown, kind: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
    throw new Error(`${LOG_TAG} ${kind} must be a non-negative integer`);
  }
  return value;
}

function requireStrictBoolean(value: unknown, kind: string): boolean {
  if (typeof value !== 'boolean') throw new TypeError(`${LOG_TAG} ${kind} must be a boolean`);
  return value;
}

/** Tri-state boolean boundary: null (or undefined) passes as "unknown". */
function requireTriState(value: unknown, kind: string): boolean | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'boolean') throw new TypeError(`${LOG_TAG} ${kind} must be a boolean or null`);
  return value;
}

function requireStringArray(value: unknown, kind: string): string[] {
  if (!Array.isArray(value)) throw new TypeError(`${LOG_TAG} ${kind} must be an array of strings`);
  return value.map((entry) => {
    if (typeof entry !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must contain only strings`);
    return entry;
  });
}

function requireHostnameList(value: unknown, kind: string): string[] {
  if (!Array.isArray(value)) throw new TypeError(`${LOG_TAG} ${kind} must be an array`);
  return value.map((entry) => requireHostname(entry as string, kind));
}

function requireIpList(value: unknown, kind: string): string[] {
  if (!Array.isArray(value)) throw new TypeError(`${LOG_TAG} ${kind} must be an array`);
  return value.map((entry) => requireIp(entry as string, kind));
}

function requireMxRecordList(value: unknown): MxRecordInfo[] {
  if (!Array.isArray(value)) throw new TypeError(`${LOG_TAG} mxRecords must be an array`);
  const records: MxRecordInfo[] = [];
  for (const entry of value) {
    if (entry === null || typeof entry !== 'object') {
      throw new TypeError(`${LOG_TAG} each MX record must be an object`);
    }
    const exchange = requireHostname((entry as { exchange: unknown }).exchange as string, 'MX exchange');
    const priority = (entry as { priority: unknown }).priority;
    if (typeof priority !== 'number' || !Number.isFinite(priority)) {
      throw new Error(`${LOG_TAG} MX priority must be a finite number`);
    }
    records.push({ exchange, priority });
  }
  return records;
}

const DNS_RESULT_STATUSES: ReadonlySet<string> = new Set(['ok', 'degraded', 'unavailable']);
/** Query outcomes that carry definitive information (positive OR negative). */
const DEFINITIVE_QUERY_STATUSES: ReadonlySet<string> = new Set(['ok', 'nodata', 'nxdomain']);
const ALL_QUERY_STATUSES: ReadonlySet<string> = new Set([
  ...DEFINITIVE_QUERY_STATUSES,
  'timeout',
  'temporary_failure',
  'resolver_error',
]);

function requireDnsStatus(value: unknown): StoredDnsStatus {
  if (typeof value !== 'string' || !DNS_RESULT_STATUSES.has(value)) {
    throw new Error(`${LOG_TAG} dnsStatus must be one of 'ok' | 'degraded' | 'unavailable'`);
  }
  return value as StoredDnsStatus;
}

function requireQueryStatusOrNull(value: unknown, kind: string): DnsQueryStatus | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string' || !ALL_QUERY_STATUSES.has(value)) {
    throw new Error(`${LOG_TAG} ${kind} must be a DNS query status or null`);
  }
  return value as DnsQueryStatus;
}

function normalizeRiskScore(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > 100) {
    throw new Error(`${LOG_TAG} riskScore must be an integer in the 0–100 range (EX-17) or null`);
  }
  return value;
}

function normalizeClassification(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string') throw new TypeError(`${LOG_TAG} classification must be a string or null`);
  const trimmed = value.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.length > MAX_CLASSIFICATION_LENGTH) {
    throw new Error(`${LOG_TAG} classification must not exceed ${MAX_CLASSIFICATION_LENGTH} characters`);
  }
  return trimmed;
}

/** Errors are joined into last_error; the text is bounded to keep rows small. */
const MAX_ERROR_TEXT_LENGTH = 1000;
const MAX_CLASSIFICATION_LENGTH = 64;
const DEFAULT_PURGE_GRACE_MS = 30 * MS_PER_DAY;

function truncateErrorText(text: string): string {
  return text.length > MAX_ERROR_TEXT_LENGTH ? `${text.slice(0, MAX_ERROR_TEXT_LENGTH)}…` : text;
}

/** Merges a partial TTL policy over the defaults, validating every override. */
function mergeIntelligenceTtl(partial: Partial<IntelligenceTtlConfig> | undefined): IntelligenceTtlConfig {
  const merged: IntelligenceTtlConfig = { ...DEFAULT_INTELLIGENCE_TTL };
  if (partial !== undefined && partial !== null) {
    if (typeof partial !== 'object' || Array.isArray(partial)) {
      throw new TypeError(`${LOG_TAG} intelligenceTtl must be an object`);
    }
    for (const key of Object.keys(DEFAULT_INTELLIGENCE_TTL) as Array<keyof IntelligenceTtlConfig>) {
      const value = (partial as Partial<IntelligenceTtlConfig>)[key];
      if (value === undefined) continue;
      if (!Number.isInteger(value) || value <= 0) {
        throw new TypeError(`${LOG_TAG} intelligenceTtl.${key} must be a positive integer (milliseconds)`);
      }
      merged[key] = value;
    }
  }
  return merged;
}

/* ------------------------------------------------------------------ */
/* Phase 5C row mapping (defensive JSON + tri-state decoding)          */
/* ------------------------------------------------------------------ */

/** Raw domain_intelligence row (better-sqlite3 shape; `id` = implicit rowid). */
interface IntelligenceRow {
  id: number;
  domain: string;
  mx_records: string | null;
  mx_hosts: string | null;
  primary_mx_host: string | null;
  primary_mx_ip: string | null;
  primary_mx_ips: string | null;
  has_mx: number | null;
  has_a_record: number | null;
  used_a_record_fallback: number;
  null_mx: number | null;
  has_spf: number | null;
  has_dmarc: number | null;
  asn_database_available: number;
  asn_number: number | null;
  asn_org: string | null;
  asn_db_build_epoch: number | null;
  dns_status: StoredDnsStatus;
  intelligence_status: StoredIntelligenceStatus;
  risk_score: number | null;
  classification: string | null;
  section_expiries: string | null;
  first_seen_at: number;
  last_checked_at: number;
  expires_at: number;
  asn_expires_at: number | null;
  last_successful_check_at: number | null;
  last_error_at: number | null;
  last_error: string | null;
  check_count: number;
  created_at: number;
  updated_at: number;
}

/** Raw intelligence_sources row. */
interface IntelligenceSourceRow {
  source_id: string;
  source_name: string;
  source_url: string | null;
  source_type: string;
  enabled: number;
  trust_level: string;
  license_information: string | null;
  last_attempted_at: number | null;
  last_successful_sync_at: number | null;
  imported_count: number;
  rejected_count: number;
  source_status: string;
  created_at: number;
  updated_at: number;
}

/** Raw intelligence_source_syncs row. */
interface IntelligenceSourceSyncRow {
  id: number;
  source_id: string;
  attempted_at: number;
  successful: number;
  imported_count: number;
  rejected_count: number;
  sync_status: string;
  error: string | null;
}

function triToBool(value: number | null | undefined): boolean | null {
  if (value === 1) return true;
  if (value === 0) return false;
  return null; // null/undefined/unexpected stored value reads as unknown
}

function boolToTri(value: boolean | null): number | null {
  return value === null ? null : value ? 1 : 0;
}

/** Non-empty validated arrays are stored as JSON; empty ones as NULL — the
 * tri-state boolean columns carry the "known vs unknown" distinction. */
function parseMxRecordsJson(text: string | null): MxRecordInfo[] {
  if (typeof text !== 'string' || text.length === 0) return [];
  try {
    const parsed: unknown = JSON.parse(text);
    if (!Array.isArray(parsed)) return [];
    const records: MxRecordInfo[] = [];
    for (const entry of parsed) {
      if (entry === null || typeof entry !== 'object') continue;
      const exchange = (entry as { exchange?: unknown }).exchange;
      const priority = (entry as { priority?: unknown }).priority;
      if (typeof exchange === 'string' && typeof priority === 'number' && Number.isFinite(priority)) {
        records.push({ exchange, priority });
      }
    }
    return records;
  } catch {
    return []; // defensive: integrityCheck() is the corruption alarm
  }
}

function parseStringArrayJson(text: string | null): string[] {
  if (typeof text !== 'string' || text.length === 0) return [];
  try {
    const parsed: unknown = JSON.parse(text);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((entry): entry is string => typeof entry === 'string');
  } catch {
    return [];
  }
}

function parseSectionExpiriesJson(text: string | null): SectionExpiries {
  if (typeof text !== 'string' || text.length === 0) return {};
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed === null || typeof parsed !== 'object') return {};
    const out: SectionExpiries = {};
    for (const key of ['mx', 'a', 'spf', 'dmarc'] as const) {
      const value = (parsed as Record<string, unknown>)[key];
      if (typeof value === 'number' && Number.isFinite(value)) out[key] = value;
    }
    return out;
  } catch {
    return {};
  }
}

/** Keeps a stable key order (mx, a, spf, dmarc) for readable JSON storage. */
function orderedSectionExpiries(input: SectionExpiries): SectionExpiries {
  const out: SectionExpiries = {};
  for (const key of ['mx', 'a', 'spf', 'dmarc'] as const) {
    const value = input[key];
    if (value !== undefined) out[key] = value;
  }
  return out;
}

function mapIntelligenceRow(row: IntelligenceRow): DomainIntelligenceRecord {
  return {
    id: row.id,
    domain: row.domain,
    mxRecords: parseMxRecordsJson(row.mx_records),
    mxHosts: parseStringArrayJson(row.mx_hosts),
    primaryMxHost: row.primary_mx_host,
    primaryMxIp: row.primary_mx_ip,
    primaryMxIps: parseStringArrayJson(row.primary_mx_ips),
    hasMx: triToBool(row.has_mx),
    hasARecord: triToBool(row.has_a_record),
    usedARecordFallback: row.used_a_record_fallback === 1,
    nullMx: triToBool(row.null_mx),
    hasSpf: triToBool(row.has_spf),
    hasDmarc: triToBool(row.has_dmarc),
    asnDatabaseAvailable: row.asn_database_available === 1,
    asnNumber: row.asn_number,
    asnOrg: row.asn_org,
    asnDatabaseBuildEpoch: row.asn_db_build_epoch,
    dnsStatus: row.dns_status,
    intelligenceStatus: row.intelligence_status,
    riskScore: row.risk_score,
    classification: row.classification,
    sectionExpiries: parseSectionExpiriesJson(row.section_expiries),
    firstSeenAt: row.first_seen_at,
    lastCheckedAt: row.last_checked_at,
    expiresAt: row.expires_at,
    asnExpiresAt: row.asn_expires_at,
    lastSuccessfulCheckAt: row.last_successful_check_at,
    lastErrorAt: row.last_error_at,
    lastError: row.last_error,
    checkCount: row.check_count,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSourceRow(row: IntelligenceSourceRow): IntelligenceSourceRecord {
  return {
    sourceId: row.source_id,
    sourceName: row.source_name,
    sourceUrl: row.source_url,
    sourceType: row.source_type,
    enabled: row.enabled === 1,
    trustLevel: row.trust_level,
    licenseInformation: row.license_information,
    lastAttemptedAt: row.last_attempted_at,
    lastSuccessfulSyncAt: row.last_successful_sync_at,
    importedCount: row.imported_count,
    rejectedCount: row.rejected_count,
    sourceStatus: row.source_status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapSyncRow(row: IntelligenceSourceSyncRow): IntelligenceSourceSyncRecord {
  return {
    id: row.id,
    sourceId: row.source_id,
    attemptedAt: row.attempted_at,
    successful: row.successful === 1,
    importedCount: row.imported_count,
    rejectedCount: row.rejected_count,
    syncStatus: row.sync_status,
    error: row.error,
  };
}

/* ------------------------------------------------------------------ */
/* Phase 5F-A: automated temporary restrictions (§8.11)                */
/* ------------------------------------------------------------------ */

/** Restriction scope: the exact normalized address, or the whole root domain. */
export type TemporaryRestrictionSubjectType = 'exact_email' | 'domain';

/**
 * The 70–79 FINAL-score tier duration: EXACTLY 7 days = 168 hours
 * (DESS_DECISIONS.md §8.11/§8.12). Since Phase 5F-B the duration of each new
 * restriction is derived from its final score via restrictionDurationForScore()
 * (7/14/30/90-day tiers); this constant remains (a) that first tier and
 * (b) the legacy backfill value — every pre-5F-B row was created with this
 * exact duration, so the migration restores it faithfully. Not configurable.
 */
export const TEMPORARY_RESTRICTION_DURATION_MS = 168 * 60 * 60 * 1000;

/** Shape of a persisted temporary_restriction row as exposed to callers. */
export interface TemporaryRestrictionRecord {
  id: number;
  subjectType: TemporaryRestrictionSubjectType;
  /** SHA-256 hex (lowercase) of the subject string — never the raw subject. */
  subjectHash: string;
  /** The domain itself for 'domain' scope; NULL for 'exact_email' (minimize PII). */
  subjectLabel: string | null;
  /** Structured reason codes (signal codes / decision reasons), persisted as JSON. */
  reasonCodes: string[];
  riskScore: number;
  riskThreshold: number;
  policyVersion: string;
  /** SHA-256 hex digest of the canonical evidence snapshot behind the decision. */
  evidenceDigest: string;
  /** Unix ms. */
  createdAt: number;
  /** Unix ms; created_at + durationMs (Phase 5F-B dynamic policy duration). */
  expiresAt: number;
  /** Exact duration (ms) derived from the FINAL score — never caller-supplied, never configurable. */
  durationMs: number;
  /** Verification outcome category behind the restriction (Phase 5F-B §8.12). */
  outcome: VerificationOutcomeCategory;
  /** Stored flag; NOTE activity is judged by expiresAt against the clock, never by this flag alone. */
  active: boolean;
}

/** Creation input. `subject` is the RAW subject (normalized email or domain); only its hash is stored. */
export interface CreateTemporaryRestrictionInput {
  subjectType: TemporaryRestrictionSubjectType;
  subject: string;
  reasonCodes: readonly string[];
  riskScore: number;
  riskThreshold: number;
  policyVersion: string;
  evidenceDigest: string;
  /** Unix ms override for deterministic tests; default Date.now(). */
  now?: number;
}

export interface CreateTemporaryRestrictionResult {
  /** true = a new row was created; false = an identical active restriction already existed. */
  created: boolean;
  /** The newly created restriction, or the pre-existing active one on conflict. */
  restriction: TemporaryRestrictionRecord;
}

interface TemporaryRestrictionRow {
  id: number;
  subject_type: string;
  subject_hash: string;
  subject_label: string | null;
  reason_codes: string;
  risk_score: number;
  risk_threshold: number;
  policy_version: string;
  evidence_digest: string;
  created_at: number;
  expires_at: number;
  /** Phase 5F-B: exact duration (ms) selected from the final score. */
  duration_ms: number;
  /** Phase 5F-B: outcome category behind the restriction. */
  outcome: string;
  active: number;
}

function requireSubjectType(value: unknown): TemporaryRestrictionSubjectType {
  if (value !== 'exact_email' && value !== 'domain') {
    throw new Error(`${LOG_TAG} subjectType must be 'exact_email' or 'domain'`);
  }
  return value;
}

function requireEvidenceDigest(value: unknown): string {
  const digest = requireNonEmptyString(value, 'evidenceDigest', 64);
  if (!/^[0-9a-f]{64}$/.test(digest)) {
    throw new Error(`${LOG_TAG} evidenceDigest must be a lowercase SHA-256 hex digest (64 hex chars)`);
  }
  return digest;
}

function mapRestrictionRow(row: TemporaryRestrictionRow): TemporaryRestrictionRecord {
  return {
    id: row.id,
    subjectType: requireSubjectType(row.subject_type),
    subjectHash: row.subject_hash,
    subjectLabel: row.subject_label,
    reasonCodes: parseJsonStringArray(row.reason_codes),
    riskScore: row.risk_score,
    riskThreshold: row.risk_threshold,
    policyVersion: row.policy_version,
    evidenceDigest: row.evidence_digest,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    durationMs: requireRestrictionDurationMs(row.duration_ms),
    outcome: requireRestrictionOutcome(row.outcome),
    active: row.active === 1,
  };
}

/** Validates a persisted restriction-outcome category (Phase 5F-B §8.12). */
function requireRestrictionOutcome(value: unknown): VerificationOutcomeCategory {
  if (typeof value !== 'string' || !VERIFICATION_OUTCOME_CATEGORIES.includes(value as VerificationOutcomeCategory)) {
    throw new Error(`${LOG_TAG} restriction outcome must be one of: ${VERIFICATION_OUTCOME_CATEGORIES.join(', ')}`);
  }
  return value as VerificationOutcomeCategory;
}

/** Validates a persisted restriction duration (positive integer milliseconds). */
function requireRestrictionDurationMs(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new Error(`${LOG_TAG} restriction durationMs must be a positive integer (milliseconds)`);
  }
  return value;
}

/** Small JSON string[] parser for persisted reason_codes (defensive: corrupt JSON ⇒ []). */
function parseJsonStringArray(value: string): string[] {
  try {
    const parsed: unknown = JSON.parse(value);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((entry): entry is string => typeof entry === 'string');
  } catch {
    return [];
  }
}

/** SHA-256 hex (lowercase) of a subject string — the only stored subject identity. */
function hashSubject(subject: string): string {
  return createHash('sha256').update(subject, 'utf8').digest('hex');
}

/** Cache key for the restriction RAM cache. */
function restrictionCacheKey(subjectType: TemporaryRestrictionSubjectType, subjectHash: string): string {
  return `${subjectType}:${subjectHash}`;
}

/**
 * Validates a restriction subject and derives its stored identity:
 * the SHA-256 hash plus (for domain scope only) the normalized domain label.
 * Exact-email subjects are never stored in cleartext.
 */
function requireRestrictionSubject(
  subjectType: TemporaryRestrictionSubjectType,
  subject: unknown,
): { hash: string; label: string | null } {
  if (subjectType === 'domain') {
    if (typeof subject !== 'string') throw new TypeError(`${LOG_TAG} subject must be a string`);
    const domain = requireDomain(subject, 'subject');
    return { hash: hashSubject(domain), label: domain };
  }
  const email = requireNonEmptyString(subject, 'subject', 320);
  return { hash: hashSubject(email), label: null };
}

/** True for a SQLite UNIQUE-constraint violation (better-sqlite3 SqliteError). */
function isUniqueConstraintError(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && code.startsWith('SQLITE_CONSTRAINT') && code.includes('UNIQUE');
}

/**
 * Phase 5F-B runtime migration (idempotent, forward-only): databases created
 * before this phase hold a temporary_restrictions table WITHOUT the
 * duration_ms / outcome columns. The fresh DDL in schema.sql already defines
 * them, but its IF NOT EXISTS statements are no-ops on an existing table, so
 * the columns are added here exactly when missing. Legacy rows were ALL
 * created under the fixed 168-hour policy, so duration_ms is backfilled with
 * TEMPORARY_RESTRICTION_DURATION_MS (their true historical duration —
 * expires_at was always created_at + 168 h) and outcome with 'SUSPICIOUS'
 * (they were all score-threshold decisions). Nothing else is modified: no
 * row is rewritten, no index changes, no restriction history is damaged.
 * (ALTER TABLE ADD COLUMN cannot carry the fresh-DDL CHECK constraints;
 * the runtime validators in mapRestrictionRow enforce the values instead.)
 */
function migrateTemporaryRestrictionsSchema(db: Database.Database): void {
  const columns = db.pragma('table_info(temporary_restrictions)') as Array<{ name: string }>;
  const present = new Set(columns.map((column) => column.name));
  if (!present.has('duration_ms')) {
    db.exec(
      `ALTER TABLE temporary_restrictions ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT ${TEMPORARY_RESTRICTION_DURATION_MS}`,
    );
  }
  if (!present.has('outcome')) {
    db.exec(`ALTER TABLE temporary_restrictions ADD COLUMN outcome TEXT NOT NULL DEFAULT 'SUSPICIOUS'`);
  }
}

/**
 * Phase 6M.2 forward-only migration: additive manifest identity and
 * provenance columns. Existing campaign/assessment rows are never rewritten;
 * every new column is nullable so historical campaigns remain valid and keep
 * their exact lifecycle. The partial unique index is the manifest idempotency
 * boundary and is safe to create on an already-populated database because all
 * legacy rows have `manifest_sha256 = NULL`.
 */
function migrateAssessmentCampaignManifestSchema(db: Database.Database): void {
  const campaignColumns = db.pragma('table_info(assessment_campaigns)') as Array<{ name: string }>;
  const campaignPresent = new Set(campaignColumns.map((column) => column.name));
  const addCampaignColumn = (name: string, definition: string): void => {
    if (!campaignPresent.has(name)) {
      db.exec(`ALTER TABLE assessment_campaigns ADD COLUMN ${name} ${definition}`);
      campaignPresent.add(name);
    }
  };
  addCampaignColumn(
    'manifest_sha256',
    'TEXT CHECK (manifest_sha256 IS NULL OR length(manifest_sha256) = 64)',
  );
  addCampaignColumn(
    'manifest_fingerprint',
    'TEXT CHECK (manifest_fingerprint IS NULL OR length(manifest_fingerprint) = 64)',
  );
  addCampaignColumn('manifest_schema_version', 'TEXT');
  addCampaignColumn('manifest_source_id', 'TEXT');
  addCampaignColumn('manifest_snapshot_id', 'TEXT');
  addCampaignColumn(
    'manifest_artifact_sha256',
    'TEXT CHECK (manifest_artifact_sha256 IS NULL OR length(manifest_artifact_sha256) = 64)',
  );
  addCampaignColumn(
    'manifest_scope',
    "TEXT CHECK (manifest_scope IS NULL OR manifest_scope IN ('all','root_domain','exact_host'))",
  );
  addCampaignColumn('manifest_seed', 'TEXT');
  addCampaignColumn(
    'manifest_expected_count',
    'INTEGER CHECK (manifest_expected_count IS NULL OR manifest_expected_count >= 0)',
  );

  const itemColumns = db.pragma('table_info(assessment_campaign_items)') as Array<{ name: string }>;
  const itemPresent = new Set(itemColumns.map((column) => column.name));
  const addItemColumn = (name: string, definition: string): void => {
    if (!itemPresent.has(name)) {
      db.exec(`ALTER TABLE assessment_campaign_items ADD COLUMN ${name} ${definition}`);
      itemPresent.add(name);
    }
  };
  addItemColumn(
    'subject_kind',
    "TEXT CHECK (subject_kind IS NULL OR subject_kind IN ('root_domain','exact_host'))",
  );
  addItemColumn(
    'manifest_sha256',
    'TEXT CHECK (manifest_sha256 IS NULL OR length(manifest_sha256) = 64)',
  );
  addItemColumn('evidence_ref', 'TEXT');

  db.exec(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_campaigns_manifest_sha256
      ON assessment_campaigns(manifest_sha256) WHERE manifest_sha256 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_campaign_items_manifest
      ON assessment_campaign_items(manifest_sha256, campaign_id) WHERE manifest_sha256 IS NOT NULL;
  `);
}

/** Bulk-import normalizers: an entry that cannot be normalized counts as invalid. */
function normalizeDomainEntry(entry: unknown): string | null {
  if (typeof entry !== 'string') return null;
  const normalized = entry.trim().toLowerCase();
  return isNormalizedDomain(normalized) ? normalized : null;
}

function normalizeIpEntry(entry: unknown): string | null {
  if (typeof entry !== 'string') return null;
  const trimmed = entry.trim();
  return isIP(trimmed) !== 0 ? trimmed.toLowerCase() : null;
}

/* ------------------------------------------------------------------ */
/* LocalStore                                                          */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Phase 6B: provenance-aware intelligence evidence ledger (§8.17)      */
/* ------------------------------------------------------------------ */

export type SourceSnapshotValidationState = 'validated' | 'failed';
/** Exact-host vs root-domain record kind (no widening ever occurs). */
export type SourceEntryKind = 'root_domain' | 'exact_host';
/** Typed independence assessment (Phase 6A lineage model; §5 of the manifest). */
export type EvidenceLineageState = 'INDEPENDENT' | 'SHARED_LINEAGE' | 'POTENTIAL_CORRELATION' | 'UNKNOWN';
/** Snapshot freshness states (Phase 6B §10 — feed freshness, never enforcement). */
export type SourceFreshnessState = 'FRESH' | 'STALE' | 'NEVER_SYNCED' | 'DEGRADED';

/** Default snapshot freshness window: 72 hours. Both selected sources update
 * approximately daily; 72 h tolerates missed refreshes without treating old
 * snapshots as indefinitely current. Injectable at every query site. */
export const DEFAULT_SOURCE_FRESHNESS_WINDOW_MS = 72 * 60 * 60 * 1000;

export interface SourceSnapshotRecord {
  snapshotId: string;
  sourceId: string;
  /** DESS retrieval time (Unix ms). */
  retrievedAt: number;
  validationState: SourceSnapshotValidationState;
  artifactSha256: string | null;
  artifactBytes: number | null;
  parsedCount: number;
  acceptedCount: number;
  rejectedCount: number;
  duplicateCount: number;
  /** RAW source units (FakeFilter: epoch seconds) — never converted; null when the source provides none. */
  sourceGeneratedAt: number | null;
  parserVersion: string | null;
  importerVersion: string | null;
  /** Sanitized single-line failure diagnostic (null for validated snapshots). */
  diagnostics: string | null;
  activated: boolean;
}

/** One normalized, validated per-host/per-domain evidence entry produced by a
 * parser and accepted by the importer. */
export interface SourceEvidenceEntry {
  canonicalHostname: string;
  registrableDomain: string;
  entryKind: SourceEntryKind;
  /** Source-provided first-seen in RAW source units, or null (never invented). */
  sourceFirstSeen: number | null;
  /** Source-provided last-seen in RAW source units, or null (never invented). */
  sourceLastSeen: number | null;
  /** Source-provided provider grouping (FakeFilter) or null. */
  providers: readonly string[] | null;
}

export interface SourceSnapshotActivation {
  snapshotId: string;
  sourceId: string;
  /** DESS retrieval time (Unix ms). */
  retrievedAt: number;
  /** SHA-256 of the exact retrieved bytes (lowercase hex, 64 chars). */
  artifactSha256: string;
  artifactBytes: number;
  parsedCount: number;
  acceptedCount: number;
  rejectedCount: number;
  duplicateCount: number;
  sourceGeneratedAt: number | null;
  parserVersion: string;
  importerVersion: string;
  /** Exactly `acceptedCount` validated, de-duplicated entries. */
  entries: readonly SourceEvidenceEntry[];
  /** DESS observation time for dess_first_observed/dess_last_observed (Unix ms). */
  observedAt: number;
  /** Typed independence state stamped on every evidence row of this snapshot. */
  lineageState: EvidenceLineageState;
}

export interface SourceSnapshotActivationResult {
  activated: boolean;
  /** Evidence rows marked absent by this activation (withdrawals). */
  removedCount: number;
  /** Brand-new observation rows created by this activation. */
  addedCount: number;
  /** Existing current rows refreshed by this activation. */
  continuingCount: number;
}

export interface FailedSourceSnapshotRecord {
  snapshotId: string;
  sourceId: string;
  retrievedAt: number;
  artifactSha256?: string | null;
  artifactBytes?: number | null;
  parsedCount?: number;
  rejectedCount?: number;
  sourceGeneratedAt?: number | null;
  parserVersion?: string | null;
  importerVersion: string;
  /** Sanitized single-line diagnostic (bounded; no raw feed content). */
  diagnostics: string;
}

export interface SourceFreshnessSnapshot {
  sourceId: string;
  state: SourceFreshnessState;
  /** Unix ms of the most recent attempt of any kind (null when never attempted). */
  lastAttemptedAt: number | null;
  /** Unix ms of the last successful (activated) snapshot (null when none). */
  lastSuccessAt: number | null;
  /** Age of the last-good snapshot in ms (null when none exists). */
  lastGoodAgeMs: number | null;
  lastGoodSnapshotId: string | null;
  lastGoodSha256: string | null;
  /** true when the most recent attempt failed while a last-good snapshot remains available. */
  lastAttemptFailed: boolean;
}

export interface SourceDomainEvidenceRecord {
  /** Surrogate id (SQLite rowid). */
  id: number;
  canonicalHostname: string;
  registrableDomain: string;
  sourceId: string;
  snapshotId: string;
  /** RAW source units; null when the source provides none. */
  sourceFirstSeen: number | null;
  /** RAW source units; null when the source provides none. */
  sourceLastSeen: number | null;
  dessFirstObserved: number;
  dessLastObserved: number;
  entryKind: SourceEntryKind;
  lineageState: EvidenceLineageState;
  presentInCurrent: boolean;
  /** Validated JSON provider array (FakeFilter) or null. */
  providers: string[] | null;
}

export interface SourceFreshnessQueryOptions {
  /** Clock override (Unix ms); default Date.now(). */
  nowMs?: number;
  /** Freshness window override (ms); default DEFAULT_SOURCE_FRESHNESS_WINDOW_MS. */
  freshnessWindowMs?: number;
}

/* ------------------------------------------------------------------ */
/* Phase 6C: DESS-owned candidate-domain assessments (§8.18)          */
/* ------------------------------------------------------------------ */

/**
 * Assessment outcome vocabulary (directive §5). These are ADDITIVE facts,
 * not mutually exclusive: a domain can have functioning mail infrastructure
 * AND a confirmed SMTP catch-all. NONE of them means CONFIRMED_DISPOSABLE
 * and none is a classification or enforcement decision.
 */
export type DomainAssessmentOutcome =
  | 'MAIL_INFRASTRUCTURE_PRESENT'
  | 'NO_CURRENT_MAIL_INFRASTRUCTURE'
  | 'NULL_MX'
  | 'DNS_UNAVAILABLE'
  | 'PARTIALLY_OBSERVED'
  | 'SMTP_CATCH_ALL_CONFIRMED'
  | 'SMTP_NOT_CONFIRMED'
  | 'SMTP_UNAVAILABLE'
  | 'ASSESSMENT_FAILED';

/** Structured DNS observation state (mirrors DnsInspectionStatus). */
export type DomainAssessmentDnsStatus = 'ok' | 'degraded' | 'unavailable';

/**
 * Operational assessment freshness (directive §8). NEVER blocks/allows a
 * user; it only tells the operator how recent the last DESS observation is.
 */
export type DomainAssessmentFreshnessState = 'FRESH' | 'STALE' | 'NEVER_ASSESSED' | 'FAILED';

/** Documented initial assessment freshness window: 24 hours. */
export const DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS = 24 * 60 * 60 * 1000;

/** Per-source claim provenance that caused a candidate's selection. */
export interface SourceAssessmentRef {
  sourceId: string;
  sourceName: string;
  role: string;
  qualification: string;
  snapshotId: string;
  /** DESS retrieval time of that snapshot (Unix ms). */
  snapshotRetrievedAt: number;
  artifactSha256: string | null;
  /** RAW source units (FakeFilter epoch seconds); null when the source provides none. */
  sourceFirstSeen: number | null;
  /** RAW source units; null when the source provides none. */
  sourceLastSeen: number | null;
  lineageState: EvidenceLineageState;
}

/** One persisted DESS-owned assessment (append-only history). */
export interface DomainAssessmentRecord {
  assessmentId: string;
  canonicalHostname: string;
  registrableDomain: string;
  /** Contributing source identities (JSON string[]). */
  sourceIds: string[];
  /** Source snapshots that led to selection (JSON string[]). */
  sourceSnapshotIds: string[];
  sourceRefs: SourceAssessmentRef[];
  /** Conservative weakest lineage state across the contributing sources. */
  lineageState: EvidenceLineageState;
  /** Assessment start (Unix ms). */
  createdAt: number;
  /** Assessment completion (Unix ms); null when not completed. */
  completedAt: number | null;
  /** true only when the configured observation process completed without an unexpected component failure. */
  success: boolean;
  dnsStatus: DomainAssessmentDnsStatus;
  hasMx: boolean | null;
  nullMx: boolean | null;
  usedARecordFallback: boolean;
  primaryMxHost: string | null;
  primaryMxIp: string | null;
  hasSpf: boolean | null;
  hasDmarc: boolean | null;
  mxHosts: string[];
  aRecordIps: string[];
  asnDatabaseAvailable: boolean;
  asnNumber: number | null;
  asnOrg: string | null;
  asnDatabaseBuildEpoch: number | null;
  smtpOptIn: boolean;
  smtpAttempted: boolean;
  smtpStatus: string | null;
  smtpReason: string | null;
  smtpCode: number | null;
  smtpReply: string | null;
  smtpErrorCode: string | null;
  smtpDurationMs: number | null;
  /** Tri-state catch-all evidence: true = accepted, false = rejected, null = no usable evidence. */
  smtpCatchAll: boolean | null;
  outcomes: DomainAssessmentOutcome[];
  componentErrors: string[];
  policyVersion: string;
  implementationVersion: string;
  /** Structurally always NOT_CLASSIFIED (schema CHECK enforces the literal). */
  classificationState: 'NOT_CLASSIFIED';
  failureCode: string | null;
  failureMessage: string | null;
}

/** Freshness of the latest assessment for one exact hostname. */
export interface DomainAssessmentFreshness {
  hostname: string;
  state: DomainAssessmentFreshnessState;
  /** Unix ms of the most recent assessment attempt (null when never attempted). */
  lastAttemptedAt: number | null;
  /** Unix ms of the most recent attempt's completion (null when never completed). */
  lastCompletedAt: number | null;
  lastAssessmentId: string | null;
  lastAssessmentSuccess: boolean | null;
  /** Most recent SUCCESSFUL assessment (retained when the latest attempt failed). */
  lastSuccessfulAssessmentId: string | null;
  lastSuccessfulCompletedAt: number | null;
  /** true when the latest attempt failed (prior successful history may remain). */
  lastAttemptFailed: boolean;
  /** Age of the last successful assessment (null when none exists). */
  lastGoodAgeMs: number | null;
}

export interface DomainAssessmentQueryOptions {
  /** Clock override (Unix ms); default Date.now(). */
  nowMs?: number;
  /** Freshness window override (ms); default DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS. */
  freshnessWindowMs?: number;
}

/** Aggregate assessment freshness over every assessed hostname. */
export interface DomainAssessmentStatusSummary {
  nowMs: number;
  windowMs: number;
  totalAssessments: number;
  successfulAssessments: number;
  failedAssessments: number;
  assessedHostnames: number;
  fresh: number;
  stale: number;
  failed: number;
}

/* ------------------------------------------------------------------ */
/* Phase 6I: resumable assessment campaigns (§8.25)                    */
/* ------------------------------------------------------------------ */

/** Campaign origin: frozen source-snapshot candidates or an operator file. */
export type AssessmentCampaignOrigin = 'SOURCE_SNAPSHOT' | 'OPERATOR_INPUT';
/** Campaign lifecycle states (schema-enforced). */
export type AssessmentCampaignStatus =
  | 'READY'
  | 'RUNNING'
  | 'PAUSED'
  | 'COMPLETED'
  | 'COMPLETED_WITH_ERRORS'
  | 'FAILED';
/** Per-candidate checkpoint states (schema-enforced). */
export type AssessmentCampaignItemStatus =
  | 'PENDING'
  | 'IN_PROGRESS'
  | 'COMPLETED'
  | 'FAILED'
  | 'SKIPPED_FRESH';

/** Conservative upper bound for a frozen campaign selection (memory safety). */
export const MAX_CAMPAIGN_ITEMS = 1_000_000;
/** Lease attempts per item; interrupted work is retried a bounded number of times. */
export const DEFAULT_CAMPAIGN_ITEM_MAX_ATTEMPTS = 3;
/** Explicit `--retry-failed` rounds permitted per campaign. */
export const MAX_CAMPAIGN_RETRY_GENERATIONS = 3;

/** Frozen candidate provenance copied into a campaign item. */
export interface AssessmentCampaignCandidateInput {
  canonicalHostname: string;
  registrableDomain: string;
  sourceIds: readonly string[];
  sourceSnapshotIds: readonly string[];
  sourceRefs: readonly SourceAssessmentRef[];
  lineageState: EvidenceLineageState;
  /** Phase 6M.2: exact published subject kind; NULL for legacy campaigns. */
  subjectKind?: SourceEntryKind | null;
  /** Phase 6M.2: stable reference to the supporting evidence row. */
  evidenceRef?: string | null;
}

/**
 * Phase 6M.2 immutable campaign-level manifest identity. These values are
 * copied verbatim from the approved frozen manifest and are never re-derived
 * from current source state during persistence.
 */
export interface AssessmentCampaignManifestIdentity {
  manifestSha256: string;
  manifestFingerprint: string;
  schemaVersion: string;
  sourceId: string;
  snapshotId: string;
  artifactSha256: string;
  scope: 'all' | 'root_domain' | 'exact_host';
  seed: string;
  expectedCount: number;
}

/** Manifest-bound candidate; every provenance field is mandatory. */
export interface ManifestAssessmentCampaignCandidateInput extends AssessmentCampaignCandidateInput {
  subjectKind: SourceEntryKind;
  evidenceRef: string;
}

/** Campaign creation request; inserts the campaign and ALL items atomically. */
export interface CreateAssessmentCampaignInput {
  campaignId: string;
  origin: AssessmentCampaignOrigin;
  candidates: readonly AssessmentCampaignCandidateInput[];
  /** Candidates available before the selection limit (>= candidates.length). */
  availableCount: number;
  /** Requested limit; null means the operator explicitly selected `--all`. */
  selectionLimit: number | null;
  forceReassess: boolean;
  /** Operator-input bytes hash; required for OPERATOR_INPUT, forbidden otherwise. */
  inputFileSha256?: string | null;
  nowMs?: number;
}

/** Manifest-bound campaign creation request (READY, non-executing). */
export interface CreateManifestAssessmentCampaignInput {
  campaignId: string;
  manifest: AssessmentCampaignManifestIdentity;
  candidates: readonly ManifestAssessmentCampaignCandidateInput[];
  /** Frozen eligible population before the manifest selection bound. */
  availableCount: number;
  /** The manifest's explicit sample size. */
  selectionLimit: number;
  nowMs?: number;
}

export interface CreateManifestAssessmentCampaignResult {
  campaign: AssessmentCampaignRecord;
  /** false when the exact manifest was already materialized (idempotent). */
  created: boolean;
}

/** Persisted campaign metadata (no candidate payload is exposed here). */
export interface AssessmentCampaignRecord {
  campaignId: string;
  origin: AssessmentCampaignOrigin;
  status: AssessmentCampaignStatus;
  sourceIds: string[];
  sourceSnapshotIds: string[];
  inputFileSha256: string | null;
  selectionLimit: number | null;
  availableCount: number;
  selectedCount: number;
  truncatedCount: number;
  forceReassess: boolean;
  retryGeneration: number;
  createdAt: number;
  startedAt: number | null;
  pausedAt: number | null;
  completedAt: number | null;
  updatedAt: number;
  lastFailureCode: string | null;
  /** Phase 6M.2 manifest identity; all NULL for legacy campaigns. */
  manifestSha256: string | null;
  manifestFingerprint: string | null;
  manifestSchemaVersion: string | null;
  manifestSourceId: string | null;
  manifestSnapshotId: string | null;
  manifestArtifactSha256: string | null;
  manifestScope: 'all' | 'root_domain' | 'exact_host' | null;
  manifestSeed: string | null;
  manifestExpectedCount: number | null;
}

/** One frozen per-candidate checkpoint. */
export interface AssessmentCampaignItemRecord {
  campaignId: string;
  canonicalHostname: string;
  position: number;
  registrableDomain: string;
  origin: AssessmentCampaignOrigin;
  sourceIds: string[];
  sourceSnapshotIds: string[];
  sourceRefs: SourceAssessmentRef[];
  lineageState: EvidenceLineageState;
  status: AssessmentCampaignItemStatus;
  attempts: number;
  /** Planned attempt identity while claimed/after claim; never a persisted assessment. */
  correlationId: string | null;
  /** Persisted assessment ID (or the retained fresh assessment on SKIPPED_FRESH). */
  assessmentId: string | null;
  failureCode: string | null;
  claimedAt: number | null;
  leaseExpiresAt: number | null;
  claimToken: string | null;
  createdAt: number;
  updatedAt: number;
  completedAt: number | null;
  /** Phase 6M.2: exact subject kind; NULL for legacy items. */
  subjectKind: SourceEntryKind | null;
  /** Phase 6M.2: campaign manifest binding; NULL for legacy items. */
  manifestSha256: string | null;
  /** Phase 6M.2: source_domain_evidence row reference; NULL for legacy items. */
  evidenceRef: string | null;
}

/** Persistent progress projection; never derived from in-memory counters alone. */
export interface AssessmentCampaignProgress {
  campaignId: string;
  origin: AssessmentCampaignOrigin;
  status: AssessmentCampaignStatus;
  sourceIds: string[];
  sourceSnapshotIds: string[];
  /** Phase 6M.2 manifest binding; NULL for legacy campaigns. */
  manifestSha256: string | null;
  totalItems: number;
  pending: number;
  inProgress: number;
  completed: number;
  failed: number;
  skippedFresh: number;
  activeLeases: number;
  expiredLeases: number;
  retryGeneration: number;
  forceReassess: boolean;
  elapsedMs: number;
  latestFailureCode: string | null;
  createdAt: number;
  startedAt: number | null;
  pausedAt: number | null;
  completedAt: number | null;
  updatedAt: number;
}

export interface ClaimAssessmentCampaignItemOptions {
  /** Lease duration for the claimed item (milliseconds). */
  leaseMs: number;
  /** Injectable clock (Unix ms); default Date.now(). */
  nowMs?: number;
  /** Injectable claim identity; default crypto.randomUUID(). */
  claimToken?: string;
  /** Planned assessment correlation ID; default crypto.randomUUID(). */
  correlationId?: string;
  /** Bounded attempts per item; default DEFAULT_CAMPAIGN_ITEM_MAX_ATTEMPTS. */
  maxAttempts?: number;
}

export interface ClaimedAssessmentCampaignItem {
  item: AssessmentCampaignItemRecord;
  claimToken: string;
  correlationId: string;
}

export interface CompleteAssessmentCampaignItemInput {
  campaignId: string;
  canonicalHostname: string;
  claimToken: string;
  /** The already-observed assessment to persist ATOMICALLY with the checkpoint. */
  assessment: DomainAssessmentRecord;
  nowMs?: number;
}

export interface CampaignItemCompletionResult {
  item: AssessmentCampaignItemRecord;
  assessmentId: string;
  /** true when an identical completion had already committed (safe replay). */
  idempotent: boolean;
}

export interface SkipAssessmentCampaignItemFreshInput {
  campaignId: string;
  canonicalHostname: string;
  claimToken: string;
  /** Latest successful assessment ID being reused (never fabricated). */
  freshAssessmentId: string;
  nowMs?: number;
}

export interface FailAssessmentCampaignItemInput {
  campaignId: string;
  canonicalHostname: string;
  claimToken: string;
  /** Sanitized stable failure code (never raw remote text). */
  failureCode: string;
  nowMs?: number;
}

export interface PrepareAssessmentCampaignRetryInput {
  campaignId: string;
  maxRetryGenerations?: number;
  nowMs?: number;
}

export interface AssessmentCampaignRetryResult {
  campaign: AssessmentCampaignRecord;
  resetItems: number;
}

/* Raw row shape (snake_case mirrors schema.sql columns). */
interface DomainAssessmentRow {
  assessment_id: string;
  canonical_hostname: string;
  registrable_domain: string;
  source_ids: string;
  source_snapshot_ids: string;
  source_refs: string;
  lineage_state: string;
  created_at: number;
  completed_at: number | null;
  success: number;
  dns_status: string;
  has_mx: number | null;
  null_mx: number | null;
  used_a_fallback: number;
  primary_mx_host: string | null;
  primary_mx_ip: string | null;
  has_spf: number | null;
  has_dmarc: number | null;
  mx_hosts: string | null;
  a_record_ips: string | null;
  asn_database_available: number;
  asn_number: number | null;
  asn_org: string | null;
  asn_database_build_epoch: number | null;
  smtp_opt_in: number;
  smtp_attempted: number;
  smtp_status: string | null;
  smtp_reason: string | null;
  smtp_code: number | null;
  smtp_reply: string | null;
  smtp_error_code: string | null;
  smtp_duration_ms: number | null;
  smtp_catch_all: number | null;
  outcomes: string;
  component_errors: string;
  policy_version: string;
  implementation_version: string;
  classification_state: string;
  failure_code: string | null;
  failure_message: string | null;
}

interface AssessmentCampaignRow {
  campaign_id: string;
  origin: string;
  status: string;
  source_ids: string;
  source_snapshot_ids: string;
  input_file_sha256: string | null;
  selection_limit: number | null;
  available_count: number;
  selected_count: number;
  truncated_count: number;
  force_reassess: number;
  retry_generation: number;
  created_at: number;
  started_at: number | null;
  paused_at: number | null;
  completed_at: number | null;
  updated_at: number;
  last_failure_code: string | null;
  manifest_sha256: string | null;
  manifest_fingerprint: string | null;
  manifest_schema_version: string | null;
  manifest_source_id: string | null;
  manifest_snapshot_id: string | null;
  manifest_artifact_sha256: string | null;
  manifest_scope: string | null;
  manifest_seed: string | null;
  manifest_expected_count: number | null;
}

interface AssessmentCampaignItemRow {
  campaign_id: string;
  canonical_hostname: string;
  position: number;
  registrable_domain: string;
  origin: string;
  source_ids: string;
  source_snapshot_ids: string;
  source_refs: string;
  lineage_state: string;
  status: string;
  attempts: number;
  correlation_id: string | null;
  assessment_id: string | null;
  failure_code: string | null;
  claimed_at: number | null;
  lease_expires_at: number | null;
  claim_token: string | null;
  created_at: number;
  updated_at: number;
  completed_at: number | null;
  subject_kind: string | null;
  manifest_sha256: string | null;
  evidence_ref: string | null;
}

const ASSESSMENT_OUTCOMES: ReadonlySet<string> = new Set<DomainAssessmentOutcome>([
  'MAIL_INFRASTRUCTURE_PRESENT',
  'NO_CURRENT_MAIL_INFRASTRUCTURE',
  'NULL_MX',
  'DNS_UNAVAILABLE',
  'PARTIALLY_OBSERVED',
  'SMTP_CATCH_ALL_CONFIRMED',
  'SMTP_NOT_CONFIRMED',
  'SMTP_UNAVAILABLE',
  'ASSESSMENT_FAILED',
]);
const ASSESSMENT_DNS_STATUSES: ReadonlySet<string> = new Set<DomainAssessmentDnsStatus>(['ok', 'degraded', 'unavailable']);

function requireAssessmentOutcome(value: string): DomainAssessmentOutcome {
  if (!ASSESSMENT_OUTCOMES.has(value)) {
    throw new Error(`[DESS] assessment outcome "${value}" is not a known outcome code`);
  }
  return value as DomainAssessmentOutcome;
}

function requireAssessmentDnsStatus(value: string): DomainAssessmentDnsStatus {
  if (!ASSESSMENT_DNS_STATUSES.has(value)) {
    throw new Error(`[DESS] assessment dns_status "${value}" is not a known state`);
  }
  return value as DomainAssessmentDnsStatus;
}

function parseAssessmentOutcomes(value: string): DomainAssessmentOutcome[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('[DESS] stored assessment outcomes are not valid JSON');
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error('[DESS] stored assessment outcomes must be a non-empty array');
  }
  return parsed.map((entry) => {
    if (typeof entry !== 'string') throw new Error('[DESS] stored assessment outcome is not a string');
    return requireAssessmentOutcome(entry);
  });
}

function parseAssessmentComponentErrors(value: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('[DESS] stored assessment component_errors are not valid JSON');
  }
  if (!Array.isArray(parsed)) {
    throw new Error('[DESS] stored assessment component_errors must be an array');
  }
  return parsed.map((entry) => {
    if (typeof entry !== 'string' || entry.length === 0) {
      throw new Error('[DESS] stored assessment component error must be a non-empty string');
    }
    return entry;
  });
}

/**
 * Operator-selected candidates are NOT a qualified external source: their
 * provenance is one explicit origin marker with no snapshot and no source
 * claim. This helper recognizes ONLY that exact, exclusive marker; any mixed
 * or additional identity keeps the stricter external-source requirements.
 */
function isOperatorInputOriginSourceIds(sourceIds: readonly string[]): boolean {
  return sourceIds.length === 1 && sourceIds[0] === OPERATOR_INPUT_ORIGIN;
}

function parseSourceAssessmentRefs(value: string, allowEmpty = false): SourceAssessmentRef[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error('[DESS] stored assessment source_refs are not valid JSON');
  }
  if (!Array.isArray(parsed) || (parsed.length === 0 && !allowEmpty)) {
    throw new Error('[DESS] stored assessment source_refs must be a non-empty array');
  }
  if (parsed.length > 16) {
    throw new Error('[DESS] stored assessment source_refs must contain at most 16 entries');
  }
  return parsed.map((entry) => {
    if (entry === null || typeof entry !== 'object') {
      throw new Error('[DESS] stored assessment source_ref must be an object');
    }
    const record = entry as Record<string, unknown>;
    for (const key of ['sourceId', 'sourceName', 'role', 'qualification', 'snapshotId'] as const) {
      if (typeof record[key] !== 'string' || (record[key] as string).length === 0) {
        throw new Error(`[DESS] stored assessment source_ref ${key} must be a non-empty string`);
      }
    }
    if (!Number.isSafeInteger(record.snapshotRetrievedAt) || (record.snapshotRetrievedAt as number) < 0) {
      throw new Error('[DESS] stored assessment source_ref snapshotRetrievedAt must be a non-negative integer');
    }
    const lineageState = requireEvidenceLineageState(String(record.lineageState));
    const artifactSha256 = record.artifactSha256 == null ? null : String(record.artifactSha256);
    if (artifactSha256 !== null && !/^[0-9a-f]{64}$/.test(artifactSha256)) {
      throw new Error('[DESS] stored assessment source_ref artifactSha256 must be lowercase 64-character hex');
    }
    const sourceFirstSeen = record.sourceFirstSeen == null ? null : Number(record.sourceFirstSeen);
    const sourceLastSeen = record.sourceLastSeen == null ? null : Number(record.sourceLastSeen);
    if (sourceFirstSeen !== null && !Number.isSafeInteger(sourceFirstSeen)) {
      throw new Error('[DESS] stored assessment source_ref sourceFirstSeen must be an integer or null');
    }
    if (sourceLastSeen !== null && !Number.isSafeInteger(sourceLastSeen)) {
      throw new Error('[DESS] stored assessment source_ref sourceLastSeen must be an integer or null');
    }
    return {
      sourceId: record.sourceId as string,
      sourceName: record.sourceName as string,
      role: record.role as string,
      qualification: record.qualification as string,
      snapshotId: record.snapshotId as string,
      snapshotRetrievedAt: record.snapshotRetrievedAt as number,
      artifactSha256,
      sourceFirstSeen,
      sourceLastSeen,
      lineageState,
    };
  });
}

function mapAssessmentRow(row: DomainAssessmentRow): DomainAssessmentRecord {
  if (row.classification_state !== 'NOT_CLASSIFIED') {
    throw new Error('[DESS] stored assessment classification_state must be NOT_CLASSIFIED');
  }
  const sourceIds = parseJsonStringArray(row.source_ids);
  const operatorOrigin = isOperatorInputOriginSourceIds(sourceIds);
  return {
    assessmentId: row.assessment_id,
    canonicalHostname: row.canonical_hostname,
    registrableDomain: row.registrable_domain,
    sourceIds,
    sourceSnapshotIds: parseJsonStringArray(row.source_snapshot_ids),
    sourceRefs: parseSourceAssessmentRefs(row.source_refs, operatorOrigin),
    lineageState: requireEvidenceLineageState(row.lineage_state),
    createdAt: Number(row.created_at),
    completedAt: row.completed_at === null ? null : Number(row.completed_at),
    success: row.success === 1,
    dnsStatus: requireAssessmentDnsStatus(row.dns_status),
    hasMx: row.has_mx === null ? null : row.has_mx === 1,
    nullMx: row.null_mx === null ? null : row.null_mx === 1,
    usedARecordFallback: row.used_a_fallback === 1,
    primaryMxHost: row.primary_mx_host,
    primaryMxIp: row.primary_mx_ip,
    hasSpf: row.has_spf === null ? null : row.has_spf === 1,
    hasDmarc: row.has_dmarc === null ? null : row.has_dmarc === 1,
    mxHosts: row.mx_hosts === null ? [] : parseJsonStringArray(row.mx_hosts),
    aRecordIps: row.a_record_ips === null ? [] : parseJsonStringArray(row.a_record_ips),
    asnDatabaseAvailable: row.asn_database_available === 1,
    asnNumber: row.asn_number === null ? null : Number(row.asn_number),
    asnOrg: row.asn_org,
    asnDatabaseBuildEpoch: row.asn_database_build_epoch === null ? null : Number(row.asn_database_build_epoch),
    smtpOptIn: row.smtp_opt_in === 1,
    smtpAttempted: row.smtp_attempted === 1,
    smtpStatus: row.smtp_status,
    smtpReason: row.smtp_reason,
    smtpCode: row.smtp_code === null ? null : Number(row.smtp_code),
    smtpReply: row.smtp_reply,
    smtpErrorCode: row.smtp_error_code,
    smtpDurationMs: row.smtp_duration_ms === null ? null : Number(row.smtp_duration_ms),
    smtpCatchAll: row.smtp_catch_all === null ? null : row.smtp_catch_all === 1,
    outcomes: parseAssessmentOutcomes(row.outcomes),
    componentErrors: parseAssessmentComponentErrors(row.component_errors),
    policyVersion: row.policy_version,
    implementationVersion: row.implementation_version,
    classificationState: 'NOT_CLASSIFIED',
    failureCode: row.failure_code,
    failureMessage: row.failure_message,
  };
}

/* ------------------------------------------------------------------ */
/* Phase 6I campaign validation/mapping helpers                        */
/* ------------------------------------------------------------------ */

const CAMPAIGN_ORIGINS: ReadonlySet<string> = new Set(['SOURCE_SNAPSHOT', 'OPERATOR_INPUT']);
const CAMPAIGN_STATUSES: ReadonlySet<string> = new Set([
  'READY', 'RUNNING', 'PAUSED', 'COMPLETED', 'COMPLETED_WITH_ERRORS', 'FAILED',
]);
const CAMPAIGN_ITEM_STATUSES: ReadonlySet<string> = new Set([
  'PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED', 'SKIPPED_FRESH',
]);

function requirePositiveInteger(value: unknown, kind: string): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new Error(`${LOG_TAG} ${kind} must be a positive integer`);
  }
  return value;
}

function requireNullableSha256(value: unknown, kind: string): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(`${LOG_TAG} ${kind} must be a lowercase 64-character SHA-256 hex string`);
  }
  return value;
}

function requireSha256(value: unknown, kind: string): string {
  const normalized = requireNullableSha256(value, kind);
  if (normalized === null) {
    throw new Error(`${LOG_TAG} ${kind} is required`);
  }
  return normalized;
}

function requireNullableManifestScope(
  value: unknown,
): 'all' | 'root_domain' | 'exact_host' | null {
  if (value === null || value === undefined) return null;
  if (value === 'all' || value === 'root_domain' || value === 'exact_host') return value;
  throw new Error(`${LOG_TAG} manifest_scope must be "all", "root_domain" or "exact_host"`);
}

function requireManifestSubjectKind(value: unknown): SourceEntryKind {
  const normalized = requireNullableSubjectKind(value);
  if (normalized === null) {
    throw new Error(`${LOG_TAG} manifest-bound candidates require an explicit subjectKind`);
  }
  return normalized;
}

function requireManifestEvidenceRef(value: unknown): string {
  const normalized = requireNullableEvidenceRef(value);
  if (normalized === null) {
    throw new Error(`${LOG_TAG} manifest-bound candidates require an explicit evidenceRef`);
  }
  return normalized;
}

function normalizeManifestIdentity(input: unknown): AssessmentCampaignManifestIdentity {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError(`${LOG_TAG} manifest identity must be an object`);
  }
  const value = input as Partial<AssessmentCampaignManifestIdentity>;
  const manifestSha256 = requireSha256(value.manifestSha256, 'manifestSha256');
  const manifestFingerprint = requireSha256(value.manifestFingerprint, 'manifestFingerprint');
  const schemaVersion = requireNonEmptyString(value.schemaVersion, 'schemaVersion', 128);
  const sourceId = requireNonEmptyString(value.sourceId, 'manifest.sourceId', 128);
  const snapshotId = requireNonEmptyString(value.snapshotId, 'manifest.snapshotId', 128);
  const artifactSha256 = requireSha256(value.artifactSha256, 'manifest.artifactSha256');
  const scope = requireNullableManifestScope(value.scope);
  if (scope === null) {
    throw new Error(`${LOG_TAG} manifest.scope is required`);
  }
  const seed = requireNonEmptyString(value.seed, 'manifest.seed', 512);
  const expectedCount = requirePositiveInteger(value.expectedCount, 'manifest.expectedCount');
  return {
    manifestSha256,
    manifestFingerprint,
    schemaVersion,
    sourceId,
    snapshotId,
    artifactSha256,
    scope,
    seed,
    expectedCount,
  };
}

function requireCampaignOrigin(value: unknown): AssessmentCampaignOrigin {
  if (typeof value !== 'string' || !CAMPAIGN_ORIGINS.has(value)) {
    throw new Error(`${LOG_TAG} campaign origin "${String(value)}" is not a known origin`);
  }
  return value as AssessmentCampaignOrigin;
}

function isSqliteUniqueConstraintError(cause: unknown): boolean {
  if (typeof cause !== 'object' || cause === null) return false;
  const code = (cause as { code?: unknown }).code;
  return code === 'SQLITE_CONSTRAINT_UNIQUE' || code === 'SQLITE_CONSTRAINT_PRIMARYKEY';
}

function requireCampaignStatus(value: unknown): AssessmentCampaignStatus {
  if (typeof value !== 'string' || !CAMPAIGN_STATUSES.has(value)) {
    throw new Error(`${LOG_TAG} campaign status "${String(value)}" is not a known status`);
  }
  return value as AssessmentCampaignStatus;
}

function requireCampaignItemStatus(value: unknown): AssessmentCampaignItemStatus {
  if (typeof value !== 'string' || !CAMPAIGN_ITEM_STATUSES.has(value)) {
    throw new Error(`${LOG_TAG} campaign item status "${String(value)}" is not a known status`);
  }
  return value as AssessmentCampaignItemStatus;
}

/** Stable, single-line failure codes only (never raw remote text). */
function requireCampaignFailureCode(value: unknown, kind: string): string {
  const code = requireNonEmptyString(value, kind, 128);
  if (/[\r\n]/.test(code)) {
    throw new Error(`${LOG_TAG} ${kind} must be a single-line sanitized code`);
  }
  return code;
}

interface NormalizedCampaignCandidate {
  canonicalHostname: string;
  registrableDomain: string;
  sourceIds: string[];
  sourceSnapshotIds: string[];
  sourceRefs: SourceAssessmentRef[];
  lineageState: EvidenceLineageState;
  subjectKind: SourceEntryKind | null;
  evidenceRef: string | null;
}

function requireNullableSubjectKind(value: unknown): SourceEntryKind | null {
  if (value === undefined || value === null) return null;
  if (value === 'root_domain' || value === 'exact_host') return value;
  throw new Error(`${LOG_TAG} subjectKind must be "root_domain" or "exact_host"`);
}

function requireNullableEvidenceRef(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || !/^source_domain_evidence:[1-9][0-9]*$/u.test(value)) {
    throw new Error(
      `${LOG_TAG} evidenceRef must reference one source_domain_evidence row (source_domain_evidence:<rowid>)`,
    );
  }
  return value;
}

function normalizeCampaignCandidate(
  input: AssessmentCampaignCandidateInput,
  origin: AssessmentCampaignOrigin,
): NormalizedCampaignCandidate {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError(`${LOG_TAG} campaign candidate must be an object`);
  }
  const canonicalHostname = requireHostname(input.canonicalHostname, 'canonicalHostname');
  const registrableDomain = requireHostname(input.registrableDomain, 'registrableDomain');
  const sourceIds = requireAssessmentStringArray(input.sourceIds, 'sourceIds', 16, 128);
  if (sourceIds.includes(OPERATOR_INPUT_ORIGIN) && !isOperatorInputOriginSourceIds(sourceIds)) {
    throw new Error(
      `${LOG_TAG} ${OPERATOR_INPUT_ORIGIN} must be the only source identity; it cannot be combined with external sources`,
    );
  }
  const lineageState = requireEvidenceLineageState(input.lineageState);
  const subjectKind = requireNullableSubjectKind(input.subjectKind);
  const evidenceRef = requireNullableEvidenceRef(input.evidenceRef);
  if (origin === 'OPERATOR_INPUT') {
    if (!isOperatorInputOriginSourceIds(sourceIds)) {
      throw new Error(`${LOG_TAG} operator-input campaigns require the explicit operator origin marker`);
    }
    if (lineageState !== 'UNKNOWN') {
      throw new Error(`${LOG_TAG} operator-input candidates require lineageState UNKNOWN`);
    }
    if (!Array.isArray(input.sourceSnapshotIds) || input.sourceSnapshotIds.length !== 0) {
      throw new Error(`${LOG_TAG} operator-input candidates must not carry sourceSnapshotIds`);
    }
    if (!Array.isArray(input.sourceRefs) || input.sourceRefs.length !== 0) {
      throw new Error(`${LOG_TAG} operator-input candidates must not carry sourceRefs`);
    }
    if (subjectKind !== null || evidenceRef !== null) {
      throw new Error(
        `${LOG_TAG} operator-input candidates cannot claim a subject kind or evidence reference`,
      );
    }
    return {
      canonicalHostname,
      registrableDomain,
      sourceIds,
      sourceSnapshotIds: [],
      sourceRefs: [],
      lineageState,
      subjectKind: null,
      evidenceRef: null,
    };
  }

  if (isOperatorInputOriginSourceIds(sourceIds)) {
    throw new Error(`${LOG_TAG} source-snapshot campaigns cannot contain operator-input candidates`);
  }
  const sourceSnapshotIds = requireAssessmentStringArray(input.sourceSnapshotIds, 'sourceSnapshotIds', 16, 128);
  const sourceRefs = parseSourceAssessmentRefs(JSON.stringify(input.sourceRefs));
  const refSourceIds = new Set(sourceRefs.map((ref) => ref.sourceId));
  const refSnapshotIds = new Set(sourceRefs.map((ref) => ref.snapshotId));
  for (const sourceId of sourceIds) {
    if (!refSourceIds.has(sourceId)) {
      throw new Error(`${LOG_TAG} every campaign source identity requires a source reference`);
    }
  }
  for (const ref of sourceRefs) {
    if (!sourceIds.includes(ref.sourceId) || !sourceSnapshotIds.includes(ref.snapshotId)) {
      throw new Error(`${LOG_TAG} campaign source reference is not covered by its source/snapshot identities`);
    }
  }
  for (const snapshotId of sourceSnapshotIds) {
    if (!refSnapshotIds.has(snapshotId)) {
      throw new Error(`${LOG_TAG} every campaign snapshot identity requires a source reference`);
    }
  }
  return {
    canonicalHostname,
    registrableDomain,
    sourceIds,
    sourceSnapshotIds,
    sourceRefs,
    lineageState,
    subjectKind,
    evidenceRef,
  };
}

/** Fixed field order so provenance equality never depends on object key order. */
function canonicalSourceRefsJson(refs: readonly SourceAssessmentRef[]): string {
  return JSON.stringify(
    refs.map((ref) => ({
      sourceId: ref.sourceId,
      sourceName: ref.sourceName,
      role: ref.role,
      qualification: ref.qualification,
      snapshotId: ref.snapshotId,
      snapshotRetrievedAt: ref.snapshotRetrievedAt,
      artifactSha256: ref.artifactSha256,
      sourceFirstSeen: ref.sourceFirstSeen,
      sourceLastSeen: ref.sourceLastSeen,
      lineageState: ref.lineageState,
    })),
  );
}

function assertCampaignAssessmentProvenance(
  item: AssessmentCampaignItemRecord,
  assessment: DomainAssessmentRecord,
): void {
  if (JSON.stringify(item.sourceIds) !== JSON.stringify(assessment.sourceIds)) {
    throw new Error(`${LOG_TAG} campaign assessment source identities differ from the frozen checkpoint`);
  }
  if (JSON.stringify(item.sourceSnapshotIds) !== JSON.stringify(assessment.sourceSnapshotIds)) {
    throw new Error(`${LOG_TAG} campaign assessment snapshots differ from the frozen checkpoint`);
  }
  if (canonicalSourceRefsJson(item.sourceRefs) !== canonicalSourceRefsJson(assessment.sourceRefs)) {
    throw new Error(`${LOG_TAG} campaign assessment source references differ from the frozen checkpoint`);
  }
  if (item.lineageState !== assessment.lineageState) {
    throw new Error(`${LOG_TAG} campaign assessment lineage differs from the frozen checkpoint`);
  }
}

function mapCampaignRow(row: AssessmentCampaignRow): AssessmentCampaignRecord {
  return {
    campaignId: row.campaign_id,
    origin: requireCampaignOrigin(row.origin),
    status: requireCampaignStatus(row.status),
    sourceIds: parseJsonStringArray(row.source_ids),
    sourceSnapshotIds: parseJsonStringArray(row.source_snapshot_ids),
    inputFileSha256: requireNullableSha256(row.input_file_sha256, 'input_file_sha256'),
    selectionLimit: row.selection_limit === null ? null : Number(row.selection_limit),
    availableCount: Number(row.available_count),
    selectedCount: Number(row.selected_count),
    truncatedCount: Number(row.truncated_count),
    forceReassess: row.force_reassess === 1,
    retryGeneration: Number(row.retry_generation),
    createdAt: Number(row.created_at),
    startedAt: row.started_at === null ? null : Number(row.started_at),
    pausedAt: row.paused_at === null ? null : Number(row.paused_at),
    completedAt: row.completed_at === null ? null : Number(row.completed_at),
    updatedAt: Number(row.updated_at),
    lastFailureCode: row.last_failure_code,
    manifestSha256: requireNullableSha256(row.manifest_sha256, 'manifest_sha256'),
    manifestFingerprint: requireNullableSha256(row.manifest_fingerprint, 'manifest_fingerprint'),
    manifestSchemaVersion: row.manifest_schema_version,
    manifestSourceId: row.manifest_source_id,
    manifestSnapshotId: row.manifest_snapshot_id,
    manifestArtifactSha256: requireNullableSha256(
      row.manifest_artifact_sha256,
      'manifest_artifact_sha256',
    ),
    manifestScope: requireNullableManifestScope(row.manifest_scope),
    manifestSeed: row.manifest_seed,
    manifestExpectedCount:
      row.manifest_expected_count === null ? null : Number(row.manifest_expected_count),
  };
}

function mapCampaignItemRow(row: AssessmentCampaignItemRow): AssessmentCampaignItemRecord {
  const sourceIds = parseJsonStringArray(row.source_ids);
  const operatorOrigin = isOperatorInputOriginSourceIds(sourceIds);
  return {
    campaignId: row.campaign_id,
    canonicalHostname: row.canonical_hostname,
    position: Number(row.position),
    registrableDomain: row.registrable_domain,
    origin: requireCampaignOrigin(row.origin),
    sourceIds,
    sourceSnapshotIds: parseJsonStringArray(row.source_snapshot_ids),
    sourceRefs: parseSourceAssessmentRefs(row.source_refs, operatorOrigin),
    lineageState: requireEvidenceLineageState(row.lineage_state),
    status: requireCampaignItemStatus(row.status),
    attempts: Number(row.attempts),
    correlationId: row.correlation_id,
    assessmentId: row.assessment_id,
    failureCode: row.failure_code,
    claimedAt: row.claimed_at === null ? null : Number(row.claimed_at),
    leaseExpiresAt: row.lease_expires_at === null ? null : Number(row.lease_expires_at),
    claimToken: row.claim_token,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
    completedAt: row.completed_at === null ? null : Number(row.completed_at),
    subjectKind: requireNullableSubjectKind(row.subject_kind),
    manifestSha256: requireNullableSha256(row.manifest_sha256, 'manifest_sha256'),
    evidenceRef: requireNullableEvidenceRef(row.evidence_ref),
  };
}

/** Non-empty unique string[] with a bounded entry count (assessment provenance). */
function requireAssessmentStringArray(
  value: unknown,
  kind: string,
  maxEntries: number,
  maxLength: number,
): string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError(`${LOG_TAG} ${kind} must be a non-empty array of strings`);
  }
  if (value.length > maxEntries) {
    throw new Error(`${LOG_TAG} ${kind} must contain at most ${maxEntries} entries`);
  }
  const seen = new Set<string>();
  return value.map((entry) => {
    const normalized = requireNonEmptyString(entry, kind, maxLength);
    if (seen.has(normalized)) {
      throw new Error(`${LOG_TAG} ${kind} must not contain duplicates`);
    }
    seen.add(normalized);
    return normalized;
  });
}

/** Sanitized single-line component error strings (bounded; no control characters). */
function requireSanitizedErrorList(value: unknown, kind: string): string[] {
  if (!Array.isArray(value)) throw new TypeError(`${LOG_TAG} ${kind} must be an array of strings`);
  if (value.length > 16) throw new Error(`${LOG_TAG} ${kind} must contain at most 16 entries`);
  return value.map((entry) => {
    if (typeof entry !== 'string') throw new TypeError(`${LOG_TAG} ${kind} must contain only strings`);
    const trimmed = entry.trim();
    if (trimmed.length === 0) throw new Error(`${LOG_TAG} ${kind} entries must be non-empty`);
    if (trimmed.length > 512) throw new Error(`${LOG_TAG} ${kind} entries must not exceed 512 characters`);
    if (/[\r\n]/.test(trimmed)) throw new Error(`${LOG_TAG} ${kind} entries must be single-line sanitized strings`);
    return trimmed;
  });
}

function requireNullableAssessmentString(value: unknown, kind: string, maxLength: number): string | null {
  if (value === null || value === undefined) return null;
  return requireNonEmptyString(value, kind, maxLength);
}

function requireNullableHostname(value: unknown, kind: string): string | null {
  if (value === null || value === undefined) return null;
  return requireHostname(value as string, kind);
}

function requireNullableIp(value: unknown, kind: string): string | null {
  if (value === null || value === undefined) return null;
  return requireIp(value as string, kind);
}

function requireNullableNonNegativeInteger(value: unknown, kind: string): number | null {
  if (value === null || value === undefined) return null;
  return requireNonNegativeInteger(value, kind);
}

/** Non-empty outcome list; duplicates are rejected so the code set stays explicit. */
function requireAssessmentOutcomeList(value: unknown): DomainAssessmentOutcome[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new TypeError(`${LOG_TAG} outcomes must be a non-empty array`);
  }
  if (value.length > 16) throw new Error(`${LOG_TAG} outcomes must contain at most 16 entries`);
  const seen = new Set<DomainAssessmentOutcome>();
  return value.map((entry) => {
    if (typeof entry !== 'string') throw new TypeError(`${LOG_TAG} outcomes must contain only strings`);
    const outcome = requireAssessmentOutcome(entry);
    if (seen.has(outcome)) throw new Error(`${LOG_TAG} outcomes must not contain duplicates`);
    seen.add(outcome);
    return outcome;
  });
}

/** Tri-state boolean → SQLite 1/0/NULL (never flattens unknown into false). */
function triStateToDb(value: boolean | null): number | null {
  return value === null ? null : value ? 1 : 0;
}

/* Raw row shapes (snake_case mirrors schema.sql columns). */
interface SourceSnapshotRow {
  snapshot_id: string;
  source_id: string;
  retrieved_at: number;
  validation_state: string;
  artifact_sha256: string | null;
  artifact_bytes: number | null;
  parsed_count: number;
  accepted_count: number;
  rejected_count: number;
  duplicate_count: number;
  source_generated_at: number | null;
  parser_version: string | null;
  importer_version: string | null;
  diagnostics: string | null;
  activated: number;
}

interface SourceEvidenceRow {
  id: number;
  canonical_hostname: string;
  registrable_domain: string;
  source_id: string;
  snapshot_id: string;
  source_first_seen: number | null;
  source_last_seen: number | null;
  dess_first_observed: number;
  dess_last_observed: number;
  entry_kind: string;
  lineage_state: string;
  present_in_current: number;
  providers: string | null;
}

const SNAPSHOT_VALIDATION_STATES: ReadonlySet<string> = new Set(['validated', 'failed']);
const EVIDENCE_LINEAGE_STATES: ReadonlySet<string> = new Set([
  'INDEPENDENT', 'SHARED_LINEAGE', 'POTENTIAL_CORRELATION', 'UNKNOWN',
]);
const EVIDENCE_ENTRY_KINDS: ReadonlySet<string> = new Set(['root_domain', 'exact_host']);

function requireSnapshotValidationState(value: string): SourceSnapshotValidationState {
  if (typeof value !== 'string' || !SNAPSHOT_VALIDATION_STATES.has(value)) {
    throw new Error(`[DESS] source snapshot validation_state "${String(value)}" is not a known state`);
  }
  return value as SourceSnapshotValidationState;
}

function requireEvidenceLineageState(value: string): EvidenceLineageState {
  if (typeof value !== 'string' || !EVIDENCE_LINEAGE_STATES.has(value)) {
    throw new Error(`[DESS] evidence lineage_state "${String(value)}" is not a known state`);
  }
  return value as EvidenceLineageState;
}

function requireEvidenceEntryKind(value: string): SourceEntryKind {
  if (typeof value !== 'string' || !EVIDENCE_ENTRY_KINDS.has(value)) {
    throw new Error(`[DESS] evidence entry_kind "${String(value)}" is not a known kind`);
  }
  return value as SourceEntryKind;
}

function mapSnapshotRow(row: SourceSnapshotRow): SourceSnapshotRecord {
  return {
    snapshotId: row.snapshot_id,
    sourceId: row.source_id,
    retrievedAt: Number(row.retrieved_at),
    validationState: requireSnapshotValidationState(row.validation_state),
    artifactSha256: row.artifact_sha256,
    artifactBytes: row.artifact_bytes === null ? null : Number(row.artifact_bytes),
    parsedCount: Number(row.parsed_count),
    acceptedCount: Number(row.accepted_count),
    rejectedCount: Number(row.rejected_count),
    duplicateCount: Number(row.duplicate_count),
    sourceGeneratedAt: row.source_generated_at === null ? null : Number(row.source_generated_at),
    parserVersion: row.parser_version,
    importerVersion: row.importer_version,
    diagnostics: row.diagnostics,
    activated: row.activated === 1,
  };
}

function mapEvidenceRow(row: SourceEvidenceRow): SourceDomainEvidenceRecord {
  return {
    id: Number(row.id),
    canonicalHostname: row.canonical_hostname,
    registrableDomain: row.registrable_domain,
    sourceId: row.source_id,
    snapshotId: row.snapshot_id,
    sourceFirstSeen: row.source_first_seen === null ? null : Number(row.source_first_seen),
    sourceLastSeen: row.source_last_seen === null ? null : Number(row.source_last_seen),
    dessFirstObserved: Number(row.dess_first_observed),
    dessLastObserved: Number(row.dess_last_observed),
    entryKind: requireEvidenceEntryKind(row.entry_kind),
    lineageState: requireEvidenceLineageState(row.lineage_state),
    presentInCurrent: row.present_in_current === 1,
    providers: row.providers === null ? null : parseProvidersJson(row.providers),
  };
}

/** Validates a stored providers JSON column (string[] of non-empty strings). */
function parseProvidersJson(text: string): string[] {
  const parsed = parseJsonStringArray(text);
  if (parsed.some((provider) => typeof provider !== 'string' || provider.length === 0)) {
    throw new Error('[DESS] stored evidence providers JSON holds a non-string or empty entry');
  }
  return parsed;
}

export class LocalStore {
  /* Paths (public readonly for diagnostics and tests). */
  public readonly databasePath: string;
  public readonly schemaPath: string;
  public readonly seedPath: string;

  /* Retention configuration (blueprint §14 item 5). */
  private readonly retentionDays: number;
  private readonly retentionIntervalMs: number;

  /* Phase 5C: intelligence TTL policy (merged over DEFAULT_INTELLIGENCE_TTL). */
  private readonly intelligenceTtl: IntelligenceTtlConfig;

  private retentionTimer: NodeJS.Timeout | null = null;
  private retentionSweepRunning = false;
  private closed = false;
  /** Phase 6I: dry-run/status connections never write or run maintenance. */
  private readonly readOnly: boolean;

  /**
   * RAM mirror of the four persistent sets — the blueprint hot path: lookups
   * are Set-membership tests; SQLite is the cold path. Mutated only AFTER a
   * successful database write, never speculatively.
   */
  private readonly blockedDomainsCache = new Set<string>();
  private readonly blockedMxHostsCache = new Set<string>();
  private readonly blockedMxIpsCache = new Set<string>();
  private readonly allowedDomainsCache = new Set<string>();

  /**
   * Phase 5F-A: temporary-restriction RAM cache, keyed `subjectType:hash`.
   * Activity is ALWAYS judged by `expiresAt > now` at read time — an entry
   * whose expiry has passed can never enforce a restriction, so expiry
   * correctness never depends on cache maintenance. Cache misses always
   * fall through to SQLite, so restrictions created by other store
   * instances stay visible; `refreshCaches()` re-syncs the map wholesale.
   * Negative lookups are never cached.
   */
  private readonly temporaryRestrictionsCache = new Map<string, TemporaryRestrictionRecord>();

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

  /* Phase 5C: domain intelligence. The upsert uses named parameters —
   * ~28 values are referenced in both the INSERT and the UPDATE arm, and
   * positional placeholders would require error-prone value duplication. */
  private stmtUpsertIntelligence!: Database.Statement;
  private stmtSelectIntelligence!: Database.Statement;
  private stmtDeleteIntelligence!: Database.Statement;
  private stmtUpdateIntelligenceMeta!: Database.Statement;
  private stmtSelectExpiredIntelligence!: Database.Statement;
  private stmtSelectStaleIntelligence!: Database.Statement;
  private stmtPurgeExpiredIntelligence!: Database.Statement;
  private stmtCountIntelligence!: Database.Statement;
  private stmtCountIntelligenceByStatus!: Database.Statement;
  private stmtCountIntelligenceWithAsn!: Database.Statement;
  private stmtCountExpiredIntelligence!: Database.Statement;
  /* Phase 5C: intelligence source registry + sync history. */
  private stmtInsertIntelligenceSource!: Database.Statement;
  private stmtSelectIntelligenceSource!: Database.Statement;
  private stmtSelectAllIntelligenceSources!: Database.Statement;
  private stmtUpdateIntelligenceSourceEnabled!: Database.Statement;
  private stmtUpdateIntelligenceSourceSyncStats!: Database.Statement;
  private stmtDeleteIntelligenceSource!: Database.Statement;
  private stmtInsertIntelligenceSourceSync!: Database.Statement;
  private stmtSelectIntelligenceSourceSyncs!: Database.Statement;
  private stmtCountIntelligenceSources!: Database.Statement;
  private stmtCountEnabledIntelligenceSources!: Database.Statement;
  private stmtCountIntelligenceSourceSyncs!: Database.Statement;

  /* Phase 5F-A: temporary restrictions. */
  private stmtInsertTemporaryRestriction!: Database.Statement;
  private stmtExpireRestrictionsBySubject!: Database.Statement;
  private stmtSelectDueRestrictions!: Database.Statement;
  private stmtDeactivateRestrictionByRowid!: Database.Statement;
  private stmtSelectActiveRestriction!: Database.Statement;
  private stmtSelectRestrictionByRowid!: Database.Statement;
  private stmtSelectAllActiveRestrictions!: Database.Statement;

  /* Phase 5F-C: internal velocity observations (EX-16). The record upserts
   * bind the dedup period as the fourth/fifth parameter (verified: bound
   * parameters work inside ON CONFLICT ... DO UPDATE ... WHERE). */
  private stmtInsertVelocityDomainObservation!: Database.Statement;
  private stmtInsertVelocityMxIpObservation!: Database.Statement;
  private stmtSelectDomainVelocityCount!: Database.Statement;
  private stmtSelectMxIpVelocityCounts!: Database.Statement;
  private stmtPurgeVelocityDomainObservations!: Database.Statement;
  private stmtPurgeVelocityMxIpObservations!: Database.Statement;

  /* Phase 6B: provenance-aware intelligence evidence ledger (§8.17). */
  private stmtInsertSourceSnapshot!: Database.Statement;
  private stmtInsertFailedSourceSnapshot!: Database.Statement;
  private stmtDeactivateSourceSnapshots!: Database.Statement;
  private stmtSelectActiveSourceSnapshot!: Database.Statement;
  private stmtSelectLatestSourceSnapshot!: Database.Statement;
  private stmtListSourceSnapshots!: Database.Statement;
  private stmtInsertSourceEvidence!: Database.Statement;
  private stmtRefreshSourceEvidence!: Database.Statement;
  private stmtWithdrawSourceEvidence!: Database.Statement;
  private stmtSelectCurrentSourceEvidenceRow!: Database.Statement;
  private stmtSelectCurrentSourceEvidenceHostnames!: Database.Statement;
  private stmtCountCurrentSourceEvidence!: Database.Statement;
  private stmtSelectSourceEvidenceByHostname!: Database.Statement;
  private stmtSelectCurrentSourceEvidence!: Database.Statement;
  /* Phase 6D: read-only reconciliation queries (no evidence mutation). */
  private stmtSelectSourceSnapshotById!: Database.Statement;
  private stmtSelectAllSourceEvidenceHostnames!: Database.Statement;
  /* Phase 6G: bounded exact-hostname evidence projection. Statements are
   * cached per source-ID arity only (the values are always bound); this is
   * a prepared-statement cache, never a data/result cache. */
  private readonly sourceEvidenceLookupStatements = new Map<number, Database.Statement>();

  /* Phase 6C: DESS-owned candidate-domain assessments (§8.18). */
  private stmtInsertDomainAssessment!: Database.Statement;
  private stmtSelectDomainAssessment!: Database.Statement;
  private stmtListDomainAssessmentsByHostname!: Database.Statement;
  private stmtSelectLatestDomainAssessment!: Database.Statement;
  private stmtSelectLatestSuccessfulDomainAssessment!: Database.Statement;
  private stmtCountDomainAssessments!: Database.Statement;
  private stmtCountSuccessfulDomainAssessments!: Database.Statement;
  private stmtListAssessedHostnames!: Database.Statement;

  /* Phase 6I: resumable assessment campaigns (§8.25). */
  private stmtInsertAssessmentCampaign!: Database.Statement;
  private stmtInsertAssessmentCampaignItem!: Database.Statement;
  private stmtInsertManifestAssessmentCampaign: Database.Statement | null = null;
  private stmtInsertManifestAssessmentCampaignItem: Database.Statement | null = null;
  private stmtSelectAssessmentCampaign!: Database.Statement;
  private stmtSelectAssessmentCampaignByManifest: Database.Statement | null = null;
  private stmtUpdateAssessmentCampaignRunning!: Database.Statement;
  private stmtUpdateAssessmentCampaignPaused!: Database.Statement;
  private stmtUpdateAssessmentCampaignCompleted!: Database.Statement;
  private stmtUpdateAssessmentCampaignFailed!: Database.Statement;
  private stmtTouchAssessmentCampaign!: Database.Statement;
  private stmtNoteAssessmentCampaignFailure!: Database.Statement;
  private stmtIncrementCampaignRetryGeneration!: Database.Statement;
  private stmtSelectAssessmentCampaignItem!: Database.Statement;
  private stmtListAssessmentCampaignItems!: Database.Statement;
  private stmtSelectNextAssessmentCampaignItem!: Database.Statement;
  private stmtClaimAssessmentCampaignItem!: Database.Statement;
  private stmtCompleteAssessmentCampaignItem!: Database.Statement;
  private stmtSkipAssessmentCampaignItem!: Database.Statement;
  private stmtFailAssessmentCampaignItem!: Database.Statement;
  private stmtExhaustAssessmentCampaignItem!: Database.Statement;
  private stmtRecoverExpiredCampaignClaims!: Database.Statement;
  private stmtResetFailedCampaignItems!: Database.Statement;
  private stmtCampaignItemStatusCounts!: Database.Statement;
  private stmtCampaignActiveLeases!: Database.Statement;
  private stmtCampaignExpiredLeases!: Database.Statement;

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
    if (opts.maintenance !== undefined && typeof opts.maintenance !== 'boolean') {
      throw new TypeError(`${LOG_TAG} maintenance must be a boolean`);
    }
    this.intelligenceTtl = mergeIntelligenceTtl(opts.intelligenceTtl);
    this.readOnly = opts.readonly === true;

    this.databasePath = resolve(opts.databasePath ?? DEFAULT_DATABASE_PATH);
    this.schemaPath = resolve(opts.schemaPath ?? DEFAULT_SCHEMA_PATH);
    this.seedPath = resolve(opts.seedPath ?? DEFAULT_SEED_PATH);
    this.retentionDays = opts.retentionDays;
    this.retentionIntervalMs = opts.retentionIntervalMs;

    let db: Database.Database | undefined;
    try {
      if (this.readOnly) {
        if (!existsSync(this.databasePath)) {
          throw new Error(`read-only database does not exist: "${this.databasePath}"`);
        }
        db = new Database(this.databasePath, { readonly: true, fileMustExist: true });
        db.pragma('foreign_keys = ON');
        db.pragma(`busy_timeout = ${BUSY_TIMEOUT_MS}`);
      } else {
        prepareDatabaseParent(this.databasePath);
        db = new Database(this.databasePath);
        const journalMode = db.pragma('journal_mode = WAL', { simple: true });
        if (journalMode !== 'wal') {
          console.warn(`${LOG_TAG} WAL journal mode unavailable (got "${String(journalMode)}"); continuing`);
        }
        db.pragma('synchronous = NORMAL');
        db.pragma('foreign_keys = ON');
        db.pragma(`busy_timeout = ${BUSY_TIMEOUT_MS}`);
        db.exec(readFileSync(this.schemaPath, 'utf8'));
        migrateTemporaryRestrictionsSchema(db);
        migrateAssessmentCampaignManifestSchema(db);
      }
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

      if (!this.readOnly) {
        // Blueprint §5 item 11: seed blocked_domains when the table is empty.
        // A missing/empty/comments-only seed file is a clean no-op (OD-03).
        if (opts.autoSeedIfEmpty && this.countRows(this.stmtCountBlockedDomains) === 0) {
          this.seedDomains();
        }

        // Blueprint §14 item 5: run an initial retention sweep at open.
        // Phase 6I: campaign execution opts out so it can never purge audit
        // logs or velocity observations as an unrelated side effect.
        if (opts.maintenance !== false) {
          this.purgeExpiredLogs(this.retentionDays);
          // Phase 5F-C: bounded initial sweep of expired velocity observations
          // (same rationale; correctness never depends on either sweep).
          this.purgeExpiredVelocityObservations();
          this.startRetentionTimer();
        }
      }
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

  /** true when this connection was opened for dry-run/status reads only. */
  public isReadOnly(): boolean {
    return this.readOnly;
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
    this.sourceEvidenceLookupStatements.clear();
    this.db.close();
  }

  private assertOpen(): void {
    if (this.closed) throw new Error(`${LOG_TAG} LocalStore is closed`);
  }

  private assertWritable(): void {
    this.assertOpen();
    if (this.readOnly) throw new Error(`${LOG_TAG} LocalStore is read-only`);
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
    /* Phase 5F-A: reload the restriction cache from disk — `refreshCaches()`
     * picks up restrictions created or expired by other store instances.
     * Only rows that are active AND unexpired (expires_at > now) are loaded;
     * activity continues to be judged against the clock at read time. */
    this.temporaryRestrictionsCache.clear();
    const liveRestrictions = this.stmtSelectAllActiveRestrictions.all(Date.now(), -1) as TemporaryRestrictionRow[];
    for (const row of liveRestrictions) {
      const record = mapRestrictionRow(row);
      this.temporaryRestrictionsCache.set(restrictionCacheKey(record.subjectType, record.subjectHash), record);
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
  /* Phase 5F-A: automated temporary restrictions (§8.11)              */
  /* ---------------------------------------------------------------- */

  /**
   * Creates a score-based temporary restriction whose duration is DERIVED
   * from the validated FINAL risk score (Phase 5F-B §8.12 tiers: 70–79 ⇒ 7d,
   * 80–89 ⇒ 14d, 90–99 ⇒ 30d, 100 ⇒ 90d; below 70 throws — the approved
   * policy floor). The duration is never caller-supplied and not
   * configurable, which structurally guarantees the expiry always reflects
   * the final score. The persisted outcome category is 'SUSPICIOUS': every
   * score-based restriction IS the SUSPICIOUS outcome (a
   * CONFIRMED_DISPOSABLE classification never creates a restriction — its
   * block policy is unapproved). Guarantees:
   *   - ALL input validation happens BEFORE the transaction opens;
   *   - a lazy subject sweep runs INSIDE the transaction, so an
   *     expired-but-unswept row can never block creation;
   *   - duplicate-active prevention is enforced by the partial unique
   *     index `idx_temp_restrictions_active_subject` — a database
   *     invariant, safe under concurrency and across instances; on a
   *     lost cross-instance race the pre-existing active row is returned
   *     with created=false (one bounded retry);
   *   - the RAM cache is updated only AFTER a successful commit, so a
   *     failed transaction can never leave RAM and disk inconsistent;
   *   - never touches the four EX-21 operator lists (permanent blocks
   *     and the allowlist are untouched by temporary restrictions).
   */
  public createTemporaryRestriction(input: CreateTemporaryRestrictionInput): CreateTemporaryRestrictionResult {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} input must be an object`);
    }
    const subjectType = requireSubjectType(input.subjectType);
    const { hash, label } = requireRestrictionSubject(subjectType, input.subject);
    const reasonCodes = requireStringArray(input.reasonCodes, 'reasonCodes');
    if (reasonCodes.length === 0) {
      throw new Error(`${LOG_TAG} reasonCodes must contain at least one code`);
    }
    for (const code of reasonCodes) {
      if (code.trim().length === 0) throw new Error(`${LOG_TAG} reasonCodes must not contain empty entries`);
      if (code.length > 128) throw new Error(`${LOG_TAG} reasonCodes entries must not exceed 128 characters`);
    }
    if (!Number.isInteger(input.riskScore) || input.riskScore < 0 || input.riskScore > 100) {
      throw new Error(`${LOG_TAG} riskScore must be an integer in the 0–100 range`);
    }
    if (!Number.isInteger(input.riskThreshold) || input.riskThreshold <= 0) {
      throw new Error(`${LOG_TAG} riskThreshold must be a positive integer`);
    }
    const policyVersion = requireNonEmptyString(input.policyVersion, 'policyVersion', 64);
    const evidenceDigest = requireEvidenceDigest(input.evidenceDigest);
    const createdAt = resolveNow(input.now, 'now override');
    /* Phase 5F-B: the duration is DERIVED from the validated FINAL risk
     * score — never caller-supplied (which structurally guarantees that the
     * expiry always reflects the final score) and throws below the approved
     * 70-point floor. Every score-based restriction IS 'SUSPICIOUS'. */
    const durationMs = restrictionDurationForScore(input.riskScore);
    const restrictionOutcome: VerificationOutcomeCategory = 'SUSPICIOUS';
    const expiresAt = createdAt + durationMs;
    const reasonCodesJson = JSON.stringify(reasonCodes);
    const key = restrictionCacheKey(subjectType, hash);

    const attemptCreation = this.db.transaction((): { created: boolean; row: TemporaryRestrictionRow } => {
      /* Lazy sweep for THIS subject: due active rows become inactive first,
       * so the partial unique index never blocks a legitimately fresh
       * restriction behind an expired one. */
      this.stmtExpireRestrictionsBySubject.run(subjectType, hash, createdAt);
      const existing = this.stmtSelectActiveRestriction.get(subjectType, hash) as
        | TemporaryRestrictionRow
        | undefined;
      if (existing !== undefined) {
        return { created: false, row: existing };
      }
      const result = this.stmtInsertTemporaryRestriction.run(
        subjectType,
        hash,
        label,
        reasonCodesJson,
        input.riskScore,
        input.riskThreshold,
        policyVersion,
        evidenceDigest,
        createdAt,
        expiresAt,
        durationMs,
        restrictionOutcome,
      );
      const inserted = this.stmtSelectRestrictionByRowid.get(result.lastInsertRowid) as TemporaryRestrictionRow;
      return { created: true, row: inserted };
    });

    let outcome: { created: boolean; row: TemporaryRestrictionRow };
    try {
      outcome = attemptCreation();
    } catch (error) {
      /* Cross-instance race: another creator committed an active row between
       * our sweep and our insert. One bounded retry — the sweep inside the
       * retry expires the conflicting row if it is actually due, otherwise
       * the select returns the genuine active row. Any further conflict
       * propagates (it cannot be resolved conservatively here). */
      if (!isUniqueConstraintError(error)) throw error;
      outcome = attemptCreation();
    }

    const record = mapRestrictionRow(outcome.row);
    this.temporaryRestrictionsCache.set(key, record); // cache only after commit
    return { created: outcome.created, restriction: record };
  }

  /**
   * Hot-path lookup: the active (unexpired) restriction for a subject, or
   * null. Activity is judged by `expiresAt > now` — never by the stored
   * active flag alone — so an expired row can never enforce a restriction
   * regardless of cache or sweep state. Cache hits answer without SQLite;
   * misses consult SQLite (so other instances' creations stay visible);
   * negative results are never cached.
   */
  public findActiveRestriction(
    subjectType: TemporaryRestrictionSubjectType,
    subject: string,
    options: { now?: number } = {},
  ): TemporaryRestrictionRecord | null {
    this.assertOpen();
    const type = requireSubjectType(subjectType);
    if (typeof subject !== 'string' || subject.trim().length === 0) {
      throw new Error(`${LOG_TAG} subject must be a non-empty string`);
    }
    const now = resolveNow(options.now, 'now override');
    /* Same subject identity derivation as creation (domain scope is
     * normalized before hashing) so lookups always match stored rows. */
    const { hash } = requireRestrictionSubject(type, subject);
    const key = restrictionCacheKey(type, hash);

    const cached = this.temporaryRestrictionsCache.get(key);
    if (cached !== undefined) {
      if (cached.expiresAt > now) return cached;
      this.temporaryRestrictionsCache.delete(key); // housekeeping; answer below is already null
      return null;
    }

    const row = this.stmtSelectActiveRestriction.get(type, hash) as TemporaryRestrictionRow | undefined;
    if (row === undefined) return null;
    const record = mapRestrictionRow(row);
    if (record.expiresAt <= now) {
      /* Expired but not yet swept: inactive for every caller (the creation
       * path sweeps it before any fresh insert). No write happens here —
       * the hot path must not take a write lock per verification. */
      return null;
    }
    this.temporaryRestrictionsCache.set(key, record);
    return record;
  }

  /**
   * Explicit maintenance: deactivates every active row whose expiry has
   * passed (active=1 AND expires_at <= now) and evicts them from the RAM
   * cache after the commit. Expiry CORRECTNESS never depends on this call
   * (all readers judge by expiresAt); it exists to reclaim the partial
   * unique index and keep the table tidy. Expired rows are not deleted —
   * they linger as an audit trail until a future retention policy (open).
   *
   * @returns the number of rows deactivated.
   */
  public expireDueRestrictions(options: { now?: number; limit?: number } = {}): number {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const limit = this.resolveScanLimit(options.limit);
    const sweep = this.db.transaction(() => {
      const due = this.stmtSelectDueRestrictions.all(now, limit) as Array<{
        id: number;
        subject_type: string;
        subject_hash: string;
      }>;
      for (const row of due) {
        this.stmtDeactivateRestrictionByRowid.run(row.id);
      }
      return due;
    });
    const due = sweep(); // throws → full rollback
    /* Cache eviction AFTER a successful commit. */
    for (const row of due) {
      this.temporaryRestrictionsCache.delete(
        restrictionCacheKey(requireSubjectType(row.subject_type), row.subject_hash),
      );
    }
    return due.length;
  }

  /**
   * Currently active (active=1 AND expires_at > now) restrictions, oldest
   * first. Read-only, local; expiry is judged against the clock.
   */
  public listActiveTemporaryRestrictions(options: { now?: number; limit?: number } = {}): TemporaryRestrictionRecord[] {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const limit = this.resolveScanLimit(options.limit);
    const rows = this.stmtSelectAllActiveRestrictions.all(now, limit) as TemporaryRestrictionRow[];
    return rows.map(mapRestrictionRow);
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
   * Loads the CURATED bootstrap seed list into blocked_domains.
   *
   * Behavior:
   *   - a missing file returns `{ fileFound: false, …zeros }` — a clear
   *     result, never a crash of the storage engine;
   *   - UTF-8 BOM, LF/CRLF/CR line endings, blank lines and '#' comment
   *     lines are handled;
   *   - entries are canonicalized with the SAME exact-hostname validator as
   *     the intelligence importer; emails are REJECTED (never mined for their
   *     domain), as are URLs, IP literals, wildcards, public suffixes and
   *     malformed hostnames. They are only counted — never logged raw;
   *   - duplicates within the file are counted and skipped;
   *   - valid unique entries are inserted in ONE transaction with
   *     INSERT OR IGNORE, so pre-existing rows keep their original source
   *     and added_at ("preserve existing records") — an empty or changed
   *     file can NEVER delete an approved permanent seed;
   *   - RAM caches are refreshed after a successful commit.
   *
   * This loader is intentionally separate from the flexible operator-input
   * parser: arbitrary operator lists must never become permanent seeds.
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

    // UTF-8 BOM (a byte-order mark is not part of the first domain).
    if (raw.charCodeAt(0) === 0xfeff) raw = raw.slice(1);

    const lines = raw.split(/\r\n|\n|\r/);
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
      const candidate = validateSeedDomainEntry(trimmed);
      if (candidate === null) {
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
        this.purgeExpiredVelocityObservations();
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
  /* Phase 5F-C: internal velocity observations (EX-16, §8.13)         */
  /* ---------------------------------------------------------------- */

  /*
   * Storage for DESS's own verification-submission history. These are
   * OBSERVATIONS of submissions — never claims of confirmed signups — and
   * the email address is NEVER persisted: only its SHA-256 hash (the
   * documented subject-hash convention shared with temporary_restrictions).
   * Domains/IPs are stored plainly because the rest of the schema already
   * treats them as infrastructure facts (blocked_domains, verification_logs).
   *
   * Dedup identity: (email_hash, domain) for domain observations and
   * (email_hash, domain, ip) for MX-IP observations — enforced by the unique
   * indexes, so concurrent creators across store instances can never count
   * one submission twice. The 24 h sliding dedup period is enforced by the
   * record statements' atomic upserts; the windows, thresholds and retention
   * live in VELOCITY_POLICY (../engine/velocity-policy), the single source
   * of truth (§8.13).
   *
   * Each record method is a single committed statement: the observation is
   * durable before it can be counted, and a failed persistence attempt
   * throws (the caller decides) — a failed write is never reported as a
   * recorded event.
   */

  /**
   * Records one domain-submission observation for EX-16 domain velocity.
   *
   * @returns `counted: true` exactly when the observation advanced the
   * distinct-submission history (fresh submission, or a repeat whose 24 h
   * dedup period had fully elapsed); `false` for a suppressed duplicate.
   */
  public recordDomainVelocityObservation(input: {
    subject: string;
    domain: string;
    observedAt?: number;
  }): { counted: boolean } {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} input must be an object`);
    }
    const subject = requireNonEmptyString(input.subject, 'subject', 320);
    const domain = requireDomain(input.domain, 'domain');
    const observedAt = resolveNow(input.observedAt, 'observedAt');
    const result = this.stmtInsertVelocityDomainObservation.run(hashSubject(subject), domain, observedAt, VELOCITY_POLICY.dedupWindowMs);
    return { counted: result.changes === 1 };
  }

  /**
   * Records one MX-IP observation for EX-16 MX-IP velocity. The IP is the
   * primary mail-routing IP already resolved by the DNS-intelligence policy
   * (A-fallback semantics preserved upstream); no observation may be recorded
   * without a valid routing IP — this method rejects anything that is not
   * one (hostnames, zone-scoped addresses), and every textual spelling of
   * the same address canonicalizes to exactly one stored key.
   *
   * @returns `counted: true` exactly when the observation advanced the
   * distinct-submission history (same rule as the domain recorder).
   */
  public recordMxIpVelocityObservation(input: {
    subject: string;
    domain: string;
    ip: string;
    observedAt?: number;
  }): { counted: boolean } {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} input must be an object`);
    }
    const subject = requireNonEmptyString(input.subject, 'subject', 320);
    const domain = requireDomain(input.domain, 'domain');
    const ip = canonicalizeIp(input.ip, 'ip');
    const observedAt = resolveNow(input.observedAt, 'observedAt');
    const result = this.stmtInsertVelocityMxIpObservation.run(hashSubject(subject), domain, ip, observedAt, VELOCITY_POLICY.dedupWindowMs);
    return { counted: result.changes === 1 };
  }

  /**
   * Counts the DISTINCT normalized email subjects observed for one domain
   * inside a rolling window. Window boundary: an observation exactly
   * `windowMs` old is EXCLUDED (`observed_at > now - windowMs`) — the same
   * conservative strict convention as restriction-expiry comparisons. The
   * cutoff filter makes the result correct regardless of cleanup state.
   */
  public getDomainVelocityCount(input: { domain: string; windowMs: number; now?: number }): number {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} input must be an object`);
    }
    const domain = requireDomain(input.domain, 'domain');
    if (!Number.isInteger(input.windowMs) || input.windowMs <= 0) {
      throw new Error(`${LOG_TAG} windowMs must be a positive integer (milliseconds)`);
    }
    const now = resolveNow(input.now, 'now');
    const row = this.stmtSelectDomainVelocityCount.get(domain, now - input.windowMs) as { n: number };
    return row.n;
  }

  /**
   * Counts, in ONE query over the same snapshot, the DISTINCT normalized
   * email subjects AND the DISTINCT domains observed behind one primary
   * routing IP inside a rolling window (both MX-IP trigger conditions are
   * independent measurements of the same window). Same cutoff convention
   * as {@link getDomainVelocityCount}.
   */
  public getMxIpVelocityCounts(input: { ip: string; windowMs: number; now?: number }): {
    distinctEmails: number;
    distinctDomains: number;
  } {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} input must be an object`);
    }
    const ip = canonicalizeIp(input.ip, 'ip');
    if (!Number.isInteger(input.windowMs) || input.windowMs <= 0) {
      throw new Error(`${LOG_TAG} windowMs must be a positive integer (milliseconds)`);
    }
    const now = resolveNow(input.now, 'now');
    const row = this.stmtSelectMxIpVelocityCounts.get(ip, now - input.windowMs) as {
      distinct_emails: number;
      distinct_domains: number;
    };
    return { distinctEmails: row.distinct_emails, distinctDomains: row.distinct_domains };
  }

  /**
   * Deletes velocity observations older than the 24 h retention period
   * (VELOCITY_POLICY.retentionMs). Bounded, runs from the open sweep and
   * the retention timer — never per request. Correctness never relies on
   * this: a row old enough to purge is outside every (much shorter) window
   * anyway, and every window query filters by its own cutoff.
   *
   * @returns the number of deleted rows per table.
   */
  public purgeExpiredVelocityObservations(options: { now?: number } = {}): { domain: number; mxIp: number } {
    this.assertOpen();
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError(`${LOG_TAG} options must be an object`);
    }
    const now = resolveNow(options.now, 'now');
    const cutoff = now - VELOCITY_POLICY.retentionMs;
    const domain = this.stmtPurgeVelocityDomainObservations.run(cutoff).changes;
    const mxIp = this.stmtPurgeVelocityMxIpObservations.run(cutoff).changes;
    return { domain, mxIp };
  }

  /* ---------------------------------------------------------------- */
  /* Phase 5C: domain intelligence (database-first storage)            */
  /* ---------------------------------------------------------------- */

  /** Read-only copy of the active intelligence TTL policy. */
  public getIntelligenceTtlConfig(): IntelligenceTtlConfig {
    this.assertOpen();
    return { ...this.intelligenceTtl };
  }

  /**
   * Persists one inspection result under the Phase 5C merge rules (§5):
   *
   *   - dnsStatus 'ok'          → replace every DNS column, mark the record
   *                               fresh, clear the error state, stamp
   *                               last_successful_check_at;
   *   - dnsStatus 'degraded'    → per-section merge: sections that are
   *                               definitive in the NEW result replace their
   *                               columns and receive a new section expiry;
   *                               unknown sections keep the stored
   *                               last-known-good columns AND their old
   *                               expiry, so a degraded refresh can never
   *                               make expired data look fresh (expires_at
   *                               = min of all known section expiries);
   *   - dnsStatus 'unavailable' → data columns untouched; only refresh
   *                               bookkeeping changes (status, error,
   *                               counters). New rows become immediately
   *                               refresh-eligible (expires_at = now).
   *
   * Section gates (a tri-state boolean or query status is non-null ⇒ the
   * query was definitive): hasMx/hasARecord/hasSpf/hasDmarc; the primary-MX
   * IP section is definitive when primaryMxIpStatus ∈ {ok, nodata,
   * nxdomain}. A stored primary IP belongs to its stored primary host: when
   * a degraded merge changes the host and the new IP resolution is
   * indeterminate, the old IP is cleared instead of preserved so it can
   * never be attributed to the wrong mail host.
   *
   * ASN columns update ONLY on a real hit (asnDatabaseAvailable &&
   * asnNumber !== null) and are preserved otherwise; a stored
   * asn_database_available = 1 with asn_number IS NULL encodes "ASN
   * database was available but the IP was not found" (never fabricated).
   * check_count increments on EVERY attempt; first_seen_at/created_at are
   * preserved; risk_score/classification are owned by
   * updateDomainIntelligence() and are never touched here.
   *
   * The whole merge runs in ONE transaction (read → merge → upsert →
   * re-read): concurrent callers serialize on the synchronous connection
   * and any failure rolls back completely. Intelligence tables share no RAM
   * cache with the four hot-path Sets (§10) — lookups read SQLite directly.
   */
  public saveDomainIntelligence(
    inspection: DnsInspectionResult,
    options: SaveIntelligenceOptions = {},
  ): DomainIntelligenceRecord {
    this.assertOpen();
    if (inspection === null || typeof inspection !== 'object') {
      throw new TypeError(`${LOG_TAG} inspection must be a DnsInspectionResult object`);
    }
    const now = resolveNow(options.now, 'now override');
    const domain = requireDomain(inspection.domain, 'domain');
    const dnsStatus = requireDnsStatus(inspection.dnsStatus);

    /* ---- validate + normalize the inspection boundary ---------------- */
    const errors = requireStringArray(inspection.errors, 'errors');
    const hasMx = requireTriState(inspection.hasMx, 'hasMx');
    const hasARecord = requireTriState(inspection.hasARecord, 'hasARecord');
    const hasSpf = requireTriState(inspection.hasSpf, 'hasSpf');
    const hasDmarc = requireTriState(inspection.hasDmarc, 'hasDmarc');
    const nullMx = requireTriState(inspection.nullMx, 'nullMx');
    if (hasMx !== null && nullMx === null) {
      throw new Error(`${LOG_TAG} nullMx must be non-null whenever hasMx is definitive`);
    }
    if (dnsStatus === 'ok' && (hasMx === null || hasARecord === null || hasSpf === null || hasDmarc === null)) {
      throw new Error(`${LOG_TAG} an 'ok' inspection must carry definitive hasMx/hasARecord/hasSpf/hasDmarc values`);
    }
    if (dnsStatus === 'degraded' && hasMx === null && hasARecord === null && hasSpf === null && hasDmarc === null) {
      throw new Error(`${LOG_TAG} a 'degraded' inspection must carry at least one definitive DNS section`);
    }
    const usedFallback = requireStrictBoolean(inspection.usedARecordFallback, 'usedARecordFallback');
    const mxRecords = requireMxRecordList(inspection.mxRecords);
    const mxHosts = requireHostnameList(inspection.mxHosts, 'mxHosts');
    const primaryMxHost = inspection.primaryMxHost == null ? null : requireHostname(inspection.primaryMxHost, 'primary MX host');
    const primaryMxIps = requireIpList(inspection.primaryMxIps, 'primaryMxIps');
    const primaryMxIp = inspection.primaryMxIp == null ? null : requireIp(inspection.primaryMxIp, 'primary MX IP');
    const primaryMxIpStatus = requireQueryStatusOrNull(inspection.primaryMxIpStatus, 'primaryMxIpStatus');
    const asnAvailable = requireStrictBoolean(inspection.asnDatabaseAvailable, 'asnDatabaseAvailable');
    const asnNumber = normalizeAsnNumber(inspection.asnNumber);
    const asnOrg = asnNumber === null ? null : normalizeAsnOrg(inspection.asnOrg);
    const asnBuildEpoch =
      inspection.asnDatabaseBuildEpoch == null
        ? null
        : requireNonNegativeInteger(inspection.asnDatabaseBuildEpoch, 'asnDatabaseBuildEpoch');
    const asnHit = asnAvailable && asnNumber !== null;
    const primaryIpKnown = primaryMxIpStatus !== null && DEFINITIVE_QUERY_STATUSES.has(primaryMxIpStatus);
    const mxKnown = hasMx !== null;
    const aKnown = hasARecord !== null;
    const spfKnown = hasSpf !== null;
    const dmarcKnown = hasDmarc !== null;

    const ttl = this.intelligenceTtl;
    const newExpiry = { mx: now + ttl.mxMs, a: now + ttl.aMs, spf: now + ttl.spfMs, dmarc: now + ttl.dmarcMs };
    const overallExpiry = now + ttl.overallMs;
    const asnExpiryNew = now + ttl.asnMs;
    const errorText = errors.length > 0 ? truncateErrorText(errors.join(' | ')) : null;

    const save = this.db.transaction((): IntelligenceRow => {
      const existing = this.stmtSelectIntelligence.get(domain) as IntelligenceRow | undefined;
      const oldSections = parseSectionExpiriesJson(existing?.section_expiries ?? null);

      /* Defaults below mean "preserve whatever is stored" — each branch
       * overwrites only what its rules allow. */
      let mxRecordsOut = parseMxRecordsJson(existing?.mx_records ?? null);
      let mxHostsOut = parseStringArrayJson(existing?.mx_hosts ?? null);
      let primaryMxHostOut = existing?.primary_mx_host ?? null;
      let primaryMxIpOut = existing?.primary_mx_ip ?? null;
      let primaryMxIpsOut = parseStringArrayJson(existing?.primary_mx_ips ?? null);
      let hasMxOut = triToBool(existing?.has_mx);
      let hasARecordOut = triToBool(existing?.has_a_record);
      let nullMxOut = triToBool(existing?.null_mx);
      let usedFallbackOut = existing?.used_a_record_fallback === 1;
      let hasSpfOut = triToBool(existing?.has_spf);
      let hasDmarcOut = triToBool(existing?.has_dmarc);
      let sectionExpiriesOut: SectionExpiries = { ...oldSections };

      let asnAvailableOut = existing?.asn_database_available === 1;
      let asnNumberOut = existing?.asn_number ?? null;
      let asnOrgOut = existing?.asn_org ?? null;
      let asnEpochOut = existing?.asn_db_build_epoch ?? null;
      let asnExpiresAtOut = existing?.asn_expires_at ?? null;

      let lastSuccessfulOut = existing?.last_successful_check_at ?? null;
      let lastErrorOut = existing?.last_error ?? null;
      let lastErrorAtOut = existing?.last_error_at ?? null;
      let expiresAtOut: number;
      let storedStatus: StoredIntelligenceStatus;

      if (dnsStatus === 'ok') {
        /* Replace-all: the inspection is fully definitive. */
        mxRecordsOut = mxRecords;
        mxHostsOut = mxHosts;
        primaryMxHostOut = primaryMxHost;
        primaryMxIpOut = primaryMxIp;
        primaryMxIpsOut = primaryMxIps;
        hasMxOut = hasMx;
        hasARecordOut = hasARecord;
        nullMxOut = nullMx;
        usedFallbackOut = usedFallback;
        hasSpfOut = hasSpf;
        hasDmarcOut = hasDmarc;
        sectionExpiriesOut = { mx: newExpiry.mx, a: newExpiry.a, spf: newExpiry.spf, dmarc: newExpiry.dmarc };
        expiresAtOut = Math.min(overallExpiry, newExpiry.mx, newExpiry.a, newExpiry.spf, newExpiry.dmarc);
        asnAvailableOut = asnAvailable;
        if (asnHit) {
          asnNumberOut = asnNumber;
          asnOrgOut = asnOrg;
          asnEpochOut = asnBuildEpoch;
          asnExpiresAtOut = asnExpiryNew;
        }
        lastSuccessfulOut = now;
        lastErrorOut = null;
        lastErrorAtOut = null;
        storedStatus = 'fresh';
      } else if (dnsStatus === 'degraded') {
        /* Per-section merge: definitive sections update (with a new
         * expiry), unknown sections keep their stored columns AND expiry. */
        if (mxKnown) {
          const oldPrimaryHost = primaryMxHostOut;
          mxRecordsOut = mxRecords;
          mxHostsOut = mxHosts;
          primaryMxHostOut = primaryMxHost;
          nullMxOut = nullMx;
          hasMxOut = hasMx;
          usedFallbackOut = usedFallback;
          sectionExpiriesOut.mx = newExpiry.mx;
          if (primaryIpKnown) {
            primaryMxIpOut = primaryMxIp;
            primaryMxIpsOut = primaryMxIps;
          } else if (primaryMxHost === null || primaryMxHost !== oldPrimaryHost) {
            /* No new answer and the mail host changed: the stored IP would
             * be attributed to the wrong host — clear it. */
            primaryMxIpOut = null;
            primaryMxIpsOut = [];
          }
        }
        if (aKnown) {
          hasARecordOut = hasARecord;
          sectionExpiriesOut.a = newExpiry.a;
        }
        if (spfKnown) {
          hasSpfOut = hasSpf;
          sectionExpiriesOut.spf = newExpiry.spf;
        }
        if (dmarcKnown) {
          hasDmarcOut = hasDmarc;
          sectionExpiriesOut.dmarc = newExpiry.dmarc;
        }
        const knownExpiries: number[] = [];
        for (const key of ['mx', 'a', 'spf', 'dmarc'] as const) {
          const value = sectionExpiriesOut[key];
          if (value !== undefined) knownExpiries.push(value);
        }
        expiresAtOut = Math.min(overallExpiry, ...knownExpiries);
        asnAvailableOut = asnAvailable;
        if (asnHit) {
          asnNumberOut = asnNumber;
          asnOrgOut = asnOrg;
          asnEpochOut = asnBuildEpoch;
          asnExpiresAtOut = asnExpiryNew;
        }
        if (errorText !== null) {
          lastErrorOut = errorText;
          lastErrorAtOut = now;
        }
        storedStatus = 'degraded';
      } else {
        /* 'unavailable': the refresh failed — never destroy last-known-good
         * data, never invent freshness. */
        expiresAtOut = existing?.expires_at ?? now;
        if (errorText !== null) {
          lastErrorOut = errorText;
          lastErrorAtOut = now;
        }
        storedStatus = 'unavailable';
      }

      this.stmtUpsertIntelligence.run({
        domain,
        mx_records: mxRecordsOut.length > 0 ? JSON.stringify(mxRecordsOut) : null,
        mx_hosts: mxHostsOut.length > 0 ? JSON.stringify(mxHostsOut) : null,
        primary_mx_host: primaryMxHostOut,
        primary_mx_ip: primaryMxIpOut,
        primary_mx_ips: primaryMxIpsOut.length > 0 ? JSON.stringify(primaryMxIpsOut) : null,
        has_mx: boolToTri(hasMxOut),
        has_a_record: boolToTri(hasARecordOut),
        used_a_record_fallback: usedFallbackOut ? 1 : 0,
        null_mx: boolToTri(nullMxOut),
        has_spf: boolToTri(hasSpfOut),
        has_dmarc: boolToTri(hasDmarcOut),
        asn_database_available: asnAvailableOut ? 1 : 0,
        asn_number: asnNumberOut,
        asn_org: asnOrgOut,
        asn_db_build_epoch: asnEpochOut,
        dns_status: dnsStatus,
        intelligence_status: storedStatus,
        section_expiries:
          Object.keys(orderedSectionExpiries(sectionExpiriesOut)).length > 0
            ? JSON.stringify(orderedSectionExpiries(sectionExpiriesOut))
            : null,
        first_seen_at: now,
        last_checked_at: now,
        expires_at: expiresAtOut,
        asn_expires_at: asnExpiresAtOut,
        last_successful_check_at: lastSuccessfulOut,
        last_error_at: lastErrorAtOut,
        last_error: lastErrorOut,
        created_at: now,
        updated_at: now,
      });
      const saved = this.stmtSelectIntelligence.get(domain) as IntelligenceRow | undefined;
      if (saved === undefined) {
        throw new Error(`${LOG_TAG} intelligence upsert did not persist "${domain}"`);
      }
      return saved;
    });

    return mapIntelligenceRow(save());
  }

  /**
   * Database-first lookup (§4). Purely local: no DNS, HTTP or SMTP traffic
   * can occur here — the method only reads SQLite and computes the state.
   *
   * State precedence: UNAVAILABLE (no usable data) > STALE (expires_at
   * passed) > DEGRADED (fresh data, last refresh degraded) > FRESH; a
   * missing row is NEVER_CHECKED. A row whose last refresh was
   * 'unavailable' but that still holds usable, unexpired last-known-good
   * data reports FRESH until its data expires — the failed attempt remains
   * visible via dnsStatus/lastError/lastErrorAt, so a failed refresh never
   * triggers extra DNS traffic before the data's own validity ends
   * (rationale: DESS_DECISIONS.md §8.7).
   */
  public getDomainIntelligence(domain: string, options: SaveIntelligenceOptions = {}): IntelligenceLookup {
    this.assertOpen();
    const key = domainLookupKey(domain);
    if (key === null) throw new Error(`${LOG_TAG} invalid domain: ${JSON.stringify(domain)}`);
    const now = resolveNow(options.now, 'now override');
    const row = this.stmtSelectIntelligence.get(key) as IntelligenceRow | undefined;
    if (row === undefined) {
      return {
        found: false,
        intelligence: null,
        freshness: 'NEVER_CHECKED',
        status: 'NEVER_CHECKED',
        expiresAt: null,
        lastCheckedAt: null,
        shouldRefresh: true,
        asnSectionExpired: false,
      };
    }
    const computed = this.computeIntelligenceState(row, now);
    return {
      found: true,
      intelligence: mapIntelligenceRow(row),
      freshness: computed.state,
      status: computed.state,
      expiresAt: row.expires_at,
      lastCheckedAt: row.last_checked_at,
      shouldRefresh: computed.state !== 'FRESH',
      asnSectionExpired: computed.asnSectionExpired,
    };
  }

  /** Lookup-state computation (see getDomainIntelligence for precedence). */
  private computeIntelligenceState(
    row: IntelligenceRow,
    now: number,
  ): { state: DomainIntelligenceState; asnSectionExpired: boolean } {
    const usable =
      row.has_mx !== null ||
      row.has_a_record !== null ||
      row.has_spf !== null ||
      row.has_dmarc !== null ||
      row.asn_number !== null;
    const asnSectionExpired = row.asn_expires_at !== null && row.asn_expires_at <= now;
    let state: DomainIntelligenceState;
    if (!usable) {
      state = 'UNAVAILABLE';
    } else if (row.expires_at <= now) {
      state = 'STALE';
    } else if (row.intelligence_status === 'degraded') {
      state = 'DEGRADED';
    } else {
      state = 'FRESH';
    }
    return { state, asnSectionExpired };
  }

  /**
   * Explicit, non-DNS metadata update (§5): risk score / classification
   * only. These fields are operator- or pipeline-owned and are never
   * written by saveDomainIntelligence(), keeping intelligence, scoring and
   * operator-managed decisions distinct (§7). Timestamps and check
   * bookkeeping are untouched apart from updated_at.
   *
   * @returns the updated record, or null when the domain has no row.
   */
  public updateDomainIntelligence(
    domain: string,
    patch: IntelligencePatch,
    options: SaveIntelligenceOptions = {},
  ): DomainIntelligenceRecord | null {
    this.assertOpen();
    const key = requireDomain(domain, 'domain');
    if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new TypeError(`${LOG_TAG} patch must be an object`);
    }
    for (const field of Object.keys(patch)) {
      if (field !== 'riskScore' && field !== 'classification') {
        throw new Error(`${LOG_TAG} unknown patch field "${field}" (supported: riskScore, classification)`);
      }
    }
    if (patch.riskScore === undefined && patch.classification === undefined) {
      throw new Error(`${LOG_TAG} patch must set at least one field (riskScore, classification)`);
    }
    const now = resolveNow(options.now, 'now override');
    const row = this.stmtSelectIntelligence.get(key) as IntelligenceRow | undefined;
    if (row === undefined) return null;
    const riskScore = patch.riskScore === undefined ? row.risk_score : normalizeRiskScore(patch.riskScore);
    const classification =
      patch.classification === undefined ? row.classification : normalizeClassification(patch.classification);
    this.stmtUpdateIntelligenceMeta.run({ domain: key, riskScore, classification, now });
    const updated = this.stmtSelectIntelligence.get(key) as IntelligenceRow;
    return mapIntelligenceRow(updated);
  }

  /**
   * Refresh seam for the verification pipeline (§11): FRESH records are
   * short-circuited (rule A — no repeated DNS/ASN inspection); anything
   * else runs the injected inspection callback and persists the outcome
   * with saveDomainIntelligence(). NO transaction is held across the
   * awaited inspection — the callback may perform network work while the
   * storage layer stays local-only and synchronous.
   *
   * Phase 5F in-flight coordination point (§11): deduplicating concurrent
   * inspections for the same domain belongs in the PIPELINE (a
   * Map<domain, Promise> around this call), not in the store — the store
   * is synchronous, concurrent upserts for the same domain are already
   * safe (single transaction; check_count counts every attempt), and one
   * domain's refresh must never block unrelated domains.
   *
   * @param inspect network-capable callback (e.g. dns-intel inspectDomain).
   * @param options.force skip the FRESH short-circuit — used when
   *        asnSectionExpired is true but the DNS sections are still fresh.
   *        Inspection failures PROPAGATE: a thrown error is not a DNS
   *        outcome and is never recorded as intelligence.
   */
  public async refreshDomainIntelligence(
    domain: string,
    inspect: (domain: string) => Promise<DnsInspectionResult>,
    options: SaveIntelligenceOptions & { force?: boolean } = {},
  ): Promise<DomainIntelligenceRecord> {
    this.assertOpen();
    const key = requireDomain(domain, 'domain');
    if (typeof inspect !== 'function') throw new TypeError(`${LOG_TAG} inspect must be a function`);
    const now = resolveNow(options.now, 'now override');
    if (options.force !== true) {
      /* Rule: unforced refresh short-circuits whenever the record is FRESH —
       * even when asnSectionExpired is true. ASN freshness is a caller-side
       * concern (the seam): a caller that needs current ASN data passes
       * force: true (see JSDoc). */
      const row = this.stmtSelectIntelligence.get(key) as IntelligenceRow | undefined;
      if (row !== undefined) {
        const computed = this.computeIntelligenceState(row, now);
        if (computed.state === 'FRESH') {
          return mapIntelligenceRow(row);
        }
      }
    }
    const result = await inspect(key);
    return this.saveDomainIntelligence(result, { now: options.now });
  }

  /**
   * Domains whose cached data has expired (expires_at <= now) — the full
   * time-based refresh population, ordered oldest-expiry first. Includes
   * rows with no usable data (e.g. domains whose inspections keep failing);
   * getStaleDomains() restricts to rows that still hold last-known-good
   * data. Local-only, no side effects.
   */
  public getExpiredDomains(options: IntelligenceScanOptions = {}): string[] {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const limit = this.resolveScanLimit(options.limit);
    return (this.stmtSelectExpiredIntelligence.all(now, limit) as Array<{ domain: string }>).map(
      (row) => row.domain,
    );
  }

  /**
   * Expired rows that still hold usable last-known-good data — the strict
   * STALE definition ("previously collected information exists but its
   * validity period has expired"). A subset of getExpiredDomains().
   */
  public getStaleDomains(options: IntelligenceScanOptions = {}): string[] {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const limit = this.resolveScanLimit(options.limit);
    return (this.stmtSelectStaleIntelligence.all(now, limit) as Array<{ domain: string }>).map(
      (row) => row.domain,
    );
  }

  /** Removes one intelligence record entirely (operator action).
   * @returns true when a row was deleted. */
  public deleteDomainIntelligence(domain: string): boolean {
    this.assertOpen();
    const key = domainLookupKey(domain);
    if (key === null) return false;
    return this.stmtDeleteIntelligence.run(key).changes === 1;
  }

  /**
   * Deletes intelligence rows whose data expired MORE THAN graceMs ago
   * (default 30 days). This bounds storage growth: recently expired rows
   * stay available as refresh candidates, and useful intelligence is never
   * dropped merely because a verification log expired (§9). Explicitly
   * callable maintenance — it is deliberately NOT wired into the daily
   * retention timer, which remains verification-log-only.
   *
   * @returns the number of rows deleted.
   */
  public purgeDomainIntelligence(options: PurgeIntelligenceOptions = {}): number {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const graceMs = options.graceMs ?? DEFAULT_PURGE_GRACE_MS;
    if (!Number.isFinite(graceMs) || graceMs < 0) {
      throw new Error(`${LOG_TAG} graceMs must be a finite non-negative number`);
    }
    return this.stmtPurgeExpiredIntelligence.run(now - graceMs).changes;
  }

  private resolveScanLimit(input: number | undefined): number {
    if (input === undefined) return -1; // SQLite LIMIT -1 ⇒ no limit
    if (!Number.isInteger(input) || input < 0) {
      throw new Error(`${LOG_TAG} limit must be a non-negative integer`);
    }
    return input;
  }

  /* ---------------------------------------------------------------- */
  /* Phase 5C: intelligence source registry (§8)                       */
  /* ---------------------------------------------------------------- */

  /**
   * Registers a threat-intelligence source. METADATA ONLY — no providers,
   * URLs or seed data are invented by DESS (OD-02/OD-03 stay open); the
   * actual fetching/sync belongs to the later list-updater phase.
   *
   * @returns true when newly registered; false when sourceId already exists
   *          (the existing registration is preserved untouched).
   */
  public registerIntelligenceSource(spec: IntelligenceSourceSpec): boolean {
    this.assertOpen();
    if (spec === null || typeof spec !== 'object') {
      throw new TypeError(`${LOG_TAG} spec must be an object`);
    }
    const sourceId = requireNonEmptyString(spec.sourceId, 'sourceId', 128);
    const sourceName = requireNonEmptyString(spec.sourceName, 'sourceName', 255);
    const sourceUrl = spec.sourceUrl == null ? null : requireNonEmptyString(spec.sourceUrl, 'sourceUrl', 2048);
    const sourceType = requireNonEmptyString(spec.sourceType, 'sourceType', 64);
    const enabled = spec.enabled === undefined ? true : requireStrictBoolean(spec.enabled, 'enabled');
    const trustLevel =
      spec.trustLevel === undefined ? 'unverified' : requireNonEmptyString(spec.trustLevel, 'trustLevel', 32);
    const license =
      spec.licenseInformation == null
        ? null
        : requireNonEmptyString(spec.licenseInformation, 'licenseInformation', 512);
    const now = Date.now();
    const result = this.stmtInsertIntelligenceSource.run(
      sourceId,
      sourceName,
      sourceUrl,
      sourceType,
      enabled ? 1 : 0,
      trustLevel,
      license,
      now,
      now,
    );
    return result.changes === 1;
  }

  /**
   * Activates or deactivates a registered source.
   * @returns true when the source exists; false otherwise.
   */
  public setIntelligenceSourceEnabled(sourceId: string, enabled: boolean): boolean {
    this.assertOpen();
    const id = requireNonEmptyString(sourceId, 'sourceId', 128);
    const on = requireStrictBoolean(enabled, 'enabled');
    const result = this.stmtUpdateIntelligenceSourceEnabled.run(on ? 1 : 0, on ? 'active' : 'disabled', Date.now(), id);
    return result.changes === 1;
  }

  /**
   * Records one synchronization attempt: a history row plus cumulative
   * registry counters, in ONE transaction (§8). The registry's
   * imported/rejected counts are running totals; per-attempt numbers live
   * in the history. Failures update last_attempted_at and keep
   * last_successful_sync_at untouched (COALESCE).
   *
   * @returns true when recorded; false when the sourceId is unknown.
   */
  public recordIntelligenceSourceSync(
    sourceId: string,
    outcome: IntelligenceSourceSyncOutcome,
    options: SaveIntelligenceOptions = {},
  ): boolean {
    this.assertOpen();
    const id = requireNonEmptyString(sourceId, 'sourceId', 128);
    if (outcome === null || typeof outcome !== 'object') {
      throw new TypeError(`${LOG_TAG} outcome must be an object`);
    }
    const now = resolveNow(options.now, 'now override');
    const successful = requireStrictBoolean(outcome.successful, 'successful');
    const imported = outcome.importedCount === undefined ? 0 : requireNonNegativeInteger(outcome.importedCount, 'importedCount');
    const rejected = outcome.rejectedCount === undefined ? 0 : requireNonNegativeInteger(outcome.rejectedCount, 'rejectedCount');
    const syncStatus = requireNonEmptyString(outcome.syncStatus, 'syncStatus', 64);
    const error =
      outcome.error == null ? null : truncateErrorText(requireNonEmptyString(outcome.error, 'error', MAX_ERROR_TEXT_LENGTH));
    const existing = this.stmtSelectIntelligenceSource.get(id);
    if (existing === undefined) return false;
    const apply = this.db.transaction(() => {
      this.stmtUpdateIntelligenceSourceSyncStats.run(now, successful ? now : null, imported, rejected, now, id);
      this.stmtInsertIntelligenceSourceSync.run(id, now, successful ? 1 : 0, imported, rejected, syncStatus, error);
    });
    apply();
    return true;
  }

  /** One registered source, or null when unknown. */
  public getIntelligenceSource(sourceId: string): IntelligenceSourceRecord | null {
    this.assertOpen();
    const id = requireNonEmptyString(sourceId, 'sourceId', 128);
    const row = this.stmtSelectIntelligenceSource.get(id) as IntelligenceSourceRow | undefined;
    return row === undefined ? null : mapSourceRow(row);
  }

  /** All registered sources ordered by source_id. */
  public listIntelligenceSources(): IntelligenceSourceRecord[] {
    this.assertOpen();
    return (this.stmtSelectAllIntelligenceSources.all() as IntelligenceSourceRow[]).map(mapSourceRow);
  }

  /**
   * Removes a source registration. Sync history rows are intentionally
   * KEPT (audit trail) — they reference the removed source_id.
   * @returns true when a row was deleted.
   */
  public removeIntelligenceSource(sourceId: string): boolean {
    this.assertOpen();
    const id = requireNonEmptyString(sourceId, 'sourceId', 128);
    return this.stmtDeleteIntelligenceSource.run(id).changes === 1;
  }

  /**
   * Synchronization history for one source, newest attempt first (audit
   * only; no network activity is triggered here).
   */
  public getIntelligenceSourceSyncHistory(sourceId: string, limit = 50): IntelligenceSourceSyncRecord[] {
    this.assertOpen();
    const id = requireNonEmptyString(sourceId, 'sourceId', 128);
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new Error(`${LOG_TAG} limit must be a positive integer`);
    }
    return (this.stmtSelectIntelligenceSourceSyncs.all(id, limit) as IntelligenceSourceSyncRow[]).map(mapSyncRow);
  }

  /* ---------------------------------------------------------------- */
  /* Phase 5C: additive bulk imports (§7)                              */
  /* ---------------------------------------------------------------- */

  /**
   * Shared bulk-insert core: entries that fail normalization are COUNTED
   * (invalid), never written; valid entries are deduplicated (in-batch
   * repeats count as `duplicates`; already-persisted rows count as
   * `alreadyPresent` and are preserved untouched); everything runs in ONE
   * transaction. The caller reloads the RAM caches only after a successful
   * commit — a failed transaction can never leave RAM and disk
   * inconsistent (§10).
   */
  private bulkInsertEntries(
    entries: readonly unknown[],
    normalize: (entry: unknown) => string | null,
    run: (key: string) => { changes: number },
  ): BulkInsertStats {
    if (!Array.isArray(entries)) throw new TypeError(`${LOG_TAG} entries must be an array`);
    const stats: BulkInsertStats = {
      provided: entries.length,
      valid: 0,
      invalid: 0,
      duplicates: 0,
      alreadyPresent: 0,
      inserted: 0,
    };
    const seen = new Set<string>();
    const apply = this.db.transaction(() => {
      for (const entry of entries) {
        const key = normalize(entry);
        if (key === null) {
          stats.invalid += 1;
          continue;
        }
        stats.valid += 1;
        if (seen.has(key)) {
          stats.duplicates += 1;
          continue;
        }
        seen.add(key);
        if (run(key).changes === 1) stats.inserted += 1;
        else stats.alreadyPresent += 1;
      }
    });
    apply();
    return stats;
  }

  /**
   * Bulk-imports exact domains into the persistent blocklist (§7A). Rows
   * already present keep their original source; existing single-add/remove/
   * check APIs and their transactional guarantees are unchanged.
   */
  public addBlockedDomains(entries: readonly unknown[], source: string): BulkInsertStats {
    this.assertOpen();
    const src = requireSource(source);
    const addedAt = Date.now();
    const stats = this.bulkInsertEntries(entries, normalizeDomainEntry, (key) =>
      this.stmtInsertBlockedDomain.run(key, src, addedAt),
    );
    this.reloadCachesFromDb();
    return stats;
  }

  /**
   * Bulk-imports exact MX hostnames (§7B) — same validation rule as
   * addBlockedMxHost (registrable-domain shape, ≥2 labels).
   */
  public addBlockedMxHosts(entries: readonly unknown[], source: string): BulkInsertStats {
    this.assertOpen();
    const src = requireSource(source);
    const addedAt = Date.now();
    const stats = this.bulkInsertEntries(entries, normalizeDomainEntry, (key) =>
      this.stmtInsertBlockedMxHost.run(key, src, addedAt),
    );
    this.reloadCachesFromDb();
    return stats;
  }

  /**
   * Bulk-imports exact MX IP addresses (§7C) — same validation rule as
   * addBlockedMxIp (no ASN metadata is invented by the bulk path).
   */
  public addBlockedMxIps(entries: readonly unknown[], source: string): BulkInsertStats {
    this.assertOpen();
    const src = requireSource(source);
    const addedAt = Date.now();
    const stats = this.bulkInsertEntries(entries, normalizeIpEntry, (key) =>
      this.stmtInsertBlockedMxIp.run(key, null, null, src, addedAt),
    );
    this.reloadCachesFromDb();
    return stats;
  }

  /**
   * Bulk-imports exact domains into the operator allowlist (§7D). Allowlist
   * entries are operator-managed (the table has no source column);
   * precedence behavior is unchanged.
   */
  public addAllowedDomains(entries: readonly unknown[], notes?: string | null): BulkInsertStats {
    this.assertOpen();
    const note = normalizeNotes(notes);
    const addedAt = Date.now();
    const stats = this.bulkInsertEntries(entries, normalizeDomainEntry, (key) =>
      this.stmtInsertAllowedDomain.run(key, note, addedAt),
    );
    this.reloadCachesFromDb();
    return stats;
  }

  /* ---------------------------------------------------------------- */
  /* Phase 5C: maintenance (§9)                                        */
  /* ---------------------------------------------------------------- */

  /**
   * Maintenance snapshot (§9): intelligence counts, blocklist/allowlist
   * counts, source + sync statistics, audit-log size and basic SQLite file
   * facts. Extends — never replaces — getStats(). Explicitly callable;
   * nothing here runs on the verification hot path.
   */
  public getMaintenanceStatistics(options: IntelligenceScanOptions = {}): MaintenanceStatistics {
    this.assertOpen();
    const now = resolveNow(options.now, 'now override');
    const byStatusRows = this.stmtCountIntelligenceByStatus.all() as Array<{ status: string; n: number }>;
    const byStatus = new Map(byStatusRows.map((row) => [row.status, row.n]));
    const expiredRow = this.stmtCountExpiredIntelligence.get(now) as { n: number } | undefined;
    const pageCount = this.db.pragma('page_count', { simple: true }) as number;
    const pageSize = this.db.pragma('page_size', { simple: true }) as number;
    const journalMode = this.db.pragma('journal_mode', { simple: true });
    return {
      intelligence: {
        total: this.countRows(this.stmtCountIntelligence),
        fresh: byStatus.get('fresh') ?? 0,
        degraded: byStatus.get('degraded') ?? 0,
        unavailable: byStatus.get('unavailable') ?? 0,
        withAsn: this.countRows(this.stmtCountIntelligenceWithAsn),
        expired: expiredRow?.n ?? 0,
      },
      blocklists: {
        domains: this.countRows(this.stmtCountBlockedDomains),
        mxHosts: this.countRows(this.stmtCountBlockedMxHosts),
        mxIps: this.countRows(this.stmtCountBlockedMxIps),
      },
      allowlist: { domains: this.countRows(this.stmtCountAllowedDomains) },
      sources: {
        total: this.countRows(this.stmtCountIntelligenceSources),
        enabled: this.countRows(this.stmtCountEnabledIntelligenceSources),
      },
      syncHistory: { total: this.countRows(this.stmtCountIntelligenceSourceSyncs) },
      verificationLogs: this.countRows(this.stmtCountVerificationLogs),
      database: { bytes: pageCount * pageSize, journalMode: String(journalMode) },
    };
  }

  /**
   * Full SQLite integrity check (PRAGMA integrity_check). Suitable for
   * scheduled maintenance; deliberately NOT run during normal operation.
   */
  public integrityCheck(): IntegrityCheckResult {
    this.assertOpen();
    const rows = this.db.pragma('integrity_check') as Array<{ integrity_check: string }>;
    const messages = rows.map((row) => String(row.integrity_check));
    const ok = messages.length === 1 && messages[0] === 'ok';
    return { ok, message: messages.join(' | ') };
  }

  /**
   * Online SQLite backup via better-sqlite3's db.backup() — the SQLite
   * online-backup API, which is WAL-aware: it pages through the live
   * database without requiring writers to pause for the whole copy.
   * Refuses to overwrite the live database file itself.
   *
   * @returns the resolved destination path and the backup size in bytes.
   */
  public async backupDatabase(destinationPath: string): Promise<DatabaseBackupResult> {
    this.assertOpen();
    if (typeof destinationPath !== 'string' || destinationPath.trim().length === 0) {
      throw new TypeError(`${LOG_TAG} destinationPath must be a non-empty string`);
    }
    const destination = resolve(destinationPath.trim());
    if (destination === this.databasePath) {
      throw new Error(`${LOG_TAG} refusing to back up the live database onto itself (${destination})`);
    }
    await this.db.backup(destination);
    const bytes = statSync(destination).size;
    return { destination, bytes };
  }

  /* ---------------------------------------------------------------- */
  /* Internals                                                         */
  /* ---------------------------------------------------------------- */


  /* ---------------------------------------------------------------- */
  /* Phase 6B: provenance-aware intelligence evidence ledger (§8.17)   */
  /*                                                                  */
  /* EVIDENCE ONLY: nothing in this section ever touches the four      */
  /* EX-21 enforcement tables, temporary restrictions, risk scoring,   */
  /* verification outcomes or velocity observations. Withdrawals mark  */
  /* rows absent; they are never block or allow decisions.             */
  /* ---------------------------------------------------------------- */

  /**
   * Records a FAILED ingestion attempt (audit row; never activated, never
   * evidence). Single atomic statement; a failure here propagates to the
   * importer, which reports the unsuccessful result without a ledger row.
   */
  public recordFailedSourceSnapshot(input: FailedSourceSnapshotRecord): void {
    this.assertOpen();
    requireNonNegativeInteger(input.retrievedAt, 'retrievedAt');
    if (typeof input.sourceId !== 'string' || input.sourceId.length === 0) {
      throw new TypeError('[DESS] sourceId must be a non-empty string');
    }
    if (typeof input.snapshotId !== 'string' || input.snapshotId.length === 0) {
      throw new TypeError('[DESS] snapshotId must be a non-empty string');
    }
    if (typeof input.diagnostics !== 'string' || input.diagnostics.length === 0) {
      throw new TypeError('[DESS] diagnostics must be a non-empty sanitized string');
    }
    if (input.artifactSha256 != null && !/^[0-9a-f]{64}$/.test(input.artifactSha256)) {
      throw new TypeError('[DESS] artifactSha256 must be lowercase 64-character hex');
    }
    this.stmtInsertFailedSourceSnapshot.run(
      input.snapshotId,
      input.sourceId,
      input.retrievedAt,
      input.artifactSha256 ?? null,
      input.artifactBytes ?? null,
      input.parsedCount ?? 0,
      input.rejectedCount ?? 0,
      input.sourceGeneratedAt ?? null,
      input.parserVersion ?? null,
      input.importerVersion,
      input.diagnostics,
    );
  }

  /**
   * Persists one validated snapshot and its evidence atomically, then
   * activates it as the source's last-good snapshot.
   *
   * ONE transaction performs, in order:
   *   1. withdrawal marking — current rows whose hostname is absent from the
   *      new snapshot become present_in_current = 0 (history preserved);
   *   2. evidence application — continuing hostnames refresh their current
   *      row (dess_last_observed bumped; first-observed and source-first-seen
   *      preserved), all others become brand-new observation rows;
   *   3. the previous activated snapshot is deactivated;
   *   4. the new snapshot row is inserted with activated = 1.
   * Any failure rolls the whole transaction back: the previous active
   * snapshot and all prior evidence remain exactly as they were, and no
   * partial activation is possible.
   */
  public activateSourceSnapshot(activation: SourceSnapshotActivation): SourceSnapshotActivationResult {
    this.assertOpen();
    requireNonNegativeInteger(activation.retrievedAt, 'retrievedAt');
    requireNonNegativeInteger(activation.observedAt, 'observedAt');
    requireNonNegativeInteger(activation.artifactBytes, 'artifactBytes');
    if (typeof activation.sourceId !== 'string' || activation.sourceId.length === 0) {
      throw new TypeError('[DESS] sourceId must be a non-empty string');
    }
    if (typeof activation.snapshotId !== 'string' || activation.snapshotId.length === 0) {
      throw new TypeError('[DESS] snapshotId must be a non-empty string');
    }
    if (!/^[0-9a-f]{64}$/.test(activation.artifactSha256)) {
      throw new TypeError('[DESS] artifactSha256 must be lowercase 64-character hex');
    }
    if (typeof activation.parserVersion !== 'string' || activation.parserVersion.length === 0) {
      throw new TypeError('[DESS] parserVersion must be a non-empty string');
    }
    if (typeof activation.importerVersion !== 'string' || activation.importerVersion.length === 0) {
      throw new TypeError('[DESS] importerVersion must be a non-empty string');
    }
    if (!EVIDENCE_LINEAGE_STATES.has(activation.lineageState)) {
      throw new TypeError('[DESS] lineageState must be a typed EvidenceLineageState');
    }
    for (const count of [activation.parsedCount, activation.acceptedCount, activation.rejectedCount, activation.duplicateCount] as const) {
      requireNonNegativeInteger(count, 'snapshot entry counts');
    }
    if (activation.entries.length !== activation.acceptedCount) {
      throw new TypeError('[DESS] entries length must equal acceptedCount');
    }
    const seen = new Set<string>();
    for (const entry of activation.entries) {
      if (typeof entry.canonicalHostname !== 'string' || entry.canonicalHostname.length === 0) {
        throw new TypeError('[DESS] evidence entry canonicalHostname must be a non-empty string');
      }
      if (typeof entry.registrableDomain !== 'string' || entry.registrableDomain.length === 0) {
        throw new TypeError('[DESS] evidence entry registrableDomain must be a non-empty string');
      }
      if (!EVIDENCE_ENTRY_KINDS.has(entry.entryKind)) {
        throw new TypeError('[DESS] evidence entry entryKind must be a typed SourceEntryKind');
      }
      if (entry.sourceFirstSeen != null && !Number.isSafeInteger(entry.sourceFirstSeen)) {
        throw new TypeError('[DESS] evidence entry sourceFirstSeen must be an integer or null');
      }
      if (entry.sourceLastSeen != null && !Number.isSafeInteger(entry.sourceLastSeen)) {
        throw new TypeError('[DESS] evidence entry sourceLastSeen must be an integer or null');
      }
      if (entry.providers !== null && entry.providers !== undefined) {
        if (!Array.isArray(entry.providers) || entry.providers.some((p) => typeof p !== 'string' || p.length === 0)) {
          throw new TypeError('[DESS] evidence entry providers must be null or a string[] of non-empty values');
        }
      }
      if (seen.has(entry.canonicalHostname)) {
        throw new TypeError(`[DESS] duplicate evidence entry for canonical hostname "${entry.canonicalHostname}"`);
      }
      seen.add(entry.canonicalHostname);
    }

    const hostnames = new Set(activation.entries.map((entry) => entry.canonicalHostname));
    const apply = this.db.transaction((): SourceSnapshotActivationResult => {
      const removedCount = this.withdrawAbsentSourceEvidence(activation.sourceId, hostnames);
      const applied = this.applySourceEvidenceEntries(activation);
      this.stmtDeactivateSourceSnapshots.run(activation.sourceId);
      this.stmtInsertSourceSnapshot.run(
        activation.snapshotId,
        activation.sourceId,
        activation.retrievedAt,
        activation.artifactSha256,
        activation.artifactBytes,
        activation.parsedCount,
        activation.acceptedCount,
        activation.rejectedCount,
        activation.duplicateCount,
        activation.sourceGeneratedAt ?? null,
        activation.parserVersion,
        activation.importerVersion,
      );
      return { activated: true, removedCount, addedCount: applied.added, continuingCount: applied.continuing };
    });
    return apply();
  }

  /** The source's last-good (validated + activated) snapshot, or null. */
  public getActiveSourceSnapshot(sourceId: string): SourceSnapshotRecord | null {
    this.assertOpen();
    const row = this.stmtSelectActiveSourceSnapshot.get(sourceId) as SourceSnapshotRow | undefined;
    return row ? mapSnapshotRow(row) : null;
  }

  /**
   * Phase 6D read-only lookup: one snapshot by ID, including inactive/failed
   * history. Evidence rows reference their recorded snapshot; callers can
   * preserve retrieval time and artifact hash without rewriting anything.
   */
  public getSourceSnapshot(snapshotId: string): SourceSnapshotRecord | null {
    this.assertOpen();
    if (typeof snapshotId !== 'string' || snapshotId.length === 0) {
      throw new TypeError('[DESS] snapshotId must be a non-empty string');
    }
    const row = this.stmtSelectSourceSnapshotById.get(snapshotId) as SourceSnapshotRow | undefined;
    return row ? mapSnapshotRow(row) : null;
  }

  /** Recent snapshot attempts (any validation state), newest first. */
  public listSourceSnapshots(sourceId: string, limit = 20): SourceSnapshotRecord[] {
    this.assertOpen();
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new TypeError('[DESS] limit must be a positive integer');
    }
    const rows = this.stmtListSourceSnapshots.all(sourceId, limit) as SourceSnapshotRow[];
    return rows.map(mapSnapshotRow);
  }

  /**
   * Feed freshness for one source (§10 — deliberately separate from domain
   * observation times and from source-provided per-domain timestamps):
   *   NEVER_SYNCED — no successful snapshot exists;
   *   DEGRADED     — the most recent attempt failed while a last-good
   *                  snapshot remains available (never replaced or erased);
   *   FRESH        — the last-good snapshot is no older than the window;
   *   STALE        — a last-good snapshot exists but is older than the window.
   */
  public getSourceFreshness(sourceId: string, options: SourceFreshnessQueryOptions = {}): SourceFreshnessSnapshot {
    this.assertOpen();
    const now = options.nowMs ?? Date.now();
    const window = options.freshnessWindowMs ?? DEFAULT_SOURCE_FRESHNESS_WINDOW_MS;
    requireNonNegativeInteger(now, 'nowMs');
    if (!Number.isInteger(window) || window <= 0) {
      throw new TypeError('[DESS] freshnessWindowMs must be a positive integer (milliseconds)');
    }
    const latest = this.stmtSelectLatestSourceSnapshot.get(sourceId) as SourceSnapshotRow | undefined;
    const lastGood = this.stmtSelectActiveSourceSnapshot.get(sourceId) as SourceSnapshotRow | undefined;

    const lastAttemptFailed = latest !== undefined && latest.validation_state === 'failed';
    if (lastGood === undefined) {
      return {
        sourceId,
        state: 'NEVER_SYNCED',
        lastAttemptedAt: latest ? Number(latest.retrieved_at) : null,
        lastSuccessAt: null,
        lastGoodAgeMs: null,
        lastGoodSnapshotId: null,
        lastGoodSha256: null,
        lastAttemptFailed,
      };
    }
    const lastSuccessAt = Number(lastGood.retrieved_at);
    const age = now - lastSuccessAt;
    const state: SourceFreshnessState = lastAttemptFailed
      ? 'DEGRADED'
      : age <= window
        ? 'FRESH'
        : 'STALE';
    return {
      sourceId,
      state,
      lastAttemptedAt: latest ? Number(latest.retrieved_at) : null,
      lastSuccessAt,
      lastGoodAgeMs: age,
      lastGoodSnapshotId: lastGood.snapshot_id,
      lastGoodSha256: lastGood.artifact_sha256,
      lastAttemptFailed,
    };
  }

  /** Count of evidence rows currently marked present for one source. */
  public countCurrentSourceEvidence(sourceId: string): number {
    this.assertOpen();
    const row = this.stmtCountCurrentSourceEvidence.get(sourceId) as { n: number } | undefined;
    return row?.n ?? 0;
  }

  /** Hostnames currently marked present for one source (withdrawal diffing). */
  public listCurrentSourceHostnames(sourceId: string): string[] {
    this.assertOpen();
    const rows = this.stmtSelectCurrentSourceEvidenceHostnames.all(sourceId) as { canonical_hostname: string }[];
    return rows.map((row) => row.canonical_hostname);
  }

  /**
   * Phase 6D read-only hostname listing. `includeWithdrawn = false` returns
   * the current view; `true` returns every distinct hostname ever observed for
   * the source. This is a projection only: no evidence row is modified.
   */
  public listSourceEvidenceHostnames(sourceId: string, includeWithdrawn = false): string[] {
    this.assertOpen();
    if (typeof includeWithdrawn !== 'boolean') {
      throw new TypeError('[DESS] includeWithdrawn must be a boolean');
    }
    if (!includeWithdrawn) return this.listCurrentSourceHostnames(sourceId);
    const rows = this.stmtSelectAllSourceEvidenceHostnames.all(sourceId) as {
      canonical_hostname: string;
    }[];
    return rows.map((row) => row.canonical_hostname);
  }

  /** Current-view (present_in_current = 1) evidence rows for one source. */
  public getCurrentSourceEvidence(sourceId: string): SourceDomainEvidenceRecord[] {
    this.assertOpen();
    const rows = this.stmtSelectCurrentSourceEvidence.all(sourceId) as SourceEvidenceRow[];
    return rows.map(mapEvidenceRow);
  }

  /** ALL historical evidence versions for one hostname (withdrawals included). */
  public getDomainSourceEvidence(hostname: string): SourceDomainEvidenceRecord[] {
    this.assertOpen();
    if (typeof hostname !== 'string' || hostname.length === 0) {
      throw new TypeError('[DESS] hostname must be a non-empty string');
    }
    const rows = this.stmtSelectSourceEvidenceByHostname.all(hostname) as SourceEvidenceRow[];
    return rows.map(mapEvidenceRow);
  }

  /**
   * Phase 6G live-precheck projection: a BOUNDED, indexed exact-hostname
   * lookup restricted to the supplied source IDs. One prepared statement is
   * cached per arity (the source IDs are always bound parameters), so the
   * verification hot path performs no SQL construction and no full-ledger
   * scan. Snapshot freshness/activation is resolved separately by the
   * caller, which compares `snapshotId` with the source's last-good snapshot;
   * this method never widens a hostname and never mutates evidence.
   */
  public getSourceEvidenceForHostname(
    hostname: string,
    sourceIds: readonly string[],
    limit = 64,
  ): SourceDomainEvidenceRecord[] {
    this.assertOpen();
    const canonicalHostname = requireHostname(hostname, 'hostname');
    if (!Array.isArray(sourceIds) || sourceIds.length === 0 || sourceIds.length > 16) {
      throw new TypeError('[DESS] sourceIds must be a non-empty array of at most 16 source IDs');
    }
    for (const sourceId of sourceIds) {
      if (typeof sourceId !== 'string' || sourceId.length === 0) {
        throw new TypeError('[DESS] sourceIds must contain non-empty strings');
      }
    }
    if (!Number.isInteger(limit) || limit <= 0 || limit > 256) {
      throw new TypeError('[DESS] limit must be a positive integer no greater than 256');
    }
    let statement = this.sourceEvidenceLookupStatements.get(sourceIds.length);
    if (statement === undefined) {
      const placeholders = sourceIds.map(() => '?').join(', ');
      statement = this.db.prepare(`
        SELECT rowid AS id, * FROM source_domain_evidence
        WHERE canonical_hostname = ? AND source_id IN (${placeholders})
        ORDER BY present_in_current DESC, dess_first_observed DESC, rowid DESC
        LIMIT ?
      `);
      this.sourceEvidenceLookupStatements.set(sourceIds.length, statement);
    }
    const rows = statement.all(canonicalHostname, ...sourceIds, limit) as SourceEvidenceRow[];
    return rows.map(mapEvidenceRow);
  }

  /* ------------------------------------------------------------------ */
  /* Phase 6C: DESS-owned assessment persistence (§8.18)                 */
  /* ------------------------------------------------------------------ */

  /**
   * Appends ONE terminal DESS-owned assessment. Append-only by design: a
   * reassessment inserts a new row with a new assessmentId and NEVER rewrites
   * history. This method touches ONLY domain_assessments — it cannot mutate
   * source evidence, blocklists, allowlists, restrictions, scoring or
   * verification outcomes.
   */
  public recordDomainAssessment(input: DomainAssessmentRecord): void {
    this.assertWritable();
    this.insertDomainAssessmentRecord(input);
  }

  /**
   * Validation + append for ONE assessment. Shared by the public append-only
   * method and the Phase 6I atomic campaign completion transaction; callers
   * own transaction boundaries. Never updates an existing row.
   */
  private insertDomainAssessmentRecord(input: DomainAssessmentRecord): void {
    this.assertOpen();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} assessment must be an object`);
    }
    const assessmentId = requireNonEmptyString(input.assessmentId, 'assessmentId', 128);
    const canonicalHostname = requireHostname(input.canonicalHostname, 'canonicalHostname');
    const registrableDomain = requireHostname(input.registrableDomain, 'registrableDomain');
    const sourceIds = requireAssessmentStringArray(input.sourceIds, 'sourceIds', 16, 128);
    const operatorOrigin = isOperatorInputOriginSourceIds(sourceIds);
    if (sourceIds.includes(OPERATOR_INPUT_ORIGIN) && !operatorOrigin) {
      throw new Error(
        `${LOG_TAG} ${OPERATOR_INPUT_ORIGIN} must be the only source identity; it cannot be combined with external sources`,
      );
    }
    let sourceSnapshotIds: string[];
    let sourceRefs: SourceAssessmentRef[];
    if (operatorOrigin) {
      // Operator-supplied candidates have NO source snapshot and NO source
      // claim. Fake evidence is rejected rather than accepted and stored.
      if (!Array.isArray(input.sourceSnapshotIds) || input.sourceSnapshotIds.length !== 0) {
        throw new Error(`${LOG_TAG} operator-input assessments must not carry sourceSnapshotIds`);
      }
      if (!Array.isArray(input.sourceRefs) || input.sourceRefs.length !== 0) {
        throw new Error(`${LOG_TAG} operator-input assessments must not carry sourceRefs`);
      }
      sourceSnapshotIds = [];
      sourceRefs = [];
    } else {
      sourceSnapshotIds = requireAssessmentStringArray(input.sourceSnapshotIds, 'sourceSnapshotIds', 16, 128);
      if (!Array.isArray(input.sourceRefs) || input.sourceRefs.length === 0) {
        throw new TypeError(`${LOG_TAG} sourceRefs must be a non-empty array`);
      }
      if (input.sourceRefs.length > 16) {
        throw new Error(`${LOG_TAG} sourceRefs must contain at most 16 entries`);
      }
      sourceRefs = parseSourceAssessmentRefs(JSON.stringify(input.sourceRefs));
    }
    const lineageState = requireEvidenceLineageState(input.lineageState);
    if (operatorOrigin && lineageState !== 'UNKNOWN') {
      throw new Error(`${LOG_TAG} operator-input assessments require lineageState UNKNOWN`);
    }
    const createdAt = requireNonNegativeInteger(input.createdAt, 'createdAt');
    const completedAt = requireNonNegativeInteger(input.completedAt, 'completedAt');
    if (completedAt < createdAt) {
      throw new Error(`${LOG_TAG} completedAt must not precede createdAt`);
    }
    const success = requireStrictBoolean(input.success, 'success');
    const dnsStatus = requireAssessmentDnsStatus(input.dnsStatus);
    const hasMx = requireTriState(input.hasMx, 'hasMx');
    const nullMx = requireTriState(input.nullMx, 'nullMx');
    const usedARecordFallback = requireStrictBoolean(input.usedARecordFallback, 'usedARecordFallback');
    const primaryMxHost = requireNullableHostname(input.primaryMxHost, 'primaryMxHost');
    const primaryMxIp = requireNullableIp(input.primaryMxIp, 'primaryMxIp');
    const hasSpf = requireTriState(input.hasSpf, 'hasSpf');
    const hasDmarc = requireTriState(input.hasDmarc, 'hasDmarc');
    const mxHosts = requireHostnameList(input.mxHosts, 'mxHosts');
    const aRecordIps = requireIpList(input.aRecordIps, 'aRecordIps');
    const asnDatabaseAvailable = requireStrictBoolean(input.asnDatabaseAvailable, 'asnDatabaseAvailable');
    const asnNumber = requireNullableNonNegativeInteger(input.asnNumber, 'asnNumber');
    const asnOrg = requireNullableAssessmentString(input.asnOrg, 'asnOrg', 256);
    const asnDatabaseBuildEpoch = requireNullableNonNegativeInteger(
      input.asnDatabaseBuildEpoch,
      'asnDatabaseBuildEpoch',
    );
    const smtpOptIn = requireStrictBoolean(input.smtpOptIn, 'smtpOptIn');
    const smtpAttempted = requireStrictBoolean(input.smtpAttempted, 'smtpAttempted');
    const smtpStatus = requireNullableAssessmentString(input.smtpStatus, 'smtpStatus', 64);
    const smtpReason = requireNullableAssessmentString(input.smtpReason, 'smtpReason', 128);
    const smtpCode = requireNullableNonNegativeInteger(input.smtpCode, 'smtpCode');
    const smtpReply = requireNullableAssessmentString(input.smtpReply, 'smtpReply', 512);
    const smtpErrorCode = requireNullableAssessmentString(input.smtpErrorCode, 'smtpErrorCode', 64);
    const smtpDurationMs = requireNullableNonNegativeInteger(input.smtpDurationMs, 'smtpDurationMs');
    const smtpCatchAll = requireTriState(input.smtpCatchAll, 'smtpCatchAll');
    const outcomes = requireAssessmentOutcomeList(input.outcomes);
    const componentErrors = requireSanitizedErrorList(input.componentErrors, 'componentErrors');
    const policyVersion = requireNonEmptyString(input.policyVersion, 'policyVersion', 128);
    const implementationVersion = requireNonEmptyString(input.implementationVersion, 'implementationVersion', 128);
    if (input.classificationState !== 'NOT_CLASSIFIED') {
      throw new Error(`${LOG_TAG} assessments cannot persist a classification (only NOT_CLASSIFIED)`);
    }
    const failureCode = requireNullableAssessmentString(input.failureCode, 'failureCode', 128);
    const failureMessage = requireNullableAssessmentString(input.failureMessage, 'failureMessage', 512);

    if (success && outcomes.includes('ASSESSMENT_FAILED')) {
      throw new Error(`${LOG_TAG} a successful assessment cannot carry ASSESSMENT_FAILED`);
    }
    if (!success && !outcomes.includes('ASSESSMENT_FAILED')) {
      throw new Error(`${LOG_TAG} a failed assessment must carry ASSESSMENT_FAILED`);
    }
    if (success && (failureCode !== null || failureMessage !== null)) {
      throw new Error(`${LOG_TAG} a successful assessment cannot persist failure fields`);
    }
    if (!success && (failureCode === null || failureMessage === null)) {
      throw new Error(`${LOG_TAG} a failed assessment requires sanitized failureCode and failureMessage`);
    }
    if (smtpAttempted && !smtpOptIn) {
      throw new Error(`${LOG_TAG} SMTP cannot be attempted without explicit opt-in`);
    }
    if (
      !smtpOptIn &&
      (smtpStatus !== null ||
        smtpReason !== null ||
        smtpCode !== null ||
        smtpReply !== null ||
        smtpErrorCode !== null ||
        smtpDurationMs !== null ||
        smtpCatchAll !== null)
    ) {
      throw new Error(`${LOG_TAG} SMTP result fields require explicit opt-in`);
    }
    if (!smtpAttempted && (smtpCatchAll !== null || smtpDurationMs !== null)) {
      throw new Error(`${LOG_TAG} catch-all evidence requires an actual SMTP attempt`);
    }

    this.stmtInsertDomainAssessment.run(
      assessmentId,
      canonicalHostname,
      registrableDomain,
      JSON.stringify(sourceIds),
      JSON.stringify(sourceSnapshotIds),
      JSON.stringify(sourceRefs),
      lineageState,
      createdAt,
      completedAt,
      success ? 1 : 0,
      dnsStatus,
      triStateToDb(hasMx),
      triStateToDb(nullMx),
      usedARecordFallback ? 1 : 0,
      primaryMxHost,
      primaryMxIp,
      triStateToDb(hasSpf),
      triStateToDb(hasDmarc),
      JSON.stringify(mxHosts),
      JSON.stringify(aRecordIps),
      asnDatabaseAvailable ? 1 : 0,
      asnNumber,
      asnOrg,
      asnDatabaseBuildEpoch,
      smtpOptIn ? 1 : 0,
      smtpAttempted ? 1 : 0,
      smtpStatus,
      smtpReason,
      smtpCode,
      smtpReply,
      smtpErrorCode,
      smtpDurationMs,
      triStateToDb(smtpCatchAll),
      JSON.stringify(outcomes),
      JSON.stringify(componentErrors),
      policyVersion,
      implementationVersion,
      failureCode,
      failureMessage,
    );
  }

  /** One assessment by ID; null when unknown. */
  public getDomainAssessment(assessmentId: string): DomainAssessmentRecord | null {
    this.assertOpen();
    if (typeof assessmentId !== 'string' || assessmentId.length === 0) {
      throw new TypeError(`${LOG_TAG} assessmentId must be a non-empty string`);
    }
    const row = this.stmtSelectDomainAssessment.get(assessmentId) as DomainAssessmentRow | undefined;
    return row ? mapAssessmentRow(row) : null;
  }

  /** Assessment history for one EXACT hostname, newest first (never a parent collapse). */
  public listDomainAssessmentsForHostname(hostname: string, limit = 20): DomainAssessmentRecord[] {
    this.assertOpen();
    const normalized = requireHostname(hostname, 'hostname');
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new TypeError(`${LOG_TAG} limit must be a positive integer`);
    }
    const rows = this.stmtListDomainAssessmentsByHostname.all(normalized, limit) as DomainAssessmentRow[];
    return rows.map(mapAssessmentRow);
  }

  /** The most recent assessment attempt for one exact hostname; null when never assessed. */
  public getLatestDomainAssessment(hostname: string): DomainAssessmentRecord | null {
    this.assertOpen();
    const normalized = requireHostname(hostname, 'hostname');
    const row = this.stmtSelectLatestDomainAssessment.get(normalized) as DomainAssessmentRow | undefined;
    return row ? mapAssessmentRow(row) : null;
  }

  /**
   * Operational freshness of the latest assessment for one exact hostname
   * (§8): FRESH (completed ≤ window), STALE, NEVER_ASSESSED, FAILED (latest
   * attempt failed; prior successful history is reported separately and is
   * never erased). NEVER blocks/allows a user.
   */
  public getDomainAssessmentFreshness(
    hostname: string,
    options: DomainAssessmentQueryOptions = {},
  ): DomainAssessmentFreshness {
    this.assertOpen();
    const normalized = requireHostname(hostname, 'hostname');
    const now = options.nowMs ?? Date.now();
    const window = options.freshnessWindowMs ?? DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS;
    requireNonNegativeInteger(now, 'nowMs');
    if (!Number.isInteger(window) || window <= 0) {
      throw new TypeError(`${LOG_TAG} freshnessWindowMs must be a positive integer (milliseconds)`);
    }
    const latestRow = this.stmtSelectLatestDomainAssessment.get(normalized) as DomainAssessmentRow | undefined;
    const goodRow = this.stmtSelectLatestSuccessfulDomainAssessment.get(normalized) as DomainAssessmentRow | undefined;
    const latest = latestRow ? mapAssessmentRow(latestRow) : null;
    const good = goodRow ? mapAssessmentRow(goodRow) : null;
    const lastGoodAgeMs = good && good.completedAt !== null ? now - good.completedAt : null;

    let state: DomainAssessmentFreshnessState;
    if (latest === null) {
      state = 'NEVER_ASSESSED';
    } else if (!latest.success) {
      state = 'FAILED';
    } else {
      const reference = latest.completedAt ?? good?.completedAt ?? null;
      if (reference === null) state = 'NEVER_ASSESSED';
      else state = now - reference <= window ? 'FRESH' : 'STALE';
    }

    return {
      hostname: normalized,
      state,
      lastAttemptedAt: latest?.createdAt ?? null,
      lastCompletedAt: latest?.completedAt ?? null,
      lastAssessmentId: latest?.assessmentId ?? null,
      lastAssessmentSuccess: latest?.success ?? null,
      lastSuccessfulAssessmentId: good?.assessmentId ?? null,
      lastSuccessfulCompletedAt: good?.completedAt ?? null,
      lastAttemptFailed: latest !== null && !latest.success,
      lastGoodAgeMs,
    };
  }

  /** Aggregate assessment freshness across every assessed hostname (operator view). */
  public getDomainAssessmentStatusSummary(options: DomainAssessmentQueryOptions = {}): DomainAssessmentStatusSummary {
    this.assertOpen();
    const now = options.nowMs ?? Date.now();
    const window = options.freshnessWindowMs ?? DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS;
    requireNonNegativeInteger(now, 'nowMs');
    if (!Number.isInteger(window) || window <= 0) {
      throw new TypeError(`${LOG_TAG} freshnessWindowMs must be a positive integer (milliseconds)`);
    }
    const totalAssessments = this.countRows(this.stmtCountDomainAssessments);
    const successfulAssessments = this.countRows(this.stmtCountSuccessfulDomainAssessments);
    const hostnames = this.stmtListAssessedHostnames.all() as { canonical_hostname: string }[];
    let fresh = 0;
    let stale = 0;
    let failed = 0;
    for (const row of hostnames) {
      const freshness = this.getDomainAssessmentFreshness(row.canonical_hostname, {
        nowMs: now,
        freshnessWindowMs: window,
      });
      if (freshness.state === 'FRESH') fresh += 1;
      else if (freshness.state === 'FAILED') failed += 1;
      else stale += 1;
    }
    return {
      nowMs: now,
      windowMs: window,
      totalAssessments,
      successfulAssessments,
      failedAssessments: totalAssessments - successfulAssessments,
      assessedHostnames: hostnames.length,
      fresh,
      stale,
      failed,
    };
  }

  /**
   * Phase 6L.2 read-only projection: every distinct hostname with at least
   * one persisted assessment attempt (successful or failed), sorted. Used by
   * sample planning to exclude previously assessed subjects without reading
   * or rewriting any assessment row.
   */
  public listAssessedHostnames(): string[] {
    this.assertOpen();
    const rows = this.stmtListAssessedHostnames.all() as { canonical_hostname: string }[];
    return rows.map((row) => row.canonical_hostname);
  }

  /* ------------------------------------------------------------------ */
  /* Phase 6I: resumable assessment campaigns (§8.25)                    */
  /* ------------------------------------------------------------------ */

  /**
   * Creates a campaign and FREEZES every candidate checkpoint in ONE
   * transaction. The campaign commits before any assessment starts; later
   * source syncs or operator-file edits cannot change it. Candidate
   * provenance is copied verbatim (operator input keeps its explicit origin
   * marker and empty snapshot/ref arrays).
   */
  public createAssessmentCampaign(input: CreateAssessmentCampaignInput): AssessmentCampaignRecord {
    this.assertWritable();
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} campaign input must be an object`);
    }
    const campaignId = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const origin = requireCampaignOrigin(input.origin);
    const now = resolveNow(input.nowMs, 'nowMs');
    if (!Array.isArray(input.candidates) || input.candidates.length === 0) {
      throw new Error(`${LOG_TAG} a campaign requires at least one frozen candidate`);
    }
    if (input.candidates.length > MAX_CAMPAIGN_ITEMS) {
      throw new Error(`${LOG_TAG} a campaign must not contain more than ${MAX_CAMPAIGN_ITEMS} candidates`);
    }
    const availableCount = requireNonNegativeInteger(input.availableCount, 'availableCount');
    const selectionLimit = input.selectionLimit === null
      ? null
      : requirePositiveInteger(input.selectionLimit, 'selectionLimit');
    const forceReassess = requireStrictBoolean(input.forceReassess, 'forceReassess');
    const inputFileSha256 = requireNullableSha256(input.inputFileSha256 ?? null, 'inputFileSha256');
    if (origin === 'OPERATOR_INPUT' && inputFileSha256 === null) {
      throw new Error(`${LOG_TAG} operator-input campaigns require the input file SHA-256`);
    }
    if (origin === 'SOURCE_SNAPSHOT' && inputFileSha256 !== null) {
      throw new Error(`${LOG_TAG} source-snapshot campaigns must not carry an input file hash`);
    }

    const normalized = input.candidates
      .map((candidate) => normalizeCampaignCandidate(candidate, origin))
      .sort((a, b) => (a.canonicalHostname < b.canonicalHostname ? -1 : a.canonicalHostname > b.canonicalHostname ? 1 : 0));

    const seen = new Set<string>();
    for (const candidate of normalized) {
      if (seen.has(candidate.canonicalHostname)) {
        throw new Error(`${LOG_TAG} campaign candidates must be unique by exact hostname`);
      }
      seen.add(candidate.canonicalHostname);
    }
    const selectedCount = normalized.length;
    if (availableCount < selectedCount) {
      throw new Error(`${LOG_TAG} availableCount must not be smaller than the frozen selection`);
    }
    const truncatedCount = availableCount - selectedCount;
    if (truncatedCount > 0 && selectionLimit === null) {
      throw new Error(`${LOG_TAG} an unbounded --all campaign cannot report truncation`);
    }
    if (truncatedCount > 0 && selectionLimit !== null && selectedCount !== Math.min(availableCount, selectionLimit)) {
      throw new Error(`${LOG_TAG} frozen selection size is inconsistent with the requested selection limit`);
    }

    const sourceIds: string[] = [];
    const sourceSnapshotIds: string[] = [];
    for (const candidate of normalized) {
      for (const sourceId of candidate.sourceIds) {
        if (!sourceIds.includes(sourceId)) sourceIds.push(sourceId);
      }
      for (const snapshotId of candidate.sourceSnapshotIds) {
        if (!sourceSnapshotIds.includes(snapshotId)) sourceSnapshotIds.push(snapshotId);
      }
    }
    if (origin === 'SOURCE_SNAPSHOT' && sourceSnapshotIds.length === 0) {
      throw new Error(`${LOG_TAG} source-snapshot campaigns require frozen snapshot identities`);
    }

    const create = this.db.transaction(() => {
      this.stmtInsertAssessmentCampaign.run(
        campaignId,
        origin,
        'READY',
        JSON.stringify(sourceIds),
        JSON.stringify(sourceSnapshotIds),
        inputFileSha256,
        selectionLimit,
        availableCount,
        selectedCount,
        truncatedCount,
        forceReassess ? 1 : 0,
        0,
        now,
        null,
        null,
        null,
        now,
        null,
      );
      normalized.forEach((candidate, position) => {
        this.stmtInsertAssessmentCampaignItem.run(
          campaignId,
          candidate.canonicalHostname,
          position,
          candidate.registrableDomain,
          origin,
          JSON.stringify(candidate.sourceIds),
          JSON.stringify(candidate.sourceSnapshotIds),
          JSON.stringify(candidate.sourceRefs),
          candidate.lineageState,
          'PENDING',
          0,
          null,
          null,
          null,
          null,
          null,
          null,
          now,
          now,
          null,
        );
      });
    });
    create();
    return this.getAssessmentCampaign(campaignId)!;
  }

  /** Manifest-bound campaign lookup by exact-byte SHA-256 (idempotency key). */
  public getAssessmentCampaignByManifestSha256(
    manifestSha256: string,
  ): AssessmentCampaignRecord | null {
    this.assertOpen();
    const hash = requireSha256(manifestSha256, 'manifestSha256');
    if (this.stmtSelectAssessmentCampaignByManifest === null) return null;
    const row = this.stmtSelectAssessmentCampaignByManifest.get(hash) as
      | AssessmentCampaignRow
      | undefined;
    return row ? mapCampaignRow(row) : null;
  }

  /**
   * Phase 6M.2: materialize ONE frozen manifest as a READY, non-executing
   * campaign with exactly `manifest.expectedCount` PENDING items in a single
   * transaction. The partial unique index on `manifest_sha256` is the
   * database-enforced idempotency boundary: a repeat returns the committed
   * campaign (after verifying every manifest/candidate field) and a concurrent
   * duplicate loses the race without creating a second campaign.
   */
  public createManifestAssessmentCampaign(
    input: CreateManifestAssessmentCampaignInput,
  ): CreateManifestAssessmentCampaignResult {
    this.assertWritable();
    if (
      this.stmtInsertManifestAssessmentCampaign === null ||
      this.stmtInsertManifestAssessmentCampaignItem === null
    ) {
      throw new Error(`${LOG_TAG} manifest campaign schema migration is unavailable`);
    }
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new TypeError(`${LOG_TAG} manifest campaign input must be an object`);
    }
    const campaignId = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const manifest = normalizeManifestIdentity(input.manifest);
    const now = resolveNow(input.nowMs, 'nowMs');
    if (!Array.isArray(input.candidates) || input.candidates.length !== manifest.expectedCount) {
      throw new Error(
        `${LOG_TAG} manifest campaign requires exactly ${manifest.expectedCount} frozen candidates`,
      );
    }
    if (input.candidates.length > MAX_CAMPAIGN_ITEMS) {
      throw new Error(`${LOG_TAG} a campaign must not contain more than ${MAX_CAMPAIGN_ITEMS} candidates`);
    }
    const availableCount = requireNonNegativeInteger(input.availableCount, 'availableCount');
    const selectionLimit = requirePositiveInteger(input.selectionLimit, 'selectionLimit');
    if (selectionLimit !== manifest.expectedCount) {
      throw new Error(`${LOG_TAG} manifest selectionLimit must equal the expected sample count`);
    }
    if (availableCount < manifest.expectedCount) {
      throw new Error(`${LOG_TAG} availableCount must not be smaller than the frozen sample`);
    }

    const normalized = input.candidates
      .map((candidate) => {
        const item = normalizeCampaignCandidate(candidate, 'SOURCE_SNAPSHOT');
        const subjectKind = requireManifestSubjectKind(item.subjectKind);
        const evidenceRef = requireManifestEvidenceRef(item.evidenceRef);
        if (
          item.sourceIds.length !== 1 ||
          item.sourceIds[0] !== manifest.sourceId ||
          item.sourceSnapshotIds.length !== 1 ||
          item.sourceSnapshotIds[0] !== manifest.snapshotId
        ) {
          throw new Error(`${LOG_TAG} manifest campaign item provenance does not match its manifest`);
        }
        if (
          item.sourceRefs.length !== 1 ||
          item.sourceRefs[0].sourceId !== manifest.sourceId ||
          item.sourceRefs[0].snapshotId !== manifest.snapshotId ||
          item.sourceRefs[0].artifactSha256 !== manifest.artifactSha256
        ) {
          throw new Error(`${LOG_TAG} manifest campaign source reference does not match its manifest`);
        }
        return { ...item, subjectKind, evidenceRef };
      })
      .sort((a, b) => (a.canonicalHostname < b.canonicalHostname ? -1 : a.canonicalHostname > b.canonicalHostname ? 1 : 0));

    const seenHostnames = new Set<string>();
    const seenEvidenceRefs = new Set<string>();
    for (const candidate of normalized) {
      if (seenHostnames.has(candidate.canonicalHostname)) {
        throw new Error(`${LOG_TAG} manifest campaign candidates must be unique by exact hostname`);
      }
      if (seenEvidenceRefs.has(candidate.evidenceRef)) {
        throw new Error(`${LOG_TAG} manifest campaign evidence references must be unique`);
      }
      seenHostnames.add(candidate.canonicalHostname);
      seenEvidenceRefs.add(candidate.evidenceRef);
    }

    const existing = this.getAssessmentCampaignByManifestSha256(manifest.manifestSha256);
    if (existing !== null) {
      this.assertManifestCampaignMatches(
        existing,
        manifest,
        normalized,
        availableCount,
        selectionLimit,
      );
      return { campaign: existing, created: false };
    }

    const insert = this.db.transaction(() => {
      this.stmtInsertManifestAssessmentCampaign!.run(
        campaignId,
        'SOURCE_SNAPSHOT',
        'READY',
        JSON.stringify([manifest.sourceId]),
        JSON.stringify([manifest.snapshotId]),
        null,
        selectionLimit,
        availableCount,
        normalized.length,
        availableCount - normalized.length,
        0,
        0,
        now,
        null,
        null,
        null,
        now,
        null,
        manifest.manifestSha256,
        manifest.manifestFingerprint,
        manifest.schemaVersion,
        manifest.sourceId,
        manifest.snapshotId,
        manifest.artifactSha256,
        manifest.scope,
        manifest.seed,
        manifest.expectedCount,
      );
      normalized.forEach((candidate, position) => {
        this.stmtInsertManifestAssessmentCampaignItem!.run(
          campaignId,
          candidate.canonicalHostname,
          position,
          candidate.registrableDomain,
          'SOURCE_SNAPSHOT',
          JSON.stringify(candidate.sourceIds),
          JSON.stringify(candidate.sourceSnapshotIds),
          JSON.stringify(candidate.sourceRefs),
          candidate.lineageState,
          'PENDING',
          0,
          null,
          null,
          null,
          null,
          null,
          null,
          now,
          now,
          null,
          candidate.subjectKind,
          manifest.manifestSha256,
          candidate.evidenceRef,
        );
      });
    });

    try {
      insert();
    } catch (cause) {
      if (isSqliteUniqueConstraintError(cause)) {
        const committed = this.getAssessmentCampaignByManifestSha256(manifest.manifestSha256);
        if (committed !== null) {
          this.assertManifestCampaignMatches(
            committed,
            manifest,
            normalized,
            availableCount,
            selectionLimit,
          );
          return { campaign: committed, created: false };
        }
      }
      throw cause;
    }
    return { campaign: this.getAssessmentCampaign(campaignId)!, created: true };
  }

  /**
   * Phase 6M.2 execution gate. A manifest-created campaign is READY/PENDING
   * orchestration state only: default execution, recovery, expired-lease
   * recovery, generic resume and retry-failed cannot claim or mutate it until
   * a separate future authorization path exists.
   */
  private assertNotManifestCampaign(campaign: AssessmentCampaignRecord): void {
    if (campaign.manifestSha256 !== null) {
      throw new Error(
        `${LOG_TAG} manifest-bound campaign "${campaign.campaignId}" is execution-locked ` +
          `for manifest ${campaign.manifestSha256}; no default runner, recovery, resume or retry may claim it`,
      );
    }
  }

  /** Verify that an existing campaign is the exact materialization of a manifest. */
  private assertManifestCampaignMatches(
    campaign: AssessmentCampaignRecord,
    manifest: AssessmentCampaignManifestIdentity,
    expected: readonly (NormalizedCampaignCandidate & {
      subjectKind: SourceEntryKind;
      evidenceRef: string;
    })[],
    availableCount: number,
    selectionLimit: number,
  ): void {
    const conflict = (field: string): Error =>
      new Error(`${LOG_TAG} existing campaign for manifest ${manifest.manifestSha256} conflicts on ${field}`);
    if (campaign.manifestSha256 !== manifest.manifestSha256) throw conflict('manifestSha256');
    if (campaign.manifestFingerprint !== manifest.manifestFingerprint) throw conflict('manifestFingerprint');
    if (campaign.manifestSchemaVersion !== manifest.schemaVersion) throw conflict('manifestSchemaVersion');
    if (campaign.manifestSourceId !== manifest.sourceId) throw conflict('manifestSourceId');
    if (campaign.manifestSnapshotId !== manifest.snapshotId) throw conflict('manifestSnapshotId');
    if (campaign.manifestArtifactSha256 !== manifest.artifactSha256) throw conflict('manifestArtifactSha256');
    if (campaign.manifestScope !== manifest.scope) throw conflict('manifestScope');
    if (campaign.manifestSeed !== manifest.seed) throw conflict('manifestSeed');
    if (campaign.manifestExpectedCount !== manifest.expectedCount) throw conflict('manifestExpectedCount');
    if (campaign.origin !== 'SOURCE_SNAPSHOT') throw conflict('origin');
    if (campaign.inputFileSha256 !== null) throw conflict('inputFileSha256');
    if (campaign.forceReassess) throw conflict('forceReassess');
    if (JSON.stringify(campaign.sourceIds) !== JSON.stringify([manifest.sourceId])) throw conflict('sourceIds');
    if (JSON.stringify(campaign.sourceSnapshotIds) !== JSON.stringify([manifest.snapshotId])) {
      throw conflict('sourceSnapshotIds');
    }
    if (campaign.availableCount !== availableCount) throw conflict('availableCount');
    if (campaign.selectionLimit !== selectionLimit) throw conflict('selectionLimit');
    if (campaign.selectedCount !== manifest.expectedCount) throw conflict('selectedCount');
    if (campaign.truncatedCount !== availableCount - manifest.expectedCount) throw conflict('truncatedCount');

    const items = this.listAssessmentCampaignItems(campaign.campaignId, MAX_CAMPAIGN_ITEMS);
    if (items.length !== expected.length) throw conflict('itemCount');
    for (let index = 0; index < expected.length; index += 1) {
      const item = items[index];
      const want = expected[index];
      if (item.canonicalHostname !== want.canonicalHostname) throw conflict(`item[${index}].hostname`);
      if (item.position !== index) throw conflict(`item[${index}].position`);
      if (item.registrableDomain !== want.registrableDomain) throw conflict(`item[${index}].registrableDomain`);
      if (item.origin !== 'SOURCE_SNAPSHOT') throw conflict(`item[${index}].origin`);
      if (JSON.stringify(item.sourceIds) !== JSON.stringify(want.sourceIds)) throw conflict(`item[${index}].sourceIds`);
      if (JSON.stringify(item.sourceSnapshotIds) !== JSON.stringify(want.sourceSnapshotIds)) {
        throw conflict(`item[${index}].sourceSnapshotIds`);
      }
      if (canonicalSourceRefsJson(item.sourceRefs) !== canonicalSourceRefsJson(want.sourceRefs)) {
        throw conflict(`item[${index}].sourceRefs`);
      }
      if (item.lineageState !== want.lineageState) throw conflict(`item[${index}].lineageState`);
      if (item.subjectKind !== want.subjectKind) throw conflict(`item[${index}].subjectKind`);
      if (item.manifestSha256 !== manifest.manifestSha256) throw conflict(`item[${index}].manifestSha256`);
      if (item.evidenceRef !== want.evidenceRef) throw conflict(`item[${index}].evidenceRef`);
    }
  }

  /** Campaign metadata by ID; null when unknown. */
  public getAssessmentCampaign(campaignId: string): AssessmentCampaignRecord | null {
    this.assertOpen();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const row = this.stmtSelectAssessmentCampaign.get(id) as AssessmentCampaignRow | undefined;
    return row ? mapCampaignRow(row) : null;
  }

  /** One frozen checkpoint by exact hostname. */
  public getAssessmentCampaignItem(
    campaignId: string,
    canonicalHostname: string,
  ): AssessmentCampaignItemRecord | null {
    this.assertOpen();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const hostname = requireHostname(canonicalHostname, 'canonicalHostname');
    const row = this.stmtSelectAssessmentCampaignItem.get(id, hostname) as AssessmentCampaignItemRow | undefined;
    return row ? mapCampaignItemRow(row) : null;
  }

  /** Bounded item listing in frozen execution order. */
  public listAssessmentCampaignItems(
    campaignId: string,
    limit = 1000,
  ): AssessmentCampaignItemRecord[] {
    this.assertOpen();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    if (!Number.isInteger(limit) || limit <= 0) {
      throw new TypeError(`${LOG_TAG} limit must be a positive integer`);
    }
    const rows = this.stmtListAssessmentCampaignItems.all(id, limit) as AssessmentCampaignItemRow[];
    return rows.map(mapCampaignItemRow);
  }

  /** Persistent progress projection for one campaign. */
  public getAssessmentCampaignProgress(campaignId: string, options: { nowMs?: number } = {}): AssessmentCampaignProgress {
    this.assertOpen();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const now = resolveNow(options.nowMs, 'nowMs');
    const campaign = this.getAssessmentCampaign(id);
    if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
    const counts = this.stmtCampaignItemStatusCounts.all(id) as Array<{ status: string; n: number }>;
    const byStatus = new Map(counts.map((row) => [row.status, Number(row.n)]));
    const inProgress = byStatus.get('IN_PROGRESS') ?? 0;
    const activeLeases = this.countRowsWithArg(this.stmtCampaignActiveLeases, id, now);
    const expiredLeases = this.countRowsWithArg(this.stmtCampaignExpiredLeases, id, now);
    const start = campaign.startedAt ?? campaign.createdAt;
    const end = campaign.completedAt ?? now;
    return {
      campaignId: campaign.campaignId,
      origin: campaign.origin,
      status: campaign.status,
      sourceIds: [...campaign.sourceIds],
      sourceSnapshotIds: [...campaign.sourceSnapshotIds],
      manifestSha256: campaign.manifestSha256,
      totalItems: campaign.selectedCount,
      pending: byStatus.get('PENDING') ?? 0,
      inProgress,
      completed: byStatus.get('COMPLETED') ?? 0,
      failed: byStatus.get('FAILED') ?? 0,
      skippedFresh: byStatus.get('SKIPPED_FRESH') ?? 0,
      activeLeases,
      expiredLeases,
      retryGeneration: campaign.retryGeneration,
      forceReassess: campaign.forceReassess,
      elapsedMs: Math.max(0, end - start),
      latestFailureCode: campaign.lastFailureCode,
      createdAt: campaign.createdAt,
      startedAt: campaign.startedAt,
      pausedAt: campaign.pausedAt,
      completedAt: campaign.completedAt,
      updatedAt: campaign.updatedAt,
    };
  }

  /** READY/PAUSED (or stale RUNNING) -> RUNNING; terminal campaigns cannot resume. */
  public markAssessmentCampaignRunning(campaignId: string, nowMs?: number): AssessmentCampaignRecord {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const now = resolveNow(nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      this.assertNotManifestCampaign(campaign);
      if (campaign.status === 'COMPLETED' || campaign.status === 'COMPLETED_WITH_ERRORS' || campaign.status === 'FAILED') {
        throw new Error(`${LOG_TAG} terminal campaign "${id}" cannot be resumed`);
      }
      if (campaign.status !== 'RUNNING' || campaign.pausedAt !== null) {
        this.stmtUpdateAssessmentCampaignRunning.run(now, now, id);
      }
      return this.getAssessmentCampaign(id)!;
    })();
  }

  /** Stops scheduling new work without discarding completed checkpoints. */
  public markAssessmentCampaignPaused(campaignId: string, nowMs?: number): AssessmentCampaignRecord {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const now = resolveNow(nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      if (campaign.status === 'COMPLETED' || campaign.status === 'COMPLETED_WITH_ERRORS' || campaign.status === 'FAILED') {
        return campaign;
      }
      if (campaign.status !== 'PAUSED') {
        this.stmtUpdateAssessmentCampaignPaused.run(now, now, id);
      }
      return this.getAssessmentCampaign(id)!;
    })();
  }

  /** Finalizes a campaign from its persistent item counts (idempotent). */
  public finalizeAssessmentCampaign(campaignId: string, nowMs?: number): AssessmentCampaignRecord {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const now = resolveNow(nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      if (campaign.status === 'COMPLETED' || campaign.status === 'COMPLETED_WITH_ERRORS') return campaign;
      if (campaign.status === 'FAILED') throw new Error(`${LOG_TAG} failed campaign "${id}" cannot be finalized as completed`);
      const counts = this.stmtCampaignItemStatusCounts.all(id) as Array<{ status: string; n: number }>;
      const byStatus = new Map(counts.map((row) => [row.status, Number(row.n)]));
      const unfinished = (byStatus.get('PENDING') ?? 0) + (byStatus.get('IN_PROGRESS') ?? 0);
      if (unfinished > 0) {
        throw new Error(`${LOG_TAG} campaign "${id}" still has ${unfinished} unfinished item(s)`);
      }
      const failed = byStatus.get('FAILED') ?? 0;
      this.stmtUpdateAssessmentCampaignCompleted.run(
        failed > 0 ? 'COMPLETED_WITH_ERRORS' : 'COMPLETED',
        now,
        now,
        id,
      );
      return this.getAssessmentCampaign(id)!;
    })();
  }

  /** Terminal fatal campaign failure (e.g. orchestration setup failed). */
  public markAssessmentCampaignFailed(
    campaignId: string,
    failureCode: string,
    nowMs?: number,
  ): AssessmentCampaignRecord {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const code = requireCampaignFailureCode(failureCode, 'failureCode');
    const now = resolveNow(nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      if (campaign.status === 'FAILED') return campaign;
      if (campaign.status === 'COMPLETED' || campaign.status === 'COMPLETED_WITH_ERRORS') {
        throw new Error(`${LOG_TAG} completed campaign "${id}" cannot be marked failed`);
      }
      this.stmtUpdateAssessmentCampaignFailed.run(code, now, now, id);
      return this.getAssessmentCampaign(id)!;
    })();
  }

  /**
   * Explicit bounded `--retry-failed`: FAILED checkpoints only become PENDING
   * again (COMPLETED and SKIPPED_FRESH are never redone). The retry generation
   * cap prevents unlimited operator retries; there is no automatic retry.
   */
  public prepareAssessmentCampaignRetry(
    input: PrepareAssessmentCampaignRetryInput,
  ): AssessmentCampaignRetryResult {
    this.assertWritable();
    const id = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const maxGenerations = input.maxRetryGenerations ?? MAX_CAMPAIGN_RETRY_GENERATIONS;
    if (!Number.isInteger(maxGenerations) || maxGenerations <= 0) {
      throw new TypeError(`${LOG_TAG} maxRetryGenerations must be a positive integer`);
    }
    const now = resolveNow(input.nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      this.assertNotManifestCampaign(campaign);
      if (campaign.status === 'RUNNING') {
        throw new Error(`${LOG_TAG} campaign "${id}" is running; pause or finish it before retrying failures`);
      }
      if (campaign.retryGeneration >= maxGenerations) {
        throw new Error(`${LOG_TAG} campaign "${id}" reached the retry generation limit (${maxGenerations})`);
      }
      const reset = this.stmtResetFailedCampaignItems.run(now, id);
      if (reset.changes === 0) {
        throw new Error(`${LOG_TAG} campaign "${id}" has no failed items to retry`);
      }
      this.stmtIncrementCampaignRetryGeneration.run(now, id);
      return { campaign: this.getAssessmentCampaign(id)!, resetItems: reset.changes };
    })();
  }

  /**
   * Reclaims expired IN_PROGRESS checkpoints as PENDING before a resumed run.
   * The prior attempt already incremented `attempts`; bounded claiming prevents
   * an endless crash/reclaim loop.
   */
  public recoverExpiredAssessmentCampaignClaims(campaignId: string, nowMs?: number): number {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    const now = resolveNow(nowMs, 'nowMs');
    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      this.assertNotManifestCampaign(campaign);
      const changes = this.stmtRecoverExpiredCampaignClaims.run(now, id, now).changes;
      if (changes > 0) this.stmtTouchAssessmentCampaign.run(now, id);
      return changes;
    })();
  }

  /**
   * Atomically claims the next eligible checkpoint with an expiring lease.
   * Only RUNNING campaigns schedule work. PENDING and expired IN_PROGRESS rows
   * are eligible; items that exhausted the bounded attempt budget are marked
   * FAILED with ATTEMPTS_EXHAUSTED instead of looping forever.
   */
  public claimNextAssessmentCampaignItem(
    campaignId: string,
    options: ClaimAssessmentCampaignItemOptions,
  ): ClaimedAssessmentCampaignItem | null {
    this.assertWritable();
    const id = requireNonEmptyString(campaignId, 'campaignId', 128);
    if (options === null || typeof options !== 'object') {
      throw new TypeError(`${LOG_TAG} claim options must be an object`);
    }
    const leaseMs = requirePositiveInteger(options.leaseMs, 'leaseMs');
    const now = resolveNow(options.nowMs, 'nowMs');
    const maxAttempts = options.maxAttempts ?? DEFAULT_CAMPAIGN_ITEM_MAX_ATTEMPTS;
    if (!Number.isInteger(maxAttempts) || maxAttempts <= 0 || maxAttempts > 10) {
      throw new TypeError(`${LOG_TAG} maxAttempts must be an integer between 1 and 10`);
    }
    const claimToken = requireNonEmptyString(options.claimToken ?? randomUUID(), 'claimToken', 128);
    const correlationId = requireNonEmptyString(options.correlationId ?? randomUUID(), 'correlationId', 128);
    const leaseExpiresAt = now + leaseMs;

    return this.db.transaction(() => {
      const campaign = this.getAssessmentCampaign(id);
      if (campaign === null) throw new Error(`${LOG_TAG} unknown campaign "${id}"`);
      this.assertNotManifestCampaign(campaign);
      if (campaign.status !== 'RUNNING') {
        throw new Error(`${LOG_TAG} campaign "${id}" is not running (status ${campaign.status})`);
      }
      for (let guard = 0; guard < MAX_CAMPAIGN_ITEMS; guard += 1) {
        const next = this.stmtSelectNextAssessmentCampaignItem.get(id, now) as
          | { canonical_hostname: string; attempts: number }
          | undefined;
        if (next === undefined) return null;
        if (Number(next.attempts) >= maxAttempts) {
          this.stmtExhaustAssessmentCampaignItem.run(
            'ATTEMPTS_EXHAUSTED',
            now,
            now,
            id,
            next.canonical_hostname,
          );
          this.stmtTouchAssessmentCampaign.run(now, id);
          this.stmtNoteAssessmentCampaignFailure.run('ATTEMPTS_EXHAUSTED', now, id);
          continue;
        }
        const claimed = this.stmtClaimAssessmentCampaignItem.run(
          correlationId,
          now,
          leaseExpiresAt,
          claimToken,
          now,
          id,
          next.canonical_hostname,
          now,
        );
        if (claimed.changes !== 1) continue;
        this.stmtTouchAssessmentCampaign.run(now, id);
        const row = this.stmtSelectAssessmentCampaignItem.get(id, next.canonical_hostname) as AssessmentCampaignItemRow;
        return { item: mapCampaignItemRow(row), claimToken, correlationId };
      }
      return null;
    })();
  }

  /**
   * THE crash-window guard: the append-only assessment row and the item
   * checkpoint commit in the SAME SQLite transaction. A repeated identical
   * completion is an idempotent no-op (worker crash after commit, before ack).
   */
  public completeAssessmentCampaignItem(
    input: CompleteAssessmentCampaignItemInput,
  ): CampaignItemCompletionResult {
    this.assertWritable();
    const id = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const hostname = requireHostname(input.canonicalHostname, 'canonicalHostname');
    const claimToken = requireNonEmptyString(input.claimToken, 'claimToken', 128);
    const now = resolveNow(input.nowMs, 'nowMs');
    const assessment = input.assessment;
    if (assessment === null || typeof assessment !== 'object' || Array.isArray(assessment)) {
      throw new TypeError(`${LOG_TAG} campaign assessment must be an object`);
    }
    const assessmentId = requireNonEmptyString(assessment.assessmentId, 'assessmentId', 128);

    return this.db.transaction(() => {
      const item = this.getAssessmentCampaignItem(id, hostname);
      if (item === null) throw new Error(`${LOG_TAG} unknown campaign item "${id}/${hostname}"`);
      const expectedStatus = assessment.success ? 'COMPLETED' : 'FAILED';
      if (item.status === 'COMPLETED' || item.status === 'FAILED' || item.status === 'SKIPPED_FRESH') {
        if (item.status === expectedStatus && item.assessmentId === assessmentId) {
          return { item, assessmentId, idempotent: true };
        }
        throw new Error(`${LOG_TAG} campaign item "${id}/${hostname}" is already terminal (${item.status})`);
      }
      if (item.status !== 'IN_PROGRESS' || item.claimToken !== claimToken) {
        throw new Error(`${LOG_TAG} campaign item "${id}/${hostname}" is not held by this claim`);
      }
      if (item.correlationId !== null && item.correlationId !== assessmentId) {
        throw new Error(`${LOG_TAG} campaign assessment correlation ID does not match the claimed attempt`);
      }
      if (requireHostname(assessment.canonicalHostname, 'assessment canonicalHostname') !== hostname) {
        throw new Error(`${LOG_TAG} campaign assessment hostname does not match its checkpoint`);
      }
      if (assessment.completedAt === null) {
        throw new Error(`${LOG_TAG} campaign assessments must be completed before checkpointing`);
      }
      assertCampaignAssessmentProvenance(item, assessment);

      this.insertDomainAssessmentRecord(assessment);
      const failureCode = assessment.success
        ? null
        : requireCampaignFailureCode(assessment.failureCode ?? 'ASSESSMENT_FAILED', 'failureCode');
      const updated = this.stmtCompleteAssessmentCampaignItem.run(
        expectedStatus,
        assessmentId,
        failureCode,
        assessment.completedAt,
        now,
        id,
        hostname,
        claimToken,
      );
      if (updated.changes !== 1) {
        throw new Error(`${LOG_TAG} campaign checkpoint update lost its claim`);
      }
      this.stmtTouchAssessmentCampaign.run(now, id);
      if (failureCode !== null) this.stmtNoteAssessmentCampaignFailure.run(failureCode, now, id);
      return {
        item: this.getAssessmentCampaignItem(id, hostname)!,
        assessmentId,
        idempotent: false,
      };
    })();
  }

  /**
   * Marks a checkpoint SKIPPED_FRESH using an EXISTING persisted successful
   * assessment (never fabricated). The caller performs the 24 h policy check;
   * this method verifies the ID is still the latest successful assessment.
   */
  public skipAssessmentCampaignItemFresh(
    input: SkipAssessmentCampaignItemFreshInput,
  ): CampaignItemCompletionResult {
    this.assertWritable();
    const id = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const hostname = requireHostname(input.canonicalHostname, 'canonicalHostname');
    const claimToken = requireNonEmptyString(input.claimToken, 'claimToken', 128);
    const freshAssessmentId = requireNonEmptyString(input.freshAssessmentId, 'freshAssessmentId', 128);
    const now = resolveNow(input.nowMs, 'nowMs');
    return this.db.transaction(() => {
      const item = this.getAssessmentCampaignItem(id, hostname);
      if (item === null) throw new Error(`${LOG_TAG} unknown campaign item "${id}/${hostname}"`);
      if (item.status === 'SKIPPED_FRESH') {
        if (item.assessmentId === freshAssessmentId) {
          return { item, assessmentId: freshAssessmentId, idempotent: true };
        }
        throw new Error(`${LOG_TAG} campaign item "${id}/${hostname}" was already skipped with another assessment`);
      }
      if (item.status !== 'IN_PROGRESS' || item.claimToken !== claimToken) {
        throw new Error(`${LOG_TAG} campaign item "${id}/${hostname}" is not held by this claim`);
      }
      const latest = this.stmtSelectLatestSuccessfulDomainAssessment.get(hostname) as DomainAssessmentRow | undefined;
      if (latest === undefined || latest.assessment_id !== freshAssessmentId) {
        throw new Error(`${LOG_TAG} fresh-skip assessment is not the latest successful assessment for this hostname`);
      }
      if (latest.completed_at === null || now - Number(latest.completed_at) > DEFAULT_DOMAIN_ASSESSMENT_FRESHNESS_WINDOW_MS) {
        throw new Error(`${LOG_TAG} fresh-skip assessment is outside the 24 h freshness window`);
      }
      const updated = this.stmtSkipAssessmentCampaignItem.run(
        freshAssessmentId,
        now,
        now,
        id,
        hostname,
        claimToken,
      );
      if (updated.changes !== 1) {
        throw new Error(`${LOG_TAG} campaign checkpoint skip lost its claim`);
      }
      this.stmtTouchAssessmentCampaign.run(now, id);
      return { item: this.getAssessmentCampaignItem(id, hostname)!, assessmentId: freshAssessmentId, idempotent: false };
    })();
  }

  /** Records an orchestration failure that produced no assessment row. */
  public failAssessmentCampaignItem(input: FailAssessmentCampaignItemInput): AssessmentCampaignItemRecord {
    this.assertWritable();
    const id = requireNonEmptyString(input.campaignId, 'campaignId', 128);
    const hostname = requireHostname(input.canonicalHostname, 'canonicalHostname');
    const claimToken = requireNonEmptyString(input.claimToken, 'claimToken', 128);
    const failureCode = requireCampaignFailureCode(input.failureCode, 'failureCode');
    const now = resolveNow(input.nowMs, 'nowMs');
    return this.db.transaction(() => {
      const item = this.getAssessmentCampaignItem(id, hostname);
      if (item === null) throw new Error(`${LOG_TAG} unknown campaign item "${id}/${hostname}"`);
      if (item.status === 'FAILED' && item.failureCode === failureCode) return item;
      if (item.status !== 'IN_PROGRESS' || item.claimToken !== claimToken) {
        throw new Error(`${LOG_TAG} campaign item "${id}/${hostname}" is not held by this claim`);
      }
      this.stmtFailAssessmentCampaignItem.run(failureCode, now, now, id, hostname, claimToken);
      this.stmtTouchAssessmentCampaign.run(now, id);
      this.stmtNoteAssessmentCampaignFailure.run(failureCode, now, id);
      return this.getAssessmentCampaignItem(id, hostname)!;
    })();
  }

  /**
   * Withdrawal marking inside the activation transaction: every current row
   * of this source whose hostname is absent from the new snapshot is marked
   * present_in_current = 0. Rows are NEVER deleted — history is immutable.
   */
  private withdrawAbsentSourceEvidence(sourceId: string, presentHostnames: ReadonlySet<string>): number {
    const current = this.stmtSelectCurrentSourceEvidenceHostnames.all(sourceId) as { canonical_hostname: string }[];
    let removed = 0;
    for (const row of current) {
      if (!presentHostnames.has(row.canonical_hostname)) {
        removed += this.stmtWithdrawSourceEvidence.run(sourceId, row.canonical_hostname).changes;
      }
    }
    return removed;
  }

  /**
   * Evidence application inside the activation transaction: continuing
   * hostnames refresh their current row (dess_last_observed moves forward;
   * dess_first_observed and source_first_seen are preserved; source_last_seen
   * updates only when the new snapshot provides one), everything else becomes
   * a brand-new observation row (reappearance = new version, never a rewrite).
   */
  private applySourceEvidenceEntries(activation: SourceSnapshotActivation): { added: number; continuing: number } {
    let added = 0;
    let continuing = 0;
    for (const entry of activation.entries) {
      const existing = this.stmtSelectCurrentSourceEvidenceRow.get(
        activation.sourceId,
        entry.canonicalHostname,
      ) as { id: number } | undefined;
      if (existing) {
        this.stmtRefreshSourceEvidence.run(
          activation.snapshotId,
          entry.sourceLastSeen ?? null,
          activation.observedAt,
          entry.providers == null ? null : JSON.stringify([...entry.providers]),
          existing.id,
        );
        continuing += 1;
      } else {
        this.stmtInsertSourceEvidence.run(
          entry.canonicalHostname,
          entry.registrableDomain,
          activation.sourceId,
          activation.snapshotId,
          entry.sourceFirstSeen ?? null,
          entry.sourceLastSeen ?? null,
          activation.observedAt,
          activation.observedAt,
          entry.entryKind,
          activation.lineageState,
          entry.providers == null ? null : JSON.stringify([...entry.providers]),
        );
        added += 1;
      }
    }
    return { added, continuing };
  }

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

    /* Phase 5C: domain intelligence upsert. first_seen_at / created_at are
     * deliberately absent from the UPDATE arm (preserved on conflict);
     * check_count increments per attempt. */
    this.stmtUpsertIntelligence = this.db.prepare(`
      INSERT INTO domain_intelligence (
        domain, mx_records, mx_hosts, primary_mx_host, primary_mx_ip, primary_mx_ips,
        has_mx, has_a_record, used_a_record_fallback, null_mx, has_spf, has_dmarc,
        asn_database_available, asn_number, asn_org, asn_db_build_epoch,
        dns_status, intelligence_status, section_expiries,
        first_seen_at, last_checked_at, expires_at, asn_expires_at,
        last_successful_check_at, last_error_at, last_error, check_count, created_at, updated_at
      ) VALUES (
        @domain, @mx_records, @mx_hosts, @primary_mx_host, @primary_mx_ip, @primary_mx_ips,
        @has_mx, @has_a_record, @used_a_record_fallback, @null_mx, @has_spf, @has_dmarc,
        @asn_database_available, @asn_number, @asn_org, @asn_db_build_epoch,
        @dns_status, @intelligence_status, @section_expiries,
        @first_seen_at, @last_checked_at, @expires_at, @asn_expires_at,
        @last_successful_check_at, @last_error_at, @last_error, 1, @created_at, @updated_at
      )
      ON CONFLICT(domain) DO UPDATE SET
        mx_records = @mx_records,
        mx_hosts = @mx_hosts,
        primary_mx_host = @primary_mx_host,
        primary_mx_ip = @primary_mx_ip,
        primary_mx_ips = @primary_mx_ips,
        has_mx = @has_mx,
        has_a_record = @has_a_record,
        used_a_record_fallback = @used_a_record_fallback,
        null_mx = @null_mx,
        has_spf = @has_spf,
        has_dmarc = @has_dmarc,
        asn_database_available = @asn_database_available,
        asn_number = @asn_number,
        asn_org = @asn_org,
        asn_db_build_epoch = @asn_db_build_epoch,
        dns_status = @dns_status,
        intelligence_status = @intelligence_status,
        section_expiries = @section_expiries,
        last_checked_at = @last_checked_at,
        expires_at = @expires_at,
        asn_expires_at = @asn_expires_at,
        last_successful_check_at = @last_successful_check_at,
        last_error_at = @last_error_at,
        last_error = @last_error,
        check_count = domain_intelligence.check_count + 1,
        updated_at = @updated_at
    `);
    /* Phase 5C: intelligence reads. `domain` is the PRIMARY KEY; the implicit
     * rowid is exposed as the surrogate `id` (stable for the row's lifetime). */
    this.stmtSelectIntelligence = this.db.prepare(
      'SELECT rowid AS id, * FROM domain_intelligence WHERE domain = ?',
    );
    this.stmtDeleteIntelligence = this.db.prepare('DELETE FROM domain_intelligence WHERE domain = ?');
    this.stmtUpdateIntelligenceMeta = this.db.prepare(
      'UPDATE domain_intelligence SET risk_score = @riskScore, classification = @classification, updated_at = @now WHERE domain = @domain',
    );
    this.stmtSelectExpiredIntelligence = this.db.prepare(
      'SELECT domain FROM domain_intelligence WHERE expires_at <= ? ORDER BY expires_at ASC LIMIT ?',
    );
    this.stmtSelectStaleIntelligence = this.db.prepare(`
      SELECT domain FROM domain_intelligence
      WHERE expires_at <= ?
        AND (has_mx IS NOT NULL OR has_a_record IS NOT NULL OR has_spf IS NOT NULL
             OR has_dmarc IS NOT NULL OR asn_number IS NOT NULL)
      ORDER BY expires_at ASC LIMIT ?
    `);
    this.stmtPurgeExpiredIntelligence = this.db.prepare('DELETE FROM domain_intelligence WHERE expires_at <= ?');
    this.stmtCountIntelligence = this.db.prepare('SELECT COUNT(*) AS n FROM domain_intelligence');
    this.stmtCountIntelligenceByStatus = this.db.prepare(
      'SELECT intelligence_status AS status, COUNT(*) AS n FROM domain_intelligence GROUP BY intelligence_status',
    );
    this.stmtCountIntelligenceWithAsn = this.db.prepare(
      'SELECT COUNT(*) AS n FROM domain_intelligence WHERE asn_number IS NOT NULL',
    );
    this.stmtCountExpiredIntelligence = this.db.prepare(
      'SELECT COUNT(*) AS n FROM domain_intelligence WHERE expires_at <= ?',
    );

    /* Phase 5C: intelligence source registry + sync history. */
    this.stmtInsertIntelligenceSource = this.db.prepare(`
      INSERT INTO intelligence_sources (
        source_id, source_name, source_url, source_type, enabled, trust_level,
        license_information, source_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'registered', ?, ?)
      ON CONFLICT(source_id) DO NOTHING
    `);
    this.stmtSelectIntelligenceSource = this.db.prepare('SELECT * FROM intelligence_sources WHERE source_id = ?');
    this.stmtSelectAllIntelligenceSources = this.db.prepare('SELECT * FROM intelligence_sources ORDER BY source_id ASC');
    this.stmtUpdateIntelligenceSourceEnabled = this.db.prepare(
      'UPDATE intelligence_sources SET enabled = ?, source_status = ?, updated_at = ? WHERE source_id = ?',
    );
    this.stmtUpdateIntelligenceSourceSyncStats = this.db.prepare(`
      UPDATE intelligence_sources
      SET last_attempted_at = ?,
          last_successful_sync_at = COALESCE(?, last_successful_sync_at),
          imported_count = imported_count + ?,
          rejected_count = rejected_count + ?,
          updated_at = ?
      WHERE source_id = ?
    `);
    this.stmtDeleteIntelligenceSource = this.db.prepare('DELETE FROM intelligence_sources WHERE source_id = ?');
    this.stmtInsertIntelligenceSourceSync = this.db.prepare(`
      INSERT INTO intelligence_source_syncs (source_id, attempted_at, successful, imported_count, rejected_count, sync_status, error)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    this.stmtSelectIntelligenceSourceSyncs = this.db.prepare(
      'SELECT * FROM intelligence_source_syncs WHERE source_id = ? ORDER BY attempted_at DESC, id DESC LIMIT ?',
    );
    this.stmtCountIntelligenceSources = this.db.prepare('SELECT COUNT(*) AS n FROM intelligence_sources');
    this.stmtCountEnabledIntelligenceSources = this.db.prepare(
      'SELECT COUNT(*) AS n FROM intelligence_sources WHERE enabled = 1',
    );
    this.stmtCountIntelligenceSourceSyncs = this.db.prepare('SELECT COUNT(*) AS n FROM intelligence_source_syncs');

    /* Phase 5F-A: temporary restrictions. The lazy subject sweep runs inside
     * the creation transaction so an expired-but-unswept row can never block
     * a new insert (the partial unique index only sees active=1 rows). */
    this.stmtInsertTemporaryRestriction = this.db.prepare(`
      INSERT INTO temporary_restrictions (
        subject_type, subject_hash, subject_label, reason_codes,
        risk_score, risk_threshold, policy_version, evidence_digest,
        created_at, expires_at, duration_ms, outcome, active
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
    `);
    this.stmtExpireRestrictionsBySubject = this.db.prepare(`
      UPDATE temporary_restrictions SET active = 0
      WHERE subject_type = ? AND subject_hash = ? AND active = 1 AND expires_at <= ?
    `);
    this.stmtSelectDueRestrictions = this.db.prepare(
      'SELECT rowid AS id, subject_type, subject_hash FROM temporary_restrictions WHERE active = 1 AND expires_at <= ? ORDER BY expires_at ASC LIMIT ?',
    );
    this.stmtDeactivateRestrictionByRowid = this.db.prepare(
      'UPDATE temporary_restrictions SET active = 0 WHERE rowid = ?',
    );
    /* Uses the partial unique index (active = 1 arm); the expires_at filter
     * keeps expired-but-unswept rows from ever being reported or cached. */
    this.stmtSelectActiveRestriction = this.db.prepare(
      'SELECT rowid AS id, * FROM temporary_restrictions WHERE subject_type = ? AND subject_hash = ? AND active = 1',
    );
    this.stmtSelectRestrictionByRowid = this.db.prepare(
      'SELECT rowid AS id, * FROM temporary_restrictions WHERE rowid = ?',
    );
    this.stmtSelectAllActiveRestrictions = this.db.prepare(
      'SELECT rowid AS id, * FROM temporary_restrictions WHERE active = 1 AND expires_at > ? ORDER BY created_at ASC, id ASC LIMIT ?',
    );

    /* Phase 5F-C: velocity observations. The record statements are atomic
     * single-statement dedup upserts: a duplicate whose stored observation
     * is LESS than dedupWindowMs old fails the WHERE arm and changes nothing
     * (changes === 0 ⇒ suppressed); a fresh insert, or a duplicate whose
     * dedup period fully elapsed, writes the row (changes === 1 ⇒ counted).
     * The database unique indexes are the cross-instance duplicate invariant;
     * no read-then-write race can ever count one submission twice. */
    this.stmtInsertVelocityDomainObservation = this.db.prepare(`
      INSERT INTO velocity_domain_observations (email_hash, domain, observed_at)
      VALUES (?, ?, ?)
      ON CONFLICT(email_hash, domain) DO UPDATE SET observed_at = excluded.observed_at
      WHERE observed_at <= excluded.observed_at - ?
    `);
    this.stmtInsertVelocityMxIpObservation = this.db.prepare(`
      INSERT INTO velocity_mxip_observations (email_hash, domain, ip, observed_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(email_hash, domain, ip) DO UPDATE SET observed_at = excluded.observed_at
      WHERE observed_at <= excluded.observed_at - ?
    `);
    /* Rolling-window counts. Both always filter by their own cutoff so
     * correctness is independent of physical cleanup; the (domain, observed_at)
     * / (ip, observed_at) indexes make them bounded index-range scans. */
    this.stmtSelectDomainVelocityCount = this.db.prepare(
      'SELECT COUNT(DISTINCT email_hash) AS n FROM velocity_domain_observations WHERE domain = ? AND observed_at > ?',
    );
    this.stmtSelectMxIpVelocityCounts = this.db.prepare(
      'SELECT COUNT(DISTINCT email_hash) AS distinct_emails, COUNT(DISTINCT domain) AS distinct_domains FROM velocity_mxip_observations WHERE ip = ? AND observed_at > ?',
    );
    /* Retention sweeps (bounded index scans on observed_at; run by the
     * retention timer, never per request). */
    this.stmtPurgeVelocityDomainObservations = this.db.prepare(
      'DELETE FROM velocity_domain_observations WHERE observed_at <= ?',
    );
    this.stmtPurgeVelocityMxIpObservations = this.db.prepare(
      'DELETE FROM velocity_mxip_observations WHERE observed_at <= ?',
    );

    /* Phase 6B: provenance-aware intelligence evidence ledger. Snapshot
     * inserts are single statements; activation runs inside the transaction
     * opened by activateSourceSnapshot(). source_generated_at stays in RAW
     * source units (never converted); failed snapshots always carry a
     * sanitized diagnostics line and activated = 0. */
    this.stmtInsertSourceSnapshot = this.db.prepare(`
      INSERT INTO source_snapshots (
        snapshot_id, source_id, retrieved_at, validation_state, artifact_sha256, artifact_bytes,
        parsed_count, accepted_count, rejected_count, duplicate_count, source_generated_at,
        parser_version, importer_version, diagnostics, activated
      ) VALUES (?, ?, ?, 'validated', ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1)
    `);
    this.stmtInsertFailedSourceSnapshot = this.db.prepare(`
      INSERT INTO source_snapshots (
        snapshot_id, source_id, retrieved_at, validation_state, artifact_sha256, artifact_bytes,
        parsed_count, accepted_count, rejected_count, duplicate_count, source_generated_at,
        parser_version, importer_version, diagnostics, activated
      ) VALUES (?, ?, ?, 'failed', ?, ?, ?, 0, ?, 0, ?, ?, ?, ?, 0)
    `);
    this.stmtDeactivateSourceSnapshots = this.db.prepare(
      'UPDATE source_snapshots SET activated = 0 WHERE source_id = ? AND activated = 1',
    );
    this.stmtSelectActiveSourceSnapshot = this.db.prepare(
      `SELECT * FROM source_snapshots
       WHERE source_id = ? AND validation_state = 'validated' AND activated = 1
       ORDER BY retrieved_at DESC, rowid DESC LIMIT 1`,
    );
    this.stmtSelectLatestSourceSnapshot = this.db.prepare(
      'SELECT * FROM source_snapshots WHERE source_id = ? ORDER BY retrieved_at DESC, rowid DESC LIMIT 1',
    );
    this.stmtListSourceSnapshots = this.db.prepare(
      'SELECT * FROM source_snapshots WHERE source_id = ? ORDER BY retrieved_at DESC, rowid DESC LIMIT ?',
    );
    /* Evidence application. The refresh arm preserves dess_first_observed and
     * source_first_seen (earliest truth), moves dess_last_observed forward,
     * and updates source_last_seen ONLY when the new snapshot provides one
     * (COALESCE) — a timestamp-less snapshot never erases a prior
     * source-provided value. present_in_current stays 1 for refreshes. */
    this.stmtInsertSourceEvidence = this.db.prepare(`
      INSERT INTO source_domain_evidence (
        canonical_hostname, registrable_domain, source_id, snapshot_id,
        source_first_seen, source_last_seen, dess_first_observed, dess_last_observed,
        entry_kind, lineage_state, present_in_current, providers
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
    `);
    this.stmtRefreshSourceEvidence = this.db.prepare(`
      UPDATE source_domain_evidence
      SET snapshot_id = ?,
          source_last_seen = COALESCE(?, source_last_seen),
          dess_last_observed = ?,
          providers = ?,
          present_in_current = 1
      WHERE rowid = ?
    `);
    /* Withdrawal = mark absent; rows are never deleted. */
    this.stmtWithdrawSourceEvidence = this.db.prepare(
      'UPDATE source_domain_evidence SET present_in_current = 0 WHERE source_id = ? AND canonical_hostname = ? AND present_in_current = 1',
    );
    this.stmtSelectCurrentSourceEvidenceRow = this.db.prepare(
      'SELECT rowid AS id FROM source_domain_evidence WHERE source_id = ? AND canonical_hostname = ? AND present_in_current = 1 LIMIT 1',
    );
    this.stmtSelectCurrentSourceEvidenceHostnames = this.db.prepare(
      'SELECT canonical_hostname FROM source_domain_evidence WHERE source_id = ? AND present_in_current = 1 ORDER BY canonical_hostname ASC',
    );
    this.stmtCountCurrentSourceEvidence = this.db.prepare(
      'SELECT COUNT(*) AS n FROM source_domain_evidence WHERE source_id = ? AND present_in_current = 1',
    );
    this.stmtSelectSourceEvidenceByHostname = this.db.prepare(
      'SELECT rowid AS id, * FROM source_domain_evidence WHERE canonical_hostname = ? ORDER BY dess_first_observed ASC, rowid ASC',
    );
    this.stmtSelectCurrentSourceEvidence = this.db.prepare(
      'SELECT rowid AS id, * FROM source_domain_evidence WHERE source_id = ? AND present_in_current = 1 ORDER BY canonical_hostname ASC',
    );
    this.stmtSelectSourceSnapshotById = this.db.prepare(
      'SELECT * FROM source_snapshots WHERE snapshot_id = ?',
    );
    this.stmtSelectAllSourceEvidenceHostnames = this.db.prepare(
      'SELECT DISTINCT canonical_hostname FROM source_domain_evidence WHERE source_id = ? ORDER BY canonical_hostname ASC',
    );

    /* Phase 6C: assessments are APPEND-ONLY evidence. classification_state is
     * bound as the literal NOT_CLASSIFIED (the schema CHECK enforces it), so
     * no caller can persist a classification through this statement. */
    this.stmtInsertDomainAssessment = this.db.prepare(`
      INSERT INTO domain_assessments (
        assessment_id, canonical_hostname, registrable_domain,
        source_ids, source_snapshot_ids, source_refs, lineage_state,
        created_at, completed_at, success,
        dns_status, has_mx, null_mx, used_a_fallback,
        primary_mx_host, primary_mx_ip, has_spf, has_dmarc,
        mx_hosts, a_record_ips,
        asn_database_available, asn_number, asn_org, asn_database_build_epoch,
        smtp_opt_in, smtp_attempted, smtp_status, smtp_reason, smtp_code,
        smtp_reply, smtp_error_code, smtp_duration_ms, smtp_catch_all,
        outcomes, component_errors, policy_version, implementation_version,
        classification_state, failure_code, failure_message
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
        ?, ?, ?, ?, 'NOT_CLASSIFIED', ?, ?
      )
    `);
    this.stmtSelectDomainAssessment = this.db.prepare(
      'SELECT * FROM domain_assessments WHERE assessment_id = ?',
    );
    this.stmtListDomainAssessmentsByHostname = this.db.prepare(
      'SELECT * FROM domain_assessments WHERE canonical_hostname = ? ORDER BY created_at DESC, rowid DESC LIMIT ?',
    );
    this.stmtSelectLatestDomainAssessment = this.db.prepare(
      'SELECT * FROM domain_assessments WHERE canonical_hostname = ? ORDER BY created_at DESC, rowid DESC LIMIT 1',
    );
    this.stmtSelectLatestSuccessfulDomainAssessment = this.db.prepare(
      `SELECT * FROM domain_assessments
       WHERE canonical_hostname = ? AND success = 1 AND completed_at IS NOT NULL
       ORDER BY created_at DESC, rowid DESC LIMIT 1`,
    );
    this.stmtCountDomainAssessments = this.db.prepare('SELECT COUNT(*) AS n FROM domain_assessments');
    this.stmtCountSuccessfulDomainAssessments = this.db.prepare(
      'SELECT COUNT(*) AS n FROM domain_assessments WHERE success = 1',
    );
    this.stmtListAssessedHostnames = this.db.prepare(
      'SELECT DISTINCT canonical_hostname FROM domain_assessments ORDER BY canonical_hostname ASC',
    );

    /* Phase 6I: campaigns and per-candidate checkpoints. Every mutation is a
     * short statement; the runner never holds a transaction across DNS. */
    this.stmtInsertAssessmentCampaign = this.db.prepare(`
      INSERT INTO assessment_campaigns (
        campaign_id, origin, status, source_ids, source_snapshot_ids,
        input_file_sha256, selection_limit, available_count, selected_count,
        truncated_count, force_reassess, retry_generation, created_at,
        started_at, paused_at, completed_at, updated_at, last_failure_code
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this.stmtSelectAssessmentCampaign = this.db.prepare(
      'SELECT * FROM assessment_campaigns WHERE campaign_id = ?',
    );
    this.stmtUpdateAssessmentCampaignRunning = this.db.prepare(`
      UPDATE assessment_campaigns
      SET status = 'RUNNING', started_at = COALESCE(started_at, ?), paused_at = NULL,
          completed_at = NULL, updated_at = ?
      WHERE campaign_id = ?
    `);
    this.stmtUpdateAssessmentCampaignPaused = this.db.prepare(`
      UPDATE assessment_campaigns
      SET status = 'PAUSED', paused_at = ?, updated_at = ?
      WHERE campaign_id = ?
    `);
    this.stmtUpdateAssessmentCampaignCompleted = this.db.prepare(`
      UPDATE assessment_campaigns
      SET status = ?, completed_at = ?, paused_at = NULL, updated_at = ?
      WHERE campaign_id = ?
    `);
    this.stmtUpdateAssessmentCampaignFailed = this.db.prepare(`
      UPDATE assessment_campaigns
      SET status = 'FAILED', last_failure_code = ?, completed_at = ?, paused_at = NULL,
          updated_at = ?
      WHERE campaign_id = ?
    `);
    this.stmtTouchAssessmentCampaign = this.db.prepare(
      'UPDATE assessment_campaigns SET updated_at = ? WHERE campaign_id = ?',
    );
    this.stmtNoteAssessmentCampaignFailure = this.db.prepare(
      'UPDATE assessment_campaigns SET last_failure_code = ?, updated_at = ? WHERE campaign_id = ?',
    );
    this.stmtIncrementCampaignRetryGeneration = this.db.prepare(`
      UPDATE assessment_campaigns
      SET status = 'READY', retry_generation = retry_generation + 1,
          completed_at = NULL, paused_at = NULL, last_failure_code = NULL, updated_at = ?
      WHERE campaign_id = ?
    `);
    this.stmtInsertAssessmentCampaignItem = this.db.prepare(`
      INSERT INTO assessment_campaign_items (
        campaign_id, canonical_hostname, position, registrable_domain, origin,
        source_ids, source_snapshot_ids, source_refs, lineage_state, status,
        attempts, correlation_id, assessment_id, failure_code, claimed_at,
        lease_expires_at, claim_token, created_at, updated_at, completed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this.stmtSelectAssessmentCampaignItem = this.db.prepare(
      'SELECT * FROM assessment_campaign_items WHERE campaign_id = ? AND canonical_hostname = ?',
    );
    this.stmtListAssessmentCampaignItems = this.db.prepare(
      'SELECT * FROM assessment_campaign_items WHERE campaign_id = ? ORDER BY position ASC LIMIT ?',
    );
    this.stmtSelectNextAssessmentCampaignItem = this.db.prepare(`
      SELECT canonical_hostname, attempts FROM assessment_campaign_items
      WHERE campaign_id = ? AND (
        status = 'PENDING'
        OR (status = 'IN_PROGRESS' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
      )
      ORDER BY position ASC LIMIT 1
    `);
    this.stmtClaimAssessmentCampaignItem = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'IN_PROGRESS', attempts = attempts + 1, correlation_id = ?,
          assessment_id = NULL, failure_code = NULL, claimed_at = ?, lease_expires_at = ?,
          claim_token = ?, completed_at = NULL, updated_at = ?
      WHERE campaign_id = ? AND canonical_hostname = ? AND (
        status = 'PENDING'
        OR (status = 'IN_PROGRESS' AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?)
      )
    `);
    this.stmtCompleteAssessmentCampaignItem = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = ?, assessment_id = ?, failure_code = ?, claim_token = NULL,
          claimed_at = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ?
      WHERE campaign_id = ? AND canonical_hostname = ? AND claim_token = ?
        AND status = 'IN_PROGRESS'
    `);
    this.stmtSkipAssessmentCampaignItem = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'SKIPPED_FRESH', assessment_id = ?, correlation_id = NULL,
          failure_code = NULL, claim_token = NULL, claimed_at = NULL,
          lease_expires_at = NULL, completed_at = ?, updated_at = ?
      WHERE campaign_id = ? AND canonical_hostname = ? AND claim_token = ?
        AND status = 'IN_PROGRESS'
    `);
    this.stmtFailAssessmentCampaignItem = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'FAILED', failure_code = ?, assessment_id = NULL, claim_token = NULL,
          claimed_at = NULL, lease_expires_at = NULL, completed_at = ?, updated_at = ?
      WHERE campaign_id = ? AND canonical_hostname = ? AND claim_token = ?
        AND status = 'IN_PROGRESS'
    `);
    this.stmtExhaustAssessmentCampaignItem = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'FAILED', failure_code = ?, assessment_id = NULL, correlation_id = NULL,
          claim_token = NULL, claimed_at = NULL, lease_expires_at = NULL,
          completed_at = ?, updated_at = ?
      WHERE campaign_id = ? AND canonical_hostname = ?
    `);
    this.stmtRecoverExpiredCampaignClaims = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'PENDING', correlation_id = NULL, claim_token = NULL,
          claimed_at = NULL, lease_expires_at = NULL, updated_at = ?
      WHERE campaign_id = ? AND status = 'IN_PROGRESS'
        AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?
    `);
    this.stmtResetFailedCampaignItems = this.db.prepare(`
      UPDATE assessment_campaign_items
      SET status = 'PENDING', attempts = 0, correlation_id = NULL, assessment_id = NULL,
          failure_code = NULL, claimed_at = NULL, lease_expires_at = NULL,
          claim_token = NULL, completed_at = NULL, updated_at = ?
      WHERE campaign_id = ? AND status = 'FAILED'
    `);
    this.stmtCampaignItemStatusCounts = this.db.prepare(
      'SELECT status, COUNT(*) AS n FROM assessment_campaign_items WHERE campaign_id = ? GROUP BY status',
    );
    this.stmtCampaignActiveLeases = this.db.prepare(
      `SELECT COUNT(*) AS n FROM assessment_campaign_items
       WHERE campaign_id = ? AND status = 'IN_PROGRESS' AND lease_expires_at > ?`,
    );
    this.stmtCampaignExpiredLeases = this.db.prepare(
      `SELECT COUNT(*) AS n FROM assessment_campaign_items
       WHERE campaign_id = ? AND status = 'IN_PROGRESS' AND lease_expires_at <= ?`,
    );

    /* Phase 6M.2: manifest-specific statements are prepared ONLY when the
     * additive columns exist. Read-only preview on a pre-migration database
     * must remain fully functional without applying any DDL. */
    const campaignColumns = new Set(
      (this.db.pragma('table_info(assessment_campaigns)') as Array<{ name: string }>).map(
        (column) => column.name,
      ),
    );
    const itemColumns = new Set(
      (this.db.pragma('table_info(assessment_campaign_items)') as Array<{ name: string }>).map(
        (column) => column.name,
      ),
    );
    if (campaignColumns.has('manifest_sha256') && itemColumns.has('evidence_ref')) {
      this.stmtInsertManifestAssessmentCampaign = this.db.prepare(`
        INSERT INTO assessment_campaigns (
          campaign_id, origin, status, source_ids, source_snapshot_ids,
          input_file_sha256, selection_limit, available_count, selected_count,
          truncated_count, force_reassess, retry_generation, created_at,
          started_at, paused_at, completed_at, updated_at, last_failure_code,
          manifest_sha256, manifest_fingerprint, manifest_schema_version,
          manifest_source_id, manifest_snapshot_id, manifest_artifact_sha256,
          manifest_scope, manifest_seed, manifest_expected_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      this.stmtInsertManifestAssessmentCampaignItem = this.db.prepare(`
        INSERT INTO assessment_campaign_items (
          campaign_id, canonical_hostname, position, registrable_domain, origin,
          source_ids, source_snapshot_ids, source_refs, lineage_state, status,
          attempts, correlation_id, assessment_id, failure_code, claimed_at,
          lease_expires_at, claim_token, created_at, updated_at, completed_at,
          subject_kind, manifest_sha256, evidence_ref
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      this.stmtSelectAssessmentCampaignByManifest = this.db.prepare(
        'SELECT * FROM assessment_campaigns WHERE manifest_sha256 = ?',
      );
    }
  }

  private countRows(stmt: Database.Statement): number {
    const row = stmt.get() as { n: number } | undefined;
    return row?.n ?? 0;
  }

  private countRowsWithArg(stmt: Database.Statement, ...args: unknown[]): number {
    const row = stmt.get(...args) as { n: number } | undefined;
    return row?.n ?? 0;
  }
}
