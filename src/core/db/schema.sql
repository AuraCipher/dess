-- ==============================================================================
-- [DESS] schema.sql — canonical SQLite schema for the DESS storage engine
--
-- Source of truth: master blueprint §7 (immutable; transcribed verbatim for
-- implementation, EX-21). Managed by src/core/db/local-store.ts and executed
-- on every store initialization. Every DDL statement is idempotent
-- (IF NOT EXISTS), so opening an existing database is a no-op.
--
-- All timestamps are Unix MILLISECONDS stored as INTEGER.
-- No foreign keys exist yet (EX-21 defines none; no migration framework —
-- the schema is forward-only per DESS_DECISIONS.md).
-- ==============================================================================

-- journal_mode persists with the database file; synchronous, foreign_keys and
-- busy_timeout are per-connection and are also re-asserted by LocalStore on
-- every open. These values are the Phase 4 implementation defaults
-- (OD-14 tuning stays open in DESS_DECISIONS.md §9).
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

-- 1. Master disposable-domains table (seed + sync + auto-ban sources).
CREATE TABLE IF NOT EXISTS blocked_domains (
    domain   TEXT PRIMARY KEY,
    source   TEXT NOT NULL,             -- 'seed' | 'github_sync' | 'auto_ban' | 'manual'
    added_at INTEGER NOT NULL          -- Unix timestamp (ms)
);

-- 2. Blocked mail-server hostnames (catches new domains on old burner servers).
CREATE TABLE IF NOT EXISTS blocked_mx_hosts (
    mx_host  TEXT PRIMARY KEY,
    source   TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

-- 3. Blocked mail-server IP addresses (optional ASN metadata; filled by later phases).
CREATE TABLE IF NOT EXISTS blocked_mx_ips (
    mx_ip      TEXT PRIMARY KEY,
    asn_number INTEGER,
    asn_org    TEXT,
    source     TEXT NOT NULL,
    added_at   INTEGER NOT NULL
);

-- 4. Operator allowlist (overrides all blocks; exact-domain matching only).
CREATE TABLE IF NOT EXISTS allowed_domains (
    domain   TEXT PRIMARY KEY,
    notes    TEXT,
    added_at INTEGER NOT NULL
);

-- 5. Verification audit & velocity-tracking log (30-day retention, EX-24).
CREATE TABLE IF NOT EXISTS verification_logs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    normalized_email TEXT NOT NULL,
    root_domain      TEXT NOT NULL,
    primary_mx_ip    TEXT,
    is_valid         INTEGER NOT NULL,  -- 1 = true, 0 = false
    risk_score       INTEGER NOT NULL,  -- 0–100 (EX-17)
    block_reason     TEXT NOT NULL,
    client_ip        TEXT,
    created_at       INTEGER NOT NULL
);

-- Query indexes specified by the blueprint (§7).
CREATE INDEX IF NOT EXISTS idx_logs_domain_time ON verification_logs(root_domain, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_mxip_time ON verification_logs(primary_mx_ip, created_at);
