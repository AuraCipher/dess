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

-- 6. Persistent domain intelligence (Phase 5C — database-first verification).
--    One row per normalized registrable domain (UNIQUE). `domain` is the sole
--    PRIMARY KEY (the natural key); the implicit SQLite rowid serves as the
--    surrogate `id` exposed by LocalStore (SELECT rowid AS id). Tri-state
--    booleans are 1/0/NULL where NULL means "unknown" — an indeterminate DNS
--    query is NEVER stored as confirmed absence. DNS record collections are
--    stored as validated JSON. All timestamps are Unix MILLISECONDS.
CREATE TABLE IF NOT EXISTS domain_intelligence (
    domain                   TEXT PRIMARY KEY,
    mx_records               TEXT,                    -- JSON: [{exchange, priority}] sorted
    mx_hosts                 TEXT,                    -- JSON: string[] (no Null-MX ".")
    primary_mx_host          TEXT,
    primary_mx_ip            TEXT,
    primary_mx_ips           TEXT,                    -- JSON: string[]
    has_mx                   INTEGER,                 -- 1/0/NULL tri-state
    has_a_record             INTEGER,                 -- 1/0/NULL tri-state
    used_a_record_fallback   INTEGER NOT NULL DEFAULT 0 CHECK (used_a_record_fallback IN (0,1)),
    null_mx                  INTEGER,                 -- 1/0/NULL tri-state (RFC 7508)
    has_spf                  INTEGER,                 -- 1/0/NULL tri-state
    has_dmarc                INTEGER,                 -- 1/0/NULL tri-state
    asn_database_available   INTEGER NOT NULL DEFAULT 0 CHECK (asn_database_available IN (0,1)),
    asn_number               INTEGER,
    asn_org                  TEXT,
    asn_db_build_epoch       INTEGER,                 -- MMDB build epoch (ms); NULL = unknown, never invented
    dns_status               TEXT NOT NULL CHECK (dns_status IN ('ok','degraded','unavailable')),
    intelligence_status      TEXT NOT NULL CHECK (intelligence_status IN ('fresh','degraded','unavailable')),
    risk_score               INTEGER,                 -- nullable until scoring is implemented (EX-17)
    classification           TEXT,                    -- nullable until scoring is implemented
    section_expiries         TEXT,                    -- JSON: {"mx":ms,"a":ms,"spf":ms,"dmarc":ms}
    first_seen_at            INTEGER NOT NULL,
    last_checked_at          INTEGER NOT NULL,
    expires_at               INTEGER NOT NULL,
    asn_expires_at           INTEGER,                 -- NULL while no ASN data has ever been stored
    last_successful_check_at INTEGER,
    last_error_at            INTEGER,
    last_error               TEXT,
    check_count              INTEGER NOT NULL DEFAULT 0,
    created_at               INTEGER NOT NULL,
    updated_at               INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_intelligence_expires_at ON domain_intelligence(expires_at);
CREATE INDEX IF NOT EXISTS idx_intelligence_asn_expires_at ON domain_intelligence(asn_expires_at);
CREATE INDEX IF NOT EXISTS idx_intelligence_status ON domain_intelligence(intelligence_status);

-- 7. Threat-intelligence source registry (Phase 5C — management infrastructure
--    only: no providers, URLs or sync activity are invented here; OD-02/OD-03
--    govern actual sources and remain open).
CREATE TABLE IF NOT EXISTS intelligence_sources (
    source_id               TEXT PRIMARY KEY,
    source_name             TEXT NOT NULL,
    source_url              TEXT,
    source_type             TEXT NOT NULL,
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    trust_level             TEXT NOT NULL DEFAULT 'unverified',
    license_information     TEXT,
    last_attempted_at       INTEGER,
    last_successful_sync_at INTEGER,
    imported_count          INTEGER NOT NULL DEFAULT 0,
    rejected_count          INTEGER NOT NULL DEFAULT 0,
    source_status           TEXT NOT NULL DEFAULT 'registered',
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

-- 8. Per-source synchronization history (one row per sync attempt, audit only).
CREATE TABLE IF NOT EXISTS intelligence_source_syncs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id       TEXT NOT NULL,
    attempted_at    INTEGER NOT NULL,
    successful      INTEGER NOT NULL CHECK (successful IN (0,1)),
    imported_count  INTEGER NOT NULL DEFAULT 0,
    rejected_count  INTEGER NOT NULL DEFAULT 0,
    sync_status     TEXT NOT NULL,
    error           TEXT
);

CREATE INDEX IF NOT EXISTS idx_source_syncs_source_time ON intelligence_source_syncs(source_id, attempted_at);
