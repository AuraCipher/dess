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

-- 9. Automated temporary restrictions (Phase 5F-A; policy: DESS_DECISIONS.md
--    §8.11). Deliberately SEPARATE from the four EX-21 operator lists above:
--    creating, expiring or re-evaluating a temporary restriction never
--    mutates blocked_domains/blocked_mx_hosts/blocked_mx_ips/allowed_domains.
--    Scope is one of:
--      'exact_email' — the exact normalized address (conservative default;
--                      subject_label stays NULL to minimize stored PII —
--                      only the SHA-256 hash identifies the subject)
--      'domain'      — every address at the root domain (requires ≥2
--                      independent high-confidence evidence families)
--    subject_hash is SHA-256 (lowercase hex) of the subject string — a
--    documented, standard hash, never a weak or invented scheme.
--    Expiry is DETERMINISTIC by expires_at (Unix ms): consumers treat a row
--    as inactive once expires_at <= now, even while active is still 1 —
--    correctness never depends on a cleanup task. Rows may linger after
--    expiry (audit trail) but are deactivated by lazy/maintenance sweeps.
--    Phase 5F-B (§8.12): duration_ms records the EXACT policy duration
--    selected from the FINAL score (expires_at = created_at + duration_ms),
--    and outcome records the verification-outcome category behind the
--    restriction — every score-based restriction is 'SUSPICIOUS' (the four
--    categories are VERIFIED / UNCERTAIN / SUSPICIOUS / CONFIRMED_DISPOSABLE).
--    Pre-5F-B databases are migrated at open (idempotent ALTER TABLE) with
--    their true historical 168-hour duration and 'SUSPICIOUS' backfilled.
CREATE TABLE IF NOT EXISTS temporary_restrictions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_type     TEXT NOT NULL CHECK (subject_type IN ('exact_email','domain')),
    subject_hash     TEXT NOT NULL CHECK (length(subject_hash) = 64),
    subject_label    TEXT,                    -- domain only for 'domain' scope; NULL for 'exact_email'
    reason_codes     TEXT NOT NULL,           -- JSON string[] of structured signal/reason codes
    risk_score       INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_threshold   INTEGER NOT NULL CHECK (risk_threshold > 0),
    policy_version   TEXT NOT NULL,
    evidence_digest  TEXT NOT NULL CHECK (length(evidence_digest) = 64),
    created_at       INTEGER NOT NULL,
    expires_at       INTEGER NOT NULL CHECK (expires_at > created_at),
    duration_ms      INTEGER NOT NULL CHECK (duration_ms > 0), -- Phase 5F-B: exact duration derived from the FINAL score
    outcome          TEXT NOT NULL CHECK (outcome IN ('VERIFIED','UNCERTAIN','SUSPICIOUS','CONFIRMED_DISPOSABLE')), -- Phase 5F-B: outcome category behind the restriction
    active           INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1))
);

-- At most ONE active restriction per (subject_type, subject). The partial
-- unique index makes duplicate-active prevention a database invariant, safe
-- under concurrent creators and across store instances.
CREATE UNIQUE INDEX IF NOT EXISTS idx_temp_restrictions_active_subject
    ON temporary_restrictions(subject_type, subject_hash) WHERE active = 1;
-- Expiry sweeps and due-restriction maintenance scans.
CREATE INDEX IF NOT EXISTS idx_temp_restrictions_expires_at
    ON temporary_restrictions(expires_at);

-- 10. Internal velocity observations (Phase 5F-C; policy: DESS_DECISIONS.md
--     §8.13, EX-16). Raw submissions DESS itself observed — DOMAIN velocity
--     keys on (normalized email, domain), MX-IP velocity on (normalized
--     email, domain, primary routing IP). PRIVACY: the email address is
--     NEVER stored — only its SHA-256 hash (the documented, standard
--     subject-hash convention shared with temporary_restrictions). The
--     domain and IP are stored plainly because the rest of the schema
--     (blocked_domains, verification_logs, domain_intelligence) already
--     stores them and they are infrastructure facts, not personal data.
--     No client IP, no local part, no user agent — nothing else.
--     DEDUP: the unique indexes are the database-level duplicate invariant;
--     the 24-hour sliding dedup window is enforced atomically by the
--     record statements (INSERT ... ON CONFLICT DO UPDATE ... WHERE the
--     existing row is at least dedupWindowMs old), so correctness never
--     depends on cleanup and concurrent creators across instances can
--     never count one submission twice. WINDOW QUERIES always filter by
--     observed_at against their own cutoff — expired rows never count even
--     when physical cleanup has not run yet. RETENTION: bounded to
--     VELOCITY_POLICY.retentionMs (24 h = exactly the dedup period; a row
--     older than that can neither suppress a duplicate nor count in any
--     window) — purged by the retention timer, never per request.
--     No `id` column: the natural unique key IS the dedup identity; rowid
--     is never needed (no per-row update/delete by id exists).
--     These are verification-SUBMISSION observations: DESS does not know
--     whether a user completed a registration elsewhere, so nothing here
--     may be reported as a confirmed signup.
CREATE TABLE IF NOT EXISTS velocity_domain_observations (
    email_hash  TEXT NOT NULL CHECK (length(email_hash) = 64),  -- SHA-256 hex of the normalized email (never cleartext)
    domain      TEXT NOT NULL,                                  -- normalized registrable domain
    observed_at INTEGER NOT NULL                                -- Unix ms
);
-- Database-level duplicate invariant for (email, domain) — one row per
-- subject pair; record() refreshes its timestamp when the dedup period
-- has fully elapsed (see local-store.ts).
CREATE UNIQUE INDEX IF NOT EXISTS idx_velocity_domain_subject
    ON velocity_domain_observations(email_hash, domain);
-- Rolling-window distinct counts for one domain.
CREATE INDEX IF NOT EXISTS idx_velocity_domain_window
    ON velocity_domain_observations(domain, observed_at);

CREATE TABLE IF NOT EXISTS velocity_mxip_observations (
    email_hash  TEXT NOT NULL CHECK (length(email_hash) = 64),  -- SHA-256 hex of the normalized email (never cleartext)
    domain      TEXT NOT NULL,                                  -- normalized registrable domain the email was submitted to
    ip          TEXT NOT NULL,                                  -- canonical primary mail-routing IP (IPv4/IPv6)
    observed_at INTEGER NOT NULL                                -- Unix ms
);
-- Database-level duplicate invariant for (email, domain, IP).
CREATE UNIQUE INDEX IF NOT EXISTS idx_velocity_mxip_subject
    ON velocity_mxip_observations(email_hash, domain, ip);
-- Rolling-window distinct counts for one IP (addresses AND domains).
CREATE INDEX IF NOT EXISTS idx_velocity_mxip_window
    ON velocity_mxip_observations(ip, observed_at);

CREATE INDEX IF NOT EXISTS idx_source_syncs_source_time ON intelligence_source_syncs(source_id, attempted_at);

-- 11. Provenance-aware intelligence evidence ledger — source snapshots
--     (Phase 6B; policy: DESS_DECISIONS.md §8.17 and the ingestion model in
--     DESS_INTELLIGENCE_SOURCES.md). This table records EVERY controlled
--     ingestion attempt — successful AND failed — for the intelligence
--     sources selected in Phase 6A/6B. EVIDENCE ONLY: no row here ever
--     mutates blocked_domains/blocked_mx_hosts/blocked_mx_ips/allowed_domains,
--     temporary restrictions, risk scoring or verification outcomes, and no
--     consumer in this phase may use these rows for enforcement.
--     validation_state: 'validated' (artifact retrieved, parsed, validated
--     and fully accepted) or 'failed' (any required step failed; diagnostics
--     holds the sanitized reason). Exactly ONE snapshot per source may have
--     activated = 1 (the last-good snapshot); activation happens INSIDE the
--     same transaction that inserts the snapshot and its evidence rows, so a
--     failed import can never partially activate. A failed attempt never
--     replaces or erases last-good evidence.
--     source_generated_at is stored in RAW SOURCE UNITS — FakeFilter's epoch
--     SECONDS are preserved exactly as published (never converted to DESS's
--     millisecond convention); sources without a generation timestamp store
--     NULL (never invented). diagnostics is single-line, length-bounded and
--     free of raw feed content, credentials and email addresses.
--     No cleartext email addresses and no velocity observations exist in the
--     intelligence ledger (imported feed presence is not a submission).
CREATE TABLE IF NOT EXISTS source_snapshots (
    snapshot_id         TEXT PRIMARY KEY,
    source_id           TEXT NOT NULL,
    retrieved_at        INTEGER NOT NULL,          -- DESS retrieval time (Unix ms)
    validation_state    TEXT NOT NULL CHECK (validation_state IN ('validated','failed')),
    artifact_sha256     TEXT CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
    artifact_bytes      INTEGER CHECK (artifact_bytes IS NULL OR artifact_bytes >= 0),
    parsed_count        INTEGER NOT NULL DEFAULT 0 CHECK (parsed_count >= 0),
    accepted_count      INTEGER NOT NULL DEFAULT 0 CHECK (accepted_count >= 0),
    rejected_count      INTEGER NOT NULL DEFAULT 0 CHECK (rejected_count >= 0),
    duplicate_count     INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
    source_generated_at INTEGER,                   -- RAW source units (see above); NULL = source provides none
    parser_version      TEXT,
    importer_version    TEXT,
    diagnostics         TEXT,
    activated           INTEGER NOT NULL DEFAULT 0 CHECK (activated IN (0,1))
);

CREATE INDEX IF NOT EXISTS idx_source_snapshots_source_time
    ON source_snapshots(source_id, retrieved_at);
CREATE INDEX IF NOT EXISTS idx_source_snapshots_source_activated
    ON source_snapshots(source_id, activated);

-- 12. Provenance-aware intelligence evidence ledger — per-domain source
--     evidence (Phase 6B). ONE row per (source, snapshot, canonical hostname)
--     observation version. PRESERVATION RULES: rows are immutable history
--     except the denormalized present_in_current flag; a domain disappearing
--     from a newer valid snapshot is marked absent (present_in_current = 0)
--     and its earlier evidence is NEVER deleted; a reappearing domain creates
--     a NEW row (a new observation version) — history is never rewritten.
--     Withdrawal is NOT a block decision and NOT an allow decision; it only
--     records that the source no longer lists the entry.
--     source_first_seen/source_last_seen hold SOURCE-PROVIDED timestamps in
--     RAW source units (FakeFilter: epoch SECONDS; Source C: always NULL —
--     its format provides no per-domain timestamps and DESS never fabricates
--     any). dess_first_observed/dess_last_observed are DESS's OWN epoch
--     MILLISECONDS — deliberately distinct from both feed freshness and
--     source-provided timestamps. entry_kind distinguishes an exact-host
--     record from a root-domain record; matching semantics are EXACT
--     canonical hostname only — no parent/child/sibling inheritance, no
--     wildcard matching, and entries are never broadened beyond what the
--     publisher listed. lineage_state is the typed independence assessment of
--     this source's observation relative to the other ingested sources
--     (UNKNOWN when independence cannot be established; feed presence alone
--     is never a confidence score). providers holds the validated JSON
--     provider list (FakeFilter's monitoring-site grouping) or NULL for
--     sources without per-domain attribution.
CREATE TABLE IF NOT EXISTS source_domain_evidence (
    canonical_hostname  TEXT NOT NULL,
    registrable_domain  TEXT NOT NULL,
    source_id           TEXT NOT NULL,
    snapshot_id         TEXT NOT NULL,
    source_first_seen   INTEGER,                   -- RAW source units; NULL = source provides none
    source_last_seen    INTEGER,                   -- RAW source units; NULL = source provides none
    dess_first_observed INTEGER NOT NULL,          -- Unix ms (DESS observation)
    dess_last_observed  INTEGER NOT NULL,          -- Unix ms (DESS observation)
    entry_kind          TEXT NOT NULL CHECK (entry_kind IN ('root_domain','exact_host')),
    lineage_state       TEXT NOT NULL CHECK (lineage_state IN ('INDEPENDENT','SHARED_LINEAGE','POTENTIAL_CORRELATION','UNKNOWN')),
    present_in_current  INTEGER NOT NULL DEFAULT 1 CHECK (present_in_current IN (0,1)),
    providers           TEXT,                      -- JSON string[] (source-provided grouping) or NULL
    CHECK (dess_last_observed >= dess_first_observed)
);

-- One observation version per (source, snapshot, hostname).
CREATE UNIQUE INDEX IF NOT EXISTS idx_source_evidence_identity
    ON source_domain_evidence(source_id, snapshot_id, canonical_hostname);
-- Per-host history lookups (all versions across all sources).
CREATE INDEX IF NOT EXISTS idx_source_evidence_hostname
    ON source_domain_evidence(canonical_hostname);
-- Current-view scans per source (withdrawal diffing, evidence consumers).
CREATE INDEX IF NOT EXISTS idx_source_evidence_source_current
    ON source_domain_evidence(source_id, present_in_current);

-- 13. DESS-owned candidate-domain assessments (Phase 6C; policy:
--     DESS_DECISIONS.md §8.18 and the assessment model in
--     DESS_INTELLIGENCE_SOURCES.md §10). EVIDENCE ONLY: one row records what
--     DESS's OWN infrastructure components observed about a source-listed
--     candidate. It NEVER blocks, allows, restricts, scores, classifies or
--     changes a verification result; classification_state is structurally
--     NOT_CLASSIFIED. Imported source claims remain in
--     source_domain_evidence — this table stores DESS-owned observations plus
--     references to the source snapshots/claims that caused selection.
--     No cleartext email address is stored. All DESS timestamps are Unix
--     MILLISECONDS; source-provided timestamps stay in their RAW units inside
--     source_refs. Assessments are append-only history: a reassessment inserts
--     a NEW row and never rewrites an earlier one.
CREATE TABLE IF NOT EXISTS domain_assessments (
    assessment_id          TEXT PRIMARY KEY,
    canonical_hostname     TEXT NOT NULL,
    registrable_domain     TEXT NOT NULL,
    source_ids             TEXT NOT NULL,           -- JSON string[]: contributing source identities
    source_snapshot_ids    TEXT NOT NULL,           -- JSON string[]: snapshots that led to selection
    source_refs            TEXT NOT NULL,           -- JSON array: per-source claim provenance + lineage
    lineage_state          TEXT NOT NULL CHECK (lineage_state IN ('INDEPENDENT','SHARED_LINEAGE','POTENTIAL_CORRELATION','UNKNOWN')),
    created_at             INTEGER NOT NULL,        -- assessment start (Unix ms)
    completed_at           INTEGER,                 -- assessment completion (Unix ms); NULL = not completed
    success                INTEGER NOT NULL CHECK (success IN (0,1)),
    dns_status             TEXT NOT NULL CHECK (dns_status IN ('ok','degraded','unavailable')),
    has_mx                 INTEGER,                 -- 1/0/NULL (NULL = indeterminate, never "absent")
    null_mx                INTEGER,                 -- 1/0/NULL (RFC 7508; NULL = indeterminate)
    used_a_fallback        INTEGER NOT NULL DEFAULT 0 CHECK (used_a_fallback IN (0,1)),
    primary_mx_host        TEXT,
    primary_mx_ip          TEXT,
    has_spf                INTEGER,                 -- 1/0/NULL tri-state
    has_dmarc              INTEGER,                 -- 1/0/NULL tri-state
    mx_hosts               TEXT,                    -- JSON string[] (bounded)
    a_record_ips           TEXT,                    -- JSON string[] (bounded)
    asn_database_available INTEGER NOT NULL DEFAULT 0 CHECK (asn_database_available IN (0,1)),
    asn_number             INTEGER,
    asn_org                TEXT,
    asn_database_build_epoch INTEGER,
    smtp_opt_in            INTEGER NOT NULL DEFAULT 0 CHECK (smtp_opt_in IN (0,1)),
    smtp_attempted         INTEGER NOT NULL DEFAULT 0 CHECK (smtp_attempted IN (0,1)),
    smtp_status            TEXT,                    -- SmtpProbeStatus | NULL
    smtp_reason            TEXT,
    smtp_code              INTEGER,
    smtp_reply             TEXT,
    smtp_error_code        TEXT,
    smtp_duration_ms       INTEGER,
    smtp_catch_all         INTEGER,                 -- 1/0/NULL tri-state
    outcomes               TEXT NOT NULL,           -- JSON AssessmentOutcome[]
    component_errors       TEXT NOT NULL DEFAULT '[]', -- JSON string[] (sanitized, bounded)
    policy_version         TEXT NOT NULL,
    implementation_version TEXT NOT NULL,
    classification_state   TEXT NOT NULL DEFAULT 'NOT_CLASSIFIED' CHECK (classification_state = 'NOT_CLASSIFIED'),
    failure_code           TEXT,
    failure_message        TEXT,
    CHECK (completed_at IS NULL OR completed_at >= created_at)
);

-- Latest/history lookups per exact hostname (never a parent-domain collapse).
CREATE INDEX IF NOT EXISTS idx_domain_assessments_hostname_time
    ON domain_assessments(canonical_hostname, created_at DESC);
-- Batch/status scans in assessment order.
CREATE INDEX IF NOT EXISTS idx_domain_assessments_created_at
    ON domain_assessments(created_at DESC);

-- 15. Assessment campaigns (Phase 6I; DESS_DECISIONS.md §8.25). A campaign
--     FREEZES an operator-selected candidate set at creation time. Later
--     source synchronizations or operator-file edits cannot alter it. A
--     campaign is orchestration metadata only: every observation still lives
--     in the append-only domain_assessments table above, and no campaign row
--     can block, allow, restrict, score or classify anything.
CREATE TABLE IF NOT EXISTS assessment_campaigns (
    campaign_id            TEXT PRIMARY KEY,
    origin                 TEXT NOT NULL CHECK (origin IN ('SOURCE_SNAPSHOT','OPERATOR_INPUT')),
    status                 TEXT NOT NULL CHECK (status IN ('READY','RUNNING','PAUSED','COMPLETED','COMPLETED_WITH_ERRORS','FAILED')),
    source_ids             TEXT NOT NULL,           -- JSON string[]; operator = the single explicit origin marker
    source_snapshot_ids    TEXT NOT NULL,           -- JSON string[]; operator must remain []
    input_file_sha256      TEXT,                    -- operator input bytes hash; NULL for source snapshots
    selection_limit        INTEGER,                 -- requested limit; NULL = explicit --all
    available_count        INTEGER NOT NULL CHECK (available_count >= 0),
    selected_count         INTEGER NOT NULL CHECK (selected_count >= 0),
    truncated_count        INTEGER NOT NULL CHECK (truncated_count >= 0),
    force_reassess         INTEGER NOT NULL DEFAULT 0 CHECK (force_reassess IN (0,1)),
    retry_generation       INTEGER NOT NULL DEFAULT 0 CHECK (retry_generation >= 0),
    created_at             INTEGER NOT NULL,
    started_at             INTEGER,
    paused_at              INTEGER,
    completed_at           INTEGER,
    updated_at             INTEGER NOT NULL,
    last_failure_code      TEXT,
    -- Phase 6M.2: immutable manifest identity for a frozen-manifest campaign.
    -- Legacy source/operator campaigns leave every column NULL, so existing
    -- rows and lifecycle semantics are unchanged. The exact-byte SHA-256 is
    -- the idempotency key; its partial unique index is defined below.
    manifest_sha256        TEXT CHECK (manifest_sha256 IS NULL OR length(manifest_sha256) = 64),
    manifest_fingerprint   TEXT CHECK (manifest_fingerprint IS NULL OR length(manifest_fingerprint) = 64),
    manifest_schema_version TEXT,
    manifest_source_id     TEXT,
    manifest_snapshot_id   TEXT,
    manifest_artifact_sha256 TEXT CHECK (manifest_artifact_sha256 IS NULL OR length(manifest_artifact_sha256) = 64),
    manifest_scope         TEXT CHECK (manifest_scope IS NULL OR manifest_scope IN ('all','root_domain','exact_host')),
    manifest_seed          TEXT,
    manifest_expected_count INTEGER CHECK (manifest_expected_count IS NULL OR manifest_expected_count >= 0),
    CHECK (selected_count <= available_count),
    CHECK (truncated_count = available_count - selected_count),
    CHECK (completed_at IS NULL OR completed_at >= created_at),
    CHECK (
        (origin = 'OPERATOR_INPUT' AND input_file_sha256 IS NOT NULL)
        OR (origin = 'SOURCE_SNAPSHOT' AND input_file_sha256 IS NULL)
    ),
    CHECK (
        (origin = 'OPERATOR_INPUT' AND source_snapshot_ids = '[]')
        OR (origin = 'SOURCE_SNAPSHOT' AND source_snapshot_ids <> '[]')
    ),
    CHECK (
        manifest_sha256 IS NULL
        OR (
            manifest_fingerprint IS NOT NULL
            AND manifest_schema_version IS NOT NULL
            AND manifest_source_id IS NOT NULL
            AND manifest_snapshot_id IS NOT NULL
            AND manifest_artifact_sha256 IS NOT NULL
            AND manifest_scope IS NOT NULL
            AND manifest_seed IS NOT NULL
            AND manifest_expected_count IS NOT NULL
            AND selected_count = manifest_expected_count
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_campaigns_status_updated
    ON assessment_campaigns(status, updated_at DESC);

-- Phase 6M.2: a frozen manifest can be materialized AT MOST ONCE. The partial
-- unique index is the database-enforced idempotency boundary; legacy campaigns
-- (NULL) are outside it. Concurrent creators race safely: one wins, the other
-- observes the committed campaign.
CREATE UNIQUE INDEX IF NOT EXISTS idx_campaigns_manifest_sha256
    ON assessment_campaigns(manifest_sha256) WHERE manifest_sha256 IS NOT NULL;

-- 16. Per-candidate campaign checkpoints. The candidate's exact hostname,
--     provenance and frozen selection position are stored here, so a resume
--     never depends on current source evidence or the operator's file.
--     `claim_token`/`correlation_id` implement expiring worker leases; the
--     assessment row and this checkpoint are written in ONE transaction so the
--     crash window (assessment committed without checkpoint) cannot occur.
CREATE TABLE IF NOT EXISTS assessment_campaign_items (
    campaign_id           TEXT NOT NULL,
    canonical_hostname    TEXT NOT NULL,
    position              INTEGER NOT NULL CHECK (position >= 0),
    registrable_domain    TEXT NOT NULL,
    origin                TEXT NOT NULL CHECK (origin IN ('SOURCE_SNAPSHOT','OPERATOR_INPUT')),
    source_ids            TEXT NOT NULL,            -- JSON string[]
    source_snapshot_ids   TEXT NOT NULL,            -- JSON string[]; operator must remain []
    source_refs           TEXT NOT NULL,            -- JSON SourceAssessmentRef[]; operator must remain []
    lineage_state         TEXT NOT NULL CHECK (lineage_state IN ('INDEPENDENT','SHARED_LINEAGE','POTENTIAL_CORRELATION','UNKNOWN')),
    status                TEXT NOT NULL CHECK (status IN ('PENDING','IN_PROGRESS','COMPLETED','FAILED','SKIPPED_FRESH')),
    attempts              INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    correlation_id        TEXT,                     -- planned attempt identity while claimed
    assessment_id         TEXT,                     -- persisted assessment (or retained fresh assessment on SKIPPED_FRESH)
    failure_code          TEXT,
    claimed_at            INTEGER,
    lease_expires_at      INTEGER,
    claim_token           TEXT,
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    completed_at          INTEGER,
    -- Phase 6M.2: manifest-bound item provenance. Legacy campaigns leave all
    -- three columns NULL. A manifest-bound item always carries the exact
    -- published subject kind, the immutable campaign manifest SHA-256 and a
    -- stable reference to the source_domain_evidence row that proved
    -- membership in the frozen snapshot.
    subject_kind          TEXT CHECK (subject_kind IS NULL OR subject_kind IN ('root_domain','exact_host')),
    manifest_sha256       TEXT CHECK (manifest_sha256 IS NULL OR length(manifest_sha256) = 64),
    evidence_ref          TEXT,
    PRIMARY KEY (campaign_id, canonical_hostname),
    CHECK (
        status <> 'IN_PROGRESS'
        OR (claim_token IS NOT NULL AND correlation_id IS NOT NULL
            AND claimed_at IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    CHECK (
        status IN ('COMPLETED','FAILED','SKIPPED_FRESH')
        OR completed_at IS NULL
    ),
    CHECK (
        status NOT IN ('COMPLETED','FAILED','SKIPPED_FRESH')
        OR completed_at IS NOT NULL
    ),
    CHECK (status <> 'FAILED' OR failure_code IS NOT NULL),
    CHECK (
        origin <> 'OPERATOR_INPUT'
        OR (source_snapshot_ids = '[]' AND source_refs = '[]' AND lineage_state = 'UNKNOWN')
    ),
    CHECK (origin <> 'SOURCE_SNAPSHOT' OR source_refs <> '[]'),
    CHECK (
        manifest_sha256 IS NULL
        OR (subject_kind IS NOT NULL AND evidence_ref IS NOT NULL)
    )
);

-- Frozen deterministic execution order within one campaign.
CREATE UNIQUE INDEX IF NOT EXISTS idx_campaign_items_position
    ON assessment_campaign_items(campaign_id, position);
-- Eligible-claim scans and status counts.
CREATE INDEX IF NOT EXISTS idx_campaign_items_campaign_status
    ON assessment_campaign_items(campaign_id, status, position);
-- Expiring-lease lookup for stale-claim recovery.
CREATE INDEX IF NOT EXISTS idx_campaign_items_claim
    ON assessment_campaign_items(campaign_id, status, lease_expires_at);
-- Phase 6M.2: manifest-bound item membership and provenance audits.
CREATE INDEX IF NOT EXISTS idx_campaign_items_manifest
    ON assessment_campaign_items(manifest_sha256, campaign_id) WHERE manifest_sha256 IS NOT NULL;
