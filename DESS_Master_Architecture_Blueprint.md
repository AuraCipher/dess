# DRESS (Disposable Email Shield Service) — Master Architecture & Implementation Blueprint

> **Project Name:** DRESS (`dress-email-shield`) — **D**isposable **E**mail **S**hield **S**ervice  
> **Document Version:** 1.0.0 (Locked Master Specification)  
> **Architecture Mode:** Dual-Mode (Standalone Microservice + Drop-In Portable Library)  
> **Runtime Stack:** Node.js (v20+), TypeScript (v5+), Embedded SQLite (`better-sqlite3`), Native DNS/TCP  
> **External Paid APIs:** Zero (100% Self-Hosted, Offline-Capable)  
> **Containerization:** Zero Docker Required  

---

## Table of Contents

1. [Executive Summary & Core Philosophy](#1-executive-summary--core-philosophy)
2. [Locked Architectural Decisions](#2-locked-architectural-decisions)
3. [End-to-End Verification Pipeline & Flowchart](#3-end-to-end-verification-pipeline--flowchart)
4. [Complete Repository Folder Structure](#4-complete-repository-folder-structure)
5. [File-by-File Technical Specification](#5-file-by-file-technical-specification)
6. [Configuration & Dependency Files (`package.json`, `tsconfig.json`, `.env.example`)](#6-configuration--dependency-files-packagejson-tsconfigjson-envexample)
7. [Database Schema & Memory Caching Strategy (`schema.sql`)](#7-database-schema--memory-caching-strategy-schemasql)
8. [Scoring Algorithm, Risk Weights & Auto-Ban Engine](#8-scoring-algorithm-risk-weights--auto-ban-engine)
9. [Step-by-Step Build & Execution Roadmap](#9-step-by-step-build--execution-roadmap)
10. [Standalone Mode Setup & Usage Guide (`README.md` Spec)](#10-standalone-mode-setup--usage-guide-readmemd-spec)
11. [Portable Mode Integration Guide (`PORTABLE-HELPER.md` Spec)](#11-portable-mode-integration-guide-portable-helpermd-spec)
12. [Offline ASN Database Guide (`MAXMIND-ASN-FILE.md` Spec)](#12-offline-asn-database-guide-maxmind-asn-filemd-spec)
13. [Open-Source Threat Intelligence Sources](#13-open-source-threat-intelligence-sources)
14. [Production Hardening, Port 25 & Edge Cases](#14-production-hardening-port-25--edge-cases)
15. [Testing Matrix & Verification Checklist](#15-testing-matrix--verification-checklist)

---

## 1. Executive Summary & Core Philosophy

**DRESS (Disposable Email Shield Service)** is an uncompromising, multi-layered disposable and temporary email detection engine built in TypeScript for Node.js. Unlike basic validators that rely solely on static JSON arrays or paid third-party verification APIs, DRESS performs deep infrastructure inspection, active SMTP probing, ASN fingerprinting, lexical entropy analysis, and automated self-learning to stop both well-known burner services and newly registered throwaway domains.

### Core Design Pillars

1. **Zero External Paid APIs:**
   * Every verification check runs locally inside your Node.js process using native `dns/promises`, raw `net` TCP sockets, an offline MaxMind `.mmdb` ASN database, and an embedded SQLite storage engine.
   * No external HTTP calls occur during user signup verification.
2. **Zero Docker / Zero External Daemons Required:**
   * No Redis server, PostgreSQL instance, RabbitMQ broker, or Docker Compose orchestration is required.
   * State is managed in-memory via V8 `Set` and `Map` structures (`MAIL FROM` -> `RCPT TO`) to detect catch-all burner servers without sending mail. Auto-degrades safely if host blocks Port 25.
* **Repo Architecture:** **Decoupled `standalone/` + `src/core/`** Ensures `src/core/` has zero imports from `standalone/` or `scripts/`, allowing clean copy-paste portability.
* **Documentation Strategy:** **Modular Markdown Guides** Root `README.md` links cleanly to `PORTABLE-HELPER.md` and `MAXMIND-ASN-FILE.md` for frictionless onboarding.

---

## 3. End-to-End Verification Pipeline & Flowchart

When `shield.verify(email)` is called, the email passes through **six deterministic stages**. Short-circuit exits occur immediately when definitive block or allow conditions are met to preserve CPU and network resources.

```text
====================================================================================
                       DRESS VERIFICATION PIPELINE FLOWCHART
====================================================================================

                        [ Input: Raw Email String ]
                                     │
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 1: Syntax & Normalization Engine (normalizer.ts)                           │
│  1. Trim whitespace & convert to lowercase                                       │
│  2. Validate strict RFC 5322 syntax & reject malformed punycode/IDN homographs   │
│  3. Extract local-part and domain                                                │
│  4. Parse root registrable domain via Public Suffix List (tldts)                 │
│     (e.g., "://mailinator.com" -> root: "mailinator.com")                   │
│  5. Normalize provider tricks:                                                   │
│     • Strip "+tag" subaddressing ("john+spam@gmail.com" -> "john@gmail.com")     │
│     • Strip dots on Gmail/Googlemail ("j.o.h.n@gmail.com" -> "john@gmail.com")   │
└────────────────────────────────────┬─────────────────────────────────────────────┘
                                     │
                        ┌────────────┴────────────┐
                        │ Invalid Syntax?         │
                        ▼ YES                     ▼ NO
              [ BLOCK: INVALID_SYNTAX ]           │
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 2: O(1) In-Memory Blocklist & Allowlist Lookup (local-store.ts)            │
│  1. Check custom Allowlist Set (VIP/trusted corporate domains) -> PASS if found  │
│  2. Check exact domain & root domain against `blockedDomains` RAM Set            │
│  3. Check quarantined domains from auto-ban SQLite table                         │
└────────────────────────────────────┬─────────────────────────────────────────────┘
                                     │
                        ┌────────────┴────────────┐
                        │ Match Found?            │
                        ▼ YES                     ▼ NO
             [ BLOCK: KNOWN_DISPOSABLE ]          │
                                                  ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 3: Real-Time DNS & MX Infrastructure Fingerprinting (dns-intel.ts)         │
│  1. Parallel DNS queries (strict 800ms AbortController timeout):                 │
│     • resolveMx(domain) -> Sort by lowest priority exchange                      │
│     • resolve4(domain)  -> Fallback A record if no MX exists                     │
│     • resolveTxt(domain) -> Parse SPF ("v=spf1")                                 │
│     • resolveTxt("_dmarc." + domain) -> Parse DMARC ("v=DMARC1")                 │
│  2. If no MX and no A record -> BLOCK (DEAD_DOMAIN_NO_DNS)                       │
│  3. Resolve primary MX hostname to IPv4 address(es)                              │
│  4. Check MX Hostname & MX IP against `blockedMxHosts` & `blockedMxIps` Sets     │
│     (Catches brand-new burner domains hosted on known temp-mail servers!)        │
│  5. Query offline GeoLite2-ASN.mmdb using MX IP:                               │
│     • Extract ASN Number & Organization (e.g., AS14061 DigitalOcean, LLC)        │
│     • Flag if ASN matches known cheap VPS / bulletproof hosting providers        │
└────────────────────────────────────┬─────────────────────────────────────────────┘
│
┌────────────┴────────────┐
│ Known Burner MX Host/IP?│
▼ YES                     ▼ NO
[ BLOCK: BURNER_INFRASTRUCTURE ]     │
▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 4: Active SMTP & Catch-All Prober (smtp-prober.ts) [Conditional]           │
│  • Skipped if: enableSmtpProbe === false OR host Port 25 is blocked OR         │
│    domain uses verified enterprise MX (Google Workspace, Microsoft 365, etc.)    │
│  1. Open raw TCP socket to primary MX host on Port 25 (1500ms timeout)           │
│  2. Read 220 banner -> Send EHLO <configuredHeloDomain>                         │
│  3. Send MAIL FROM:<verify@configuredHeloDomain>                               │
│  4. Probe 1 (Catch-All Trap):                                                    │
│     RCPT TO:<dress_probe_9948172x@targetdomain.com>                            │
│     • If 250 OK -> Domain is a CATCH-ALL server (High burner signal!)            │
│  5. Probe 2 (Target Mailbox Check - if not catch-all):                           │
│     RCPT TO:<actual_user@targetdomain.com>                                     │
│     • If 550/551/553 -> Mailbox does not exist -> BLOCK (MAILBOX_DOES_NOT_EXIST) │
│  6. Send QUIT & destroy socket cleanly (Never sends DATA)                    │
└────────────────────────────────────┬─────────────────────────────────────────────┘
│
▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 5: Behavioral & Entropy Heuristics (heuristics.ts)                         │
│  1. Calculate Shannon Entropy of normalized local-part                           │
│     • High randomness (e.g., "x8k92mqa1z" > 3.7 bits) adds risk points           │
│  2. Check Vowel-to-Consonant Ratio & Keyboard Walk / Sequential Digit Patterns   │
│  3. Query SQLite sliding-window velocity counters:                               │
│     • Signups from same root domain in last 15 minutes                           │
│     • Signups hitting same MX IP address in last 15 minutes                      │
└────────────────────────────────────┬─────────────────────────────────────────────┘
│
▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│ STAGE 6: Risk Aggregation & Auto-Ban Feedback Loop (pipeline.ts)                 │
│  1. Sum weighted risk signals (0 to 100 scale)                                   │
│  2. Compare riskScore >= config.blockThreshold (Default: 70)                   │
│  3. If BLOCKED via infrastructure/heuristics:                                    │
│     • Write domain, MX host, and MX IP into SQLite quarantine tables             │
│     • Immediately insert into live RAM Set caches                              │
│  4. Write structured audit record to SQLite verification_logs                  │
│  5. Return rich VerificationResult JSON object                                 │
└──────────────────────────────────────────────────────────────────────────────────┘

```

---

## 4. Complete Repository Folder Structure

The repository is intentionally structured so that `src/core/` is a completely self-contained module with zero dependencies on `standalone/`, `scripts/`, or `tests/`.

```text
dress-email-shield/
├── README.md                          # Main project overview, architecture, & quickstart
├── PORTABLE-HELPER.md                 # Step-by-step instructions to embed src/core/ into any app
├── MAXMIND-ASN-FILE.md                # Step-by-step instructions to obtain & place GeoLite2-ASN.mmdb
├── LICENSE                            # MIT License
├── package.json                       # Dependencies & build/CLI/sync scripts
├── tsconfig.json                      # Strict TypeScript compiler configuration
├── .env.example                       # Environment template for standalone mode & ASN script
├── .gitignore                         # Ignores node_modules, dist, *.sqlite*, *.mmdb, .env
│
├── scripts/                           # Developer & ops utility scripts (Standalone only)
│   ├── fetch-asn.ts                   # Auto-downloads & extracts GeoLite2-ASN.mmdb via License Key
│   └── seed-mx-intel.ts               # Batch-resolves MX IPs for seed domains to pre-warm DB
│
├── standalone/                        # <--- DELETE THIS ENTIRE FOLDER FOR PORTABLE MODE
│   ├── server.ts                      # Fastify HTTP REST API server (POST /v1/verify)
│   ├── cli.ts                         # Terminal CLI tool (`npm run check -- user@domain.com`)
│   └── env.ts                         # Standalone environment variable loader & validator
│
├── src/
│   └── core/                          # <--- COPY-PASTE THIS FOLDER INTO YOUR PROJECT (PORTABLE)
│       ├── index.ts                   # Public entry point: exports `EmailShield` class & types
│       ├── types.ts                   # TypeScript interfaces (`ShieldConfig`, `VerificationResult`)
│       ├── constants.ts               # Default risk weights, VPS ASNs, trusted MX providers
│       │
│       ├── data/                      # Local static & offline binary assets
│       │   ├── .gitkeep               # Preserves directory in git
│       │   ├── GeoLite2-ASN.mmdb      # [User-placed] Offline MaxMind ASN binary database
│       │   ├── dress.sqlite           # [Auto-created] Embedded SQLite database file
│       │   └── seed-domains.txt       # Bundled starter list of ~5,000 top burner domains
│       │
│       ├── db/                        # Embedded persistence & O(1) memory cache layer
│       │   ├── schema.sql             # SQLite DDL statements (tables, indexes, WAL pragmas)
│       │   └── local-store.ts         # Manages `better-sqlite3` connection & RAM Sets
│       │
│       ├── engine/                    # Core detection & scoring pipeline modules
│       │   ├── pipeline.ts            # Orchestrates Stages 1–6 & computes final risk score
│       │   ├── normalizer.ts          # RFC syntax, punycode guard, +alias, Gmail dots, PSL
│       │   ├── dns-intel.ts           # Parallel MX, A, SPF, DMARC queries & MMDB ASN lookup
│       │   ├── smtp-prober.ts         # Raw TCP Port 25 socket client for catch-all detection
│       │   └── heuristics.ts          # Shannon entropy calculator & sliding-window velocity
│       │
│       ├── sync/                      # Autonomous threat intelligence updater
│       │   ├── sources.ts             # Curated URLs of 15+ open-source disposable lists
│       │   └── list-updater.ts        # Non-blocking background fetcher & atomic RAM swap
│       │
│       └── utils/                     # Internal zero-dependency helpers
│           ├── timeout.ts             # `withTimeout()` & `AbortController` wrappers
│           └── logger.ts              # Pluggable silent/console logger interface
│
└── tests/                             # Automated test suite (Vitest)
    ├── normalizer.test.ts             # Tests Gmail dots, +aliases, subdomains, invalid syntax
    ├── heuristics.test.ts             # Tests Shannon entropy & random string detection
    └── pipeline.test.ts               # End-to-end verification tests with mocked DNS/SMTP

```

## 5. File-by-File Technical Specification

Below is the exact responsibility, input/output contract, and internal design of every file in the repository.

### Root & Documentation Files

1. README.md
  - Responsibility: Main GitHub landing page. Explains DRESS's multi-layered approach, displays the ASCII flowchart, provides a 60-second Standalone Quickstart, and links directly to ./PORTABLE-HELPER.md and ./MAXMIND-ASN-FILE.md.
2. PORTABLE-HELPER.md
  - Responsibility: Step-by-step migration guide showing developers how to copy src/core/ into an existing Node.js/TypeScript project (e.g., src/auth/dress/), install the 3 required packages, place the ASN file, and call EmailShield in their signup handler.
3. MAXMIND-ASN-FILE.md
  - Responsibility: Dedicated prerequisite guide walking users through creating a free MaxMind account, downloading GeoLite2-ASN.mmdb, and placing it in the data/ directory—plus explaining the automated npm run download:asn alternative.
4. package.json
  - Responsibility: Defines project metadata, scripts, and dependencies. Keeps core portable dependencies (tldts, maxmind, better-sqlite3) clearly separated from standalone dependencies (fastify, dotenv, tar).
5. tsconfig.json
  - Responsibility: Configures strict TypeScript compilation without external path aliases so src/core/ compiles cleanly when dropped into any host repository.
6. .env.example
  - Responsibility: Provides environment variable templates for standalone server port, API key authentication, SMTP HELO domain, and MaxMind license key.
7. .gitignore
  - Responsibility: Prevents committing node_modules/, dist/, .env, *.sqlite, *.sqlite-wal, *.sqlite-shm, and *.mmdb.

### Core Portable Module (src/core/)

8. src/core/index.ts
  - Responsibility: Single clean entry point for consumers. Exports EmailShield and all TypeScript interfaces from ./types.
  - Public API Methods:
    - constructor(config?: Partial<ShieldConfig>)
    - async verify(email: string, context?: VerificationContext): Promise<VerificationResult>
    - addCustomBlock(domain: string, reason?: string): void
    - addCustomAllow(domain: string): void
    - async forceSyncLists(): Promise<SyncStats>
    - getStats(): StoreStats
    - close(): void
9. src/core/types.ts
  - Responsibility: Defines all strict TypeScript contracts and return types.
	- Full Interface Specification

```typescript
export interface ShieldConfig {
  dbPath: string;                  // Default: path.join(__dirname, 'data/dress.sqlite')
  asnDbPath: string;               // Default: path.join(__dirname, 'data/GeoLite2-ASN.mmdb')
  blockThreshold: number;          // Default: 70 (Score >= 70 returns isValid: false)
  enableSmtpProbe: boolean;        // Default: true (Auto-disables if Port 25 is blocked)
  smtpHeloDomain: string;          // Default: 'mail.localhost' (Set to real rDNS domain in prod)
  smtpTimeoutMs: number;           // Default: 1500
  dnsTimeoutMs: number;            // Default: 800
  autoSyncLists: boolean;          // Default: true
  syncIntervalHours: number;       // Default: 6
  enableAutoBan: boolean;          // Default: true (Auto-quarantines high-risk domains/MX IPs)
  silentLogs: boolean;             // Default: false
}

export interface VerificationContext {
  ipAddress?: string;              // Optional client IP for velocity correlation
  userAgent?: string;              // Optional metadata for audit logs
}

export type BlockReasonCode =
  | 'NONE'
  | 'INVALID_SYNTAX'
  | 'PUNYCODE_HOMOGRAPH'
  | 'KNOWN_DISPOSABLE_DOMAIN'
  | 'QUARANTINED_DOMAIN'
  | 'DEAD_DOMAIN_NO_DNS'
  | 'BURNER_MX_HOST'
  | 'BURNER_MX_IP'
  | 'CATCH_ALL_HIGH_RISK'
  | 'MAILBOX_DOES_NOT_EXIST'
  | 'HIGH_RISK_SCORE_AGGREGATE';

export interface RiskSignal {
  code: string;
  points: number;
  description: string;
}

export interface VerificationResult {
  isValid: boolean;                // Primary decision boolean: true = safe, false = block
  riskScore: number;               // 0 (completely safe) to 100 (confirmed disposable)
  blockReason: BlockReasonCode;    // Machine-readable reason code
  message: string;                 // Human-readable explanation
  normalizedEmail: string;         // Canonical email (lowercase, stripped +alias & Gmail dots)
  rootDomain: string;              // Registrable domain via PSL (e.g., "mailinator.com")
  signals: RiskSignal[];           // Detailed breakdown of every triggered rule
  infrastructure: {
    mxHosts: string[];
    primaryMxIp: string | null;
    asnNumber: number | null;
    asnOrg: string | null;
    hasSpf: boolean;
    hasDmarc: boolean;
    isCatchAll: boolean | null;    // null if SMTP probe was skipped
  };
  latencyMs: number;               // Total execution time in milliseconds
}
```

10. src/core/constants.ts
  - Responsibility: Centralizes heuristic point weights, suspicious VPS ASNs, and trusted enterprise mail exchangers.
  - Key Datasets:
    - SUSPICIOUS_VPS_ASNS: Set<number> containing ASNs heavily abused by burner email operators (14061 DigitalOcean, 24940 Hetzner, 16276 OVH, 20473 Vultr/Choopa, 63949 Linode/Akamai, 51167 Contabo, 132203 Tencent, 45102 Alibaba, 16509 AWS EC2 raw instances without SES).
    - TRUSTED_ENTERPRISE_MX_SUFFIXES: string[] (.google.com, .googlemail.com, .outlook.com, .pphosted.com, .mimecast.com, .zoho.com, .icloud.com, .yahoodns.net, .ProtonMail.ch).
    - GMAIL_DOMAINS: Set(['gmail.com', 'googlemail.com']).
11. src/core/db/schema.sql & src/core/db/local-store.ts
  - Responsibility: Manages persistent SQLite storage (better-sqlite3) and synchronized RAM Set caches (blockedDomains, blockedMxHosts, blockedMxIps, allowedDomains).
  - Key Behaviors:
    - Auto-creates dress.sqlite and executes schema.sql on first instantiation.
    - Seeds blocked_domains from src/core/data/seed-domains.txt if the table is empty.
    - Performs atomic RAM Set replacement when ListUpdater completes a background fetch.
    - Runs a daily cleanup query removing audit log rows older than 30 days.
12. src/core/engine/normalizer.ts
  - Responsibility: Cleanses input and prevents common filter-bypass tricks.
  - Operations:
    1. Trims whitespace, lowercases string, enforces max length (254 chars) and single @.
    2. Rejects IDN homograph punycode domains (xn--).
    3. Uses tldts.parse(domain) to extract domain (the root registrable domain, e.g., sub.temp.co.uk $\rightarrow$ temp.co.uk).
    4. Strips +tag subaddressing (alice+promo@domain.com $\rightarrow$ alice@domain.com).
    5. For gmail.com and googlemail.com, removes all . characters from the local part (a.l.i.c.e@gmail.com $\rightarrow$ alice@gmail.com).
13. src/core/engine/dns-intel.ts
  - Responsibility: Inspects DNS records and resolves offline ASN metadata.
  - Operations:
    1. Executes dns.resolveMx, dns.resolve4, dns.resolveTxt (root), and dns.resolveTxt('_dmarc.' + domain) concurrently with Promise.allSettled wrapped in a strict 800ms timeout.
    2. Parses SPF (v=spf1) and DMARC (v=DMARC1) flags.
    3. Sorts MX records by ascending priority and resolves the primary MX hostname to its IPv4 address (dns.resolve4(primaryMx)).
    4. Queries the loaded maxmind.Reader<AsnResponse> instance with primaryMxIp to obtain autonomous_system_number and autonomous_system_organization.
14. src/core/engine/smtp-prober.ts
  - Responsibility: Conducts zero-payload SMTP handshakes over TCP Port 25 to identify catch-all burner servers.
  - Operations:
    1. Opens a raw net.Socket to primaryMxHost on port 25.
    2. Executes line-buffered SMTP state machine (GREETING $\rightarrow$ EHLO $\rightarrow$ MAIL_FROM $\rightarrow$ RCPT_CATCHALL $\rightarrow$ RCPT_TARGET $\rightarrow$ QUIT).
    3. Tests a cryptographically random non-existent recipient (dress_probe_${crypto.randomBytes(6).toString('hex')}@${domain}).
    4. If the server replies 250, marks isCatchAll = true and immediately issues QUIT.
    5. If the server replies 550/551/553 to the random probe, sends RCPT TO:<${actualLocalPart}@${domain}> to verify whether the real mailbox exists.
    6. Includes a built-in circuit breaker: if 5 consecutive probes fail with ECONNREFUSED or ETIMEDOUT, automatically disables Port 25 probing for the process lifetime so latency never degrades on cloud hosts that block outbound Port 25.
15. src/core/engine/heuristics.ts
  - Responsibility: Evaluates lexical randomness and signup velocity.
  - Operations:
    1. Calculates Shannon Entropy $H(X) = -\sum P(x_i) \log_2 P(x_i)$ on the normalized local-part.
    2. Checks consonant-to-vowel ratios and high-entropy random string patterns.
    3. Queries local-store.ts for signup counts hitting rootDomain or primaryMxIp in the last 15 minutes.
16. src/core/engine/pipeline.ts
  - Responsibility: Orchestrates Stages 1–6, calculates final score, executes auto-bans, logs audit records, and returns VerificationResult.
17. src/core/sync/sources.ts & src/core/sync/list-updater.ts
  - Responsibility: Periodically fetches plain-text domain lists from 15+ open-source GitHub repositories via native fetch(), extracts root domains via tldts, persists to SQLite, and swaps RAM sets atomically.
18. src/core/utils/timeout.ts & src/core/utils/logger.ts
  - Responsibility: Zero-dependency withTimeout() promise wrappers and a clean logger supporting silentLogs: true for quiet embedding inside host apps.

### Standalone & Scripts Layer (standalone/ & scripts/)

19. standalone/server.ts
  - Responsibility: Lightweight Fastify HTTP server exposing POST /v1/verify, POST /v1/admin/block, POST /v1/admin/allow, and GET /health protected by x-api-key.
20. standalone/cli.ts
  - Responsibility: Terminal CLI tool allowing instant verification (npm run check -- user@temp.xyz) with formatted JSON/table output.
21. standalone/env.ts
  - Responsibility: Loads and validates .env variables for standalone operation.
22. scripts/fetch-asn.ts
  - Responsibility: Uses MAXMIND_LICENSE_KEY from .env to download GeoLite2-ASN.tar.gz, extract GeoLite2-ASN.mmdb, and save it directly into src/core/data/GeoLite2-ASN.mmdb.
23. scripts/seed-mx-intel.ts
  - Responsibility: Optional maintenance script that batch-resolves MX hostnames and IPs for the top 2,000 burner domains to pre-populate blocked_mx_hosts and blocked_mx_ips.

## 6. Configuration & Dependency Files (package.json, tsconfig.json, .env.example)


### package.json

```json
{
  "name": "dress-email-shield",
  "version": "1.0.0",
  "description": "DRESS (Disposable Email Shield Service) — Self-hosted, zero-API, dual-mode disposable email detection engine.",
  "main": "dist/core/index.js",
  "types": "dist/core/index.d.ts",
  "scripts": {
    "build": "tsc",
    "start": "tsx standalone/server.ts",
    "start:prod": "node dist/standalone/server.js",
    "check": "tsx standalone/cli.ts",
    "download:asn": "tsx scripts/fetch-asn.ts",
    "seed:mx": "tsx scripts/seed-mx-intel.ts",
    "test": "vitest run"
  },
  "keywords": [
    "disposable-email",
    "burner-email",
    "email-verification",
    "smtp-verifier",
    "fraud-prevention",
    "anti-spam"
  ],
  "license": "MIT",
  "dependencies": {
    "better-sqlite3": "^11.5.0",
    "dotenv": "^16.4.5",
    "fastify": "^5.0.0",
    "maxmind": "^4.3.21",
    "tar": "^7.4.3",
    "tldts": "^6.1.54"
  },
  "devDependencies": {
    "@types/better-sqlite3": "^7.6.11",
    "@types/node": "^22.7.5",
    "@types/tar": "^6.1.13",
    "tsx": "^4.19.1",
    "typescript": "^5.6.3",
    "vitest": "^2.1.3"
  }
}
```

### tsconfig.json

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "lib": ["ES2022"],
    "outDir": "./dist",
    "rootDir": "./",
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "forceConsistentCasingInFileNames": true,
    "resolveJsonModule": true,
    "declaration": true,
    "sourceMap": true
  },
  "include": ["src/**/*", "standalone/**/*", "scripts/**/*"],
  "exclude": ["node_modules", "dist", "tests"]
}
```

### .env.example

```env
# ==============================================================================
# DRESS (Disposable Email Shield Service) — Standalone Configuration
# ==============================================================================

# HTTP Server Port & API Authentication
PORT=4040
HOST=0.0.0.0
DRESS_API_KEY=change_me_to_a_strong_random_secret

# Verification Thresholds & Timeouts
DRESS_BLOCK_THRESHOLD=70
DRESS_ENABLE_SMTP_PROBE=true
DRESS_SMTP_HELO_DOMAIN=://yourdomain.com
DRESS_SMTP_TIMEOUT_MS=1500
DRESS_DNS_TIMEOUT_MS=800

# Background Threat Intelligence Sync
DRESS_AUTO_SYNC_LISTS=true
DRESS_SYNC_INTERVAL_HOURS=6
DRESS_ENABLE_AUTO_BAN=true

# MaxMind GeoLite2 License Key (Only required if running `npm run download:asn`)
MAXMIND_LICENSE_KEY=
```

## 7. Database Schema & Memory Caching Strategy (schema.sql)

DRESS uses a Hybrid Memory + Embedded SQLite Architecture:
- Hot Path (Verification): Reads happen 100% against V8 Set objects in RAM (< 0.05ms).
- Cold Path (Persistence, Velocity & Auto-Ban): Writes and sliding-window counts use better-sqlite3 in WAL mode (< 0.5ms).

### src/core/db/schema.sql

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

-- 1. Master Disposable Domains Table (Seeded + GitHub Sync + Auto-Banned)
CREATE TABLE IF NOT EXISTS blocked_domains (
    domain TEXT PRIMARY KEY,
    source TEXT NOT NULL,               -- 'seed' | 'github_sync' | 'auto_ban' | 'manual'
    added_at INTEGER NOT NULL           -- Unix timestamp (ms)
);

-- 2. Blocked Mail Server Hostnames (Catches new domains on old burner servers)
CREATE TABLE IF NOT EXISTS blocked_mx_hosts (
    mx_host TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

-- 3. Blocked Mail Server IP Addresses
CREATE TABLE IF NOT EXISTS blocked_mx_ips (
    mx_ip TEXT PRIMARY KEY,
    asn_number INTEGER,
    asn_org TEXT,
    source TEXT NOT NULL,
    added_at INTEGER NOT NULL
);

-- 4. Custom Operator Allowlist (Overrides all blocks)
CREATE TABLE IF NOT EXISTS allowed_domains (
    domain TEXT PRIMARY KEY,
    notes TEXT,
    added_at INTEGER NOT NULL
);

-- 5. Verification Audit & Velocity Tracking Log
CREATE TABLE IF NOT EXISTS verification_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    normalized_email TEXT NOT NULL,
    root_domain TEXT NOT NULL,
    primary_mx_ip TEXT,
    is_valid INTEGER NOT NULL,          -- 1 = true, 0 = false
    risk_score INTEGER NOT NULL,
    block_reason TEXT NOT NULL,
    client_ip TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_domain_time ON verification_logs(root_domain, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_mxip_time ON verification_logs(primary_mx_ip, created_at);
```

## 8. Scoring Algorithm, Risk Weights & Auto-Ban Engine

When an email is not immediately matched by the Stage 2 blockedDomains or Stage 3 blockedMxIps sets, DRESS computes a cumulative Risk Score (0 to 100). If riskScore >= blockThreshold (default: 70), the email is rejected.

### Risk Signal Weight Table


| Signal Code | Condition Triggered | Risk Points | Rationale |
| --- | --- | ---: | --- |
| NO_MX_FALLBACK_A | Domain has no MX record, relying solely on A record fallback | +25 | Legitimate organizations configure explicit MX records. |
| MISSING_SPF | Domain has no v=spf1 TXT record | +15 | Quick-spin burner domains omit outbound email auth. |
| MISSING_DMARC | Domain has no _dmarc v=DMARC1 TXT record | +15 | Standard corporate/consumer domains enforce DMARC. |
| VPS_HOSTING_ASN | Primary MX IP belongs to a consumer VPS ASN (DigitalOcean, Hetzner, OVH, Vultr, etc.) | +25 | Temp-mail operators host Postfix/Haraka on cheap VPS nodes rather than enterprise email clouds. |
| SMTP_CATCH_ALL | Port 25 SMTP server accepts RCPT TO for random non-existent usernames | +35 | Catch-all routing is the core mechanism behind instant temp-mail inboxes. |
| HIGH_ENTROPY_LOCAL | Local-part Shannon entropy > 3.7 or 0 vowels in 8+ chars | +15 | Indicates automated script/bot username generation. |
| DOMAIN_VELOCITY_SPIKE | $\ge 5$ signups from the same unknown root domain within 15 minutes | +30 | Detects active bot waves exploiting a newly registered burner domain. |
| MX_IP_VELOCITY_SPIKE | $\ge 10$ signups hitting the same unknown MX IP within 15 minutes | +30 | Detects multi-domain burner farms sharing one mail server. |
| ENTERPRISE_MX_BONUS | MX points to verified Google Workspace, Microsoft 365, Proofpoint, or Mimecast | -40 | Prevents false positives on legitimate businesses that forgot DMARC. |


### Example Risk Calculation Scenarios

1. Scenario A: Brand-New Burner Domain (user9921@fresh-temp-mail.xyz)
  - Not in GitHub blocklist yet (0 pts).
  - Hosted on Hetzner VPS (+25 pts).
  - Missing SPF (+15 pts) and Missing DMARC (+15 pts).
  - Port 25 probe confirms Catch-All enabled (+35 pts).
  - Total Score: 25 + 15 + 15 + 35 = 90 ($\ge 70$ threshold) $\rightarrow$ BLOCKED (HIGH_RISK_SCORE_AGGREGATE).
  - Auto-Ban Action: fresh-temp-mail.xyz and its Hetzner MX IP are immediately written to blocked_domains and blocked_mx_ips in SQLite + RAM. The next attacker using a different domain on that same Hetzner IP is blocked in < 0.05ms at Stage 3.
2. Scenario B: Legitimate Small Startup (founder@newstartup.io)
  - Uses Google Workspace MX (-40 pts).
  - Has SPF (0 pts), forgot DMARC (+15 pts).
  - Total Score: max(0, 15 - 40) = 0 $\rightarrow$ ALLOWED (isValid: true).

## 9. Step-by-Step Build & Execution Roadmap

Follow this exact sequence to build, verify, and publish the repository.

### Phase 1: Repository Initialization & Dependencies

1. Create root directory dress-email-shield and initialize git + npm

```bash
mkdir dress-email-shield && cd dress-email-shield
git init
npm init -y
```

2. Install all dependencies (tldts, maxmind, better-sqlite3, fastify, dotenv, tar, and dev types).
3. Create tsconfig.json, .env.example, .gitignore, and the full folder tree (src/core/{data,db,engine,sync,utils}, standalone, scripts, tests).

### Phase 2: Storage & Normalization Layer

1. Implement src/core/types.ts and src/core/constants.ts.
2. Write src/core/db/schema.sql and src/core/db/local-store.ts.
3. Create src/core/data/seed-domains.txt populated with top 5,000 known burner domains so offline initialization works immediately.
4. Implement src/core/engine/normalizer.ts and verify with tests/normalizer.test.ts.

### Phase 3: DNS/ASN Fingerprinting & SMTP Prober

1. Implement src/core/utils/timeout.ts and src/core/utils/logger.ts.
2. Implement src/core/engine/dns-intel.ts (MX, A, SPF, DMARC + maxmind .mmdb reader).
3. Implement src/core/engine/smtp-prober.ts (raw net.Socket Port 25 handshake with circuit breaker).
4. Implement src/core/engine/heuristics.ts (Shannon entropy + SQLite sliding-window counters).

### Phase 4: Pipeline Orchestrator & Background Updater

1. Implement src/core/sync/sources.ts and src/core/sync/list-updater.ts.
2. Implement src/core/engine/pipeline.ts combining all 6 stages and the auto-ban feedback loop.
3. Expose clean public API in src/core/index.ts.

### Phase 5: Standalone Entry Points & Utility Scripts

1. Build standalone/env.ts, standalone/server.ts, and standalone/cli.ts.
2. Build scripts/fetch-asn.ts and scripts/seed-mx-intel.ts.

### Phase 6: Documentation & GitHub Publication

1. Create README.md, PORTABLE-HELPER.md, and MAXMIND-ASN-FILE.md using the specifications in Sections 10, 11, and 12 below.
2. Run npm test and test both Standalone Mode and Portable Copy-Paste Mode in an isolated external project before pushing to GitHub.

## 10. Standalone Mode Setup & Usage Guide (README.md Spec)

Use the following structure for README.md in the root of your GitHub repository.

### Quickstart Commands (Standalone Mode)


```bash
# 1. Clone the repository
git clone https://github.com
cd dress-email-shield

# 2. Install dependencies
npm install

# 3. Configure environment
cp .env.example .env

# 4. Download the offline MaxMind ASN database (See MAXMIND-ASN-FILE.md)
# Option A: Automated via free License Key in .env
npm run download:asn
# Option B: Manual download & paste into src/core/data/GeoLite2-ASN.mmdb

# 5. Test immediately via CLI
npm run check -- x82js91a@mailinator.com

# 6. Start Standalone HTTP Microservice (Default: http://localhost:4040)
npm run start
```

### Standalone HTTP API Contract

- Endpoint: POST /v1/verify
- Headers: Content-Type: application/json, x-api-key: <YOUR_DRESS_API_KEY>
- Request Body

```json
{
  "email": "k9x82mqa+promo@newburner.xyz",
  "ipAddress": "203.0.113.42"
}
```

- Response (200 OK)

```json
{
  "isValid": false,
  "riskScore": 95,
  "blockReason": "HIGH_RISK_SCORE_AGGREGATE",
  "message": "Email rejected due to disposable mail infrastructure and catch-all configuration.",
  "normalizedEmail": "k9x82mqa@newburner.xyz",
  "rootDomain": "newburner.xyz",
  "signals": [
    { "code": "VPS_HOSTING_ASN", "points": 25, "description": "MX hosted on AS14061 (DigitalOcean, LLC)" },
    { "code": "MISSING_SPF", "points": 15, "description": "No SPF record found" },
    { "code": "MISSING_DMARC", "points": 15, "description": "No DMARC policy found" },
    { "code": "SMTP_CATCH_ALL", "points": 35, "description": "SMTP server accepts arbitrary non-existent recipients" },
    { "code": "HIGH_ENTROPY_LOCAL", "points": 15, "description": "Username exhibits high randomness (entropy: 3.82)" }
  ],
  "infrastructure": {
    "mxHosts": ["mail.newburner.xyz"],
    "primaryMxIp": "167.99.120.14",
    "asnNumber": 14061,
    "asnOrg": "DigitalOcean, LLC",
    "hasSpf": false,
    "hasDmarc": false,
    "isCatchAll": true
  },
  "latencyMs": 412
}
```

## 11. Portable Mode Integration Guide (PORTABLE-HELPER.md Spec)

Save the following specification as PORTABLE-HELPER.md in the root of your GitHub repository.

### How to Embed DRESS Directly Into Any Node.js / TypeScript Project

DRESS (dress-email-shield) is engineered so that src/core/ has zero dependencies on standalone/, scripts/, or external daemons. You can embed the entire detection engine directly inside your existing backend (Express, NestJS, Fastify, Next.js, AdonisJS, etc.) in 4 exact steps.

#### Step 1: Copy the src/core/ Folder Into Your Project

1. Clone or download the dress-email-shield repository.
2. Copy only the src/core/ folder and paste it into your host project's auth directory (for example, src/auth/dress/)

```text
your-existing-project/
└── src/
    └── auth/
        ├── auth.controller.ts
        ├── auth.service.ts
        └── dress/              <-- Paste contents of `src/core/` here
            ├── index.ts
            ├── types.ts
            ├── constants.ts
            ├── data/
            ├── db/
            ├── engine/
            ├── sync/
            └── utils/
```

3. Do not copy standalone/, scripts/, tests/, or package.json from the DRESS repository. No extra entry files or database migrations are needed.

#### Step 2: Merge 3 Dependencies into Your Host package.json

Open your existing project's root package.json and install these three core packages:

```bash
npm install tldts maxmind better-sqlite3
npm install -D @types/better-sqlite3
```

(You do not need fastify, dotenv, or tar when running in portable mode.)

#### Step 3: Place the Offline MaxMind ASN File

1. Follow MAXMIND-ASN-FILE.md to obtain GeoLite2-ASN.mmdb.
2. Paste GeoLite2-ASN.mmdb inside your newly copied data/ directory

```text
your-existing-project/src/auth/dress/data/GeoLite2-ASN.mmdb
```

3. Add *.sqlite* and *.mmdb to your host project's .gitignore so local SQLite databases and binary ASN files are never committed to Git.

#### Step 4: Import and Call EmailShield in Your Auth Flow

Instantiate EmailShield once as a singleton in your auth service and call shield.verify(email) before creating a user account, sending an OTP, or updating a user's email address.

```typescript
// Example: your-existing-project/src/auth/auth.service.ts
import { EmailShield } from './dress';

// 1. Initialize once when your application boots
//    (Auto-creates `dress.sqlite` and loads RAM caches automatically)
const emailShield = new EmailShield({
  blockThreshold: 70,                    // Reject emails scoring 70 or higher
  enableSmtpProbe: true,                 // Active Port 25 catch-all check (auto-skips if blocked)
  autoSyncLists: true,                   // Refreshes open-source blocklists every 6 hours
  smtpHeloDomain: '://yourdomain.com', // Use your real domain with valid PTR record
});

export async function registerUser(email: string, password: string, clientIp: string) {
  // 2. Run deep disposable email verification
  const check = await emailShield.verify(email, { ipAddress: clientIp });

  if (!check.isValid) {
    throw new Error(`Registration blocked: Please use a permanent email address (${check.blockReason}).`);
  }

  // 3. Always save `check.normalizedEmail` to prevent +alias and Gmail dot duplicate accounts!
  return createUserInDatabase({
    email: check.normalizedEmail,
    password,
  });
}
```

### Graceful Shutdown (Recommended)

Hook emailShield.close() into your host application's shutdown lifecycle to flush SQLite WAL frames cleanly:

```typescript
process.on('SIGTERM', () => {
  emailShield.close();
});
```

## 12. Offline ASN Database Guide (MAXMIND-ASN-FILE.md Spec)

Save the following specification as MAXMIND-ASN-FILE.md in the root of your GitHub repository.

### Setting Up the Offline MaxMind GeoLite2-ASN.mmdb Database

DRESS inspects the Autonomous System Number (ASN) of a domain's mail server IP address to identify cheap VPS hosting providers (DigitalOcean, Hetzner, OVH, Vultr, Linode, etc.) heavily used by disposable email operators. To keep verification 100% offline with zero external API latency, DRESS reads a local binary .mmdb file provided free by MaxMind.
(Note: Due to MaxMind's End User License Agreement, GeoLite2-ASN.mmdb cannot be committed directly to this public GitHub repository. Each developer must download it directly from MaxMind.)

#### Method A: Manual Download (Step-by-Step — Takes 2 Minutes)

1. Create a Free MaxMind Account:
  - Open maxmind.com in your browser.
  - Complete the free registration form and verify your email address via the activation link sent to your inbox.
2. Log In to the MaxMind Account Portal:
  - Sign in at maxmind.com.
3. Navigate to Download Files:
  - In the left-hand navigation menu under GeoIP2 / GeoLite2, click Download Files.
4. Download GeoLite2 ASN (Binary .mmdb Format):
  - Locate the GeoLite2 ASN section.
  - Click Download GZIP next to GeoLite2 ASN (the file will be named GeoLite2-ASN_YYYYMMDD.tar.gz).
  - Important: Do not download the CSV format; DRESS requires the binary .mmdb file.
5. Extract and Paste into DRESS:
  - Extract the downloaded .tar.gz archive (using tar -xzf GeoLite2-ASN_*.tar.gz on Linux/macOS or 7-Zip/WinRAR on Windows).
  - Open the extracted folder and copy GeoLite2-ASN.mmdb.
  - Paste GeoLite2-ASN.mmdb into the exact data/ folder location:
    - If using Standalone Mode:
dress-email-shield/src/core/data/GeoLite2-ASN.mmdb
    - If using Portable Mode:
your-existing-project/src/auth/dress/data/GeoLite2-ASN.mmdb

#### Method B: Automated CLI Download (Standalone Mode Only)

If you are running the standalone repository:
1. Log into your MaxMind portal, click Manage License Keys $\rightarrow$ Generate new license key.
2. Paste the key into your .env file

```env
MAXMIND_LICENSE_KEY=your_free_license_key_here
```

3. Run

```bash
npm run download:asn
```

This script automatically downloads the .tar.gz archive, extracts GeoLite2-ASN.mmdb, moves it into src/core/data/GeoLite2-ASN.mmdb, and removes temporary files.

#### Graceful Fallback Behavior If Missing

If GeoLite2-ASN.mmdb is missing when DRESS initializes:
- DRESS will not crash.
- It logs a single warning ([DRESS] GeoLite2-ASN.mmdb not found — offline ASN detection disabled) and continues running all other 5 verification stages normally.

## 13. Open-Source Threat Intelligence Sources

src/core/sync/sources.ts aggregates and deduplicates raw domain lists from multiple actively maintained open-source repositories every 6 hours:
1. disposable-email-domains (ivolo):
https://githubusercontent.com
2. disposable-email-domains (disposable):
https://githubusercontent.com
3. burner-email-providers (wesbos):
https://githubusercontent.com
4. disposable-email-domains (andreis):
https://githubusercontent.com
5. fakefilter (7c):
https://githubusercontent.com
6. disposable-email-domains (martenson):
https://githubusercontent.com
(All fetched lists are sanitized, lowercased, stripped of comments/whitespace, and normalized to root registrable domains via tldts before being swapped into RAM.)

## 14. Production Hardening, Port 25 & Edge Cases

To achieve near-zero false positives and maximum resilience in production, enforce these operational rules:
1. Outbound TCP Port 25 & Reverse DNS (PTR):
  - Cloud providers like AWS EC2, Google Cloud, and DigitalOcean block outbound Port 25 by default on new accounts to prevent spam.
  - Submit a support ticket to unblock Port 25 on your production server, and configure a valid PTR (Reverse DNS) record matching smtpHeloDomain (e.g., ://yourdomain.com).
  - If Port 25 cannot be unblocked on your host, set enableSmtpProbe: false in ShieldConfig—or let DRESS's automatic circuit breaker disable SMTP probing after 5 consecutive ECONNREFUSED/ETIMEDOUT socket errors.
2. Never Send DATA During SMTP Probing:
  - smtp-prober.ts must strictly terminate the conversation immediately after receiving the RCPT TO status code by sending QUIT\r\n. Never transmit an email body.
3. Greylisting Handling (450 / 451 SMTP Codes):
  - Legitimate enterprise servers sometimes return temporary 450 or 451 greylisting responses on first contact. DRESS treats 4xx responses as neutral (isCatchAll: null, 0 risk points) rather than blocking legitimate users.
4. SQLite File Permissions & Backups:
  - Ensure the Node.js process has read/write permissions to the directory containing dress.sqlite (as SQLite WAL mode creates dress.sqlite-wal and dress.sqlite-shm sidecar files alongside the main database).
5. Preventing Disk Bloat:
  - local-store.ts runs a daily cleanup query (DELETE FROM verification_logs WHERE created_at < ?) purging audit logs older than 30 days so dress.sqlite stays compact (< 50MB).

## 15. Testing Matrix & Verification Checklist

Before tagging v1.0.0 on GitHub, verify every case in this matrix:

| Test Case | Input Example | Expected Stage Caught | Expected isValid |
| --- | --- | --- | --- |
| Syntax Malformed | user@@domain..com | Stage 1 (normalizer.ts) | false |
| IDN Homograph | admin@xn--pple-43d.com | Stage 1 (normalizer.ts) | false |
| Gmail Dot & Plus Bypass | u.s.e.r+tag@gmail.com | Stage 1 (Normalized to user@gmail.com) | true |
| Known Burner Root | test@mailinator.com | Stage 2 (blockedDomains RAM Set) | false |
| Known Burner Subdomain | test@://10minutemail.com | Stage 2 (PSL root extraction) | false |
| Dead Domain (NXDOMAIN) | user@nonexistent-xyz-991.com | Stage 3 (dns-intel.ts) | false |
| Unlisted Domain on Burner MX IP | user@brandnew-temp.xyz (pointing to known burner IP) | Stage 3 (blockedMxIps RAM Set) | false |
| Unlisted VPS Catch-All Burner | k9x82m@fresh-vps-mail.xyz | Stage 4 + 5 + 6 (Score $\ge 70$ + Auto-Banned) | false |
| Legitimate Corporate Email | sarah@microsoft.com | Stage 3 (Enterprise MX bonus) | true |
| Legitimate Consumer Email | alex.jones@yahoo.com | Stage 3 (Enterprise MX bonus) | true |
| Missing .mmdb File | Server starts without GeoLite2-ASN.mmdb | Startup Warning (No crash, ASN skipped) | Graceful |
| Portable Folder Copy | Copy src/core/ into blank TS project + install 3 deps | Compiles & executes EmailShield.verify() | Pass |


Would you like me to start generating the **complete, production-ready TypeScript source files** for `src/core/` (beginning with `types.ts`, `constants.ts`, `local-store.ts`, `normalizer.ts`, `dns-intel.ts`, `smtp-prober.ts`, and `pipeline.ts`) so you can build out the repository?
