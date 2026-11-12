# DESS (Disposable Email Shield Service) — Implementation Decision Record

> **Document:** `DESS_DECISIONS.md` · **Version:** 1.0.0 · **Status:** ACTIVE
> **Created:** 2026-11-10 (Phase 0 — Architecture Normalization & Decision Record; updated same day with the Phase 1 bootstrap directive)
> **Authority:** This record is the **authoritative implementation decision source**. Where this document and the master blueprint conflict, **this document governs implementation**.
> **Master blueprint policy:** `DESS_Master_Architecture_Blueprint.md` is **IMMUTABLE** — it must not be rewritten, renamed, reformatted, or replaced. All corrections apply **forward**, in code and documents, never retroactively to the blueprint.
>
> **Blueprint verification snapshot (unchanged since audit):**
> `md5 ea6d7108586a5bb0e4d6c7928a10fd3e` · 49,796 bytes · 895 lines · mtime 2026-11-10 18:25:17 +0500
>
> **Naming evidence baseline:** case-insensitive `dress` substring matches: 71 tokens on 63 lines;
> genuine project-name references: **68 on 60 lines** (3 false positives: "suba**dress**ing" L69/L332, "A**ddresses**" L503).
> Line references below are valid for this snapshot.

---

## 1. Project Identity

### 1.1 Official Name — LOCKED

**DESS** — **D**isposable **E**mail **S**hield **S**ervice.

An uncompromising, multi-layered disposable/temporary-email detection engine (TypeScript, Node.js): static burner lists + deep DNS/MX infrastructure fingerprinting + offline ASN intelligence + active catch-all SMTP probing + lexical/velocity heuristics + a self-learning auto-ban loop — zero paid APIs, zero mandatory Docker.

> Historical note: the master blueprint was authored under the superseded name **"DRESS"**. "DRESS" is a spelling of the acronym only; the approved identity is **DESS**, and the workspace directory was already correctly named `dess`.

### 1.2 Locked Naming Conventions (APPROVED — operator directive, 2026-11-10)

| Item | Locked value | Must be applied in |
|---|---|---|
| Project name (docs, UI, prose) | **DESS** | README, PORTABLE-HELPER, MAXMIND-ASN-FILE, inline comments, API responses |
| Repository directory | **`dess`** | Filesystem path (already correct; no rename needed) |
| npm package name | **`dess-email-shield`** | `package.json` `name`; GitHub repo slug at release (Phase 13) |
| SQLite database | **`dess.sqlite`** | `ShieldConfig.dbPath` default, `src/core/data/`, `.gitignore` patterns `*.sqlite*` |
| Environment variables | **`DESS_*`** | `.env.example`, `standalone/env.ts`, `local-store` defaults, docs |
| SMTP probe mailbox prefix | **`dess_probe_`** | `src/core/engine/smtp-prober.ts` random catch-all probe recipient |
| Log prefix | **`[DESS]`** | `src/core/utils/logger.ts` default tag |

Badge note: the blueprint's `[DRESS] GeoLite2-ASN.mmdb not found …` startup warning (L840) becomes `[DESS] …` in implementation.

Blueprint strings are NOT edited — old-name identifiers survive only inside the immutable blueprint.

---

## 2. Architecture Overview (as designed by the master blueprint; offline/network classification formalized by IC-06, §5.6)

- **Dual-mode deployment (EX-01):** a standalone Fastify HTTP microservice **and** a drop-in portable library (`src/core/`, class `EmailShield`) embeddable in any Node.js/TypeScript host app.
- **Six-stage verification pipeline (EX-08):** every `verify(email)` passes ordered short-circuit stages:

| Stage | Responsibility | Module (planned) | Dependency class (IC-06) |
|---|---|---|---|
| 1 | Syntax & normalization: RFC strict syntax, length ≤ 254, reject punycode `xn--` homographs, strip `+tag`, Gmail-dot strip, PSL root domain via `tldts` | `src/core/engine/normalizer.ts` | **Offline** (pure CPU) |
| 2 | O(1) RAM lookups: allowlist (overrides all), exact/root domain blocklists, SQLite-sourced quarantines | `src/core/db/local-store.ts` | **Offline** (SQLite + RAM) |
| 3 | DNS & MX infrastructure: parallel MX/A/TXT(SPF)/TXT(`_dmarc`) within 800 ms window; MX-host/IP blocklists; offline `.mmdb` ASN of primary MX IP | `src/core/engine/dns-intel.ts` | **Network** (DNS) + **offline** (ASN DB on the resolved IP) |
| 4 | Active SMTP catch-all probe: raw TCP/25, EHLO → `MAIL FROM` → random `dess_probe_*` RCPT → real-mailbox RCPT → `QUIT`; **never sends DATA** | `src/core/engine/smtp-prober.ts` | **Network** (outbound TCP/25), **conditional** (config / circuit breaker / enterprise-MX skip) |
| 5 | Behavioral heuristics: Shannon entropy of local-part (> 3.7 bits), vowel/consonant ratio, keyboard-walk/sequential digits; 15-min sliding-window velocity counters (SQLite) | `src/core/engine/heuristics.ts` | **Offline** (lexical + local SQLite counters) |
| 6 | Risk aggregation 0–100, threshold compare, auto-ban writes, `verification_logs` audit, rich result JSON | `src/core/engine/pipeline.ts` | **Offline** (local SQLite writes) |

Background: `src/core/sync/list-updater.ts` fetches open-source burner lists over the network (default every 6 h) — **Background-network**, non-blocking.

- **TypeScript/Node.js architecture:** Node ≥ 20, TypeScript 5+ per blueprint, strict mode, ES2022 target, NodeNext modules; `standalone/` + `scripts/` never imported by `src/core/` (EX-04).
- **Persistence & caching:** embedded SQLite (`better-sqlite3`, WAL, `synchronous=NORMAL`) for ban lists, allowlist, audit logs, velocity hot windows; synchronized V8 `Set` hot-path caches (`blockedDomains`, `blockedMxHosts`, `blockedMxIps`, `allowedDomains`). Blueprint latency figures (< 0.05 ms RAM read / < 0.5 ms WAL write) are **design targets, not verified performance**.
- **Local ASN database:** operator-provided MaxMind `GeoLite2-ASN.mmdb` in `src/core/data/`; missing file ⇒ warn once (`[DESS] …`) and continue without ASN checks (EX-25).
- **Zero mandatory Docker / paid APIs:** no Redis, PostgreSQL, RabbitMQ, or containers required; no external HTTP calls *inside* the blocklist/heuristic stages — headline "Offline-Capable" applies to the offline components only (see 4.8).

---

## 3. Existing Architecture Decisions (recorded from blueprint v1.0.0 — NOT re-ratified here)

Status code: **RECORDED** — carried forward as the plan of record inherited from the blueprint; formal ratification happens phase-by-phase on the roadmap below. Nothing in this section was approved by omission.

| ID | Decision | Blueprint ref |
|---|---|---|
| EX-01 | Dual-mode: standalone microservice + portable `src/core/` library | §1, §4 |
| EX-02 | Zero external paid APIs; all checks local | §1 L38–41 |
| EX-03 | Zero Docker/daemons (no Redis/PostgreSQL/RabbitMQ) | §1 L41–43 |
| EX-04 | `src/core/` decoupling: zero imports from `standalone/` or `scripts/` | §1 L44, §4 |
| EX-05 | Node ≥ 20, TypeScript 5+ | L6 |
| EX-06 | Embedded SQLite (`better-sqlite3`), WAL mode, `synchronous=NORMAL` | L6, L486–487, §7 |
| EX-07 | RAM hot-path caches → O(1) lookups; SQLite cold path | L320, §7 |
| EX-08 | Six-stage short-circuit pipeline | §3 |
| EX-09 | Normalizer rules: strict syntax, `xn--` rejection, `+tag` & Gmail-dot strip, PSL extraction, 254-char cap | §5-12, L326–333 |
| EX-10 | DNS intel: parallel MX/A/SPF/DMARC, 800 ms AbortController window, primary-MX IP resolution | §5-13, L334–340 |
| EX-11 | SMTP prober: raw `net.Socket`, EHLO→MAIL FROM→RCPT probes, `dess_probe_` randomized recipient, never DATA, send QUIT | §5-14, §14, L341–349 |
| EX-12 | Circuit breaker: disable Port-25 probing for process lifetime after 5 consecutive `ECONNREFUSED`/`ETIMEDOUT` | L349, L865 |
| EX-13 | Greylisting: 4xx SMTP replies treated as neutral (`isCatchAll: null`, 0 points) | L868–869 |
| EX-14 | Skip SMTP probe for verified enterprise MX hosts ( `.google.com`, `.pphosted.com`, …) | L113–114 |
| EX-15 | Heuristics: Shannon entropy > 3.7 bits, vowel/consonant ratio, keyboard-walk/sequential-digit detection | §5-15, L350–355 |
| EX-16 | Velocity: 15-min sliding windows; ≥ 5 signups/rootDomain, ≥ 10 signups/MX IP | L548–552 |
| EX-17 | Risk score 0–100, `blockThreshold` default 70; weight table incl. `ENTERPRISE_MX_BONUS −40` | §8 |
| EX-18 | Auto-ban feedback: block domain, MX host, MX IP → SQLite quarantine + immediate RAM pick-up | §3, §8 |
| EX-19 | Background list sync: plain-text GitHub-hosted lists → `tldts` root extraction → SQLite + atomic RAM swap; default 6 h | §5-17, §13 |
| EX-20 | Bundled seed list (~5,000 burner domains) loads when `blocked_domains` empty | L188, L591, L323 |
| EX-21 | SQLite schema: `blocked_domains`, `blocked_mx_hosts`, `blocked_mx_ips`, `allowed_domains`, `verification_logs` + 2 indexes | §7 |
| EX-22 | Standalone API: Fastify `POST /v1/verify`, `POST /v1/admin/block`, `POST /v1/admin/allow`, `GET /health`, `x-api-key` auth | L365–366, §10 |
| EX-23 | Standalone env pipeline: `.env` → validated `DESS_*` config, overriding `ShieldConfig` defaults | §5-21, §6 |
| EX-24 | Audit retention: purge `verification_logs` rows older than 30 days, daily | L325, L326, L872–873 |
| EX-25 | Missing `.mmdb` ⇒ single warning, no crash, ASN stage skipped | L836–841 |
| EX-26 | MIT license | L163, L404–405 |
| EX-27 | Vitest suite: `normalizer`, `heuristics`, `pipeline` (DNS/SMTP mocked) | §4, L395 |
| EX-28 | Portable integration: copy `src/core/`; install `tldts maxmind better-sqlite3` (+types); singleton `EmailShield`; `close()` on `SIGTERM` | §11 |

---

## 4. Verified Specification Problems (inspection evidence — blueprint untouched)

Verified during the inspection-only audit against the blueprint snapshot: eight problem classes (SP-01…SP-08) plus one minor informational item. The blueprint itself is NOT edited — each problem is superseded here or in implementation.

| ID | Problem | Verified evidence (snapshot lines) | Implementation impact |
|---|---|---|---|
| SP-01 | Missing Section 2 "Locked Architectural Decisions" — promised in TOC, no `## 2.` heading anywhere in the body | TOC entry L15; orphan bullets L44–45 | The "locked decisions" list must be reconstructed from surviving bullets (§3 of this file) — see OD-16 |
| SP-02 | Corrupted URL schemes: scheme-less `"://"` literals | L67, L464, L758, L864, L885 | Broken EHLO/HELO examples propagate into config defaults & test cases; must not be copied into code |
| SP-03 | Truncated threat-intel URLs: all 6 are exactly `https://githubusercontent.com` (no repo paths/files); §13 claims "15+" sources but names only 6 | L844, L846–856 | Sources unusable as written; no substitutions invented (IC-03) |
| SP-04 | Incomplete Git clone URL `git clone https://github.com` | L626 | Badge docs style only; to be written properly at Phase 13 |
| SP-05 | Package entry points mismatch: `"main": "dist/core/index.js"` / `"types": "dist/core/index.d.ts"` vs `rootDir: "./"` mirror emit (actual: `dist/src/core/…`) | L386–387 vs L435 + L444 | Blocks `npm` packaging (`require('dess-email-shield')` would 404); L391 (`dist/standalone/server.js`) is consistent with mirror emit |
| SP-06 | LaTeX remnants in code-adjacent prose (`$\rightarrow$`, `$\ge$`) | L331–333, L345, L551–552, L563, L568, L821, L888 | Pure-Markdown noise; never copy into TS/JSON/SQL; docs write real arrows (→) at Phase 13 |
| SP-07 | Leftover conversation at end of blueprint: final line asks a prior assistant to start generating files | L893–895 | Confirms chat-export provenance; excluded from "shipped" spec words; blueprint stays as-is by policy |
| SP-08 | "Offline-Capable" headline overstates: `100% Self-Hosted, Offline-Capable` + `No external HTTP calls…` while Stages 3 (DNS) and 4 (SMTP) are inherently networked; sync is background-networked | L7, L40 vs L92–99, L112–125, §13 | Official wording must say: blocklists + lexical heuristics + ASN lookups + scoring run fully offline; DNS probes, SMTP probes, and list sync require network (see 2 table and IC-06) |

Informational (no action needed): flowchart box borders drift out of alignment L105–148; cosmetic only.

---

## 5. Implementation Corrections (APPROVED — operator directives, 2026-11-10)

Corrections apply to **newly implemented work**; the blueprint is never edited.

### 5.1 IC-01 — DESS naming in all newly implemented code — APPROVED
Every new file, identifier, config key, database name, env key, probe prefix, and log tag uses the §1.2 locked values. The 68 old-name references identified in the audit are blueprint-bound and remain as-is there. Old-name tokens ("dress") never appear in new code except inside the immutable blueprint document itself.

### 5.2 IC-02 — SMTP HELO configuration — APPROVED
Production SMTP probing requires a **valid, operator-supplied hostname with a matching PTR record** (plain hostname; no scheme, no path). Concretely:
- `.env.example` ships a harmless RFC 6761 placeholder (`DESS_SMTP_HELO_DOMAIN=example.invalid`) with an explicit REPLACE comment — never the blueprint's broken `://yourdomain.com` value and never a "plausible" domain that implies a real operator.
- `standalone/env.ts` must validate that `DESS_SMTP_HELO_DOMAIN` matches a sane single-label/FQDN hostname pattern, and must warn/refuse (final behavior: OD-04) when SMTP probing is enabled but HELO is unset/invalid.
- Contradictory blueprint defaults (L259 `mail.localhost` vs L758 `://yourdomain.com`) are superseded by this rule.

### 5.3 IC-03 — Do not invent threat-intelligence URLs — APPROVED
No plausible-looking raw.githubusercontent URLs are fabricated to "repair" SP-03. The six projects named by the blueprint (§13) — `ivolo/disposable-email-domains`, the `disposable` list, `wesbos/burner-email-providers`, `andreis/disposable-email-domains`, `7c/fakefilter`, `martenson/disposable-email-domains` — are recorded as **candidate project names only**; their real repository/file paths must be re-derived, verified, and pinned (OD-02).

### 5.4 IC-04 — Verify every external intelligence source before adoption — APPROVED
Adoption protocol for `src/core/sync/sources.ts`: for each candidate list record (a) canonical repository URL, (b) actual data-file path/format, (c) license (SPDX id + compatibility verdict), (d) last-updated/last-checked date, (e) small local smoke-fetch sample, before codifying it. Unverified lists are never wired into the synchronizer.

### 5.5 IC-05 — Resolve TypeScript package-output paths before publishing — APPROVED
Chosen mechanism (delegated); recorded as the plan of record, subject to operator review at the commit gate:
- `tsconfig.json` keeps the blueprint structure (`rootDir: "./"`, `outDir: "./dist"`, strict, ES2022, NodeNext, declaration, sourceMap) ⇒ **mirror emit**: `dist/src/…`, `dist/standalone/…`, `dist/scripts/…`.
- `package.json` entry points corrected to the actual mirrored output:
  - `"main": "dist/src/core/index.js"`
  - `"types": "dist/src/core/index.d.ts"`
- `start:prod` (`node dist/standalone/server.js`) is already consistent with the mirror emit — no change needed.
- Build will be validated (`npm run build`) as soon as the first real TypeScript sources land (Phase 4 onward); the config is expected to pass because include-exclude were matched to the blueprint's unit layout.

### 5.6 IC-06 — Distinguish offline vs network-dependent checks — APPROVED
The framework is documented in the §2 stage table and restated in verification result semantics:
- **Offline-only stages/steps:** syntax & normalization; RAM blocklist/allowlist lookups; lexical heuristics; local SQLite velocity counters; ASN-of-IP lookup; risk aggregation, auto-ban, audit writes.
- **Network-dependent:** DNS MX/A/SPF/DMARC resolution (Stage 3); SMTP catch-all probing (Stage 4); background list synchronization.
- **Rule of interpretation for the project:** "offline-capable" = the offline stage subset still runs and returns `isValid` on local evidence when network is unavailable; engine docs must label both sets (feedback semantics for degraded results: OD-17).

### 5.7 Approved-Decision Ledger (newly approved — separated from §3 originals, never ratified by omission)

| ID | Approved decision | Source |
|---|---|---|
| AD-01 | Naming conventions locked per §1.2 | Operator directive (Phase 0) |
| AD-02 | Master blueprint immutable; this record is the authoritative decision source | Operator directive (Phase 0) |
| AD-03 | Implementation corrections IC-01…IC-06 approved as written | Operator directive (Phase 0) |
| AD-04 | Roadmap v2 (§8.1) approved, superseding v1 numbering with unchanged scope | Operator directive (bootstrap) |
| AD-05 | Phase 1 bootstrap authorized and executed verbatim (§8.2) | Operator directive (bootstrap) |
| AD-06 | Entry-point mechanism per §5.5: `rootDir "./"` mirror emit + corrected `main`/`types` | Delegated implementation choice; subject to commit-gate review |
| AD-07 | Bootstrap manifest version `0.1.0` (pre-release); `1.0.0` reserved for the Phase 13 release | Delegated implementation choice |
| AD-08 | `.env.example` ships RFC 6761 placeholder `example.invalid` for HELO (IC-02); never a plausible real-looking domain | Delegated implementation choice |
| AD-09 | First Git commit is gated on operator review of generated files; staging only until approval | Operator directive ("first commit after reviewing generated files") |
| AD-10 | Node.js minimum version `>=22.12.0` (recorded in `package.json` `engines`); supersedes blueprint EX-05's `Node v20+` floor going forward under the forward-only policy (blueprint untouched; §2 still describes the blueprint's original design) | Operator directive (2026-11-10); chosen for compatibility with the selected dependency engines—`better-sqlite3@13` (requires ≥22) and `vitest@5` (requires ^22.12.0) |

---

## 6. Architectural Risks (recorded; mitigation decisions open where noted)

| ID | Risk | Description | Mitigation direction (proposal, not approved) | Status |
|---|---|---|---|---|
| RT-01 | False-positive email blocking | Small businesses on VPS-hosted mail, missing SPF/DMARC, or catch-all MX can score ≥ 70 and be wrongly blocked; enterprise `−40` bonus only exempts known big providers (EX-14/EX-17). | Publish weights/tuning plan; monitoring; allowlist precedence (EX-15 ⇒ allowlist-first). OD-12 | Accepted design risk |
| RT-02 | SMTP reputation & outbound Port 25 | Most clouds block outbound 25 by default; probing from production IPs can be flagged as suspicious; blueprint's circuit breaker (EX-12) limits damage but does not remove reputation exposure. | Dedicated egress IP; conservative default (OD-04); keep "no DATA" invariant hard. | Accepted; countermeasure = circuit breaker (EX-12); default posture decision OD-04 |
| RT-03 | Native `better-sqlite3` portability | Compiled native addon needs matching Node ABI; breaking the "copy-paste `src/core/` into any app" claim on hosts without build tooling. | Prefer prebuilt binaries; pin compilable toolchain; consider WASM SQLite fallback later. OD-06/OD-14 | Known tension |
| RT-04 | SQLite synchronous execution & concurrency | `better-sqlite3` runs synchronously inside the event loop; Stage-5 counters and Stage-6 audit writes execute per verification → under heavy load, writes serialize; WAL mitigates but does not eliminate. | Keep statements prepared; accept WAL; batching/in-MEM counters later if profiling demands; document latency floor. OD-14 | Planned for hardening |
| RT-05 | Threat-intel source availability & licensing | Open-source burner lists can die, relicense, or rate-limit; SP-03 shows the drafted URLs are unusable. | IC-04 protocol; persist last-good lists in SQLite; graceful staleness. OD-02 | Open |
| RT-06 | ASN database licensing & updates | MaxMind EULA forbids committing `.mmdb` to the repo (L794); requires free license key; refresh cadence unspecified in blueprint. | `MAXMIND-ASN-FILE.md` guidance + `scripts/fetch-asn.ts`; document EULA; define refresh policy. OD-18 | Open |
| RT-07 | Database persistence, WAL sidecars & backups | WAL mode creates `dess.sqlite-wal` / `-shm` siblings needing same-directory write permissions; 30-day audit purge (EX-24) exists but no backup/restore/DR procedure is spec'd. | Directory permission checks at boot (standalone/env.ts); backup policy decision. OD-07 | Open |
| RT-08 | Operational security of standalone API | Single shared `x-api-key` (EX-22) is the only auth; no TLS, rate limiting, or admin-separation specified. | TLS/reverseproxy posture, per-key scopes, admin network ACL. OD-05 | Open |

---

## 7. Original Repository Structure (blueprint §4, implementation-facing names)

Tree of **intended implementation** (DESS naming applied to implementation-facing names; blueprint keeps `dress-email-shield/` and `dress.sqlite` internally, untouched):

```text
dess/                                       # repository root (was "dress-email-shield/" in blueprint)
├── DESS_Master_Architecture_Blueprint.md   # [Existing, IMMUTABLE] master specification (workspace artifact; not part of shipped npm package)
├── DESS_DECISIONS.md                       # [Created Phase 0] this decision record (shipped doc)
├── README.md                               # Main project overview, architecture, & quickstart (Phase 13)
├── PORTABLE-HELPER.md                      # How to embed src/core/ into any app (Phase 13)
├── MAXMIND-ASN-FILE.md                     # How to obtain & place GeoLite2-ASN.mmdb (Phase 13)
├── LICENSE                                 # MIT (EX-26)
├── package.json                            # ✅ Created Phase 1 ("dess-email-shield", corrected dist entry points)
├── tsconfig.json                           # ✅ Created Phase 1 (strict ES2022 NodeNext mirror-emit)
├── .gitignore                              # ✅ Created Phase 1 (node_modules, dist, .env, *.sqlite*, *.mmdb, logs)
├── .env.example                            # ✅ Created Phase 1 (DESS_* keys; .invalid HELO placeholder per IC-02)
│
├── scripts/                                # Ops utilities (Standalone-only) — .gitkeep ✅, sources land in later phases
│   ├── fetch-asn.ts                        # Downloads & extracts GeoLite2-ASN.mmdb via license key
│   └── seed-mx-intel.ts                    # Batch-resolves MX IPs for seed domains to pre-warm DB
│
├── standalone/                             # DELETE for portable mode — .gitkeep ✅
│   ├── server.ts                           # Fastify REST API (POST /v1/verify, /v1/admin/*, /health)
│   ├── cli.ts                              # Terminal CLI (`npm run check -- user@domain.com`)
│   └── env.ts                              # Standalone env loader & validator (validates IC-02 HELO)
│
├── src/
│   └── core/                               # COPY-PASTE FOLDER for portable mode (EX-04)
│       ├── data/                           # .gitkeep ✅ — local static & offline binary assets
│       │   ├── GeoLite2-ASN.mmdb           # [Operator-provided; gitignored] offline MaxMind ASN DB
│       │   ├── dess.sqlite                 # [Auto-created; gitignored] embedded SQLite DB
│       │   └── seed-domains.txt            # Bundled starter list (~5,000 burner domains; OD-03)
│       ├── db/                             # .gitkeep ✅
│       │   ├── schema.sql                  # SQLite DDL (EX-21)
│       │   └── local-store.ts              # better-sqlite3 conn + RAM Sets (EX-06/07)
│       ├── engine/                         # .gitkeep ✅
│       │   ├── pipeline.ts                 # Stage 1–6 orchestration + auto-ban (Stage 6)
│       │   ├── normalizer.ts               # Stage 1 (EX-09)
│       │   ├── dns-intel.ts                # Stage 3 (EX-10)
│       │   ├── smtp-prober.ts              # Stage 4 (EX-11/12)
│       │   └── heuristics.ts               # Stage 5 (EX-15/16)
│       ├── sync/                           # .gitkeep ✅
│       │   ├── sources.ts                  # Verified intel URLs (IC-03/04, OD-02)
│       │   └── list-updater.ts             # Background fetcher, atomic RAM swap (EX-19)
│       └── utils/                          # .gitkeep ✅
│           ├── timeout.ts                  # `withTimeout()` / AbortController wrappers
│           └── logger.ts                   # `[DESS]`-prefixed pluggable logger
└── tests/                                  # .gitkeep ✅
    ├── normalizer.test.ts                  # Gmail dots, +aliases, subdomains, invalid syntax
    ├── heuristics.test.ts                  # Shannon entropy & random-string detection
    └── pipeline.test.ts                    # End-to-end with mocked DNS/SMTP (EX-27)
```

Filename deltas vs blueprint: root `dress-email-shield/ → dess (existing directory)`; `dress.sqlite → dess.sqlite`; everything else identical. Deviations from shipped-of-record: the two Markdown decision/spec documents exist at the root from the start and will ship.

---

## 8. Implementation Roadmap

### 8.1 Roadmap v2 (APPROVED — operator directive "Updated execution order", 2026-11-10; supersedes roadmap v1 numbering, scope unchanged)

| Phase | Work | Status |
|---|---|---|
| **0** | Architecture normalization; this decision record; naming locked; problems logged | ✅ COMPLETE (2026-11-10) |
| **1** | Project Bootstrap & Development Environment: `git init`, `npm init -y`, runtime deps, dev deps, `npx tsc --init` | ✅ EXECUTED (2026-11-10) & COMMITTED (`6a916bd`) |
| **2** | TypeScript configuration and dependencies: `tsconfig.json` (strict ES2022 NodeNext), corrected entry points, deps locked in `package.json`/`package-lock.json` | ✅ EXECUTED (2026-11-10; committed in `6a916bd`); build validation confirmed at Phase 4 and re-verified at Phase 5A |
| **3** | Repository folder structure: full §7 skeleton with `.gitkeep` placeholders | ✅ EXECUTED (2026-11-10; committed in `6a916bd`) |
| **4** | Database and storage: `schema.sql`, `local-store.ts`, RAM caches, seed loader, retention (EX-06/07/18/21/24) | ✅ IMPLEMENTED, VERIFIED & COMMITTED (2026-11-11, `f5f9571`); implementation notes in §8.4 |
| **5 +** | Detection engine and remaining modules, ordered as: normalizer + unit tests → dns-intel (+utils) → smtp-prober → heuristics → risk scoring/aggregation+auto-ban (pipeline, index) → sync (sources/list-updater, IC-03/04) → standalone (env/server/cli) & ops scripts → portable integration guide → test matrix & hardening → docs & release | IN PROGRESS — **5A normalizer (§8.5), 5B dns-intel (§8.6), 5C persistent domain-intelligence storage (§8.7) and 5D safe SMTP catch-all prober (§8.8) implemented & verified (2026-11-11)**; heuristics, risk scoring/pipeline, sync, standalone, docs & release remain PENDING |

### 8.2 Phase 1 directive (VERBATIM commands executed)

Authorized command list, executed in order on 2026-11-10:

1. `git init` → initialized at `/home/hasan/flux/dess` (default branch `master`; **renamed to `main` in the 2026-11-10 pre-commit audit — resolves OD-19**).
2. `npm init -y` → placeholder manifest (immediately superseded by the curated manifest).
3. `npm install better-sqlite3 dotenv fastify maxmind tar tldts` → 62 packages, **0 vulnerabilities**.
4. `npm install -D typescript tsx vitest @types/node @types/better-sqlite3` → 43 packages, **0 vulnerabilities**.
5. `npx tsc --init` → default config generated; **replaced** with the curated §5.5 configuration.

Additional setup per directive (✅ = done, this session):
- ✅ `package.json` with DESS metadata & scripts (`build`, `start`, `start:prod`, `check`, `download:asn`, `seed:mx`, `test`).
- ✅ Strict TypeScript; ES2022 + NodeNext; `rootDir "./"` / `outDir "./dist"`; corrected entry points (IC-05).
- ✅ `.gitignore` (node_modules, dist, `.env`, `*.sqlite*`, `*.mmdb`, logs, OS noise).
- ✅ `.env.example` (DESS_* keys; IC-02 HELO placeholder).
- ✅ Initial §7 folder skeleton (`src/core/{data,db,engine,sync,utils}`, `standalone/`, `scripts/`, `tests/`) with `.gitkeep`.
- ⬜ Git local repository **first commit** — deliberately **not executed**: directive says "first commit after reviewing generated files". All work is staged (`git add -A`); awaiting review (§9/AD-09).

### 8.3 Resolved dependency versions (actuals at install time; blueprint ranges were drafts)

| Package | Blueprint draft | Installed (2026-11-10, caret ranges) |
|---|---|---|
| `better-sqlite3` | ^11.5.0 | **13.0.3** |
| `dotenv` | ^16.4.5 | **18.0.10** |
| `fastify` | ^5.0.0 | 5.12.8 |
| `maxmind` | ^4.3.21 | **5.0.8** |
| `tar` | ^7.4.3 | 7.5.22 |
| `tldts` | ^6.1.54 | **7.4.19** |
| `typescript` | ^5.6.3 | **7.0.2** |
| `tsx` | ^4.19.1 | 4.23.15 |
| `vitest` | ^2.1.3 | **5.1.0** |
| `@types/node` | ^22.7.5 | 26.6.6 |
| `@types/better-sqlite3` | ^7.6.11 | 9.6.0 |
| `@types/tar` | ^6.1.13 | **omitted** (per Phase 1 directive dev-dep list; revisit if `scripts/fetch-asn.ts` needs tar types — OD-15 note) |

### 8.4 Phase 4 implementation notes (NON-NORMATIVE — recorded facts of what shipped, not new approvals)

Scope delivered 2026-11-11: `src/core/db/schema.sql`, `src/core/db/local-store.ts`, `src/core/data/seed-domains.txt` (comments-only per OD-03), `scripts/copy-assets.ts`, `tests/helpers.ts`, `tests/local-store.test.ts`, `tests/seed-loader.test.ts`, and exactly one `package.json` change (`build` = `tsc && tsx scripts/copy-assets.ts`). No new dependencies; blueprint untouched.

- **Connection configuration (OD-14 stays open):** `journal_mode=WAL` + `synchronous=NORMAL` (blueprint §7) asserted both in schema.sql and per-connection by LocalStore; `foreign_keys=ON` (no FK constraints exist yet — future-proofing only) and `busy_timeout=5000` are implementation defaults, not approvals.
- **Validation primitives:** domains are trimmed + lowercased, must have ≥2 labels, ≤253 chars, RFC-style label pattern (`/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/` per label); IPs validated with `node:net.isIP` and lowercased (IPv6 canonicalization). Email *format* is NOT validated here — storage records the future engine's `normalized_email` verbatim (normalization is Phase 5, EX-09).
- **Cache architecture (EX-07):** blueprint hot path honored — all membership lookups are `Set.has` on four RAM Sets; SQLite is the cold path. Caches mutate only after successful writes; `exportCaches()` returns snapshot copies (internal Sets never exposed); `refreshCaches()` re-reads SQLite (verified across two instances on one file).
- **Seeding semantics:** `seedDomains()` = one transaction of `INSERT OR IGNORE` (pre-existing rows keep source/added_at; reported as `alreadyPresent`); `replaceBlockedDomains(source, domains)` = validate-all-then-transaction with strict INSERT, so any duplicate/UNIQUE error rolls the whole transaction back and preserves other sources (blueprint §5 item 11 "atomic RAM Set replacement"); auto-seed of an empty `blocked_domains` at construction (`autoSeedIfEmpty: false` disables).
- **Seed file (OD-03 stays open):** shipped comments-only; a missing file returns `{ fileFound: false, …zeros }` instead of crashing; `totalLines` treats a trailing newline as a terminator, not an extra line.
- **Retention (EX-24):** `purgeExpiredLogs(days = 30)` — parameterized `DELETE FROM verification_logs WHERE created_at < ?` (strictly older; the audit table ONLY — no blocklist/allowlist/intel rows are ever touched); initial sweep at open; daily `setInterval` that is `.unref()`-ed, overlap-guarded, and cleared by `close()`; `close()` is idempotent and every subsequent operation throws.
- **Build assets (IC-05/AD-06):** `npm run build` copies runtime assets into the mirror-emit layout — `dist/src/core/db/schema.sql` + `dist/src/core/data/seed-domains.txt` — using pure `node:fs` (cross-platform, no new dependency); the compiled `dist/src/core/db/local-store.js` was smoke-tested from a foreign working directory.
- **Path resolution:** module-relative defaults use `__dirname` when present (compiled CJS) with a `process.cwd()/src/core/db` fallback for ESM-only runners (e.g. Vitest); verified in both source and dist execution.
- **Test isolation:** Vitest suites run in per-test temp dirs under `/tmp/opencode` (overridable via `DESS_TEST_TMP_DIR`, OS-temp fallback); zero network; `tests/` remains excluded from `tsc` (vitest transforms directly).

### 8.5 Phase 5A implementation notes (NON-NORMATIVE — recorded facts of what shipped, not new approvals)

Scope delivered 2026-11-11: `src/core/engine/normalizer.ts` (Stage 1 of the six-stage pipeline; blueprint §5 item 12, EX-09) and `tests/normalizer.test.ts` (directive sections A–E). No dependency changes; blueprint untouched (md5 `ea6d7108586a5bb0e4d6c7928a10fd3e` re-verified).

- **Processing order (EX-09):** trim surrounding whitespace → lowercase → enforce the 254-character cap → require exactly one `@`. Validation precedes normalization: `a..b@gmail.com` is rejected (`INVALID_LOCAL_PART`) even though Gmail dot-removal would make it well-formed, and `+tag@example.com` fails `EMPTY_LOCAL_PART` after +tag removal.
- **Local part:** strict RFC 5322 dot-atom via a per-segment atext check (no monster regex): every dot-separated segment must be non-empty atext; ≤64 chars (RFC 5321). **Quoted-string local parts are intentionally unsupported** — a documented limitation, not an oversight.
- **Subaddressing:** everything from the FIRST `+` is removed (`a+b+c@` → `a@`), per blueprint.
- **Gmail equivalence:** dot removal applies ONLY when the normalized domain is exactly `gmail.com` or `googlemail.com` (blueprint GMAIL_DOMAINS); Gmail subdomains (`mail.gmail.com`) are NOT treated as Gmail.
- **Domains (IDNA):** Node's native `url.domainToASCII` — no self-implemented punycode/IDNA. IDNA runs FIRST, then the normalizer's own structural checks, because IDNA is deliberately lenient: `bad_label.com`, `b..com`, `example.com.`, `.abc.com` all pass through `domainToASCII` and are caught by the label pattern (`/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/`, identical to the storage layer) and the ≤253-char cap. `DOMAIN_TOO_LONG` is kept as a defensive check that is structurally unreachable behind the 254-char email gate.
- **xn-- policy (supersedes EX-09 item 2):** the Phase 5A directive ("do not blindly reject every xn-- domain") supersedes the blueprint's blanket xn-- rejection. Valid IDNs are ACCEPTED and exposed via `containsPunycodeLabel: true` (e.g. `münchen.de` → `xn--mnchen-3ya.de`); punycode that `domainToASCII` refuses (`xn--`, `xn--zzzz…`) is rejected as `MALFORMED_PUNYCODE`; punycode-shaped labels surviving IDNA but failing structure (`xn--a-`) are `INVALID_DOMAIN`. **No homograph/confusable detection is implemented or claimed** — that policy is open as OD-20.
- **PSL (EX-10):** root-domain extraction uses tldts 7.4.19's bundled Public Suffix List only (no self-implemented PSL, no network). tldts defaults kept: private suffixes disabled (`user.github.io` → `github.io`) and non-ICANN suffixes accepted (`example.invalid` → registrable). `mail.example.co.uk` → `example.co.uk` per blueprint. Single-label hostnames (`localhost`, bare TLDs) pass structure deliberately so the registrability decision stays with tldts (probed: every single-label input yields no registrable domain) and are rejected as `NO_REGISTRABLE_DOMAIN`; IP literals likewise.
- **Self-containment:** the normalizer imports only `node:url` and `tldts` — no DNS/HTTP/SMTP, and no import from `local-store.ts`, so `better-sqlite3` stays out of the engine's dependency graph. LocalStore compatibility is proven by regression tests: normalized domains satisfy storage validation; exact-match semantics honored (blocked = full domain, allowlist = registrable root; same-string block+allow yields `allowOverridesBlock`).
- **Error contract:** stable 13-value union `NormalizationErrorCode` (INVALID_INPUT_TYPE, EMPTY_INPUT, TOO_LONG, MISSING_AT, MULTIPLE_AT, EMPTY_LOCAL_PART, LOCAL_PART_TOO_LONG, INVALID_LOCAL_PART, EMPTY_DOMAIN, DOMAIN_TOO_LONG, INVALID_DOMAIN, MALFORMED_PUNYCODE, NO_REGISTRABLE_DOMAIN) with human-readable messages; normalized fields are null on failure; the function never throws.
- **Verification:** 87/87 Vitest tests (42 new normalizer incl. the LocalStore regression + all 45 existing), `tsc --noEmit` clean, `npm run build` clean with dist assets preserved (`dist/src/core/db/schema.sql`, `dist/src/core/data/seed-domains.txt`; engine emitted to `dist/src/core/engine/`), compiled smoke test from a foreign cwd, `npm ls --depth=0` unchanged (11 packages), 0 vulnerabilities.

### 8.6 Phase 5B implementation notes (NON-NORMATIVE — recorded facts of what shipped, not new approvals)

Scope delivered 2026-11-11: `src/core/engine/dns-intel.ts` (Stage 3; blueprint §5 item 13) and `tests/dns-intel.test.ts` (45 offline tests covering directive scenarios A–E). No dependency changes; blueprint untouched (md5 re-verified).

- **Resolver architecture:** one DEDICATED `node:dns.Resolver` per inspection via an injectable `DnsResolverFactory` (`createNativeResolver` default) — concurrent inspections never share or cancel one another's requests (proven by a concurrency test). The overall deadline (default **800 ms**, configurable `timeoutMs`) covers BOTH the initial MX / A / TXT / `_dmarc` batch and the dependent primary-MX IPv4 lookup: when no budget remains the dependent query is skipped and reported `timeout`, so sequential windows cannot stack into long latency (proven by test). Expiry calls `Resolver.cancel()`; the resulting `ECANCELLED` (as well as `ETIMEOUT`/`ETIMEDOUT`/`EABORTED`) is classified `timeout`. Timers are cleared on every settle path; the engine never exposes raw resolver instances.
- **DNS error classification:** `ENODATA` → `nodata`, `ENOTFOUND` → `nxdomain`, `ESERVFAIL` → `temporary_failure`, `ETIMEOUT/ETIMEDOUT/ECANCELLED/EABORTED` → `timeout`, anything else → `resolver_error`. Definitive outcomes are `ok/nodata/nxdomain`; everything else is INDETERMINATE. Overall `dnsStatus`: `ok` (all definitive) / `degraded` (some indeterminate) / `unavailable` (none definitive, or invalid input). A timeout or SERVFAIL NEVER produces `hasMx: false` or `noMailInfrastructure: true` — `noMailInfrastructure` is tri-state and true only when MX AND A records are both definitively absent, keeping network uncertainty separate from genuine absence of mail infrastructure.
- **MX processing:** exchanges trimmed/lowercased/trailing dots stripped; malformed rows dropped with diagnostics; deterministic sort (priority ascending, then exchange ascending); primary = lowest priority number; its IPv4 addresses resolved and stored (all + first as `primaryMxIp`) within the same deadline.
- **Null MX (RFC 7508):** exchange `.` → explicit `nullMx` flag; never treated as a hostname (excluded from `mxHosts`), never triggers the A-record fallback; mixed Null-MX/real-MX zones are reported via a diagnostic without crashing.
- **A-record fallback (RFC 5321 §5.1):** definitively no MX + A record present → the domain itself becomes the effective mail host (`primaryMxHost = domain`, its IPv4s stored), `usedARecordFallback = true`, plus a diagnostic.
- **SPF/DMARC detection (presence only):** TXT chunks joined per record; markers matched only as the FIRST term (`/^v=spf1(?:$|\s)/i`, `/^v=dmarc1(?:$|[\s;])/i`) — substring false positives rejected (`v=spf10`, `v=spf2.0/mfrom`, `v=DMARC10`, mid-record mentions); multiple SPF/DMARC records → presence `true` + RFC-violation diagnostic. Policy evaluation is deliberately NOT attempted at this stage.
- **Offline ASN (maxmind 5.0.8, installed API):** async-only `open<AsnResponse>` (v5 removed `openSync`/`init` — confirmed from the installed typings); fields `autonomous_system_number` / `autonomous_system_organization`; `Reader.get()` returns `T | null` (IP not in database → nulls). Default MMDB path is module-relative (compiled CJS `__dirname/../data`, Vitest `cwd()/src/core/engine` — same pattern as local-store.ts), verified from dist via a foreign-cwd smoke test. The database loads ONCE per engine instance (promise-cached, lazy-safe); missing (`ENOENT`), unreadable or corrupt (`Unknown type …`) loader rejections are NON-FATAL: `asnDatabaseAvailable = false`, ASN nulls, all DNS checks continue, ONE diagnostic through the injectable `diagnostics` hook (no warning spam). Reader lookup failures are non-fatal too. No online ASN queries, no ASN scoring, no VPS blocklists at this stage.
- **Dependency injection & test design:** `resolverFactory`, `asnLoader`, `mmdbPath`, `diagnostics` injectable with production defaults; tests use deterministic `MockResolver`/`MockReader` doubles — ZERO real DNS queries and zero network in Vitest. `close()` marks the engine closed; later operations throw.
- **Result contract:** `DnsInspectionResult` provides every directive field plus `aRecordIps`, `primaryMxIpStatus` and the tri-state `noMailInfrastructure`; invalid domain input returns a structured `unavailable` result without touching DNS; the engine never throws on domain-level problems.
- **Verification:** 132/132 Vitest tests (45 new DNS + 87 existing), `tsc --noEmit` clean, `npm run build` clean with runtime assets preserved, compiled foreign-cwd smoke test (graceful missing-MMDB diagnostic, structured invalid-input result, live end-to-end inspection via the native resolver), `npm ls --depth=0` unchanged (11 packages), 0 vulnerabilities. **GeoLite2-ASN.mmdb remains operator-supplied: absent, not downloaded, not fabricated; `*.mmdb` is gitignored and no binary was committed.**

---

### 8.7 Phase 5C implementation notes (NON-NORMATIVE — recorded facts of what shipped, not new approvals)

Scope delivered 2026-11-11: persistent domain-intelligence storage — `src/core/db/schema.sql` (tables 6–8), `src/core/db/local-store.ts` extension (~845 → ~1750 lines), one additive field in `src/core/engine/dns-intel.ts`, plus `tests/domain-intelligence.test.ts` (35 tests, sections A–G) and regression updates to `tests/local-store.test.ts` / `tests/dns-intel.test.ts`. No dependency changes; blueprint untouched (md5 `ea6d7108586a5bb0e4d6c7928a10fd3e` re-verified at the commit gate).

- **Schema (§7 extension, EX-21 untouched):** new tables `domain_intelligence`, `intelligence_sources`, `intelligence_source_syncs` with idempotent `IF NOT EXISTS` DDL; new indexes `idx_intelligence_expires_at`, `idx_intelligence_asn_expires_at`, `idx_intelligence_status`, `idx_source_syncs_source_time`. All timestamps are Unix MILLISECONDS; `domain` is the sole PRIMARY KEY of `domain_intelligence` and the implicit SQLite rowid is exposed as the surrogate `id` (`SELECT rowid AS id`). *(Mid-implementation fix, recorded as shipped fact: the first draft declared both `id INTEGER PRIMARY KEY AUTOINCREMENT` and `domain TEXT PRIMARY KEY`; SQLite rejects two primary keys, resolved per the "TEXT PK" design intent.)* Tri-state booleans are `1/0/NULL` (NULL = unknown; an indeterminate DNS query is NEVER stored as confirmed absence); DNS record collections are validated JSON; CHECK constraints pin `dns_status`, `intelligence_status`, the boolean flags, and both registries' flags.
- **Status model:** per-lookup state computed in `computeIntelligenceState` with precedence UNAVAILABLE (no usable data) > STALE (`expires_at <= now`) > DEGRADED (fresh data + stored `intelligence_status='degraded'`) > FRESH; missing row → NEVER_CHECKED. `shouldRefresh = state !== 'FRESH'`. Extra seam field `asnSectionExpired` (ASN horizon past while DNS sections are fresh) is exposed for CALLERS to decide a forced refresh — it never auto-triggers one: an unforced `refreshDomainIntelligence` short-circuits whenever the record is FRESH, and ASN freshness is the caller's `force: true` concern.
- **TTL design:** per-field TTLs via the `intelligenceTtl` option — defaults mx 7d / a 3d / spf 7d / dmarc 7d / overall 7d / asn 30d (`DEFAULT_INTELLIGENCE_TTL`); partial overrides merge over defaults and are validated (positive integers). `section_expiries` JSON stores the four section expiries in stable key order; `expires_at = min(now + overall, section expiries)`. Degraded merges compute the new horizon as min(all KNOWN section expiries, overall cap) — unknown sections keep their OLD expiry, so expired data can never be resurrected to fresh by a partial refresh. The ASN horizon is independent (`asn_expires_at`; NULL until an ASN hit is stored). MMDB provenance is recorded, never invented: `asn_db_build_epoch` comes from mmdb-lib `Metadata.buildEpoch` (a `Date`, converted to Unix ms; null when the DB is absent or the field is unavailable).
- **Merge rules (`saveDomainIntelligence`, one transaction read→merge→upsert→re-read):** `dnsStatus 'ok'` → replace-all + `last_successful_check_at = now` + status fresh + error cleared. `'degraded'` → per-section merge: definitive sections updated with new values AND new expiry, unknown sections preserve last-known-good values AND old expiry; status degraded; `last_error` set from the joined diagnostics (truncated at 1000 chars). `'unavailable'` → data columns and `expires_at` untouched (no silent freshness extension); a failed attempt on an EXISTING row keeps unexpired last-known-good data readable as FRESH; on an UNKNOWN domain it creates a row with `expires_at = now` → immediately refresh-eligible. `check_count` increments on every attempt; `first_seen_at`/`created_at` are preserved (absent from the upsert's UPDATE arm). **Host-identity guard:** the primary-MX IP section is definitive only when `primaryMxIpStatus ∈ {ok,nodata,nxdomain}`; when the primary host changes WITHOUT a new definitive resolution, the stored IP is cleared rather than inherited (an old IP must never be attributed to a new host). **ASN columns** update only on a real hit (`asnDatabaseAvailable && asnNumber !== null`); otherwise preserved — `asn_database_available=1` with `asn_number NULL` encodes "looked up but absent", never a fabricated value. `risk_score`/`classification` are operator-owned via `updateDomainIntelligence` only (validated 0–100 / ≤64 chars; saves never touch them).
- **Lookup contract:** `getDomainIntelligence` is database-first and synchronous — NO network, no DNS, no SMTP in the lookup path (blueprint §4). Case-insensitive keyed via the stored normalized domain; returns record + computed state + `expiresAt` + `lastCheckedAt` + `shouldRefresh` + `asnSectionExpired`.
- **Scans, delete, purge:** `getExpiredDomains` (all rows with `expires_at <= now`) and `getStaleDomains` (expired AND still holding usable last-known-good data — the strict STALE definition) ordered oldest-expiry first, `limit` validated (0 = empty, −1 = all). `deleteDomainIntelligence` removes a single row (unparseable keys cannot exist → false). `purgeDomainIntelligence` deletes rows whose data expired MORE THAN the grace period ago (default 30d), bounding storage while keeping recently expired rows as refresh candidates; it is explicitly callable and deliberately NOT wired into the daily log-retention timer (§8.4 behavior unchanged).
- **Source registry & sync history (management infrastructure ONLY):** `registerIntelligenceSource` (duplicate → `false`, existing registration preserved), `setIntelligenceSourceEnabled` (source_status active/disabled), `recordIntelligenceSourceSync` (history row + cumulative registry counters in ONE transaction; failures update `last_attempted_at` and preserve `last_successful_sync_at` via COALESCE), `getIntelligenceSource`/`listIntelligenceSources`, `removeIntelligenceSource` (registration removed, audit history kept). NO providers, URLs, trust claims or seed data are invented — OD-02/OD-03 remain open and govern the actual sources.
- **Bulk imports:** `addBlockedDomains`/`addBlockedMxHosts`/`addBlockedMxIps`/`addAllowedDomains` return full `BulkInsertStats` (provided/valid/invalid/duplicates/alreadyPresent/inserted); pre-existing rows keep their original source; invalid entries never abort the batch; all-invalid batches are clean no-ops. Writes run in one transaction and `reloadCachesFromDb()` swaps the RAM sets only AFTER the commit — a failed transaction (verified with an adversarial `RAISE(ABORT)` trigger from a second connection) leaves both SQLite and the caches untouched and the store fully usable.
- **Maintenance:** `getMaintenanceStatistics` (intelligence totals by stored status + with-ASN + expired, blocklists, allowlist, sources, sync history, verification logs, file bytes + journal mode), `integrityCheck` (PRAGMA integrity_check), async `backupDatabase` (better-sqlite3 `db.backup()`, refuses to overwrite its own database file; snapshot restorable and inspectable).
- **Cache-consistency guarantees:** SQLite is written BEFORE any RAM mutation and reads always hit SQLite; intelligence operations NEVER touch the four hot-path RAM Sets; cross-instance reads of intelligence are immediately visible, while Set caches require the explicit `refreshCaches()` after another instance writes.
- **dns-intel additive change (the one approved engine edit):** `DnsInspectionResult.asnDatabaseBuildEpoch: number | null`, populated reflectively from the reader's `metadata.buildEpoch` (Date-guarded; null on failure, on mocks without the field, and in `emptyResult`). Existing engine behavior is otherwise untouched.
- **Phase 5F integration point (documented in code, NOT implemented):** in-flight deduplication of concurrent inspections for the same domain belongs in the PIPELINE as a `Map<domain, Promise>` around `refreshDomainIntelligence`; the store stays synchronous — concurrent upserts are already safe (single transaction, per-attempt `check_count`) and one domain's refresh never blocks unrelated domains.
- **Verification:** 169/169 Vitest tests (35 new intelligence + 2 new dns-intel epoch tests + 132 existing), `tsc --noEmit` clean, `npm run build` clean with dist assets preserved, `npm ls --depth=0` unchanged (11 packages), 0 vulnerabilities. No MMDB, SQLite or dist files committed.

---

### 8.8 Phase 5D implementation notes (NON-NORMATIVE — recorded facts of what shipped, not new approvals; plus two RECORDED CONFLICTS with the historical blueprint)

Scope delivered 2026-11-11: safe, zero-payload SMTP catch-all probing — `src/core/engine/smtp-prober.ts` (~864 lines), `tests/smtp-prober.test.ts` (45 tests, sections A–E), and one narrowly required `.env.example` correction (default flip, below). No dependency changes (zero new packages, `npm ls --depth=0` unchanged); the master blueprint is untouched (md5 re-verified at the commit gate: `ea6d7108586a5bb0e4d6c7928a10fd3e`).

- **RECORDED CONFLICT #1 — blueprint "Probe 2" is NOT implemented (approved rule wins):** blueprint §5-14 step 5 ("Probe 2 (Target Mailbox Check)": `RCPT TO:<actual_user@targetdomain.com>` → 550/551/553 ⇒ MAILBOX_DOES_NOT_EXIST block) DIRECTLY CONFLICTS with the approved random-recipient-only rule (EX-11, the operator Phase 5D directive §2, and IC-02 heritage). The prober performs EXACTLY ONE recipient probe with a random `dess_probe_<hex>@<domain>` address and NEVER probes the submitted mailbox; the public input type carries no email/local-part field and unknown fields are rejected at runtime with a TypeError stating "submitted mailboxes are never accepted". The blueprint is left byte-identical; this record is the forward-only authority.
- **RECORDED CONFLICT #2 — blueprint defaults superseded:** blueprint §5-14 ships `enableSmtpProbe: true` and HELO default `'mail.localhost'`; the approved opt-in rules (§3 of the directive) supersede both: `enableSmtpProbe` defaults to FALSE, enabling requires an explicitly supplied valid `smtpHeloDomain`, and no identity (mail.localhost/localhost/invented) is ever substituted. The `.env.example` shipped `DESS_ENABLE_SMTP_PROBE=true` — flipped to `false` at this phase (narrowly required by the approved default; flagged during inspection).
- **EX-14 (skip verified enterprise MX):** no verified provider registry exists to date and IC-03/IC-04 forbid invention, so the skip is NOT implemented — it is a documented future integration point (a curated, source-verified host-suffix check before `probe()` dispatch). No provider names are guessed anywhere in the module.
- **Architecture:** `SmtpProber` class; options `enableSmtpProbe` (default false), `smtpHeloDomain` (validated `validateHeloDomain`: plain hostname, ≥2 labels, lowercase; schemes/paths/ports/whitespace/CR-LF/control chars rejected — command injection impossible), `smtpTimeoutMs` (default 1500 = the SINGLE overall session budget, blueprint value preserved), `port` (default constant `SMTP_PORT = 25`; tests inject ephemeral ports via DI — the shipped default never changes), `socketFactory` (DI seam; production `defaultSocketFactory` = real `net.connect` adapted to the narrow `SmtpSocketLike`), `breaker` (DI seam; default = the process-wide shared instance), `diagnostics`. Enabling without a valid HELO is a HARD CONSTRUCTION FAILURE (TypeError) — probe-time it surfaces as `skipped`/`invalid_helo` defense-in-depth. `probe(target)` accepts ONLY `{ domain, primaryMxHost: string | null }` (unknown keys throw); it resolves for every network/protocol outcome and never rejects for those reasons; closed-prober and malformed-target programming errors throw.
- **Session state machine (bounded):** CONNECT → 220 greeting → `EHLO <helo>` (multiline replies supported) → `MAIL FROM:<verify@<helo>>` → EXACTLY ONE `RCPT TO:<dess_probe_<randomBytes(6).toString('hex')>@<domain>>` → interpret → `QUIT\r\n`. The CONNECT phase owns its own slice of the overall deadline (a never-connecting socket fails as synthesized `ETIMEDOUT`/`connect_timeout` instead of hanging); each reply stage consumes the remaining budget; non-220 greeting / non-250 EHLO / non-250 MAIL FROM are `unavailable` failures (`greeting_rejected`/`ehlo_rejected`/`mail_rejected`) with no recipient evidence. Failure paths destroy the socket immediately; success ends with a bounded QUIT close: the session resolves only after the QUIT payload is confirmed flushed (`socket.end(data, cb)`), or the peer `close` event, or a ≤250 ms grace deadline — so a resolved result implies QUIT was emitted; no command is ever sent after QUIT and late data is ignored.
- **Parser:** line-buffered and chunk-boundary safe (fragments reassembled across writes), `\n` split with `\r` stripped, `/^(\d{3})([- ])/` with `250-`/`250 ` continuation folding, 16 KiB reply-buffer cap (`protocol_error` beyond), reply text control-stripped and bounded to 200 chars (`sanitizeReplyText`) — arbitrary remote text is never trusted.
- **Recipient interpretation (conservative, §4 step 6/§5):** 2xx ⇒ `catch_all` (`isCatchAll: true` — a positive signal, explicitly NOT proof of disposability); 550/551/553 ⇒ `rejected` (`isCatchAll: false`); 4xx (450/451/…) ⇒ `indeterminate`/`rcpt_greylisted` (EX-13: neutral, null); every other code — including a 354 "go ahead" — ⇒ `indeterminate`/`rcpt_unexpected` and the session proceeds straight to QUIT; DATA is structurally unreachable (no body anywhere in the module; verified by tests that feed a 354 at the recipient stage).
- **Result model:** `SmtpProbeStatus` = disabled | breaker_open | skipped | unavailable | catch_all | rejected | indeterminate; tri-state `isCatchAll: true | false | null`; metadata `domain`, `primaryMxHost`, `smtpCode`, `reason` (stable code enum — never raw remote text), `smtpReply` (sanitized), `errorCode` (bounded `[A-Za-z0-9_-]{1,32}`, e.g. ECONNREFUSED/ETIMEDOUT), `durationMs`, `breakerOpen`, `attempted`. Timeouts, 4xx, malformed replies, missing MX and failures NEVER become `false`.
- **Circuit breaker (EX-12, contract audited & corrected 2026-11-12 — see the addendum below):** threshold constant `SMTP_BREAKER_THRESHOLD = 5`; qualifying failure = `ECONNREFUSED` (any phase) or `ETIMEDOUT` during ANY ACTIVE probing phase — connect, greeting, EHLO, MAIL FROM or RCPT response; a stage/overall deadline expiring BEFORE the recipient result is determined is reported as the structured `ETIMEDOUT` failure and qualifies. QUIT cleanup after the recipient result can NEVER qualify: the recipient evaluation settles the session via `finishWithQuit` (which records a completed, non-qualifying attempt), after which `failOnce` is a no-op and the post-QUIT grace deadline never calls `recordAttempt`. ONE `recordAttempt` per ATTEMPTED probe regardless of how many socket events fire (settled-guard; multi-error sockets verified to count once, including a stage deadline followed by the resulting socket error and close); any attempted probe whose outcome is not qualifying RESETS the consecutive counter (greylisted 4xx, recipient rejection, ambiguous completed replies, and successful catch-alls all reset); the fifth consecutive qualifying failure opens the breaker and freezes it for the remainder of the process lifetime with NO reset mechanism; open breaker ⇒ `breaker_open`/`circuit_open` result with NO socket, concurrent probes cannot race the counter (each settles exactly once; the JS event loop serializes the synchronous `recordAttempt` calls), already-running probes may finish safely while NEW probes check the shared breaker before creating any socket. Production state is process-wide (`getSharedCircuitBreaker()` singleton; every prober's public readonly `breaker`); tests inject isolated instances through the DI seam — no unsafe public reset was added for testing.
- **Graceful degradation:** every outcome is a structured result; generic DNS/routing/protocol/unexpected socket errors are classified (`connect_error`, `connection_closed`, `protocol_error`, …) and never misclassified as ECONNREFUSED/ETIMEDOUT; `skipped` covers missing/invalid MX host, invalid domain and invalid HELO — all without creating a socket.
- **Mid-implementation defects fixed before commit (recorded as shipped facts):** (1) `net.Socket` does not structurally satisfy `SmtpSocketLike` (overloaded `end`) — the production factory wraps it in an explicit adapter whose `end(data, cb)` forwards the QUIT payload (an earlier draft silently dropped it); (2) the CONNECT phase initially had no deadline — a socket that never connected parked the state machine forever (exposed by the connect-timeout test); fixed with a dedicated connect-slice timer firing synthesized `ETIMEDOUT`; (3) `probe()` originally resolved before the QUIT write was flushed, making the "QUIT was sent" guarantee unobservable — resolution now requires flush confirmation (end callback / close / ≤250 ms grace, whichever first).
- **Test coverage (45 tests, fully local & deterministic):** A configuration/opt-in (9): disabled-by-default with zero sockets, explicit-off, opt-in, missing/invalid HELO refused (incl. CRLF injection and 20 invalid shapes), missing/malformed MX skipped, invalid domain skipped, production port 25 constant, no invented identity; B protocol (15): exact happy-path grammar `EHLO → MAIL FROM:<verify@<helo>> → RCPT TO:<dess_probe_[0-9a-f]{12}@example.test> → QUIT`, multiline EHLO (AUTH advertised but ignored), HELO lowercasing, MAIL/EHLO/greeting rejections, malformed reply, fragmented greeting across 3 TCP chunks, two replies in one chunk, closure at each stage (incl. closure after the RCPT reply NOT undoing settled evidence), silent-server greeting deadline (counts toward the breaker after the 2026-11-12 audit), connect deadline against a never-connecting socket, QUIT-last + junk-after-QUIT ignored, sanitized reply echo; C critical safety (7): forbidden-command grammar scan (DATA/AUTH/BDAT/VRFY/…), 354-never-leads-to-DATA, AUTH capability ignored, API rejects `email`/`localPart` target fields (async TypeError) and rejects an `@`-bearing domain, 5× fresh randomness with the exact `dess_probe_` shape, per-probe uniqueness (no second identical recipient, no submitted mailbox echo), sentinel local-parts absent from every session; D breaker (12 at Phase 5D commit): single ECONNREFUSED counts once, opens exactly on the 5th, ETIMEDOUT counts in the same counter, non-qualifying reset, post-open zero-socket results across prober instances, stays open (no timers heal it, no double-count after open), 5 concurrent probes increment exactly once per probe, multi-error socket counts once, shared singleton identity + no `reset` surface; E helpers (2): validator mirrors, `sanitizeReplyText` bounds. Infrastructure: real-localhost `net.createServer` fake SMTP on an ephemeral port with scripted replies (write-after-end guarded) + `FakeSocket` failure injection (refused/timeout/silent) through the DI seam; every test uses an isolated breaker — the shared one is never mutated. NO public mail server, no outbound port 25, no real DNS, no Internet.
- **Phase 5D circuit-breaker audit (2026-11-12, operator directive — correction of a Phase 5D limitation):** the audit found that `isQualifyingFailure` counted `ETIMEDOUT` ONLY while pre-connect, so a deadline expiring at an ACTIVE stage after the TCP connection was established (greeting, EHLO, MAIL FROM, RCPT — and by extension the overall budget expiring before the recipient result) was misclassified NON-qualifying and RESET the counter, contradicting the historical EX-12 requirement ("5 consecutive ECONNREFUSED/ETIMEDOUT"). CORRECTED: `isQualifyingFailure` is now `ECONNREFUSED || ETIMEDOUT` — safe because `failOnce` can only run while the session is unsettled, i.e. strictly before the recipient result (post-RCPT paths are `finishWithQuit` → completed/recorded-false, and the QUIT grace deadline never calls `recordAttempt`), so QUIT-cleanup timeouts are structurally excluded. Exactly-once accounting is unchanged (settled guard; a stage deadline followed by the resulting socket error and close still counts once — verified). Timeouts at every active stage are now proven to count ON AN ESTABLISHED CONNECTION (greeting, EHLO, MAIL FROM, RCPT, overall-deadline-during-RCPT with a slow server, plus a mid-session ETIMEDOUT socket error), five consecutive qualifying failures across DIFFERENT phases open the breaker, and four qualifying failures followed by 451 greylist / 550 rejection / 554 ambiguous / successful catch-all each RESET to zero. QUIT-cleanup-timeout exclusion is explicitly tested (4 refusals → completed catch-all whose QUIT is never answered ⇒ counter 0, breaker closed). The suite grew from 45 to 53 tests (D: 12 → 20); all other Phase 5D guarantees untouched.
- **Verification at the commit gate:** 214/214 Vitest tests (169 prior + 45 new — all pre-existing suites pass unweakened), `npx tsc --noEmit` clean (TS 7 strict, NodeNext), `npm run build` clean with dist assets preserved, `npm ls --depth=0` unchanged (11 packages), `git diff --check` clean, blueprint md5 `ea6d7108586a5bb0e4d6c7928a10fd3e` byte-identical, secret scan clean, no dist/SQLite/MMDB artifacts staged, zero remotes / no push.

---

## 9. Open Decisions


Nothing in this section is silently converted into an approved decision. Every item awaits explicit research or approval; blocking phase noted.

| ID | Open question | Why it matters | Blocks |
|---|---|---|---|
| OD-01 | ~~Entry-point fix strategy~~ | **RESOLVED this session** via §5.5 (IC-05) mechanism: `rootDir "./"` mirror emit + corrected `main`/`types`. Build validation was executed at Phase 4 and re-verified at Phase 5A (assets + engine emitted under `dist/src/core/…`). | — |
| OD-02 | Final threat-intel source set: the 6 named projects (§13) require full IC-04 verification; "15+" claim unreconciled; which additional lists (if any) to adopt | `sources.ts` correctness; SP-03 repair without fabrication | Phase 5+ (sync) |
| OD-03 | Seed-domain list provenance, licensing, refresh policy, and exact size ("~5,000" is unverifiable). *(Phase 4 note, 2026-11-11: the loader shipped provenance-agnostic with a comments-only `seed-domains.txt` — this decision remains OPEN for the actual list content.)* | Legal exposure; offline first-run completeness | Phase 5+ (sync) |
| OD-04 | ~~SMTP probe default state (`enableSmtpProbe` default `true` in blueprint) & exact failure behavior when `DESS_SMTP_HELO_DOMAIN` is unset/invalid (hard-refuse vs warn-and-disabling)~~ **RESOLVED (2026-11-11) by the Phase 5D operator directive + the approved opt-in rules (§8.8):** default is FALSE; enabling requires an explicitly supplied valid HELO — unset/invalid identity when enabled is a HARD-REFUSE (TypeError at prober construction, never warn-and-disable) and re-validates to `skipped`/`invalid_helo` at probe time; `.env.example` flipped to `DESS_ENABLE_SMTP_PROBE=false`. The standalone `DESS_*` env → options WIRING itself remains future standalone-phase work, but the default state and failure semantics are no longer open. | ~~Safety/reputation posture aligned with IC-02~~ | — |
| OD-05 | Standalone API hardening: TLS termination/reverse-proxy stance, rate limiting, admin-endpoint network exposure (separate key? localhost-only?) | RT-08 | Phase 5+ / Phase 12 |
| OD-06 | Deployment targets & CI matrix: exact Node versions tested, OS matrix for `better-sqlite3` prebuilds. *(Minimum Node floor RESOLVED via AD-10: `>=22.12.0`, 2026-11-10 — local Node v22.23.1 satisfies it; only the CI/OS matrix remains open; no unrelated deployment question is closed by this.)* | RT-03 | Phase 12 |
| OD-07 | Backup/DR for `dess.sqlite`: schedule, tooling (`sqlite3 .backup` vs file copy incl. WAL frames), offsite/export shape | RT-07 | Phase 12 |
| OD-08 | CI/CD & lint/format tooling (GitHub Actions? ESLint/Prettier?) — absent from blueprint | Reproducible quality gates | Phase 12 |
| OD-09 | Versioning & release tagging: bootstrap manifest carries `0.1.0` (pre-release); blueprint targets v1.0.0 at Phase 13 — confirm final & GitHub publishing flow | Manifest truth | Phase 13 |
| OD-10 | Whether anything besides this record ever mirrors blueprint errata (currently: NO retro-edits of the blueprint, per immutability directive) | Single-source-of-truth policy | — (resolved-policy; listed for visibility) |
| OD-11 | Test coverage targets & DNS/SMTP mocking strategy (Vitest module-mocking vs low-level socket stubs) | Test robustness for networked stages | Phase 4+ (unit tests) |
| OD-12 | Ratify/tune risk weights & thresholds as-is (EX-16/EX-17/EX-15) or adjust after calibration data | RT-01 | Phase 5+ / Phase 12 |
| OD-13 | Long-term portable distribution mechanism: copy-paste `src/core/` (blueprint EX-01/EX-28) vs npm subpath exports of the published package | Developer experience vs the copy-paste promise | Phase 5+ (docs) |
| OD-14 | SQLite tuning details: `busy_timeout`, prepared-statement caching, possible write batching for velocity counters. *(Phase 4 note, 2026-11-11: implementation defaults shipped — WAL, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`, prepared statements; tuning remains OPEN.)* | RT-04 | Phase 12 |
| OD-15 | TypeScript/dependency major confirmation: *(Node-floor aspect RESOLVED via AD-10 — `>=22.12.0` adopted to retain `better-sqlite3@13` and `vitest@5`; engine conflict from the pre-commit audit is closed)*. Remaining open: TypeScript 7 (native compiler; blueprint draft was ^5.6.3) vs pinning; advanced majors `maxmind` 5, `dotenv` 18, `tldts` 7; `@types/tar` omission revisited when `scripts/fetch-asn.ts` is built. *(Phase 5A note, 2026-11-11: TS 7 strict compile clean again, and `tldts` 7.4.19 is now exercised for real by the normalizer — bundled PSL behaves as probed.)* | Compiler/ABI behavior | Phase 12 |
| OD-16 | Reconstruction scope for blueprint §2 ("Locked Architectural Decisions", SP-01): rebuild verbatim here in this record, or simply reference this §3 | Documentation completeness | Phase 13 (docs) |
| OD-17 | Degraded-result semantics when DNS unreachable (which `VerificationResult` fields/nullopts encode it; no new API surface claimed). *(Phase 5B note, 2026-11-11: the engine now EXPOSES explicit per-query statuses and a tri-state overall `dnsStatus` — `ok/degraded/unavailable` — plus tri-state `noMailInfrastructure`; the mapping of these statuses onto pipeline verdict fields remains OPEN.)* | IC-06 follow-through | Phase 5 (pipeline) |
| OD-18 | `GeoLite2-ASN.mmdb` refresh cadence (scheduled automated refresh vs operator re-running `npm run download:asn`) and EULA-compliance workflow documented in `MAXMIND-ASN-FILE.md`. *(Phase 5B note, 2026-11-11: the engine reads `src/core/data/GeoLite2-ASN.mmdb`; the file is operator-supplied and was NOT present, downloaded or fabricated — the graceful `asnDatabaseAvailable=false` fallback is verified. Cadence/EULA workflow remains OPEN.)* | RT-06; MaxMind registration is a third-party prerequisite even though the key is free | Phase 5 (dns-intel) / Phase 12 |
| OD-19 | ~~Default branch name~~ — RESOLVED (2026-11-10): branch renamed `master` → `main` via `git branch -m` during the pre-commit audit | Repo convention only | — |
| OD-20 | Homograph/confusable policy for ACCEPTED internationalized domains: Phase 5A accepts valid punycode domains and only exposes `containsPunycodeLabel`; no Unicode confusable/skeleton detection exists (deliberately not invented). Candidate options: accept-with-flag only, risk-score penalty, curated operator blocklist, or Unicode TR39-style skeleton mapping | False-positive vs spoof-protection balance for IDN domains | Phase 5+ (heuristics/risk) & Phase 12 (hardening) |

---

## 10. Change History

| Date | Decision | Reason | Status |
|---|---|---|---|
| 2026-11-10 | Initial repository audit executed (inspection-only) | Establish a verified baseline before any changes | COMPLETE |
| 2026-11-10 | **Phase 0:** this decision record created; naming conventions locked (AD-01); blueprint declared immutable (AD-02); implementation corrections IC-01…IC-06 approved (AD-03) | Operator directive | COMPLETE |
| 2026-11-10 | Roadmap v1 (Phases 0–13 detailed breakdown) recorded | Operator planning evolution | SUPERSEDED (v2) |
| 2026-11-10 | "Proper Node.js + TypeScript project initialization" approved; dedicated Phase 1 (Project Bootstrap & Development Environment) added with explicit command list; updated execution order adopted as roadmap v2 (AD-04) | Operator directive | COMPLETE |
| 2026-11-10 | **Phase 1 executed:** `git init`, `npm init -y`, runtime deps installed (62 packages, 0 vulnerabilities), dev deps installed (43 packages, 0 vulnerabilities), `npx tsc --init` + curated config (AD-05) | Authorized command list | EXECUTED — awaiting review |
| 2026-11-10 | **Phase 2 executed:** curated `tsconfig.json` (strict, ES2022, NodeNext, `rootDir "./"` / `outDir "./dist"`); `package.json` with DESS metadata, scripts, corrected entry points (AD-06); actual dependency versions resolved (§8.3; drift vs blueprint drafts logged → OD-15) | Part of bootstrap directive | EXECUTED — awaiting review |
| 2026-11-10 | **Phase 3 prefix executed:** full §7 folder skeleton with `.gitkeep` placeholders | Part of "Additional setup" | EXECUTED — awaiting review |
| 2026-11-10 | **Commit gate armed:** all artifacts staged (`git add -A`); first commit deliberately held pending operator review (AD-09) | "First commit after reviewing generated files" | PENDING operator review |
| 2026-11-10 | **Pre-commit audit executed:** branch renamed `master` → `main` (OD-19 resolved, no commit); staged set verified clean (15 files; no secrets, no generated output; lock↔manifest exact match; TS18003 empty-project build explained) | Operator directive | COMPLETE — commit still gated |
| 2026-11-10 | **Node.js minimum version approved: `>=22.12.0` (AD-10)** — recorded in `package.json` `engines`; implementation floor supersedes blueprint's `Node v20+` (EX-05) going forward; blueprint untouched; related OD-06/OD-15 partially resolved (Node-floor aspect only) | Engine constraints of selected majors: `better-sqlite3@13` (≥22) and `vitest@5` (^22.12.0) | APPROVED |
| 2026-11-10 | Lockfile synchronized with the new engines declaration via `npm install --package-lock-only --ignore-scripts`; verified: only the lockfile root `engines` line changed, all dependency versions identical in manifest, lockfile and `node_modules`; 0 vulnerabilities | Keep manifest/lock in agreement | EXECUTED |
| 2026-11-11 | **Phase 4 implemented & verified (§8.4):** `schema.sql` (EX-21 §7 verbatim + WAL/NORMAL/foreign_keys/busy_timeout=5000), `local-store.ts` (RAM Set hot path, exact-domain allowlist precedence, seed loader, per-source bulk replacement, 30-day retention with unref'd daily timer, lifecycle guards), comments-only seed file (OD-03 open), `scripts/copy-assets.ts` + `build` = `tsc && tsx scripts/copy-assets.ts` (only package.json change), 45/45 Vitest tests, `tsc --noEmit` clean, dist assets + compiled smoke test verified; **no dependency changes** | Operator Phase 4 directive | EXECUTED & COMMITTED (`f5f9571`) |
| 2026-11-11 | **Phase 5A implemented & verified (§8.5):** `src/core/engine/normalizer.ts` — syntax validation (trim → lowercase → 254-cap → one-@), RFC 5322 dot-atom local parts ≤64, +tag stripping (first `+`), Gmail/googlemail dot removal (exact domains only), native IDNA via `url.domainToASCII` + own structural checks (IDNA leniency covered), tldts bundled-PSL root-domain extraction (`mail.example.co.uk` → `example.co.uk`), 13-code `NormalizationErrorCode`, `containsPunycodeLabel` flag — valid IDNs accepted, malformed punycode rejected, NO confusable detection (OD-20 open; EX-09 item 2 blanket xn-- rejection superseded by the phase directive); `tests/normalizer.test.ts` 42 tests incl. LocalStore exact-match regression; 87/87 tests, `tsc --noEmit` clean, build + dist assets + foreign-cwd smoke test verified; blueprint md5 unchanged; **no dependency changes** | Operator Phase 5A directive | EXECUTED & COMMITTED (`a91e07f`) |
| 2026-11-11 | **Phase 5B implemented & verified (§8.6):** `src/core/engine/dns-intel.ts` — Stage 3 DNS/MX/ASN intelligence: per-inspection dedicated `node:dns.Resolver` (DI factory) under a single overall 800 ms deadline with `Resolver.cancel()` (`ECANCELLED`→`timeout`; no stacked sequential windows; dependent primary-MX A lookup skipped when budget exhausted), six-way DNS error classification (definitive `ok/nodata/nxdomain` vs indeterminate `timeout/temporary_failure/resolver_error`), tri-state `hasMx`/`hasARecord`/`hasSpf`/`hasDmarc`/`noMailInfrastructure` (uncertainty never becomes absence), deterministic MX normalization/sorting + primary host & full IPv4 resolution, RFC 7508 Null MX flag (no hostname use, suppresses fallback, mixed-config diagnostic), RFC 5321 implicit A-record fallback, SPF/DMARC first-term marker detection with chunk joining and false-positive guards, offline maxmind 5.0.8 `Reader<AsnResponse>` ASN lookup (load-once per instance, missing/corrupt MMDB non-fatal with one-time diagnostic, no online queries), injectable resolver/loader/diagnostics; `tests/dns-intel.test.ts` 45 offline deterministic-mock tests (zero DNS/network in Vitest); 132/132 tests, `tsc --noEmit` clean, build + assets + dist foreign-cwd smoke test verified; blueprint md5 unchanged; MMDB not committed; **no dependency changes** | Operator Phase 5B directive | EXECUTED & COMMITTED (`5f587c5`) |
| 2026-11-11 | **Phase 5C implemented & verified (§8.7):** persistent domain-intelligence storage — `schema.sql` tables `domain_intelligence` (TEXT PK `domain` + rowid surrogate `id`, tri-state booleans 1/0/NULL, validated JSON collections, CHECK constraints), `intelligence_sources`, `intelligence_source_syncs` + 4 indexes; `local-store.ts` Phase 5C extension: database-first `getDomainIntelligence` (NO network in lookup), status model UNAVAILABLE>STALE>DEGRADED>FRESH (+NEVER_CHECKED, `shouldRefresh = state ≠ FRESH`, `asnSectionExpired` caller-side force seam), per-field TTLs (mx 7d / a 3d / spf 7d / dmarc 7d / overall 7d / asn 30d via `intelligenceTtl`; `section_expiries` JSON; `expires_at = min(overall, sections)`; degraded merges can never resurrect expired data), transactional merge rules (ok replace-all / degraded per-section last-known-good / unavailable data-and-expiry untouched), host-identity IP guard, ASN columns updated only on real hits (MMDB `buildEpoch` recorded, never invented), `check_count` per attempt, refresh with FRESH short-circuit + `force`, expired/stale scans, delete + grace-based purge (explicit, NOT wired to the daily timer), source registry + sync history (no invented providers — OD-02/OD-03 open), blocklist/allowlist bulk imports with full stats + cache reload strictly after commit, maintenance statistics/integrity/backup (refuses self-overwrite); additive dns-intel field `asnDatabaseBuildEpoch` from mmdb-lib `Metadata.buildEpoch`; Phase 5F in-flight-dedup integration point documented (pipeline `Map<domain, Promise>`, store stays synchronous); `tests/domain-intelligence.test.ts` 35 tests (deterministic `now`, zero network), schema/epoch regression updates; 169/169 tests, `tsc --noEmit` clean, build + dist assets verified; **no dependency changes** | Operator Phase 5C directive | EXECUTED — commit created at phase end (AD-09) |
| 2026-11-11 | **Phase 5D implemented & verified (§8.8):** `src/core/engine/smtp-prober.ts` — Stage 4 safe SMTP catch-all probing: single overall 1500 ms session budget (connect owns its own slice; synthesized `ETIMEDOUT` on silent drops), strict opt-in (`enableSmtpProbe` default false; valid explicit `smtpHeloDomain` REQUIRED, hard construction TypeError otherwise, no invented identity; schemes/paths/ports/whitespace/CR-LF rejected), production port fixed 25 (DI ports for tests only), raw `net.Socket` via an injectable factory adapter, line-buffered chunk-boundary-safe reply parser (multiline 250- continuation, 16 KiB cap, sanitized ≤200-char echo), bounded state machine CONNECT → 220 → EHLO → `MAIL FROM:<verify@<helo>>` → EXACTLY ONE `RCPT TO:<dess_probe_<randomBytes(6) hex>@<domain>>` → interpret → flush-confirmed QUIT (≤250 ms grace) — ZERO DATA/AUTH/body/attachments, NO recipient retries, NO submitted-mailbox probing (target type `{domain, primaryMxHost}` only; unknown fields throw), conservative interpretation (2xx catch_all=true; 550/551/553 rejected=false; 4xx greylisted=null EX-13; everything else indeterminate), EX-12 process-lifetime breaker (threshold 5 constant, ECONNREFUSED/pre-connect-ETIMEDOUT qualifying, one recordAttempt per attempted probe, non-qualifying resets, no reset mechanism, process-wide shared singleton + isolated DI seam), tri-state result model (7 statuses, uncertainty never becomes false), EX-14 enterprise-MX skip left as a documented integration point (no registry verified — none invented); blueprint conflicts recorded (§5-14 "Probe 2" target-mailbox check superseded by the random-recipient-only rule; blueprint `enableSmtpProbe:true`/`mail.localhost` defaults superseded by opt-in rules; `.env.example` flipped to false); `tests/smtp-prober.test.ts` 45 offline deterministic tests (real-localhost fake SMTP + FakeSocket injection, isolated breakers); 214/214 tests, `tsc --noEmit` clean, build + dist assets verified, `npm ls` unchanged; **no dependency changes** | Operator Phase 5D directive | EXECUTED & COMMITTED at phase end |
| 2026-11-12 | **Phase 5D circuit-breaker audit & correction (§8.8 addendum):** `isQualifyingFailure` counted `ETIMEDOUT` only pre-connect, so active-stage deadlines (greeting/EHLO/MAIL FROM/RCPT — including the overall budget expiring before the recipient result) were misclassified non-qualifying and RESET the counter, contradicting EX-12's historical "5 consecutive ECONNREFUSED/ETIMEDOUT" requirement; corrected to `ECONNREFUSED || ETIMEDOUT` — structurally safe because `failOnce` only runs pre-settlement (the recipient result settles via `finishWithQuit`/recorded-false and the QUIT grace deadline never records), so QUIT-cleanup timeouts remain excluded; exactly-once accounting unchanged; 8 new/strengthened offline tests (stage deadlines on established connections, five-across-phases opening, 451/550/ambiguous/catch-all resets, QUIT-cleanup exclusion, mid-session ETIMEDOUT socket error); suite 53 tests (D: 20); 222/222 total, `tsc --noEmit` clean, build clean, `npm ls` unchanged; blueprint untouched | Operator Phase 5D audit directive | EXECUTED & COMMITTED |
| — | Open decisions: OD-02, OD-03, OD-05…OD-14, OD-16…OD-18, OD-20 remain open; OD-01, OD-04 & OD-19 resolved; OD-06/OD-15 partially resolved by AD-10 (Node floor only) | Require research or explicit approval | OPEN |

---

✅ **Phase 0–4 is committed on `main` (`6a916bd`, `2895103`, `f5f9571`), Phase 5A committed (`a91e07f`), Phase 5B committed (`5f587c5`), Phase 5C committed (`2124eab`), Phase 5D committed (`61f5789`). The Phase 5D circuit-breaker contract was audited and corrected on 2026-11-12 per §8.8 (active-stage timeouts now qualify; QUIT cleanup excluded — see the addendum and the audit commit). Remaining stages (heuristics, risk/pipeline, sync, standalone, docs, release) remain PENDING.**

