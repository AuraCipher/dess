# DESS Intelligence Source Qualification, Licensing and Provenance Audit (Phase 6A)

**Audit date:** 2026-11-17 (UTC)
**Scope:** source research, license verification, provenance/lineage analysis and documentation ONLY.
**Non-goals (binding for this phase):** no feed ingestion, no `intelligence_sources` rows in the live database, no seed-list content, no scoring or outcome changes, no permanent automatic classification, no network calls in the verification path, no scheduled synchronization, no new dependencies, no API endpoints.

Related records: `DESS_DECISIONS.md` §5.4 (IC-04 protocol), §8.12 item A (CONFIRMED_DISPOSABLE registry seam — prepared, DISABLED), §8.16 (Phase 6A decision record), §8.17 (Phase 6B implemented ingestion), §8.18 (Phase 6C implemented assessment), §8.19 (Phase 6D read-only reconciliation), OD-02, OD-03.

**Phase 6B implementation (2026-11-20):** this document remains the Phase 6A qualification evidence record. Section 9 (added by Phase 6B) documents the **implemented** controlled-ingestion subsystem and provenance evidence ledger. It integrates only the two pre-qualified sources below (`DESS-SRC-002` primary, `DESS-SRC-003` supporting-only), changes no classification or enforcement policy, and leaves OD-02/OD-03 **OPEN**. Section 10 (Phase 6C) documents the implemented DESS-owned infrastructure assessment model; section 11 (Phase 6D) documents the read-only reconciliation and classification-readiness report that consumes persisted evidence only.

---

## 1. Methodology

Every source was examined through its **actual public artifacts** — repository metadata (GitHub API), license files (raw file contents, not badges), data files (downloaded and SHA-256 hashed outside this repository), commit histories (for real cadence), and contribution/removal documentation. README marketing claims were **not** accepted as facts; each was checked against observable evidence (e.g., claimed cadence vs. actual commit timestamps; claimed methodology vs. available per-domain evidence).

Artifacts were downloaded to a scratch directory outside the repository (`/tmp/opencode/phase6a`), hashed, and **not committed**. Nothing in this document embeds dataset contents beyond tiny structural examples needed to document formats.

Pairwise overlap figures were computed from the downloaded snapshots to ground the lineage model in data rather than description.

---

## 2. Qualification criteria matrix

Legend: ✅ satisfied · ⚠️ partial/conditional · ❌ not satisfied · — not applicable.
Sources: **A** = disposable/disposable (feed `domains.txt`), **B** = 7c/fakefilter (offline artifacts), **C** = disposable-email-domains/disposable-email-domains, **FF** = FFraud-com/disposable-email-domains.

| # | Criterion | A | B | C | FF |
|---|---|---|---|---|---|
| 1 | Publisher identity / ownership | ✅ GitHub org `disposable` (Simionescu/Meinecke lineage) | ✅ `7c`, © 2022 in license | ✅ org `disposable-email-domains` (ex-martenson, repo transfer verified via API) | ⚠️ `FFraud-com` org, young (created 2026-06-30), no independently verifiable operator identity |
| 2 | Data purpose: disposable-specific | ✅ disposable only (strict/forwarding variants are clearly separated) | ✅ disposable/temp providers, actively monitored | ✅ disposable blocklist (README admits historical drift) | ✅ throwaway-only claims; exclusions of mainstream providers asserted but not demonstrable per domain |
| 3 | Explicit license covering the **data** | ✅ MIT in the data repo itself | ✅ BSD-3-Clause (LICENSE.md) | ✅ CC0 1.0 (LICENSE.txt) | ✅ MIT text explicitly says "of this **Data**" |
| 4 | Commercial redistribution permission | ✅ MIT | ✅ BSD-3 | ✅ CC0 (public domain) | ✅ MIT ("no attribution required") |
| 5 | Machine-readable artifact | ✅ TXT/JSON, stable, sorted | ✅ TXT/JSON/JSON-v2/Markdown | ✅ plain TXT | ✅ plain TXT + metadata.json |
| 6 | Update cadence + verifiable last update | ✅ daily ~05:30 UTC commits verified (last 2026-11-16) | ✅ daily ~00:03 UTC "auto update" commits verified (last 2026-11-17) | ✅ active PRs same-day (last 2026-11-17) | ❌ claims "every 30 minutes"; actual last build 2026-11-03, then 14 days of silence |
| 7 | Per-domain source attribution | ✅ every disposable entry carries `src[]` (44 distinct upstreams) | ✅ `providers[]` per domain (monitoring site identity) | ❌ none | ❌ none |
| 8 | Source lineage / upstream dependencies | ⚠️ aggregator of 44 upstreams incl. B, C(martenson), wesbos, throwaway.cloud — fully disclosed via `src[]` | ✅ self-collected (own monitoring); no upstream feed dependency | ⚠️ community submissions + own fetcher set (incl. `generator.email`, temp-mail.io APIs) | ❌ undisclosed; 96% of B's domains appear in FF without attribution |
| 9 | First-seen / last-seen | ❌ feed-level only | ✅ per-host epoch timestamps (4,785 hosts) | ❌ none | ❌ none (metadata.json is feed-level) |
| 10 | Removal / expiry behavior | ✅ issue-driven removal; 30-day own-crawler retention; ≤20% mass-removal delta guard | ✅ 1-year inactivity expiry, ≥365-day reinstatement, EXPIRED.md | ⚠️ removal via PR with reasons; no time-based expiry | ❌ none documented |
| 11 | False-positive correction | ✅ issue in main repo (direct data PRs overwritten by generator) | ✅ provider watch methodology; whitelist prevents auto-adding major providers | ✅ PR with evidence (screenshot required) | ⚠️ "community reports" claimed; no documented per-entry correction path |
| 12 | Public-suffix / IDN normalization | ✅ sorted, normalized; PSL-aware strict-mode derivation | ✅ PSL-based grouping; IDN as punycode | ✅ `verify.py` enforces PSL-aware 2nd/3rd-level rules | ⚠️ "lowercased and sorted" only; PSL handling undocumented |
| 13 | Format integrity / stability | ✅ stable TXT/JSON + map + forwarding JSON | ✅ versioned JSON (v2), generated timestamp embedded | ✅ stable `.conf` since 2014 | ✅ stable TXT |
| 14 | Availability / failure behavior | ✅ multiple artifacts; per-source fetch warnings degrade gracefully (visible in commits) | ✅ offline artifacts recommended by publisher itself; API uptime not guaranteed (per README) | ✅ single artifact; GitHub availability | ⚠️ pipeline stalled 14 days at audit time |
| 15 | Suitable as supporting evidence | ✅ | ✅ | ✅ | ⚠️ |
| 16 | Suitable as temporary-restriction evidence | ✅ (with freshness checks) | ✅ strongest (timestamps + own methodology) | ⚠️ (entry staleness unquantifiable) | ⚠️ (unattributed, stale) |
| 17 | Suitable as sole basis for permanent classification | ❌ not sole (aggregation lineage; part unlicensed lineage) | ❌ not sole (no single source is) | ❌ not sole (historical drift admitted) | ❌ rejected as sole basis (no provenance) |

**Status assignment rule applied:** a source is never QUALIFIED because its *code* is open source; qualification depends on the license covering the actual **data artifact** DESS would redistribute, plus provenance and freshness. This rule excluded wesbos (repo-level MIT vs. `UNLICENSED` package declaration) and colored Source A's verdict (its own MIT covers its compilation; ~36% of entries carry lineage from upstreams whose data license is missing or ambiguous).

---

## 3. Source manifest

### 3.1 DESS-SRC-001 — disposable/disposable (candidate feed: `domains.txt`)

| Field | Value |
|---|---|
| Canonical source ID | `DESS-SRC-001` |
| Name / publisher | "Disposable email domains" — GitHub org `disposable`; parent repo © Andrei Simionescu (2017) & Stefan Meinecke / greenSec GmbH (2017) |
| Repositories | Parent (code/derivation): `https://github.com/disposable/disposable` (branch `master`) · Data: `https://github.com/disposable/disposable-email-domains` (branch `master`) |
| Artifacts | `domains.txt` (disposable-only feed — **the** candidate), `domains_source_map.txt` (per-pair provenance), `domains_forwarding.json` (typed metadata), plus `domains_strict.txt` (**NOT a disposable source** — includes anonymous-signup freemail such as outlook.com/hotmail.com) and `domains_forwarding.txt` |
| Actual data license | MIT — declared in the **data repository** itself (not only the parent) |
| License reference | Data repo `LICENSE` (MIT); parent `LICENSE` (MIT, "Copyright (c) 2017 Andrei Simionescu / (c) 2017 Stefan Meinecke, greenSec GmbH") |
| Data purpose | Disposable/temporary email domains (strict variant additionally holds alias/forwarding + anonymous-signup freemail; forwarding variant adds alias services) |
| Format | Sorted TXT, one domain per line (no `@`, no comments); `domains_source_map.txt`: `source:domain` pairs; `domains_forwarding.json`: `{domain: {type: disposable\|forwarding, src?: [upstream URL or internal crawler name], svc?, remark?, verification?}}` |
| Update cadence | Autogenerated daily (claimed); **verified**: daily "Update domains" commits ≈05:30 UTC through 2026-11-16 |
| Latest observed update | 2026-11-16 (data repo `pushed_at` 2026-11-16T10:29:41Z) |
| Date of this audit | 2026-11-17 |
| Retrieval URL | `https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains.txt` (+ the two provenance artifacts) |
| Snapshot SHA-256 | `domains.txt` (1,749,967 B): `5c2bc87fa47998167b22713ea1ac2528e05353211742300a04279e8a70632f1e` · `domains_source_map.txt` (13,611,789 B): `fdfa71fab86bf4e650272add416bb31a80378fed480e61a84a3548f7ed9dbe13` · `domains_forwarding.json` (18,918,996 B): `37c986605bf17f294a1378e5088be167ddd3f1fb1acd3dde02c1cfb7b1c511e4` — retrieved 2026-11-17T09:49–09:50Z |
| Snapshot contents | `domains.txt` 108,547 domains; forwarding JSON 108,609 entries = 108,547 `type:"disposable"` + 62 `type:"forwarding"` |
| Upstream lineage | **Aggregator of 44 disclosed upstreams** (per-domain `src[]`): FGRibreau/mailchecker 57,592 · throwaway.cloud 54,306 · wesbos/burner-email-providers 27,177 · **7c/fakefilter 10,688** · **martenson blocklist 10,227** (= DESS-SRC-003 lineage) · unkn0w 3,586 · static-disposable-lists 2,350 · own crawlers (Emailfake 1,427, YYDSMail 334, Boomlify, Dustmail, TempMailOrg, …) · GeroldSetz 1,121 · castle 993 · jespernissen 836 · adamloving gist 459 · daisy1754 28 · others ≤ 25 each. Some own crawlers require optional API keys (dustmail, temp-mail.org via FlareSolverr); the **published artifacts require no credentials** |
| Domain-level attribution | ✅ Yes — every `type:"disposable"` entry in `domains_forwarding.json` carries its `src[]`; `domains_source_map.txt` provides the same in pair form (172,292 pairs). 238 entries have no `src`; 243 are own-crawler-only |
| First-seen / last-seen | ❌ Not available (feed-level snapshot only; no per-domain timestamps) |
| Removal / expiry | Issue-driven removal in the main repo (data PRs are overwritten by the generator); own-crawled observations retained 30 days (`--retention-days`, opt-in per source); a run aborts rather than writing output if >20% of the list would be removed (mass-removal guard, `--max-delta-ratio 0.2`) |
| False-positive correction | Open an issue in `disposable/disposable` (documented in the data repo README: "If your domain is listed and it is not a domain used for temporary emails, please open an issue") |
| Qualification status | **QUALIFIED** — conditional on lineage-aware use (see §5): redistribution-clearable subset = entries whose `src[]` includes ≥1 licensed upstream (measured: 68,612 of 108,547); entries whose only lineage is unlicensed/ambiguous upstreams (39,454) remain usable as evidence but are not cleared for redistribution on Source A's license alone |
| Limitations | ~36% of entries rest solely on unlicensed/ambiguous lineage (throwaway.cloud-only 33,124; wesbos-only 10,877); no per-domain timestamps; upstream list is large and not all 44 upstreams have been individually license-audited (see §7 remaining work) |
| Recommended DESS use | **Primary candidate feed** for future controlled ingestion: disposable-only `domains.txt` as the aggregate evidence feed, with `domains_forwarding.json` as the per-domain lineage decoder. Never `domains_strict.txt`. Forwarding/alias entries stay a separate category (they are explicitly typed and separable) |

### 3.2 DESS-SRC-002 — 7c/fakefilter (offline artifacts)

| Field | Value |
|---|---|
| Canonical source ID | `DESS-SRC-002` |
| Name / publisher | FakeFilter — `7c` (© 2022 in LICENSE.md); describes itself as a filter solution for site operators |
| Repository | `https://github.com/7c/fakefilter` (branch `main`) |
| Artifacts | Offline: `json/data_version2.json` (**preferred**), `json/data.json`, `txt/data.txt`, `markdown/` — Online: RESTful API at fakefilter.net ("realtime"; the publisher's own README recommends offline as backup "since we cannot guarantee the uptime") |
| Actual data license | BSD-3-Clause |
| License reference | `LICENSE.md` ("BSD 3-Clause License — Copyright (c) 2022, 7c"); GitHub API: `BSD-3-Clause` |
| Data purpose | Disposable/temp/fake email domains used by registration-abuse providers; collected by **active independent monitoring** of known provider sites (not community submissions) |
| Format | JSON v2: `{version: 2, t: <generated epoch seconds>, domains: {<PSL-domain>: {providers: [<monitoring site>…], hosts: {<host>: {firstseen, lastseen}}}}}` — PSL-grouped; all IDN in punycode |
| Update cadence | Daily distribution (claimed); **verified**: "auto update" commits at ≈00:03–00:04 UTC on five consecutive days through 2026-11-17 |
| Latest observed update | Artifact generated `t` = 2026-11-17T00:03:59Z |
| Date of this audit | 2026-11-17 |
| Retrieval URL | `https://raw.githubusercontent.com/7c/fakefilter/main/json/data_version2.json` |
| Snapshot SHA-256 | `3d0d1acc8cb36c83fb62da296b0256ab7609ac3a12fad8f58ce901d6edd30213` (641,567 B) — retrieved 2026-11-17T09:51:49Z |
| Snapshot contents | 4,136 PSL domains; 4,785 hosts, each with `firstseen` + `lastseen` (epoch seconds); `firstseen` range 2025-03-27 → 2026-11-16; 2,493 entries attributed to >1 provider; 3 punycode (`xn--`) domains; no credentials required |
| Upstream lineage | **Self-collected** (own provider monitoring). It is *itself* an upstream of DESS-SRC-001 (10,688 domains attributed in Source A) and appears ≈96% inside FFraud's feed (3,979 of 4,136) — see §5 |
| Domain-level attribution | ✅ Partial — `providers[]` identifies the monitored site(s) where the domain was observed; the *email service* behind a domain is not always a distinct entity from the generator site |
| First-seen / last-seen | ✅ **Per-host epoch timestamps** — the only examined source with domain-level temporal metadata |
| Removal / expiry | Domains removed after **one year of inactivity**; reinstated for ≥365 days on reappearance; per-provider expired lists published (`markdown/EXPIRED.md`) |
| False-positive correction | Whitelist of major well-known providers prevents automatic inclusion (explicitly protects gmail dot-trick abuse victims); provider-watch success-rate charts published (`CHARTS.md`); provider additions via issue |
| Qualification status | **QUALIFIED** — strongest provenance of all examined sources (timestamps + independent methodology + permissive license + verified daily freshness) |
| Limitations | Small dataset (4,136) — coverage is far below aggregate lists; `providers` identify monitoring sites, not authoritative service registries; 38.7% of its domains (1,599) also appear in DESS-SRC-003 (see §5 independence analysis); "daily distribution / independent monitoring" methodology is corroborated by commit history and artifact timestamps but the internal pipeline itself is not externally auditable |
| Recommended DESS use | **Primary source** for future controlled ingestion: offline JSON v2 only (no live-API dependency); its timestamps make it the natural freshness authority; its methodology makes it the best anchor for independent corroboration |

### 3.3 DESS-SRC-003 — disposable-email-domains/disposable-email-domains

| Field | Value |
|---|---|
| Canonical source ID | `DESS-SRC-003` |
| Name / publisher | "List of disposable email domains" — GitHub org `disposable-email-domains`. **Lineage identity: this is the former `martenson/disposable-email-domains` repository** — the GitHub API resolves the martenson repo path to this org's repo (same repository, transferred; created 2014-09-02). PyPI's PSF cites it as infrastructure |
| Repository | `https://github.com/disposable-email-domains/disposable-email-domains` (branch `main`) |
| Artifacts | `disposable_email_blocklist.conf` |
| Actual data license | **CC0 1.0 Universal** (public-domain dedication) |
| License reference | `LICENSE.txt` ("CC0 1.0 Universal — No Copyright … You can copy, modify, distribute and perform the work, even for commercial purposes, all without asking permission"); GitHub API: `NOASSERTION`/Other (file-name detection quirk — the deed text governs) |
| Data purpose | Disposable/temporary email domain blocklist (community-curated since 2014) |
| Format | Plain TXT: 2nd-level domains, one per line (3rd-level allowed for public-suffix cases) |
| Update cadence | Community PRs + automated "Add missing domains from sources"; **verified active same-day** (three PR merges + an automated update commit on 2026-11-17) |
| Latest observed update | 2026-11-17 (repo `pushed_at` 2026-11-17T08:22:13Z) |
| Date of this audit | 2026-11-17 |
| Retrieval URL | `https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf` |
| Snapshot SHA-256 | `07a0e7964bc991301a5e3802657cb1ec417c19f22e274cc1d1e6a17b1ebd7f38` (149,287 B) — retrieved 2026-11-17T09:51:17Z |
| Snapshot contents | 10,299 domains |
| Upstream lineage | Community submissions (with evidence rule) + own `fetch_domains.py` fetchers (yopmail, noopmail, generator.email, temp-mail.io, temp-mail.org, throwaway.io, cybertemp, openinbox, cleantempmail, mail123, …). It is *itself* an upstream of DESS-SRC-001 (10,227 domains attributed to the martenson blocklist URL; measured overlap A∩C = 10,256 of 10,299) |
| Domain-level attribution | ❌ No per-entry metadata |
| First-seen / last-seen | ❌ Not available (entry age must be inferred from git history, per-entry) |
| Removal / expiry | Removal via PR "with reasons"; no time-based expiry; README honesty note: *"We cannot guarantee all of these can still be considered disposable but we do basic checking so chances are they were disposable at one point in time"* |
| False-positive correction | PR with **mandatory screenshot evidence** of a page generating a disposable address on the domain; `verify.py --fix` enforces lowercase/sort/dedup + PSL-aware level validation against the publicsuffix.org list |
| Qualification status | **SUPPORTING_ONLY** — technically and legally sound (CC0, active, PSL-validated), but by its own admission and the directive's instruction its entries are historical/supporting evidence unless an individual entry has sufficient current verification; no per-entry timestamps exist to enforce freshness mechanically |
| Limitations | Historical drift (own README warning); no per-domain provenance or timestamps; its fetcher set shares crawler ecosystems with FakeFilter's monitored provider sites (e.g., `generator.email`) — see §5 |
| Recommended DESS use | **Secondary/supporting source**: the strongest *independent* second lineage for corroboration of FreshFilter/etc. observations (different pipeline, different license); usable for seed-domain candidates where each entry is individually re-verified at adoption time |

### 3.4 DESS-SRC-004 — FFraud-com/disposable-email-domains (optional candidate)

| Field | Value |
|---|---|
| Canonical source ID | `DESS-SRC-004` |
| Name / publisher | "ffraud Disposable Email Domains" — GitHub org `FFraud-com` (repository created 2026-06-30) |
| Repository | `https://github.com/FFraud-com/disposable-email-domains` (branch `main`) |
| Artifacts | `disposable-email-domains.txt` + `metadata.json` |
| Actual data license | MIT — the license text explicitly covers the data: "to use, copy, modify, merge, publish, distribute … copies of this **Data**" |
| License reference | `LICENSE` ("MIT License — Copyright (c) 2026 ffraud … of this data and associated documentation files (the \"Data\")") |
| Data purpose | Throwaway/disposable email domains; mainstream/paid providers claimed excluded by name |
| Format | Plain TXT, lowercased, sorted, one domain per line; `metadata.json` carries build time + count |
| Update cadence | Claimed: "rebuilt every 30 minutes … the commit history is the changelog". **Verified actual:** 10-minute "Live refresh" bursts on 2026-11-03, then **no further commits for 14 days** at audit time — the pipeline is currently stalled; the cadence claim is falsified for the present state |
| Latest observed update | 2026-11-03T21:33:31Z (`metadata.json` `generated_utc`) |
| Date of this audit | 2026-11-17 |
| Retrieval URL | `https://raw.githubusercontent.com/FFraud-com/disposable-email-domains/main/disposable-email-domains.txt` |
| Snapshot SHA-256 | `2d1fda956de6709e60d1299be5010a9163869b586779862cf947df910d51e2a9` (3,556,173 B) — retrieved 2026-11-17T09:53:30Z |
| Snapshot contents | 224,884 domains |
| Upstream lineage | **Undisclosed.** Claimed honeypot sensors + community reports, "verified by the ffraud engine" — no per-domain evidence, methodology artifacts, or lineage metadata exist in the repository to corroborate any of this. Measured: 42.4% of its domains (95,334) overlap DESS-SRC-001, 10,035 overlap DESS-SRC-003, and **96% of FakeFilter's domains (3,979 of 4,136) appear in it without attribution** — consistent with aggregation of existing feeds (or of their shared crawler ecosystems), not with an independent observation set |
| Domain-level attribution | ❌ None |
| First-seen / last-seen | ❌ None (feed-level `metadata.json` only) |
| Removal / expiry | None documented |
| False-positive correction | Not documented per-entry ("reports from people running signup forms" claimed as input only) |
| Qualification status | **SUPPORTING_ONLY** — the license itself is fine (explicitly data-covering MIT), but per-domain provenance is unavailable, the claimed methodology cannot be independently corroborated from public artifacts, and the feed has been stale for 14 days. Per the directive it is not eligible as a sole basis for any enforcement decision |
| Limitations | Staleness (as of audit); unverifiable methodology claims; unknown true lineage (convergence with Source A/C could reflect shared upstreams rather than independent observations); young project with no track record |
| Recommended DESS use | **Not selected as primary or secondary at this time.** Re-examine if per-domain provenance or verified freshness appears; until then its only admissible role is a late-priority cross-check signal, never a classification basis |

---

## 4. Excluded and restricted sources (recorded explicitly)

### 4.1 Spamhaus DBL — `DESS-SRC-X-01` — **REJECTED** (as a disposable-classification source)

- **Publisher:** The Spamhaus Project Ltd. — `https://www.spamhaus.org/dbl/`
- **Purpose mismatch (verified from primary source):** the DBL is "a list of domain names with **poor reputation**" (spam, phishing, malware, botnet C&C, abused-legit). Its return codes define no "disposable email" category and its listing criteria are not disclosed ("We do not discuss the specific criteria we use"). It is not a disposable-email dataset.
- **Licensing restriction (verified):** "Use of the Spamhaus DNSBLs is free of charge for **low-volume, non-commercial** users" (DNSBL Fair Use Policy); commercial use requires an annual subscription. A future commercial integration would require separate terms review.
- **DESS decision:** excluded from disposable classification entirely in this phase; any future use is a separate, explicitly-licensed decision (OD-02 may reference it only as a *reputation* signal candidate, never as a disposable-category source).

### 4.2 Verifly — `DESS-SRC-X-02` — **REJECTED** as an independent source; restricted reference only

- Directive constraint (binding): Verifly's aggregate output must not be treated as an independent source because it incorporates upstream lists already under evaluation; and DESS must **never** submit user email addresses to its individual-verification API (data sovereignty — DESS retains control of its own user data).
- Public verifiability at audit time: `verifly.com` / `www.verifly.com` return 403; `verifly.io` serves a JavaScript-only, `noindex` placeholder page — no dataset, license, or methodology could be verified from public artifacts.
- **DESS decision:** no independent use; no data submission; recorded as examined-reference-only. Any future re-examination starts from its published composition and license, not from its aggregate output.

### 4.3 ivolo/disposable-email-domains — `DESS-SRC-X-03` — **REJECTED** (inactive)

- Its own README states verbatim: "This repo is no longer maintained. For an up-to-date list … use tompec/disposable-email-domains". Last push 2025-03-18 (~20 months before this audit). Also structurally different (npm JSON with wildcard patterns).
- **DESS decision:** not selected as an active feed; of historical interest only.

### 4.4 wesbos/burner-email-providers — `DESS-SRC-X-04` — **REJECTED** for direct redistribution/import (license ambiguity on the data)

- **Verified conflict:** the repository `LICENSE` is a bare MIT-style text speaking of "this software and associated documentation files (the \"Software\")" — it never names the dataset (`emails.txt`); `package.json` declares `"license": "UNLICENSED"` (private package). The README contains no license section for the data.
- The directive's rule holds: a repository badge (GitHub-detected "MIT") and package metadata do **not** resolve this conflict — the data-file license is ambiguous.
- **DESS decision:** DESS does not redistribute or import `emails.txt`.
- **Material interplay (recorded, not hidden):** wesbos is the **third-largest upstream of DESS-SRC-001** (27,177 attributed domains). Source A's MIT covers Source A's own compilation, but it cannot retroactively clear the ambiguous upstream lineage of those entries. Measured: 10,877 Source A domains have wesbos lineage and NO licensed co-source. DESS's future ingestion must filter per-domain by `src[]` lineage (§5) rather than assume wholesale clearance.

---

## 5. Source-lineage and independence model

### 5.1 Canonical identities and aliases

| Canonical identity | Aliases / mirrors (NOT independent) |
|---|---|
| `DESS-SRC-001` disposable aggregator | parent `disposable/disposable` + data repo `disposable/disposable-email-domains` (two repos, one project); GitHub Pages lookup mirror; CDN mirrors (rawcdn.githack.com) |
| `DESS-SRC-002` FakeFilter | fakefilter.net API, npm package `fakefilter`, txt/json/markdown artifacts — all one publisher's distribution channels |
| `DESS-SRC-003` martenson blocklist | `martenson/disposable-email-domains` **is** `disposable-email-domains/disposable-email-domains` (verified repo transfer, same repository ID) — the old URL must map to this canonical ID forever |
| `DESS-SRC-004` FFraud | ffraud.com API/website + repository (one operator's channels) |

### 5.2 Derived-dataset map (who republishes whom)

Verified from Source A's per-domain `src[]` (44 upstreams) and measured overlaps:

```
DESS-SRC-001 (aggregator, MIT) ingests:
  ├── UP-MAILCHECKER  (FGRibreau/mailchecker, MIT)      57,592 domains  [active 2026-10-26]
  ├── UP-THROWAWAYCLOUD (throwaway.cloud/iocium, NO LICENSE) 54,306  [active, 6h-delayed mirror]
  ├── UP-WESBOS (wesbos/burner-email-providers, AMBIGUOUS)  27,177  [stale 2026-07-20]
  ├── DESS-SRC-002 (7c/fakefilter, BSD-3)                10,688  [daily]
  ├── DESS-SRC-003 (martenson→org, CC0)                  10,227  [active]
  ├── UP-UNKNOW (unkn0w, MIT)                             3,586 · UP-SDSL (same org, MIT) 2,350
  ├── UP-CRAWLERS (Source A's own: Emailfake 1,427, YYDSMail 334, Boomlify, Dustmail, …)
  ├── UP-GEROLDSETZ (CC-BY-4.0) 1,121 · UP-CASTLE (MIT) 993 · UP-JESPERNISSEN (MIT) 836
  ├── UP-ADAMLOVING (gist, NO LICENSE stated) 459 · UP-DAISY1754 (MIT, stale) 28
  └── ~28 further small upstreams/crawlers
DESS-SRC-003 (CC0) now ALSO runs its own fetchers (generator.email, temp-mail.io, …)
DESS-SRC-004 (FFraud, MIT) = opaque aggregation; 96% of DESS-SRC-002 appears inside it
```

Fork/mirror rule: forks and mirrors (e.g., `iocium/download.throwaway.cloud` mirrors `throwaway.cloud`) never count as independent sources.

### 5.3 Independence findings (measured, from the 2026-11-17 snapshots)

| Pair | Overlap | Interpretation |
|---|---|---|
| A ∩ B | 4,119 of B's 4,136 (99.6%) | Source A ingests B — same observation, two files. **Not corroboration.** |
| A ∩ C | 10,256 of C's 10,299 (99.6%) | Source A ingests C (martenson URL). **Not corroboration.** |
| A ∩ FF | 95,334 of FF's 224,884 (42.4%) | Convergence; FF's lineage undisclosed — cannot attribute. **Not corroboration.** |
| B ∩ FF | 3,979 of B's 4,136 (96%) | FF almost certainly reflects B or the same monitored ecosystems, unattributed. **Not corroboration.** |
| B ∩ C | 1,599 of B's 4,136 (38.7%) | The two genuinely distinct pipelines overlap through shared generator-site ecosystems (C's `GeneratorEmailFetcher` vs. B's monitored providers). **Methodologically independent, but not per-domain disjoint.** |
| T ∩ A | 54,069 of 54,733 (98.8%) | Source A ingests throwaway.cloud. Consistent with attribution. |
| A ∩ B ∩ C ∩ FF | 1,581 | Four-file presence is a **lineage convergence core**, not four independent confirmations. |
| B-only outside A/C/FF/T | 3 domains | FakeFilter's unique contribution is tiny but its *methodology* is unique. |
| C-only outside A/B/FF/T | 0 | Every C entry also appears in A (A ingests C). |

**Rules codified:**
1. A parent aggregator and one of its upstream feeds are ONE canonical identity for corroboration purposes (`DESS-SRC-001` + its martenson attribution = `DESS-SRC-003`).
2. Forks/mirrors are never independent.
3. Per-domain provenance is used **only where the source actually provides it** (Source A `src[]`, Source B `providers[]`/hosts). DESS never invents per-domain provenance where none exists (Sources C and FF).
4. A **feed-level snapshot** (A, C, FF: no per-domain timestamps) is categorically different from a **domain-level observation** (B: firstseen/lastseen). Only the latter supports mechanical freshness rules today.
5. **Independent corroboration currently cannot be fully established for any two feed datasets** — every examined aggregate shares upstream ecosystems with every other. The closest to independence is Source B (own monitoring + timestamps) vs. Source C (community + PSL + own fetchers), with the recorded 1,599-domain ecosystem overlap. Full independence for permanent-classification purposes therefore additionally requires DESS's own verification (DNS/mail-infrastructure checks) at decision time.

### 5.4 License coverage of Source A's entries (measured)

| Lineage class | Domains | Share |
|---|---|---|
| ≥1 licensed upstream in `src[]` (mailchecker MIT, fakefilter BSD-3, martenson CC0, unkn0w/castle/jespernissen/SDSL MIT, GeroldSetz CC-BY-4.0, daisy1754 MIT) | 68,612 | 63.2% |
| Only unlicensed/ambiguous lineage (throwaway.cloud-only 33,124; wesbos-only 10,877; adamloving-gist-only; …) | 39,454 | 36.3% |
| Own-crawler-only (Source A's own observations) | 243 | 0.2% |
| No `src` recorded | 238 | 0.2% |

Consequence: Source A is QUALIFIED as an evidence feed, but wholesale redistribution of its flat list is NOT cleared for the 39,454-domain class. Any future DESS redistribution uses the per-domain lineage filter; evidence-only internal use (risk assessment in DESS's own database, not republished) is unaffected by this caveat.

---

## 6. Evidence and permanent-classification policy (Phase 6A direction)

**A disposable-domain list entry is evidence, not automatic proof.**

Distinctions that are now binding DESS policy direction:

| Situation | Evidentiary value |
|---|---|
| One qualified community source | Supporting evidence |
| Multiple derived feeds with shared lineage | Still **one** underlying source |
| Two independently verified source lineages | Stronger evidence — subject to freshness and data-quality checks |
| Expired or withdrawn source evidence | **Not** current confirmation (B's 1-year expiry; A's delta guard; C's admitted drift) |
| Unknown or unavailable source | **Zero** additional certainty |

- Permanent automatic classification **remains disabled** in Phase 6A (§8.12's `disposableRegistry` seam stays unconfigured). Passing a licensing audit is not an instruction to enable enforcement.
- A future permanent-classification decision must weigh: independent domain-level evidence, provenance, freshness, source corrections/withdrawals, false-positive risk, reversibility, and legitimate-provider protection (e.g., B's whitelist precedent; C's PSL care; FF's claimed provider exclusions are unverifiable).
- OD-12 scoring weights and the 70-point threshold are **unchanged** by this phase.

---

## 7. Snapshot hash registry (retrieved 2026-11-17, UTC)

| Artifact | Bytes | SHA-256 | Retrieved |
|---|---|---|---|
| DESS-SRC-001 `domains.txt` | 1,749,967 | `5c2bc87fa47998167b22713ea1ac2528e05353211742300a04279e8a70632f1e` | 09:49–09:50 |
| DESS-SRC-001 `domains_source_map.txt` | 13,611,789 | `fdfa71fab86bf4e650272add416bb31a80378fed480e61a84a3548f7ed9dbe13` | 09:49–09:50 |
| DESS-SRC-001 `domains_forwarding.json` | 18,918,996 | `37c986605bf17f294a1378e5088be167ddd3f1fb1acd3dde02c1cfb7b1c511e4` | 09:49–09:50 |
| DESS-SRC-002 `json/data_version2.json` | 641,567 | `3d0d1acc8cb36c83fb62da296b0256ab7609ac3a12fad8f58ce901d6edd30213` | 09:51:49 |
| DESS-SRC-003 `disposable_email_blocklist.conf` | 149,287 | `07a0e7964bc991301a5e3802657cb1ec417c19f22e274cc1d1e6a17b1ebd7f38` | 09:51:17 |
| DESS-SRC-004 `disposable-email-domains.txt` | 3,556,173 | `2d1fda956de6709e60d1299be5010a9163869b586779862cf947df910d51e2a9` | 09:53:30 |
| (reference) throwaway.cloud `list.txt` | 912,744 | `c05b84de2574d90ca14ccfbaac26e4310d1c0a6945d4cfc8ee99dea30ad3e8c7` | 09:58:48 (stable across two fetches) |

No downloaded dataset, feed excerpt, or secret is committed to this repository.

**Phase 6B re-verification (2026-11-20 UTC, before implementation):** both selected artifacts were retrieved again from their fixed registry URLs and inspected structurally. Both feeds had advanced since the 2026-11-17 audit (normal daily/upstream updates), so the bytes are **not** identical to the table above:

| Artifact | Phase 6B bytes | Phase 6B SHA-256 | Structure verified |
|---|---|---|---|
| `DESS-SRC-002` `json/data_version2.json` | 641,589 | `c9c84404c837362fc99b722386eefd1122cab408f38710e1831014b4229b4d94` | unchanged JSON v2 dictionary: `version=2`, RAW `t=1795133020` epoch seconds, 4,135 PSL-domain keys / 4,786 host entries, `providers[]` + `hosts{firstseen,lastseen}` |
| `DESS-SRC-003` `disposable_email_blocklist.conf` | 150,949 | `d0ee73b42a7e8fc7aa679b39e7e661244a6d3e09bc7e2235901614706e540ae8` | unchanged plain TXT, one domain per line, 10,400 non-blank entries, no comments/timestamps |

Conclusion: no material schema change; both parsers accept the current artifacts. The Phase 6A hashes remain the pinned audit record; current hashes are recorded here per retrieval snapshot and are expected to change as the publishers update their feeds.

---

## 8. Recommendations and remaining limitations

**Initial source recommendations (subject to a future ingestion decision — NOT this phase):**

1. **Primary: DESS-SRC-002 (FakeFilter, offline JSON v2)** — per-host timestamps, self-collected methodology, BSD-3, verified daily freshness; the natural freshness authority.
2. **Secondary/candidate feed: DESS-SRC-001 (`domains.txt` + provenance artifacts)** — broadest coverage with per-domain lineage; ingest with the documented lineage filter (§5.4) and treat `domains_strict.txt`/forwarding entries as out-of-category.
3. **Supporting: DESS-SRC-003 (CC0 blocklist)** — independent second lineage for corroboration; entries individually re-verified at adoption time.
4. **Not selected: DESS-SRC-004 (FFraud)** — supporting-only at best; provenance unverifiable, freshness lapsed.
5. **Excluded: Spamhaus DBL, Verifly, ivolo, wesbos** — reasons in §4.

**Remaining limitations / future work (recorded honestly):**

- The remaining ~28 small upstreams of Source A have not been individually license-audited; a complete upstream audit is future work if wholesale redistribution is ever attempted.
- "Independent corroboration" cannot yet be established purely from public feeds (§5.3); a future permanent-classification policy needs DESS's own verification step (DNS/MX/infrastructure evidence) to close the gap.
- Freshness rules (what age disqualifies an entry?) are an open policy question for the future ingestion decision; Source B's timestamps are the only mechanical input available today.
- Verifly's dataset could not be verified at all from public artifacts (403/JS-only page).
- FFraud's stall (14 days at audit) may be transient; re-audit before any future selection.
- The `disposable` org's upstream composition evolves (e.g., the 2025-10 mailservices refactor reshaped strict/forwarding lists); lineage shares in this document are pinned to the hashed 2026-11-17 snapshots.

---

## 9. Phase 6B — implemented controlled ingestion and provenance evidence ledger (2026-11-20)

### 9.1 Boundary and non-goals

The ingestion subsystem is an **evidence ledger**, implemented in `src/core/sync/` and exposed through the operator command `npm run sync:intel`. It is deliberately independent of:

- permanent blocklists (`blocked_domains`), allowlists (`allowed_domains`) and MX blocklists;
- MX/A/SPF/DMARC intelligence and ASN registries;
- temporary restrictions and velocity observations;
- verification logs, risk scoring, verification outcomes and the `disposableRegistry` classification seam.

**Imported evidence never changes a verification result.** No source is enforcement-eligible, feed presence is never treated as confirmed disposability, and permanent automatic classification remains **DISABLED**. A future reviewed classification service may consume this ledger, but that service does not exist in this phase and cannot be enabled by configuration. There is no scheduler/timer, no startup hook, no verification-path fetch, no HTTP API and no dashboard.

### 9.2 Source registry (typed)

`src/core/sync/source-registry.ts` is the identity authority for exactly two sources:

| Canonical ID | Publisher | Role | Qualification | License | Classification support | Enforcement |
|---|---|---|---|---|---|---|
| `DESS-SRC-002` | 7c / FakeFilter | `PRIMARY_EVIDENCE_FEED` | `QUALIFIED` | BSD-3-Clause | `EVIDENCE_SUPPORT_ONLY` | `INELIGIBLE` |
| `DESS-SRC-003` | disposable-email-domains org (former martenson repo, verified transfer) | `SUPPORTING_ONLY_FEED` | `SUPPORTING_ONLY` | CC0-1.0 | `EVIDENCE_SUPPORT_ONLY` | `INELIGIBLE` |

Descriptors are deeply frozen. `EnforcementEligibility` has only the literal `INELIGIBLE`, and `getEnforcementEligibleSources()` always returns `[]`; no option, environment variable or configuration file can upgrade a supporting-only source or wire imported evidence to enforcement. Both registry sources remain unpopulated in the legacy `intelligence_sources`/`intelligence_source_syncs` management tables — the typed registry is the identity authority and the Phase 6B ledger is the evidence store.

### 9.3 Snapshot identity and data model

Two tables are added by `src/core/db/schema.sql` (idempotent, indexed, forward-only):

- **`source_snapshots`** — one row per retrieval/attempt:
  `snapshot_id` (TEXT UUID primary key), `source_id`, `retrieved_at` (DESS epoch **milliseconds**), `validation_state` (`validated|failed`), exact-bytes `artifact_sha256`, `artifact_bytes`, `parsed_count`, `accepted_count`, `rejected_count`, `duplicate_count`, `source_generated_at` (**RAW source units; FakeFilter epoch SECONDS, never converted; Source C always NULL**), `parser_version`, `importer_version`, sanitized single-line `diagnostics`, `activated`.
- **`source_domain_evidence`** — observation versions:
  canonical hostname, registrable domain (PSL, provenance only), source ID, snapshot ID, RAW source first/last seen (or NULL when the source provides none), DESS first/last observed (epoch milliseconds), entry kind (`root_domain|exact_host`), typed lineage state, `present_in_current`, validated JSON `providers` (FakeFilter grouping) or NULL.

Identity and preservation rules:

- one unique row per `(source_id, snapshot_id, canonical_hostname)`;
- exactly one activated snapshot per source (the previous one is deactivated in the same transaction);
- continuing observations refresh the current row (DESS last-observed moves forward; DESS first-observed and source first-seen are preserved; source last-seen is only replaced when the new snapshot provides one);
- withdrawal freezes a row with `present_in_current = 0` — rows are never deleted;
- reappearance creates a **new** observation version, never rewriting history;
- no cleartext email address is stored anywhere in these tables.

### 9.4 Parsers, formats and versions

Parsing is pure CPU, separate from retrieval and persistence:

| Source | Parser version | Accepted format | Structural rejection | Entry-level rejection |
|---|---|---|---|---|
| `DESS-SRC-002` | `fakefilter-json-v2/1` | JSON object: `version=2`, RAW `t` epoch seconds, `domains{<psl-key>:{providers:[string], hosts:{<host>:{firstseen,lastseen}}}}` | wrong version, invalid `t`, non-object `domains`, missing/empty/non-string `providers`, non-object `hosts`/host values — rejects the **whole** artifact | missing/invalid timestamps or `lastseen < firstseen` — rejects that **entry** (counted) |
| `DESS-SRC-003` | `sourcec-conf/1` | Plain TXT, one domain per line; 3rd-level entries allowed where PSL requires them; no comment syntax; no timestamps | wholly blank file (never a valid withdrawal) | blank/whitespace lines skipped and counted; every non-blank line (including `#`-prefixed drift) is a candidate and is rejected per entry if invalid |

Importer version: `dess-intel-import/1`. FakeFilter timestamps remain RAW epoch seconds in `source_generated_at` and per-entry columns; Source C never receives fabricated timestamps.

### 9.5 Domain safeguards (no widening)

`src/core/sync/domain-validation.ts` mirrors the project normalizer: trim → lowercase → `url.domainToASCII` → RFC label/length checks → IP rejection → `tldts` registrable domain with **default** PSL options. Rules:

- the **exact source-listed hostname** is preserved as `canonical_hostname`; the registrable domain is stored separately for provenance;
- `entry_kind` is `root_domain` only when canonical equals registrable, otherwise `exact_host`;
- default matching semantics downstream are **exact canonical hostname only** — no parent/child/sibling inheritance, no root-domain collapse-and-block, no wildcards;
- invalid entries are rejected, never broadened: empty/whitespace, malformed labels/punycode, over-length, IPv4/IPv6 literals, bare public suffixes/single labels, wildcard patterns;
- IDN input is normalized to punycode via the existing project convention; hosts inside a listed root domain are not inferred.

### 9.6 Atomic import sequence and failure semantics

For each source, the importer performs: acquire (fixed registry URL over HTTPS or a local fixture) → validate status/size → SHA-256 of the exact bytes → parse → validate the whole artifact → normalize/validate every entry → compute statistics → deterministic snapshot sanity → **one SQLite transaction** (withdraw absent → apply evidence → deactivate previous → insert activated snapshot) → activation visible only after commit.

- **Empty/malformed feed:** parsed=0 → `EMPTY_FEED`; parsed>0 but accepted=0 → `MALFORMED_FEED`. Neither is ever treated as a withdrawal of all domains.
- **Other failures:** structural schema drift (`SCHEMA_CHANGED`), retrieval/HTTP/redirect/size/timeout/content-type errors, fixture errors, store failures and transaction failures produce an explicit unsuccessful result. A sanitized failure snapshot is recorded (one bounded, single-line diagnostic; no raw feed content), while the previous last-good snapshot and all evidence remain untouched. Dry-runs persist nothing, including failure records.
- **Warnings, never silent rejection:** `LARGE_REMOVAL` (>50% of currently present domains absent), `LARGE_ADDITION` (feed more than doubles the previous present set), `HIGH_INVALID_RATIO` (rejected >10% of accepted). Warnings never block activation and no arbitrary universal change threshold is applied.
- **Same hash re-import:** atomically re-observes the feed and reports `unchanged`; the snapshot is still new and becomes active.

### 9.7 Freshness (feed status, never enforcement)

`DEFAULT_SOURCE_FRESHNESS_WINDOW_MS = 72 hours`. Freshness is computed from the DESS retrieval time of the **last-good validated** snapshot, not from source-provided per-domain timestamps:

- `NEVER_SYNCED` — no successful snapshot (even if failed attempts exist);
- `DEGRADED` — the most recent attempt failed and a last-good snapshot is retained;
- `FRESH` — last-good age ≤ window (exact boundary is fresh);
- `STALE` — last-good exists but is older than the window.

A failed sync never replaces last-good evidence. Freshness never blocks, allows or scores a verification. Source C's freshness is therefore DESS retrieval time only; FakeFilter's RAW `t`/`firstseen`/`lastseen` stay separate.

### 9.8 Lineage and independence

Canonical IDs are stable; mirrors, forks, aggregators and distribution channels do not become new identities. Source C's former `martenson` URL maps forever to `DESS-SRC-003` (verified repository transfer). Reusing a domain across sources keeps every source identity, but is not independent confirmation.

Typed states: `INDEPENDENT | SHARED_LINEAGE | POTENTIAL_CORRELATION | UNKNOWN`. The measured C↔FakeFilter pair is recorded as `POTENTIAL_CORRELATION` (methodologically distinct pipelines with a measured shared-generator ecosystem overlap). The conservative query rule returns the least-confident state among the other ingested sources and `UNKNOWN` when independence cannot be established; **feed count is never a confidence or corroboration score**.

### 9.9 Withdrawal and reappearance

A domain absent from a newer **valid** snapshot is marked `present_in_current = 0` with its prior observation preserved. This records only that the publisher no longer lists the entry: it is **not a block**, **not an allow**, and not a classification decision. Evidence is never deleted. Reappearance inserts a new observation version; the old withdrawal remains visible in history (`getDomainSourceEvidence(hostname)`). Empty/truncated feeds cannot trigger mass withdrawal.

### 9.10 Operator CLI

```
npm run sync:intel -- [--db <path>] [--source fakefilter|sourcec|all]
                       [--dry-run] [--fixture <path>] [--status] [--json]
```

- execution is explicit and operator-driven (sequential imports; no scheduler, startup hook or verification-path integration);
- `--fixture` imports a local artifact with **no network** and applies to exactly one selected source;
- `--dry-run` validates everything and persists nothing;
- `--status` prints per-source freshness, last-good snapshot/hash, lineage state and `INELIGIBLE` enforcement eligibility (JSON with `--json`);
- exit codes: `0` requested work completed (warnings included), `1` at least one import failed, `2` usage error.

Network safety: Node built-ins, HTTPS only, fixed allowlisted registry URLs (no user-supplied URLs), 30 s deadline, 16 MiB cap, at most 3 same-host HTTPS redirects, HTML responses rejected, exactly one attempt per URL (redirects are not retries), no credentials and no emails sent. Only two fixed registry URLs can ever be retrieved; artifact content never triggers further requests or executes code.

### 9.11 Operational warnings and residual limitations

- Both upstream feeds change continuously; hashes in §7 are audit/retrieval pins, not permanent identifiers. Re-run the CLI explicitly and inspect stats/warnings.
- FakeFilter remains the only per-host temporal provenance; Source C is supporting-only and historical-drift-prone. Do not read two feed presences as independent confirmation.
- The subsystem does not decide disposability, does not alter the 70-point threshold, weights, restriction durations or EX-16 windows, and does not populate permanent blocklists/allowlists.
- Classification and any enforcement use require a separate operator-approved decision (OD-02/OD-03 and a DESS-owned verification step); this phase does not grant it.

## 10. Phase 6C — DESS-owned candidate-domain assessment model (2026-11-20)

Phase 6C adds an **evidence-only** observer for domains already listed in the latest valid activated snapshots of `DESS-SRC-002` and/or `DESS-SRC-003`. It records what DESS itself can observe about a candidate's current mail infrastructure — DNS/MX/ASN facts and, only when explicitly enabled, one SMTP catch-all probe — and stores each observation as a separate, append-only assessment. It does **not** classify a domain, does not prove disposability, and never writes an enforcement structure. The implementation is documented in `DESS_DECISIONS.md` §8.18.

### 10.1 Boundary and non-goals

The assessment subsystem (`src/core/verify/`, `npm run verify:intel`) is independent of:

- permanent blocklists (`blocked_domains`), allowlists (`allowed_domains`) and MX blocklists;
- MX/A/SPF/DMARC intelligence and ASN registries;
- temporary restrictions and velocity observations;
- verification logs, risk scoring, verification outcomes and the §8.12 `disposableRegistry` seam.

It runs **only** when an operator invokes it explicitly with a bounded batch or one exact hostname. There is no scheduler, startup hook, background timer, verification-path integration, HTTP API or dashboard. A dry-run performs no DNS, no SMTP and no persistence.

### 10.2 Candidate selection

Candidates are read exclusively from the **latest validated + activated snapshot** of each selected source:

- only current-view evidence (`present_in_current = 1`) qualifies — withdrawn entries are excluded from active candidates, and their history stays intact;
- candidate identity is the **exact canonical hostname**; the PSL registrable domain is retained as metadata only and never used to widen a candidate;
- parent and child hostnames remain separate candidates with separate claims (no inheritance, no collapse, no wildcard behavior);
- overlap between the two feeds is grouped on the exact hostname while preserving **every** contributing source claim;
- each preserved source reference carries source ID/name, role, qualification, snapshot ID and DESS retrieval time, artifact SHA-256, RAW source first/last-seen values, and the typed lineage state;
- the row-level lineage state is the conservative **weakest** state across the contributing references;
- selection is deterministic and bounded (default 25, maximum 500). Truncation is reported explicitly; no candidate is silently dropped. A dry-run previews the selection without any network or storage side effect.

Evidence rows that do not match the active snapshot are counted as inconsistent and excluded rather than guessed at.

### 10.3 Assessment vocabulary (additive, never a classification)

Outcomes are an **additive** set; several may coexist on one assessment:

| Outcome | Meaning |
|---|---|
| `MAIL_INFRASTRUCTURE_PRESENT` | Definitive MX records exist, or the domain is probeable through its A record (RFC 5321 implicit MX). Both are the **same** mail-infrastructure family. |
| `NO_CURRENT_MAIL_INFRASTRUCTURE` | MX and A were both definitively observed absent on the assessed exact hostname. |
| `NULL_MX` | RFC 7508 Null MX is published — the domain explicitly accepts no mail. |
| `DNS_UNAVAILABLE` | No definitive DNS information was obtained (resolver failure/timeout). Never read as absence. |
| `PARTIALLY_OBSERVED` | Some stages were definitive and at least one was indeterminate. Definitive facts are kept; the gap is explicit. |
| `SMTP_CATCH_ALL_CONFIRMED` | An opted-in probe received a 2xx for one random recipient. Supporting evidence only. |
| `SMTP_NOT_CONFIRMED` | An opted-in probe definitively rejected the random recipient, or the server did not behave as a catch-all. |
| `SMTP_UNAVAILABLE` | SMTP was opted in but no usable determination was obtained (timeout, connection failure, breaker, missing MX, etc.). |
| `ASSESSMENT_FAILED` | An unexpected component/persistence failure prevented an honest completed observation. |

There is **no `isDisposable` field** and no numeric confidence. No outcome, alone or combined, equals `CONFIRMED_DISPOSABLE`; that category remains reachable only through the explicit, operator-supplied §8.12 registry seam, which is unconfigured.

### 10.4 DNS / MX / ASN semantics

The assessment consumes the existing `DnsIntel` engine — the same resolver, deadline, six-way query classification, MX normalization, Null MX handling, implicit-MX fallback, SPF/DMARC marker detection and offline MaxMind ASN lookup used by verification. No second DNS implementation exists.

- Missing, definitively absent, resolver-failure and unavailable are **distinct** states; a timeout is never converted into "no records".
- An `unavailable` DNS result is a *completed* assessment (successful observation of unavailable evidence), not a failed run.
- SPF/DMARC presence is recorded as DNS-derived evidence in the **same** infrastructure family; DNS-derived properties never count as independent corroboration families.
- ASN data comes only from the existing optional `GeoLite2-ASN.mmdb` integration. A missing/corrupt database yields `asnDatabaseAvailable=false` with null ASN values — no invented numbers, organizations or risk registry, and no automatic "bad ASN" interpretation.

### 10.5 Optional SMTP probing

SMTP is **disabled by default**. It is enabled only when the operator passes both `--smtp-probe` and a valid `--helo <fqdn>`; an invalid or missing HELO is a usage error before any observation. The subsystem then uses the existing `SmtpProber` with its existing safeguards:

- fixed port 25 in production;
- exactly one random `dess_probe_*` recipient at the registrable domain of the assessed host;
- no submitted/user email address, no DATA/BDAT, no AUTH, no delivery, no recipient retries;
- existing timeouts, circuit breaker and reply sanitization;
- the probe target is only `{domain: registrableDomain, primaryMxHost}`.

Catch-all evidence is **tri-state** (`true | false | unavailable`). `SMTP_UNAVAILABLE` and an indeterminate catch-all state are never treated as rejection. A confirmed catch-all is supporting evidence only and never independently establishes disposability.

### 10.6 Provenance model

Three kinds of information remain distinguishable in every stored assessment:

1. **Imported source claim** — source identity, role, qualification, snapshot ID, DESS retrieval time, artifact hash, RAW source timestamps and lineage state, preserved per contributing source reference.
2. **DESS observation** — what DESS's DNS/ASN/SMTP components actually observed, with DESS `created_at`/`completed_at` timestamps (epoch milliseconds) and explicit component errors.
3. **DESS interpretation** — the additive outcome codes and the operational freshness indicator.

RAW source timestamps stay in their source units (FakeFilter epochs remain seconds) and are never rewritten into DESS milliseconds. Two feeds present for one hostname are never counted as independent confirmations; feed presence is not a confidence score. DNS-derived properties are one evidence family, not several.

### 10.7 Persistence and freshness

`domain_assessments` is an append-only table, separate from source evidence:

- one row per assessment, with a unique assessment ID, exact hostname, registrable-domain metadata, source IDs/snapshot IDs and per-source references, created/completed times, DNS status, MX/Null-MX/fallback facts, routing host and IP, SPF/DMARC, ASN availability/number/organization/database build epoch, SMTP opt-in/attempt/status/reason/code/reply/error/duration, tri-state catch-all, outcomes, sanitized component errors, policy version, implementation version, success flag, and sanitized failure code/message;
- a structural `classification_state TEXT NOT NULL DEFAULT 'NOT_CLASSIFIED' CHECK (classification_state = 'NOT_CLASSIFIED')` column makes persisted classification impossible in this phase;
- reassessment inserts a new row; history is never rewritten or deleted, and prior successful observations survive a later failure;
- no cleartext email address is stored; no velocity observation is written; imported source evidence is never mutated.

**Freshness is operational only** (default 24 h window): `FRESH` (latest successful completion ≤ 24 h), `STALE` (older), `NEVER_ASSESSED` (no assessment for the exact hostname), and `FAILED` (the latest attempt failed while prior successes remain visible). No freshness value blocks, allows, scores or classifies anything.

### 10.8 Operator CLI

```
npm run verify:intel -- [--source fakefilter|sourcec|all] [--domain <exact-hostname>]
                        [--limit N] [--dry-run] [--smtp-probe --helo <fqdn>]
                        [--status] [--json]
```

- explicit operator execution only; bounded batch (default 25, max 500) with bounded concurrency (default 4, max 8);
- `--domain` assesses one exact listed hostname and cannot be combined with `--limit`;
- `--dry-run` previews selection only — no DNS, no SMTP, no persistence;
- `--smtp-probe` requires `--helo`, and `--helo` is invalid without `--smtp-probe`;
- `--status` prints the operational freshness summary (or one hostname's status) and performs no network work;
- exit codes: `0` requested work completed, `1` at least one assessment failed or no candidate was selected for an actual run, `2` usage error;
- JSON output is available with `--json`. There is no public API surface.

### 10.9 Why this evidence does not prove disposability

Infrastructure observation answers "what mail behavior is visible now", not "is this domain a disposable-email provider". Legitimate services can publish MX records and catch-all behavior; a disposable service can be temporarily unreachable; DNS resolver failures and SMTP policies change over time. Infrastructure facts are therefore **DESS-owned evidence supporting a future reviewed decision**, never a substitute for it. Permanent automatic classification remains **DISABLED**, OD-02/OD-03 remain **OPEN**, and no permanent blocklist, allowlist, restriction, score or verification outcome is changed by any assessment.

### 10.10 Residual limitations

- An assessment describes one observation window; it is not a historical trend and is not revisited automatically.
- DNS and ASN visibility depend on the operator's resolver and the optional, operator-supplied MaxMind database.
- SMTP probing can be blocked, greylisted or silently dropped; uncertainty is preserved rather than resolved by guessing.
- Feed provenance is only as good as the snapshots that were activated; imported claims and DESS observations are deliberately not merged into a single truth.
- Withdrawn entries are excluded from active candidate selection in this phase; historical reassessment of withdrawn rows is not exposed through the CLI.

## 11. Phase 6D — read-only intelligence evidence reconciliation and classification readiness (2026-11-20)

Phase 6D adds a **read-only reconciliation layer** on top of the Phase 6B evidence ledger (§9) and the Phase 6C assessment ledger (§10). It answers a narrower question than classification: *what does persisted evidence currently say about one exact hostname, what no longer says it, what did DESS itself observe, what remains unknown, and why can no classification be derived?* It produces a versioned report; it produces no new evidence, no source claim, no observation and no classification. The implementation is recorded in `DESS_DECISIONS.md` §8.19.

Report versions: `dess-intel-reconcile-report/1` (output shape), `dess-intel-reconcile-policy/1` (interpretation policy), `dess-intel-reconcile/1` (implementation). Operational windows: source freshness 72 h, assessment freshness 24 h — both inherited from §9/§10 and both **operational only**.

### 11.1 Boundary and non-goals

The subsystem (`src/core/reconcile/`, `npm run reconcile:intel`) is a pure reader. It:

- consumes **only persisted** source snapshots/evidence, the typed source registry (roles, qualifications, lineage), and DESS-owned assessment history;
- performs **no** network request, DNS lookup, SMTP probe, feed synchronization, import, verification or assessment;
- writes **no** evidence, creates **no** reconciliation table, and does not cache evidence in memory across calls (fresh committed reads per invocation; cross-instance visibility is preserved);
- is never invoked automatically — no scheduler, startup hook, background timer, public API, HTTP route or verification-path integration;
- does not import, duplicate or wrap the DNS/SMTP/import/verification implementations; it reads their persisted results;
- changes no permanent blocklist/allowlist, MX list, temporary restriction, score, outcome or `disposableRegistry` configuration.

Two read-only `LocalStore` projections support historical reads: `getSourceSnapshot(snapshotId)` (one snapshot by ID, including inactive history) and `listSourceEvidenceHostnames(sourceId, includeWithdrawn?)` (current view or every distinct persisted hostname). No schema change was needed.

### 11.2 Exact identity and provenance preservation

Reconciliation is always for **one exact canonical hostname**. The PSL registrable domain is retained as metadata only; a claim is never inherited from a parent, sibling or wildcard, and parent/child hostnames remain separate results. Where provenance exists it is reported verbatim from persistence:

- snapshot ID, DESS retrieval time, validation state, artifact SHA-256 and byte size, parsed/accepted/rejected/duplicate counts;
- **RAW** source timestamps in their original units (FakeFilter epoch seconds stay seconds; Source C remains timestamp-less) alongside DESS observation times in epoch milliseconds;
- parser/importer versions and the activated flag;
- source identity, role, qualification, classification support and enforcement eligibility;
- typed lineage state and the registry's pairwise independence assessments.

One source identity counts **once**, regardless of how many snapshots it has contributed. Multiple snapshots are versions of the same source, never independent confirmations.

### 11.3 Per-source claim states and precedence

Each selected source receives exactly one claim state for the exact hostname. Availability is evaluated **before** any claim may be called current:

| State | Meaning |
|---|---|
| `SOURCE_NEVER_SYNCED` | The source has no successfully activated snapshot; no claim can be evaluated. |
| `SOURCE_DEGRADED` | The latest sync failed (last-good preserved) **or** a current-view evidence row references a snapshot other than the active one (inconsistent ledger). Never treated as a withdrawal. |
| `SOURCE_STALE` | Last-good snapshot exists but is older than the 72 h operational window; its evidence is historical, not current. |
| `CURRENT_CLAIM` | Fresh source, active snapshot present, and the hostname is currently listed in that active snapshot. |
| `WITHDRAWN_CLAIM` | The hostname has persisted history but is absent from the last-good snapshot. |
| `NEVER_LISTED` | The source is fresh and has no persisted history for the hostname. |

Precedence: `SOURCE_NEVER_SYNCED` > ledger inconsistency / `SOURCE_DEGRADED` > `SOURCE_STALE` > `CURRENT_CLAIM` > `WITHDRAWN_CLAIM` > `NEVER_LISTED`.

Consequences enforced by tests:

- a **failed sync is never a withdrawal** — last-good current evidence is retained and only the availability state changes;
- an empty history means "never listed", which is neutral; it is never suspicion and never implied disposability;
- withdrawal preserves the last-listed snapshot reference and observation times; the **exact withdrawal activation time is not persisted**;
- a current-view row that does not match the active snapshot is reported as an inconsistent ledger and excluded from current claims rather than guessed at;
- only a fresh, successful source with an active snapshot can yield `CURRENT_CLAIM`.

### 11.4 Evidence-summary categories

Each reconciled hostname receives exactly one coarse category, always accompanied by the per-source detail:

| Category | Meaning |
|---|---|
| `NO_SOURCE_EVIDENCE` | Queryable sources responded but none has any persisted episode for the exact hostname. Neutral absence. |
| `CURRENT_SOURCE_CANDIDATE` | At least one source currently claims the exact hostname in a fresh active snapshot, with no historical-only dimension present. |
| `HISTORICAL_SOURCE_EVIDENCE_ONLY` | Only historical evidence exists (withdrawn episode, stale/degraded current evidence, or otherwise non-current rows). |
| `MIXED_CURRENT_AND_HISTORICAL_EVIDENCE` | At least one current claim coexists with historical evidence (withdrawal, reappearance, or stale/degraded source history). |
| `SOURCE_EVIDENCE_UNAVAILABLE` | No selected source has ever synced and no persisted episode exists; the evidence state itself is unavailable. |

### 11.5 Independence and lineage

Independence is derived from the **registry**, never from feed count:

- `DESS-SRC-002` (FakeFilter) remains PRIMARY/QUALIFIED; `DESS-SRC-003` (Source C) remains SUPPORTING_ONLY;
- the measured FakeFilter↔Source C relationship is `POTENTIAL_CORRELATION`; pairwise results report `countsAsIndependentConfirmation: false`;
- independent corroboration is reported as established only when at least two **distinct** source identities currently claim the exact hostname and **every** current pair is `INDEPENDENT` — under the current source set this is deliberately never true;
- snapshots, repeated episodes and same-source reappearances never add an independent source identity;
- a current claim from one source does not become stronger because another source never listed the hostname.

### 11.6 Conservative interpretation of DESS observations

DESS observations remain a **separate dimension** from source claims and are interpreted conservatively:

| Reconciled state | Interpretation |
|---|---|
| `MX_PRESENT` | Mail routing exists. Legitimate services also publish MX records; not disposability evidence. |
| `A_RECORD_FALLBACK_ONLY` | RFC 5321 implicit MX via A record — the **same** mail-infrastructure family as MX; not disposability evidence. |
| `NULL_MX` | The domain publishes no mail acceptance; this does not establish disposability. |
| `NO_MAIL_INFRASTRUCTURE` | No current MX/A was observed; absence can be temporary and does not establish disposability. |
| `UNKNOWN` | DNS was unavailable/indeterminate (or no successful assessment exists); uncertainty is never read as absence. |

Additional rules:

- SPF/DMARC absence is recorded as a DNS-hygiene observation, never as disposability evidence;
- ASN unavailability produces no ASN interpretation and no invented risk registry;
- catch-all is tri-state: `CONFIRMED` (supporting evidence only, never independent proof), `NOT_CONFIRMED`, `UNAVAILABLE` (uncertainty preserved) or `NOT_ATTEMPTED` (an explicit gap);
- every observation summary carries `disposabilityInference: 'NONE'` and `classificationState: 'NOT_CLASSIFIED'` structurally;
- an observation is **current** only when the latest assessment succeeded and is within the 24 h operational freshness window; stale or failed assessments remain visible history and are never promoted to current.

### 11.7 Temporal history and freshness

Reconciliation preserves time instead of flattening it:

- source evidence is reported as ordered episodes (first/last DESS observation, RAW source first/last seen, entry kind, snapshot reference, presence);
- withdrawals and reappearances are counted and retained; a reappearance creates a new episode and never rewrites the withdrawn one;
- assessment history is ordered, and deterministic change codes record transitions (mail infrastructure appeared/disappeared, Null MX appeared/cleared, A-fallback appeared/cleared, SPF/DMARC appeared/disappeared, catch-all confirmed/not confirmed, DNS unavailable/recovered, assessment failed/recovered);
- source freshness and assessment freshness are reported separately from source timestamps and from each other;
- bounded history is explicit: assessment history defaults to 20 rows (max 100) and truncation is reported; a continuously listed source episode keeps its latest snapshot reference, so intermediate snapshot IDs are not retained.

### 11.8 Evidence gaps and classification readiness

Gaps are deterministic reason codes with fixed explanations, grouped into four dimensions: source claim, source freshness, DESS observation, interpretation. They cover, among others: `SOURCE_NEVER_SYNCED`, `SOURCE_STALE`, `SOURCE_DEGRADED`, `CURRENT_EVIDENCE_SNAPSHOT_MISMATCH`, `SOURCE_WITHDRAWAL_OBSERVED`, `SOURCE_NEVER_LISTED`, `NO_CURRENT_SOURCE_CLAIM`, `NO_SOURCE_EVIDENCE`, `SOURCE_EVIDENCE_UNAVAILABLE`, `SINGLE_SOURCE_EVIDENCE_ONLY`, `INDEPENDENT_CORROBORATION_NOT_ESTABLISHED`, `NO_DESS_ASSESSMENT`, `DESS_ASSESSMENT_STALE`, `DESS_ASSESSMENT_FAILED`, `DESS_DNS_UNAVAILABLE`, `DESS_PARTIAL_OBSERVATION`, `DESS_ASN_DATABASE_UNAVAILABLE`, `SMTP_NOT_PROBED`, `SMTP_UNAVAILABLE`, `WITHDRAWAL_TIME_NOT_PERSISTED`, `INTERMEDIATE_SNAPSHOT_HISTORY_NOT_RETAINED` and `DESS_ASSESSMENT_HISTORY_TRUNCATED`. Absence of evidence is stated as a limitation, never as suspicion.

Classification readiness is always:

- `state: 'UNAVAILABLE'`, `classificationState: 'NOT_CLASSIFIED'`, `permanentClassificationEnabled: false`;
- accompanied by **all applicable** reasons from `INSUFFICIENT_EVIDENCE`, `STALE_EVIDENCE`, `CONFLICTED_EVIDENCE`, `INDEPENDENT_CORROBORATION_NOT_ESTABLISHED`, `PERMANENT_CLASSIFICATION_DISABLED`, each with an explanation.

`CONFLICTED_EVIDENCE` has a narrow, explicit meaning: at least one source currently claims the exact hostname while a **different** source has an actual withdrawn episode. A same-source reappearance (current claim plus older withdrawn episode) is a temporal fact, not a conflict; a never-listed source is not a conflict either.

### 11.9 Operator CLI and read-only guarantees

```
npm run reconcile:intel -- [--source fakefilter|sourcec|all] [--domain <exact-hostname>]
                            [--limit N] [--include-withdrawn] [--status] [--json] [--db <path>]
```

- explicit operator execution only; no scheduler, startup hook, API or verification-path call;
- `--domain` reconciles exactly one hostname (even one never listed) and cannot be combined with `--limit`;
- batch selection unions the selected sources' persisted hostnames, sorts them lexicographically, applies the bounded limit (default 25, max 500) and reports `availableCount`/`selectedCount`/`truncatedCount` — truncation is never silent;
- `--include-withdrawn` includes hostnames that exist only in withdrawn history; without it only the current view is selected;
- `--status` prints source and assessment status plus classification readiness without reconciling hostnames, and cannot be combined with `--domain`/`--limit`/`--include-withdrawn`;
- `--json` emits the versioned machine-readable report; exit codes are `0` report generated, `2` usage error, `1` unexpected failure.

Read-only guarantees were verified structurally and by tests: every table (including enforcement tables) is byte-for-byte unchanged across reconciliation and status runs; no reconciliation table is created; a second store instance sees newly committed assessments without any cache; no network/DNS/SMTP/sync path exists in the module; `CONFIRMED_DISPOSABLE` appears nowhere in the report, and no `isDisposable`/`confirmedDisposable`/`permanentlyBlock`/numeric-confidence field exists.

### 11.10 Residual limitations

- A reconciliation report describes the persisted evidence at one point in time; it is not a classification and cannot prove or disprove disposability.
- The exact withdrawal activation time is not persisted, and intermediate snapshot IDs for a continuously listed episode are not retained.
- Source evidence is only as complete as the activated snapshots; a degraded source's last-good evidence is reported as historical, not current.
- Assessment history is bounded for reporting; older transitions are not loaded, and truncation is stated explicitly.
- The 72 h / 24 h freshness windows are operational defaults, not calibration and not enforcement.
- FakeFilter↔Source C remains `POTENTIAL_CORRELATION`; full independent corroboration is not established from the current public source set.
- Permanent classification stays DISABLED, OD-02/OD-03 remain OPEN, and no report value feeds scoring, restrictions, permanent lists or verification outcomes.
