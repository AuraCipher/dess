# DESS Intelligence Source Qualification, Licensing and Provenance Audit (Phase 6A)

**Audit date:** 2026-11-17 (UTC)
**Scope:** source research, license verification, provenance/lineage analysis and documentation ONLY.
**Non-goals (binding for this phase):** no feed ingestion, no `intelligence_sources` rows in the live database, no seed-list content, no scoring or outcome changes, no permanent automatic classification, no network calls in the verification path, no scheduled synchronization, no new dependencies, no API endpoints.

Related records: `DESS_DECISIONS.md` §5.4 (IC-04 protocol), §8.12 item A (CONFIRMED_DISPOSABLE registry seam — prepared, DISABLED), §8.16 (Phase 6A decision record), §8.17 (Phase 6B implemented ingestion), §8.18 (Phase 6C implemented assessment), §8.19 (Phase 6D read-only reconciliation), §8.20 (Phase 6E candidate assessment), OD-02, OD-03.

**Phase 6B implementation (2026-11-20):** this document remains the Phase 6A qualification evidence record. Section 9 (added by Phase 6B) documents the **implemented** controlled-ingestion subsystem and provenance evidence ledger. It integrates only the two pre-qualified sources below (`DESS-SRC-002` primary, `DESS-SRC-003` supporting-only), changes no classification or enforcement policy, and leaves OD-02/OD-03 **OPEN**. Section 10 (Phase 6C) documents the implemented DESS-owned infrastructure assessment model; section 11 (Phase 6D) documents the read-only reconciliation and classification-readiness report that consumes persisted evidence only; section 12 (Phase 6E) documents the independent-source candidate assessment (Castle and alternatives) and leaves ingestion/classification/enforcement unchanged.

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

---

## 12. Phase 6E — independent disposable-email intelligence source qualification and candidate assessment (2026-11-21)

Documentation-only candidate-assessment phase. No source was added to the production registry, no feed was ingested, no snapshot or evidence row was modified, no assessment candidate was changed, and no classification, scoring, restriction, blocklist, allowlist or verification outcome was touched. All downloaded artifacts, clones and analysis scripts remained under `/tmp/opencode/phase6e`; no dataset is committed. OD-02/OD-03 remain **OPEN** and permanent automatic classification remains **DISABLED**.

### 12.1 Audit method, retrieval and comparison anchors

- Repository: `/home/hasan/flux/dess`, branch `main`, clean tree, HEAD `7e2366de63af84a498f7d30b9b0c86aa678b0057`; zero Git remotes; immutable blueprint MD5 `ea6d7108586a5bb0e4d6c7928a10fd3e` verified before and after.
- Castle evidence retrieved `2026-11-21T15:00:20Z`: README, `LICENSE` and `disposable-email-domains.txt` from `castle/disposable-email-domains` (`master`). Repository metadata, tree and issue state were retrieved through the GitHub API; the full Git history was cloned outside the repository.
- FakeFilter and Source C comparison artifacts retrieved `2026-11-21T15:00:51Z`. Their exact bytes and SHA-256 values are identical to the Phase 6B persisted snapshot identities: FakeFilter `641,589` bytes / `c9c84404c837362fc99b722386eefd1122cab408f38710e1831014b4229b4d94` / 4,786 hosts; Source C `150,949` bytes / `d0ee73b42a7e8fc7aa679b39e7e661244a6d3e09bc7e2235901614706e540ae8` / 10,400 entries.
- The Phase 6A Source A snapshot was recovered from commit `e417abad79a74e3685f0359e6a7ac2f1ae8aa25c` (2026-11-15). Its `domains.txt` is `1,749,967` bytes / `5c2bc87fa47998167b22713ea1ac2528e05353211742300a04279e8a70632f1e` / 108,547 entries; its `domains_source_map.txt` is `13,611,789` bytes / `fdfa71fab86bf4e650272add416bb31a80378fed480e61a84a3548f7ed9dbe13`. Both match the Phase 6A registered hashes.
- No production source-ledger database exists on this audit host; only a two-domain Source C fixture database was present. The comparison is therefore anchored to re-retrieved artifacts that are byte-identical to the recorded Phase 6B snapshots, not to a live production ledger. No persisted snapshot was modified.
- Overlap was computed with a deterministic script using DESS's own `validateSourceHostname`, `parseFakeFilterV2` and `parseSourceCConf` implementations. Exact canonical hostnames were compared; no parent/child, sibling, wildcard or registrable-domain widening was used.

### 12.2 Additive candidate-assessment vocabulary (documentation only)

The Phase 6D lineage enum in `src/core/sync/source-registry.ts` (`UNKNOWN`, `POTENTIAL_CORRELATION`, `SHARED_LINEAGE`, `INDEPENDENT`) is unchanged. Phase 6E introduces the following **documentation-only candidate-assessment vocabulary** for this research record. It does not alter the registry, the ledger, the reconciliation report or any runtime behavior.

| Assessment | Meaning |
|---|---|
| `VERIFIED_INDEPENDENT` | Independent ownership and collection method are supported by adequate public evidence, including a separable domain-level evidence trail. |
| `INDEPENDENCE_DECLARED_NOT_VERIFIABLE` | The publisher claims an independent method, but the method and/or the underlying per-domain records cannot be independently established from public evidence. |
| `SHARED_LINEAGE` | Demonstrable reuse or derivation from an existing source is disclosed or structurally visible. |
| `POTENTIAL_CORRELATION` | Measured overlap or ecosystem behavior indicates possible shared collection or correlated methods, but direct reuse is not demonstrated. |
| `UNKNOWN` | Insufficient information to assess independence. |

Independence is recorded at three separate levels, because they are not equivalent:

1. **Publisher independence** — distinct ownership/control from the existing source publishers.
2. **Collection-method independence** — a genuinely separate collection and verification process, inspectable enough to rule out undisclosed aggregation.
3. **Per-domain evidence independence** — enough per-domain provenance to establish that a particular domain claim was independently observed rather than inherited or correlated.

Qualification outcomes use the directive vocabulary: `QUALIFIED`, `SUPPORTING_ONLY`, `PENDING_REVIEW`, `REJECTED`. Qualification for future controlled ingestion does **not** imply independent corroboration. A source may be usable as supporting breadth while still being unable to confirm another source's domain claim.

### 12.3 Castle — publisher, repository and actual artifact

**Publisher identity.** `castle/disposable-email-domains` is owned by the GitHub organization `castle` (organization id `5070403`, verified `true`, created 2013-07-23, website `https://castle.io`). The repository is public, not a fork, not archived, created 2026-05-11T09:40:27Z, default branch `master`, with 64 stars and 0 forks at retrieval. No shared ownership, transfer or mirror relationship with `7c/fakefilter` or `disposable-email-domains` was identified; maintainer overlap was not exhaustively audited. Publisher-level distinctness is therefore supported.

**Repository contents.** The recursive tree contains exactly three files — no code, workflow or script. There are no tags or releases:

| File | Bytes |
|---|---:|
| `LICENSE` | 1,063 |
| `README.md` | 4,687 |
| `disposable-email-domains.txt` | 12,438 |

The published artifact is the only data product. There is no generation code, no GitHub Actions workflow, no per-domain metadata file, no API fixture, no changelog and no release artifact. The README points to Castle's commercial API for broader coverage, but that API is not a public per-domain evidence record and was not assessed as a dataset.

**Published format.** One domain per line, plain UTF-8, no comments, no header, no blank lines, no timestamps and no source fields. The README states the list is sorted by observed abuse volume, most frequently abused first; the file is consequently not lexicographically sorted. The count is exactly 1,000 at every snapshot examined.

**Publisher claims versus public evidence.** The README and the 2026-05-11 Castle research article (Antoine Vastel) make the following claims. They are publisher assertions unless the final column records independently checkable evidence.

| Claim | Public evidence available | Assessment |
|---|---|---|
| Curated top-1,000 list | Artifact contains exactly 1,000 unique valid hostnames; README/blog state the curation rule | Count is verifiable; the curation judgment is not |
| Updated daily by a fully automated pipeline | 195 commits from 2026-05-11 to 2026-11-21, normally at ~06:01 UTC; 190 of 195 calendar days have commits | Daily publication cadence is supported; the pipeline itself is not published |
| No imports from public lists | README/blog assertion only; no generation code, workflow or source manifest | Not independently verifiable |
| Website scraping of disposable providers | README/blog assertion only; no scraper code or logs | Not independently verifiable |
| DNS analysis (MX/A infrastructure) | README/blog assertion only; no code or per-domain DNS evidence | Not independently verifiable |
| Real-world abuse telemetry across Castle's network | README/blog assertion only; no telemetry records, counts or methodology detail | Not independently verifiable |
| Ranking by observed abuse volume | Ordering is not lexicographic; no scores or ranking inputs are published | Ranking cannot be independently reconstructed |
| Strictly disposable; privacy providers excluded | README/blog assertion only; no exclusion list or negative test | Not independently verifiable |
| No dependency on community submissions | No issues are present; repository has no contribution workflow | Consistent with the claim, but not proof |
| False positives are controlled | No false-positive procedure, removal policy or SLA is documented | Not established |

Independently checkable facts are therefore limited to: ownership, repository shape, exact artifact bytes/hash/count, commit cadence, absence of a public pipeline, license text and issue state. The substantive collection methodology remains a publisher assertion. The blog's additional claims — white-label disposable services, hidden custom domains, and domains absent from public lists — are likewise unverified.

### 12.4 Castle — licensing and data-license scope

The actual `LICENSE` file is the standard MIT text:

> Copyright (c) 2026 Castle
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction...

The grant covers "the Software" and "associated documentation files". It does **not** explicitly mention the domain dataset, a database, or data rights. The README says "License: MIT", and GitHub metadata reports MIT, but those are repository-level descriptions, not an additional data grant.

Because the repository publishes no code, the dataset is the only substantive artifact. It is therefore ambiguous whether the MIT text is intended to cover the list itself. If the MIT text were held to cover the data, its ordinary terms would permit commercial use, modification and redistribution subject to the copyright/permission notice; DESS does **not** rely on that conclusion in this phase. No legal advice is given and no permission is inferred from repository metadata alone.

**Licensing outcome: `PENDING_REVIEW`.** Castle must not be imported or redistributed until the publisher clarifies that the data artifact is covered, or supplies a separate data license. The unresolved scope is a material blocker independent of the technical quality of the list.

### 12.5 Castle — snapshot identity and observed freshness

| Property | Verified value |
|---|---|
| Retrieval time | `2026-11-21T15:00:20Z` |
| Bytes | 12,438 |
| SHA-256 | `e5992920dde751a31e397c9fe645e5069b95935f3f70f3a2026cb11ce2b1a46f` |
| Parsed entries | 1,000 |
| Unique canonical hostnames | 1,000 |
| Duplicate entries | 0 |
| Invalid entries | 0 |
| Embedded artifact timestamp | None |
| Last commit | `2026-11-21T06:01:07Z` (`2026-11-21: 172 new domains detected`) |
| First commit | `2026-05-11T11:40:28+02:00` |
| Commit count | 195 |
| Calendar days with a commit | 190 of 195 |
| Missed calendar days | 2026-07-26, 2026-07-27, 2026-09-18, 2026-10-28, 2026-10-29 |
| Observed inter-commit gaps | median 24.00 h; maximum 72.01 h (two occurrences); one 48 h gap; one 30.1 h gap |
| Snapshots containing the list | 194 (the first commit predates the list) |
| Daily set changes | median 159 added / 159 removed; range 17–620; latest 172 added / 172 removed |
| Fixed size | exactly 1,000 entries at every snapshot |

The list is regenerated and committed daily in normal operation, but daily commits do **not** mean every entry was reassessed daily. The artifact carries no per-domain timestamp, no generation timestamp and no revision identifier; the commit time is the only publication time. The set change is measured by exact hostname difference. The latest textual diff is large (879 insertions / 879 deletions) because ranking reorders lines even though the actual set difference is 172 additions / 172 removals. A consumer cannot distinguish a re-ranked entry from a re-observed entry.

Five missed days and two 72-hour gaps are observable. There is no documented missed-update policy, no freshness SLA and no alerting evidence. A consumer can detect removal only by comparing snapshots; the reason and exact time of removal are not published.

### 12.6 Castle — per-domain provenance and false-positive correction

The public artifact is a final aggregate. It contains **no** per-domain:

- first-seen timestamp;
- last-seen timestamp;
- reason for inclusion;
- source or evidence record;
- observation count, abuse count or ranking score;
- removal reason or removal time;
- publisher contact or review state.

No richer public offline artifact or API record was found. The README's link to Castle's commercial API is not a public per-domain evidence trail; it does not make an individual listing independently auditable. An individual domain's presence can be observed and its disappearance can be detected by snapshot comparison, but the claim itself cannot be traced to a scraping event, DNS observation, abuse event or human review.

False-positive handling is undocumented. Issues are enabled but the repository had **0 issues** at retrieval, and the README contains no false-positive reporting procedure, no removal timeline, no review SLA and no correction contact. The README explicitly says the list is "not a blocking recommendation" and that disposable-email use is not always malicious, which is a responsible warning but not a correction process. DESS cannot determine whether a removed domain was a false positive, a provider shutdown, a ranking change or a data error.

**Consequence:** Castle cannot supply domain-level evidence independence. It can supply a publisher-diverse candidate list, but not a per-domain confirmation record.

### 12.7 Source A relationship and direction

Source A (`DESS-SRC-001`, `disposable/disposable-email-domains`) is an aggregator whose `domains_source_map.txt` contains explicit `source:domain` pairs. The recovered 2026-11-15 map contains exactly **1,000** pairs attributed to:

`https://raw.githubusercontent.com/castle/disposable-email-domains/master/disposable-email-domains.txt`

Of those 1,000 Castle-attributed domains, **993** are present in the historical Source A `domains.txt`. The current Source A map contains **1,012** Castle-attributed pairs. The Castle repository itself contains no reference to Source A; its only external references are Castle's own properties. The direction is therefore:

**Castle publishes its own list → Source A consumes Castle.** Source A depends on Castle for the entries it inherits; Castle does not depend on Source A.

Measured exact-hostname overlap:

| Comparison | Intersection | Share of Castle | Share of other |
|---|---:|---:|---:|
| Current Castle ∩ historical Source A (2026-11-15, 108,547 entries) | 943 | 94.3% | 0.87% |
| Current Castle ∩ current Source A (108,875 entries) | 979 | 97.9% | 0.90% |

Of the 1,000 historical Castle-attributed domains, 652 remain in the current Castle list, reflecting the list's high turnover. The 94.3% historical overlap is expected because Source A directly consumes Castle; it is **not** independent confirmation. If Source A is ever reconsidered for ingestion, its Castle-attributed pairs must be filtered and must not count as a second confirmation alongside Castle. Source A also aggregates FakeFilter and Source C lineages, so ingesting Source A would add inherited evidence from multiple existing identities, not a new independent source. Source A is not added to ingestion in this phase.

### 12.8 Measured intersections with FakeFilter and Source C

Both comparison artifacts are byte-identical to the Phase 6B snapshots. Exact canonical hostname intersections:

| Comparison | Intersection | Share of left | Share of right |
|---|---:|---:|---:|
| Castle ∩ FakeFilter (4,786 hosts) | 415 | 41.5% of Castle | 8.67% of FakeFilter |
| Castle ∩ Source C (10,400 entries) | 509 | 50.9% of Castle | 4.89% of Source C |
| Castle ∩ (FakeFilter ∪ Source C) (13,569 hosts) | 624 | 62.4% of Castle | 4.60% of the union |
| Castle ∩ FakeFilter ∩ Source C | 300 | 30.0% of Castle | — |
| Castle-only outside both | 376 | 37.6% of Castle | — |
| FakeFilter ∩ Source C (existing Phase 6D context) | 1,617 | 33.79% of FakeFilter | 15.55% of Source C |

Interpretation:

- **Overlap is not lineage proof.** A genuinely independent source can discover the same popular disposable domains. Castle's 376 domains outside both existing feeds are novel breadth, not confirmation.
- **Low overlap is not independence proof.** The 41.5% and 50.9% overlaps are compatible with independent discovery, shared ecosystem pressure, or an undisclosed common upstream. Public evidence cannot distinguish these.
- **Source A overlap is directionally explained.** Castle does not import Source A; Source A imports Castle. The 94.3% figure must never be presented as Castle independently confirming Source A.
- **The 300-domain triple core** is consistent with well-known disposable providers and does not create three confirmations. The conservative pairwise assessment against FakeFilter and Source C is `POTENTIAL_CORRELATION`, not `SHARED_LINEAGE` (no direct reuse is demonstrated) and not `INDEPENDENT` (domain-level evidence is absent).

### 12.9 Castle — publisher, method and per-domain independence

| Level | Finding | Assessment |
|---|---|---|
| Publisher | Castle is a distinct, verified organization; no shared ownership, transfer or mirror relationship with FakeFilter or Source C was identified (maintainer overlap not exhaustively audited) | Publisher-level independence is **supported** |
| Collection method | The README/blog describe scraping, DNS analysis and abuse telemetry, but no pipeline, code, workflow, source manifest, logs or methodology detail is public | `INDEPENDENCE_DECLARED_NOT_VERIFIABLE` |
| Per-domain evidence | No first/last-seen, reason, source, evidence record or ranking input is published; the list is a final aggregate | `UNKNOWN` (not established) |
| Pairwise vs FakeFilter | 41.5% of Castle overlaps; distinct publisher; no direct reuse demonstrated; shared collection cannot be excluded | `POTENTIAL_CORRELATION` |
| Pairwise vs Source C | 50.9% of Castle overlaps; distinct publisher; no direct reuse demonstrated; shared collection cannot be excluded | `POTENTIAL_CORRELATION` |
| Pairwise vs Source A | Source A's map directly consumes Castle; direction Source A → Castle | `SHARED_LINEAGE` for inherited entries |
| Overall candidate assessment | Publisher distinct, method declared but unverifiable, per-domain evidence absent | `INDEPENDENCE_DECLARED_NOT_VERIFIABLE` |

Publisher-level independence is real but insufficient. DESS cannot promote Castle to `VERIFIED_INDEPENDENT` merely because Castle says it does not aggregate public lists; that claim is exactly the part the public record cannot establish. Castle can at most diversify the candidate pool and provide a publisher-diverse list for DESS-owned verification. It cannot, on current evidence, corroborate FakeFilter or Source C at the domain level.

### 12.10 Alternative candidates

The three named comparators and four additional actively maintained repositories were inspected. Counts and hashes are of the cloned or downloaded HEADs in the same audit window; they are not production snapshots. None is ingested, and none changes the production registry.

#### 12.10.1 Validemailchecker — `Validemailchecker/disposable-email-domains`

- Artifact: `data/domains.txt`, 3,683,495 bytes, 231,513 domains, SHA-256 `822da829617f7f1426389d92fab918d86d419ce871a268a3cba1191607a5d6a0`; sorted, lowercased, one per line, no timestamps or source fields.
- License: MIT text, copyright 2026 Valid Email Checker. The repository's `THIRD_PARTY_NOTICES.md` states that the bulk is curated plus a nightly production-traffic harvest, augmented from public community lists, and names Source C/martenson (CC0), ivolo (MIT), mailchecker (MIT) and wesbos (MIT).
- Maintenance: daily GitHub Action at 03:30 UTC pulls the canonical list from `validemailchecker.com`; the repository does not contain the generation pipeline. Latest cloned commit 2026-11-21T11:33:56Z.
- Provenance: no per-domain source, timestamp, reason or evidence record. The production-harvest claim is not publicly verifiable, and inherited entries cannot be separated from internally observed entries.
- Independence: `SHARED_LINEAGE` — the publisher explicitly discloses Source C/martenson and other public-list inputs. The production-traffic claim might represent a distinct method, but it cannot be isolated per domain.
- Qualification: `PENDING_REVIEW`. The compilation is MIT-licensed, but the upstream licensing/attribution chain and the lack of per-domain provenance are material. It is not an independent corroboration source.

#### 12.10.2 Groundcat — `groundcat/disposable-email-domain-list`

- Artifact: `domains.txt`, 462,373 bytes, 25,378 domains, SHA-256 `cca8b3dbf5e9ad1e5f0fa9bc84f51a03e8cca4d44541309c1285ab84be839ddc`; `domains.json` also published.
- License: MIT text, copyright 2019 yzyjim.
- Maintenance: weekly Monday GitHub Action (plus manual dispatch); latest cloned commit 2026-11-16T14:44:16Z.
- Source model: `config/sources.txt` directly lists ivolo index/wildcard, martenson (the former Source C repository), GeroldSetz, mailchecker, Source C canonical and Source A `domains.txt`. The updater aggregates, normalizes, allowlists and performs MX validation across public resolvers.
- Provenance: flat output with no per-domain source attribution. MX validation establishes mail infrastructure, not disposable-email behavior; inactive domains are cached and skipped.
- Independence: `SHARED_LINEAGE` — it directly aggregates Source A and Source C.
- Qualification: `REJECTED`. It is a derived aggregator with no distinct per-domain evidence; its MX filter is an infrastructure check, not a disposability confirmation.

#### 12.10.3 Doodad Labs — `doodad-labs/disposable-email-domains`

- Artifact: `data/domains.txt`, 4,943,682 bytes, 291,761 domain lines (291,773 physical lines including the header), SHA-256 `2ebd35f6549b80208a55f47a2045a2564d6046d05e3de6cd22eaf06b32566136`; header says generated 2026-11-21T09:13:49Z.
- License: GPL-3.0 full text. No separate data license and no explicit dataset exception were found.
- Maintenance: hourly aggregation workflow; latest cloned commit 2026-11-21T09:13:57Z.
- Source model: the data header directly lists Source A, Source C, FakeFilter, wesbos, stopforumspam, deviceandbrowserinfo, Propaganistas and TempEmailDomainMXRecords. The README also claims internal discovery and community contributions. A manual `domain_whitelist.txt` / `tld_whitelist.txt` process exists for false positives.
- Provenance: no per-domain source, timestamp, reason or evidence record; the aggregate cannot be decomposed.
- Independence: `SHARED_LINEAGE` — it directly consumes Source A, Source C and FakeFilter.
- Qualification: `REJECTED`. GPL-3.0 obligations for a redistributed dataset are unresolved and require explicit legal review; independent evidence is absent; the list is a superset aggregator. No assumption of GPL compatibility with DESS distribution is made.

#### 12.10.4 Additional bounded checks (four repositories)

| Candidate | Artifact / maintenance | Source model | Independence | Qualification |
|---|---|---|---|---|
| `amieiro/disposable-email-domains` | `denyDomains.txt` 232,353 domains; generated every 15 minutes; latest 2026-11-21T07:55:35Z | Command source list includes Castle, Source A, Source C, martenson, kslr, mailchecker, wesbos, throwaway.cloud and others | `SHARED_LINEAGE` | `REJECTED` — no standalone LICENSE file (README claims MIT); direct multi-list aggregator; no per-domain provenance |
| `kslr/disposable-email-domains` | `list.txt` 148,500 domains / 2,393,368 bytes / SHA-256 `dbd99ea337f0c2593f22a3257901acc522305808a364c2b3bd41ef3c45c25146`; daily 01:00 UTC | `sync.sh` merges stopforumspam toxic domains and `andreis/disposable-email-domains`, then allowlists | `POTENTIAL_CORRELATION` (public-list aggregator; no direct DESS-source lineage demonstrated) | `REJECTED` — no per-domain attribution, general spam feed is not disposable-specific, no distinct evidence |
| `microlinkhq/free-email-domains` | `domains.json` 37,446 entries / 821,070 bytes / SHA-256 `d6d7f7132d00b8881e2cefe953edda91b97b9a3017ff0851e7ca73dbc28d2018`; daily | `scripts/sources.mjs` directly lists Castle, Source C, Groundcat, FakeFilter, unkn0w and HubSpot | `SHARED_LINEAGE` | `REJECTED` — direct aggregator of Castle and the existing feeds |
| `Propaganistas/Laravel-Disposable-Email` | `domains.json` 98,626 entries / 1,817,546 bytes / SHA-256 `b4e607339581a69216e9f613609c2e89b53817416e960fd185e70f9dc7998b6e`; latest 2026-11-01T03:03:18Z | Default source is Source A `domains.json` | `SHARED_LINEAGE` | `REJECTED` — Source A-only lineage; no standalone repository `LICENSE` file observed (composer metadata says MIT) |

The bounded GitHub repository search returned 65 repositories with `disposable-email-domains` in the name and 324 with related descriptions. Only these four additional candidates were inspected in depth; the search was stopped there. No additional actively maintained source with explicit data licensing, a genuinely separate collection method and per-domain provenance was found. This is a bounded search result, not a claim that no such source exists anywhere.

### 12.11 Final qualification outcomes

| Candidate | Publisher | Data license | Per-domain provenance | Independence assessment | Qualification |
|---|---|---|---|---|---|
| Castle | Castle (verified, distinct) | MIT text ambiguous for the dataset | None | `INDEPENDENCE_DECLARED_NOT_VERIFIABLE` | `PENDING_REVIEW` |
| Validemailchecker | Valid Email Checker | MIT compilation; upstream chain acknowledged but not fully cleared | None | `SHARED_LINEAGE` | `PENDING_REVIEW` |
| Groundcat | groundcat | MIT | None (MX validation only) | `SHARED_LINEAGE` | `REJECTED` |
| Doodad Labs | Doodad Labs | GPL-3.0 | None | `SHARED_LINEAGE` | `REJECTED` |
| amieiro | amieiro | No standalone license file (README claims MIT) | None | `SHARED_LINEAGE` | `REJECTED` |
| kslr | kslr | MIT | None | `POTENTIAL_CORRELATION` | `REJECTED` |
| microlinkhq | Microlink | MIT | None | `SHARED_LINEAGE` | `REJECTED` |
| Propaganistas | Propaganistas | Composer MIT; no standalone repository license file observed | None | `SHARED_LINEAGE` | `REJECTED` |

`REJECTED` here means not suitable for the DESS source set on the recorded licensing, lineage, provenance or quality grounds; it is not a claim that the dataset is malicious or unusable in other contexts. `PENDING_REVIEW` means the source is not approved for ingestion and no data may be imported or redistributed.

### 12.12 Recommended future source set

| Bucket | Sources | Rationale and permitted use |
|---|---|---|
| Primary ingestion candidate | FakeFilter (`DESS-SRC-002`) — existing | Strongest public provenance: per-host first/last-seen, explicit provider attribution, BSD-3, verified cadence. Remains the only primary feed. |
| Supporting sources | Source C (`DESS-SRC-003`) — existing | Broad coverage, CC0, no per-entry timestamps; supporting-only and never independent confirmation. |
| Independent corroboration candidates | **None currently qualified** | Castle is publisher-distinct but `PENDING_REVIEW` and only `INDEPENDENCE_DECLARED_NOT_VERIFIABLE`; it cannot corroborate a domain claim. Validemailchecker has disclosed shared lineage and unresolved upstream licensing. |
| Deferred candidates | Castle, Validemailchecker | Castle: await a clear data grant and, ideally, per-domain evidence or a public correction process. Validemailchecker: await upstream licensing/attribution review and a separable internal-evidence trail. |
| Rejected candidates | Groundcat, Doodad Labs, amieiro, kslr, microlinkhq, Propaganistas | Derived aggregators, missing or unresolved licensing, no per-domain provenance, or no distinct evidence. |
| Not added | Source A (`DESS-SRC-001`) | Still qualified as an aggregator in Phase 6A, but not ingested; its Castle/FakeFilter/Source C entries are inherited lineage, and its unlicensed upstream share remains unresolved. |

**Combination rules.** FakeFilter + Source C + Castle does **not** equal three confirmations. FakeFilter↔Source C is `POTENTIAL_CORRELATION`; Castle↔FakeFilter and Castle↔Source C are also `POTENTIAL_CORRELATION`; Castle↔Source A inherited entries are `SHARED_LINEAGE`. At most, the current set offers one primary feed, one supporting feed and one publisher-diverse but unverifiable candidate. Genuine independent domain-level corroboration would require a source with a verifiable distinct collection method and separable per-domain evidence, or a DESS-owned observation that actually bears on disposability. DESS's current `verify:intel` observations establish mail infrastructure, not disposability, so they do not fill that gap.

**What Castle can and cannot establish.** Castle can add up to 376 domains absent from both FakeFilter and Source C and can supply a publisher-diverse candidate queue for DESS-owned verification. It cannot prove a domain is disposable, cannot confirm FakeFilter or Source C, cannot establish independent per-domain evidence, and cannot support permanent classification. If Castle's data license is clarified, the most it should be considered for is controlled supporting ingestion or candidate generation — not independent corroboration.

### 12.13 Remaining concerns and limitations

- Castle's data-license scope is unresolved; MIT text covers "Software" and documentation, not explicitly the dataset. `PENDING_REVIEW` is the binding outcome.
- Castle's methodology is a publisher assertion. There is no public pipeline, source manifest, telemetry record, per-domain timestamp, reason or evidence trail, so collection-method independence cannot be established.
- The list is a fixed 1,000-entry ranked aggregate with high daily churn; daily commits do not prove daily reassessment of every domain. Five missed days and two 72-hour gaps were observed.
- False-positive handling, removal timelines and correction evidence are undocumented; the repository has issues enabled but zero issues and no published process.
- High overlap with Source A is explained by Source A consuming Castle and must not be counted as independent confirmation. Any future Source A ingestion must filter Castle-attributed pairs and the other inherited lineages.
- The 94.3% Source A overlap and 41.5%/50.9% FakeFilter/Source C overlaps are descriptive measurements, not lineage proofs. Pairwise independence remains `POTENTIAL_CORRELATION`.
- No production source-ledger database exists on this host; the comparison relies on re-retrieved artifacts that match the Phase 6B snapshot hashes exactly. The missing live ledger is a limitation of this audit environment.
- Alternative repositories were assessed at their cloned HEADs, not as pinned production snapshots; counts and hashes will drift. Their licenses and upstream chains were reviewed only to the extent needed for qualification, not as legal advice.
- Doodad's GPL-3.0 dataset obligations and the various MIT/CC0 upstream chains require explicit legal review before any redistribution; no compatibility is assumed.
- No feed was ingested, no source ID was added to the registry, no snapshot or evidence was modified, no classification/enforcement path was changed, and no application tests were run. This phase is documentation-only. OD-02 and OD-03 remain **OPEN**; permanent automatic classification remains **DISABLED**.

## 13. Phase 6F — operator-supplied candidate domain/email input, seed safety and MaxMind separation (2026-11-22)

### 13.1 Purpose and boundary

Phase 6F adds a local, operator-selected candidate input path for domains and
email addresses. It exists so an operator can ask DESS to inspect domains
without turning an arbitrary file into permanent enforcement data or a
qualified source.

The origin marker is exactly:

```text
OPERATOR_PROVIDED_CANDIDATE_INPUT
```

This is **not** a `DESS-SRC-*` source identity. No source snapshot, source
evidence, provider attribution, lineage claim or source confirmation is
created. The Phase 6B Source C snapshot remains the authoritative imported
Source C evidence and is unchanged.

The three data categories are deliberately separate:

| Category | Location | Semantics |
|---|---|---|
| Curated bootstrap seeds | `src/core/data/seed-domains.txt` | Only explicitly curated domains for the existing `blocked_domains` seed mechanism. Comments-only in the shipped repository (OD-03 open). |
| Operator candidate input | `data/operator-inputs/domains-emails.txt` | Git-ignored local file; parsed into assessment candidates only. Never auto-promoted to blocks, allowlists, restrictions or evidence. |
| MaxMind ASN database | `data/maxmind/GeoLite2-ASN.mmdb` | Independent operator-provided binary database consumed only by the existing offline ASN lookup. Not text, not seed data, not build output. |

### 13.2 Supported input formats

Format detection is content/structure based, never extension based.

| Form | Accepted shape |
|---|---|
| Plain text | One domain, email address or mixed value per line. |
| `.conf` / `.txt` / `.list` | Same as plain text, including UTF-8 BOM, LF/CRLF/CR, surrounding whitespace, blank lines and whole-line `#` comments. |
| Delimited text | Unambiguous comma-, semicolon- or tab-separated records. Mixed delimiters are rejected as ambiguous. |
| CSV | Header containing `domain`, `email`, or a single `value` column; quoted fields are handled. Mixed, duplicate, unknown or `value`+other headers are rejected. |
| JSON | Array of strings; `{"domains":[...]}`; `{"emails":[...]}`; both keys together; or an array of objects with `domain` and/or `email` string properties. |

HTML/XML, archives, executables, images, PDFs, MMDB/MaxMind binaries, NUL
bytes, invalid UTF-8 and unknown structured JSON are rejected with a
controlled fatal error (`UNSUPPORTED_INPUT_FORMAT`, `BINARY_INPUT`,
`INVALID_JSON`, `INVALID_CSV`, `UNSUPPORTED_HEADER`, or `INVALID_UTF8`).
A malformed row never crashes the parser.

### 13.3 Domain behavior

Domain records are validated and canonicalized by the existing
`validateSourceHostname()` implementation (trim → lowercase → native IDNA →
RFC label/length checks → PSL registrable domain). The canonical hostname is
the exact operator-listed hostname, normalized:

- subdomains are preserved (`mail.example.co.uk` stays `mail.example.co.uk`);
- no parent/child/sibling widening and no collapse to the registrable root;
- IPv4/IPv6 literals, URLs, wildcard patterns, public suffixes, bare TLDs and
  malformed hostnames are rejected;
- case and IDN variants deduplicate to one candidate.

The parser does not invent provenance. Each candidate carries the operator
origin and a flag indicating whether an email record contributed the exact
hostname.

### 13.4 Email behavior

Email records reuse the existing `normalizeEmail()` utility. Only the exact
canonical hostname is retained as an infrastructure-assessment candidate:

- the local part is discarded immediately;
- only a one-way SHA-256 hash is used transiently for exact duplicate
  detection; it is never returned, logged or persisted;
- the original email address is never reported, logged or persisted;
- 100 addresses from the same domain produce **one** candidate for that
  batch;
- the email-derived hostname is **not** marked disposable, blocked, valid or
  deliverable. It only means DESS may inspect that domain's infrastructure.

### 13.5 Limits and diagnostics

| Bound | Value | Enforcement |
|---|---:|---|
| Maximum file size | 64 MiB | `stat` check before reading; parser re-checks before decode. |
| Maximum record/field length | 4 KiB | Checked per record; oversized records are counted/rejected, never truncated. |
| Maximum parsed records | 1,000,000 | Checked during parsing; exceeding it returns `TOO_MANY_RECORDS`. |
| Default assessment batch | 25 | Existing Phase 6C default. |
| Maximum assessment batch | 500 | Existing Phase 6C bound. |

Diagnostics contain only a 1-based record number, a source line when
available, and a stable error code. Raw rejected values and email local parts
are never included. Statistics report totals, valid domains/emails, unique
candidates, duplicates, email-derived hostnames, invalid/unsupported records,
and rejected IP/URL/wildcard/public-suffix counts. Strict mode
(`--strict`) rejects the entire input when any record is invalid.

Empty, comment-only and all-invalid inputs are **never** represented as a
valid empty candidate list and never start DNS, SMTP or database work.

### 13.6 Operator CLI

```bash
# Safe default: parse, normalize, deduplicate and print statistics only.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt

# Explicit execution through the existing Phase 6C assessment engine.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt --execute

# Repeatable deterministic batch with JSON output.
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt \
  --offset 25 --limit 25 --json

# Strict parse and explicit SMTP opt-in (requires a valid HELO identity).
npm run verify:intel -- --input-file data/operator-inputs/domains-emails.txt \
  --strict --execute --smtp-probe --helo verify.example.com
```

Input mode defaults to dry-run. `--execute` is required for assessment.
Dry-run performs no DNS, no SMTP and no database open/write. Execution uses
the existing `DnsIntel`, optional `SmtpProber`, bounded concurrency and
append-only `domain_assessments` persistence. `--offset`/`--limit` select a
deterministic batch; total unique candidates, selected size, offset, limit
and remaining count are reported. SMTP remains disabled unless
`--smtp-probe`, a valid `--helo` **and** `--execute` are all present.

### 13.7 Separation from permanent seeds and source evidence

- Operator input can never directly populate `blocked_domains`,
  `blocked_mx_hosts`, `blocked_mx_ips`, `allowed_domains` or temporary
  restrictions.
- Seed loading is a separate, stricter path: it accepts only valid exact
  hostnames, rejects emails without extracting their domains, rejects
  URLs/IPs/wildcards/public suffixes/malformed hostnames, handles BOM/line
  endings/comments, deduplicates and uses `INSERT OR IGNORE`. An empty or
  changed seed file can never delete existing permanent seeds, and seeding
  remains idempotent.
- Operator assessment rows use `sourceIds =
  ["OPERATOR_PROVIDED_CANDIDATE_INPUT"]`, empty `sourceSnapshotIds`, empty
  `sourceRefs` and `lineageState = "UNKNOWN"`. The store rejects fake
  snapshots, fake refs, mixed source identities and invented lineage.
- No source snapshot, source evidence row, reconciliation result, score,
  velocity observation, restriction, allowlist entry or verification outcome
  is created or changed. `CONFIRMED_DISPOSABLE` remains unreachable.

### 13.8 MaxMind ASN database distinction

MaxMind GeoLite2-ASN is an independent binary ASN database governed by
MaxMind's account/licensing process. It is not a disposable-domain list, not
an email list and not seed data.

- Expected path: `data/maxmind/GeoLite2-ASN.mmdb`.
- The existing `EmailShield` option `asnDbPath` overrides it; `DnsIntel`
  consumes it as `mmdbPath` and opens it lazily once per engine.
- A missing/unreadable/corrupt database is non-fatal: DNS continues, ASN
  evidence is unavailable and values stay null.
- No downloader, license keys or automatic refresh is added.
- `*.mmdb` and `data/maxmind/*` are Git-ignored; `.mmdb` was removed from the
  build-asset copier, so no MMDB is copied into `dist/`.
- MMDB/binary content is explicitly rejected as operator candidate input.

### 13.9 Privacy and local-file handling

The operator input file is read locally, never renamed or deleted, and never
committed. Only documentation and a harmless template are tracked. Email
local parts are not retained in memory beyond normalization, are not included
in statistics, diagnostics, JSON output or database rows, and no cleartext
email is persisted. The supplied 10,400-domain list was preserved byte-for-byte
outside the repository and in the Git-ignored operator-input location before
any code change.

### 13.10 Residual limitations

- Parsing is format-assisted, not a universal data importer; ambiguous
  delimiters/headers are rejected rather than guessed.
- Public-suffix/IDNA behavior depends on the bundled `tldts` PSL and Node IDNA.
- A command-line batch is point-in-time; later batches can reassess the same
  hostname and append new assessment rows by design.
- Operator input is not evidence of disposability and cannot corroborate a
  source claim.
- The local list may contain stale or unauthorized data; the operator is
  responsible for having the right to use it. DESS does not redistribute it.
- OD-02 and OD-03 remain **OPEN**. OD-12, EX-16 and the immutable blueprint
  are untouched. Permanent automatic classification remains **DISABLED**.

## 14. Phase 6G — live exact-hostname precheck during email verification (2026-11-22)

### 14.1 Purpose and boundary

Phase 6G connects the persisted Phase 6B evidence ledger to the existing
Phase-B investigation. Ordinary verification now asks, read-only, whether the
**exact normalized hostname** currently has an eligible source claim. A fresh
current claim can cause the checks that already exist to run; it is never a
classification, block, allow decision or score.

The precheck service lives in `src/core/intel-precheck/` and is composed by
`VerificationPipeline` over the same `LocalStore`. It performs no ingestion,
no startup or scheduled sync, no network/DNS/SMTP activity and no write. Every
check is one bounded indexed exact-hostname lookup plus one freshness read per
eligible source; no result cache exists. An injected `intelPrecheck` seam is
available for tests.

### 14.2 Eligible registry sources

| Source ID | Role | Qualification | Classification support | Enforcement |
|---|---|---|---|---|
| `DESS-SRC-002` | FakeFilter (`PRIMARY_EVIDENCE_FEED`) | `QUALIFIED` | `EVIDENCE_SUPPORT_ONLY` | `INELIGIBLE` |
| `DESS-SRC-003` | Source C (`SUPPORTING_ONLY_FEED`) | `SUPPORTING_ONLY` | `EVIDENCE_SUPPORT_ONLY` | `INELIGIBLE` |

The closed source-ID list and the registry predicate are the only authority.
Operator-provided domains/emails, unknown IDs, mirrors/aggregators and future
descriptors are not live-precheck sources. The pair remains
`POTENTIAL_CORRELATION`: simultaneous listings are not independent
corroboration and add no points.

### 14.3 Matching semantics

Matching is **exact canonical hostname only**, using the same normalization and
`validateSourceHostname` convention as ingestion (full ASCII domain, punycode
for IDNs). There is no root/parent/child/sibling inheritance, no wildcard
matching, no broadening and no fallback to the registrable domain. The
operator's own input can never become a source.

### 14.4 Claim states

A claim is current only when the source has a latest validated and activated
snapshot, the exact hostname has `present_in_current = 1`, that row's
`snapshot_id` matches the active snapshot, and the source's existing 72-hour
freshness state is `FRESH` (age ≤ window). Typed states:

- `CURRENT_FRESH_CLAIM` — all of the above hold;
- `CURRENT_STALE_CLAIM` — current row, source older than the window;
- `DEGRADED_LAST_GOOD_CLAIM` — last-good data exists but the latest sync
  failed, or the current view is inconsistent with the active snapshot;
- `WITHDRAWN_HISTORICAL_CLAIM` — listed in history, absent from the active
  snapshot;
- `NEVER_LISTED` — every eligible source is usable and none lists it;
- `SOURCE_DATA_UNAVAILABLE` — no usable source data or a lookup failure;
- `NO_ELIGIBLE_SOURCE_CLAIM` — the registry exposed no live-eligible source.

Aggregate precedence is fresh > stale > degraded > withdrawn. Missing source
data is never treated as legitimacy; all usable and absent is required for
`NEVER_LISTED`. A inconsistent current row is reported as degraded, never
current.

### 14.5 Pipeline trigger and zero-point rule

Phase-B investigation runs when the preliminary score is at least 70 **or** a
`CURRENT_FRESH_CLAIM` exists. `investigation.trigger` records
`RISK_THRESHOLD`, `CURRENT_INTELLIGENCE_CLAIM`, `BOTH` or `NONE`;
`investigation.smtpAttempted` records whether the existing opt-in prober
actually attempted a session. Stale, degraded and withdrawn claims never
trigger.

The claim adds **zero points** and no signal. Scores, weights, thresholds,
outcome categories, restriction scope/duration/corroboration, permanent lists
and allowlist precedence are unchanged. SMTP stays strictly opt-in: a claim
never enables it, changes port 25, the random `dess_probe_*` recipient,
timeouts, circuit breaker or duplicate-probe deduplication.

### 14.6 Privacy, storage and operator CLI

Typed precheck metadata is internal to `VerificationOutcome.intelPrecheck`
(`null` on short-circuit outcomes) and is never exposed by `/v1/verify`; the
public vocabulary is unchanged and no source ID, claim, evidence, score or
cleartext email leaves the process. No new table, column or migration exists;
the ledger remains the single source of evidence.

Read-only inspection:

```bash
npm run precheck:intel -- --domain example.com
npm run precheck:intel -- --domain example.com --json
npm run precheck:intel -- --db /path/to/dess.sqlite --domain mail.example.com
```

The CLI validates exactly one exact hostname, prints the typed state and
per-source claims, performs no network/DNS/SMTP/sync, writes nothing and exits
2 on usage errors.

### 14.7 Residual limitations

- A listing is a claim/candidate signal, not proof of disposability. It only
  causes the existing investigation to run.
- Freshness is inherited from the Phase 6B 72-hour policy; there is no
  per-hostname freshness or real-time source check.
- `NEVER_LISTED` means only that the eligible persisted snapshots do not list
  the exact hostname; unlisted sources and unscanned hostnames remain unknown.
- Two sources remain potentially correlated, so co-listing is not
  corroboration and still contributes zero points.
- OD-02/OD-03 remain **OPEN**. OD-12/EX-16 and permanent automatic
  classification remain untouched and **DISABLED**.

## 15. Phase 6H — optional daily synchronization, canonical database and overlap locking (2026-11-24)

### 15.1 Purpose and boundary

The earlier phase records that state "no scheduler/timer" describe the posture
of those phases. Phase 6H adds an optional, operator-activated scheduler as
documented here; it does not retroactively change the historical scope of
Phases 6A–6G.

Phase 6H makes the existing Phase 6B refresh **optional and schedulable** and
gives every local component ONE database location. It does not add a source,
evidence semantics, classification authority, enforcement, scoring, velocity
or outcome behavior. The existing importer, registry, parsers, snapshot ledger,
withdrawal rules and 72-hour freshness policy remain authoritative; the new
code only resolves the database, sequences one bounded attempt per source and
prevents overlapping manual/scheduled runs.

Synchronized sources are exactly, in registry order:

| Order | Source ID | Name | Role | Qualification |
|---|---|---|---|---|
| 1 | `DESS-SRC-002` | FakeFilter | `PRIMARY_EVIDENCE_FEED` | `QUALIFIED` |
| 2 | `DESS-SRC-003` | Source C | `SUPPORTING_ONLY_FEED` | `SUPPORTING_ONLY` |

Castle, Source A, FFraud, operator input, mirrors/aggregators and MaxMind are
**not** synchronized. MaxMind GeoLite2-ASN stays manually operator-supplied
(OD-18 remains **OPEN**). No import runs during `EmailShield` construction,
startup, verification, live precheck, reconciliation or an HTTP request.
Imported evidence remains `EVIDENCE_SUPPORT_ONLY` and `INELIGIBLE` for
enforcement; `POTENTIAL_CORRELATION` is unchanged.

### 15.2 ONE canonical database

`src/core/db/database-path.ts` resolves the default from the **project root**
(a bounded upward search for `package.json`), independent of the shell's current
working directory and of whether the code runs from source or `dist`:

```text
<project>/src/core/data/dess.sqlite
```

`LocalStore` uses `DEFAULT_DATABASE_PATH` when no path is supplied. The runtime,
standalone API, `sync:intel`, `verify:intel`, `precheck:intel`,
`reconcile:intel`, status reporting and the scheduled runner therefore share
the same file by default. Explicit `--db`/`databasePath` values remain
authoritative and are resolved to absolute paths. `prepareDatabaseParent()`
creates and validates the selected parent so a wrong path fails with a local
diagnostic instead of silently creating a database elsewhere. The resolved path
is local operational diagnostics only and never appears in the public
verification API. The former ignored `dist/src/core/data/dess.sqlite` is
superseded; it was not migrated, deleted or treated as a second canonical
store.

### 15.3 Daily runner and source order

`src/core/sync/scheduled-sync.ts` calls the existing
`runIntelSourceImport` exactly **once per source per run**, sequentially in
registry order, with no retry or second attempt. FakeFilter is attempted first;
its failure does not prevent Source C, and Source C failure cannot undo
FakeFilter's committed snapshot. `scripts/scheduled-sync-intelligence.ts` is
the one-shot entry point used by systemd and manual testing: it resolves the
canonical path, takes a run-level lock, opens one store, emits structured
events and always closes/releases.

The runner never accepts an empty feed as success. Empty/malformed/oversized
artifacts fail (`EMPTY_FEED` for FakeFilter, `EMPTY` for Source C), leave
history intact and preserve last-good. There is no mass withdrawal on failure.

### 15.4 Statuses, failure isolation and last-good

Per-source results use the closed vocabulary `SUCCEEDED`, `UNCHANGED`,
`FAILED`, `SKIPPED`, `LOCKED` and record source ID, start/end/duration,
snapshot ID, attempted artifact SHA-256/bytes, current entry count, freshness,
sanitized failure code/message, last-good availability/snapshot and warning
codes. The run is successful only when every required source is `SUCCEEDED`,
`UNCHANGED` or `SKIPPED`; any `FAILED`/`LOCKED` source exits non-zero after the
other source has still been attempted.

The existing 72-hour policy is consumed unchanged: failed latest attempt with
last-good data = `DEGRADED`; older than the window = `STALE`; no successful
snapshot = `NEVER_SYNCED`; the boundary is inclusive. A failed attempt never
erases snapshots, never withdraws the whole feed and never replaces last-good.

### 15.5 Overlap locking

`src/core/sync/sync-lock.ts` uses util-linux `flock` (`/usr/bin/flock`, with a
PATH fallback). Lock identity is the absolute database path plus `run` or
`source` + source ID; filenames contain only a truncated SHA-256 hash. The
default directory is `$DESS_SYNC_LOCK_DIR` or
`<tmpdir>/dess-intel-sync-locks`, always outside the repository. Acquisition is
bounded (`--timeout`, default 0 = immediate); `BUSY` is reported as `LOCKED`,
and an unusable facility is a sanitized `LOCK_UNAVAILABLE` failure. The holder
keeps an exclusive lock while `cat` holds stdin; release closes stdin and the
kernel drops the lock. A crashed holder is therefore recovered without PID
heuristics, and a live holder's lock is never deleted.

Scheduled runs take a run-level lock and a per-source lock. Manual
`sync:intel` takes the same per-source locks, so manual/scheduled overlap on
the same source/database cannot interleave while independent sources can still
proceed. No Redis, external lock service, permanent lock file or in-repo state
exists; lock files are inert and may remain.

### 15.6 systemd user units and activation separation

Tracked templates live in `ops/systemd/user/`:

- `dess-intel-sync.service.template` — `Type=oneshot`, absolute
  `WorkingDirectory`, explicit absolute
  `ExecStart=<node> <project>/dist/scripts/scheduled-sync-intelligence.js`,
  no login shell and no credentials, `TimeoutStartSec=15min`;
- `dess-intel-sync.timer.template` — `OnCalendar=daily`, `Persistent=true`,
  `RandomizedDelaySec=20m`, `Unit=dess-intel-sync.service`,
  `WantedBy=timers.target`.

Installed units live outside the repository in `~/.config/systemd/user/`.
`scripts/intel-timer.ts` separates operations:

```bash
npm run timer:intel:install     # write units + daemon-reload; NEVER enable/start
npm run timer:intel:validate    # structural + systemd-analyze verify
npm run timer:intel:status      # read-only installed/enabled/active/next state
npm run timer:intel:enable      # explicit enable --now
npm run timer:intel:disable     # explicit disable --now
npm run timer:intel:uninstall   # best-effort disable; remove only two files
```

`install` does not enable or start the timer, does not enable lingering, does
not install a system-wide unit and writes no credentials. `uninstall` never
removes unrelated units. This phase did **not** install, enable, start or
activate the timer.

### 15.7 Status visibility and operator commands

```bash
npm run sync:intel -- --status          # freshness/last-good/failure/entries
npm run sync:intel -- --status --json   # machine-readable status
npm run sync:intel                      # manual locked refresh (both sources)
npm run sync:intel -- --source sourcec  # manual locked refresh (one source)
npm run sync:intel:run                  # one-shot scheduled runner (both)
```

Status reports last success/attempt, last-good age and hours, snapshot ID and
SHA-256, current entry count, last failure code/time, last-good availability,
role/qualification/classification support/enforcement eligibility and the
unchanged lineage state. `allSourcesAvailable` is operational availability,
not legitimacy. Status works with the same canonical database unless `--db` is
provided.

### 15.8 Logging and privacy

Scheduled/manual runner output is structured JSON events (`run_start`,
`source_result`, `run_end`) with run ID, source ID, timestamps, duration,
result, snapshot/hash, counts, failure code, freshness and last-good retention.
Free-form messages are single-line sanitized and bounded. No secrets, emails,
raw feed content or unbounded repository logs are written; systemd captures
stdout/stderr in the user journal.

### 15.9 Verification and residual limitations

New tests: `tests/database-path.test.ts` (8), `tests/intel-scheduled-sync.test.ts`
(13) and `tests/intel-systemd.test.ts` (9). They prove canonical/cwd-independent
path identity, explicit override precedence, parent validation, registry order,
exactly one attempt per source, bidirectional failure isolation, last-good and
freshness preservation, empty-feed failure, lock busy/stale recovery, unit
policy, install-without-activation separation, tamper rejection, read-only
status and two-file-only uninstall, plus isolation from enforcement, scoring,
velocity, classification and MaxMind (including static import checks and table
counts). Full suite **847/847 across 23 files**
(817 prior unweakened + 30), `tsc --noEmit` clean, production build clean,
`npm ls --depth=0` unchanged (11 packages), secret scan and `git diff --check`
clean, `systemd-analyze verify` passed on rendered units, and the blueprint MD5
remains `ea6d7108586a5bb0e4d6c7928a10fd3e`.

Residual limitations: locks coordinate only processes on the same host and lock
root; `flock` is an external util-linux dependency; the timer needs a running
user systemd manager and is deliberately not enabled by `install`; daily
scheduling follows the user's local timezone and `Persistent=true` catches up
after downtime; one attempt per run means no retry/backoff or alert channel
beyond exit status/journal; feeds can drift or be unavailable; scheduling
grants no classification authority or independent corroboration. OD-02/OD-03/
OD-18 remain **OPEN**, and permanent automatic classification remains
**DISABLED**.

## 16. Phase 6I — resumable bulk candidate-assessment campaigns (2026-11-24)

### 16.1 Purpose and boundary

Phase 6I adds an **operator-invoked orchestration layer** for bulk campaigns
over the existing Phase 6C assessment engine and the Phase 6B/6F candidate
sources. It adds no new intelligence source, no new DNS/SMTP engine, no new
assessment schema, no scheduler, no startup work, no HTTP surface, no
classification authority and no enforcement. The existing source registry,
parsers, snapshot ledger, withdrawal rules, 72-hour source freshness policy,
candidate selection rules and `domain_assessments` semantics remain
authoritative. SMTP is structurally unavailable in bulk campaigns; the existing
Phase 6C command remains the only SMTP entry point.

Campaigns are explicit, bounded and resumable. They freeze a candidate set and
its provenance before any DNS work, then persist per-hostname progress so a
crash, `SIGINT`/`SIGTERM`, or operator pause can be resumed without repeating
completed work.

### 16.2 Frozen candidate provenance

Every campaign records exactly one origin:

| Origin | Candidate source | Frozen provenance | Independence claim |
|---|---|---|---|
| `SOURCE_SNAPSHOT` | Latest validated+activated snapshot of `DESS-SRC-002` (FakeFilter), `DESS-SRC-003` (Source C), or both | Source IDs, per-source role/qualification, snapshot IDs, artifact SHA-256, raw source timestamps, lineage refs | None beyond the existing registry lineage; FakeFilter↔Source C remains `POTENTIAL_CORRELATION` |
| `OPERATOR_INPUT` | Phase 6F operator file | `OPERATOR_PROVIDED_CANDIDATE_INPUT` only, exact-byte file SHA-256, zero snapshots, zero source refs, `lineageState='UNKNOWN'` | Operator input is **not** an independent intelligence source; it is a candidate list, not disposability evidence |

Selections copy candidate provenance verbatim. The campaign store rejects
invented snapshot IDs, source refs, mixed origins and fabricated lineage. The
campaign never promotes an operator candidate into source evidence, a
blocklist, an allowlist, an MX restriction, a score, a restriction or a
classification.

Source C (`DESS-SRC-003`) is the **default** feed because it carries the
existing 10,400-domain dataset; FakeFilter remains an explicit choice, and
`--source all` creates a union campaign. Source selection reads only the latest
validated+activated snapshot and current-view rows, so withdrawn historical
entries are not silently reintroduced. `--all` above the hard campaign cap
(`MAX_CAMPAIGN_ITEMS = 1,000,000`) is rejected rather than truncated.

Deduplication is by **exact canonical hostname only**. Subdomains are never
collapsed into a parent, parents are never inferred from children, and email
local parts are never stored. Operator email records contribute only their
exact hostname; the local part is discarded before the candidate set is built.

### 16.3 Persistent campaign records

Two forward-only tables were added to `src/core/db/schema.sql`:

- `assessment_campaigns` — frozen origin, source/snapshot identity, selection
  limit/availability/truncation, operator exact-byte SHA-256, force-reassess
  flag, status, retry generation, timestamps, failure code and counts.
- `assessment_campaign_items` — one row per frozen exact hostname with source
  provenance, status (`PENDING`, `IN_PROGRESS`, `COMPLETED`, `FAILED`,
  `SKIPPED_FRESH`), attempts, correlation ID, assessment ID, failure code,
  timestamps and expiring claim/lease fields.

`domain_assessments` remains append-only and unchanged. Campaign creation
commits the campaign plus every item in **one transaction before any DNS
work**; later source syncs or operator-file edits cannot change the frozen set.
The runner captures the assessment result in memory and commits the append-only
assessment row plus the item checkpoint in **one SQLite transaction** using the
claim's correlation ID, closing the crash window where an assessment could be
persisted without its checkpoint. Identical replay is idempotent. No database
transaction is open during DNS.

### 16.4 Freshness reuse

Before assessment, the runner reuses the latest **successful** persisted
assessment when it is no more than 24 hours old. The item becomes
`SKIPPED_FRESH` and retains the exact assessment ID; the store verifies that
the supplied ID is still the latest successful assessment at skip time. A
failed latest attempt is **never** fresh, even when an older success exists.
Reuse is an operational work-avoidance rule, not a classification claim.
`--force-reassess` disables reuse for a **new** campaign and is not a
mid-campaign resume override.

### 16.5 Retry and interruption policy

Item attempts are bounded (`DEFAULT_CAMPAIGN_ITEM_MAX_ATTEMPTS = 3`) and
exhausted items terminate as `FAILED` with `ATTEMPTS_EXHAUSTED`. There are no
automatic retries. `--retry-failed` is explicit, requires `--resume`, resets
only `FAILED` items, increments a bounded retry generation
(`MAX_CAMPAIGN_RETRY_GENERATIONS = 3`) and never repeats `COMPLETED` or
`SKIPPED_FRESH` work. Stale/expired leases are recoverable; a crash does not
strand an item permanently.

On `SIGINT`/`SIGTERM`, the runner stops scheduling new candidates, lets active
work finish and persist, marks the campaign `PAUSED`, and exits with the
documented code **130**. Resume uses the frozen campaign and does not duplicate
already-persisted items.

### 16.6 Runner and concurrency

Defaults: concurrency 2, maximum 4; no SMTP; existing DNS timeouts; progress
persisted after every completion. Claims use expiring leases (default 10
minutes, maximum 6 hours), and claim/update transactions are short. The
campaign final status is derived from persistent item counts
(`COMPLETED` vs `COMPLETED_WITH_ERRORS`), not in-memory counters. Leases
coordinate workers sharing one SQLite database; there is no multi-host
distributed lock.

### 16.7 CLI

```bash
npm run verify:intel:batch -- --source sourcec          # dry-run preview (default)
npm run verify:intel:batch -- --source sourcec --execute
npm run verify:intel:batch -- --status <campaign-id>
npm run verify:intel:batch -- --resume <campaign-id> --retry-failed --execute
```

Supported options: `--source sourcec|fakefilter|all`, `--input-file`,
`--limit`, `--all`, `--execute`, `--resume <id>`, `--status <id>`,
`--retry-failed`, `--force-reassess`, `--json`, `--db`. Dry-run is the default
and performs no DNS, no SMTP, no campaign creation, no schema application and
no database write. Execution requires `--execute`. `--status` and resume
previews open an existing database read-only and refuse a missing database
instead of creating one. Exit codes: `0` success, `1` completed with failures
or orchestration failure, `2` usage/input/state error, `130` interrupted.

Progress derives from persistent records and reports the campaign ID, origin,
totals, completed/failed/pending/skipped counts, active/expired leases,
elapsed time, retry generation, latest failure code and snapshot IDs. No raw
email address is emitted. A new campaign ID is generated and printed so the
operator can later inspect or resume it.

### 16.8 Isolation

Campaign execution opens the store with `maintenance: false` and
`autoSeedIfEmpty: false`, so it cannot purge verification logs, velocity
observations, blocklists, allowlists, MX restrictions, source
snapshots/evidence, risk/outcomes or classifications as a side effect. Only
`assessment_campaigns`, `assessment_campaign_items` and append-only
`NOT_CLASSIFIED` `domain_assessments` rows are written. Dry-run and status use
a true read-only SQLite connection. No classification state becomes reachable,
and `CONFIRMED_DISPOSABLE` remains unreachable.

### 16.9 Verification and operational limits

Phase 6I added 47 tests across four files: campaign store (20), selection and
freshness (11), runner (6), and CLI integration (10). Full suite
**894/894 across 27 files** (847 prior unweakened), `npx tsc --noEmit` clean,
`git diff --check` clean. The canonical `src/core/data/dess.sqlite` remains
**absent** in this workspace; the legacy `dist/src/core/data/dess.sqlite` was
not migrated or treated as canonical. The blueprint MD5 remains
`ea6d7108586a5bb0e4d6c7928a10fd3e`.

**No real 10,400-domain campaign was run.** A real source campaign requires an
explicit operator sync/import of Source C into the canonical database first.
Freshness reuse is operational only; source evidence is not re-verified by a
campaign; operator input remains non-independent; and scheduling/classification
authority is unchanged. OD-02/OD-03/OD-18 remain **OPEN**, and permanent
automatic classification remains **DISABLED**.

### 16.10 Final integration state

Phase 6I closed with commits 6I.1 `fd6e2d6` (schema and atomic checkpoints),
6I.2 `a72a62f` (frozen selection and freshness), 6I.3 `5fd73c5` (runner),
6I.4 `c0e3e27` (CLI), 6I.5 `3613b79` (documentation), and the final integration
commit. Final verification on the committed tree: **894/894 tests across 27
files**, `npx tsc --noEmit` clean, `git diff --check` clean, blueprint MD5
`ea6d7108586a5bb0e4d6c7928a10fd3e`, canonical database absent, legacy
`dist/src/core/data/dess.sqlite` untouched. Git is local-only on `main` with
the pre-existing `origin`/`origin/main` preserved; nothing was pushed, fetched,
amended, rebased or branch-switched. No real campaign was run, no timer was
installed or activated, and no deployment occurred. OD-02/OD-03/OD-18 remain
**OPEN**, OD-12/EX-16 are unchanged, and permanent classification remains
**DISABLED**.

## 17. Phase 6J — canonical database bootstrap and controlled 25-domain pilot (2026-11-25)

### 17.1 Operational boundary

Phase 6J is an operational integration phase. It used the existing canonical
database resolver, `LocalStore` migrations, Phase 6B importer, manual
`sync:intel` CLI and Phase 6I campaign runner. It added no database, importer,
assessment engine, campaign runner, source, schema, scheduler, SMTP path,
classification or enforcement. The complete Source C set was **not** assessed.
No timer was installed or activated, no deployment occurred, and no commit was
pushed.

### 17.2 Canonical database and legacy continuity

The canonical `src/core/data/dess.sqlite` was absent before Phase 6J. The
legacy ignored `dist/src/core/data/dess.sqlite` was the only existing database:

| Property | Legacy database |
|---|---|
| Size | 4,096 bytes |
| SHA-256 | `97e8d54f8a7255106f66cf1b213c4a4d7b558d21310b1c2bfedc3d0d526dddda` |
| Integrity | `ok` |
| Schema | old 11-table schema; no source/assessment/campaign tables |
| Rows | zero in every present table |

The legacy file was not deleted, migrated, merged, recreated or treated as
canonical, and its hash is unchanged after Phase 6J.

The canonical database was initialized through the existing `LocalStore`
migration path via `npm run sync:intel`. Post-pilot audit:

- Path: `/home/hasan/flux/dess/src/core/data/dess.sqlite`
- Size: 4,595,712 bytes
- SHA-256: `3e6a1e86e7f24745ea7e6520cbe5101626a71aef22b1c8b03266c7f70ed2666e`
- Journal mode: WAL
- Tables/indexes: 16 / 23
- `integrity_check`: `ok`; `quick_check`: `ok`; `foreign_key_check`: empty
- Git-ignored and not committed

The seed file remains comments-only (1,372 bytes, SHA-256
`6ddd3f1fd859d50338a09c5983f1e5cee858ab704065d6b9493309ef40e54103`,
zero non-comment records). `autoSeedIfEmpty` is true by default but the
comments-only file is a documented no-op; `blocked_domains` stayed 0. The
operator input `data/operator-inputs/domains-emails.txt` (150,948 bytes,
SHA-256 `0769abfc092a7ebcf943bc2f804a2fb53dd535134c4adf0501ee98f804f157e3`)
was not loaded or reparsed and remains separate.

### 17.3 Source synchronization and provenance

Each source was synchronized separately, one bounded attempt, no retries, no
scheduler and no source expansion.

| Source | Snapshot | SHA-256 | Bytes | Entries | State |
|---|---|---|---|---:|---|
| `DESS-SRC-002` FakeFilter | `50b2bac1-4701-4eb5-a19e-cc80fce66236` | `82b4f7d99b365c2b9f464b4f435f15443933adfaced4bc1707c4ea2709390a3e` | 639,224 | 4,767 | validated, activated, FRESH |
| `DESS-SRC-003` Source C | `6a0cd01d-4e22-4b67-b93e-569d427b0935` | `00c87dbccd3c77e54d37d6d8e133e97647d98e60f37038c70ad6f9673de3a575` | 151,733 | 10,455 | validated, activated, FRESH |

Retrieval times were `2026-11-25T09:32:56.795Z` and
`2026-11-25T09:33:19.795Z` UTC. FakeFilter's raw source timestamp was
`1795564974` epoch seconds (`2026-11-25T00:02:54Z`); Source C provides none and
DESS fabricated none. Roles and qualifications were preserved:

- FakeFilter: `PRIMARY_EVIDENCE_FEED`, `QUALIFIED`, `EVIDENCE_SUPPORT_ONLY`,
  `INELIGIBLE` for enforcement.
- Source C: `SUPPORTING_ONLY_FEED`, `SUPPORTING_ONLY`,
  `EVIDENCE_SUPPORT_ONLY`, `INELIGIBLE` for enforcement.
- Both: `POTENTIAL_CORRELATION` lineage.

Status reported both sources `FRESH`, `lastGoodAvailable=true`,
`allSourcesAvailable=true`.

### 17.4 Actual Source C candidate count

The current Source C snapshot contains **10,455** current-view exact-host
evidence rows: 9,456 `root_domain` and 999 `exact_host`, 10,455 distinct
canonical hostnames, zero duplicate groups, zero withdrawn rows and zero
inconsistent rows. This is 55 above the historical 10,400-domain list, so the
operational count is reported from SQLite rather than assumed. Selection uses
only the activated snapshot and current rows; no parent/child inheritance or
operator-input reparse was used.

### 17.5 Dry-run

`npm run verify:intel:batch -- --source sourcec --limit 25 --json` selected
exactly 25 candidates from snapshot
`6a0cd01d-4e22-4b67-b93e-569d427b0935`, with 10,430 candidates explicitly not
selected by the bound. All 25 were `neverAssessed`; freshness window
86,400,000 ms; `forceReassess=false`; provenance was `DESS-SRC-003` plus the
snapshot ID and `POTENTIAL_CORRELATION` lineage. The dry-run created no
campaign, assessment, DNS or SMTP work and made no enforcement mutation.

### 17.6 Controlled pilot results

Campaign: `campaign-20261125093450476-7d006c00b9d1`.

| Metric | Result |
|---|---:|
| Total items | 25 |
| Completed | 25 |
| Failed | 0 |
| Skipped fresh | 0 |
| Pending / in-progress | 0 / 0 |
| Active / expired leases | 0 / 0 |
| Attempts per item | 1 |
| Retry generation | 0 |
| Status | `COMPLETED` |
| Wall elapsed | 8,625 ms |
| Campaign-row duration | 8,756 ms |

Assessment durations: min 164 ms, max 804 ms, average 679.8 ms, summed
component time 16,996 ms under concurrency 2. Every item references a distinct
persisted assessment, every `correlation_id` equals its `assessment_id`, every
item joins its assessment, every selected hostname exists once in Source C
current evidence, and all provenance triples match exactly. No duplicate
assessment or duplicate hostname was created.

### 17.7 Descriptive infrastructure observations

These are observations, not disposability classifications:

| Observation | Count |
|---|---:|
| Assessments succeeded | 25 |
| DNS `ok` | 8 |
| DNS `degraded` | 7 |
| DNS `unavailable` | 10 |
| MX present / absent / indeterminate | 12 / 3 / 10 |
| Null MX present / absent / indeterminate | 0 / 15 / 10 |
| A-record fallback | 0 |
| SPF present / absent / indeterminate | 3 / 10 / 12 |
| DMARC present / absent / indeterminate | 1 / 11 / 13 |
| `MAIL_INFRASTRUCTURE_PRESENT` | 12 |
| `PARTIALLY_OBSERVED` | 7 |
| `DNS_UNAVAILABLE` | 10 |
| `NO_CURRENT_MAIL_INFRASTRUCTURE` | 3 |
| SMTP attempted | 0 |
| `NOT_CLASSIFIED` | 25 |

Non-fatal DNS subcomponent diagnostics were recorded on all rows (`dmarc` 24,
`txt` 22, `a` 17, `mx` 13, `primary-mx-ip` 6) and are not assessment failures.

### 17.8 MaxMind runtime result

The operator-supplied `data/maxmind/GeoLite2-ASN.mmdb` (9,072,814 bytes,
SHA-256 `ba7c4964c71b51d28dc23eefd5e4376801bf90472d26f766648aae003af9388e`,
build `2026-11-18T08:15:16Z`) loaded through the existing `DnsIntel`
project-root default, which is the same default used by
`ShieldConfig.asnDbPath`. ASN availability was true on all 25 assessments; 6
produced an ASN number and org, while 19 remained null because no resolvable
primary MX IP was available. No ASN risk registry or fabricated value was
introduced.

### 17.9 Enforcement isolation

The pre-pilot audit baseline and post-pilot state are identical for every
enforcement/verification table: blocked domains 0, allowed domains 0, blocked
MX hosts/IPs 0, temporary restrictions 0, verification logs 0, velocity
observations 0, domain intelligence 0, source snapshots 2 and source evidence
15,222. Only 1 campaign row, 25 campaign items and 25 append-only
`domain_assessments` rows were added. Source snapshot IDs, hashes and current
evidence counts did not change during campaign execution. The legacy database
hash remains `97e8d54f…`.

### 17.10 Outcome and limitations

The controlled 25-domain pilot succeeded. It validated canonical database
creation, both source synchronizations, frozen Source C selection, exact-host
provenance, atomic campaign/checkpoint/assessment persistence, MaxMind loading,
enforcement isolation and resumable campaign records without running the
remaining 10,430 candidates.

Limitations: one 25-domain pilot only; 10 of 25 DNS observations were
unavailable, so infrastructure coverage is partial; Source C's publisher count
may drift; the canonical database is local, mutable and Git-ignored; leases
coordinate same-database workers only; no SMTP, permanent classification,
timer activation, deployment or push occurred. OD-02/OD-03/OD-18 remain
**OPEN**, OD-12/EX-16 are unchanged, and permanent classification remains
**DISABLED**.
