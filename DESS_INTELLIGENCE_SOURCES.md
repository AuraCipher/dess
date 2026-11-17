# DESS Intelligence Source Qualification, Licensing and Provenance Audit (Phase 6A)

**Audit date:** 2026-11-17 (UTC)
**Scope:** source research, license verification, provenance/lineage analysis and documentation ONLY.
**Non-goals (binding for this phase):** no feed ingestion, no `intelligence_sources` rows in the live database, no seed-list content, no scoring or outcome changes, no permanent automatic classification, no network calls in the verification path, no scheduled synchronization, no new dependencies, no API endpoints.

Related records: `DESS_DECISIONS.md` §5.4 (IC-04 protocol), §8.12 item A (CONFIRMED_DISPOSABLE registry seam — prepared, DISABLED), §8.16 (Phase 6A decision record), OD-02, OD-03.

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
