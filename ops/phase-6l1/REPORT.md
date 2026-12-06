# Phase 6L.1 — Controlled Reassessment of Previously Unavailable DNS Observations

**Status:** COMPLETE — executed and verified, not pushed.
**Date:** 2026-12-06
**Scope:** Only the 10 Phase 6J items whose persisted DNS observation was wholly
unavailable because of transient resolver failures. This is **not** the
100-domain pilot.

---

## 1. Frozen manifest

| Field | Value |
|---|---|
| Manifest | `ops/phase-6l1/manifest.json` |
| Manifest SHA-256 | `1a5f7f0a014005817077ffb8f39a74f9a57a39f9f0083452e5248d21d4fcba92` |
| Fingerprint method | SHA-256 over stable JSON (recursively sorted keys, array order preserved) with `manifestSha256` removed |
| Candidate count | **10** |
| Excluded original items | **15** (8 `ok`, 7 `degraded`) |
| Frozen input | `ops/phase-6l1/reassessment-input.txt` |
| Input SHA-256 | `bfe46d6c1b532707f8331f7c559e29f76e7168888f985b1af9feaebac46c7fec` |
| Input bytes / records | 257 / 10 unique domains |

The manifest records, for every candidate: the original campaign ID, original
item position/ID, canonical hostname, previous assessment ID, exact persisted
`ECANCELLED` diagnostics, original observation timestamps, and the canonical
database identity. The fingerprint was independently recomputed after generation
and matched.

**Exclusions:** every original item with a definitive result was excluded — 6
`degraded` items with a valid MX, 1 `degraded` item with definitive NXDOMAIN, and
all 8 `ok` items. No excluded item was reassessed. Full reasons are in
`manifest.json` → `excludedItems`.

---

## 2. Campaign and assessment integrity

| Field | Original campaign | Reassessment campaign |
|---|---|---|
| Campaign ID | `campaign-20261125093450476-7d006c00b9d1` | `campaign-20261206084024284-2d1b188462d3` |
| Origin | `SOURCE_SNAPSHOT` / `DESS-SRC-003` | `OPERATOR_INPUT` |
| Status | `COMPLETED` | `COMPLETED` |
| Items | 25 / 25 completed | 10 / 10 completed |
| Failed / skipped | 0 / 0 | 0 / 0 |
| Attempts | 1 per item | 1 per item |
| Retry generation | 0 | 0 |
| Force reassess | false | false |
| Elapsed | 8,625 ms | 2,465 ms |

The original campaign and all 25 original item/assessment rows were compared
before and after execution and are byte-for-byte identical. The original
campaign remains `COMPLETED`; no historical assessment, evidence row, snapshot,
or timestamp was modified.

- Total campaigns: **2**; total campaign items: **35**; total assessments: **35**.
- All **35** assessments remain `classification_state = NOT_CLASSIFIED`.
- SMTP opt-in/attempted on any assessment: **0**.
- The new campaign stored input SHA-256 `bfe46d6c…`, selected 10 of 10
  available, truncated 0, and used source IDs
  `["OPERATOR_PROVIDED_CANDIDATE_INPUT"]` with zero source snapshots.

---

## 3. Per-domain outcomes

Previous outcome for every candidate: `unavailable`, with MX, A, TXT and DMARC
all `ECANCELLED` (“query timed out or was cancelled”) and no definitive DNS
evidence. “A” lists the persisted domain A answer; “AAAA” was not queried by the
existing assessment engine (see §5).

| # | Domain | Previous assessment | New assessment | Previous DNS | New DNS | MX | A | TXT | DMARC | Recovery | Duration |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `000-webmail.myhome-server.de` | `4ad5781a-cc46-4300-9cd2-c1a001a2861b` | `2ca3e9fd-8589-42a9-a3da-5305d69b56b4` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 420 ms |
| 2 | `000000000000000000.dynv6.net` | `ceaa1798-d377-40ca-bc83-465ade9c20d4` | `7c7f1fc0-5a38-4daf-a621-5c5d7d76689e` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 432 ms |
| 3 | `000webmail.ddnss.de` | `7e73a900-a929-4bf2-850a-2e606941279b` | `936b1076-c46f-46f9-864a-cdd3f701b01a` | unavailable (4× ECANCELLED) | ok | valid | `15.204.230.53` | absent (ENODATA) | absent (ENOTFOUND) | FULLY_RECOVERED | 407 ms |
| 4 | `000webmail.ddnss.org` | `fb53b15d-7436-4599-b15b-70c8e911fbea` | `4c7a4ff3-b74c-4184-8dcd-42315f3c7732` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 459 ms |
| 5 | `000webmail.dyn-ip24.de` | `847a70d9-8e1e-4d47-ac60-fcb8b11a6e0b` | `096add83-f3c7-4f2c-a764-1f126bb1ff09` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 414 ms |
| 6 | `000webmail.dyn.ddnss.de` | `c62f1874-6be1-4480-8834-a999e93191ee` | `12373ceb-2149-45c7-9746-490618f93d58` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 391 ms |
| 7 | `000webmail.dyn.home-webserver.de` | `12f6f44d-2ce0-47f8-ad46-3693d5b0453a` | `d13bd6c3-809f-4adf-a8bd-57c493e764cf` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 395 ms |
| 8 | `000webmail.dyndns.ddnss.de` | `e3f457af-da62-42fe-ab41-d2803429ea28` | `ead4a976-0699-447a-b09b-7fbd46e68665` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 395 ms |
| 9 | `000webmail.dyndns1.de` | `08641c31-0626-4e6d-a487-f63f8a951b94` | `5ca8cadf-f1e7-4886-8bd9-d3d45a3c4348` | unavailable (4× ECANCELLED) | degraded | valid | none (ENODATA) | absent (ENODATA) | **not observed** (ECANCELLED) | PARTIALLY_RECOVERED | 801 ms |
| 10 | `000webmail.home-webserver.de` | `4de639db-a203-44f6-b237-3fd5ab6e8a6b` | `6352a9f4-cdd2-4195-abf4-c0cae43fb732` | unavailable (4× ECANCELLED) | ok | valid | none (ENODATA) | absent (ENODATA) | absent (ENODATA) | FULLY_RECOVERED | 452 ms |

Every new observation has `MAIL_INFRASTRUCTURE_PRESENT`; item 9 additionally has
`PARTIALLY_OBSERVED`. All ten MX answers are `email.chatgpt.org.uk`, resolving to
`158.101.127.66` (ASN 31898, Oracle Corporation). The sampled apex domains
`myhome-server.de` and `ddnss.de` use a different MX (`mail.mc-p.de`), so the
subdomain answers are not a local resolver artifact; a read-only sample was also
corroborated through `8.8.8.8`.

**Caveat:** the identical MX target across all ten hostnames is unusual and may
reflect wildcard/parking-style DNS configured by the current zone controller.
Infrastructure presence is not evidence of legitimacy, abandonment, or
disposability, and no such inference was stored or acted on.

---

## 4. Recovery statistics

| Category | Count |
|---|---|
| Reassessed | **10** |
| Fully recovered (definitive `ok`) | **9** |
| Partially recovered (valid MX; one ancillary transient failure) | **1** |
| Still degraded | **0** |
| Still unavailable | **0** |
| Failed | **0** |
| Skipped (fresh) | **0** |

New assessment durations: min **391 ms**, max **801 ms**, average **456.6 ms**
(previous unavailable durations: min 800, max 803, average 801.4 ms).

Definitive DNS absence was observed for A on 9 domains, TXT on all 10, and DMARC
on 9 domains. These `ENODATA`/`ENOTFOUND` results are definitive absence for
those record types; they are **not** transient failures. The only remaining
infrastructure failure is the DMARC `ECANCELLED` on item 9.

---

## 5. Remaining transient failures and limitations

- **Item 9**, `000webmail.dyndns1.de`: DMARC TXT query `ECANCELLED` after roughly
  800 ms. MX is definitively valid; outcome is `degraded` /
  `PARTIALLY_OBSERVED`.
- No `SERVFAIL`, `REFUSED`, `ETIMEDOUT`, `DEADLINE_EXHAUSTED` or `EAI_AGAIN`
  persisted in the new campaign.
- **AAAA:** the existing DESS assessment engine does not query AAAA. AAAA is
  therefore **NOT_OBSERVED** for all ten domains and is not inferred from A or MX.
- Single observation window; resolver and zone state are point-in-time.
- The shared MX target means all ten observations are not independent
  infrastructure signals.
- The 100-domain pilot remains unauthorized. No sample was generated and no
  campaign beyond these ten frozen items was created.

---

## 6. Boundary verification

- SMTP: structurally disabled (`smtpProbe: false`); `smtp_opt_in = 0` and
  `smtp_attempted = 0` on every new assessment.
- Classification: all new assessments `NOT_CLASSIFIED`; no permanent
  classification path was invoked.
- Enforcement tables after execution: `blocked_domains` 0, `blocked_mx_hosts` 0,
  `blocked_mx_ips` 0, `allowed_domains` 0, `temporary_restrictions` 0,
  `verification_logs` 0, `domain_intelligence` 0,
  `velocity_domain_observations` 0, `velocity_mxip_observations` 0.
- No source sync, no Source C expansion, no snapshot/evidence mutation.
- OD-02, OD-03 and OD-18 were not changed.

---

## 7. Database integrity

| Check | Result |
|---|---|
| Database | `src/core/data/dess.sqlite` only |
| Pre-execution SHA-256 | `3e6a1e86e7f24745ea7e6520cbe5101626a71aef22b1c8b03266c7f70ed2666e` (4,595,712 bytes) |
| Post-execution SHA-256 | `fa3584f07570e98bf64e70a99d90e0b5737185cd0045ae893ed38233997810ef` (4,608,000 bytes) |
| Schema SHA-256 | `105c3da3004bce7db30d1243d9b98d3356400e3ca48c9023c072ea2142471e95` (unchanged) |
| Tables / indexes | 16 / 23 |
| `integrity_check` / `quick_check` | ok / ok |
| `foreign_key_check` | empty |
| Journal mode | WAL |
| Campaigns / items / assessments | 2 / 35 / 35 |
| Source snapshots / evidence rows | 2 / 15,222 (unchanged) |
| Legacy `dist/src/core/data/dess.sqlite` | untouched, `97e8d54f…` |

The database hash changed by design because the campaign, its ten items, and ten
append-only assessments were committed.

---

## 8. Verification suite

| Check | Result |
|---|---|
| `npm test` | **961/961 passed across 29 files** |
| `npx tsc --noEmit` | clean (exit 0) |
| `npm run build` | clean (exit 0, 2 runtime assets copied) |
| `npm ls --depth=0` | 11 packages, unchanged |
| `git diff --check` | clean |
| Secret scan | no high-confidence credential patterns; `.env.example` contains placeholders only; one intentional test fixture string |
| Blueprint MD5 | `ea6d7108586a5bb0e4d6c7928a10fd3e` unchanged |
| MMDB SHA-256 | `ba7c4964c71b51d28dc23eefd5e4376801bf90472d26f766648aae003af9388e` unchanged |
| Operator input SHA-256 | `0769abfc092a7ebcf943bc2f804a2fb53dd535134c4adf0501ee98f804f157e3` unchanged |
| Seed SHA-256 | `6ddd3f1fd859d50338a09c5983f1e5cee858ab704065d6b9493309ef40e54103` unchanged |

---

## 9. Git milestones

| Commit | Purpose |
|---|---|
| `93bf662` | `chore(phase-6l1): freeze unavailable-DNS reassessment manifest` — manifest, frozen input, preflight preview |
| `af67d2e` | `docs(phase-6l1): record reassessment outcomes and recovery statistics` — results, execution record, report, decision record |
| correction commit (this commit) | `docs(phase-6l1): correct MX summary and apex corroboration wording` — includes the degraded item's valid MX in the definitive-MX list and narrows the apex-domain statement to the sampled domains |

No fetch, push, merge, rebase, amend, branch switch or remote-configuration
change occurred. All commits are local to `main`.

---

## 10. Conclusion

The ten previously unavailable observations were re-observed through the frozen
manifest and the existing batch CLI at fixed concurrency 2. Nine recovered to
definitive `ok`; one recovered its MX but retained a single DMARC timeout and is
`degraded`. No item remained unavailable or failed. The original campaign and all
historical evidence are intact, no SMTP or enforcement activity occurred, and no
100-domain activity was started.

The honest interpretation is narrow: the earlier `ECANCELLED` observations were
infrastructure failures, not domain absence, and the resolver now returns
definitive answers. The results do **not** establish that any domain is
disposable, abandoned, or safe to classify or block.
