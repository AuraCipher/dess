# Phase 6L.3 — Source C refresh and provenance verification

**Status: COMPLETE.** Exactly one manual `DESS-SRC-003` synchronization was
performed through the existing importer. No FakeFilter sync, sample generation,
manifest, campaign, assessment, SMTP probe, scoring, classification, restriction
or enforcement change occurred.

## Preflight

- Branch `main`, starting HEAD `a054626467b5b7e94cd1a1d4552ec365b5b8e530`
- Upstream `origin/main`, 28 ahead / 0 behind, computed without fetching
- One remote: `origin https://github.com/AuraCipher/dess.git`
- Clean working tree
- Blueprint MD5 `ea6d7108586a5bb0e4d6c7928a10fd3e`
- No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote
  configuration change

## Operation

```bash
npm run sync:intel -- \
  --db /home/hasan/flux/dess/src/core/data/dess.sqlite \
  --source sourcec --json
```

Exit code 0. The existing importer performed one atomic transaction: withdrawal
of absent rows, evidence refresh/insert, snapshot insertion, deactivation of the
previous source snapshot and activation of the new one. No fixture, dry-run,
manual SQL, alternate source or force flag was used.

## Snapshot comparison

| Property | Previous | New |
|---|---|---|
| Snapshot ID | `6a0cd01d-4e22-4b67-b93e-569d427b0935` | `f47cedb9-b0cf-46cb-a103-eb197c4db590` |
| State | validated, now inactive | validated, active |
| Retrieved at | `1795599199795` | `1796549205786` |
| Artifact SHA-256 | `00c87dbccd3c77e54d37d6d8e133e97647d98e60f37038c70ad6f9673de3a575` | `c153227829a341b89889434e44ef9a0e3e14bf068056606644db6efda245d94e` |
| Artifact bytes | 151,733 | 152,778 |
| Parsed / accepted | 10,455 / 10,455 | 10,520 / 10,520 |
| Rejected / duplicate | 0 / 0 | 0 / 0 |
| Parser / importer | `sourcec-conf/1` / `dess-intel-import/1` | same |

The previous snapshot row is preserved and inactive. Its four withdrawn evidence
rows remain attached to it; the 10,451 continuing rows were refreshed to the new
snapshot. Nothing was deleted.

## Record movement

| Measure | Count |
|---|---|
| Added | 69 |
| Removed | 4 |
| Continuing / unchanged | 10,451 |
| Current rows after | 10,520 |
| Historical (withdrawn) rows | 4 |
| Total Source C evidence rows | 10,524 |

Removed hostnames: `21cn.com`, `99.com`, `hola.org`, `sify.com`.
All 69 additions are root-domain entries; the four removals are also
root-domain entries. The complete added-hostname list is in `post-sync.json`.

## Distribution

| Measure | Before | After |
|---|---|---|
| Root-domain rows | 9,456 | 9,521 |
| Exact-host rows | 999 | 999 |
| Distinct hostnames | 10,455 | 10,520 |
| Distinct registrable domains | 9,519 | 9,584 |
| Exact-host clusters | 63 | 63 |
| Singleton / 2–9 / 10–99 / 100+ clusters | 22 / 20 / 20 / 1 | unchanged |
| Root domains with exact children | 0 | 0 |

The exact-host structure is unchanged. All movement is root-domain only.

## Eligibility

| Scope | Before | After | Delta |
|---|---|---|---|
| `all` | 10,430 | 10,495 | +65 |
| `root_domain` | 9,443 | 9,508 | +65 |
| `exact_host` | 987 | 987 | 0 |

The 25 distinct previously assessed hostnames all remain in the new pool
(13 root / 12 exact) and remain excluded. No candidate was silently discarded.

## Freshness and timestamps

- Source C state: **FRESH**, last good age 0.05 h, 72 h window.
- FakeFilter state: **STALE**, age about 264 h — intentionally not refreshed.
- There is no separate snapshot `created_at` column. `retrieved_at` is the
  persisted snapshot timestamp; snapshot creation occurred in the same atomic
  activation transaction.
- `source_generated_at` is `null`; Source C provides no publisher update time.
- No Source C row has `source_first_seen` or `source_last_seen`; per-domain
  publisher timestamps are unavailable.
- `dess_first_observed` / `dess_last_observed` are DESS observation times, not
  publisher claims. For the 69 additions, `dess_first_observed` equals the new
  retrieval time; continuing rows retain their earlier first-observation time.

A recent retrieval proves only that the artifact was fetched recently. It does
not prove that every listed domain was recently verified by the publisher.

## Provenance and isolation

- 10,520 current rows, all `POTENTIAL_CORRELATION`.
- Source C remains `SUPPORTING_ONLY`, `SUPPORTING_ONLY_FEED`,
  `EVIDENCE_SUPPORT_ONLY`, `INELIGIBLE`.
- Correlation with FakeFilter remains `POTENTIAL_CORRELATION`; no independence
  claim was created.
- FakeFilter snapshot `50b2bac1-4701-4eb5-a19e-cc80fce66236` remains active,
  unchanged hash `82b4f7d9…`, 639,224 bytes, 4,767 rows; its evidence rows are
  untouched.
- No source is classification-supporting or enforcement-eligible.

## Database

- Before: 4,608,000 bytes, SHA-256 `fa3584f0…`, 16 tables, 23 user indexes,
  integrity/quick `ok`, empty FK check.
- After: 4,632,576 bytes, SHA-256 `071f71ae…`, 17 tables, 23 user indexes,
  integrity/quick `ok`, empty FK check.
- The extra table is SQLite's internal `sqlite_sequence` (0 rows), created by
  the existing writable-store schema initialization. It contains no candidate,
  assessment or enforcement data.
- Evidence: 15,291 total / 15,287 current (was 15,222 / 15,222).
- Snapshots: 3 (two Source C, one FakeFilter).
- Campaigns 2, items 35, assessments 35, all `NOT_CLASSIFIED`: unchanged.
- Enforcement, allowlist, MX-block, restriction, verification-log, velocity and
  domain-intelligence tables: all 0, unchanged.
- `intelligence_source_syncs`: 0 rows; no scheduled sync was enabled or run.

## Normalization checks

Zero invalid, non-canonical, metadata-mismatched, duplicate-hostname-group or
scope-conflict rows in the current Source C view. All 69 additions are canonical
and have recomputed registrable-domain/kind metadata consistent with storage.

## Verification

- Focused ingestion/source tests: 152/152 across 4 files.
- Full suite: 995/995 across 30 files.
- `npx tsc --noEmit` clean; `npm run build` clean (2 assets).
- `npm ls --depth=0` unchanged (11 packages).
- `git diff --check` and secret scan clean.
- Blueprint MD5 unchanged.
- MMDB `ba7c4964…`, operator input `0769abfc…`, seed `6ddd3f1f…` and legacy DB
  `97e8d54f…` unchanged.
- No sample, manifest, campaign, assessment, SMTP or enforcement activity.
