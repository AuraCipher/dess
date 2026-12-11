# Phase 6L.3.1 — Authorized Source C refresh

**Status: COMPLETE.** Exactly one operator-authorized manual `DESS-SRC-003`
synchronization was performed through the existing ingestion CLI. The refresh
replaced a Source C snapshot that had exceeded the 72-hour freshness window.
No sample, manifest, campaign, assessment, SMTP probe, FakeFilter sync,
qualification change or enforcement change occurred.

## Preflight

- Branch `main`, starting HEAD `f8807448fc297a45fdfe0ea9ebfda3f474941865`
- Upstream `origin/main`, 30 ahead / 0 behind, computed without fetching
- One remote: `origin https://github.com/AuraCipher/dess.git`
- Clean working tree
- Blueprint MD5 `ea6d7108586a5bb0e4d6c7928a10fd3e`
- Canonical database SHA-256
  `071f71ae7832253fe967b0a9de57c27acb3510f988bc8bda4d0f76a478b0bc3e`
- No fetch, push, merge, rebase, amend, history rewrite, branch switch or
  remote configuration change

## Pre-refresh state

| Property | Value |
|---|---|
| Active snapshot | `f47cedb9-b0cf-46cb-a103-eb197c4db590` |
| Retrieved at | `2026-12-06T09:26:45.786Z` (`1796549205786`) |
| Validation / activation | validated / active |
| Artifact SHA-256 | `c153227829a341b89889434e44ef9a0e3e14bf068056606644db6efda245d94e` |
| Artifact bytes | 152,778 |
| Parsed / accepted | 10,520 / 10,520 |
| Rejected / duplicate | 0 / 0 |
| Freshness | **STALE**, 127.0 h against the 72 h window |
| Qualification | `SUPPORTING_ONLY` |
| Role | `SUPPORTING_ONLY_FEED` |
| Classification support | `EVIDENCE_SUPPORT_ONLY` |
| Enforcement eligibility | `INELIGIBLE` |
| Current rows | 10,520 (9,521 root / 999 exact) |
| Withdrawn historical rows | 4 |
| Previously assessed exclusions | 25 distinct hostnames |
| Eligible `all` / root / exact | 10,495 / 9,508 / 987 |

The stale snapshot remained the last-good snapshot until the new import
committed atomically.

## Operation

```bash
npm run sync:intel -- \
  --db /home/hasan/flux/dess/src/core/data/dess.sqlite \
  --source sourcec --json
```

Exactly one invocation, exit code 0. The existing importer performed one
atomic transaction: withdrawal of absent rows, evidence refresh/insert,
snapshot insertion, deactivation of the previous Source C snapshot and
activation of the new one. No fixture, dry-run, manual SQL, alternate source
or force flag was used. FakeFilter was not selected or contacted.

## Snapshot succession

| Property | Previous | New |
|---|---|---|
| Snapshot ID | `f47cedb9-b0cf-46cb-a103-eb197c4db590` | `9b67e30c-c0d9-4242-911f-105b13039f30` |
| State | validated, now inactive | validated, active |
| Retrieved at | `2026-12-06T09:26:45.786Z` | `2026-12-11T16:25:05.646Z` |
| Artifact SHA-256 | `c153227829a341b89889434e44ef9a0e3e14bf068056606644db6efda245d94e` | `24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df` |
| Artifact bytes | 152,778 | 161,845 |
| Parsed / accepted | 10,520 / 10,520 | 11,098 / 11,098 |
| Rejected / duplicate | 0 / 0 | 0 / 0 |
| `source_generated_at` | null | null |
| Parser / importer | `sourcec-conf/1` / `dess-intel-import/1` | same |

Both earlier Source C snapshots remain preserved. The two withdrawn rows from
this refresh remain attached to `f47cedb9…` with `present_in_current = 0`; the
four withdrawn rows from the previous refresh remain attached to
`6a0cd01d…`. Nothing was deleted.

## Record movement

| Measure | Count |
|---|---|
| Added | 580 |
| Removed | 2 |
| Continuing / unchanged | 10,518 |
| Current rows after | 11,098 |
| Withdrawn historical rows after | 6 |
| Total Source C evidence rows | 11,104 |

Removed hostnames: `bbroot.com`, `bot.cd`. Both are root-domain entries. All
580 additions are root-domain entries. The complete added-hostname list is in
`post-sync.json`.

## Distribution

| Measure | Before | After |
|---|---|---|
| Root-domain rows | 9,521 | 10,099 |
| Exact-host rows | 999 | 999 |
| Distinct hostnames | 10,520 | 11,098 |
| Distinct registrable domains | 9,584 | 10,162 |
| Current root / exact eligible after assessed exclusions | 9,508 / 987 | 10,086 / 987 |

The exact-host population is unchanged. All movement is root-domain.

## Eligibility

| Scope | Before | After | Delta |
|---|---|---|---|
| `all` | 10,495 | 11,073 | +578 |
| `root_domain` | 9,508 | 10,086 | +578 |
| `exact_host` | 987 | 987 | 0 |

The 25 distinct previously assessed hostnames all remain in the new pool
(13 root / 12 exact) and remain excluded. Neither removed hostname was
previously assessed. No candidate was silently discarded.

## Freshness and timestamps

- Source C state after refresh: **FRESH**, last-good age approximately 54 s
  (0.015 h) at post-sync capture, against the 72 h window.
- FakeFilter remains **STALE**, approximately 390.9 h old, and was not synced.
- There is no separate snapshot `created_at` column. `retrieved_at` is the
  persisted snapshot timestamp; creation and activation were atomic within the
  existing importer transaction.
- `source_generated_at` is `null`; Source C provides no publisher update time.
- No current Source C row has `source_first_seen` or `source_last_seen`;
  per-domain publisher timestamps are unavailable.
- `dess_first_observed` / `dess_last_observed` are DESS observation times, not
  publisher claims. The 580 additions were first observed at the new retrieval
  time; continuing rows retain earlier observation times.

A FRESH snapshot means recently retrieved under the 72-hour policy. It does not
establish that every domain entry was recently verified by the publisher, and
retrieval time must not be treated as publisher update or per-domain
verification time.

## Provenance and isolation

- 11,098 current rows, all `POTENTIAL_CORRELATION`.
- Source C remains `SUPPORTING_ONLY`, `SUPPORTING_ONLY_FEED`,
  `EVIDENCE_SUPPORT_ONLY`, `INELIGIBLE`.
- Correlation with FakeFilter remains `POTENTIAL_CORRELATION`; no independence
  claim was created.
- FakeFilter snapshot `50b2bac1-4701-4eb5-a19e-cc80fce66236` remains active,
  unchanged hash `82b4f7d9…`, 639,224 bytes, 4,767 rows.
- No source is classification-supporting or enforcement-eligible.

## Database

- Before: 4,632,576 bytes, SHA-256 `071f71ae…`, 17 tables, 23 user indexes,
  integrity/quick `ok`, empty FK check.
- After: 4,743,168 bytes, SHA-256
  `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4`,
  17 tables, 23 user indexes, integrity/quick `ok`, empty FK check.
- Evidence: 15,291→15,871 total / 15,287→15,865 current.
- Snapshots: 4 (three Source C, one FakeFilter); 2 active (one per source).
- Current Source C rows all belong to `9b67e30c…`.
- Campaigns 2, items 35, assessments 35, all `NOT_CLASSIFIED`: unchanged.
- Enforcement, allowlist, MX-block, restriction, verification-log, velocity,
  domain-intelligence and sync-history tables: all 0, unchanged.
- `sqlite_sequence`: 0 rows.

## Normalization checks

Zero uppercase, whitespace, trailing-dot, scheme/path, invalid-kind,
root-not-registrable, duplicate-current-hostname or non-`POTENTIAL_CORRELATION`
rows in the current Source C view. All additions are canonical and have
recomputed registrable-domain/kind metadata consistent with storage.

## Verification

- Focused ingestion/source/sample-plan tests: 152/152 across 4 files.
- Full suite: 995/995 across 30 files.
- `npx tsc --noEmit` clean; `npm run build` clean (2 assets).
- `npm ls --depth=0` unchanged (11 packages).
- `git diff --check` and secret scan clean.
- Blueprint MD5 unchanged.
- MMDB `ba7c4964…`, operator input `0769abfc…`, seed `6ddd3f1f…` and legacy DB
  `97e8d54f…` unchanged.
- No sample, manifest, campaign, assessment, SMTP or enforcement activity.
