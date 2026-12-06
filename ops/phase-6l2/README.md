# Phase 6L.2 — 100-domain sample-plan preparation

**Status: PREPARATION ONLY.** No real 100-domain sample was generated, frozen,
previewed against the operational database, or executed. No campaign, source
sync, assessment, SMTP probe, classification, restriction or enforcement change
was performed.

## Purpose

Make the existing Phase 6K.2 deterministic sampler auditable and safe to use for
a future, separately authorized 100-domain distributed pilot. The work is an
audit-and-integration phase, not the pilot itself.

## Preflight

- Branch `main`, HEAD `0cbde857c21d7a12759d11855ba059bb9b6a32b6`
- Upstream `origin/main`, 24 ahead / 0 behind, without fetching
- One remote: `origin https://github.com/AuraCipher/dess.git`
- Clean working tree
- Blueprint MD5 `ea6d7108586a5bb0e4d6c7928a10fd3e`
- No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote
  configuration change

## Source C audit (read-only)

Full evidence: `audit-sourcec.json`.

| Property | Value |
|---|---|
| Database SHA-256 | `fa3584f07570e98bf64e70a99d90e0b5737185cd0045ae893ed38233997810ef` |
| Active snapshot | `6a0cd01d-4e22-4b67-b93e-569d427b0935` |
| Artifact SHA-256 | `00c87dbccd3c77e54d37d6d8e133e97647d98e60f37038c70ad6f9673de3a575` |
| Current rows | 10,455 (9,456 root, 999 exact) |
| Distinct hostnames / registrable domains | 10,455 / 9,519 |
| Duplicate / invalid / non-canonical / metadata-mismatch / scope-conflict rows | 0 / 0 / 0 / 0 / 0 |
| Snapshot age | 263.57 h vs 72 h window → `STALE` |
| Previously assessed hostnames | 25 (all in pool: 13 root, 12 exact) |
| Eligible hostnames, scope `all` | 10,430 |
| Eligible hostnames, scope `root_domain` | 9,443 |
| Eligible hostnames, scope `exact_host` | 987 |

Source C is `SUPPORTING_ONLY`, `EVIDENCE_SUPPORT_ONLY`, `INELIGIBLE` and
`POTENTIAL_CORRELATION` with FakeFilter. Selection from it is candidate
discovery only: it is never proof of disposability and never independent
corroboration. Staleness is a warning and provenance fact, not a per-domain
exclusion and not a reason to sync in this phase.

The exact-host population is concentrated: 63 registrable clusters, one with
338 hostnames (`dynv6.net`), one with 77, one with 72, one with 42; 22 clusters
are singletons. A uniform sample over `all` entries therefore over-represents
large dynamic-DNS clusters relative to registrable domains. This is documented,
not corrected: inventing quotas or stratification would change the published
population without an approved policy.

## Sampler audit (Phase 6K.2)

The pre-existing sampler ranked `SHA-256(seed + NUL + hostname)` and kept the
lowest `N`. It was deterministic but had audit gaps. Phase 6L.2 hardened it:

- Canonical input is now required. Uppercase, surrounding whitespace, trailing
  dots, Unicode spellings and invalid hostnames are rejected rather than
  silently repaired. The population can never acquire two spellings of one
  subject.
- Exclusion inputs are canonical and validated. Matched and unmatched
  exclusions are reported separately; an unmatched exclusion is never silently
  ignored.
- Seeds are preserved verbatim but bounded to 256 characters and rejected when
  they contain control characters or lone UTF-16 surrogates, keeping the hashed
  input unambiguous.
- Selection is independent of input order, and the population, matched
  exclusions and selection all contribute to stable fingerprints.
- Root-domain and exact-host entries remain distinct assessment subjects. No
  parent/child inference, PSL widening or collapsing occurs.

## Eligibility policy

Policy identity: `dess-sample-eligibility-v1`.

Every row in the current view receives exactly one eligibility outcome. Reasons
are applied in this order (first applicable wins), so reason counts sum to the
evaluated row count:

1. `UNKNOWN_SOURCE` — the row belongs to a source outside the plan.
2. `SOURCE_NOT_ACTIVATED` — the source has no validated active snapshot.
3. `SNAPSHOT_MISMATCH` — a current row from a non-active snapshot.
4. `INVALID_CANONICAL_HOSTNAME` — the stored hostname is not valid.
5. `NON_CANONICAL_HOSTNAME` — trim/lowercase/IDNA/trailing-dot normalization
   would change it. The canonical form is named in the diagnostic but the row
   is never repaired into eligibility.
6. `METADATA_MISMATCH` — stored registrable domain or entry kind disagrees with
   a fresh recomputation.
7. `DUPLICATE_HOSTNAME` — the same source lists an identical row twice; the
   first deterministic occurrence survives and the extras are reported.
8. `CONFLICTING_DUPLICATE` — the same source lists the hostname twice with
   different metadata; every occurrence is excluded.
9. `OUT_OF_SCOPE` — the entry kind is not requested by the explicit scope.
10. `PREVIOUSLY_ASSESSED` — DESS already has an assessment attempt (successful
    or failed) for the hostname.

Duplicate detection is per `(sourceId, hostname)`. The same hostname published
by two different sources is one merged candidate with two provenance refs, not
a duplicate. A shortfall is reported and never filled from excluded or
out-of-scope rows. Non-current rows are counted, never silently discarded.

## Scope

`all` (default) preserves every published entry exactly as listed.
`root_domain` and `exact_host` are explicit alternative views. The recommended
scope for the first pilot is `all`, because it assesses the published subjects
without inventing quotas; if a root-domain view is preferred for cluster
balance, that is a policy choice that must be recorded in the authorized
manifest, not silently inferred here.

## Integration

`npm run verify:intel:batch -- --sample-size <n> --sample-seed <s>
[--sample-scope all|root|exact] [--source sourcec|fakefilter|all] [--json]`

- Opt-in only; ordinary campaign creation and all default CLI behavior are
  unchanged (`sample: null` unless flags are present).
- Preview only. `--execute`, `--resume`, `--status`, `--retry-failed`,
  `--force-reassess`, `--input-file`, `--limit` and `--all` are rejected in
  sample mode.
- Opens the database read-only and refuses any writable store with
  `SAMPLE_PLAN_REQUIRES_READ_ONLY`.
- Never creates a campaign or sample file, never performs DNS/SMTP, never
  writes a row, and never falls back to an unfiltered pool.
- JSON output is `mode: "sample-preview"`, `execute: false`,
  `campaignId: null`, with the full manifest, exclusions and fingerprints.
- A zero-candidate plan exits 1 with an explicit error; it never silently
  samples something else.

## Future manifest freeze protocol

A separately authorized step may generate the real 100-domain plan. If it does,
the manifest must be frozen immutably:

1. Record the database SHA-256, active snapshot ID, artifact SHA-256, counters,
   source roles/qualification, `seed`, requested size and scope.
2. Persist the complete selected list with per-source provenance and every
   exclusion by reason, plus the candidate-set, exclusion-set, population,
   selection and manifest fingerprints.
3. Write the manifest once to a new immutable `ops/phase-6L.3/` artifact (or the
   authorized location), hash the file itself, and commit it before any
   assessment.
4. Never regenerate or edit a committed manifest. A different seed, size,
   scope, snapshot or eligibility policy produces a different manifest and
   must be a new, explicitly authorized artifact.
5. The manifest records the snapshot actually used. If Source C is stale at
   that time, either perform a separately authorized sync first or explicitly
   accept the stale snapshot in the authorization; staleness is never hidden.

## Verification

- Focused tests: sampler, sample plan and batch CLI.
- Full suite: 995 tests / 30 files (prior baseline 961/961 unweakened).
- `npx tsc --noEmit` clean; `npm run build` clean (2 assets).
- `npm ls --depth=0` unchanged (11 packages).
- `git diff --check` clean; secret scan clean.
- Canonical DB, MMDB, operator input, seed and legacy DB hashes unchanged.
- DB integrity/FK clean; 2 snapshots, 15,222 evidence rows, 2 campaigns,
  35 items, 35 assessments all `NOT_CLASSIFIED`; enforcement/velocity/
  verification tables zero.
- No real sample, campaign, assessment, sync, SMTP or enforcement action.

## Readiness statement

DESS is ready to begin a **separately authorized** 100-domain sample-generation
step using this audited preview path. Readiness does not authorize that step,
does not claim the current Source C snapshot is fresh, and does not authorize a
campaign or assessment execution.
