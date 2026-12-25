# Phase 6M.2 — Manifest-Native Campaign Adapter (Implementation Only)

## Outcome

`MANIFEST_ADAPTER_IMPLEMENTED_AND_TESTED` — **no real campaign, campaign item,
assessment, DNS query or SMTP connection was created or performed.** Preview and
READY campaign creation are implemented and verified against temporary fixture
databases only. Execution of a manifest-bound campaign remains **NOT
AUTHORIZED** and requires a separate explicit operator authorization.

## Preflight (at start of work)

| Check | Value |
|---|---|
| Branch | `main` |
| HEAD | `583f4bcdf2dc9c8902208182609b72bbd78e0eae` |
| Upstream | `origin/main` |
| Ahead / behind (no fetch) | 42 / 0 |
| Remotes | one: `origin https://github.com/AuraCipher/dess.git` |
| Working tree | clean |
| Blueprint MD5 | `ea6d7108586a5bb0e4d6c7928a10fd3e` |
| Canonical DB SHA-256 | `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4` |

No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote
configuration change occurred.

## Frozen inputs (unchanged)

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `ops/phase-6l4/manifest.json` | 80,047 | `eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9` |
| `ops/phase-6l5/review.json` | 96,589 | `86306dd1e1c69ae83da8f0bae2de0c239101072cbf0b1560ccd75e9c95add839` |
| `src/core/data/dess.sqlite` | 4,743,168 | `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4` |

`ops/phase-6l4/manifest.sha256` verifies the manifest. The canonical SQLite
database remains **pre-migration and byte-identical**; its additive migration
is forward-only and applied only when a writable `LocalStore` is opened.

## Implemented contract

1. **Manifest loader** (`src/core/verify/batch/manifest.ts`)
   - Pinned authorization hash, byte count, schema version, phase, source,
     snapshot, artifact, seed, scope, counts and all six fingerprints live in
     code (`APPROVED_MANIFEST_APPROVAL`), never in an operator input file.
   - Strict sidecar parsing and digest/filename equality.
   - Exact key sets, canonical hostnames, subject-kind/registrable-domain
     equality, eligibility, lineage, isolation and derived fingerprint checks.
   - Rejects missing, extra, duplicate, non-canonical, contradictory or
     unapproved content without normalization, reselection or fallback.

2. **Snapshot rehydration** (`src/core/verify/batch/manifest-campaign.ts`)
   - Looks up the exact frozen snapshot by ID; refuses active-pointer
     substitution, inactive/unvalidated/artifact/source/retrieval drift and
     expiration past the 72 h freshness gate (no stale override).
   - Requires one exact `source_domain_evidence` row per selected hostname with
     matching kind, registrable domain, lineage and non-withdrawn current view.
   - Rejects any pre-existing assessment for a selected subject.
   - Rejects the entire manifest on one failure; source refs and evidence refs
     are rebuilt from the persisted snapshot evidence, never invented.

3. **Additive schema and store** (`src/core/db/schema.sql`, `local-store.ts`)
   - Nullable campaign columns: `manifest_sha256`, `manifest_fingerprint`,
     `manifest_schema_version`, `manifest_source_id`, `manifest_snapshot_id`,
     `manifest_artifact_sha256`, `manifest_scope`, `manifest_seed`,
     `manifest_expected_count`.
   - Nullable item columns: `subject_kind`, `manifest_sha256`, `evidence_ref`.
   - Partial unique index `idx_campaigns_manifest_sha256` on non-null
     `manifest_sha256` plus `idx_campaign_items_manifest`.
   - `createManifestAssessmentCampaign`: one atomic transaction for campaign +
     exactly 100 items, idempotent repeat (verifying every campaign and item
     field), conflict detection on metadata mismatch and rollback on failure.
   - Execution gate: `markAssessmentCampaignRunning`,
     `claimNextAssessmentCampaignItem`, `recoverExpiredAssessmentCampaignClaims`
     and `prepareAssessmentCampaignRetry` reject manifest-bound campaigns.

4. **Assessment traceability**
   - No SQL foreign keys exist anywhere in the schema; the existing chain is
     `assessment_campaign_items.assessment_id` →
     `domain_assessments.assessment_id`, with the item carrying
     `manifest_sha256`, `subject_kind` and `evidence_ref`. Direct
     `domain_assessments` columns were therefore not added. A fixture test
     verifies the join after a synthetic assessment completion.

5. **CLI** (`scripts/verify-intel-batch.ts`)
   - `--manifest <path>` is mutually exclusive with `--source`, `--input-file`,
     `--limit`, `--all`, `--sample-*`, `--resume`, `--status`, `--retry-failed`,
     `--force-reassess`, `--dry-run` and `--execute`.
   - Default is read-only preview; `--create-campaign` explicitly materializes
     one READY campaign + 100 PENDING items without runner, claims, DNS, SMTP
     or assessments.
   - `--manifest --execute` is rejected; generic `--resume` of a manifest
     campaign is refused while `--status` remains read-only.
   - Production always uses the pinned approval; an injectable
     `manifestApproval` seam exists only for deterministic offline tests.

## Supported invocations (preview / creation only)

```bash
# Read-only preview (no DB write, no campaign)
npm run verify:intel:batch -- \
  --db src/core/data/dess.sqlite \
  --manifest ops/phase-6l4/manifest.json \
  --json

# Explicit READY campaign creation (not authorized in this phase)
npm run verify:intel:batch -- \
  --db src/core/data/dess.sqlite \
  --manifest ops/phase-6l4/manifest.json \
  --create-campaign \
  --json
```

If the frozen snapshot has aged past 72 h (as it has at final verification),
both commands refuse with `MANIFEST_SNAPSHOT_STALE` and require a newly
authorized sample; no substitution occurs.

## Verification

- Focused tests: **125/125** across 8 campaign/manifest/CLI files.
- Full suite: **1087/1087 across 35 files** (57 new Phase 6M.2 tests).
- `npx tsc --noEmit`, `npm run build` (2 runtime assets),
  `npm ls --depth=0` (11 packages), `git diff --check`, secret scan: clean.
- Blueprint MD5, manifest/sidecar/review hashes, canonical DB SHA-256 and
  size, MMDB `ba7c4964…`, operator input `0769abfc…`, seed `6ddd3f1f…` and
  legacy DB `97e8d54f…`: unchanged.
- Canonical DB `integrity_check`/`quick_check` `ok`, `foreign_key_check` empty;
  2 campaigns / 35 items / 35 assessments unchanged, all `NOT_CLASSIFIED`,
  SMTP attempted 0.

## Inherited warnings and limitations

All Phase 6L.5 warnings W-01…W-07 and Phase 6M.1 campaign warnings W-08…W-11
remain intact: Source C is `SUPPORTING_ONLY` / `POTENTIAL_CORRELATION` and
never proof of disposability; FakeFilter co-listing is not corroboration;
dynamic-DNS exact-host clustering and non-representativeness persist; no
publisher update timestamp or per-domain first/last-seen timestamp exists; no
DNS/SMTP/reputation evidence has been gathered on the 100 subjects. A READY
campaign is orchestration state only and must not be presented as a completed
assessment or verdict. OD-12, permanent classification/blocking, allowlist
changes and SMTP remain unchanged and disabled.
