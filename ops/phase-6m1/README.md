# Phase 6M.1 — Campaign Readiness, Execution Safety and Pilot Plan

## 1. Scope and outcome

This phase audits whether the existing DESS campaign system can safely execute the frozen Phase 6L.4 100-subject Source C sample. It is preparation only: no campaign, campaign item, assessment, DNS query, SMTP connection, source refresh, scoring, classification, restriction, block, allowlist entry or host-network change was made.

The frozen manifest and the Phase 6L.5 review are structurally valid. The campaign runner is structurally SMTP-free and structurally enforcement-free. The canonical database is byte-identical.

The pilot is nevertheless **`NOT_READY`** because the current campaign system cannot consume the frozen manifest:

1. There is no manifest input.
2. Source selection re-selects the current pool by hostname order and does not apply the manifest seed or exclusions.
3. Operator-input flattening destroys source, snapshot and subject-kind provenance.
4. Campaign rows do not persist subject kind or manifest identity.
5. Campaign creation is not idempotent for a frozen manifest.

No campaign ID was created. No execution is authorized.

## 2. Preflight

| Check | Result |
|---|---|
| Branch | `main` |
| HEAD at preflight | `8ab511c0b9b43b0dd7416b126fec134789b94cc1` |
| Upstream | `origin/main` |
| Ahead / behind | 39 / 0, computed without fetching |
| Remotes | one: `origin https://github.com/AuraCipher/dess.git` |
| Working tree | clean |
| Blueprint MD5 | `ea6d7108586a5bb0e4d6c7928a10fd3e` |
| Canonical DB SHA-256 | `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4` |

No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote/upstream configuration change occurred.

## 3. Frozen artifact integrity

| Artifact | Bytes | SHA-256 | Status |
|---|---:|---|---|
| `ops/phase-6l4/manifest.json` | 80,047 | `eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9` | matches expected |
| `ops/phase-6l4/manifest.sha256` | — | same digest | sidecar verifies |
| `ops/phase-6l5/review.json` | 96,589 | `86306dd1e1c69ae83da8f0bae2de0c239101072cbf0b1560ccd75e9c95add839` | matches expected |

Both artifacts were byte-identical before and after the audit. The manifest and review were not regenerated.

Frozen sample invariants re-verified:

- 100 selected subjects.
- 92 root-domain and 8 exact-host subjects.
- 100 unique hostnames.
- 100 unique registrable domains.
- Every subject is `ELIGIBLE` and `POTENTIAL_CORRELATION`.
- Every subject belongs to `DESS-SRC-003` and snapshot `9b67e30c-c0d9-4242-911f-105b13039f30`.
- Every subject carries artifact SHA-256 `24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df`.
- No subject was previously assessed.
- No FakeFilter candidate was used and no cross-source merging occurred.
- Phase 6L.5 independently reproduced all 100 subjects and all six fingerprints; the review passed all checks with decision `MANIFEST_ACCEPTED_WITH_WARNINGS`.

Source policy remains `SUPPORTING_ONLY`, role `SUPPORTING_ONLY_FEED`, classification support `EVIDENCE_SUPPORT_ONLY`, enforcement `INELIGIBLE`, independence `POTENTIAL_CORRELATION`. Nothing was promoted.

## 4. Complete assessment lifecycle

The following is the actual implementation path, not a documentation inference.

1. **CLI parsing** — `scripts/verify-intel-batch.ts#parseBatchCliArgs` accepts source, operator-file, limit, sample-preview, resume, status, retry and execute flags. It has no manifest flag.
2. **Selection** — `src/core/verify/batch/selection.ts`:
   - Source mode reads the active validated snapshot, current-view rows, sorts exact hostnames ascending and slices the requested limit. It does not apply the manifest seed and does not exclude previously assessed hostnames.
   - Operator mode reads a file, retains the exact-byte SHA-256, preserves exact hostnames and records zero source refs, zero snapshot IDs and lineage `UNKNOWN`.
3. **Campaign creation** — `LocalStore#createAssessmentCampaign` writes one campaign and all items in one transaction. The candidate set is frozen before any DNS work. Provenance is validated, but subject kind and manifest identity are not stored.
4. **Run start** — `LocalStore#markAssessmentCampaignRunning` plus `recoverExpiredAssessmentCampaignClaims` marks `RUNNING`, recovers expired leases and reads the frozen force-reassess flag. Candidates are never re-selected on resume.
5. **Claim** — `LocalStore#claimNextAssessmentCampaignItem` claims one item in a short transaction with a 10-minute lease, correlation ID and attempt increment. No transaction is held across DNS.
6. **Freshness** — the runner calls `getDomainAssessmentFreshness`; only the latest **successful** assessment completed within 24 hours is eligible for `SKIPPED_FRESH`. Failed or stale attempts are never reused.
7. **Assessment** — `assessCandidate` calls the existing `DnsIntel.inspectDomain` for DNS/MX/SPF/DMARC/ASN facts. SMTP is forced off. No lexical scoring, risk aggregation, classification, restriction or enforcement runs.
8. **Persistence** — `LocalStore#completeAssessmentCampaignItem` appends the terminal `domain_assessments` row and updates the item checkpoint in one transaction. Replayed identical completion is idempotent; conflicting completion is rejected.
9. **Finalization** — status derives from persisted item counts. Active leases held elsewhere return the campaign to `PAUSED` rather than being stolen.
10. **Resume/retry** — resume uses frozen items. `--retry-failed` resets only `FAILED` items and increments a bounded retry generation. There is no automatic retry.

## 5. Campaign input compatibility

**Status: `NOT_SUPPORTED`.**

| Requirement | Present? | Evidence |
|---|---|---|
| Manifest integrity validation | No | No `--manifest` flag or manifest reader in the campaign path. |
| Snapshot identity validation against manifest | No | Source mode reads the active snapshot; it does not compare a manifest snapshot. |
| Source provenance preservation | No for manifest input | Source mode preserves provenance but re-selects; operator mode zeros refs/snapshots. |
| Root-domain / exact-host distinction | No | Campaign tables have no `subject_kind` column. |
| Exact 100-subject preservation | No | Source mode selects by hostname order plus limit. |
| No silent normalization | No for manifest input | Operator parsing canonicalizes exact hostnames; manifest identity is lost. |
| No extra candidate injection | No | Source mode can select any current Source C row. |
| No re-selection | No | Every new `--execute` selects again. |
| No full-pool fallback | No | Source mode is a full-pool selection bounded by `--limit`. |
| Idempotent campaign creation | No | Random campaign ID per invocation; no manifest uniqueness. |

Measured incompatibility:

- The alphabetically first 100 current Source C hostnames have **0 overlap** with the frozen manifest.
- Those 100 include **25 previously assessed** hostnames.
- A source-mode `--limit 100` therefore cannot produce this sample.

If the manifest were flattened into an operator-input file, these would be lost:

- source ID and role/qualification/classification-support identity;
- snapshot ID and retrieval identity;
- artifact SHA-256 and byte count;
- subject kind (`root_domain` vs `exact_host`);
- lineage `POTENTIAL_CORRELATION`;
- source first/last-seen provenance;
- manifest SHA-256 and sampling fingerprint identity.

Operator input is explicitly designed with zero source refs, zero snapshots and lineage `UNKNOWN`; using it for this pilot would fabricate an origin the sample does not have. It is therefore not an acceptable workaround.

### Required future implementation

A separately reviewed implementation phase is required:

1. **B-01** — read-only frozen-manifest adapter: verify manifest bytes/sidecar, schema, phase, source, snapshot, artifact, seed, size, scope, policy and all fingerprints before writing any row.
2. **B-02** — load exactly `manifest.candidates`; reject missing, extra, duplicate, non-canonical or previously assessed subjects; rehydrate source refs from persisted evidence and require exact source/snapshot/kind/registrable/lineage equality.
3. **B-03** — forward-only schema extension persisting `subject_kind` and `manifest_sha256` (or manifest fingerprint), with a uniqueness/idempotency rule for manifest-bound creation.
4. **B-04** — future CLI mode such as `--manifest` that cannot be combined with `--source`, `--input-file`, `--limit` or `--all`, remains dry-run by default and requires `--execute`.
5. **B-05** — tests for tampered manifest bytes, snapshot drift, withdrawn subjects, assessed subjects, kind mismatch, duplicate creation and exact 100-subject preservation.

None of these was implemented in this phase.

## 6. Enforcement and side-effect analysis

OD-12 is ratified. The blocking threshold is 70; the weights and safeguards are unchanged. The interactive verification pipeline is the only path that scores, classifies or creates restrictions. Campaign execution does not call it.

| Final score | Pipeline outcome | Temporary restriction | Duration | Campaign mode |
|---:|---|---|---:|---|
| 0–69 | `VERIFIED`, or `UNCERTAIN` if the mail path is unresolved | none | — | no score; observational row `NOT_CLASSIFIED` |
| 70–79 | `SUSPICIOUS` | exact-email by default; domain only with at least two high-confidence families | 7 days | no score; no restriction |
| 80–89 | `SUSPICIOUS` | same scope rule | 14 days | no score; no restriction |
| 90–99 | `SUSPICIOUS` | same scope rule | 30 days | no score; no restriction |
| 100 | `SUSPICIOUS` | same scope rule | 90 days | no score; no restriction |

Additional behavior:

- **Inconclusive result** — pipeline reports `UNCERTAIN`, retryable; it does not create a restriction below 70 and still writes the verification audit log and intelligence metadata. Campaign mode records `DNS_UNAVAILABLE` / `PARTIALLY_OBSERVED` honestly and creates no restriction or classification.
- **Resolver failure** — pipeline treats unresolved mail paths as `UNCERTAIN`, never as absence, and still writes its audit log. Campaign mode records an unsuccessful assessment or `FAILED` checkpoint with a bounded failure code, with no restriction or classification.
- **Temporary-restriction threshold** — 70. Domain-wide scope requires at least two genuinely independent high-confidence families (`smtp_catch_all`, `risk_asn`, `velocity`). DNS hygiene, lexical characteristics and DNS absence never corroborate.
- **Permanent lists** — neither the pipeline nor campaign mode auto-bans, allowlists or writes `blocked_domains`, `blocked_mx_hosts` or `blocked_mx_ips`.
- **Permanent classification** — disabled. `domain_assessments.classification_state` is schema-constrained to `NOT_CLASSIFIED`; `CONFIRMED_DISPOSABLE` requires an injected source-backed policy that is not configured.

Campaign execution is therefore already an enforcement-free mode. No hidden bypass, no scoring change, no OD-12 change and no production-behavior change is needed. The missing capability is manifest input, not enforcement isolation.

## 7. SMTP safety

**Status: `STRUCTURALLY_DISABLED`.**

- `CampaignRunnerOptions` has no SMTP field and explicitly documents that SMTP is absent.
- `runAssessmentCampaign` calls `assessCandidate` with `smtpProbe: false` for every item.
- `assessCandidate` enables SMTP only with `smtpProbe === true`, a prober and a valid HELO domain. Its default is false.
- The batch CLI imports no `SmtpProber` and exposes no `--smtp` flag.
- There is no implicit fallback: no catch-all probe, no port 25 connection and no SMTP retry path.

The pilot plan requires SMTP disabled and the current implementation guarantees it structurally.

## 8. Database mutation inventory

Campaign execution can write only:

| Table | Operations |
|---|---|
| `assessment_campaigns` | insert campaign; update status, timestamps, last failure code, retry generation |
| `assessment_campaign_items` | insert frozen items; update claim/attempt/correlation/lease and terminal status |
| `domain_assessments` | append-only insert of terminal assessment rows |

The inventory is bounded by the actual SQL: `domain_assessments` has only an `INSERT` statement; there is no `UPDATE` or `DELETE`. The schema has **zero triggers**.

Campaign execution does **not** write:

`blocked_domains`, `blocked_mx_hosts`, `blocked_mx_ips`, `allowed_domains`, `temporary_restrictions`, `verification_logs`, `domain_intelligence`, `velocity_domain_observations`, `velocity_mxip_observations`, `intelligence_sources`, `intelligence_source_syncs`, `source_snapshots` or `source_domain_evidence`.

The batch CLI opens writable with `autoSeedIfEmpty: false` and `maintenance: false`, so it cannot auto-seed blocklists or run retention/velocity sweeps. Writable open still runs idempotent schema DDL, but the canonical schema is already current. SQLite WAL/SHM sidecars may change; the canonical main file is the integrity target.

Expected pilot volume: 1 campaign, 100 items and up to 100 assessment rows. Zero restrictions, blocks, allowlist entries, velocity rows, verification logs or intelligence rows are expected.

## 9. Recommended pilot configuration

| Setting | Intended value | Current support |
|---|---|---|
| Input | Frozen Phase 6L.4 manifest | **BLOCKED** — no manifest input |
| Subjects | Exactly 100 | **BLOCKED** — cannot preserve the frozen set |
| Source | Source C only | Supported with re-selection caveat (`--source sourcec`) |
| Concurrency | 2 | Supported, fixed default |
| Maximum concurrency | Existing system limit | 4 |
| SMTP | Disabled | Supported structurally |
| Automatic retries | Disabled | Supported |
| Retry attempts | Existing bounded policy only when requested | 3 item attempts; 3 explicit retry generations |
| Freshness reuse | Existing 24-hour policy | Supported |
| Campaign execution | Explicit operator authorization | `--execute` required |
| Permanent classification | Disabled | Supported structurally |
| Permanent blocking | Disabled | Supported structurally |
| Unapproved restrictions | Disabled | Supported structurally |

The intended safety configuration is representable **except for the input and exact-subject requirements**. Because those are mandatory, the pilot is `NOT_READY`.

## 10. Supported CLI invocation

There is **no supported CLI invocation that consumes the frozen manifest**.

The nearest existing command is:

```bash
npm run verify:intel:batch -- \
  --db /home/hasan/flux/dess/src/core/data/dess.sqlite \
  --source sourcec \
  --limit 100 \
  --execute \
  --json
```

**Do not run this for the pilot.** It re-selects the alphabetically first 100 current Source C hostnames, includes 25 previously assessed subjects and has zero overlap with the frozen sample. It is documented only to show why the existing mode is incompatible.

A future manifest-bound command would require a new, separately reviewed flag, for example:

```bash
npm run verify:intel:batch -- \
  --db /home/hasan/flux/dess/src/core/data/dess.sqlite \
  --manifest ops/phase-6l4/manifest.json \
  --execute \
  --json
```

`--manifest` is **not implemented or parsed today**. This line is a requirements illustration, not a supported command.

## 11. Recovery, retries and safeguards

- **Transaction boundary** — assessment row and item checkpoint commit together; no transaction is held across DNS.
- **Lease** — 10 minutes; maximum 6 hours.
- **Concurrency** — default 2, maximum 4.
- **Attempts** — 3 per item; exhausted items become `FAILED` with `ATTEMPTS_EXHAUSTED`.
- **Explicit retry** — `--resume <campaign-id> --retry-failed --execute`, bounded to 3 generations; completed and skipped work is never repeated.
- **No automatic retry** — failed items wait for explicit operator action.
- **Interruption** — `SIGINT`/`SIGTERM` stops new claims, lets in-flight work finish and persist, marks the campaign `PAUSED` and exits 130.
- **Resume** — uses the frozen item set and recovers expired claims; it never re-selects candidates.
- **Duplicate completion** — identical replay is idempotent by correlation ID and terminal status; conflicting completion is rejected.
- **Duplicate execution** — terminal campaigns refuse execution, but a new `--execute` creates a new random campaign. Manifest-level duplicate prevention is absent.
- **Correlation** — the claim correlation ID becomes the assessment ID and is checked at completion.
- **Uncertainty** — DNS unavailable/degraded and component failures are recorded without inferring absence or disposability.
- **Independent audit** — `domain_assessments` holds the assessment ID, exact hostname, registrable domain, source/snapshot refs, lineage, timestamps, DNS/ASN facts, outcomes, policy and implementation versions, and `NOT_CLASSIFIED`.
- **Manifest association** — not stored. Database rows alone cannot prove the campaign corresponds to the frozen manifest.

## 12. Inherited Phase 6L.5 warnings

| ID | Warning |
|---|---|
| W-01 | Thirteen selected subjects are co-listed in the current FakeFilter snapshot; this is not independent corroboration. |
| W-02 | FakeFilter is stale and was not used for selection or corroboration. |
| W-03 | Source C remains supporting-only and ineligible for enforcement; listing is not disposability proof. |
| W-04 | Eight selected exact-host subjects belong to larger dynamic-DNS-style clusters. |
| W-05 | No publisher-provided update timestamp or per-domain first/last-seen timestamp exists. |
| W-06 | The sample is uniform over published subjects, not registrable domains, and is not statistically representative. |
| W-07 | No DNS, MX, SMTP or reputation verification has yet been performed on the 100 subjects. |

Additional campaign warnings:

| ID | Warning |
|---|---|
| W-08 | Campaign assessments record DNS/ASN observations only; they do not score or classify and must not be presented as disposability verdicts. |
| W-09 | Subject kind and manifest identity are not persisted, so database rows cannot prove the 92/8 mix or manifest identity. |
| W-10 | Concurrency is fixed at 2; there is no operator flag for this pilot. |
| W-11 | The 24-hour freshness rule could skip a subject assessed elsewhere first; the expected skip count is zero because none of the 100 was previously assessed. |

## 13. Existing operational state

| Item | Count |
|---|---:|
| Campaigns | 2, both `COMPLETED` |
| Campaign items | 35, all `COMPLETED` |
| Assessments | 35 rows / 25 distinct hostnames, all `NOT_CLASSIFIED` |
| SMTP-attempted assessments | 0 |
| Blocked domains / MX hosts / MX IPs | 0 / 0 / 0 |
| Allowed domains | 0 |
| Temporary restrictions | 0 |
| Verification logs | 0 |
| Domain intelligence | 0 |
| Velocity observations | 0 |
| Source snapshots / evidence rows | 4 / 15,871 |
| Current Source C rows | 11,098 |

The 100 sample subjects have **zero intersection** with existing campaign items, assessments, blocked domains or allowed domains. The two historic campaigns and all 35 historic assessments are unchanged.

## 14. Readiness decision

**`NOT_READY`**

Blockers:

- **B-01** — No frozen-manifest campaign input exists.
- **B-02** — Subject kind and manifest identity are not persisted.
- **B-03** — Campaign creation is not idempotent for a frozen manifest.

Machine-readable readiness codes: `MANIFEST_INPUT_NOT_SUPPORTED`,
`SOURCE_PROVENANCE_NOT_PRESERVED`, `SUBJECT_KIND_NOT_PERSISTED` and
`CAMPAIGN_CREATION_NOT_IDEMPOTENT` (B-01 spans the first two).

The frozen artifacts are valid, the database is unchanged, SMTP is structurally disabled and campaign execution is structurally enforcement-free. The blockers are input-contract and provenance gaps, not scoring or enforcement risks. Resolving them requires a separately reviewed implementation phase.

This phase does **not** authorize campaign creation or execution. A separate explicit operator authorization is required after the blockers are resolved and re-reviewed.

## 15. Verification and reproducibility

The audit is reproducible with:

```bash
npx tsx scripts/audit-phase-6m1.ts --json > ops/phase-6m1/campaign-plan.json
```

Verification gates:

- Focused Phase 6M.1 tests: **18/18**.
- Full suite: **1030/1030 across 32 files**.
- `npx tsc --noEmit`: clean.
- `npm run build`: clean, 2 runtime assets.
- `npm ls --depth=0`: unchanged, 11 packages.
- `git diff --check` and secret scan: clean.
- Manifest SHA-256 and sidecar: valid.
- Review SHA-256: valid.
- Blueprint MD5: `ea6d7108586a5bb0e4d6c7928a10fd3e`.
- DB SHA-256: `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4`, 4,743,168 bytes.
- SQLite `integrity_check` / `quick_check`: `ok`; foreign-key violations: 0.
- MMDB `ba7c4964…`, operator input `0769abfc…`, seed `6ddd3f1f…`, legacy DB `97e8d54f…`: unchanged.

The canonical database remained byte-identical before and after the audit.

## 16. Non-actions

- No campaign or campaign item was created.
- No assessment or reassessment was executed.
- No DNS query was sent to a selected domain.
- No SMTP connection or catch-all probe was attempted.
- No source, snapshot, evidence, scoring, classification, restriction, block, allowlist, verification-log, velocity or domain-intelligence row was written.
- No manifest, sidecar, review artifact or database byte was modified.
- No host DNS, VPN, NetworkManager, systemd-resolved or router configuration was changed.
- No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote-configuration change occurred.
