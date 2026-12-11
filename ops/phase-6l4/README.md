# Phase 6L.4 — Deterministic 100-domain Source C sample

**Status: COMPLETE.** Exactly one deterministic 100-subject sample was generated
from the active Source C snapshot and frozen in `manifest.json` with a SHA-256
sidecar. No campaign, assessment, DNS verification, SMTP probe, source sync,
classification or enforcement action occurred.

## Preflight

- Branch `main`, starting HEAD `92c08ae2ed8cb4ea3b3810b7ff2859c7e8bb4c8b`
- Upstream `origin/main`, 32 ahead / 0 behind, computed without fetching
- Exactly one remote: `origin https://github.com/AuraCipher/dess.git`
- Clean working tree
- Blueprint MD5 `ea6d7108586a5bb0e4d6c7928a10fd3e`
- Canonical database SHA-256
  `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4`
- No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote
  configuration change

## Frozen parameters

| Parameter | Value |
|---|---|
| Source | `DESS-SRC-003` / Source C |
| Source selector | `sourcec` |
| Snapshot ID | `9b67e30c-c0d9-4242-911f-105b13039f30` |
| Artifact SHA-256 | `24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df` |
| Artifact size | 161,845 bytes |
| Sample size | 100 |
| Scope | `all` |
| Eligibility policy | `dess-sample-eligibility-v1` |
| Seed | `dess-phase-6l4-sourcec-20261211-v1` |
| Algorithm | `dess-distributed-sample-v1` |
| Sampler implementation | `dess-sample-plan-v1` |

The snapshot was **FRESH** at generation: retrieved
`2026-12-11T16:25:05.646Z`, approximately 445,522 ms (0.124 h) old against the
72-hour window.

## Generation

```bash
npm run verify:intel:batch -- \
  --db /home/hasan/flux/dess/src/core/data/dess.sqlite \
  --source sourcec \
  --sample-size 100 \
  --sample-seed dess-phase-6l4-sourcec-20261211-v1 \
  --sample-scope all --json
```

The sample-plan path opens the store read-only and cannot create a campaign,
write evidence or perform DNS/SMTP work. Exit code 0; no shortfall.

## Counts

| Measure | Count |
|---|---|
| Selected subjects | **100** |
| Root-domain selected | **92** |
| Exact-host selected | **8** |
| Eligible population | 11,073 |
| Previously assessed exclusions | 25 |
| Matched exclusions in pool | 25 |
| Unmatched exclusions | 0 |
| Shortfall | 0 |
| Eligible but not selected | 10,973 |

Selected exact-host subjects:

`calima.asso.st`, `dann.mywire.org`,
`gpt-mail-free-1721.dynv6.net`, `martenson-mail.theworkpc.com`,
`mr-email.fr.nf`, `randol.infos.st`, `taseek.cc.cd`, `x80.dpdns.org`.

## Fingerprints

| Fingerprint | SHA-256 |
|---|---|
| Candidate set | `fb0014d6182f2094ec1755b8b4abffe40972fe1be8b46a0c782a85a5cabc2450` |
| Exclusion set | `4ca88b0130f9c2f326c1dfe3a39e491f340865a5b6fed283e9338ae13f815fd1` |
| Population | `9c44e28e51504376497e7eb75571ff41a4e719d2ad4867c4be57ccee6b57aab5` |
| Selection | `befab8bdaeea7e1652ded96245c5bf8673b008d1f621ff08cbf7692373164a1a` |
| Sample-plan manifest | `7ad0d732a55b817ca562a601d389615727831f52abf893d1c072512fbb54b82f` |
| Previously assessed set | `ba070282e54a8cc6bf8e922e4ba917f99cbf941c0c4bcf722912f9ae5c12fc22` |

## Manifest

- `manifest.json`: 80,047 bytes, exact-byte SHA-256
  `eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9`
- `manifest.sha256`: matching sidecar, verified with `sha256sum -c`
- Generation timestamp: `2026-12-11T16:32:31.168Z`
- 100 candidate entries, 25 exclusion entries, 8 documented limitations

## Independent verification

- A separate in-memory rerun with the same seed, size, scope, snapshot and
  policy, but a different wall-clock value, reproduced all 100 selected
  subjects and all candidate objects exactly.
- Candidate-set, exclusion-set, population, selection and sample-plan manifest
  fingerprints matched the rerun and were independently recomputed from the
  read-only database and raw preview data.
- All 100 hostnames are unique and canonical under the existing validator.
- All 100 belong to snapshot `9b67e30c…` with source `DESS-SRC-003`; subject
  kind, registrable domain and provenance match the stored evidence.
- No selected hostname occurs in the 25-hostname previously assessed set.
- Root-domain plus exact-host counts equal 100.
- The sidecar matches the final manifest bytes exactly.

## Source provenance and limitations

- Source C is `SUPPORTING_ONLY`, role `SUPPORTING_ONLY_FEED`, classification
  support `EVIDENCE_SUPPORT_ONLY`, enforcement `INELIGIBLE`.
- Independence remains `POTENTIAL_CORRELATION`; Source C is not independent
  corroboration of FakeFilter.
- Source C claims do not prove disposability.
- `source_generated_at` is null; no publisher update timestamp exists.
- No Source C row has publisher first-seen or last-seen timestamps; DESS
  observation times are not publisher claims.
- All-scope sampling is uniform over eligible published subjects, not
  registrable domains; large dynamic-DNS clusters may be overrepresented.
- The sample is not a statistically representative estimate of the internet or
  of all disposable-email services.
- Recent retrieval does not establish recent per-domain verification.

## Non-actions and database integrity

- No campaign created or executed; campaigns remain 2, items 35, assessments 35.
- No domain assessment, reassessment, DNS verification or SMTP probe.
- No Source C or FakeFilter synchronization; FakeFilter remains untouched.
- No scoring, classification, restriction, allowlist or enforcement change.
- No DNS, VPN, NetworkManager, systemd-resolved or router change.
- Canonical SQLite is byte-identical before and after:
  `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4`,
  4,743,168 bytes; integrity/quick `ok`; empty foreign-key check.
- Active snapshots remain Source C `9b67e30c…` and FakeFilter `50b2bac1…`.

## Tests and build

- Sample-plan / sampler / batch-CLI / selection tests: **64/64** across 4 files.
- Full suite: **995/995** across 30 files.
- `npx tsc --noEmit`: clean.
- `npm run build`: clean, 2 assets.
- `npm ls --depth=0`: unchanged, 11 packages.
- `git diff --check` and secret scan: clean.
- Blueprint MD5 unchanged.
- MMDB `ba7c4964…`, operator input `0769abfc…`, seed `6ddd3f1f…` and legacy
  DB `97e8d54f…` unchanged.

## Immutability

The manifest and sidecar are frozen. Any new seed, snapshot, policy, scope or
size requires a new phase/sample identity and separate authorization. This
phase does not authorize campaign creation or assessment execution.
