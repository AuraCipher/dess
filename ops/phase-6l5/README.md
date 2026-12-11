# Phase 6L.5 — Independent audit of the frozen 100-subject Source C sample

**Decision: `MANIFEST_ACCEPTED_WITH_WARNINGS`**

This audit independently reconstructed the frozen Phase 6L.4 sample from the canonical read-only SQLite database and the committed manifest. It did not regenerate the sample, create or execute a campaign, perform DNS/SMTP verification, or change any source, assessment, scoring, classification, restriction or enforcement state.

The decision accepts the frozen manifest **for a separate campaign-review authorization decision only**. It does not authorize campaign creation or execution.

---

## 1. Scope and non-actions

Audited artifact:

| Field | Value |
|---|---|
| Manifest | `ops/phase-6l4/manifest.json` |
| Manifest bytes | 80,047 |
| Manifest SHA-256 | `eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9` |
| Sidecar | `ops/phase-6l4/manifest.sha256` (`sha256sum -c` OK) |
| Manifest schema | `dess-phase-6l4-sample-manifest-v1` |
| Phase | `6L.4` |
| Generation timestamp | `2026-12-11T16:32:31.168Z` (`1797006751168`) |
| Seed | `dess-phase-6l4-sourcec-20261211-v1` |
| Scope / size | `all` / 100 |
| Sampler | `dess-sample-plan-v1` |
| Algorithm | `dess-distributed-sample-v1` |
| Eligibility policy | `dess-sample-eligibility-v1` |
| Source | `DESS-SRC-003` |
| Snapshot | `9b67e30c-c0d9-4242-911f-105b13039f30` |
| Source artifact SHA-256 | `24c56d590a66d26d31210c65c1ba91a0fcde04834a0e3c067fe2d8aac869a5df` |
| Source artifact bytes | 161,845 |

Explicit non-actions during this phase:

- No fetch, push, merge, rebase, amend, history rewrite, branch switch or remote/upstream change.
- No manifest regeneration, replacement, seed/size/scope/policy change or sidecar rewrite.
- No campaign creation, resumption or execution; no domain assessment or reassessment.
- No DNS query, MX lookup, SMTP probe or reputation check against any sample member.
- No Source C or FakeFilter synchronization or refresh.
- No scoring, classification, allowlist/blocklist, restriction or enforcement change.
- No host DNS, VPN, NetworkManager, systemd-resolved or router change.
- No SQLite write, schema change, checkpoint or `VACUUM`.

The only added files are audit tooling, deterministic offline tests and review documentation/evidence. The manifest, sidecar, database, sources, campaigns, assessments, scoring, classification, restrictions, enforcement and host network settings were not modified.

---

## 2. Preflight

Preflight was performed without fetching.

| Check | Result |
|---|---|
| Branch | `main` |
| HEAD | `435f23b8280a73fba76cd7bf2826cbb598143ffc` |
| Upstream | `origin/main` |
| Ahead / behind | 35 / 0 |
| Remotes | one: `origin https://github.com/AuraCipher/dess.git` |
| Working tree before audit | clean |
| Blueprint MD5 | `ea6d7108586a5bb0e4d6c7928a10fd3e` |
| Database SHA-256 | `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4` |
| Database bytes | 4,743,168 |
| Manifest SHA-256 | `eecd43eb1f3916534cd7e9ad063e4c24f3b792fb755d6b431635b5e89eb76bc9` |
| Manifest sidecar | format valid, matches manifest |

Frozen Phase 6L.4 commits: `8cc9f87` (sample generation), `91b8016` (provenance/reproducibility documentation), `435f23b` (decision record).

---

## 3. Independence method

`scripts/audit-phase-6l5.ts` is a standalone read-only auditor. It does **not** import or call `buildSamplePlan`, `planSampleFromStore`, `selectDistributedSample` or any other sample-generation helper.

The auditor:

1. Opens `src/core/data/dess.sqlite` with `readonly: true` and `PRAGMA query_only = ON`.
2. Reads the manifest and sidecar as bytes before and after the audit to prove the manifest is unchanged.
3. Queries the current Source C evidence rows directly.
4. Queries `SELECT DISTINCT canonical_hostname FROM domain_assessments ORDER BY canonical_hostname ASC` directly.
5. Reconstructs eligibility as “current Source C row whose canonical hostname is not assessed.”
6. Re-implements the documented ranking with `node:crypto`: `SHA-256(seed + NUL + canonicalHostname)`, ascending digest, hostname tie-break, lowest 100.
7. Re-implements the candidate-set, exclusion-set, population, selection, previously-assessed and manifest fingerprint line contracts from raw rows.
8. Re-validates every selected hostname through the canonical source-hostname validator and compares kind, registrable domain, snapshot and provenance against the database.
9. Recomputes distribution, concentration, FakeFilter co-listing and operational state.
10. Re-hashes the database after closing/reading to prove the canonical file did not change.

`tests/phase-6l5-audit.test.ts` covers the independent ranking, every fingerprint contract and the distribution summaries with fixed offline fixtures. It does not touch the canonical database or the manifest.

---

## 4. Population and eligibility reconstruction

| Quantity | Audited value |
|---|---|
| Source C current rows (`present_in_current = 1`) | 11,098 |
| Source C withdrawn rows | 6 |
| Source C total evidence rows | 11,104 |
| Current root-domain rows | 10,099 |
| Current exact-host rows | 999 |
| Assessment rows | 35 |
| Distinct assessed hostnames | 25 |
| Assessed hostnames present in current pool | 25 |
| Assessed hostnames absent from current pool | 0 |
| Invalid/non-canonical assessed hostnames | 0 |
| **Eligible population** | **11,073** |
| Eligible root-domain subjects | 10,086 |
| Eligible exact-host subjects | 987 |
| Excluded root-domain subjects | 13 |
| Excluded exact-host subjects | 12 |
| Duplicate current hostnames | none |
| Current rows failing canonical/kind/registrable/snapshot validation | 0 |

Arithmetic: `11,098 − 25 = 11,073`. The 25 exclusions are exactly the 25 distinct assessed hostnames; every exclusion reason is `PREVIOUSLY_ASSESSED`; no other exclusion reason occurs.

The manifest’s 25 exclusions are set-equal to the database’s assessed hostnames. No selected subject is previously assessed.

---

## 5. Selection reproduction

Independent ranking selected exactly the same 100 hostnames as the frozen manifest:

- missing from manifest: **none**
- extra in manifest: **none**
- selected subjects unique: **yes**
- selected root-domain subjects: **92**
- selected exact-host subjects: **8**
- selected kind percentages: **92.0% / 8.0%**
- eligible-population kind percentages: **91.0864% / 8.9136%**
- percentage-point deltas: **+0.9136 / −0.9136**

The first ten ranked subjects are `lazerbade.com, boxlet.ru, swiftsummit.bond, zain.site, inwagit.com, xxxhi.cc, x80.dpdns.org, taseek.cc.cd, zovion.com, mr-email.fr.nf`.

### Fingerprints

All six fingerprints were independently recomputed from raw rows and match the manifest exactly:

| Fingerprint | Value | Match |
|---|---|---|
| Candidate set | `fb0014d6182f2094ec1755b8b4abffe40972fe1be8b46a0c782a85a5cabc2450` | yes |
| Exclusion set | `4ca88b0130f9c2f326c1dfe3a39e491f340865a5b6fed283e9338ae13f815fd1` | yes |
| Population | `9c44e28e51504376497e7eb75571ff41a4e719d2ad4867c4be57ccee6b57aab5` | yes |
| Selection | `befab8bdaeea7e1652ded96245c5bf8673b008d1f621ff08cbf7692373164a1a` | yes |
| Manifest | `7ad0d732a55b817ca562a601d389615727831f52abf893d1c072512fbb54b82f` | yes |
| Previously assessed | `ba070282e54a8cc6bf8e922e4ba917f99cbf941c0c4bcf722912f9ae5c12fc22` | yes |

The manifest fingerprint was recomputed twice: once using the database-derived selected rows and once using the manifest’s own selected rows. Both equal the manifest’s recorded value, which demonstrates internal self-consistency as well as database agreement.

---

## 6. Per-subject provenance

Every one of the 100 selected subjects passed all per-subject checks:

- canonical hostname round-trips through the repository’s source-hostname validator;
- entry kind agrees with both the validator and the stored evidence row;
- registrable domain agrees with both the validator and the stored evidence row;
- row belongs to `DESS-SRC-003`, snapshot `9b67e30c-c0d9-4242-911f-105b13039f30`, `present_in_current = 1`;
- lineage state is `POTENTIAL_CORRELATION`;
- source ID, source name, role and qualification match the Source C descriptor;
- artifact SHA-256 matches the frozen Source C artifact;
- `sourceFirstSeen` and `sourceLastSeen` are null for every subject;
- eligibility is `ELIGIBLE` and `previouslyAssessed` is false;
- no subject is withdrawn, assessed or duplicated.

No candidate carries FakeFilter provenance, and no FakeFilter candidate was selected. All 100 candidates are Source C only.

---

## 7. Exclusions

The manifest contains exactly 25 exclusions, one for each distinct assessed hostname:

- all reason `PREVIOUSLY_ASSESSED`;
- all bound to `DESS-SRC-003` and snapshot `9b67e30c-c0d9-4242-911f-105b13039f30`;
- all kinds match the current evidence rows;
- all detail strings match the frozen detail;
- none is selected;
- no extra, missing or duplicate exclusion.

The 35 assessment rows collapse to 25 distinct hostnames; this is why the exclusion count is 25, not 35. The remaining 10 assessment rows refer to hostnames already counted by the distinct set.

---

## 8. Source policy and qualification

Policy authority is the code source registry, cross-checked against the manifest and the database snapshot:

| Dimension | Value |
|---|---|
| Source ID | `DESS-SRC-003` |
| Role | `SUPPORTING_ONLY_FEED` |
| Qualification | `SUPPORTING_ONLY` |
| Classification support | `EVIDENCE_SUPPORT_ONLY` |
| Enforcement eligibility | `INELIGIBLE` |
| Independence with FakeFilter | `POTENTIAL_CORRELATION` |
| FakeFilter independence with Source C | `POTENTIAL_CORRELATION` |
| Snapshot validation | `validated` |
| Snapshot activated | yes |
| Publisher update timestamp | absent (`source_generated_at = null`) |
| Per-domain first/last seen | absent for all 11,098 current rows |
| Provider attribution | absent for all 11,098 current rows |
| Lineage state | `POTENTIAL_CORRELATION` for all 11,098 current rows |

No qualification was promoted. Source C remains supporting-only evidence and remains ineligible for classification or enforcement use on its own.

---

## 9. Distribution and concentration

### 9.1 Subject kinds

| Subject kind | Selected | Selected % | Population | Population % | Delta |
|---|---:|---:|---:|---:|---:|
| Root domain | 92 | 92.0000 | 10,086 | 91.0864 | +0.9136 pp |
| Exact host | 8 | 8.0000 | 987 | 8.9136 | −0.9136 pp |
| **Total** | **100** | **100** | **11,073** | **100** | — |

The selected kind mix closely tracks the eligible population. This is descriptive, not a statistical test.

### 9.2 Registrable-domain concentration

| Quantity | Selected | Eligible population |
|---|---:|---:|
| Unique registrable domains | 100 | 10,143 |
| Largest registrable-domain cluster | 1 | 336 (`dynv6.net`) |
| Multi-subject registrable clusters | 0 | 39 |
| Cluster-size distribution | all 100 singletons | 10,104 singletons; 39 multi-subject clusters |

The selected 100 subjects cover 100 distinct registrable domains; no registrable domain contributes more than one selected subject.

The population contains 39 multi-subject registrable clusters. The largest are `dynv6.net` (336), `fr.nf` (77), `eu.cc` (72), `cc.cd` (42), `pp.ua` (29), `ccwu.cc` (27), `loseyourip.com` (25), `ooguy.com` (25), `mywire.org` (24) and `camdvr.org` (23).

### 9.3 Selected exact hosts and suffix clusters

| Selected exact host | Registrable domain | Eligible exact hosts under domain | Selected root parent | Root entry present in Source C |
|---|---|---:|---|---|
| `calima.asso.st` | `asso.st` | 4 | no | no |
| `dann.mywire.org` | `mywire.org` | 24 | no | no |
| `gpt-mail-free-1721.dynv6.net` | `dynv6.net` | 336 | no | no |
| `martenson-mail.theworkpc.com` | `theworkpc.com` | 20 | no | no |
| `mr-email.fr.nf` | `fr.nf` | 77 | no | no |
| `randol.infos.st` | `infos.st` | 16 | no | no |
| `taseek.cc.cd` | `cc.cd` | 42 | no | no |
| `x80.dpdns.org` | `dpdns.org` | 23 | no | no |

All eight selected exact hosts belong to registrable domains with multiple eligible exact hosts. None has a selected root parent, and none of their registrable domains appears as a root entry in Source C. This is consistent with subject-level sampling of dynamic-DNS-style names; it is not evidence that any provider, domain or host is disposable, malicious, inactive or abandoned.

Source C stores no provider attribution (`providers` is null for every row), so the suffixes above are **hostname patterns, not proven provider identities**.

### 9.4 Namespace and TLD distribution

The selected sample spans 43 unique TLDs; the eligible population spans 257. The population spans 288 unique public suffixes; the selected sample spans 43 unique public suffixes. Three selected names use multi-label public suffixes — `collegewh.edu.pl` (`edu.pl`), `emailtemporario.com.br` (`com.br`) and `pntvipveo45k.io.vn` (`io.vn`) — so the equal selected TLD and suffix counts are coincidental, not evidence that every selected name uses a single-label suffix.

| TLD | Selected | Population | Population % | Expected selected | Delta |
|---|---:|---:|---:|---:|---:|
| `.com` | 23 | 3,314 | 29.9287 | 29.9287 | −6.9287 pp |
| `.net` | 10 | 827 | 7.4686 | 7.4686 | +2.5314 pp |
| `.xyz` | 10 | 691 | 6.2404 | 6.2404 | +3.7596 pp |
| `.org` | 5 | 466 | 4.2084 | 4.2084 | +0.7916 pp |
| `.top` | 3 | 233 | 2.1042 | 2.1042 | +0.8958 pp |
| `.lol` | 3 | 121 | 1.0927 | 1.0927 | +1.9073 pp |
| `.bond` | 2 | 287 | 2.5919 | 2.5919 | −0.5919 pp |
| `.de` | 2 | 216 | 1.9507 | 1.9507 | +0.0493 pp |
| `.us` | 2 | 180 | 1.6256 | 1.6256 | +0.3744 pp |
| `.shop` | 2 | 179 | 1.6165 | 1.6165 | +0.3835 pp |
| `.me` | 2 | 178 | 1.6075 | 1.6075 | +0.3925 pp |
| `.tk` | 2 | 101 | 0.9121 | 0.9121 | +1.0879 pp |
| `.ml` | 2 | 74 | 0.6683 | 0.6683 | +1.3317 pp |
| `.skin` | 2 | 66 | 0.5960 | 0.5960 | +1.4040 pp |
| `.st` | 2 | 26 | 0.2348 | 0.2348 | +1.7652 pp |

These deviations are reported for transparency. With 100 draws from a long-tailed namespace, they are not evidence of sampler bias or of domain quality.

### 9.5 Naming observations

| Observation | Count |
|---|---:|
| Selected hostnames containing `mail` | 17 |
| Containing `temp` | 1 |
| Containing `trash` | 1 |
| Containing `spam` | 1 |
| Containing `fake` | 0 |
| Containing `disposable` | 0 |
| All-numeric first label | 1 (`662602718.xyz`) |
| Punycode (`xn--`) | 0 |
| Non-ASCII | 0 |
| Maximum hostname length | 28 |
| Maximum label count | 3 |
| Two-label hostnames | 89 |
| Three-label hostnames | 11 |

Naming is recorded as an observation only. It is not used to infer disposability, maliciousness, inactivity or abandonment, and no risk score is assigned.

---

## 10. FakeFilter isolation and co-listing

Source isolation is intact:

- `fakeFilterCandidatesUsed = false`;
- `crossSourceMerging = false`;
- every candidate’s `sourceId` is `DESS-SRC-003`;
- no candidate carries FakeFilter provenance;
- no FakeFilter hostname was used for selection, qualification or corroboration;
- FakeFilter correlation remains `POTENTIAL_CORRELATION`.

Separately, **13 of the 100 selected hostnames also occur in the current FakeFilter view** (12 root-domain subjects and 1 exact host, `dann.mywire.org`). That is 13.0% of the sample. The eligible population overlap is 1,688 of 11,073 (15.2443%).

The 13 co-listed hostnames are: `7novels.com`, `ahmadizhar.net`, `akmail.in`, `arapgege.app`, `capcutmm.shop`, `dann.mywire.org`, `exespay.com`, `gimpmail.com`, `henrikoffice.us`, `inwagit.com`, `jbsze.net`, `viavuive.net` and `were-w.top`.

This is hostname co-listing in two independently sourced views, not provenance mixing. It does mean those 13 subjects cannot be treated as isolated from FakeFilter ecosystem overlap, and it weakens any claim of independent attribution for them.

The active FakeFilter snapshot (`50b2bac1-4701-4eb5-a19e-cc80fce66236`, artifact `82b4f7d9…`, 4,767 current rows) was approximately 391.56 hours old at audit time and is **STALE** under the 72-hour policy. It was not refreshed or used.

---

## 11. Database and operational state

| Check | Result |
|---|---|
| Database SHA-256 before audit | `b4dd222d22c0d969b9c77d1473ee521752ee859d6a8879569d90fb7eb4ebace4` |
| Database SHA-256 after audit | same |
| Database bytes before/after | 4,743,168 / 4,743,168 |
| SQLite `integrity_check` | `ok` |
| SQLite `quick_check` | `ok` |
| Foreign-key violations | 0 |
| Journal mode | `wal` |
| User tables / indexes | 16 / 23 |
| Total evidence rows / current | 15,871 / 15,865 |
| Snapshots | 4 |
| Active snapshots | Source C `9b67e30c…`; FakeFilter `50b2bac1…` |
| Campaigns | 2, both `COMPLETED` |
| Campaign items | 35 |
| Assessments | 35 rows, 25 distinct hostnames |
| Blocked domains | 0 |
| Allowed domains | 0 |
| Active temporary domain restrictions | 0 |
| Domain-intelligence rows | 0 |
| Verification logs | 0 |
| Selected subjects in campaign items / assessments / blocked / allowed / restrictions / intelligence / verification logs | 0 in each |

WAL/SHM files are SQLite shared-memory sidecars and are gitignored. They were present before and after the audit (WAL 0 bytes, SHM 32,768 bytes); the canonical main database file remained byte-identical. No checkpoint or write was issued.

There is no active campaign conflict and no existing enforcement or operational artifact that intersects the sample.

---

## 12. Audit checks

All audit checks passed:

| Check | Result |
|---|---|
| Manifest checksum and sidecar | PASS |
| Manifest unchanged during audit | PASS |
| Manifest schema and identity | PASS |
| Manifest fingerprints | PASS |
| Population reconstructed | PASS |
| Selection reproducible | PASS |
| Per-subject provenance | PASS |
| Exclusions match assessed hostnames | PASS |
| Source policy unchanged | PASS |
| FakeFilter isolation | PASS |
| SQLite unchanged | PASS |
| SQLite integrity | PASS |
| SQLite counts | PASS |
| Existing operational state | PASS |
| **All checks** | **PASS (0 failed)** |

The machine-readable evidence is `ops/phase-6l5/review.json`, generated at `2026-12-11T17:06:50.257Z` by `scripts/audit-phase-6l5.ts`. It contains the full selected list, per-subject provenance checks, exclusion entries, distribution tables, source-policy checks, FakeFilter overlap and database checks.

---

## 13. Warnings

| ID | Warning |
|---|---|
| W-01 | 13/100 selected subjects (13.0%) are co-listed in the current FakeFilter view. This is not provenance mixing, but it weakens independent attribution for those subjects. |
| W-02 | All eight selected exact hosts belong to registrable domains with multiple eligible exact hosts (largest: `dynv6.net`, 336). Subject-level sampling makes exact-host results over-represent dynamic-DNS-style suffixes relative to registrable domains. |
| W-03 | Namespace deviations exist (`.xyz` +3.7596 pp, `.com` −6.9287 pp and others). With 100 draws these are descriptive only, not evidence of sampler bias. |
| W-04 | Source C has no publisher update timestamp and no per-domain first-seen/last-seen timestamps. `FRESH` describes recent retrieval only; it does not establish recent per-domain verification. |
| W-05 | Source C remains supporting-only, non-independent evidence. Selection is candidate discovery, not proof of disposability, maliciousness, inactivity or shared infrastructure. |
| W-06 | The active FakeFilter snapshot is stale (~391.56 h) and was not used. Any future corroboration requires separately authorized refresh; this sample cannot supply independent FakeFilter confirmation. |
| W-07 | No DNS, MX, SMTP or reputation verification was performed. Selected names may change resolution or availability before a campaign runs; the manifest is a point-in-time selection. |
| W-08 | The 100-subject all-scope sample is not a statistically representative estimate of the internet or of all disposable-email services, and it is not stratified by registrable domain. |

These warnings are inherent in the source and the sampling design. They do not invalidate the frozen manifest, but they must be carried into campaign design, attribution and interpretation.

---

## 14. Limitations

- Source C is supporting-only evidence; a selected hostname is not proof of disposability, maliciousness, inactivity or abandonment.
- Source C is not independent corroboration of FakeFilter; the recorded independence state remains `POTENTIAL_CORRELATION`.
- Source C provides no publisher update timestamp; `source_generated_at` is null.
- Source C provides no per-domain publisher first-seen or last-seen timestamps; DESS observation times are not publisher claims.
- All-scope sampling is uniform over eligible published subjects, not over registrable domains; dynamic-DNS-style exact hosts can be over-represented.
- The 100-subject sample is not statistically representative of the internet or of all disposable-email services.
- The raw source artifact is not persisted in the repository; the artifact hash is verified against the canonical snapshot record, not by re-downloading the artifact.
- The active FakeFilter snapshot is stale and was not used; the 13 co-listed subjects cannot isolate Source C from FakeFilter ecosystem overlap.
- No DNS, MX, SMTP or reputation verification was performed; a Source C listing does not establish that a domain currently resolves or accepts mail.
- The frozen sample is a point-in-time selection; later source drift or dynamic-DNS changes are outside this audit.
- No risk score, quality score or maliciousness inference is assigned anywhere in this audit.

---

## 15. Reproducibility

```bash
# Manifest integrity
(cd ops/phase-6l4 && sha256sum -c manifest.sha256)

# Independent audit (read-only database; emits review evidence)
npx tsx scripts/audit-phase-6l5.ts --json

# Focused deterministic offline tests
npx vitest run tests/phase-6l5-audit.test.ts

# Full verification
npx tsc --noEmit
npm test
npm run build
```

Expected audit outcome: 11,073 eligible subjects, 100 independently selected subjects, all six fingerprints matching, zero failed checks, decision `MANIFEST_ACCEPTED_WITH_WARNINGS`.

A fresh run will produce a new `generatedAt` and a new “age at audit”; those are the only expected time-dependent values. The manifest, population, selection, fingerprints and warnings are deterministic.

---

## 16. Recommendation

**`MANIFEST_ACCEPTED_WITH_WARNINGS`**

Every structural, provenance, eligibility, fingerprint, source-policy and database-integrity check passed. The manifest is internally consistent, independently reproducible and byte-identical to the frozen Phase 6L.4 artifact.

Conditions carried forward:

1. This audit does not authorize campaign creation or execution; a separate explicit operator authorization is required.
2. Carry the FakeFilter co-listing and dynamic-DNS suffix-clustering warnings into campaign design and attribution analysis.
3. Do not treat Source C listing, selection, clustering or naming as disposability, maliciousness, inactivity or shared-infrastructure proof.
4. Re-verify the manifest SHA-256 and sidecar before any campaign creation; the manifest is immutable and must not be regenerated.
5. Keep Source C at `SUPPORTING_ONLY` / `EVIDENCE_SUPPORT_ONLY` / `INELIGIBLE` and preserve `POTENTIAL_CORRELATION` with FakeFilter.
6. Any DNS/SMTP/reputation checks, campaign execution or FakeFilter refresh require separate authorization.

No campaign is created, resumed or executed by this review.
