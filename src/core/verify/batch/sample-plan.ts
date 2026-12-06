/**
 * [DESS] verify/batch/sample-plan.ts — auditable sample eligibility and
 * manifest building for a future distributed pilot (Phase 6L.2).
 *
 * This module is PREPARATION ONLY. It never creates a campaign, never writes a
 * sample file, never performs DNS/SMTP work and never mutates evidence,
 * assessments, snapshots, classification or enforcement state. It accepts a
 * read-only store and REFUSES to run otherwise.
 *
 * Eligibility policy (first applicable reason wins; one reason per excluded
 * row, so the counts sum to the evaluated row count):
 *   1. UNKNOWN_SOURCE             — the row's source is outside this plan.
 *   2. SOURCE_NOT_ACTIVATED       — the source has no validated active snapshot.
 *   3. SNAPSHOT_MISMATCH          — current-view row from a non-active snapshot.
 *   4. INVALID_CANONICAL_HOSTNAME — the stored hostname is not a valid hostname.
 *   5. NON_CANONICAL_HOSTNAME     — it would change under trim/lowercase/IDNA/
 *                                   trailing-dot normalization; never repaired
 *                                   into two spellings of one subject.
 *   6. METADATA_MISMATCH          — stored registrable-domain/entry-kind
 *                                   disagrees with a fresh recomputation.
 *   7. DUPLICATE_HOSTNAME         — same source lists an identical row twice;
 *                                   only the first deterministic occurrence stays.
 *   8. CONFLICTING_DUPLICATE      — same source lists the hostname twice with
 *                                   different metadata; every occurrence is excluded.
 *   9. OUT_OF_SCOPE               — entry kind not requested by the explicit scope.
 *  10. PREVIOUSLY_ASSESSED        — DESS already assessed this hostname (any
 *                                   attempt, successful or failed).
 *
 * Scope is an explicit view over the PUBLISHED entries, never an inferred
 * hierarchy: `root_domain`, `exact_host` or `all`. No quota or stratification
 * is invented. Source C is SUPPORTING_ONLY: a selected hostname is an
 * assessment subject, never proof of disposability and never independent
 * corroboration.
 *
 * The candidate-set, exclusion-set, population, selection and whole-manifest
 * fingerprints are deterministic. Time-dependent advisory fields (age,
 * freshness state, generatedAtMs) are reported but excluded from the manifest
 * fingerprint; snapshot identity, artifact hash and counters are included.
 */

import { createHash } from 'node:crypto';

import {
  DEFAULT_SOURCE_FRESHNESS_WINDOW_MS,
  type EvidenceLineageState,
  type SourceDomainEvidenceRecord,
  type SourceEntryKind,
  type SourceFreshnessSnapshot,
  type SourceFreshnessState,
  type SourceSnapshotRecord,
} from '../../db/local-store';
import { validateSourceHostname } from '../../sync/domain-validation';
import { getIntelligenceSource, SOURCEC_SOURCE_ID } from '../../sync/source-registry';
import type { IntelSourceId, SourceDescriptor } from '../../sync/types';
import { VerificationUsageError } from '../errors';
import {
  DISTRIBUTED_SAMPLE_ALGORITHM,
  selectDistributedSample,
  type DistributedSampleResult,
} from './sampling';

/** Stable manifest identity for a future immutable sample record. */
export const SAMPLE_PLAN_VERSION = 'dess-sample-plan-v1';
/** Stable eligibility policy identity; any rule change requires a new value. */
export const SAMPLE_ELIGIBILITY_POLICY = 'dess-sample-eligibility-v1';
/** Hard bound for a single audited preview; larger plans need a policy review. */
export const MAX_SAMPLE_SIZE = 1000;

/** Explicit view over the published entry kinds; no hierarchy is inferred. */
export type SampleScope = 'all' | 'root_domain' | 'exact_host';

export const SAMPLE_EXCLUSION_REASONS = [
  'UNKNOWN_SOURCE',
  'SOURCE_NOT_ACTIVATED',
  'SNAPSHOT_MISMATCH',
  'INVALID_CANONICAL_HOSTNAME',
  'NON_CANONICAL_HOSTNAME',
  'METADATA_MISMATCH',
  'DUPLICATE_HOSTNAME',
  'CONFLICTING_DUPLICATE',
  'OUT_OF_SCOPE',
  'PREVIOUSLY_ASSESSED',
] as const;

export type SampleExclusionReason = (typeof SAMPLE_EXCLUSION_REASONS)[number];

/** Static policy statements copied into every manifest. */
export const SAMPLE_PLAN_POLICY_NOTES: readonly string[] = Object.freeze([
  'Source C (DESS-SRC-003) is SUPPORTING_ONLY: selection is candidate discovery, never proof of disposability and never independent corroboration.',
  'Selection never classifies, blocks, restricts, enforces or changes an assessment, evidence row, snapshot or verification result.',
  'The assessment unit is the exact published hostname; no parent/child inference, no PSL widening and no undocumented stratification is applied.',
  'Previously assessed hostnames are excluded from the eligible population, including hostnames whose latest attempt failed.',
  'Only the current view (present_in_current = 1) of an activated snapshot contributes candidates; withdrawn entries are outside the plan universe.',
]);

export interface SamplePlanSnapshotInput {
  readonly snapshotId: string;
  readonly retrievedAt: number;
  readonly artifactSha256: string | null;
  readonly artifactBytes: number | null;
  readonly parsedCount: number;
  readonly acceptedCount: number;
  readonly rejectedCount: number;
  readonly duplicateCount: number;
  readonly sourceGeneratedAt: number | null;
  readonly parserVersion: string | null;
  readonly importerVersion: string | null;
}

export interface SamplePlanSourceInput {
  readonly descriptor: SourceDescriptor;
  readonly activeSnapshot: SamplePlanSnapshotInput | null;
  readonly freshnessState: SourceFreshnessState;
}

export interface SamplePlanEvidenceRow {
  readonly sourceId: string;
  readonly snapshotId: string;
  readonly canonicalHostname: string;
  readonly registrableDomain: string;
  readonly entryKind: SourceEntryKind;
  readonly lineageState: EvidenceLineageState;
  readonly sourceFirstSeen: number | null;
  readonly sourceLastSeen: number | null;
  readonly presentInCurrent: boolean;
}

export interface SamplePlanOptions {
  /** Operator-supplied seed, preserved verbatim. */
  readonly seed: string;
  /** Requested sample size (positive integer, bounded by maxSize). */
  readonly size: number;
  /** Entry-kind view; default `all` (published entries exactly as listed). */
  readonly scope?: SampleScope;
  /** Clock override (Unix ms); default Date.now(). Advisory only. */
  readonly nowMs?: number;
  /** Snapshot freshness window; default DEFAULT_SOURCE_FRESHNESS_WINDOW_MS. */
  readonly freshnessWindowMs?: number;
  /** Hard size cap; defaults to MAX_SAMPLE_SIZE. */
  readonly maxSize?: number;
}

/** Minimal read-only store surface; no write method exists by construction. */
export interface SamplePlanStore {
  isReadOnly(): boolean;
  getActiveSourceSnapshot(sourceId: string): SourceSnapshotRecord | null;
  getCurrentSourceEvidence(sourceId: string): SourceDomainEvidenceRecord[];
  getSourceFreshness(
    sourceId: string,
    options?: { nowMs?: number; freshnessWindowMs?: number },
  ): SourceFreshnessSnapshot;
  listAssessedHostnames(): string[];
}

export interface SamplePlanStoreOptions extends SamplePlanOptions {
  /** Sources to read; default is the supporting Source C feed only. */
  readonly sourceIds?: readonly IntelSourceId[];
}

export interface SamplePlanSourceReport {
  readonly sourceId: string;
  readonly name: string;
  readonly role: string;
  readonly qualification: string;
  readonly classificationSupport: string;
  readonly enforcementEligibility: string;
  readonly snapshot: SamplePlanSnapshotInput | null;
  readonly freshnessState: SourceFreshnessState;
  readonly freshnessWindowMs: number;
  readonly snapshotAgeMs: number | null;
  readonly currentRows: number;
  readonly eligibleRows: number;
}

export interface SamplePlanExclusion {
  readonly sourceId: string;
  readonly snapshotId: string;
  readonly canonicalHostname: string;
  readonly entryKind: SourceEntryKind | null;
  readonly reason: SampleExclusionReason;
  readonly detail: string | null;
}

export interface SamplePlanSourceRef {
  readonly sourceId: string;
  readonly sourceName: string;
  readonly role: string;
  readonly qualification: string;
  readonly snapshotId: string;
  readonly snapshotRetrievedAt: number;
  readonly artifactSha256: string | null;
  readonly sourceFirstSeen: number | null;
  readonly sourceLastSeen: number | null;
  readonly lineageState: EvidenceLineageState;
}

export interface SamplePlanCandidate {
  readonly canonicalHostname: string;
  readonly registrableDomain: string;
  readonly entryKind: SourceEntryKind;
  readonly sourceIds: string[];
  readonly sourceSnapshotIds: string[];
  readonly sourceRefs: SamplePlanSourceRef[];
  lineageState: EvidenceLineageState;
}

export interface SamplePlanWarning {
  readonly code: string;
  readonly message: string;
}

export interface SamplePlanFingerprints {
  /** SHA-256 over eligible candidates (hostname + kind + provenance). */
  readonly candidateSet: string;
  /** SHA-256 over every exclusion (reason + identity + detail). */
  readonly exclusionSet: string;
  /** SHA-256 over the sorted eligible hostnames (the sampler's population). */
  readonly population: string;
  /** The sampler's complete selection fingerprint. */
  readonly selection: string;
  /** SHA-256 over the stable manifest projection below. */
  readonly manifest: string;
}

export interface SamplePlanManifest {
  readonly manifestVersion: typeof SAMPLE_PLAN_VERSION;
  readonly eligibilityPolicy: typeof SAMPLE_ELIGIBILITY_POLICY;
  readonly algorithm: typeof DISTRIBUTED_SAMPLE_ALGORITHM;
  /** Wall-clock audit timestamp; deliberately excluded from fingerprints. */
  readonly generatedAtMs: number;
  readonly seed: string;
  readonly requestedSize: number;
  readonly selectedCount: number;
  readonly shortfallCount: number;
  /** Eligible candidates not selected by the explicit size bound. */
  readonly truncatedCount: number;
  readonly scope: SampleScope;
  readonly sources: SamplePlanSourceReport[];
  readonly eligibility: {
    readonly currentRowsEvaluated: number;
    /** Rows outside the current view; counted, never silently discarded. */
    readonly notCurrentRowsIgnored: number;
    readonly excludedRows: number;
    readonly eligibleCandidates: number;
    readonly excludedByReason: Readonly<Record<SampleExclusionReason, number>>;
  };
  readonly previouslyAssessed: {
    readonly totalAssessedHostnames: number;
    readonly canonicalAssessedHostnames: number;
    /** Assessed hostnames that also occur in the current candidate pool. */
    readonly intersectingPoolCount: number;
    /** SHA-256 over the sorted intersecting assessed hostnames. */
    readonly fingerprint: string;
    readonly invalidAssessedHostnames: number;
  };
  readonly fingerprints: SamplePlanFingerprints;
  readonly selected: SamplePlanCandidate[];
  readonly exclusions: SamplePlanExclusion[];
  readonly unmatchedExclusions: readonly string[];
  readonly warnings: SamplePlanWarning[];
  readonly policyNotes: string[];
}

interface ResolvedOptions {
  readonly seed: string;
  readonly size: number;
  readonly scope: SampleScope;
  readonly nowMs: number;
  readonly freshnessWindowMs: number;
  readonly maxSize: number;
}

interface CanonicalClassificationValid {
  readonly ok: true;
  readonly canonicalHostname: string;
  readonly registrableDomain: string;
  readonly entryKind: SourceEntryKind;
}

interface CanonicalClassificationInvalid {
  readonly ok: false;
  readonly reason: 'INVALID_CANONICAL_HOSTNAME' | 'NON_CANONICAL_HOSTNAME';
  readonly detail: string;
}

type CanonicalClassification = CanonicalClassificationValid | CanonicalClassificationInvalid;

interface NormalizedRow {
  readonly row: SamplePlanEvidenceRow;
  readonly canonicalHostname: string;
  readonly registrableDomain: string;
  readonly entryKind: SourceEntryKind;
}

const SCOPE_VALUES: readonly SampleScope[] = ['all', 'root_domain', 'exact_host'];

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareNullableNumbers(a: number | null, b: number | null): number {
  if (a === b) return 0;
  if (a === null) return -1;
  if (b === null) return 1;
  return a - b;
}

function resolveScope(value: SampleScope | undefined): SampleScope {
  const scope = value ?? 'all';
  if (!SCOPE_VALUES.includes(scope)) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_SCOPE',
      `sample scope must be one of ${SCOPE_VALUES.join(' | ')}`,
    );
  }
  return scope;
}

function resolveOptions(options: SamplePlanOptions): ResolvedOptions {
  if (options === null || typeof options !== 'object') {
    throw new VerificationUsageError('INVALID_SAMPLE_OPTIONS', 'sample plan options must be an object');
  }
  const maxSize = options.maxSize ?? MAX_SAMPLE_SIZE;
  if (!Number.isInteger(maxSize) || maxSize <= 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SIZE', 'sample maxSize must be a positive integer');
  }
  if (!Number.isInteger(options.size) || options.size <= 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SIZE', 'sample size must be a positive integer');
  }
  if (options.size > maxSize) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_SIZE',
      `sample size must not exceed ${maxSize} candidates`,
    );
  }
  const nowMs = options.nowMs ?? Date.now();
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_CLOCK', 'sample nowMs must be a non-negative finite number');
  }
  const freshnessWindowMs = options.freshnessWindowMs ?? DEFAULT_SOURCE_FRESHNESS_WINDOW_MS;
  if (!Number.isInteger(freshnessWindowMs) || freshnessWindowMs <= 0) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_CLOCK',
      'sample freshnessWindowMs must be a positive integer',
    );
  }
  return {
    seed: options.seed,
    size: options.size,
    scope: resolveScope(options.scope),
    nowMs,
    freshnessWindowMs,
    maxSize,
  };
}

/**
 * Classifies one stored hostname. Repair is used ONLY to name the canonical
 * form in a NON_CANONICAL_HOSTNAME diagnostic — it is never used to include
 * the row, so the frozen population cannot acquire a second spelling.
 */
function classifyCanonicalHostname(hostname: string): CanonicalClassification {
  const direct = validateSourceHostname(hostname);
  if (direct.valid) {
    if (direct.canonicalHostname === hostname) {
      return {
        ok: true,
        canonicalHostname: direct.canonicalHostname,
        registrableDomain: direct.registrableDomain,
        entryKind: direct.entryKind,
      };
    }
    return {
      ok: false,
      reason: 'NON_CANONICAL_HOSTNAME',
      detail: `canonical=${direct.canonicalHostname}`,
    };
  }
  if (typeof hostname === 'string') {
    const repaired = hostname.trim().toLowerCase().replace(/\.+$/u, '');
    if (repaired.length > 0 && repaired !== hostname) {
      const normalized = validateSourceHostname(repaired);
      if (normalized.valid) {
        return {
          ok: false,
          reason: 'NON_CANONICAL_HOSTNAME',
          detail: `canonical=${normalized.canonicalHostname}`,
        };
      }
    }
  }
  return {
    ok: false,
    reason: 'INVALID_CANONICAL_HOSTNAME',
    detail: direct.errorCode,
  };
}

function compareEvidenceRows(a: SamplePlanEvidenceRow, b: SamplePlanEvidenceRow): number {
  return (
    compareStrings(a.sourceId, b.sourceId) ||
    compareStrings(a.canonicalHostname, b.canonicalHostname) ||
    compareStrings(a.snapshotId, b.snapshotId) ||
    compareStrings(a.registrableDomain, b.registrableDomain) ||
    compareStrings(a.entryKind, b.entryKind) ||
    compareStrings(a.lineageState, b.lineageState) ||
    compareNullableNumbers(a.sourceFirstSeen, b.sourceFirstSeen) ||
    compareNullableNumbers(a.sourceLastSeen, b.sourceLastSeen)
  );
}

const LINEAGE_ORDER: readonly EvidenceLineageState[] = [
  'UNKNOWN',
  'POTENTIAL_CORRELATION',
  'SHARED_LINEAGE',
  'INDEPENDENT',
];

function weakestLineageState(states: readonly EvidenceLineageState[]): EvidenceLineageState {
  if (states.length === 0) return 'UNKNOWN';
  let weakest = states[0];
  for (const state of states) {
    if (LINEAGE_ORDER.indexOf(state) < LINEAGE_ORDER.indexOf(weakest)) weakest = state;
  }
  return weakest;
}

function emptyReasonCounts(): Record<SampleExclusionReason, number> {
  const counts = {} as Record<SampleExclusionReason, number>;
  for (const reason of SAMPLE_EXCLUSION_REASONS) counts[reason] = 0;
  return counts;
}

function exclusionLine(exclusion: SamplePlanExclusion): string {
  return [
    exclusion.reason,
    exclusion.sourceId,
    exclusion.snapshotId,
    exclusion.canonicalHostname,
    exclusion.entryKind ?? '-',
    exclusion.detail ?? '-',
  ].join('\t');
}

function candidateLine(candidate: SamplePlanCandidate): string {
  return [
    candidate.canonicalHostname,
    candidate.entryKind,
    candidate.registrableDomain,
    candidate.sourceIds.join(','),
    candidate.sourceSnapshotIds.join(','),
    candidate.lineageState,
  ].join('\t');
}

function snapshotInput(snapshot: SamplePlanSnapshotInput | null): string {
  if (snapshot === null) return 'none';
  return [
    snapshot.snapshotId,
    String(snapshot.retrievedAt),
    snapshot.artifactSha256 ?? 'none',
    String(snapshot.artifactBytes ?? 0),
    String(snapshot.parsedCount),
    String(snapshot.acceptedCount),
    String(snapshot.rejectedCount),
    String(snapshot.duplicateCount),
    snapshot.sourceGeneratedAt === null ? 'none' : String(snapshot.sourceGeneratedAt),
    snapshot.parserVersion ?? 'none',
    snapshot.importerVersion ?? 'none',
  ].join('\t');
}

function scopeNote(scope: SampleScope): string {
  switch (scope) {
    case 'root_domain':
      return 'Scope root_domain assesses registrable-domain entries only; exact-host entries are reported OUT_OF_SCOPE.';
    case 'exact_host':
      return 'Scope exact_host assesses published subdomain entries only; root-domain entries are reported OUT_OF_SCOPE.';
    case 'all':
      return 'Scope all preserves each published entry exactly as listed; no quota or stratification by entry kind is applied.';
  }
}

/**
 * Pure eligibility + manifest builder. Every input is explicit, so the same
 * inputs always produce byte-identical fingerprints regardless of array order.
 */
export function buildSamplePlan(input: {
  readonly sources: readonly SamplePlanSourceInput[];
  readonly evidence: readonly SamplePlanEvidenceRow[];
  readonly assessedHostnames: readonly string[];
  readonly options: SamplePlanOptions;
}): SamplePlanManifest {
  if (input === null || typeof input !== 'object') {
    throw new VerificationUsageError('INVALID_SAMPLE_PLAN', 'sample plan input must be an object');
  }
  const options = resolveOptions(input.options);
  if (!Array.isArray(input.sources) || input.sources.length === 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SOURCES', 'sample plan requires at least one source');
  }
  if (!Array.isArray(input.evidence)) {
    throw new VerificationUsageError('INVALID_SAMPLE_EVIDENCE', 'sample evidence must be an array');
  }
  if (!Array.isArray(input.assessedHostnames)) {
    throw new VerificationUsageError('INVALID_SAMPLE_ASSESSMENTS', 'assessed hostnames must be an array');
  }

  const sourceById = new Map<string, SamplePlanSourceInput>();
  for (const source of input.sources) {
    const sourceId = source?.descriptor?.sourceId;
    if (typeof sourceId !== 'string' || sourceId.length === 0) {
      throw new VerificationUsageError('INVALID_SAMPLE_SOURCES', 'every source needs a descriptor identity');
    }
    if (sourceById.has(sourceId)) {
      throw new VerificationUsageError('INVALID_SAMPLE_SOURCES', `source "${sourceId}" appears more than once`);
    }
    sourceById.set(sourceId, source);
  }

  const warnings: SamplePlanWarning[] = [];
  const exclusions: SamplePlanExclusion[] = [];
  const excludedByReason = emptyReasonCounts();
  const currentRowsBySource = new Map<string, number>();
  const eligibleRowsBySource = new Map<string, number>();

  const exclude = (
    row: SamplePlanEvidenceRow,
    reason: SampleExclusionReason,
    detail: string | null,
  ): void => {
    excludedByReason[reason] += 1;
    exclusions.push({
      sourceId: row.sourceId,
      snapshotId: row.snapshotId,
      canonicalHostname: row.canonicalHostname,
      entryKind: row.entryKind ?? null,
      reason,
      detail,
    });
  };

  const notCurrentRowsIgnored = input.evidence.filter((row) => row.presentInCurrent !== true).length;
  const currentRows = input.evidence
    .filter((row) => row.presentInCurrent === true)
    .slice()
    .sort(compareEvidenceRows);

  const normalized: NormalizedRow[] = [];
  for (const row of currentRows) {
    currentRowsBySource.set(row.sourceId, (currentRowsBySource.get(row.sourceId) ?? 0) + 1);
    const source = sourceById.get(row.sourceId);
    if (source === undefined) {
      exclude(row, 'UNKNOWN_SOURCE', 'source is not part of this sample plan');
      continue;
    }
    if (source.activeSnapshot === null) {
      exclude(row, 'SOURCE_NOT_ACTIVATED', 'source has no validated active snapshot');
      continue;
    }
    if (row.snapshotId !== source.activeSnapshot.snapshotId) {
      exclude(row, 'SNAPSHOT_MISMATCH', `active=${source.activeSnapshot.snapshotId}`);
      continue;
    }
    const classified = classifyCanonicalHostname(row.canonicalHostname);
    if (!classified.ok) {
      exclude(row, classified.reason, classified.detail);
      continue;
    }
    if (row.registrableDomain !== classified.registrableDomain) {
      exclude(
        row,
        'METADATA_MISMATCH',
        `registrable_domain stored=${row.registrableDomain} computed=${classified.registrableDomain}`,
      );
      continue;
    }
    if (row.entryKind !== classified.entryKind) {
      exclude(
        row,
        'METADATA_MISMATCH',
        `entry_kind stored=${row.entryKind} computed=${classified.entryKind}`,
      );
      continue;
    }
    normalized.push({
      row,
      canonicalHostname: classified.canonicalHostname,
      registrableDomain: classified.registrableDomain,
      entryKind: classified.entryKind,
    });
  }

  /* Duplicate handling is per source: the same hostname listed by two sources
   * is a legitimate merged candidate, never a duplicate. */
  const groups = new Map<string, NormalizedRow[]>();
  for (const row of normalized) {
    const key = `${row.row.sourceId}\u0000${row.canonicalHostname}`;
    const group = groups.get(key);
    if (group === undefined) groups.set(key, [row]);
    else group.push(row);
  }

  const survivors: NormalizedRow[] = [];
  const groupKeys = [...groups.keys()].sort(compareStrings);
  for (const key of groupKeys) {
    const group = groups.get(key)!;
    if (group.length === 1) {
      survivors.push(group[0]);
      continue;
    }
    const [first] = group;
    const conflicts: string[] = [];
    for (const field of [
      'snapshotId',
      'registrableDomain',
      'entryKind',
      'lineageState',
      'sourceFirstSeen',
      'sourceLastSeen',
    ] as const) {
      if (group.some((entry) => entry.row[field] !== first.row[field])) conflicts.push(field);
    }
    if (conflicts.length > 0) {
      for (const entry of group) {
        exclude(entry.row, 'CONFLICTING_DUPLICATE', `conflict=${conflicts.sort(compareStrings).join(',')}`);
      }
      continue;
    }
    survivors.push(first);
    for (const duplicate of group.slice(1)) {
      exclude(duplicate.row, 'DUPLICATE_HOSTNAME', `duplicate_rows=${group.length}`);
    }
  }

  /* Canonical assessed-hostname projection. A repairable non-canonical stored
   * assessment still excludes its canonical subject; an invalid value is
   * reported instead of being silently ignored. */
  const assessedCanonical = new Set<string>();
  let invalidAssessedHostnames = 0;
  for (const hostname of input.assessedHostnames) {
    if (typeof hostname !== 'string' || hostname.length === 0) {
      invalidAssessedHostnames += 1;
      continue;
    }
    const classified = classifyCanonicalHostname(hostname);
    if (classified.ok) {
      assessedCanonical.add(classified.canonicalHostname);
    } else if (classified.reason === 'NON_CANONICAL_HOSTNAME') {
      const canonical = classified.detail.startsWith('canonical=')
        ? classified.detail.slice('canonical='.length)
        : null;
      if (canonical === null) invalidAssessedHostnames += 1;
      else assessedCanonical.add(canonical);
    } else {
      invalidAssessedHostnames += 1;
    }
  }

  const poolHostnames = new Set(normalized.map((row) => row.canonicalHostname));
  const assessedInPool = [...assessedCanonical].filter((hostname) => poolHostnames.has(hostname)).sort(compareStrings);

  const inScope = (entryKind: SourceEntryKind): boolean =>
    options.scope === 'all' || options.scope === entryKind;

  for (const entry of survivors.slice().sort((a, b) =>
    compareStrings(a.row.sourceId, b.row.sourceId) ||
    compareStrings(a.canonicalHostname, b.canonicalHostname),
  )) {
    if (!inScope(entry.entryKind)) {
      exclude(entry.row, 'OUT_OF_SCOPE', `scope=${options.scope}`);
      continue;
    }
    if (assessedCanonical.has(entry.canonicalHostname)) {
      exclude(entry.row, 'PREVIOUSLY_ASSESSED', 'an assessment attempt already exists for this hostname');
      continue;
    }
    eligibleRowsBySource.set(entry.row.sourceId, (eligibleRowsBySource.get(entry.row.sourceId) ?? 0) + 1);
  }

  /* Merge surviving per-source claims by exact canonical hostname. */
  const merged = new Map<string, SamplePlanCandidate>();
  for (const entry of survivors.slice().sort((a, b) =>
    compareStrings(a.canonicalHostname, b.canonicalHostname) ||
    compareStrings(a.row.sourceId, b.row.sourceId),
  )) {
    const source = sourceById.get(entry.row.sourceId)!;
    const snapshot = source.activeSnapshot!;
    if (!inScope(entry.entryKind)) continue;
    if (assessedCanonical.has(entry.canonicalHostname)) continue;
    const ref: SamplePlanSourceRef = {
      sourceId: entry.row.sourceId,
      sourceName: source.descriptor.name,
      role: source.descriptor.role,
      qualification: source.descriptor.qualification,
      snapshotId: snapshot.snapshotId,
      snapshotRetrievedAt: snapshot.retrievedAt,
      artifactSha256: snapshot.artifactSha256,
      sourceFirstSeen: entry.row.sourceFirstSeen,
      sourceLastSeen: entry.row.sourceLastSeen,
      lineageState: entry.row.lineageState,
    };
    const existing = merged.get(entry.canonicalHostname);
    if (existing === undefined) {
      merged.set(entry.canonicalHostname, {
        canonicalHostname: entry.canonicalHostname,
        registrableDomain: entry.registrableDomain,
        entryKind: entry.entryKind,
        sourceIds: [entry.row.sourceId],
        sourceSnapshotIds: [snapshot.snapshotId],
        sourceRefs: [ref],
        lineageState: entry.row.lineageState,
      });
    } else {
      existing.sourceIds.push(entry.row.sourceId);
      existing.sourceSnapshotIds.push(snapshot.snapshotId);
      existing.sourceRefs.push(ref);
      existing.lineageState = weakestLineageState([existing.lineageState, entry.row.lineageState]);
    }
  }
  const candidates = [...merged.values()].sort((a, b) =>
    compareStrings(a.canonicalHostname, b.canonicalHostname),
  );

  const selection: DistributedSampleResult<SamplePlanCandidate> = selectDistributedSample(candidates, {
    seed: options.seed,
    limit: options.size,
  });

  exclusions.sort((a, b) =>
    SAMPLE_EXCLUSION_REASONS.indexOf(a.reason) - SAMPLE_EXCLUSION_REASONS.indexOf(b.reason) ||
    compareStrings(a.sourceId, b.sourceId) ||
    compareStrings(a.canonicalHostname, b.canonicalHostname) ||
    compareStrings(a.snapshotId, b.snapshotId) ||
    compareStrings(a.entryKind ?? '', b.entryKind ?? '') ||
    compareStrings(a.detail ?? '', b.detail ?? ''),
  );

  const candidateSetFingerprint = sha256(candidates.map(candidateLine).join('\n'));
  const exclusionSetFingerprint = sha256(exclusions.map(exclusionLine).join('\n'));
  const assessedInPoolFingerprint = sha256(assessedInPool.join('\n'));

  const sourceReports: SamplePlanSourceReport[] = [...sourceById.values()]
    .sort((a, b) => compareStrings(a.descriptor.sourceId, b.descriptor.sourceId))
    .map((source) => {
      const snapshot = source.activeSnapshot;
      return {
        sourceId: source.descriptor.sourceId,
        name: source.descriptor.name,
        role: source.descriptor.role,
        qualification: source.descriptor.qualification,
        classificationSupport: source.descriptor.classificationSupport,
        enforcementEligibility: source.descriptor.enforcementEligibility,
        snapshot,
        freshnessState: source.freshnessState,
        freshnessWindowMs: options.freshnessWindowMs,
        snapshotAgeMs: snapshot === null ? null : options.nowMs - snapshot.retrievedAt,
        currentRows: currentRowsBySource.get(source.descriptor.sourceId) ?? 0,
        eligibleRows: eligibleRowsBySource.get(source.descriptor.sourceId) ?? 0,
      };
    });

  for (const source of sourceReports) {
    if (source.snapshot === null) {
      warnings.push({
        code: 'SOURCE_NOT_ACTIVATED',
        message: `${source.sourceId} has no validated active snapshot; it contributes no candidates.`,
      });
      continue;
    }
    if (source.freshnessState === 'STALE') {
      warnings.push({
        code: 'SOURCE_SNAPSHOT_STALE',
        message:
          `${source.sourceId} active snapshot is ${Math.round((source.snapshotAgeMs ?? 0) / 3_600_000)} h old ` +
          `(window ${source.freshnessWindowMs / 3_600_000} h); staleness is reported, never hidden, and no sync is performed.`,
      });
    } else if (source.freshnessState === 'DEGRADED') {
      warnings.push({
        code: 'SOURCE_SNAPSHOT_DEGRADED',
        message: `${source.sourceId} has a last-good snapshot but its most recent sync attempt failed.`,
      });
    } else if (source.freshnessState === 'NEVER_SYNCED') {
      warnings.push({
        code: 'SOURCE_NEVER_SYNCED',
        message: `${source.sourceId} has never completed a validated sync.`,
      });
    }
  }
  if (invalidAssessedHostnames > 0) {
    warnings.push({
      code: 'INVALID_ASSESSED_HOSTNAME',
      message:
        `${invalidAssessedHostnames} stored assessed hostname(s) are not canonical or valid; ` +
        'they cannot match a candidate and are reported rather than ignored.',
    });
  }
  if (assessedInPool.length > 0) {
    warnings.push({
      code: 'PREVIOUSLY_ASSESSED_EXCLUDED',
      message: `${assessedInPool.length} assessed hostname(s) occur in the current pool and were excluded from eligibility.`,
    });
  }
  if (selection.unmatchedExclusionCount > 0) {
    warnings.push({
      code: 'UNMATCHED_EXCLUSIONS',
      message: `${selection.unmatchedExclusionCount} explicit exclusion(s) matched no candidate.`,
    });
  }
  const shortfallCount = Math.max(0, options.size - selection.selectedCount);
  if (shortfallCount > 0) {
    warnings.push({
      code: 'SAMPLE_SHORTFALL',
      message:
        `requested ${options.size} but only ${selection.selectedCount} eligible candidate(s) exist; ` +
        'the plan never fills the gap from excluded or out-of-scope rows.',
    });
  }
  const truncatedCount = Math.max(0, candidates.length - selection.selectedCount);
  if (truncatedCount > 0) {
    warnings.push({
      code: 'SAMPLE_TRUNCATED',
      message:
        `${truncatedCount} eligible candidate(s) are not selected by the explicit size bound; ` +
        'they remain in the candidate-set fingerprint and are never silently dropped.',
    });
  }
  if (selection.selectedCount === 0) {
    warnings.push({
      code: 'NO_ELIGIBLE_CANDIDATES',
      message: 'no candidate passed the eligibility policy; no sample can be formed from this snapshot.',
    });
  }

  const manifestLines = [
    'DESS-SAMPLE-MANIFEST',
    SAMPLE_PLAN_VERSION,
    SAMPLE_ELIGIBILITY_POLICY,
    DISTRIBUTED_SAMPLE_ALGORITHM,
    `seed=${options.seed}`,
    `size=${options.size}`,
    `scope=${options.scope}`,
    ...sourceReports.map((source) =>
      [
        'source',
        source.sourceId,
        source.role,
        source.qualification,
        source.classificationSupport,
        source.enforcementEligibility,
        snapshotInput(source.snapshot),
      ].join('\t'),
    ),
    `evaluated=${currentRows.length}`,
    `not_current_ignored=${notCurrentRowsIgnored}`,
    `eligible=${candidates.length}`,
    `excluded=${exclusions.length}`,
    ...SAMPLE_EXCLUSION_REASONS.map((reason) => `excluded_reason=${reason}\t${excludedByReason[reason]}`),
    `previously_assessed=${assessedInPool.length}\t${assessedCanonical.size}\t${input.assessedHostnames.length}\t${invalidAssessedHostnames}\t${assessedInPoolFingerprint}`,
    `candidate_set=${candidateSetFingerprint}`,
    `exclusion_set=${exclusionSetFingerprint}`,
    `population=${selection.populationFingerprint}`,
    `selection=${selection.fingerprint}`,
    ...selection.candidates.map((candidate) => `selected=${candidateLine(candidate)}`),
  ];
  const manifestFingerprint = sha256(manifestLines.join('\n'));

  return {
    manifestVersion: SAMPLE_PLAN_VERSION,
    eligibilityPolicy: SAMPLE_ELIGIBILITY_POLICY,
    algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
    generatedAtMs: options.nowMs,
    seed: options.seed,
    requestedSize: options.size,
    selectedCount: selection.selectedCount,
    shortfallCount,
    truncatedCount,
    scope: options.scope,
    sources: sourceReports,
    eligibility: {
      currentRowsEvaluated: currentRows.length,
      notCurrentRowsIgnored,
      excludedRows: exclusions.length,
      eligibleCandidates: candidates.length,
      excludedByReason,
    },
    previouslyAssessed: {
      totalAssessedHostnames: input.assessedHostnames.length,
      canonicalAssessedHostnames: assessedCanonical.size,
      intersectingPoolCount: assessedInPool.length,
      fingerprint: assessedInPoolFingerprint,
      invalidAssessedHostnames,
    },
    fingerprints: {
      candidateSet: candidateSetFingerprint,
      exclusionSet: exclusionSetFingerprint,
      population: selection.populationFingerprint,
      selection: selection.fingerprint,
      manifest: manifestFingerprint,
    },
    selected: selection.candidates.map((candidate) => ({
      canonicalHostname: candidate.canonicalHostname,
      registrableDomain: candidate.registrableDomain,
      entryKind: candidate.entryKind,
      sourceIds: [...candidate.sourceIds],
      sourceSnapshotIds: [...candidate.sourceSnapshotIds],
      sourceRefs: candidate.sourceRefs.map((ref) => ({ ...ref })),
      lineageState: candidate.lineageState,
    })),
    exclusions,
    unmatchedExclusions: selection.unmatchedExclusions,
    warnings,
    policyNotes: [...SAMPLE_PLAN_POLICY_NOTES, scopeNote(options.scope)],
  };
}

function snapshotFromStore(snapshot: SourceSnapshotRecord): SamplePlanSnapshotInput {
  return {
    snapshotId: snapshot.snapshotId,
    retrievedAt: snapshot.retrievedAt,
    artifactSha256: snapshot.artifactSha256,
    artifactBytes: snapshot.artifactBytes,
    parsedCount: snapshot.parsedCount,
    acceptedCount: snapshot.acceptedCount,
    rejectedCount: snapshot.rejectedCount,
    duplicateCount: snapshot.duplicateCount,
    sourceGeneratedAt: snapshot.sourceGeneratedAt,
    parserVersion: snapshot.parserVersion,
    importerVersion: snapshot.importerVersion,
  };
}

/**
 * Store-backed planner. REFUSES a writable connection so a preview can never
 * create a campaign or mutate evidence as a side effect. Reads exactly the
 * selected sources' current views plus DESS's assessed-hostname projection.
 */
export function planSampleFromStore(
  store: SamplePlanStore,
  options: SamplePlanStoreOptions,
): SamplePlanManifest {
  if (store === null || typeof store !== 'object') {
    throw new VerificationUsageError('INVALID_SAMPLE_PLAN', 'sample plan store is required');
  }
  if (typeof store.isReadOnly !== 'function' || !store.isReadOnly()) {
    throw new VerificationUsageError(
      'SAMPLE_PLAN_REQUIRES_READ_ONLY',
      'sample planning requires a read-only store; no campaign, evidence or assessment write is permitted',
    );
  }
  const sourceIds = options.sourceIds === undefined ? [SOURCEC_SOURCE_ID] : [...options.sourceIds];
  if (sourceIds.length === 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SOURCES', 'at least one source must be selected');
  }
  const seen = new Set<string>();
  const descriptors: SourceDescriptor[] = [];
  for (const sourceId of sourceIds) {
    if (seen.has(sourceId)) {
      throw new VerificationUsageError('INVALID_SAMPLE_SOURCES', `source "${sourceId}" was selected more than once`);
    }
    seen.add(sourceId);
    try {
      descriptors.push(getIntelligenceSource(sourceId));
    } catch {
      throw new VerificationUsageError('UNKNOWN_SOURCE', `unknown intelligence source "${sourceId}"`);
    }
  }

  const nowMs = options.nowMs ?? Date.now();
  const freshnessWindowMs = options.freshnessWindowMs ?? DEFAULT_SOURCE_FRESHNESS_WINDOW_MS;
  const sources: SamplePlanSourceInput[] = descriptors.map((descriptor) => {
    const snapshot = store.getActiveSourceSnapshot(descriptor.sourceId);
    const freshness = store.getSourceFreshness(descriptor.sourceId, { nowMs, freshnessWindowMs });
    return {
      descriptor,
      activeSnapshot: snapshot === null ? null : snapshotFromStore(snapshot),
      freshnessState: freshness.state,
    };
  });

  const evidence: SamplePlanEvidenceRow[] = [];
  for (const sourceId of sourceIds) {
    for (const row of store.getCurrentSourceEvidence(sourceId)) {
      evidence.push({
        sourceId: row.sourceId,
        snapshotId: row.snapshotId,
        canonicalHostname: row.canonicalHostname,
        registrableDomain: row.registrableDomain,
        entryKind: row.entryKind,
        lineageState: row.lineageState,
        sourceFirstSeen: row.sourceFirstSeen,
        sourceLastSeen: row.sourceLastSeen,
        presentInCurrent: row.presentInCurrent,
      });
    }
  }

  return buildSamplePlan({
    sources,
    evidence,
    assessedHostnames: store.listAssessedHostnames(),
    options: {
      seed: options.seed,
      size: options.size,
      scope: options.scope,
      nowMs,
      freshnessWindowMs,
      maxSize: options.maxSize,
    },
  });
}
