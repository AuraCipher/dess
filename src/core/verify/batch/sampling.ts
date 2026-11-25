/**
 * [DESS] verify/batch/sampling.ts — deterministic, reproducible, distributed
 * candidate sampling for larger campaigns (Phase 6K readiness).
 *
 * Phase 6I/6J selection takes the lexicographically first N exact hostnames.
 * That is deterministic but not distributed: a provider or prefix that sorts
 * first can dominate the sample. This sampler ranks every eligible exact
 * hostname by SHA-256(seed + NUL + hostname) and keeps the lowest N, giving a
 * stable pseudo-random sample across the WHOLE frozen population.
 *
 * Guarantees:
 *   - the same frozen candidates + seed + limit + exclusions always produce
 *     the same membership and fingerprint;
 *   - no DNS, SMTP, database write or source-evidence mutation;
 *   - exact hostname semantics are preserved (no parent/child collapsing and
 *     no inferred candidates);
 *   - optional exact exclusions (for example, candidates with a fresh
 *     successful assessment) are applied before ranking and reported;
 *   - the result is bounded by the requested limit and carries the seed and a
 *     fingerprint so a future campaign record can preserve them verbatim;
 *   - candidate objects are returned unchanged, retaining their existing
 *     source ids, snapshot ids and per-source references.
 */

import { createHash } from 'node:crypto';

import { VerificationUsageError } from '../errors';

/** Stable algorithm identity for persisted sampling provenance. */
export const DISTRIBUTED_SAMPLE_ALGORITHM = 'dess-distributed-sample-v1';

/** Minimum structural view of one frozen candidate. */
export interface DistributedSampleCandidate {
  readonly canonicalHostname: string;
}

export interface DistributedSampleOptions {
  /** Operator-supplied seed; the same seed + population is reproducible. */
  readonly seed: string;
  /** Maximum number of selected candidates (positive integer). */
  readonly limit: number;
  /**
   * Exact hostnames to exclude before ranking (for example, candidates whose
   * latest successful assessment is still fresh). Never widened or inferred.
   */
  readonly excludeHostnames?: readonly string[];
}

export interface DistributedSampleResult<T extends DistributedSampleCandidate> {
  readonly algorithm: typeof DISTRIBUTED_SAMPLE_ALGORITHM;
  /** The exact seed supplied by the operator (never normalized away). */
  readonly seed: string;
  readonly limit: number;
  /** Selected candidates in canonical-hostname order, bounded by `limit`. */
  readonly candidates: readonly T[];
  readonly selectedCount: number;
  /** Candidates remaining after exact exclusions. */
  readonly eligibleCount: number;
  readonly excludedCount: number;
  /** SHA-256 over the sorted eligible hostname population. */
  readonly populationFingerprint: string;
  /** SHA-256 over algorithm + seed + limit + population + selected hostnames. */
  readonly fingerprint: string;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function compareHostnames(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertOptions(options: DistributedSampleOptions): void {
  if (options === null || typeof options !== 'object') {
    throw new VerificationUsageError('INVALID_SAMPLE_OPTIONS', 'sample options must be an object');
  }
  if (typeof options.seed !== 'string' || options.seed.trim().length === 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SEED', 'sample seed must be a non-empty string');
  }
  if (!Number.isInteger(options.limit) || options.limit <= 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_LIMIT', 'sample limit must be a positive integer');
  }
  if (options.excludeHostnames !== undefined && !Array.isArray(options.excludeHostnames)) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_EXCLUSIONS',
      'sample exclusions must be an array of exact hostnames',
    );
  }
}

function assertCandidates<T extends DistributedSampleCandidate>(candidates: readonly T[]): void {
  if (!Array.isArray(candidates)) {
    throw new VerificationUsageError('INVALID_CANDIDATES', 'candidates must be an array');
  }
  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (
      candidate === null ||
      typeof candidate !== 'object' ||
      typeof candidate.canonicalHostname !== 'string' ||
      candidate.canonicalHostname.length === 0
    ) {
      throw new VerificationUsageError(
        'INVALID_CANDIDATE',
        'every sample candidate must carry a non-empty canonicalHostname',
      );
    }
    if (seen.has(candidate.canonicalHostname)) {
      throw new VerificationUsageError(
        'DUPLICATE_CANDIDATE_HOSTNAME',
        `exact hostname "${candidate.canonicalHostname}" appears more than once in the sample population`,
      );
    }
    seen.add(candidate.canonicalHostname);
  }
}

function collectExclusions(values: readonly string[] | undefined): Set<string> {
  const exclusions = new Set<string>();
  for (const value of values ?? []) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new VerificationUsageError(
        'INVALID_SAMPLE_EXCLUSIONS',
        'every sample exclusion must be a non-empty exact hostname',
      );
    }
    exclusions.add(value);
  }
  return exclusions;
}

/**
 * Selects a bounded, deterministic, distributed sample from an already-frozen
 * candidate population. Pure and side-effect free; persistence of the seed and
 * fingerprint belongs to the campaign record, not this function.
 */
export function selectDistributedSample<T extends DistributedSampleCandidate>(
  candidates: readonly T[],
  options: DistributedSampleOptions,
): DistributedSampleResult<T> {
  assertOptions(options);
  assertCandidates(candidates);
  const exclusions = collectExclusions(options.excludeHostnames);

  const eligible = candidates.filter((candidate) => !exclusions.has(candidate.canonicalHostname));
  const excludedCount = candidates.length - eligible.length;

  const ranked = eligible
    .map((candidate) => ({
      candidate,
      digest: sha256(`${options.seed}\u0000${candidate.canonicalHostname}`),
    }))
    .sort((a, b) =>
      a.digest < b.digest
        ? -1
        : a.digest > b.digest
          ? 1
          : compareHostnames(a.candidate.canonicalHostname, b.candidate.canonicalHostname),
    );

  const selected = ranked.slice(0, options.limit).map((entry) => entry.candidate);
  selected.sort((a, b) => compareHostnames(a.canonicalHostname, b.canonicalHostname));

  const eligibleHostnames = eligible
    .map((candidate) => candidate.canonicalHostname)
    .sort(compareHostnames);
  const populationFingerprint = sha256(eligibleHostnames.join('\n'));
  const selectedHostnames = selected.map((candidate) => candidate.canonicalHostname);
  const fingerprint = sha256(
    [
      DISTRIBUTED_SAMPLE_ALGORITHM,
      options.seed,
      String(options.limit),
      populationFingerprint,
      ...selectedHostnames,
    ].join('\n'),
  );

  return {
    algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
    seed: options.seed,
    limit: options.limit,
    candidates: selected,
    selectedCount: selected.length,
    eligibleCount: eligible.length,
    excludedCount,
    populationFingerprint,
    fingerprint,
  };
}
