/**
 * [DESS] verify/batch/sampling.ts — deterministic, reproducible, distributed
 * candidate sampling for larger campaigns (Phase 6K readiness; audited and
 * hardened in Phase 6L.2).
 *
 * Phase 6I/6J selection takes the lexicographically first N exact hostnames.
 * That is deterministic but not distributed: a provider or prefix that sorts
 * first can dominate the sample. This sampler ranks every eligible hostname by
 * SHA-256(seed + NUL + hostname) and keeps the lowest N, giving a stable
 * pseudo-random sample across the WHOLE frozen population.
 *
 * Guarantees:
 *   - the same frozen candidates + seed + limit + exclusions always produce
 *     the same membership and fingerprint, regardless of input order;
 *   - no DNS, SMTP, database write or source-evidence mutation;
 *   - hostname semantics are preserved (no parent/child collapsing and no
 *     inferred candidates); root-domain and exact-host entries are both valid
 *     subjects because the sampler never widens or narrows an entry;
 *   - candidates must already be CANONICAL: lowercase ASCII, no trailing dot,
 *     no surrounding whitespace and no Unicode. Non-canonical input is
 *     rejected instead of silently repaired, so a frozen population can never
 *     acquire two spellings of the same subject;
 *   - optional exact exclusions (for example, candidates with a fresh
 *     successful assessment) are applied before ranking; matched and unmatched
 *     exclusions are reported separately and an unmatched exclusion never
 *     silently disappears;
 *   - the seed is preserved verbatim but must be a bounded printable string
 *     with no control characters or lone UTF-16 surrogates, so the hashed
 *     input is unambiguous;
 *   - the result is bounded by the requested limit and carries the seed and
 *     fingerprints so a future campaign record can preserve them verbatim;
 *   - candidate objects are returned unchanged, retaining their existing
 *     source ids, snapshot ids and per-source references.
 */

import { createHash } from 'node:crypto';

import { validateSourceHostname } from '../../sync/domain-validation';
import { VerificationUsageError } from '../errors';

/** Stable algorithm identity for persisted sampling provenance. */
export const DISTRIBUTED_SAMPLE_ALGORITHM = 'dess-distributed-sample-v1';

/** Bounded seed length; long enough for a descriptive pilot seed. */
export const MAX_SAMPLE_SEED_LENGTH = 256;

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
   * Exact canonical hostnames to exclude before ranking (for example,
   * candidates whose latest successful assessment is still fresh). Never
   * widened or inferred.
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
  /** Exclusions that matched an eligible candidate, sorted. */
  readonly matchedExclusions: readonly string[];
  /** Exclusions that matched no candidate, sorted; never silently ignored. */
  readonly unmatchedExclusions: readonly string[];
  readonly unmatchedExclusionCount: number;
  /** SHA-256 over the sorted eligible hostname population. */
  readonly populationFingerprint: string;
  /**
   * SHA-256 over algorithm + seed + limit + sorted matched exclusions +
   * population + selected hostnames. Unmatched exclusions are reported but
   * excluded from the fingerprint because they changed nothing.
   */
  readonly fingerprint: string;
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function compareHostnames(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Control characters (C0, DEL, C1) and Unicode line/paragraph separators. */
const SEED_CONTROL_PATTERN = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/;
/** Lone UTF-16 surrogates cannot be encoded unambiguously as UTF-8. */
const LONE_SURROGATE_PATTERN =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function assertSeed(seed: unknown): asserts seed is string {
  if (typeof seed !== 'string' || seed.trim().length === 0) {
    throw new VerificationUsageError('INVALID_SAMPLE_SEED', 'sample seed must be a non-empty string');
  }
  if (seed.length > MAX_SAMPLE_SEED_LENGTH) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_SEED',
      `sample seed must not exceed ${MAX_SAMPLE_SEED_LENGTH} characters`,
    );
  }
  if (SEED_CONTROL_PATTERN.test(seed)) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_SEED',
      'sample seed must not contain control characters',
    );
  }
  if (LONE_SURROGATE_PATTERN.test(seed)) {
    throw new VerificationUsageError(
      'INVALID_SAMPLE_SEED',
      'sample seed must not contain lone UTF-16 surrogates',
    );
  }
}

/**
 * Requires `hostname` to already be the canonical form produced by the Phase
 * 6B validator. Normalizing here would create a second spelling of the same
 * frozen subject, so repair is explicitly rejected.
 */
function assertCanonicalHostname(
  hostname: string,
  invalidCode: string,
  nonCanonicalCode: string,
  label: string,
): void {
  const validated = validateSourceHostname(hostname);
  if (!validated.valid) {
    throw new VerificationUsageError(
      invalidCode,
      `${label} "${hostname}" is not a valid hostname (${validated.errorCode}): ${validated.message}`,
    );
  }
  if (validated.canonicalHostname !== hostname) {
    throw new VerificationUsageError(
      nonCanonicalCode,
      `${label} "${hostname}" is not canonical; canonical form is "${validated.canonicalHostname}"`,
    );
  }
}

function assertOptions(options: DistributedSampleOptions): void {
  if (options === null || typeof options !== 'object') {
    throw new VerificationUsageError('INVALID_SAMPLE_OPTIONS', 'sample options must be an object');
  }
  assertSeed(options.seed);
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
    assertCanonicalHostname(
      candidate.canonicalHostname,
      'INVALID_CANDIDATE',
      'NON_CANONICAL_CANDIDATE',
      'sample candidate',
    );
    if (seen.has(candidate.canonicalHostname)) {
      throw new VerificationUsageError(
        'DUPLICATE_CANDIDATE_HOSTNAME',
        `hostname "${candidate.canonicalHostname}" appears more than once in the sample population`,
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
    assertCanonicalHostname(
      value,
      'INVALID_SAMPLE_EXCLUSIONS',
      'NON_CANONICAL_EXCLUSION',
      'sample exclusion',
    );
    exclusions.add(value);
  }
  return exclusions;
}

/**
 * Selects a bounded, deterministic, distributed sample from an already-frozen
 * candidate population. Pure and side-effect free; persistence of the seed and
 * fingerprints belongs to the campaign record, not this function.
 */
export function selectDistributedSample<T extends DistributedSampleCandidate>(
  candidates: readonly T[],
  options: DistributedSampleOptions,
): DistributedSampleResult<T> {
  assertOptions(options);
  assertCandidates(candidates);
  const exclusions = collectExclusions(options.excludeHostnames);

  const eligible = candidates.filter((candidate) => !exclusions.has(candidate.canonicalHostname));
  const candidateHostnames = new Set(candidates.map((candidate) => candidate.canonicalHostname));
  const matchedExclusions = [...exclusions]
    .filter((hostname) => candidateHostnames.has(hostname))
    .sort(compareHostnames);
  const unmatchedExclusions = [...exclusions]
    .filter((hostname) => !candidateHostnames.has(hostname))
    .sort(compareHostnames);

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

  const sortedEligibleHostnames = eligible
    .map((candidate) => candidate.canonicalHostname)
    .sort(compareHostnames);
  const populationFingerprint = sha256(sortedEligibleHostnames.join('\n'));
  const selectedHostnames = selected.map((candidate) => candidate.canonicalHostname);
  const fingerprint = sha256(
    [
      DISTRIBUTED_SAMPLE_ALGORITHM,
      options.seed,
      String(options.limit),
      ...matchedExclusions.map((hostname) => `exclude:${hostname}`),
      `population:${populationFingerprint}`,
      ...selectedHostnames.map((hostname) => `select:${hostname}`),
    ].join('\n'),
  );

  return {
    algorithm: DISTRIBUTED_SAMPLE_ALGORITHM,
    seed: options.seed,
    limit: options.limit,
    candidates: selected,
    selectedCount: selected.length,
    eligibleCount: eligible.length,
    excludedCount: matchedExclusions.length,
    matchedExclusions,
    unmatchedExclusions,
    unmatchedExclusionCount: unmatchedExclusions.length,
    populationFingerprint,
    fingerprint,
  };
}
