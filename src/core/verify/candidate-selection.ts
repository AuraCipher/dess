/**
 * [DESS] verify/candidate-selection.ts — reads candidate hostnames EXCLUSIVELY
 * from the latest valid activated intelligence snapshots (Phase 6C §3).
 *
 * Guarantees:
 *   - only the last-good (validated + activated) snapshot of each selected
 *     source contributes candidates;
 *   - only current-view rows (present_in_current = 1) qualify, so withdrawn
 *     entries never become active candidates;
 *   - grouping is by EXACT canonical hostname: parent and child entries stay
 *     separate, and a claim is never inherited across hostnames;
 *   - the PSL registrable domain is retained as metadata only;
 *   - every contributing source claim is preserved as a SourceAssessmentRef
 *     (source identity, role, qualification, snapshot id/retrieval time,
 *     artifact hash, RAW source timestamps, lineage state);
 *   - selection is deterministic, bounded and side-effect free (no DNS, no
 *     SMTP, no persistence).
 */

import type { EvidenceLineageState } from '../db/local-store';
import { validateSourceHostname } from '../sync/domain-validation';
import {
  getIntelligenceSource,
  listIntelligenceSourceIds,
} from '../sync/source-registry';
import type { IntelSourceId } from '../sync/types';
import { VerificationUsageError } from './errors';
import {
  DEFAULT_CANDIDATE_LIMIT,
  MAX_CANDIDATE_LIMIT,
  type CandidateSelectionOptions,
  type CandidateSelectionResult,
  type CandidateSourceStatus,
  type VerificationCandidate,
} from './types';

/** Conservative lineage ordering: the least confident state wins. */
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

function resolveSourceIds(sourceIds: readonly IntelSourceId[] | undefined): readonly IntelSourceId[] {
  const selected = sourceIds === undefined ? [...listIntelligenceSourceIds()] : [...sourceIds];
  if (selected.length === 0) {
    throw new VerificationUsageError('NO_SOURCES', 'at least one intelligence source must be selected');
  }
  const seen = new Set<string>();
  for (const sourceId of selected) {
    if (seen.has(sourceId)) {
      throw new VerificationUsageError('DUPLICATE_SOURCE', `source "${sourceId}" was selected more than once`);
    }
    seen.add(sourceId);
    // Typed registry lookup: unknown identities are rejected before any store
    // read with the subsystem's usage-error contract.
    try {
      getIntelligenceSource(sourceId);
    } catch {
      throw new VerificationUsageError('UNKNOWN_SOURCE', `unknown intelligence source "${sourceId}"`);
    }
  }
  return selected;
}

function resolveLimit(limit: number | undefined): number {
  const value = limit ?? DEFAULT_CANDIDATE_LIMIT;
  if (!Number.isInteger(value) || value <= 0) {
    throw new VerificationUsageError('INVALID_LIMIT', 'limit must be a positive integer');
  }
  if (value > MAX_CANDIDATE_LIMIT) {
    throw new VerificationUsageError(
      'INVALID_LIMIT',
      `limit must not exceed ${MAX_CANDIDATE_LIMIT} candidates per explicit batch`,
    );
  }
  return value;
}

/**
 * Campaign-only selection bounds. Phase 6C's `selectVerificationCandidates`
 * stays capped at MAX_CANDIDATE_LIMIT; this separate contract lets a campaign
 * freeze a larger explicit selection (including `--all`) under its own hard
 * memory cap, without weakening the interactive command's bound.
 */
export interface CandidatePoolSelection {
  /** Requested candidate limit; null means an explicit unbounded selection. */
  limit: number | null;
  /** Hard cap for the frozen selection (campaign memory safety). */
  maxItems: number;
}

function resolveDomainFilter(domain: string | undefined): { input: string | null; normalized: string | null } {
  if (domain === undefined) return { input: null, normalized: null };
  const validated = validateSourceHostname(domain);
  if (!validated.valid) {
    throw new VerificationUsageError('INVALID_DOMAIN', `--domain is not a valid hostname (${validated.errorCode})`);
  }
  return { input: domain, normalized: validated.canonicalHostname };
}

interface CollectedCandidates {
  sorted: VerificationCandidate[];
  sources: CandidateSourceStatus[];
  domain: string | null;
}

/** Reads and merges all eligible candidates; no limit is applied here. */
function collectVerificationCandidates(options: CandidateSelectionOptions): CollectedCandidates {
  const sourceIds = resolveSourceIds(options.sourceIds);
  const domainFilter = resolveDomainFilter(options.domain);

  const sources: CandidateSourceStatus[] = [];
  const byHostname = new Map<string, VerificationCandidate>();

  for (const sourceId of sourceIds) {
    const descriptor = getIntelligenceSource(sourceId);
    const active = options.store.getActiveSourceSnapshot(sourceId);
    if (active === null) {
      sources.push({
        sourceId,
        sourceName: descriptor.name,
        role: descriptor.role,
        qualification: descriptor.qualification,
        activeSnapshotId: null,
        activeSnapshotRetrievedAt: null,
        currentEvidenceCount: 0,
        inconsistentEvidenceCount: 0,
      });
      continue;
    }

    const rows = options.store.getCurrentSourceEvidence(sourceId);
    let currentEvidenceCount = 0;
    let inconsistentEvidenceCount = 0;

    for (const row of rows) {
      if (!row.presentInCurrent) continue;
      if (row.snapshotId !== active.snapshotId) {
        inconsistentEvidenceCount += 1;
        continue;
      }
      currentEvidenceCount += 1;
      if (domainFilter.normalized !== null && row.canonicalHostname !== domainFilter.normalized) {
        continue;
      }

      const validated = validateSourceHostname(row.canonicalHostname);
      if (!validated.valid) {
        // Evidence rows were validated at import time; a malformed row is an
        // inconsistent ledger, never a reason to widen or guess.
        inconsistentEvidenceCount += 1;
        continue;
      }

      const ref = {
        sourceId,
        sourceName: descriptor.name,
        role: descriptor.role,
        qualification: descriptor.qualification,
        snapshotId: active.snapshotId,
        snapshotRetrievedAt: active.retrievedAt,
        artifactSha256: active.artifactSha256,
        sourceFirstSeen: row.sourceFirstSeen,
        sourceLastSeen: row.sourceLastSeen,
        lineageState: row.lineageState,
      };

      const existing = byHostname.get(validated.canonicalHostname);
      if (existing) {
        existing.sourceIds.push(sourceId);
        existing.sourceSnapshotIds.push(active.snapshotId);
        existing.sourceRefs.push(ref);
        existing.lineageState = weakestLineageState([
          existing.lineageState,
          row.lineageState,
        ]);
      } else {
        byHostname.set(validated.canonicalHostname, {
          canonicalHostname: validated.canonicalHostname,
          // Recomputed deterministically from the exact hostname; the source
          // row's value is retained in the evidence ledger, and the PSL result
          // never broadens the candidate.
          registrableDomain: validated.registrableDomain,
          sourceIds: [sourceId],
          sourceSnapshotIds: [active.snapshotId],
          sourceRefs: [ref],
          lineageState: row.lineageState,
        });
      }
    }

    sources.push({
      sourceId,
      sourceName: descriptor.name,
      role: descriptor.role,
      qualification: descriptor.qualification,
      activeSnapshotId: active.snapshotId,
      activeSnapshotRetrievedAt: active.retrievedAt,
      currentEvidenceCount,
      inconsistentEvidenceCount,
    });
  }

  const sorted = [...byHostname.values()].sort((a, b) =>
    a.canonicalHostname < b.canonicalHostname ? -1 : a.canonicalHostname > b.canonicalHostname ? 1 : 0,
  );

  return { sorted, sources, domain: domainFilter.normalized };
}

/**
 * Selects a bounded Phase 6C batch from the latest activated snapshots.
 * Pure read-only; the caller decides whether to assess, dry-run or just
 * display the preview.
 */
export function selectVerificationCandidates(
  options: CandidateSelectionOptions,
): CandidateSelectionResult {
  const limit = resolveLimit(options.limit);
  const { sorted, sources, domain } = collectVerificationCandidates(options);
  const candidates = sorted.slice(0, limit);

  return {
    candidates,
    availableCount: sorted.length,
    selectedCount: candidates.length,
    truncatedCount: sorted.length - candidates.length,
    sources,
    domain,
  };
}

/**
 * Campaign-only candidate selection. It shares the exact same extraction and
 * exact-hostname merge logic as Phase 6C, but its bound is supplied by the
 * campaign caller: either an explicit limit or `null` for `--all`, always
 * under a hard selection cap. A request that would exceed the cap is rejected
 * rather than silently truncated.
 */
export function selectVerificationCandidatePool(
  options: CandidateSelectionOptions,
  selection: CandidatePoolSelection,
): CandidateSelectionResult {
  if (selection === null || typeof selection !== 'object') {
    throw new VerificationUsageError('INVALID_LIMIT', 'candidate pool selection must be an object');
  }
  if (!Number.isInteger(selection.maxItems) || selection.maxItems <= 0) {
    throw new VerificationUsageError('INVALID_LIMIT', 'candidate pool maxItems must be a positive integer');
  }
  let limit: number | null;
  if (selection.limit === null) {
    limit = null;
  } else {
    if (!Number.isInteger(selection.limit) || selection.limit <= 0) {
      throw new VerificationUsageError('INVALID_LIMIT', 'limit must be a positive integer');
    }
    if (selection.limit > selection.maxItems) {
      throw new VerificationUsageError(
        'INVALID_LIMIT',
        `limit must not exceed ${selection.maxItems} campaign candidates`,
      );
    }
    limit = selection.limit;
  }

  const { sorted, sources, domain } = collectVerificationCandidates(options);
  if (limit === null && sorted.length > selection.maxItems) {
    throw new VerificationUsageError(
      'SELECTION_TOO_LARGE',
      `the unbounded selection contains ${sorted.length} candidates, above the campaign cap of ${selection.maxItems}; use --limit`,
    );
  }
  const candidates = limit === null ? sorted : sorted.slice(0, limit);

  return {
    candidates,
    availableCount: sorted.length,
    selectedCount: candidates.length,
    truncatedCount: sorted.length - candidates.length,
    sources,
    domain,
  };
}
