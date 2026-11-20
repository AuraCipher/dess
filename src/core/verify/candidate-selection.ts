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

function resolveDomainFilter(domain: string | undefined): { input: string | null; normalized: string | null } {
  if (domain === undefined) return { input: null, normalized: null };
  const validated = validateSourceHostname(domain);
  if (!validated.valid) {
    throw new VerificationUsageError('INVALID_DOMAIN', `--domain is not a valid hostname (${validated.errorCode})`);
  }
  return { input: domain, normalized: validated.canonicalHostname };
}

/**
 * Selects candidates from the latest activated snapshots. Pure read-only; the
 * caller decides whether to assess, dry-run or just display the preview.
 */
export function selectVerificationCandidates(
  options: CandidateSelectionOptions,
): CandidateSelectionResult {
  const sourceIds = resolveSourceIds(options.sourceIds);
  const limit = resolveLimit(options.limit);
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
  const availableCount = sorted.length;
  const candidates = sorted.slice(0, limit);

  return {
    candidates,
    availableCount,
    selectedCount: candidates.length,
    truncatedCount: availableCount - candidates.length,
    sources,
    domain: domainFilter.normalized,
  };
}
