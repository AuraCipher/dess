/**
 * [DESS] operator-input/assessment.ts — narrow adapter from operator-input
 * candidates to the EXISTING Phase 6C verification engine (Phase 6F).
 *
 * Operator candidates carry ONE explicit origin marker, no snapshot id, no
 * source reference and UNKNOWN lineage. They are technical assessment
 * subjects only: the adapter cannot create blocklists, allowlists,
 * restrictions, source evidence or classifications.
 */

import type { VerificationCandidate } from '../verify/types';
import { OPERATOR_INPUT_ORIGIN, type OperatorInputCandidate } from './types';

/** Converts one parsed candidate to the existing verification contract. */
export function toVerificationCandidate(candidate: OperatorInputCandidate): VerificationCandidate {
  return {
    canonicalHostname: candidate.canonicalHostname,
    registrableDomain: candidate.registrableDomain,
    sourceIds: [OPERATOR_INPUT_ORIGIN],
    sourceSnapshotIds: [],
    sourceRefs: [],
    lineageState: 'UNKNOWN',
  };
}
