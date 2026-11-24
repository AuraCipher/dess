/**
 * [DESS] verify/batch/selection.ts — freezes source or operator candidates
 * for a Phase 6I campaign.
 *
 * Guarantees:
 *   - source selection reuses the exact Phase 6C extraction path (latest
 *     validated+activated snapshots, current-view rows, exact-hostname merge)
 *     and adds its own explicit, larger campaign bound;
 *   - operator selection reuses the Phase 6F reader/parser and stores the
 *     SHA-256 of the EXACT bytes read — never a hash of normalized candidates;
 *   - dedupe is by exact canonical hostname only; subdomains are never
 *     collapsed and parent roots are never inferred;
 *   - operator candidates keep the single explicit origin marker, zero
 *     snapshots and zero source refs; no provenance is fabricated;
 *   - selection is deterministic (hostname order), reports truncation
 *     explicitly and performs no DNS, SMTP or database write.
 */

import { MAX_CAMPAIGN_ITEMS } from '../../db/local-store';
import { toVerificationCandidate } from '../../operator-input/assessment';
import { readOperatorInputFile } from '../../operator-input/reader';
import { OPERATOR_INPUT_ORIGIN } from '../../operator-input/types';
import { selectVerificationCandidatePool } from '../candidate-selection';
import { VerificationUsageError } from '../errors';
import type { CandidateSelectionOptions, VerificationCandidate } from '../types';
import {
  DEFAULT_CAMPAIGN_LIMIT,
  type CampaignOperatorFileReport,
  type CampaignOperatorSelectionOptions,
  type CampaignOperatorSelectionResult,
  type CampaignSelection,
  type CampaignSourceSelectionOptions,
} from './types';

function resolveMaxItems(value: number | undefined): number {
  const maxItems = value ?? MAX_CAMPAIGN_ITEMS;
  if (!Number.isInteger(maxItems) || maxItems <= 0) {
    throw new VerificationUsageError('INVALID_LIMIT', 'campaign maxItems must be a positive integer');
  }
  return maxItems;
}

function resolveSelectionLimit(limit: number | null | undefined, maxItems: number): number | null {
  const resolved = limit === undefined ? Math.min(DEFAULT_CAMPAIGN_LIMIT, maxItems) : limit;
  if (resolved === null) return null;
  if (!Number.isInteger(resolved) || resolved <= 0) {
    throw new VerificationUsageError('INVALID_LIMIT', 'limit must be a positive integer');
  }
  if (resolved > maxItems) {
    throw new VerificationUsageError(
      'INVALID_LIMIT',
      `limit must not exceed ${maxItems} campaign candidates`,
    );
  }
  return resolved;
}

function sortCandidates<T extends { canonicalHostname: string }>(candidates: readonly T[]): T[] {
  return [...candidates].sort((a, b) =>
    a.canonicalHostname < b.canonicalHostname
      ? -1
      : a.canonicalHostname > b.canonicalHostname
        ? 1
        : 0,
  );
}

/** Rejects an inconsistent candidate array instead of silently collapsing it. */
function assertUniqueExactHostnames(candidates: readonly { canonicalHostname: string }[]): void {
  const seen = new Set<string>();
  for (const candidate of candidates) {
    if (seen.has(candidate.canonicalHostname)) {
      throw new VerificationUsageError(
        'DUPLICATE_CANDIDATE_HOSTNAME',
        `exact hostname "${candidate.canonicalHostname}" appears more than once in the frozen selection`,
      );
    }
    seen.add(candidate.canonicalHostname);
  }
}

function collectUnique(values: readonly string[]): string[] {
  const unique: string[] = [];
  for (const value of values) {
    if (!unique.includes(value)) unique.push(value);
  }
  return unique;
}

function joinCandidates(
  origin: CampaignSelection['origin'],
  candidates: readonly VerificationCandidate[],
  availableCount: number,
  selectionLimit: number | null,
  sourceStatuses: CampaignSelection['sourceStatuses'],
  domain: string | null,
  operatorInput: {
    fileSha256: string;
    filePath: string;
    fileBytes: number | null;
  } | null,
): CampaignSelection {
  const selected = sortCandidates(candidates);
  assertUniqueExactHostnames(selected);
  return {
    origin,
    candidates: selected,
    availableCount,
    selectedCount: selected.length,
    truncatedCount: availableCount - selected.length,
    selectionLimit,
    sourceIds: collectUnique(selected.flatMap((candidate) => candidate.sourceIds)),
    sourceSnapshotIds: collectUnique(
      selected.flatMap((candidate) => candidate.sourceSnapshotIds),
    ),
    inputFileSha256: operatorInput?.fileSha256 ?? null,
    inputFilePath: operatorInput?.filePath ?? null,
    inputFileBytes: operatorInput?.fileBytes ?? null,
    sourceStatuses,
    domain,
  };
}

/**
 * Freezes source-snapshot candidates. Uses the Phase 6C extractor via
 * `selectVerificationCandidatePool`, whose separate bound does not weaken the
 * interactive `selectVerificationCandidates` cap.
 */
export function selectCampaignSourceCandidates(
  store: CandidateSelectionOptions['store'],
  options: CampaignSourceSelectionOptions = {},
): CampaignSelection {
  const maxItems = resolveMaxItems(options.maxItems);
  const limit = resolveSelectionLimit(options.limit, maxItems);
  const result = selectVerificationCandidatePool(
    {
      store,
      sourceIds: options.sourceIds,
      domain: options.domain,
    },
    { limit, maxItems },
  );
  assertUniqueExactHostnames(result.candidates);
  return joinCandidates(
    'SOURCE_SNAPSHOT',
    result.candidates,
    result.availableCount,
    limit,
    result.sources,
    result.domain,
    null,
  );
}

function operatorFileReport(
  read: ReturnType<typeof readOperatorInputFile>,
): CampaignOperatorFileReport {
  return {
    filePath: read.filePath,
    fileBytes: read.fileBytes,
    fileSha256: read.fileSha256,
    format: read.format,
    stats: read.stats,
    errors: read.errors,
    fatalError: read.fatalError,
    strict: read.strict,
    strictRejected: read.strictRejected,
  };
}

/**
 * Reads one operator file and freezes its exact-hostname candidates. A
 * rejected file is a structured `ok: false` result with value-free
 * diagnostics; configuration errors throw VerificationUsageError.
 */
export function selectCampaignOperatorCandidates(
  inputPath: string,
  options: CampaignOperatorSelectionOptions = {},
): CampaignOperatorSelectionResult {
  const maxItems = resolveMaxItems(options.maxItems);
  const limit = resolveSelectionLimit(options.limit, maxItems);
  const read = readOperatorInputFile(inputPath, { strict: options.strict === true });
  const file = operatorFileReport(read);

  if (!read.ok) {
    return {
      ok: false,
      file,
      code: read.fatalError?.code ?? 'INPUT_READ_FAILED',
      message: read.fatalError?.message ?? 'Operator input could not be parsed safely.',
    };
  }
  if (read.fileSha256 === null) {
    return {
      ok: false,
      file,
      code: 'INPUT_HASH_UNAVAILABLE',
      message: 'Operator input was parsed but its exact-byte SHA-256 was unavailable.',
    };
  }

  const sorted = sortCandidates(read.candidates);
  assertUniqueExactHostnames(sorted);
  if (limit === null && sorted.length > maxItems) {
    throw new VerificationUsageError(
      'SELECTION_TOO_LARGE',
      `the unbounded selection contains ${sorted.length} candidates, above the campaign cap of ${maxItems}; use --limit`,
    );
  }
  const selected = limit === null ? sorted : sorted.slice(0, limit);
  const candidates = selected.map((candidate) => toVerificationCandidate(candidate));

  return {
    ok: true,
    file,
    selection: joinCandidates(
      'OPERATOR_INPUT',
      candidates,
      sorted.length,
      limit,
      [],
      null,
      {
        fileSha256: read.fileSha256,
        filePath: read.filePath,
        fileBytes: read.fileBytes,
      },
    ),
  };
}

/** The explicit origin marker used by operator-file campaigns. */
export const CAMPAIGN_OPERATOR_ORIGIN = OPERATOR_INPUT_ORIGIN;
