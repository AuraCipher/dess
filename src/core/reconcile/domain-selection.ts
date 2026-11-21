/**
 * [DESS] reconcile/domain-selection.ts — deterministic, exact-hostname batch
 * selection for Phase 6D. Pure read-only: it lists persisted hostnames and
 * never widens, infers or mutates evidence.
 */

import { validateSourceHostname } from '../sync/domain-validation';
import { getIntelligenceSource, listIntelligenceSourceIds } from '../sync/source-registry';
import type { IntelSourceId } from '../sync/types';
import { ReconciliationUsageError } from './errors';
import {
  DEFAULT_RECONCILE_LIMIT,
  MAX_RECONCILE_LIMIT,
  type ReconcileSelectionResult,
  type ReconciliationStore,
} from './types';

export function resolveReconcileSourceIds(
  sourceIds: readonly IntelSourceId[] | undefined,
): readonly IntelSourceId[] {
  const selected = sourceIds === undefined ? [...listIntelligenceSourceIds()] : [...sourceIds];
  if (selected.length === 0) {
    throw new ReconciliationUsageError('NO_SOURCES', 'at least one intelligence source must be selected');
  }
  const seen = new Set<string>();
  for (const sourceId of selected) {
    if (seen.has(sourceId)) {
      throw new ReconciliationUsageError(
        'DUPLICATE_SOURCE',
        `source "${sourceId}" was selected more than once`,
      );
    }
    seen.add(sourceId);
    try {
      getIntelligenceSource(sourceId);
    } catch {
      throw new ReconciliationUsageError('UNKNOWN_SOURCE', `unknown intelligence source "${sourceId}"`);
    }
  }
  return selected;
}

export function resolveReconcileLimit(limit: number | undefined): number {
  const value = limit ?? DEFAULT_RECONCILE_LIMIT;
  if (!Number.isInteger(value) || value <= 0) {
    throw new ReconciliationUsageError('INVALID_LIMIT', 'limit must be a positive integer');
  }
  if (value > MAX_RECONCILE_LIMIT) {
    throw new ReconciliationUsageError(
      'INVALID_LIMIT',
      `limit must not exceed ${MAX_RECONCILE_LIMIT} hostnames per explicit batch`,
    );
  }
  return value;
}

export function normalizeReconcileDomain(domain: string): string {
  const validated = validateSourceHostname(domain);
  if (!validated.valid) {
    throw new ReconciliationUsageError(
      'INVALID_DOMAIN',
      `--domain is not a valid exact hostname (${validated.errorCode})`,
    );
  }
  return validated.canonicalHostname;
}

export interface ReconcileSelectionOptions {
  store: ReconciliationStore;
  sourceIds: readonly IntelSourceId[];
  domain: string | undefined;
  limit: number | undefined;
  includeWithdrawn: boolean;
}

/**
 * Selects exact hostnames for reconciliation.
 *
 * - `--domain` reconciles exactly that hostname (even when no source ever
 *   listed it); no parent/child/sibling widening occurs.
 * - Batch mode unions the selected sources' persisted hostnames and sorts
 *   them lexicographically. With `includeWithdrawn`, withdrawn-only history
 *   hostnames are included; otherwise only current-view hostnames qualify.
 * - The bounded limit is applied after sorting; truncation is explicit.
 */
export function selectReconciliationHostnames(
  options: ReconcileSelectionOptions,
): ReconcileSelectionResult {
  if (options.domain !== undefined) {
    const normalized = normalizeReconcileDomain(options.domain);
    return {
      mode: 'SINGLE_EXACT_HOSTNAME',
      includeWithdrawn: options.includeWithdrawn,
      availableCount: 1,
      selectedCount: 1,
      truncatedCount: 0,
      selectedHostnames: [normalized],
    };
  }

  const limit = resolveReconcileLimit(options.limit);
  const hostnames = new Set<string>();
  for (const sourceId of options.sourceIds) {
    const listed = options.store.listSourceEvidenceHostnames(sourceId, options.includeWithdrawn);
    for (const hostname of listed) hostnames.add(hostname);
  }

  const sorted = [...hostnames].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const selectedHostnames = sorted.slice(0, limit);
  return {
    mode: 'BOUNDED_BATCH',
    includeWithdrawn: options.includeWithdrawn,
    availableCount: sorted.length,
    selectedCount: selectedHostnames.length,
    truncatedCount: sorted.length - selectedHostnames.length,
    selectedHostnames,
  };
}
