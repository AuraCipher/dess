/**
 * [DESS] intel-precheck/precheck.ts — Phase 6G read-only live intelligence
 * precheck (DESS_DECISIONS.md §8.23; DESS_INTELLIGENCE_SOURCES.md §14).
 *
 * Per verification the service performs:
 *   1. zero normalization of its own — it accepts the canonical hostname the
 *      existing email normalizer produced (validated with the SAME
 *      `validateSourceHostname` convention used by ingestion);
 *   2. ONE bounded, indexed exact-hostname evidence query for the eligible
 *      registry source IDs;
 *   3. one point freshness read per eligible source (the existing 72-hour
 *      Phase 6B policy — no reimplementation, no N+1 snapshot-per-row loop);
 *   4. typed Phase 6D-style claim derivation and aggregation.
 *
 * No cache of results exists. Prepared statements are cached by source-ID
 * arity only, so a source activation or withdrawal is visible on the very
 * next check, including across independent LocalStore instances.
 */

import {
  DEFAULT_SOURCE_FRESHNESS_WINDOW_MS,
  LocalStore,
  type EvidenceLineageState,
  type SourceDomainEvidenceRecord,
  type SourceEntryKind,
  type SourceFreshnessSnapshot,
  type SourceFreshnessState,
} from '../db/local-store';
import { validateSourceHostname } from '../sync/domain-validation';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
  describeIndependenceFor,
  getIntelligenceSource,
} from '../sync/source-registry';
import type { IntelSourceId, SourceDescriptor } from '../sync/types';
import type {
  IntelPrecheck,
  IntelPrecheckResult,
  IntelPrecheckSourceClaim,
  IntelPrecheckSourceState,
  IntelPrecheckState,
  LivePrecheckSourceEligibility,
} from './types';

/** The ONLY live-precheck source identities in this phase (registry order). */
const LIVE_PRECHECK_SOURCE_IDS: readonly IntelSourceId[] = Object.freeze([
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
]);

/** Hard bound on returned evidence episodes per exact-hostname lookup. */
const MAX_EVIDENCE_EPISODES = 64;

/** Sanitizes a lookup diagnostic; never includes feed content or emails. */
function sanitizeDiagnostic(input: unknown, maxLength = 300): string {
  const raw = input instanceof Error ? input.message : typeof input === 'string' ? input : String(input);
  const collapsed = raw
    .replace(/[\r\n\t]+/g, ' | ')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim();
  if (collapsed.length === 0) return 'unspecified live-precheck failure';
  return collapsed.length > maxLength ? `${collapsed.slice(0, maxLength - 1)}…` : collapsed;
}

/** Canonical source IDs eligible for live candidate investigation. */
export function listLivePrecheckSourceIds(): readonly IntelSourceId[] {
  return LIVE_PRECHECK_SOURCE_IDS;
}

/**
 * Registry-derived eligibility predicate. It uses ONLY registered descriptor
 * facts: evidence-support classification, ineligible enforcement and an
 * evidence-feed role. The source-ID allowlist above keeps the eligible set
 * closed even if a future descriptor were added to the registry.
 */
export function isLivePrecheckEligibleSource(descriptor: SourceDescriptor): boolean {
  return (
    descriptor.classificationSupport === 'EVIDENCE_SUPPORT_ONLY' &&
    descriptor.enforcementEligibility === 'INELIGIBLE' &&
    (descriptor.role === 'PRIMARY_EVIDENCE_FEED' || descriptor.role === 'SUPPORTING_ONLY_FEED') &&
    (descriptor.qualification === 'QUALIFIED' || descriptor.qualification === 'SUPPORTING_ONLY')
  );
}

/**
 * Eligibility facts for the two registry-selected sources (operator CLI and
 * tests). Unknown/unregistered IDs are never invented: the closed source list
 * is the authority, and the descriptor must also pass the policy predicate.
 */
export function describeLivePrecheckSourceEligibility(): readonly LivePrecheckSourceEligibility[] {
  return LIVE_PRECHECK_SOURCE_IDS.map((sourceId) => {
    const descriptor = getIntelligenceSource(sourceId);
    const eligible = isLivePrecheckEligibleSource(descriptor);
    return Object.freeze({
      descriptor,
      eligible,
      basis: eligible
        ? `registered ${descriptor.qualification} ${descriptor.role} with ${descriptor.classificationSupport} and ${descriptor.enforcementEligibility} enforcement`
        : `registered descriptor is not eligible for live candidate investigation (${descriptor.qualification}/${descriptor.role}/${descriptor.classificationSupport}/${descriptor.enforcementEligibility})`,
    });
  });
}

/**
 * Aggregate precedence: a fresh current claim wins (and is the ONLY state
 * that triggers supplementary investigation), followed by stale, degraded
 * and withdrawn history. When no claim exists, an unavailable source keeps
 * the aggregate unavailable (never "never listed") because missing data is
 * not proof of legitimacy.
 */
export function aggregatePrecheckState(
  claims: readonly IntelPrecheckSourceClaim[],
): IntelPrecheckState {
  if (claims.length === 0) return 'NO_ELIGIBLE_SOURCE_CLAIM';
  const states = new Set(claims.map((claim) => claim.state));
  if (states.has('CURRENT_FRESH_CLAIM')) return 'CURRENT_FRESH_CLAIM';
  if (states.has('CURRENT_STALE_CLAIM')) return 'CURRENT_STALE_CLAIM';
  if (states.has('DEGRADED_LAST_GOOD_CLAIM')) return 'DEGRADED_LAST_GOOD_CLAIM';
  if (states.has('WITHDRAWN_HISTORICAL_CLAIM')) return 'WITHDRAWN_HISTORICAL_CLAIM';
  if (states.has('SOURCE_DATA_UNAVAILABLE')) return 'SOURCE_DATA_UNAVAILABLE';
  return 'NEVER_LISTED';
}

export interface LiveIntelPrecheckOptions {
  readonly store: LocalStore;
  /** Existing Phase 6B freshness window override (ms); default 72 hours. */
  readonly freshnessWindowMs?: number;
  /** Deterministic clock override (tests); default Date.now. */
  readonly now?: () => number;
  /** One-time diagnostics hook. Default: silent. */
  readonly diagnostics?: (message: string) => void;
}

/**
 * Default live precheck over the canonical evidence ledger. One instance is
 * bound to one LocalStore; all state is read from SQLite at check time.
 */
export class LiveIntelPrecheck implements IntelPrecheck {
  private readonly store: LocalStore;
  private readonly freshnessWindowMs: number;
  private readonly now: () => number;
  private readonly diagnostics: (message: string) => void;

  public constructor(options: LiveIntelPrecheckOptions) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('[DESS intel-precheck] options must be an object');
    }
    if (!(options.store instanceof LocalStore)) {
      throw new TypeError('[DESS intel-precheck] store must be a LocalStore instance');
    }
    const window = options.freshnessWindowMs ?? DEFAULT_SOURCE_FRESHNESS_WINDOW_MS;
    if (!Number.isInteger(window) || window <= 0) {
      throw new TypeError('[DESS intel-precheck] freshnessWindowMs must be a positive integer');
    }
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new TypeError('[DESS intel-precheck] now must be a function when provided');
    }
    if (options.diagnostics !== undefined && typeof options.diagnostics !== 'function') {
      throw new TypeError('[DESS intel-precheck] diagnostics must be a function when provided');
    }
    this.store = options.store;
    this.freshnessWindowMs = window;
    this.now = options.now ?? Date.now;
    this.diagnostics = options.diagnostics ?? (() => undefined);
  }

  /**
   * Read-only exact-hostname precheck. Never throws for lookup failures:
   * SQLite/storage errors degrade to `SOURCE_DATA_UNAVAILABLE` with a
   * sanitized diagnostic. Invalid hostname input is also degraded (never a
   * legitimacy assertion) because callers already normalized the email.
   */
  public check(hostname: string, nowMs?: number): IntelPrecheckResult {
    const evaluatedAt =
      typeof nowMs === 'number' && Number.isSafeInteger(nowMs) && nowMs >= 0 ? nowMs : this.now();

    /* ---- Exact canonical hostname (no root collapse, no widening) ---- */
    let canonicalHostname: string | null = null;
    if (typeof hostname === 'string') {
      const validated = validateSourceHostname(hostname);
      if (validated.valid) canonicalHostname = validated.canonicalHostname;
    }
    if (canonicalHostname === null) {
      const diagnostic = 'invalid hostname input (no source lookup performed)';
      this.diagnostics(diagnostic);
      return this.result({
        hostname: null,
        state: 'SOURCE_DATA_UNAVAILABLE',
        allSourcesAvailable: false,
        sources: [],
        matchedSourceIds: [],
        evaluatedAt,
        diagnostic,
      });
    }

    /* ---- Registry eligibility (closed set, policy predicate) ---------- */
    const eligibleDescriptors: SourceDescriptor[] = [];
    for (const sourceId of LIVE_PRECHECK_SOURCE_IDS) {
      const descriptor = getIntelligenceSource(sourceId);
      if (isLivePrecheckEligibleSource(descriptor)) eligibleDescriptors.push(descriptor);
    }
    if (eligibleDescriptors.length === 0) {
      return this.result({
        hostname: canonicalHostname,
        state: 'NO_ELIGIBLE_SOURCE_CLAIM',
        allSourcesAvailable: false,
        sources: [],
        matchedSourceIds: [],
        evaluatedAt,
        diagnostic: null,
      });
    }
    const eligibleSourceIds = eligibleDescriptors.map((descriptor) => descriptor.sourceId);

    /* ---- ONE bounded exact-hostname evidence query -------------------- */
    let episodes: SourceDomainEvidenceRecord[];
    try {
      episodes = this.store.getSourceEvidenceForHostname(
        canonicalHostname,
        eligibleSourceIds,
        MAX_EVIDENCE_EPISODES,
      );
    } catch (error) {
      const diagnostic = `source evidence lookup failed: ${sanitizeDiagnostic(error)}`;
      this.diagnostics(diagnostic);
      return this.result({
        hostname: canonicalHostname,
        state: 'SOURCE_DATA_UNAVAILABLE',
        allSourcesAvailable: false,
        sources: eligibleDescriptors.map((descriptor) =>
          this.buildUnavailableClaim(descriptor, eligibleSourceIds),
        ),
        matchedSourceIds: [],
        evaluatedAt,
        diagnostic,
      });
    }

    /* ---- Per-source freshness + typed claim derivation ---------------- */
    const sources: IntelPrecheckSourceClaim[] = [];
    let diagnostic: string | null = null;
    for (const descriptor of eligibleDescriptors) {
      try {
        const freshness = this.store.getSourceFreshness(descriptor.sourceId, {
          nowMs: evaluatedAt,
          freshnessWindowMs: this.freshnessWindowMs,
        });
        sources.push(
          this.buildClaim(
            descriptor,
            eligibleSourceIds,
            episodes.filter((episode) => episode.sourceId === descriptor.sourceId),
            freshness,
          ),
        );
      } catch (error) {
        const message = `source freshness lookup failed for ${descriptor.sourceId}: ${sanitizeDiagnostic(error)}`;
        diagnostic = diagnostic === null ? message : `${diagnostic} | ${message}`;
        this.diagnostics(message);
        sources.push(this.buildUnavailableClaim(descriptor, eligibleSourceIds));
      }
    }

    const state = aggregatePrecheckState(sources);
    const matchedSourceIds = sources
      .filter((source) => source.state === 'CURRENT_FRESH_CLAIM')
      .map((source) => source.sourceId);
    return this.result({
      hostname: canonicalHostname,
      state,
      allSourcesAvailable: sources.every((source) => source.state !== 'SOURCE_DATA_UNAVAILABLE'),
      sources,
      matchedSourceIds,
      evaluatedAt,
      diagnostic,
    });
  }

  /* ---------------------------------------------------------------- */
  /* Claim derivation                                                  */
  /* ---------------------------------------------------------------- */

  private buildClaim(
    descriptor: SourceDescriptor,
    eligibleSourceIds: readonly IntelSourceId[],
    episodes: readonly SourceDomainEvidenceRecord[],
    freshness: SourceFreshnessSnapshot,
  ): IntelPrecheckSourceClaim {
    const currentRow = episodes.find((episode) => episode.presentInCurrent) ?? null;
    const latestEpisode = episodes.length === 0 ? null : episodes[0];
    const hasHistory = episodes.length > 0;
    const lastGoodSnapshotId = freshness.lastGoodSnapshotId;
    const ledgerConsistent =
      currentRow === null ||
      lastGoodSnapshotId === null ||
      currentRow.snapshotId === lastGoodSnapshotId;

    let state: IntelPrecheckSourceState;
    if (freshness.state === 'NEVER_SYNCED') {
      state = 'SOURCE_DATA_UNAVAILABLE';
    } else if (!ledgerConsistent) {
      /* A current-view row that does not reference the active snapshot is an
       * inconsistent ledger: report last-good/degraded, NEVER current. */
      state = 'DEGRADED_LAST_GOOD_CLAIM';
    } else if (freshness.state === 'DEGRADED') {
      state =
        currentRow !== null
          ? 'DEGRADED_LAST_GOOD_CLAIM'
          : hasHistory
            ? 'WITHDRAWN_HISTORICAL_CLAIM'
            : 'NEVER_LISTED';
    } else if (freshness.state === 'STALE') {
      state =
        currentRow !== null
          ? 'CURRENT_STALE_CLAIM'
          : hasHistory
            ? 'WITHDRAWN_HISTORICAL_CLAIM'
            : 'NEVER_LISTED';
    } else {
      state =
        currentRow !== null && currentRow.snapshotId === lastGoodSnapshotId
          ? 'CURRENT_FRESH_CLAIM'
          : hasHistory
            ? 'WITHDRAWN_HISTORICAL_CLAIM'
            : 'NEVER_LISTED';
    }

    const provenanceRow = currentRow ?? latestEpisode;
    const referencesActiveSnapshot =
      provenanceRow !== null &&
      lastGoodSnapshotId !== null &&
      provenanceRow.snapshotId === lastGoodSnapshotId;

    return {
      sourceId: descriptor.sourceId,
      sourceName: descriptor.name,
      role: descriptor.role,
      qualification: descriptor.qualification,
      classificationSupport: descriptor.classificationSupport,
      enforcementEligibility: descriptor.enforcementEligibility,
      eligibleForLivePrecheck: true,
      state,
      activeSnapshotId: lastGoodSnapshotId,
      activeSnapshotSha256: freshness.lastGoodSha256,
      activeSnapshotRetrievedAt: freshness.lastSuccessAt,
      evidenceSnapshotId: provenanceRow?.snapshotId ?? null,
      artifactSha256: referencesActiveSnapshot ? freshness.lastGoodSha256 : null,
      retrievedAt: referencesActiveSnapshot ? freshness.lastSuccessAt : null,
      freshness: freshness.state,
      lastGoodAgeMs: freshness.lastGoodAgeMs,
      lineageState: provenanceRow?.lineageState ?? null,
      independenceState: describeIndependenceFor(descriptor.sourceId, eligibleSourceIds),
      entryKind: provenanceRow?.entryKind ?? null,
      sourceFirstSeen: provenanceRow?.sourceFirstSeen ?? null,
      sourceLastSeen: provenanceRow?.sourceLastSeen ?? null,
      dessFirstObserved: provenanceRow?.dessFirstObserved ?? null,
      dessLastObserved: provenanceRow?.dessLastObserved ?? null,
      providers: provenanceRow?.providers ?? null,
    };
  }

  private buildUnavailableClaim(
    descriptor: SourceDescriptor,
    eligibleSourceIds: readonly IntelSourceId[],
  ): IntelPrecheckSourceClaim {
    return {
      sourceId: descriptor.sourceId,
      sourceName: descriptor.name,
      role: descriptor.role,
      qualification: descriptor.qualification,
      classificationSupport: descriptor.classificationSupport,
      enforcementEligibility: descriptor.enforcementEligibility,
      eligibleForLivePrecheck: true,
      state: 'SOURCE_DATA_UNAVAILABLE',
      activeSnapshotId: null,
      activeSnapshotSha256: null,
      activeSnapshotRetrievedAt: null,
      evidenceSnapshotId: null,
      artifactSha256: null,
      retrievedAt: null,
      freshness: 'UNAVAILABLE',
      lastGoodAgeMs: null,
      lineageState: null,
      independenceState: describeIndependenceFor(descriptor.sourceId, eligibleSourceIds),
      entryKind: null,
      sourceFirstSeen: null,
      sourceLastSeen: null,
      dessFirstObserved: null,
      dessLastObserved: null,
      providers: null,
    };
  }

  private result(input: {
    hostname: string | null;
    state: IntelPrecheckState;
    allSourcesAvailable: boolean;
    sources: readonly IntelPrecheckSourceClaim[];
    matchedSourceIds: readonly IntelSourceId[];
    evaluatedAt: number;
    diagnostic: string | null;
  }): IntelPrecheckResult {
    return {
      hostname: input.hostname,
      state: input.state,
      allSourcesAvailable: input.allSourcesAvailable,
      matchedSourceIds: input.matchedSourceIds,
      eligibleCurrentClaim: input.matchedSourceIds.length > 0,
      triggerInvestigation: input.matchedSourceIds.length > 0,
      evaluatedAt: input.evaluatedAt,
      freshnessWindowMs: this.freshnessWindowMs,
      sources: input.sources,
      diagnostic: input.diagnostic,
    };
  }
}

/** Re-exported typed vocabulary for callers (no runtime behavior). */
export type {
  IntelPrecheck,
  IntelPrecheckResult,
  IntelPrecheckSourceClaim,
  IntelPrecheckSourceState,
  IntelPrecheckState,
  EvidenceLineageState,
  SourceEntryKind,
  SourceFreshnessState,
};
