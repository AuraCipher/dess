/**
 * [DESS] sync/source-registry.ts — the typed, centralized registry of the
 * intelligence sources selected for controlled ingestion (Phase 6B; the
 * Phase 6A manifest `DESS_INTELLIGENCE_SOURCES.md` is the evidence record
 * this registry encodes).
 *
 * Rules baked in structurally (directive §4/§5):
 *   - Canonical source IDs are stable; mirrors, forks and aggregators never
 *     become new independent identities (the former martenson repository IS
 *     DESS-SRC-003 — a verified repository transfer, not a separate source).
 *   - FakeFilter = primary qualified evidence feed; Source C = supporting-only
 *     feed. NEITHER alone enables permanent classification.
 *   - Two feeds never automatically count as two independent confirmations:
 *     the measured C↔FakeFilter state is POTENTIAL_CORRELATION (methodologically
 *     independent pipelines with a recorded 1,599-domain ecosystem overlap),
 *     so shared evidence is never misread as corroboration.
 *   - The independence state for DESS's evidence rows is derived from the
 *     registry, not from the number of feeds present.
 *   - Enforcement eligibility is INELIGIBLE for every source and no
 *     configuration option can change it (the type has no eligible value).
 *
 * The two registry sources stay UNPOPULATED in the legacy management tables
 * (`intelligence_sources`/`intelligence_source_syncs`): this typed registry is
 * the identity authority, and the Phase 6B ledger tables are the evidence
 * store. Conflating them is explicitly avoided.
 */

import type { EvidenceLineageState } from '../db/local-store';
import type { IntelSourceId, SourceDescriptor } from './types';

export const FAKEFILTER_SOURCE_ID: IntelSourceId = 'DESS-SRC-002';
export const SOURCEC_SOURCE_ID: IntelSourceId = 'DESS-SRC-003';

const FAKEFILTER: SourceDescriptor = Object.freeze({
  sourceId: 'DESS-SRC-002',
  name: 'FakeFilter (offline JSON v2 artifact)',
  publisher: '7c — https://github.com/7c/fakefilter (© 2022, BSD-3-Clause)',
  repositoryUrl: 'https://github.com/7c/fakefilter',
  artifactUrl: 'https://raw.githubusercontent.com/7c/fakefilter/main/json/data_version2.json',
  qualification: 'QUALIFIED',
  role: 'PRIMARY_EVIDENCE_FEED',
  license: Object.freeze({ spdx: 'BSD-3-Clause', reference: 'LICENSE.md in the 7c/fakefilter repository' }),
  format: 'JSON v2: {version: 2, t: <epoch seconds>, domains: {<psl-domain>: {providers: string[], hosts: {<host>: {firstseen, lastseen}}}}}',
  hasDomainAttribution: true,
  hasSourceFirstSeen: true,
  hasSourceLastSeen: true,
  classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
  enforcementEligibility: 'INELIGIBLE',
  lineage: Object.freeze([
    'Self-collected via own provider monitoring; no upstream feed dependency.',
    'Itself an upstream of DESS-SRC-001 (10,688 domains attributed there in the 2026-11-17 snapshot).',
    '96% of its domains (3,979/4,136) appear inside DESS-SRC-004 (FFraud) without attribution — one underlying observation, never two sources.',
    'Distribution channels (fakefilter.net API, npm package, txt/json/markdown artifacts) are ONE publisher identity, never independent sources.',
  ]),
  independenceAssessments: Object.freeze([
    Object.freeze({
      otherSourceId: 'DESS-SRC-003',
      state: 'POTENTIAL_CORRELATION' as EvidenceLineageState,
      basis: 'Methodologically independent pipeline (own provider monitoring, per-host timestamps) vs. community+PSL+fetchers, but a measured 1,599-domain (38.7%) overlap exists through shared generator-site ecosystems; full independence cannot be established from public feeds alone.',
    }),
  ]),
});

const SOURCEC: SourceDescriptor = Object.freeze({
  sourceId: 'DESS-SRC-003',
  name: 'disposable-email-domains blocklist (disposable_email_blocklist.conf)',
  publisher:
    'GitHub org disposable-email-domains — the verified transfer of the former martenson/disposable-email-domains repository (created 2014-09-02)',
  repositoryUrl: 'https://github.com/disposable-email-domains/disposable-email-domains',
  artifactUrl: 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf',
  qualification: 'SUPPORTING_ONLY',
  role: 'SUPPORTING_ONLY_FEED',
  license: Object.freeze({ spdx: 'CC0-1.0', reference: 'LICENSE.txt (CC0 1.0 Universal) in the disposable-email-domains repository' }),
  format: 'Plain TXT: one domain per line (3rd-level allowed for public-suffix cases); no comment syntax in the actual format; no per-domain metadata.',
  hasDomainAttribution: false,
  hasSourceFirstSeen: false,
  hasSourceLastSeen: false,
  classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
  enforcementEligibility: 'INELIGIBLE',
  lineage: Object.freeze([
    'IS the former martenson/disposable-email-domains repository (verified GitHub repository transfer) — the old URL maps to DESS-SRC-003 forever and never becomes a separate identity.',
    'Itself an upstream of DESS-SRC-001 (10,227 domains attributed to the martenson blocklist URL; measured A∩C = 10,256/10,299).',
    'Now also runs its own fetchers (yopmail, noopmail, generator.email, temp-mail.io, …) sharing crawler ecosystems with FakeFilter-monitored provider sites.',
    'README honesty note: entries are historical/supporting evidence — historical drift is admitted and no per-domain timestamps exist.',
  ]),
  independenceAssessments: Object.freeze([
    Object.freeze({
      otherSourceId: 'DESS-SRC-002',
      state: 'POTENTIAL_CORRELATION' as EvidenceLineageState,
      basis: 'Methodologically independent pipeline (community submissions + PSL validation + own fetchers) vs. FakeFilter provider monitoring, but a measured 1,599-domain (38.7%) overlap exists through shared generator-site ecosystems; full independence cannot be established from public feeds alone.',
    }),
  ]),
});

/** The typed registry: canonical descriptors, deeply frozen. */
export const INTELLIGENCE_SOURCES: Readonly<Record<IntelSourceId, SourceDescriptor>> = Object.freeze({
  [FAKEFILTER_SOURCE_ID]: FAKEFILTER,
  [SOURCEC_SOURCE_ID]: SOURCEC,
});

/** Canonical source IDs in registry order. */
export function listIntelligenceSourceIds(): readonly IntelSourceId[] {
  return [FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID];
}

/** Typed lookup; unknown IDs throw (no stringly-typed drift). */
export function getIntelligenceSource(sourceId: string): SourceDescriptor {
  const descriptor = (INTELLIGENCE_SOURCES as Record<string, SourceDescriptor | undefined>)[sourceId];
  if (!descriptor) {
    throw new Error(`[DESS] "${sourceId}" is not a registered intelligence source (registered: ${listIntelligenceSourceIds().join(', ')})`);
  }
  return descriptor;
}

/**
 * Enforcement-eligible sources. ALWAYS EMPTY in this phase: the descriptor
 * type makes any other outcome uninhabitable, and no configuration exists
 * that could change it (directive §3: imported evidence is never enforcement).
 */
export function getEnforcementEligibleSources(): readonly SourceDescriptor[] {
  return [];
}

/**
 * Typed independence state for one source's evidence rows, given the set of
 * sources being ingested (directive §5: use UNKNOWN when independence cannot
 * be established; never let the feed count act as a confidence score).
 *
 * Deterministic conservative rule: among the OTHER ingested sources with a
 * recorded pairwise assessment, the LEAST confident state wins
 * (UNKNOWN > POTENTIAL_CORRELATION > SHARED_LINEAGE > INDEPENDENT). With no
 * other ingested source — or an unregistered pair — the state is UNKNOWN.
 */
export function describeIndependenceFor(sourceId: string, ingestedSourceIds: readonly string[]): EvidenceLineageState {
  const CONSERVATIVE_ORDER: readonly EvidenceLineageState[] = [
    'UNKNOWN',
    'POTENTIAL_CORRELATION',
    'SHARED_LINEAGE',
    'INDEPENDENT',
  ];
  let weakest: EvidenceLineageState | null = null;
  for (const other of ingestedSourceIds) {
    if (other === sourceId) continue;
    const self = (INTELLIGENCE_SOURCES as Record<string, SourceDescriptor | undefined>)[sourceId];
    const assessment = self?.independenceAssessments.find((entry) => entry.otherSourceId === other);
    const state: EvidenceLineageState = assessment?.state ?? 'UNKNOWN';
    if (weakest === null || CONSERVATIVE_ORDER.indexOf(state) < CONSERVATIVE_ORDER.indexOf(weakest)) {
      weakest = state;
    }
  }
  return weakest ?? 'UNKNOWN';
}
