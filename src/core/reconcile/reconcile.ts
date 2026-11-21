/**
 * [DESS] reconcile/reconcile.ts — Phase 6D evidence reconciliation.
 *
 * This module only READS persisted state through `ReconciliationStore`:
 * source snapshots, source evidence history, registry lineage and DESS-owned
 * assessment history. It never writes, never fetches, never resolves DNS,
 * never opens SMTP and never classifies. Old observations are never promoted
 * to current: source freshness and assessment freshness are evaluated first.
 *
 * The four evidence dimensions remain separate in the result:
 *   - source claims and their exact provenance;
 *   - source freshness/reliability;
 *   - DESS technical observations;
 *   - evidence gaps and classification readiness.
 */

import type {
  DomainAssessmentRecord,
  SourceFreshnessSnapshot,
  SourceSnapshotRecord,
} from '../db/local-store';
import { validateSourceHostname } from '../sync/domain-validation';
import {
  describeIndependenceFor,
  getIntelligenceSource,
} from '../sync/source-registry';
import type { IntelSourceId } from '../sync/types';
import {
  normalizeReconcileDomain,
  resolveReconcileLimit,
  resolveReconcileSourceIds,
  selectReconciliationHostnames,
} from './domain-selection';
import { ReconciliationUsageError } from './errors';
import {
  CLASSIFICATION_READINESS_REASONS,
  DEFAULT_ASSESSMENT_HISTORY_LIMIT,
  DEFAULT_RECONCILE_LIMIT,
  EVIDENCE_SUMMARY_CATEGORIES,
  MAX_ASSESSMENT_HISTORY_LIMIT,
  RECONCILIATION_IMPLEMENTATION_VERSION,
  RECONCILIATION_POLICY_VERSION,
  RECONCILIATION_REPORT_VERSION,
  type ClassificationReadiness,
  type ClassificationReadinessReason,
  type ClassificationReadinessReasonDetail,
  type DessCatchAllState,
  type DessMailInfrastructureState,
  type DessObservationChange,
  type DessObservationChangeCode,
  type DessObservationSummary,
  type DessReconciliation,
  type DomainReconciliation,
  type DomainTemporalSummary,
  type EvidenceGap,
  type EvidenceGapCode,
  type EvidenceGapDimension,
  type EvidenceSummaryCategory,
  type ReconcileOptions,
  type ReconcileStatusOptions,
  type ReconcileTotals,
  type ReconciledIndependence,
  type ReconciledIndependencePair,
  type ReconciledSnapshotReference,
  type ReconciledSourceClaim,
  type ReconciledSourceEvidenceEpisode,
  type ReconciledSourceStatus,
  type ReconciliationReport,
  type ReconciliationStatusReport,
  type ReconciliationStore,
  type SourceClaimPresence,
  type SourceClaimState,
} from './types';

const SOURCE_FRESHNESS_DIMENSION: EvidenceGapDimension = 'SOURCE_FRESHNESS';
const SOURCE_CLAIM_DIMENSION: EvidenceGapDimension = 'SOURCE_CLAIM';
const DESS_DIMENSION: EvidenceGapDimension = 'DESS_OBSERVATION';
const INTERPRETATION_DIMENSION: EvidenceGapDimension = 'INTERPRETATION';

const GAP_DIMENSION_ORDER: readonly EvidenceGapDimension[] = [
  'SOURCE_CLAIM',
  'SOURCE_FRESHNESS',
  'DESS_OBSERVATION',
  'INTERPRETATION',
];

/** Global limitations are facts about the persisted model, not suspicions. */
const REPORT_LIMITATIONS: readonly string[] = [
  'This report is read-only evidence reconciliation; it produces no classification and permanent classification remains disabled.',
  'One source identity counts once regardless of how many snapshots it has; multiple snapshots never establish independent corroboration.',
  'Withdrawn evidence records the last-listed snapshot and observation times; the exact withdrawal activation time is not persisted.',
  'A continuously listed episode keeps its latest snapshot reference; intermediate snapshot IDs are not retained in the evidence row.',
  'DESS observations are point-in-time technical facts and are never a disposability inference.',
  'No network, DNS, SMTP, feed synchronization or evidence mutation is performed.',
];

function resolveNow(nowMs: number | undefined): number {
  const now = nowMs ?? Date.now();
  if (!Number.isInteger(now) || now < 0) {
    throw new ReconciliationUsageError('INVALID_NOW', 'nowMs must be a non-negative integer (Unix ms)');
  }
  return now;
}

function resolveWindow(value: number | undefined, fallback: number, name: string): number {
  const window = value ?? fallback;
  if (!Number.isInteger(window) || window <= 0) {
    throw new ReconciliationUsageError('INVALID_WINDOW', `${name} must be a positive integer (milliseconds)`);
  }
  return window;
}

function resolveHistoryLimit(value: number | undefined): number {
  const limit = value ?? DEFAULT_ASSESSMENT_HISTORY_LIMIT;
  if (!Number.isInteger(limit) || limit <= 0) {
    throw new ReconciliationUsageError(
      'INVALID_HISTORY_LIMIT',
      'assessmentHistoryLimit must be a positive integer',
    );
  }
  if (limit > MAX_ASSESSMENT_HISTORY_LIMIT) {
    throw new ReconciliationUsageError(
      'INVALID_HISTORY_LIMIT',
      `assessmentHistoryLimit must not exceed ${MAX_ASSESSMENT_HISTORY_LIMIT}`,
    );
  }
  return limit;
}

function toSnapshotReference(snapshot: SourceSnapshotRecord | null): ReconciledSnapshotReference | null {
  if (snapshot === null) return null;
  return {
    snapshotId: snapshot.snapshotId,
    retrievedAt: snapshot.retrievedAt,
    validationState: snapshot.validationState,
    artifactSha256: snapshot.artifactSha256,
    artifactBytes: snapshot.artifactBytes,
    parsedCount: snapshot.parsedCount,
    acceptedCount: snapshot.acceptedCount,
    rejectedCount: snapshot.rejectedCount,
    duplicateCount: snapshot.duplicateCount,
    sourceGeneratedAt: snapshot.sourceGeneratedAt,
    parserVersion: snapshot.parserVersion,
    importerVersion: snapshot.importerVersion,
    activated: snapshot.activated,
  };
}

function deriveClaimState(input: {
  freshness: SourceFreshnessSnapshot;
  activeSnapshot: SourceSnapshotRecord | null;
  currentRow: { snapshotId: string; presentInCurrent: boolean } | null;
  hasHistory: boolean;
  ledgerConsistent: boolean;
}): SourceClaimState {
  if (input.freshness.state === 'NEVER_SYNCED') return 'SOURCE_NEVER_SYNCED';
  if (!input.ledgerConsistent) return 'SOURCE_DEGRADED';
  if (input.freshness.state === 'DEGRADED') return 'SOURCE_DEGRADED';
  if (input.freshness.state === 'STALE') return 'SOURCE_STALE';
  if (
    input.activeSnapshot !== null &&
    input.currentRow !== null &&
    input.currentRow.presentInCurrent &&
    input.currentRow.snapshotId === input.activeSnapshot.snapshotId
  ) {
    return 'CURRENT_CLAIM';
  }
  if (input.hasHistory) return 'WITHDRAWN_CLAIM';
  return 'NEVER_LISTED';
}

function deriveClaimPresence(input: {
  activeSnapshot: SourceSnapshotRecord | null;
  currentRow: { snapshotId: string; presentInCurrent: boolean } | null;
}): SourceClaimPresence {
  if (input.activeSnapshot === null) return 'NO_LAST_GOOD';
  if (input.currentRow === null || !input.currentRow.presentInCurrent) return 'ABSENT_FROM_LAST_GOOD';
  return input.currentRow.snapshotId === input.activeSnapshot.snapshotId
    ? 'LISTED_IN_LAST_GOOD'
    : 'LISTED_IN_LAST_GOOD_SNAPSHOT_MISMATCH';
}

function buildSourceClaim(
  store: ReconciliationStore,
  sourceId: IntelSourceId,
  selectedSourceIds: readonly IntelSourceId[],
  hostname: string,
  nowMs: number,
  sourceFreshnessWindowMs: number,
): ReconciledSourceClaim {
  const descriptor = getIntelligenceSource(sourceId);
  const activeSnapshot = store.getActiveSourceSnapshot(sourceId);
  const freshness = store.getSourceFreshness(sourceId, {
    nowMs,
    freshnessWindowMs: sourceFreshnessWindowMs,
  });
  const rows = store
    .getDomainSourceEvidence(hostname)
    .filter((row) => row.sourceId === sourceId)
    .sort((a, b) =>
      a.dessFirstObserved === b.dessFirstObserved
        ? a.id - b.id
        : a.dessFirstObserved < b.dessFirstObserved
          ? -1
          : 1,
    );

  const currentRow = rows.find((row) => row.presentInCurrent) ?? null;
  const ledgerConsistent =
    activeSnapshot === null ||
    currentRow === null ||
    currentRow.snapshotId === activeSnapshot.snapshotId;

  const episodes: ReconciledSourceEvidenceEpisode[] = rows.map((row, index) => {
    const snapshot = store.getSourceSnapshot(row.snapshotId);
    return {
      episodeIndex: index + 1,
      snapshot: toSnapshotReference(snapshot),
      sourceFirstSeen: row.sourceFirstSeen,
      sourceLastSeen: row.sourceLastSeen,
      dessFirstObserved: row.dessFirstObserved,
      dessLastObserved: row.dessLastObserved,
      entryKind: row.entryKind,
      lineageState: row.lineageState,
      presentInCurrent: row.presentInCurrent,
      activeSnapshotMatch:
        row.presentInCurrent &&
        activeSnapshot !== null &&
        row.snapshotId === activeSnapshot.snapshotId,
      providers: row.providers === null ? null : [...row.providers],
    };
  });

  const claimState = deriveClaimState({
    freshness,
    activeSnapshot,
    currentRow,
    hasHistory: rows.length > 0,
    ledgerConsistent,
  });
  const claimPresence = deriveClaimPresence({ activeSnapshot, currentRow });
  const withdrawnEpisodeCount = episodes.filter((episode) => !episode.presentInCurrent).length;
  const reappearanceCount = episodes.length > 1 ? episodes.length - 1 : 0;
  const currentEpisode = currentRow === null ? null : rows.indexOf(currentRow);
  const temporalNotes: string[] = [];
  if (withdrawnEpisodeCount > 0) {
    temporalNotes.push(
      'Withdrawal is preserved as history: the exact withdrawal activation time is not persisted, only the last-listed snapshot and observation times.',
    );
  }
  if (reappearanceCount > 0) {
    temporalNotes.push(
      'The source listed this hostname in more than one observation episode; older episodes remain visible and are never treated as current.',
    );
  }
  if (!ledgerConsistent) {
    temporalNotes.push(
      'A current-view row did not reference the active snapshot; it is reported as an inconsistent ledger, never as a withdrawal.',
    );
  }

  return {
    sourceId,
    sourceName: descriptor.name,
    role: descriptor.role,
    qualification: descriptor.qualification,
    classificationSupport: descriptor.classificationSupport,
    enforcementEligibility: descriptor.enforcementEligibility,
    claimState,
    claimPresence,
    ledgerConsistent,
    hasHistoricalClaim: episodes.some(
      (episode) => !episode.presentInCurrent || !episode.activeSnapshotMatch,
    ),
    activeSnapshot: toSnapshotReference(activeSnapshot),
    freshness,
    independenceState: describeIndependenceFor(sourceId, selectedSourceIds),
    independenceAssessments: descriptor.independenceAssessments,
    lineage: descriptor.lineage,
    evidenceEpisodes: episodes,
    withdrawnEpisodeCount,
    reappearanceCount,
    firstObservedAt: episodes.length === 0 ? null : episodes[0].dessFirstObserved,
    lastObservedAt:
      episodes.length === 0
        ? null
        : episodes.reduce(
            (latest, episode) => Math.max(latest, episode.dessLastObserved),
            episodes[0].dessLastObserved,
          ),
    currentEpisodeIndex: currentEpisode === null ? null : currentEpisode + 1,
    temporalNotes,
  };
}

function buildIndependence(
  selectedSourceIds: readonly IntelSourceId[],
  claims: readonly ReconciledSourceClaim[],
): ReconciledIndependence {
  const pairwise: ReconciledIndependencePair[] = [];
  for (let index = 0; index < selectedSourceIds.length; index += 1) {
    for (let other = index + 1; other < selectedSourceIds.length; other += 1) {
      const sourceIdA = selectedSourceIds[index];
      const sourceIdB = selectedSourceIds[other];
      const descriptorA = getIntelligenceSource(sourceIdA);
      const descriptorB = getIntelligenceSource(sourceIdB);
      const assessment =
        descriptorA.independenceAssessments.find((entry) => entry.otherSourceId === sourceIdB) ??
        descriptorB.independenceAssessments.find((entry) => entry.otherSourceId === sourceIdA) ??
        null;
      const state = assessment?.state ?? 'UNKNOWN';
      pairwise.push({
        sourceIdA,
        sourceIdB,
        state,
        basis: assessment?.basis ?? null,
        countsAsIndependentConfirmation: state === 'INDEPENDENT',
      });
    }
  }

  const currentClaimSourceIds = new Set(
    claims.filter((claim) => claim.claimState === 'CURRENT_CLAIM').map((claim) => claim.sourceId),
  );
  const evidenceSourceIds = new Set(
    claims.filter((claim) => claim.evidenceEpisodes.length > 0).map((claim) => claim.sourceId),
  );
  const currentPairs = pairwise.filter(
    (pair) => currentClaimSourceIds.has(pair.sourceIdA) && currentClaimSourceIds.has(pair.sourceIdB),
  );
  const independentCorroborationEstablished =
    currentClaimSourceIds.size >= 2 &&
    currentPairs.length > 0 &&
    currentPairs.every((pair) => pair.state === 'INDEPENDENT');

  let explanation: string;
  if (independentCorroborationEstablished) {
    explanation =
      'Every selected source pair that currently claims the exact hostname is measured INDEPENDENT.';
  } else if (currentClaimSourceIds.size < 2) {
    explanation =
      'Independent corroboration is not established: fewer than two source identities currently claim the exact hostname in a fresh active snapshot.';
  } else {
    explanation =
      'Independent corroboration is not established: at least one selected source pair is not INDEPENDENT (shared lineage, potential correlation or unknown).';
  }

  return {
    selectedSourceIds: [...selectedSourceIds],
    pairwise,
    currentClaimSourceCount: currentClaimSourceIds.size,
    evidenceSourceCount: evidenceSourceIds.size,
    independentCorroborationEstablished,
    explanation,
  };
}

function deriveMailInfrastructure(assessment: DomainAssessmentRecord): DessMailInfrastructureState {
  if (assessment.dnsStatus === 'unavailable' || assessment.outcomes.includes('DNS_UNAVAILABLE')) {
    return 'UNKNOWN';
  }
  if (assessment.nullMx === true || assessment.outcomes.includes('NULL_MX')) return 'NULL_MX';
  if (assessment.usedARecordFallback && assessment.outcomes.includes('MAIL_INFRASTRUCTURE_PRESENT')) {
    return 'A_RECORD_FALLBACK_ONLY';
  }
  if (assessment.hasMx === true) return 'MX_PRESENT';
  if (assessment.outcomes.includes('NO_CURRENT_MAIL_INFRASTRUCTURE')) return 'NO_MAIL_INFRASTRUCTURE';
  return 'UNKNOWN';
}

function deriveCatchAll(assessment: DomainAssessmentRecord): DessCatchAllState {
  if (!assessment.smtpOptIn) return 'NOT_ATTEMPTED';
  if (assessment.smtpCatchAll === true) return 'CONFIRMED';
  if (assessment.smtpCatchAll === false) return 'NOT_CONFIRMED';
  return 'UNAVAILABLE';
}

function interpretationNotesFor(assessment: DomainAssessmentRecord): string[] {
  const notes: string[] = [
    'DESS technical observations are point-in-time facts; they are not a disposability classification.',
  ];
  const mail = deriveMailInfrastructure(assessment);
  if (mail === 'MX_PRESENT') {
    notes.push('MX records indicate mail routing; legitimate services also publish MX records.');
  } else if (mail === 'A_RECORD_FALLBACK_ONLY') {
    notes.push(
      'RFC 5321 A-record fallback is the same mail-infrastructure family as MX; it is not disposability evidence.',
    );
  } else if (mail === 'NULL_MX') {
    notes.push('Null MX indicates the domain publishes no mail acceptance; it does not establish disposability.');
  } else if (mail === 'NO_MAIL_INFRASTRUCTURE') {
    notes.push(
      'No current MX/A mail infrastructure was observed; absence can be temporary and does not establish disposability.',
    );
  } else {
    notes.push(
      'DNS was unavailable or indeterminate; resolver uncertainty is never evidence of absence or disposability.',
    );
  }
  if (assessment.hasSpf === false) {
    notes.push('No SPF record was observed; this is a DNS-hygiene observation, not disposability evidence.');
  }
  if (assessment.hasDmarc === false) {
    notes.push('No DMARC record was observed; this is a DNS-hygiene observation, not disposability evidence.');
  }
  if (!assessment.asnDatabaseAvailable) {
    notes.push('ASN data was unavailable; no ASN interpretation is inferred.');
  }
  const catchAll = deriveCatchAll(assessment);
  if (catchAll === 'CONFIRMED') {
    notes.push(
      'A confirmed SMTP catch-all is supporting evidence only and never independently establishes disposability.',
    );
  } else if (catchAll === 'UNAVAILABLE') {
    notes.push('SMTP catch-all status was unavailable; uncertainty is preserved.');
  }
  if (!assessment.success) {
    notes.push('This assessment attempt failed; it is not treated as a current observation.');
  }
  return notes;
}

function toObservationSummary(assessment: DomainAssessmentRecord): DessObservationSummary {
  return {
    assessmentId: assessment.assessmentId,
    createdAt: assessment.createdAt,
    completedAt: assessment.completedAt,
    success: assessment.success,
    dnsStatus: assessment.dnsStatus,
    outcomes: [...assessment.outcomes],
    mailInfrastructure: deriveMailInfrastructure(assessment),
    hasMx: assessment.hasMx,
    nullMx: assessment.nullMx,
    usedARecordFallback: assessment.usedARecordFallback,
    primaryMxHost: assessment.primaryMxHost,
    primaryMxIp: assessment.primaryMxIp,
    mxHosts: [...assessment.mxHosts],
    aRecordIps: [...assessment.aRecordIps],
    spfPresent: assessment.hasSpf,
    dmarcPresent: assessment.hasDmarc,
    asn: {
      databaseAvailable: assessment.asnDatabaseAvailable,
      number: assessment.asnNumber,
      org: assessment.asnOrg,
      databaseBuildEpoch: assessment.asnDatabaseBuildEpoch,
    },
    catchAll: deriveCatchAll(assessment),
    smtpOptIn: assessment.smtpOptIn,
    smtpAttempted: assessment.smtpAttempted,
    componentErrors: [...assessment.componentErrors],
    policyVersion: assessment.policyVersion,
    implementationVersion: assessment.implementationVersion,
    classificationState: assessment.classificationState,
    failureCode: assessment.failureCode,
    failureMessage: assessment.failureMessage,
    disposabilityInference: 'NONE',
    interpretationNotes: interpretationNotesFor(assessment),
  };
}

function isMailPresent(state: DessMailInfrastructureState): boolean {
  return state === 'MX_PRESENT' || state === 'A_RECORD_FALLBACK_ONLY';
}

function compareAssessments(
  from: DomainAssessmentRecord,
  to: DomainAssessmentRecord,
): DessObservationChangeCode[] {
  const codes: DessObservationChangeCode[] = [];
  const add = (code: DessObservationChangeCode): void => {
    if (!codes.includes(code)) codes.push(code);
  };

  if (from.success && !to.success) add('ASSESSMENT_FAILED');
  if (!from.success && to.success) add('ASSESSMENT_RECOVERED');

  const fromMail = deriveMailInfrastructure(from);
  const toMail = deriveMailInfrastructure(to);
  // Unknown on either side is never an appearance or a disappearance. A DNS
  // failure is reported only as DNS_UNAVAILABLE, never as lost infrastructure.
  if (fromMail !== 'UNKNOWN' && toMail !== 'UNKNOWN') {
    if (isMailPresent(toMail) && !isMailPresent(fromMail)) add('MAIL_INFRASTRUCTURE_APPEARED');
    if (!isMailPresent(toMail) && isMailPresent(fromMail)) add('MAIL_INFRASTRUCTURE_DISAPPEARED');
    if (fromMail !== 'NULL_MX' && toMail === 'NULL_MX') add('NULL_MX_APPEARED');
    if (fromMail === 'NULL_MX' && toMail !== 'NULL_MX') add('NULL_MX_CLEARED');
    if (fromMail !== 'A_RECORD_FALLBACK_ONLY' && toMail === 'A_RECORD_FALLBACK_ONLY') {
      add('A_RECORD_FALLBACK_APPEARED');
    }
    if (fromMail === 'A_RECORD_FALLBACK_ONLY' && toMail !== 'A_RECORD_FALLBACK_ONLY') {
      add('A_RECORD_FALLBACK_CLEARED');
    }
  }

  if (from.dnsStatus !== 'unavailable' && to.dnsStatus === 'unavailable') add('DNS_UNAVAILABLE');
  if (from.dnsStatus === 'unavailable' && to.dnsStatus !== 'unavailable') add('DNS_RECOVERED');

  // DNS-derived properties use the same rule: null (unknown) is not absence.
  if (from.hasSpf === false && to.hasSpf === true) add('SPF_APPEARED');
  if (from.hasSpf === true && to.hasSpf === false) add('SPF_DISAPPEARED');
  if (from.hasDmarc === false && to.hasDmarc === true) add('DMARC_APPEARED');
  if (from.hasDmarc === true && to.hasDmarc === false) add('DMARC_DISAPPEARED');

  if (from.smtpCatchAll !== true && to.smtpCatchAll === true) add('CATCH_ALL_CONFIRMED');
  if (from.smtpCatchAll !== false && to.smtpCatchAll === false) add('CATCH_ALL_NOT_CONFIRMED');

  return codes;
}

function buildObservations(
  store: ReconciliationStore,
  hostname: string,
  nowMs: number,
  assessmentFreshnessWindowMs: number,
  assessmentHistoryLimit: number,
): DessReconciliation {
  const freshness = store.getDomainAssessmentFreshness(hostname, {
    nowMs,
    freshnessWindowMs: assessmentFreshnessWindowMs,
  });
  const historyRows = store.listDomainAssessmentsForHostname(hostname, assessmentHistoryLimit + 1);
  const assessmentHistoryTruncated = historyRows.length > assessmentHistoryLimit;
  const history = historyRows.slice(0, assessmentHistoryLimit);
  const latestAttemptRecord = store.getLatestDomainAssessment(hostname);
  const latestSuccessfulRecord =
    freshness.lastSuccessfulAssessmentId === null
      ? null
      : (store.getDomainAssessment(freshness.lastSuccessfulAssessmentId) ??
        history.find((row) => row.assessmentId === freshness.lastSuccessfulAssessmentId) ??
        null);

  let availability: DessReconciliation['availability'];
  if (latestAttemptRecord === null) availability = 'NONE';
  else if (freshness.state === 'FAILED') availability = 'FAILED';
  else if (freshness.state === 'STALE') availability = 'STALE';
  else if (freshness.state === 'FRESH') availability = 'CURRENT';
  else availability = 'NONE';

  const chronological = [...history].sort((a, b) =>
    a.createdAt === b.createdAt ? 0 : a.createdAt < b.createdAt ? -1 : 1,
  );
  const observationChanges: DessObservationChange[] = [];
  for (let index = 1; index < chronological.length; index += 1) {
    const from = chronological[index - 1];
    const to = chronological[index];
    const codes = compareAssessments(from, to);
    if (codes.length > 0) {
      observationChanges.push({
        fromAssessmentId: from.assessmentId,
        toAssessmentId: to.assessmentId,
        fromCreatedAt: from.createdAt,
        toCreatedAt: to.createdAt,
        codes,
      });
    }
  }

  const interpretationNotes: string[] = [
    'Source claims and DESS observations are separate evidence dimensions and are never merged into a single truth.',
  ];
  if (latestSuccessfulRecord !== null) {
    interpretationNotes.push(...interpretationNotesFor(latestSuccessfulRecord));
  } else {
    interpretationNotes.push('No successful DESS-owned assessment exists for the exact hostname.');
  }
  if (latestAttemptRecord !== null && !latestAttemptRecord.success) {
    interpretationNotes.push(
      'The latest assessment attempt failed; prior successful observations remain historical and are not current.',
    );
  }
  if (assessmentHistoryTruncated) {
    interpretationNotes.push(
      `Assessment history was bounded at ${assessmentHistoryLimit} rows; older changes are not shown.`,
    );
  }

  return {
    availability,
    freshness,
    latestAttempt:
      latestAttemptRecord === null ? null : toObservationSummary(latestAttemptRecord),
    latestSuccessful:
      latestSuccessfulRecord === null ? null : toObservationSummary(latestSuccessfulRecord),
    currentObservation: availability === 'CURRENT' && latestSuccessfulRecord !== null,
    observationChanges,
    assessmentHistoryTruncated,
    interpretationNotes: [...new Set(interpretationNotes)],
  };
}

function addGap(
  gaps: EvidenceGap[],
  seen: Set<string>,
  code: EvidenceGapCode,
  dimension: EvidenceGapDimension,
  sourceId: string | null,
  explanation: string,
  affectsClassificationReadiness: boolean,
): void {
  const key = `${code}|${sourceId ?? ''}`;
  if (seen.has(key)) return;
  seen.add(key);
  gaps.push({
    code,
    dimension,
    sourceId,
    explanation,
    affectsClassificationReadiness,
  });
}

function buildEvidenceGaps(input: {
  claims: readonly ReconciledSourceClaim[];
  observations: DessReconciliation;
  independence: ReconciledIndependence;
  evidenceSummary: EvidenceSummaryCategory;
  selectedSourceIds: readonly IntelSourceId[];
}): EvidenceGap[] {
  const { claims, observations, independence, evidenceSummary, selectedSourceIds } = input;
  const gaps: EvidenceGap[] = [];
  const seen = new Set<string>();

  for (const claim of claims) {
    if (claim.claimState === 'SOURCE_NEVER_SYNCED') {
      addGap(
        gaps,
        seen,
        'SOURCE_NEVER_SYNCED',
        SOURCE_FRESHNESS_DIMENSION,
        claim.sourceId,
        'The source has no successfully activated snapshot; no claim can be evaluated.',
        true,
      );
    } else if (claim.claimState === 'SOURCE_DEGRADED') {
      addGap(
        gaps,
        seen,
        'SOURCE_DEGRADED',
        SOURCE_FRESHNESS_DIMENSION,
        claim.sourceId,
        claim.freshness.state === 'DEGRADED'
          ? 'The latest sync attempt failed while a last-good snapshot remains; the failure is never treated as a withdrawal.'
          : 'The source is degraded because a current-view evidence row does not match the active snapshot; it is treated as neither a current claim nor a withdrawal.',
        true,
      );
    } else if (claim.claimState === 'SOURCE_STALE') {
      addGap(
        gaps,
        seen,
        'SOURCE_STALE',
        SOURCE_FRESHNESS_DIMENSION,
        claim.sourceId,
        'The last-good snapshot is older than the operational freshness window; its observations are historical, not current.',
        true,
      );
    }

    if (!claim.ledgerConsistent) {
      addGap(
        gaps,
        seen,
        'CURRENT_EVIDENCE_SNAPSHOT_MISMATCH',
        SOURCE_CLAIM_DIMENSION,
        claim.sourceId,
        'A current-view evidence row did not reference the active snapshot; it is excluded from current claims and treated as an inconsistent ledger.',
        true,
      );
    }
    if (claim.claimPresence === 'ABSENT_FROM_LAST_GOOD' && claim.evidenceEpisodes.length > 0) {
      addGap(
        gaps,
        seen,
        'SOURCE_WITHDRAWAL_OBSERVED',
        SOURCE_CLAIM_DIMENSION,
        claim.sourceId,
        'The hostname appeared in an earlier snapshot and is absent from the last-good snapshot; this is a source withdrawal, not a disposition judgment.',
        false,
      );
    }
    if (claim.claimPresence === 'ABSENT_FROM_LAST_GOOD' && claim.evidenceEpisodes.length === 0) {
      addGap(
        gaps,
        seen,
        'SOURCE_NEVER_LISTED',
        SOURCE_CLAIM_DIMENSION,
        claim.sourceId,
        'No persisted evidence episode exists for this source; absence from a source is not suspicion.',
        false,
      );
    }
    if (claim.withdrawnEpisodeCount > 0) {
      addGap(
        gaps,
        seen,
        'WITHDRAWAL_TIME_NOT_PERSISTED',
        SOURCE_CLAIM_DIMENSION,
        claim.sourceId,
        'The exact withdrawal activation time is not persisted; only the last-listed snapshot and observation times are available.',
        false,
      );
    }
  }

  if (independence.currentClaimSourceCount === 0) {
    addGap(
      gaps,
      seen,
      'NO_CURRENT_SOURCE_CLAIM',
      INTERPRETATION_DIMENSION,
      null,
      'No selected source currently claims the exact hostname in a fresh active snapshot.',
      true,
    );
  }
  if (evidenceSummary === 'NO_SOURCE_EVIDENCE') {
    addGap(
      gaps,
      seen,
      'NO_SOURCE_EVIDENCE',
      SOURCE_CLAIM_DIMENSION,
      null,
      'No selected source has a persisted evidence episode for this exact hostname; this is a neutral absence, not suspicion.',
      true,
    );
  }
  if (evidenceSummary === 'SOURCE_EVIDENCE_UNAVAILABLE') {
    addGap(
      gaps,
      seen,
      'SOURCE_EVIDENCE_UNAVAILABLE',
      SOURCE_CLAIM_DIMENSION,
      null,
      'No selected source has a usable snapshot or persisted evidence for this hostname; the evidence state is unavailable.',
      true,
    );
  }
  if (independence.evidenceSourceCount === 1 && selectedSourceIds.length > 1) {
    addGap(
      gaps,
      seen,
      'SINGLE_SOURCE_EVIDENCE_ONLY',
      INTERPRETATION_DIMENSION,
      null,
      'Only one source identity has persisted evidence for this hostname; other selected sources are not corroboration.',
      true,
    );
  }
  if (!independence.independentCorroborationEstablished) {
    addGap(
      gaps,
      seen,
      'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
      INTERPRETATION_DIMENSION,
      null,
      independence.explanation,
      true,
    );
  }
  if (
    observations.latestSuccessful === null &&
    (independence.evidenceSourceCount > 0 || independence.currentClaimSourceCount > 0)
  ) {
    addGap(
      gaps,
      seen,
      'NO_DESS_ASSESSMENT',
      DESS_DIMENSION,
      null,
      'No successful DESS-owned assessment exists for the exact hostname.',
      true,
    );
  }
  if (observations.freshness.state === 'STALE') {
    addGap(
      gaps,
      seen,
      'DESS_ASSESSMENT_STALE',
      DESS_DIMENSION,
      null,
      'The last successful DESS assessment is older than the operational freshness window; it is not a current observation.',
      true,
    );
  }
  if (observations.freshness.state === 'FAILED') {
    addGap(
      gaps,
      seen,
      'DESS_ASSESSMENT_FAILED',
      DESS_DIMENSION,
      null,
      'The latest DESS assessment attempt failed; prior successes remain historical and are not current.',
      true,
    );
  }
  if (observations.assessmentHistoryTruncated) {
    addGap(
      gaps,
      seen,
      'DESS_ASSESSMENT_HISTORY_TRUNCATED',
      DESS_DIMENSION,
      null,
      'The assessment history shown here is bounded; older assessment changes were not loaded.',
      false,
    );
  }

  const latestSuccessful = observations.latestSuccessful;
  if (latestSuccessful !== null) {
    if (
      latestSuccessful.dnsStatus === 'unavailable' ||
      latestSuccessful.outcomes.includes('DNS_UNAVAILABLE')
    ) {
      addGap(
        gaps,
        seen,
        'DESS_DNS_UNAVAILABLE',
        DESS_DIMENSION,
        null,
        'DESS DNS observation was unavailable or indeterminate; resolver uncertainty is never treated as absence.',
        true,
      );
    }
    if (latestSuccessful.outcomes.includes('PARTIALLY_OBSERVED')) {
      addGap(
        gaps,
        seen,
        'DESS_PARTIAL_OBSERVATION',
        DESS_DIMENSION,
        null,
        'At least one observation stage was indeterminate; definitive facts are kept and the gap remains explicit.',
        false,
      );
    }
    if (!latestSuccessful.asn.databaseAvailable) {
      addGap(
        gaps,
        seen,
        'DESS_ASN_DATABASE_UNAVAILABLE',
        DESS_DIMENSION,
        null,
        'The optional ASN database was unavailable; no ASN evidence or inference exists for this assessment.',
        false,
      );
    }
    if (!latestSuccessful.smtpOptIn) {
      addGap(
        gaps,
        seen,
        'SMTP_NOT_PROBED',
        DESS_DIMENSION,
        null,
        'SMTP catch-all probing was not enabled; this is an explicit observation gap, not negative evidence.',
        false,
      );
    } else if (latestSuccessful.catchAll === 'UNAVAILABLE') {
      addGap(
        gaps,
        seen,
        'SMTP_UNAVAILABLE',
        DESS_DIMENSION,
        null,
        'SMTP was enabled but no usable catch-all determination was obtained; uncertainty is preserved.',
        false,
      );
    }
  }

  if (claims.some((claim) => claim.claimState === 'CURRENT_CLAIM')) {
    addGap(
      gaps,
      seen,
      'INTERMEDIATE_SNAPSHOT_HISTORY_NOT_RETAINED',
      SOURCE_CLAIM_DIMENSION,
      null,
      'A continuously listed evidence row keeps its latest snapshot reference; intermediate snapshot IDs are not retained.',
      false,
    );
  }

  return gaps.sort((a, b) => {
    const dimension =
      GAP_DIMENSION_ORDER.indexOf(a.dimension) - GAP_DIMENSION_ORDER.indexOf(b.dimension);
    if (dimension !== 0) return dimension;
    if (a.code !== b.code) return a.code < b.code ? -1 : 1;
    return (a.sourceId ?? '').localeCompare(b.sourceId ?? '');
  });
}

function buildReadiness(input: {
  claims: readonly ReconciledSourceClaim[];
  observations: DessReconciliation;
  independence: ReconciledIndependence;
}): ClassificationReadiness {
  const { claims, observations, independence } = input;
  const reasons = new Set<ClassificationReadinessReason>();
  const details: ClassificationReadinessReasonDetail[] = [];

  const hasCurrentClaim = independence.currentClaimSourceCount > 0;
  // A conflict is a current claim from one source while a DIFFERENT source has
  // actually withdrawn the hostname. A source that never listed it, and a
  // same-source reappearance (current claim + older withdrawn episode), are
  // temporal facts, not conflicting claims.
  const hasWithdrawnClaim = claims.some(
    (claim) => claim.claimState !== 'CURRENT_CLAIM' && claim.withdrawnEpisodeCount > 0,
  );
  const staleSources = claims.filter(
    (claim) =>
      claim.freshness.state === 'STALE' ||
      claim.freshness.state === 'DEGRADED' ||
      !claim.ledgerConsistent,
  );
  const staleAssessment =
    observations.freshness.state === 'STALE' || observations.freshness.state === 'FAILED';

  if (!hasCurrentClaim || observations.latestSuccessful === null) {
    reasons.add('INSUFFICIENT_EVIDENCE');
    details.push({
      code: 'INSUFFICIENT_EVIDENCE',
      explanation: !hasCurrentClaim
        ? 'No selected source currently claims the exact hostname in a fresh active snapshot.'
        : 'No successful DESS-owned assessment exists for the exact hostname.',
    });
  }
  if (staleSources.length > 0 || staleAssessment) {
    reasons.add('STALE_EVIDENCE');
    details.push({
      code: 'STALE_EVIDENCE',
      explanation:
        staleSources.length > 0
          ? 'At least one selected source is stale, degraded or ledger-inconsistent; its observations are not treated as current.'
          : 'The latest DESS assessment is stale or failed; earlier successful observations are historical, not current.',
    });
  }
  if (hasCurrentClaim && hasWithdrawnClaim) {
    reasons.add('CONFLICTED_EVIDENCE');
    details.push({
      code: 'CONFLICTED_EVIDENCE',
      explanation:
        'At least one source currently claims the exact hostname while another withdrew it; the claims are preserved separately and are not reconciled into a single truth.',
    });
  }
  if (!independence.independentCorroborationEstablished) {
    reasons.add('INDEPENDENT_CORROBORATION_NOT_ESTABLISHED');
    details.push({
      code: 'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
      explanation: independence.explanation,
    });
  }
  reasons.add('PERMANENT_CLASSIFICATION_DISABLED');
  details.push({
    code: 'PERMANENT_CLASSIFICATION_DISABLED',
    explanation:
      'Permanent classification is disabled by policy; this report cannot produce or enable a classification decision.',
  });

  const orderedReasons = CLASSIFICATION_READINESS_REASONS.filter((reason) => reasons.has(reason));
  const detailsByCode = new Map(details.map((detail) => [detail.code, detail]));
  return {
    state: 'UNAVAILABLE',
    classificationState: 'NOT_CLASSIFIED',
    permanentClassificationEnabled: false,
    reasons: orderedReasons,
    reasonDetails: orderedReasons.map(
      (reason) => detailsByCode.get(reason) ?? { code: reason, explanation: 'Policy limitation.' },
    ),
  };
}

function summarizeEvidence(
  claims: readonly ReconciledSourceClaim[],
  independence: ReconciledIndependence,
): EvidenceSummaryCategory {
  const hasCurrent = independence.currentClaimSourceCount > 0;
  const hasAnyEvidence = claims.some((claim) => claim.evidenceEpisodes.length > 0);
  const hasHistorical = claims.some(
    (claim) =>
      claim.claimState === 'WITHDRAWN_CLAIM' ||
      claim.evidenceEpisodes.some(
        (episode) => !episode.presentInCurrent || !episode.activeSnapshotMatch,
      ) ||
      ((claim.claimState === 'SOURCE_STALE' || claim.claimState === 'SOURCE_DEGRADED') &&
        claim.evidenceEpisodes.length > 0),
  );
  const evidenceAvailable = claims.some(
    (claim) => claim.freshness.state !== 'NEVER_SYNCED' || claim.evidenceEpisodes.length > 0,
  );

  if (hasCurrent && hasHistorical) return 'MIXED_CURRENT_AND_HISTORICAL_EVIDENCE';
  if (hasCurrent) return 'CURRENT_SOURCE_CANDIDATE';
  if (hasAnyEvidence || hasHistorical) return 'HISTORICAL_SOURCE_EVIDENCE_ONLY';
  if (!evidenceAvailable) return 'SOURCE_EVIDENCE_UNAVAILABLE';
  return 'NO_SOURCE_EVIDENCE';
}

function buildTemporalSummary(
  claims: readonly ReconciledSourceClaim[],
  observations: DessReconciliation,
  independence: ReconciledIndependence,
): DomainTemporalSummary {
  const withdrawals = claims.reduce((total, claim) => total + claim.withdrawnEpisodeCount, 0);
  const reappearances = claims.reduce((total, claim) => total + claim.reappearanceCount, 0);
  const firstObservedAt =
    claims
      .map((claim) => claim.firstObservedAt)
      .filter((value): value is number => value !== null)
      .sort((a, b) => a - b)[0] ?? null;
  const lastObservedAt =
    claims
      .map((claim) => claim.lastObservedAt)
      .filter((value): value is number => value !== null)
      .sort((a, b) => b - a)[0] ?? null;
  const historicalSourceClaimCount = claims.filter(
    (claim) =>
      claim.withdrawnEpisodeCount > 0 ||
      ((claim.claimState === 'SOURCE_STALE' || claim.claimState === 'SOURCE_DEGRADED') &&
        claim.evidenceEpisodes.length > 0),
  ).length;

  return {
    sourceWithdrawalsObserved: withdrawals,
    sourceReappearancesObserved: reappearances,
    sourceEvidenceSpan: { firstObservedAt, lastObservedAt },
    assessmentChangesObserved: observations.observationChanges.length,
    currentSourceClaimCount: independence.currentClaimSourceCount,
    historicalSourceClaimCount,
  };
}

function reconcileHostname(
  store: ReconciliationStore,
  hostname: string,
  selectedSourceIds: readonly IntelSourceId[],
  nowMs: number,
  sourceFreshnessWindowMs: number,
  assessmentFreshnessWindowMs: number,
  assessmentHistoryLimit: number,
): DomainReconciliation {
  const validated = validateSourceHostname(hostname);
  if (!validated.valid) {
    throw new ReconciliationUsageError(
      'INVALID_DOMAIN',
      `persisted hostname "${hostname}" is not a valid exact hostname (${validated.errorCode})`,
    );
  }
  const canonicalHostname = validated.canonicalHostname;

  const claims = selectedSourceIds.map((sourceId) =>
    buildSourceClaim(
      store,
      sourceId,
      selectedSourceIds,
      canonicalHostname,
      nowMs,
      sourceFreshnessWindowMs,
    ),
  );
  const independence = buildIndependence(selectedSourceIds, claims);
  const observations = buildObservations(
    store,
    canonicalHostname,
    nowMs,
    assessmentFreshnessWindowMs,
    assessmentHistoryLimit,
  );
  const evidenceSummary = summarizeEvidence(claims, independence);
  const evidenceGaps = buildEvidenceGaps({
    claims,
    observations,
    independence,
    evidenceSummary,
    selectedSourceIds,
  });
  const classificationReadiness = buildReadiness({ claims, observations, independence });

  return {
    canonicalHostname,
    registrableDomain: validated.registrableDomain,
    evidenceSummary,
    sourceClaims: claims,
    independence,
    observations,
    evidenceGaps,
    classificationReadiness,
    temporal: buildTemporalSummary(claims, observations, independence),
  };
}

export interface ReconcileDomainOptions {
  store: ReconciliationStore;
  hostname: string;
  sourceIds?: readonly IntelSourceId[];
  nowMs?: number;
  sourceFreshnessWindowMs?: number;
  assessmentFreshnessWindowMs?: number;
  assessmentHistoryLimit?: number;
}

/** Reconciles ONE exact hostname. Pure read-only; no widening ever occurs. */
export function reconcileDomain(options: ReconcileDomainOptions): DomainReconciliation {
  if (options === null || typeof options !== 'object') {
    throw new ReconciliationUsageError('INVALID_OPTIONS', 'reconciliation options must be an object');
  }
  const selectedSourceIds = resolveReconcileSourceIds(options.sourceIds);
  const nowMs = resolveNow(options.nowMs);
  const sourceFreshnessWindowMs = resolveWindow(
    options.sourceFreshnessWindowMs,
    72 * 60 * 60 * 1000,
    'sourceFreshnessWindowMs',
  );
  const assessmentFreshnessWindowMs = resolveWindow(
    options.assessmentFreshnessWindowMs,
    24 * 60 * 60 * 1000,
    'assessmentFreshnessWindowMs',
  );
  const assessmentHistoryLimit = resolveHistoryLimit(options.assessmentHistoryLimit);
  const exact = normalizeReconcileDomain(options.hostname);
  return reconcileHostname(
    options.store,
    exact,
    selectedSourceIds,
    nowMs,
    sourceFreshnessWindowMs,
    assessmentFreshnessWindowMs,
    assessmentHistoryLimit,
  );
}

function buildSourceStatus(
  store: ReconciliationStore,
  sourceId: IntelSourceId,
  selectedSourceIds: readonly IntelSourceId[],
  nowMs: number,
  sourceFreshnessWindowMs: number,
): ReconciledSourceStatus {
  const descriptor = getIntelligenceSource(sourceId);
  const freshness = store.getSourceFreshness(sourceId, {
    nowMs,
    freshnessWindowMs: sourceFreshnessWindowMs,
  });
  const activeSnapshot = store.getActiveSourceSnapshot(sourceId);
  const currentHostnameCount = store.listSourceEvidenceHostnames(sourceId, false).length;
  const knownHostnameCount = store.listSourceEvidenceHostnames(sourceId, true).length;
  return {
    sourceId,
    sourceName: descriptor.name,
    role: descriptor.role,
    qualification: descriptor.qualification,
    classificationSupport: descriptor.classificationSupport,
    enforcementEligibility: descriptor.enforcementEligibility,
    freshness,
    activeSnapshot: toSnapshotReference(activeSnapshot),
    currentEvidenceCount: store.countCurrentSourceEvidence(sourceId),
    currentHostnameCount,
    knownHostnameCount,
    withdrawnHostnameCount: Math.max(0, knownHostnameCount - currentHostnameCount),
    independenceState: describeIndependenceFor(sourceId, selectedSourceIds),
    independenceAssessments: descriptor.independenceAssessments,
  };
}

function buildTotals(domains: readonly DomainReconciliation[]): ReconcileTotals {
  const counts = Object.fromEntries(
    EVIDENCE_SUMMARY_CATEGORIES.map((category) => [category, 0]),
  ) as Record<EvidenceSummaryCategory, number>;
  for (const domain of domains) counts[domain.evidenceSummary] += 1;

  return {
    domainCount: domains.length,
    evidenceSummaryCounts: counts,
    currentClaimDomainCount: domains.filter(
      (domain) => domain.temporal.currentSourceClaimCount > 0,
    ).length,
    historicalEvidenceDomainCount: domains.filter(
      (domain) => domain.temporal.historicalSourceClaimCount > 0,
    ).length,
    noSourceEvidenceDomainCount: domains.filter(
      (domain) => domain.evidenceSummary === 'NO_SOURCE_EVIDENCE',
    ).length,
    unavailableEvidenceDomainCount: domains.filter(
      (domain) => domain.evidenceSummary === 'SOURCE_EVIDENCE_UNAVAILABLE',
    ).length,
    classificationUnavailableDomainCount: domains.filter(
      (domain) => domain.classificationReadiness.state === 'UNAVAILABLE',
    ).length,
  };
}

/**
 * Builds the complete read-only reconciliation report. Every store read is
 * performed through `ReconciliationStore`; nothing is cached across calls and
 * no evidence/source snapshot is mutated.
 */
export function buildReconciliationReport(options: ReconcileOptions): ReconciliationReport {
  if (options === null || typeof options !== 'object') {
    throw new ReconciliationUsageError('INVALID_OPTIONS', 'reconciliation options must be an object');
  }
  const selectedSourceIds = resolveReconcileSourceIds(options.sourceIds);
  const nowMs = resolveNow(options.nowMs);
  const sourceFreshnessWindowMs = resolveWindow(
    options.sourceFreshnessWindowMs,
    72 * 60 * 60 * 1000,
    'sourceFreshnessWindowMs',
  );
  const assessmentFreshnessWindowMs = resolveWindow(
    options.assessmentFreshnessWindowMs,
    24 * 60 * 60 * 1000,
    'assessmentFreshnessWindowMs',
  );
  const assessmentHistoryLimit = resolveHistoryLimit(options.assessmentHistoryLimit);
  // Validate a caller-supplied limit even in exact-domain mode; the CLI
  // separately rejects the ambiguous --domain + --limit combination.
  resolveReconcileLimit(options.limit);

  const selection = selectReconciliationHostnames({
    store: options.store,
    sourceIds: selectedSourceIds,
    domain: options.domain,
    limit: options.limit,
    includeWithdrawn: options.includeWithdrawn === true,
  });
  const sources = selectedSourceIds.map((sourceId) =>
    buildSourceStatus(options.store, sourceId, selectedSourceIds, nowMs, sourceFreshnessWindowMs),
  );
  const domains = selection.selectedHostnames.map((hostname) =>
    reconcileHostname(
      options.store,
      hostname,
      selectedSourceIds,
      nowMs,
      sourceFreshnessWindowMs,
      assessmentFreshnessWindowMs,
      assessmentHistoryLimit,
    ),
  );

  return {
    reportVersion: RECONCILIATION_REPORT_VERSION,
    policyVersion: RECONCILIATION_POLICY_VERSION,
    implementationVersion: RECONCILIATION_IMPLEMENTATION_VERSION,
    generatedAt: nowMs,
    nowMs,
    windows: {
      sourceFreshnessMs: sourceFreshnessWindowMs,
      assessmentFreshnessMs: assessmentFreshnessWindowMs,
    },
    selection,
    sources,
    domains,
    totals: buildTotals(domains),
    limitations: [...REPORT_LIMITATIONS],
  };
}

/** Builds the operational status report (no hostname reconciliation). */
export function buildReconciliationStatus(
  options: ReconcileStatusOptions,
): ReconciliationStatusReport {
  if (options === null || typeof options !== 'object') {
    throw new ReconciliationUsageError('INVALID_OPTIONS', 'status options must be an object');
  }
  const selectedSourceIds = resolveReconcileSourceIds(options.sourceIds);
  const nowMs = resolveNow(options.nowMs);
  const sourceFreshnessWindowMs = resolveWindow(
    options.sourceFreshnessWindowMs,
    72 * 60 * 60 * 1000,
    'sourceFreshnessWindowMs',
  );
  const assessmentFreshnessWindowMs = resolveWindow(
    options.assessmentFreshnessWindowMs,
    24 * 60 * 60 * 1000,
    'assessmentFreshnessWindowMs',
  );
  const sources = selectedSourceIds.map((sourceId) =>
    buildSourceStatus(options.store, sourceId, selectedSourceIds, nowMs, sourceFreshnessWindowMs),
  );
  const reasons: ClassificationReadinessReason[] = [
    'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
    'PERMANENT_CLASSIFICATION_DISABLED',
  ];
  return {
    reportVersion: RECONCILIATION_REPORT_VERSION,
    policyVersion: RECONCILIATION_POLICY_VERSION,
    implementationVersion: RECONCILIATION_IMPLEMENTATION_VERSION,
    generatedAt: nowMs,
    nowMs,
    windows: {
      sourceFreshnessMs: sourceFreshnessWindowMs,
      assessmentFreshnessMs: assessmentFreshnessWindowMs,
    },
    sources,
    assessments: options.store.getDomainAssessmentStatusSummary({
      nowMs,
      freshnessWindowMs: assessmentFreshnessWindowMs,
    }),
    classificationReadiness: {
      state: 'UNAVAILABLE',
      classificationState: 'NOT_CLASSIFIED',
      permanentClassificationEnabled: false,
      reasons,
      reasonDetails: [
        {
          code: 'INDEPENDENT_CORROBORATION_NOT_ESTABLISHED',
          explanation:
            selectedSourceIds.length < 2
              ? 'Fewer than two source identities are selected; a single source can never establish independent corroboration.'
              : 'The selected public source pair is conservatively non-independent until measured otherwise; feed count is never corroboration.',
        },
        {
          code: 'PERMANENT_CLASSIFICATION_DISABLED',
          explanation:
            'Permanent classification is disabled by policy; this status cannot produce or enable a classification decision.',
        },
      ],
    },
    limitations: [...REPORT_LIMITATIONS],
  };
}

/** Re-export the default limit for callers/tests that build options. */
export { DEFAULT_RECONCILE_LIMIT };
