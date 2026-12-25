/**
 * [DESS] verify/batch/manifest-campaign.ts — Phase 6M.2 provenance
 * rehydration and READY campaign materialization for an approved frozen
 * manifest.
 *
 * Rehydration reads the EXACT persisted snapshot named by the manifest, never
 * the current active pointer, and requires an exact matching evidence row for
 * every selected host. Every failure rejects the entire manifest: no partial
 * selection, no fallback to current Source C, no substitution of a newer
 * snapshot, no operator-input flattening.
 *
 * Creation is a separate, explicit operation that writes ONE READY campaign
 * and exactly 100 PENDING items in one transaction. This module NEVER runs the
 * campaign runner, claims an item, performs DNS/SMTP, or writes an assessment.
 */

import {
  DEFAULT_SOURCE_FRESHNESS_WINDOW_MS,
  type AssessmentCampaignCandidateInput,
  type AssessmentCampaignRecord,
  type LocalStore,
  type ManifestAssessmentCampaignCandidateInput,
  type SourceAssessmentRef,
} from '../../db/local-store';
import { VerificationUsageError } from '../errors';
import type { LoadedSampleManifest, ManifestCandidate } from './manifest';

export interface ManifestRehydratedSubject {
  readonly candidate: ManifestCandidate;
  readonly evidenceId: number;
  readonly evidenceRef: string;
  readonly sourceRef: SourceAssessmentRef;
  readonly campaignCandidate: ManifestAssessmentCampaignCandidateInput;
}

export interface ManifestFreshnessReport {
  readonly nowMs: number;
  readonly retrievedAt: number;
  readonly ageMs: number;
  readonly windowMs: number;
  readonly state: 'FRESH';
}

export interface ManifestCampaignInspection {
  readonly manifest: LoadedSampleManifest;
  readonly subjects: readonly ManifestRehydratedSubject[];
  readonly existingCampaign: AssessmentCampaignRecord | null;
  readonly freshness: ManifestFreshnessReport;
}

export interface ManifestCampaignCreationResult {
  readonly campaign: AssessmentCampaignRecord;
  readonly created: boolean;
  readonly inspection: ManifestCampaignInspection;
}

function fail(code: string, message: string): never {
  throw new VerificationUsageError(code, message);
}

function requireApprovalExplained(reason: string): string {
  return `${reason}; no substitution or stale override is permitted — a newly authorized sample is required`;
}

/**
 * Read-only rehydration of the exact frozen snapshot and assessment state.
 * A freshness gate (72 h by default) is enforced against the frozen snapshot's
 * persisted retrieval time; it cannot be disabled or overridden.
 */
export function inspectManifestCampaign(
  store: LocalStore,
  manifest: LoadedSampleManifest,
  options: { nowMs?: number; freshnessWindowMs?: number } = {},
): ManifestCampaignInspection {
  const nowMs = options.nowMs ?? Date.now();
  if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
    fail('MANIFEST_CLOCK_INVALID', 'nowMs must be a non-negative safe integer');
  }
  const windowMs = options.freshnessWindowMs ?? DEFAULT_SOURCE_FRESHNESS_WINDOW_MS;
  if (!Number.isInteger(windowMs) || windowMs <= 0) {
    fail('MANIFEST_CLOCK_INVALID', 'freshnessWindowMs must be a positive integer');
  }

  // Exact snapshot lookup, deliberately NOT getActiveSourceSnapshot().
  const snapshot = store.getSourceSnapshot(manifest.source.snapshotId);
  if (snapshot === null) {
    fail(
      'MANIFEST_SNAPSHOT_NOT_FOUND',
      requireApprovalExplained(
        `frozen snapshot ${manifest.source.snapshotId} is missing from the persisted snapshot ledger`,
      ),
    );
  }
  if (snapshot.sourceId !== manifest.source.sourceId) {
    fail('MANIFEST_SNAPSHOT_SOURCE_MISMATCH', 'frozen snapshot source identity disagrees with the manifest');
  }
  if (snapshot.validationState !== 'validated') {
    fail('MANIFEST_SNAPSHOT_NOT_VALIDATED', 'frozen snapshot is not in validated state');
  }
  if (snapshot.activated !== true) {
    fail(
      'MANIFEST_SNAPSHOT_NOT_ACTIVE',
      requireApprovalExplained(
        `frozen snapshot ${manifest.source.snapshotId} is no longer the active Source C snapshot`,
      ),
    );
  }
  if (snapshot.acceptedCount <= 0) {
    fail('MANIFEST_SNAPSHOT_NOT_ACCEPTED', 'frozen snapshot has no accepted evidence entries');
  }
  if (snapshot.artifactSha256 !== manifest.source.artifactSha256) {
    fail('MANIFEST_SNAPSHOT_ARTIFACT_MISMATCH', 'frozen snapshot artifact SHA-256 disagrees with the manifest');
  }
  if (snapshot.artifactBytes !== manifest.source.artifactBytes) {
    fail('MANIFEST_SNAPSHOT_ARTIFACT_BYTES_MISMATCH', 'frozen snapshot artifact byte count disagrees with the manifest');
  }
  if (snapshot.retrievedAt !== manifest.source.retrievedAt) {
    fail('MANIFEST_SNAPSHOT_RETRIEVAL_MISMATCH', 'frozen snapshot retrieval time disagrees with the manifest');
  }
  if (snapshot.parserVersion !== manifest.source.parserVersion) {
    fail('MANIFEST_SNAPSHOT_PARSER_MISMATCH', 'frozen snapshot parser version disagrees with the manifest');
  }
  if (snapshot.importerVersion !== manifest.source.importerVersion) {
    fail('MANIFEST_SNAPSHOT_IMPORTER_MISMATCH', 'frozen snapshot importer version disagrees with the manifest');
  }
  if (snapshot.sourceGeneratedAt !== null) {
    fail('MANIFEST_SNAPSHOT_PUBLISHER_TIMESTAMP', 'frozen Source C snapshot unexpectedly carries a publisher timestamp');
  }

  const ageMs = nowMs - snapshot.retrievedAt;
  if (ageMs < 0) {
    fail('MANIFEST_SNAPSHOT_CLOCK_INVALID', 'current clock precedes the frozen snapshot retrieval time');
  }
  if (ageMs > windowMs) {
    const ageHours = (ageMs / 3_600_000).toFixed(2);
    const windowHours = (windowMs / 3_600_000).toFixed(0);
    fail(
      'MANIFEST_SNAPSHOT_STALE',
      requireApprovalExplained(
        `frozen snapshot is ${ageHours} h old and exceeds the ${windowHours} h source freshness gate`,
      ),
    );
  }

  const subjects: ManifestRehydratedSubject[] = [];
  for (const candidate of manifest.candidates) {
    const history = store.getDomainSourceEvidence(candidate.hostname);
    const matches = history.filter(
      (row) => row.sourceId === manifest.source.sourceId && row.snapshotId === manifest.source.snapshotId,
    );
    if (matches.length === 0) {
      fail(
        'MANIFEST_EVIDENCE_MISSING',
        requireApprovalExplained(
          `"${candidate.hostname}" has no evidence row in frozen snapshot ${manifest.source.snapshotId}`,
        ),
      );
    }
    if (matches.length !== 1) {
      fail('MANIFEST_EVIDENCE_AMBIGUOUS', `multiple evidence rows for "${candidate.hostname}" in the frozen snapshot`);
    }
    const evidence = matches[0];
    if (evidence.presentInCurrent !== true) {
      fail(
        'MANIFEST_EVIDENCE_WITHDRAWN',
        requireApprovalExplained(`"${candidate.hostname}" was withdrawn from the current source view`),
      );
    }
    if (evidence.registrableDomain !== candidate.registrableDomain) {
      fail('MANIFEST_REGISTRABLE_DOMAIN_MISMATCH', `"${candidate.hostname}" registrable domain drifted`);
    }
    if (evidence.entryKind !== candidate.subjectKind) {
      fail('MANIFEST_SUBJECT_KIND_MISMATCH', `"${candidate.hostname}" subject kind drifted`);
    }
    if (evidence.lineageState !== candidate.lineageState) {
      fail('MANIFEST_LINEAGE_MISMATCH', `"${candidate.hostname}" lineage state drifted`);
    }
    if (
      evidence.sourceFirstSeen !== candidate.sourceFirstSeen ||
      evidence.sourceLastSeen !== candidate.sourceLastSeen
    ) {
      fail('MANIFEST_SOURCE_TIMESTAMP_MISMATCH', `"${candidate.hostname}" source timestamps drifted`);
    }
    if (evidence.sourceId !== manifest.source.sourceId || evidence.snapshotId !== manifest.source.snapshotId) {
      fail('MANIFEST_EVIDENCE_PROVENANCE_MISMATCH', `"${candidate.hostname}" evidence provenance drifted`);
    }

    const latestAssessment = store.getLatestDomainAssessment(candidate.hostname);
    if (latestAssessment !== null) {
      const afterManifest =
        latestAssessment.createdAt > manifest.generationTimestampMs ||
        (latestAssessment.completedAt !== null &&
          latestAssessment.completedAt > manifest.generationTimestampMs);
      fail(
        afterManifest ? 'POST_MANIFEST_ASSESSMENT' : 'SUBJECT_PREVIOUSLY_ASSESSED_CONTRADICTION',
        requireApprovalExplained(
          `"${candidate.hostname}" already has an assessment (${latestAssessment.assessmentId})`,
        ),
      );
    }

    const evidenceRef = `source_domain_evidence:${evidence.id}`;
    const sourceRef: SourceAssessmentRef = {
      sourceId: manifest.source.sourceId,
      sourceName: manifest.source.sourceName,
      role: manifest.source.role,
      qualification: manifest.source.qualification,
      snapshotId: manifest.source.snapshotId,
      snapshotRetrievedAt: snapshot.retrievedAt,
      artifactSha256: snapshot.artifactSha256,
      sourceFirstSeen: evidence.sourceFirstSeen,
      sourceLastSeen: evidence.sourceLastSeen,
      lineageState: evidence.lineageState,
    };
    const campaignCandidate: AssessmentCampaignCandidateInput & ManifestAssessmentCampaignCandidateInput = {
      canonicalHostname: candidate.hostname,
      registrableDomain: candidate.registrableDomain,
      sourceIds: [manifest.source.sourceId],
      sourceSnapshotIds: [manifest.source.snapshotId],
      sourceRefs: [sourceRef],
      lineageState: candidate.lineageState,
      subjectKind: candidate.subjectKind,
      evidenceRef,
    };
    subjects.push({
      candidate,
      evidenceId: evidence.id,
      evidenceRef,
      sourceRef,
      campaignCandidate,
    });
  }

  return {
    manifest,
    subjects,
    existingCampaign: store.getAssessmentCampaignByManifestSha256(manifest.sha256),
    freshness: {
      nowMs,
      retrievedAt: snapshot.retrievedAt,
      ageMs,
      windowMs,
      state: 'FRESH',
    },
  };
}

/** Explicit READY campaign creation; no execution, claims, DNS or SMTP. */
export function createManifestBoundCampaign(
  store: LocalStore,
  manifest: LoadedSampleManifest,
  options: { nowMs?: number; campaignId: string; freshnessWindowMs?: number },
): ManifestCampaignCreationResult {
  const inspection = inspectManifestCampaign(store, manifest, options);
  const result = store.createManifestAssessmentCampaign({
    campaignId: options.campaignId,
    manifest: {
      manifestSha256: manifest.sha256,
      manifestFingerprint: manifest.manifestFingerprint,
      schemaVersion: manifest.schemaVersion,
      sourceId: manifest.source.sourceId,
      snapshotId: manifest.source.snapshotId,
      artifactSha256: manifest.source.artifactSha256,
      scope: manifest.sampling.scope,
      seed: manifest.sampling.seed,
      expectedCount: manifest.selectedCount,
    },
    candidates: inspection.subjects.map((subject) => subject.campaignCandidate),
    availableCount: manifest.sampling.populationCount,
    selectionLimit: manifest.sampling.sampleSize,
    nowMs: options.nowMs,
  });
  return { campaign: result.campaign, created: result.created, inspection };
}
