/**
 * [DESS] verify/assessment.ts — DESS-owned observation of one candidate
 * hostname using the EXISTING infrastructure components (Phase 6C §4–§8).
 *
 * For each candidate:
 *   1. DnsIntel.inspectDomain() — the same DNS/MX/SPF/DMARC/ASN engine used by
 *      the verification pipeline (no duplicate resolver, no new checks, no
 *      invented records; resolver timeouts stay indeterminate).
 *   2. OPTIONAL SmtpProber.probe() — only when the operator explicitly opted
 *      in and supplied a valid HELO FQDN. Fixed port 25, one random
 *      `dess_probe_*` recipient at the registrable domain, no DATA/BDAT/AUTH,
 *      no delivery, existing timeouts/breaker.
 *   3. Appends ONE terminal assessment row. DNS and SMTP facts are stored as
 *      observations; outcomes are additive; ASSESSMENT_FAILED is recorded
 *      honestly when an unexpected component failure prevents completion.
 *
 * NEVER blocks/allows/restricts an email address, never writes an enforcement
 * table, never classifies a domain, and never makes CONFIRMED_DISPOSABLE
 * reachable. SMTP is DISABLED unless explicitly opted in.
 */

import { randomUUID } from 'node:crypto';

import type { DomainAssessmentOutcome, DomainAssessmentRecord } from '../db/local-store';
import type { DnsInspectionResult } from '../engine/dns-intel';
import { validateHeloDomain } from '../engine/smtp-prober';
import type { SmtpProbeResult } from '../engine/smtp-prober';
import { OPERATOR_INPUT_ORIGIN } from '../operator-input/types';
import { VerificationUsageError, sanitizeVerificationError } from './errors';
import {
  ASSESSMENT_IMPLEMENTATION_VERSION,
  ASSESSMENT_POLICY_VERSION,
  DEFAULT_ASSESSMENT_CONCURRENCY,
  MAX_ASSESSMENT_CONCURRENCY,
  type AssessmentBatchOptions,
  type AssessmentBatchReport,
  type CandidateAssessmentOptions,
  type CandidateAssessmentResult,
  type VerificationCandidate,
} from './types';

interface ResolvedAssessmentConfig {
  smtpEnabled: boolean;
  clock: () => number;
  assessmentIdFactory: () => string;
  policyVersion: string;
  implementationVersion: string;
}

function resolveAssessmentConfig(options: CandidateAssessmentOptions): ResolvedAssessmentConfig {
  if (options === null || typeof options !== 'object') {
    throw new VerificationUsageError('INVALID_OPTIONS', 'assessment options must be an object');
  }
  if (options.dns === null || typeof options.dns?.inspectDomain !== 'function') {
    throw new VerificationUsageError('INVALID_DNS', 'an existing DomainInspector (DnsIntel) is required');
  }
  const smtpEnabled = options.smtpProbe === true;
  if (smtpEnabled) {
    if (options.smtp === null || typeof options.smtp?.probe !== 'function') {
      throw new VerificationUsageError(
        'SMTP_OPT_IN_INCOMPLETE',
        'SMTP probing requires an existing SmtpProber and explicit HELO configuration',
      );
    }
    const helo = validateHeloDomain(options.smtpHeloDomain);
    if (!helo.valid) {
      throw new VerificationUsageError('INVALID_HELO', `invalid HELO identity: ${helo.reason}`);
    }
  }
  return {
    smtpEnabled,
    clock: options.clock ?? Date.now,
    assessmentIdFactory: options.assessmentIdFactory ?? randomUUID,
    policyVersion: options.policyVersion ?? ASSESSMENT_POLICY_VERSION,
    implementationVersion: options.implementationVersion ?? ASSESSMENT_IMPLEMENTATION_VERSION,
  };
}

function assertCandidate(candidate: VerificationCandidate): void {
  if (candidate === null || typeof candidate !== 'object') {
    throw new VerificationUsageError('INVALID_CANDIDATE', 'candidate must be an object');
  }
  for (const key of ['canonicalHostname', 'registrableDomain'] as const) {
    if (typeof candidate[key] !== 'string' || candidate[key].length === 0) {
      throw new VerificationUsageError('INVALID_CANDIDATE', `candidate ${key} must be a non-empty string`);
    }
  }
  // External-source candidates must retain at least one claim. The explicit
  // operator-input origin is the ONLY exception: it has no snapshot, no
  // source reference and no lineage claim by design.
  const operatorOrigin =
    Array.isArray(candidate.sourceIds) &&
    candidate.sourceIds.length === 1 &&
    candidate.sourceIds[0] === OPERATOR_INPUT_ORIGIN;
  if (!Array.isArray(candidate.sourceRefs) || (candidate.sourceRefs.length === 0 && !operatorOrigin)) {
    throw new VerificationUsageError('INVALID_CANDIDATE', 'candidate must retain at least one source reference');
  }
}

/** Deterministic, bounded, single-line diagnostics (never raw remote text). */
function sanitizeComponentErrors(inputs: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const input of inputs) {
    if (typeof input !== 'string' || input.trim().length === 0) continue;
    unique.add(sanitizeVerificationError(input, 300));
    if (unique.size >= 16) break;
  }
  return [...unique];
}

/**
 * Derives the ADDITIVE observation vocabulary from DESS-owned facts.
 * MX presence and A-record fallback are ONE mail-infrastructure family, so
 * they never produce two outcomes. A degraded DNS stage adds
 * PARTIALLY_OBSERVED alongside any definitive fact; unavailable DNS produces
 * only DNS_UNAVAILABLE (resolver uncertainty is never absence).
 */
export function deriveAssessmentOutcomes(input: {
  dns: DnsInspectionResult | null;
  smtp: SmtpProbeResult | null;
  smtpOptIn: boolean;
  failed: boolean;
}): DomainAssessmentOutcome[] {
  const outcomes: DomainAssessmentOutcome[] = [];
  if (input.dns !== null) {
    if (input.dns.dnsStatus === 'unavailable') {
      outcomes.push('DNS_UNAVAILABLE');
    } else {
      if (input.dns.nullMx === true) {
        outcomes.push('NULL_MX');
      } else if (input.dns.hasMx === true) {
        outcomes.push('MAIL_INFRASTRUCTURE_PRESENT');
      } else if (input.dns.hasMx === false && input.dns.usedARecordFallback) {
        // RFC 5321 implicit MX via the domain's A record: the SAME
        // mail-infrastructure family, not a second confirmation.
        outcomes.push('MAIL_INFRASTRUCTURE_PRESENT');
      } else if (input.dns.noMailInfrastructure === true) {
        outcomes.push('NO_CURRENT_MAIL_INFRASTRUCTURE');
      }
      if (input.dns.dnsStatus === 'degraded') {
        outcomes.push('PARTIALLY_OBSERVED');
      }
    }
  }
  if (input.smtpOptIn) {
    if (input.smtp === null || input.smtp.isCatchAll === null) {
      outcomes.push('SMTP_UNAVAILABLE');
    } else if (input.smtp.isCatchAll) {
      outcomes.push('SMTP_CATCH_ALL_CONFIRMED');
    } else {
      outcomes.push('SMTP_NOT_CONFIRMED');
    }
  }
  if (input.failed) outcomes.push('ASSESSMENT_FAILED');
  return outcomes;
}

/**
 * Assesses ONE candidate. Never throws for component failures: DNS/SMTP
 * exceptions become a recorded unsuccessful assessment with sanitized errors.
 * Programming/configuration errors (invalid options, invalid HELO) throw a
 * VerificationUsageError before any observation or persistence.
 */
export async function assessCandidate(
  candidate: VerificationCandidate,
  options: CandidateAssessmentOptions,
): Promise<CandidateAssessmentResult> {
  assertCandidate(candidate);
  const config = resolveAssessmentConfig(options);

  const createdAt = config.clock();
  const assessmentId = config.assessmentIdFactory();
  let dnsResult: DnsInspectionResult | null = null;
  let smtpResult: SmtpProbeResult | null = null;
  let failureCode: string | null = null;
  let failureMessage: string | null = null;
  const collectedErrors: string[] = [];

  try {
    dnsResult = await options.dns.inspectDomain(candidate.canonicalHostname);
    collectedErrors.push(...dnsResult.errors);
  } catch (error) {
    failureCode = 'DNS_COMPONENT_FAILED';
    failureMessage = sanitizeVerificationError(`DNS inspection failed: ${sanitizeVerificationError(error)}`);
    collectedErrors.push(failureMessage);
  }

  if (dnsResult !== null && config.smtpEnabled) {
    try {
      smtpResult = await options.smtp!.probe({
        domain: candidate.registrableDomain,
        primaryMxHost: dnsResult.primaryMxHost,
      });
      if (smtpResult.errorCode !== null) collectedErrors.push(`smtp: ${smtpResult.errorCode}`);
    } catch (error) {
      failureCode = 'SMTP_COMPONENT_FAILED';
      failureMessage = sanitizeVerificationError(`SMTP probe failed: ${sanitizeVerificationError(error)}`);
      collectedErrors.push(failureMessage);
    }
  }

  const completedAt = Math.max(config.clock(), createdAt);
  const success = failureCode === null;
  const smtpAttempted = smtpResult?.attempted === true;
  const smtpStatus =
    smtpResult?.status ??
    (config.smtpEnabled && failureCode === 'SMTP_COMPONENT_FAILED' ? 'unavailable' : null);
  const outcomes = deriveAssessmentOutcomes({
    dns: dnsResult,
    smtp: smtpResult,
    smtpOptIn: config.smtpEnabled,
    failed: !success,
  });

  const record: DomainAssessmentRecord = {
    assessmentId,
    canonicalHostname: candidate.canonicalHostname,
    registrableDomain: candidate.registrableDomain,
    sourceIds: [...candidate.sourceIds],
    sourceSnapshotIds: [...candidate.sourceSnapshotIds],
    sourceRefs: candidate.sourceRefs.map((ref) => ({ ...ref })),
    lineageState: candidate.lineageState,
    createdAt,
    completedAt,
    success,
    dnsStatus: dnsResult?.dnsStatus ?? 'unavailable',
    hasMx: dnsResult?.hasMx ?? null,
    nullMx: dnsResult?.nullMx ?? null,
    usedARecordFallback: dnsResult?.usedARecordFallback ?? false,
    primaryMxHost: dnsResult?.primaryMxHost ?? null,
    primaryMxIp: dnsResult?.primaryMxIp ?? null,
    hasSpf: dnsResult?.hasSpf ?? null,
    hasDmarc: dnsResult?.hasDmarc ?? null,
    mxHosts: dnsResult?.mxHosts ?? [],
    aRecordIps: dnsResult?.aRecordIps ?? [],
    asnDatabaseAvailable: dnsResult?.asnDatabaseAvailable ?? false,
    asnNumber: dnsResult?.asnNumber ?? null,
    asnOrg: dnsResult?.asnOrg ?? null,
    asnDatabaseBuildEpoch: dnsResult?.asnDatabaseBuildEpoch ?? null,
    smtpOptIn: config.smtpEnabled,
    smtpAttempted,
    smtpStatus,
    smtpReason: smtpResult?.reason ?? null,
    smtpCode: smtpResult?.smtpCode ?? null,
    smtpReply: smtpResult?.smtpReply ?? null,
    smtpErrorCode: smtpResult?.errorCode ?? null,
    smtpDurationMs: smtpAttempted ? (smtpResult?.durationMs ?? null) : null,
    smtpCatchAll: smtpResult?.isCatchAll ?? null,
    outcomes,
    componentErrors: sanitizeComponentErrors(collectedErrors),
    policyVersion: config.policyVersion,
    implementationVersion: config.implementationVersion,
    classificationState: 'NOT_CLASSIFIED',
    failureCode,
    failureMessage,
  };

  let persisted = false;
  let persistenceError: string | null = null;
  try {
    options.store.recordDomainAssessment(record);
    persisted = true;
  } catch (error) {
    persistenceError = sanitizeVerificationError(`assessment persistence failed: ${sanitizeVerificationError(error)}`);
  }

  return {
    candidate,
    assessmentId,
    assessment: persisted ? record : null,
    persisted,
    success: success && persisted,
    outcomes,
    errorCode: persisted ? failureCode : 'PERSIST_FAILED',
    errorMessage: persisted ? failureMessage : persistenceError,
  };
}

/**
 * Runs a bounded-concurrency assessment batch. Every candidate is independent:
 * one failure (or persistence failure) never erases earlier completed rows.
 * The cooperative shutdown signal stops NEW candidates only; in-flight work is
 * allowed to finish and is persisted.
 */
export async function runAssessmentBatch(
  candidates: readonly VerificationCandidate[],
  options: AssessmentBatchOptions,
): Promise<AssessmentBatchReport> {
  resolveAssessmentConfig(options);
  const concurrency = options.concurrency ?? DEFAULT_ASSESSMENT_CONCURRENCY;
  if (!Number.isInteger(concurrency) || concurrency <= 0) {
    throw new VerificationUsageError('INVALID_CONCURRENCY', 'concurrency must be a positive integer');
  }
  if (concurrency > MAX_ASSESSMENT_CONCURRENCY) {
    throw new VerificationUsageError(
      'INVALID_CONCURRENCY',
      `concurrency must not exceed the bounded maximum of ${MAX_ASSESSMENT_CONCURRENCY}`,
    );
  }

  const results: Array<CandidateAssessmentResult | null> = new Array(candidates.length).fill(null);
  let cursor = 0;

  const workerCount = Math.min(concurrency, candidates.length);
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      if (options.signal?.aborted === true) return;
      const index = cursor;
      cursor += 1;
      if (index >= candidates.length) return;
      const candidate = candidates[index];
      try {
        results[index] = await assessCandidate(candidate, options);
      } catch (error) {
        // Defensive: unexpected programming/persistence failures are reported
        // per candidate and never abort the rest of the batch.
        results[index] = {
          candidate,
          assessmentId: '',
          assessment: null,
          persisted: false,
          success: false,
          outcomes: ['ASSESSMENT_FAILED'],
          errorCode: 'ASSESSMENT_INTERNAL_FAILED',
          errorMessage: sanitizeVerificationError(error),
        };
      }
    }
  });

  await Promise.all(workers);
  const completed = results.filter((entry): entry is CandidateAssessmentResult => entry !== null);
  const attempted = completed.length;
  const succeeded = completed.filter((entry) => entry.success).length;
  const countOutcome = (outcome: DomainAssessmentOutcome): number =>
    completed.filter((entry) => entry.outcomes.includes(outcome)).length;

  return {
    attempted,
    succeeded,
    failed: attempted - succeeded,
    dnsUnavailable: countOutcome('DNS_UNAVAILABLE'),
    mailInfrastructurePresent: countOutcome('MAIL_INFRASTRUCTURE_PRESENT'),
    nullMx: countOutcome('NULL_MX'),
    noMailInfrastructure: countOutcome('NO_CURRENT_MAIL_INFRASTRUCTURE'),
    smtpProbed: completed.filter((entry) => entry.assessment?.smtpAttempted === true).length,
    smtpCatchAllConfirmed: countOutcome('SMTP_CATCH_ALL_CONFIRMED'),
    unprocessed: candidates.length - attempted,
    results: completed,
  };
}
