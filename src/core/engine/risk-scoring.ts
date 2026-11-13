/**
 * [DESS] risk-scoring — Phase 5F-A: deterministic risk scoring, evidence
 * aggregation and corroboration policy (OD-12 §8.10 / DESS_DECISIONS.md).
 *
 * PURE COMPONENT: no I/O, no clocks, no randomness — the same evidence
 * always produces the same result. It accepts CLEARLY TYPED evidence and
 * never silently treats a missing value as a negative finding:
 *
 *   - every signal is expressed with an explicit availability state
 *     (tri-state booleans, or the `EvidenceState` union), so "unknown /
 *     unavailable / timed-out" is distinguishable from "confirmed";
 *   - unknown/unavailable/inconclusive evidence contributes EXACTLY ZERO
 *     points and is recorded as `unavailable` (safeguard A) — a DNS
 *     timeout is never interpreted as a missing record;
 *   - only the nine OD-12-approved signals exist, with the approved
 *     weights; no signal or weight is invented here;
 *   - the final score is clamped to the inclusive 0–100 range;
 *   - HIGH_ENTROPY_LOCAL is a single pre-combined OR field, so its +10 can
 *     never be charged twice (safeguard E); keyboard-walk and
 *     sequential-digit measurements are recorded as ZERO-WEIGHT findings;
 *   - enterprise-MX deduction and risk-ASN classification require values
 *     supplied by INJECTED, deliberately maintained registries — absent
 *     registries mean the evidence is `unavailable` and contributes zero
 *     (safeguards C/D); nothing is invented here.
 *
 * Velocity note (EX-16): the +30/+30 point values are approved, but
 * velocity windows, limits and spike-detection algorithms are NOT defined
 * here and no velocity evidence is ever fabricated. `VelocityEvidenceProvider`
 * (pipeline side) supplies explicitly confirmed determinations; anything
 * else is `unavailable` and contributes zero.
 */

import { createHash } from 'node:crypto';
import type { DnsInspectionStatus } from './dns-intel';

/* ------------------------------------------------------------------ */
/* Approved policy constants (OD-12 §8.10 — DO NOT tune silently)      */
/* ------------------------------------------------------------------ */

/** The nine OD-12-approved signal weights. Frozen: consumers cannot mutate. */
export const RISK_WEIGHTS: Readonly<{
  NO_MX_FALLBACK_A: number;
  MISSING_SPF: number;
  MISSING_DMARC: number;
  VPS_HOSTING_ASN: number;
  SMTP_CATCH_ALL: number;
  HIGH_ENTROPY_LOCAL: number;
  DOMAIN_VELOCITY_SPIKE: number;
  MX_IP_VELOCITY_SPIKE: number;
  ENTERPRISE_MX_BONUS: number;
}> = Object.freeze({
  NO_MX_FALLBACK_A: 10,
  MISSING_SPF: 5,
  MISSING_DMARC: 5,
  VPS_HOSTING_ASN: 15,
  SMTP_CATCH_ALL: 20,
  HIGH_ENTROPY_LOCAL: 10,
  DOMAIN_VELOCITY_SPIKE: 30,
  MX_IP_VELOCITY_SPIKE: 30,
  ENTERPRISE_MX_BONUS: -20,
});

/** Default blocking threshold (approved OD-12 baseline). */
export const DEFAULT_BLOCK_THRESHOLD = 70;

/** Inclusive score bounds — the aggregate is clamped into this range. */
export const SCORE_MIN = 0;
export const SCORE_MAX = 100;

/**
 * Policy stamp persisted with scores and restrictions, so stored decisions
 * remain interpretable if the policy ever evolves. Phase 5F-B (§8.12)
 * bumps the version for the dynamic duration table and the outcome
 * vocabulary; the OD-12 weights and the 70-point threshold are UNCHANGED.
 */
export const POLICY_VERSION = 'dess-risk-policy-2';

/* ------------------------------------------------------------------ */
/* Signal codes & evidence types                                       */
/* ------------------------------------------------------------------ */

/**
 * Stable signal codes. The nine scored codes use the blueprint's names
 * (the OD-12 ratification approved their REVISED weights); the last two are
 * independent measurements that carry ZERO approved points (§8.10 E) and
 * are recorded only for auditability.
 */
export type RiskSignalCode =
  | 'NO_MX_FALLBACK_A'
  | 'MISSING_SPF'
  | 'MISSING_DMARC'
  | 'VPS_HOSTING_ASN'
  | 'SMTP_CATCH_ALL'
  | 'HIGH_ENTROPY_LOCAL'
  | 'DOMAIN_VELOCITY_SPIKE'
  | 'MX_IP_VELOCITY_SPIKE'
  | 'ENTERPRISE_MX_BONUS'
  | 'KEYBOARD_WALK'
  | 'SEQUENTIAL_DIGITS';

/** The nine scored signals (exactly the RISK_WEIGHTS keys). */
export type ScoredRiskSignalCode = Exclude<RiskSignalCode, 'KEYBOARD_WALK' | 'SEQUENTIAL_DIGITS'>;

/**
 * Explicit availability for binary behavioral evidence:
 *   - 'confirmed'     — the check ran and definitively confirmed the signal;
 *   - 'not_confirmed' — the check ran and did not confirm it;
 *   - 'unavailable'   — the check could not run or produced no usable
 *                       result (disabled, breaker open, skipped, provider
 *                       absent, timeout) — ALWAYS zero points.
 */
export type EvidenceState = 'confirmed' | 'not_confirmed' | 'unavailable';

/** DNS-derived evidence. Tri-state booleans follow the dns-intel convention: null = unknown, never absence. */
export interface DnsRiskEvidence {
  /**
   * Overall inspection status. When 'unavailable', EVERY DNS-derived signal
   * is suppressed to zero/unavailable — a resolver failure must never be
   * re-interpreted as missing SPF/DMARC/MX records (safeguard A).
   */
  dnsStatus: DnsInspectionStatus;
  /** Confirmed MX presence; null = unknown (indeterminate query). */
  hasMx: boolean | null;
  /**
   * dns-intel's fallback flag: true only when MX is CONFIRMED absent and the
   * A record was actually used as the mail host — never true for unknown MX.
   */
  usedARecordFallback: boolean;
  /** Confirmed SPF presence; null = unknown. */
  hasSpf: boolean | null;
  /** Confirmed DMARC presence; null = unknown. */
  hasDmarc: boolean | null;
}

/** ASN evidence — the determination MUST come from an injected maintained registry. */
export interface AsnRiskEvidence {
  /**
   * true = the ASN is explicitly classified risk-associated by the
   * maintained registry; false = classified not-associated; null = no
   * determination possible (no registry, no ASN data, lookup failure).
   * Generic VPS detection alone is NEVER sufficient (safeguard C).
   */
  riskAssociated: boolean | null;
}

/** SMTP catch-all evidence — only a confirmed positive probe counts (safeguard B). */
export interface SmtpRiskEvidence {
  /**
   * 'confirmed' ONLY when the prober returned a confirmed positive
   * catch-all result (status 'catch_all', isCatchAll === true). Rejected /
   * indeterminate probes are 'not_confirmed'; disabled, breaker-open,
   * skipped or failed probes are 'unavailable'. All non-confirmed states
   * contribute zero.
   */
  catchAll: EvidenceState;
}

/** Lexical evidence. The OR condition arrives PRE-COMBINED (safeguard E). */
export interface LexicalRiskEvidence {
  /**
   * Blueprint HIGH_ENTROPY_LOCAL as one combined condition:
   * `entropy > 3.7 OR (localPartLength >= 8 AND vowelCount === 0)`.
   * The +10 is charged AT MOST ONCE — never separately per branch.
   * null = lexical analysis unavailable.
   */
  highEntropyLocal: boolean | null;
  /** Independent zero-weight measurements (OD-12: 0 approved points). null = not computed. */
  keyboardWalk: boolean | null;
  sequentialDigits: boolean | null;
}

/** Velocity evidence — supplied ONLY by an explicitly confirmed provider determination. */
export interface VelocityRiskEvidence {
  /**
   * Domain signup velocity spike. 'confirmed' requires an explicitly
   * confirmed provider determination; unimplemented detection is
   * 'unavailable' (EX-16 open — no windows or algorithms are invented here).
   */
  domainSpike: EvidenceState;
  /** MX-IP signup velocity spike. Same rule as domainSpike. */
  mxIpSpike: EvidenceState;
}

/** Enterprise-MX evidence — requires an injected VERIFIED registry (safeguard D). */
export interface EnterpriseRiskEvidence {
  /**
   * true = the primary MX host matches the verified, maintained provider
   * registry (−20); false = no match; null = registry absent or inactive —
   * the deduction then remains INACTIVE and contributes zero.
   */
  verifiedEnterpriseMx: boolean | null;
}

/** Complete evidence snapshot for one verification. */
export interface RiskEvidence {
  dns: DnsRiskEvidence;
  asn: AsnRiskEvidence;
  smtp: SmtpRiskEvidence;
  lexical: LexicalRiskEvidence;
  velocity: VelocityRiskEvidence;
  enterprise: EnterpriseRiskEvidence;
}

/* ------------------------------------------------------------------ */
/* Scoring result                                                      */
/* ------------------------------------------------------------------ */

/** Per-signal outcome for audit and restriction reason codes. */
export interface RiskSignalFinding {
  signal: RiskSignalCode;
  /**
   * 'applied'       — contributed its approved weight;
   * 'not_triggered' — definitively evaluated, condition not met (0 points);
   * 'unavailable'   — no usable evidence, contributes zero (safeguard A);
   * 'zero_weight'   — observed zero-point measurement (walks/digits).
   */
  status: 'applied' | 'not_triggered' | 'unavailable' | 'zero_weight';
  /** Points contributed by THIS signal: the approved weight when applied, otherwise 0. */
  points: number;
}

export interface RiskScoreResult {
  /** Final score, clamped to the inclusive 0–100 range. */
  score: number;
  /** Pre-clamp sum (can be negative with the enterprise deduction). */
  rawScore: number;
  /** The threshold this score was computed under (DEFAULT_BLOCK_THRESHOLD). */
  threshold: number;
  policyVersion: string;
  /** Every evaluated signal, in the fixed OD-12 table order (+ zero-weight observations). */
  findings: RiskSignalFinding[];
  /** Signals that contributed points (scored signals only, by construction). */
  appliedSignals: ScoredRiskSignalCode[];
  /** Signals with no usable evidence (contribute zero; never suspicion). */
  unavailableSignals: ScoredRiskSignalCode[];
  /** True when the 'unavailable' DNS status suppressed DNS-derived findings (safeguard A). */
  dnsSignalsSuppressed: boolean;
}

/* ------------------------------------------------------------------ */
/* Scoring                                                             */
/* ------------------------------------------------------------------ */

function requireEvidenceShape(evidence: RiskEvidence): void {
  if (evidence === null || typeof evidence !== 'object' || Array.isArray(evidence)) {
    throw new TypeError('[DESS] risk evidence must be an object');
  }
  for (const section of ['dns', 'asn', 'smtp', 'lexical', 'velocity', 'enterprise'] as const) {
    if (evidence[section] === null || typeof evidence[section] !== 'object') {
      throw new TypeError(`[DESS] risk evidence section "${section}" must be an object`);
    }
  }
  if (!['ok', 'degraded', 'unavailable'].includes(evidence.dns.dnsStatus)) {
    throw new TypeError('[DESS] dns.dnsStatus must be one of ok | degraded | unavailable');
  }
  for (const state of [evidence.smtp.catchAll, evidence.velocity.domainSpike, evidence.velocity.mxIpSpike]) {
    if (state !== 'confirmed' && state !== 'not_confirmed' && state !== 'unavailable') {
      throw new TypeError('[DESS] EvidenceState must be confirmed | not_confirmed | unavailable');
    }
  }
}

/** Per-signal DNS finding: applied / not_triggered / unavailable from one tri-state input. */
function isScoredSignal(signal: RiskSignalCode): signal is ScoredRiskSignalCode {
  return signal !== 'KEYBOARD_WALK' && signal !== 'SEQUENTIAL_DIGITS';
}

function dnsFinding(signal: ScoredRiskSignalCode, applied: boolean, known: boolean): RiskSignalFinding {
  if (applied) return { signal, status: 'applied', points: RISK_WEIGHTS[signal] };
  if (known) return { signal, status: 'not_triggered', points: 0 };
  return { signal, status: 'unavailable', points: 0 };
}

function stateFinding(signal: ScoredRiskSignalCode, state: EvidenceState): RiskSignalFinding {
  if (state === 'confirmed') return { signal, status: 'applied', points: RISK_WEIGHTS[signal] };
  if (state === 'not_confirmed') return { signal, status: 'not_triggered', points: 0 };
  return { signal, status: 'unavailable', points: 0 };
}

/** Clamps a raw aggregate into the inclusive approved range. */
export function clampScore(rawScore: number): number {
  if (rawScore < SCORE_MIN) return SCORE_MIN;
  if (rawScore > SCORE_MAX) return SCORE_MAX;
  return rawScore;
}

/**
 * Aggregates typed evidence into the OD-12-approved risk score. Pure and
 * deterministic. Unknown/unavailable evidence contributes exactly zero and
 * is recorded; no unavailable signal can increase the score.
 */
export function scoreRiskEvidence(evidence: RiskEvidence): RiskScoreResult {
  requireEvidenceShape(evidence);
  const findings: RiskSignalFinding[] = [];
  const dnsUnavailable = evidence.dns.dnsStatus === 'unavailable';

  /* NO_MX_FALLBACK_A (+10): confirmed MX absence AND the A record was
   * actually used as the fallback mail host. hasMx null ⇒ unavailable. */
  const noMxFallback = !dnsUnavailable && evidence.dns.hasMx === false && evidence.dns.usedARecordFallback === true;
  findings.push(dnsFinding('NO_MX_FALLBACK_A', noMxFallback, evidence.dns.hasMx !== null && !dnsUnavailable));

  /* MISSING_SPF (+5) / MISSING_DMARC (+5): only CONFIRMED absence scores. */
  const spfKnown = evidence.dns.hasSpf !== null && !dnsUnavailable;
  findings.push(dnsFinding('MISSING_SPF', !dnsUnavailable && evidence.dns.hasSpf === false, spfKnown));
  const dmarcKnown = evidence.dns.hasDmarc !== null && !dnsUnavailable;
  findings.push(dnsFinding('MISSING_DMARC', !dnsUnavailable && evidence.dns.hasDmarc === false, dmarcKnown));

  /* VPS_HOSTING_ASN (+15): ONLY an explicit risk-associated classification
   * from the maintained registry (safeguard C). */
  findings.push({
    signal: 'VPS_HOSTING_ASN',
    ...(evidence.asn.riskAssociated === true
      ? { status: 'applied' as const, points: RISK_WEIGHTS.VPS_HOSTING_ASN }
      : evidence.asn.riskAssociated === false
        ? { status: 'not_triggered' as const, points: 0 }
        : { status: 'unavailable' as const, points: 0 }),
  });

  /* SMTP_CATCH_ALL (+20): ONLY a confirmed positive catch-all (safeguard B). */
  findings.push(stateFinding('SMTP_CATCH_ALL', evidence.smtp.catchAll));

  /* HIGH_ENTROPY_LOCAL (+10): the PRE-COMBINED OR condition, charged at
   * most once (safeguard E). Keyboard-walk / sequential-digit findings are
   * recorded as zero-weight observations when observed. */
  if (evidence.lexical.highEntropyLocal === true) {
    findings.push({ signal: 'HIGH_ENTROPY_LOCAL', status: 'applied', points: RISK_WEIGHTS.HIGH_ENTROPY_LOCAL });
  } else if (evidence.lexical.highEntropyLocal === false) {
    findings.push({ signal: 'HIGH_ENTROPY_LOCAL', status: 'not_triggered', points: 0 });
  } else {
    findings.push({ signal: 'HIGH_ENTROPY_LOCAL', status: 'unavailable', points: 0 });
  }
  if (evidence.lexical.keyboardWalk === true) {
    findings.push({ signal: 'KEYBOARD_WALK', status: 'zero_weight', points: 0 });
  }
  if (evidence.lexical.sequentialDigits === true) {
    findings.push({ signal: 'SEQUENTIAL_DIGITS', status: 'zero_weight', points: 0 });
  }

  /* DOMAIN_VELOCITY_SPIKE (+30) / MX_IP_VELOCITY_SPIKE (+30): point values
   * approved (OD-12); windows/algorithms remain EX-16 future work — only
   * explicitly confirmed provider determinations score. */
  findings.push(stateFinding('DOMAIN_VELOCITY_SPIKE', evidence.velocity.domainSpike));
  findings.push(stateFinding('MX_IP_VELOCITY_SPIKE', evidence.velocity.mxIpSpike));

  /* ENTERPRISE_MX_BONUS (−20): only a VERIFIED registry match activates the
   * deduction (safeguard D); a null determination keeps it inactive at 0. */
  findings.push({
    signal: 'ENTERPRISE_MX_BONUS',
    ...(evidence.enterprise.verifiedEnterpriseMx === true
      ? { status: 'applied' as const, points: RISK_WEIGHTS.ENTERPRISE_MX_BONUS }
      : evidence.enterprise.verifiedEnterpriseMx === false
        ? { status: 'not_triggered' as const, points: 0 }
        : { status: 'unavailable' as const, points: 0 }),
  });

  const rawScore = findings.reduce((sum, finding) => sum + finding.points, 0);
  return {
    score: clampScore(rawScore),
    rawScore,
    threshold: DEFAULT_BLOCK_THRESHOLD,
    policyVersion: POLICY_VERSION,
    findings,
    appliedSignals: findings.filter((finding) => finding.status === 'applied').map((finding) => finding.signal).filter(isScoredSignal),
    unavailableSignals: findings
      .filter((finding) => finding.status === 'unavailable')
      .map((finding) => finding.signal)
      .filter(isScoredSignal),
    dnsSignalsSuppressed: dnsUnavailable,
  };
}

/* ------------------------------------------------------------------ */
/* Domain-wide corroboration (§8.11 restriction scope decision)         */
/* ------------------------------------------------------------------ */

/**
 * The three HIGH-CONFIDENCE evidence families eligible to corroborate a
 * domain-wide restriction. Deliberately NARROW (§8.11):
 *   - 'smtp_catch_all' — a confirmed positive catch-all probe;
 *   - 'risk_asn'       — an explicit risk-associated ASN classification;
 *   - 'velocity'       — a confirmed signup-velocity spike (domain and
 *     MX-IP spikes collapse into ONE family: they are two views of the
 *     same behavioral event and must never corroborate each other).
 *
 * DNS hygiene (missing SPF/DMARC/no-MX), lexical characteristics and
 * DNS-absence are LOW-CONFIDENCE and NEVER corroborate, no matter their
 * scoring weight. Unknown/unavailable evidence never qualifies.
 */
export type HighConfidenceEvidenceFamily = 'smtp_catch_all' | 'risk_asn' | 'velocity';

export interface CorroborationResult {
  /** true only when at least TWO genuinely independent high-confidence families are present. */
  qualifies: boolean;
  /** The qualifying families, in fixed order, deduplicated. */
  families: HighConfidenceEvidenceFamily[];
  /** Human-auditable lines explaining the decision (persist with the restriction). */
  rationale: string[];
}

/**
 * Decides whether the evidence supports a DOMAIN-WIDE temporary restriction.
 * Conservative by construction: fewer than two distinct high-confidence
 * families ⇒ false, and the caller then falls back to the exact-email scope.
 */
export function evaluateDomainWideCorroboration(evidence: RiskEvidence): CorroborationResult {
  requireEvidenceShape(evidence);
  const families: HighConfidenceEvidenceFamily[] = [];
  const rationale: string[] = [];

  if (evidence.smtp.catchAll === 'confirmed') {
    families.push('smtp_catch_all');
    rationale.push("family 'smtp_catch_all': SMTP catch-all confirmed by a positive random-recipient probe");
  } else {
    rationale.push("family 'smtp_catch_all': absent (catch-all not confirmed — supporting evidence only, never sufficient alone)");
  }

  if (evidence.asn.riskAssociated === true) {
    families.push('risk_asn');
    rationale.push("family 'risk_asn': ASN explicitly classified risk-associated by the maintained registry");
  } else {
    rationale.push("family 'risk_asn': absent (no explicit risk-associated ASN classification)");
  }

  /* Domain and MX-IP velocity are ONE family — correlated views of the same
   * behavioral event must not count as two independent measurements. */
  if (evidence.velocity.domainSpike === 'confirmed' || evidence.velocity.mxIpSpike === 'confirmed') {
    families.push('velocity');
    const which =
      evidence.velocity.domainSpike === 'confirmed' && evidence.velocity.mxIpSpike === 'confirmed'
        ? 'domain and MX-IP spikes confirmed (counted as ONE velocity family — correlated measurements do not double-count)'
        : evidence.velocity.domainSpike === 'confirmed'
          ? 'domain signup velocity spike confirmed'
          : 'MX-IP signup velocity spike confirmed';
    rationale.push(`family 'velocity': ${which}`);
  } else {
    rationale.push("family 'velocity': absent (no confirmed signup-velocity spike)");
  }

  /* Low-confidence signals NEVER corroborate, even when they scored points. */
  rationale.push(
    "excluded from corroboration: DNS hygiene (missing SPF/DMARC/no-MX fallback), lexical characteristics and DNS absence — low-confidence signals that never support a domain-wide decision regardless of weight",
  );

  return {
    qualifies: families.length >= 2,
    families,
    rationale,
  };
}

/* ------------------------------------------------------------------ */
/* Evidence digest                                                     */
/* ------------------------------------------------------------------ */

/** Canonical JSON (sorted keys, fixed ordering) for digests. */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, item]) => [key, canonicalize(item)]);
    return Object.fromEntries(entries);
  }
  return value;
}

/**
 * SHA-256 hex digest of the canonical evidence snapshot — persisted with a
 * restriction so the exact inputs behind the decision remain verifiable
 * without storing personal data.
 */
export function computeEvidenceDigest(evidence: RiskEvidence): string {
  return createHash('sha256').update(JSON.stringify(canonicalize(evidence)), 'utf8').digest('hex');
}

/* ------------------------------------------------------------------ */
/* Phase 5F-B: outcome vocabulary & dynamic restriction durations       */
/* ------------------------------------------------------------------ */

/**
 * Machine-readable verification verdict categories (DESS_DECISIONS.md
 * §8.12). The categories describe CONFIDENCE, not just risk: a high score
 * is never proof that a provider is disposable, an unfamiliar domain is
 * never treated as a new one, and DESS's first-seen timestamp is never read
 * as domain registration age. The category is persisted on
 * temporary_restrictions.outcome for every score-based restriction
 * (CHECK-constrained in schema.sql).
 */
export const VERIFICATION_OUTCOME_CATEGORIES = [
  'VERIFIED',
  'UNCERTAIN',
  'SUSPICIOUS',
  'CONFIRMED_DISPOSABLE',
] as const;

export type VerificationOutcomeCategory = (typeof VERIFICATION_OUTCOME_CATEGORIES)[number];

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Approved Phase 5F-B restriction-duration tiers, keyed on the FINAL score
 * (never the preliminary score — §8.12). The 70–79 tier is EXACTLY the
 * historical 168-hour duration (TEMPORARY_RESTRICTION_DURATION_MS), so
 * existing 7-day records stay arithmetically accurate and legacy rows can
 * be backfilled faithfully. Below 70 there is NO score-based restriction.
 * All values are exact milliseconds; expiry is always created_at +
 * durationMs.
 */
export const RESTRICTION_DURATION_TIERS = [
  { minScore: 70, maxScore: 79, durationMs: 7 * DAY_MS }, // 604800000 (168 h)
  { minScore: 80, maxScore: 89, durationMs: 14 * DAY_MS }, // 1209600000
  { minScore: 90, maxScore: 99, durationMs: 30 * DAY_MS }, // 2592000000
  { minScore: 100, maxScore: 100, durationMs: 90 * DAY_MS }, // 7776000000
] as const;

/**
 * Selects the temporary-restriction duration for a FINAL score. Deliberately
 * strict: non-integers and scores outside [70, 100] throw — a score-based
 * restriction cannot exist below the approved threshold, and callers must
 * never guess a duration for one. (Boundaries 70/79/80/89/90/99/100 are
 * unit-tested; pipeline-reachable final scores are multiples of 5, so the
 * odd boundary values are covered here rather than end-to-end.)
 */
export function restrictionDurationForScore(score: number): number {
  if (typeof score !== 'number' || !Number.isInteger(score)) {
    throw new TypeError(`restrictionDurationForScore: score must be an integer (got ${String(score)})`);
  }
  if (score < 70 || score > 100) {
    throw new RangeError(
      `restrictionDurationForScore: score-based temporary restrictions require a final score of at least 70 (approved policy floor; got ${score})`,
    );
  }
  for (const tier of RESTRICTION_DURATION_TIERS) {
    if (score >= tier.minScore && score <= tier.maxScore) return tier.durationMs;
  }
  /* Unreachable: the tiers partition [70, 100]. */
  throw new RangeError(`restrictionDurationForScore: no duration tier matches score ${score}`);
}
