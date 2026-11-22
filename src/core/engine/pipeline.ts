/**
 * [DESS] pipeline — Phase 5F-A: the FIRST end-to-end verification pipeline.
 *
 * Implements the approved investigation and restriction policy
 * (DESS_DECISIONS.md §8.11; OD-12 §8.10 weights):
 *
 *   1. Normalize the input (Stage 1).
 *   2. Permanent lists first: allowlist precedence (an explicitly allowed
 *      domain short-circuits EVERYTHING — trusted, no checks, no
 *      restrictions), then permanent domain blocks (Stage 2 semantics).
 *   3. Hot path: an ACTIVE temporary restriction (exact email or domain)
 *      is honored WITHOUT re-running any check — minimal requests; an
 *      EXPIRED restriction is ignored and verification proceeds as a
 *      FRESH assessment (correctness is judged by expiresAt vs the clock,
 *      never by a cleanup task).
 *   4. EX-16 internal velocity OBSERVATION (domain): the eligible submission
 *      is recorded into the store's 24 h-dedup observation history BEFORE
 *      its own velocity determination (§8.13 event ordering) — short-
 *      circuits above never record, so blocked/allowed/restricted subjects
 *      cannot generate behavioural evidence.
 *   5. Database-first DNS intelligence: the store's FRESH short-circuit is
 *      used as-is; the pipeline owns in-flight deduplication so concurrent
 *      verifications of the same domain share one live inspection.
 *   6. EX-16 internal velocity OBSERVATION (MX-IP): recorded when (and only
 *      when) the DNS-intelligence policy produced a valid primary routing
 *      IP — before the MX block checks (§8.13 event ordering).
 *   7. Permanent MX host/IP block checks.
 *   8. Phase-A scoring evidence: DNS hygiene, ASN classification (injected
 *      registry), lexical heuristics (pure, offline) and velocity
 *      determinations (injected provider — consulted EXACTLY ONCE, in phase
 *      A; the real InternalVelocityProvider is wired by the composition
 *      root, never auto-wired here — absent ⇒ both signals `unavailable`).
 *   9. A preliminary score of 70+ is an INVESTIGATION TRIGGER, not a block:
 *      every remaining applicable check is completed (enterprise-MX
 *      registry, then the SMTP catch-all probe unless EX-14 skipping
 *      applies — a verified enterprise MX host is never probed). Below the
 *      threshold no outbound SMTP is generated.
 *      Phase 6G adds a second, independent trigger: a CURRENT FRESH exact-
 *      hostname claim from an eligible registered intelligence source
 *      (FakeFilter / Source C) causes the SAME Phase-B checks to run. The
 *      claim contributes ZERO points, never classifies/blocks/restricts,
 *      never enables SMTP on its own (the prober remains opt-in) and never
 *      widens to parent/root/sibling hostnames. Stale, degraded and
 *      withdrawn claims never trigger. The typed precheck metadata is
 *      internal to `VerificationOutcome` and never reaches the public API.
 *  10. The FINAL score is computed only after the applicable investigation
 *      completes; only a final score of 70+ may create a restriction.
 *  11. Restriction decision: conservative default is the EXACT-EMAIL scope;
 *      a DOMAIN-WIDE restriction requires at least TWO genuinely
 *      independent high-confidence evidence families (the two velocity
 *      signals are ONE family — they cannot corroborate each other).
 *      Persistence failure is reported honestly (created=false,
 *      persisted=false) — never claimed as applied.
 *  12. Audit log + domain-intelligence metadata (riskScore/classification).
 *
 * PERMANENT LISTS ARE NEVER MUTATED here: this pipeline creates temporary
 * restrictions only, never auto-bans, never allowlist/blocklist writes.
 * Velocity observation recording is implemented (Phase 5F-C, EX-16 §8.13)
 * and unconditional for eligible assessments; the DETERMINATIONS behind the
 * untouched `VelocityEvidenceProvider` seam come from the injected provider
 * (the real InternalVelocityProvider in velocity-intel.ts, wired by the
 * composition root). Absent providers simply contribute `unavailable`
 * (zero points) — and observations still accumulate, so wiring a provider
 * later sees the full submission history.
 * Phase-A (pre-trigger) non-velocity evidence caps at 45 < 70 (the +20
 * catch-all is phase-B-gated behind the trigger), so restrictions cannot
 * trigger in normal operation until velocity evidence lands — this phase
 * is the scoring/investigation/restriction ENGINE, not yet an
 * end-to-end operational blocker.
 *
 * Phase 5F-B adds the confidence layer on top (§8.12): every verification
 * reports a machine-readable OUTCOME — VERIFIED / UNCERTAIN / SUSPICIOUS /
 * CONFIRMED_DISPOSABLE — distinct from the numeric score. UNCERTAIN results
 * are structured and retryable: they never create a restriction, never get
 * cached as verdicts and never convert unfamiliarity into suspicion; the
 * mail-path grounding rule (whole DNS stage unavailable, or degraded with
 * unknown MX and no A-fallback anchor) is what forces uncertainty.
 * Temporary-restriction DURATIONS are derived from the FINAL score in the
 * store (70–79 ⇒ 7d, 80–89 ⇒ 14d, 90–99 ⇒ 30d, 100 ⇒ 90d; below 70 none).
 * CONFIRMED_DISPOSABLE is reachable ONLY through an injected
 * disposableRegistry returning a verified, attributable source
 * classification — nothing configures one in this phase, so the category
 * stays unavailable in practice, never derives from score 100, and never
 * blocks, restricts or mutates permanent lists by itself (OD-02/OD-03
 * dependencies documented in DESS_DECISIONS.md §8.12).
 */

import { isIP } from 'node:net';
import {
  DEFAULT_SOURCE_FRESHNESS_WINDOW_MS,
  LocalStore,
  type DomainIntelligenceRecord,
  type TemporaryRestrictionRecord,
} from '../db/local-store';
import { LiveIntelPrecheck } from '../intel-precheck/precheck';
import type { IntelPrecheck, IntelPrecheckResult } from '../intel-precheck/types';
import { normalizeEmail } from './normalizer';
import type { DnsInspectionResult, DnsInspectionStatus } from './dns-intel';
import { analyzeLocalPartHeuristics, type HeuristicsResult } from './heuristics';
import type { SmtpProbeResult, SmtpProbeStatus } from './smtp-prober';
import {
  DEFAULT_BLOCK_THRESHOLD,
  POLICY_VERSION,
  computeEvidenceDigest,
  evaluateDomainWideCorroboration,
  scoreRiskEvidence,
  type CorroborationResult,
  type DnsRiskEvidence,
  type EvidenceState,
  type RiskEvidence,
  type RiskScoreResult,
  type RiskSignalFinding,
  type ScoredRiskSignalCode,
  type VelocityRiskEvidence,
  type VerificationOutcomeCategory,
} from './risk-scoring';

/* ------------------------------------------------------------------ */
/* Injectable seams (no data is invented by the pipeline)              */
/* ------------------------------------------------------------------ */

/** Structural DNS-inspection seam — satisfied by DnsIntel; tests inject fakes. */
export interface DomainInspector {
  inspectDomain(domain: string): Promise<DnsInspectionResult>;
}

/** Structural SMTP-probe seam — satisfied by SmtpProber; tests inject fakes. */
export interface SmtpProbeExecutor {
  probe(target: { domain: string; primaryMxHost: string | null }): Promise<SmtpProbeResult>;
}

/**
 * Maintained, operator-reviewed risk-ASN classification (safeguard C).
 * MUST return: true = explicitly classified risk-associated,
 * false = classified not-associated, null = no determination.
 * Generic VPS heuristics are NOT a valid implementation of this seam.
 */
export interface AsnClassificationRegistry {
  isRiskAssociated(asnNumber: number, asnOrg: string | null): boolean | null;
}

/**
 * Verified, maintained enterprise-MX provider registry (safeguard D; EX-14).
 * MUST return: true = verified enterprise provider host, false = no match,
 * null = no determination. While absent, the −20 deduction stays INACTIVE.
 */
export interface EnterpriseMxRegistry {
  isVerifiedEnterpriseMx(mxHost: string): boolean | null;
}

/**
 * Velocity-evidence seam (EX-16 open). Implementations must supply ONLY
 * explicitly confirmed determinations — the pipeline never fabricates
 * velocity evidence. Absent provider ⇒ both spikes 'unavailable' (0 points).
 *
 * Intended future source (§8.12): DOMAIN signup velocity from DESS's OWN
 * verification/submission history, MX-IP signup velocity from DESS's OWN
 * observations of resolved mail-server IPs — internal behavioural signals,
 * not third-party intelligence. Windows, thresholds, spike algorithms,
 * counters and retention remain EX-16 decisions; this interface is kept
 * suitable for that future real implementation.
 */
export interface VelocityEvidenceProvider {
  getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence>;
}

/**
 * A single verified, attributable classification from a disposable-provider
 * source (Phase 5F-B §8.12 — architecture preparation ONLY). Nothing in DESS
 * configures such a source yet; the seam exists so a future approved,
 * source-backed policy can enable CONFIRMED_DISPOSABLE without engine
 * changes. A 'disposable' answer labels the outcome ONLY — it never blocks,
 * never creates a restriction and never mutates the permanent lists; score
 * 100 is never treated as proof.
 */
export interface DisposableSourceClassification {
  /** Stable identifier of the qualifying source (provenance). */
  sourceId: string;
  classification: 'disposable' | 'not_disposable';
  /**
   * Unix ms observation timestamp. Freshness is NOT enforced in Phase 5F-B
   * (no approved policy); the value is validated and surfaced for that
   * future rule.
   */
  observedAt: number;
}

export interface DisposableClassificationRegistry {
  /** The source's classification for a root domain, or null when it has none. */
  getDisposableClassification(
    domain: string,
  ): DisposableSourceClassification | null | Promise<DisposableSourceClassification | null>;
}

export interface VerificationPipelineOptions {
  store: LocalStore;
  /** DNS intelligence source; omit ⇒ the whole DNS stage is unavailable. */
  dnsIntel?: DomainInspector;
  /** Opt-in SMTP catch-all prober; omit (or its own disabled config) ⇒ no outbound SMTP. */
  smtpProber?: SmtpProbeExecutor;
  asnRegistry?: AsnClassificationRegistry;
  enterpriseRegistry?: EnterpriseMxRegistry;
  velocityProvider?: VelocityEvidenceProvider;
  /**
   * Read-only live intelligence precheck seam (Phase 6G). Default: the real
   * `LiveIntelPrecheck` over the same store. It can only TRIGGER the existing
   * Phase-B investigation; it never contributes risk points or enforcement.
   */
  intelPrecheck?: IntelPrecheck;
  /**
   * Disposable-provider classification seam (§8.12 — architecture only):
   * omit ⇒ CONFIRMED_DISPOSABLE stays unavailable (no source exists, none
   * is invented). Malformed answers are ignored; a 'disposable' answer only
   * labels the verification outcome.
   */
  disposableRegistry?: DisposableClassificationRegistry;
  /** Deterministic clock override (tests); default Date.now(). */
  now?: () => number;
  /** One-time diagnostics hook. Default: silent. */
  diagnostics?: (message: string) => void;
}

/* ------------------------------------------------------------------ */
/* Result contract                                                     */
/* ------------------------------------------------------------------ */

export type VerificationBlockReason =
  | 'invalid_input'
  | 'blocked_domain'
  | 'blocked_mx_host'
  | 'blocked_mx_ip'
  | 'allowed_domain'
  | 'temporary_restriction'
  | 'risk_threshold_reached'
  | 'uncertain'
  | 'cleared';

export type RestrictionScope = 'exact_email' | 'domain';

export interface RestrictionOutcome {
  /** true = a NEW restriction was persisted this verification (duration derived from the FINAL score, §8.12). */
  created: boolean;
  /** The scope that was decided; null when no restriction decision ran. */
  scope: RestrictionScope | null;
  /** SHA-256 hex of the restricted subject (never the raw email). */
  subjectHash: string | null;
  /** Expiry (Unix ms) of the persisted restriction; null when not persisted. */
  expiresAt: number | null;
  /** Exact duration (ms) of the persisted restriction; null when not persisted. */
  durationMs: number | null;
  /** false when persistence FAILED — the block is still reported honestly. */
  persisted: boolean;
  /** Corroboration analysis (null when the final score stayed below the threshold). */
  corroboration: CorroborationResult | null;
  /** The persisted record; null when persistence failed. */
  record: TemporaryRestrictionRecord | null;
  /** Persistence-failure detail for diagnostics. */
  diagnostic?: string;
}

export interface InvestigationOutcome {
  /** True when the preliminary score reached the threshold OR an eligible fresh source claim matched. */
  triggered: boolean;
  /** True once the remaining applicable checks finished (single pass — never repeated). */
  completed: boolean;
  /** Remaining (phase-B) checks that had no usable evidence — zero points, never suspicion. */
  unavailable: ScoredRiskSignalCode[];
  /** Why Phase-B ran (or NONE when it did not). */
  trigger: InvestigationTriggerReason;
  /** True only when the existing opt-in SMTP prober actually attempted a session. */
  smtpAttempted: boolean;
}

export type InvestigationTriggerReason =
  | 'RISK_THRESHOLD'
  | 'CURRENT_INTELLIGENCE_CLAIM'
  | 'BOTH'
  | 'NONE';

export interface VerificationInfrastructure {
  dnsStatus: DnsInspectionStatus;
  primaryMxHost: string | null;
  primaryMxIp: string | null;
  usedARecordFallback: boolean;
  /** Tri-state catch-all evidence from the probe (null = no probe ran). */
  isCatchAll: boolean | null;
  /** Raw probe status (null = no probe ran). */
  smtpProbeStatus: SmtpProbeStatus | null;
}

export interface VerificationOutcome {
  isValid: boolean;
  normalizedEmail: string | null;
  rootDomain: string | null;
  /** Score before the trigger-gated completion phase. */
  preliminaryScore: number;
  /** FINAL score (after applicable investigation; clamped 0–100). */
  riskScore: number;
  threshold: number;
  blockReason: VerificationBlockReason;
  /**
   * Machine-readable verdict category (Phase 5F-B §8.12): VERIFIED /
   * UNCERTAIN / SUSPICIOUS / CONFIRMED_DISPOSABLE. null when no risk
   * assessment ran (invalid input, allowlist, permanent blocks, and the
   * active-restriction hot path) — blockReason already explains those.
   */
  outcome: VerificationOutcomeCategory | null;
  /** Structured reason codes explaining the outcome (empty when outcome is null). */
  outcomeReasons: string[];
  /** true ONLY for UNCERTAIN: the assessment may be retried later — never a restriction, never cached as a verdict. */
  retryable: boolean;
  /** All evaluated signals from the FINAL scoring. */
  signals: RiskSignalFinding[];
  /** Every zero-point finding of the final scoring (not triggered / unavailable / zero-weight). */
  zeroPointFindings: RiskSignalFinding[];
  investigation: InvestigationOutcome;
  /**
   * Internal Phase 6G live-precheck metadata (null on short-circuits that
   * never reached ordinary verification). NEVER exposed by the public API.
   */
  intelPrecheck: IntelPrecheckResult | null;
  /** The restriction decision (null on short-circuits that never score). */
  restriction: RestrictionOutcome | null;
  /** The active restriction that short-circuited this verification, if any. */
  activeRestriction: TemporaryRestrictionRecord | null;
  /** DNS/SMTP infrastructure facts; null when DNS never ran. */
  infrastructure: VerificationInfrastructure | null;
  latencyMs: number;
}

export interface VerifyOptions {
  /** Optional caller IP for the audit log (validated; never scored). */
  clientIp?: string | null;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const LOG_TAG = '[DESS pipeline]';

function diagnosticMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Validates a provider's velocity answer; anything malformed ⇒ unavailable (never suspicion). */
function normalizeVelocityEvidence(value: unknown): VelocityRiskEvidence {
  const state = (input: unknown): EvidenceState =>
    input === 'confirmed' || input === 'not_confirmed' ? input : 'unavailable';
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return { domainSpike: 'unavailable', mxIpSpike: 'unavailable' };
  }
  const candidate = value as Partial<VelocityRiskEvidence>;
  return { domainSpike: state(candidate.domainSpike), mxIpSpike: state(candidate.mxIpSpike) };
}

/** Maps a probe result to catch-all evidence — ONLY a confirmed positive counts (safeguard B). */
function catchAllStateFromProbe(probe: SmtpProbeResult): EvidenceState {
  if (probe.status === 'catch_all' && probe.isCatchAll === true) return 'confirmed';
  if (probe.status === 'rejected' || probe.status === 'indeterminate') return 'not_confirmed';
  return 'unavailable'; // disabled | breaker_open | skipped | unavailable — zero points
}

function validateRegistryAnswer(value: unknown): boolean | null {
  if (value === true || value === false) return value;
  return null; // non-boolean or thrown ⇒ no determination
}

/** Fresh NONE investigation object for short-circuit outcomes. */
function noInvestigation(): InvestigationOutcome {
  return {
    triggered: false,
    completed: false,
    unavailable: [],
    trigger: 'NONE',
    smtpAttempted: false,
  };
}

/** An honest all-unknown DNS snapshot for when the DNS stage cannot run at all. */
function unavailableDnsEvidence(): DnsRiskEvidence {
  return { dnsStatus: 'unavailable', hasMx: null, hasSpf: null, hasDmarc: null, usedARecordFallback: false };
}

/* ------------------------------------------------------------------ */
/* Pipeline                                                            */
/* ------------------------------------------------------------------ */

export class VerificationPipeline {
  private readonly store: LocalStore;
  private readonly dnsIntel: DomainInspector | null;
  private readonly smtpProber: SmtpProbeExecutor | null;
  private readonly asnRegistry: AsnClassificationRegistry | null;
  private readonly enterpriseRegistry: EnterpriseMxRegistry | null;
  private readonly velocityProvider: VelocityEvidenceProvider | null;
  private readonly disposableRegistry: DisposableClassificationRegistry | null;
  private readonly intelPrecheck: IntelPrecheck;
  private readonly now: () => number;
  private readonly diagnostics: (message: string) => void;

  /** In-flight DNS inspections, keyed by domain — concurrent verifications share one. */
  private readonly inFlightInspections = new Map<string, Promise<DnsInspectionResult>>();
  /** In-flight SMTP probes, keyed by `domain|mxHost` — one outbound probe per target at a time. */
  private readonly inFlightProbes = new Map<string, Promise<SmtpProbeResult>>();

  constructor(options: VerificationPipelineOptions) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError(`${LOG_TAG} options must be an object`);
    }
    if (!(options.store instanceof LocalStore)) {
      throw new TypeError(`${LOG_TAG} store must be a LocalStore instance`);
    }
    for (const [name, seam] of [
      ['dnsIntel', options.dnsIntel],
      ['smtpProber', options.smtpProber],
      ['asnRegistry', options.asnRegistry],
      ['enterpriseRegistry', options.enterpriseRegistry],
      ['velocityProvider', options.velocityProvider],
      ['disposableRegistry', options.disposableRegistry],
      ['intelPrecheck', options.intelPrecheck],
    ] as const) {
      if (seam !== undefined && (seam === null || typeof seam !== 'object')) {
        throw new TypeError(`${LOG_TAG} ${name} must be an object when provided`);
      }
    }
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new TypeError(`${LOG_TAG} now must be a function when provided`);
    }
    if (options.diagnostics !== undefined && typeof options.diagnostics !== 'function') {
      throw new TypeError(`${LOG_TAG} diagnostics must be a function when provided`);
    }
    this.store = options.store;
    this.dnsIntel = options.dnsIntel ?? null;
    this.smtpProber = options.smtpProber ?? null;
    this.asnRegistry = options.asnRegistry ?? null;
    this.enterpriseRegistry = options.enterpriseRegistry ?? null;
    this.velocityProvider = options.velocityProvider ?? null;
    this.disposableRegistry = options.disposableRegistry ?? null;
    this.now = options.now ?? Date.now;
    this.diagnostics = options.diagnostics ?? (() => undefined);
    this.intelPrecheck =
      options.intelPrecheck ??
      new LiveIntelPrecheck({
        store: this.store,
        now: this.now,
        diagnostics: this.diagnostics,
      });
  }

  /* ---------------------------------------------------------------- */
  /* Public entry point                                               */
  /* ---------------------------------------------------------------- */

  /**
   * Runs one full verification. Never throws for verification-level
   * problems (every stage degrades to explicit `unavailable` evidence);
   * programming errors (bad options shape, non-IP clientIp) throw.
   */
  public async verify(input: string, options: VerifyOptions = {}): Promise<VerificationOutcome> {
    const startedAt = this.now();
    const nowMs = (): number => this.now();
    if (options.clientIp != null && isIP(options.clientIp) === 0) {
      throw new TypeError(`${LOG_TAG} clientIp must be a valid IP address when provided`);
    }

    /* ---- Stage 1: normalization ----------------------------------- */
    const normalized = normalizeEmail(input);
    if (
      !normalized.isValid ||
      normalized.normalizedEmail === null ||
      normalized.domain === null ||
      normalized.rootDomain === null
    ) {
      /* No valid subject identity → nothing to score, nothing to log
       * (recordVerification requires a non-empty normalized email). */
      return this.outcome({
        isValid: false,
        normalized: null,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'invalid_input',
        outcome: null,
        outcomeReasons: [],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck: null,
        restriction: null,
        activeRestriction: null,
        infrastructure: null,
        startedAt,
      });
    }
    const normalizedEmail: string = normalized.normalizedEmail;
    const rootDomain: string = normalized.rootDomain;
    const subject = { normalizedEmail, rootDomain };

    /* ---- Stage 2: permanent lists (allowlist precedence) ----------- */
    const fullDomain = normalized.domain;
    const verdictRoot = this.store.checkDomain(rootDomain);
    const verdictFull = fullDomain !== null && fullDomain !== rootDomain ? this.store.checkDomain(fullDomain) : null;
    const allowed = verdictRoot.allowed || (verdictFull?.allowed ?? false);
    const blocked = !allowed && (verdictRoot.blocked || (verdictFull?.blocked ?? false));

    if (allowed) {
      /* Trusted: no checks, no scoring, no restrictions — the allowed
       * domain must never receive an automated temporary restriction. */
      const outcome = this.outcome({
        isValid: true,
        normalized: subject,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'allowed_domain',
        outcome: 'VERIFIED',
        outcomeReasons: ['operator_allowlist'],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck: null,
        restriction: null,
        activeRestriction: null,
        infrastructure: null,
        startedAt,
      });
      this.logAudit(outcome, subject, null, options.clientIp ?? null, nowMs());
      return outcome;
    }
    if (blocked) {
      /* Permanent block short-circuit: existing behavior preserved; the
       * permanent list is NOT modified or re-evaluated here. */
      const outcome = this.outcome({
        isValid: false,
        normalized: subject,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'blocked_domain',
        outcome: null,
        outcomeReasons: [],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck: null,
        restriction: null,
        activeRestriction: null,
        infrastructure: null,
        startedAt,
      });
      this.logAudit(outcome, subject, null, options.clientIp ?? null, nowMs());
      return outcome;
    }

    /* ---- Hot path: active temporary restrictions ------------------- */
    const activeRestriction =
      this.store.findActiveRestriction('exact_email', normalizedEmail, { now: nowMs() }) ??
      this.store.findActiveRestriction('domain', rootDomain, { now: nowMs() });
    if (activeRestriction !== null) {
      /* Honored WITHOUT re-running any check — no DNS, no SMTP, no scoring;
       * an expired restriction can never reach this path (activity is
       * judged against the clock inside the store). */
      const outcome = this.outcome({
        isValid: false,
        normalized: subject,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'temporary_restriction',
        outcome: 'SUSPICIOUS',
        outcomeReasons: ['active_temporary_restriction'],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck: null,
        restriction: null,
        activeRestriction,
        infrastructure: null,
        startedAt,
      });
      this.logAudit(outcome, subject, null, options.clientIp ?? null, nowMs());
      return outcome;
    }

    /* ---- Exact-domain live intelligence precheck (Phase 6G) -------- */
    /* Read-only projection over the persisted Phase 6B ledger. The EXACT
     * normalized hostname is used (never the registrable root); a fresh
     * current claim may trigger the EXISTING Phase-B investigation below,
     * but contributes ZERO points and never classifies/blocks by itself. */
    const intelPrecheck = this.runIntelPrecheck(normalized.domain, nowMs());

    /* ---- EX-16 internal velocity: domain submission observation ---- */
    /* The first eligible submission is recorded BEFORE its own velocity
     * determination (§8.13 event ordering), so the current submission
     * contributes to the window it is being assessed against. Recording is
     * unconditional here: permanent blocks, allowlisted domains, invalid
     * input and active-restriction subjects never reach this line (their
     * short-circuits above return first), so rejected repeat traffic cannot
     * generate velocity evidence. Failures are diagnosed, never fatal, and
     * never fabricate evidence (§8.13 item I). */
    this.recordDomainVelocitySubmission(normalizedEmail, rootDomain, nowMs());

    /* ---- Database-first DNS intelligence --------------------------- */
    const inspection = await this.loadInspection(rootDomain, nowMs());
    const dnsEvidence: DnsRiskEvidence = inspection.dns;
    const infrastructureSnapshot = inspection.infrastructure;

    /* ---- EX-16 internal velocity: MX-IP submission observation ----- */
    /* Recorded only when the DNS-intelligence policy produced a valid
     * primary routing IP (A-fallback semantics preserved upstream — no IP,
     * no observation). Placed before the MX block checks per §8.13 event
     * ordering: the observation is a fact about the submission, recorded
     * even when the assessment is subsequently blocked by infrastructure
     * rules; failures are diagnosed, never fatal. */
    if (infrastructureSnapshot.primaryMxIp !== null) {
      this.recordMxIpVelocitySubmission(normalizedEmail, rootDomain, infrastructureSnapshot.primaryMxIp, nowMs());
    }

    /* ---- Permanent MX host/IP blocks ------------------------------- */
    if (infrastructureSnapshot.primaryMxHost !== null && this.store.isBlockedMxHost(infrastructureSnapshot.primaryMxHost)) {
      const outcome = this.outcome({
        isValid: false,
        normalized: subject,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'blocked_mx_host',
        outcome: null,
        outcomeReasons: [],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck,
        restriction: null,
        activeRestriction: null,
        infrastructure: { ...infrastructureSnapshot, isCatchAll: null, smtpProbeStatus: null },
        startedAt,
      });
      this.logAudit(outcome, subject, infrastructureSnapshot.primaryMxIp, options.clientIp ?? null, nowMs());
      return outcome;
    }
    if (infrastructureSnapshot.primaryMxIp !== null && this.store.isBlockedMxIp(infrastructureSnapshot.primaryMxIp)) {
      const outcome = this.outcome({
        isValid: false,
        normalized: subject,
        preliminaryScore: 0,
        riskScore: 0,
        blockReason: 'blocked_mx_ip',
        outcome: null,
        outcomeReasons: [],
        retryable: false,
        signals: [],
        zeroPointFindings: [],
        investigation: noInvestigation(),
        intelPrecheck,
        restriction: null,
        activeRestriction: null,
        infrastructure: { ...infrastructureSnapshot, isCatchAll: null, smtpProbeStatus: null },
        startedAt,
      });
      this.logAudit(outcome, subject, infrastructureSnapshot.primaryMxIp, options.clientIp ?? null, nowMs());
      return outcome;
    }

    /* ---- Phase-A evidence (velocity consulted EXACTLY once, here) --- */
    const lexicalResult: HeuristicsResult | null =
      normalized.localPart !== null ? analyzeLocalPartHeuristics(normalized.localPart) : null;
    const asnDetermination = this.classifyAsn(inspection.record);
    const velocityEvidence = await this.loadVelocityEvidence(rootDomain, infrastructureSnapshot.primaryMxIp);
    /* Disposable-source classification: consulted EXACTLY ONCE like every
     * other evidence source; absent ⇒ no classification, never suspicion
     * (§8.12 — CONFIRMED_DISPOSABLE is unavailable without a qualifying
     * source, and score 100 is never treated as proof). */
    const disposableClassification = await this.loadDisposableClassification(rootDomain);

    const preliminaryEvidence: RiskEvidence = {
      dns: dnsEvidence,
      asn: { riskAssociated: asnDetermination },
      /* Phase B evidence placeholders: SMTP and enterprise are completed
       * only when the investigation triggers. 'unavailable' / null ⇒ 0. */
      smtp: { catchAll: 'unavailable' },
      lexical: {
        highEntropyLocal: lexicalResult === null ? null : lexicalResult.highEntropyLocal,
        keyboardWalk: lexicalResult === null ? null : lexicalResult.keyboardWalk,
        sequentialDigits: lexicalResult === null ? null : lexicalResult.sequentialDigits,
      },
      velocity: velocityEvidence,
      enterprise: { verifiedEnterpriseMx: null },
    };

    const preliminary = scoreRiskEvidence(preliminaryEvidence);

    /* ---- Investigation trigger (70 = investigate, not block) -------- */
    /* Phase 6G: a CURRENT FRESH exact-hostname claim from an eligible
     * registered source is a SECOND, independent trigger. The claim adds
     * ZERO points and cannot alter the score, restriction or outcome
     * vocabulary — it only causes the EXISTING Phase-B completion checks to
     * run. Stale, degraded and withdrawn claims never trigger, and a claim
     * never enables SMTP: the prober stays exactly as configured. */
    const riskTriggered = preliminary.score >= preliminary.threshold;
    const claimTriggered = intelPrecheck.eligibleCurrentClaim;
    const investigation: InvestigationOutcome = {
      triggered: riskTriggered || claimTriggered,
      completed: false,
      unavailable: [],
      trigger:
        riskTriggered && claimTriggered
          ? 'BOTH'
          : riskTriggered
            ? 'RISK_THRESHOLD'
            : claimTriggered
              ? 'CURRENT_INTELLIGENCE_CLAIM'
              : 'NONE',
      smtpAttempted: false,
    };
    let probe: SmtpProbeResult | null = null;
    let enterpriseDetermination: boolean | null = null;
    let finalEvidence = preliminaryEvidence;

    if (investigation.triggered) {
      /* Complete EVERY remaining applicable check — no skipping because the
       * threshold was reached; a valid negative deduction (enterprise −20)
       * may still bring the final score below the threshold. */
      enterpriseDetermination = this.verifyEnterpriseMx(infrastructureSnapshot.primaryMxHost);
      if (enterpriseDetermination === null) investigation.unavailable.push('ENTERPRISE_MX_BONUS');

      /* SMTP probe (opt-in; the prober's own config/breaker/timeout rules
       * apply) — skipped only per EX-14 when the enterprise registry
       * verified the MX host. A single pass: never re-run, never loop. */
      if (this.smtpProber !== null && enterpriseDetermination !== true) {
        probe = await this.probeCatchAll(rootDomain, infrastructureSnapshot.primaryMxHost);
        investigation.smtpAttempted = probe.attempted;
        if (catchAllStateFromProbe(probe) === 'unavailable') investigation.unavailable.push('SMTP_CATCH_ALL');
      } else {
        investigation.unavailable.push('SMTP_CATCH_ALL');
      }
      investigation.completed = true;

      finalEvidence = {
        ...preliminaryEvidence,
        smtp: { catchAll: probe === null ? 'unavailable' : catchAllStateFromProbe(probe) },
        enterprise: { verifiedEnterpriseMx: enterpriseDetermination },
      };
    }

    const finalScore = scoreRiskEvidence(finalEvidence);

    /* ---- Restriction decision (final score only) -------------------- */
    let restriction: RestrictionOutcome | null = null;
    let blockReason: VerificationBlockReason;
    if (finalScore.score >= finalScore.threshold) {
      blockReason = 'risk_threshold_reached';
      restriction = this.decideRestriction(finalScore, finalEvidence, rootDomain, normalizedEmail, nowMs());
    } else if (this.mailPathUnresolved(dnsEvidence, infrastructureSnapshot)) {
      /* Phase 5F-B: the decision could not be grounded — report UNCERTAIN
       * (never a restriction, never negative evidence; retryable). */
      blockReason = 'uncertain';
    } else {
      blockReason = 'cleared';
    }

    /* ---- Intelligence metadata + audit ------------------------------ */
    this.updateIntelligenceMetadata(rootDomain, finalScore, nowMs());
    const classification = this.classifyOutcome(finalScore, dnsEvidence, infrastructureSnapshot, disposableClassification);
    const outcome = this.outcome({
      isValid: blockReason === 'cleared',
      normalized: subject,
      preliminaryScore: preliminary.score,
      riskScore: finalScore.score,
      blockReason,
      outcome: classification.category,
      outcomeReasons: classification.reasons,
      retryable: classification.retryable,
      signals: finalScore.findings,
      zeroPointFindings: finalScore.findings.filter((finding) => finding.points === 0),
      investigation,
      intelPrecheck,
      restriction,
      activeRestriction: null,
      infrastructure: { ...infrastructureSnapshot, isCatchAll: probe === null ? null : probe.isCatchAll, smtpProbeStatus: probe === null ? null : probe.status },
      startedAt,
    });
    this.logAudit(outcome, subject, infrastructureSnapshot.primaryMxIp, options.clientIp ?? null, nowMs());
    return outcome;
  }

  /* ---------------------------------------------------------------- */
  /* Stage helpers                                                    */
  /* ---------------------------------------------------------------- */

  /** Database-first intelligence: FRESH rows are used as-is (store short-circuit); otherwise one deduplicated live inspection is run and saved. */
  private async loadInspection(
    rootDomain: string,
    now: number,
  ): Promise<{ record: DomainIntelligenceRecord | null; dns: DnsRiskEvidence; infrastructure: VerificationInfrastructure }> {
    if (this.dnsIntel === null) {
      this.diagnostics('dns stage unavailable: no dnsIntel configured');
      const dns = unavailableDnsEvidence();
      return {
        record: null,
        dns,
        infrastructure: { dnsStatus: dns.dnsStatus, primaryMxHost: null, primaryMxIp: null, usedARecordFallback: false, isCatchAll: null, smtpProbeStatus: null },
      };
    }
    try {
      const record = await this.store.refreshDomainIntelligence(
        rootDomain,
        (domain) => this.inspectWithDedup(domain),
        { now },
      );
      const dns: DnsRiskEvidence = {
        dnsStatus: record.dnsStatus,
        hasMx: record.hasMx,
        hasSpf: record.hasSpf,
        hasDmarc: record.hasDmarc,
        usedARecordFallback: record.usedARecordFallback,
      };
      return {
        record,
        dns,
        infrastructure: {
          dnsStatus: record.dnsStatus,
          primaryMxHost: record.primaryMxHost,
          primaryMxIp: record.primaryMxIp,
          usedARecordFallback: record.usedARecordFallback,
          isCatchAll: null,
          smtpProbeStatus: null,
        },
      };
    } catch (error) {
      /* Degraded, not fatal: an inspection/saving failure must never become
       * a missing-record signal — everything stays explicitly unknown. */
      this.diagnostics(`dns stage failed for ${rootDomain}: ${diagnosticMessage(error)}`);
      const dns = unavailableDnsEvidence();
      return {
        record: null,
        dns,
        infrastructure: { dnsStatus: dns.dnsStatus, primaryMxHost: null, primaryMxIp: null, usedARecordFallback: false, isCatchAll: null, smtpProbeStatus: null },
      };
    }
  }

  /** In-flight dedup for live DNS inspections (pipeline-owned; the store stays FRESH-short-circuit only). */
  private inspectWithDedup(domain: string): Promise<DnsInspectionResult> {
    const existing = this.inFlightInspections.get(domain);
    if (existing !== undefined) return existing;
    const promise = this.dnsIntel!.inspectDomain(domain).finally(() => {
      this.inFlightInspections.delete(domain);
    });
    this.inFlightInspections.set(domain, promise);
    return promise;
  }

  /**
   * Phase 6G: run the read-only exact-hostname precheck. An implementation
   * failure degrades to an explicit SOURCE_DATA_UNAVAILABLE result — it never
   * throws into verification, never contributes points and never manufactures
   * suspicion. The precheck itself performs no network, DNS or SMTP activity.
   */
  private runIntelPrecheck(hostname: string, now: number): IntelPrecheckResult {
    try {
      return this.intelPrecheck.check(hostname, now);
    } catch (error) {
      const diagnostic = `live intelligence precheck failed: ${diagnosticMessage(error)}`;
      this.diagnostics(diagnostic);
      return {
        hostname,
        state: 'SOURCE_DATA_UNAVAILABLE',
        allSourcesAvailable: false,
        matchedSourceIds: [],
        eligibleCurrentClaim: false,
        triggerInvestigation: false,
        evaluatedAt: now,
        freshnessWindowMs: DEFAULT_SOURCE_FRESHNESS_WINDOW_MS,
        sources: [],
        diagnostic,
      };
    }
  }

  /** In-flight dedup for outbound probes: at most one probe per (domain, MX host) at a time. */
  private async probeCatchAll(domain: string, primaryMxHost: string | null): Promise<SmtpProbeResult> {
    const key = `${domain}|${primaryMxHost ?? ''}`;
    const existing = this.inFlightProbes.get(key);
    if (existing !== undefined) return existing;
    const promise = this.smtpProber!
      .probe({ domain, primaryMxHost })
      .catch((error: unknown): SmtpProbeResult => {
        /* The prober resolves network/protocol problems structurally; a
         * throw is a programming/configuration error — degrade honestly. */
        const message = diagnosticMessage(error);
        this.diagnostics(`smtp probe failed for ${domain}: ${message}`);
        return {
          status: 'unavailable',
          isCatchAll: null,
          domain,
          primaryMxHost,
          smtpCode: null,
          reason: 'connect_error',
          smtpReply: null,
          errorCode: null,
          durationMs: 0,
          breakerOpen: false,
          attempted: false,
        };
      })
      .finally(() => {
        this.inFlightProbes.delete(key);
      });
    this.inFlightProbes.set(key, promise);
    return promise;
  }

  /** ASN classification via the injected registry; anything else is 'unavailable' (0 points). */
  private classifyAsn(record: DomainIntelligenceRecord | null): boolean | null {
    if (record === null || !record.asnDatabaseAvailable || record.asnNumber === null || this.asnRegistry === null) {
      return null;
    }
    try {
      return validateRegistryAnswer(this.asnRegistry.isRiskAssociated(record.asnNumber, record.asnOrg));
    } catch (error) {
      this.diagnostics(`asn registry failed: ${diagnosticMessage(error)}`);
      return null;
    }
  }

  /** Enterprise-MX verification via the injected registry; absent registry ⇒ null (deduction inactive). */
  private verifyEnterpriseMx(primaryMxHost: string | null): boolean | null {
    if (primaryMxHost === null || this.enterpriseRegistry === null) return null;
    try {
      return validateRegistryAnswer(this.enterpriseRegistry.isVerifiedEnterpriseMx(primaryMxHost));
    } catch (error) {
      this.diagnostics(`enterprise registry failed: ${diagnosticMessage(error)}`);
      return null;
    }
  }

  /**
   * Velocity evidence via the injected provider; absent/failed/malformed ⇒
   * both spikes 'unavailable'. Grounding invariant (§8.11 audit,
   * 2026-11-13): an MX-IP velocity spike cannot be CONFIRMED for a mail
   * host whose IP the DNS stage never produced — a provider answering
   * 'confirmed' without an IP would be fabricating evidence about a
   * nonexistent address, so the answer is clamped to 'unavailable' (zero
   * points, never suspicion). Domain velocity remains measurable (keyed
   * on the domain, independent of DNS); no EX-16 algorithms live here.
   */
  /**
   * EX-16 domain velocity: records the verification submission as a
   * domain-observation event in the store (24 h sliding dedup and distinct
   * identity are the store's guarantees — §8.13). Recording is part of the
   * observation pipeline, not the evidence pipeline: it happens for every
   * eligible assessment even when no velocity provider is wired, because
   * behavioural history must accumulate regardless of whether determinations
   * are consumed. A recording failure is diagnosed and swallowed — it must
   * never fail verification, never create evidence by itself, and never be
   * reported as a successfully recorded event.
   */
  private recordDomainVelocitySubmission(normalizedEmail: string, rootDomain: string, observedAt: number): void {
    try {
      this.store.recordDomainVelocityObservation({ subject: normalizedEmail, domain: rootDomain, observedAt });
    } catch (error) {
      this.diagnostics(`domain velocity observation recording failed: ${diagnosticMessage(error)}`);
    }
  }

  /**
   * EX-16 MX-IP velocity: records the verification submission against the
   * primary routing IP the DNS-intelligence policy already resolved. The
   * caller guarantees a non-null IP (canonicalization and hostname/zone
   * rejection are the store's guarantees — §8.13). Same failure semantics
   * as {@link recordDomainVelocitySubmission}.
   */
  private recordMxIpVelocitySubmission(normalizedEmail: string, rootDomain: string, primaryMxIp: string, observedAt: number): void {
    try {
      this.store.recordMxIpVelocityObservation({ subject: normalizedEmail, domain: rootDomain, ip: primaryMxIp, observedAt });
    } catch (error) {
      this.diagnostics(`MX-IP velocity observation recording failed: ${diagnosticMessage(error)}`);
    }
  }

  private async loadVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence> {
    if (this.velocityProvider === null) {
      return { domainSpike: 'unavailable', mxIpSpike: 'unavailable' };
    }
    try {
      const evidence = normalizeVelocityEvidence(await this.velocityProvider.getVelocityEvidence(domain, primaryMxIp));
      if (primaryMxIp === null && evidence.mxIpSpike === 'confirmed') {
        this.diagnostics('mxIp velocity spike confirmed without a primary MX IP — clamped to unavailable');
        return { ...evidence, mxIpSpike: 'unavailable' };
      }
      return evidence;
    } catch (error) {
      this.diagnostics(`velocity provider failed: ${diagnosticMessage(error)}`);
      return { domainSpike: 'unavailable', mxIpSpike: 'unavailable' };
    }
  }

  /**
   * Disposable-provider classification via the injected registry (Phase 5F-B
   * §8.12 — architecture preparation ONLY). No registry is configured in
   * Phase 5F-B and none is invented, so CONFIRMED_DISPOSABLE stays
   * unavailable in practice. A malformed answer (wrong shape, missing
   * provenance, unknown classification label, invalid observedAt) or a
   * failing source is IGNORED — it becomes no classification, never
   * suspicion, never a block. Freshness is not enforced yet (no approved
   * policy; OD-02/OD-03): observedAt is validated and carried for that
   * future rule.
   */
  private async loadDisposableClassification(domain: string): Promise<DisposableSourceClassification | null> {
    if (this.disposableRegistry === null) return null;
    try {
      const answer = await this.disposableRegistry.getDisposableClassification(domain);
      if (answer === null) return null;
      if (typeof answer !== 'object' || Array.isArray(answer)) {
        this.diagnostics('disposable registry returned a malformed classification (ignored)');
        return null;
      }
      const { sourceId, classification, observedAt } = answer as unknown as Record<string, unknown>;
      if (typeof sourceId !== 'string' || sourceId.trim().length === 0) {
        this.diagnostics('disposable registry classification is missing a sourceId (ignored)');
        return null;
      }
      if (classification !== 'disposable' && classification !== 'not_disposable') {
        this.diagnostics('disposable registry classification label is unknown (ignored)');
        return null;
      }
      if (typeof observedAt !== 'number' || !Number.isFinite(observedAt) || observedAt < 0) {
        this.diagnostics('disposable registry classification is missing a valid observedAt (ignored)');
        return null;
      }
      return { sourceId, classification, observedAt };
    } catch (error) {
      this.diagnostics(`disposable registry failed: ${diagnosticMessage(error)}`);
      return null;
    }
  }

  /**
   * Phase 5F-B outcome classification (§8.12). Precedence on the assessed
   * path: CONFIRMED_DISPOSABLE (ONLY via the verified source seam) >
   * SUSPICIOUS (final score ≥ threshold — safe because unavailable evidence
   * contributes zero points, so a threshold decision always rests on
   * sufficient POSITIVE evidence) > UNCERTAIN (the DNS stage failed to
   * ground the mail path) > VERIFIED. A risk score is never proof of
   * disposability; unfamiliarity is never suspicion; DESS's first-seen
   * timestamp is never read as domain age.
   */
  private classifyOutcome(
    finalScore: RiskScoreResult,
    dnsEvidence: DnsRiskEvidence,
    infrastructure: VerificationInfrastructure,
    disposableClassification: DisposableSourceClassification | null,
  ): { category: VerificationOutcomeCategory; reasons: string[]; retryable: boolean } {
    if (disposableClassification !== null && disposableClassification.classification === 'disposable') {
      return {
        category: 'CONFIRMED_DISPOSABLE',
        reasons: ['CONFIRMED_DISPOSABLE_SOURCE', `SOURCE_ID:${disposableClassification.sourceId}`],
        retryable: false,
      };
    }
    if (finalScore.score >= finalScore.threshold) {
      return {
        category: 'SUSPICIOUS',
        reasons: ['RISK_THRESHOLD_REACHED', ...finalScore.appliedSignals],
        retryable: false,
      };
    }
    if (this.mailPathUnresolved(dnsEvidence, infrastructure)) {
      return {
        category: 'UNCERTAIN',
        reasons: [
          dnsEvidence.dnsStatus === 'unavailable'
            ? 'DNS_STAGE_UNAVAILABLE'
            : 'DNS_DEGRADED_MAIL_PATH_UNRESOLVED',
          ...finalScore.findings
            .filter((finding) => finding.status === 'unavailable')
            .map((finding) => finding.signal as string),
        ],
        retryable: true,
      };
    }
    return { category: 'VERIFIED', reasons: ['RISK_BELOW_THRESHOLD'], retryable: false };
  }

  /**
   * The mail-path grounding rule (§8.12): the DNS stage failed to establish
   * how mail for this domain is routed — the whole stage is unavailable, or
   * it is degraded with UNKNOWN MX presence and no A-record fallback anchor
   * for the mail host (RFC 5321 fallback DOES establish the mail path).
   * Every OTHER unavailability (velocity, probe, ASN, enterprise) stays
   * zero-point evidence — those never manufacture uncertainty by themselves
   * (§8.10 safeguards).
   */
  private mailPathUnresolved(dnsEvidence: DnsRiskEvidence, infrastructure: VerificationInfrastructure): boolean {
    if (dnsEvidence.dnsStatus === 'unavailable') return true;
    return dnsEvidence.dnsStatus === 'degraded' && dnsEvidence.hasMx === null && infrastructure.primaryMxHost === null;
  }

  /**
   * Restriction decision for a final score of 70+. Conservative default:
   * EXACT-EMAIL. Domain-wide requires ≥2 genuinely independent
   * high-confidence families (§8.11); insufficient provenance fails
   * conservatively to the exact-email scope. Persistence failures are
   * reported honestly and never claimed as applied.
   */
  private decideRestriction(
    finalScore: RiskScoreResult,
    finalEvidence: RiskEvidence,
    rootDomain: string,
    normalizedEmail: string,
    now: number,
  ): RestrictionOutcome {
    const corroboration = evaluateDomainWideCorroboration(finalEvidence);
    const scope: RestrictionScope = corroboration.qualifies ? 'domain' : 'exact_email';
    const subject = scope === 'domain' ? rootDomain : normalizedEmail;
    const reasonCodes = [...finalScore.appliedSignals, scope === 'domain' ? 'DOMAIN_WIDE_CORROBORATED' : 'EXACT_EMAIL_DEFAULT'];
    try {
      const created = this.store.createTemporaryRestriction({
        subjectType: scope,
        subject,
        reasonCodes,
        riskScore: finalScore.score,
        riskThreshold: finalScore.threshold,
        policyVersion: POLICY_VERSION,
        evidenceDigest: computeEvidenceDigest(finalEvidence),
        now,
      });
      return {
        created: created.created,
        scope,
        subjectHash: created.restriction.subjectHash,
        expiresAt: created.restriction.expiresAt,
        durationMs: created.restriction.durationMs,
        persisted: true,
        corroboration,
        record: created.restriction,
      };
    } catch (error) {
      const diagnostic = diagnosticMessage(error);
      this.diagnostics(`temporary restriction persistence failed: ${diagnostic}`);
      return {
        created: false,
        scope,
        subjectHash: null,
        expiresAt: null,
        durationMs: null,
        persisted: false,
        corroboration,
        record: null,
        diagnostic,
      };
    }
  }

  /** Writes the final risk score/classification into domain intelligence (best-effort metadata). */
  private updateIntelligenceMetadata(rootDomain: string, finalScore: RiskScoreResult, now: number): void {
    const classification = finalScore.score >= finalScore.threshold ? 'high_risk' : 'low_risk';
    try {
      this.store.updateDomainIntelligence(rootDomain, { riskScore: finalScore.score, classification }, { now });
    } catch (error) {
      this.diagnostics(`intelligence metadata update failed: ${diagnosticMessage(error)}`);
    }
  }

  /** Audit-log write (best-effort: an audit failure never fails the verification). */
  private logAudit(
    outcome: VerificationOutcome,
    normalized: { normalizedEmail: string; rootDomain: string },
    primaryMxIp: string | null,
    clientIp: string | null,
    now: number,
  ): void {
    try {
      this.store.recordVerification({
        normalizedEmail: normalized.normalizedEmail,
        rootDomain: normalized.rootDomain,
        primaryMxIp,
        isValid: outcome.isValid,
        riskScore: outcome.riskScore,
        blockReason: outcome.blockReason,
        clientIp,
        createdAt: now,
      });
    } catch (error) {
      this.diagnostics(`audit log write failed: ${diagnosticMessage(error)}`);
    }
  }

  /** Assembles the outcome with latency. */
  private outcome(parts: {
    isValid: boolean;
    normalized: { normalizedEmail: string; rootDomain: string } | null;
    preliminaryScore: number;
    riskScore: number;
    blockReason: VerificationBlockReason;
    /** Phase 5F-B verdict category (null when no risk assessment ran). */
    outcome: VerificationOutcomeCategory | null;
    outcomeReasons: string[];
    retryable: boolean;
    signals: RiskSignalFinding[];
    zeroPointFindings: RiskSignalFinding[];
    investigation: InvestigationOutcome;
    /** Phase 6G internal precheck metadata (null when no ordinary verification ran). */
    intelPrecheck: IntelPrecheckResult | null;
    restriction: RestrictionOutcome | null;
    activeRestriction: TemporaryRestrictionRecord | null;
    infrastructure: VerificationInfrastructure | null;
    startedAt: number;
  }): VerificationOutcome {
    return {
      isValid: parts.isValid,
      normalizedEmail: parts.normalized === null ? null : parts.normalized.normalizedEmail,
      rootDomain: parts.normalized === null ? null : parts.normalized.rootDomain,
      preliminaryScore: parts.preliminaryScore,
      riskScore: parts.riskScore,
      threshold: DEFAULT_BLOCK_THRESHOLD,
      blockReason: parts.blockReason,
      outcome: parts.outcome,
      outcomeReasons: parts.outcomeReasons,
      retryable: parts.retryable,
      signals: parts.signals,
      zeroPointFindings: parts.zeroPointFindings,
      investigation: parts.investigation,
      intelPrecheck: parts.intelPrecheck,
      restriction: parts.restriction,
      activeRestriction: parts.activeRestriction,
      infrastructure: parts.infrastructure,
      latencyMs: Math.max(0, this.now() - parts.startedAt),
    };
  }
}
