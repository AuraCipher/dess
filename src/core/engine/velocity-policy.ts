/**
 * [DESS] velocity-policy — the single source of truth for the EX-16 internal
 * velocity-detection policy (DESS_DECISIONS.md §8.13, 2026-11-13).
 *
 * EX-16 measures DESS's OWN verification-submission history — internal
 * behavioural signals, never third-party intelligence:
 *
 *   - DOMAIN velocity:  how many DISTINCT normalized email addresses were
 *     submitted to the same normalized domain inside the rolling window.
 *   - MX-IP velocity:   how many DISTINCT normalized email addresses — and
 *     how many DISTINCT domains — were routed through the same primary
 *     mail-routing IP inside the rolling window.
 *
 * These are OBSERVATIONS of verification submissions. DESS does not know
 * whether a user completed a registration elsewhere; nothing here may be
 * reported as a confirmed signup. The OD-12 signal identifiers and their
 * +30/+30 point values (§8.10) are untouched — this module only defines
 * WHEN a spike is confirmed, never what it is worth.
 *
 * All values are INITIAL OPERATIONAL DEFAULTS, deliberately conservative
 * against false positives (§8.13 item J). They are centralized, typed and
 * validated so future calibration changes constants in exactly one place —
 * thresholds are NEVER lowered merely to produce more detections, and no
 * value here is claimed to be universally optimal. Production calibration
 * is a documented future operational concern, not a silent code change.
 */

/** Policy stamp for the EX-16 era (documentation/calibration reference). */
export const VELOCITY_POLICY_VERSION = 'dess-velocity-policy-1';

/** Exactly one day — the approved deduplication period and observation retention. */
export const DAY_MS = 24 * 60 * 60 * 1000;

export interface VelocitySignalPolicy {
  /** Length of the rolling window (milliseconds). */
  readonly windowMs: number;
  /** A spike is confirmed only at >= this many DISTINCT normalized email addresses. */
  readonly thresholdDistinctEmails: number;
}

export interface VelocityPolicy {
  /** Policy stamp (VELOCITY_POLICY_VERSION as a field for complete snapshots). */
  readonly version: typeof VELOCITY_POLICY_VERSION;
  /** Domain signup-velocity signal. */
  readonly domain: VelocitySignalPolicy;
  /** MX-IP signup-velocity signal: BOTH thresholds must hold simultaneously. */
  readonly mxIp: VelocitySignalPolicy & {
    /** A spike additionally requires >= this many DISTINCT normalized domains. */
    readonly thresholdDistinctDomains: number;
  };
  /**
   * Sliding deduplication period: one normalized email address counts at
   * most once per relevant subject (its domain, or its domain+IP pair)
   * within any window of this length. Exactly 24 hours.
   */
  readonly dedupWindowMs: number;
  /**
   * Observation retention. Bounded to the minimum period the approved
   * windows and dedup semantics need — equal to the dedup period, because
   * an observation older than the dedup period can never suppress a
   * duplicate and can never contribute to a (much shorter) rolling window.
   * Exactly 24 hours.
   */
  readonly retentionMs: number;
}

/**
 * The approved EX-16 initial policy (frozen; validated below):
 *
 *   | Signal    | Rolling window | Trigger                                              |
 *   |-----------|---------------:|------------------------------------------------------|
 *   | Domain    | 15 minutes     | >= 30 distinct normalized emails at the same domain  |
 *   | MX-IP     | 30 minutes     | >= 100 distinct emails AND >= 20 distinct domains sharing the IP |
 *
 * All trigger comparisons are inclusive (>=). The MX-IP trigger requires
 * BOTH conditions so that a single high-volume legitimate domain routed
 * through shared infrastructure cannot manufacture a spike on its own.
 * The windows are strictly shorter than the dedup period, and the dedup
 * period equals the retention period (see the field docs).
 */
export const VELOCITY_POLICY: VelocityPolicy = Object.freeze({
  version: VELOCITY_POLICY_VERSION,
  domain: Object.freeze({ windowMs: 15 * 60 * 1000, thresholdDistinctEmails: 30 }),
  mxIp: Object.freeze({ windowMs: 30 * 60 * 1000, thresholdDistinctEmails: 100, thresholdDistinctDomains: 20 }),
  dedupWindowMs: DAY_MS,
  retentionMs: DAY_MS,
});

/**
 * Module-load validation: the policy is internally consistent or the build
 * refuses to work. Every window must fit inside the dedup period (an
 * observation that is too old to be a duplicate must also be too old to
 * count), the dedup period must not exceed retention (a duplicate-
 * suppressing row must live at least as long as it can suppress), and
 * every numeric value must be a positive integer.
 */
(function validateVelocityPolicy(): void {
  const fail = (detail: string): never => {
    throw new Error(`[DESS velocity-policy] invalid policy: ${detail}`);
  };
  const requirePositiveInteger = (value: number, name: string): void => {
    if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
      fail(`${name} must be a positive integer (got ${String(value)})`);
    }
  };
  requirePositiveInteger(VELOCITY_POLICY.domain.windowMs, 'domain.windowMs');
  requirePositiveInteger(VELOCITY_POLICY.domain.thresholdDistinctEmails, 'domain.thresholdDistinctEmails');
  requirePositiveInteger(VELOCITY_POLICY.mxIp.windowMs, 'mxIp.windowMs');
  requirePositiveInteger(VELOCITY_POLICY.mxIp.thresholdDistinctEmails, 'mxIp.thresholdDistinctEmails');
  requirePositiveInteger(VELOCITY_POLICY.mxIp.thresholdDistinctDomains, 'mxIp.thresholdDistinctDomains');
  requirePositiveInteger(VELOCITY_POLICY.dedupWindowMs, 'dedupWindowMs');
  requirePositiveInteger(VELOCITY_POLICY.retentionMs, 'retentionMs');
  if (VELOCITY_POLICY.domain.windowMs > VELOCITY_POLICY.dedupWindowMs) {
    fail('domain.windowMs must not exceed dedupWindowMs');
  }
  if (VELOCITY_POLICY.mxIp.windowMs > VELOCITY_POLICY.dedupWindowMs) {
    fail('mxIp.windowMs must not exceed dedupWindowMs');
  }
  if (VELOCITY_POLICY.dedupWindowMs > VELOCITY_POLICY.retentionMs) {
    fail('dedupWindowMs must not exceed retentionMs');
  }
  if (VELOCITY_POLICY.domain.windowMs >= VELOCITY_POLICY.dedupWindowMs) {
    fail('domain.windowMs must be strictly shorter than the dedup period');
  }
  if (VELOCITY_POLICY.mxIp.windowMs >= VELOCITY_POLICY.dedupWindowMs) {
    fail('mxIp.windowMs must be strictly shorter than the dedup period');
  }
})();
