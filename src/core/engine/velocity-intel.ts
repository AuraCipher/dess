/**
 * [DESS] velocity-intel — Phase 5F-C: the REAL internal velocity provider
 * behind the pipeline's existing `VelocityEvidenceProvider` seam (EX-16,
 * DESS_DECISIONS.md §8.13).
 *
 * The provider turns the store's verification-submission history into the
 * two independent OD-12 determinations:
 *
 *   - domainSpike:  >= VELOCITY_POLICY.domain.thresholdDistinctEmails
 *     (30) DISTINCT normalized email subjects submitted to the same
 *     normalized domain within VELOCITY_POLICY.domain.windowMs (15 min).
 *   - mxIpSpike:    >= VELOCITY_POLICY.mxIp.thresholdDistinctEmails (100)
 *     DISTINCT email subjects AND >= VELOCITY_POLICY.mxIp
 *     .thresholdDistinctDomains (20) DISTINCT domains behind the same
 *     primary routing IP within VELOCITY_POLICY.mxIp.windowMs (30 min).
 *
 * Every determination is TRI-STATE (§8.13 item F):
 *   - 'confirmed'      — the approved thresholds are met (inclusive >=).
 *   - 'not_confirmed'  — the store answered and the thresholds are not met.
 *   - 'unavailable'    — the signal could not be evaluated (storage failure,
 *     invalid input, no valid routing IP). Zero points, never suspicion.
 *
 * An empty database yields 'not_confirmed', never 'confirmed' — the absence
 * of evidence is never evidence. A failing lookup yields 'unavailable' for
 * THAT signal only, with a diagnostic; the other signal is still evaluated.
 * Nothing is ever fabricated: the provider only reports what the store's
 * committed observations support. It only ever counts SUBMISSIONS DESS
 * observed — it never claims a signup happened on another service.
 *
 * The provider is wired by the composition root (standalone phase). The
 * pipeline never auto-wires it; an absent provider keeps both signals
 * `unavailable`, while observation recording continues regardless so the
 * behavioural history accumulates from day one.
 */

import type { VelocityEvidenceProvider } from './pipeline';
import type { VelocityRiskEvidence } from './risk-scoring';
import { VELOCITY_POLICY } from './velocity-policy';
import { LocalStore } from '../db/local-store';

/** Optional constructor wiring; `store` is mandatory and type-checked. */
export interface InternalVelocityProviderOptions {
  /** The observation store (recording is owned by the pipeline, not here). */
  store: LocalStore;
  /** Deterministic clock (tests); defaults to wall-clock. */
  now?: () => number;
  /** Diagnostics sink for degraded determinations; defaults to console.warn. */
  diagnostics?: (message: string) => void;
}

const LOG_TAG = '[DESS]';

/**
 * The real EX-16 velocity evidence provider. Pure interpreter: it reads
 * counts from the store and compares them against the validated policy —
 * it records nothing, mutates nothing and fabricates nothing.
 */
export class InternalVelocityProvider implements VelocityEvidenceProvider {
  private readonly store: LocalStore;
  private readonly now: () => number;
  private readonly diagnostics: (message: string) => void;

  constructor(options: InternalVelocityProviderOptions) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError(`${LOG_TAG} InternalVelocityProvider options must be an object`);
    }
    /* Instance check (not a structural duck-type): the provider must be
     * wired to the real observation store that owns the dedup semantics. */
    if (!(options.store instanceof LocalStore)) {
      throw new TypeError(`${LOG_TAG} InternalVelocityProvider requires a LocalStore`);
    }
    if (options.now !== undefined && typeof options.now !== 'function') {
      throw new TypeError(`${LOG_TAG} InternalVelocityProvider now must be a function`);
    }
    if (options.diagnostics !== undefined && typeof options.diagnostics !== 'function') {
      throw new TypeError(`${LOG_TAG} InternalVelocityProvider diagnostics must be a function`);
    }
    this.store = options.store;
    this.now = options.now ?? Date.now;
    this.diagnostics = options.diagnostics ?? ((message: string) => {
      console.warn(`${LOG_TAG} ${message}`);
    });
  }

  /**
   * The observation store this provider is bound to (Phase 5F-D). Exposed
   * read-only so the composition root — and its integration tests — can
   * PROVE that the pipeline's observation writer and this provider share
   * the same LocalStore/database instance (directive §3); the provider
   * never opens a second store of its own.
   */
  public get localStore(): LocalStore {
    return this.store;
  }

  /**
   * Two independent determinations over the SAME assessment instant: both
   * windows are evaluated against one clock reading, so a provider answer
   * is a consistent snapshot. Per-signal failure isolation: one signal's
   * storage failure never degrades the other.
   */
  public async getVelocityEvidence(domain: string, primaryMxIp: string | null): Promise<VelocityRiskEvidence> {
    const now = this.now();
    const domainSpike = this.determineDomainSpike(domain, now);
    /* No valid primary routing IP ⇒ no MX-IP measurement is possible —
     * 'unavailable' (zero points), consistent with the pipeline's grounding
     * clamp (a confirmed MX-IP spike without an IP is impossible here by
     * construction, never clamped after the fact). */
    const mxIpSpike = primaryMxIp === null ? 'unavailable' : this.determineMxIpSpike(primaryMxIp, now);
    return { domainSpike, mxIpSpike };
  }

  /** Domain velocity: inclusive >= against the approved 15 min / 30 policy. */
  private determineDomainSpike(domain: string, now: number): VelocityRiskEvidence['domainSpike'] {
    try {
      const count = this.store.getDomainVelocityCount({
        domain,
        windowMs: VELOCITY_POLICY.domain.windowMs,
        now,
      });
      return count >= VELOCITY_POLICY.domain.thresholdDistinctEmails ? 'confirmed' : 'not_confirmed';
    } catch (error) {
      this.diagnostics(`domain velocity determination failed: ${error instanceof Error ? error.message : String(error)}`);
      return 'unavailable';
    }
  }

  /**
   * MX-IP velocity: BOTH approved thresholds must hold in the SAME window
   * (>= 100 distinct emails AND >= 20 distinct domains) — shared
   * infrastructure hosting one high-volume legitimate domain is never, by
   * itself, a spike (§8.13 item J).
   */
  private determineMxIpSpike(primaryMxIp: string, now: number): VelocityRiskEvidence['mxIpSpike'] {
    try {
      const { distinctEmails, distinctDomains } = this.store.getMxIpVelocityCounts({
        ip: primaryMxIp,
        windowMs: VELOCITY_POLICY.mxIp.windowMs,
        now,
      });
      return distinctEmails >= VELOCITY_POLICY.mxIp.thresholdDistinctEmails &&
        distinctDomains >= VELOCITY_POLICY.mxIp.thresholdDistinctDomains
        ? 'confirmed'
        : 'not_confirmed';
    } catch (error) {
      this.diagnostics(`MX-IP velocity determination failed: ${error instanceof Error ? error.message : String(error)}`);
      return 'unavailable';
    }
  }
}
