/**
 * [DESS] Canonical runtime composition root — the `EmailShield` entry point
 * (Phase 5F-D; blueprint §9 module 8, OD-01/IC-05 approved package main).
 *
 * This module OWNS the lifecycle and dependency wiring of the existing
 * engine components. It creates ONE LocalStore (SQLite schema, forward-only
 * migrations, seeds, retention timer) and composes the real, existing
 * implementations around it — it never recreates, wraps in parallel
 * architecture, or duplicates any engine module:
 *
 *   LocalStore ─┬─► InternalVelocityProvider  (ALWAYS — mandatory EX-16
 *               │                              activation over the SAME store)
 *               ├─► VerificationPipeline      (store + DNS + optional SMTP
 *               │                              prober + optional registries
 *               │                              + the velocity provider)
 *               └─► addCustomBlock/addCustomAllow/getStats (operator writes)
 *   DnsIntel    ───► real DNS intelligence + OPTIONAL MaxMind ASN MMDB
 *   SmtpProber  ───► real SMTP catch-all prober, DISABLED by default
 *
 * Mandatory internal velocity activation (directive §3): the pipeline's
 * observation writer and the provider share this ONE store instance, so
 * every eligible observation is committed before the corresponding
 * determination and the current submission is included in its own rolling
 * window. Windows, thresholds, dedup and retention stay centralized in
 * `engine/velocity-policy.ts` — untouched.
 *
 * Security boundary (directive §6): this is the typed INTERNAL programmatic
 * service and the OD-01-approved entry point. NO HTTP listener, NO public
 * routes, NO untrusted-facing endpoint is created here; OD-05 remains OPEN.
 * The host application (future standalone phase) owns any network surface
 * and calls `close()` on SIGTERM (EX-28 portable contract).
 *
 * Lifecycle (directive §5): construction is synchronous and fail-fast
 * (an unusable database fails startup before readiness can be claimed);
 * `ready()` awaits the (non-fatal) MaxMind initialization for explicit
 * startup reporting; `close()` is idempotent, releases the prober, the DNS
 * engine and the store, and rejects new verifications. No timers, sockets
 * or process listeners are created by this module beyond the components'
 * existing, intended behavior.
 */
import { isIP } from 'node:net';
import { resolve } from 'node:path';

import { LocalStore, type StoreStats } from './db/local-store';
import { DnsIntel } from './engine/dns-intel';
import { SmtpProber } from './engine/smtp-prober';
import { InternalVelocityProvider } from './engine/velocity-intel';
import {
  VerificationPipeline,
  type AsnClassificationRegistry,
  type DisposableClassificationRegistry,
  type DomainInspector,
  type EnterpriseMxRegistry,
  type SmtpProbeExecutor,
  type VerificationOutcome,
} from './engine/pipeline';
import type {
  ShieldConfig,
  StartupDiagnostics,
  VerificationContext,
  VerificationResult,
} from './types';

const LOG_TAG = '[DESS]';

/** Typed internal components, exposed read-only for embedding hosts and tests. */
export interface EmailShieldComponents {
  /** The ONE LocalStore this runtime owns (observation writer + provider share it). */
  readonly localStore: LocalStore;
  /** The DNS intelligence seam (a real `DnsIntel` unless overridden). */
  readonly dns: DomainInspector;
  /** The SMTP probe seam (a real `SmtpProber` unless overridden). */
  readonly smtpProber: SmtpProbeExecutor;
  /** The mandatory internal velocity provider (bound to `localStore`). */
  readonly velocityProvider: InternalVelocityProvider;
  /** The composed verification pipeline. */
  readonly pipeline: VerificationPipeline;
}

/** Operational states of the runtime lifecycle. */
type RuntimeState = 'open' | 'closed';

/* ------------------------------------------------------------------ */
/* Outcome message composition (factual, derived, no new evidence)     */
/* ------------------------------------------------------------------ */

const SHORT_CIRCUIT_MESSAGES: Readonly<Record<string, string>> = {
  invalid_input: 'Input is not a valid email address.',
  blocked_domain: 'Domain is permanently blocked.',
  blocked_mx_host: 'Mail server host is permanently blocked.',
  blocked_mx_ip: 'Mail server IP is permanently blocked.',
  allowed_domain: 'Domain is on the operator allowlist.',
  temporary_restriction: 'Subject is under an active temporary restriction.',
  risk_threshold_reached: 'Risk threshold reached.',
  uncertain: 'Verification is uncertain; a retry may complete it.',
  cleared: 'No risk signals triggered.',
};

/** Builds the human-readable message from the RATIFIED outcome only. */
function describeVerification(outcome: VerificationOutcome): string {
  if (outcome.outcome === null) {
    const base = SHORT_CIRCUIT_MESSAGES[outcome.blockReason] ?? `Assessment stopped (${outcome.blockReason}).`;
    return outcome.blockReason === 'risk_threshold_reached'
      ? `${base} Risk score ${outcome.riskScore}.`
      : base;
  }
  const suffix = outcome.retryable ? ' (retryable)' : '';
  return `Outcome ${outcome.outcome} — risk score ${outcome.riskScore}${suffix}.`;
}

/* ------------------------------------------------------------------ */
/* The canonical composition root                                      */
/* ------------------------------------------------------------------ */

export class EmailShield {
  private state: RuntimeState;

  private readonly store: LocalStore;
  /** The DNS seam the pipeline consumes (real engine or injected override). */
  private readonly dnsSeam: DomainInspector;
  /** The SMTP seam the pipeline consumes (real prober or injected override). */
  private readonly smtpSeam: SmtpProbeExecutor;
  /** The engine instances THIS runtime created and therefore owns/closes. */
  private readonly ownedDns: DnsIntel | null;
  private readonly ownedSmtp: SmtpProber | null;
  private readonly velocity: InternalVelocityProvider;
  private readonly pipeline: VerificationPipeline;
  private readonly diagnostics: (message: string) => void;

  /** Composition facts reported by the startup diagnostics. */
  private readonly smtpEnabled: boolean;
  private readonly databaseReady: boolean;
  private readonly schemaApplied: boolean;
  private readonly pipelineReady: boolean;

  /**
   * Composes the canonical runtime. Synchronous and fail-fast: every
   * configuration error and a failing database initialization throw BEFORE
   * any readiness can be reported, and a failure after the store opened
   * closes what was already created (partial-init cleanup, §5).
   *
   * @throws TypeError for malformed configuration; Error for an unusable
   *   database path or configuration (wrapped store failure, with cause).
   */
  constructor(config: ShieldConfig = {}) {
    if (config !== null && config !== undefined && (typeof config !== 'object' || Array.isArray(config))) {
      throw new TypeError(`${LOG_TAG} config must be an object when provided`);
    }

    /* ---- Configuration validation (typed, before anything opens) ---- */
    const dbPath = config.dbPath !== undefined ? requirePathField(config.dbPath, 'dbPath') : undefined;
    const asnDbPath = config.asnDbPath !== undefined ? requirePathField(config.asnDbPath, 'asnDbPath') : undefined;
    const enableSmtpProbe = config.enableSmtpProbe ?? false;
    if (typeof enableSmtpProbe !== 'boolean') {
      throw new TypeError(`${LOG_TAG} enableSmtpProbe must be a boolean when provided`);
    }
    if (config.smtpHeloDomain !== undefined && typeof config.smtpHeloDomain !== 'string') {
      throw new TypeError(`${LOG_TAG} smtpHeloDomain must be a string when provided`);
    }
    if (enableSmtpProbe && (config.smtpHeloDomain === undefined || config.smtpHeloDomain.trim().length === 0)) {
      /* Mirrors the prober's own rule (§3.3/§3.4): enabling requires an
       * explicitly supplied operator identity — never a placeholder. */
      throw new TypeError(
        `${LOG_TAG} enabling SMTP probing requires an explicitly supplied smtpHeloDomain — no default identity is invented`,
      );
    }
    const smtpTimeoutMs = config.smtpTimeoutMs ?? undefined;
    requirePositiveIntegerOption(smtpTimeoutMs, 'smtpTimeoutMs');
    const dnsTimeoutMs = config.dnsTimeoutMs ?? undefined;
    requirePositiveIntegerOption(dnsTimeoutMs, 'dnsTimeoutMs');
    const silentLogs = config.silentLogs ?? false;
    if (typeof silentLogs !== 'boolean') {
      throw new TypeError(`${LOG_TAG} silentLogs must be a boolean when provided`);
    }
    if (config.dnsIntel !== undefined && (config.dnsIntel === null || typeof config.dnsIntel !== 'object')) {
      throw new TypeError(`${LOG_TAG} dnsIntel must be an object when provided`);
    }
    if (config.smtpProber !== undefined && (config.smtpProber === null || typeof config.smtpProber !== 'object')) {
      throw new TypeError(`${LOG_TAG} smtpProber must be an object when provided`);
    }

    this.diagnostics = silentLogs
      ? () => undefined
      : (message: string) => {
          console.warn(`${LOG_TAG} ${message}`);
        };

    /* ---- Composition (dependency order; partial-failure cleanup) ---- */
    let openedStore: LocalStore | null = null;
    try {
      /* ONE store for this runtime: the database the observation writer
       * writes and the velocity provider reads (directive §3, §4). The
       * store constructor creates parent directories safely, applies the
       * forward-only schema + migrations, seeds empty lists and starts
       * its (existing, intended) daily retention timer. */
      openedStore = new LocalStore(dbPath === undefined ? {} : { databasePath: dbPath });
      this.store = openedStore;

      /* DNS intelligence: real engine by default; the optional MaxMind
       * MMDB is initialized lazily/non-fatally (missing or corrupt ⇒
       * degraded, never startup failure — §8). An injected `dnsIntel`
       * override is used as-is and manages its own ASN loading. */
      if (config.dnsIntel !== undefined) {
        this.ownedDns = null;
        this.dnsSeam = config.dnsIntel;
      } else {
        const engine = new DnsIntel({
          timeoutMs: dnsTimeoutMs,
          mmdbPath: asnDbPath,
          diagnostics: this.diagnostics,
        });
        this.ownedDns = engine;
        this.dnsSeam = engine;
      }

      /* SMTP: real prober, DISABLED by default (§4). The prober's own
       * constructor re-validates the HELO rule; fixed port 25 stays the
       * shipped default and is not configurable here. When an override
       * executor is supplied it is used as-is (tests/embedding hosts). */
      if (config.smtpProber !== undefined) {
        this.ownedSmtp = null;
        this.smtpSeam = config.smtpProber;
      } else {
        const prober = new SmtpProber({
          enableSmtpProbe,
          smtpHeloDomain: config.smtpHeloDomain,
          smtpTimeoutMs,
          diagnostics: this.diagnostics,
        });
        this.ownedSmtp = prober;
        this.smtpSeam = prober;
      }

      /* MANDATORY internal velocity activation (§3): the real provider,
       * bound to the SAME store instance — no option, no API key, no
       * external provider, no in-memory second store. */
      this.velocity = new InternalVelocityProvider({ store: this.store, diagnostics: this.diagnostics });

      /* The existing pipeline with the composed components. Operator
       * registries are passed through only when supplied; the runtime
       * never invents one (§8.10 safeguards C/D, §8.12 seam). */
      this.pipeline = new VerificationPipeline({
        store: this.store,
        dnsIntel: this.dnsSeam,
        smtpProber: this.smtpSeam,
        velocityProvider: this.velocity,
        asnRegistry: config.asnRegistry,
        enterpriseRegistry: config.enterpriseRegistry,
        disposableRegistry: config.disposableRegistry,
        diagnostics: this.diagnostics,
      });
    } catch (cause) {
      /* Partial initialization: release what was opened before propagating. */
      try {
        openedStore?.close();
      } catch (closeError) {
        console.error(`${LOG_TAG} cleanup after failed composition failed:`, closeError);
      }
      throw cause instanceof Error ? cause : new Error(String(cause));
    }

    this.smtpEnabled = enableSmtpProbe;
    this.databaseReady = true;
    this.schemaApplied = true;
    this.pipelineReady = true;
    this.state = 'open';
  }

  /* ---------------------------------------------------------------- */
  /* Component access (typed internal programmatic surface)            */
  /* ---------------------------------------------------------------- */

  /** The composed components (read-only view for embedding hosts and tests). */
  public get components(): EmailShieldComponents {
    this.assertOpen();
    return {
      localStore: this.store,
      dns: this.dnsSeam,
      smtpProber: this.smtpSeam,
      velocityProvider: this.velocity,
      pipeline: this.pipeline,
    };
  }

  /* ---------------------------------------------------------------- */
  /* Lifecycle                                                         */
  /* ---------------------------------------------------------------- */

  /**
   * Explicit startup hook: loads the optional MaxMind ASN database
   * (idempotent, non-fatal) and returns the startup diagnostics snapshot.
   * `verify()` does not require this call (the DNS engine initializes
   * lazily), but hosts SHOULD await it at boot for honest readiness
   * reporting (§8).
   */
  public async ready(): Promise<StartupDiagnostics> {
    this.assertOpen();
    if (this.ownedDns !== null) {
      await this.ownedDns.initialize();
    }
    return this.startupDiagnostics;
  }

  /** Current startup diagnostics snapshot (synchronous view; see §8). */
  public get startupDiagnostics(): StartupDiagnostics {
    const open = this.state === 'open';
    return {
      runtimeReady: open,
      databaseReady: open && this.databaseReady,
      databasePath: this.store.databasePath,
      schemaApplied: this.schemaApplied,
      /* Ownership fact: MaxMind diagnostics describe the engine THIS
       * runtime created; an injected DNS seam manages its own ASN source. */
      maxMindAvailable: this.ownedDns !== null && this.ownedDns.isAsnDatabaseAvailable(),
      maxMindDatabasePath: this.ownedDns !== null
        ? this.ownedDns.asnDatabasePath
        : '(managed by the injected DNS seam)',
      smtpEnabled: this.smtpEnabled,
      /* Composition fact: the real provider is ALWAYS wired to the SAME
       * store. This is NOT "velocity detection confirmed" — an empty
       * observation history naturally yields not_confirmed results (§8). */
      velocityProviderWired: true,
      pipelineReady: this.pipelineReady,
    };
  }

  /**
   * Shuts the runtime down. Idempotent; safe to call from a signal handler
   * (the HOST installs that handler — EX-28; this module never does).
   * New verifications are rejected immediately; in-flight verifications
   * observe the components' existing closed-state contracts (their next
   * store/prober interaction throws, surfaced as a typed shutdown
   * rejection). No process listeners are installed here — ever.
   */
  public close(): void {
    if (this.state === 'closed') return;
    this.state = 'closed';
    /* Reverse creation order; the store (deepest dependency, owner of the
     * retention timer and the database handle) closes last. Each step is
     * guarded so one failure can never leave the store open. Runtime-owned
     * engines are closed directly; injected seams are released best-effort
     * via their existing close() when they expose one. */
    try {
      if (this.ownedSmtp !== null) {
        this.ownedSmtp.close();
      } else {
        closeIfSupported(this.smtpSeam, 'SMTP probe executor');
      }
    } catch (error) {
      this.diagnostics(`SMTP prober shutdown failed: ${messageOf(error)}`);
    }
    try {
      if (this.ownedDns !== null) {
        this.ownedDns.close();
      } else {
        closeIfSupported(this.dnsSeam, 'DNS engine');
      }
    } catch (error) {
      this.diagnostics(`DNS engine shutdown failed: ${messageOf(error)}`);
    }
    try {
      this.store.close();
    } catch (error) {
      this.diagnostics(`SQLite store shutdown failed: ${messageOf(error)}`);
    }
  }

  private assertOpen(): void {
    if (this.state !== 'open') {
      throw new Error(`${LOG_TAG} runtime is shut down — new operations are rejected after close()`);
    }
  }

  /* ---------------------------------------------------------------- */
  /* Verification (the one pipeline, preserving all ratified behavior) */
  /* ---------------------------------------------------------------- */

  /**
   * Runs one full verification through the composed pipeline. The
   * normalized email, permanent lists, hot path, DNS/ASN, lexical
   * heuristics, opt-in SMTP, velocity observations and determinations,
   * risk scoring, investigation, confidence-aware outcomes and dynamic
   * restriction durations are ALL the existing pipeline's behavior —
   * nothing is re-implemented here.
   *
   * @throws Error after `close()` (typed shutdown rejection); the
   *   pipeline's own contracts otherwise (never verification-level
   *   failures — those are structured outcomes).
   */
  public async verify(email: string, context: VerificationContext = {}): Promise<VerificationResult> {
    this.assertOpen();
    if (context === null || typeof context !== 'object' || Array.isArray(context)) {
      throw new TypeError(`${LOG_TAG} context must be an object when provided`);
    }
    let outcome: VerificationOutcome;
    try {
      outcome = await this.pipeline.verify(email, { clientIp: context.ipAddress ?? null });
    } catch (error) {
      /* Shutdown racing an in-flight verification: the components throw
       * their existing closed-state errors; surface a typed shutdown
       * rejection instead of an internal implementation detail. */
      if (this.state !== 'open' && messageOf(error).includes('is closed')) {
        throw new Error(`${LOG_TAG} verification was interrupted by runtime shutdown`);
      }
      throw error;
    }
    return { ...outcome, message: describeVerification(outcome) };
  }

  /* ---------------------------------------------------------------- */
  /* Operator list writes (existing store semantics; 'manual' source)   */
  /* ---------------------------------------------------------------- */

  /**
   * Permanently blocks one domain (operator write; provenance `manual`).
   * The blueprint sketch's optional reason parameter is NOT accepted:
   * `blocked_domains` has provenance (`source`) but no free-text column,
   * and silently dropping an argument would be dishonest (§8.14).
   */
  public addCustomBlock(domain: string): void {
    this.assertOpen();
    this.store.addBlockedDomain(domain, 'manual');
  }

  /** Permanently allows one domain (operator write; provenance `manual`). */
  public addCustomAllow(domain: string): void {
    this.assertOpen();
    this.store.addAllowedDomain(domain, 'manual');
  }

  /** Row counts of the five EX-21 tables (store passthrough). */
  public getStats(): StoreStats {
    this.assertOpen();
    return this.store.getStats();
  }
}

/* ------------------------------------------------------------------ */
/* Small validation helpers                                            */
/* ------------------------------------------------------------------ */

function requirePathField(value: unknown, kind: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new TypeError(`${LOG_TAG} ${kind} must be a non-empty string when provided`);
  }
  return resolve(value.trim());
}

function requirePositiveIntegerOption(value: unknown, kind: string): void {
  if (value === undefined) return;
  if (!Number.isInteger(value) || (value as number) <= 0) {
    throw new TypeError(`${LOG_TAG} ${kind} must be a positive integer (milliseconds) when provided`);
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Best-effort release of an injected component exposing `close()`. */
function closeIfSupported(component: object, kind: string): void {
  const candidate = (component as { close?: unknown }).close;
  if (typeof candidate !== 'function') {
    return; // The component's contract owns its cleanup (nothing to release).
  }
  try {
    (candidate as () => void).call(component);
  } catch (error) {
    console.warn(`${LOG_TAG} ${kind} shutdown failed:`, messageOf(error));
  }
}
