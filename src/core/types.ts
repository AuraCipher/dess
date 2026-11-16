/**
 * [DESS] Public type contracts for the canonical runtime composition root
 * (Phase 5F-D; blueprint §9 modules 8–9, `src/core/index.ts` + `types.ts`).
 *
 * These types describe the OD-01-approved public entry point — the portable
 * `EmailShield` library mode (EX-01/EX-28). They are a faithful projection of
 * the RATIFIED engine contracts (§8.10–§8.13), not a re-invention:
 *
 *   - `ShieldConfig` covers only dependencies that exist and have ratified
 *     behavior today (SQLite location, optional MaxMind MMDB, the strictly
 *     opt-in SMTP prober, timeouts, log silence, and the operator-supplied
 *     classification registries). Blueprint sketch fields with no ratified
 *     backing (`blockThreshold` — policy-fixed at 70 by OD-12/§8.10;
 *     `autoSyncLists`/`syncIntervalHours` — the sync phase is not implemented;
 *     `enableAutoBan` — superseded by the ratified temporary-restriction
 *     policy, which never mutates permanent lists) are deliberately ABSENT.
 *   - `VerificationResult` is the ratified `VerificationOutcome` plus one
 *     human-readable `message`. The blueprint sketch's `BlockReasonCode`
 *     vocabulary was superseded by the ratified §8.10–§8.12
 *     `VerificationBlockReason` codes, which are exposed as-is.
 *
 * No user-facing HTTP surface is defined here (OD-05 remains OPEN; §8.14).
 */
import type {
  AsnClassificationRegistry,
  DisposableClassificationRegistry,
  DomainInspector,
  EnterpriseMxRegistry,
  SmtpProbeExecutor,
  VerificationOutcome,
} from './engine/pipeline';
import type { StoreStats } from './db/local-store';

/* ------------------------------------------------------------------ */
/* Runtime configuration                                               */
/* ------------------------------------------------------------------ */

/**
 * Typed, validated runtime configuration for the canonical composition root.
 * Every field is optional; unspecified behavior is always the existing
 * component default (never an invented one).
 */
export interface ShieldConfig {
  /**
   * SQLite database file location (existing LocalStore convention). The
   * parent directory is created safely (recursive mkdir) and an unusable
   * path fails construction with a clear error — never a silent fallback.
   * Default: the store's module-relative `data/dess.sqlite`.
   */
  dbPath?: string;
  /**
   * Location of the OPTIONAL offline MaxMind GeoLite2-ASN.mmdb. A missing,
   * unreadable or corrupt file degrades gracefully (ASN evidence
   * unavailable, zero points) and never prevents startup. No download,
   * licensing or update arrangement exists or is invented here.
   * Default: the module-relative `data/GeoLite2-ASN.mmdb`.
   */
  asnDbPath?: string;
  /**
   * DNS intelligence override (the pipeline's `DomainInspector` seam).
   * Default: the real `DnsIntel` engine with the timeouts below.
   */
  dnsIntel?: DomainInspector;
  /**
   * SMTP probe executor override (the pipeline's `SmtpProbeExecutor` seam).
   * Default: the real `SmtpProber` governed by the SMTP fields below.
   */
  smtpProber?: SmtpProbeExecutor;
  /**
   * Operator-maintained risk-ASN classification registry (§8.10 safeguard
   * C). The runtime NEVER invents one; while absent, risk-ASN evidence
   * stays `unavailable` (zero points).
   */
  asnRegistry?: AsnClassificationRegistry;
  /**
   * Verified enterprise-MX provider registry (§8.10 safeguard D / EX-14).
   * The runtime NEVER invents one; while absent, the −20 enterprise
   * deduction stays INACTIVE.
   */
  enterpriseRegistry?: EnterpriseMxRegistry;
  /**
   * Disposable-provider classification seam (§8.12 — architecture only).
   * No source exists or is configured by default; omitting it keeps
   * CONFIRMED_DISPOSABLE unavailable (never suspicion).
   */
  disposableRegistry?: DisposableClassificationRegistry;
  /**
   * SMTP catch-all probing. STRICTLY OPT-IN — DEFAULT FALSE (Phase 5D).
   * Enabling REQUIRES `smtpHeloDomain`; the prober refuses to run without
   * an operator-supplied, valid HELO identity and no placeholder is ever
   * substituted. Fixed destination port: TCP 25 (not configurable here).
   */
  enableSmtpProbe?: boolean;
  /**
   * Operator-owned HELO identity, REQUIRED when `enableSmtpProbe` is true.
   * Must be a plain hostname (no scheme, path, port or whitespace).
   */
  smtpHeloDomain?: string;
  /** Overall SMTP probe session budget in ms (default 1500). */
  smtpTimeoutMs?: number;
  /** Overall DNS inspection deadline in ms (default 800). */
  dnsTimeoutMs?: number;
  /** When true, runtime diagnostics are suppressed (default false). */
  silentLogs?: boolean;
}

/* ------------------------------------------------------------------ */
/* Verification API                                                    */
/* ------------------------------------------------------------------ */

/**
 * Optional per-verification context. `ipAddress` is the CALLER IP: it is
 * validated, recorded in the audit log only, and NEVER scored (existing
 * `VerifyOptions.clientIp` contract). No user agent is accepted — the audit
 * schema has no column for it (§8.14).
 */
export interface VerificationContext {
  ipAddress?: string;
}

/**
 * The ratified verification outcome plus one human-readable `message`.
 * All engine fields pass through unchanged: `blockReason` uses the ratified
 * §8.10–§8.12 vocabulary; `signals` are the OD-12 findings; the confidence-
 * aware `outcome`, `investigation` and `restriction` blocks are intact.
 */
export type VerificationResult = VerificationOutcome & {
  /** Short factual explanation derived from the outcome (no extra evidence). */
  readonly message: string;
};

/* ------------------------------------------------------------------ */
/* Startup diagnostics                                                 */
/* ------------------------------------------------------------------ */

/**
 * Operational startup snapshot (directive §8). Reports only composition
 * facts — never secrets, never cleartext emails, never internal evidence.
 *
 * `velocityProviderWired` means the real `InternalVelocityProvider` is
 * connected to the pipeline's evidence seam over the SAME store the
 * observation writer uses. It does NOT mean any velocity detection has
 * fired: an empty observation history naturally yields `not_confirmed`.
 */
export interface StartupDiagnostics {
  /** true while the runtime is composed and not shut down. */
  readonly runtimeReady: boolean;
  /** true once the SQLite store opened successfully (construction-time). */
  readonly databaseReady: boolean;
  /** Resolved database file location (the operator's own configuration). */
  readonly databasePath: string;
  /** true once schema.sql and the forward-only migrations were applied. */
  readonly schemaApplied: boolean;
  /** true when the optional MaxMind ASN MMDB loaded (else degraded). */
  readonly maxMindAvailable: boolean;
  /** Location the ASN engine reads its optional MMDB from. */
  readonly maxMindDatabasePath: string;
  /** SMTP catch-all probing state (strictly opt-in; default false). */
  readonly smtpEnabled: boolean;
  /** true — the internal velocity provider is ALWAYS wired (§3). */
  readonly velocityProviderWired: boolean;
  /** true once the verification pipeline is composed. */
  readonly pipelineReady: boolean;
}

/** Statistics passthrough (`StoreStats` — the five EX-21 table row counts). */
export type { StoreStats };
