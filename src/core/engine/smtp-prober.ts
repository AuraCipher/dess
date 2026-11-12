/**
 * [DESS] smtp-prober.ts — Stage 4 of the six-stage pipeline (blueprint §5
 * item 14, Stage-4 flow): active SMTP catch-all detection over raw TCP.
 *
 * Phase 5D behavior (operator directive — see DESS_DECISIONS.md §8.8):
 *   - CATCH-ALL DETECTION ONLY. The prober performs exactly ONE recipient
 *     probe with a cryptographically random `dess_probe_<hex>@<domain>`
 *     address and NEVER probes the submitted user's mailbox. The blueprint's
 *     historical "Probe 2 (Target Mailbox Check)" / RCPT_TARGET step is
 *     intentionally NOT implemented — the public input type carries no
 *     email address or local-part, and unknown target fields are rejected.
 *   - ZERO PAYLOAD. The session is GREETING → EHLO → MAIL FROM → RCPT TO →
 *     QUIT. SMTP DATA is never sent, nor a message body, AUTH, attachments,
 *     recipient retries, or pipelining.
 *   - STRICTLY OPT-IN. `enableSmtpProbe` defaults to false; enabling requires
 *     an explicitly supplied, validated `smtpHeloDomain`. No default identity
 *     (mail.localhost/localhost) is ever invented; a missing or invalid HELO
 *     configuration refuses to probe (hard failure at construction).
 *   - EX-12 circuit breaker: five consecutive probes failing with
 *     ECONNREFUSED or timing out during ANY active probing phase (connect,
 *     greeting, EHLO, MAIL FROM, RCPT — a stage deadline expiring before the
 *     recipient result is determined is a structured ETIMEDOUT) disable
 *     Port-25 probing for the remainder of the process lifetime. QUIT
 *     cleanup after the recipient result never counts: by then the probe
 *     outcome is settled and the session can only complete, never fail.
 *     The state is process-wide and shared by every prober instance;
 *     isolated instances for tests are available through dependency
 *     injection only. There is no reset mechanism.
 *   - EX-13 greylisting: 4xx replies are neutral/indeterminate.
 *   - GRACEFUL DEGRADATION: every network/protocol outcome — timeouts,
 *     4xx, malformed replies, socket failures — is a structured result;
 *     uncertainty is NEVER converted into definitive evidence (positive or
 *     negative). probe() resolves; it never rejects for network reasons.
 *   - NOT connected to blocking, scoring or persistence in this phase: the
 *     result is consumed by the later pipeline phase (§9/§11).
 *   - EX-14 (skip verified enterprise MX hosts) is a documented future
 *     integration point: no verified provider registry exists yet, and no
 *     provider list is invented here (IC-03/IC-04).
 */

import * as net from 'node:net';
import { randomBytes } from 'node:crypto';

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Terminal status of one probe attempt (or non-attempt). */
export type SmtpProbeStatus =
  /** SMTP probing is disabled by configuration — no socket was created. */
  | 'disabled'
  /** The process-lifetime circuit breaker is open — no socket was created. */
  | 'breaker_open'
  /** Required inputs are missing/invalid — no socket was created. */
  | 'skipped'
  /** Connection or protocol failure; no recipient evidence. */
  | 'unavailable'
  /** The server accepted the random recipient — positive catch-all signal. */
  | 'catch_all'
  /** The server definitively rejected the random recipient (550/551/553). */
  | 'rejected'
  /** Greylisting (4xx) or unexpected/ambiguous replies — neutral. */
  | 'indeterminate';

/**
 * Structured reason for a probe outcome. Stable enum-style codes for the
 * pipeline and logs; never raw remote text.
 */
export type SmtpProbeReason =
  /* Non-attempt reasons */
  | 'smtp_disabled'
  | 'circuit_open'
  | 'missing_primary_mx'
  | 'invalid_primary_mx'
  | 'invalid_domain'
  | 'invalid_helo'
  /* Connection-level failures */
  | 'connect_error'
  | 'connection_refused'
  | 'connect_timeout'
  | 'connection_closed'
  /* Protocol-stage failures (server reachable, session failed) */
  | 'greeting_timeout'
  | 'greeting_rejected'
  | 'ehlo_timeout'
  | 'ehlo_rejected'
  | 'mail_timeout'
  | 'mail_rejected'
  | 'protocol_error'
  /* Recipient-stage outcomes */
  | 'rcpt_timeout'
  | 'rcpt_accepted'
  | 'rcpt_rejected'
  | 'rcpt_greylisted'
  | 'rcpt_unexpected';

/**
 * The ONLY input the prober accepts. Deliberately shaped so a submitted
 * mailbox cannot be passed in: there is no email/local-part field, and any
 * unknown property is rejected at runtime.
 */
export interface SmtpProbeTarget {
  /** Normalized registrable domain — used for the random probe recipient. */
  domain: string;
  /** Primary MX hostname to connect to; null (or invalid) ⇒ skipped. */
  primaryMxHost: string | null;
}

/** Structured Stage-4 result (§5). Uncertainty is explicit, never coerced. */
export interface SmtpProbeResult {
  status: SmtpProbeStatus;
  /**
   * Tri-state catch-all evidence: true = the random recipient was accepted;
   * false = definitively rejected; null = no usable evidence (disabled,
   * breaker, skipped, failures, greylisting, ambiguous replies).
   */
  isCatchAll: boolean | null;
  /** The validated domain echo; null when the input was unusable. */
  domain: string | null;
  /** The validated MX-host echo; null when the input was unusable. */
  primaryMxHost: string | null;
  /** Most meaningful SMTP reply code observed, when available. */
  smtpCode: number | null;
  /** Structured reason code; null only when nothing was attempted. */
  reason: SmtpProbeReason | null;
  /** Sanitized server reply text (control chars stripped, ≤200 chars). */
  smtpReply: string | null;
  /** OS/socket error code (e.g. ECONNREFUSED), when one occurred. */
  errorCode: string | null;
  /** Probe duration in milliseconds (0 for non-attempts). */
  durationMs: number;
  /** Whether the process-wide breaker is open at result time. */
  breakerOpen: boolean;
  /** True only when an SMTP session was actually attempted. */
  attempted: boolean;
}

export interface SmtpProberOptions {
  /** Opt-in switch; DEFAULT FALSE (§3). Missing config never enables. */
  enableSmtpProbe?: boolean;
  /**
   * Operator-owned HELO identity, REQUIRED when probing is enabled. Must be
   * a plain hostname (no scheme, path, port, whitespace or control chars).
   * No default is invented (§3.4).
   */
  smtpHeloDomain?: string;
  /** Overall session budget in ms (default 1500; blueprint `smtpTimeoutMs`). */
  smtpTimeoutMs?: number;
  /** Destination port. PRODUCTION DEFAULT: TCP 25. Tests inject an
   * ephemeral localhost port; this option never changes the shipped default. */
  port?: number;
  /** Socket seam for tests (default: real `net.connect`). */
  socketFactory?: SmtpSocketFactory;
  /**
   * Circuit breaker override. Default: the process-wide shared instance
   * (EX-12). Tests inject isolated breakers; the shared one has NO reset.
   */
  breaker?: SmtpCircuitBreaker;
  /** One-time diagnostics hook (e.g. breaker opened). Default: silent. */
  diagnostics?: (message: string) => void;
}

/* ------------------------------------------------------------------ */
/* Socket seam                                                         */
/* ------------------------------------------------------------------ */

/** Minimal socket surface used by the session (net.Socket-compatible). */
export interface SmtpSocketLike {
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  on(event: 'error', listener: (err: NodeJS.ErrnoException) => void): unknown;
  on(event: 'close', listener: () => void): unknown;
  on(event: 'connect', listener: () => void): unknown;
  write(data: string, callback?: (err: Error | null | undefined) => void): unknown;
  /**
   * Graceful half-close (sends pending data then FIN) — used for QUIT. The
   * callback confirms the payload flushed; it may never fire on a dead
   * peer, so callers keep their own bounded deadline.
   */
  end(data?: string, callback?: () => void): unknown;
  destroy(error?: Error): unknown;
}

/** Creates the TCP connection for one probe session. */
export type SmtpSocketFactory = (options: { host: string; port: number }) => SmtpSocketLike;

/** Production factory: a real TCP connection via `node:net`, adapted to the
 * narrow `SmtpSocketLike` seam (tests inject deterministic doubles instead). */
export const defaultSocketFactory: SmtpSocketFactory = ({ host, port }) => {
  const socket: net.Socket = net.connect({ host, port });
  return {
    on: (event, listener) => {
      if (event === 'data') socket.on('data', listener);
      else if (event === 'error') socket.on('error', listener);
      else if (event === 'close') socket.on('close', listener);
      else socket.on('connect', listener);
      return socket;
    },
    write: (data, callback) => socket.write(data, callback ?? undefined),
    end: (data, callback) =>
      data === undefined ? socket.end(callback ?? undefined) : socket.end(data, callback ?? undefined),
    destroy: (error) => socket.destroy(error ?? undefined),
  };
};

/* ------------------------------------------------------------------ */
/* Circuit breaker (EX-12)                                             */
/* ------------------------------------------------------------------ */

/**
 * Process-lifetime Port-25 breaker. A qualifying failure is a probe attempt
 * that failed with `ECONNREFUSED` or timed out (`ETIMEDOUT`) during an ACTIVE
 * probing phase — connect, greeting, EHLO, MAIL FROM or RCPT response (a
 * stage deadline expiring before the recipient result is determined is
 * reported as the structured `ETIMEDOUT` failure). QUIT cleanup after the
 * recipient result can never qualify: by then the session is settled and
 * only completes. Any attempted probe whose outcome does not fail with one
 * of those errors resets the consecutive counter (EX-12 as approved). Once
 * open: no new SMTP connections for the remainder of the process lifetime;
 * there is no reset.
 */
export interface SmtpCircuitBreaker {
  isOpen(): boolean;
  /**
   * Records ONE terminal outcome per ATTEMPTED probe (never more than once
   * per probe, regardless of how many socket events fire).
   */
  recordAttempt(qualifyingFailure: boolean): void;
  /** Consecutive qualifying failures currently tracked (threshold when open). */
  consecutiveFailures(): number;
}

/** EX-12: five consecutive qualifying failures open the breaker. */
export const SMTP_BREAKER_THRESHOLD = 5;

class ConsecutiveFailureBreaker implements SmtpCircuitBreaker {
  private open = false;
  private consecutive = 0;

  isOpen(): boolean {
    return this.open;
  }

  recordAttempt(qualifyingFailure: boolean): void {
    if (this.open) return; // frozen forever once open
    if (qualifyingFailure) {
      this.consecutive += 1;
      if (this.consecutive >= SMTP_BREAKER_THRESHOLD) this.open = true;
    } else {
      this.consecutive = 0;
    }
  }

  consecutiveFailures(): number {
    return this.open ? SMTP_BREAKER_THRESHOLD : this.consecutive;
  }
}

/** Creates an isolated breaker (the deterministic testing seam; also usable
 * for custom wiring). The threshold is the EX-12 constant — not configurable. */
export function createCircuitBreaker(): SmtpCircuitBreaker {
  return new ConsecutiveFailureBreaker();
}

/**
 * The process-wide breaker shared by every prober that does not inject one.
 * Identity is exposed for tests ONLY — there is deliberately no reset.
 */
const sharedCircuitBreaker: SmtpCircuitBreaker = createCircuitBreaker();

/** @internal Shared process-wide breaker (identity check for tests only). */
export function getSharedCircuitBreaker(): SmtpCircuitBreaker {
  return sharedCircuitBreaker;
}

/* ------------------------------------------------------------------ */
/* Rules & constants                                                   */
/* ------------------------------------------------------------------ */

/** Blueprint: production SMTP destination port, fixed. */
export const SMTP_PORT = 25;
/** Blueprint `smtpTimeoutMs` default: the overall session budget. */
export const DEFAULT_SMTP_TIMEOUT_MS = 1500;
/** The only recipient prefix this feature ever generates (§1.2 naming). */
export const PROBE_LOCAL_PART_PREFIX = 'dess_probe_';
/** Grace window after QUIT for a graceful FIN before a hard destroy. */
const QUIT_CLOSE_GRACE_MS = 250;
/** Bound for buffered reply bytes (prevents unbounded memory). */
const MAX_REPLY_BYTES = 16_384;
/** Bound for the sanitized reply text stored in a result. */
const MAX_REPLY_TEXT_CHARS = 200;
/** Same label pattern as the storage layer, normalizer and dns-intel. */
const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_HOSTNAME_LENGTH = 253;
/** OS error codes worth reporting verbatim (bounded, standard shapes). */
const ERROR_CODE_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;
/** RFC 5321: recipient-specific permanent rejections reported as negative
 * catch-all evidence. Other 5xx codes are policy-ambiguous → indeterminate. */
const RECIPIENT_REJECTION_CODES: ReadonlySet<number> = new Set([550, 551, 553]);

/* ------------------------------------------------------------------ */
/* Validation helpers (self-contained; no cross-module imports)         */
/* ------------------------------------------------------------------ */

export type InputCheck = { valid: true; value: string } | { valid: false; value: string; reason: string };

function checkHostnameShape(value: string, minLabels: number, kind: string): InputCheck {
  if (value.length === 0) return { valid: false, value, reason: `${kind} must not be empty` };
  if (value.length > MAX_HOSTNAME_LENGTH) {
    return { valid: false, value, reason: `${kind} exceeds ${MAX_HOSTNAME_LENGTH} characters` };
  }
  // Plain hostname characters only: schemes, paths, ports, whitespace and
  // control characters (incl. CR/LF command injection) are rejected here.
  if (!/^[a-z0-9.-]+$/.test(value)) {
    return {
      valid: false,
      value,
      reason: `${kind} must be a plain hostname — schemes, paths, ports, whitespace and control characters are not allowed`,
    };
  }
  const labels = value.split('.');
  if (labels.length < minLabels) {
    return { valid: false, value, reason: `${kind} must have at least ${minLabels} label(s)` };
  }
  if (!labels.every((label) => DOMAIN_LABEL_PATTERN.test(label))) {
    return { valid: false, value, reason: `${kind} "${value}" has invalid labels` };
  }
  return { valid: true, value };
}

/**
 * HELO identity: trim + lowercase, plain hostname with ≥2 labels (an FQDN
 * the operator controls; single-label identities such as "localhost" are
 * exactly what §3.4 forbids inventing).
 */
export function validateHeloDomain(input: unknown): InputCheck {
  if (typeof input !== 'string') return { valid: false, value: '', reason: 'smtpHeloDomain must be a string' };
  return checkHostnameShape(input.trim().toLowerCase(), 2, 'smtpHeloDomain');
}

/** Probe domain: normalized registrable domain (≥2 labels), like dns-intel. */
export function validateProbeDomain(input: unknown): InputCheck {
  if (typeof input !== 'string') return { valid: false, value: '', reason: 'domain must be a string' };
  return checkHostnameShape(input.trim().toLowerCase(), 2, 'domain');
}

/**
 * MX hostname: ≥1 label — MX exchanges may legitimately be single-label
 * (same lenient primitive as the intelligence store).
 */
export function validateMxHost(input: unknown): InputCheck {
  if (typeof input !== 'string') return { valid: false, value: '', reason: 'primaryMxHost must be a string' };
  return checkHostnameShape(input.trim().toLowerCase(), 1, 'primaryMxHost');
}

/** The one recipient this feature generates: `dess_probe_<hex>@<domain>`. */
export function buildProbeRecipient(domain: string): string {
  return `${PROBE_LOCAL_PART_PREFIX}${randomBytes(6).toString('hex')}@${domain}`;
}

/** Strips control characters and bounds remote text (never trusted). */
export function sanitizeReplyText(input: string): string {
  const cleaned = input.replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
  return cleaned.length > MAX_REPLY_TEXT_CHARS ? `${cleaned.slice(0, MAX_REPLY_TEXT_CHARS)}…` : cleaned;
}

function sanitizeErrorCode(code: unknown): string | null {
  return typeof code === 'string' && ERROR_CODE_PATTERN.test(code) ? code : null;
}

/* ------------------------------------------------------------------ */
/* Prober                                                              */
/* ------------------------------------------------------------------ */

/** One parsed SMTP reply (single- or multiline). */
export interface SmtpReply {
  code: number;
  /** Every physical line of the reply, verbatim but control-stripped. */
  lines: string[];
  /** Sanitized one-line rendering (≤200 chars). */
  text: string;
}

/** Internal session outcome (mapped to SmtpProbeResult by probe()). */
interface SessionOutcome {
  status: 'unavailable' | 'catch_all' | 'rejected' | 'indeterminate';
  isCatchAll: boolean | null;
  smtpCode: number | null;
  reason: SmtpProbeReason | null;
  reply: string | null;
  errorCode: string | null;
}

type ProtocolStep = 'connect' | 'greeting' | 'ehlo' | 'mail' | 'rcpt';

const STEP_TIMEOUT_REASON: Record<Exclude<ProtocolStep, 'connect'>, SmtpProbeReason> = {
  greeting: 'greeting_timeout',
  ehlo: 'ehlo_timeout',
  mail: 'mail_timeout',
  rcpt: 'rcpt_timeout',
};

export class SmtpProber {
  /** The breaker this prober accounts to (shared default or injected). */
  public readonly breaker: SmtpCircuitBreaker;

  private readonly enableSmtpProbe: boolean;
  private readonly heloDomain: string | null;
  private readonly timeoutMs: number;
  private readonly port: number;
  private readonly socketFactory: SmtpSocketFactory;
  private readonly diagnostics: (message: string) => void;
  private breakerDiagnosticEmitted = false;
  private closed = false;

  constructor(options: SmtpProberOptions = {}) {
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new TypeError('[DESS] SMTP prober options must be an object');
    }
    const enable = options.enableSmtpProbe ?? false;
    if (typeof enable !== 'boolean') {
      throw new TypeError('[DESS] enableSmtpProbe must be a boolean');
    }
    let helo: string | null = null;
    if (enable) {
      /* §3.3/§3.4: enabling REQUIRES an explicitly supplied valid identity.
       * No default (mail.localhost/localhost/invented) is ever substituted. */
      if (options.smtpHeloDomain === undefined || options.smtpHeloDomain === null) {
        throw new TypeError(
          '[DESS] enabling SMTP probing requires an explicitly supplied smtpHeloDomain — no default identity is invented',
        );
      }
      const checked = validateHeloDomain(options.smtpHeloDomain);
      if (!checked.valid) {
        throw new TypeError(`[DESS] invalid smtpHeloDomain: ${checked.reason}`);
      }
      helo = checked.value;
    }
    const timeout = options.smtpTimeoutMs ?? DEFAULT_SMTP_TIMEOUT_MS;
    if (!Number.isInteger(timeout) || timeout <= 0) {
      throw new TypeError('[DESS] smtpTimeoutMs must be a positive integer (milliseconds)');
    }
    const port = options.port ?? SMTP_PORT;
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      throw new TypeError('[DESS] port must be an integer in the range 1–65535');
    }
    if (options.socketFactory !== undefined && typeof options.socketFactory !== 'function') {
      throw new TypeError('[DESS] socketFactory must be a function');
    }
    this.enableSmtpProbe = enable;
    this.heloDomain = helo;
    this.timeoutMs = timeout;
    this.port = port;
    this.socketFactory = options.socketFactory ?? defaultSocketFactory;
    this.breaker = options.breaker ?? sharedCircuitBreaker;
    this.diagnostics = options.diagnostics ?? (() => undefined);
  }

  /** True after close(); every further operation throws. */
  public isClosed(): boolean {
    return this.closed;
  }

  /** Idempotent. In-flight sessions finish with their own cleanup. */
  public close(): void {
    this.closed = true;
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('[DESS] SMTP prober is closed');
  }

  /**
   * Runs ONE catch-all probe (§4). Resolves with a structured result; it
   * never rejects for network/protocol reasons. Programming errors (closed
   * prober, malformed target objects, unknown fields) throw.
   */
  public async probe(target: SmtpProbeTarget): Promise<SmtpProbeResult> {
    this.assertOpen();
    if (target === null || typeof target !== 'object' || Array.isArray(target)) {
      throw new TypeError('[DESS] probe target must be an object');
    }
    for (const key of Object.keys(target)) {
      if (key !== 'domain' && key !== 'primaryMxHost') {
        throw new TypeError(
          `[DESS] unknown probe target field "${key}" — the prober accepts only { domain, primaryMxHost }; submitted mailboxes are never accepted`,
        );
      }
    }
    const startedAt = Date.now();
    const early = (status: SmtpProbeStatus, reason: SmtpProbeReason, domain: string | null, host: string | null): SmtpProbeResult => ({
      status,
      isCatchAll: null,
      domain,
      primaryMxHost: host,
      smtpCode: null,
      reason,
      smtpReply: null,
      errorCode: null,
      durationMs: Math.max(Date.now() - startedAt, 0),
      breakerOpen: this.breaker.isOpen(),
      attempted: false,
    });

    /* §3.7: disabled ⇒ clear disabled result, no socket, input untouched. */
    if (!this.enableSmtpProbe) {
      const domainEcho = typeof target.domain === 'string' ? target.domain.trim().toLowerCase() : null;
      const hostEcho = typeof target.primaryMxHost === 'string' ? target.primaryMxHost.trim().toLowerCase() : null;
      return early('disabled', 'smtp_disabled', domainEcho, hostEcho);
    }

    const domainCheck = validateProbeDomain(target.domain);
    if (!domainCheck.valid) return early('skipped', 'invalid_domain', null, null);

    let host: string | null = null;
    if (target.primaryMxHost === null) {
      return early('skipped', 'missing_primary_mx', domainCheck.value, null);
    }
    const hostCheck = validateMxHost(target.primaryMxHost);
    if (!hostCheck.valid) return early('skipped', 'invalid_primary_mx', domainCheck.value, null);
    host = hostCheck.value;

    /* §3.5 defense in depth: the identity was validated at construction;
     * re-validate before it may reach an SMTP command. */
    const heloCheck = this.heloDomain === null ? { valid: false, value: '', reason: 'missing' } : validateHeloDomain(this.heloDomain);
    if (!heloCheck.valid) return early('skipped', 'invalid_helo', domainCheck.value, host);

    /* EX-12: an open breaker never creates a socket. */
    if (this.breaker.isOpen()) return early('breaker_open', 'circuit_open', domainCheck.value, host);

    const outcome = await this.runSession(host, domainCheck.value, startedAt + this.timeoutMs);
    this.noteBreakerState();
    return {
      status: outcome.status,
      isCatchAll: outcome.isCatchAll,
      domain: domainCheck.value,
      primaryMxHost: host,
      smtpCode: outcome.smtpCode,
      reason: outcome.reason,
      smtpReply: outcome.reply,
      errorCode: outcome.errorCode,
      durationMs: Math.max(Date.now() - startedAt, 0),
      breakerOpen: this.breaker.isOpen(),
      attempted: true,
    };
  }

  /** One-time diagnostic when this prober observes the breaker opening. */
  private noteBreakerState(): void {
    if (!this.breakerDiagnosticEmitted && this.breaker.isOpen()) {
      this.breakerDiagnosticEmitted = true;
      this.diagnostics(
        '[DESS] SMTP circuit breaker opened: Port-25 probing is disabled for the remainder of the process lifetime',
      );
    }
  }

  /**
   * The bounded SMTP session (§4): CONNECT → 220 → EHLO → MAIL FROM →
   * ONE RCPT TO (random recipient) → interpret → QUIT. Every path settles
   * exactly once; the breaker records exactly one outcome per attempted
   * probe; the socket is always cleaned up.
   */
  private runSession(host: string, domain: string, deadlineAt: number): Promise<SessionOutcome> {
    return new Promise<SessionOutcome>((resolveSession) => {
      let settled = false;
      let connected = false;
      let quitSent = false;
      let waitTimer: NodeJS.Timeout | null = null;
      let closeGraceTimer: NodeJS.Timeout | null = null;
      let connectTimer: NodeJS.Timeout | null = null;
      /** Assigned by finishWithQuit; the close event completes a post-QUIT session. */
      let completeAfterQuitRef: () => void = () => undefined;

      const socket = this.socketFactory({ host, port: this.port });

      /* --- reply parser (line-buffered, chunk-boundary safe) ---------- */
      let buffer = '';
      let continuationLines: string[] | null = null;
      const replyQueue: SmtpReply[] = [];
      let replyWaiter: ((reply: SmtpReply | null) => void) | null = null;

      const handleData = (chunk: Buffer): void => {
        if (settled || quitSent) return; // ignore late data (e.g. after QUIT)
        buffer += chunk.toString('binary');
        if (buffer.length > MAX_REPLY_BYTES) {
          failOnce('protocol_error', { errCode: null });
          return;
        }
        let lineEnd = buffer.indexOf('\n');
        while (lineEnd >= 0) {
          const rawLine = buffer.slice(0, lineEnd).replace(/\r$/, '');
          buffer = buffer.slice(lineEnd + 1);
          lineEnd = buffer.indexOf('\n');
          const match = /^(\d{3})([- ])(.*)$/.exec(rawLine);
          if (match === null) {
            failOnce('protocol_error', { errCode: null });
            return;
          }
          const code = Number(match[1]);
          const terminator = match[2];
          if (terminator === '-') {
            (continuationLines ??= []).push(rawLine);
          } else {
            const lines = continuationLines === null ? [rawLine] : [...continuationLines, rawLine];
            continuationLines = null;
            const reply: SmtpReply = { code, lines, text: sanitizeReplyText(lines.join(' | ')) };
            if (replyWaiter !== null) {
              const waiter = replyWaiter;
              replyWaiter = null;
              waiter(reply);
            } else {
              replyQueue.push(reply);
            }
          }
        }
        if (buffer.length > MAX_REPLY_BYTES) failOnce('protocol_error', { errCode: null });
      };

      /* --- settle paths ---------------------------------------------- */
      const clearTimers = (): void => {
        if (waitTimer !== null) {
          clearTimeout(waitTimer);
          waitTimer = null;
        }
        if (closeGraceTimer !== null) {
          clearTimeout(closeGraceTimer);
          closeGraceTimer = null;
        }
        if (connectTimer !== null) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
      };

      const destroySocket = (): void => {
        try {
          socket.destroy();
        } catch {
          /* best-effort cleanup */
        }
      };

      const isQualifyingFailure = (errorCode: string | null): boolean => {
        // EX-12 audited contract (2026-11-12): ECONNREFUSED and ANY
        // pre-settlement ETIMEDOUT qualify — a stall at an active probing
        // stage (connect, greeting, EHLO, MAIL FROM, RCPT) is the same
        // silent-drop evidence as a connect timeout, and a deadline that
        // expires while waiting for the recipient result is likewise a
        // failed probe. QUIT cleanup can never reach this check: the
        // recipient result settles the session via finishWithQuit (which
        // records a completed, non-qualifying attempt), after which
        // failOnce is a no-op and the post-QUIT grace deadline never calls
        // recordAttempt.
        return errorCode === 'ECONNREFUSED' || errorCode === 'ETIMEDOUT';
      };

      const resolveReplyWaiter = (): void => {
        if (replyWaiter !== null) {
          const waiter = replyWaiter;
          replyWaiter = null;
          waiter(null);
        }
        resolveConnect(false); // un-parks the state machine if it awaits connect
      };

      const failOnce = (
        reason: SmtpProbeReason,
        opts: { smtpCode?: number | null; reply?: string | null; errCode?: string | null } = {},
      ): void => {
        if (settled) return;
        settled = true;
        clearTimers();
        const errorCode = sanitizeErrorCode(opts.errCode);
        this.breaker.recordAttempt(isQualifyingFailure(errorCode));
        this.noteBreakerState();
        destroySocket();
        resolveReplyWaiter();
        resolveSession({
          status: 'unavailable',
          isCatchAll: null,
          smtpCode: opts.smtpCode ?? null,
          reason,
          reply: opts.reply ?? null,
          errorCode,
        });
      };

      const finishWithQuit = (
        status: SessionOutcome['status'],
        isCatchAll: boolean | null,
        reason: SmtpProbeReason,
        reply: SmtpReply,
      ): void => {
        if (settled) return;
        settled = true;
        clearTimers();
        this.breaker.recordAttempt(false); // a completed probe resets the streak
        this.noteBreakerState();
        quitSent = true;

        const outcome: SessionOutcome = {
          status,
          isCatchAll,
          smtpCode: reply.code,
          reason,
          reply: reply.text,
          errorCode: null,
        };
        let completed = false;
        const completeAfterQuit = (): void => {
          if (completed) return;
          completed = true;
          if (closeGraceTimer !== null) {
            clearTimeout(closeGraceTimer);
            closeGraceTimer = null;
          }
          destroySocket();
          resolveReplyWaiter();
          resolveSession(outcome);
        };
        completeAfterQuitRef = completeAfterQuit;
        /* Bounded post-QUIT window (§7): resolve as soon as the QUIT payload
         * is confirmed flushed — or the peer closes, or the grace deadline
         * expires; the session never lingers past QUIT_CLOSE_GRACE_MS. The
         * result therefore implies the QUIT command was emitted. */
        const grace = Math.min(Math.max(deadlineAt - Date.now(), 0), QUIT_CLOSE_GRACE_MS);
        closeGraceTimer = setTimeout(completeAfterQuit, grace);
        socket.end('QUIT\r\n', completeAfterQuit); // never DATA
      };

      /* --- socket wiring --------------------------------------------- */
      socket.on('data', (chunk) => handleData(chunk));
      socket.on('error', (err) => {
        const code = sanitizeErrorCode(err?.code) ?? sanitizeErrorCode(err?.errno);
        if (code === 'ECONNREFUSED') {
          failOnce('connection_refused', { errCode: code });
        } else {
          failOnce('connect_error', { errCode: code });
        }
      });
      socket.on('close', () => {
        if (quitSent) {
          // Post-QUIT close: the payload flushed or the peer is gone — the
          // session completes now (the grace timer is cleared inside).
          completeAfterQuitRef();
          return;
        }
        if (closeGraceTimer !== null) {
          clearTimeout(closeGraceTimer);
          closeGraceTimer = null;
        }
        if (!settled) failOnce('connection_closed', { errCode: null });
      });

      let resolveConnect: (ok: boolean) => void = () => undefined;
      const connectPromise = new Promise<boolean>((resolve) => {
        resolveConnect = resolve;
      });
      socket.on('connect', () => {
        connected = true;
        if (connectTimer !== null) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
        resolveConnect(true);
      });

      /* --- bounded awaits -------------------------------------------- */
      const remainingMs = (): number => deadlineAt - Date.now();

      /* The CONNECT phase owns its own slice of the overall deadline: a
       * socket that never connects (firewalled port, silent drop) must not
       * park the state machine forever. The deadline fires as a synthesized
       * ETIMEDOUT — the breaker-qualifying shape (EX-12). */
      if (!connected) {
        const connectRemaining = remainingMs();
        if (connectRemaining <= 0) {
          failOnce('connect_timeout', { errCode: 'ETIMEDOUT' });
        } else {
          connectTimer = setTimeout(() => {
            if (connected) return; // connected since arming — nothing to enforce
            failOnce('connect_timeout', { errCode: 'ETIMEDOUT' });
          }, connectRemaining);
        }
      }

      const readReply = (step: Exclude<ProtocolStep, 'connect'>): Promise<SmtpReply | null> =>
        new Promise((resolve) => {
          const pending = replyQueue.shift();
          if (pending !== undefined) {
            resolve(pending);
            return;
          }
          const remaining = remainingMs();
          if (remaining <= 0) {
            failOnce(STEP_TIMEOUT_REASON[step], { errCode: null });
            resolve(null);
            return;
          }
          waitTimer = setTimeout(() => {
            failOnce(STEP_TIMEOUT_REASON[step], { errCode: 'ETIMEDOUT' });
            resolve(null);
          }, remaining);
          replyWaiter = (reply) => {
            if (waitTimer !== null) {
              clearTimeout(waitTimer);
              waitTimer = null;
            }
            resolve(reply);
          };
        });

      /* --- the state machine ----------------------------------------- */
      const session = async (): Promise<void> => {
        const connectedOk = await connectPromise;
        if (!connectedOk) {
          if (!settled) {
            // Timeout without a socket error ⇒ synthesized connect timeout
            // (silent-drop equivalent; qualifies for the breaker).
            failOnce('connect_timeout', { errCode: 'ETIMEDOUT' });
          }
          return;
        }
        if (remainingMs() <= 0) {
          failOnce('connect_timeout', { errCode: 'ETIMEDOUT' });
          return;
        }

        const greeting = await readReply('greeting');
        if (greeting === null) return; // session already settled
        if (greeting.code !== 220) {
          failOnce('greeting_rejected', { smtpCode: greeting.code, reply: greeting.text });
          return;
        }

        socket.write(`EHLO ${this.heloDomain}\r\n`);
        const ehlo = await readReply('ehlo');
        if (ehlo === null) return;
        if (ehlo.code !== 250) {
          failOnce('ehlo_rejected', { smtpCode: ehlo.code, reply: ehlo.text });
          return;
        }

        socket.write(`MAIL FROM:<verify@${this.heloDomain}>\r\n`);
        const mail = await readReply('mail');
        if (mail === null) return;
        if (mail.code !== 250) {
          failOnce('mail_rejected', { smtpCode: mail.code, reply: mail.text });
          return;
        }

        socket.write(`RCPT TO:<${buildProbeRecipient(domain)}>\r\n`);
        const rcpt = await readReply('rcpt');
        if (rcpt === null) return;
        if (rcpt.code >= 200 && rcpt.code < 300) {
          finishWithQuit('catch_all', true, 'rcpt_accepted', rcpt);
          return;
        }
        if (RECIPIENT_REJECTION_CODES.has(rcpt.code)) {
          finishWithQuit('rejected', false, 'rcpt_rejected', rcpt);
          return;
        }
        if (rcpt.code >= 400 && rcpt.code < 500) {
          finishWithQuit('indeterminate', null, 'rcpt_greylisted', rcpt);
          return;
        }
        finishWithQuit('indeterminate', null, 'rcpt_unexpected', rcpt);
      };

      void session().catch((err: unknown) => {
        /* Defensive: the state machine must never throw past this point. */
        failOnce('protocol_error', { errCode: err instanceof Error ? err.message : null });
      });
    });
  }
}


