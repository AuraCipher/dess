/**
 * [DESS] Secure server-to-server verification API (OD-05; blueprint §9 module
 * 19 "standalone/server.ts — Lightweight Fastify HTTP server", as ratified by
 * the operator directive: the blueprint's pre-ratification sketch surface
 * (admin routes, x-api-key) is superseded by the minimal Bearer-protected
 * contract implemented here — see DESS_DECISIONS.md §8.15).
 *
 * This module is a REUSABLE factory over the canonical runtime — it never
 * re-implements verification. Exactly ONE `EmailShield` is composed per
 * server process; every POST /v1/verify flows through it (LocalStore,
 * pipeline, internal velocity provider and lifecycle all reused as-is).
 *
 * Security posture (directive §2–§7):
 *   - Mandatory `Authorization: Bearer` authentication; multiple active keys;
 *     secrets compared only via timing-safe sha-256 digest equality; secrets
 *     are never stored beyond their digest and never logged or returned.
 *   - Loopback binding is the default; remote binding requires an explicit
 *     validated opt-in (validated in `env.ts`).
 *   - Minimal surface: POST /v1/verify + GET /health/live + GET /health/ready.
 *     Everything else (and every other method) is 404. No CORS, no admin
 *     routes, no cookies/sessions, no Origin reflection.
 *   - Conservative process-local fixed-window rate limits: per-key primary
 *     limits; failed-auth brute-force limits keyed by the ACTUAL socket
 *     remote address (`trustProxy: false` — forwarded headers are never
 *     trusted). Bounded, expiring, eviction-enforced state; rate-limited and
 *     unauthenticated requests NEVER reach the runtime.
 *   - Privacy: request logging is serialized header-free (no Authorization,
 *     no cookies) with pino redaction as defense-in-depth; request/response
 *     bodies are never logged; no client-IP persistence (the caller IP is
 *     never forwarded into the runtime's audit log).
 *   - Lifecycle: readiness only after successful runtime initialization;
 *     shutdown rejects new verifications immediately, lets in-flight requests
 *     finish per the runtime's contracts, and closes the runtime exactly once.
 *
 * The library entry point (`src/core/index.ts`) NEVER starts an HTTP server;
 * the executable in `server.ts` is the only component that listens.
 */
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import Fastify, { type FastifyInstance, type FastifyRequest, type FastifyServerOptions } from 'fastify';

import { EmailShield } from '../src/core/index';
import type { ShieldConfig, VerificationResult } from '../src/core/types';
import type { ApiKeyRecord, ServerConfig, ServerLogLevel } from './env';

/* ------------------------------------------------------------------ */
/* Public API contract (typed separately from the runtime's result)    */
/* ------------------------------------------------------------------ */

/** Safe public status categories (directive §4). */
export type PublicVerificationStatus =
  | 'verified'
  | 'temporarily_unavailable'
  | 'not_accepted'
  | 'temporarily_restricted';

/** Fixed public message vocabulary — never derived from internal evidence. */
const MESSAGE_VERIFIED = 'The email address is accepted.';
const MESSAGE_NOT_ACCEPTED = 'The email address is not accepted.';
const MESSAGE_TEMPORARILY_RESTRICTED = 'The email address is temporarily restricted. Retry after the indicated delay.';
const MESSAGE_TEMPORARILY_UNAVAILABLE = 'Verification could not complete. Try again shortly.';

/** The success-shape body returned by POST /v1/verify for all verdicts. */
export interface PublicVerificationBody {
  readonly status: PublicVerificationStatus;
  readonly accepted: boolean;
  readonly retryable: boolean;
  readonly message: string;
  /** Only when a RELIABLE restriction expiry exists — never invented. */
  readonly retryAfterSeconds?: number;
  readonly requestId: string;
}

/** The uniform safe error envelope (directive §5). */
export interface PublicErrorBody {
  readonly error: {
    readonly code: string;
    readonly message: string;
  };
  readonly requestId: string;
}

/** Request-level failure with a fixed client-safe message. */
export class PublicApiError extends Error {
  public constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
    public readonly retryAfterSeconds?: number,
  ) {
    super(message);
    this.name = 'PublicApiError';
  }
}

/* ------------------------------------------------------------------ */
/* Rate limiting (process-local fixed windows; directive §6)           */
/* ------------------------------------------------------------------ */

/** Default bound on tracked windows (memory safety for hostile IP churn). */
const DEFAULT_MAX_RATE_LIMIT_ENTRIES = 10_000;

export interface FixedWindowRateLimiterOptions {
  /** Window length in ms (production: 60_000 — the "per minute" policy). */
  readonly windowMs: number;
  /** Maximum takes per key per window. */
  readonly max: number;
  /** Hard bound on tracked keys; enforced by expiry + oldest-window eviction. */
  readonly maxEntries?: number;
  /** Clock override (tests). Default Date.now. */
  readonly now?: () => number;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  /** Seconds until the current window rolls (≥ 1 when not allowed). */
  readonly retryAfterSeconds: number;
}

interface WindowEntry {
  count: number;
  windowStart: number;
}

/**
 * Fixed-window counter with bounded, expiring state.
 *
 * Concurrency: Node executes this synchronously within one event-loop turn,
 * so per-request decisions are atomic without locks.
 *
 * Growth control: entries expire when their window passes (a periodic sweep
 * plus a lazy reset on access) and the map is hard-bounded at `maxEntries`;
 * when full, expired entries are swept first and the OLDEST windows are
 * evicted. Eviction can, under sustained multi-identity load, give an evicted
 * key a fresh window — the accepted cost of a guaranteed memory bound.
 */
export class FixedWindowRateLimiter {
  private readonly windowMs: number;
  private readonly max: number;
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly entries = new Map<string, WindowEntry>();
  private lastSweepAt = 0;

  public constructor(options: FixedWindowRateLimiterOptions) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('[DESS server] rate limiter options must be an object');
    }
    if (!Number.isInteger(options.windowMs) || options.windowMs <= 0) {
      throw new TypeError('[DESS server] rate limiter windowMs must be a positive integer');
    }
    if (!Number.isInteger(options.max) || options.max <= 0) {
      throw new TypeError('[DESS server] rate limiter max must be a positive integer');
    }
    const maxEntries = options.maxEntries ?? DEFAULT_MAX_RATE_LIMIT_ENTRIES;
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new TypeError('[DESS server] rate limiter maxEntries must be a positive integer');
    }
    this.windowMs = options.windowMs;
    this.max = options.max;
    this.maxEntries = maxEntries;
    this.now = options.now ?? Date.now;
  }

  /** Consumes one take from `key`'s current window. */
  public take(key: string): RateLimitDecision {
    const now = this.now();
    if (now - this.lastSweepAt >= this.windowMs) {
      this.sweep(now);
    }
    let entry = this.entries.get(key);
    if (entry === undefined || now - entry.windowStart >= this.windowMs) {
      this.ensureCapacity(now);
      entry = { count: 0, windowStart: now };
      this.entries.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > this.max) {
      const retryAt = entry.windowStart + this.windowMs;
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((retryAt - now) / 1000)) };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }

  /** Number of tracked windows (bounded by maxEntries — test/ops surface). */
  public size(): number {
    return this.entries.size;
  }

  private sweep(now: number): void {
    this.lastSweepAt = now;
    for (const [key, entry] of this.entries) {
      if (now - entry.windowStart >= this.windowMs) {
        this.entries.delete(key);
      }
    }
  }

  private ensureCapacity(now: number): void {
    if (this.entries.size < this.maxEntries) return;
    this.sweep(now);
    while (this.entries.size >= this.maxEntries) {
      let oldestKey: string | null = null;
      let oldestStart = Number.POSITIVE_INFINITY;
      for (const [key, entry] of this.entries) {
        if (entry.windowStart < oldestStart) {
          oldestStart = entry.windowStart;
          oldestKey = key;
        }
      }
      if (oldestKey === null) break;
      this.entries.delete(oldestKey);
    }
  }
}

/* ------------------------------------------------------------------ */
/* Authentication (directive §3)                                       */
/* ------------------------------------------------------------------ */

const BEARER_PREFIX = 'bearer ';

/**
 * Extracts the Bearer token from the Authorization header ONLY. Query
 * parameters and request bodies are never accepted (the directive's rule —
 * and URIs/logs must never carry credentials). Returns null when the header
 * is absent, not a Bearer credential, empty, or contains extra parts.
 */
export function bearerTokenFrom(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (typeof header !== 'string') return null;
  if (!header.toLowerCase().startsWith(BEARER_PREFIX)) return null;
  const token = header.slice(BEARER_PREFIX.length);
  if (token.length === 0 || /\s/.test(token)) return null;
  return token;
}

/**
 * Timing-safe secret comparison. Both sides are hashed with sha-256 FIRST:
 * the digests are always exactly 32 bytes, so `crypto.timingSafeEqual` is
 * applied to equal-length buffers for ANY token (no throw on length mismatch,
 * no length-dependent early exit). Hashing an attacker-controlled token is
 * safe (preimage resistance); equality of digests implies equality of secrets.
 */
export function secretMatches(token: string, record: ApiKeyRecord): boolean {
  const providedDigest = createHash('sha256').update(token, 'utf8').digest();
  return timingSafeEqual(providedDigest, record.secretDigest);
}

/* ------------------------------------------------------------------ */
/* Internal → public response mapping (directive §5)                   */
/* ------------------------------------------------------------------ */

/**
 * Maps the canonical runtime's `VerificationResult` to the safe public body.
 * The distinction between UNCERTAIN (retry later) and rejection is preserved;
 * CONFIRMED_DISPOSABLE is collapsed into the generic not_accepted category
 * (no source-backed classification is operational — §8.12); scores, signals,
 * thresholds, reason codes, DNS/ASN evidence, provenance and restriction
 * internals NEVER leave the process. Retry-after is emitted ONLY from a
 * reliable persisted expiry — never invented.
 */
export function mapOutcomeToPublic(result: VerificationResult, now: number): {
  statusCode: number;
  status: PublicVerificationStatus;
  accepted: boolean;
  retryable: boolean;
  message: string;
  retryAfterSeconds?: number;
} {
  switch (result.outcome) {
    case 'VERIFIED':
      return { statusCode: 200, status: 'verified', accepted: true, retryable: false, message: MESSAGE_VERIFIED };
    case 'UNCERTAIN':
      return {
        statusCode: 503,
        status: 'temporarily_unavailable',
        accepted: false,
        retryable: true,
        message: MESSAGE_TEMPORARILY_UNAVAILABLE,
      };
    case 'CONFIRMED_DISPOSABLE':
      /* Generic rejection — identical shape to every other not_accepted. */
      return {
        statusCode: 200,
        status: 'not_accepted',
        accepted: false,
        retryable: false,
        message: MESSAGE_NOT_ACCEPTED,
      };
    case 'SUSPICIOUS': {
      /* The active-restriction hot path surfaces as SUSPICIOUS with the
       * short-circuit's `activeRestriction` (restriction is null there);
       * a threshold-created restriction surfaces via `restriction`. */
      const active = result.activeRestriction;
      if (active !== null && typeof active.expiresAt === 'number' && active.expiresAt > now) {
        return {
          statusCode: 200,
          status: 'temporarily_restricted',
          accepted: false,
          retryable: false,
          message: MESSAGE_TEMPORARILY_RESTRICTED,
          retryAfterSeconds: retryAfterFrom(active.expiresAt, now),
        };
      }
      const restriction = result.restriction;
      if (
        restriction !== null &&
        restriction.created &&
        restriction.persisted &&
        typeof restriction.expiresAt === 'number' &&
        restriction.expiresAt > now
      ) {
        return {
          statusCode: 200,
          status: 'temporarily_restricted',
          accepted: false,
          retryable: false,
          message: MESSAGE_TEMPORARILY_RESTRICTED,
          retryAfterSeconds: retryAfterFrom(restriction.expiresAt, now),
        };
      }
      /* Threshold reached but no ACTUAL persisted restriction → plain rejection. */
      return {
        statusCode: 200,
        status: 'not_accepted',
        accepted: false,
        retryable: false,
        message: MESSAGE_NOT_ACCEPTED,
      };
    }
    case null: {
      if (result.blockReason === 'temporary_restriction') {
        const active = result.activeRestriction;
        if (active !== null && typeof active.expiresAt === 'number' && active.expiresAt > now) {
          return {
            statusCode: 200,
            status: 'temporarily_restricted',
            accepted: false,
            retryable: false,
            message: MESSAGE_TEMPORARILY_RESTRICTED,
            retryAfterSeconds: retryAfterFrom(active.expiresAt, now),
          };
        }
        /* Restricted, but no usable future expiry — status without invented retry info. */
        return {
          statusCode: 200,
          status: 'temporarily_restricted',
          accepted: false,
          retryable: false,
          message: MESSAGE_TEMPORARILY_RESTRICTED,
        };
      }
      /* blocked_domain / blocked_mx_host / blocked_mx_ip (and any unanticipated
       * short-circuit) map to the generic rejection — conservatively, never
       * accepted, no internals. */
      return {
        statusCode: 200,
        status: 'not_accepted',
        accepted: false,
        retryable: false,
        message: MESSAGE_NOT_ACCEPTED,
      };
    }
    default:
      /* Exhaustive safety net: an unknown category can never look accepted. */
      return {
        statusCode: 200,
        status: 'not_accepted',
        accepted: false,
        retryable: false,
        message: MESSAGE_NOT_ACCEPTED,
      };
  }
}

function retryAfterFrom(expiresAt: number, now: number): number {
  return Math.max(1, Math.ceil((expiresAt - now) / 1000));
}

/* ------------------------------------------------------------------ */
/* Server factory                                                      */
/* ------------------------------------------------------------------ */

/** Destination for the Fastify/pino logger (tests capture; prod uses stdout). */
export interface VerificationLogStream {
  write(chunk: string): void;
}

export interface CreateVerificationServerOptions {
  /** Validated standalone-server configuration (from `parseServerEnvironment`). */
  readonly server: ServerConfig;
  /** Runtime configuration forwarded to the ONE canonical `EmailShield`. */
  readonly shieldConfig?: ShieldConfig;
  /** Overrides `server.logLevel` (tests). */
  readonly logLevel?: ServerLogLevel;
  /** Log capture destination; default is the process stdout. */
  readonly loggerStream?: VerificationLogStream;
  /** Test/ops tuning: fixed window length (default 60_000 ms). */
  readonly rateLimiterWindowMs?: number;
  /** Test/ops tuning: bounded entry count (default 10_000). */
  readonly rateLimiterMaxEntries?: number;
}

/** Handle to one composed server + its runtime (one process, one runtime). */
export interface VerificationServerHandle {
  readonly app: FastifyInstance;
  readonly shield: EmailShield;
  /** Per-key verification limiter (per-minute window). */
  readonly verifyLimiter: FixedWindowRateLimiter;
  /** Failed-auth brute-force limiter (per socket address, per minute). */
  readonly authFailureLimiter: FixedWindowRateLimiter;
  /** Awaits runtime initialization + listen. Failure cleans up all resources. */
  start(): Promise<void>;
  /** Rejects new verifications immediately, then closes runtime exactly once. */
  close(): Promise<void>;
  isReady(): boolean;
  isShuttingDown(): boolean;
}

type ServerState = 'constructed' | 'starting' | 'ready' | 'closing' | 'closed';

const BODY_LIMIT_BYTES = 4096;
const MAX_EMAIL_LENGTH = 254;
const VERIFY_WINDOW_MS = 60_000;
const AUTH_FAILURE_WINDOW_MS = 60_000;

interface VerifyRequest extends FastifyRequest {
  verifyKeyId?: string;
}

/**
 * Composes ONE verification server: one Fastify app over ONE canonical
 * `EmailShield` (the runtime composes its own single LocalStore, pipeline and
 * internal velocity provider — nothing is instantiated twice). Never starts
 * listening on its own: call `start()`. Throws only on invalid options or a
 * failing runtime composition (nothing to clean up in those cases — the
 * runtime cleans its own partial state).
 */
export function createVerificationServer(options: CreateVerificationServerOptions): VerificationServerHandle {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('[DESS server] options must be an object');
  }
  const config = options.server;
  if (config === null || typeof config !== 'object') {
    throw new TypeError('[DESS server] options.server must be a ServerConfig');
  }
  if (!Array.isArray(config.apiKeys) || config.apiKeys.length === 0) {
    throw new TypeError('[DESS server] at least one API key is required (authentication is mandatory)');
  }

  const logLevel = options.logLevel ?? config.logLevel;
  const windowMs = options.rateLimiterWindowMs ?? VERIFY_WINDOW_MS;
  const limiterEntries = options.rateLimiterMaxEntries;

  /* ---- ONE canonical runtime instance for this server process -------- */
  const shield = new EmailShield(options.shieldConfig ?? {});

  const verifyLimiter = new FixedWindowRateLimiter({
    windowMs,
    max: config.rateLimitVerifyPerMinute,
    maxEntries: limiterEntries,
  });
  const authFailureLimiter = new FixedWindowRateLimiter({
    windowMs: options.rateLimiterWindowMs ?? AUTH_FAILURE_WINDOW_MS,
    max: config.rateLimitAuthFailuresPerMinute,
    maxEntries: limiterEntries,
  });

  /* ---- Logger: header-free serialization + redaction defense-in-depth -- */
  const loggerOptions: FastifyServerOptions['logger'] = {
    level: logLevel,
    ...(options.loggerStream !== undefined ? { stream: options.loggerStream } : {}),
    /* Redaction is belt-and-suspenders: the req serializer below never
     * emits headers, but pino redaction guards any accidental path. */
    redact: { paths: ['req.headers.authorization', 'req.headers.cookie'], censor: '[REDACTED]' },
    serializers: {
      req: (req: { method?: string; url?: string; remoteAddress?: string; remotePort?: number }) => ({
        method: req.method,
        url: req.url,
        remoteAddress: req.remoteAddress,
        remotePort: req.remotePort,
      }),
      res: (res: { statusCode?: number }) => ({ statusCode: res.statusCode }),
    },
  };

  const app = Fastify({
    bodyLimit: BODY_LIMIT_BYTES,
    /* Never trust forwarded headers: request.ip is the socket address. */
    trustProxy: false,
    /* Never read client-supplied request ids (log-correlation spoofing). */
    requestIdHeader: false,
    genReqId: () => randomUUID(),
    logger: loggerOptions,
  });

  let state: ServerState = 'constructed';
  let closePromise: Promise<void> | null = null;

  const shuttingDown = (): boolean => state === 'closing' || state === 'closed';
  const readyNow = (): boolean => state === 'ready';

  /* ---- Global hooks: request id + security headers (all responses) ---- */
  app.addHook('onRequest', async (request, reply) => {
    reply.header('x-request-id', request.id);
  });
  app.addHook('onSend', async (_request, reply) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('cache-control', 'no-store');
    reply.header('referrer-policy', 'no-referrer');
  });

  /* ---- Safe error + not-found handling -------------------------------- */
  app.setErrorHandler((error, request, reply) => {
    if (error instanceof PublicApiError) {
      if (typeof error.retryAfterSeconds === 'number') {
        reply.header('retry-after', String(error.retryAfterSeconds));
      }
      reply
        .status(error.statusCode)
        .send({ error: { code: error.code, message: error.message }, requestId: request.id } satisfies PublicErrorBody);
      return;
    }
    const code = typeof (error as { code?: unknown }).code === 'string' ? (error as { code: string }).code : '';
    const statusCode = typeof (error as { statusCode?: unknown }).statusCode === 'number'
      ? (error as { statusCode: number }).statusCode
      : 500;
    if (statusCode === 400 && (code === 'FST_ERR_CTP_INVALID_JSON_BODY' || code === 'FST_ERR_CTP_EMPTY_JSON_BODY')) {
      reply
        .status(400)
        .send({ error: { code: 'INVALID_REQUEST', message: 'Request body must be valid JSON.' }, requestId: request.id });
      return;
    }
    if (code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
      reply
        .status(413)
        .send({
          error: { code: 'PAYLOAD_TOO_LARGE', message: `Request body exceeds the ${BODY_LIMIT_BYTES}-byte limit.` },
          requestId: request.id,
        });
      return;
    }
    if (code === 'FST_ERR_CTP_INVALID_MEDIA_TYPE') {
      reply
        .status(415)
        .send({
          error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'Content-Type must be application/json.' },
          requestId: request.id,
        });
      return;
    }
    if (statusCode >= 400 && statusCode < 500) {
      /* Unknown client-side framework error: fixed message, never error.message. */
      reply
        .status(statusCode)
        .send({ error: { code: 'INVALID_REQUEST', message: 'Invalid request.' }, requestId: request.id });
      return;
    }
    /* Unexpected errors: full detail stays server-side; clients get a fixed envelope. */
    request.log.error({ err: error }, 'unhandled server error');
    reply
      .status(500)
      .send({ error: { code: 'INTERNAL_ERROR', message: 'An unexpected error occurred.' }, requestId: request.id });
  });

  app.setNotFoundHandler((request, reply) => {
    /* Uniform 404 for unknown paths AND unsupported methods (no surface
     * enumeration, no method probing). */
    reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'Not found.' }, requestId: request.id });
  });

  /* ---- GET /health/live — minimal liveness, no internals -------------- */
  app.get('/health/live', async () => ({ status: 'live' }));

  /* ---- GET /health/ready — minimal readiness -------------------------- */
  app.get('/health/ready', async (_request, reply) => {
    if (!readyNow()) {
      /* Not initialized, starting, or shutting down: never report ready. */
      reply.status(503);
      return { status: 'not_ready' };
    }
    return { status: 'ready' };
  });

  /* ---- POST /v1/verify — the one business route ----------------------- */
  app.post(
    '/v1/verify',
    {
      onRequest: async (request) => {
        if (shuttingDown()) {
          throw new PublicApiError(503, 'SERVICE_UNAVAILABLE', MESSAGE_TEMPORARILY_UNAVAILABLE);
        }
        /* JSON only — enforced BEFORE body parsing (Fastify does not reject
         * non-JSON content types on its own). */
        const contentType = request.headers['content-type'];
        const value = Array.isArray(contentType) ? contentType[0] : contentType;
        if (typeof value !== 'string' || !value.toLowerCase().startsWith('application/json')) {
          throw new PublicApiError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json.');
        }
      },
      preHandler: async (request) => {
        /* Authentication first (never skipped, never optional). */
        const token = bearerTokenFrom(request);
        if (token === null) {
          rejectAfterBruteForceCheck(request);
          throw new PublicApiError(401, 'UNAUTHORIZED', 'Missing or invalid API key.');
        }
        const key = config.apiKeys.find((record) => secretMatches(token, record));
        if (key === undefined) {
          rejectAfterBruteForceCheck(request);
          throw new PublicApiError(401, 'UNAUTHORIZED', 'Missing or invalid API key.');
        }
        /* Per-key primary limit; key id is the non-secret identity. */
        const verifyDecision = verifyLimiter.take(key.id);
        if (!verifyDecision.allowed) {
          throw new PublicApiError(429, 'RATE_LIMITED', 'Too many requests. Try again later.', verifyDecision.retryAfterSeconds);
        }
        (request as VerifyRequest).verifyKeyId = key.id;
      },
    },
    async (request, reply) => {
      /* ---- Body structure (exactly one email field) ------------------ */
      const body: unknown = request.body;
      if (body === null || typeof body !== 'object' || Array.isArray(body)) {
        throw new PublicApiError(400, 'INVALID_REQUEST', 'The request body must be a JSON object.');
      }
      const fields = Object.keys(body as Record<string, unknown>);
      if (fields.length !== 1 || fields[0] !== 'email') {
        throw new PublicApiError(400, 'INVALID_REQUEST', 'The request body must contain exactly one field: "email".');
      }
      const email = (body as { email?: unknown }).email;
      if (typeof email !== 'string' || email.length < 3 || email.length > MAX_EMAIL_LENGTH) {
        throw new PublicApiError(
          400,
          'INVALID_REQUEST',
          `The "email" field must be a string of at most ${MAX_EMAIL_LENGTH} characters.`,
        );
      }

      /* ---- Canonical runtime (the ONLY verification path) ------------ */
      let result: VerificationResult;
      try {
        result = await shield.verify(email);
      } catch (error) {
        /* Shutdown racing an in-flight verification → safe 503, never internals. */
        if (shuttingDown()) {
          throw new PublicApiError(503, 'SERVICE_UNAVAILABLE', MESSAGE_TEMPORARILY_UNAVAILABLE);
        }
        throw error;
      }
      if (result.outcome === null && result.blockReason === 'invalid_input') {
        throw new PublicApiError(400, 'INVALID_REQUEST', 'The email address is not valid.');
      }

      const mapped = mapOutcomeToPublic(result, Date.now());
      if (mapped.retryAfterSeconds !== undefined) {
        reply.header('retry-after', String(mapped.retryAfterSeconds));
      }
      reply.status(mapped.statusCode);
      request.log.info(
        { keyId: (request as VerifyRequest).verifyKeyId ?? null, status: mapped.status },
        'verification handled',
      );
      const responseBody: PublicVerificationBody = {
        status: mapped.status,
        accepted: mapped.accepted,
        retryable: mapped.retryable,
        message: mapped.message,
        requestId: request.id,
      };
      if (mapped.retryAfterSeconds !== undefined) {
        return { ...responseBody, retryAfterSeconds: mapped.retryAfterSeconds };
      }
      return responseBody;
    },
  );

  function rejectAfterBruteForceCheck(request: FastifyRequest): void {
    /* Keyed by request.ip — with trustProxy disabled this is the ACTUAL
     * socket remote address; X-Forwarded-For and friends are ignored. */
    const failure = authFailureLimiter.take(request.ip);
    if (!failure.allowed) {
      throw new PublicApiError(429, 'RATE_LIMITED', 'Too many requests. Try again later.', failure.retryAfterSeconds);
    }
  }

  /* ---------------------------------------------------------------- */
  /* Lifecycle                                                         */
  /* ---------------------------------------------------------------- */

  return {
    app,
    shield,
    verifyLimiter,
    authFailureLimiter,

    async start(): Promise<void> {
      if (state !== 'constructed') {
        throw new Error(`[DESS server] start() called in state '${state}'`);
      }
      state = 'starting';
      try {
        await shield.ready();
        await app.listen({ host: config.bindHost, port: config.port });
        state = 'ready';
      } catch (error) {
        /* Partial startup failure: release everything already opened. */
        await app.close().catch(() => undefined);
        shield.close();
        state = 'closed';
        throw error;
      }
    },

    async close(): Promise<void> {
      if (state === 'closed') return;
      if (state === 'closing') {
        await closePromise;
        return;
      }
      state = 'closing';
      closePromise = (async () => {
        await app.close().catch(() => undefined);
        shield.close(); // idempotent inside the runtime; exactly-once overall
        state = 'closed';
      })();
      await closePromise;
    },

    isReady: readyNow,
    isShuttingDown: shuttingDown,
  };
}
