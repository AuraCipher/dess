/**
 * [DESS] Standalone environment configuration (OD-05; blueprint §9 module 21:
 * "Loads and validates .env variables for standalone operation").
 *
 * Scope (directive §9): this module maps and validates ONLY the SERVER-SPECIFIC
 * settings — HTTP binding, API keys, rate limits, log level. Runtime-owned
 * values (database location, optional MaxMind MMDB, SMTP probing, timeouts)
 * belong to the canonical `EmailShield` runtime's programmatic `ShieldConfig`
 * and are deliberately NOT duplicated as environment variables.
 *
 * Validation is fail-fast at startup: malformed values throw a
 * `ServerConfigError` with a message that is safe to print — it NEVER contains
 * a key secret (secrets are validated by shape only, never echoed).
 *
 * API keys (directive §3): mandatory Bearer keys in the `DESS_API_KEYS`
 * environment variable, comma-separated `id:secret` pairs. Only the
 * sha-256 digest of each secret is retained — the secret material itself is
 * never stored anywhere (memory, disk, SQLite or logs).
 *
 * The `.env` file is loaded with Node's built-in `process.loadEnvFile()`
 * (Node ≥ 22.12, the documented engine floor) — no dotenv dependency is
 * required or used by the server.
 */
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

/** Log levels accepted by the standalone server (pino vocabulary). */
export type ServerLogLevel = 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace';

const LOG_LEVELS: readonly ServerLogLevel[] = ['fatal', 'error', 'warn', 'info', 'debug', 'trace'];

/** Startup configuration failure. Messages are guaranteed secret-free. */
export class ServerConfigError extends Error {
  public constructor(message: string) {
    super(`[DESS server] ${message}`);
    this.name = 'ServerConfigError';
  }
}

/* ------------------------------------------------------------------ */
/* API keys                                                            */
/* ------------------------------------------------------------------ */

/** One configured API key: a non-secret identifier plus the secret's digest. */
export interface ApiKeyRecord {
  /**
   * Non-secret key identifier (`[A-Za-z0-9_-]{1,64}`). Appears in safe logs
   * and operator tooling; it is deliberately not a credential.
   */
  readonly id: string;
  /**
   * SHA-256 digest of the secret (32 bytes). The raw secret is parsed,
   * hashed and immediately discarded — it is never retained in memory
   * beyond this digest, never persisted and never logged.
   */
  readonly secretDigest: Buffer;
}

/**
 * Exact-match placeholder denylist (case-insensitive). Catches operators who
 * leave a template value in place; every entry is a value that must never be
 * accepted as a real credential. Length validation independently rejects all
 * short placeholders — this list adds the long "looks configured" ones.
 */
const SECRET_PLACEHOLDER_DENYLIST: readonly string[] = [
  'changeme-changeme-changeme-changeme-changeme',
  'change-me-to-a-strong-random-secret',
  'change-this-to-a-strong-random-secret',
  'insert-a-strong-random-secret-here',
  'insert-your-api-key-here-replace-me',
  'replace-with-a-strong-random-secret',
  'replace-with-a-strong-random-value',
  'replace_with_a_strong_random_secret',
  'replace-with-your-own-random-secret-value',
  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
];

/** Parses and validates `DESS_API_KEYS` ("id:secret,id:secret"). */
export function parseApiKeys(raw: string): ApiKeyRecord[] {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new ServerConfigError(
      'DESS_API_KEYS is required: configure at least one "id:secret" API key pair (see .env.example). ' +
        'Generate a secret with: openssl rand -base64 48',
    );
  }
  const keys: ApiKeyRecord[] = [];
  const ids = new Set<string>();
  const digests = new Set<string>();
  const pairs = raw.split(',');
  for (let index = 0; index < pairs.length; index += 1) {
    const pair = pairs[index].trim();
    if (pair.length === 0) {
      throw new ServerConfigError(`DESS_API_KEYS contains an empty key pair at position ${index + 1}`);
    }
    const separator = pair.indexOf(':');
    if (separator <= 0) {
      throw new ServerConfigError(
        `DESS_API_KEYS key pair ${index + 1} is malformed: expected "id:secret" (id first, then ':', then the secret)`,
      );
    }
    const id = pair.slice(0, separator).trim();
    const secret = pair.slice(separator + 1);
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
      throw new ServerConfigError(
        `DESS_API_KEYS key "${id}" has an invalid identifier: use 1–64 characters of [A-Za-z0-9_-]`,
      );
    }
    if (ids.has(id)) {
      throw new ServerConfigError(`DESS_API_KEYS defines the key identifier "${id}" more than once`);
    }
    requireStrongSecret(secret, id);
    const digest = createHash('sha256').update(secret, 'utf8').digest();
    const digestHex = digest.toString('hex');
    if (digests.has(digestHex)) {
      throw new ServerConfigError(
        `DESS_API_KEYS reuses an identical secret for key "${id}" — generate a unique secret per key`,
      );
    }
    ids.add(id);
    digests.add(digestHex);
    keys.push({ id, secretDigest: digest });
  }
  return keys;
}

/** Shape validation only — the secret value is NEVER included in messages. */
function requireStrongSecret(secret: string, id: string): void {
  const byteLength = Buffer.byteLength(secret, 'utf8');
  if (byteLength < 32) {
    throw new ServerConfigError(
      `DESS_API_KEYS key "${id}" has a secret shorter than 32 bytes (${byteLength}); ` +
        'generate one with: openssl rand -base64 48',
    );
  }
  if (/[\s,\x00-\x1f\x7f]/.test(secret)) {
    throw new ServerConfigError(
      `DESS_API_KEYS key "${id}" secret must not contain whitespace, commas or control characters`,
    );
  }
  if (SECRET_PLACEHOLDER_DENYLIST.some((placeholder) => placeholder.toLowerCase() === secret.toLowerCase())) {
    throw new ServerConfigError(
      `DESS_API_KEYS key "${id}" is still set to a placeholder value — replace it with a generated secret`,
    );
  }
}

/* ------------------------------------------------------------------ */
/* Server configuration                                                */
/* ------------------------------------------------------------------ */

/** Validated standalone-server configuration (see module docs for scope). */
export interface ServerConfig {
  /** Bind address; loopback by default. */
  readonly bindHost: string;
  /** TCP port (0 lets the OS pick a free port — useful for tests/ephemeral runs). */
  readonly port: number;
  /** Mandatory Bearer API keys (digest-only records; see `ApiKeyRecord`). */
  readonly apiKeys: readonly ApiKeyRecord[];
  /** Explicit remote-bind opt-in (required for any non-loopback bind). */
  readonly allowRemoteBind: boolean;
  /** Per-key verification attempts per fixed one-minute window. */
  readonly rateLimitVerifyPerMinute: number;
  /** Failed-authentication attempts per remote socket address per minute. */
  readonly rateLimitAuthFailuresPerMinute: number;
  /** Fastify/pino log level. */
  readonly logLevel: ServerLogLevel;
}

/** Defaults (directive §2): loopback bind, port 3000, conservative limits. */
export const SERVER_DEFAULTS = {
  bindHost: '127.0.0.1',
  port: 3000,
  rateLimitVerifyPerMinute: 60,
  rateLimitAuthFailuresPerMinute: 10,
  logLevel: 'info' as ServerLogLevel,
} as const;

/**
 * Parses and validates the server environment. Full validation, no insecure
 * substitution: a non-loopback bind REQUIRES `DESS_ALLOW_REMOTE_BIND=true`
 * (and valid keys are mandatory regardless), an invalid value anywhere is a
 * startup failure — never a silent default.
 */
export function parseServerEnvironment(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const allowRemoteBind = parseAllowRemoteBind(env.DESS_ALLOW_REMOTE_BIND);
  const apiKeys = parseApiKeys(env.DESS_API_KEYS ?? '');
  const bindHost = parseBindHost(env.DESS_BIND_HOST ?? SERVER_DEFAULTS.bindHost, allowRemoteBind);
  return {
    bindHost,
    port: parsePort(env.DESS_PORT ?? String(SERVER_DEFAULTS.port)),
    apiKeys,
    allowRemoteBind,
    rateLimitVerifyPerMinute: parsePositiveInt(
      env.DESS_RATE_LIMIT_VERIFY_PER_MINUTE ?? String(SERVER_DEFAULTS.rateLimitVerifyPerMinute),
      'DESS_RATE_LIMIT_VERIFY_PER_MINUTE',
      1_000_000,
    ),
    rateLimitAuthFailuresPerMinute: parsePositiveInt(
      env.DESS_RATE_LIMIT_AUTH_FAILURES_PER_MINUTE ?? String(SERVER_DEFAULTS.rateLimitAuthFailuresPerMinute),
      'DESS_RATE_LIMIT_AUTH_FAILURES_PER_MINUTE',
      1_000_000,
    ),
    logLevel: parseLogLevel(env.DESS_LOG_LEVEL ?? SERVER_DEFAULTS.logLevel),
  };
}

/** Loopback classification: IPv4 127.0.0.0/8, IPv6 ::1, or the name localhost. */
function isLoopbackAddress(host: string): boolean {
  const normalized = host.toLowerCase();
  if (normalized === 'localhost') return true;
  if (isIP(normalized) === 4) return normalized.startsWith('127.');
  if (isIP(normalized) === 6) return normalized === '::1';
  return false;
}

function parseBindHost(raw: string, allowRemoteBind: boolean): string {
  const host = raw.trim();
  if (host.length === 0) {
    throw new ServerConfigError('DESS_BIND_HOST must not be empty (use 127.0.0.1, ::1 or a specific address)');
  }
  if (!isLoopbackAddress(host) && isIP(host) !== 4 && isIP(host) !== 6) {
    throw new ServerConfigError(
      `DESS_BIND_HOST "${host}" is not a valid IP address or "localhost" (default: 127.0.0.1)`,
    );
  }
  if (!isLoopbackAddress(host) && !allowRemoteBind) {
    throw new ServerConfigError(
      `DESS_BIND_HOST "${host}" is a non-loopback address: binding exposes the service beyond this machine. ` +
        'Set DESS_ALLOW_REMOTE_BIND=true to acknowledge this, keep valid DESS_API_KEYS configured, and deploy ' +
        'behind an operator-managed TLS reverse proxy — this service does NOT terminate TLS.',
    );
  }
  return host;
}

function parseAllowRemoteBind(raw: unknown): boolean {
  if (raw === undefined || raw === '') return false;
  if (typeof raw !== 'string') {
    throw new ServerConfigError('DESS_ALLOW_REMOTE_BIND must be the literal "true" or "false"');
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized !== 'true' && normalized !== 'false') {
    throw new ServerConfigError('DESS_ALLOW_REMOTE_BIND must be the literal "true" or "false"');
  }
  return normalized === 'true';
}

function parsePort(raw: string): number {
  // Port 0 is a valid TCP port meaning "OS-assigned" (ephemeral runs/tests);
  // it is never a DEFAULT — the documented default is 3000.
  if (raw.trim() === '0') return 0;
  return parsePositiveInt(raw, 'DESS_PORT', 65535);
}

function parsePositiveInt(raw: string, name: string, max: number): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new ServerConfigError(`${name} must be a non-negative integer (got a non-numeric value)`);
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value)) {
    throw new ServerConfigError(`${name} is out of range`);
  }
  if (value < 1 || value > max) {
    throw new ServerConfigError(`${name} must be between 1 and ${max}`);
  }
  return value;
}

function parseLogLevel(raw: string): ServerLogLevel {
  const level = raw.trim().toLowerCase();
  if (!(LOG_LEVELS as readonly string[]).includes(level)) {
    throw new ServerConfigError(`DESS_LOG_LEVEL must be one of: ${LOG_LEVELS.join(', ')}`);
  }
  return level as ServerLogLevel;
}

/* ------------------------------------------------------------------ */
/* .env file loading (Node ≥ 22.12; no dotenv dependency)              */
/* ------------------------------------------------------------------ */

/**
 * Loads the optional `.env` file from the working directory with Node's
 * built-in `process.loadEnvFile()`. A missing file is fine; a MALFORMED
 * file fails startup (never silently ignored). Guarded for runtimes older
 * than the documented Node floor.
 */
export function loadEnvironmentFile(): void {
  const loader = (process as { loadEnvFile?: (path?: string) => void }).loadEnvFile;
  if (typeof loader !== 'function') {
    return; // Node < 22.12: environment must be provided by the host process.
  }
  try {
    loader.call(process);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      return; // No .env file — environment comes from the process only.
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new ServerConfigError(`failed to load the .env file: ${message}`);
  }
}
