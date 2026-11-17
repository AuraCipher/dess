/**
 * [DESS] OD-05 test suite — secure server-to-server verification API
 * (DESS_DECISIONS.md §8.15).
 *
 * Coverage (directive §10):
 *   AUTHENTICATION — valid/invalid/missing/malformed/unknown keys, multiple
 *   active keys, rotation and revocation, timing-safe comparison over unequal
 *   lengths, digest-only retention, secrets never in logs or responses.
 *
 *   HTTP ROUTES — POST /v1/verify verdicts (verified / not accepted /
 *   temporarily restricted / temporarily unavailable), safe public contract
 *   (no scores, signals, thresholds, reason codes, DNS/ASN evidence,
 *   provenance or restriction internals), invalid input, unexpected fields,
 *   oversized bodies, non-JSON media types, unsupported methods, no admin
 *   routes, exact minimal health bodies.
 *
 *   RATE LIMITING — per-key limits, authentication brute-force limits keyed
 *   by the ACTUAL socket address (X-Forwarded-For never trusted), 429 +
 *   Retry-After, rate-limited and unauthenticated requests never reach the
 *   pipeline, limiter state bounded + expiring, limiters never modify
 *   verification results.
 *
 *   RUNTIME — exactly ONE canonical EmailShield per server, velocity provider
 *   active through HTTP (real observations → real determinations → real
 *   restrictions), no duplicate store/pipeline, startup failure prevents
 *   readiness and cleans up, graceful shutdown, requests after shutdown never
 *   execute verification, library import never starts a listener.
 *
 *   SECURITY/PRIVACY — no email in logs, no API secret in logs or responses,
 *   no CORS headers or Origin reflection, no cookies/sessions, security
 *   headers everywhere, uniform 404s, x-request-id consistency.
 *
 * Everything runs through the REAL composed runtime with controlled offline
 * DNS fakes (the velocity provider is NEVER mocked); inject() is used for
 * request-level behavior and real sockets for lifecycle tests.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  createVerificationServer,
  FixedWindowRateLimiter,
  secretMatches,
  type CreateVerificationServerOptions,
  type VerificationServerHandle,
} from '../standalone/api';
import {
  loadEnvironmentFile,
  parseApiKeys,
  parseServerEnvironment,
  ServerConfigError,
  type ServerConfig,
} from '../standalone/env';
import type { ShieldConfig } from '../src/core/types';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

const SHARED_MX_IP = '192.0.2.99';
const FARM_DOMAIN = 'velocity-farm.com';
const OTHER_DOMAINS = Array.from({ length: 19 }, (_, index) => `vf${String(index + 1).padStart(2, '0')}.com`);
const TEST_DB = 'dess.sqlite';

const KEY_A = 'test-key-a-secret-0123456789abcdefghijklmno';
const KEY_B = 'test-key-b-secret-9876543210zyxwvutsrqponmlkji';
const KEY_C = 'test-key-c-secret-fedcba0987654321wvutsrqponm';

/** A-fallback burner shape (the ratified 5F-C fixture): 20 DNS points. */
function riskyInspection(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'ok',
    mxRecords: [],
    mxHosts: [],
    primaryMxHost: domain,
    primaryMxIp: SHARED_MX_IP,
    primaryMxIps: [SHARED_MX_IP],
    primaryMxIpStatus: 'ok',
    hasMx: false,
    hasARecord: true,
    aRecordIps: [SHARED_MX_IP],
    usedARecordFallback: true,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: false,
    hasDmarc: false,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 1,
    errors: [],
  };
}

/** Whole DNS stage unavailable → the ratified UNCERTAIN (mail path unresolved). */
function unavailableInspection(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'unavailable',
    mxRecords: [],
    mxHosts: [],
    primaryMxHost: null,
    primaryMxIp: null,
    primaryMxIps: [],
    primaryMxIpStatus: null,
    hasMx: null,
    hasARecord: null,
    aRecordIps: [],
    usedARecordFallback: false,
    nullMx: null,
    noMailInfrastructure: null,
    hasSpf: null,
    hasDmarc: null,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 0,
    errors: [],
  };
}

const riskyDnsFake = { inspectDomain: (domain: string) => Promise.resolve(riskyInspection(domain)) };
const unavailableDnsFake = { inspectDomain: (domain: string) => Promise.resolve(unavailableInspection(domain)) };

const farmEmail = (index: number): string => `farmer${String(index).padStart(3, '0')}@${FARM_DOMAIN}`;
const otherEmails = (): string[] => {
  const emails: string[] = [];
  for (let domainIndex = 0; domainIndex < OTHER_DOMAINS.length; domainIndex += 1) {
    const count = domainIndex < OTHER_DOMAINS.length - 1 ? 3 : 16; // 18×3 + 16 = 70
    for (let i = 1; i <= count; i += 1) {
      emails.push(`u${domainIndex + 1}x${String(i).padStart(2, '0')}@${OTHER_DOMAINS[domainIndex]}`);
    }
  }
  return emails;
};

/* ------------------------------------------------------------------ */
/* Test scaffolding                                                    */
/* ------------------------------------------------------------------ */

let tempDir = '';
const openHandles: VerificationServerHandle[] = [];

beforeEach(() => {
  tempDir = makeTempDir('dess-server-');
});

afterEach(async () => {
  for (const handle of openHandles.splice(0)) {
    await handle.close().catch(() => undefined);
  }
  vi.restoreAllMocks();
  cleanupTempDir(tempDir);
});

interface LogCapture {
  readonly lines: string[];
  readonly stream: { write(chunk: string): void };
  text(): string;
}

function logCapture(): LogCapture {
  const lines: string[] = [];
  return {
    lines,
    stream: {
      write(chunk: string): void {
        lines.push(chunk);
      },
    },
    text: () => lines.join('\n'),
  };
}

function testServerConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  return {
    bindHost: '127.0.0.1',
    port: 0,
    apiKeys: parseApiKeys(`key-a:${KEY_A},key-b:${KEY_B}`),
    allowRemoteBind: false,
    rateLimitVerifyPerMinute: 100_000,
    rateLimitAuthFailuresPerMinute: 100,
    logLevel: 'info',
    ...overrides,
  };
}

function testShieldConfig(overrides: Partial<ShieldConfig> = {}): ShieldConfig {
  return {
    dbPath: join(tempDir, TEST_DB),
    dnsIntel: riskyDnsFake,
    ...overrides,
  };
}

interface ServerSpec {
  server?: Partial<ServerConfig>;
  shieldConfig?: Partial<ShieldConfig>;
  rateLimiterWindowMs?: number;
  rateLimiterMaxEntries?: number;
  capture?: LogCapture;
}

function makeServer(spec: ServerSpec = {}): VerificationServerHandle {
  const options: CreateVerificationServerOptions = {
    server: testServerConfig(spec.server),
    shieldConfig: testShieldConfig(spec.shieldConfig),
    rateLimiterWindowMs: spec.rateLimiterWindowMs,
    rateLimiterMaxEntries: spec.rateLimiterMaxEntries,
    loggerStream: spec.capture?.stream,
  };
  const handle = createVerificationServer(options);
  openHandles.push(handle);
  return handle;
}

type InjectPayload = string | Record<string, unknown> | unknown[];

function makeHeaders(token: string | null, extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (token !== null) headers.authorization = `Bearer ${token}`;
  return { ...headers, ...extra };
}

async function postVerify(
  handle: VerificationServerHandle,
  payload: InjectPayload,
  token: string | null = KEY_A,
  extraHeaders: Record<string, string> = {},
): Promise<{ statusCode: number; body: any; headers: Record<string, unknown>; rawBody: string }> {
  const response = await handle.app.inject({
    method: 'POST',
    url: '/v1/verify',
    headers: makeHeaders(token, extraHeaders),
    payload: typeof payload === 'string' ? payload : JSON.stringify(payload),
  });
  return {
    statusCode: response.statusCode,
    body: response.json(),
    headers: response.headers,
    rawBody: response.body,
  };
}

/** POST /v1/verify with a valid key; asserts a 200 with the success envelope. */
async function verifyOk(handle: VerificationServerHandle, payload: Record<string, unknown>): Promise<any> {
  const response = await postVerify(handle, payload);
  expect(response.statusCode).toBe(200);
  expect(response.body.requestId).toMatch(/^[0-9a-f-]{36}$/);
  return response.body;
}

async function get(handle: VerificationServerHandle, url: string, method = 'GET'): Promise<any> {
  return handle.app.inject({ method, url });
}

function expectExactKeys(body: Record<string, unknown>, keys: readonly string[]): void {
  expect(Object.keys(body).sort()).toEqual([...keys].sort());
}

function velocityRows(kind: 'domain' | 'mxip'): number {
  const db = inspectDatabase(join(tempDir, TEST_DB));
  try {
    const table = kind === 'domain' ? 'velocity_domain_observations' : 'velocity_mxip_observations';
    const where = kind === 'domain' ? `WHERE domain = '${FARM_DOMAIN}'` : `WHERE ip = '192.0.2.99'`;
    return (db.prepare(`SELECT COUNT(*) AS n FROM ${table} ${where}`).get() as { n: number }).n;
  } finally {
    db.close();
  }
}

/* ------------------------------------------------------------------ */
/* Environment configuration (directive §3, §2, §9)                     */
/* ------------------------------------------------------------------ */

describe('OD-05 — server environment validation', () => {
  it('applies the secure defaults: loopback bind, port 3000, mandatory keys, 60/10 limits', () => {
    const config = parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}` });
    expect(config.bindHost).toBe('127.0.0.1');
    expect(config.port).toBe(3000);
    expect(config.allowRemoteBind).toBe(false);
    expect(config.rateLimitVerifyPerMinute).toBe(60);
    expect(config.rateLimitAuthFailuresPerMinute).toBe(10);
    expect(config.logLevel).toBe('info');
    expect(config.apiKeys).toHaveLength(1);
  });

  it('fails startup when DESS_API_KEYS is absent or empty', () => {
    expect(() => parseServerEnvironment({})).toThrow(ServerConfigError);
    expect(() => parseServerEnvironment({})).toThrow(/DESS_API_KEYS/);
    expect(() => parseServerEnvironment({ DESS_API_KEYS: '   ' })).toThrow(/DESS_API_KEYS/);
  });

  it('rejects placeholder secrets even when long enough', () => {
    const placeholder = 'change-me-to-a-strong-random-secret'; // 35 bytes
    expect(() => parseApiKeys(`key-a:${placeholder}`)).toThrow(/placeholder/);
  });

  it('rejects short secrets, malformed pairs, bad identifiers and duplicates', () => {
    expect(() => parseApiKeys('key-a:short')).toThrow(/shorter than 32 bytes/);
    expect(() => parseApiKeys('no-secret-here')).toThrow(/malformed/);
    expect(() => parseApiKeys(`key-a:${KEY_A},key-a:${KEY_B}`)).toThrow(/more than once/);
    expect(() => parseApiKeys(`key-a:${KEY_A},key-b:${KEY_A}`)).toThrow(/identical secret/);
    expect(() => parseApiKeys(`bad.id!:${KEY_A}`)).toThrow(/invalid identifier/);
    expect(() => parseApiKeys(`key-a:${KEY_A} with space`)).toThrow(/whitespace/);
    expect(() => parseApiKeys(`key-a:${KEY_A},`)).toThrow(/empty key pair/);
  });

  it('retains only digests: parsed keys never contain the secret material', () => {
    const keys = parseApiKeys(`key-a:${KEY_A},key-b:${KEY_B}`);
    expect(keys.map((key) => key.id)).toEqual(['key-a', 'key-b']);
    expect(JSON.stringify(keys)).not.toContain(KEY_A);
    expect(JSON.stringify(keys)).not.toContain(KEY_B);
    expect(keys[0].secretDigest).toBeInstanceOf(Buffer);
    expect(keys[0].secretDigest.byteLength).toBe(32);
    /* Round trip through the timing-safe comparator. */
    expect(secretMatches(KEY_A, keys[0])).toBe(true);
    expect(secretMatches(KEY_B, keys[0])).toBe(false);
    expect(secretMatches('x', keys[0])).toBe(false); // unequal length — safe
    expect(secretMatches('x'.repeat(4096), keys[0])).toBe(false);
  });

  it('validates the port strictly', () => {
    expect(parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_PORT: '4000' }).port).toBe(4000);
    expect(() => parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_PORT: 'abc' })).toThrow(/DESS_PORT/);
    expect(() => parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_PORT: '0x10' })).toThrow(/DESS_PORT/);
    expect(() => parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_PORT: '65536' })).toThrow(/DESS_PORT/);
  });

  it('rejects non-loopback binds without explicit opt-in, and mentions the TLS proxy requirement', () => {
    for (const host of ['0.0.0.0', '::', '192.168.1.10']) {
      expect(() => parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_BIND_HOST: host })).toThrow(
        /DESS_ALLOW_REMOTE_BIND|TLS reverse proxy/,
      );
    }
  });

  it('accepts loopback forms and the strict remote-bind opt-in', () => {
    for (const host of ['127.0.0.1', '127.9.9.9', '::1', 'localhost']) {
      expect(parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_BIND_HOST: host }).bindHost).toBe(host);
    }
    const remote = parseServerEnvironment({
      DESS_API_KEYS: `key-a:${KEY_A}`,
      DESS_BIND_HOST: '0.0.0.0',
      DESS_ALLOW_REMOTE_BIND: 'true',
    });
    expect(remote.bindHost).toBe('0.0.0.0');
    expect(remote.allowRemoteBind).toBe(true);
    expect(() =>
      parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_ALLOW_REMOTE_BIND: 'yes' }),
    ).toThrow(/DESS_ALLOW_REMOTE_BIND/);
  });

  it('remote bind still fails without valid authentication (auth is always mandatory)', () => {
    expect(() =>
      parseServerEnvironment({ DESS_BIND_HOST: '0.0.0.0', DESS_ALLOW_REMOTE_BIND: 'true' }),
    ).toThrow(/DESS_API_KEYS/);
  });

  it('validates rate limits and log level', () => {
    expect(
      parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_RATE_LIMIT_VERIFY_PER_MINUTE: '5' })
        .rateLimitVerifyPerMinute,
    ).toBe(5);
    expect(() =>
      parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_RATE_LIMIT_VERIFY_PER_MINUTE: '0' }),
    ).toThrow(/DESS_RATE_LIMIT_VERIFY_PER_MINUTE/);
    expect(() =>
      parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_RATE_LIMIT_AUTH_FAILURES_PER_MINUTE: '-1' }),
    ).toThrow(/DESS_RATE_LIMIT_AUTH_FAILURES_PER_MINUTE/);
    expect(parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_LOG_LEVEL: 'debug' }).logLevel).toBe('debug');
    expect(() => parseServerEnvironment({ DESS_API_KEYS: `key-a:${KEY_A}`, DESS_LOG_LEVEL: 'verbose' })).toThrow(
      /DESS_LOG_LEVEL/,
    );
  });

  it('loads an existing .env file and tolerates a missing one (no dotenv dependency)', () => {
    const dir = makeTempDir('dess-envfile-');
    try {
      const originalCwd = process.cwd();
      writeFileSync(join(dir, '.env'), `DESS_PORT=5757\nDESS_API_KEYS=key-a:${KEY_A}\n`);
      process.chdir(dir);
      delete process.env.DESS_PORT;
      try {
        loadEnvironmentFile();
        expect(process.env.DESS_PORT).toBe('5757');
        expect(parseServerEnvironment(process.env).port).toBe(5757);
      } finally {
        process.chdir(originalCwd);
        delete process.env.DESS_PORT;
      }
      /* No .env in the original working directory → missing file is fine. */
      expect(() => loadEnvironmentFile()).not.toThrow();
    } finally {
      cleanupTempDir(dir);
    }
  });
});

/* ------------------------------------------------------------------ */
/* Authentication (directive §3, §10 auth)                             */
/* ------------------------------------------------------------------ */

describe('OD-05 — bearer authentication', () => {
  it('accepts a valid key and returns the success envelope', async () => {
    const handle = makeServer();
    const body = await verifyOk(handle, { email: 'person@example.test' });
    expect(body.status).toBe('verified');
    expect(body.accepted).toBe(true);
    expect(body.retryable).toBe(false);
  });

  it('rejects a missing, malformed, empty and unknown token with the uniform 401 envelope', async () => {
    const handle = makeServer();
    for (const token of [null, '', 'not-a-bearer-token', 'Bearer', `${KEY_A} ${KEY_B}`, `${KEY_B} ${KEY_A}`]) {
      const response = await postVerify(handle, { email: 'person@example.test' }, token);
      expect(response.statusCode).toBe(401);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
      expect(response.body.error.message).toBe('Missing or invalid API key.');
      expect(response.body.requestId).toMatch(/^[0-9a-f-]{36}$/);
      expectExactKeys(response.body, ['error', 'requestId']);
    }
  });

  it('supports multiple active keys simultaneously', async () => {
    const handle = makeServer();
    for (const key of [KEY_A, KEY_B]) {
      const response = await postVerify(handle, { email: `multi-${key.slice(-4)}@example.test` }, key);
      expect(response.statusCode).toBe(200);
    }
  });

  it('rotation: a newly configured key works while existing keys stay active', async () => {
    const rotatedEnv = `key-a:${KEY_A},rotated:${KEY_C}`;
    const handle = makeServer({ server: { apiKeys: parseApiKeys(rotatedEnv) } });
    expect((await postVerify(handle, { email: 'rotate-new@example.test' }, KEY_C)).statusCode).toBe(200);
    expect((await postVerify(handle, { email: 'rotate-old@example.test' }, KEY_A)).statusCode).toBe(200);
  });

  it('revocation: removing a key from configuration rejects it at the next startup', async () => {
    const first = makeServer(); // key-a + key-b active
    expect((await postVerify(first, { email: 'before@example.test' }, KEY_B)).statusCode).toBe(200);
    await first.close();
    openHandles.pop();

    const revoked = makeServer({ server: { apiKeys: parseApiKeys(`key-a:${KEY_A}`) } });
    const response = await postVerify(revoked, { email: 'after@example.test' }, KEY_B);
    expect(response.statusCode).toBe(401);
    /* The still-configured key keeps working. */
    expect((await postVerify(revoked, { email: 'after@example.test' }, KEY_A)).statusCode).toBe(200);
  });

  it('timing-safe comparison handles unequal-length tokens without throwing', async () => {
    const handle = makeServer();
    for (const token of ['a', 'a'.repeat(31), 'a'.repeat(33), 'a'.repeat(10_000)]) {
      const response = await postVerify(handle, { email: 'person@example.test' }, token);
      expect(response.statusCode).toBe(401);
    }
  });

  it('secrets and authorization headers never appear in logs or error responses', async () => {
    const capture = logCapture();
    const handle = makeServer({ capture });
    await postVerify(handle, { email: 'secret-log@example.test' }, KEY_A);
    await postVerify(handle, { email: 'secret-log@example.test' }, 'wrong-key-value-0123456789abcdef');
    await postVerify(handle, { email: 'secret-log@example.test' }, null);
    const text = capture.text().toLowerCase();
    expect(text).not.toContain(KEY_A.toLowerCase());
    expect(text).not.toContain('wrong-key-value');
    expect(text).not.toContain('authorization');
    expect(text).not.toContain('bearer ');
    /* Error responses never echo secrets either. */
    const denied = await postVerify(handle, { email: 'x@example.test' }, KEY_B);
    expect(denied.rawBody).not.toContain(KEY_A);
    expect(denied.rawBody).not.toContain(KEY_B);
  });

  it('failed authentication never generates verification observations', async () => {
    const handle = makeServer();
    const before = { domain: velocityRows('domain'), mxip: velocityRows('mxip') };
    for (let index = 0; index < 3; index += 1) {
      await postVerify(handle, { email: `attacker${index}@example.test` }, 'not-the-key-0123456789abcdefghij');
    }
    expect(velocityRows('domain')).toBe(before.domain);
    expect(velocityRows('mxip')).toBe(before.mxip);
  });
});

/* ------------------------------------------------------------------ */
/* HTTP surface + input handling (directive §4, §5)                    */
/* ------------------------------------------------------------------ */

describe('OD-05 — minimal HTTP surface and input handling', () => {
  it('rejects invalid JSON, empty bodies and non-object payloads with 400', async () => {
    const handle = makeServer();
    for (const payload of ['not-json', '', 'null', '"a string"', '[1,2]', '123']) {
      const response = await postVerify(handle, payload);
      expect(response.statusCode).toBe(400);
      expect(response.body.error.code).toBe('INVALID_REQUEST');
      expect(response.body.error.message).not.toMatch(/SyntaxError|position|column/); // no parser internals
    }
  });

  it('rejects unexpected, missing and wrongly-typed fields', async () => {
    const handle = makeServer();
    for (const payload of [{ email: 'a@example.test', extra: true }, {}, { EMAIL: 'a@example.test' }, { email: 5 }, { email: null }]) {
      const response = await postVerify(handle, payload);
      expect(response.statusCode).toBe(400);
      expect(response.body.error.code).toBe('INVALID_REQUEST');
    }
  });

  it('rejects over-length email strings before the runtime runs', async () => {
    const handle = makeServer();
    const response = await postVerify(handle, { email: `${'a'.repeat(260)}@example.test` });
    expect(response.statusCode).toBe(400);
    expect(velocityRows('domain')).toBe(0);
  });

  it('rejects emails the canonical normalizer rejects (no separate validation logic)', async () => {
    const handle = makeServer();
    const response = await postVerify(handle, { email: 'not-an-email' });
    expect(response.statusCode).toBe(400);
    expect(response.body.error.code).toBe('INVALID_REQUEST');
    expect(response.body.error.message).toBe('The email address is not valid.');
  });

  it('rejects oversized bodies with 413 and never parses them', async () => {
    const handle = makeServer();
    const response = await postVerify(handle, `{"email":"${'x'.repeat(5000)}"}`);
    expect(response.statusCode).toBe(413);
    expect(response.body.error.code).toBe('PAYLOAD_TOO_LARGE');
    expect(response.body.error.message).toContain('4096');
  });

  it('requires JSON content type (415), including missing content type', async () => {
    const handle = makeServer();
    const textPlain = await handle.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: makeHeaders(KEY_A, { 'content-type': 'text/plain' }),
      payload: JSON.stringify({ email: 'a@example.test' }),
    });
    expect(textPlain.statusCode).toBe(415);
    expect(textPlain.json().error.code).toBe('UNSUPPORTED_MEDIA_TYPE');
    const noType = await handle.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: { authorization: `Bearer ${KEY_A}` },
      payload: JSON.stringify({ email: 'a@example.test' }),
    });
    expect(noType.statusCode).toBe(415);
  });

  it('rejects unsupported methods with a uniform 404 (no route enumeration)', async () => {
    const handle = makeServer();
    for (const [method, url] of [
      ['GET', '/v1/verify'],
      ['PUT', '/v1/verify'],
      ['DELETE', '/v1/verify'],
      ['OPTIONS', '/v1/verify'],
      ['POST', '/health/live'],
      ['DELETE', '/health/ready'],
      ['GET', '/nope'],
      ['GET', '/v1/admin/block'],
      ['POST', '/v1/admin/allow'],
      ['GET', '/admin'],
      ['GET', '/debug'],
    ] as const) {
      const response = await get(handle, url, method);
      expect(response.statusCode).toBe(404);
      expect(response.json().error.code).toBe('NOT_FOUND');
      expect(response.json().error.message).toBe('Not found.');
    }
  });

  it('health/live returns exactly the minimal body and no internals', async () => {
    const handle = makeServer();
    const response = await get(handle, '/health/live');
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ status: 'live' });
  });

  it('health/ready reports not-ready before start and ready after successful initialization', async () => {
    const handle = makeServer();
    const before = await get(handle, '/health/ready');
    expect(before.statusCode).toBe(503);
    expect(before.json()).toEqual({ status: 'not_ready' });

    await handle.start();
    const after = await get(handle, '/health/ready');
    expect(after.statusCode).toBe(200);
    expect(after.json()).toEqual({ status: 'ready' });
    expect(handle.isReady()).toBe(true);
  });

  it('every response carries x-request-id and the security headers; request id is server-generated', async () => {
    const handle = makeServer();
    const ok = await postVerify(handle, { email: 'person@example.test' });
    expect(ok.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
    expect(ok.body.requestId).toBe(ok.headers['x-request-id']);
    const notFound = await get(handle, '/nope');
    expect(notFound.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
    for (const response of [ok, notFound]) {
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['cache-control']).toBe('no-store');
      expect(response.headers['referrer-policy']).toBe('no-referrer');
    }
    /* Client-supplied ids are ignored (requestIdHeader: false). */
    const spoofed = await handle.app.inject({
      method: 'GET',
      url: '/health/live',
      headers: { 'x-request-id': 'client-chosen-id' },
    });
    expect(spoofed.headers['x-request-id']).not.toBe('client-chosen-id');
  });
});

/* ------------------------------------------------------------------ */
/* Public response contract (directive §4, §5)                         */
/* ------------------------------------------------------------------ */

describe('OD-05 — safe public response contract', () => {
  it('VERIFIED → 200 accepted with exactly the public fields (no internal evidence)', async () => {
    const handle = makeServer();
    const body = await verifyOk(handle, { email: 'person@example.test' });
    expectExactKeys(body, ['status', 'accepted', 'retryable', 'message', 'requestId']);
    expect(body.status).toBe('verified');
    expect(body.accepted).toBe(true);
    expect(body.retryable).toBe(false);
    const raw = JSON.stringify(body);
    for (const forbidden of ['score', 'signal', 'threshold', 'reason', 'dns', 'asn', 'mx', 'restriction', 'velocity', 'provenance', 'diagnostic']) {
      expect(raw.toLowerCase()).not.toContain(forbidden);
    }
  });

  it('operator-blocked domains → 200 generic not_accepted (accepted false)', async () => {
    const handle = makeServer();
    handle.shield.addCustomBlock('blocked-listed.test');
    const body = await verifyOk(handle, { email: 'victim@blocked-listed.test' });
    expectExactKeys(body, ['status', 'accepted', 'retryable', 'message', 'requestId']);
    expect(body.status).toBe('not_accepted');
    expect(body.accepted).toBe(false);
    expect(body.retryable).toBe(false);
    expect(body.retryAfterSeconds).toBeUndefined();
    expect(body.message).toBe('The email address is not accepted.');
  });

  it('operator-allowed domains → 200 verified through the canonical hot path', async () => {
    const handle = makeServer();
    handle.shield.addCustomAllow('trusted-partner.test');
    const body = await verifyOk(handle, { email: 'someone@trusted-partner.test' });
    expect(body.status).toBe('verified');
    expect(body.accepted).toBe(true);
  });

  it('CONFIRMED_DISPOSABLE collapses into the generic not_accepted (no source or evidence exposure)', async () => {
    const handle = makeServer({
      shieldConfig: {
        disposableRegistry: {
          getDisposableClassification: (domain: string) => ({
            sourceId: 'unit-test-source',
            classification: 'disposable' as const,
            observedAt: Date.now(),
          }),
        },
      },
    });
    const body = await verifyOk(handle, { email: 'burner@some-disposable.test' });
    expect(body.status).toBe('not_accepted');
    expect(body.accepted).toBe(false);
    expect(body.retryable).toBe(false);
    const raw = JSON.stringify(body);
    expect(raw).not.toContain('unit-test-source');
    expect(raw).not.toContain('CONFIRMED');
    expect(raw).not.toContain('SOURCE');
    /* Indistinguishable from any other rejection. */
    expect(body.message).toBe('The email address is not accepted.');
  });

  it('UNCERTAIN → 503 retryable temporary unavailability, never a rejection, no invented Retry-After', async () => {
    const handle = makeServer({ shieldConfig: { dnsIntel: unavailableDnsFake } });
    const response = await postVerify(handle, { email: 'someone@unresolvable.test' });
    expect(response.statusCode).toBe(503);
    expectExactKeys(response.body, ['status', 'accepted', 'retryable', 'message', 'requestId']);
    expect(response.body.status).toBe('temporarily_unavailable');
    expect(response.body.accepted).toBe(false);
    expect(response.body.retryable).toBe(true);
    expect(response.body.retryAfterSeconds).toBeUndefined();
    expect(response.headers['retry-after']).toBeUndefined();
  });

  it('temporary restriction → 200 temporarily_restricted with a reliable Retry-After (velocity end-to-end)', async () => {
    const handle = makeServer();
    /* 30 distinct farm addresses + 70 across 19 other domains = 100 on the
     * shared MX IP; the 101st (a new farm address) sees BOTH velocity spikes
     * (+60) ⇒ 80 ⇒ investigation ⇒ SUSPICIOUS with a persisted exact-email
     * restriction. All through the REAL canonical runtime. */
    for (let index = 1; index <= 30; index += 1) {
      await verifyOk(handle, { email: farmEmail(index) });
    }
    for (const email of otherEmails()) {
      await verifyOk(handle, { email });
    }
    const body = await verifyOk(handle, { email: farmEmail(31) });
    expect(body.status).toBe('temporarily_restricted');
    expect(body.accepted).toBe(false);
    expect(body.retryable).toBe(false);
    expect(typeof body.retryAfterSeconds).toBe('number');
    /* The 14-day dynamic duration (final score 80 tier) minus elapsed ms. */
    expect(body.retryAfterSeconds).toBeGreaterThan(1_209_000);
    expect(body.retryAfterSeconds).toBeLessThanOrEqual(1_209_600);
    expectExactKeys(body, ['status', 'accepted', 'retryable', 'message', 'retryAfterSeconds', 'requestId']);
    const restricted = JSON.stringify(body);
    expect(restricted).not.toContain('expiresAt');
    expect(restricted).not.toContain('duration');
    expect(restricted).not.toContain('scope');
    expect(restricted).not.toContain('subjectHash');
    expect(restricted).not.toContain('corroboration');
    /* The Retry-After header mirrors the body value. */
    const response = await postVerify(handle, { email: farmEmail(31) });
    expect(response.headers['retry-after']).toBe(String(body.retryAfterSeconds) || undefined);
  }, 30_000);

  it('the restriction hot path (repeat subject) also reports temporarily_restricted safely', async () => {
    const handle = makeServer();
    for (let index = 1; index <= 30; index += 1) {
      await verifyOk(handle, { email: farmEmail(index) });
    }
    for (const email of otherEmails()) {
      await verifyOk(handle, { email });
    }
    await verifyOk(handle, { email: farmEmail(31) }); // creates the restriction
    const hot = await postVerify(handle, { email: farmEmail(31) }); // hot-path short-circuit
    expect(hot.statusCode).toBe(200);
    expect(hot.body.status).toBe('temporarily_restricted');
    expect(typeof hot.body.retryAfterSeconds).toBe('number');
    expect(hot.body.retryAfterSeconds).toBeGreaterThan(1_209_000);
    const raw = JSON.stringify(hot.body);
    expect(raw).not.toContain('subjectHash');
    expect(raw).not.toContain('reasonCodes');
    expect(raw).not.toContain('riskScore');
  }, 30_000);

  it('SUSPICIOUS without a persisted restriction is reported as plain not_accepted (actual state)', async () => {
    const handle = makeServer();
    for (let index = 1; index <= 30; index += 1) {
      await verifyOk(handle, { email: farmEmail(index) });
    }
    for (const email of otherEmails()) {
      await verifyOk(handle, { email });
    }
    /* Sabotage restriction persistence → the threshold is reached but NO
     * actual restriction exists; the public answer must be not_accepted. */
    const store = handle.shield.components.localStore as { createTemporaryRestriction: unknown };
    const original = store.createTemporaryRestriction;
    store.createTemporaryRestriction = () => {
      throw new Error('simulated persistence failure');
    };
    const response = await postVerify(handle, { email: farmEmail(31) });
    store.createTemporaryRestriction = original;
    expect(response.statusCode).toBe(200);
    expect(response.body.status).toBe('not_accepted');
    expect(response.body.accepted).toBe(false);
    expect(response.body.retryAfterSeconds).toBeUndefined();
    expect(JSON.stringify(response.body)).not.toContain('persistence');
  }, 30_000);

  it('unexpected internal failures return a fixed 500 envelope, never stack traces or DB errors', async () => {
    const handle = makeServer();
    /* Sabotage the velocity provider's underlying store read so the pipeline
     * degrades — but sabotage the AUDIT write path with a non-Error to force
     * a genuinely unexpected failure inside the handler. */
    const shield = handle.shield as unknown as { verify: (email: string) => Promise<unknown> };
    shield.verify = () => {
      throw new Error('SimulatedDbError: near "syntax": table broken (SQLITE_CORRUPT)');
    };
    const response = await postVerify(handle, { email: 'person@example.test' });
    expect(response.statusCode).toBe(500);
    expect(response.body.error.code).toBe('INTERNAL_ERROR');
    expect(response.body.error.message).toBe('An unexpected error occurred.');
    expect(response.rawBody).not.toContain('SQLITE');
    expect(response.rawBody).not.toContain('SimulatedDbError');
    expect(response.rawBody).not.toContain('stack');
  });

  it('shutdown racing an in-flight verification surfaces a safe 503', async () => {
    const handle = makeServer();
    const shield = handle.shield as unknown as {
      verify: (email: string) => Promise<unknown>;
      close: () => void;
    };
    /* Synchronize on the moment the pipeline call actually starts, then
     * simulate the runtime being torn down under the in-flight request. */
    let startedResolve!: () => void;
    const started = new Promise<void>((resolve) => {
      startedResolve = resolve;
    });
    let rejectInFlight!: (error: Error) => void;
    shield.verify = () =>
      new Promise((_resolve, reject) => {
        startedResolve();
        rejectInFlight = reject;
      });
    const pending = postVerify(handle, { email: 'person@example.test' });
    await started; // the request has reached the verification pipeline
    handle.close(); // do NOT await: shutdown begins while the request is in-flight
    rejectInFlight(new Error('runtime closed during verification'));
    const response = await pending;
    expect(response.statusCode).toBe(503);
    expect(response.body.error.code).toBe('SERVICE_UNAVAILABLE');
    expect(response.body.error.message).toBe('Verification could not complete. Try again shortly.');
    await handle.close();
  });
});

/* ------------------------------------------------------------------ */
/* Rate limiting (directive §6)                                        */
/* ------------------------------------------------------------------ */

describe('OD-05 — rate limiting and abuse prevention', () => {
  it('per-key fixed windows: exceeding the limit returns 429 + Retry-After; other keys unaffected', async () => {
    const handle = makeServer({ server: { rateLimitVerifyPerMinute: 2 } });
    expect((await postVerify(handle, { email: 'one@example.test' })).statusCode).toBe(200);
    expect((await postVerify(handle, { email: 'two@example.test' })).statusCode).toBe(200);
    const limited = await postVerify(handle, { email: 'three@example.test' });
    expect(limited.statusCode).toBe(429);
    expect(limited.body.error.code).toBe('RATE_LIMITED');
    expect(Number(limited.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(limited.body.error.message).toBe('Too many requests. Try again later.');
    /* Key-b has its own bucket. */
    expect((await postVerify(handle, { email: 'four@example.test' }, KEY_B)).statusCode).toBe(200);
  });

  it('rate-limited requests never reach the verification pipeline', async () => {
    const handle = makeServer({ server: { rateLimitVerifyPerMinute: 1 } });
    expect((await postVerify(handle, { email: farmEmail(1) })).statusCode).toBe(200);
    const before = { domain: velocityRows('domain'), mxip: velocityRows('mxip') };
    const limited = await postVerify(handle, { email: farmEmail(2) });
    expect(limited.statusCode).toBe(429);
    expect(velocityRows('domain')).toBe(before.domain);
    expect(velocityRows('mxip')).toBe(before.mxip);
    expect(verificationLogCount()).toBe(1); // only the admitted request
  });

  it('authentication brute-force limits are keyed by the ACTUAL socket address; X-Forwarded-For is ignored', async () => {
    const handle = makeServer({ server: { rateLimitAuthFailuresPerMinute: 2 } });
    /* Two failures from the same socket fill the bucket. */
    expect((await postVerify(handle, { email: 'a@example.test' }, 'bad-token-0123456789abcdefgh')).statusCode).toBe(401);
    expect((await postVerify(handle, { email: 'b@example.test' }, 'bad-token-9876543210abcdefgh')).statusCode).toBe(401);
    /* Spoofed forwarded headers must NOT create fresh buckets. */
    const spoofed = await postVerify(
      handle,
      { email: 'c@example.test' },
      'bad-token-11223344556677889900aabb',
      { 'x-forwarded-for': '203.0.113.77', 'x-real-ip': '203.0.113.77' },
    );
    expect(spoofed.statusCode).toBe(429); // same socket bucket, not a 401
    expect(spoofed.body.error.code).toBe('RATE_LIMITED');
    /* Valid authentication is unaffected by the failed-auth bucket. */
    expect((await postVerify(handle, { email: 'd@example.test' }, KEY_A)).statusCode).toBe(200);
  });

  it('unauthenticated brute-force never generates verification observations', async () => {
    const handle = makeServer({ server: { rateLimitAuthFailuresPerMinute: 100 } });
    const before = { domain: velocityRows('domain'), mxip: velocityRows('mxip') };
    for (let index = 0; index < 5; index += 1) {
      await postVerify(handle, { email: `brute${index}@example.test` }, `brute-token-${index}-0123456789abcdefgh`);
    }
    expect(velocityRows('domain')).toBe(before.domain);
    expect(velocityRows('mxip')).toBe(before.mxip);
  });

  it('the limiter never modifies verification results (identical verdicts before/after limiting)', async () => {
    const handle = makeServer({ server: { rateLimitVerifyPerMinute: 1 } });
    const first = await verifyOk(handle, { email: farmEmail(1) });
    await postVerify(handle, { email: farmEmail(2) }); // 429
    /* The runtime answer for the SAME subject is unchanged by limiter traffic. */
    const runtimeResult = handle.shield.components.pipeline
      ? await (handle.shield as unknown as { verify: (email: string) => Promise<{ riskScore: number; outcome: string | null }> }).verify(farmEmail(1))
      : null;
    expect(runtimeResult?.riskScore).toBe(20);
    expect(runtimeResult?.outcome).toBe('VERIFIED');
    void first;
  });

  it('FixedWindowRateLimiter: windows roll, entries expire, state stays bounded', () => {
    let now = 0;
    const limiter = new FixedWindowRateLimiter({ windowMs: 1_000, max: 2, maxEntries: 3, now: () => now });
    expect(limiter.take('a')).toEqual({ allowed: true, retryAfterSeconds: 0 });
    expect(limiter.take('a')).toEqual({ allowed: true, retryAfterSeconds: 0 });
    const blocked = limiter.take('a');
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThanOrEqual(1); // until the window rolls
    /* Window rolls: the key gets a fresh budget. */
    now = 1_500;
    expect(limiter.take('a').allowed).toBe(true);
    /* Expiry: old entries are swept on the next window boundary. */
    now = 3_000;
    limiter.take('b');
    expect(limiter.size()).toBe(1); // 'a' was taken at 1500, b at 3000 → both live
    now = 5_500;
    limiter.take('c');
    expect(limiter.size()).toBeLessThanOrEqual(3); // bounded; expired entries gone
    /* Hard bound: a burst of distinct keys can never exceed maxEntries. */
    for (let index = 0; index < 20; index += 1) {
      limiter.take(`burst-${index}`);
    }
    expect(limiter.size()).toBeLessThanOrEqual(3);
  });

  it('the limiter is synchronous (no concurrent-request race in a single process)', () => {
    let now = 0;
    const limiter = new FixedWindowRateLimiter({ windowMs: 1_000, max: 3, now: () => now });
    const decisions = Array.from({ length: 5 }, () => limiter.take('same-key'));
    expect(decisions.filter((decision) => decision.allowed)).toHaveLength(3);
    expect(decisions[3].allowed).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* Canonical runtime integration (directive §8)                        */
/* ------------------------------------------------------------------ */

describe('OD-05 — canonical runtime integration', () => {
  it('exactly ONE canonical EmailShield: velocity provider active over the shared store', () => {
    const handle = makeServer();
    const components = handle.shield.components;
    expect(components.velocityProvider.localStore).toBe(components.localStore); // no second store
    expect(components.localStore.databasePath).toBe(join(tempDir, TEST_DB));
    expect(components.pipeline).toBeDefined();
    expect(handle.shield.startupDiagnostics.velocityProviderWired).toBe(true);
    expect(handle.shield.startupDiagnostics.smtpEnabled).toBe(false);
  });

  it('the server forwards ShieldConfig (velocity provider, runtime config) unchanged', () => {
    const handle = makeServer({ shieldConfig: { silentLogs: true, dnsTimeoutMs: 123 } });
    expect(handle.shield.startupDiagnostics.velocityProviderWired).toBe(true);
    expect(handle.shield.startupDiagnostics.runtimeReady).toBe(true);
  });

  it('factory rejects invalid runtime configuration before any server exists', () => {
    expect(() =>
      createVerificationServer({
        server: testServerConfig(),
        shieldConfig: { dbPath: join(tempDir, 'bad-smtp.sqlite'), enableSmtpProbe: true }, // HELO required
      }),
    ).toThrow(/smtpHeloDomain/);
    expect(() => createVerificationServer({ server: testServerConfig({ apiKeys: [] }) })).toThrow(
      /at least one API key/,
    );
  });

  it('startup failure (port already in use) prevents readiness and cleans up the runtime', async () => {
    const first = makeServer();
    await first.start();
    const usedPort = (first.app.server.address() as { port: number }).port;

    const second = makeServer({ server: { port: usedPort } });
    await expect(second.start()).rejects.toThrow();
    expect(second.isReady()).toBe(false);
    expect(second.isShuttingDown()).toBe(true);
    expect(second.shield.startupDiagnostics.runtimeReady).toBe(false); // partial startup cleaned up
    /* The first server is untouched and still serves. */
    const stillUp = await get(first, '/health/ready');
    expect(stillUp.statusCode).toBe(200);
  });

  it('the library/factory never listens by itself: verify is unreachable until start()', async () => {
    const handle = makeServer({ server: { port: 3000 } });
    expect(handle.isReady()).toBe(false);
    /* Before start(), the health endpoint already reports not-ready and no
     * socket exists — a real connection to the configured port is refused. */
    const ready = await get(handle, '/health/ready');
    expect(ready.statusCode).toBe(503);
    const refused = await fetch('http://127.0.0.1:3000/health/live').then(
      () => 'unexpectedly connected',
      (error: Error) => error.message,
    );
    expect(String(refused)).toMatch(/fetch failed|ECONNREFUSED/i);
  });
});

/* ------------------------------------------------------------------ */
/* Lifecycle and shutdown (directive §8)                               */
/* ------------------------------------------------------------------ */

describe('OD-05 — lifecycle and shutdown', () => {
  async function realRequest(port: number, path: string, method = 'GET', body?: string): Promise<{ status: number; text: string }> {
    const response = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: body === undefined ? { authorization: `Bearer ${KEY_A}` } : { authorization: `Bearer ${KEY_A}`, 'content-type': 'application/json' },
      body,
    });
    return { status: response.status, text: await response.text() };
  }

  function realPort(handle: VerificationServerHandle): number {
    return (handle.app.server.address() as { port: number }).port;
  }

  it('graceful shutdown: serves, then refuses connections and never runs verification again', async () => {
    const handle = makeServer();
    await handle.start();
    const port = realPort(handle);
    const live = await realRequest(port, '/health/live');
    expect(live.status).toBe(200);

    await handle.close();
    expect(handle.isShuttingDown()).toBe(true);
    expect(handle.isReady()).toBe(false);
    expect(handle.shield.startupDiagnostics.runtimeReady).toBe(false);

    const refused = await realRequest(port, '/v1/verify', 'POST', JSON.stringify({ email: 'a@example.test' })).then(
      (result) => `unexpectedly answered: ${result.status}`,
      (error: Error) => error.message,
    );
    expect(String(refused)).toMatch(/fetch failed|ECONNREFUSED/i); // post-shutdown: nothing executes
  });

  it('the shutting-down guard rejects requests accepted during close with a safe 503', async () => {
    const handle = makeServer();
    await handle.start();
    const port = realPort(handle);
    /* Hold close() in the 'closing' state so a real request can arrive. */
    const originalClose = handle.app.close.bind(handle.app);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    (handle.app as { close: () => Promise<void> }).close = () => gate.then(() => originalClose());
    const closing = handle.close();
    const during = await realRequest(port, '/v1/verify', 'POST', JSON.stringify({ email: 'a@example.test' }));
    expect(during.status).toBe(503);
    expect(JSON.parse(during.text).error.code).toBe('SERVICE_UNAVAILABLE');
    /* Health stays honest: no longer ready while shutting down. */
    const readyDuring = await realRequest(port, '/health/ready');
    expect(readyDuring.status).toBe(503);
    release();
    await closing;
    (handle.app as { close: () => Promise<void> }).close = originalClose;
    expect(handle.shield.startupDiagnostics.runtimeReady).toBe(false);
  });

  it('close() is idempotent and the runtime closes exactly once', async () => {
    const handle = makeServer();
    await handle.start();
    await handle.close();
    await handle.close();
    await handle.close();
    expect(handle.isShuttingDown()).toBe(true);
    /* Post-close verify() rejects (the runtime's own typed shutdown error). */
    await expect(handle.shield.verify('a@example.test')).rejects.toThrow(/shut down/);
  });

  it('close() before start() releases the composed runtime without listening', async () => {
    const handle = makeServer();
    await handle.close();
    expect(handle.isShuttingDown()).toBe(true);
    expect(handle.shield.startupDiagnostics.runtimeReady).toBe(false);
    /* The store is closed: opening a fresh runtime against the same db works. */
    const handle2 = makeServer();
    expect(handle2.shield.startupDiagnostics.databaseReady).toBe(true);
  });

  it('repeated server create/close cycles install no process listeners and leak no handles', async () => {
    const signalCount = (): number =>
      ['SIGTERM', 'SIGINT', 'SIGHUP'].reduce((total, signal) => total + process.listenerCount(signal as never), 0);
    const before = signalCount();
    for (let cycle = 0; cycle < 3; cycle += 1) {
      const handle = makeServer();
      await handle.start();
      await handle.close();
    }
    expect(signalCount()).toBe(before); // only the test runner's own listeners
  });
});

/* ------------------------------------------------------------------ */
/* Privacy and security posture (directive §7, §10 security)           */
/* ------------------------------------------------------------------ */

describe('OD-05 — privacy, logging and security posture', () => {
  it('no email address is ever logged (local part, domain or full address)', async () => {
    const capture = logCapture();
    const handle = makeServer({ capture });
    await verifyOk(handle, { email: 'jane.doe+promo@customer-corp.example.test' });
    await postVerify(handle, { email: 'not-an-email' });
    await postVerify(handle, { email: 'a@example.test' }, 'wrong-token-0123456789abcdefghij');
    const text = capture.text();
    expect(text).not.toContain('jane.doe');
    expect(text).not.toContain('customer-corp');
    expect(text).not.toContain('promo');
    expect(text).not.toContain('@');
  });

  it('request and response bodies are never logged', async () => {
    const capture = logCapture();
    const handle = makeServer({ capture });
    await verifyOk(handle, { email: 'body-leak@example.test' });
    await postVerify(handle, 'garbage-body-{{');
    const text = capture.text();
    expect(text).not.toContain('body-leak');
    expect(text).not.toContain('garbage-body');
  });

  it('no CORS: preflight is 404 and no access-control headers are ever emitted', async () => {
    const handle = makeServer();
    const preflight = await get(handle, '/v1/verify', 'OPTIONS');
    expect(preflight.statusCode).toBe(404);
    expect(preflight.headers['access-control-allow-origin']).toBeUndefined();
    const origin = await postVerify(handle, { email: 'person@example.test' }, KEY_A, {
      origin: 'https://attacker.example',
    });
    expect(origin.statusCode).toBe(200);
    expect(origin.headers['access-control-allow-origin']).toBeUndefined();
    expect(origin.headers['access-control-allow-methods']).toBeUndefined();
    expect(origin.headers['access-control-allow-headers']).toBeUndefined();
    expect(origin.rawBody).not.toContain('attacker.example'); // no Origin reflection
  });

  it('no cookies or session state on any response', async () => {
    const handle = makeServer();
    const responses = [
      await get(handle, '/health/live'),
      await get(handle, '/health/ready'),
      await postVerify(handle, { email: 'person@example.test' }),
      await get(handle, '/nope'),
    ];
    for (const response of responses) {
      expect(response.headers['set-cookie']).toBeUndefined();
    }
  });

  it('no public administration or debug route exists anywhere', async () => {
    const handle = makeServer();
    for (const url of [
      '/v1/admin/block',
      '/v1/admin/allow',
      '/v1/admin/keys',
      '/admin',
      '/admin/keys',
      '/debug',
      '/metrics',
      '/config',
      '/state',
    ]) {
      for (const method of ['GET', 'POST'] as const) {
        const response = await get(handle, url, method);
        expect(response.statusCode).toBe(404);
      }
    }
  });

  it('health endpoints disclose no configuration, paths or diagnostics', async () => {
    const handle = makeServer();
    for (const url of ['/health/live', '/health/ready']) {
      const response = await get(handle, url);
      const raw = response.body;
      expect(raw).not.toContain(tempDir);
      expect(raw).not.toContain('.sqlite');
      expect(raw).not.toContain('mmdb');
      expect(raw).not.toContain('threshold');
      expect(raw).not.toContain('velocity');
    }
  });

  it('key identifiers may appear in logs (non-secret by design); secrets never do', async () => {
    const capture = logCapture();
    const handle = makeServer({ capture });
    await verifyOk(handle, { email: 'keyid-log@example.test' });
    const text = capture.text();
    expect(text).toContain('key-a'); // the non-secret identifier is loggable
    expect(text).not.toContain(KEY_A);
    expect(text).not.toContain(KEY_B);
  });
});

/* ------------------------------------------------------------------ */
/* Small helpers used above                                            */
/* ------------------------------------------------------------------ */

function verificationLogCount(): number {
  const db = inspectDatabase(join(tempDir, TEST_DB));
  try {
    return (db.prepare('SELECT COUNT(*) AS n FROM verification_logs').get() as { n: number }).n;
  } finally {
    db.close();
  }
}
