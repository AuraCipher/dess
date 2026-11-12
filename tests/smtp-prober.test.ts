/**
 * [DESS] smtp-prober test suite (Phase 5D).
 *
 * Fully local and offline: protocol tests run against a FAKE SMTP server on
 * an ephemeral 127.0.0.1 port (real TCP sockets, scripted replies); failure
 * injection (refused/timeout/double-error) uses a deterministic FakeSocket
 * through the prober's socketFactory seam. NO public mail server, no
 * outbound port 25, no Internet access, no real DNS.
 *
 * Sections (phase directive §8):
 *   A. Configuration & opt-in behavior
 *   B. SMTP protocol state machine & parsing
 *   C. Critical safety guarantees (zero-DATA, one random recipient,
 *      no actual mailbox, no post-QUIT commands)
 *   D. Process-lifetime circuit breaker (EX-12)
 *   E. Regression — the pre-existing suites keep passing (run via npm test).
 *
 * Breaker tests use ISOLATED breaker instances injected via the `breaker`
 * option — the process-wide shared breaker is never mutated here.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import {
  SMTP_BREAKER_THRESHOLD,
  SMTP_PORT,
  SmtpProber,
  createCircuitBreaker,
  defaultSocketFactory,
  getSharedCircuitBreaker,
  sanitizeReplyText,
  validateHeloDomain,
  validateMxHost,
  validateProbeDomain,
  type SmtpCircuitBreaker,
  type SmtpProberOptions,
  type SmtpProbeResult,
  type SmtpSocketFactory,
  type SmtpSocketLike,
} from '../src/core/engine/smtp-prober';

/* ------------------------------------------------------------------ */
/* Shared fixtures                                                     */
/* ------------------------------------------------------------------ */

const HELO = 'mail.probe-test.invalid';
const DOMAIN = 'example.test';

function makeProber(overrides: Partial<SmtpProberOptions> = {}): SmtpProber {
  return new SmtpProber({
    enableSmtpProbe: true,
    smtpHeloDomain: HELO,
    smtpTimeoutMs: 250,
    breaker: createCircuitBreaker(), // every test gets an isolated breaker
    ...overrides,
  });
}

function socketError(code: string): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(code);
  err.code = code;
  err.errno = code;
  return err;
}

/* ------------------------------------------------------------------ */
/* Fake SMTP server (real localhost TCP, ephemeral port)               */
/* ------------------------------------------------------------------ */

/** Replies per received command line. `reply()` writes raw CRLF text. */
type LineScript = (line: string, reply: (text: string) => void, socket: net.Socket) => void;

interface ServerHandle {
  port: number;
  /** Every line received from the client, across all sessions, in order. */
  received: string[];
  sessions: number;
  /** Client sockets that fully closed (prober cleanup evidence). */
  clientCloses: number;
  close(): Promise<void>;
}

const DEFAULT_SCRIPT: LineScript = (line, reply) => {
  if (line.startsWith('EHLO')) reply('250-fake.test greets you\r\n250-SIZE 1048576\r\n250 OK\r\n');
  else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
  else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
  else if (line === 'QUIT') reply('221 bye\r\n');
};

async function startFakeSmtp(options: {
  /** Sent immediately on connect; null = stay silent. */
  greeting?: string | null;
  script?: LineScript;
  onConnection?: (socket: net.Socket) => void;
} = {}): Promise<ServerHandle> {
  const script = options.script ?? DEFAULT_SCRIPT;
  const received: string[] = [];
  let sessions = 0;
  let clientCloses = 0;
  const server = net.createServer((socket) => {
    sessions += 1;
    socket.on('close', () => {
      clientCloses += 1;
    });
    const greeting = options.greeting === undefined ? '220 fake.test ESMTP ready\r\n' : options.greeting;
    if (greeting !== null) socket.write(greeting);
    options.onConnection?.(socket);
    let buffer = '';
    // Post-end writes (a client racing past the hang-up) are dropped, and
    // stream errors are swallowed — the fake server must never crash a test.
    socket.on('error', () => undefined);
    socket.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('binary');
      let lineEnd = buffer.indexOf('\n');
      while (lineEnd >= 0) {
        const line = buffer.slice(0, lineEnd).replace(/\r$/, '');
        buffer = buffer.slice(lineEnd + 1);
        lineEnd = buffer.indexOf('\n');
        received.push(line);
        script(line, (text) => {
          if (!socket.writableEnded) socket.write(text); // writes after end() are dropped
        }, socket);
      }
    });
  });
  const port = await new Promise<number>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port));
  });
  return {
    port,
    received,
    get sessions() {
      return sessions;
    },
    get clientCloses() {
      return clientCloses;
    },
    close: () => {
      server.closeAllConnections?.();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/* ------------------------------------------------------------------ */
/* Fake sockets (failure injection via socketFactory)                  */
/* ------------------------------------------------------------------ */

class FakeSocket extends EventEmitter implements SmtpSocketLike {
  destroyed = false;
  written: string[] = [];

  constructor(behavior?: (socket: FakeSocket) => void) {
    super();
    if (behavior) queueMicrotask(() => behavior(this));
  }

  write(data: string, callback?: (err: Error | null | undefined) => void): boolean {
    this.written.push(data);
    if (callback) queueMicrotask(() => callback(null));
    return true;
  }

  end(data?: string, callback?: () => void): this {
    if (data !== undefined) this.written.push(data);
    if (callback) callback(); // fake flush confirmation
    return this.destroy();
  }

  destroy(): this {
    if (this.destroyed) return this;
    this.destroyed = true;
    this.emit('close');
    return this;
  }
}

function fakeSocketFactory(make: () => FakeSocket): { factory: SmtpSocketFactory; sockets: FakeSocket[] } {
  const sockets: FakeSocket[] = [];
  const factory: SmtpSocketFactory = () => {
    const socket = make();
    sockets.push(socket);
    return socket;
  };
  return { factory, sockets };
}

const refusedSocket = (): FakeSocket =>
  new FakeSocket((socket) => socket.emit('error', socketError('ECONNREFUSED')));

const timeoutSocket = (): FakeSocket =>
  new FakeSocket((socket) => socket.emit('error', socketError('ETIMEDOUT')));

/** A socket that connects but never speaks (deadline exercises). */
const silentConnectedSocket = (): FakeSocket => new FakeSocket((socket) => socket.emit('connect'));

const openServers: ServerHandle[] = [];

afterEach(async () => {
  const servers = openServers.splice(0, openServers.length);
  for (const server of servers) await server.close();
});

/* ------------------------------------------------------------------ */
/* A. Configuration & opt-in behavior                                  */
/* ------------------------------------------------------------------ */

describe('A. configuration and opt-in', () => {
  it('disables probing by default and creates no socket', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const prober = new SmtpProber({ port: server.port, socketFactory: factory, breaker: createCircuitBreaker() });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('disabled');
    expect(result.reason).toBe('smtp_disabled');
    expect(result.isCatchAll).toBeNull();
    expect(result.attempted).toBe(false);
    expect(result.smtpCode).toBeNull();
    expect(result.breakerOpen).toBe(false);
    expect(sockets).toHaveLength(0); // no socket, not even an attempt
    expect(server.sessions).toBe(0);
  });

  it('explicit enableSmtpProbe:false also returns a disabled result', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const prober = new SmtpProber({
      enableSmtpProbe: false,
      port: server.port,
      socketFactory: factory,
      breaker: createCircuitBreaker(),
    });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('disabled');
    expect(sockets).toHaveLength(0);
  });

  it('explicit opt-in enables probing — proven end-to-end by the protocol section', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.attempted).toBe(true);
    expect(result.status).toBe('catch_all');
  });

  it('refuses to construct an enabled prober without an explicit HELO identity', () => {
    expect(() => new SmtpProber({ enableSmtpProbe: true, breaker: createCircuitBreaker() })).toThrow(
      /requires an explicitly supplied smtpHeloDomain/,
    );
    expect(() => new SmtpProber({ enableSmtpProbe: true, smtpHeloDomain: undefined, breaker: createCircuitBreaker() })).toThrow(
      /smtpHeloDomain/,
    );
    expect(() => new SmtpProber({ enableSmtpProbe: true, smtpHeloDomain: null, breaker: createCircuitBreaker() })).toThrow(
      /smtpHeloDomain/,
    );
  });

  it('rejects invalid HELO identities (schemes, paths, ports, whitespace, CR/LF, labels)', () => {
    const invalid = [
      'http://example.com', // scheme (SP-02 style corruption)
      'https://example.com',
      'example.com:25', // port
      'example.com/path', // path
      'mail example.com', // whitespace
      'mail\texample.com',
      'mail\rexample.com',
      'mail\nexample.com', // CRLF command injection
      'mail@example.com',
      'localhost', // single label — exactly what must never be a default
      'mail_localhost', // underscore label
      'a..b.com', // empty label
      '.example.com',
      'example.com.',
      '-example.com',
      'example-.com',
      42,
      null,
      '',
      '   ',
      'x'.repeat(254),
    ];
    for (const value of invalid) {
      expect(
        () => new SmtpProber({ enableSmtpProbe: true, smtpHeloDomain: value as string, breaker: createCircuitBreaker() }),
        `HELO "${String(value)}" must be rejected`,
      ).toThrow(/smtpHeloDomain/);
    }
  });

  it('rejects CRLF injection into the HELO domain before any command can be built', () => {
    expect(() => new SmtpProber({ enableSmtpProbe: true, smtpHeloDomain: 'good.com\r\nDATA', breaker: createCircuitBreaker() })).toThrow(
      /smtpHeloDomain/,
    );
    expect(() => new SmtpProber({ enableSmtpProbe: true, smtpHeloDomain: 'good.com\nQUIT', breaker: createCircuitBreaker() })).toThrow(
      /smtpHeloDomain/,
    );
  });

  it('skips probing for missing or malformed MX hostnames without creating a socket', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ port: server.port, socketFactory: factory });
    for (const [host, reason] of [
      [null, 'missing_primary_mx'],
      ['bad host!', 'invalid_primary_mx'],
      ['a..b.test', 'invalid_primary_mx'],
      ['-bad.test', 'invalid_primary_mx'],
      ['', 'invalid_primary_mx'],
      [42, 'invalid_primary_mx'],
      ['x'.repeat(254), 'invalid_primary_mx'],
    ] as const) {
      const result = await prober.probe({ domain: DOMAIN, primaryMxHost: host as string | null });
      expect(result.status, String(host)).toBe('skipped');
      expect(result.reason, String(host)).toBe(reason);
      expect(result.isCatchAll).toBeNull();
      expect(result.attempted).toBe(false);
    }
    expect(sockets).toHaveLength(0);
    expect(server.sessions).toBe(0);
  });

  it('skips probing for an invalid probe domain', async () => {
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ socketFactory: factory });
    const result = await prober.probe({ domain: 'not a domain', primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('skipped');
    expect(result.reason).toBe('invalid_domain');
    expect(result.attempted).toBe(false);
    expect(sockets).toHaveLength(0);
  });

  it('uses the production port 25 by default and never invents a HELO identity', () => {
    expect(SMTP_PORT).toBe(25);
    // Default construction is permitted only because probing is off; the
    // moment probing is enabled the missing identity is a hard error (§3).
    expect(new SmtpProber().probe).toBeInstanceOf(Function);
  });
});

/* ------------------------------------------------------------------ */
/* B. SMTP protocol state machine                                      */
/* ------------------------------------------------------------------ */

describe('B. protocol state machine', () => {
  it('runs the full happy path: 220 → EHLO → MAIL → RCPT(250) → QUIT, catch-all positive', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all');
    expect(result.isCatchAll).toBe(true);
    expect(result.reason).toBe('rcpt_accepted');
    expect(result.smtpCode).toBe(250);
    expect(result.attempted).toBe(true);
    expect(result.breakerOpen).toBe(false);
    expect(result.errorCode).toBeNull();
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
    expect(result.primaryMxHost).toBe('127.0.0.1');
    expect(result.domain).toBe(DOMAIN);
    // The complete, exact command sequence — the backbone safety proof.
    // QUIT crosses the loopback asynchronously; poll until it is observed.
    await vi.waitFor(() => {
      expect(server.received).toEqual([
        `EHLO ${HELO}`,
        `MAIL FROM:<verify@${HELO}>`,
        expect.stringMatching(/^RCPT TO:<dess_probe_[0-9a-f]{12}@example\.test>$/),
        'QUIT',
      ]);
    });
    await vi.waitFor(() => expect(server.clientCloses).toBeGreaterThanOrEqual(1)); // cleanup happened
  });

  it('parses a multiline EHLO reply (and ignores advertised capabilities like AUTH)', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) {
        reply('250-fake.test\r\n250-PIPELINING\r\n250-AUTH LOGIN PLAIN CRAM-MD5\r\n250-STARTTLS\r\n250 SIZE 33554432\r\n');
      } else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all');
    expect(result.isCatchAll).toBe(true);
    expect(server.received).not.toContain('AUTH');
  });

  it('replies to the lowercased HELO identity when the operator configured uppercase', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ smtpHeloDomain: 'MAIL.Probe-Test.INVALID', port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all');
    expect(server.received[0]).toBe(`EHLO ${HELO}`);
  });

  it('a MAIL FROM rejection stops the flow before any recipient command', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('550 5.7.1 sender not permitted\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('mail_rejected');
    expect(result.smtpCode).toBe(550);
    expect(result.isCatchAll).toBeNull(); // no recipient evidence
    expect(server.received).toEqual([`EHLO ${HELO}`, `MAIL FROM:<verify@${HELO}>`]);
  });

  it('an EHLO rejection stops the flow', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('421 service not available\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('ehlo_rejected');
    expect(result.smtpCode).toBe(421);
    expect(result.isCatchAll).toBeNull();
    expect(server.received).toEqual([`EHLO ${HELO}`]);
  });

  it('a non-220 greeting is a session failure, never negative evidence', async () => {
    const server = await startFakeSmtp({ greeting: '554 permanent failure\r\n' });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('greeting_rejected');
    expect(result.smtpCode).toBe(554);
    expect(result.isCatchAll).toBeNull();
    expect(server.received).toEqual([]); // no commands were sent
  });

  it('a silent server hits the greeting deadline and counts once toward the breaker', async () => {
    const server = await startFakeSmtp({ greeting: null });
    openServers.push(server);
    const prober = makeProber({ port: server.port, smtpTimeoutMs: 120 });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('greeting_timeout');
    expect(result.isCatchAll).toBeNull();
    expect(result.errorCode).toBe('ETIMEDOUT');
    expect(result.durationMs).toBeLessThan(1000);
    // Audited EX-12 contract: a greeting deadline on an ESTABLISHED
    // connection is a qualifying ETIMEDOUT failure — exactly once.
    expect(prober.breaker.consecutiveFailures()).toBe(1);
  });

  it('a malformed reply line is a protocol error', async () => {
    const server = await startFakeSmtp({ greeting: 'XYZ this is not SMTP\r\n' });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('protocol_error');
    expect(result.isCatchAll).toBeNull();
  });

  it('parses a greeting fragmented across three TCP chunks', async () => {
    const server = await startFakeSmtp({
      greeting: null,
      onConnection: (socket) => {
        socket.write('22');
        setTimeout(() => socket.write('0 mail.fake ESMTP\r'), 5); // space form: single reply, not a continuation
        setTimeout(() => socket.write('\n'), 10);
      },
    });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all'); // fragment reassembly worked
    await vi.waitFor(() => expect(server.received).toHaveLength(4)); // EHLO…QUIT all parsed
  });

  it('carries leftover bytes across replies (two responses arriving in one chunk)', async () => {
    // The server writes its EHLO reply together with the NEXT stage's junk
    // reply in a single write — the parser must queue both correctly.
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n999 junk-from-the-future\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    // The queued "999" reply is consumed as the MAIL FROM response.
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('mail_rejected');
    expect(result.smtpCode).toBe(999);
  });

  it('handles socket closure at each protocol stage', async () => {
    // The default greeting is always sent first, so stages count REPLIES the
    // server completed before hanging up: 1 = after EHLO, 2 = after MAIL,
    // 3 = after RCPT.
    const stages: Array<{ name: string; closeAfterReplies: number }> = [
      { name: 'after EHLO reply', closeAfterReplies: 1 },
      { name: 'after MAIL reply', closeAfterReplies: 2 },
    ];
    for (const { name, closeAfterReplies } of stages) {
      let replies = 0;
      const script: LineScript = (line, reply, socket) => {
        if (line.startsWith('EHLO')) {
          reply('250-fake.test\r\n250 OK\r\n');
          if (++replies >= closeAfterReplies) socket.end();
        } else if (line.startsWith('MAIL FROM')) {
          reply('250 OK\r\n');
          if (++replies >= closeAfterReplies) socket.end();
        } else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
      };
      const server = await startFakeSmtp({ script });
      openServers.push(server);
      const prober = makeProber({ port: server.port });
      const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
      expect(result.status, name).toBe('unavailable');
      expect(result.reason, name).toBe('connection_closed');
      expect(result.isCatchAll, name).toBeNull();
      expect(result.attempted, name).toBe(true);
    }
    // A closure AFTER the RCPT reply cannot undo the already-computed
    // positive evidence: the result was settled before the hang-up.
    let replies = 0;
    const script: LineScript = (line, reply, socket) => {
      if (line.startsWith('EHLO')) {
        reply('250-fake.test\r\n250 OK\r\n');
        replies += 1;
      } else if (line.startsWith('MAIL FROM')) {
        reply('250 OK\r\n');
        replies += 1;
      } else if (line.startsWith('RCPT TO')) {
        reply('250 OK\r\n');
        replies += 1;
        if (replies === 3) socket.end();
      }
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all');
    expect(result.isCatchAll).toBe(true);
  });

  it('handles a connection that is destroyed before the greeting', async () => {
    const server = await startFakeSmtp({ onConnection: (socket) => socket.destroy() });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('connection_closed');
    expect(result.isCatchAll).toBeNull();
  });

  it('treats a connection timeout against a silent fake socket as connect_timeout', async () => {
    const { factory, sockets } = fakeSocketFactory(() => new FakeSocket()); // never connects
    const prober = makeProber({ port: 9999, smtpTimeoutMs: 80, socketFactory: factory });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('connect_timeout');
    expect(result.errorCode).toBe('ETIMEDOUT');
    expect(result.isCatchAll).toBeNull();
    expect(prober.breaker.consecutiveFailures()).toBe(1); // connect ETIMEDOUT counts once
    expect(sockets[0].destroyed).toBe(true); // cleanup on deadline
    expect(sockets[0].written).toEqual([]); // nothing sent
  });

  it('sends QUIT after the recipient evaluation and nothing afterwards', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    await vi.waitFor(() => expect(server.received[server.received.length - 1]).toBe('QUIT'));
    const countAfterQuit = server.received.length;
    await new Promise((resolve) => setTimeout(resolve, 60)); // window for stray writes
    expect(server.received.length).toBe(countAfterQuit); // no commands after QUIT
    // The server also pushes junk after QUIT; the prober must ignore it.
    const junkServer = await startFakeSmtp({
      script: (line, reply) => {
        if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
        else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
        else if (line.startsWith('RCPT TO')) reply('250 OK\r\n999 this is not for you\r\n');
        else if (line === 'QUIT') {
          reply('221 bye\r\n999 more junk\r\n');
        }
      },
    });
    openServers.push(junkServer);
    const prober2 = makeProber({ port: junkServer.port });
    const result = await prober2.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all'); // result already settled before junk
    await vi.waitFor(() => {
      expect(junkServer.received).toEqual([
        `EHLO ${HELO}`,
        `MAIL FROM:<verify@${HELO}>`,
        expect.stringMatching(/^RCPT TO:<dess_probe_[0-9a-f]{12}@example\.test>$/),
        'QUIT',
      ]);
    });
  });

  it('reports the sanitized reply text in the result', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('250 2.1.5 recipient ok\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.smtpReply).toBe('250 2.1.5 recipient ok');
  });
});

/* ------------------------------------------------------------------ */
/* C. Critical safety guarantees                                       */
/* ------------------------------------------------------------------ */

describe('C. critical safety guarantees', () => {
  it('never sends DATA, a message body, AUTH or a second RCPT (exact session grammar)', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    const forbidden = /^(?:DATA|AUTH|BDAT|VRFY|EXPN|HELP|NOOP|RSET)\b/i;
    for (const line of server.received) {
      expect(line, `forbidden command: ${line}`).not.toMatch(forbidden);
    }
    const rcptCommands = server.received.filter((line) => /^RCPT TO:/i.test(line));
    expect(rcptCommands).toHaveLength(1); // exactly one recipient command, ever
    await vi.waitFor(() => expect(server.received).toHaveLength(4)); // EHLO, MAIL FROM, RCPT TO, QUIT
  });

  it('a stray 354 go-ahead at the recipient stage never leads to DATA', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('354 go ahead, send your message\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('indeterminate'); // 3xx is unexpected here
    expect(result.reason).toBe('rcpt_unexpected');
    await vi.waitFor(() => {
      expect(server.received).toEqual([
        `EHLO ${HELO}`,
        `MAIL FROM:<verify@${HELO}>`,
        expect.stringMatching(/^RCPT TO:<dess_probe_[0-9a-f]{12}@example\.test>$/),
        'QUIT',
      ]);
    }); // QUIT immediately — DATA was never even considered
  });

  it('ignores AUTH capabilities advertised by the server', async () => {
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) {
        reply('250-fake.test\r\n250-AUTH LOGIN PLAIN\r\n250-AUTH=LOGIN\r\n250 OK\r\n');
      } else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(server.received.some((line) => /AUTH/i.test(line))).toBe(false);
  });

  it('the prober API cannot accept an email address or local-part (runtime + sentinel)', async () => {
    const { factory } = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ socketFactory: factory });
    // Unknown fields are rejected outright — the API has no mailbox slot.
    // probe() is async, so the TypeError surfaces as a promise rejection.
    await expect(
      prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1', email: 'victim@example.test' } as never),
    ).rejects.toThrow(/submitted mailboxes are never accepted/);
    await expect(
      prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1', localPart: 'victim' } as never),
    ).rejects.toThrow(/unknown probe target field/);
    // Even a '@'-carrying string cannot sneak through value validation.
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober2 = makeProber({ port: server.port });
    const result = await prober2.probe({ domain: 'user@evil.test', primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('skipped'); // '@' fails the domain shape check
    expect(server.sessions).toBe(0);
  });

  it('the only recipient ever generated carries the dess_probe_ prefix in the normalized domain', async () => {
    for (let round = 0; round < 5; round += 1) {
      const server = await startFakeSmtp();
      openServers.push(server);
      const prober = makeProber({ port: server.port });
      await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
      const rcpt = server.received.find((line) => line.startsWith('RCPT TO:'));
      expect(rcpt).toMatch(/^RCPT TO:<dess_probe_[0-9a-f]{12}@example\.test>$/);
    }
  });

  it('never echoes a submitted mailbox: random recipients differ across probes', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    const recipients = server.received.filter((line) => line.startsWith('RCPT TO:'));
    expect(recipients).toHaveLength(2);
    expect(recipients[0]).not.toBe(recipients[1]); // fresh randomness per probe
  });

  it('neither session contains the sentinel local-part (no actual-mailbox verification)', async () => {
    const server = await startFakeSmtp();
    openServers.push(server);
    const prober = makeProber({ port: server.port });
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(server.received.join('\n')).not.toContain('victim');
    expect(server.received.join('\n')).not.toContain('actual_user');
  });
});

/* ------------------------------------------------------------------ */
/* D. Process-lifetime circuit breaker (EX-12)                         */
/* ------------------------------------------------------------------ */

describe('D. circuit breaker (EX-12)', () => {
  it('counts an ECONNREFUSED failure as one qualifying attempt', async () => {
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const breaker = createCircuitBreaker();
    const prober = makeProber({ socketFactory: factory, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('connection_refused');
    expect(result.errorCode).toBe('ECONNREFUSED');
    expect(result.isCatchAll).toBeNull();
    expect(result.breakerOpen).toBe(false);
    expect(breaker.consecutiveFailures()).toBe(1);
    expect(breaker.isOpen()).toBe(false);
    expect(sockets[0].destroyed).toBe(true);
  });

  it('opens exactly on the fifth consecutive qualifying failure', async () => {
    const { factory, sockets } = fakeSocketFactory(refusedSocket);
    const breaker = createCircuitBreaker();
    const prober = makeProber({ socketFactory: factory, breaker });
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
      expect(result.status).toBe('unavailable');
      expect(breaker.isOpen(), `attempt ${attempt}`).toBe(false);
    }
    const fifth = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(fifth.status).toBe('unavailable'); // the 5th failure itself still ran
    expect(fifth.breakerOpen).toBe(true); // and its result reports the open breaker
    expect(breaker.isOpen()).toBe(true);
    expect(breaker.consecutiveFailures()).toBe(SMTP_BREAKER_THRESHOLD);
    expect(sockets).toHaveLength(5);
  });

  it('ETIMEDOUT failures count toward the same consecutive counter', async () => {
    const breaker = createCircuitBreaker();
    const prober = makeProber({ socketFactory: fakeSocketFactory(refusedSocket).factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    const { factory } = fakeSocketFactory(timeoutSocket);
    const prober2 = new SmtpProber({
      enableSmtpProbe: true,
      smtpHeloDomain: HELO,
      smtpTimeoutMs: 250,
      port: 9999,
      socketFactory: factory,
      breaker, // same isolated breaker across two prober instances
    });
    const result = await prober2.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.reason).toBe('connect_error'); // ETIMEDOUT surfaces as a socket error
    expect(result.errorCode).toBe('ETIMEDOUT');
    expect(breaker.isOpen()).toBe(true); // refused×4 + ETIMEDOUT ⇒ open
  });

  it('an ETIMEDOUT socket error before connect reports connect_error (still breaker-qualifying)', async () => {
    const { factory } = fakeSocketFactory(timeoutSocket);
    const prober = makeProber({ port: 9999, smtpTimeoutMs: 250, socketFactory: factory });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.reason).toBe('connect_error');
    expect(result.errorCode).toBe('ETIMEDOUT');
  });

  it('a non-qualifying outcome resets the consecutive counter', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 3; attempt += 1) {
      await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.consecutiveFailures()).toBe(3);
    // A successful probe (real local fake server) resets the streak.
    const server = await startFakeSmtp();
    openServers.push(server);
    const successProber = makeProber({ port: server.port, breaker });
    const success = await successProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(success.status).toBe('catch_all');
    expect(breaker.consecutiveFailures()).toBe(0);
    // Four more refusals are NOT enough to open now.
    const refused2 = fakeSocketFactory(refusedSocket);
    const prober3 = makeProber({ socketFactory: refused2.factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await prober3.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.isOpen()).toBe(false);
    expect(breaker.consecutiveFailures()).toBe(4);
  });

  it('a mid-session stall after a successful connect QUALIFIES for the breaker', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(breaker.consecutiveFailures()).toBe(2);
    const server = await startFakeSmtp({ greeting: null }); // accepts, then silence
    openServers.push(server);
    const stallProber = makeProber({ port: server.port, smtpTimeoutMs: 100, breaker });
    const result = await stallProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.reason).toBe('greeting_timeout');
    expect(result.errorCode).toBe('ETIMEDOUT');
    // Audited EX-12 contract: the TCP connection was established, but the
    // greeting deadline is still a qualifying timeout — the streak grows.
    expect(breaker.consecutiveFailures()).toBe(3);
  });

  it('a deadline at every active reply stage (EHLO, MAIL FROM, RCPT) counts once each', async () => {
    // Servers that answer up to N stages and then go silent: the connection
    // is always ESTABLISHED before the stall — the audited contract counts
    // these ETIMEDOUT failures exactly like connect-phase ones.
    const silentAfter = (stagesAnswered: number): LineScript => {
      let answered = 0;
      return (line, reply) => {
        if (answered >= stagesAnswered) return; // stay silent from here on
        if (line.startsWith('EHLO')) {
          answered += 1;
          reply('250-fake.test\r\n250 OK\r\n');
        } else if (line.startsWith('MAIL FROM')) {
          answered += 1;
          reply('250 OK\r\n');
        } else if (line.startsWith('RCPT TO')) {
          answered += 1;
          reply('250 OK\r\n');
        }
      };
    };
    const breaker = createCircuitBreaker();
    const cases = [
      { name: 'EHLO deadline', greeting: undefined, script: silentAfter(0), reason: 'ehlo_timeout' },
      { name: 'MAIL FROM deadline', greeting: undefined, script: silentAfter(1), reason: 'mail_timeout' },
      { name: 'RCPT deadline', greeting: undefined, script: silentAfter(2), reason: 'rcpt_timeout' },
    ] as const;
    // (greeting stage covered separately above; here EHLO/MAIL/RCPT: 1 → 3)
    for (const { name, greeting, script, reason } of cases) {
      const server = await startFakeSmtp({ greeting, script });
      openServers.push(server);
      const prober = makeProber({ port: server.port, smtpTimeoutMs: 100, breaker });
      const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
      expect(result.reason, name).toBe(reason);
      expect(result.errorCode, name).toBe('ETIMEDOUT');
      expect(result.status, name).toBe('unavailable');
    }
    expect(breaker.consecutiveFailures()).toBe(3); // one increment per stage-timeout probe
  });

  it('an ETIMEDOUT socket error after connect (mid-session) also qualifies', async () => {
    const breaker = createCircuitBreaker();
    const { factory } = fakeSocketFactory(
      () =>
        new FakeSocket((socket) => {
          socket.emit('connect'); // established, then the peer times out mid-session
          setTimeout(() => {
            socket.emit('error', socketError('ETIMEDOUT'));
            socket.emit('close');
          }, 5);
        }),
    );
    const prober = makeProber({ port: 9999, smtpTimeoutMs: 250, socketFactory: factory, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.reason).toBe('connect_error');
    expect(result.errorCode).toBe('ETIMEDOUT');
    expect(breaker.consecutiveFailures()).toBe(1); // error AND close events ⇒ still exactly one
  });

  it('five consecutive qualifying failures across different phases open the breaker', async () => {
    const breaker = createCircuitBreaker();
    // Phase 1+2: connection refused (connect phase).
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(breaker.consecutiveFailures()).toBe(2);
    // Phase 3: greeting deadline (silent server).
    const silentGreeting = await startFakeSmtp({ greeting: null });
    openServers.push(silentGreeting);
    await makeProber({ port: silentGreeting.port, smtpTimeoutMs: 80, breaker }).probe({
      domain: DOMAIN,
      primaryMxHost: '127.0.0.1',
    });
    expect(breaker.consecutiveFailures()).toBe(3);
    // Phase 4: EHLO deadline (greeting answered, then silence).
    const silentAfter = (stagesAnswered: number): LineScript => {
      let answered = 0;
      return (line, reply) => {
        if (answered >= stagesAnswered) return;
        if (line.startsWith('EHLO')) {
          answered += 1;
          reply('250-fake.test\r\n250 OK\r\n');
        } else if (line.startsWith('MAIL FROM')) {
          answered += 1;
          reply('250 OK\r\n');
        } else if (line.startsWith('RCPT TO')) {
          answered += 1;
          reply('250 OK\r\n');
        }
      };
    };
    const silentEhlo = await startFakeSmtp({ script: silentAfter(0) });
    openServers.push(silentEhlo);
    await makeProber({ port: silentEhlo.port, smtpTimeoutMs: 80, breaker }).probe({
      domain: DOMAIN,
      primaryMxHost: '127.0.0.1',
    });
    expect(breaker.consecutiveFailures()).toBe(4);
    // Phase 5: RCPT deadline (greeting/EHLO/MAIL answered, then silence).
    const silentRcpt = await startFakeSmtp({ script: silentAfter(2) });
    openServers.push(silentRcpt);
    const fifth = await makeProber({ port: silentRcpt.port, smtpTimeoutMs: 80, breaker }).probe({
      domain: DOMAIN,
      primaryMxHost: '127.0.0.1',
    });
    expect(fifth.reason).toBe('rcpt_timeout');
    expect(breaker.isOpen()).toBe(true); // 5 consecutive qualifying failures
    expect(breaker.consecutiveFailures()).toBe(SMTP_BREAKER_THRESHOLD);
  });

  it('the overall deadline expiring during the RCPT wait counts as a qualifying ETIMEDOUT', async () => {
    // The overall budget is consumed stage by stage; it expires while the
    // recipient reply is still pending — before the recipient result exists.
    const breaker = createCircuitBreaker();
    const slowScript: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) setTimeout(() => reply('250-fake.test\r\n250 OK\r\n'), 40);
      else if (line.startsWith('MAIL FROM')) setTimeout(() => reply('250 OK\r\n'), 40);
      else if (line.startsWith('RCPT TO')) setTimeout(() => reply('250 OK\r\n'), 200); // past the deadline
    };
    const server = await startFakeSmtp({ script: slowScript });
    openServers.push(server);
    const prober = makeProber({ port: server.port, smtpTimeoutMs: 150, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('unavailable');
    expect(result.reason).toBe('rcpt_timeout'); // deadline hit inside the RCPT wait
    expect(result.errorCode).toBe('ETIMEDOUT');
    expect(result.isCatchAll).toBeNull();
    expect(breaker.consecutiveFailures()).toBe(1); // qualifies exactly once
  });

  it('a QUIT cleanup timeout after the recipient response does not count', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.consecutiveFailures()).toBe(4);
    // The server answers the whole probe INCLUDING the recipient, but never
    // answers QUIT — the post-result grace deadline is the only way out.
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('250 OK\r\n');
      // QUIT: no answer, ever.
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port, smtpTimeoutMs: 80, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('catch_all'); // the recipient result stands
    expect(result.isCatchAll).toBe(true);
    expect(result.reason).toBe('rcpt_accepted');
    // If the QUIT deadline counted, this would be 5 and the breaker would
    // open. Instead the completed probe RESETS the streak to zero.
    expect(breaker.isOpen()).toBe(false);
    expect(breaker.consecutiveFailures()).toBe(0);
  });

  it('four qualifying failures followed by a 451 greylist reset the counter', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.consecutiveFailures()).toBe(4);
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('451 4.7.1 greylisted, try again later\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('indeterminate'); // EX-13: 4xx is neutral
    expect(result.reason).toBe('rcpt_greylisted');
    expect(result.isCatchAll).toBeNull();
    expect(breaker.consecutiveFailures()).toBe(0); // completed ⇒ reset
    expect(breaker.isOpen()).toBe(false);
  });

  it('four qualifying failures followed by a 550 recipient rejection reset the counter', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.consecutiveFailures()).toBe(4);
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('550 5.1.1 mailbox unavailable\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('rejected');
    expect(result.isCatchAll).toBe(false);
    expect(breaker.consecutiveFailures()).toBe(0); // completed ⇒ reset
    expect(breaker.isOpen()).toBe(false);
  });

  it('four qualifying failures followed by a neutral completed response reset the counter', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const refusedProber = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await refusedProber.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.consecutiveFailures()).toBe(4);
    const script: LineScript = (line, reply) => {
      if (line.startsWith('EHLO')) reply('250-fake.test\r\n250 OK\r\n');
      else if (line.startsWith('MAIL FROM')) reply('250 OK\r\n');
      else if (line.startsWith('RCPT TO')) reply('554 5.7.1 unexpected policy response\r\n');
      else if (line === 'QUIT') reply('221 bye\r\n');
    };
    const server = await startFakeSmtp({ script });
    openServers.push(server);
    const prober = makeProber({ port: server.port, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('indeterminate'); // ambiguous, completed with QUIT
    expect(result.reason).toBe('rcpt_unexpected');
    expect(result.isCatchAll).toBeNull();
    expect(breaker.consecutiveFailures()).toBe(0); // completed ⇒ reset
    expect(breaker.isOpen()).toBe(false);
  });

  it('after opening, later probes create no socket and return breaker_open', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.isOpen()).toBe(true);
    const refused2 = fakeSocketFactory(refusedSocket);
    const prober2 = makeProber({ socketFactory: refused2.factory, breaker });
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const result = await prober2.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
      expect(result.status).toBe('breaker_open');
      expect(result.reason).toBe('circuit_open');
      expect(result.attempted).toBe(false);
      expect(result.isCatchAll).toBeNull();
    }
    expect(refused2.sockets).toHaveLength(0); // zero new connections
  });

  it('the breaker stays open for the remainder of the process lifetime', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    expect(breaker.isOpen()).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 50)); // no timers may heal it
    expect(breaker.isOpen()).toBe(true);
    expect(breaker.consecutiveFailures()).toBe(SMTP_BREAKER_THRESHOLD);
    // Additional failures cannot double-count once open.
    await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(breaker.consecutiveFailures()).toBe(SMTP_BREAKER_THRESHOLD);
  });

  it('concurrent qualifying failures increment exactly once per probe', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const prober = makeProber({ socketFactory: refused.factory, breaker });
    const results: SmtpProbeResult[] = await Promise.all(
      Array.from({ length: 5 }, () => prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' })),
    );
    for (const result of results) expect(result.status).toBe('unavailable');
    expect(breaker.isOpen()).toBe(true);
    expect(breaker.consecutiveFailures()).toBe(5); // one increment per probe, not per event
    expect(refused.sockets).toHaveLength(5);
  });

  it('a socket that emits multiple errors and close still counts as ONE failure', async () => {
    const breaker = createCircuitBreaker();
    const { factory } = fakeSocketFactory(
      () =>
        new FakeSocket((socket) => {
          socket.emit('error', socketError('ECONNREFUSED'));
          socket.emit('error', socketError('ECONNREFUSED'));
          socket.emit('close');
        }),
    );
    const prober = makeProber({ socketFactory: factory, breaker });
    const result = await prober.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.reason).toBe('connection_refused');
    expect(breaker.consecutiveFailures()).toBe(1); // settled once
  });

  it('an already-open breaker prevents probes across prober instances (shared state)', async () => {
    const breaker = createCircuitBreaker();
    const refused = fakeSocketFactory(refusedSocket);
    const first = makeProber({ socketFactory: refused.factory, breaker });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await first.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    }
    const second = makeProber({ port: 9999, breaker }); // different factory too
    const result = await second.probe({ domain: DOMAIN, primaryMxHost: '127.0.0.1' });
    expect(result.status).toBe('breaker_open');
    expect(result.attempted).toBe(false);
  });

  it('the shared process-wide breaker is a singleton with no reset surface', () => {
    expect(getSharedCircuitBreaker()).toBe(getSharedCircuitBreaker());
    expect(new SmtpProber().breaker).toBe(getSharedCircuitBreaker());
    expect(new SmtpProber().breaker).toBe(new SmtpProber().breaker);
    expect(getSharedCircuitBreaker().consecutiveFailures()).toBe(0); // untouched by this suite
    const breaker = getSharedCircuitBreaker();
    expect('reset' in breaker).toBe(false); // no unsafe public reset mechanism
  });
});

/* ------------------------------------------------------------------ */
/* E. Helper-level checks                                              */
/* ------------------------------------------------------------------ */

describe('E. exported helpers', () => {
  it('validateHeloDomain / validateMxHost / validateProbeDomain mirror the prober rules', () => {
    expect(validateHeloDomain('MAIL.Example.COM')).toEqual({ valid: true, value: 'mail.example.com' });
    expect(validateHeloDomain('example.com:25').valid).toBe(false);
    expect(validateHeloDomain('localhost').valid).toBe(false);
    expect(validateMxHost('127.0.0.1')).toEqual({ valid: true, value: '127.0.0.1' });
    expect(validateMxHost('mailrelay')).toEqual({ valid: true, value: 'mailrelay' }); // ≥1 label
    expect(validateMxHost('bad host!').valid).toBe(false);
    expect(validateProbeDomain('Example.Test')).toEqual({ valid: true, value: 'example.test' });
    expect(validateProbeDomain('example.test:25').valid).toBe(false);
    expect(validateProbeDomain(null).valid).toBe(false);
  });

  it('sanitizeReplyText strips control characters and bounds length', () => {
    expect(sanitizeReplyText('250 ok\r\nextra\r\nline')).toBe('250 ok extra line');
    expect(sanitizeReplyText('a\x00b\x1fc')).toBe('a b c');
    expect(sanitizeReplyText('x'.repeat(500))).toHaveLength(201); // 200 + ellipsis
    expect(sanitizeReplyText('   ')).toBe('');
  });
});


