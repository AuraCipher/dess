/**
 * [DESS] sync/retrieval.ts — bounded HTTPS artifact retrieval for the
 * intelligence ingestion subsystem (Phase 6B §9 network-safety rules).
 *
 * SAFETY RULES (all enforced here):
 *   - HTTPS ONLY (the initial URL and every redirect target).
 *   - Fixed allowlisted URLs: the importer only ever passes registry
 *     artifact URLs; no user-supplied URL can reach this module's callers.
 *   - Bounded overall deadline (default 30 s — connect + redirects + body).
 *   - Bounded artifact size (default 16 MiB; oversized transfers are
 *     destroyed mid-stream, never fully buffered).
 *   - Redirect policy: max 3 hops, same-host only (host:port comparison),
 *     HTTPS-only targets, Location must parse as an absolute/relative URL.
 *   - Content-type validation where reliable: an HTML response (an error
 *     page in disguise) is refused; both selected artifacts are text/plain.
 *   - Exactly one attempt per URL — redirects are navigations, not retries;
 *     no unbounded retry loop exists.
 *   - No credentials, no API keys, no email addresses ever sent anywhere.
 *   - Importable data never triggers requests: retrieval consumes only the
 *     fixed registry URL, never content parsed from an artifact.
 *
 * NETWORK/PARSING SEPARATION (directive §9): `retrieveArtifact` returns raw
 * bytes + their exact SHA-256; parsing happens only in the source parsers.
 * The HTTP executor is an injectable seam (`HttpExecutor`), so every policy
 * branch is deterministically testable OFFLINE with fixture streams — the
 * default executor (node:https) is selected by the caller, not baked in.
 */

import { createHash, type Hash } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import type { IncomingHttpHeaders } from 'node:http';
import { Readable } from 'node:stream';

export type RetrievalErrorCode =
  | 'UNSUPPORTED_SCHEME'
  | 'HTTP_STATUS'
  | 'REDIRECT_POLICY'
  | 'TOO_MANY_REDIRECTS'
  | 'ARTIFACT_TOO_LARGE'
  | 'TIMEOUT'
  | 'CONTENT_TYPE_REJECTED'
  | 'TRANSFER_ERROR';

/** Typed retrieval failure (sanitized message; safe for operator display). */
export class RetrievalError extends Error {
  readonly code: RetrievalErrorCode;

  constructor(code: RetrievalErrorCode, message: string) {
    super(`[${code}] ${sanitizeText(message)}`);
    this.name = 'RetrievalError';
    this.code = code;
  }
}

export interface RetrievalPolicy {
  /** Overall deadline for the whole retrieval (connect + redirects + body). */
  readonly timeoutMs: number;
  /** Hard cap on artifact bytes; the transfer is destroyed beyond it. */
  readonly maxBytes: number;
  /** Maximum redirect hops (same-host, HTTPS-only). */
  readonly maxRedirects: number;
}

/** Defaults: 30 s deadline, 16 MiB cap, 3 same-host redirects, no retries. */
export const DEFAULT_RETRIEVAL_POLICY: Readonly<RetrievalPolicy> = Object.freeze({
  timeoutMs: 30_000,
  maxBytes: 16 * 1024 * 1024,
  maxRedirects: 3,
});

export interface RetrievedArtifact {
  /** The EXACT downloaded bytes (hash input — never re-encoded). */
  readonly bytes: Buffer;
  /** SHA-256 of the exact bytes (lowercase hex). */
  readonly sha256: string;
  readonly finalUrl: string;
  readonly redirectsFollowed: number;
  readonly contentType: string | null;
  readonly byteLength: number;
}

/** One HTTP response handed to the retrieval core by an executor. */
export interface HttpStreamResponse {
  readonly statusCode: number;
  readonly headers: IncomingHttpHeaders;
  readonly stream: Readable;
  destroy(cause?: Error): void;
}

/** Abort handle + response promise for one HTTP execution. */
export interface HttpExecution {
  readonly response: Promise<HttpStreamResponse>;
  /** Cancels a pending or in-flight execution (deadline, policy, cleanup). */
  abort(): void;
}

/** Injectable HTTP seam (tests supply fixture executors; production supplies node:https). */
export type HttpExecutor = (url: URL) => HttpExecution;

/** Default executor: Node built-in HTTPS, GET, no credentials, no retries. */
export function createDefaultHttpExecutor(): HttpExecutor {
  return (url: URL) => {
    const request = httpsRequest(
      url,
      { method: 'GET' },
      (response) => {
        settle({
          statusCode: response.statusCode ?? 0,
          headers: response.headers,
          stream: response,
          destroy: (cause?: Error) => response.destroy(cause),
        });
      },
    );
    let settled = false;
    const settle = (value: HttpStreamResponse): void => {
      if (settled) return;
      settled = true;
      resolveResponse(value);
    };
    let resolveResponse!: (value: HttpStreamResponse) => void;
    let rejectResponse!: (cause: unknown) => void;
    const response = new Promise<HttpStreamResponse>((resolve, reject) => {
      resolveResponse = resolve;
      rejectResponse = reject;
    });
    request.on('error', (cause) => {
      if (settled) return; // deadline/policy aborts already reported their own error
      settled = true;
      rejectResponse(cause);
    });
    request.end();
    return {
      response,
      abort: () => {
        if (settled) {
          // Already responding: destroy the body stream so no bytes keep flowing.
          void Promise.resolve(response).then((value) => value.destroy(new Error('retrieval aborted'))).catch(() => undefined);
          return;
        }
        request.destroy(new Error('retrieval aborted'));
      },
    };
  };
}

/** Single-line, length-bounded text (diagnostics are never multi-line dumps). */
function sanitizeText(input: string, maxLength = 200): string {
  const collapsed = input.replace(/[\r\n]+/g, ' ').replace(/[\u0000-\u001f\u007f]/g, '');
  return collapsed.length > maxLength ? `${collapsed.slice(0, maxLength - 1)}…` : collapsed;
}

function headerValue(headers: IncomingHttpHeaders, name: string): string | null {
  const value = headers[name];
  if (value === undefined) return null;
  return Array.isArray(value) ? (value[0] ?? null) : value;
}

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** Reads a response body with the hard byte cap; rejects past the cap. */
function readBoundedStream(stream: Readable, maxBytes: number): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (settle: () => void): void => {
      if (settled) return;
      settled = true;
      stream.removeAllListeners('data');
      stream.removeAllListeners('end');
      stream.removeAllListeners('error');
      settle();
    };
    stream.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        finish(() => reject(new RetrievalError('ARTIFACT_TOO_LARGE', `artifact exceeds the ${maxBytes}-byte retrieval cap`)));
        stream.destroy();
        return;
      }
      chunks.push(chunk);
    });
    stream.on('end', () => finish(() => resolve(Buffer.concat(chunks))));
    stream.on('error', (cause: unknown) => {
      finish(() => reject(new RetrievalError('TRANSFER_ERROR', `response stream failed: ${cause instanceof Error ? cause.message : String(cause)}`)));
    });
  });
}

/**
 * Retrieves one artifact under the full §9 policy. Exactly one network attempt
 * per URL (redirect hops are navigations, never retries). Hashes the exact
 * downloaded bytes; parsing is left entirely to the source parsers.
 */
export async function retrieveArtifact(
  rawUrl: string,
  policy: RetrievalPolicy = DEFAULT_RETRIEVAL_POLICY,
  executor: HttpExecutor = createDefaultHttpExecutor(),
): Promise<RetrievedArtifact> {
  const policyNumbers: ReadonlyArray<readonly [string, number]> = [
    ['timeoutMs', policy.timeoutMs],
    ['maxBytes', policy.maxBytes],
    ['maxRedirects', policy.maxRedirects],
  ];
  for (const [field, value] of policyNumbers) {
    if (!Number.isInteger(value) || value <= 0) {
      throw new TypeError(`retrieval policy ${field} must be a positive integer`);
    }
  }

  let current: URL;
  try {
    current = new URL(rawUrl);
  } catch {
    throw new RetrievalError('UNSUPPORTED_SCHEME', 'retrieval URL is not a valid absolute URL');
  }
  if (current.protocol !== 'https:') {
    throw new RetrievalError('UNSUPPORTED_SCHEME', `retrieval requires HTTPS (got "${current.protocol}")`);
  }
  const originalHost = current.host;

  let currentExecution: HttpExecution | null = null;
  let currentResponse: HttpStreamResponse | null = null;
  let deadlineFailure: RetrievalError | null = null;
  const deadlineTimer = setTimeout(() => {
    deadlineFailure = new RetrievalError('TIMEOUT', `retrieval exceeded the ${policy.timeoutMs} ms deadline`);
    currentExecution?.abort();
    currentResponse?.destroy(new Error('retrieval deadline exceeded'));
  }, policy.timeoutMs);
  if (typeof deadlineTimer.unref === 'function') deadlineTimer.unref();

  try {
    for (let redirectsFollowed = 0; redirectsFollowed <= policy.maxRedirects; redirectsFollowed += 1) {
      const execution = executor(current);
      currentExecution = execution;
      const response = await execution.response;
      if (deadlineFailure) throw deadlineFailure;
      currentResponse = response;

      const status = response.statusCode;
      if (REDIRECT_STATUSES.has(status)) {
        const location = headerValue(response.headers, 'location');
        if (location === null) {
          throw new RetrievalError('REDIRECT_POLICY', 'redirect response without a Location header');
        }
        let next: URL;
        try {
          next = new URL(location, current);
        } catch {
          throw new RetrievalError('REDIRECT_POLICY', 'redirect Location is not a valid URL');
        }
        if (next.protocol !== 'https:') {
          throw new RetrievalError('REDIRECT_POLICY', `redirects must stay HTTPS (got "${next.protocol}")`);
        }
        if (next.host !== originalHost) {
          throw new RetrievalError('REDIRECT_POLICY', `redirects must stay on the original host ("${originalHost}"; got "${next.host}")`);
        }
        response.destroy();
        currentResponse = null;
        current = next;
        continue;
      }
      if (status < 200 || status > 299) {
        throw new RetrievalError('HTTP_STATUS', `unexpected HTTP status ${status}`);
      }

      const contentType = headerValue(response.headers, 'content-type');
      if (contentType !== null && contentType.toLowerCase().includes('text/html')) {
        throw new RetrievalError('CONTENT_TYPE_REJECTED', `refusing HTML response (content-type "${contentType}")`);
      }

      const bytes = await readBoundedStream(response.stream, policy.maxBytes);
      if (deadlineFailure) throw deadlineFailure;
      const hash: Hash = createHash('sha256');
      hash.update(bytes);
      return {
        bytes,
        sha256: hash.digest('hex'),
        finalUrl: current.toString(),
        redirectsFollowed,
        contentType,
        byteLength: bytes.length,
      };
    }
    throw new RetrievalError('TOO_MANY_REDIRECTS', `more than ${policy.maxRedirects} redirects`);
  } catch (cause) {
    if (deadlineFailure) throw deadlineFailure;
    if (cause instanceof RetrievalError) throw cause;
    throw new RetrievalError('TRANSFER_ERROR', `retrieval failed: ${cause instanceof Error ? cause.message : String(cause)}`);
  } finally {
    clearTimeout(deadlineTimer);
    // Deterministic cleanup on EVERY exit path: no socket, timer or stream
    // outlives the retrieval (best-effort — already-settled executions
    // destroy their response stream; pending requests are aborted).
    try {
      currentExecution?.abort();
    } catch {
      /* best effort */
    }
    try {
      currentResponse?.destroy();
    } catch {
      /* best effort */
    }
  }
}
