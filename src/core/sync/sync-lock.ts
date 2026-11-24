/**
 * [DESS] sync/sync-lock.ts — bounded, process-level synchronization locks for
 * the intelligence importer (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * WHY: a manual `sync:intel` and a scheduled run must never import the same
 * source into the same database simultaneously. The lock covers the WHOLE
 * per-source attempt (artifact retrieval + parse + transaction + activation),
 * so two writers cannot interleave even though the importer itself is atomic.
 *
 * IMPLEMENTATION: `flock(1)` from util-linux (standard on Ubuntu; verified
 * path `/usr/bin/flock`) holds an exclusive advisory lock on a file in a
 * per-user lock directory OUTSIDE the repository:
 *
 *   ${TMPDIR:-/tmp}/dess-intel-sync-locks/<scope>-<sha256(prefix)>.lock
 *
 * `flock` is a kernel-backed lock: when the holder exits or crashes, the
 * kernel releases it, so stale locks do not need heuristic PID deletion and a
 * live process's lock can never be broken by another process. Acquisition is
 * BOUNDED (`--timeout`, default 0 = immediate). Lock files are inert and may
 * remain; they are never inside Git-tracked source directories.
 *
 * The lock helper is:
 *
 *   /usr/bin/flock --exclusive --timeout <secs> -E 75 <lock> \
 *       /bin/sh -c 'printf DESS_LOCK_READY; exec cat'
 *
 * `cat` holds the lock while its stdin remains open. Releasing closes stdin;
 * the helper exits and the kernel drops the lock. No shell LOGIN is involved,
 * no Redis or external lock service exists, and no secrets are written.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';

/** Conflict/timeout exit code requested from flock (`-E 75`). */
const FLOCK_CONFLICT_EXIT_CODE = 75;
/** How long the release helper may take before it is terminated. */
const RELEASE_TIMEOUT_MS = 2_000;
/** Ready marker emitted by the helper only after the lock is held. */
const READY_MARKER = 'DESS_LOCK_READY';

export type SyncLockScope = 'run' | 'source';
export type SyncLockStatus = 'ACQUIRED' | 'BUSY' | 'UNAVAILABLE';

export interface SyncLockHandle {
  readonly lockPath: string;
  /** Idempotent; resolves after the helper process exits (or is killed). */
  release(): Promise<void>;
}

export interface SyncLockResult {
  readonly status: SyncLockStatus;
  readonly lockPath: string;
  readonly handle: SyncLockHandle | null;
  /** Sanitized local diagnostic (null on success). */
  readonly message: string | null;
}

export interface AcquireSyncLockOptions {
  readonly scope: SyncLockScope;
  /** Database path whose source/run identity is being protected. */
  readonly databasePath: string;
  /** Required for `scope: 'source'`; ignored for a run lock. */
  readonly sourceId?: string;
  /** Override for tests; defaults to a per-user temp directory. */
  readonly lockRoot?: string;
  /** Override for tests; defaults to /usr/bin/flock (or `flock` on PATH). */
  readonly flockPath?: string;
  /**
   * Bounded acquisition wait. 0 (default) means immediate/non-blocking.
   * A caller must always receive an answer; there is no unbounded wait.
   */
  readonly timeoutMs?: number;
}

/** Default lock directory: outside the repository, per user/process tmp. */
export function defaultLockRoot(): string {
  const configured = process.env.DESS_SYNC_LOCK_DIR;
  if (typeof configured === 'string' && configured.trim().length > 0) {
    return resolve(configured.trim());
  }
  return join(tmpdir(), 'dess-intel-sync-locks');
}

/** Resolve the standard Ubuntu flock executable, with a PATH fallback. */
export function defaultFlockPath(): string {
  return existsSync('/usr/bin/flock') ? '/usr/bin/flock' : 'flock';
}

/**
 * Stable lock path for one (database, scope, source) identity. The filename
 * contains only a truncated hash, never a raw path or source content.
 */
export function lockPathFor(options: {
  scope: SyncLockScope;
  databasePath: string;
  sourceId?: string;
  lockRoot?: string;
}): string {
  const root = resolve(options.lockRoot ?? defaultLockRoot());
  const identity = [
    resolve(options.databasePath),
    options.scope,
    options.scope === 'source' ? options.sourceId ?? '' : '',
  ].join('\u0000');
  const digest = createHash('sha256').update(identity, 'utf8').digest('hex').slice(0, 32);
  return join(root, `${options.scope}-${digest}.lock`);
}

function waitForReady(
  child: ChildProcess,
  timeoutMs: number,
): Promise<{ ready: boolean; message: string | null }> {
  return new Promise((resolveReady) => {
    let settled = false;
    let output = '';
    let errorText = '';
    const finish = (ready: boolean, message: string | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveReady({ ready, message });
    };
    const timer = setTimeout(() => {
      finish(false, 'lock helper did not report acquisition before the bounded deadline');
    }, Math.max(2_000, timeoutMs + 2_000));
    timer.unref?.();
    child.stdout?.on('data', (chunk: Buffer | string) => {
      output += chunk.toString();
      if (output.includes(READY_MARKER)) finish(true, null);
    });
    child.stderr?.on('data', (chunk: Buffer | string) => {
      if (errorText.length < 200) errorText += chunk.toString();
    });
    child.once('error', (error: Error) => {
      finish(false, `flock is unavailable: ${error.message}`);
    });
    child.once('exit', (code) => {
      if (settled) return;
      if (code === FLOCK_CONFLICT_EXIT_CODE) {
        finish(false, 'another synchronization already holds this lock');
      } else {
        const detail = errorText.replace(/[\r\n]+/g, ' ').trim().slice(0, 160);
        finish(false, `lock helper exited with code ${String(code)}${detail.length > 0 ? `: ${detail}` : ''}`);
      }
    });
  });
}

/**
 * Acquire one lock. BUSY is a controlled, expected result (not an error), and
 * UNAVAILABLE means the OS lock facility itself could not be used.
 */
export async function acquireSyncLock(options: AcquireSyncLockOptions): Promise<SyncLockResult> {
  const lockPath = lockPathFor(options);
  const timeoutMs = options.timeoutMs ?? 0;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
    throw new TypeError('[DESS] lock timeoutMs must be a finite non-negative number');
  }
  try {
    mkdirSync(dirname(lockPath), { recursive: true });
  } catch (cause) {
    return {
      status: 'UNAVAILABLE',
      lockPath,
      handle: null,
      message: `lock directory is not usable: ${cause instanceof Error ? cause.message : String(cause)}`,
    };
  }

  const flockPath = options.flockPath ?? defaultFlockPath();
  const timeoutSeconds = Math.ceil(timeoutMs / 1_000);
  const child = spawn(
    flockPath,
    [
      '--exclusive',
      '--timeout',
      String(timeoutSeconds),
      '--conflict-exit-code',
      String(FLOCK_CONFLICT_EXIT_CODE),
      lockPath,
      '/bin/sh',
      '-c',
      `printf ${READY_MARKER}; exec cat`,
    ],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  );

  const readiness = await waitForReady(child, timeoutMs);
  if (!readiness.ready) {
    try {
      child.stdin?.end();
    } catch {
      /* already gone */
    }
    const busy = readiness.message === 'another synchronization already holds this lock';
    return {
      status: busy ? 'BUSY' : 'UNAVAILABLE',
      lockPath,
      handle: null,
      message: readiness.message,
    };
  }

  let released = false;
  const handle: SyncLockHandle = {
    lockPath,
    release: async (): Promise<void> => {
      if (released) return;
      released = true;
      if (child.exitCode !== null || child.signalCode !== null) return;
      try {
        child.stdin?.end();
      } catch {
        /* already closed */
      }
      await new Promise<void>((resolveRelease) => {
        let finished = false;
        const finish = (): void => {
          if (finished) return;
          finished = true;
          clearTimeout(timer);
          resolveRelease();
        };
        const timer = setTimeout(() => {
          try {
            child.kill('SIGTERM');
          } catch {
            /* already gone */
          }
          finish();
        }, RELEASE_TIMEOUT_MS);
        timer.unref?.();
        child.once('exit', finish);
      });
    },
  };
  return { status: 'ACQUIRED', lockPath, handle, message: null };
}
