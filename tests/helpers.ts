/**
 * Shared helpers for the DESS storage test suites (Phase 4).
 *
 * Test isolation: every suite creates its own temporary directory under the
 * preferred temp base (/tmp/opencode when available, OS tempdir fallback, or
 * DESS_TEST_TMP_DIR when set) and removes it afterwards. No network access is
 * used anywhere in these suites.
 */
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';

export function makeTempDir(prefix: string): string {
  const configured = process.env.DESS_TEST_TMP_DIR;
  try {
    const base = configured ?? '/tmp/opencode';
    mkdirSync(base, { recursive: true });
    return mkdtempSync(join(base, prefix));
  } catch {
    // Fall back to the OS temp directory when the preferred base is unavailable.
    return mkdtempSync(join(tmpdir(), prefix));
  }
}

export function cleanupTempDir(directory: string): void {
  rmSync(directory, { recursive: true, force: true });
}

/** Opens a SQLite file read-only for out-of-band assertions (schema, raw rows). */
export function inspectDatabase(path: string): Database.Database {
  return new Database(path, { readonly: true });
}
