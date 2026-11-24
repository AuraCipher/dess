/**
 * [DESS] Phase 6H test suite — canonical database-path identity.
 *
 * Proves the default database is project-root-resolved (not module-relative or
 * cwd-relative), identical for source and compiled layouts, independent of the
 * shell working directory and shared by every operator CLI; explicit --db
 * overrides remain exact and parent validation fails closed.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  DEFAULT_DATABASE_PATH,
  canonicalDatabasePathForModule,
  findProjectRoot,
  prepareDatabaseParent,
  resolveDatabasePath,
} from '../src/core/db/database-path';
import { DEFAULT_DATABASE_PATH as STORE_DEFAULT } from '../src/core/db/local-store';
import { parseIntelCliArgs } from '../scripts/sync-intelligence';
import { parseScheduledCliArgs } from '../scripts/scheduled-sync-intelligence';
import { parsePrecheckCliArgs } from '../scripts/precheck-intel';
import { parseReconcileCliArgs } from '../scripts/reconcile-intelligence';
import { parseVerifyCliArgs } from '../scripts/verify-intelligence';
import { cleanupTempDir, makeTempDir } from './helpers';

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-db-path-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

const PROJECT_ROOT = findProjectRoot(process.cwd());
if (PROJECT_ROOT === null) throw new Error('test must run inside the DESS project');

describe('canonical project-root resolution', () => {
  it('resolves the same database from source and compiled module layouts', () => {
    const root = join(tempDir, 'project');
    mkdirSync(join(root, 'src', 'core', 'db'), { recursive: true });
    mkdirSync(join(root, 'dist', 'src', 'core', 'db'), { recursive: true });
    writeFileSync(join(root, 'package.json'), '{}\n');
    const expected = join(root, 'src', 'core', 'data', 'dess.sqlite');
    expect(canonicalDatabasePathForModule(join(root, 'src', 'core', 'db'))).toBe(expected);
    expect(canonicalDatabasePathForModule(join(root, 'dist', 'src', 'core', 'db'))).toBe(expected);
    expect(findProjectRoot(join(root, 'dist', 'src', 'core', 'db'))).toBe(root);
  });

  it('is project-root-resolved in this repository and re-exported by LocalStore', () => {
    const expected = join(PROJECT_ROOT as string, 'src', 'core', 'data', 'dess.sqlite');
    expect(DEFAULT_DATABASE_PATH).toBe(expected);
    expect(STORE_DEFAULT).toBe(expected);
    expect(resolveDatabasePath()).toBe(expected);
  });

  it('does not depend on the shell working directory (real child process)', () => {
    const tsxCli = join(PROJECT_ROOT as string, 'node_modules', 'tsx', 'dist', 'cli.mjs');
    const sourceModule = join(PROJECT_ROOT as string, 'src', 'core', 'db', 'local-store.ts');
    const script =
      `import { DEFAULT_DATABASE_PATH } from ${JSON.stringify(sourceModule)}; ` +
      'process.stdout.write(DEFAULT_DATABASE_PATH);';
    const output = execFileSync(process.execPath, [tsxCli, '-e', script], {
      cwd: tempDir,
      encoding: 'utf8',
      timeout: 30_000,
    });
    expect(output.trim()).toBe(DEFAULT_DATABASE_PATH);
  });

  it('keeps explicit overrides exact and absolute', () => {
    const explicit = join(tempDir, 'isolated', 'custom.sqlite');
    expect(resolveDatabasePath(explicit)).toBe(resolve(explicit));
    expect(resolveDatabasePath(explicit)).not.toBe(DEFAULT_DATABASE_PATH);
    expect(() => resolveDatabasePath('   ')).toThrow(/non-empty/);
  });
});

describe('CLI database selection', () => {
  const explicit = (): string => join(tempDir, 'operator', 'selected.sqlite');

  it('every CLI leaves the default unresolved so the canonical resolver applies', () => {
    expect(parseIntelCliArgs([]).dbPath).toBeUndefined();
    expect(parseVerifyCliArgs([]).dbPath).toBeUndefined();
    expect(parseReconcileCliArgs([]).dbPath).toBeUndefined();
    expect(parsePrecheckCliArgs(['--domain', 'example.com']).dbPath).toBeUndefined();
    expect(parseScheduledCliArgs([]).dbPath).toBeUndefined();
  });

  it('every CLI preserves an explicit --db override', () => {
    const target = explicit();
    expect(parseIntelCliArgs(['--db', target]).dbPath).toBe(resolve(target));
    expect(parseVerifyCliArgs(['--db', target]).dbPath).toBe(resolve(target));
    expect(parseReconcileCliArgs(['--db', target]).dbPath).toBe(resolve(target));
    expect(
      parsePrecheckCliArgs(['--db', target, '--domain', 'example.com']).dbPath,
    ).toBe(resolve(target));
    expect(parseScheduledCliArgs(['--db', target]).dbPath).toBe(target);
  });
});

describe('parent-directory validation', () => {
  it('creates a missing nested parent and accepts it', () => {
    const databasePath = join(tempDir, 'nested', 'deeper', 'dess.sqlite');
    prepareDatabaseParent(databasePath);
    expect(existsSync(dirname(databasePath))).toBe(true);
  });

  it('fails closed when a path component is a file', () => {
    const blocker = join(tempDir, 'blocker');
    writeFileSync(blocker, 'not a directory');
    const databasePath = join(blocker, 'nested', 'dess.sqlite');
    expect(() => prepareDatabaseParent(databasePath)).toThrow(/not creatable|not a directory/);
  });
});
