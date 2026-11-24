/**
 * [DESS] db/database-path.ts — ONE canonical SQLite database location for
 * every local component (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * The runtime (`EmailShield`), the standalone HTTP API, every operator CLI and
 * the scheduled synchronization runner must open the SAME file unless the
 * operator explicitly selects another database for isolated testing. The
 * default is therefore resolved from the PROJECT ROOT (walking up to
 * `package.json`), never from the shell's current working directory and never
 * from the module's compiled location:
 *
 *   <project>/src/core/data/dess.sqlite
 *
 * The same expression resolves identically from source (`src/core/db`) and
 * from the mirrored build (`dist/src/core/db`) because both walk up to the
 * repository's `package.json`. `schema.sql` / `seed-domains.txt` remain
 * module-relative: only the persistent database moved to project-root
 * resolution, so no data migration or broad re-layout is required.
 *
 * Explicit overrides remain authoritative and are normalized to an absolute
 * path. The resolved path is local operational diagnostics only; it is never
 * exposed by the public verification API.
 */

import {
  accessSync,
  constants,
  existsSync,
  mkdirSync,
  statSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';

/** Root marker used to anchor the canonical path at the repository. */
const PROJECT_MARKER = 'package.json';
/** Bounded upward search; a repository root is always found well within it. */
const MAX_PROJECT_ROOT_DEPTH = 12;
/** Locked database filename (DESS_DECISIONS.md §1.2). */
export const DATABASE_FILENAME = 'dess.sqlite';

/**
 * Directory of this module at runtime. The compiled build (CommonJS) provides
 * `__dirname`; some ESM runners do not, in which case the source-layout
 * equivalent is used. This only seeds the upward project-root search — it is
 * not the database location itself.
 */
const MODULE_DIR: string =
  typeof __dirname === 'string' && __dirname.length > 0
    ? __dirname
    : resolve(process.cwd(), 'src', 'core', 'db');

/** Walk up from `startDirectory` to the nearest directory that has package.json. */
export function findProjectRoot(startDirectory: string): string | null {
  let directory = resolve(startDirectory);
  for (let depth = 0; depth < MAX_PROJECT_ROOT_DEPTH; depth += 1) {
    if (existsSync(join(directory, PROJECT_MARKER))) return directory;
    const parent = dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  return null;
}

/**
 * Canonical default database path for a module living in `moduleDirectory`.
 * With a project root, the path is `<root>/src/core/data/dess.sqlite` for both
 * source and compiled layouts. Without one (unusual embedded deployment), the
 * historical module-relative location is retained as a cwd-independent
 * fallback.
 */
export function canonicalDatabasePathForModule(moduleDirectory: string): string {
  const resolvedModuleDirectory = resolve(moduleDirectory);
  const projectRoot = findProjectRoot(resolvedModuleDirectory);
  if (projectRoot !== null) {
    return resolve(projectRoot, 'src', 'core', 'data', DATABASE_FILENAME);
  }
  return resolve(resolvedModuleDirectory, '..', 'data', DATABASE_FILENAME);
}

/** The canonical database path used by this process by default. */
export const DEFAULT_DATABASE_PATH: string = canonicalDatabasePathForModule(MODULE_DIR);

/**
 * Resolve the selected database. An explicit operator override wins; the
 * default is independent of the current working directory.
 */
export function resolveDatabasePath(explicitPath?: string): string {
  if (explicitPath === undefined) return DEFAULT_DATABASE_PATH;
  if (typeof explicitPath !== 'string' || explicitPath.trim().length === 0) {
    throw new TypeError('[DESS] databasePath must be a non-empty string when provided');
  }
  return resolve(explicitPath.trim());
}

/**
 * Create (when missing) and validate the selected parent directory. This makes
 * a wrong `--db` path fail immediately with a local, sanitized diagnostic
 * instead of silently creating a database in an unintended directory.
 */
export function prepareDatabaseParent(databasePath: string): void {
  const parent = dirname(resolveDatabasePath(databasePath));
  try {
    mkdirSync(parent, { recursive: true });
  } catch (cause) {
    throw new Error(`[DESS] database parent directory is not creatable: "${parent}"`, { cause });
  }
  let stats;
  try {
    stats = statSync(parent);
  } catch (cause) {
    throw new Error(`[DESS] database parent directory is not accessible: "${parent}"`, { cause });
  }
  if (!stats.isDirectory()) {
    throw new Error(`[DESS] database parent path is not a directory: "${parent}"`);
  }
  try {
    accessSync(parent, constants.W_OK | constants.X_OK);
  } catch (cause) {
    throw new Error(`[DESS] database parent directory is not writable: "${parent}"`, { cause });
  }
}
