/**
 * [DESS] build-asset copier.
 *
 * `tsc` emits only .js / .d.ts / .map files, but DESS ships runtime assets
 * (schema.sql and seed-domains.txt) next to the compiled modules. With the
 * approved `rootDir: "./"` mirror-emit layout (IC-05/AD-06) the dist/ tree
 * mirrors the repository, so every asset is copied from src/... to
 * dist/src/... at the same relative path.
 *
 * MaxMind GeoLite2-ASN.mmdb is NOT a build asset (Phase 6F): it lives outside
 * the source tree at `data/maxmind/GeoLite2-ASN.mmdb`, is operator-provided,
 * and must never be copied into `dist/` or committed.
 *
 * Cross-platform by construction: pure node:fs / node:path — no shell
 * commands. Runs automatically as part of `npm run build` (after tsc).
 */
import { cpSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';

const LOG_TAG = '[DESS]';
const PROJECT_ROOT = resolve('.');
const SOURCE_ROOT = join(PROJECT_ROOT, 'src');
const OUTPUT_ROOT = join(PROJECT_ROOT, 'dist');
const ASSET_EXTENSIONS = new Set<string>(['.sql', '.txt']);

function collectAssets(directory: string, found: string[] = []): string[] {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const entryPath = join(directory, entry.name);
    if (entry.isDirectory()) {
      collectAssets(entryPath, found);
    } else if (entry.isFile() && ASSET_EXTENSIONS.has(extname(entry.name).toLowerCase())) {
      found.push(entryPath);
    }
  }
  return found;
}

const assets = existsSync(SOURCE_ROOT) ? collectAssets(SOURCE_ROOT) : [];

if (assets.length === 0) {
  console.log(`${LOG_TAG} no runtime assets found under src/ — nothing to copy`);
} else {
  for (const asset of assets) {
    const destination = join(OUTPUT_ROOT, relative(PROJECT_ROOT, asset));
    mkdirSync(dirname(destination), { recursive: true });
    cpSync(asset, destination);
  }
  console.log(`${LOG_TAG} copied ${assets.length} runtime asset(s) into dist/`);
}
