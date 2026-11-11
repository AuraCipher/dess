/**
 * [DESS] seed-loader test suite (Phase 4).
 *
 * Exercises LocalStore.seedDomains() against temporary seed files: empty
 * files, comments, duplicates, invalid entries, missing files, statistics
 * completeness and record preservation. No network access; OD-03 (real seed
 * content) stays open — only loader behavior is tested here.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { LocalStore } from '../src/core/db/local-store';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-seed-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function makeStore(): LocalStore {
  return new LocalStore({ databasePath: join(tempDir, 'dess.sqlite'), autoSeedIfEmpty: false });
}

function writeSeedFile(name: string, lines: string[]): string {
  const path = join(tempDir, name);
  writeFileSync(path, `${lines.join('\n')}\n`, 'utf8');
  return path;
}

describe('seedDomains()', () => {
  it('imports nothing from an empty seed file', () => {
    const store = makeStore();
    const stats = store.seedDomains(writeSeedFile('empty.txt', ['']));
    expect(stats).toEqual({
      fileFound: true,
      totalLines: 1,
      validDomains: 0,
      duplicates: 0,
      invalidEntries: 0,
      inserted: 0,
      alreadyPresent: 0,
    });
    expect(store.getStats().blockedDomains).toBe(0);
    store.close();
  });

  it('ignores comment lines and blank lines', () => {
    const store = makeStore();
    const stats = store.seedDomains(writeSeedFile('comments.txt', ['# heading', '# another comment', '', '   ']));
    expect(stats.fileFound).toBe(true);
    expect(stats.totalLines).toBe(4);
    expect(stats.validDomains).toBe(0);
    expect(stats.invalidEntries).toBe(0);
    expect(stats.inserted).toBe(0);
    expect(store.getStats().blockedDomains).toBe(0);
    store.close();
  });

  it('deduplicates case-insensitively within the file', () => {
    const store = makeStore();
    const stats = store.seedDomains(writeSeedFile('dupes.txt', ['Example.com', 'EXAMPLE.com', 'example.com', 'other.com']));
    expect(stats.validDomains).toBe(2);
    expect(stats.duplicates).toBe(2);
    expect(stats.inserted).toBe(2);
    expect(stats.invalidEntries).toBe(0);
    expect(store.isBlockedDomain('example.com')).toBe(true);
    expect(store.isBlockedDomain('other.com')).toBe(true);
    store.close();
  });

  it('counts invalid entries without aborting the import', () => {
    const store = makeStore();
    const stats = store.seedDomains(
      writeSeedFile('mixed-validity.txt', ['bad_label', 'a..b.com', '-bad.com', 'good.com', 'good.com', 'ok.com']),
    );
    expect(stats.invalidEntries).toBe(3);
    expect(stats.validDomains).toBe(2);
    expect(stats.duplicates).toBe(1);
    expect(stats.inserted).toBe(2);
    expect(store.isBlockedDomain('good.com')).toBe(true);
    expect(store.isBlockedDomain('ok.com')).toBe(true);
    expect(store.isBlockedDomain('bad_label')).toBe(false);
    store.close();
  });

  it('inserts valid domains into the blocklist and RAM cache under the seed source', () => {
    const store = makeStore();
    const stats = store.seedDomains(writeSeedFile('valid.txt', ['alpha.com', 'beta.com', 'gamma.com']));
    expect(stats).toMatchObject({ fileFound: true, validDomains: 3, inserted: 3, duplicates: 0, invalidEntries: 0, alreadyPresent: 0 });
    expect(store.getStats().blockedDomains).toBe(3);
    expect([...store.exportCaches().blockedDomains].sort()).toEqual(['alpha.com', 'beta.com', 'gamma.com']);
    store.close();
    const raw = inspectDatabase(join(tempDir, 'dess.sqlite'));
    const sources = (raw.prepare('SELECT DISTINCT source FROM blocked_domains').all() as Array<{ source: string }>).map(
      (row) => row.source,
    );
    expect(sources).toEqual(['seed']);
    raw.close();
  });

  it('returns a clear non-fatal result for a missing seed file', () => {
    const store = makeStore();
    const stats = store.seedDomains(join(tempDir, 'does-not-exist.txt'));
    expect(stats).toEqual({
      fileFound: false,
      totalLines: 0,
      validDomains: 0,
      duplicates: 0,
      invalidEntries: 0,
      inserted: 0,
      alreadyPresent: 0,
    });
    expect(store.isBlockedDomain('anything.com')).toBe(false);
    expect(store.addBlockedDomain('after.com', 'manual')).toBe(true); // engine stays fully usable
    store.close();
  });

  it('preserves existing rows and counts them as alreadyPresent', () => {
    const store = makeStore();
    store.addBlockedDomain('keep.com', 'manual');
    const stats = store.seedDomains(writeSeedFile('overlap.txt', ['keep.com', 'new.com']));
    expect(stats).toMatchObject({ inserted: 1, alreadyPresent: 1, validDomains: 2 });
    store.close();
    const raw = inspectDatabase(join(tempDir, 'dess.sqlite'));
    expect(raw.prepare('SELECT source FROM blocked_domains WHERE domain = ?').get('keep.com')).toEqual({ source: 'manual' });
    raw.close();
  });

  it('reports complete statistics for a realistic mixed file', () => {
    const store = makeStore();
    store.addBlockedDomain('known.com', 'manual');
    const stats = store.seedDomains(
      writeSeedFile('mixed.txt', [
        '# disposable list snapshot',
        '',
        'mailinator.com',
        '  MAILINATOR.com  ',
        'trash-mail.com',
        'not_a_domain',
        'singlelabel',
        '# trailing comment',
        'guerrillamail.com',
      ]),
    );
    expect(stats).toEqual({
      fileFound: true,
      totalLines: 9,
      validDomains: 3,
      duplicates: 1,
      invalidEntries: 2,
      inserted: 3,
      alreadyPresent: 0,
    });
    expect(store.getStats().blockedDomains).toBe(4); // 3 seeded + 1 manual
    store.close();
  });

  it('refuses to run after close', () => {
    const store = makeStore();
    store.close();
    expect(() => store.seedDomains(join(tempDir, 'whatever.txt'))).toThrow(/closed/i);
  });
});
