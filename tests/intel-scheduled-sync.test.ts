/**
 * [DESS] Phase 6H test suite — scheduled synchronization runner, failure
 * isolation, locking, last-good preservation and enforcement isolation.
 *
 * Fully offline: controlled fixtures are imported through the real Phase 6B
 * importer; no network, DNS, SMTP or MMDB access is used. Locks use the real
 * util-linux flock where available, with isolated temporary lock roots.
 */
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { LocalStore } from '../src/core/db/local-store';
import { runIntelSourceImport } from '../src/core/sync/importer';
import {
  runScheduledSync,
  type ScheduledSyncLogEvent,
} from '../src/core/sync/scheduled-sync';
import { collectIntelligenceStatus } from '../src/core/sync/status';
import {
  acquireSyncLock,
  lockPathFor,
} from '../src/core/sync/sync-lock';
import {
  FAKEFILTER_SOURCE_ID,
  SOURCEC_SOURCE_ID,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';
import { importSelectedSourcesLocked } from '../scripts/sync-intelligence';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const T0 = 1_790_000_000_000;
const HOUR = 60 * 60 * 1000;
const FF_T = 1_760_000_000;

let tempDir = '';
let dbPath = '';
let lockRoot = '';
let store: LocalStore;
let currentNow = T0;

beforeEach(() => {
  tempDir = makeTempDir('dess-scheduled-sync-');
  dbPath = join(tempDir, 'dess.sqlite');
  lockRoot = join(tempDir, 'locks');
  store = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
  currentNow = T0;
});

afterEach(() => {
  try {
    store.close();
  } catch {
    /* already closed */
  }
  cleanupTempDir(tempDir);
});

function writeFixture(name: string, content: string): string {
  const path = join(tempDir, name);
  writeFileSync(path, content);
  return path;
}

function fakeFilterArtifact(hosts: readonly string[]): string {
  const domains: Record<string, unknown> = {};
  for (const host of hosts) {
    domains[host] = {
      providers: ['temp-mail.test'],
      hosts: { [host]: { firstseen: 1_700_000_001, lastseen: 1_760_000_001 } },
    };
  }
  return JSON.stringify({ version: 2, t: FF_T, domains });
}

function goodFakeFilter(name = 'fakefilter.json', hosts: readonly string[] = ['ff.test']): string {
  return writeFixture(name, fakeFilterArtifact(hosts));
}

function goodSourceC(name = 'sourcec.txt', hosts: readonly string[] = ['sc.test']): string {
  return writeFixture(name, `${hosts.join('\n')}\n`);
}

function badFakeFilter(name = 'bad-fakefilter.json'): string {
  /* Structurally valid JSON v2 with no domains → deterministic EMPTY_FEED. */
  return writeFixture(name, JSON.stringify({ version: 2, t: FF_T, domains: {} }));
}

function badSourceC(name = 'bad-sourcec.txt'): string {
  return writeFixture(name, '');
}

function fixtures(
  ff: string,
  sc: string,
): Partial<Record<IntelSourceId, string>> {
  return { [FAKEFILTER_SOURCE_ID]: ff, [SOURCEC_SOURCE_ID]: sc };
}

async function run(
  fixtureMap: Partial<Record<IntelSourceId, string>>,
  sourceIds?: readonly IntelSourceId[],
): Promise<Awaited<ReturnType<typeof runScheduledSync>>> {
  return runScheduledSync({
    store,
    ...(sourceIds === undefined ? {} : { sourceIds }),
    fixturePaths: fixtureMap,
    now: () => currentNow,
    lockRoot,
    logger: () => undefined,
  });
}

function sourceResult(
  result: Awaited<ReturnType<typeof runScheduledSync>>,
  sourceId: IntelSourceId,
) {
  const found = result.sources.find((source) => source.sourceId === sourceId);
  if (found === undefined) throw new Error(`missing source result ${sourceId}`);
  return found;
}

describe('scheduled runner success and order', () => {
  it('attempts FakeFilter and Source C once each, in registry order', async () => {
    const ff = goodFakeFilter();
    const sc = goodSourceC();
    const calls: IntelSourceId[] = [];
    const events: ScheduledSyncLogEvent[] = [];
    const result = await runScheduledSync({
      store,
      fixturePaths: fixtures(ff, sc),
      now: () => currentNow,
      lockRoot,
      runId: 'run-success',
      logger: (event) => events.push(event),
      importSource: async (options) => {
        calls.push(options.sourceId);
        return runIntelSourceImport(options);
      },
    });

    expect(calls).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(result.ok).toBe(true);
    expect(result.failedSources).toEqual([]);
    expect(result.sources.map((source) => source.status)).toEqual(['SUCCEEDED', 'SUCCEEDED']);
    expect(result.runId).toBe('run-success');
    expect(result.databasePath).toBe(store.databasePath);
    for (const source of result.sources) {
      expect(source.snapshotId).not.toBeNull();
      expect(source.artifactSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(source.entryCount).toBe(1);
      expect(source.lastGoodAvailable).toBe(true);
      expect(source.lastGoodSnapshotId).toBe(source.snapshotId);
      expect(source.freshness).toBe('FRESH');
      expect(source.failureCode).toBeNull();
    }
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
    expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(1);
    expect(events.map((event) => event.event)).toEqual([
      'run_start',
      'source_result',
      'source_result',
      'run_end',
    ]);
    const sourceEvents = events.filter((event) => event.event === 'source_result');
    expect(sourceEvents.map((event) => (event as { sourceId: string }).sourceId)).toEqual([
      FAKEFILTER_SOURCE_ID,
      SOURCEC_SOURCE_ID,
    ]);
  });

  it('reports an identical artifact as UNCHANGED while committing a fresh successful snapshot', async () => {
    const ff = goodFakeFilter();
    const first = await run(fixtures(ff, goodSourceC()), [FAKEFILTER_SOURCE_ID]);
    const firstSuccess = store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 });
    expect(first.sources[0].status).toBe('SUCCEEDED');

    currentNow = T0 + HOUR;
    const second = await run(fixtures(ff, goodSourceC()), [FAKEFILTER_SOURCE_ID]);
    expect(second.sources[0].status).toBe('UNCHANGED');
    expect(second.sources[0].snapshotId).not.toBe(first.sources[0].snapshotId);
    expect(second.sources[0].artifactSha256).toBe(first.sources[0].artifactSha256);
    const freshness = store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: currentNow });
    expect(freshness.state).toBe('FRESH');
    expect(freshness.lastSuccessAt).toBe(T0 + HOUR);
    expect(freshness.lastGoodSnapshotId).toBe(second.sources[0].snapshotId);
    expect(firstSuccess.lastSuccessAt).toBe(T0);
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID, 5)).toHaveLength(2);
  });
});

describe('failure isolation and last-good preservation', () => {
  it('FakeFilter failure does not prevent Source C and retains FakeFilter last-good', async () => {
    await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
    const goodFfSnapshot = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)?.snapshotId;
    const goodScSnapshot = store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)?.snapshotId;

    currentNow = T0 + HOUR;
    const result = await run(
      fixtures(badFakeFilter('bad-ff.json'), goodSourceC('new-sc.txt', ['new-sc.test'])),
      undefined,
    );
    const ff = sourceResult(result, FAKEFILTER_SOURCE_ID);
    const sc = sourceResult(result, SOURCEC_SOURCE_ID);

    expect(result.ok).toBe(false);
    expect(result.failedSources).toEqual([FAKEFILTER_SOURCE_ID]);
    expect(ff.status).toBe('FAILED');
    expect(ff.failureCode).toBe('EMPTY_FEED');
    expect(ff.snapshotId).toBeNull();
    expect(ff.lastGoodAvailable).toBe(true);
    expect(ff.lastGoodSnapshotId).toBe(goodFfSnapshot);
    expect(ff.freshness).toBe('DEGRADED');
    expect(ff.entryCount).toBe(1);
    expect(sc.status).toBe('SUCCEEDED');
    expect(sc.snapshotId).not.toBe(goodScSnapshot);
    expect(sc.freshness).toBe('FRESH');
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)?.snapshotId).toBe(goodFfSnapshot);
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
  });

  it('Source C failure does not undo FakeFilter’s committed snapshot', async () => {
    await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
    const oldFf = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)?.snapshotId;
    const oldSc = store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)?.snapshotId;

    currentNow = T0 + HOUR;
    const result = await run(
      fixtures(goodFakeFilter('new-ff.json', ['new-ff.test']), badSourceC()),
      undefined,
    );
    const ff = sourceResult(result, FAKEFILTER_SOURCE_ID);
    const sc = sourceResult(result, SOURCEC_SOURCE_ID);

    expect(ff.status).toBe('SUCCEEDED');
    expect(ff.snapshotId).not.toBe(oldFf);
    expect(ff.entryCount).toBe(1);
    expect(sc.status).toBe('FAILED');
    expect(sc.failureCode).toBe('EMPTY');
    expect(sc.snapshotId).toBeNull();
    expect(sc.lastGoodAvailable).toBe(true);
    expect(sc.lastGoodSnapshotId).toBe(oldSc);
    expect(store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)?.snapshotId).toBe(oldSc);
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)?.snapshotId).toBe(ff.snapshotId);
    expect(result.ok).toBe(false);
    expect(result.failedSources).toEqual([SOURCEC_SOURCE_ID]);
  });

  it('represents both failures independently without retrying either source', async () => {
    const calls: IntelSourceId[] = [];
    const result = await runScheduledSync({
      store,
      fixturePaths: fixtures(badFakeFilter(), badSourceC()),
      now: () => currentNow,
      lockRoot,
      logger: () => undefined,
      importSource: async (options) => {
        calls.push(options.sourceId);
        return runIntelSourceImport(options);
      },
    });
    expect(calls).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(result.ok).toBe(false);
    expect(result.failedSources).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(result.sources.map((source) => source.status)).toEqual(['FAILED', 'FAILED']);
    expect(result.sources.map((source) => source.failureCode)).toEqual(['EMPTY_FEED', 'EMPTY']);
    expect(result.sources.every((source) => source.lastGoodAvailable === false)).toBe(true);
    expect(result.sources.every((source) => source.entryCount === 0)).toBe(true);
  });

  it('does not let one source refresh another source’s freshness', async () => {
    await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
    const ffBefore = store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 });
    const scBefore = store.getSourceFreshness(SOURCEC_SOURCE_ID, { nowMs: T0 });

    currentNow = T0 + 48 * HOUR;
    await run(fixtures(goodFakeFilter('ff-same.json'), goodSourceC('sc-new.txt', ['sc-new.test'])), [
      SOURCEC_SOURCE_ID,
    ]);

    const ffAfter = store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: currentNow });
    const scAfter = store.getSourceFreshness(SOURCEC_SOURCE_ID, { nowMs: currentNow });
    expect(ffAfter.lastSuccessAt).toBe(ffBefore.lastSuccessAt);
    expect(ffAfter.lastGoodSnapshotId).toBe(ffBefore.lastGoodSnapshotId);
    expect(scAfter.lastSuccessAt).toBe(T0 + 48 * HOUR);
    expect(scAfter.lastGoodSnapshotId).not.toBe(scBefore.lastGoodSnapshotId);

    /* Existing 72-hour boundary is inherited unchanged and independent. */
    const statusAt73 = collectIntelligenceStatus(store, { nowMs: T0 + 73 * HOUR });
    const ffStatus = statusAt73.sources.find((source) => source.sourceId === FAKEFILTER_SOURCE_ID);
    const scStatus = statusAt73.sources.find((source) => source.sourceId === SOURCEC_SOURCE_ID);
    expect(ffStatus?.state).toBe('STALE');
    expect(scStatus?.state).toBe('FRESH');
    expect(ffStatus?.currentEntryCount).toBe(1);
    expect(scStatus?.currentEntryCount).toBe(1);
  });
});

describe('locking and overlap protection', () => {
  it('reports LOCKED for a held source and still attempts the other source', async () => {
    const held = await acquireSyncLock({
      scope: 'source',
      databasePath: dbPath,
      sourceId: FAKEFILTER_SOURCE_ID,
      lockRoot,
    });
    expect(held.status).toBe('ACQUIRED');
    try {
      const result = await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
      const ff = sourceResult(result, FAKEFILTER_SOURCE_ID);
      const sc = sourceResult(result, SOURCEC_SOURCE_ID);
      expect(ff.status).toBe('LOCKED');
      expect(ff.failureCode).toBe('SOURCE_LOCKED');
      expect(ff.snapshotId).toBeNull();
      expect(sc.status).toBe('SUCCEEDED');
      expect(result.ok).toBe(false);
      expect(result.failedSources).toEqual([FAKEFILTER_SOURCE_ID]);
      expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toBeNull();
      expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(1);
    } finally {
      await held.handle?.release();
    }

    const retry = await run(fixtures(goodFakeFilter('ff-retry.json'), goodSourceC()), [
      FAKEFILTER_SOURCE_ID,
    ]);
    expect(retry.sources[0].status).toBe('SUCCEEDED');
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
  });

  it('a run-level lock rejects a second scheduled run until released', async () => {
    const first = await acquireSyncLock({ scope: 'run', databasePath: dbPath, lockRoot });
    expect(first.status).toBe('ACQUIRED');
    const second = await acquireSyncLock({ scope: 'run', databasePath: dbPath, lockRoot });
    expect(second.status).toBe('BUSY');
    expect(second.handle).toBeNull();
    await first.handle?.release();
    const third = await acquireSyncLock({ scope: 'run', databasePath: dbPath, lockRoot });
    expect(third.status).toBe('ACQUIRED');
    await third.handle?.release();
  });

  it.skipIf(!existsSync('/usr/bin/flock'))(
    'recovers a crashed holder’s kernel lock without deleting a live process’s lock',
    async () => {
      const flock = '/usr/bin/flock';
      /* Create the lock file/parent first. */
      const seed = await acquireSyncLock({
        scope: 'source',
        databasePath: dbPath,
        sourceId: FAKEFILTER_SOURCE_ID,
        lockRoot,
      });
      await seed.handle?.release();
      const path = lockPathFor({
        scope: 'source',
        databasePath: dbPath,
        sourceId: FAKEFILTER_SOURCE_ID,
        lockRoot,
      });
      mkdirSync(dirname(path), { recursive: true });
      const holder = spawn(flock, ['-n', path, 'cat'], { stdio: ['pipe', 'ignore', 'ignore'] });
      try {
        await new Promise((resolve) => setTimeout(resolve, 150));
        const busy = await acquireSyncLock({
          scope: 'source',
          databasePath: dbPath,
          sourceId: FAKEFILTER_SOURCE_ID,
          lockRoot,
        });
        expect(busy.status).toBe('BUSY');
        holder.kill('SIGKILL');
        await once(holder, 'exit');
        const recovered = await acquireSyncLock({
          scope: 'source',
          databasePath: dbPath,
          sourceId: FAKEFILTER_SOURCE_ID,
          lockRoot,
        });
        expect(recovered.status).toBe('ACQUIRED');
        await recovered.handle?.release();
      } finally {
        if (holder.exitCode === null && holder.signalCode === null) holder.kill('SIGKILL');
      }
    },
  );

  it('manual CLI imports use the same source lock and report LOCKED without importing', async () => {
    const held = await acquireSyncLock({
      scope: 'source',
      databasePath: dbPath,
      sourceId: FAKEFILTER_SOURCE_ID,
      lockRoot,
    });
    const fixture = goodFakeFilter();
    try {
      const blocked = await importSelectedSourcesLocked([FAKEFILTER_SOURCE_ID], store, {
        dryRun: false,
        fixturePath: fixture,
        lockRoot,
      });
      expect(blocked[0].lockStatus).toBe('BUSY');
      expect(blocked[0].result).toBeNull();
      expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toBeNull();
    } finally {
      await held.handle?.release();
    }
    const allowed = await importSelectedSourcesLocked([FAKEFILTER_SOURCE_ID], store, {
      dryRun: false,
      fixturePath: fixture,
      lockRoot,
    });
    expect(allowed[0].lockStatus).toBe('ACQUIRED');
    expect(allowed[0].result?.ok).toBe(true);
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
  });
});

describe('status reporting', () => {
  it('reports last success/attempt, entries, snapshot/hash, freshness and last failure', async () => {
    await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
    const ffSnapshot = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    currentNow = T0 + HOUR;
    await run(
      fixtures(badFakeFilter('status-bad-ff.json'), goodSourceC('status-sc.txt', ['status-sc.test'])),
      undefined,
    );

    const report = collectIntelligenceStatus(store, { nowMs: T0 + 2 * HOUR });
    expect(report.databasePath).toBe(dbPath);
    const ff = report.sources.find((source) => source.sourceId === FAKEFILTER_SOURCE_ID);
    expect(ff).toMatchObject({
      state: 'DEGRADED',
      lastAttemptedAt: T0 + HOUR,
      lastSuccessAt: T0,
      lastGoodSnapshotId: ffSnapshot?.snapshotId,
      lastGoodSha256: ffSnapshot?.artifactSha256,
      lastAttemptFailed: true,
      lastGoodAvailable: true,
      currentEntryCount: 1,
      enforcementEligibility: 'INELIGIBLE',
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
    });
    expect(ff?.lastFailure?.code).toBe('EMPTY_FEED');
    expect(ff?.lastFailure?.at).toBe(T0 + HOUR);
    const sc = report.sources.find((source) => source.sourceId === SOURCEC_SOURCE_ID);
    expect(sc).toMatchObject({
      state: 'FRESH',
      lastAttemptFailed: false,
      lastGoodAvailable: true,
      currentEntryCount: 1,
    });
    expect(sc?.lastFailure).toBeNull();
  });
});

describe('isolation from enforcement, scoring, velocity and MaxMind', () => {
  it('imports no startup, MaxMind, DNS, SMTP, scoring or classification module', () => {
    const sources = [
      join(process.cwd(), 'src/core/sync/scheduled-sync.ts'),
      join(process.cwd(), 'scripts/scheduled-sync-intelligence.ts'),
    ].map((path) => readFileSync(path, 'utf8'));
    for (const source of sources) {
      const imports = [...source.matchAll(/from\s+['"]([^'"]+)['"]/g)].map((match) => match[1]);
      expect(imports.length).toBeGreaterThan(0);
      expect(
        imports.filter((specifier) =>
          /maxmind|mmdb|dns-intel|smtp|risk-scoring|velocity|intel-precheck|verification|core\/index/i.test(
            specifier,
          ),
        ),
      ).toEqual([]);
    }
  });

  it('never mutates permanent lists, restrictions, assessments, velocity or logs', async () => {
    store.addBlockedDomain('keep-blocked.test', 'manual');
    store.addAllowedDomain('keep-allowed.test');
    const tables = [
      'blocked_domains',
      'blocked_mx_hosts',
      'blocked_mx_ips',
      'allowed_domains',
      'assessment_campaign_items',
      'assessment_campaigns',
      'temporary_restrictions',
      'domain_assessments',
      'verification_logs',
      'velocity_domain_observations',
      'velocity_mxip_observations',
    ] as const;
    const countsBefore = (() => {
      const raw = inspectDatabase(dbPath);
      try {
        return Object.fromEntries(
          tables.map((table) => [
            table,
            (raw.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n,
          ]),
        );
      } finally {
        raw.close();
      }
    })();

    const result = await run(fixtures(goodFakeFilter(), goodSourceC()), undefined);
    expect(result.ok).toBe(true);

    const raw = inspectDatabase(dbPath);
    try {
      for (const table of tables) {
        const count = (raw.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
        expect(count, table).toBe(countsBefore[table]);
      }
      expect((raw.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get() as { n: number }).n).toBe(1);
      expect((raw.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get() as { n: number }).n).toBe(1);
      expect((raw.prepare('SELECT COUNT(*) AS n FROM source_snapshots').get() as { n: number }).n).toBe(2);
      expect(
        (raw.prepare('SELECT COUNT(*) AS n FROM source_domain_evidence').get() as { n: number }).n,
      ).toBe(2);
    } finally {
      raw.close();
    }
  });
});
