/**
 * [DESS] Phase 6M.2.4 — CLI separation, safety and compatibility.
 *
 * Preview is read-only by default; --create-campaign persists one READY
 * campaign without execution; execution is separately authorized later.
 * Fully offline on temporary fixture DBs.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { LocalStore } from '../src/core/db/local-store';
import { runScheduledSync } from '../src/core/sync/scheduled-sync';
import {
  parseBatchCliArgs,
  runBatchCli,
  type BatchCliIo,
} from '../scripts/verify-intel-batch';
import { SOURCEC_SOURCE_ID } from '../src/core/sync/source-registry';
import { inspectDatabase } from './helpers';
import {
  activateFixtureSnapshot,
  buildFixtureManifest,
  cleanupM2Dir,
  makeM2Dir,
  M2_NOW,
  writeFixtureManifest,
  type FixtureManifestBundle,
} from './phase-6m2-fixture';

let dir = '';
let dbPath = '';
let manifestPath = '';
let bundle: FixtureManifestBundle;
let store: LocalStore;

function io(): BatchCliIo & { outLines: string[]; errLines: string[] } {
  const result: BatchCliIo & { outLines: string[]; errLines: string[] } = {
    outLines: [],
    errLines: [],
    out(line) {
      this.outLines.push(line);
    },
    err(line) {
      this.errLines.push(line);
    },
  };
  return result;
}

function sha256File(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

function openStore(): LocalStore {
  return new LocalStore({
    databasePath: dbPath,
    autoSeedIfEmpty: false,
    maintenance: false,
  });
}

beforeEach(() => {
  dir = makeM2Dir();
  dbPath = join(dir, 'dess.sqlite');
  bundle = buildFixtureManifest();
  const paths = writeFixtureManifest(dir, bundle);
  manifestPath = paths.manifestPath;
  store = openStore();
  activateFixtureSnapshot(store, bundle);
});

afterEach(() => {
  try {
    store.close();
  } catch { /* already closed */ }
  cleanupM2Dir(dir);
});

function deps(capture: BatchCliIo) {
  return {
    io: capture,
    clock: () => M2_NOW,
    campaignIdFactory: () => 'campaign-m2-cli',
    createDns: () => {
      throw new Error('DNS must never be constructed by a manifest command');
    },
    manifestApproval: bundle.approval,
  };
}

describe('Phase 6M.2.4 — CLI parser and operation separation', () => {
  it('parses --manifest preview as mutually exclusive and dry-run by default', () => {
    const parsed = parseBatchCliArgs(['--manifest', manifestPath]);
    expect(parsed.ok).toBe(true);
    expect(parsed.manifestPath).toBe(manifestPath);
    expect(parsed.createCampaign).toBe(false);
    expect(parsed.execute).toBe(false);
    expect(parsed.dryRun).toBe(true);
  });

  it('parses --manifest --create-campaign as a distinct non-executing operation', () => {
    const parsed = parseBatchCliArgs(['--manifest', manifestPath, '--create-campaign', '--json']);
    expect(parsed.ok).toBe(true);
    expect(parsed.createCampaign).toBe(true);
    expect(parsed.execute).toBe(false);
    expect(parsed.json).toBe(true);
  });

  it('rejects --manifest --execute', () => {
    const parsed = parseBatchCliArgs(['--manifest', manifestPath, '--execute']);
    expect(parsed.ok).toBe(false);
    expect(parsed.usage).toMatch(/separate authorization/u);
  });

  it('rejects every conflicting input, preview and execution flag with --manifest', () => {
    const conflicts = [
      ['--source', 'sourcec'],
      ['--input-file', 'domains.txt'],
      ['--limit', '10'],
      ['--all'],
      ['--sample-size', '10', '--sample-seed', 's'],
      ['--resume', 'campaign-1'],
      ['--status', 'campaign-1'],
      ['--retry-failed', '--resume', 'campaign-1'],
      ['--force-reassess'],
      ['--dry-run'],
    ];
    for (const flags of conflicts) {
      const parsed = parseBatchCliArgs(['--manifest', manifestPath, ...flags]);
      expect(parsed.ok).toBe(false);
      expect(parsed.usage).toMatch(/mutually exclusive/u);
    }
  });

  it('rejects --create-campaign without --manifest', () => {
    const parsed = parseBatchCliArgs(['--create-campaign']);
    expect(parsed.ok).toBe(false);
    expect(parsed.usage).toMatch(/requires --manifest/u);
  });

  it('preview is strictly read-only, preserves warnings and never creates a campaign', async () => {
    const before = sha256File(dbPath);
    const capture = io();
    const code = await runBatchCli(
      ['--db', dbPath, '--manifest', manifestPath, '--json'],
      deps(capture),
    );
    expect(code).toBe(0);
    expect(sha256File(dbPath)).toBe(before);
    const payload = JSON.parse(capture.outLines.join('\n'));
    expect(payload).toMatchObject({
      mode: 'manifest-preview',
      execute: false,
      createCampaign: false,
      action: 'would-create-ready-campaign',
      executionAuthorized: false,
      sideEffects: 'none',
      snapshotFreshness: { state: 'FRESH', ageMs: 1000 },
      existingCampaign: null,
    });
    expect(payload.manifest.sha256).toBe(bundle.sha256);
    expect(payload.manifest.selectedKindCounts).toEqual({ root_domain: 92, exact_host: 8 });
    expect(payload.manifest.warnings).toEqual(bundle.raw.warnings);
    expect(payload.sampleSubjects).toHaveLength(10);
    expect(payload.sampleSubjectsTruncated).toBe(90);
    const db = inspectDatabase(dbPath);
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(0);
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(0);
      expect((db.prepare('SELECT COUNT(*) AS n FROM domain_assessments').get() as { n: number }).n).toBe(0);
    } finally {
      db.close();
    }
  });

  it('text preview reports manifest identity, freshness and no side effects', async () => {
    const capture = io();
    expect(await runBatchCli(['--db', dbPath, '--manifest', manifestPath], deps(capture))).toBe(0);
    const text = capture.outLines.join('\n');
    expect(text).toContain('warnings=1');
    expect(text).toContain('root_domain=92 exact_host=8');
    expect(text).toContain('no campaign, no DNS, no SMTP, no assessment, no database write');
    expect(text).toContain('execution requires separate authorization');
  });

  it('--create-campaign persists one READY campaign and 100 PENDING items without execution', async () => {
    const capture = io();
    const code = await runBatchCli(
      ['--db', dbPath, '--manifest', manifestPath, '--create-campaign', '--json'],
      deps(capture),
    );
    expect(code).toBe(0);
    const payload = JSON.parse(capture.outLines.join('\n'));
    expect(payload).toMatchObject({
      mode: 'manifest-create',
      created: true,
      campaignId: 'campaign-m2-cli',
      status: 'READY',
      execute: false,
      executed: false,
      dnsPerformed: false,
      smtpAttempted: false,
      assessmentsPersisted: 0,
      executionAuthorized: false,
      progress: { totalItems: 100, pending: 100, status: 'READY' },
    });
    expect(payload.manifest.sha256).toBe(bundle.sha256);
    const db = inspectDatabase(dbPath);
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(1);
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(100);
      expect((db.prepare("SELECT COUNT(*) AS n FROM assessment_campaign_items WHERE status = 'PENDING'").get() as { n: number }).n).toBe(100);
      expect((db.prepare('SELECT COUNT(*) AS n FROM domain_assessments').get() as { n: number }).n).toBe(0);
    } finally {
      db.close();
    }
  });

  it('repeated --create-campaign is idempotent and reports existing campaign', async () => {
    const first = io();
    expect(
      await runBatchCli(
        ['--db', dbPath, '--manifest', manifestPath, '--create-campaign', '--json'],
        deps(first),
      ),
    ).toBe(0);
    const second = io();
    expect(
      await runBatchCli(
        ['--db', dbPath, '--manifest', manifestPath, '--create-campaign', '--json'],
        deps(second),
      ),
    ).toBe(0);
    expect(JSON.parse(first.outLines.join('\n')).created).toBe(true);
    expect(JSON.parse(second.outLines.join('\n'))).toMatchObject({
      created: false,
      campaignId: 'campaign-m2-cli',
      action: 'idempotent-existing-campaign',
    });
    const db = inspectDatabase(dbPath);
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaigns').get() as { n: number }).n).toBe(1);
      expect((db.prepare('SELECT COUNT(*) AS n FROM assessment_campaign_items').get() as { n: number }).n).toBe(100);
    } finally {
      db.close();
    }
  });

  it('status reads manifest campaigns while generic resume/retry rejects them', async () => {
    const create = io();
    await runBatchCli(
      ['--db', dbPath, '--manifest', manifestPath, '--create-campaign', '--json'],
      deps(create),
    );
    const status = io();
    expect(await runBatchCli(['--db', dbPath, '--status', 'campaign-m2-cli', '--json'], deps(status))).toBe(0);
    expect(JSON.parse(status.outLines.join('\n')).progress).toMatchObject({
      status: 'READY',
      manifestSha256: bundle.sha256,
      pending: 100,
    });
    for (const flags of [
      ['--resume', 'campaign-m2-cli', '--execute'],
      ['--resume', 'campaign-m2-cli', '--retry-failed', '--execute'],
      ['--resume', 'campaign-m2-cli'],
    ]) {
      const capture = io();
      expect(await runBatchCli(['--db', dbPath, ...flags], deps(capture))).toBe(2);
      expect(capture.errLines.join('\n')).toContain('MANIFEST_CAMPAIGN_EXECUTION_LOCKED');
    }
    expect(store.getAssessmentCampaign('campaign-m2-cli')?.status).toBe('READY');
  });

  it('rejects stale manifests in preview and creation without writing a campaign', async () => {
    const staleClock = bundle.approval.retrievedAt + 73 * 3_600_000;
    for (const extra of [[], ['--create-campaign']]) {
      const capture = io();
      const code = await runBatchCli(
        ['--db', dbPath, '--manifest', manifestPath, '--json', ...extra],
        { ...deps(capture), clock: () => staleClock },
      );
      expect(code).toBe(2);
      expect(capture.errLines.join('\n')).toContain('MANIFEST_SNAPSHOT_STALE');
    }
    expect(store.getAssessmentCampaignByManifestSha256(bundle.sha256)).toBeNull();
  });

  it('rejects tampered manifest bytes before opening a writable DB', async () => {
    const before = sha256File(dbPath);
    const tampered = Buffer.from(`${readFileSync(manifestPath, 'utf8')}\n`, 'utf8');
    writeFileSync(manifestPath, tampered);
    const capture = io();
    const code = await runBatchCli(
      ['--db', dbPath, '--manifest', manifestPath, '--create-campaign'],
      {
        ...deps(capture),
        manifestApproval: {
          ...bundle.approval,
          sha256: createHash('sha256').update(tampered).digest('hex'),
          bytes: tampered.length,
        },
      },
    );
    expect(code).toBe(2);
    expect(capture.errLines.join('\n')).toContain('MANIFEST_SIDECAR_MISMATCH');
    expect(sha256File(dbPath)).toBe(before);
    expect(store.getAssessmentCampaignByManifestSha256(bundle.sha256)).toBeNull();
  });

  it('scheduled source sync never claims or executes a READY manifest campaign', async () => {
    const create = io();
    await runBatchCli(
      ['--db', dbPath, '--manifest', manifestPath, '--create-campaign', '--json'],
      deps(create),
    );
    const sourceFixture = join(dir, 'sourcec.txt');
    writeFileSync(sourceFixture, `${[...bundle.hostnames, ...bundle.exclusionHostnames].join('\n')}\n`);
    const lockRoot = join(dir, 'locks');
    mkdirSync(lockRoot, { recursive: true });
    const result = await runScheduledSync({
      store,
      sourceIds: [SOURCEC_SOURCE_ID],
      fixturePaths: { [SOURCEC_SOURCE_ID]: sourceFixture },
      now: () => M2_NOW,
      lockRoot,
      runId: 'm2-scheduled-check',
    });
    expect(result.ok).toBe(true);
    expect(store.getAssessmentCampaign('campaign-m2-cli')).toMatchObject({
      status: 'READY',
      manifestSha256: bundle.sha256,
    });
    expect(
      store.listAssessmentCampaignItems('campaign-m2-cli', 1000).every((item) => item.status === 'PENDING'),
    ).toBe(true);
    expect(store.getDomainAssessmentStatusSummary({ nowMs: M2_NOW }).totalAssessments).toBe(0);
  });

  it('keeps legacy preview modes working alongside manifest support', async () => {
    const capture = io();
    expect(
      await runBatchCli(
        ['--db', dbPath, '--source', 'sourcec', '--limit', '5', '--json'],
        deps(capture),
      ),
    ).toBe(0);
    expect(JSON.parse(capture.outLines.join('\n')).mode).toBe('create-preview');
  });
});
