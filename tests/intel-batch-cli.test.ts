/**
 * [DESS] Phase 6I.4 — batch campaign CLI.
 *
 * Proves the operator-facing safety contract: dry-run is the default and never
 * creates/writes a database; execution requires --execute; campaigns freeze
 * before DNS; the runner is resumable; retries are explicit; freshness reuse
 * retains the exact assessment ID; interruption yields exit 130 and PAUSED;
 * operator local parts never appear in output; and campaign execution does not
 * purge verification logs or velocity observations.
 *
 * Fully offline: injected fake DNS, temporary SQLite files and local fixtures.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  LocalStore,
  MAX_CAMPAIGN_ITEMS,
  type AssessmentCampaignCandidateInput,
  type DomainAssessmentRecord,
} from '../src/core/db/local-store';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import { OPERATOR_INPUT_ORIGIN } from '../src/core/operator-input/types';
import { SOURCEC_SOURCE_ID } from '../src/core/sync/source-registry';
import type { VerificationDnsInspector } from '../src/core/verify/types';
import { MAX_SAMPLE_SIZE } from '../src/core/verify/batch/sample-plan';
import {
  parseBatchCliArgs,
  runBatchCli,
  type BatchCliIo,
} from '../scripts/verify-intel-batch';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SNAPSHOT = 'snap-batch-cli-sourcec';
const CAMPAIGN_ID = 'campaign-cli-fixture';

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-batch-cli-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function dbPath(): string {
  return join(tempDir, 'dess.sqlite');
}

function makeStore(options: Parameters<typeof LocalStore>[0] = {}): LocalStore {
  return new LocalStore({
    databasePath: dbPath(),
    autoSeedIfEmpty: false,
    maintenance: false,
    ...options,
  });
}

function operatorCandidate(hostname: string): AssessmentCampaignCandidateInput {
  return {
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [OPERATOR_INPUT_ORIGIN],
    sourceSnapshotIds: [],
    sourceRefs: [],
    lineageState: 'UNKNOWN',
  };
}

function createOperatorCampaign(
  store: LocalStore,
  campaignId: string,
  hostnames: readonly string[],
): void {
  store.createAssessmentCampaign({
    campaignId,
    origin: 'OPERATOR_INPUT',
    candidates: hostnames.map(operatorCandidate),
    availableCount: hostnames.length,
    selectionLimit: hostnames.length,
    forceReassess: false,
    inputFileSha256: createHash('sha256').update('cli-fixture').digest('hex'),
    nowMs: NOW,
  });
}

function assessmentFor(
  hostname: string,
  assessmentId: string,
  completedAt: number,
): DomainAssessmentRecord {
  return {
    assessmentId,
    canonicalHostname: hostname,
    registrableDomain: hostname,
    sourceIds: [OPERATOR_INPUT_ORIGIN],
    sourceSnapshotIds: [],
    sourceRefs: [],
    lineageState: 'UNKNOWN',
    createdAt: completedAt - 1000,
    completedAt,
    success: true,
    dnsStatus: 'ok',
    hasMx: true,
    nullMx: false,
    usedARecordFallback: false,
    primaryMxHost: 'mx.example.test',
    primaryMxIp: '203.0.113.10',
    hasSpf: true,
    hasDmarc: false,
    mxHosts: ['mx.example.test'],
    aRecordIps: ['203.0.113.10'],
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    smtpOptIn: false,
    smtpAttempted: false,
    smtpStatus: null,
    smtpReason: null,
    smtpCode: null,
    smtpReply: null,
    smtpErrorCode: null,
    smtpDurationMs: null,
    smtpCatchAll: null,
    outcomes: ['MAIL_INFRASTRUCTURE_PRESENT'],
    componentErrors: [],
    policyVersion: 'dess-intel-assess-policy/1',
    implementationVersion: 'dess-intel-verify/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: null,
    failureMessage: null,
  };
}

function activateSourceC(store: LocalStore, hostnames: readonly string[]): void {
  store.activateSourceSnapshot({
    snapshotId: SNAPSHOT,
    sourceId: SOURCEC_SOURCE_ID,
    retrievedAt: NOW,
    artifactSha256: 'c'.repeat(64),
    artifactBytes: 1000,
    parsedCount: hostnames.length,
    acceptedCount: hostnames.length,
    rejectedCount: 0,
    duplicateCount: 0,
    sourceGeneratedAt: null,
    parserVersion: 'fixture/1',
    importerVersion: 'fixture/1',
    entries: hostnames.map((hostname) => ({
      canonicalHostname: hostname,
      registrableDomain: hostname,
      entryKind: 'root_domain',
      sourceFirstSeen: null,
      sourceLastSeen: null,
      providers: null,
    })),
    observedAt: NOW,
    lineageState: 'UNKNOWN',
  });
}

function dnsResult(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'ok',
    hasMx: true,
    mxRecords: [{ exchange: 'mx.example.test', priority: 10 }],
    mxHosts: ['mx.example.test'],
    primaryMxHost: 'mx.example.test',
    primaryMxIp: '203.0.113.10',
    primaryMxIps: ['203.0.113.10'],
    primaryMxIpStatus: 'ok',
    hasARecord: true,
    aRecordIps: ['203.0.113.10'],
    usedARecordFallback: false,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: true,
    hasDmarc: false,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 1,
    errors: [],
  };
}

function fakeDns(
  handler: (domain: string) => Promise<DnsInspectionResult> | DnsInspectionResult,
): VerificationDnsInspector & { calls: number; maxActive: number } {
  let calls = 0;
  let active = 0;
  let maxActive = 0;
  return {
    get calls() {
      return calls;
    },
    get maxActive() {
      return maxActive;
    },
    async inspectDomain(domain: string) {
      calls += 1;
      active += 1;
      maxActive = Math.max(maxActive, active);
      try {
        return await handler(domain);
      } finally {
        active -= 1;
      }
    },
  };
}

interface CapturedIo {
  readonly io: BatchCliIo;
  readonly out: string[];
  readonly err: string[];
}

function captureIo(): CapturedIo {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (line) => out.push(line), err: (line) => err.push(line) }, out, err };
}

function jsonOutput(captured: CapturedIo): Record<string, unknown> {
  return JSON.parse(captured.out[captured.out.length - 1]) as Record<string, unknown>;
}

function runSpawn(args: readonly string[]) {
  return spawnSync(
    join(process.cwd(), 'node_modules', '.bin', 'tsx'),
    ['scripts/verify-intel-batch.ts', ...args],
    { cwd: process.cwd(), encoding: 'utf8', timeout: 60_000 },
  );
}

function countRows(path: string, table: string): number {
  const db = inspectDatabase(path);
  try {
    return (db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
  } finally {
    db.close();
  }
}

/* ------------------------------------------------------------------ */
/* A. Argument parsing and safety combinations                         */
/* ------------------------------------------------------------------ */

describe('Phase 6I.4 — batch CLI arguments', () => {
  it('defaults to a bounded Source C dry-run with no SMTP or retries', () => {
    expect(parseBatchCliArgs([])).toMatchObject({
      ok: true,
      sourceSpec: 'sourcec',
      sourceIds: [SOURCEC_SOURCE_ID],
      inputMode: false,
      limit: 500,
      all: false,
      execute: false,
      dryRun: true,
      retryFailed: false,
      forceReassess: false,
      json: false,
    });
    expect(parseBatchCliArgs(['--all'])).toMatchObject({ ok: true, limit: null, all: true });
    expect(
      parseBatchCliArgs(['--source', 'all', '--json']),
    ).toMatchObject({ ok: true, sourceSpec: 'all', sourceIds: ['DESS-SRC-002', 'DESS-SRC-003'] });
    expect(
      parseBatchCliArgs(['--source', 'fakefilter', '--limit', '12', '--execute', '--force-reassess', '--json']),
    ).toMatchObject({
      ok: true,
      sourceSpec: 'fakefilter',
      sourceIds: ['DESS-SRC-002'],
      limit: 12,
      execute: true,
      dryRun: false,
      forceReassess: true,
    });
    expect(parseBatchCliArgs(['--input-file', 'list.txt'])).toMatchObject({
      ok: true,
      inputMode: true,
      sourceIds: [],
      limit: 500,
    });
    expect(parseBatchCliArgs(['--resume', 'campaign-1', '--retry-failed'])).toMatchObject({
      ok: true,
      resumeId: 'campaign-1',
      retryFailed: true,
      execute: false,
      dryRun: true,
    });
    expect(parseBatchCliArgs(['--status', 'campaign-1', '--json'])).toMatchObject({
      ok: true,
      statusId: 'campaign-1',
      execute: false,
      json: true,
    });
  });

  it('rejects conflicting or unsafe combinations', () => {
    const invalid: string[][] = [
      ['--limit', '0'],
      ['--limit', String(MAX_CAMPAIGN_ITEMS + 1)],
      ['--limit', '10', '--all'],
      ['--source', 'all', '--input-file', 'list.txt'],
      ['--source', 'unknown'],
      ['--status', 'campaign-1', '--execute'],
      ['--status', 'campaign-1', '--source', 'all'],
      ['--status', 'campaign-1', '--input-file', 'list.txt'],
      ['--status', 'campaign-1', '--limit', '10'],
      ['--status', 'campaign-1', '--retry-failed'],
      ['--resume', 'campaign-1', '--force-reassess'],
      ['--resume', 'campaign-1', '--source', 'sourcec'],
      ['--resume', 'campaign-1', '--input-file', 'list.txt'],
      ['--resume', 'campaign-1', '--all'],
      ['--retry-failed'],
      ['--dry-run', '--execute'],
      ['--status'],
      ['--resume'],
      ['--unknown'],
    ];
    for (const args of invalid) {
      expect(parseBatchCliArgs(args).ok, args.join(' ')).toBe(false);
    }
  });
});

/* ------------------------------------------------------------------ */
/* B. Dry-run never creates or writes the database                     */
/* ------------------------------------------------------------------ */

describe('Phase 6I.4 — dry-run database safety', () => {
  it('previews operator input without creating a database or retaining local parts', () => {
    const inputPath = join(tempDir, 'input.txt');
    const missingDb = join(tempDir, 'must-not-exist.sqlite');
    const bytes = Buffer.from('alpha.cli.test\nperson@Example.ORG\n', 'utf8');
    writeFileSync(inputPath, bytes);

    const run = runSpawn(['--input-file', inputPath, '--db', missingDb, '--json']);
    expect(run.status).toBe(0);
    expect(existsSync(missingDb)).toBe(false);

    const payload = JSON.parse(run.stdout) as {
      mode: string;
      execute: boolean;
      campaignId: string | null;
      freshness: unknown;
      selection: {
        origin: string;
        selectedCount: number;
        sourceSnapshotIds: string[];
        inputFileSha256: string;
        sampleCandidates: Array<{ canonicalHostname: string }>;
      };
    };
    expect(payload.mode).toBe('create-preview');
    expect(payload.execute).toBe(false);
    expect(payload.campaignId).toBeNull();
    expect(payload.freshness).toBeNull();
    expect(payload.selection.origin).toBe('OPERATOR_INPUT');
    expect(payload.selection.selectedCount).toBe(2);
    expect(payload.selection.sourceSnapshotIds).toEqual([]);
    expect(payload.selection.inputFileSha256).toBe(
      createHash('sha256').update(bytes).digest('hex'),
    );
    expect(payload.selection.sampleCandidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'alpha.cli.test',
      'example.org',
    ]);
    expect(run.stdout).not.toContain('person@');
    expect(run.stdout.toLowerCase()).not.toContain('"person"');
  });

  it('refuses a missing database for source/status/resume paths without creating it', () => {
    const missingDb = join(tempDir, 'missing.sqlite');
    const source = runSpawn(['--source', 'sourcec', '--db', missingDb, '--json']);
    expect(source.status).toBe(2);
    expect(source.stderr).toMatch(/does not exist/);
    expect(existsSync(missingDb)).toBe(false);

    const status = runSpawn(['--status', 'campaign-1', '--db', missingDb, '--json']);
    expect(status.status).toBe(2);
    expect(existsSync(missingDb)).toBe(false);

    const resume = runSpawn(['--resume', 'campaign-1', '--db', missingDb, '--json']);
    expect(resume.status).toBe(2);
    expect(existsSync(missingDb)).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* C. Read-only status and source/freshness preview                    */
/* ------------------------------------------------------------------ */

describe('Phase 6I.4 — read-only status and preview', () => {
  it('reports persistent campaign progress without writing', async () => {
    const store = makeStore();
    try {
      createOperatorCampaign(store, CAMPAIGN_ID, ['one.status.test', 'two.status.test']);
    } finally {
      store.close();
    }

    const captured = captureIo();
    const code = await runBatchCli(
      ['--status', CAMPAIGN_ID, '--db', dbPath(), '--json'],
      { io: captured.io, clock: () => NOW },
    );
    expect(code).toBe(0);
    expect(jsonOutput(captured)).toMatchObject({
      mode: 'status',
      campaignId: CAMPAIGN_ID,
      progress: {
        campaignId: CAMPAIGN_ID,
        origin: 'OPERATOR_INPUT',
        status: 'READY',
        totalItems: 2,
        pending: 2,
        completed: 0,
        failed: 0,
        skippedFresh: 0,
        activeLeases: 0,
      },
    });
    expect(countRows(dbPath(), 'domain_assessments')).toBe(0);
    expect(countRows(dbPath(), 'assessment_campaign_items')).toBe(2);
  });

  it('previews frozen Source C candidates and 24 h freshness without mutation', async () => {
    const store = makeStore();
    try {
      activateSourceC(store, [
        'alpha.preview.test',
        'beta.preview.test',
        'sub.alpha.preview.test',
      ]);
      store.recordDomainAssessment(
        assessmentFor('alpha.preview.test', 'fresh-preview-assessment', NOW - HOUR),
      );
    } finally {
      store.close();
    }
    const assessmentsBefore = countRows(dbPath(), 'domain_assessments');

    const captured = captureIo();
    const code = await runBatchCli(
      ['--source', 'sourcec', '--db', dbPath(), '--json'],
      { io: captured.io, clock: () => NOW },
    );
    expect(code).toBe(0);
    const payload = jsonOutput(captured) as {
      selection: {
        origin: string;
        availableCount: number;
        selectedCount: number;
        selectionLimit: number;
        sourceSnapshotIds: string[];
        sampleCandidates: Array<{ canonicalHostname: string }>;
      };
      freshness: {
        total: number;
        freshCount: number;
        eligibleToSkipCount: number;
        forceReassess: boolean;
      };
    };
    expect(payload.selection).toMatchObject({
      origin: 'SOURCE_SNAPSHOT',
      availableCount: 3,
      selectedCount: 3,
      selectionLimit: 500,
      sourceSnapshotIds: [SNAPSHOT],
    });
    expect(payload.selection.sampleCandidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'alpha.preview.test',
      'beta.preview.test',
      'sub.alpha.preview.test',
    ]);
    expect(payload.freshness).toMatchObject({
      total: 3,
      freshCount: 1,
      eligibleToSkipCount: 1,
      forceReassess: false,
    });
    expect(countRows(dbPath(), 'domain_assessments')).toBe(assessmentsBefore);
    expect(countRows(dbPath(), 'assessment_campaigns')).toBe(0);
    expect(countRows(dbPath(), 'assessment_campaign_items')).toBe(0);
  });
});

/* ------------------------------------------------------------------ */
/* D. Execution, creation-before-DNS and isolation                     */
/* ------------------------------------------------------------------ */

describe('Phase 6I.4 — campaign execution', () => {
  it('commits the campaign before DNS and never purges logs/velocity observations', async () => {
    const realNow = Date.now();
    const setup = makeStore();
    try {
      setup.recordVerification({
        normalizedEmail: 'historical@example.test',
        rootDomain: 'example.test',
        isValid: true,
        riskScore: 3,
        blockReason: 'historical fixture',
        createdAt: realNow - 100 * DAY,
      });
      setup.recordDomainVelocityObservation({
        subject: 'historical@example.test',
        domain: 'example.test',
        observedAt: realNow - 100 * DAY,
      });
    } finally {
      setup.close();
    }
    expect(countRows(dbPath(), 'verification_logs')).toBe(1);
    expect(countRows(dbPath(), 'velocity_domain_observations')).toBe(1);

    const inputPath = join(tempDir, 'input.txt');
    writeFileSync(
      inputPath,
      'alpha.run.test\nbeta.run.test\nperson@gamma.run.test\n',
      'utf8',
    );

    let campaignVisibleDuringDns = false;
    let statusDuringDns: string | null = null;
    const dns = fakeDns((domain) => {
      if (!campaignVisibleDuringDns) {
        const reader = new LocalStore({
          databasePath: dbPath(),
          autoSeedIfEmpty: false,
          readonly: true,
        });
        try {
          const campaign = reader.getAssessmentCampaign(CAMPAIGN_ID);
          const progress = reader.getAssessmentCampaignProgress(CAMPAIGN_ID, { nowMs: NOW });
          campaignVisibleDuringDns = campaign !== null && progress.totalItems === 3;
          statusDuringDns = progress.status;
        } finally {
          reader.close();
        }
      }
      return dnsResult(domain);
    });

    const captured = captureIo();
    const code = await runBatchCli(
      ['--input-file', inputPath, '--execute', '--db', dbPath(), '--json'],
      {
        io: captured.io,
        clock: () => NOW,
        campaignIdFactory: () => CAMPAIGN_ID,
        createDns: () => dns,
      },
    );

    expect(code).toBe(0);
    expect(campaignVisibleDuringDns).toBe(true);
    expect(statusDuringDns).toBe('RUNNING');
    const payload = jsonOutput(captured) as {
      mode: string;
      campaignId: string;
      progress: {
        status: string;
        totalItems: number;
        completed: number;
        failed: number;
        pending: number;
      };
      report: { assessmentsPersisted: number };
    };
    expect(payload).toMatchObject({
      mode: 'execute',
      campaignId: CAMPAIGN_ID,
      progress: {
        status: 'COMPLETED',
        totalItems: 3,
        completed: 3,
        failed: 0,
        pending: 0,
      },
      report: { assessmentsPersisted: 3 },
    });
    expect(captured.out.join('\n')).not.toContain('person@');

    const verify = makeStore({ readonly: true });
    try {
      expect(verify.getAssessmentCampaign(CAMPAIGN_ID)).toMatchObject({
        status: 'COMPLETED',
        selectedCount: 3,
        retryGeneration: 0,
      });
      expect(verify.listAssessmentCampaignItems(CAMPAIGN_ID).every((item) => item.status === 'COMPLETED')).toBe(
        true,
      );
    } finally {
      verify.close();
    }
    expect(countRows(dbPath(), 'domain_assessments')).toBe(3);
    expect(countRows(dbPath(), 'verification_logs')).toBe(1);
    expect(countRows(dbPath(), 'velocity_domain_observations')).toBe(1);
    expect(countRows(dbPath(), 'blocked_domains')).toBe(0);
    expect(countRows(dbPath(), 'allowed_domains')).toBe(0);
    expect(countRows(dbPath(), 'temporary_restrictions')).toBe(0);
  });

  it('reuses a fresh assessment, then honors --force-reassess in a new campaign', async () => {
    const setup = makeStore();
    try {
      setup.recordDomainAssessment(
        assessmentFor('fresh.cli.test', 'fresh-cli-assessment', NOW - HOUR),
      );
    } finally {
      setup.close();
    }
    const inputPath = join(tempDir, 'input.txt');
    writeFileSync(inputPath, 'fresh.cli.test\nother.cli.test\n', 'utf8');

    const first = captureIo();
    const firstCode = await runBatchCli(
      ['--input-file', inputPath, '--execute', '--db', dbPath(), '--json'],
      {
        io: first.io,
        clock: () => NOW,
        campaignIdFactory: () => 'campaign-fresh',
        createDns: () => fakeDns((domain) => dnsResult(domain)),
      },
    );
    expect(firstCode).toBe(0);
    expect(jsonOutput(first)).toMatchObject({
      progress: { status: 'COMPLETED', completed: 1, skippedFresh: 1 },
      report: { attempted: 1, skippedFresh: 1, assessmentsPersisted: 1 },
    });

    const verify = makeStore({ readonly: true });
    try {
      expect(verify.getAssessmentCampaignItem('campaign-fresh', 'fresh.cli.test')).toMatchObject({
        status: 'SKIPPED_FRESH',
        assessmentId: 'fresh-cli-assessment',
      });
    } finally {
      verify.close();
    }

    const forced = captureIo();
    const forcedCode = await runBatchCli(
      ['--input-file', inputPath, '--force-reassess', '--execute', '--db', dbPath(), '--json'],
      {
        io: forced.io,
        clock: () => NOW,
        campaignIdFactory: () => 'campaign-forced',
        createDns: () => fakeDns((domain) => dnsResult(domain)),
      },
    );
    expect(forcedCode).toBe(0);
    expect(jsonOutput(forced)).toMatchObject({
      progress: { status: 'COMPLETED', completed: 2, skippedFresh: 0 },
      report: { attempted: 2, skippedFresh: 0 },
    });
    expect(
      (jsonOutput(forced) as { progress: { forceReassess: boolean } }).progress.forceReassess,
    ).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* E. Explicit retry and cooperative interruption                      */
/* ------------------------------------------------------------------ */

describe('Phase 6I.4 — resume, retry and interruption', () => {
  it('previews a retry without writing, then resets only FAILED items with --execute', async () => {
    const inputPath = join(tempDir, 'input.txt');
    writeFileSync(inputPath, 'flaky.cli.test\n', 'utf8');

    const first = captureIo();
    const firstCode = await runBatchCli(
      ['--input-file', inputPath, '--execute', '--db', dbPath(), '--json'],
      {
        io: first.io,
        clock: () => NOW,
        campaignIdFactory: () => 'campaign-retry',
        createDns: () =>
          fakeDns(() => {
            throw new Error('simulated resolver failure');
          }),
      },
    );
    expect(firstCode).toBe(1);
    const firstPayload = jsonOutput(first) as {
      progress: { status: string; failed: number; latestFailureCode: string };
    };
    expect(firstPayload.progress).toMatchObject({
      status: 'COMPLETED_WITH_ERRORS',
      failed: 1,
      latestFailureCode: 'DNS_COMPONENT_FAILED',
    });

    const preview = captureIo();
    const previewCode = await runBatchCli(
      ['--resume', 'campaign-retry', '--retry-failed', '--db', dbPath(), '--json'],
      { io: preview.io, clock: () => NOW },
    );
    expect(previewCode).toBe(0);
    expect(jsonOutput(preview)).toMatchObject({
      mode: 'resume-preview',
      execute: false,
      retryFailed: true,
      failedEligibleForRetry: 1,
      progress: { status: 'COMPLETED_WITH_ERRORS', failed: 1 },
    });

    const unchanged = makeStore({ readonly: true });
    try {
      expect(unchanged.getAssessmentCampaignItem('campaign-retry', 'flaky.cli.test')).toMatchObject({
        status: 'FAILED',
        attempts: 1,
      });
      expect(unchanged.getAssessmentCampaign('campaign-retry')?.retryGeneration).toBe(0);
    } finally {
      unchanged.close();
    }

    const resumed = captureIo();
    const resumedCode = await runBatchCli(
      ['--resume', 'campaign-retry', '--retry-failed', '--execute', '--db', dbPath(), '--json'],
      {
        io: resumed.io,
        clock: () => NOW,
        createDns: () => fakeDns((domain) => dnsResult(domain)),
      },
    );
    expect(resumedCode).toBe(0);
    expect(jsonOutput(resumed)).toMatchObject({
      mode: 'resume',
      execute: true,
      retryResetItems: 1,
      progress: {
        status: 'COMPLETED',
        completed: 1,
        failed: 0,
        retryGeneration: 1,
      },
    });
    expect(countRows(dbPath(), 'domain_assessments')).toBe(2);
  });

  it('returns documented exit 130, persists PAUSED, and resumes without duplicates', async () => {
    const inputPath = join(tempDir, 'input.txt');
    writeFileSync(inputPath, 'one.cut.test\ntwo.cut.test\nthree.cut.test\n', 'utf8');
    const controller = new AbortController();

    const interrupted = captureIo();
    const code = await runBatchCli(
      ['--input-file', inputPath, '--execute', '--db', dbPath(), '--json'],
      {
        io: interrupted.io,
        clock: () => NOW,
        campaignIdFactory: () => 'campaign-cut',
        signal: controller.signal,
        createDns: () =>
          fakeDns((domain) => {
            controller.abort();
            return dnsResult(domain);
          }),
      },
    );
    expect(code).toBe(130);
    const payload = jsonOutput(interrupted) as {
      interrupted: boolean;
      progress: { status: string; completed: number; pending: number; inProgress: number };
    };
    expect(payload.interrupted).toBe(true);
    expect(payload.progress.status).toBe('PAUSED');
    expect(payload.progress.completed).toBeGreaterThanOrEqual(1);
    expect(payload.progress.pending + payload.progress.inProgress).toBeGreaterThan(0);

    const resumed = captureIo();
    const resumedCode = await runBatchCli(
      ['--resume', 'campaign-cut', '--execute', '--db', dbPath(), '--json'],
      {
        io: resumed.io,
        clock: () => NOW,
        createDns: () => fakeDns((domain) => dnsResult(domain)),
      },
    );
    expect(resumedCode).toBe(0);
    expect(jsonOutput(resumed)).toMatchObject({
      mode: 'resume',
      progress: { status: 'COMPLETED', totalItems: 3, completed: 3, pending: 0, inProgress: 0 },
    });
    const verify = makeStore({ readonly: true });
    try {
      const items = verify.listAssessmentCampaignItems('campaign-cut');
      expect(items.every((item) => item.status === 'COMPLETED')).toBe(true);
    } finally {
      verify.close();
    }
    expect(countRows(dbPath(), 'domain_assessments')).toBe(3);
  });
});

/* ------------------------------------------------------------------ */
/* E. Opt-in auditable sample plan (Phase 6L.2, preview only)          */
/* ------------------------------------------------------------------ */

function dbFileSha256(): string {
  return createHash('sha256').update(readFileSync(dbPath())).digest('hex');
}

function activateVariedSourceC(store: LocalStore): void {
  const entries = [
    { canonicalHostname: 'alpha-sample.test', registrableDomain: 'alpha-sample.test', entryKind: 'root_domain' as const },
    { canonicalHostname: 'beta-sample.test', registrableDomain: 'beta-sample.test', entryKind: 'root_domain' as const },
    { canonicalHostname: 'gamma-sample.test', registrableDomain: 'gamma-sample.test', entryKind: 'root_domain' as const },
    { canonicalHostname: 'assessed-sample.test', registrableDomain: 'assessed-sample.test', entryKind: 'root_domain' as const },
    { canonicalHostname: 'sub.alpha-sample.test', registrableDomain: 'alpha-sample.test', entryKind: 'exact_host' as const },
    { canonicalHostname: 'sub.beta-sample.test', registrableDomain: 'beta-sample.test', entryKind: 'exact_host' as const },
  ];
  store.activateSourceSnapshot({
    snapshotId: SNAPSHOT,
    sourceId: SOURCEC_SOURCE_ID,
    retrievedAt: NOW,
    artifactSha256: 'c'.repeat(64),
    artifactBytes: 1000,
    parsedCount: entries.length,
    acceptedCount: entries.length,
    rejectedCount: 0,
    duplicateCount: 0,
    sourceGeneratedAt: null,
    parserVersion: 'fixture/1',
    importerVersion: 'fixture/1',
    entries: entries.map((entry) => ({
      ...entry,
      sourceFirstSeen: null,
      sourceLastSeen: null,
      providers: null,
    })),
    observedAt: NOW,
    lineageState: 'UNKNOWN',
  });
}

describe('Phase 6L.2 — opt-in sample-plan CLI', () => {
  it('parses the sample flags without changing the default campaign CLI', () => {
    expect(parseBatchCliArgs([]).sample).toBeNull();
    expect(
      parseBatchCliArgs(['--sample-size', '100', '--sample-seed', 'pilot-seed']),
    ).toMatchObject({
      ok: true,
      sourceSpec: 'sourcec',
      sourceIds: [SOURCEC_SOURCE_ID],
      execute: false,
      dryRun: true,
      sample: { size: 100, seed: 'pilot-seed', scope: 'all' },
    });
    expect(
      parseBatchCliArgs([
        '--sample-size',
        String(MAX_SAMPLE_SIZE),
        '--sample-seed',
        'pilot-seed',
        '--sample-scope',
        'exact',
        '--source',
        'all',
      ]),
    ).toMatchObject({
      ok: true,
      sourceIds: ['DESS-SRC-002', 'DESS-SRC-003'],
      sample: { size: MAX_SAMPLE_SIZE, seed: 'pilot-seed', scope: 'exact_host' },
    });
    expect(
      parseBatchCliArgs(['--sample-size', '10', '--sample-seed', 's', '--sample-scope', 'root']),
    ).toMatchObject({ ok: true, sample: { scope: 'root_domain' } });
  });

  it('rejects incomplete, conflicting or executing sample requests', () => {
    const cases: Array<{ argv: string[]; usage: RegExp }> = [
      { argv: ['--sample-seed', 's'], usage: /--sample-size is required/ },
      { argv: ['--sample-size', '10'], usage: /--sample-seed is required/ },
      { argv: ['--sample-size', '0', '--sample-seed', 's'], usage: /positive integer/ },
      { argv: ['--sample-size', 'abc', '--sample-seed', 's'], usage: /positive integer/ },
      { argv: ['--sample-size', String(MAX_SAMPLE_SIZE + 1), '--sample-seed', 's'], usage: /must not exceed/ },
      { argv: ['--sample-size', '10', '--sample-seed', '  '], usage: /--sample-seed/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--sample-scope', 'wildcard'], usage: /unknown sample scope/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--execute'], usage: /preview-only/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--resume', 'campaign-1'], usage: /--resume/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--status', 'campaign-1'], usage: /--status/ },
      {
        argv: ['--sample-size', '10', '--sample-seed', 's', '--resume', 'campaign-1', '--retry-failed'],
        usage: /--retry-failed/,
      },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--force-reassess'], usage: /--force-reassess/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--input-file', 'list.txt'], usage: /--input-file/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--limit', '5'], usage: /--sample-size/ },
      { argv: ['--sample-size', '10', '--sample-seed', 's', '--all'], usage: /--sample-size/ },
    ];

    for (const { argv, usage } of cases) {
      const parsed = parseBatchCliArgs(argv);
      expect(parsed.ok).toBe(false);
      expect(parsed.usage).toMatch(usage);
    }
  });

  it('previews a deterministic eligible sample without writing or creating a campaign', async () => {
    const store = makeStore();
    try {
      activateVariedSourceC(store);
      store.recordDomainAssessment(
        assessmentFor('assessed-sample.test', 'assessed-before-plan', NOW - DAY),
      );
    } finally {
      store.close();
    }
    const evidenceBefore = countRows(dbPath(), 'source_domain_evidence');
    const assessmentsBefore = countRows(dbPath(), 'domain_assessments');
    const fileBefore = dbFileSha256();

    const captured = captureIo();
    const code = await runBatchCli(
      [
        '--db',
        dbPath(),
        '--sample-size',
        '3',
        '--sample-seed',
        'pilot-preview',
        '--json',
      ],
      { io: captured.io, clock: () => NOW },
    );

    expect(code).toBe(0);
    const payload = jsonOutput(captured) as {
      mode: string;
      execute: boolean;
      campaignId: string | null;
      error: string | null;
      manifest: {
        manifestVersion: string;
        eligibilityPolicy: string;
        seed: string;
        scope: string;
        requestedSize: number;
        selectedCount: number;
        shortfallCount: number;
        truncatedCount: number;
        eligibility: { eligibleCandidates: number; excludedRows: number; excludedByReason: Record<string, number> };
        fingerprints: Record<string, string>;
        selected: Array<{ canonicalHostname: string; entryKind: string; sourceSnapshotIds: string[] }>;
        sources: Array<{ sourceId: string; role: string; freshnessState: string; snapshot: { snapshotId: string; artifactSha256: string } | null }>;
        policyNotes: string[];
      };
    };

    expect(payload).toMatchObject({
      mode: 'sample-preview',
      execute: false,
      campaignId: null,
      error: null,
    });
    const manifest = payload.manifest;
    expect(manifest.manifestVersion).toBe('dess-sample-plan-v1');
    expect(manifest.eligibilityPolicy).toBe('dess-sample-eligibility-v1');
    expect(manifest.seed).toBe('pilot-preview');
    expect(manifest.scope).toBe('all');
    expect(manifest.requestedSize).toBe(3);
    expect(manifest.selectedCount).toBe(3);
    expect(manifest.shortfallCount).toBe(0);
    expect(manifest.truncatedCount).toBe(2);
    expect(manifest.eligibility.eligibleCandidates).toBe(5);
    expect(manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(1);
    expect(manifest.selected.map((candidate) => candidate.canonicalHostname)).not.toContain(
      'assessed-sample.test',
    );
    for (const candidate of manifest.selected) {
      expect(candidate.sourceSnapshotIds).toEqual([SNAPSHOT]);
    }
    for (const value of Object.values(manifest.fingerprints)) {
      expect(value).toMatch(/^[0-9a-f]{64}$/);
    }
    expect(manifest.sources[0]).toMatchObject({
      sourceId: SOURCEC_SOURCE_ID,
      role: 'SUPPORTING_ONLY_FEED',
      freshnessState: 'FRESH',
      snapshot: { snapshotId: SNAPSHOT, artifactSha256: 'c'.repeat(64) },
    });
    expect(manifest.policyNotes.join(' ')).toContain('SUPPORTING_ONLY');

    expect(countRows(dbPath(), 'source_domain_evidence')).toBe(evidenceBefore);
    expect(countRows(dbPath(), 'domain_assessments')).toBe(assessmentsBefore);
    expect(countRows(dbPath(), 'assessment_campaigns')).toBe(0);
    expect(countRows(dbPath(), 'assessment_campaign_items')).toBe(0);
    expect(dbFileSha256()).toBe(fileBefore);
  });

  it('honors the explicit exact-host scope and reports roots as out of scope', async () => {
    const store = makeStore();
    try {
      activateVariedSourceC(store);
    } finally {
      store.close();
    }

    const captured = captureIo();
    const code = await runBatchCli(
      [
        '--db',
        dbPath(),
        '--sample-size',
        '10',
        '--sample-seed',
        'pilot-exact',
        '--sample-scope',
        'exact',
        '--json',
      ],
      { io: captured.io, clock: () => NOW },
    );

    expect(code).toBe(0);
    const payload = jsonOutput(captured) as {
      manifest: {
        scope: string;
        selected: Array<{ canonicalHostname: string; entryKind: string }>;
        eligibility: { excludedByReason: Record<string, number> };
      };
    };
    expect(payload.manifest.scope).toBe('exact_host');
    expect(payload.manifest.selected.map((candidate) => candidate.canonicalHostname)).toEqual([
      'sub.alpha-sample.test',
      'sub.beta-sample.test',
    ]);
    expect(payload.manifest.selected.every((candidate) => candidate.entryKind === 'exact_host')).toBe(true);
    expect(payload.manifest.eligibility.excludedByReason.OUT_OF_SCOPE).toBe(4);
  });

  it('never falls back to the unfiltered pool when every subject was assessed', async () => {
    const store = makeStore();
    try {
      activateSourceC(store, ['assessed-one.test', 'assessed-two.test']);
      store.recordDomainAssessment(assessmentFor('assessed-one.test', 'a-1', NOW - DAY));
      store.recordDomainAssessment(assessmentFor('assessed-two.test', 'a-2', NOW - DAY));
    } finally {
      store.close();
    }
    const campaignsBefore = countRows(dbPath(), 'assessment_campaigns');

    const captured = captureIo();
    const code = await runBatchCli(
      [
        '--db',
        dbPath(),
        '--sample-size',
        '3',
        '--sample-seed',
        'pilot-empty',
        '--json',
      ],
      { io: captured.io, clock: () => NOW },
    );

    expect(code).toBe(1);
    const payload = jsonOutput(captured) as {
      error: string;
      manifest: {
        selectedCount: number;
        shortfallCount: number;
        eligibility: { eligibleCandidates: number; excludedByReason: Record<string, number> };
        warnings: Array<{ code: string }>;
      };
    };
    expect(payload.error).toMatch(/no eligible candidates/i);
    expect(payload.manifest.selectedCount).toBe(0);
    expect(payload.manifest.shortfallCount).toBe(3);
    expect(payload.manifest.eligibility.eligibleCandidates).toBe(0);
    expect(payload.manifest.eligibility.excludedByReason.PREVIOUSLY_ASSESSED).toBe(2);
    expect(payload.manifest.warnings.map((warning) => warning.code)).toContain('NO_ELIGIBLE_CANDIDATES');
    expect(countRows(dbPath(), 'assessment_campaigns')).toBe(campaignsBefore);
    expect(countRows(dbPath(), 'domain_assessments')).toBe(2);
  });

  it('fails safely when the database does not exist', async () => {
    const captured = captureIo();
    const code = await runBatchCli(
      [
        '--db',
        join(tempDir, 'missing.sqlite'),
        '--sample-size',
        '10',
        '--sample-seed',
        'pilot-missing',
      ],
      { io: captured.io, clock: () => NOW },
    );
    expect(code).toBe(2);
    expect(captured.err.join('\n')).toContain('does not exist');
    expect(existsSync(join(tempDir, 'missing.sqlite'))).toBe(false);
  });
});
