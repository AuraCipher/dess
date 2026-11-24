/**
 * [DESS] Phase 6I.3 — resumable campaign runner.
 *
 * Proves cooperative interruption, resume without redoing completed work,
 * explicit retry, fresh-skip (never for failed attempts), atomic assessment
 * checkpoints, lease recovery and persistent progress. Fully offline: a fake
 * DNS inspector replaces the real engine; no SMTP exists in the runner.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import {
  LocalStore,
  type AssessmentCampaignCandidateInput,
  type AssessmentCampaignProgress,
  type DomainAssessmentRecord,
} from '../src/core/db/local-store';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import { OPERATOR_INPUT_ORIGIN } from '../src/core/operator-input/types';
import { runAssessmentCampaign } from '../src/core/verify/batch/runner';
import { VerificationUsageError } from '../src/core/verify/errors';
import type { VerificationDnsInspector } from '../src/core/verify/types';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

const NOW = 1_800_000_000_000;
const HOUR = 3_600_000;
const FILE_SHA = createHash('sha256').update('campaign-runner-fixture').digest('hex');

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-campaign-runner-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

function makeStore(): LocalStore {
  return new LocalStore({
    databasePath: join(tempDir, 'dess.sqlite'),
    autoSeedIfEmpty: false,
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

function createCampaign(
  store: LocalStore,
  campaignId: string,
  hostnames: readonly string[],
  options: { forceReassess?: boolean } = {},
): void {
  store.createAssessmentCampaign({
    campaignId,
    origin: 'OPERATOR_INPUT',
    candidates: hostnames.map(operatorCandidate),
    availableCount: hostnames.length,
    selectionLimit: hostnames.length,
    forceReassess: options.forceReassess === true,
    inputFileSha256: FILE_SHA,
    nowMs: NOW,
  });
}

function assessmentFor(
  hostname: string,
  assessmentId: string,
  completedAt: number,
  success = true,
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
    success,
    dnsStatus: success ? 'ok' : 'unavailable',
    hasMx: success ? true : null,
    nullMx: success ? false : null,
    usedARecordFallback: false,
    primaryMxHost: success ? 'mx.example.test' : null,
    primaryMxIp: success ? '203.0.113.10' : null,
    hasSpf: success ? true : null,
    hasDmarc: success ? false : null,
    mxHosts: success ? ['mx.example.test'] : [],
    aRecordIps: success ? ['203.0.113.10'] : [],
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
    outcomes: success ? ['MAIL_INFRASTRUCTURE_PRESENT'] : ['DNS_UNAVAILABLE', 'ASSESSMENT_FAILED'],
    componentErrors: [],
    policyVersion: 'dess-intel-assess-policy/1',
    implementationVersion: 'dess-intel-verify/1',
    classificationState: 'NOT_CLASSIFIED',
    failureCode: success ? null : 'DNS_COMPONENT_FAILED',
    failureMessage: success ? null : 'DNS inspection failed (sanitized)',
  };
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
  handler: (domain: string, call: number) => Promise<DnsInspectionResult> | DnsInspectionResult,
): VerificationDnsInspector & { maxActive: number } {
  let calls = 0;
  let active = 0;
  let maxActive = 0;
  return {
    get maxActive() {
      return maxActive;
    },
    async inspectDomain(domain: string) {
      calls += 1;
      const call = calls;
      active += 1;
      maxActive = Math.max(maxActive, active);
      try {
        return await handler(domain, call);
      } finally {
        active -= 1;
      }
    },
  };
}

function recordAssessmentCount(dbPath: string): number {
  const db = inspectDatabase(dbPath);
  try {
    return (db.prepare('SELECT COUNT(*) AS n FROM domain_assessments').get() as { n: number }).n;
  } finally {
    db.close();
  }
}

describe('Phase 6I.3 — campaign runner', () => {
  it('completes every checkpoint atomically and reports persistent progress', async () => {
    const store = makeStore();
    try {
      createCampaign(store, 'run-all', [
        'alpha.run.test',
        'beta.run.test',
        'gamma.run.test',
      ]);
      const progressSnapshots: AssessmentCampaignProgress[] = [];
      const report = await runAssessmentCampaign(store, 'run-all', {
        dns: fakeDns((domain) => dnsResult(domain)),
        clock: () => NOW,
        onProgress: (progress) => progressSnapshots.push(progress),
      });

      expect(report).toMatchObject({
        campaignId: 'run-all',
        interrupted: false,
        fatalErrorCode: null,
        recoveredClaims: 0,
        attempted: 3,
        completed: 3,
        failed: 0,
        skippedFresh: 0,
        assessmentsPersisted: 3,
      });
      expect(report.progress).toMatchObject({
        campaignId: 'run-all',
        origin: 'OPERATOR_INPUT',
        status: 'COMPLETED',
        totalItems: 3,
        pending: 0,
        inProgress: 0,
        completed: 3,
        failed: 0,
        skippedFresh: 0,
        activeLeases: 0,
        latestFailureCode: null,
      });
      expect(report.progress.elapsedMs).toBeGreaterThanOrEqual(0);
      expect(progressSnapshots).toHaveLength(3);
      expect(progressSnapshots.at(-1)?.completed).toBe(3);

      const items = store.listAssessmentCampaignItems('run-all');
      expect(items.every((item) => item.status === 'COMPLETED')).toBe(true);
      expect(items.every((item) => item.attempts === 1)).toBe(true);
      expect(items.every((item) => item.completedAt === NOW)).toBe(true);
      expect(items.every((item) => item.claimToken === null && item.leaseExpiresAt === null)).toBe(true);
      expect(recordAssessmentCount(join(tempDir, 'dess.sqlite'))).toBe(3);
    } finally {
      store.close();
    }
  });

  it('bounds concurrency and rejects an out-of-range setting', async () => {
    const store = makeStore();
    try {
      createCampaign(store, 'bounded', [
        'one.bound.test',
        'two.bound.test',
        'three.bound.test',
        'four.bound.test',
        'five.bound.test',
      ]);
      const dns = fakeDns(async (domain) => {
        await Promise.resolve();
        return dnsResult(domain);
      });
      const report = await runAssessmentCampaign(store, 'bounded', {
        dns,
        concurrency: 2,
        clock: () => NOW,
      });
      expect(report.completed).toBe(5);
      expect(dns.maxActive).toBeLessThanOrEqual(2);

      await expect(
        runAssessmentCampaign(store, 'bounded', { dns, concurrency: 5 }),
      ).rejects.toBeInstanceOf(VerificationUsageError);
      await expect(
        runAssessmentCampaign(store, 'bounded', { dns, concurrency: 0 }),
      ).rejects.toBeInstanceOf(VerificationUsageError);
    } finally {
      store.close();
    }
  });

  it('skips only a fresh successful assessment and honors --force-reassess', async () => {
    const store = makeStore();
    try {
      store.recordDomainAssessment(
        assessmentFor('fresh.run.test', 'fresh-good', NOW - HOUR),
      );
      createCampaign(store, 'fresh-skip', ['fresh.run.test', 'other.run.test']);
      const dns = fakeDns((domain) => dnsResult(domain));
      const report = await runAssessmentCampaign(store, 'fresh-skip', {
        dns,
        clock: () => NOW,
      });
      expect(report).toMatchObject({
        attempted: 1,
        completed: 1,
        failed: 0,
        skippedFresh: 1,
        assessmentsPersisted: 1,
      });
      expect(store.getAssessmentCampaignItem('fresh-skip', 'fresh.run.test')).toMatchObject({
        status: 'SKIPPED_FRESH',
        assessmentId: 'fresh-good',
        attempts: 1,
        claimToken: null,
      });
      expect(store.getAssessmentCampaignItem('fresh-skip', 'other.run.test')?.status).toBe(
        'COMPLETED',
      );
      expect(store.getAssessmentCampaignProgress('fresh-skip', { nowMs: NOW })).toMatchObject({
        status: 'COMPLETED',
        completed: 1,
        skippedFresh: 1,
      });

      createCampaign(
        store,
        'force-reassess',
        ['fresh.run.test'],
        { forceReassess: true },
      );
      const forced = await runAssessmentCampaign(store, 'force-reassess', {
        dns,
        clock: () => NOW,
      });
      expect(forced).toMatchObject({ attempted: 1, completed: 1, skippedFresh: 0 });
      const item = store.getAssessmentCampaignItem('force-reassess', 'fresh.run.test');
      expect(item?.status).toBe('COMPLETED');
      expect(item?.assessmentId).not.toBe('fresh-good');
      expect(store.listDomainAssessmentsForHostname('fresh.run.test')).toHaveLength(2);
    } finally {
      store.close();
    }
  });

  it('never treats a failed latest attempt as fresh', async () => {
    const store = makeStore();
    try {
      store.recordDomainAssessment(
        assessmentFor('failed-latest.run.test', 'older-good', NOW - 2 * HOUR),
      );
      store.recordDomainAssessment(
        assessmentFor('failed-latest.run.test', 'latest-failed', NOW - HOUR, false),
      );
      createCampaign(store, 'failed-fresh', ['failed-latest.run.test']);
      const report = await runAssessmentCampaign(store, 'failed-fresh', {
        dns: fakeDns((domain) => dnsResult(domain)),
        clock: () => NOW,
      });
      expect(report).toMatchObject({ attempted: 1, completed: 1, skippedFresh: 0 });
      expect(store.listDomainAssessmentsForHostname('failed-latest.run.test')).toHaveLength(3);
    } finally {
      store.close();
    }
  });

  it('records a DNS component failure honestly and never retries automatically', async () => {
    const store = makeStore();
    try {
      createCampaign(store, 'failing', ['broken.run.test']);
      let fail = true;
      const dns = fakeDns((domain) => {
        if (fail) throw new Error('simulated resolver failure');
        return dnsResult(domain);
      });
      const first = await runAssessmentCampaign(store, 'failing', {
        dns,
        clock: () => NOW,
      });
      expect(first).toMatchObject({ attempted: 1, completed: 0, failed: 1 });
      expect(first.progress).toMatchObject({
        status: 'COMPLETED_WITH_ERRORS',
        failed: 1,
        latestFailureCode: 'DNS_COMPONENT_FAILED',
      });
      expect(store.getAssessmentCampaignItem('failing', 'broken.run.test')).toMatchObject({
        status: 'FAILED',
        attempts: 1,
        failureCode: 'DNS_COMPONENT_FAILED',
      });
      const failedAssessment = store.getAssessmentCampaignItem('failing', 'broken.run.test')?.assessmentId;
      expect(failedAssessment).toBeTruthy();
      expect(store.getDomainAssessment(failedAssessment!)?.success).toBe(false);

      await expect(
        runAssessmentCampaign(store, 'failing', { dns, clock: () => NOW }),
      ).rejects.toMatchObject({ code: 'CAMPAIGN_TERMINAL' });
      expect(store.getAssessmentCampaignItem('failing', 'broken.run.test')?.attempts).toBe(1);

      store.prepareAssessmentCampaignRetry({ campaignId: 'failing', nowMs: NOW });
      fail = false;
      const retried = await runAssessmentCampaign(store, 'failing', {
        dns,
        clock: () => NOW,
      });
      expect(retried).toMatchObject({ attempted: 1, completed: 1, failed: 0 });
      expect(retried.progress).toMatchObject({
        status: 'COMPLETED',
        failed: 0,
        retryGeneration: 1,
      });
      expect(store.listDomainAssessmentsForHostname('broken.run.test')).toHaveLength(2);
    } finally {
      store.close();
    }
  });

  it('pauses on cooperative interruption, recovers an expired lease and resumes without duplicates', async () => {
    const store = makeStore();
    try {
      createCampaign(store, 'interrupt', [
        'one.resume.test',
        'two.resume.test',
        'three.resume.test',
        'four.resume.test',
      ]);
      const controller = new AbortController();
      const first = await runAssessmentCampaign(store, 'interrupt', {
        dns: fakeDns((domain) => dnsResult(domain)),
        concurrency: 1,
        clock: () => NOW,
        signal: controller.signal,
        onProgress: (progress) => {
          if (progress.completed === 1) controller.abort();
        },
      });
      expect(first).toMatchObject({ interrupted: true, completed: 1 });
      expect(first.progress).toMatchObject({ status: 'PAUSED', completed: 1, pending: 3 });

      /* Simulate a worker that crashed after claiming one candidate. */
      store.markAssessmentCampaignRunning('interrupt', NOW);
      const crashed = store.claimNextAssessmentCampaignItem('interrupt', {
        leaseMs: 1,
        nowMs: NOW,
      });
      expect(crashed).not.toBeNull();
      expect(store.getAssessmentCampaignItem('interrupt', crashed!.item.canonicalHostname)?.status).toBe(
        'IN_PROGRESS',
      );

      const resumed = await runAssessmentCampaign(store, 'interrupt', {
        dns: fakeDns((domain) => dnsResult(domain)),
        concurrency: 2,
        clock: () => NOW + 1000,
      });
      expect(resumed).toMatchObject({
        interrupted: false,
        recoveredClaims: 1,
        attempted: 3,
        completed: 3,
      });
      expect(resumed.progress).toMatchObject({
        status: 'COMPLETED',
        completed: 4,
        pending: 0,
        inProgress: 0,
      });

      const items = store.listAssessmentCampaignItems('interrupt');
      expect(items.every((item) => item.status === 'COMPLETED')).toBe(true);
      expect(recordAssessmentCount(join(tempDir, 'dess.sqlite'))).toBe(4);
    } finally {
      store.close();
    }
  });
});
