/**
 * [DESS] dns-health/run.ts — bounded, read-only resolver health execution.
 *
 * A single process-local diagnostic may run at a time. Queries are bounded by
 * a 2 s per-query deadline, a 5-minute overall deadline and concurrency 3.
 * No cache is flushed; first observations and repeated observations are
 * labelled, never described as guaranteed cold-cache queries.
 */

import type { MxRecord } from 'node:dns';
import { Resolver as NativeResolver } from 'node:dns/promises';
import { isIP } from 'node:net';

import {
  DnsIntel,
  type DnsInspectionResult,
  type DnsInspectionStatus,
} from '../engine/dns-intel';
import { discoverHostDns } from './discovery';
import {
  buildConsistency,
  buildMetrics,
  buildPathComparisons,
  buildVariationSummary,
  canonicalizeAnswers,
  canonicalizeCnameChain,
  classifyHealthError,
  DnsHealthTimeoutError,
  isDefinitiveOutcome,
  normalizeAddressResponse,
} from './metrics';
import { buildReadiness, buildRecommendations, qualifyDnsHealth } from './qualification';
import {
  DNS_HEALTH_CONCURRENCY,
  DNS_HEALTH_CONTROL_NAMES,
  DNS_HEALTH_DEFAULT_ROUNDS,
  DNS_HEALTH_IMPLEMENTATION_VERSION,
  DNS_HEALTH_MAX_ROUNDS,
  DNS_HEALTH_MIN_ROUNDS,
  DNS_HEALTH_OVERALL_DEADLINE_MS,
  DNS_HEALTH_QUERY_TIMEOUT_MS,
  DNS_HEALTH_RECORD_TYPES,
  DNS_INTEL_BUDGET_MS,
  DNS_INTEL_RECORD_TYPES,
  DnsHealthUsageError,
  type DiscoveredUpstream,
  type DnsHealthAnswerMetadata,
  type DnsHealthClock,
  type DnsHealthObservation,
  type DnsHealthOutcome,
  type DnsHealthQueryRecord,
  type DnsHealthRecordType,
  type DnsHealthReport,
  type DnsHealthResolver,
  type DnsHealthResolverFactory,
  type DnsHealthResolverRole,
  type DnsHealthRunOptions,
  type DnsIntelInspection,
  type DnsIntelLike,
  type DnsIntelRecordType,
  type HostDnsDiscovery,
} from './types';

/** Best-effort auxiliary CNAME observation; never replaces A/AAAA outcome. */
const DNS_HEALTH_CNAME_BUDGET_MS = 500;

/** Production clock; tests inject a manual clock. */
export const systemDnsHealthClock: DnsHealthClock = {
  now: () => Date.now(),
  setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/** Formats an IPv4/IPv6 address for `dns.Resolver.setServers`. */
export function formatResolverServer(address: string): string {
  const trimmed = address.trim();
  if (isIP(trimmed) === 6 && !trimmed.startsWith('[')) return `[${trimmed}]`;
  return trimmed;
}

/** Production resolver factory: dedicated resolver per query. */
export const createNativeHealthResolver: DnsHealthResolverFactory = (servers) => {
  const resolver = new NativeResolver();
  if (servers.length > 0) resolver.setServers(servers.map(formatResolverServer));
  return {
    resolve4: (name) => resolver.resolve4(name),
    resolve6: (name) => resolver.resolve6(name),
    resolveMx: (name) => resolver.resolveMx(name),
    resolveTxt: (name) => resolver.resolveTxt(name),
    resolve4WithTtl: (name) => resolver.resolve4(name, { ttl: true }),
    resolve6WithTtl: (name) => resolver.resolve6(name, { ttl: true }),
    resolveCname: (name) => resolver.resolveCname(name),
    cancel: () => resolver.cancel(),
  };
};

type QueryJob = {
  readonly kind: 'query';
  readonly id: string;
  readonly resolverId: string;
  readonly resolverKind: 'os' | 'upstream';
  readonly resolverRole: DnsHealthResolverRole;
  readonly upstreamAddress: string | null;
  readonly interfaceName: string | null;
  readonly control: string;
  readonly recordType: DnsHealthRecordType;
  readonly round: number;
  readonly queryName: string;
  readonly servers: readonly string[];
  readonly observation: DnsHealthObservation;
};

type DnsIntelJob = {
  readonly kind: 'dnsintel';
  readonly id: string;
  readonly control: string;
  readonly round: number;
  readonly observation: DnsHealthObservation;
};

type Job = QueryJob | DnsIntelJob;

function queryName(control: string, recordType: DnsHealthRecordType): string {
  return recordType === 'DMARC' ? `_dmarc.${control}` : control;
}

function safeDuration(start: number, end: number): number {
  return Number.isFinite(end - start) ? Math.max(0, end - start) : 0;
}

async function withQueryTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  clock: DnsHealthClock,
  onTimeout: () => void,
): Promise<T> {
  let handle: unknown = null;
  const timeout = new Promise<never>((_, reject) => {
    handle = clock.setTimeout(() => {
      try {
        onTimeout();
      } catch {
        /* cancellation is best effort */
      }
      reject(new DnsHealthTimeoutError(timeoutMs));
    }, timeoutMs);
  });

  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (handle !== null) clock.clearTimeout(handle);
  }
}

function invokeResolver(
  resolver: DnsHealthResolver,
  recordType: DnsHealthRecordType,
  name: string,
): Promise<unknown> {
  switch (recordType) {
    case 'A':
      return resolver.resolve4(name);
    case 'AAAA':
      return resolver.resolve6(name);
    case 'MX':
      return resolver.resolveMx(name);
    case 'TXT':
    case 'DMARC':
      return resolver.resolveTxt(name);
  }
}

/** Uses the TTL-aware contract when available, otherwise the plain contract. */
function invokeAddressResolver(
  resolver: DnsHealthResolver,
  recordType: 'A' | 'AAAA',
  name: string,
): Promise<unknown> {
  if (recordType === 'A') {
    return resolver.resolve4WithTtl !== undefined
      ? resolver.resolve4WithTtl(name)
      : resolver.resolve4(name);
  }
  return resolver.resolve6WithTtl !== undefined
    ? resolver.resolve6WithTtl(name)
    : resolver.resolve6(name);
}

interface CnameObservation {
  readonly chain: readonly string[] | null;
  readonly status: DnsHealthAnswerMetadata['cnameStatus'];
  readonly errorCode: string | null;
  readonly durationMs: number;
}

/**
 * CNAME metadata is auxiliary. A failure here is recorded but does not replace
 * a successful A/AAAA observation; it also cannot hide a primary query failure.
 */
async function captureCname(
  resolver: DnsHealthResolver,
  name: string,
  clock: DnsHealthClock,
  budgetMs: number,
): Promise<CnameObservation> {
  if (resolver.resolveCname === undefined) {
    return { chain: null, status: 'unavailable', errorCode: null, durationMs: 0 };
  }
  if (budgetMs <= 0) {
    return { chain: null, status: 'unavailable', errorCode: 'EDESSCNAMEBUDGET', durationMs: 0 };
  }

  const started = clock.now();
  try {
    const raw = await withQueryTimeout(
      resolver.resolveCname(name),
      budgetMs,
      clock,
      () => undefined,
    );
    const chain = canonicalizeCnameChain(raw);
    return {
      chain,
      status: chain.length > 0 ? 'present' : 'absent',
      errorCode: null,
      durationMs: safeDuration(started, clock.now()),
    };
  } catch (error) {
    const classified = classifyHealthError(error);
    if (classified.outcome === 'nodata' || classified.outcome === 'nxdomain') {
      return {
        chain: [],
        status: 'absent',
        errorCode: null,
        durationMs: safeDuration(started, clock.now()),
      };
    }
    return {
      chain: null,
      status: 'error',
      errorCode: classified.errorCode,
      durationMs: safeDuration(started, clock.now()),
    };
  }
}

function makeQueryRecord(
  job: QueryJob,
  durationMs: number,
  outcome: DnsHealthOutcome,
  answers: readonly string[],
  errorCode: string | null,
  diagnostic: string | null,
  answerMetadata: DnsHealthAnswerMetadata | null = null,
): DnsHealthQueryRecord {
  return {
    resolverId: job.resolverId,
    resolverKind: job.resolverKind,
    resolverRole: job.resolverRole,
    upstreamAddress: job.upstreamAddress,
    interfaceName: job.interfaceName,
    control: job.control,
    queryName: job.queryName,
    recordType: job.recordType,
    round: job.round,
    observation: job.observation,
    durationMs,
    outcome,
    errorCode,
    diagnostic,
    answers,
    answerMetadata,
  };
}

async function runQueryJob(
  job: QueryJob,
  clock: DnsHealthClock,
  queryTimeoutMs: number,
  resolverFactory: DnsHealthResolverFactory,
): Promise<DnsHealthQueryRecord> {
  const started = clock.now();
  let resolver: DnsHealthResolver | null = null;
  try {
    resolver = resolverFactory(job.servers);
    const raw = await withQueryTimeout(
      job.recordType === 'A' || job.recordType === 'AAAA'
        ? invokeAddressResolver(resolver, job.recordType, job.queryName)
        : invokeResolver(resolver, job.recordType, job.queryName),
      queryTimeoutMs,
      clock,
      () => resolver?.cancel(),
    );
    const primaryDurationMs = safeDuration(started, clock.now());

    if (job.recordType === 'A' || job.recordType === 'AAAA') {
      const normalized = normalizeAddressResponse(job.recordType, raw);
      const answers = canonicalizeAnswers(
        job.recordType,
        normalized.records.map((record) => record.address),
      );
      const remainingBudgetMs = Math.max(0, queryTimeoutMs - primaryDurationMs);
      const cname = await captureCname(
        resolver,
        job.queryName,
        clock,
        Math.min(DNS_HEALTH_CNAME_BUDGET_MS, remainingBudgetMs),
      );
      const answerMetadata: DnsHealthAnswerMetadata = {
        rawAnswers: normalized.rawAnswers,
        ttlSeconds: normalized.ttlSeconds,
        cnameChain: cname.chain,
        cnameStatus: cname.status,
        cnameErrorCode: cname.errorCode,
        cnameDurationMs: cname.durationMs,
        malformedAnswers: normalized.malformedAnswers,
      };
      if (normalized.malformedAnswers.length > 0) {
        const sample = normalized.malformedAnswers.slice(0, 3).join(', ');
        return makeQueryRecord(
          job,
          primaryDurationMs,
          'resolver_error',
          answers,
          'EDESSMALFORMEDANSWER',
          `EDESSMALFORMEDANSWER: ${normalized.malformedAnswers.length} invalid ${job.recordType} answer(s): ${sample}`,
          answerMetadata,
        );
      }
      const outcome: DnsHealthOutcome = answers.length === 0 ? 'nodata' : 'ok';
      return makeQueryRecord(
        job,
        primaryDurationMs,
        outcome,
        answers,
        null,
        null,
        answerMetadata,
      );
    }

    const answers = canonicalizeAnswers(job.recordType, raw);
    const outcome: DnsHealthOutcome = answers.length === 0 ? 'nodata' : 'ok';
    return makeQueryRecord(job, primaryDurationMs, outcome, answers, null, null);
  } catch (error) {
    const classified = classifyHealthError(error);
    return makeQueryRecord(
      job,
      safeDuration(started, clock.now()),
      classified.outcome,
      [],
      classified.errorCode,
      classified.diagnostic,
    );
  } finally {
    try {
      resolver?.cancel();
    } catch {
      /* best effort */
    }
  }
}

function dnsIntelDiagnosticFor(result: DnsInspectionResult, key: string): string | null {
  const prefix = `${key}:`;
  const matching = result.errors.find((error) => error.toLowerCase().startsWith(prefix));
  return matching === undefined ? null : matching.slice(0, 300);
}

function dnsIntelComponentFailure(
  result: DnsInspectionResult,
  key: string,
): { outcome: DnsHealthOutcome; errorCode: string; diagnostic: string } {
  const diagnostic = dnsIntelDiagnosticFor(result, key) ?? `${key}: DnsIntel component did not produce a definitive result`;
  const lower = diagnostic.toLowerCase();
  if (lower.includes('ecancelled') || lower.includes('deadline') || lower.includes('etimedout') || lower.includes('etimeout')) {
    return { outcome: 'timeout', errorCode: 'EDNSINTELTIMEOUT', diagnostic };
  }
  if (lower.includes('eservfail') || lower.includes('servfail')) {
    return { outcome: 'servfail', errorCode: 'EDNSINTELSERVFAIL', diagnostic };
  }
  if (lower.includes('erefused') || lower.includes('refused')) {
    return { outcome: 'refused', errorCode: 'EDNSINTELREFUSED', diagnostic };
  }
  return { outcome: 'resolver_error', errorCode: 'EDNSINTELCOMPONENT', diagnostic };
}

function dnsIntelComponentRecord(
  result: DnsInspectionResult,
  job: DnsIntelJob,
  recordType: DnsIntelRecordType,
  durationMs: number,
): DnsHealthQueryRecord {
  const base = {
    resolverId: 'dnsintel',
    resolverKind: 'dnsintel' as const,
    resolverRole: 'dnsintel' as const,
    upstreamAddress: null,
    interfaceName: null,
    control: job.control,
    queryName: queryName(job.control, recordType),
    recordType,
    round: job.round,
    observation: job.observation,
    durationMs,
    answers: [] as string[],
    errorCode: null as string | null,
    diagnostic: null as string | null,
  };

  const key = recordType === 'A' ? 'a' : recordType === 'MX' ? 'mx' : recordType === 'TXT' ? 'txt' : 'dmarc';
  let outcome: DnsHealthOutcome;
  let answers: string[] = [];

  if (recordType === 'A') {
    if (result.hasARecord === true) {
      answers = canonicalizeAnswers('A', result.aRecordIps);
      outcome = answers.length === 0 ? 'nodata' : 'ok';
    } else if (result.hasARecord === false) outcome = 'nodata';
    else {
      const failure = dnsIntelComponentFailure(result, key);
      return { ...base, outcome: failure.outcome, errorCode: failure.errorCode, diagnostic: failure.diagnostic };
    }
  } else if (recordType === 'MX') {
    if (result.hasMx === true) {
      answers = canonicalizeAnswers('MX', result.mxRecords);
      outcome = answers.length === 0 ? 'nodata' : 'ok';
    } else if (result.hasMx === false) outcome = 'nodata';
    else {
      const failure = dnsIntelComponentFailure(result, key);
      return { ...base, outcome: failure.outcome, errorCode: failure.errorCode, diagnostic: failure.diagnostic };
    }
  } else if (recordType === 'TXT') {
    if (result.hasSpf === true) {
      answers = ['SPF_PRESENT'];
      outcome = 'ok';
    } else if (result.hasSpf === false) outcome = 'nodata';
    else {
      const failure = dnsIntelComponentFailure(result, key);
      return { ...base, outcome: failure.outcome, errorCode: failure.errorCode, diagnostic: failure.diagnostic };
    }
  } else {
    if (result.hasDmarc === true) {
      answers = ['DMARC_PRESENT'];
      outcome = 'ok';
    } else if (result.hasDmarc === false) outcome = 'nodata';
    else {
      const failure = dnsIntelComponentFailure(result, key);
      return { ...base, outcome: failure.outcome, errorCode: failure.errorCode, diagnostic: failure.diagnostic };
    }
  }

  return { ...base, outcome, answers };
}

function makeDnsIntelFailure(
  job: DnsIntelJob,
  durationMs: number,
  outcome: DnsHealthOutcome,
  errorCode: string,
  diagnostic: string,
): { inspection: DnsIntelInspection; records: DnsHealthQueryRecord[] } {
  const records = DNS_INTEL_RECORD_TYPES.map((recordType) => ({
    resolverId: 'dnsintel',
    resolverKind: 'dnsintel' as const,
    resolverRole: 'dnsintel' as const,
    upstreamAddress: null,
    interfaceName: null,
    control: job.control,
    queryName: queryName(job.control, recordType),
    recordType,
    round: job.round,
    observation: job.observation,
    durationMs,
    outcome,
    errorCode,
    diagnostic,
    answers: [] as string[],
  }));
  return {
    inspection: {
      control: job.control,
      round: job.round,
      durationMs,
      latencyMs: durationMs,
      dnsStatus: 'unavailable',
      withinBudget: false,
      errorCode,
      errors: [diagnostic],
    },
    records,
  };
}

async function runDnsIntelJob(
  job: DnsIntelJob,
  dnsIntel: DnsIntelLike | null,
  clock: DnsHealthClock,
  queryTimeoutMs: number,
): Promise<{ inspection: DnsIntelInspection; records: DnsHealthQueryRecord[] }> {
  if (dnsIntel === null) {
    return makeDnsIntelFailure(
      job,
      0,
      'resolver_error',
      'EDNSINTELUNAVAILABLE',
      'DnsIntel could not be constructed for this diagnostic',
    );
  }

  const started = clock.now();
  try {
    const result = await withQueryTimeout(dnsIntel.inspectDomain(job.control), queryTimeoutMs, clock, () => {
      /* DnsIntel owns its 800 ms deadline; no external cancel is exposed. */
    });
    const durationMs = safeDuration(started, clock.now());
    const withinBudget = result.dnsStatus === 'ok' && result.latencyMs <= DNS_INTEL_BUDGET_MS;
    const inspection: DnsIntelInspection = {
      control: job.control,
      round: job.round,
      durationMs,
      latencyMs: result.latencyMs,
      dnsStatus: result.dnsStatus,
      withinBudget,
      errorCode: result.errors.length > 0 ? 'EDNSINTELDEGRADED' : null,
      errors: result.errors,
    };
    const records = DNS_INTEL_RECORD_TYPES.map((recordType) =>
      dnsIntelComponentRecord(result, job, recordType, durationMs),
    );
    return { inspection, records };
  } catch (error) {
    const classified = classifyHealthError(error);
    return makeDnsIntelFailure(
      job,
      safeDuration(started, clock.now()),
      classified.outcome,
      classified.errorCode,
      classified.diagnostic,
    );
  }
}

function buildJobs(
  controls: readonly string[],
  rounds: number,
  upstreams: readonly DiscoveredUpstream[],
): Job[] {
  const jobs: Job[] = [];
  for (let round = 1; round <= rounds; round += 1) {
    const observation: DnsHealthObservation = round === 1 ? 'first' : 'repeated';
    for (const control of controls) {
      for (const recordType of DNS_HEALTH_RECORD_TYPES) {
        jobs.push({
          kind: 'query',
          id: `${round}:${control}:${recordType}:os`,
          resolverId: 'os',
          resolverKind: 'os',
          resolverRole: 'os',
          upstreamAddress: null,
          interfaceName: null,
          control,
          recordType,
          round,
          queryName: queryName(control, recordType),
          servers: [],
          observation,
        });
      }
      for (const upstream of upstreams) {
        for (const recordType of DNS_HEALTH_RECORD_TYPES) {
          jobs.push({
            kind: 'query',
            id: `${round}:${control}:${recordType}:upstream:${upstream.address}`,
            resolverId: `upstream:${upstream.address}`,
            resolverKind: 'upstream',
            resolverRole: upstream.role,
            upstreamAddress: upstream.address,
            interfaceName: upstream.interfaceName,
            control,
            recordType,
            round,
            queryName: queryName(control, recordType),
            servers: [upstream.address],
            observation,
          });
        }
      }
      jobs.push({
        kind: 'dnsintel',
        id: `${round}:${control}:dnsintel`,
        control,
        round,
        observation,
      });
    }
  }
  return jobs;
}

function syntheticQueryRecord(job: QueryJob, diagnostic: string): DnsHealthQueryRecord {
  return makeQueryRecord(job, 0, 'cancelled', [], 'EDESSOVERALLDEADLINE', diagnostic);
}

let diagnosticActive = false;

/**
 * Runs one bounded, read-only diagnostic. Concurrent calls in the same process
 * are rejected because the directive permits one execution at a time.
 */
export async function runDnsHealthDiagnostic(
  options: DnsHealthRunOptions = {},
): Promise<DnsHealthReport> {
  if (diagnosticActive) {
    throw new DnsHealthUsageError(
      'DIAGNOSTIC_ALREADY_RUNNING',
      'a DNS health diagnostic is already running in this process',
    );
  }

  const rounds = options.rounds ?? DNS_HEALTH_DEFAULT_ROUNDS;
  if (!Number.isInteger(rounds) || rounds < DNS_HEALTH_MIN_ROUNDS || rounds > DNS_HEALTH_MAX_ROUNDS) {
    throw new DnsHealthUsageError(
      'INVALID_ROUNDS',
      `rounds must be an integer between ${DNS_HEALTH_MIN_ROUNDS} and ${DNS_HEALTH_MAX_ROUNDS}`,
    );
  }
  const controls = options.controls ?? DNS_HEALTH_CONTROL_NAMES;
  if (controls.length === 0 || controls.some((control) => typeof control !== 'string' || control.trim().length === 0)) {
    throw new DnsHealthUsageError('INVALID_CONTROLS', 'at least one non-empty control name is required');
  }
  const queryTimeoutMs = options.queryTimeoutMs ?? DNS_HEALTH_QUERY_TIMEOUT_MS;
  const overallDeadlineMs = options.overallDeadlineMs ?? DNS_HEALTH_OVERALL_DEADLINE_MS;
  if (!Number.isInteger(queryTimeoutMs) || queryTimeoutMs <= 0) {
    throw new DnsHealthUsageError('INVALID_QUERY_TIMEOUT', 'query timeout must be a positive integer');
  }
  if (!Number.isInteger(overallDeadlineMs) || overallDeadlineMs <= 0) {
    throw new DnsHealthUsageError('INVALID_OVERALL_DEADLINE', 'overall deadline must be a positive integer');
  }

  diagnosticActive = true;
  try {
    const clock = options.clock ?? systemDnsHealthClock;
    const resolverFactory = options.resolverFactory ?? createNativeHealthResolver;
    const discovery = options.discovery ?? (await discoverHostDns());
    const startedAt = clock.now();
    const deadlineAt = startedAt + overallDeadlineMs;
    let overallDeadlineExceeded = false;

    let dnsIntel: DnsIntelLike | null = null;
    try {
      dnsIntel = options.dnsIntelFactory !== undefined ? options.dnsIntelFactory() : new DnsIntel({ timeoutMs: DNS_INTEL_BUDGET_MS });
    } catch {
      dnsIntel = null;
    }

    const jobs = buildJobs(controls, rounds, discovery.upstreams);
    const completed = new Set<string>();
    const queries: DnsHealthQueryRecord[] = [];
    const inspections: DnsIntelInspection[] = [];
    let cursor = 0;

    const worker = async (): Promise<void> => {
      while (true) {
        if (clock.now() >= deadlineAt) {
          overallDeadlineExceeded = true;
          return;
        }
        const index = cursor;
        cursor += 1;
        if (index >= jobs.length) return;
        const job = jobs[index];
        const remainingMs = deadlineAt - clock.now();
        if (remainingMs <= 0) {
          overallDeadlineExceeded = true;
          return;
        }
        const effectiveTimeoutMs = Math.min(queryTimeoutMs, remainingMs);

        if (job.kind === 'query') {
          const record = await runQueryJob(job, clock, effectiveTimeoutMs, resolverFactory);
          queries.push(record);
          completed.add(job.id);
        } else {
          const result = await runDnsIntelJob(job, dnsIntel, clock, effectiveTimeoutMs);
          inspections.push(result.inspection);
          queries.push(...result.records);
          completed.add(job.id);
        }
      }
    };

    try {
      await Promise.all(
        Array.from({ length: DNS_HEALTH_CONCURRENCY }, () => worker()),
      );
    } finally {
      try {
        dnsIntel?.close?.();
      } catch {
        /* best effort */
      }
    }

    for (const job of jobs) {
      if (completed.has(job.id)) continue;
      overallDeadlineExceeded = true;
      if (job.kind === 'query') {
        queries.push(
          syntheticQueryRecord(
            job,
            'overall diagnostic deadline exhausted before this query could start',
          ),
        );
      } else {
        const failure = makeDnsIntelFailure(
          job,
          0,
          'cancelled',
          'EDESSOVERALLDEADLINE',
          'overall diagnostic deadline exhausted before this inspection could start',
        );
        inspections.push(failure.inspection);
        queries.push(...failure.records);
      }
    }

    if (clock.now() - startedAt >= overallDeadlineMs && completed.size < jobs.length) {
      overallDeadlineExceeded = true;
    }

    const metrics = buildMetrics(queries);
    const consistency = buildConsistency(queries);
    const variationSummary = buildVariationSummary(consistency);
    const pathComparisons = buildPathComparisons(queries, controls, rounds);
    const qualification = qualifyDnsHealth({
      records: queries,
      inspections,
      consistency,
      discovery,
      rounds,
      controls,
      overallDeadlineExceeded,
    });
    const recommendations = buildRecommendations({
      discovery,
      metrics,
      consistency,
      inspections,
      qualification,
    });
    const readiness = buildReadiness(qualification);
    const completedAt = clock.now();

    const limitations = [
      ...discovery.limitations,
      'DnsIntel does not expose an AAAA query; AAAA is covered by OS and direct-upstream paths only.',
      'No cache was flushed. Round 1 is the first observation and later rounds are repeated observations, not guaranteed cold-cache queries.',
      'Cross-path answer differences may reflect CDN, geo or split-horizon behavior; repeated-round semantic consistency is the qualification signal.',
      'Different valid A/AAAA record sets, record order and TTL values are reported as variability, not automatically as resolver instability; operational failures, malformed address data, contradictory response codes and unexplained CNAME-chain changes still block or make the run inconclusive.',
      'CNAME capture is best-effort auxiliary evidence for A/AAAA queries only and never replaces the primary query outcome.',
      'This diagnostic is read-only: it writes no SQLite row, synchronizes no source, creates no assessment or campaign, sends no SMTP, starts no HTTP server and changes no host network configuration.',
    ];

    return {
      implementationVersion: DNS_HEALTH_IMPLEMENTATION_VERSION,
      generatedAt: completedAt,
      startedAt,
      completedAt,
      controls,
      rounds,
      queryTimeoutMs,
      overallDeadlineMs,
      concurrency: DNS_HEALTH_CONCURRENCY,
      discovery,
      queries,
      dnsIntelInspections: inspections,
      metrics,
      consistency,
      variationSummary,
      pathComparisons,
      qualification,
      recommendations,
      readiness,
      limitations,
      overallDeadlineExceeded,
      readOnly: true,
    };
  } finally {
    diagnosticActive = false;
  }
}
