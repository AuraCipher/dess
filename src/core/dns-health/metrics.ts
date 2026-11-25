/**
 * [DESS] dns-health/metrics.ts — classification, canonical answers, latency
 * statistics, per-resolver/path metrics, repeated-round consistency and
 * cross-path comparison. Pure functions; no I/O.
 */

import type { MxRecord } from 'node:dns';

import {
  extractErrorCode,
  isDmarcRecord,
  isSpfRecord,
  joinTxtRecords,
  normalizeMxRecords,
} from '../engine/dns-intel';
import type {
  DnsHealthConsistencyCell,
  DnsHealthFailureOutcome,
  DnsHealthLatencyStats,
  DnsHealthMetrics,
  DnsHealthOutcome,
  DnsHealthPathComparison,
  DnsHealthQueryRecord,
  DnsHealthRecordType,
} from './types';

/** Internal per-query deadline marker. */
export class DnsHealthTimeoutError extends Error {
  constructor(public readonly timeoutMs: number) {
    super(`query deadline exceeded (${timeoutMs} ms)`);
    this.name = 'DnsHealthTimeoutError';
  }
}

export interface DnsHealthErrorClassification {
  readonly outcome: DnsHealthOutcome;
  readonly errorCode: string;
  readonly diagnostic: string;
}

/** Classifies one resolver error without turning uncertainty into absence. */
export function classifyHealthError(error: unknown): DnsHealthErrorClassification {
  if (error instanceof DnsHealthTimeoutError) {
    return {
      outcome: 'timeout',
      errorCode: 'EDESSQUERYTIMEOUT',
      diagnostic: `EDESSQUERYTIMEOUT: query deadline exceeded (${error.timeoutMs} ms)`,
    };
  }

  const code = extractErrorCode(error);
  switch (code) {
    case 'ENODATA':
      return { outcome: 'nodata', errorCode: code, diagnostic: 'ENODATA: the record type has no data' };
    case 'ENOTFOUND':
    case 'NXDOMAIN':
      return { outcome: 'nxdomain', errorCode: code, diagnostic: 'ENOTFOUND: the queried name does not exist' };
    case 'ESERVFAIL':
    case 'SERVFAIL':
      return { outcome: 'servfail', errorCode: code, diagnostic: 'ESERVFAIL: nameserver temporary failure' };
    case 'EREFUSED':
    case 'REFUSED':
    case 'ECONNREFUSED':
      return { outcome: 'refused', errorCode: code, diagnostic: 'EREFUSED: nameserver refused the query' };
    case 'ETIMEOUT':
    case 'ETIMEDOUT':
      return { outcome: 'timeout', errorCode: code, diagnostic: 'ETIMEDOUT: query timed out' };
    case 'ECANCELLED':
    case 'EABORTED':
      return { outcome: 'cancelled', errorCode: code, diagnostic: 'ECANCELLED: query was cancelled' };
    default:
      return { outcome: 'resolver_error', errorCode: code, diagnostic: `${code}: resolver/network error` };
  }
}

export function isDefinitiveOutcome(outcome: DnsHealthOutcome): boolean {
  return outcome === 'ok' || outcome === 'nodata' || outcome === 'nxdomain';
}

export function isFailureOutcome(outcome: DnsHealthOutcome): outcome is DnsHealthFailureOutcome {
  return !isDefinitiveOutcome(outcome);
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

/** Canonical answer representation for repeat/cross-path comparison. */
export function canonicalizeAnswers(recordType: DnsHealthRecordType, raw: unknown): string[] {
  switch (recordType) {
    case 'A':
    case 'AAAA':
      return [...new Set(asStringArray(raw).map((entry) => entry.trim().toLowerCase()).filter(Boolean))].sort();
    case 'MX': {
      const normalized = normalizeMxRecords((raw as MxRecord[] | null | undefined) ?? null, []);
      return normalized.records.map((record) => `${record.priority} ${record.exchange}`);
    }
    case 'TXT':
    case 'DMARC':
      return [...new Set(joinTxtRecords(raw as string[][] | undefined).filter((entry) => entry.length > 0))].sort();
  }
}

/** Stable signature for a definitive answer (or a failure outcome). */
export function answerSignature(outcome: DnsHealthOutcome, answers: readonly string[]): string {
  if (!isDefinitiveOutcome(outcome)) return outcome;
  return `${outcome}:${answers.join('\u0000')}`;
}

export function percent(part: number, total: number): number {
  if (total <= 0) return 0;
  return Math.round((part / total) * 10_000) / 100;
}

/** Median, nearest-rank P95 and maximum over definitive-response latencies. */
export function computeLatencyStats(durations: readonly number[]): DnsHealthLatencyStats {
  const values = durations.filter((value) => Number.isFinite(value) && value >= 0).sort((a, b) => a - b);
  if (values.length === 0) return { samples: 0, medianMs: null, p95Ms: null, maxMs: null };
  const middle = Math.floor(values.length / 2);
  const median =
    values.length % 2 === 0 ? (values[middle - 1] + values[middle]) / 2 : values[middle];
  const p95Index = Math.max(0, Math.ceil(values.length * 0.95) - 1);
  return {
    samples: values.length,
    medianMs: median,
    p95Ms: values[p95Index],
    maxMs: values[values.length - 1],
  };
}

export interface DnsHealthMetricsIdentity {
  readonly resolverId: string;
  readonly resolverKind: DnsHealthMetrics['resolverKind'];
  readonly resolverRole: DnsHealthMetrics['resolverRole'];
  readonly upstreamAddress: string | null;
  readonly interfaceName: string | null;
}

/** Aggregates one resolver/path's records. */
export function computeMetrics(
  records: readonly DnsHealthQueryRecord[],
  identity: DnsHealthMetricsIdentity,
): DnsHealthMetrics {
  const counts = {
    ok: 0,
    nodata: 0,
    nxdomain: 0,
    servfail: 0,
    refused: 0,
    timeout: 0,
    cancelled: 0,
    resolver_error: 0,
  };
  for (const record of records) counts[record.outcome] += 1;

  const total = records.length;
  const definitive = counts.ok + counts.nodata + counts.nxdomain;
  const failures =
    counts.servfail + counts.refused + counts.timeout + counts.cancelled + counts.resolver_error;
  const definitiveDurations = records
    .filter((record) => isDefinitiveOutcome(record.outcome))
    .map((record) => record.durationMs);

  return {
    ...identity,
    total,
    ok: counts.ok,
    nodata: counts.nodata,
    nxdomain: counts.nxdomain,
    definitive,
    servfail: counts.servfail,
    refused: counts.refused,
    timeout: counts.timeout,
    cancelled: counts.cancelled,
    resolverError: counts.resolver_error,
    failures,
    answeredPercent: percent(counts.ok, total),
    definitiveAbsencePercent: percent(counts.nodata + counts.nxdomain, total),
    definitivePercent: percent(definitive, total),
    failurePercent: percent(failures, total),
    latency: computeLatencyStats(definitiveDurations),
  };
}

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function kindOrder(kind: DnsHealthMetrics['resolverKind']): number {
  switch (kind) {
    case 'os':
      return 0;
    case 'upstream':
      return 1;
    case 'dnsintel':
      return 2;
    case 'overall':
      return 3;
  }
}

function roleOrder(role: DnsHealthMetrics['resolverRole']): number {
  switch (role) {
    case 'os':
      return 0;
    case 'primary':
      return 1;
    case 'secondary':
      return 2;
    case 'additional':
      return 3;
    case 'dnsintel':
      return 4;
    case 'overall':
      return 5;
  }
}

/** Builds per-resolver, per-path and overall metrics deterministically. */
export function buildMetrics(records: readonly DnsHealthQueryRecord[]): {
  byResolver: DnsHealthMetrics[];
  byPath: DnsHealthMetrics[];
  overall: DnsHealthMetrics;
} {
  const byResolverMap = new Map<string, DnsHealthQueryRecord[]>();
  for (const record of records) {
    const list = byResolverMap.get(record.resolverId);
    if (list === undefined) byResolverMap.set(record.resolverId, [record]);
    else list.push(record);
  }

  const byResolver = [...byResolverMap.entries()]
    .map(([resolverId, resolverRecords]) => {
      const first = resolverRecords[0];
      return computeMetrics(resolverRecords, {
        resolverId,
        resolverKind: first.resolverKind,
        resolverRole: first.resolverRole,
        upstreamAddress: first.upstreamAddress,
        interfaceName: first.interfaceName,
      });
    })
    .sort(
      (a, b) =>
        kindOrder(a.resolverKind) - kindOrder(b.resolverKind) ||
        roleOrder(a.resolverRole) - roleOrder(b.resolverRole) ||
        compareStrings(a.upstreamAddress ?? '', b.upstreamAddress ?? '') ||
        compareStrings(a.resolverId, b.resolverId),
    );

  const byPathKinds: DnsHealthMetrics['resolverKind'][] = ['os', 'upstream', 'dnsintel'];
  const byPath = byPathKinds
    .map((kind) => {
      const pathRecords = records.filter((record) => record.resolverKind === kind);
      return computeMetrics(pathRecords, {
        resolverId: `path:${kind}`,
        resolverKind: kind,
        resolverRole: kind === 'os' ? 'os' : kind === 'dnsintel' ? 'dnsintel' : 'additional',
        upstreamAddress: null,
        interfaceName: null,
      });
    })
    .filter((metrics) => metrics.total > 0);

  const overall = computeMetrics(records, {
    resolverId: 'overall',
    resolverKind: 'overall',
    resolverRole: 'overall',
    upstreamAddress: null,
    interfaceName: null,
  });

  return { byResolver, byPath, overall };
}

/** Repeated-round consistency for every resolver/control/record cell. */
export function buildConsistency(records: readonly DnsHealthQueryRecord[]): DnsHealthConsistencyCell[] {
  const groups = new Map<string, DnsHealthQueryRecord[]>();
  for (const record of records) {
    const key = `${record.resolverId}\u0000${record.control}\u0000${record.recordType}`;
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [record]);
    else list.push(record);
  }

  const cells: DnsHealthConsistencyCell[] = [];
  for (const group of groups.values()) {
    const first = group[0];
    const definitive = group.filter((record) => isDefinitiveOutcome(record.outcome));
    const signatures = [
      ...new Set(definitive.map((record) => answerSignature(record.outcome, record.answers))),
    ].sort(compareStrings);
    const consistent = definitive.length < 2 ? null : signatures.length === 1;
    cells.push({
      resolverId: first.resolverId,
      control: first.control,
      recordType: first.recordType,
      roundsWithDefinitive: definitive.length,
      signatures,
      consistent,
      detail:
        definitive.length < 2
          ? 'fewer than two definitive observations'
          : consistent === true
            ? `${definitive.length} definitive observations agree`
            : `${signatures.length} distinct answers across ${definitive.length} definitive observations`,
    });
  }

  return cells.sort(
    (a, b) =>
      compareStrings(a.resolverId, b.resolverId) ||
      compareStrings(a.control, b.control) ||
      compareStrings(a.recordType, b.recordType),
  );
}

/** Comparable signature for TXT/DMARC presence across DnsIntel and raw paths. */
export function comparisonSignature(record: DnsHealthQueryRecord): string {
  if (record.recordType === 'TXT') {
    if (!isDefinitiveOutcome(record.outcome)) return record.outcome;
    return record.answers.some((answer) => isSpfRecord(answer) || answer === 'SPF_PRESENT')
      ? 'SPF_PRESENT'
      : 'SPF_ABSENT';
  }
  if (record.recordType === 'DMARC') {
    if (!isDefinitiveOutcome(record.outcome)) return record.outcome;
    return record.answers.some((answer) => isDmarcRecord(answer) || answer === 'DMARC_PRESENT')
      ? 'DMARC_PRESENT'
      : 'DMARC_ABSENT';
  }
  return answerSignature(record.outcome, record.answers);
}

/**
 * Cross-path comparison. This is informational: different A/AAAA sets can be
 * legitimate CDN/geo/split-horizon behavior. Repeated-round consistency is
 * the qualification signal; failures are counted separately.
 */
export function buildPathComparisons(
  records: readonly DnsHealthQueryRecord[],
  controls: readonly string[],
  rounds: number,
): DnsHealthPathComparison[] {
  const comparisons: DnsHealthPathComparison[] = [];
  const recordTypes: DnsHealthRecordType[] = ['A', 'AAAA', 'MX', 'TXT', 'DMARC'];

  for (const control of controls) {
    for (const recordType of recordTypes) {
      for (let round = 1; round <= rounds; round += 1) {
        const observations = records
          .filter(
            (record) =>
              record.control === control && record.recordType === recordType && record.round === round,
          )
          .map((record) => ({
            resolverId: record.resolverId,
            outcome: record.outcome,
            comparisonSignature: comparisonSignature(record),
          }))
          .sort((a, b) => compareStrings(a.resolverId, b.resolverId));
        const signatures = [...new Set(observations.map((entry) => entry.comparisonSignature))];
        const consistent = observations.length < 2 ? null : signatures.length === 1;
        comparisons.push({
          control,
          recordType,
          round,
          observations,
          consistent,
          detail:
            observations.length < 2
              ? 'fewer than two path observations'
              : consistent === true
                ? `${observations.length} path observations agree`
                : `${signatures.length} distinct path signatures across ${observations.length} observations`,
        });
      }
    }
  }

  return comparisons;
}
