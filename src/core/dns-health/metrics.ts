/**
 * [DESS] dns-health/metrics.ts — classification, canonical answers, latency
 * statistics, per-resolver/path metrics, repeated-round variability and
 * cross-path comparison. Pure functions; no I/O.
 *
 * A/AAAA answers can legitimately rotate because of CDN, round-robin or
 * geographic load balancing. The diagnostic therefore separates semantic
 * answer/status changes from non-semantic order/TTL differences and valid
 * address rotation. Operational failures, malformed data and response-code
 * changes remain qualification failures.
 */

import { isIP } from 'node:net';
import type { MxRecord } from 'node:dns';

import {
  extractErrorCode,
  isDmarcRecord,
  isSpfRecord,
  joinTxtRecords,
  normalizeMxRecords,
} from '../engine/dns-intel';
import type {
  DnsHealthAnswerFingerprint,
  DnsHealthAnswerMetadata,
  DnsHealthAnswerVariation,
  DnsHealthConsistencyCell,
  DnsHealthFailureOutcome,
  DnsHealthLatencyStats,
  DnsHealthMetrics,
  DnsHealthOutcome,
  DnsHealthPathComparison,
  DnsHealthQueryRecord,
  DnsHealthRecordType,
  DnsHealthVariationSummary,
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

export function expectedAddressFamily(recordType: DnsHealthRecordType): 4 | 6 | null {
  if (recordType === 'A') return 4;
  if (recordType === 'AAAA') return 6;
  return null;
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

export interface NormalizedAddressResponse {
  readonly records: readonly { readonly address: string; readonly ttlSeconds: number | null }[];
  readonly rawAnswers: readonly string[];
  readonly ttlSeconds: readonly (number | null)[];
  readonly malformedAnswers: readonly string[];
}

/**
 * Parses A/AAAA responses from either the plain string contract or the
 * TTL-aware production contract. Every address is validated against the
 * expected address family; invalid data is preserved for failure reporting
 * instead of being silently discarded.
 */
export function normalizeAddressResponse(
  recordType: DnsHealthRecordType,
  raw: unknown,
): NormalizedAddressResponse {
  const family = expectedAddressFamily(recordType);
  if (family === null) {
    return { records: [], rawAnswers: [], ttlSeconds: [], malformedAnswers: [] };
  }

  const entries = Array.isArray(raw) ? raw : [];
  const records: Array<{ address: string; ttlSeconds: number | null }> = [];
  const rawAnswers: string[] = [];
  const ttlSeconds: Array<number | null> = [];
  const malformedAnswers: string[] = [];

  if (!Array.isArray(raw)) {
    malformedAnswers.push('<non-array address response>');
  }

  for (const entry of entries) {
    let address: string;
    let ttl: number | null = null;
    if (typeof entry === 'string') {
      address = entry;
    } else if (
      entry !== null &&
      typeof entry === 'object' &&
      typeof (entry as { address?: unknown }).address === 'string'
    ) {
      address = (entry as { address: string }).address;
      const candidateTtl = (entry as { ttl?: unknown }).ttl;
      ttl = typeof candidateTtl === 'number' && Number.isFinite(candidateTtl) && candidateTtl >= 0
        ? candidateTtl
        : null;
    } else {
      const rendered = typeof entry === 'string' ? entry : String(entry).slice(0, 120);
      rawAnswers.push(rendered);
      ttlSeconds.push(null);
      malformedAnswers.push(rendered);
      continue;
    }

    const normalized = address.trim().toLowerCase();
    rawAnswers.push(normalized);
    ttlSeconds.push(ttl);
    if (isIP(normalized) !== family) {
      malformedAnswers.push(address);
      continue;
    }
    records.push({ address: normalized, ttlSeconds: ttl });
  }

  return { records, rawAnswers, ttlSeconds, malformedAnswers };
}

/** Normalizes a CNAME target list without preserving DNS packet details. */
export function canonicalizeCnameChain(raw: unknown): string[] {
  return [
    ...new Set(
      asStringArray(raw)
        .map((entry) => entry.trim().toLowerCase().replace(/\.+$/, ''))
        .filter((entry) => entry.length > 0),
    ),
  ].sort();
}

/**
 * Returns malformed/invalid A/AAAA evidence for one observation. This is a
 * defense-in-depth check: the run classifies malformed address data as a
 * resolver error, and qualification re-checks constructed records.
 */
export function malformedAnswerValues(record: DnsHealthQueryRecord): string[] {
  const fromMetadata = record.answerMetadata?.malformedAnswers ?? [];
  if (record.outcome !== 'ok') return [...new Set(fromMetadata)];
  const family = expectedAddressFamily(record.recordType);
  if (family === null) return [...new Set(fromMetadata)];
  const invalid = record.answers.filter((answer) => isIP(answer) !== family);
  return [...new Set([...fromMetadata, ...invalid])];
}

export function hasMalformedAnswerData(record: DnsHealthQueryRecord): boolean {
  return malformedAnswerValues(record).length > 0;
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

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort(compareStrings);
}

function rawOrderFingerprint(record: DnsHealthQueryRecord): string | null {
  const metadata = record.answerMetadata;
  if (metadata === undefined || metadata === null) return null;
  return metadata.rawAnswers.join('\u0000');
}

function ttlFingerprint(record: DnsHealthQueryRecord): string | null {
  const metadata = record.answerMetadata;
  if (metadata === undefined || metadata === null) return null;
  const pairs: string[] = [];
  for (let index = 0; index < metadata.rawAnswers.length; index += 1) {
    const ttl = metadata.ttlSeconds[index];
    if (typeof ttl === 'number' && Number.isFinite(ttl)) {
      pairs.push(`${metadata.rawAnswers[index]}=${ttl}`);
    }
  }
  if (pairs.length === 0) return null;
  return pairs.sort(compareStrings).join('|');
}

function cnameSignature(chain: readonly string[]): string {
  return chain.length === 0 ? '(none)' : chain.join(' > ');
}

function evaluateCname(definitive: readonly DnsHealthQueryRecord[]): {
  readonly status: 'stable' | 'changed' | 'unavailable' | 'not_applicable';
  readonly chains: readonly string[];
} {
  if (
    !definitive.every(
      (record) => record.recordType === 'A' || record.recordType === 'AAAA',
    )
  ) {
    return { status: 'not_applicable', chains: [] };
  }

  const chains: string[] = [];
  let unavailable = false;
  for (const record of definitive) {
    const metadata = record.answerMetadata;
    if (
      metadata === undefined ||
      metadata === null ||
      (metadata.cnameStatus !== 'present' && metadata.cnameStatus !== 'absent')
    ) {
      unavailable = true;
      continue;
    }
    chains.push(cnameSignature(metadata.cnameChain ?? []));
  }

  const uniqueChains = uniqueSorted(chains);
  if (unavailable) return { status: 'unavailable', chains: uniqueChains };
  return {
    status: uniqueChains.length > 1 ? 'changed' : 'stable',
    chains: uniqueChains,
  };
}

function classifyVariation(
  recordType: DnsHealthRecordType,
  definitive: readonly DnsHealthQueryRecord[],
  failures: readonly DnsHealthQueryRecord[],
  malformed: boolean,
): {
  readonly classification: DnsHealthAnswerVariation;
  readonly acceptable: boolean | null;
} {
  if (malformed) return { classification: 'malformed_answer', acceptable: false };
  if (definitive.length === 0) {
    return failures.length > 0
      ? { classification: 'operational_failure', acceptable: false }
      : { classification: 'insufficient_data', acceptable: null };
  }
  if (failures.length > 0) {
    return { classification: 'mixed_outcome', acceptable: false };
  }
  if (definitive.length < 2) {
    return { classification: 'insufficient_data', acceptable: null };
  }

  const outcomes = uniqueSorted(definitive.map((record) => record.outcome));
  if (outcomes.length > 1) {
    return { classification: 'response_code_change', acceptable: false };
  }

  const signatures = uniqueSorted(
    definitive.map((record) => answerSignature(record.outcome, record.answers)),
  );
  const cname = evaluateCname(definitive);
  if (cname.status === 'changed') {
    return { classification: 'cname_chain_change', acceptable: null };
  }

  if (signatures.length > 1) {
    if (recordType === 'A' || recordType === 'AAAA') {
      return { classification: 'valid_address_variation', acceptable: true };
    }
    return { classification: 'content_change', acceptable: false };
  }

  const orderFingerprints = definitive.map(rawOrderFingerprint);
  const orderChanged =
    orderFingerprints.every((value): value is string => value !== null) &&
    new Set(orderFingerprints).size > 1;
  const ttlFingerprints = definitive.map(ttlFingerprint);
  const ttlChanged =
    ttlFingerprints.every((value): value is string => value !== null) &&
    new Set(ttlFingerprints).size > 1;

  if (orderChanged && ttlChanged) {
    return { classification: 'order_and_ttl_only', acceptable: true };
  }
  if (orderChanged) return { classification: 'order_only', acceptable: true };
  if (ttlChanged) return { classification: 'ttl_only', acceptable: true };
  return { classification: 'stable', acceptable: true };
}

function detailFor(
  classification: DnsHealthAnswerVariation,
  definitive: readonly DnsHealthQueryRecord[],
  failures: readonly DnsHealthQueryRecord[],
  signatures: readonly string[],
  ttls: readonly number[],
  cname: ReturnType<typeof evaluateCname>,
  malformed: boolean,
): string {
  switch (classification) {
    case 'stable':
      return `${definitive.length} definitive observations agree with identical answer sets`;
    case 'valid_address_variation':
      return `${signatures.length} distinct valid ${definitive[0].recordType} answer sets across ${definitive.length} definitive observations; address rotation alone is not treated as resolver instability`;
    case 'order_only':
      return `${definitive.length} definitive observations have the same answer set in a different record order`;
    case 'ttl_only':
      return `${definitive.length} definitive observations have the same answers and order with TTL-only differences (${ttls.length} distinct TTL value(s))`;
    case 'order_and_ttl_only':
      return `${definitive.length} definitive observations have the same answer set with record-order and TTL-only differences (${ttls.length} distinct TTL value(s))`;
    case 'cname_chain_change':
      return `observed CNAME chains changed across ${definitive.length} definitive observations; operator interpretation is required`;
    case 'response_code_change':
      return `response status changed across definitive observations: ${uniqueSorted(definitive.map((record) => record.outcome)).join(', ')}`;
    case 'content_change':
      return `${signatures.length} distinct ${definitive[0].recordType} answer sets across ${definitive.length} definitive observations`;
    case 'malformed_answer':
      return `malformed or invalid ${definitive[0]?.recordType ?? 'DNS'} answer data was observed`;
    case 'operational_failure':
      return `${failures.length} failure(s) and no definitive observation`;
    case 'mixed_outcome':
      return `${failures.length} failure(s) mixed with ${definitive.length} definitive observation(s)`;
    case 'insufficient_data':
      return definitive.length === 0
        ? 'no definitive observation is available'
        : 'fewer than two definitive observations';
  }
  return malformed ? 'malformed answer data' : 'answer variability';
}

function collectTtls(definitive: readonly DnsHealthQueryRecord[]): number[] {
  const values = new Set<number>();
  for (const record of definitive) {
    for (const ttl of record.answerMetadata?.ttlSeconds ?? []) {
      if (typeof ttl === 'number' && Number.isFinite(ttl)) values.add(ttl);
    }
  }
  return [...values].sort((a, b) => a - b);
}

function buildFingerprints(
  definitive: readonly DnsHealthQueryRecord[],
): DnsHealthAnswerFingerprint[] {
  const map = new Map<string, { observations: number; rounds: number[] }>();
  for (const record of definitive) {
    const signature = answerSignature(record.outcome, record.answers);
    const entry = map.get(signature);
    if (entry === undefined) {
      map.set(signature, { observations: 1, rounds: [record.round] });
    } else {
      entry.observations += 1;
      entry.rounds.push(record.round);
    }
  }
  return [...map.entries()]
    .map(([signature, entry]) => ({
      signature,
      observations: entry.observations,
      rounds: [...new Set(entry.rounds)].sort((a, b) => a - b),
    }))
    .sort((a, b) => compareStrings(a.signature, b.signature));
}

/** Repeated-round health classification for every resolver/control/record cell. */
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
    const failures = group.filter((record) => !isDefinitiveOutcome(record.outcome));
    const signatures = uniqueSorted(
      definitive.map((record) => answerSignature(record.outcome, record.answers)),
    );
    const malformed = group.some((record) => hasMalformedAnswerData(record));
    const classification = classifyVariation(first.recordType, definitive, failures, malformed);
    const ttls = collectTtls(definitive);
    const cname = evaluateCname(definitive);
    const outcomes = uniqueSorted(definitive.map((record) => record.outcome));

    cells.push({
      resolverId: first.resolverId,
      control: first.control,
      recordType: first.recordType,
      roundsWithDefinitive: definitive.length,
      roundsWithFailure: failures.length,
      signatures,
      consistent:
        definitive.length < 2
          ? null
          : outcomes.length === 1 && signatures.length === 1 && !malformed,
      classification: classification.classification,
      acceptable: classification.acceptable,
      observedFingerprints: buildFingerprints(definitive),
      ttlSeconds: ttls,
      cnameChains: cname.chains,
      cnameStatus: cname.status,
      detail: detailFor(
        classification.classification,
        definitive,
        failures,
        signatures,
        ttls,
        cname,
        malformed,
      ),
    });
  }

  return cells.sort(
    (a, b) =>
      compareStrings(a.resolverId, b.resolverId) ||
      compareStrings(a.control, b.control) ||
      compareStrings(a.recordType, b.recordType),
  );
}

/** Deterministic counts of each repeated-round classification. */
export function buildVariationSummary(
  consistency: readonly DnsHealthConsistencyCell[],
): DnsHealthVariationSummary {
  const count = (classification: DnsHealthAnswerVariation): number =>
    consistency.filter((cell) => cell.classification === classification).length;
  return {
    totalCells: consistency.length,
    stable: count('stable'),
    validAddressVariation: count('valid_address_variation'),
    orderOnly: count('order_only'),
    ttlOnly: count('ttl_only'),
    orderAndTtlOnly: count('order_and_ttl_only'),
    cnameChainChange: count('cname_chain_change'),
    responseCodeChange: count('response_code_change'),
    contentChange: count('content_change'),
    malformedAnswer: count('malformed_answer'),
    operationalFailure: count('operational_failure'),
    mixedOutcome: count('mixed_outcome'),
    insufficientData: count('insufficient_data'),
    acceptedVariableCells: consistency.filter(
      (cell) =>
        cell.acceptable === true &&
        (cell.classification === 'valid_address_variation' ||
          cell.classification === 'order_only' ||
          cell.classification === 'ttl_only' ||
          cell.classification === 'order_and_ttl_only'),
    ).length,
    blockingCells: consistency.filter((cell) => cell.acceptable === false).length,
    inconclusiveCells: consistency.filter((cell) => cell.acceptable === null).length,
  };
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
 * legitimate CDN/geo/split-horizon behavior. Repeated-round variability is the
 * qualification signal; failures are counted separately.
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
