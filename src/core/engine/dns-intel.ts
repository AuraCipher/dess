/**
 * [DESS] dns-intel.ts — Stage 3 of the six-stage pipeline (blueprint §5 item
 * 13, Stage-3 flow): DNS, MX and ASN infrastructure intelligence.
 *
 * Phase 5B behavior:
 *   - reports infrastructure intelligence ONLY; it never blocks, scores, or
 *     makes the final email acceptance decision (no LocalStore import and no
 *     better-sqlite3 in this dependency graph);
 *   - per inspection, a DEDICATED node:dns Resolver is created via an
 *     injectable factory, so concurrent inspections never share (and never
 *     cancel) each other's requests; Resolver.cancel() is used when the
 *     inspection deadline expires — cancel() rejects only the outstanding
 *     requests of that resolver;
 *   - ONE overall deadline for the complete inspection (default 800 ms,
 *     configurable), covering the initial MX / A / TXT / _dmarc TXT batch
 *     and the dependent primary-MX IPv4 resolution; the dependent query
 *     starts as soon as its input (MX, or the domain A for the RFC 5321
 *     fallback) is known, so a slow TXT/DMARC query cannot starve it, and no
 *     second deadline window can stack into unexpectedly long latency;
 *   - DNS errors are classified, not flattened: ENODATA (record type
 *     definitively absent), ENOTFOUND (name definitively absent), ESERVFAIL
 *     (temporary failure), ETIMEOUT/ETIMEDOUT/ECANCELLED (timeout), and
 *     everything else (resolver/network error). A timeout or temporary
 *     failure is INDETERMINATE — it must never be reported as definitive
 *     proof of dead mail infrastructure;
 *   - SPF and DMARC are tri-state: true = confirmed present, false = the
 *     query succeeded and no matching record exists, null = the query
 *     failed/timed out so presence could not be established;
 *   - MX records are normalized (trim, lowercase, trailing dots removed),
 *     sorted deterministically by ascending priority then exchange, the
 *     lowest-priority-number host is the primary, and its IPv4 addresses
 *     are resolved within the same deadline. RFC 7508 Null MX
 *     (exchange ".") is reported via an explicit `nullMx` flag: it is
 *     never treated as a hostname and suppresses the implicit A-record
 *     fallback; Node/c-ares may expose the same root exchange as an empty
 *     string, which is normalized identically. Mixed Null-MX/real-MX zones
 *     are exposed via a diagnostic without crashing;
 *   - implicit MX fallback (RFC 5321 §5.1): when there are definitively no
 *     MX records and the domain has an A record, the domain itself becomes
 *     the effective mail host and `usedARecordFallback` is set;
 *   - offline ASN intelligence via the installed `maxmind` package (v5:
 *     async-only `open`) reading the operator-supplied
 *     GeoLite2-ASN.mmdb once per engine instance. A missing, unreadable or
 *     corrupt database is a NON-FATAL condition: every DNS check continues,
 *     `asnDatabaseAvailable` is false, ASN values are null, and a one-time
 *     diagnostic is emitted through the injectable diagnostics hook. No
 *     online ASN queries, no scoring, no VPS blocklists at this stage.
 */

import { Resolver as NativeResolver } from 'node:dns';
import type { MxRecord } from 'node:dns';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { open as openMmdb, type AsnResponse } from 'maxmind';

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Outcome of a single DNS query (definitive vs indeterminate). */
export type DnsQueryStatus =
  /** Query succeeded and returned records. */
  | 'ok'
  /** ENODATA / empty success: the queried record type definitively has no data. */
  | 'nodata'
  /** ENOTFOUND: the queried name definitively does not exist. */
  | 'nxdomain'
  /** Deadline expiry, resolver cancellation, or resolver-level timeout. */
  | 'timeout'
  /** ESERVFAIL: nameserver temporarily failed — retryable, indeterminate. */
  | 'temporary_failure'
  /** Any other resolver/network error (e.g. ECONNREFUSED) — indeterminate. */
  | 'resolver_error';

/** Aggregated inspection status: network uncertainty never masquerades as absence. */
export type DnsInspectionStatus =
  /** Every query reached a definitive outcome (records, NODATA or NXDOMAIN). */
  | 'ok'
  /** Some queries definitive, at least one indeterminate (timeout/failure). */
  | 'degraded'
  /** No query produced definitive information (or input was invalid). */
  | 'unavailable';

/** Normalized MX record (deterministic sort: priority asc, exchange asc). */
export interface MxRecordInfo {
  /** Lowercased hostname without trailing dots; the RFC 7508 Null MX stays ".". */
  exchange: string;
  priority: number;
}

/** Callback contract shared by every resolver query used by this engine. */
export type DnsResolveCallback<T> = (err: NodeJS.ErrnoException | null, records: T) => void;

/**
 * Narrow view of `dns.Resolver` used by the engine. Dependency-injectable;
 * the production factory returns a dedicated `node:dns` Resolver per call,
 * while tests supply deterministic mocks. Raw resolver instances are never
 * exposed through the public inspection result.
 */
export interface DnsResolverLike {
  resolveMx(name: string, callback: DnsResolveCallback<MxRecord[]>): void;
  resolve4(name: string, callback: DnsResolveCallback<string[]>): void;
  resolveTxt(name: string, callback: DnsResolveCallback<string[][]>): void;
  /** Cancels every outstanding request of THIS resolver only. */
  cancel(): void;
}

/** Creates one resolver per inspection (never shared across inspections). */
export type DnsResolverFactory = () => DnsResolverLike;

/** The subset of `maxmind.Reader<AsnResponse>` the engine consumes. */
export interface AsnReaderLike {
  get(ipAddress: string): AsnResponse | null;
}

/** Loads (and caches) the ASN database reader from an MMDB path. */
export type AsnLoader = (mmdbPath: string) => Promise<AsnReaderLike>;

export interface DnsIntelOptions {
  /** Overall inspection deadline in ms (default 800). */
  timeoutMs?: number;
  /** Resolver factory; defaults to a fresh `node:dns` Resolver per inspection. */
  resolverFactory?: DnsResolverFactory;
  /** ASN database loader; defaults to the installed maxmind package. */
  asnLoader?: AsnLoader;
  /** Override the default GeoLite2-ASN.mmdb location. */
  mmdbPath?: string;
  /** One-time diagnostics hook (e.g. missing ASN database). Default: silent. */
  diagnostics?: (message: string) => void;
}

/** Structured Stage-3 result. Nullable values mean "unknown", never "absent". */
export interface DnsInspectionResult {
  domain: string;
  dnsStatus: DnsInspectionStatus;
  /* MX */
  hasMx: boolean | null;
  /** Complete, normalized, deterministically sorted records (Null MX kept as "."). */
  mxRecords: MxRecordInfo[];
  /** Real MX hostnames only — the Null MX "." entry is not a hostname. */
  mxHosts: string[];
  primaryMxHost: string | null;
  primaryMxIp: string | null;
  primaryMxIps: string[];
  /** null when there was no primary host to resolve. */
  primaryMxIpStatus: DnsQueryStatus | null;
  /* A record */
  hasARecord: boolean | null;
  aRecordIps: string[];
  usedARecordFallback: boolean;
  /* RFC 7508 Null MX */
  nullMx: boolean | null;
  /** Definitive "no MX and no A record" — null when any of the two is indeterminate. */
  noMailInfrastructure: boolean | null;
  /* TXT */
  hasSpf: boolean | null;
  hasDmarc: boolean | null;
  /* ASN */
  asnDatabaseAvailable: boolean;
  asnNumber: number | null;
  asnOrg: string | null;
  /**
   * Build epoch (Unix ms) of the GeoLite2-ASN database used for this
   * inspection, when the reader exposes it (mmdb-lib metadata). Null when
   * it cannot be established — never a fabricated value. Consumers (the
   * intelligence store) use it to detect ASN data that predates an MMDB
   * update and may need re-evaluation.
   */
  asnDatabaseBuildEpoch: number | null;
  /* Meta */
  latencyMs: number;
  /** Non-fatal diagnostics for this inspection (never fatal, never thrown). */
  errors: string[];
}

/* ------------------------------------------------------------------ */
/* Rules & constants                                                   */
/* ------------------------------------------------------------------ */

/** Blueprint: strict 800 ms overall DNS deadline. */
const DEFAULT_TIMEOUT_MS = 800;
const MAX_DOMAIN_LENGTH = 253;
/** Same label pattern as the storage layer and the normalizer. */
const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** SPF: version marker must be the first term (RFC 7208) — no substring hits. */
const SPF_PATTERN = /^v=spf1(?:$|\s)/i;
/** DMARC: version marker must start the record (RFC 7489) — no substring hits. */
const DMARC_PATTERN = /^v=dmarc1(?:$|[\s;])/i;
/** RFC 7508 Null MX: exchange "." with preference 0. */
const NULL_MX_EXCHANGE = '.';

/* ------------------------------------------------------------------ */
/* Small, independently testable steps                                 */
/* ------------------------------------------------------------------ */

/**
 * Default MMDB path: `<project>/data/maxmind/GeoLite2-ASN.mmdb`.
 *
 * MaxMind GeoLite2-ASN is an INDEPENDENT binary database — never a
 * domain/email seed, never parsed as text and never copied into `dist/`.
 * The project root is discovered by walking up to `package.json`, so the
 * same path works from source (`src/core/engine`) and from the mirrored
 * build (`dist/src/core/engine`). Operators may override it with the
 * existing `asnDbPath` runtime configuration.
 */
function defaultMmdbPath(): string {
  const here =
    typeof __dirname === 'string' && __dirname.length > 0
      ? __dirname
      : resolve(process.cwd(), 'src', 'core', 'engine');
  let directory = here;
  for (let depth = 0; depth < 8; depth += 1) {
    if (existsSync(join(directory, 'package.json'))) {
      return join(directory, 'data', 'maxmind', 'GeoLite2-ASN.mmdb');
    }
    const parent = dirname(directory);
    if (parent === directory) break;
    directory = parent;
  }
  return resolve(process.cwd(), 'data', 'maxmind', 'GeoLite2-ASN.mmdb');
}

/** Production loader: the installed maxmind package (v5 async-only open). */
export const maxmindAsnLoader: AsnLoader = (mmdbPath) => openMmdb<AsnResponse>(mmdbPath);

/** Production resolver factory: a DEDICATED native Resolver per call. */
export function createNativeResolver(): DnsResolverLike {
  const resolver = new NativeResolver();
  return {
    resolveMx: (name, callback) => resolver.resolveMx(name, callback),
    resolve4: (name, callback) => resolver.resolve4(name, callback),
    resolveTxt: (name, callback) => resolver.resolveTxt(name, callback),
    cancel: () => resolver.cancel(),
  };
}

/**
 * Strict domain-input normalization: trim + lowercase, ≤253 chars, at least
 * two RFC-style labels (mirrors the storage layer and normalizer outputs).
 */
export function normalizeDomainInput(
  input: unknown,
): { valid: true; value: string } | { valid: false; value: string; reason: string } {
  if (typeof input !== 'string') {
    return { valid: false, value: '', reason: 'domain must be a string' };
  }
  const value = input.trim().toLowerCase();
  if (value.length === 0) return { valid: false, value, reason: 'domain must not be empty' };
  if (value.length > MAX_DOMAIN_LENGTH) {
    return { valid: false, value, reason: `domain exceeds ${MAX_DOMAIN_LENGTH} characters` };
  }
  const labels = value.split('.');
  if (labels.length < 2) {
    return { valid: false, value, reason: 'domain must have at least two labels' };
  }
  if (!labels.every((label) => DOMAIN_LABEL_PATTERN.test(label))) {
    return { valid: false, value, reason: `domain "${value}" has invalid labels` };
  }
  return { valid: true, value };
}

/** Extracts a DNS error code defensively (errno, code, or first aggregate). */
export function extractErrorCode(err: unknown): string {
  if (err instanceof AggregateError && err.errors.length > 0) {
    return extractErrorCode(err.errors[0]);
  }
  if (err !== null && typeof err === 'object') {
    const candidate = err as NodeJS.ErrnoException;
    if (typeof candidate.code === 'string' && candidate.code.length > 0) return candidate.code;
    // `errno` is typed number|undefined but real DNS errors may carry string
    // codes there as well — accept both defensively.
    const errno = (candidate as { errno?: unknown }).errno;
    if (typeof errno === 'string' && errno.length > 0) return errno;
    if (typeof errno === 'number' && Number.isFinite(errno)) return String(errno);
  }
  return 'EUNKNOWN';
}

/** Classifies one DNS error without turning uncertainty into absence. */
export function classifyDnsError(err: unknown): { status: DnsQueryStatus; diagnostic: string } {
  const code = extractErrorCode(err);
  switch (code) {
    case 'ENODATA':
      return { status: 'nodata', diagnostic: `ENODATA: the record type has no data` };
    case 'ENOTFOUND':
      return { status: 'nxdomain', diagnostic: `ENOTFOUND: the queried name does not exist` };
    case 'ESERVFAIL':
      return { status: 'temporary_failure', diagnostic: `ESERVFAIL: nameserver temporary failure` };
    case 'ETIMEOUT':
    case 'ETIMEDOUT':
    case 'ECANCELLED':
    case 'EABORTED':
      return { status: 'timeout', diagnostic: `${code}: query timed out or was cancelled` };
    default:
      return { status: 'resolver_error', diagnostic: `${code}: resolver/network error` };
  }
}

/** Joins the chunks of every TXT record (each inner array is one record). */
export function joinTxtRecords(records: string[][] | undefined): string[] {
  return (records ?? []).map((chunks) => (chunks ?? []).join('').trim());
}

export function isSpfRecord(txtRecord: string): boolean {
  return SPF_PATTERN.test(txtRecord);
}

export function isDmarcRecord(txtRecord: string): boolean {
  return DMARC_PATTERN.test(txtRecord);
}

interface QueryOutcome<T> {
  /** Query label used for diagnostics ("mx", "a", "txt", "dmarc", "primary-mx-ip"). */
  key: string;
  status: DnsQueryStatus;
  records: T | null;
  diagnostic: string | null;
}

function definitive(status: DnsQueryStatus): boolean {
  return status === 'ok' || status === 'nodata' || status === 'nxdomain';
}

/** Normalizes raw MX records: casing, trailing dots, malformed rows. */
export function normalizeMxRecords(
  raw: MxRecord[] | null,
  diagnostics: string[],
): { records: MxRecordInfo[]; hasNullMx: boolean } {
  const records: MxRecordInfo[] = [];
  let hasNullMx = false;
  for (const record of raw ?? []) {
    const rawExchange = typeof record?.exchange === 'string' ? record.exchange : '';
    const exchange = rawExchange.trim().toLowerCase();
    // RFC 7508 Null MX is "0 .". Node/c-ares may expose the root exchange as
    // an empty string instead of "."; both representations mean the same
    // thing and must suppress the implicit A-record fallback.
    const isNullMx = exchange === NULL_MX_EXCHANGE || (exchange === '' && record?.priority === 0);
    if (isNullMx) {
      hasNullMx = true; // RFC 7508 Null MX — reported as-is, never used as a hostname
      records.push({ exchange: NULL_MX_EXCHANGE, priority: Number.isFinite(record?.priority) ? record.priority : 0 });
      continue;
    }
    const host = exchange.replace(/\.+$/, '');
    const priority = Number.isFinite(record?.priority) ? record.priority : 0;
    if (record !== null && typeof record?.priority === 'number' && !Number.isFinite(record.priority)) {
      diagnostics.push(`mx: non-finite priority on "${host}" — treated as 0`);
    }
    if (host.length === 0 || host.length > MAX_DOMAIN_LENGTH || !host.split('.').every((label) => DOMAIN_LABEL_PATTERN.test(label))) {
      diagnostics.push(`mx: dropping malformed exchange "${rawExchange}"`);
      continue;
    }
    records.push({ exchange: host, priority });
  }
  records.sort((a, b) => a.priority - b.priority || (a.exchange < b.exchange ? -1 : a.exchange > b.exchange ? 1 : 0));
  return { records, hasNullMx };
}

/* ------------------------------------------------------------------ */
/* Engine                                                              */
/* ------------------------------------------------------------------ */

const LOG_TAG = '[DESS]';

export class DnsIntel {
  private readonly timeoutMs: number;
  private readonly resolverFactory: DnsResolverFactory;
  private readonly asnLoader: AsnLoader;
  private readonly mmdbPath: string;
  private readonly onDiagnostic: (message: string) => void;
  private initPromise: Promise<void> | null = null;
  private asnReader: AsnReaderLike | null = null;
  private asnBuildEpoch: number | null = null;
  private asnAvailable = false;
  private asnDiagnosticEmitted = false;
  private closed = false;

  constructor(options: DnsIntelOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.resolverFactory = options.resolverFactory ?? createNativeResolver;
    this.asnLoader = options.asnLoader ?? maxmindAsnLoader;
    this.mmdbPath = options.mmdbPath ?? defaultMmdbPath();
    this.onDiagnostic = options.diagnostics ?? (() => undefined);
  }

  /**
   * Opens the offline ASN database once per engine instance. Idempotent and
   * lazy-safe: a missing, unreadable or corrupt MMDB is non-fatal (other
   * checks continue; ASN fields are null). The diagnostic is emitted at
   * most once to avoid warning spam.
   */
  public async initialize(): Promise<void> {
    this.assertOpen();
    if (this.initPromise === null) {
      this.initPromise = this.initializeAsnDatabase();
    }
    return this.initPromise;
  }

  /** Marks the engine closed; subsequent operations throw. */
  public close(): void {
    this.closed = true;
  }

  /**
   * Location this engine reads the optional GeoLite2-ASN.mmdb from
   * (Phase 5F-D startup diagnostics; the configured or module-relative
   * default path, exactly as passed to the ASN loader).
   */
  public get asnDatabasePath(): string {
    return this.mmdbPath;
  }

  /**
   * True when the optional offline ASN database loaded successfully.
   * Authoritative after {@link initialize} (or any inspection); false
   * before and whenever the database is missing/corrupt — a degraded,
   * zero-point state, never a startup failure.
   */
  public isAsnDatabaseAvailable(): boolean {
    return this.asnAvailable;
  }

  /**
   * Inspects one domain's DNS infrastructure under a single overall deadline.
   * Never throws for domain-level problems — invalid input returns a
   * structured `unavailable` result.
   */
  public async inspectDomain(domain: string): Promise<DnsInspectionResult> {
    this.assertOpen();
    const startedAt = Date.now();

    const normalized = normalizeDomainInput(domain);
    if (!normalized.valid) {
      return {
        ...emptyResult(normalized.value),
        dnsStatus: 'unavailable',
        errors: [`invalid domain input: ${normalized.reason}`],
      };
    }
    const inspectedDomain = normalized.value;

    await this.initialize();
    const errors: string[] = [];
    const resolver = this.resolverFactory(); // dedicated per inspection — never shared
    const deadlineAt = startedAt + this.timeoutMs;

    // Phase 1 — four independent queries share ONE overall deadline. The
    // dependent primary-MX A lookup starts as soon as its input is known
    // (the MX answer, or the domain A answer for the RFC 5321 fallback); it
    // never waits for unrelated TXT/DMARC queries and never receives a second
    // deadline window.
    const mxPromise = this.invokeWithDeadline<MxRecord[]>(
      resolver,
      (cb) => resolver.resolveMx(inspectedDomain, cb),
      deadlineAt,
    );
    const domainAPromise = this.invokeWithDeadline<string[]>(
      resolver,
      (cb) => resolver.resolve4(inspectedDomain, cb),
      deadlineAt,
    );
    const txtRootPromise = this.invokeWithDeadline<string[][]>(
      resolver,
      (cb) => resolver.resolveTxt(inspectedDomain, cb),
      deadlineAt,
    );
    const txtDmarcPromise = this.invokeWithDeadline<string[][]>(
      resolver,
      (cb) => resolver.resolveTxt(`_dmarc.${inspectedDomain}`, cb),
      deadlineAt,
    );
    const primaryPromise = this.resolveMxAndPrimary(
      inspectedDomain,
      resolver,
      deadlineAt,
      mxPromise,
      domainAPromise,
    );
    const [domainARaw, txtRootRaw, txtDmarcRaw, primary] = await Promise.all([
      domainAPromise,
      txtRootPromise,
      txtDmarcPromise,
      primaryPromise,
    ]);
    const mx = primary.mx;
    const domainA = this.toOutcome<string[]>('a', domainARaw);
    const txtRoot = this.toOutcome<string[][]>('txt', txtRootRaw);
    const txtDmarc = this.toOutcome<string[][]>('dmarc', txtDmarcRaw);

    // ---- MX processing -------------------------------------------------
    const normalizedMx = primary.normalizedMx;
    const hasMx = primary.hasMx;
    const nullMx = primary.nullMx;
    errors.push(...primary.mxDiagnostics);
    if (nullMx === true && normalizedMx.records.length > 1) {
      errors.push('mx: mixed Null-MX and regular MX records (RFC 7508 violation)');
    }
    const mxHosts = normalizedMx.records.filter((r) => r.exchange !== NULL_MX_EXCHANGE).map((r) => r.exchange);
    const primaryMxHost = primary.primaryMxHost;

    // ---- A record / implicit MX fallback -------------------------------
    const hasARecord = definitive(domainA.status) ? (domainA.records ?? []).length > 0 : null;
    const aRecordIps = definitive(domainA.status) ? (domainA.records ?? []) : [];
    const usedARecordFallback = primary.usedARecordFallback;
    if (usedARecordFallback) {
      errors.push('mx: no MX records — using implicit A-record fallback (RFC 5321)');
    }

    // ---- Primary mail-host IPv4 resolution (same overall deadline) ------
    const primaryMxIpStatus = primary.primaryMxIpStatus;
    const primaryMxIps = primary.primaryMxIps;
    if (primary.primaryDiagnostic !== null) errors.push(primary.primaryDiagnostic);
    const primaryMxIp = primaryMxIps[0] ?? null;

    // ---- SPF / DMARC (tri-state) ----------------------------------------
    const { value: hasSpf, note: spfNote } = detectPolicyRecord(txtRoot, isSpfRecord, 'SPF');
    const { value: hasDmarc, note: dmarcNote } = detectPolicyRecord(txtDmarc, isDmarcRecord, 'DMARC');
    if (spfNote !== null) errors.push(`spf: ${spfNote}`);
    if (dmarcNote !== null) errors.push(`dmarc: ${dmarcNote}`);

    // ---- Offline ASN -----------------------------------------------------
    const asnCandidateIp = primaryMxIp;
    let asnNumber: number | null = null;
    let asnOrg: string | null = null;
    if (asnCandidateIp !== null) {
      if (!this.asnAvailable || this.asnReader === null) {
        errors.push('asn: GeoLite2-ASN.mmdb unavailable — ASN lookup skipped (non-fatal)');
      } else {
        try {
          const record = this.asnReader.get(asnCandidateIp);
          if (record === null) {
            errors.push('asn: IP not present in the ASN database');
          } else {
            asnNumber = typeof record.autonomous_system_number === 'number' ? record.autonomous_system_number : null;
            asnOrg = typeof record.autonomous_system_organization === 'string' ? record.autonomous_system_organization : null;
          }
        } catch (err) {
          errors.push(`asn: lookup failed (${(err as Error).message}) — non-fatal`);
        }
      }
    }

    // ---- Aggregation ------------------------------------------------------
    const statuses: DnsQueryStatus[] = [mx.status, domainA.status, txtRoot.status, txtDmarc.status];
    if (primaryMxIpStatus !== null) statuses.push(primaryMxIpStatus);
    const definitiveCount = statuses.filter(definitive).length;
    const dnsStatus: DnsInspectionStatus =
      definitiveCount === statuses.length ? 'ok' : definitiveCount > 0 ? 'degraded' : 'unavailable';

    const noMailInfrastructure: boolean | null =
      hasMx === false && hasARecord === false ? true : hasMx === null || hasARecord === null ? null : false;

    for (const outcome of [mx, domainA, txtRoot, txtDmarc]) {
      if (outcome.diagnostic !== null) errors.push(`${outcome.key}: ${outcome.diagnostic}`);
    }

    return {
      domain: inspectedDomain,
      dnsStatus,
      hasMx,
      mxRecords: normalizedMx.records,
      mxHosts,
      primaryMxHost,
      primaryMxIp,
      primaryMxIps,
      primaryMxIpStatus,
      hasARecord,
      aRecordIps,
      usedARecordFallback,
      nullMx,
      noMailInfrastructure,
      hasSpf,
      hasDmarc,
      asnDatabaseAvailable: this.asnAvailable,
      asnNumber,
      asnOrg,
      asnDatabaseBuildEpoch: this.asnBuildEpoch,
      latencyMs: Date.now() - startedAt,
      errors,
    };
  }

  /* ---------------------------------------------------------------- */
  /* Internals                                                          */
  /* ---------------------------------------------------------------- */

  /**
   * Resolves the MX answer and, as soon as its input exists, the primary
   * mail host's IPv4 addresses — all inside the SAME overall deadline. The
   * primary lookup is deliberately not delayed until unrelated TXT/DMARC
   * queries settle: one slow policy query must not consume the dependent
   * mail-route lookup's budget. The RFC 5321 A-record fallback reuses the
   * already-issued domain A answer instead of spending a second query.
   */
  private async resolveMxAndPrimary(
    inspectedDomain: string,
    resolver: DnsResolverLike,
    deadlineAt: number,
    mxPromise: Promise<{ err: NodeJS.ErrnoException | null; records: MxRecord[] | null }>,
    domainAPromise: Promise<{ err: NodeJS.ErrnoException | null; records: string[] | null }>,
  ): Promise<{
    mx: QueryOutcome<MxRecord[]>;
    normalizedMx: { records: MxRecordInfo[]; hasNullMx: boolean };
    mxDiagnostics: string[];
    hasMx: boolean | null;
    nullMx: boolean | null;
    primaryMxHost: string | null;
    primaryMxIps: string[];
    primaryMxIpStatus: DnsQueryStatus | null;
    primaryDiagnostic: string | null;
    usedARecordFallback: boolean;
  }> {
    const mx = this.toOutcome<MxRecord[]>('mx', await mxPromise);
    const mxDiagnostics: string[] = [];
    const normalizedMx = normalizeMxRecords(mx.records, mxDiagnostics);
    const hasMx = definitive(mx.status) ? normalizedMx.records.length > 0 : null;
    const nullMx = definitive(mx.status) ? normalizedMx.hasNullMx : null;
    const mxHosts = normalizedMx.records
      .filter((record) => record.exchange !== NULL_MX_EXCHANGE)
      .map((record) => record.exchange);

    let primaryMxHost: string | null = nullMx === true ? null : (mxHosts[0] ?? null);
    let primaryMxIps: string[] = [];
    let primaryMxIpStatus: DnsQueryStatus | null = null;
    let primaryDiagnostic: string | null = null;
    let usedARecordFallback = false;

    if (primaryMxHost !== null) {
      const budgetMs = deadlineAt - Date.now();
      if (budgetMs <= 0) {
        primaryMxIpStatus = 'timeout';
        primaryDiagnostic = 'primary-mx-ip: overall deadline exhausted before the A lookup could run';
      } else {
        const raw = await this.invokeWithDeadline(
          resolver,
          (cb: DnsResolveCallback<string[]>) => resolver.resolve4(primaryMxHost as string, cb),
          deadlineAt,
        );
        const outcome = this.toOutcome('primary-mx-ip', raw);
        primaryMxIpStatus = outcome.status;
        primaryMxIps = definitive(outcome.status) ? (outcome.records as string[] | null) ?? [] : [];
        if (primaryMxIps.length === 0 && outcome.diagnostic !== null) {
          primaryDiagnostic = `primary-mx-ip: ${outcome.diagnostic}`;
        }
      }
    } else if (hasMx === false && nullMx !== true) {
      // RFC 5321 §5.1 implicit MX: the domain itself is the effective mail
      // host. Its A answer is already in flight; reuse it, never re-query.
      const domainA = this.toOutcome<string[]>('a', await domainAPromise);
      const fallbackIps = definitive(domainA.status) ? (domainA.records ?? []) : [];
      if (fallbackIps.length > 0) {
        usedARecordFallback = true;
        primaryMxHost = inspectedDomain;
        primaryMxIps = fallbackIps;
        primaryMxIpStatus = 'ok';
      }
    }

    return {
      mx,
      normalizedMx,
      mxDiagnostics,
      hasMx,
      nullMx,
      primaryMxHost,
      primaryMxIps,
      primaryMxIpStatus,
      primaryDiagnostic,
      usedARecordFallback,
    };
  }

  private assertOpen(): void {
    if (this.closed) throw new Error(`${LOG_TAG} DnsIntel engine is closed`);
  }

  /** Loads the ASN database; ANY failure is non-fatal and reported once. */
  private async initializeAsnDatabase(): Promise<void> {
    try {
      this.asnReader = await this.asnLoader(this.mmdbPath);
      this.asnAvailable = true;
      // Record the MMDB build epoch when the reader exposes real metadata;
      // never invent a version (DI mocks without metadata simply yield null).
      const metadata = (this.asnReader as { metadata?: { buildEpoch?: unknown } }).metadata;
      const epoch = metadata?.buildEpoch;
      this.asnBuildEpoch = epoch instanceof Date && Number.isFinite(epoch.getTime()) ? epoch.getTime() : null;
    } catch (err) {
      this.asnReader = null;
      this.asnBuildEpoch = null;
      this.asnAvailable = false;
      if (!this.asnDiagnosticEmitted) {
        this.asnDiagnosticEmitted = true;
        this.onDiagnostic(`${LOG_TAG} offline ASN database unavailable at ${this.mmdbPath} (${(err as Error).message}) — continuing without ASN intelligence`);
      }
    }
  }

  /**
   * Runs one resolver call against the shared deadline. A zero/negative
   * budget skips the query entirely; expiry calls THIS resolver's cancel(),
   * which rejects only its own outstanding requests with ECANCELLED.
   */
  private async invokeWithDeadline<T>(
    resolver: DnsResolverLike,
    invoke: (callback: DnsResolveCallback<T>) => void,
    deadlineAt: number,
  ): Promise<{ err: NodeJS.ErrnoException | null; records: T | null }> {
    const budgetMs = deadlineAt - Date.now();
    if (budgetMs <= 0) {
      return { err: makeErrnoException('ECANCELLED', 'overall deadline exhausted'), records: null };
    }
    let timer: NodeJS.Timeout | null = setTimeout(() => resolver.cancel(), budgetMs);
    try {
      return await new Promise((settle) => {
        let settled = false;
        const finish = (err: NodeJS.ErrnoException | null, records: T | null): void => {
          if (settled) return;
          settled = true;
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
          }
          settle({ err, records });
        };
        invoke((err, records) => finish(err, records ?? null));
      });
    } finally {
      if (timer !== null) clearTimeout(timer); // timer hygiene on every path
    }
  }

  /** Maps a raw resolver callback result to a classified outcome. */
  private toOutcome<T>(key: string, raw: { err: NodeJS.ErrnoException | null; records: T | null }): QueryOutcome<T> {
    if (raw.err !== null) {
      const classified = classifyDnsError(raw.err);
      return { key, ...classified, records: null, diagnostic: `${classified.diagnostic} (${raw.err.message})` };
    }
    const records = raw.records;
    if (Array.isArray(records) && records.length > 0) {
      return { key, status: 'ok', records, diagnostic: null };
    }
    return { key, status: 'nodata', records: (Array.isArray(records) ? records : null) as T | null, diagnostic: 'resolver returned success with zero records' };
  }
}

/** Detects an SPF/DMARC policy record with tri-state semantics. */
function detectPolicyRecord(
  outcome: QueryOutcome<string[][]>,
  matcher: (record: string) => boolean,
  label: string,
): { value: boolean | null; note: string | null } {
  if (!definitive(outcome.status)) return { value: null, note: null };
  const records = joinTxtRecords(outcome.records ?? []);
  const matches = records.filter(matcher);
  if (matches.length === 0) return { value: false, note: null };
  if (matches.length > 1) {
    return { value: true, note: `multiple ${label} records found (${matches.length}) — RFC violation, presence reported` };
  }
  return { value: true, note: null };
}

function emptyResult(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'unavailable',
    hasMx: null,
    mxRecords: [],
    mxHosts: [],
    primaryMxHost: null,
    primaryMxIp: null,
    primaryMxIps: [],
    primaryMxIpStatus: null,
    hasARecord: null,
    aRecordIps: [],
    usedARecordFallback: false,
    nullMx: null,
    noMailInfrastructure: null,
    hasSpf: null,
    hasDmarc: null,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 0,
    errors: [],
  };
}

function makeErrnoException(code: string, message: string): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(message);
  err.code = code;
  return err;
}
