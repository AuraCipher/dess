/**
 * [DESS] sync/importer.ts — the controlled, atomic intelligence import
 * orchestrator (Phase 6B §8 sequence + §11 operator execution).
 *
 * REQUIRED SEQUENCE per source import (every step before persistence is pure
 * or read-only; persistence is ONE transaction):
 *   1. Acquire the artifact — fixed allowlisted registry URL via the bounded
 *      HTTPS retrieval seam, or a locally supplied fixture (NO network).
 *   2. Validate HTTP status/size (inside the retrieval seam) and cap fixture
 *      sizes with the same bound.
 *   3. Hash the exact downloaded bytes (SHA-256).
 *   4. Parse with the source-specific parser (pure; structural schema changes
 *      reject the whole artifact).
 *   5. Validate the entire artifact (parser + per-entry hostname validation).
 *   6. Normalize/validate all entries (canonical hostname, registrable domain,
 *      entry kind — never widened).
 *   7. Compute import statistics (parsed/accepted/rejected/duplicate).
 *   8. Snapshot sanity (deterministic checks: empty-artifact rejection, stats
 *      invariant; large-change and invalid-ratio REPORTS — never silent
 *      rejections, and no arbitrary universal change threshold).
 *   9. Persist snapshot + evidence in ONE store transaction (withdrawal
 *      marking, evidence application, deactivation, activation).
 *  10. Activation happens inside that transaction — the previous active
 *      snapshot survives ANY failure, no partial activation is possible and
 *      no history is ever deleted.
 *
 * Failure semantics: any required failure records a sanitized failure snapshot
 * (when persistence itself is possible), preserves the previous last-good
 * snapshot, and returns an explicit unsuccessful result. An empty or malformed
 * feed is NEVER accepted as a withdrawal of all domains. One source's failure
 * never touches another source's last-good snapshot (per-source state only).
 *
 * Dry-run performs steps 1–8 read-only and persists NOTHING (including failure
 * records). Fixture imports run fully offline. Sequential execution only —
 * no scheduler, no timers, no startup or verification-path hooks.
 */

import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
  LocalStore,
  type EvidenceLineageState,
  type SourceEvidenceEntry,
  type SourceSnapshotActivation,
  type SourceSnapshotRecord,
} from '../db/local-store';
import { validateSourceHostname } from './domain-validation';
import { parseFakeFilterV2, FAKEFILTER_PARSER_VERSION, type FakeFilterParseErrorCode } from './parser-fakefilter';
import { parseSourceCConf, SOURCEC_PARSER_VERSION } from './parser-sourcec';
import {
  DEFAULT_RETRIEVAL_POLICY,
  RetrievalError,
  createDefaultHttpExecutor,
  retrieveArtifact,
  type HttpExecutor,
  type RetrievalErrorCode,
  type RetrievalPolicy,
} from './retrieval';
import { describeIndependenceFor, getIntelligenceSource, listIntelligenceSourceIds } from './source-registry';
import type { IntelSourceId } from './types';

/** Bumped with any behavior-relevant importer change; recorded per snapshot. */
export const INTEL_IMPORTER_VERSION = 'dess-intel-import/1';

/* ------------------------------------------------------------------ */
/* Result contracts                                                    */
/* ------------------------------------------------------------------ */

export type IntelWarningCode = 'LARGE_REMOVAL' | 'LARGE_ADDITION' | 'HIGH_INVALID_RATIO';

export interface IntelWarning {
  readonly code: IntelWarningCode;
  readonly message: string;
}

export type IntelImportStatus = 'imported' | 'unchanged' | 'dry_run' | 'failed';

export type IntelErrorCode =
  | 'REGISTRY_UNKNOWN_SOURCE'
  | 'INVALID_OPTIONS'
  | 'FIXTURE_UNREADABLE'
  | 'EMPTY_FEED'
  | 'MALFORMED_FEED'
  | 'SANITY_FAILED'
  | 'PERSIST_FAILED'
  | RetrievalErrorCode
  | FakeFilterParseErrorCode;

export interface IntelImportStats {
  parsedCount: number;
  acceptedCount: number;
  rejectedCount: number;
  duplicateCount: number;
  /** Evidence rows present before the import (null when the store query was not reached). */
  previousActiveCount: number | null;
  /** Withdrawals applied by the persisted activation (null for dry-runs/failures). */
  removedCount: number | null;
  addedCount: number | null;
  continuingCount: number | null;
}

export interface IntelImportResult {
  readonly sourceId: IntelSourceId;
  readonly ok: boolean;
  readonly status: IntelImportStatus;
  readonly dryRun: boolean;
  readonly stats: IntelImportStats;
  readonly warnings: readonly IntelWarning[];
  readonly snapshotId: string | null;
  readonly artifactSha256: string | null;
  readonly artifactBytes: number | null;
  /** Sanitized machine-readable failure code (null on success). */
  readonly errorCode: IntelErrorCode | null;
  /** Sanitized single-line failure message (null on success; no raw feed content). */
  readonly errorMessage: string | null;
}

export interface IntelSourceImportOptions {
  readonly sourceId: IntelSourceId;
  /** The store to persist into (the CLI constructs its own and closes it). */
  readonly store: LocalStore;
  /** Validate everything, persist nothing (no snapshot rows, no evidence, no failure records). */
  readonly dryRun?: boolean;
  /** Import a local artifact file instead of retrieving over the network. */
  readonly fixturePath?: string;
  /** Injectable clock (Unix ms); default Date.now(). */
  readonly nowMs?: number;
  /** Retrieval seam overrides (tests); production uses the defaults. */
  readonly retrieval?: {
    readonly policy?: Partial<Pick<RetrievalPolicy, 'timeoutMs' | 'maxBytes' | 'maxRedirects'>>;
    readonly executor?: HttpExecutor;
  };
}

/* ------------------------------------------------------------------ */
/* Deterministic report thresholds (documented, operator-visible)      */
/* ------------------------------------------------------------------ */

/** Report when more than half of the previously present domains vanish. */
function isLargeRemoval(previousCount: number, removedEstimate: number): boolean {
  return previousCount > 0 && removedEstimate * 2 > previousCount;
}

/** Report when a feed more than doubles its previously present domains. */
function isLargeAddition(previousCount: number, acceptedCount: number): boolean {
  return previousCount > 0 && acceptedCount > previousCount * 2;
}

/** Report when rejected entries exceed 10% of the accepted ones. */
function isHighInvalidRatio(acceptedCount: number, rejectedCount: number): boolean {
  return rejectedCount > 0 && rejectedCount * 10 > acceptedCount;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function sanitizeDiagnostic(input: string): string {
  const collapsed = input
    .replace(/[\r\n]+/g, ' | ')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim();
  return collapsed.length > 300 ? `${collapsed.slice(0, 299)}…` : collapsed;
}

/** One parsing candidate awaiting hostname validation (parser output). */
interface ParsedCandidate {
  readonly raw: string;
  /** RAW source units (epoch seconds for FakeFilter); null when the source provides none. */
  readonly sourceFirstSeen: number | null;
  readonly sourceLastSeen: number | null;
  readonly providers: readonly string[] | null;
  readonly defect: 'timestamps' | null;
}

function emptyStats(): IntelImportStats {
  return {
    parsedCount: 0,
    acceptedCount: 0,
    rejectedCount: 0,
    duplicateCount: 0,
    previousActiveCount: null,
    removedCount: null,
    addedCount: null,
    continuingCount: null,
  };
}

function failureResult(
  sourceId: IntelSourceId,
  dryRun: boolean,
  stats: IntelImportStats,
  warnings: readonly IntelWarning[],
  snapshotId: string,
  errorCode: IntelErrorCode,
  errorMessage: string,
  artifactSha256: string | null,
  artifactBytes: number | null,
): IntelImportResult {
  return {
    sourceId,
    ok: false,
    status: 'failed',
    dryRun,
    stats,
    warnings,
    snapshotId,
    artifactSha256,
    artifactBytes,
    errorCode,
    errorMessage: sanitizeDiagnostic(errorMessage),
  };
}

/* ------------------------------------------------------------------ */
/* The importer                                                        */
/* ------------------------------------------------------------------ */

/**
 * Runs one controlled source import (or dry-run). Explicit, operator-driven,
 * sequential; never scheduled, never hooked into startup or verification.
 */
export async function runIntelSourceImport(options: IntelSourceImportOptions): Promise<IntelImportResult> {
  const dryRun = options.dryRun === true;
  const snapshotId = randomUUID();
  const stats: IntelImportStats = emptyStats();
  const warnings: IntelWarning[] = [];

  /* ---- 0. Options (typed registry; unknown IDs cannot slip through) ---- */
  let descriptor;
  try {
    descriptor = getIntelligenceSource(options.sourceId);
  } catch {
    return failureResult(
      options.sourceId,
      dryRun,
      stats,
      warnings,
      snapshotId,
      'REGISTRY_UNKNOWN_SOURCE',
      `source "${String(options.sourceId)}" is not registered`,
      null,
      null,
    );
  }
  const now = options.nowMs ?? Date.now();
  if (!Number.isSafeInteger(now) || now <= 0) {
    return failureResult(
      options.sourceId,
      dryRun,
      stats,
      warnings,
      snapshotId,
      'INVALID_OPTIONS',
      'nowMs must be a positive integer (Unix ms)',
      null,
      null,
    );
  }

  /* Failure recording: sanitized, best-effort, never on a dry-run, never
   * replacing last-good state (the store call is a single atomic statement). */
  const recordFailure = (
    code: IntelErrorCode,
    message: string,
    artifact: { sha256: string; bytes: number } | null,
    parsedCount: number,
    rejectedCount: number,
    sourceGeneratedAt: number | null,
    parserVersion: string,
  ): void => {
    if (dryRun) return; // a dry-run persists NOTHING, including failure records
    try {
      options.store.recordFailedSourceSnapshot({
        snapshotId,
        sourceId: options.sourceId,
        retrievedAt: now,
        artifactSha256: artifact?.sha256 ?? null,
        artifactBytes: artifact?.bytes ?? null,
        parsedCount,
        rejectedCount,
        sourceGeneratedAt,
        parserVersion,
        importerVersion: INTEL_IMPORTER_VERSION,
        diagnostics: sanitizeDiagnostic(`${code}: ${message}`),
      });
    } catch {
      // The failure record itself failed: the explicit unsuccessful result is
      // still returned; nothing else is attempted (no state was changed).
    }
  };

  /* ---- 1–2. Acquire the artifact (fixed registry URL or fixture; no user URLs) ---- */
  let bytes: Buffer;
  let sha256: string;
  let artifactBytes: number;
  const policy: RetrievalPolicy = { ...DEFAULT_RETRIEVAL_POLICY, ...options.retrieval?.policy };
  try {
    if (options.fixturePath !== undefined) {
      bytes = readFileSync(options.fixturePath);
      if (bytes.length > policy.maxBytes) {
        throw new RetrievalError('ARTIFACT_TOO_LARGE', `fixture exceeds the ${policy.maxBytes}-byte import cap`);
      }
    } else {
      const executor = options.retrieval?.executor ?? createDefaultHttpExecutor();
      const artifact = await retrieveArtifact(descriptor.artifactUrl, policy, executor);
      bytes = artifact.bytes;
    }
    sha256 = createHash('sha256').update(bytes).digest('hex');
    artifactBytes = bytes.length;
  } catch (cause) {
    const code: IntelErrorCode = cause instanceof RetrievalError ? cause.code : 'FIXTURE_UNREADABLE';
    const message = cause instanceof Error ? cause.message : String(cause);
    recordFailure(code, message, null, 0, 0, null, parserVersionOf(options.sourceId));
    return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, code, message, null, null);
  }

  /* ---- Pre-persist state (read-only; used for reports and unchanged detection) ---- */
  let previousActive: SourceSnapshotRecord | null;
  let previousHostnames: string[];
  try {
    stats.previousActiveCount = options.store.countCurrentSourceEvidence(options.sourceId);
    previousActive = options.store.getActiveSourceSnapshot(options.sourceId);
    previousHostnames = options.store.listCurrentSourceHostnames(options.sourceId);
  } catch (cause) {
    // A store read failure must still produce an explicit unsuccessful result
    // (never an unhandled rejection), and must not be misreported as a feed
    // download/format problem.
    const message = `store read failed: ${cause instanceof Error ? cause.message : String(cause)}`;
    recordFailure('PERSIST_FAILED', message, { sha256, bytes: artifactBytes }, 0, 0, null, parserVersionOf(options.sourceId));
    return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, 'PERSIST_FAILED', message, sha256, artifactBytes);
  }

  /* ---- 4–5. Parse (pure, source-specific; structural changes reject the artifact) ---- */
  const text = bytes.toString('utf8');
  let candidates: readonly ParsedCandidate[];
  let sourceGeneratedAt: number | null = null;
  if (options.sourceId === 'DESS-SRC-002') {
    const parsed = parseFakeFilterV2(text);
    if (!parsed.ok) {
      recordFailure(parsed.errorCode, parsed.message, { sha256, bytes: artifactBytes }, 0, 0, null, FAKEFILTER_PARSER_VERSION);
      return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, parsed.errorCode, parsed.message, sha256, artifactBytes);
    }
    sourceGeneratedAt = parsed.sourceGeneratedAtSeconds;
    candidates = parsed.entries.map((entry) => ({
      raw: entry.host,
      sourceFirstSeen: entry.firstSeen,
      sourceLastSeen: entry.lastSeen,
      providers: entry.providers,
      defect: entry.defect,
    }));
  } else {
    const parsed = parseSourceCConf(text);
    if (!parsed.ok) {
      recordFailure(parsed.errorCode, parsed.message, { sha256, bytes: artifactBytes }, 0, 0, null, SOURCEC_PARSER_VERSION);
      return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, parsed.errorCode, parsed.message, sha256, artifactBytes);
    }
    candidates = parsed.candidates.map((raw) => ({
      raw,
      sourceFirstSeen: null,
      sourceLastSeen: null,
      providers: null,
      defect: null,
    }));
  }
  const parserVersion = parserVersionOf(options.sourceId);

  /* ---- 6–7. Validate, canonicalize (never widen), deduplicate, compute stats ---- */
  const entries: SourceEvidenceEntry[] = [];
  const acceptedHostnames = new Set<string>();
  let rejectedCount = 0;
  let duplicateCount = 0;
  for (const candidate of candidates) {
    stats.parsedCount += 1;
    if (candidate.defect !== null) {
      rejectedCount += 1;
      continue;
    }
    const validated = validateSourceHostname(candidate.raw);
    if (!validated.valid) {
      rejectedCount += 1;
      continue;
    }
    if (acceptedHostnames.has(validated.canonicalHostname)) {
      duplicateCount += 1;
      continue;
    }
    acceptedHostnames.add(validated.canonicalHostname);
    entries.push({
      canonicalHostname: validated.canonicalHostname,
      registrableDomain: validated.registrableDomain,
      entryKind: validated.entryKind,
      sourceFirstSeen: candidate.sourceFirstSeen,
      sourceLastSeen: candidate.sourceLastSeen,
      providers: candidate.providers,
    });
  }
  stats.acceptedCount = entries.length;
  stats.rejectedCount = rejectedCount;
  stats.duplicateCount = duplicateCount;

  /* ---- 8. Snapshot sanity (deterministic; an empty/malformed feed is NEVER a withdrawal) ---- */
  if (entries.length === 0) {
    const code: IntelErrorCode = stats.parsedCount === 0 ? 'EMPTY_FEED' : 'MALFORMED_FEED';
    const message =
      stats.parsedCount === 0
        ? 'artifact holds zero entries — an empty feed is never a valid withdrawal of all domains'
        : `all ${stats.parsedCount} parsed entries were rejected — a wholly malformed feed is never a valid withdrawal`;
    recordFailure(code, message, { sha256, bytes: artifactBytes }, stats.parsedCount, stats.rejectedCount, sourceGeneratedAt, parserVersion);
    return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, code, message, sha256, artifactBytes);
  }
  if (stats.acceptedCount + stats.duplicateCount + stats.rejectedCount !== stats.parsedCount) {
    const message = 'import statistics invariant violated (accepted + duplicates + rejected != parsed)';
    recordFailure('SANITY_FAILED', message, { sha256, bytes: artifactBytes }, stats.parsedCount, stats.rejectedCount, sourceGeneratedAt, parserVersion);
    return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, 'SANITY_FAILED', message, sha256, artifactBytes);
  }
  if (isHighInvalidRatio(stats.acceptedCount, stats.rejectedCount)) {
    warnings.push({
      code: 'HIGH_INVALID_RATIO',
      message: `${stats.rejectedCount} of ${stats.parsedCount} parsed entries were rejected (more than 10% of the accepted set) — possible format drift`,
    });
  }
  const removedEstimate = previousHostnames.filter((hostname) => !acceptedHostnames.has(hostname)).length;
  if (isLargeRemoval(stats.previousActiveCount ?? 0, removedEstimate)) {
    warnings.push({
      code: 'LARGE_REMOVAL',
      message: `${removedEstimate} of ${stats.previousActiveCount} currently present domains are absent from this snapshot (more than half) — verify the source did not truncate`,
    });
  }
  if (isLargeAddition(stats.previousActiveCount ?? 0, stats.acceptedCount)) {
    warnings.push({
      code: 'LARGE_ADDITION',
      message: `${stats.acceptedCount} accepted entries vs. ${stats.previousActiveCount} previously present — the feed more than doubled`,
    });
  }

  /* ---- Dry-run: everything validated, nothing persisted ---- */
  if (dryRun) {
    return {
      sourceId: options.sourceId,
      ok: true,
      status: 'dry_run',
      dryRun: true,
      stats: { ...stats, removedCount: null, addedCount: null, continuingCount: null },
      warnings,
      snapshotId: null,
      artifactSha256: sha256,
      artifactBytes,
      errorCode: null,
      errorMessage: null,
    };
  }

  /* ---- 9–10. ONE atomic transaction: withdrawals, evidence, activation ---- */
  const lineageState: EvidenceLineageState = describeIndependenceFor(options.sourceId, listIntelligenceSourceIds());
  const activation: SourceSnapshotActivation = {
    snapshotId,
    sourceId: options.sourceId,
    retrievedAt: now,
    artifactSha256: sha256,
    artifactBytes,
    parsedCount: stats.parsedCount,
    acceptedCount: stats.acceptedCount,
    rejectedCount: stats.rejectedCount,
    duplicateCount: stats.duplicateCount,
    sourceGeneratedAt,
    parserVersion,
    importerVersion: INTEL_IMPORTER_VERSION,
    entries,
    observedAt: now,
    lineageState,
  };
  try {
    const applied = options.store.activateSourceSnapshot(activation);
    const unchanged = previousActive !== null && previousActive.artifactSha256 === sha256;
    return {
      sourceId: options.sourceId,
      ok: true,
      status: unchanged ? 'unchanged' : 'imported',
      dryRun: false,
      stats: {
        ...stats,
        removedCount: applied.removedCount,
        addedCount: applied.addedCount,
        continuingCount: applied.continuingCount,
      },
      warnings,
      snapshotId,
      artifactSha256: sha256,
      artifactBytes,
      errorCode: null,
      errorMessage: null,
    };
  } catch (cause) {
    const message = cause instanceof Error ? cause.message : String(cause);
    recordFailure('PERSIST_FAILED', message, { sha256, bytes: artifactBytes }, stats.parsedCount, stats.rejectedCount, sourceGeneratedAt, parserVersion);
    return failureResult(options.sourceId, dryRun, stats, warnings, snapshotId, 'PERSIST_FAILED', message, sha256, artifactBytes);
  }
}

function parserVersionOf(sourceId: IntelSourceId): string {
  return sourceId === 'DESS-SRC-002' ? FAKEFILTER_PARSER_VERSION : SOURCEC_PARSER_VERSION;
}
