/**
 * [DESS] operator-input/types.ts — typed contracts for operator-supplied
 * domain/email candidate files (Phase 6F).
 *
 * ARCHITECTURE BOUNDARY: this input is a LOCAL, OPERATOR-SELECTED candidate
 * source only. It is NOT a qualified intelligence feed, it has no DESS-SRC-*
 * identity, and it never contributes source snapshots, source evidence,
 * permanent blocklist rows, allowlist rows or temporary restrictions. Email
 * records are only reduced to their exact canonical hostname; local parts are
 * never returned, logged or persisted.
 */

/** Provenance marker used for assessment rows derived from operator input. */
export const OPERATOR_INPUT_ORIGIN = 'OPERATOR_PROVIDED_CANDIDATE_INPUT' as const;
export type OperatorInputOrigin = typeof OPERATOR_INPUT_ORIGIN;

/**
 * Centralized parsing bounds. These are intentionally conservative and are
 * validated BEFORE memory-intensive parsing (a file is never silently
 * truncated, and an oversized input is rejected explicitly).
 */
export const OPERATOR_INPUT_LIMITS = Object.freeze({
  /** Initial maximum accepted file size (64 MiB). */
  maxFileBytes: 64 * 1024 * 1024,
  /** Maximum accepted length of one record/field (4 KiB, UTF-8 bytes). */
  maxRecordBytes: 4 * 1024,
  /** Maximum accepted parsed records per file (1,000,000). */
  maxParsedRecords: 1_000_000,
});

export type OperatorInputFormat = 'PLAIN_TEXT' | 'DELIMITED_TEXT' | 'CSV' | 'JSON';

export type OperatorInputFatalErrorCode =
  | 'EMPTY_INPUT'
  | 'NO_VALID_RECORDS'
  | 'FILE_TOO_LARGE'
  | 'UNSUPPORTED_INPUT_FORMAT'
  | 'INVALID_UTF8'
  | 'BINARY_INPUT'
  | 'INVALID_JSON'
  | 'INVALID_CSV'
  | 'UNSUPPORTED_HEADER'
  | 'TOO_MANY_RECORDS'
  | 'STRICT_REJECTED_RECORDS'
  | 'INPUT_READ_FAILED';

export type OperatorInputRecordErrorCode =
  | 'INVALID_DOMAIN'
  | 'INVALID_EMAIL'
  | 'IP_LITERAL'
  | 'URL_NOT_SUPPORTED'
  | 'WILDCARD_NOT_SUPPORTED'
  | 'PUBLIC_SUFFIX_OR_NO_REGISTRABLE'
  | 'RECORD_TOO_LONG'
  | 'AMBIGUOUS_RECORD'
  | 'UNSUPPORTED_RECORD';

export interface OperatorInputFatalError {
  readonly code: OperatorInputFatalErrorCode;
  /** Sanitized, single-line diagnostic. Never contains raw records. */
  readonly message: string;
}

/**
 * Diagnostics are deliberately value-free: only a 1-based record number,
 * a source line when one exists, and a stable error code. Raw rejected
 * records and email local parts never enter this structure.
 */
export interface OperatorInputRecordError {
  readonly record: number;
  readonly line: number | null;
  readonly errorCode: OperatorInputRecordErrorCode;
}

export interface OperatorInputStats {
  /** Individual candidate values detected (not physical lines). */
  totalRecordsDetected: number;
  validDomainRecords: number;
  validEmailRecords: number;
  uniqueCandidateDomains: number;
  duplicateDomainRecords: number;
  duplicateEmailRecords: number;
  /** Unique exact hostnames derived from at least one valid email record. */
  emailDerivedCandidateDomains: number;
  invalidRecords: number;
  unsupportedRecords: number;
  rejectedIpLiterals: number;
  rejectedUrls: number;
  rejectedWildcards: number;
  rejectedPublicSuffixes: number;
  /** invalidRecords + unsupportedRecords. */
  rejectedRecords: number;
  blankLines: number;
  commentLines: number;
  oversizedRecords: number;
  /** true when the bounded diagnostic list omitted additional rejected records. */
  errorDetailsTruncated: boolean;
}

/**
 * One unique candidate hostname. `emailDerived` means at least one email
 * record produced the hostname; it does NOT mean the email or its domain is
 * disposable, blocked, valid, deliverable or a known provider.
 */
export interface OperatorInputCandidate {
  readonly canonicalHostname: string;
  readonly registrableDomain: string;
  readonly origin: OperatorInputOrigin;
  readonly emailDerived: boolean;
  readonly domainRecordObserved: boolean;
}

export interface OperatorInputParseOptions {
  /**
   * Strict mode: any rejected record makes the whole parse unusable
   * (`ok: false`, fatal `STRICT_REJECTED_RECORDS`). Parsing still continues
   * far enough to return honest statistics and diagnostics.
   */
  readonly strict?: boolean;
}

export interface OperatorInputParseResult {
  readonly ok: boolean;
  readonly format: OperatorInputFormat | null;
  readonly candidates: readonly OperatorInputCandidate[];
  readonly stats: OperatorInputStats;
  readonly errors: readonly OperatorInputRecordError[];
  readonly fatalError: OperatorInputFatalError | null;
  readonly strict: boolean;
  readonly strictRejected: boolean;
}

/** Deterministic, repeatable batch selection over unique candidates. */
export interface OperatorInputBatchOptions {
  readonly offset?: number;
  readonly limit?: number;
}

export interface OperatorInputBatch {
  readonly selected: readonly OperatorInputCandidate[];
  readonly availableCount: number;
  readonly selectedCount: number;
  readonly offset: number;
  readonly limit: number;
  /** Candidates after this batch (explicitly reported, never silently dropped). */
  readonly remainingCount: number;
}
