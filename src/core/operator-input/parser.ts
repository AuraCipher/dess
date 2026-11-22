/**
 * [DESS] operator-input/parser.ts — bounded, format-detecting parser for
 * operator-supplied candidate domain/email files (Phase 6F).
 *
 * Safety properties:
 *   - content/structure detection, never extension trust;
 *   - UTF-8 BOM, LF/CRLF, blank lines and whole-line '#' comments;
 *   - plain text, unambiguous comma/semicolon/tab records, header CSV and JSON;
 *   - exact-host reuse of `validateSourceHostname` (no widening, no parent /
 *     child / sibling inheritance, no registrable-root collapse);
 *   - email reuse of `normalizeEmail`; only the exact hostname is retained,
 *     local parts are discarded immediately (duplicate detection uses hashes);
 *   - IPv4/IPv6 literals, URLs, wildcards, public suffixes and malformed
 *     hostnames are rejected with value-free diagnostics;
 *   - centralized file/record/record-count limits; oversized inputs produce a
 *     controlled error, never a crash or a silent truncation;
 *   - empty/all-invalid files are never represented as a valid empty list.
 *
 * Pure CPU: no network, no database, no DNS, no SMTP, no filesystem writes.
 */

import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

import { normalizeEmail } from '../engine/normalizer';
import {
  validateSourceHostname,
  type HostnameValidationErrorCode,
} from '../sync/domain-validation';
import {
  OPERATOR_INPUT_LIMITS,
  OPERATOR_INPUT_ORIGIN,
  type OperatorInputBatch,
  type OperatorInputBatchOptions,
  type OperatorInputCandidate,
  type OperatorInputFatalErrorCode,
  type OperatorInputFormat,
  type OperatorInputParseOptions,
  type OperatorInputParseResult,
  type OperatorInputRecordError,
  type OperatorInputRecordErrorCode,
  type OperatorInputStats,
} from './types';

/** Bounded in-memory diagnostics; statistics remain complete. */
const MAX_STORED_ERRORS = 200;

type ValueMode = 'domain' | 'email' | 'auto';

interface Accumulator {
  readonly strict: boolean;
  readonly stats: OperatorInputStats;
  readonly errors: OperatorInputRecordError[];
  readonly byHostname: Map<string, MutableCandidate>;
  readonly seenEmailHashes: Set<string>;
  readonly emailDomains: Set<string>;
  readonly seenDomainRecords: Set<string>;
  format: OperatorInputFormat | null;
  errorDetailsTruncated: boolean;
}

interface MutableCandidate {
  canonicalHostname: string;
  registrableDomain: string;
  emailDerived: boolean;
  domainRecordObserved: boolean;
}

class ParsedRecordLimitError extends Error {
  constructor() {
    super('maximum parsed record count exceeded');
    this.name = 'ParsedRecordLimitError';
  }
}

function emptyStats(): OperatorInputStats {
  return {
    totalRecordsDetected: 0,
    validDomainRecords: 0,
    validEmailRecords: 0,
    uniqueCandidateDomains: 0,
    duplicateDomainRecords: 0,
    duplicateEmailRecords: 0,
    emailDerivedCandidateDomains: 0,
    invalidRecords: 0,
    unsupportedRecords: 0,
    rejectedIpLiterals: 0,
    rejectedUrls: 0,
    rejectedWildcards: 0,
    rejectedPublicSuffixes: 0,
    rejectedRecords: 0,
    blankLines: 0,
    commentLines: 0,
    oversizedRecords: 0,
    errorDetailsTruncated: false,
  };
}

function createAccumulator(strict: boolean): Accumulator {
  return {
    strict,
    stats: emptyStats(),
    errors: [],
    byHostname: new Map(),
    seenEmailHashes: new Set(),
    emailDomains: new Set(),
    seenDomainRecords: new Set(),
    format: null,
    errorDetailsTruncated: false,
  };
}

function candidatesOf(acc: Accumulator): OperatorInputCandidate[] {
  return [...acc.byHostname.values()]
    .sort((a, b) =>
      a.canonicalHostname < b.canonicalHostname
        ? -1
        : a.canonicalHostname > b.canonicalHostname
          ? 1
          : 0,
    )
    .map((candidate) => ({
      canonicalHostname: candidate.canonicalHostname,
      registrableDomain: candidate.registrableDomain,
      origin: OPERATOR_INPUT_ORIGIN,
      emailDerived: candidate.emailDerived,
      domainRecordObserved: candidate.domainRecordObserved,
    }));
}

function finalize(
  acc: Accumulator,
  fatalCode: OperatorInputFatalErrorCode | null,
  fatalMessage: string | null,
): OperatorInputParseResult {
  const candidates = candidatesOf(acc);
  acc.stats.uniqueCandidateDomains = candidates.length;
  acc.stats.emailDerivedCandidateDomains = acc.emailDomains.size;
  acc.stats.rejectedRecords = acc.stats.invalidRecords + acc.stats.unsupportedRecords;
  acc.stats.errorDetailsTruncated = acc.errorDetailsTruncated;

  let code = fatalCode;
  let message = fatalMessage;
  let strictRejected = false;

  if (code === null) {
    if (acc.stats.totalRecordsDetected === 0) {
      code = 'EMPTY_INPUT';
      message = 'Input contains no candidate records (only blank lines/comments).';
    } else if (candidates.length === 0) {
      code = 'NO_VALID_RECORDS';
      message = 'Input contains no valid candidate domain or email record.';
    } else if (acc.strict && acc.stats.rejectedRecords > 0) {
      code = 'STRICT_REJECTED_RECORDS';
      message = 'Strict mode rejected the input because at least one record was invalid.';
      strictRejected = true;
    }
  }

  return {
    ok: code === null,
    format: acc.format,
    candidates,
    stats: { ...acc.stats },
    errors: [...acc.errors],
    fatalError: code === null ? null : { code, message: message ?? 'Input could not be parsed safely.' },
    strict: acc.strict,
    strictRejected,
  };
}

/** Controlled fatal result for file-read failures (no parsing attempted). */
export function createFatalOperatorInputResult(
  code: OperatorInputFatalErrorCode,
  message: string,
): OperatorInputParseResult {
  return finalize(createAccumulator(false), code, message);
}

function beginRecord(acc: Accumulator): number {
  acc.stats.totalRecordsDetected += 1;
  if (acc.stats.totalRecordsDetected > OPERATOR_INPUT_LIMITS.maxParsedRecords) {
    throw new ParsedRecordLimitError();
  }
  return acc.stats.totalRecordsDetected;
}

function pushError(
  acc: Accumulator,
  record: number,
  line: number | null,
  errorCode: OperatorInputRecordErrorCode,
): void {
  if (acc.errors.length < MAX_STORED_ERRORS) {
    acc.errors.push({ record, line, errorCode });
  } else {
    acc.errorDetailsTruncated = true;
  }
}

function invalidRecord(
  acc: Accumulator,
  record: number,
  line: number | null,
  errorCode: OperatorInputRecordErrorCode,
): void {
  acc.stats.invalidRecords += 1;
  if (errorCode === 'IP_LITERAL') acc.stats.rejectedIpLiterals += 1;
  if (errorCode === 'URL_NOT_SUPPORTED') acc.stats.rejectedUrls += 1;
  if (errorCode === 'WILDCARD_NOT_SUPPORTED') acc.stats.rejectedWildcards += 1;
  if (errorCode === 'PUBLIC_SUFFIX_OR_NO_REGISTRABLE') acc.stats.rejectedPublicSuffixes += 1;
  pushError(acc, record, line, errorCode);
}

function unsupportedRecord(
  acc: Accumulator,
  record: number,
  line: number | null,
  errorCode: OperatorInputRecordErrorCode = 'UNSUPPORTED_RECORD',
): void {
  acc.stats.unsupportedRecords += 1;
  if (errorCode === 'RECORD_TOO_LONG') acc.stats.oversizedRecords += 1;
  pushError(acc, record, line, errorCode);
}

function byteLength(value: string): number {
  return Buffer.byteLength(value, 'utf8');
}

/**
 * URL detection is deliberately conservative: a scheme prefix, a
 * protocol-relative prefix, or path/query/fragment punctuation on a value
 * that is not itself an email candidate. Email local parts may legally
 * contain '/', '?' and '#', so those are not treated as URL markers when an
 * '@' is present.
 */
function looksLikeUrl(value: string): boolean {
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return true;
  if (value.startsWith('//') || value.startsWith('\\\\')) return true;
  return !value.includes('@') && /[/\\?#]/.test(value);
}

function mapHostnameError(code: HostnameValidationErrorCode): OperatorInputRecordErrorCode {
  switch (code) {
    case 'IP_LITERAL':
      return 'IP_LITERAL';
    case 'NO_REGISTRABLE_DOMAIN':
      return 'PUBLIC_SUFFIX_OR_NO_REGISTRABLE';
    case 'WILDCARD_NOT_SUPPORTED':
      return 'WILDCARD_NOT_SUPPORTED';
    case 'TOO_LONG':
      return 'RECORD_TOO_LONG';
    default:
      return 'INVALID_DOMAIN';
  }
}

function addDomainValue(acc: Accumulator, value: string, record: number, line: number | null): void {
  if (value.includes('@')) {
    invalidRecord(acc, record, line, 'INVALID_DOMAIN');
    return;
  }
  const ipProbe =
    value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  if (isIP(ipProbe) !== 0) {
    invalidRecord(acc, record, line, 'IP_LITERAL');
    return;
  }

  const validated = validateSourceHostname(value);
  if (!validated.valid) {
    invalidRecord(acc, record, line, mapHostnameError(validated.errorCode));
    return;
  }

  acc.stats.validDomainRecords += 1;
  const existing = acc.byHostname.get(validated.canonicalHostname);
  if (existing !== undefined) {
    if (acc.seenDomainRecords.has(validated.canonicalHostname)) {
      acc.stats.duplicateDomainRecords += 1;
    }
    acc.seenDomainRecords.add(validated.canonicalHostname);
    existing.domainRecordObserved = true;
    return;
  }

  acc.seenDomainRecords.add(validated.canonicalHostname);
  acc.byHostname.set(validated.canonicalHostname, {
    canonicalHostname: validated.canonicalHostname,
    registrableDomain: validated.registrableDomain,
    emailDerived: false,
    domainRecordObserved: true,
  });
}

function addEmailValue(acc: Accumulator, value: string, record: number, line: number | null): void {
  if (!value.includes('@')) {
    invalidRecord(acc, record, line, 'INVALID_EMAIL');
    return;
  }

  const normalized = normalizeEmail(value);
  if (!normalized.isValid || normalized.domain === null || normalized.normalizedEmail === null) {
    const domainPart = value.slice(value.lastIndexOf('@') + 1);
    invalidRecord(
      acc,
      record,
      line,
      isIP(domainPart) !== 0 ? 'IP_LITERAL' : 'INVALID_EMAIL',
    );
    return;
  }

  const validated = validateSourceHostname(normalized.domain);
  if (!validated.valid) {
    invalidRecord(acc, record, line, mapHostnameError(validated.errorCode));
    return;
  }

  acc.stats.validEmailRecords += 1;

  // Only a one-way hash is retained for duplicate detection. The normalized
  // email (and therefore its local part) never enters a result, log or DB.
  const emailHash = createHash('sha256').update(normalized.normalizedEmail).digest('hex');
  if (acc.seenEmailHashes.has(emailHash)) {
    acc.stats.duplicateEmailRecords += 1;
  } else {
    acc.seenEmailHashes.add(emailHash);
  }

  acc.emailDomains.add(validated.canonicalHostname);
  const existing = acc.byHostname.get(validated.canonicalHostname);
  if (existing !== undefined) {
    existing.emailDerived = true;
    return;
  }

  acc.byHostname.set(validated.canonicalHostname, {
    canonicalHostname: validated.canonicalHostname,
    registrableDomain: validated.registrableDomain,
    emailDerived: true,
    domainRecordObserved: false,
  });
}

function addValue(
  acc: Accumulator,
  raw: string,
  mode: ValueMode,
  line: number | null,
): void {
  const record = beginRecord(acc);
  const value = raw.trim();

  if (value.length === 0) {
    invalidRecord(acc, record, line, mode === 'email' ? 'INVALID_EMAIL' : 'INVALID_DOMAIN');
    return;
  }
  if (byteLength(value) > OPERATOR_INPUT_LIMITS.maxRecordBytes) {
    unsupportedRecord(acc, record, line, 'RECORD_TOO_LONG');
    return;
  }
  if (looksLikeUrl(value)) {
    invalidRecord(acc, record, line, 'URL_NOT_SUPPORTED');
    return;
  }
  if (value.includes('*')) {
    invalidRecord(acc, record, line, 'WILDCARD_NOT_SUPPORTED');
    return;
  }

  if (mode === 'domain' || (mode === 'auto' && !value.includes('@'))) {
    addDomainValue(acc, value, record, line);
  } else {
    addEmailValue(acc, value, record, line);
  }
}

function addStructuralError(
  acc: Accumulator,
  line: number | null,
  errorCode: OperatorInputRecordErrorCode = 'UNSUPPORTED_RECORD',
): void {
  const record = beginRecord(acc);
  unsupportedRecord(acc, record, line, errorCode);
}

/* ------------------------------------------------------------------ */
/* Binary / HTML / CSV helpers                                         */
/* ------------------------------------------------------------------ */

function detectUnsupportedBinary(buffer: Buffer): string | null {
  if (buffer.includes('MaxMind.com')) {
    return 'MaxMind MMDB is a binary ASN database, not a domain/email candidate list.';
  }
  if (buffer.length >= 4) {
    if (buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
      return 'ELF executables are not candidate lists.';
    }
    if (buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 0x03 || buffer[2] === 0x05 || buffer[2] === 0x07)) {
      return 'ZIP/archive containers are not candidate lists.';
    }
    if (buffer[0] === 0x1f && buffer[1] === 0x8b) {
      return 'gzip archives are not candidate lists.';
    }
    if (buffer.subarray(0, 4).toString('latin1') === '%PDF') {
      return 'PDF documents are not candidate lists.';
    }
    if (buffer[0] === 0x89 && buffer.subarray(1, 4).toString('latin1') === 'PNG') {
      return 'PNG images are not candidate lists.';
    }
    if (buffer[0] === 0xff && buffer[1] === 0xd8) {
      return 'JPEG images are not candidate lists.';
    }
  }
  const probe = buffer.subarray(0, Math.min(buffer.length, 8192));
  if (probe.includes(0)) return 'Binary data (NUL bytes) is not a candidate list.';
  return null;
}

interface CsvRow {
  readonly fields: string[];
  readonly line: number;
}

type CsvParseResult =
  | { readonly ok: true; readonly rows: CsvRow[] }
  | { readonly ok: false; readonly message: string };

/** Small RFC-4180-style reader; no dependency and no silent field inventing. */
function parseCsvRows(text: string, delimiter: ',' | ';' | '\t'): CsvParseResult {
  const rows: CsvRow[] = [];
  let fields: string[] = [];
  let field = '';
  let fieldStarted = false;
  let inQuotes = false;
  let quoteClosed = false;
  let line = 1;
  let rowLine = 1;
  let index = 0;

  const pushField = (): void => {
    fields.push(field);
    field = '';
    fieldStarted = false;
    quoteClosed = false;
  };
  const pushRow = (): void => {
    pushField();
    rows.push({ fields, line: rowLine });
    fields = [];
  };

  while (index < text.length) {
    const character = text[index];

    if (inQuotes) {
      if (character === '"') {
        if (text[index + 1] === '"') {
          field += '"';
          index += 2;
          continue;
        }
        inQuotes = false;
        quoteClosed = true;
        index += 1;
        continue;
      }
      if (character === '\r') {
        field += '\n';
        if (text[index + 1] === '\n') index += 1;
        line += 1;
        index += 1;
        continue;
      }
      if (character === '\n') {
        field += '\n';
        line += 1;
        index += 1;
        continue;
      }
      field += character;
      index += 1;
      continue;
    }

    if (quoteClosed) {
      if (character === delimiter) {
        pushField();
        index += 1;
        continue;
      }
      if (character === '\r' || character === '\n') {
        if (character === '\r' && text[index + 1] === '\n') index += 1;
        pushRow();
        line += 1;
        index += 1;
        rowLine = line;
        continue;
      }
      if (character === ' ' || character === '\t') {
        index += 1;
        continue;
      }
      return { ok: false, message: 'unexpected character after a closing quote' };
    }

    if (character === '"') {
      if (fieldStarted || field.length > 0) {
        return { ok: false, message: 'quote inside an unquoted field' };
      }
      inQuotes = true;
      fieldStarted = true;
      index += 1;
      continue;
    }
    if (character === delimiter) {
      pushField();
      index += 1;
      continue;
    }
    if (character === '\r' || character === '\n') {
      if (character === '\r' && text[index + 1] === '\n') index += 1;
      pushRow();
      line += 1;
      index += 1;
      rowLine = line;
      continue;
    }

    field += character;
    fieldStarted = true;
    index += 1;
  }

  if (inQuotes) return { ok: false, message: 'unclosed quoted field' };
  if (fieldStarted || field.length > 0 || fields.length > 0) {
    pushRow();
  }
  return { ok: true, rows };
}

interface HeaderDetection {
  readonly kind: 'csv';
  readonly columns: readonly ('domain' | 'email' | 'value')[];
}
type HeaderResult = HeaderDetection | { readonly kind: 'none' } | { readonly kind: 'error'; readonly message: string };

function detectCsvHeader(firstLine: string): HeaderResult {
  const parsed = parseCsvRows(firstLine, ',');
  if (!parsed.ok) return { kind: 'none' };
  const fields = parsed.rows.length === 0 ? [] : parsed.rows[0].fields;
  const columns = fields.map((field) => field.trim().toLowerCase());
  if (columns.length === 0 || columns.every((column) => column.length === 0)) {
    return { kind: 'none' };
  }

  const recognized = columns.filter(
    (column): column is 'domain' | 'email' | 'value' =>
      column === 'domain' || column === 'email' || column === 'value',
  );
  if (recognized.length === 0) return { kind: 'none' };
  if (recognized.length !== columns.length) {
    return { kind: 'error', message: 'CSV header mixes recognized and unsupported columns.' };
  }
  if (new Set(columns).size !== columns.length) {
    return { kind: 'error', message: 'CSV header contains duplicate columns.' };
  }
  if (columns.includes('value') && columns.length > 1) {
    return { kind: 'error', message: 'CSV "value" cannot be combined with other columns.' };
  }
  return { kind: 'csv', columns: columns as ('domain' | 'email' | 'value')[] };
}

function isBlankRow(row: CsvRow): boolean {
  return row.fields.every((field) => field.trim().length === 0);
}

/* ------------------------------------------------------------------ */
/* Format-specific parsers                                             */
/* ------------------------------------------------------------------ */

function parseJson(text: string, acc: Accumulator): OperatorInputParseResult {
  acc.format = 'JSON';
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return finalize(acc, 'INVALID_JSON', 'JSON input is malformed.');
  }

  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (typeof item === 'string') {
        addValue(acc, item, 'auto', null);
        continue;
      }
      if (item !== null && typeof item === 'object' && !Array.isArray(item)) {
        const object = item as Record<string, unknown>;
        const keys = Object.keys(object);
        const supported = keys.length > 0 && keys.every((key) => key === 'domain' || key === 'email');
        if (!supported) {
          addStructuralError(acc, null);
          continue;
        }
        for (const key of ['domain', 'email'] as const) {
          if (!(key in object)) continue;
          const value = object[key];
          if (typeof value !== 'string') {
            addStructuralError(acc, null);
            continue;
          }
          addValue(acc, value, key, null);
        }
        continue;
      }
      addStructuralError(acc, null);
    }
    return finalize(acc, null, null);
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return finalize(acc, 'UNSUPPORTED_INPUT_FORMAT', 'JSON must be an array or an object with domains/emails.');
  }

  const object = parsed as Record<string, unknown>;
  const keys = Object.keys(object);
  if (keys.length === 0 || !keys.every((key) => key === 'domains' || key === 'emails')) {
    return finalize(
      acc,
      'UNSUPPORTED_INPUT_FORMAT',
      'JSON object must contain only "domains" and/or "emails" arrays.',
    );
  }

  for (const key of ['domains', 'emails'] as const) {
    if (!(key in object)) continue;
    const values = object[key];
    if (!Array.isArray(values) || !values.every((value) => typeof value === 'string')) {
      return finalize(acc, 'UNSUPPORTED_INPUT_FORMAT', `JSON "${key}" must be an array of strings.`);
    }
    const mode: ValueMode = key === 'domains' ? 'domain' : 'email';
    for (const value of values) addValue(acc, value as string, mode, null);
  }

  return finalize(acc, null, null);
}

function parseCsv(text: string, acc: Accumulator, columns: readonly ('domain' | 'email' | 'value')[]): OperatorInputParseResult {
  acc.format = 'CSV';
  const parsed = parseCsvRows(text, ',');
  if (!parsed.ok) {
    return finalize(acc, 'INVALID_CSV', `CSV input is malformed: ${parsed.message}.`);
  }

  const rows = parsed.rows.filter((row) => !isBlankRow(row));
  if (rows.length === 0) return finalize(acc, 'EMPTY_INPUT', 'CSV input is empty.');
  // Leading whole-line '#' comments are documentation, not header rows.
  let headerIndex = 0;
  while (
    headerIndex < rows.length &&
    rows[headerIndex].fields.length === 1 &&
    rows[headerIndex].fields[0].trim().startsWith('#')
  ) {
    headerIndex += 1;
  }
  if (headerIndex >= rows.length) return finalize(acc, 'EMPTY_INPUT', 'CSV input is empty.');
  const dataRows = rows.slice(headerIndex + 1);

  for (const row of dataRows) {
    if (row.fields.length !== columns.length) {
      addStructuralError(acc, row.line, 'UNSUPPORTED_RECORD');
      continue;
    }
    for (let index = 0; index < columns.length; index += 1) {
      const raw = row.fields[index];
      if (raw.trim().length === 0) continue;
      const column = columns[index];
      addValue(acc, raw, column === 'value' ? 'auto' : column, row.line);
    }
  }

  return finalize(acc, null, null);
}

function dataLines(text: string): Array<{ readonly value: string; readonly line: number }> {
  const lines = text.split(/\r\n|\n|\r/);
  const result: Array<{ value: string; line: number }> = [];
  for (let index = 0; index < lines.length; index += 1) {
    const value = lines[index];
    const trimmed = value.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    result.push({ value, line: index + 1 });
  }
  return result;
}

function detectDelimiter(lines: readonly { readonly value: string }[]): ',' | ';' | '\t' | 'MIXED' | null {
  const found = new Set<',' | ';' | '\t'>();
  for (const line of lines) {
    if (line.value.includes(',')) found.add(',');
    if (line.value.includes(';')) found.add(';');
    if (line.value.includes('\t')) found.add('\t');
  }
  if (found.size > 1) return 'MIXED';
  return found.size === 0 ? null : [...found][0];
}

function parseLineBased(
  text: string,
  acc: Accumulator,
  delimiter: ',' | ';' | '\t' | null,
): OperatorInputParseResult {
  acc.format = delimiter === null ? 'PLAIN_TEXT' : 'DELIMITED_TEXT';
  const lines = text.split(/\r\n|\n|\r/);

  for (let index = 0; index < lines.length; index += 1) {
    const rawLine = lines[index];
    const lineNumber = index + 1;
    const trimmed = rawLine.trim();

    if (trimmed.length === 0) {
      acc.stats.blankLines += 1;
      continue;
    }
    if (trimmed.startsWith('#')) {
      acc.stats.commentLines += 1;
      continue;
    }
    if (byteLength(rawLine) > OPERATOR_INPUT_LIMITS.maxRecordBytes) {
      addStructuralError(acc, lineNumber, 'RECORD_TOO_LONG');
      continue;
    }

    if (delimiter === null) {
      addValue(acc, trimmed, 'auto', lineNumber);
      continue;
    }

    const parsed = parseCsvRows(rawLine, delimiter);
    if (!parsed.ok || parsed.rows.length !== 1) {
      addStructuralError(acc, lineNumber, 'AMBIGUOUS_RECORD');
      continue;
    }
    const fields = parsed.rows[0].fields;
    if (fields.length > 2) {
      addStructuralError(acc, lineNumber, 'AMBIGUOUS_RECORD');
      continue;
    }
    for (const field of fields) {
      if (field.trim().length === 0) continue;
      addValue(acc, field, 'auto', lineNumber);
    }
  }

  return finalize(acc, null, null);
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Parses one operator-supplied candidate input. Never throws for malformed
 * content; returns a structured result with value-free diagnostics.
 */
export function parseOperatorInput(
  input: string | Uint8Array,
  options: OperatorInputParseOptions = {},
): OperatorInputParseResult {
  const strict = options.strict === true;
  const acc = createAccumulator(strict);

  try {
    const buffer = typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
    if (buffer.length > OPERATOR_INPUT_LIMITS.maxFileBytes) {
      return finalize(
        acc,
        'FILE_TOO_LARGE',
        `Input exceeds the ${OPERATOR_INPUT_LIMITS.maxFileBytes}-byte file limit.`,
      );
    }

    const binaryReason = detectUnsupportedBinary(buffer);
    if (binaryReason !== null) {
      return finalize(acc, 'BINARY_INPUT', binaryReason);
    }

    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    } catch {
      return finalize(acc, 'INVALID_UTF8', 'Input is not valid UTF-8 text.');
    }

    if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
    if (text.trim().length === 0) {
      return finalize(acc, 'EMPTY_INPUT', 'Input is empty.');
    }

    const trimmedStart = text.trimStart();
    if (trimmedStart.startsWith('<')) {
      return finalize(
        acc,
        'UNSUPPORTED_INPUT_FORMAT',
        'HTML/XML content is not a domain/email candidate list.',
      );
    }
    if (trimmedStart.startsWith('{') || trimmedStart.startsWith('[')) {
      return parseJson(text, acc);
    }

    const lines = dataLines(text);
    if (lines.length === 0) {
      return finalize(acc, 'EMPTY_INPUT', 'Input contains only blank lines/comments.');
    }

    const header = detectCsvHeader(lines[0].value);
    if (header.kind === 'error') {
      return finalize(acc, 'UNSUPPORTED_HEADER', header.message);
    }
    if (header.kind === 'csv') {
      return parseCsv(text, acc, header.columns);
    }

    const delimiter = detectDelimiter(lines);
    if (delimiter === 'MIXED') {
      return finalize(
        acc,
        'UNSUPPORTED_INPUT_FORMAT',
        'Input mixes comma, semicolon or tab delimiters; the format is ambiguous.',
      );
    }
    return parseLineBased(text, acc, delimiter);
  } catch (error) {
    if (error instanceof ParsedRecordLimitError) {
      return finalize(
        acc,
        'TOO_MANY_RECORDS',
        `Input exceeds the ${OPERATOR_INPUT_LIMITS.maxParsedRecords}-record parsing limit.`,
      );
    }
    return finalize(
      acc,
      'UNSUPPORTED_INPUT_FORMAT',
      'Input could not be parsed safely under the supported formats.',
    );
  }
}

/** Deterministic offset/limit selection over unique candidates. */
export function selectOperatorInputBatch(
  candidates: readonly OperatorInputCandidate[],
  options: OperatorInputBatchOptions = {},
): OperatorInputBatch {
  const offset = options.offset ?? 0;
  const limit = options.limit ?? 25;
  if (!Number.isInteger(offset) || offset < 0) {
    throw new TypeError('[DESS] offset must be a non-negative integer');
  }
  if (!Number.isInteger(limit) || limit <= 0) {
    throw new TypeError('[DESS] limit must be a positive integer');
  }

  const sorted = [...candidates].sort((a, b) =>
    a.canonicalHostname < b.canonicalHostname
      ? -1
      : a.canonicalHostname > b.canonicalHostname
        ? 1
        : 0,
  );
  const selected = sorted.slice(offset, offset + limit);
  return {
    selected,
    availableCount: sorted.length,
    selectedCount: selected.length,
    offset,
    limit,
    remainingCount: Math.max(0, sorted.length - offset - selected.length),
  };
}
