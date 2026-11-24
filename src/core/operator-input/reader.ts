/**
 * [DESS] operator-input/reader.ts — bounded local-file reader for
 * operator-supplied candidate lists (Phase 6F).
 *
 * The file-size cap is enforced with `stat` BEFORE any read/allocation, and
 * every read failure becomes a structured `INPUT_READ_FAILED` result. The
 * reader never writes, never renames and never deletes the operator's file.
 */

import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

import { parseOperatorInput } from './parser';
import {
  OPERATOR_INPUT_LIMITS,
  type OperatorInputParseOptions,
  type OperatorInputParseResult,
} from './types';

export interface OperatorInputFileResult extends OperatorInputParseResult {
  /** Absolute path of the inspected file (never the file contents). */
  readonly filePath: string;
  /** Size reported by `stat`, or null when the file could not be inspected. */
  readonly fileBytes: number | null;
  /**
   * Lowercase SHA-256 of the EXACT bytes that were read, or null when the file
   * could not be read. This is the frozen operator-input identity stored in a
   * campaign; it is never derived from the parsed/normalized candidates.
   */
  readonly fileSha256: string | null;
}

function failed(filePath: string, message: string): OperatorInputFileResult {
  return {
    ok: false,
    format: null,
    candidates: [],
    filePath,
    fileBytes: null,
    fileSha256: null,
    stats: {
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
    },
    errors: [],
    fatalError: { code: 'INPUT_READ_FAILED', message },
    strict: false,
    strictRejected: false,
  };
}

/**
 * Reads and parses one local candidate file. Unknown paths, directories and
 * unreadable files are controlled errors; oversized files are rejected from
 * `stat` before reading so memory is never exhausted by an oversized input.
 */
export function readOperatorInputFile(
  inputPath: string,
  options: OperatorInputParseOptions = {},
): OperatorInputFileResult {
  if (typeof inputPath !== 'string' || inputPath.trim().length === 0) {
    return failed('', 'Input file path must be a non-empty string.');
  }
  const filePath = resolve(inputPath);

  let size: number;
  try {
    const stat = statSync(filePath);
    if (!stat.isFile()) {
      return failed(filePath, 'Input path is not a regular file.');
    }
    size = stat.size;
  } catch {
    return failed(filePath, 'Input file could not be inspected (missing or unreadable).');
  }

  if (size > OPERATOR_INPUT_LIMITS.maxFileBytes) {
    return {
      ...failed(
        filePath,
        `Input file exceeds the ${OPERATOR_INPUT_LIMITS.maxFileBytes}-byte file limit and was not read.`,
      ),
      fileBytes: size,
      fatalError: {
        code: 'FILE_TOO_LARGE',
        message: `Input file exceeds the ${OPERATOR_INPUT_LIMITS.maxFileBytes}-byte file limit and was not read.`,
      },
    };
  }

  let buffer: Buffer;
  try {
    buffer = readFileSync(filePath);
  } catch {
    return { ...failed(filePath, 'Input file could not be read.'), fileBytes: size };
  }

  const fileSha256 = createHash('sha256').update(buffer).digest('hex');
  const parsed = parseOperatorInput(buffer, options);
  return { ...parsed, filePath, fileBytes: size, fileSha256 };
}
