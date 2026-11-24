/**
 * [DESS] Phase 6F test suite — flexible operator-supplied domain/email input,
 * seed-data safety and MaxMind separation.
 *
 * Proves:
 *   - content-based format detection (plain text, delimited, CSV, JSON),
 *     BOM/CRLF/comments and value-free diagnostics;
 *   - exact-hostname normalization with no widening/collapsing, reuse of the
 *     existing validators, email→hostname extraction with no local-part
 *     retention, deduplication and deterministic batching;
 *   - centralized limits, controlled oversized-input errors and no silent
 *     truncation;
 *   - input-mode CLI safe defaults (`--dry-run`), explicit `--execute`,
 *     strict/offset/limit combinations and a dry-run that never opens the DB;
 *   - operator assessments persist ONLY DESS-owned assessment rows with the
 *     explicit operator origin and cannot create source evidence, blocks,
 *     allowlist entries, restrictions, velocity events or classifications;
 *   - MaxMind's independent default path and MMDB exclusion from build assets.
 *
 * Fully offline: local temp files and injected DNS seams only.
 */
import { spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  ftruncateSync,
  openSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';

import {
  DEFAULT_SEED_PATH,
  LocalStore,
  type DomainAssessmentRecord,
} from '../src/core/db/local-store';
import { DnsIntel, type DnsInspectionResult } from '../src/core/engine/dns-intel';
import { toVerificationCandidate } from '../src/core/operator-input/assessment';
import {
  parseOperatorInput,
  selectOperatorInputBatch,
} from '../src/core/operator-input/parser';
import { readOperatorInputFile } from '../src/core/operator-input/reader';
import {
  OPERATOR_INPUT_LIMITS,
  OPERATOR_INPUT_ORIGIN,
} from '../src/core/operator-input/types';
import { assessCandidate } from '../src/core/verify/assessment';
import { parseVerifyCliArgs } from '../scripts/verify-intelligence';
import { cleanupTempDir, makeTempDir } from './helpers';

const T0 = 1_790_000_000_000;

const tempDirs: string[] = [];

function tempDir(): string {
  const dir = makeTempDir('dess-operator-input-');
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) cleanupTempDir(tempDirs.pop()!);
});

function parse(value: string | Uint8Array, strict = false) {
  return parseOperatorInput(value, { strict });
}

function hostnames(result: ReturnType<typeof parse>): string[] {
  return result.candidates.map((candidate) => candidate.canonicalHostname);
}

/* ------------------------------------------------------------------ */
/* A. Format parsing                                                   */
/* ------------------------------------------------------------------ */

describe('Phase 6F — operator input formats', () => {
  it('parses a Source C .conf-style plain list', () => {
    const result = parse('alpha-block.example\nwild.33mail.example\n');
    expect(result.ok).toBe(true);
    expect(result.format).toBe('PLAIN_TEXT');
    expect(hostnames(result)).toEqual(['alpha-block.example', 'wild.33mail.example']);
    expect(result.stats).toMatchObject({
      totalRecordsDetected: 2,
      validDomainRecords: 2,
      uniqueCandidateDomains: 2,
      invalidRecords: 0,
      unsupportedRecords: 0,
    });
  });

  it('parses plain domains, email-only lists and mixed lists', () => {
    const domains = parse('mail.example.net\nexample.com');
    expect(hostnames(domains)).toEqual(['example.com', 'mail.example.net']);

    const emails = parse('person@example.org\nother@mail.example.org');
    expect(hostnames(emails)).toEqual(['example.org', 'mail.example.org']);
    expect(emails.stats).toMatchObject({
      validEmailRecords: 2,
      emailDerivedCandidateDomains: 2,
      validDomainRecords: 0,
      duplicateEmailRecords: 0,
    });
    expect(emails.candidates.every((candidate) => candidate.emailDerived)).toBe(true);

    const mixed = parse('example.com\nalice@example.com');
    expect(mixed.candidates).toHaveLength(1);
    expect(mixed.candidates[0]).toMatchObject({
      canonicalHostname: 'example.com',
      emailDerived: true,
      domainRecordObserved: true,
      origin: OPERATOR_INPUT_ORIGIN,
    });
  });

  it('parses CSV with domain, email, both and value headers', () => {
    const domainCsv = parse('domain\nalpha.com\nbeta.com\n');
    expect(domainCsv.format).toBe('CSV');
    expect(hostnames(domainCsv)).toEqual(['alpha.com', 'beta.com']);

    const emailCsv = parse('email\nperson@example.org\n');
    expect(emailCsv.format).toBe('CSV');
    expect(hostnames(emailCsv)).toEqual(['example.org']);

    const bothCsv = parse('domain,email\nmail.example.com,person@example.org\n');
    expect(hostnames(bothCsv)).toEqual(['example.org', 'mail.example.com']);
    expect(bothCsv.stats).toMatchObject({ validDomainRecords: 1, validEmailRecords: 1 });

    const valueCsv = parse('value\nquoted.example.com\n');
    expect(hostnames(valueCsv)).toEqual(['quoted.example.com']);
  });

  it('handles quoted CSV fields and leading comments', () => {
    const result = parse('# comment before the header\ndomain,email\n"quoted.example.com","person@example.org"\n');
    expect(result.ok).toBe(true);
    expect(result.format).toBe('CSV');
    expect(hostnames(result)).toEqual(['example.org', 'quoted.example.com']);
  });

  it('rejects ambiguous or unsupported CSV headers', () => {
    const mixedColumns = parse('domain,email,notes\nalpha.com,person@example.org,x\n');
    expect(mixedColumns.ok).toBe(false);
    expect(mixedColumns.fatalError?.code).toBe('UNSUPPORTED_HEADER');

    const duplicate = parse('domain,domain\nalpha.com,beta.com\n');
    expect(duplicate.fatalError?.code).toBe('UNSUPPORTED_HEADER');

    const valueCombined = parse('value,domain\nalpha.com,beta.com\n');
    expect(valueCombined.fatalError?.code).toBe('UNSUPPORTED_HEADER');
  });

  it('parses every documented JSON shape and rejects malformed structures', () => {
    expect(hostnames(parse('["alpha.com","beta.com"]'))).toEqual(['alpha.com', 'beta.com']);

    const objects = parse('[{"domain":"alpha.com"},{"email":"person@example.org"}]');
    expect(hostnames(objects)).toEqual(['alpha.com', 'example.org']);
    expect(objects.format).toBe('JSON');

    const both = parse('{"domains":["alpha.com"],"emails":["person@example.org"]}');
    expect(hostnames(both)).toEqual(['alpha.com', 'example.org']);

    expect(parse('{"domains":["alpha.com"]}').ok).toBe(true);
    expect(parse('{"emails":["person@example.org"]}').ok).toBe(true);

    const unsupportedObject = parse('{"unknown":["alpha.com"]}');
    expect(unsupportedObject.ok).toBe(false);
    expect(unsupportedObject.fatalError?.code).toBe('UNSUPPORTED_INPUT_FORMAT');

    const malformed = parse('["alpha.com",');
    expect(malformed.fatalError?.code).toBe('INVALID_JSON');

    const badElement = parse('[{"domain":42}]');
    expect(badElement.ok).toBe(false);
    expect(badElement.stats.unsupportedRecords).toBe(1);
  });

  it('handles UTF-8 BOM, CRLF, blank lines and comments', () => {
    const result = parse('\uFEFF# heading\r\n\r\nexample.com\r\n# another\r\nmail.example.net\r\n');
    expect(result.ok).toBe(true);
    expect(hostnames(result)).toEqual(['example.com', 'mail.example.net']);
    expect(result.stats.commentLines).toBe(2);
    // One explicit blank line plus the empty segment after the final CRLF.
    expect(result.stats.blankLines).toBe(2);
  });

  it('parses unambiguous comma, semicolon and tab records', () => {
    expect(hostnames(parse('alpha.com,beta.com'))).toEqual(['alpha.com', 'beta.com']);
    expect(parse('alpha.com,beta.com').format).toBe('DELIMITED_TEXT');

    expect(hostnames(parse('alpha.com;beta.com'))).toEqual(['alpha.com', 'beta.com']);
    expect(hostnames(parse('alpha.com\tperson@example.org'))).toEqual([
      'alpha.com',
      'example.org',
    ]);
  });

  it('rejects mixed/ambiguous delimiters rather than fabricating records', () => {
    const result = parse('alpha.com,beta.com\ngamma.com;delta.com\n');
    expect(result.ok).toBe(false);
    expect(result.fatalError?.code).toBe('UNSUPPORTED_INPUT_FORMAT');
  });

  it('rejects HTML, archives, executables and MMDB/binary input', () => {
    const html = parse('<html><body>not a list</body></html>');
    expect(html.ok).toBe(false);
    expect(html.fatalError?.code).toBe('UNSUPPORTED_INPUT_FORMAT');

    const zip = parse(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00]));
    expect(zip.fatalError?.code).toBe('BINARY_INPUT');

    const elf = parse(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01]));
    expect(elf.fatalError?.code).toBe('BINARY_INPUT');

    const mmdb = parse(Buffer.concat([Buffer.from('MaxMind.com'), Buffer.from([0x00, 0x01, 0x02])]));
    expect(mmdb.fatalError?.code).toBe('BINARY_INPUT');
    expect(mmdb.fatalError?.message).toMatch(/ASN database/i);
  });
});

/* ------------------------------------------------------------------ */
/* B. Normalization                                                    */
/* ------------------------------------------------------------------ */

describe('Phase 6F — domain and email normalization', () => {
  it('normalizes case and IDN while preserving subdomains exactly', () => {
    const result = parse('EXAMPLE.COM\nmail.Example.co.uk\nBÜCHER.example.com\n');
    expect(hostnames(result)).toEqual([
      'example.com',
      'mail.example.co.uk',
      'xn--bcher-kva.example.com',
    ]);
    expect(result.candidates.find((candidate) => candidate.canonicalHostname === 'mail.example.co.uk'))
      .toMatchObject({ registrableDomain: 'example.co.uk' });
    // Parent and child hostnames stay separate; no widening.
    expect(hostnames(parse('example.com\nmail.example.com'))).toEqual([
      'example.com',
      'mail.example.com',
    ]);
  });

  it('deduplicates canonical domains and email-derived domains', () => {
    const result = parse(
      'example.com\nEXAMPLE.COM\nexample.com.\nperson@example.org\nalice@example.org\nperson@example.org\n',
    );
    expect(hostnames(result)).toEqual(['example.com', 'example.org']);
    expect(result.stats).toMatchObject({
      validDomainRecords: 2,
      duplicateDomainRecords: 1,
      validEmailRecords: 3,
      duplicateEmailRecords: 1,
      emailDerivedCandidateDomains: 1,
      invalidRecords: 1, // trailing dot is not silently rewritten
    });
    expect(result.errors[0]).toMatchObject({ errorCode: 'INVALID_DOMAIN', line: 3 });
  });

  it('rejects URLs, IP literals, wildcards, public suffixes and malformed hostnames', () => {
    const result = parse(
      [
        'https://example.com',
        'example.com/path',
        '1.2.3.4',
        '2001:db8::1',
        '[2001:db8::1]',
        '*.example.com',
        'com',
        'a..b.com',
        'valid.com',
      ].join('\n'),
    );
    expect(result.ok).toBe(true);
    expect(hostnames(result)).toEqual(['valid.com']);
    expect(result.stats).toMatchObject({
      rejectedUrls: 2,
      rejectedIpLiterals: 3,
      rejectedWildcards: 1,
      rejectedPublicSuffixes: 1,
      invalidRecords: 8,
    });
    expect(result.errors.map((error) => error.errorCode)).toEqual([
      'URL_NOT_SUPPORTED',
      'URL_NOT_SUPPORTED',
      'IP_LITERAL',
      'IP_LITERAL',
      'IP_LITERAL',
      'WILDCARD_NOT_SUPPORTED',
      'PUBLIC_SUFFIX_OR_NO_REGISTRABLE',
      'INVALID_DOMAIN',
    ]);
  });

  it('rejects invalid email addresses and IP-literal email domains', () => {
    const result = parse('{"emails":["not-an-email","person@1.2.3.4","person@example.org"]}');
    expect(result.ok).toBe(true);
    expect(hostnames(result)).toEqual(['example.org']);
    expect(result.stats).toMatchObject({ invalidRecords: 2, rejectedIpLiterals: 1 });
    expect(result.errors.map((error) => error.errorCode)).toEqual(['INVALID_EMAIL', 'IP_LITERAL']);
  });
});

/* ------------------------------------------------------------------ */
/* C. Privacy and provenance                                           */
/* ------------------------------------------------------------------ */

describe('Phase 6F — privacy and provenance separation', () => {
  it('never retains, logs or returns email local parts', () => {
    const result = parse('alice@example.org\nbob@example.org\ncarol@mail.example.org\n');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('alice');
    expect(serialized).not.toContain('bob');
    expect(serialized).not.toContain('carol');
    expect(serialized).not.toContain('@');
    expect(serialized).not.toContain('DESS-SRC');
    expect(result.candidates).toEqual([
      {
        canonicalHostname: 'example.org',
        registrableDomain: 'example.org',
        origin: OPERATOR_INPUT_ORIGIN,
        emailDerived: true,
        domainRecordObserved: false,
      },
      {
        canonicalHostname: 'mail.example.org',
        registrableDomain: 'example.org',
        origin: OPERATOR_INPUT_ORIGIN,
        emailDerived: true,
        domainRecordObserved: false,
      },
    ]);
  });

  it('assesses a shared email domain only once per batch', () => {
    const emails = Array.from({ length: 100 }, (_, index) => `person${index}@example.org`);
    const result = parse(emails.join('\n'));
    expect(result.stats).toMatchObject({
      validEmailRecords: 100,
      uniqueCandidateDomains: 1,
      emailDerivedCandidateDomains: 1,
    });
    expect(selectOperatorInputBatch(result.candidates, { limit: 25 }).selected).toHaveLength(1);
  });

  it('keeps diagnostics value-free (record/line + error code only)', () => {
    const secret = 'very-private-person@not a domain';
    const result = parse(`${secret}\nvalid.com`);
    expect(result.errors.length).toBe(1);
    expect(JSON.stringify(result.errors)).not.toContain('very-private-person');
    expect(result.errors[0]).toEqual({
      record: 1,
      line: 1,
      errorCode: 'INVALID_EMAIL',
    });
  });

  it('maps operator candidates to the existing verification contract without source evidence', () => {
    const parsed = parse('example.com');
    const candidate = toVerificationCandidate(parsed.candidates[0]);
    expect(candidate).toEqual({
      canonicalHostname: 'example.com',
      registrableDomain: 'example.com',
      sourceIds: [OPERATOR_INPUT_ORIGIN],
      sourceSnapshotIds: [],
      sourceRefs: [],
      lineageState: 'UNKNOWN',
    });
  });
});

/* ------------------------------------------------------------------ */
/* D. Safety, limits and batching                                      */
/* ------------------------------------------------------------------ */

describe('Phase 6F — safety, limits and deterministic batches', () => {
  it('never treats empty, comment-only or all-invalid input as a valid empty list', () => {
    for (const input of ['', '   \n\n', '# only comments\n']) {
      const result = parse(input);
      expect(result.ok).toBe(false);
      expect(result.fatalError?.code).toBe('EMPTY_INPUT');
      expect(result.candidates).toHaveLength(0);
    }

    const invalid = parse('not a domain\n*.bad.com\nhttps://bad.com\n');
    expect(invalid.ok).toBe(false);
    expect(invalid.fatalError?.code).toBe('NO_VALID_RECORDS');
    expect(invalid.stats.totalRecordsDetected).toBe(3);
    expect(invalid.stats.rejectedRecords).toBe(3);
  });

  it('supports partial parsing, explicit counts and strict mode', () => {
    const partial = parse('valid.com\nbad..com\nalso-valid.com');
    expect(partial.ok).toBe(true);
    expect(hostnames(partial)).toEqual(['also-valid.com', 'valid.com']);
    expect(partial.stats.rejectedRecords).toBe(1);
    expect(partial.strictRejected).toBe(false);

    const strict = parse('valid.com\nbad..com', true);
    expect(strict.ok).toBe(false);
    expect(strict.strictRejected).toBe(true);
    expect(strict.fatalError?.code).toBe('STRICT_REJECTED_RECORDS');
    expect(hostnames(strict)).toEqual(['valid.com']);
  });

  it('comfortably parses the 10,400-domain fixture scale', () => {
    const lines = Array.from({ length: 10_400 }, (_, index) => `d${index}.fixture-domain.com`);
    const result = parse(lines.join('\n'));
    expect(result.ok).toBe(true);
    expect(result.stats.totalRecordsDetected).toBe(10_400);
    expect(result.stats.uniqueCandidateDomains).toBe(10_400);
    expect(result.stats.invalidRecords).toBe(0);
  });

  it('rejects oversized files before parsing and never truncates silently', () => {
    const oversized = Buffer.alloc(OPERATOR_INPUT_LIMITS.maxFileBytes + 1, 0x61);
    const result = parse(oversized);
    expect(result.ok).toBe(false);
    expect(result.fatalError?.code).toBe('FILE_TOO_LARGE');
    expect(result.stats.totalRecordsDetected).toBe(0);
  });

  it('rejects excessive record counts explicitly', () => {
    const json = `[${Array.from({ length: OPERATOR_INPUT_LIMITS.maxParsedRecords + 1 }, () => '""').join(',')}]`;
    const result = parse(json);
    expect(result.ok).toBe(false);
    expect(result.fatalError?.code).toBe('TOO_MANY_RECORDS');
    expect(result.stats.totalRecordsDetected).toBe(OPERATOR_INPUT_LIMITS.maxParsedRecords + 1);
  }, 30_000);

  it('rejects over-length records without aborting the whole file', () => {
    const result = parse(`${'a'.repeat(OPERATOR_INPUT_LIMITS.maxRecordBytes + 1)}\nvalid.com`);
    expect(result.ok).toBe(true);
    expect(hostnames(result)).toEqual(['valid.com']);
    expect(result.stats.oversizedRecords).toBe(1);
    expect(result.stats.unsupportedRecords).toBe(1);
    expect(result.errors[0].errorCode).toBe('RECORD_TOO_LONG');
  });

  it('selects repeatable offset/limit batches deterministically', () => {
    const result = parse(['d.com', 'a.com', 'c.com', 'b.com'].join('\n'));
    const batch = selectOperatorInputBatch(result.candidates, { offset: 1, limit: 2 });
    expect(batch.selected.map((candidate) => candidate.canonicalHostname)).toEqual([
      'b.com',
      'c.com',
    ]);
    expect(batch).toMatchObject({
      availableCount: 4,
      selectedCount: 2,
      offset: 1,
      limit: 2,
      remainingCount: 1,
    });
    const beyond = selectOperatorInputBatch(result.candidates, { offset: 10, limit: 2 });
    expect(beyond.selectedCount).toBe(0);
    expect(beyond.remainingCount).toBe(0);

    expect(() => selectOperatorInputBatch(result.candidates, { offset: -1 })).toThrow(TypeError);
    expect(() => selectOperatorInputBatch(result.candidates, { limit: 0 })).toThrow(TypeError);
  });
});

/* ------------------------------------------------------------------ */
/* E. File reader                                                      */
/* ------------------------------------------------------------------ */

describe('Phase 6F — bounded local file reader', () => {
  it('reads a local file and returns value-free parse results', () => {
    const dir = tempDir();
    const path = join(dir, 'candidates.txt');
    writeFileSync(path, 'example.com\nperson@example.org\n', 'utf8');
    const result = readOperatorInputFile(path);
    expect(result.ok).toBe(true);
    expect(result.fileBytes).toBeGreaterThan(0);
    expect(result.fileSha256).toBe(
      createHash('sha256').update('example.com\nperson@example.org\n', 'utf8').digest('hex'),
    );
    expect(hostnames(result)).toEqual(['example.com', 'example.org']);
  });

  it('returns controlled errors for missing paths, directories and oversized files', () => {
    const dir = tempDir();
    const missing = readOperatorInputFile(join(dir, 'missing.txt'));
    expect(missing.ok).toBe(false);
    expect(missing.fatalError?.code).toBe('INPUT_READ_FAILED');

    const directory = readOperatorInputFile(dir);
    expect(directory.fatalError?.code).toBe('INPUT_READ_FAILED');

    const huge = join(dir, 'oversized.txt');
    const fd = openSync(huge, 'w');
    ftruncateSync(fd, OPERATOR_INPUT_LIMITS.maxFileBytes + 1);
    closeSync(fd);
    const oversized = readOperatorInputFile(huge);
    expect(oversized.ok).toBe(false);
    expect(oversized.fatalError?.code).toBe('FILE_TOO_LARGE');
    expect(oversized.fileBytes).toBe(OPERATOR_INPUT_LIMITS.maxFileBytes + 1);
  });
});

/* ------------------------------------------------------------------ */
/* F. CLI argument contract and dry-run safety                         */
/* ------------------------------------------------------------------ */

describe('Phase 6F — verify:intel operator-input CLI', () => {
  it('defaults input mode to dry-run and requires explicit --execute', () => {
    const parsed = parseVerifyCliArgs(['--input-file', 'data/operator-inputs/domains-emails.txt']);
    expect(parsed).toMatchObject({
      ok: true,
      inputMode: true,
      dryRun: true,
      execute: false,
      strict: false,
      offset: 0,
      limit: 25,
      sourceIds: [],
    });
    expect(parsed.inputFile).toMatch(/data\/operator-inputs\/domains-emails\.txt$/);

    expect(
      parseVerifyCliArgs([
        '--input-file',
        'data/operator-inputs/domains-emails.txt',
        '--execute',
      ]),
    ).toMatchObject({ ok: true, dryRun: false, execute: true });
  });

  it('supports strict, offset, limit and explicit SMTP opt-in combinations', () => {
    expect(
      parseVerifyCliArgs([
        '--input-file',
        'list.txt',
        '--strict',
        '--offset',
        '10',
        '--limit',
        '5',
        '--json',
      ]),
    ).toMatchObject({ ok: true, strict: true, offset: 10, limit: 5, json: true, dryRun: true });

    expect(
      parseVerifyCliArgs([
        '--input-file',
        'list.txt',
        '--execute',
        '--smtp-probe',
        '--helo',
        'verify.dess.example.com',
      ]),
    ).toMatchObject({ ok: true, dryRun: false, smtpProbe: true });

    expect(
      parseVerifyCliArgs(['--input-file', 'list.txt', '--smtp-probe', '--helo', 'verify.dess.example.com']).ok,
    ).toBe(false);
  });

  it('rejects invalid option combinations and values', () => {
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--dry-run', '--execute']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--source', 'all']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--domain', 'example.com']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--status']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--strict']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--offset', '2']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--execute']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--offset', '-1']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--offset', 'abc']).ok).toBe(false);
    expect(parseVerifyCliArgs(['--input-file', 'list.txt', '--limit', '501']).ok).toBe(false);
  });

  it('dry-run never creates or opens the SQLite database', () => {
    const dir = tempDir();
    const inputPath = join(dir, 'input.txt');
    const dbPath = join(dir, 'must-not-exist.sqlite');
    writeFileSync(inputPath, 'example.com\nperson@example.org\n', 'utf8');

    const run = spawnSync(
      join(process.cwd(), 'node_modules', '.bin', 'tsx'),
      ['scripts/verify-intelligence.ts', '--input-file', inputPath, '--db', dbPath, '--json'],
      { cwd: process.cwd(), encoding: 'utf8', timeout: 60_000 },
    );

    expect(run.status).toBe(0);
    expect(existsSync(dbPath)).toBe(false);
    const report = JSON.parse(run.stdout) as {
      mode: string;
      dryRun: boolean;
      stats: { uniqueCandidateDomains: number; emailDerivedCandidateDomains: number };
      batch: { selectedCount: number };
      candidates: Array<{ canonicalHostname: string }>;
    };
    expect(report.mode).toBe('operator-input');
    expect(report.dryRun).toBe(true);
    expect(report.stats.uniqueCandidateDomains).toBe(2);
    expect(report.stats.emailDerivedCandidateDomains).toBe(1);
    expect(report.batch.selectedCount).toBe(2);
    expect(report.candidates.map((candidate) => candidate.canonicalHostname)).toEqual([
      'example.com',
      'example.org',
    ]);
    expect(run.stdout).not.toContain('person@');
  });
});

/* ------------------------------------------------------------------ */
/* G. Assessment isolation                                             */
/* ------------------------------------------------------------------ */

function dnsResult(domain: string): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'ok',
    hasMx: true,
    mxRecords: [{ exchange: `mx.${domain}`, priority: 10 }],
    mxHosts: [`mx.${domain}`],
    primaryMxHost: `mx.${domain}`,
    primaryMxIp: '192.0.2.10',
    primaryMxIps: ['192.0.2.10'],
    primaryMxIpStatus: 'ok',
    hasARecord: true,
    aRecordIps: ['192.0.2.10'],
    usedARecordFallback: false,
    nullMx: false,
    noMailInfrastructure: false,
    hasSpf: true,
    hasDmarc: true,
    asnDatabaseAvailable: false,
    asnNumber: null,
    asnOrg: null,
    asnDatabaseBuildEpoch: null,
    latencyMs: 1,
    errors: [],
  };
}

function operatorAssessmentRecord(overrides: Partial<DomainAssessmentRecord> = {}): DomainAssessmentRecord {
  return {
    assessmentId: `op-${randomUUID()}`,
    canonicalHostname: 'candidate.example.com',
    registrableDomain: 'example.com',
    sourceIds: [OPERATOR_INPUT_ORIGIN],
    sourceSnapshotIds: [],
    sourceRefs: [],
    lineageState: 'UNKNOWN',
    createdAt: T0,
    completedAt: T0 + 10,
    success: true,
    dnsStatus: 'ok',
    hasMx: true,
    nullMx: false,
    usedARecordFallback: false,
    primaryMxHost: 'mx.candidate.example.com',
    primaryMxIp: '192.0.2.10',
    hasSpf: true,
    hasDmarc: true,
    mxHosts: ['mx.candidate.example.com'],
    aRecordIps: ['192.0.2.10'],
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
    ...overrides,
  };
}

describe('Phase 6F — candidate input enforcement isolation', () => {
  it('creates only operator-origin assessment rows and mutates nothing else', async () => {
    const dir = tempDir();
    const dbPath = join(dir, 'isolation.sqlite');
    const store = new LocalStore({ databasePath: dbPath, autoSeedIfEmpty: false });
    try {
      const before = store.getStats();
      const candidate = toVerificationCandidate(parse('candidate.example.com').candidates[0]);

      const result = await assessCandidate(candidate, {
        store,
        dns: { inspectDomain: async (domain) => dnsResult(domain) },
        clock: () => T0,
        assessmentIdFactory: () => 'operator-assessment-1',
      });

      expect(result.persisted).toBe(true);
      const stored = store.getDomainAssessment('operator-assessment-1');
      expect(stored).not.toBeNull();
      expect(stored).toMatchObject({
        canonicalHostname: 'candidate.example.com',
        sourceIds: [OPERATOR_INPUT_ORIGIN],
        sourceSnapshotIds: [],
        sourceRefs: [],
        lineageState: 'UNKNOWN',
        classificationState: 'NOT_CLASSIFIED',
      });
      expect((stored!.outcomes as readonly string[])).not.toContain('CONFIRMED_DISPOSABLE');

      const after = store.getStats();
      expect(after.blocklists).toEqual(before.blocklists);
      expect(after.allowlist).toEqual(before.allowlist);
      expect(after.sources).toEqual(before.sources);
      expect(after.syncHistory).toEqual(before.syncHistory);
      expect(store.isBlockedDomain('candidate.example.com')).toBe(false);
      expect(store.isBlockedDomain('example.com')).toBe(false);
      expect(store.isAllowedDomain('candidate.example.com')).toBe(false);
      expect(store.getDomainSourceEvidence('candidate.example.com')).toEqual([]);
      expect(
        store.getDomainVelocityCount({
          domain: 'candidate.example.com',
          windowMs: 86_400_000,
          now: T0,
        }),
      ).toBe(0);
    } finally {
      store.close();
    }
  });

  it('rejects fake snapshots, fake source refs, mixed origins and invented lineage', () => {
    const dir = tempDir();
    const store = new LocalStore({ databasePath: join(dir, 'origin.sqlite'), autoSeedIfEmpty: false });
    try {
      expect(() => store.recordDomainAssessment(operatorAssessmentRecord())).not.toThrow();

      expect(() =>
        store.recordDomainAssessment(
          operatorAssessmentRecord({ sourceSnapshotIds: ['fake-snapshot'] }),
        ),
      ).toThrow(/must not carry sourceSnapshotIds/);

      expect(() =>
        store.recordDomainAssessment(
          operatorAssessmentRecord({
            sourceRefs: [
              {
                sourceId: OPERATOR_INPUT_ORIGIN,
                sourceName: 'operator',
                role: 'PRIMARY_EVIDENCE_FEED',
                qualification: 'QUALIFIED',
                snapshotId: 'fake-snapshot',
                snapshotRetrievedAt: T0,
                artifactSha256: null,
                sourceFirstSeen: null,
                sourceLastSeen: null,
                lineageState: 'UNKNOWN',
              },
            ],
          }),
        ),
      ).toThrow(/must not carry sourceRefs/);

      expect(() =>
        store.recordDomainAssessment(
          operatorAssessmentRecord({
            sourceIds: [OPERATOR_INPUT_ORIGIN, 'DESS-SRC-003'],
          }),
        ),
      ).toThrow(/must be the only source identity/);

      expect(() =>
        store.recordDomainAssessment(operatorAssessmentRecord({ lineageState: 'INDEPENDENT' })),
      ).toThrow(/require lineageState UNKNOWN/);
    } finally {
      store.close();
    }
  });
});

/* ------------------------------------------------------------------ */
/* H. MaxMind separation                                               */
/* ------------------------------------------------------------------ */

describe('Phase 6F — MaxMind ASN separation', () => {
  it('defaults to data/maxmind/GeoLite2-ASN.mmdb outside the source tree', () => {
    const engine = new DnsIntel();
    try {
      expect(engine.asnDatabasePath).toMatch(/data[/\\]maxmind[/\\]GeoLite2-ASN\.mmdb$/);
      expect(engine.asnDatabasePath).not.toMatch(/src[/\\]core[/\\]data/);
    } finally {
      engine.close();
    }
  });

  it('keeps MMDB files out of the build-asset copier and the tracked seed', () => {
    const copyAssets = readFileSync(join(process.cwd(), 'scripts', 'copy-assets.ts'), 'utf8');
    expect(copyAssets).not.toContain("'.mmdb'");
    expect(copyAssets).not.toContain('".mmdb"');

    const seed = readFileSync(DEFAULT_SEED_PATH, 'utf8');
    expect(seed).not.toMatch(/MaxMind|GeoLite2/i);
    expect(seed.trim().split(/\r?\n/).filter((line: string) => {
      const trimmed = line.trim();
      return trimmed.length > 0 && !trimmed.startsWith('#');
    })).toEqual([]);
  });
});
