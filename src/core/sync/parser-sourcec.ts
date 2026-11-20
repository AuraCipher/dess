/**
 * [DESS] sync/parser-sourcec.ts — parser for the disposable-email-domains
 * blocklist (`disposable_email_blocklist.conf`, canonical source `DESS-SRC-003`).
 *
 * FORMAT (verified 2026-11-17, manifest §3.3; hash-identical at
 * re-verification): strictly one domain per line — 2nd-level domains, with
 * 3rd-level entries where public-suffix cases require them (e.g.
 * `whtjddn.33mail.com`). The ACTUAL published format contains NO comment
 * lines and no per-domain metadata: there are NO source-provided timestamps,
 * and DESS never fabricates any.
 *
 * Line handling (deterministic, matching the real format):
 *   - blank/whitespace-only lines are skipped and COUNTED (blankLineCount);
 *   - every non-blank line becomes a parsing candidate in file order —
 *     including `#`-prefixed lines, which the importer rejects as invalid
 *     entries (the real format has no comment syntax, so a `#` line signals
 *     format drift rather than an ignorable comment);
 *   - within-artifact duplicates are handled by the importer after hostname
 *     canonicalization (first occurrence wins) — the parser preserves order
 *     and does not silently drop anything.
 *
 * DESIGN (directive §9): parsing is PURE and separate from network retrieval
 * and from hostname validation. Pure CPU: no network, no database.
 */

export const SOURCEC_PARSER_VERSION = 'sourcec-conf/1';

export interface SourceCParseSuccess {
  readonly ok: true;
  /** Non-blank lines, trimmed, in file order (comment-styled lines included — they are invalid ENTRIES, not comments). */
  readonly candidates: readonly string[];
  /** Blank/whitespace-only line count (skipped, never evidence). */
  readonly blankLineCount: number;
}

export interface SourceCParseFailure {
  readonly ok: false;
  readonly errorCode: 'EMPTY';
  readonly message: string;
}

export type SourceCParseResult = SourceCParseSuccess | SourceCParseFailure;

/** Parses one Source C text artifact. */
export function parseSourceCConf(raw: string): SourceCParseResult {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, errorCode: 'EMPTY', message: 'Source C artifact is empty (a wholly blank file is never a valid withdrawal).' };
  }

  // \r\n-safe splitting; a trailing newline yields no phantom candidate.
  const lines = raw.split(/\r?\n/);
  const candidates: string[] = [];
  let blankLineCount = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      blankLineCount += 1;
      continue;
    }
    candidates.push(trimmed);
  }

  if (candidates.length === 0) {
    return { ok: false, errorCode: 'EMPTY', message: 'Source C artifact holds no candidate entries (blank lines only).' };
  }
  return { ok: true, candidates, blankLineCount };
}
