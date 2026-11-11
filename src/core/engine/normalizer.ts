/**
 * [DESS] normalizer.ts — Stage 1 of the six-stage pipeline (blueprint §5 item
 * 12, EX-09): deterministic, synchronous email syntax validation and
 * normalization.
 *
 * Phase 5A behavior:
 *   - accepts unknown input safely (typed `unknown`); rejects non-strings,
 *     empties, and everything that fails the rules below with a stable
 *     machine-readable `errorCode` plus a human-readable message;
 *   - blueprint processing order: trim whitespace → lowercase → enforce the
 *     254-character cap → require exactly one '@';
 *   - local part: strict RFC dot-atom (atext + separating dots, no leading /
 *     trailing / consecutive dots, ≤ 64 chars per RFC 5321); quoted strings
 *     are intentionally unsupported (documented limitation);
 *   - +tag subaddressing removed from the FIRST '+' onward
 *     (alice+promo@domain.com → alice@domain.com);
 *   - dot removal ONLY for the exact gmail.com / googlemail.com domains
 *     (blueprint GMAIL_DOMAINS, §5 item 10) — subdomains of Gmail are NOT
 *     treated as Gmail;
 *   - domains: lowercased and converted with Node's native IDNA utility
 *     (`url.domainToASCII`). VALID internationalized domains are accepted
 *     and flagged (`containsPunycodeLabel`) — the blueprint's blanket xn--
 *     rejection is superseded by the Phase 5A directive; suspected-homograph
 *     policy is an OPEN decision (OD-20), so no confusable detection is
 *     claimed. Malformed punycode (undecodable → IDNA failure) is rejected;
 *   - domain structure: ≤ 253 chars, ≥ 2 labels, RFC-style label pattern
 *     (structurally identical to the storage-layer rules in local-store.ts;
 *     a regression test proves normalizer output satisfies LocalStore);
 *   - root domain: tldts' bundled Public Suffix List — no self-implemented
 *     PSL; e.g. mail.example.co.uk → example.co.uk. Domains that do not
 *     produce a registrable domain (localhost, bare TLDs, IP literals) are
 *     rejected;
 *   - pure CPU: no DNS, HTTP, SMTP, or database dependencies.
 */

import { domainToASCII } from 'node:url';
import { parse as parseHostname } from 'tldts';

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Stable machine-readable rejection reason (pipeline-safe). */
export type NormalizationErrorCode =
  | 'INVALID_INPUT_TYPE'
  | 'EMPTY_INPUT'
  | 'TOO_LONG'
  | 'MISSING_AT'
  | 'MULTIPLE_AT'
  | 'EMPTY_LOCAL_PART'
  | 'LOCAL_PART_TOO_LONG'
  | 'INVALID_LOCAL_PART'
  | 'EMPTY_DOMAIN'
  | 'DOMAIN_TOO_LONG'
  | 'INVALID_DOMAIN'
  | 'MALFORMED_PUNYCODE'
  | 'NO_REGISTRABLE_DOMAIN';

/** Structured Stage-1 result. Normalized fields are null when invalid. */
export interface NormalizedEmail {
  isValid: boolean;
  normalizedEmail: string | null;
  localPart: string | null;
  /** Full ASCII domain (punycode when internationalized). */
  domain: string | null;
  /** PSL registrable domain, e.g. mail.example.co.uk → example.co.uk. */
  rootDomain: string | null;
  errorCode: NormalizationErrorCode | null;
  message: string;
  /**
   * The domain contains at least one valid punycode (xn--) label — i.e. a
   * real internationalized domain. Valid IDNs are accepted (Phase 5A
   * directive); comprehensive homograph/confusable detection is NOT
   * implemented (open policy: OD-20), so consumers receive this flag
   * instead of silent protection.
   */
  containsPunycodeLabel: boolean;
}

/* ------------------------------------------------------------------ */
/* Rules & constants                                                   */
/* ------------------------------------------------------------------ */

/** Blueprint EX-09: maximum email length (RFC-forwarded convention). */
const MAX_EMAIL_LENGTH = 254;
/** RFC 5321 dot-atom local-part limit. */
const MAX_LOCAL_PART_LENGTH = 64;
/** RFC 1035-style FQDN limit used by the storage layer as well. */
const MAX_DOMAIN_LENGTH = 253;
/** Blueprint §5 item 10: dot-removal applies to exactly these domains. */
const GMAIL_DOMAINS: ReadonlySet<string> = new Set(['gmail.com', 'googlemail.com']);
/** Punycode label prefix (RFC 3492). */
const PUNYCODE_PREFIX = 'xn--';
/** RFC 5322 atext — dot-atom constituents between dots. */
const ATEXT_PATTERN = /^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~]+$/;
/** Label pattern (lowercase ASCII) — matches the storage-layer rules. */
const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/* ------------------------------------------------------------------ */
/* Small, independently testable steps                                 */
/* ------------------------------------------------------------------ */

function failure(code: NormalizationErrorCode, message: string): NormalizedEmail {
  return {
    isValid: false,
    normalizedEmail: null,
    localPart: null,
    domain: null,
    rootDomain: null,
    errorCode: code,
    message,
    containsPunycodeLabel: false,
  };
}

/**
 * RFC 5322 dot-atom check without a monster regex: each dot-separated
 * segment must be non-empty atext; leading/trailing/consecutive dots are
 * rejected by construction (they create empty segments).
 */
function isDotAtom(localPart: string): boolean {
  if (localPart.length === 0 || localPart.length > MAX_LOCAL_PART_LENGTH) return false;
  return localPart.split('.').every((segment) => ATEXT_PATTERN.test(segment));
}

/** Removes +tag subaddressing from the first '+' onward. */
function stripPlusTag(localPart: string): string {
  const plusIndex = localPart.indexOf('+');
  return plusIndex === -1 ? localPart : localPart.slice(0, plusIndex);
}

/**
 * Structural ASCII-domain rules (RFC label/length form — the same label
 * pattern as the storage layer). Single-label hostnames pass here
 * deliberately: registrability (≥ 2 labels against the Public Suffix
 * List) is decided by tldts below, keeping the two rejection reasons
 * distinct — INVALID_DOMAIN for malformed structure, NO_REGISTRABLE_DOMAIN
 * for well-formed hostnames such as `localhost` or bare TLDs. tldts
 * returns no registrable domain for EVERY single-label input, so they can
 * never leak past this stage.
 */
function isStructuredDomain(asciiDomain: string): boolean {
  if (asciiDomain.length === 0 || asciiDomain.length > MAX_DOMAIN_LENGTH) return false;
  return asciiDomain.split('.').every((label) => DOMAIN_LABEL_PATTERN.test(label));
}

function containsPunycodeLabel(asciiDomain: string): boolean {
  return asciiDomain.split('.').some((label) => label.startsWith(PUNYCODE_PREFIX));
}

/** Registrable domain via tldts' bundled Public Suffix List, or null. */
function extractRootDomain(asciiDomain: string): string | null {
  return parseHostname(asciiDomain).domain ?? null;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

/**
 * Normalizes and validates an email address. Deterministic and synchronous;
 * never throws, never touches the network or the database.
 */
export function normalizeEmail(input: unknown): NormalizedEmail {
  if (typeof input !== 'string') {
    return failure('INVALID_INPUT_TYPE', 'Email must be a string.');
  }

  // Blueprint order: trim → lowercase → 254-char cap → single '@'.
  const trimmed = input.trim().toLowerCase();
  if (trimmed.length === 0) {
    return failure('EMPTY_INPUT', 'Email must not be empty.');
  }
  if (trimmed.length > MAX_EMAIL_LENGTH) {
    return failure('TOO_LONG', `Email exceeds the ${MAX_EMAIL_LENGTH}-character limit.`);
  }

  const atSignCount = (trimmed.match(/@/g) ?? []).length;
  if (atSignCount === 0) {
    return failure('MISSING_AT', 'Email must contain exactly one @ separator.');
  }
  if (atSignCount > 1) {
    return failure('MULTIPLE_AT', 'Email must contain exactly one @ separator.');
  }

  const separatorIndex = trimmed.indexOf('@');
  const rawLocal = trimmed.slice(0, separatorIndex);
  const rawDomain = trimmed.slice(separatorIndex + 1);

  if (rawLocal.length === 0) {
    return failure('EMPTY_LOCAL_PART', 'Local part is missing before the @.');
  }
  if (rawLocal.length > MAX_LOCAL_PART_LENGTH) {
    return failure('LOCAL_PART_TOO_LONG', `Local part exceeds the ${MAX_LOCAL_PART_LENGTH}-character RFC 5321 limit.`);
  }
  if (!isDotAtom(rawLocal)) {
    return failure('INVALID_LOCAL_PART', `Local part "${rawLocal}" is not a valid dot-atom (unsupported characters or misplaced dots).`);
  }

  if (rawDomain.length === 0) {
    return failure('EMPTY_DOMAIN', 'Domain part is missing after the @.');
  }

  // Node's native IDNA utility: lowercases and converts Unicode to
  // punycode; returns '' for domains it considers invalid (malformed
  // punycode, forbidden code points such as spaces/controls/brackets).
  const asciiDomain = domainToASCII(rawDomain);
  if (asciiDomain.length === 0) {
    return rawDomain.includes(PUNYCODE_PREFIX)
      ? failure('MALFORMED_PUNYCODE', `Domain "${rawDomain}" contains undecodable punycode.`)
      : failure('INVALID_DOMAIN', `Domain "${rawDomain}" is not a valid domain.`);
  }
  // Defensive cap (unreachable via the 254-char email gate in practice:
  // domain ≤ 252 whenever the email fits 254).
  if (asciiDomain.length > MAX_DOMAIN_LENGTH) {
    return failure('DOMAIN_TOO_LONG', `Domain exceeds the ${MAX_DOMAIN_LENGTH}-character limit.`);
  }
  // IDNA is intentionally lenient (e.g. underscores, empty labels pass
  // through), so structural rules are enforced here, on the ASCII form.
  if (!isStructuredDomain(asciiDomain)) {
    return failure('INVALID_DOMAIN', `Domain "${asciiDomain}" has invalid labels or structure.`);
  }

  const rootDomain = extractRootDomain(asciiDomain);
  if (rootDomain === null) {
    return failure('NO_REGISTRABLE_DOMAIN', `Domain "${asciiDomain}" does not produce a registrable domain.`);
  }

  // Normalization AFTER syntax validation, so malformed input is rejected
  // regardless of any Gmail-style equivalence.
  const untaggedLocal = stripPlusTag(rawLocal);
  if (untaggedLocal.length === 0) {
    return failure('EMPTY_LOCAL_PART', 'Local part is empty after removing +tag subaddressing.');
  }
  const finalLocal = GMAIL_DOMAINS.has(asciiDomain) ? untaggedLocal.replace(/\./g, '') : untaggedLocal;
  // Defensive invariant guard (structurally unreachable for valid inputs).
  if (!isDotAtom(finalLocal)) {
    return failure('INVALID_LOCAL_PART', `Normalized local part "${finalLocal}" is invalid.`);
  }

  return {
    isValid: true,
    normalizedEmail: `${finalLocal}@${asciiDomain}`,
    localPart: finalLocal,
    domain: asciiDomain,
    rootDomain,
    errorCode: null,
    message: 'Valid email address.',
    containsPunycodeLabel: containsPunycodeLabel(asciiDomain),
  };
}
