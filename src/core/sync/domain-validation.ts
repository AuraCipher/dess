/**
 * [DESS] sync/domain-validation.ts — source-entry hostname validation and
 * canonicalization for the intelligence ingestion subsystem (Phase 6B).
 *
 * CRITICAL FALSE-POSITIVE PROTECTION (directive §6): source entries are
 * canonicalized WITHOUT any widening. The exact source-listed hostname is
 * preserved as the canonical hostname; the PSL registrable domain is computed
 * SEPARATELY (for provenance only); the record kind distinguishes exact-host
 * records from root-domain records. Matching semantics downstream are EXACT
 * canonical hostname only — no parent/child/sibling inheritance, no wildcard
 * matching, and no entry is ever broadened beyond what the publisher listed.
 *
 * Conventions mirror `src/core/engine/normalizer.ts` exactly (the storage
 * conventions of this project): trim → lowercase → Node's native IDNA utility
 * (`url.domainToASCII`; '' = failure) → structural RFC label/length rules →
 * registrable domain via tldts' bundled Public Suffix List with DEFAULT
 * options (no self-implemented PSL). Rejections: empty/whitespace entries,
 * invalid structure, malformed punycode, IP literals (where the source expects
 * email domains), public suffixes/single labels without a registrable domain,
 * wildcard patterns, over-length hostnames. Pure CPU: no network, no database.
 */

import { domainToASCII } from 'node:url';
import { isIP } from 'node:net';
import { parse as parseHostname } from 'tldts';
import type { SourceEntryKind } from '../db/local-store';

export type HostnameValidationErrorCode =
  | 'EMPTY_ENTRY'
  | 'TOO_LONG'
  | 'INVALID_FORMAT'
  | 'MALFORMED_PUNYCODE'
  | 'IP_LITERAL'
  | 'NO_REGISTRABLE_DOMAIN'
  | 'WILDCARD_NOT_SUPPORTED';

export interface ValidatedSourceHostname {
  readonly valid: true;
  /** Canonical normalized hostname — the EXACT source-listed entry, normalized (never widened). */
  readonly canonicalHostname: string;
  /** PSL registrable domain, recorded separately for provenance (never used to broaden). */
  readonly registrableDomain: string;
  /** root_domain iff canonical === registrable, else exact_host. */
  readonly entryKind: SourceEntryKind;
}

export interface InvalidSourceHostname {
  readonly valid: false;
  readonly errorCode: HostnameValidationErrorCode;
  readonly message: string;
}

export type HostnameValidationResult = ValidatedSourceHostname | InvalidSourceHostname;

/** RFC 1035-style FQDN limit used by the storage layer and normalizer. */
const MAX_HOSTNAME_LENGTH = 253;
/** Punycode label prefix (RFC 3492). */
const PUNYCODE_PREFIX = 'xn--';
/** Label pattern (lowercase ASCII) — identical to the normalizer/storage rules. */
const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function invalid(errorCode: HostnameValidationErrorCode, message: string): InvalidSourceHostname {
  return { valid: false, errorCode, message };
}

/**
 * Validates one source-listed domain entry and returns its canonical form.
 * Deterministic and synchronous; never throws, never touches the network or
 * the database. The returned `canonicalHostname` is the publisher's exact
 * entry — normalized, never broadened, never collapsed.
 */
export function validateSourceHostname(input: unknown): HostnameValidationResult {
  if (typeof input !== 'string') {
    return invalid('INVALID_FORMAT', 'Source entry must be a string.');
  }

  // Normalizer order: trim → lowercase (IDNA lowercases as well; both are
  // applied for parity with normalizeEmail).
  const trimmed = input.trim().toLowerCase();
  if (trimmed.length === 0) {
    return invalid('EMPTY_ENTRY', 'Source entry must not be empty or whitespace-only.');
  }

  // Wildcard patterns are rejected before anything else — DESS never widens
  // a source entry, and the publishers' actual formats never contain them.
  if (trimmed.includes('*')) {
    return invalid('WILDCARD_NOT_SUPPORTED', `Wildcard entry "${trimmed}" is not supported.`);
  }

  // Node's native IDNA utility (same convention as the normalizer): returns
  // '' for malformed punycode and forbidden code points.
  const ascii = domainToASCII(trimmed);
  if (ascii.length === 0) {
    return trimmed.includes(PUNYCODE_PREFIX)
      ? invalid('MALFORMED_PUNYCODE', `Entry "${trimmed}" contains undecodable punycode.`)
      : invalid('INVALID_FORMAT', `Entry "${trimmed}" is not a valid domain.`);
  }
  if (ascii.length > MAX_HOSTNAME_LENGTH) {
    return invalid('TOO_LONG', `Entry exceeds the ${MAX_HOSTNAME_LENGTH}-character hostname limit.`);
  }
  // IDNA is intentionally lenient, so structural rules are enforced on the
  // ASCII form (identical to the normalizer).
  if (!ascii.split('.').every((label) => DOMAIN_LABEL_PATTERN.test(label))) {
    return invalid('INVALID_FORMAT', `Entry "${ascii}" has invalid labels or structure.`);
  }

  // IP literals are not email domains — rejected wherever a source expects
  // domain names (the source formats never list IPs; their presence signals
  // pollution, not evidence).
  if (isIP(ascii) !== 0) {
    return invalid('IP_LITERAL', `Entry "${ascii}" is an IP literal, not an email domain.`);
  }

  // Registrable domain via tldts' bundled PSL with DEFAULT options — the
  // exact convention of the normalizer (mail.example.co.uk → example.co.uk).
  const registrableDomain = parseHostname(ascii).domain ?? null;
  if (registrableDomain === null) {
    return invalid(
      'NO_REGISTRABLE_DOMAIN',
      `Entry "${ascii}" does not produce a registrable domain (public suffix, single label or bare TLD).`,
    );
  }

  return {
    valid: true,
    canonicalHostname: ascii,
    registrableDomain,
    entryKind: ascii === registrableDomain ? 'root_domain' : 'exact_host',
  };
}
