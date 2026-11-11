/**
 * [DESS] normalizer test suite (Phase 5A).
 *
 * Sections per the phase directive: A basic syntax, B local-part
 * normalization, C domain normalization (IDNA + PSL), D security, E
 * regression (LocalStore compatibility). Deterministic, pure CPU, no
 * network.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { normalizeEmail } from '../src/core/engine/normalizer';
import { LocalStore } from '../src/core/db/local-store';
import { cleanupTempDir, makeTempDir } from './helpers';

let tempDir = '';

beforeEach(() => {
  tempDir = makeTempDir('dess-normalizer-');
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

describe('A. Basic syntax', () => {
  it('accepts a valid ordinary email with all fields populated', () => {
    const result = normalizeEmail('first.last@example.com');
    expect(result.isValid).toBe(true);
    expect(result.errorCode).toBeNull();
    expect(result.normalizedEmail).toBe('first.last@example.com');
    expect(result.localPart).toBe('first.last');
    expect(result.domain).toBe('example.com');
    expect(result.rootDomain).toBe('example.com');
    expect(result.containsPunycodeLabel).toBe(false);
    expect(result.message).toBeTruthy();
  });

  it('rejects empty and whitespace-only input', () => {
    expect(normalizeEmail('').errorCode).toBe('EMPTY_INPUT');
    expect(normalizeEmail('   ').errorCode).toBe('EMPTY_INPUT');
  });

  it('rejects input without an @ separator', () => {
    expect(normalizeEmail('plainaddress').errorCode).toBe('MISSING_AT');
    expect(normalizeEmail('a.b.c.example.com').errorCode).toBe('MISSING_AT');
  });

  it('rejects multiple @ separators', () => {
    expect(normalizeEmail('a@@b.com').errorCode).toBe('MULTIPLE_AT');
    expect(normalizeEmail('a@b@c.com').errorCode).toBe('MULTIPLE_AT');
  });

  it('trims surrounding whitespace before processing', () => {
    const result = normalizeEmail('  first.last@example.com  ');
    expect(result.isValid).toBe(true);
    expect(result.normalizedEmail).toBe('first.last@example.com');
  });

  it('enforces the 254-character maximum', () => {
    // 63-char local + '@' + 190-char domain = exactly 254.
    const boundary =
      'x'.repeat(63) + '@' + 'a'.repeat(63) + '.' + 'b'.repeat(63) + '.' + 'c'.repeat(62);
    expect(boundary.length).toBe(254);
    expect(normalizeEmail(boundary).isValid).toBe(true);
    expect(normalizeEmail(boundary + 'x').errorCode).toBe('TOO_LONG');
    expect(normalizeEmail('y'.repeat(253) + '@example.com').errorCode).toBe('TOO_LONG');
  });

  it('rejects malformed local-parts (unsupported characters)', () => {
    expect(normalizeEmail('a(b)c@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('"quoted"@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('a b@example.com').errorCode).toBe('INVALID_LOCAL_PART');
  });
});

describe('B. Local-part normalization', () => {
  it('strips +tag subaddressing', () => {
    const result = normalizeEmail('user.name+promo@example.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('user.name');
    expect(result.normalizedEmail).toBe('user.name@example.com');
  });

  it('strips everything after the FIRST + sign', () => {
    const result = normalizeEmail('a+b+c@example.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('a');
  });

  it('rejects a local part that is only a +tag', () => {
    expect(normalizeEmail('+tag@example.com').errorCode).toBe('EMPTY_LOCAL_PART');
  });

  it('removes dots from Gmail local parts', () => {
    const result = normalizeEmail('a.l.i.c.e@gmail.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('alice');
    expect(result.normalizedEmail).toBe('alice@gmail.com');
  });

  it('removes dots and tags together for Googlemail', () => {
    const result = normalizeEmail('jane.doe+news@googlemail.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('janedoe');
    expect(result.normalizedEmail).toBe('janedoe@googlemail.com');
  });

  it('lowercases before the Gmail-family check', () => {
    const result = normalizeEmail('A.B@GMAIL.COM');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('ab');
    expect(result.normalizedEmail).toBe('ab@gmail.com');
  });

  it('keeps dots for non-Gmail domains', () => {
    const result = normalizeEmail('a.b@outlook.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('a.b');
    expect(result.normalizedEmail).toBe('a.b@outlook.com');
  });

  it('does not treat Gmail SUBDOMAINS as Gmail', () => {
    const result = normalizeEmail('a.b@mail.gmail.com');
    expect(result.isValid).toBe(true);
    expect(result.localPart).toBe('a.b');
    expect(result.domain).toBe('mail.gmail.com');
  });

  it('rejects consecutive dots even for Gmail (validation precedes normalization)', () => {
    expect(normalizeEmail('a..b@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('a..b@gmail.com').errorCode).toBe('INVALID_LOCAL_PART');
  });

  it('rejects leading and trailing dots', () => {
    expect(normalizeEmail('.a@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('a.@example.com').errorCode).toBe('INVALID_LOCAL_PART');
  });

  it('enforces the 64-character local-part limit', () => {
    expect(normalizeEmail('a'.repeat(64) + '@example.com').isValid).toBe(true);
    expect(normalizeEmail('a'.repeat(65) + '@example.com').errorCode).toBe('LOCAL_PART_TOO_LONG');
  });
});

describe('C. Domain normalization', () => {
  it('normalizes domain casing', () => {
    const result = normalizeEmail('user@EXAMPLE.COM');
    expect(result.isValid).toBe(true);
    expect(result.domain).toBe('example.com');
    expect(result.rootDomain).toBe('example.com');
  });

  it('extracts the registrable root from subdomains', () => {
    const result = normalizeEmail('user@mail.example.com');
    expect(result.domain).toBe('mail.example.com');
    expect(result.rootDomain).toBe('example.com');
  });

  it('handles multi-level public suffixes (co.uk)', () => {
    const result = normalizeEmail('user@mail.example.co.uk');
    expect(result.domain).toBe('mail.example.co.uk');
    expect(result.rootDomain).toBe('example.co.uk');
  });

  it('matches the blueprint root-domain example', () => {
    expect(normalizeEmail('a@sub.temp.co.uk').rootDomain).toBe('temp.co.uk');
  });

  it('rejects invalid domain labels (underscore, hyphen edges)', () => {
    expect(normalizeEmail('user@bad_label.com').errorCode).toBe('INVALID_DOMAIN');
    expect(normalizeEmail('user@-lead.com').errorCode).toBe('INVALID_DOMAIN');
    expect(normalizeEmail('user@trail-.com').errorCode).toBe('INVALID_DOMAIN');
  });

  it('rejects invalid domain structures (empty labels, trailing dot)', () => {
    expect(normalizeEmail('user@b..com').errorCode).toBe('INVALID_DOMAIN');
    expect(normalizeEmail('user@.abc.com').errorCode).toBe('INVALID_DOMAIN');
    expect(normalizeEmail('user@example.com.').errorCode).toBe('INVALID_DOMAIN');
  });

  it('rejects single-label domains and bare TLDs (no registrable domain)', () => {
    expect(normalizeEmail('user@localhost').errorCode).toBe('NO_REGISTRABLE_DOMAIN');
    expect(normalizeEmail('user@com').errorCode).toBe('NO_REGISTRABLE_DOMAIN');
  });

  it('rejects overlong addresses through the 254-char gate', () => {
    // 4×63-char labels = 255-char domain; the total email exceeds 254, so
    // the email-level cap fires first (DOMAIN_TOO_LONG remains a defensive,
    // structurally unreachable check — documented in the module).
    const overlong = 'user@' + 'a'.repeat(63) + '.' + 'b'.repeat(63) + '.' + 'c'.repeat(63) + '.' + 'd'.repeat(63);
    expect(normalizeEmail(overlong).errorCode).toBe('TOO_LONG');
  });

  it('rejects malformed punycode', () => {
    expect(normalizeEmail('user@xn--').errorCode).toBe('MALFORMED_PUNYCODE');
    expect(normalizeEmail('user@xn--zzzzzzzzzzzzzz').errorCode).toBe('MALFORMED_PUNYCODE');
  });

  it('accepts a valid internationalized domain and flags the punycode label', () => {
    const result = normalizeEmail('user@münchen.de');
    expect(result.isValid).toBe(true);
    expect(result.domain).toBe('xn--mnchen-3ya.de');
    expect(result.rootDomain).toBe('xn--mnchen-3ya.de');
    expect(result.containsPunycodeLabel).toBe(true);
    expect(result.errorCode).toBeNull();
  });

  it('handles uppercase Unicode domains via IDNA', () => {
    const result = normalizeEmail('user@MÜNCHEN.DE');
    expect(result.isValid).toBe(true);
    expect(result.domain).toBe('xn--mnchen-3ya.de');
    expect(result.containsPunycodeLabel).toBe(true);
  });

  it('accepts pre-encoded punycode input as a valid IDN', () => {
    const result = normalizeEmail('user@xn--mnchen-3ya.de');
    expect(result.isValid).toBe(true);
    expect(result.domain).toBe('xn--mnchen-3ya.de');
    expect(result.containsPunycodeLabel).toBe(true);
  });

  it('reports containsPunycodeLabel=false for pure-ASCII domains', () => {
    const result = normalizeEmail('user@example.com');
    expect(result.containsPunycodeLabel).toBe(false);
  });
});

describe('D. Security', () => {
  it('rejects embedded whitespace injection in local part and domain', () => {
    expect(normalizeEmail('us er@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('user@exa mple.com').errorCode).toBe('INVALID_DOMAIN');
  });

  it('rejects newline/header injection', () => {
    expect(normalizeEmail('user\n@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    // The smuggled header carries a second address, so the exactly-one-@
    // rule rejects it before domain validation ever runs — either way it
    // is a hard reject with no normalized output:
    const headerInjection = normalizeEmail('user@example.com\nBcc: victim@evil.com');
    expect(headerInjection.isValid).toBe(false);
    expect(headerInjection.errorCode).toBe('MULTIPLE_AT');
  });

  it('rejects control characters', () => {
    expect(normalizeEmail('us\x00er@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('user@example\x01.com').errorCode).toBe('INVALID_DOMAIN');
    expect(normalizeEmail('us\tter@example.com').errorCode).toBe('INVALID_LOCAL_PART');
  });

  it('rejects Unicode in the local part (atext only)', () => {
    expect(normalizeEmail('üser@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('us\u200Ber@example.com').errorCode).toBe('INVALID_LOCAL_PART');
    expect(normalizeEmail('\u202Euser@example.com').errorCode).toBe('INVALID_LOCAL_PART');
  });

  it('rejects bracketed IP literals', () => {
    expect(normalizeEmail('user@[192.0.2.1]').errorCode).toBe('INVALID_DOMAIN');
  });

  it('rejects bare IP-literal domains (no registrable domain)', () => {
    expect(normalizeEmail('user@192.0.2.1').errorCode).toBe('NO_REGISTRABLE_DOMAIN');
  });

  it('rejects non-string input types', () => {
    for (const bad of [null, undefined, 42, {}, [], true]) {
      const result = normalizeEmail(bad as unknown);
      expect(result.isValid).toBe(false);
      expect(result.errorCode).toBe('INVALID_INPUT_TYPE');
      expect(result.normalizedEmail).toBeNull();
    }
  });

  it('rejects a bare @ and half-addresses', () => {
    expect(normalizeEmail('@').errorCode).toBe('EMPTY_LOCAL_PART');
    expect(normalizeEmail('@example.com').errorCode).toBe('EMPTY_LOCAL_PART');
    expect(normalizeEmail('user@').errorCode).toBe('EMPTY_DOMAIN');
  });

  it('always returns the complete result shape on failure', () => {
    const result = normalizeEmail('nope');
    expect(result).toEqual({
      isValid: false,
      normalizedEmail: null,
      localPart: null,
      domain: null,
      rootDomain: null,
      errorCode: 'MISSING_AT',
      message: expect.any(String),
      containsPunycodeLabel: false,
    });
  });
});

describe('E. Regression — normalizer ↔ LocalStore compatibility', () => {
  it('produces domains that satisfy LocalStore domain validation', () => {
    const store = new LocalStore({
      databasePath: join(tempDir, 'dess.sqlite'),
      autoSeedIfEmpty: false,
    });
    const samples = [
      'User.Name+tag@Sub.Example.COM',
      'a@sub.temp.co.uk',
      'a.l.i.c.e@gmail.com',
      'user@münchen.de',
    ];
    for (const email of samples) {
      const result = normalizeEmail(email);
      expect(result.isValid).toBe(true);
      expect(() => store.addBlockedDomain(result.domain as string, 'manual')).not.toThrow();
      expect(() => store.addAllowedDomain(result.rootDomain as string)).not.toThrow();
    }
    // LocalStore matching is exact — no subdomain inheritance — so the
    // blocked entry is the normalized FULL domain, never its root:
    expect(store.isBlockedDomain('sub.example.com')).toBe(true);
    expect(store.isBlockedDomain('sub.temp.co.uk')).toBe(true);
    expect(store.isBlockedDomain('xn--mnchen-3ya.de')).toBe(true);
    // The gmail.com sample normalizes to the same string for both the
    // blocked domain and the allowed root — LocalStore accepts that and
    // exposes it as allowOverridesBlock:
    expect(store.checkDomain('gmail.com').allowOverridesBlock).toBe(true);
    expect(store.isAllowedDomain('temp.co.uk')).toBe(true);
    store.close();
  });

  it('feeds a full normalize → block → audit round trip', () => {
    const store = new LocalStore({
      databasePath: join(tempDir, 'dess.sqlite'),
      autoSeedIfEmpty: false,
    });
    const result = normalizeEmail('Attacker+probe@Sub.BurnerMail.Example');
    expect(result.isValid).toBe(true);
    store.addBlockedDomain(result.domain as string, 'manual');
    const id = store.recordVerification({
      normalizedEmail: result.normalizedEmail as string,
      rootDomain: result.rootDomain as string,
      isValid: false,
      riskScore: 70,
      blockReason: 'blocked_domain',
    });
    expect(Number.isInteger(id)).toBe(true);
    // Exact-match semantics: the verdict fires on the blocked full domain…
    expect(store.checkDomain(result.domain as string).blocked).toBe(true);
    // …while the registrable root itself was never blocked:
    expect(store.checkDomain(result.rootDomain as string).blocked).toBe(false);
    store.close();
  });
});
