/**
 * [DESS] Phase 6B test suite — controlled disposable-email intelligence
 * ingestion and provenance evidence ledger (DESS_DECISIONS.md §8.17).
 *
 * What this suite proves (directive §13):
 *   - source parsers are pure, strict about structure, RAW-unit preserving;
 *   - hostname canonicalization NEVER widens (exact host vs. registrable
 *     domain, no parent/child collapse, IDN via the project's utility);
 *   - the registry encodes lineage, supporting-only status and structurally
 *     impossible enforcement eligibility;
 *   - retrieval enforces HTTPS-only, bounded size/deadline, same-host
 *     redirects, content-type checks and exactly one attempt;
 *   - imports are atomic: hash + raw generation timestamp recorded, dry-run
 *     persists nothing, invalid feeds never replace last-good evidence,
 *     transaction failure rolls back completely, one source's failure never
 *     touches another's last-good snapshot;
 *   - freshness is feed freshness (72 h boundary), DEGRADED retains last-good,
 *     and is distinct from source per-domain timestamps;
 *   - withdrawal marks absent without deleting history; reappearance creates a
 *     new observation version; state survives restart and is visible across
 *     store instances;
 *   - imported evidence never changes enforcement tables or verification
 *     outcomes, and CONFIRMED_DISPOSABLE remains unreachable.
 *
 * Fully offline: network retrieval is exercised through the injectable HTTP
 * seam with fixture streams. No test touches the real network.
 */
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { LocalStore } from '../src/core/db/local-store';
import { EmailShield } from '../src/core/index';
import { validateSourceHostname } from '../src/core/sync/domain-validation';
import { INTEL_IMPORTER_VERSION, runIntelSourceImport } from '../src/core/sync/importer';
import { FAKEFILTER_PARSER_VERSION, parseFakeFilterV2 } from '../src/core/sync/parser-fakefilter';
import { SOURCEC_PARSER_VERSION, parseSourceCConf } from '../src/core/sync/parser-sourcec';
import {
  retrieveArtifact,
  type HttpExecutor,
  type HttpStreamResponse,
  type RetrievalPolicy,
} from '../src/core/sync/retrieval';
import {
  FAKEFILTER_SOURCE_ID,
  INTELLIGENCE_SOURCES,
  SOURCEC_SOURCE_ID,
  describeIndependenceFor,
  getEnforcementEligibleSources,
  getIntelligenceSource,
  listIntelligenceSourceIds,
} from '../src/core/sync/source-registry';
import type { IntelSourceId } from '../src/core/sync/types';
import { importSelectedSources, parseIntelCliArgs } from '../scripts/sync-intelligence';
import { cleanupTempDir, inspectDatabase, makeTempDir } from './helpers';

/* ------------------------------------------------------------------ */
/* Fixtures and helpers                                                */
/* ------------------------------------------------------------------ */

const T0 = 1_790_000_000_000; // fixed DESS clock (ms) for deterministic assertions
const FF_T = 1_760_000_000; // FakeFilter generation time (RAW epoch seconds)
const HOUR = 60 * 60 * 1000;

interface HostFixture {
  readonly firstseen?: number;
  readonly lastseen?: number;
}

interface DomainFixture {
  readonly providers?: readonly string[];
  readonly hosts: Readonly<Record<string, HostFixture>>;
}

function fakeFilterJson(domains: Readonly<Record<string, DomainFixture>>, t: number = FF_T): string {
  const payload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(domains)) {
    const hosts: Record<string, unknown> = {};
    for (const [host, times] of Object.entries(value.hosts)) {
      const entry: Record<string, unknown> = {};
      if (times.firstseen !== undefined) entry.firstseen = times.firstseen;
      if (times.lastseen !== undefined) entry.lastseen = times.lastseen;
      hosts[host] = entry;
    }
    payload[key] = { providers: value.providers ?? ['temp-mail.io'], hosts };
  }
  return JSON.stringify({ version: 2, t, domains: payload });
}

/** One root domain with one host of the same name (ordinary FakeFilter shape). */
function rootDomain(domain: string, firstseen = 1_700_000_000, lastseen = 1_760_000_000): DomainFixture {
  return { hosts: { [domain]: { firstseen, lastseen } } };
}

function sourceCText(entries: readonly string[], trailingNewline = true): string {
  return entries.join('\n') + (trailingNewline ? '\n' : '');
}

function sha256(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

let tempDir = '';
const openStores: LocalStore[] = [];

beforeEach(() => {
  tempDir = makeTempDir('dess-intel-');
  openStores.length = 0;
});

afterEach(() => {
  for (const store of openStores) {
    try {
      store.close();
    } catch {
      /* already closed */
    }
  }
  cleanupTempDir(tempDir);
});

function dbPath(name = 'dess.sqlite'): string {
  return join(tempDir, name);
}

function openStore(path = dbPath()): LocalStore {
  const store = new LocalStore({ databasePath: path });
  openStores.push(store);
  return store;
}

function writeFixture(name: string, content: string): string {
  const path = join(tempDir, name);
  writeFileSync(path, content);
  return path;
}

async function importFixture(
  store: LocalStore,
  sourceId: IntelSourceId,
  fixturePath: string,
  options: { nowMs?: number; dryRun?: boolean; maxBytes?: number } = {},
) {
  return runIntelSourceImport({
    sourceId,
    store,
    fixturePath,
    nowMs: options.nowMs ?? T0,
    dryRun: options.dryRun,
    retrieval: options.maxBytes === undefined ? undefined : { policy: { maxBytes: options.maxBytes } },
  });
}

/* ------------------------------------------------------------------ */
/* Controlled HTTP executor (offline seam)                             */
/* ------------------------------------------------------------------ */

interface FakeResponseOptions {
  readonly status?: number;
  readonly headers?: Record<string, string | string[]>;
  readonly body?: string | Buffer;
  readonly stall?: boolean;
  readonly chunks?: readonly Buffer[];
}

/**
 * Explicit response factory used by the retrieval tests. A stalled response is
 * settled only by abort(), which is exactly what the deadline branch does.
 */
function makeHttpResponse(options: FakeResponseOptions = {}): {
  response: Promise<HttpStreamResponse>;
  abort(): void;
} {
  const chunks = options.chunks ?? [options.body instanceof Buffer ? options.body : Buffer.from(options.body ?? '', 'utf8')];
  const stream = Readable.from(chunks);
  let rejectResponse: ((cause: unknown) => void) | null = null;
  const response = new Promise<HttpStreamResponse>((resolve, reject) => {
    rejectResponse = reject;
    if (options.stall === true) return;
    queueMicrotask(() => {
      resolve({
        statusCode: options.status ?? 200,
        headers: options.headers ?? { 'content-type': 'text/plain' },
        stream,
        destroy: () => stream.destroy(),
      });
    });
  });
  return {
    response,
    abort: () => {
      rejectResponse?.(new Error('aborted by retrieval'));
      stream.destroy();
    },
  };
}

function executorFrom(
  handler: (url: URL) => ReturnType<typeof makeHttpResponse>,
): { executor: HttpExecutor; urls: URL[] } {
  const urls: URL[] = [];
  const executor: HttpExecutor = (url) => {
    urls.push(url);
    return handler(url);
  };
  return { executor, urls };
}

function singleResponseExecutor(options: FakeResponseOptions): { executor: HttpExecutor; urls: URL[] } {
  return executorFrom(() => makeHttpResponse(options));
}

const TEST_POLICY: RetrievalPolicy = {
  timeoutMs: 2_000,
  maxBytes: 1024 * 1024,
  maxRedirects: 3,
};

/* ------------------------------------------------------------------ */
/* 1. Domain validation — exact hostnames, never widened               */
/* ------------------------------------------------------------------ */

describe('Phase 6B — source hostname canonicalization (§6)', () => {
  it('preserves an exact subdomain entry and records the registrable domain separately', () => {
    const result = validateSourceHostname('mail.Example.COM');
    expect(result.valid).toBe(true);
    if (!result.valid) return;
    expect(result.canonicalHostname).toBe('mail.example.com');
    expect(result.registrableDomain).toBe('example.com');
    expect(result.entryKind).toBe('exact_host');
    // No root collapse: the canonical value is still the listed host.
    expect(result.canonicalHostname).not.toBe(result.registrableDomain);
  });

  it('classifies a registrable-domain entry as root_domain', () => {
    const result = validateSourceHostname('example.com');
    expect(result.valid).toBe(true);
    if (!result.valid) return;
    expect(result.canonicalHostname).toBe('example.com');
    expect(result.registrableDomain).toBe('example.com');
    expect(result.entryKind).toBe('root_domain');
  });

  it('keeps public-suffix-aware subdomains exact (no sibling/parent inheritance)', () => {
    const result = validateSourceHostname('a.b.co.uk');
    expect(result.valid).toBe(true);
    if (!result.valid) return;
    expect(result.canonicalHostname).toBe('a.b.co.uk');
    expect(result.registrableDomain).toBe('b.co.uk');
    expect(result.entryKind).toBe('exact_host');
  });

  it('normalizes IDN entries to punycode through Node\'s native IDNA utility', () => {
    const result = validateSourceHostname('münchen.de');
    expect(result.valid).toBe(true);
    if (!result.valid) return;
    expect(result.canonicalHostname).toBe('xn--mnchen-3ya.de');
    expect(result.registrableDomain).toBe('xn--mnchen-3ya.de');
  });

  it('rejects empty and whitespace-only entries', () => {
    expect(validateSourceHostname('')).toMatchObject({ valid: false, errorCode: 'EMPTY_ENTRY' });
    expect(validateSourceHostname('   ')).toMatchObject({ valid: false, errorCode: 'EMPTY_ENTRY' });
    expect(validateSourceHostname(null)).toMatchObject({ valid: false, errorCode: 'INVALID_FORMAT' });
  });

  it('rejects wildcards instead of broadening them', () => {
    expect(validateSourceHostname('*.example.com')).toMatchObject({ valid: false, errorCode: 'WILDCARD_NOT_SUPPORTED' });
  });

  it('rejects IPv4 and IPv6 literals', () => {
    expect(validateSourceHostname('192.0.2.10')).toMatchObject({ valid: false, errorCode: 'IP_LITERAL' });
    expect(validateSourceHostname('2001:db8::1')).toMatchObject({ valid: false });
  });

  it('rejects bare public suffixes and single labels', () => {
    expect(validateSourceHostname('co.uk')).toMatchObject({ valid: false, errorCode: 'NO_REGISTRABLE_DOMAIN' });
    expect(validateSourceHostname('com')).toMatchObject({ valid: false, errorCode: 'NO_REGISTRABLE_DOMAIN' });
    expect(validateSourceHostname('localhost')).toMatchObject({ valid: false, errorCode: 'NO_REGISTRABLE_DOMAIN' });
  });

  it('rejects malformed punycode and structurally invalid labels', () => {
    expect(validateSourceHostname('xn--.example.com')).toMatchObject({ valid: false, errorCode: 'MALFORMED_PUNYCODE' });
    expect(validateSourceHostname('_dmarc.example.com')).toMatchObject({ valid: false });
    expect(validateSourceHostname('bad..example.com')).toMatchObject({ valid: false });
  });

  it('rejects over-length hostnames', () => {
    const tooLong = `${'a'.repeat(250)}.com`;
    expect(validateSourceHostname(tooLong)).toMatchObject({ valid: false, errorCode: 'TOO_LONG' });
  });
});

/* ------------------------------------------------------------------ */
/* 2. FakeFilter parser                                                */
/* ------------------------------------------------------------------ */

describe('Phase 6B — FakeFilter JSON v2 parser (§9)', () => {
  it('parses the dictionary format and preserves RAW epoch-second timestamps', () => {
    const raw = fakeFilterJson({
      'alpha.test': rootDomain('alpha.test', 1_700_000_001, 1_760_000_001),
      'mail.beta.test': { providers: ['generator.email'], hosts: { 'mail.beta.test': { firstseen: 1_700_000_002, lastseen: 1_760_000_002 } } },
    });
    const result = parseFakeFilterV2(raw);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.sourceGeneratedAtSeconds).toBe(FF_T);
    expect(result.entries).toHaveLength(2);
    expect(result.entries[0]).toMatchObject({
      host: 'alpha.test',
      firstSeen: 1_700_000_001,
      lastSeen: 1_760_000_001,
      defect: null,
    });
    expect(result.entries[1].providers).toEqual(['generator.email']);
  });

  it('rejects a version change instead of guessing the new schema', () => {
    const raw = JSON.stringify({ version: 3, t: FF_T, domains: {} });
    expect(parseFakeFilterV2(raw)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
  });

  it('rejects an invalid generation timestamp', () => {
    const raw = JSON.stringify({ version: 2, t: 1.5, domains: {} });
    expect(parseFakeFilterV2(raw)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
  });

  it('rejects a non-object domains section', () => {
    const raw = JSON.stringify({ version: 2, t: FF_T, domains: [] });
    expect(parseFakeFilterV2(raw)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
  });

  it('rejects empty or non-string provider attribution', () => {
    const empty = fakeFilterJson({ 'alpha.test': { providers: [], hosts: {} } });
    const bad = fakeFilterJson({ 'alpha.test': { providers: [''] as string[], hosts: {} } });
    expect(parseFakeFilterV2(empty)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
    expect(parseFakeFilterV2(bad)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
  });

  it('rejects a missing/non-object hosts section', () => {
    const raw = JSON.stringify({ version: 2, t: FF_T, domains: { 'alpha.test': { providers: ['p'] } } });
    expect(parseFakeFilterV2(raw)).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
  });

  it('marks missing timestamp pairs as per-entry defects (not a whole-artifact rejection)', () => {
    const raw = fakeFilterJson({
      'alpha.test': { hosts: { 'alpha.test': { firstseen: 1_700_000_000 } } },
      'beta.test': rootDomain('beta.test'),
    });
    const result = parseFakeFilterV2(raw);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.entries.find((entry) => entry.host === 'alpha.test')).toMatchObject({ defect: 'timestamps' });
    expect(result.entries.find((entry) => entry.host === 'beta.test')).toMatchObject({ defect: null });
  });

  it('marks lastseen < firstseen as a defect and records a structural warning', () => {
    const raw = fakeFilterJson({ 'alpha.test': { hosts: { 'alpha.test': { firstseen: 1_760_000_000, lastseen: 1_700_000_000 } } } });
    const result = parseFakeFilterV2(raw);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.entries[0].defect).toBe('timestamps');
    expect(result.structuralWarnings).toHaveLength(1);
  });

  it('rejects empty and non-JSON artifacts', () => {
    expect(parseFakeFilterV2('')).toMatchObject({ ok: false, errorCode: 'EMPTY' });
    expect(parseFakeFilterV2('{"version": 2, "t":')).toMatchObject({ ok: false, errorCode: 'NOT_JSON' });
  });

  it('accepts an empty domains object at parse level (importer rejects it as EMPTY_FEED)', () => {
    const result = parseFakeFilterV2(JSON.stringify({ version: 2, t: FF_T, domains: {} }));
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.entries).toHaveLength(0);
  });
});

/* ------------------------------------------------------------------ */
/* 3. Source C parser                                                  */
/* ------------------------------------------------------------------ */

describe('Phase 6B — Source C blocklist parser (§9)', () => {
  it('returns one trimmed candidate per non-blank line and counts blank lines', () => {
    const result = parseSourceCConf('  alpha.test \n\nbeta.test\n');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.candidates).toEqual(['alpha.test', 'beta.test']);
    expect(result.blankLineCount).toBe(2);
  });

  it('handles CRLF without emitting phantom entries', () => {
    const result = parseSourceCConf('alpha.test\r\nbeta.test\r\n');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.candidates).toEqual(['alpha.test', 'beta.test']);
  });

  it('treats #-prefixed lines as invalid ENTRIES, not comments (real format has none)', () => {
    const result = parseSourceCConf('# comment\nalpha.test\n');
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.candidates).toEqual(['# comment', 'alpha.test']);
  });

  it('rejects entirely blank artifacts (never a withdrawal of all domains)', () => {
    expect(parseSourceCConf('')).toMatchObject({ ok: false, errorCode: 'EMPTY' });
    expect(parseSourceCConf('\n \r\n\t\n')).toMatchObject({ ok: false, errorCode: 'EMPTY' });
  });
});

/* ------------------------------------------------------------------ */
/* 4. Registry, lineage and enforcement eligibility                    */
/* ------------------------------------------------------------------ */

describe('Phase 6B — typed source registry and lineage model (§4, §5)', () => {
  it('registers exactly the two pre-qualified sources under stable canonical IDs', () => {
    expect(listIntelligenceSourceIds()).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
    expect(Object.keys(INTELLIGENCE_SOURCES).sort()).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID].sort());
    expect(FAKEFILTER_SOURCE_ID).toBe('DESS-SRC-002');
    expect(SOURCEC_SOURCE_ID).toBe('DESS-SRC-003');
  });

  it('FakeFilter is primary/qualified; Source C is supporting-only', () => {
    expect(getIntelligenceSource(FAKEFILTER_SOURCE_ID)).toMatchObject({
      qualification: 'QUALIFIED',
      role: 'PRIMARY_EVIDENCE_FEED',
      license: { spdx: 'BSD-3-Clause' },
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
    });
    expect(getIntelligenceSource(SOURCEC_SOURCE_ID)).toMatchObject({
      qualification: 'SUPPORTING_ONLY',
      role: 'SUPPORTING_ONLY_FEED',
      license: { spdx: 'CC0-1.0' },
      classificationSupport: 'EVIDENCE_SUPPORT_ONLY',
    });
  });

  it('no source is enforcement-eligible and no configuration can add one', () => {
    expect(getEnforcementEligibleSources()).toEqual([]);
    for (const sourceId of listIntelligenceSourceIds()) {
      expect(getIntelligenceSource(sourceId).enforcementEligibility).toBe('INELIGIBLE');
    }
  });

  it('descriptors are deeply frozen (no runtime upgrade of a supporting source)', () => {
    expect(Object.isFrozen(INTELLIGENCE_SOURCES)).toBe(true);
    for (const sourceId of listIntelligenceSourceIds()) {
      const descriptor = getIntelligenceSource(sourceId);
      expect(Object.isFrozen(descriptor)).toBe(true);
      expect(Object.isFrozen(descriptor.license)).toBe(true);
      expect(Object.isFrozen(descriptor.lineage)).toBe(true);
      expect(Object.isFrozen(descriptor.independenceAssessments)).toBe(true);
    }
    expect(() => {
      (getIntelligenceSource(SOURCEC_SOURCE_ID) as unknown as { qualification: string }).qualification = 'QUALIFIED';
    }).toThrow();
    expect(getIntelligenceSource(SOURCEC_SOURCE_ID).qualification).toBe('SUPPORTING_ONLY');
  });

  it('records the verified martenson transfer as the canonical Source C identity (never a new source)', () => {
    const lineage = getIntelligenceSource(SOURCEC_SOURCE_ID).lineage.join(' ');
    expect(lineage).toContain('martenson');
    expect(lineage).toContain('repository transfer');
    expect(listIntelligenceSourceIds()).not.toContain('DESS-SRC-004');
  });

  it('measures C↔FakeFilter as POTENTIAL_CORRELATION, never independent corroboration', () => {
    expect(describeIndependenceFor(FAKEFILTER_SOURCE_ID, listIntelligenceSourceIds())).toBe('POTENTIAL_CORRELATION');
    expect(describeIndependenceFor(SOURCEC_SOURCE_ID, listIntelligenceSourceIds())).toBe('POTENTIAL_CORRELATION');
    expect(getIntelligenceSource(FAKEFILTER_SOURCE_ID).independenceAssessments[0]).toMatchObject({
      otherSourceId: SOURCEC_SOURCE_ID,
      state: 'POTENTIAL_CORRELATION',
    });
  });

  it('one feed alone yields UNKNOWN — feed count is never a confidence score', () => {
    expect(describeIndependenceFor(FAKEFILTER_SOURCE_ID, [FAKEFILTER_SOURCE_ID])).toBe('UNKNOWN');
    expect(describeIndependenceFor(SOURCEC_SOURCE_ID, [SOURCEC_SOURCE_ID])).toBe('UNKNOWN');
  });

  it('an unassessable pair degrades conservatively to UNKNOWN', () => {
    expect(describeIndependenceFor(FAKEFILTER_SOURCE_ID, [FAKEFILTER_SOURCE_ID, 'DESS-SRC-999'])).toBe('UNKNOWN');
    expect(describeIndependenceFor('DESS-SRC-999', [FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID])).toBe('UNKNOWN');
  });

  it('rejects unknown source IDs at lookup', () => {
    expect(() => getIntelligenceSource('DESS-SRC-001')).toThrow(/not a registered intelligence source/);
  });
});

/* ------------------------------------------------------------------ */
/* 5. Retrieval policy (offline HTTP seam)                             */
/* ------------------------------------------------------------------ */

describe('Phase 6B — bounded HTTPS retrieval policy (§9)', () => {
  const url = 'https://raw.githubusercontent.com/7c/fakefilter/main/json/data_version2.json';

  it('retrieves exact bytes and hashes them without parsing', async () => {
    const body = Buffer.from('{"version":2,"t":1760000000,"domains":{}}', 'utf8');
    const { executor } = singleResponseExecutor({ body, headers: { 'content-type': 'application/json' } });
    const artifact = await retrieveArtifact(url, TEST_POLICY, executor);
    expect(artifact.bytes.equals(body)).toBe(true);
    expect(artifact.sha256).toBe(sha256(body));
    expect(artifact.byteLength).toBe(body.length);
    expect(artifact.contentType).toBe('application/json');
    expect(artifact.redirectsFollowed).toBe(0);
  });

  it('rejects non-HTTPS URLs and malformed URLs', async () => {
    const { executor } = singleResponseExecutor({ body: 'x' });
    await expect(retrieveArtifact('http://example.com/x', TEST_POLICY, executor)).rejects.toMatchObject({
      code: 'UNSUPPORTED_SCHEME',
    });
    await expect(retrieveArtifact('not a url', TEST_POLICY, executor)).rejects.toMatchObject({
      code: 'UNSUPPORTED_SCHEME',
    });
  });

  it('rejects non-2xx statuses with exactly one attempt (no retries)', async () => {
    const { executor, urls } = singleResponseExecutor({ status: 503, body: 'busy' });
    await expect(retrieveArtifact(url, TEST_POLICY, executor)).rejects.toMatchObject({ code: 'HTTP_STATUS' });
    expect(urls).toHaveLength(1);
  });

  it('rejects HTML error pages by content type', async () => {
    const { executor } = singleResponseExecutor({ body: '<html>oops</html>', headers: { 'content-type': 'text/html; charset=utf-8' } });
    await expect(retrieveArtifact(url, TEST_POLICY, executor)).rejects.toMatchObject({ code: 'CONTENT_TYPE_REJECTED' });
  });

  it('accepts responses without a content-type header', async () => {
    const { executor } = singleResponseExecutor({ body: 'alpha.test\n', headers: {} });
    const artifact = await retrieveArtifact(url, TEST_POLICY, executor);
    expect(artifact.contentType).toBeNull();
  });

  it('destroys oversized transfers at the byte cap', async () => {
    const { executor } = singleResponseExecutor({ body: Buffer.alloc(64, 0x61) });
    await expect(
      retrieveArtifact(url, { ...TEST_POLICY, maxBytes: 16 }, executor),
    ).rejects.toMatchObject({ code: 'ARTIFACT_TOO_LARGE' });
  });

  it('enforces the overall deadline on a stalled response and aborts it', async () => {
    const { executor } = singleResponseExecutor({ stall: true });
    await expect(
      retrieveArtifact(url, { ...TEST_POLICY, timeoutMs: 20 }, executor),
    ).rejects.toMatchObject({ code: 'TIMEOUT' });
  });

  it('follows same-host HTTPS redirects', async () => {
    const { executor, urls } = executorFrom((current) => {
      if (current.pathname.endsWith('/redirected')) {
        return makeHttpResponse({ body: 'alpha.test\n' });
      }
      return makeHttpResponse({ status: 302, headers: { location: '/redirected' } });
    });
    const artifact = await retrieveArtifact(url, TEST_POLICY, executor);
    expect(artifact.redirectsFollowed).toBe(1);
    expect(artifact.finalUrl).toContain('/redirected');
    expect(urls).toHaveLength(2);
  });

  it('rejects redirects to a different host', async () => {
    const { executor, urls } = executorFrom(() =>
      makeHttpResponse({ status: 302, headers: { location: 'https://evil.example/payload' } }),
    );
    await expect(retrieveArtifact(url, TEST_POLICY, executor)).rejects.toMatchObject({ code: 'REDIRECT_POLICY' });
    expect(urls).toHaveLength(1);
  });

  it('rejects non-HTTPS redirect targets', async () => {
    const { executor } = executorFrom(() =>
      makeHttpResponse({ status: 302, headers: { location: 'http://raw.githubusercontent.com/x' } }),
    );
    await expect(retrieveArtifact(url, TEST_POLICY, executor)).rejects.toMatchObject({ code: 'REDIRECT_POLICY' });
  });

  it('rejects redirect chains beyond the configured hop limit', async () => {
    const { executor } = executorFrom(() =>
      makeHttpResponse({ status: 302, headers: { location: '/again' } }),
    );
    await expect(
      retrieveArtifact(url, { ...TEST_POLICY, maxRedirects: 1 }, executor),
    ).rejects.toMatchObject({ code: 'TOO_MANY_REDIRECTS' });
  });

  it('rejects invalid retrieval policy integers', async () => {
    const { executor } = singleResponseExecutor({ body: 'x' });
    await expect(
      retrieveArtifact(url, { ...TEST_POLICY, timeoutMs: 0 }, executor),
    ).rejects.toBeInstanceOf(TypeError);
  });
});

/* ------------------------------------------------------------------ */
/* 6. Atomic import, snapshot identity and failure handling            */
/* ------------------------------------------------------------------ */

describe('Phase 6B — atomic source snapshot import (§8)', () => {
  it('imports FakeFilter evidence with exact hash, byte count and RAW generation timestamp', async () => {
    const store = openStore();
    const raw = fakeFilterJson({
      'alpha.test': rootDomain('alpha.test', 1_700_000_001, 1_760_000_001),
      'mail.beta.test': { providers: ['generator.email'], hosts: { 'mail.beta.test': { firstseen: 1_700_000_002, lastseen: 1_760_000_002 } } },
    });
    const result = await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', raw));
    expect(result).toMatchObject({
      ok: true,
      status: 'imported',
      dryRun: false,
      errorCode: null,
    });
    expect(result.artifactSha256).toBe(sha256(raw));
    expect(result.artifactBytes).toBe(Buffer.byteLength(raw));
    expect(result.stats).toMatchObject({ parsedCount: 2, acceptedCount: 2, rejectedCount: 0, duplicateCount: 0, addedCount: 2, removedCount: 0 });

    const snapshot = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    expect(snapshot).not.toBeNull();
    expect(snapshot).toMatchObject({
      sourceId: FAKEFILTER_SOURCE_ID,
      retrievedAt: T0,
      validationState: 'validated',
      artifactSha256: sha256(raw),
      artifactBytes: Buffer.byteLength(raw),
      parsedCount: 2,
      acceptedCount: 2,
      sourceGeneratedAt: FF_T, // RAW seconds — never multiplied by 1000
      parserVersion: FAKEFILTER_PARSER_VERSION,
      importerVersion: INTEL_IMPORTER_VERSION,
      activated: true,
      diagnostics: null,
    });

    const mail = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID).find((row) => row.canonicalHostname === 'mail.beta.test');
    expect(mail).toMatchObject({
      registrableDomain: 'beta.test',
      entryKind: 'exact_host',
      sourceFirstSeen: 1_700_000_002,
      sourceLastSeen: 1_760_000_002,
      dessFirstObserved: T0,
      dessLastObserved: T0,
      lineageState: 'POTENTIAL_CORRELATION',
      presentInCurrent: true,
      providers: ['generator.email'],
    });
  });

  it('imports Source C without fabricating any per-domain timestamps', async () => {
    const store = openStore();
    const raw = sourceCText(['alpha.test', 'mail.beta.test', 'whtjddn.33mail.com']);
    const result = await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src.conf', raw));
    expect(result).toMatchObject({ ok: true, status: 'imported' });
    const snapshot = store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID);
    expect(snapshot).toMatchObject({ sourceGeneratedAt: null, parserVersion: SOURCEC_PARSER_VERSION });
    for (const row of store.getCurrentSourceEvidence(SOURCEC_SOURCE_ID)) {
      expect(row.sourceFirstSeen).toBeNull();
      expect(row.sourceLastSeen).toBeNull();
      expect(row.dessFirstObserved).toBe(T0);
      expect(row.dessLastObserved).toBe(T0);
      expect(row.lineageState).toBe('POTENTIAL_CORRELATION');
    }
    expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(3);
  });

  it('canonicalizes and deduplicates entries without widening them', async () => {
    const store = openStore();
    const raw = sourceCText(['Mail.Alpha.Test', 'mail.alpha.test', 'alpha.test']);
    const result = await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src.conf', raw));
    expect(result.stats).toMatchObject({ parsedCount: 3, acceptedCount: 2, duplicateCount: 1, rejectedCount: 0 });
    const rows = store.getCurrentSourceEvidence(SOURCEC_SOURCE_ID);
    expect(rows.map((row) => row.canonicalHostname).sort()).toEqual(['alpha.test', 'mail.alpha.test']);
    expect(rows.find((row) => row.canonicalHostname === 'mail.alpha.test')).toMatchObject({
      registrableDomain: 'alpha.test',
      entryKind: 'exact_host',
    });
  });

  it('persists IDN entries as punycode', async () => {
    const store = openStore();
    await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src.conf', sourceCText(['münchen.de'])));
    const rows = store.getCurrentSourceEvidence(SOURCEC_SOURCE_ID);
    expect(rows[0].canonicalHostname).toBe('xn--mnchen-3ya.de');
  });

  it('rejects an empty feed and retains last-good evidence', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-good.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })));
    const before = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    const empty = writeFixture('ff-empty.json', fakeFilterJson({}));
    const result = await importFixture(store, FAKEFILTER_SOURCE_ID, empty, { nowMs: T0 + 1_000 });

    expect(result).toMatchObject({ ok: false, status: 'failed', errorCode: 'EMPTY_FEED' });
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toEqual(before);
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2_000 }).state).toBe('DEGRADED');
    const snapshots = store.listSourceSnapshots(FAKEFILTER_SOURCE_ID);
    expect(snapshots).toHaveLength(2);
    expect(snapshots[0]).toMatchObject({ validationState: 'failed', activated: false });
  });

  it('rejects a structurally changed FakeFilter artifact (version drift)', async () => {
    const store = openStore();
    const result = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-v3.json', JSON.stringify({ version: 3, t: FF_T, domains: {} })),
    );
    expect(result).toMatchObject({ ok: false, errorCode: 'SCHEMA_CHANGED' });
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toBeNull();
  });

  it('rejects an all-invalid feed as MALFORMED_FEED instead of accepting total withdrawal', async () => {
    const store = openStore();
    await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src-good.conf', sourceCText(['alpha.test', 'beta.test'])));
    const before = store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID);
    const result = await importFixture(
      store,
      SOURCEC_SOURCE_ID,
      writeFixture('src-bad.conf', sourceCText(['co.uk', '1.2.3.4', '# comment'])),
      { nowMs: T0 + 1_000 },
    );
    expect(result).toMatchObject({ ok: false, errorCode: 'MALFORMED_FEED' });
    expect(result.stats).toMatchObject({ parsedCount: 3, acceptedCount: 0, rejectedCount: 3 });
    expect(store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)).toEqual(before);
    expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(2);
  });

  it('rejects an oversized fixture at the configured retrieval cap', async () => {
    const store = openStore();
    const raw = fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') });
    const result = await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', raw), { maxBytes: 8 });
    expect(result).toMatchObject({ ok: false, errorCode: 'ARTIFACT_TOO_LARGE' });
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toBeNull();
  });

  it('records a sanitized single-line failure diagnostic (no raw content or newlines)', async () => {
    const store = openStore();
    const missing = join(tempDir, 'missing\nfixture.json');
    const result = await importFixture(store, SOURCEC_SOURCE_ID, missing);
    expect(result).toMatchObject({ ok: false, errorCode: 'FIXTURE_UNREADABLE' });
    expect(result.errorMessage).not.toContain('\n');
    const failed = store.listSourceSnapshots(SOURCEC_SOURCE_ID)[0];
    expect(failed.validationState).toBe('failed');
    expect(failed.diagnostics).not.toBeNull();
    expect(failed.diagnostics).not.toContain('\n');
    expect(failed.diagnostics!.length).toBeLessThanOrEqual(300);
  });

  it('persists NOTHING on a dry-run, including failure records', async () => {
    const store = openStore();
    const good = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })),
      { dryRun: true },
    );
    expect(good).toMatchObject({ ok: true, status: 'dry_run', snapshotId: null });
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID)).toHaveLength(0);
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(0);

    const bad = await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-empty.json', fakeFilterJson({})), { dryRun: true });
    expect(bad).toMatchObject({ ok: false, status: 'failed', errorCode: 'EMPTY_FEED' });
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID)).toHaveLength(0);
  });

  it('marks a same-hash re-import as unchanged while refreshing observations', async () => {
    const store = openStore();
    const raw = fakeFilterJson({ 'alpha.test': rootDomain('alpha.test', 1_700_000_000, 1_760_000_000) });
    const path = writeFixture('ff.json', raw);
    const first = await importFixture(store, FAKEFILTER_SOURCE_ID, path, { nowMs: T0 });
    const second = await importFixture(store, FAKEFILTER_SOURCE_ID, path, { nowMs: T0 + 5_000 });
    expect(first.snapshotId).not.toBe(second.snapshotId);
    expect(second).toMatchObject({ ok: true, status: 'unchanged' });
    expect(second.stats).toMatchObject({ addedCount: 0, removedCount: 0, continuingCount: 1 });
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
    const row = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)[0];
    expect(row.dessFirstObserved).toBe(T0);
    expect(row.dessLastObserved).toBe(T0 + 5_000);
    expect(row.sourceLastSeen).toBe(1_760_000_000); // RAW units, unchanged
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)!.snapshotId).toBe(second.snapshotId);
  });

  it('rolls back the whole activation transaction when evidence application fails', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
    })));
    const activeBefore = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    const before = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID);
    expect(before).toHaveLength(2);

    const sabotage = store as unknown as { applySourceEvidenceEntries: () => unknown };
    const original = sabotage.applySourceEvidenceEntries;
    sabotage.applySourceEvidenceEntries = () => {
      throw new Error('sabotaged evidence application');
    };
    let result;
    try {
      result = await importFixture(
        store,
        FAKEFILTER_SOURCE_ID,
        writeFixture('ff-2.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })),
        { nowMs: T0 + 1_000 },
      );
    } finally {
      sabotage.applySourceEvidenceEntries = original;
    }

    expect(result).toMatchObject({ ok: false, status: 'failed', errorCode: 'PERSIST_FAILED' });
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toEqual(activeBefore);
    expect(store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toEqual(before);
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(2);
    // The failed attempt is recorded separately, but no partial snapshot exists.
    const snapshots = store.listSourceSnapshots(FAKEFILTER_SOURCE_ID);
    expect(snapshots.map((snapshot) => snapshot.validationState).sort()).toEqual(['failed', 'validated']);
    expect(snapshots.filter((snapshot) => snapshot.activated)).toHaveLength(1);
  });

  it('one source failure never destroys another source\'s last-good state', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })));
    const ffActive = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    const ffEvidence = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID);

    const failed = await importFixture(
      store,
      SOURCEC_SOURCE_ID,
      writeFixture('src-bad.conf', sourceCText(['co.uk', '1.2.3.4'])),
    );
    expect(failed.ok).toBe(false);
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toEqual(ffActive);
    expect(store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toEqual(ffEvidence);
    expect(store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)).toBeNull();

    // A later valid Source C import succeeds independently.
    const ok = await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src-good.conf', sourceCText(['beta.test'])));
    expect(ok.ok).toBe(true);
    expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(1);
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toEqual(ffActive);
  });

  it('records an HTTP retrieval failure without replacing last-good evidence', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })));
    const before = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID);
    const { executor, urls } = singleResponseExecutor({ status: 500, body: 'upstream error' });
    const result = await runIntelSourceImport({
      sourceId: FAKEFILTER_SOURCE_ID,
      store,
      nowMs: T0 + 1_000,
      retrieval: { executor },
    });
    expect(result).toMatchObject({ ok: false, errorCode: 'HTTP_STATUS' });
    expect(urls).toHaveLength(1);
    expect(urls[0].toString()).toBe(getIntelligenceSource(FAKEFILTER_SOURCE_ID).artifactUrl);
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toEqual(before);
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2_000 }).state).toBe('DEGRADED');
  });

  it('uses the registry URL (never a user-supplied URL) for network imports', async () => {
    const store = openStore();
    const raw = fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') });
    const { executor, urls } = singleResponseExecutor({ body: raw, headers: { 'content-type': 'application/json' } });
    const result = await runIntelSourceImport({
      sourceId: FAKEFILTER_SOURCE_ID,
      store,
      nowMs: T0,
      retrieval: { executor },
    });
    expect(result.ok).toBe(true);
    expect(urls).toHaveLength(1);
    expect(urls[0].toString()).toBe(getIntelligenceSource(FAKEFILTER_SOURCE_ID).artifactUrl);
  });
});

/* ------------------------------------------------------------------ */
/* 7. Warning states (reports, never silent rejection)                 */
/* ------------------------------------------------------------------ */

describe('Phase 6B — deterministic change reports (§8)', () => {
  it('reports LARGE_REMOVAL when more than half of current domains vanish, and still activates', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
      'gamma.test': rootDomain('gamma.test'),
      'delta.test': rootDomain('delta.test'),
    })));
    const result = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-2.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })),
      { nowMs: T0 + 1_000 },
    );
    expect(result.ok).toBe(true);
    expect(result.warnings.map((warning) => warning.code)).toContain('LARGE_REMOVAL');
    expect(result.stats).toMatchObject({ removedCount: 3, continuingCount: 1 });
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(1);
  });

  it('does not report LARGE_REMOVAL at exactly half', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
      'gamma.test': rootDomain('gamma.test'),
      'delta.test': rootDomain('delta.test'),
    })));
    const result = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-2.json', fakeFilterJson({
        'alpha.test': rootDomain('alpha.test'),
        'beta.test': rootDomain('beta.test'),
      })),
      { nowMs: T0 + 1_000 },
    );
    expect(result.ok).toBe(true);
    expect(result.warnings.map((warning) => warning.code)).not.toContain('LARGE_REMOVAL');
  });

  it('reports LARGE_ADDITION only when the feed more than doubles', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })));
    const doubled = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-2.json', fakeFilterJson({
        'alpha.test': rootDomain('alpha.test'),
        'beta.test': rootDomain('beta.test'),
        'gamma.test': rootDomain('gamma.test'),
      })),
      { nowMs: T0 + 1_000 },
    );
    expect(doubled.ok).toBe(true);
    expect(doubled.warnings.map((warning) => warning.code)).toContain('LARGE_ADDITION');

    const store2 = openStore(dbPath('second.sqlite'));
    await importFixture(store2, FAKEFILTER_SOURCE_ID, writeFixture('ff-a.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
    })));
    const exactDouble = await importFixture(
      store2,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-b.json', fakeFilterJson({
        'alpha.test': rootDomain('alpha.test'),
        'beta.test': rootDomain('beta.test'),
        'gamma.test': rootDomain('gamma.test'),
        'delta.test': rootDomain('delta.test'),
      })),
      { nowMs: T0 + 1_000 },
    );
    expect(exactDouble.ok).toBe(true);
    expect(exactDouble.warnings.map((warning) => warning.code)).not.toContain('LARGE_ADDITION');
  });

  it('reports HIGH_INVALID_RATIO but keeps valid entries', async () => {
    const store = openStore();
    const result = await importFixture(
      store,
      SOURCEC_SOURCE_ID,
      writeFixture('src.conf', sourceCText(['alpha.test', 'beta.test', 'co.uk'])),
    );
    expect(result.ok).toBe(true);
    expect(result.warnings.map((warning) => warning.code)).toContain('HIGH_INVALID_RATIO');
    expect(result.stats).toMatchObject({ acceptedCount: 2, rejectedCount: 1 });
    expect(store.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(2);
  });
});

/* ------------------------------------------------------------------ */
/* 8. Freshness semantics                                              */
/* ------------------------------------------------------------------ */

describe('Phase 6B — feed freshness (§10)', () => {
  const WINDOW = 72 * HOUR;

  it('reports NEVER_SYNCED before any successful snapshot', () => {
    const store = openStore();
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 })).toMatchObject({
      state: 'NEVER_SYNCED',
      lastAttemptedAt: null,
      lastSuccessAt: null,
      lastAttemptFailed: false,
    });
  });

  it('is FRESH at exactly the 72-hour boundary and STALE one millisecond later', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })), { nowMs: T0 });
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + WINDOW, freshnessWindowMs: WINDOW }).state).toBe('FRESH');
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + WINDOW + 1, freshnessWindowMs: WINDOW }).state).toBe('STALE');
  });

  it('supports an injectable freshness window', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })), { nowMs: T0 });
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2 * HOUR, freshnessWindowMs: HOUR }).state).toBe('STALE');
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2 * HOUR, freshnessWindowMs: 3 * HOUR }).state).toBe('FRESH');
    expect(() => store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { freshnessWindowMs: 0 })).toThrow(TypeError);
  });

  it('DEGRADED keeps and reports the last-good snapshot after a failed attempt', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-good.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })), { nowMs: T0 });
    const lastGood = store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)!;
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-bad.json', fakeFilterJson({})), { nowMs: T0 + HOUR });

    const freshness = store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 2 * HOUR });
    expect(freshness).toMatchObject({
      state: 'DEGRADED',
      lastAttemptedAt: T0 + HOUR,
      lastSuccessAt: T0,
      lastGoodSnapshotId: lastGood.snapshotId,
      lastGoodSha256: lastGood.artifactSha256,
      lastAttemptFailed: true,
    });
    expect(freshness.lastGoodAgeMs).toBe(2 * HOUR);
  });

  it('failed-only history stays NEVER_SYNCED but exposes the attempt', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-bad.json', fakeFilterJson({})), { nowMs: T0 });
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + HOUR })).toMatchObject({
      state: 'NEVER_SYNCED',
      lastAttemptedAt: T0,
      lastSuccessAt: null,
      lastAttemptFailed: true,
    });
  });

  it('freshness is retrieval age, not source generation or per-domain timestamps', async () => {
    const store = openStore();
    // Source timestamps are years old; the import happened now.
    const raw = fakeFilterJson({ 'alpha.test': rootDomain('alpha.test', 1_600_000_000, 1_600_000_100) });
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', raw), { nowMs: T0 });
    expect(store.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + HOUR }).state).toBe('FRESH');
    const row = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)[0];
    expect(row.sourceFirstSeen).toBe(1_600_000_000);
    expect(row.sourceLastSeen).toBe(1_600_000_100);
  });

  it('Source C freshness is DESS retrieval time only (no fabricated domain timestamps)', async () => {
    const store = openStore();
    await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src.conf', sourceCText(['alpha.test'])), { nowMs: T0 });
    expect(store.getSourceFreshness(SOURCEC_SOURCE_ID, { nowMs: T0 + HOUR }).state).toBe('FRESH');
    expect(store.getCurrentSourceEvidence(SOURCEC_SOURCE_ID)[0]).toMatchObject({ sourceFirstSeen: null, sourceLastSeen: null });
  });
});

/* ------------------------------------------------------------------ */
/* 9. Withdrawal, reappearance and persistence                         */
/* ------------------------------------------------------------------ */

describe('Phase 6B — withdrawal is not deletion, blocking or allowing (§12)', () => {
  it('marks absent entries withdrawn while preserving all history', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
      'gamma.test': rootDomain('gamma.test'),
    })), { nowMs: T0 });
    const result = await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-2.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test', 1_700_000_000, 1_760_000_500) })),
      { nowMs: T0 + HOUR },
    );
    expect(result.stats).toMatchObject({ removedCount: 2, addedCount: 0, continuingCount: 1 });

    const current = store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID);
    expect(current.map((row) => row.canonicalHostname)).toEqual(['alpha.test']);
    expect(current[0]).toMatchObject({ presentInCurrent: true, dessFirstObserved: T0, dessLastObserved: T0 + HOUR });
    expect(current[0].sourceLastSeen).toBe(1_760_000_500);

    const betaHistory = store.getDomainSourceEvidence('beta.test');
    expect(betaHistory).toHaveLength(1);
    expect(betaHistory[0]).toMatchObject({ presentInCurrent: false, dessFirstObserved: T0, dessLastObserved: T0 });
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID)).toHaveLength(2);
  });

  it('withdrawal never touches blocklists, allowlists or temporary restrictions', async () => {
    const store = openStore();
    await importFixture(store, FAKEFILTER_SOURCE_ID, writeFixture('ff-1.json', fakeFilterJson({
      'alpha.test': rootDomain('alpha.test'),
      'beta.test': rootDomain('beta.test'),
    })));
    await importFixture(
      store,
      FAKEFILTER_SOURCE_ID,
      writeFixture('ff-2.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })),
      { nowMs: T0 + HOUR },
    );

    const db = inspectDatabase(dbPath());
    try {
      expect((db.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get() as { n: number }).n).toBe(0);
      expect((db.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get() as { n: number }).n).toBe(0);
      expect((db.prepare('SELECT COUNT(*) AS n FROM temporary_restrictions').get() as { n: number }).n).toBe(0);
      expect((db.prepare("SELECT COUNT(*) AS n FROM domain_intelligence WHERE classification = 'disposable'").get() as { n: number }).n).toBe(0);
    } finally {
      db.close();
    }
  });

  it('records reappearance as a NEW observation version, never rewriting history', async () => {
    const store = openStore();
    const path1 = writeFixture('ff-1.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test'), 'beta.test': rootDomain('beta.test') }));
    const path2 = writeFixture('ff-2.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') }));
    const path3 = writeFixture('ff-3.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test'), 'beta.test': rootDomain('beta.test') }));
    await importFixture(store, FAKEFILTER_SOURCE_ID, path1, { nowMs: T0 });
    await importFixture(store, FAKEFILTER_SOURCE_ID, path2, { nowMs: T0 + HOUR });
    await importFixture(store, FAKEFILTER_SOURCE_ID, path3, { nowMs: T0 + 2 * HOUR });

    const history = store.getDomainSourceEvidence('beta.test');
    expect(history).toHaveLength(2);
    expect(history[0]).toMatchObject({ presentInCurrent: false, dessFirstObserved: T0, dessLastObserved: T0 });
    expect(history[1]).toMatchObject({ presentInCurrent: true, dessFirstObserved: T0 + 2 * HOUR, dessLastObserved: T0 + 2 * HOUR });
    expect(store.countCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toBe(2);
    expect(store.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID).find((row) => row.canonicalHostname === 'beta.test')).toBeDefined();
  });

  it('keeps evidence, active snapshot and freshness across store restart', async () => {
    const path = dbPath('restart.sqlite');
    const first = openStore(path);
    await importFixture(first, FAKEFILTER_SOURCE_ID, writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })), { nowMs: T0 });
    first.close();

    const second = openStore(path);
    expect(second.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)).toMatchObject({ artifactSha256: sha256(fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })) });
    expect(second.getCurrentSourceEvidence(FAKEFILTER_SOURCE_ID)).toHaveLength(1);
    expect(second.getSourceFreshness(FAKEFILTER_SOURCE_ID, { nowMs: T0 + 1_000 }).state).toBe('FRESH');
  });

  it('committed evidence is visible to a second store instance', async () => {
    const path = dbPath('cross-instance.sqlite');
    const writer = openStore(path);
    const reader = openStore(path);
    await importFixture(writer, SOURCEC_SOURCE_ID, writeFixture('src.conf', sourceCText(['alpha.test'])), { nowMs: T0 });
    expect(reader.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)).not.toBeNull();
    expect(reader.countCurrentSourceEvidence(SOURCEC_SOURCE_ID)).toBe(1);
    expect(reader.getDomainSourceEvidence('alpha.test')[0]).toMatchObject({ sourceId: SOURCEC_SOURCE_ID, presentInCurrent: true });
  });

  it('keeps exactly one activated snapshot per source across many imports', async () => {
    const store = openStore();
    for (let index = 0; index < 4; index += 1) {
      await importFixture(
        store,
        FAKEFILTER_SOURCE_ID,
        writeFixture(`ff-${index}.json`, fakeFilterJson({ [`d${index}.test`]: rootDomain(`d${index}.test`) })),
        { nowMs: T0 + index * 1_000 },
      );
    }
    const snapshots = store.listSourceSnapshots(FAKEFILTER_SOURCE_ID);
    expect(snapshots).toHaveLength(4);
    expect(snapshots.filter((snapshot) => snapshot.activated)).toHaveLength(1);
    expect(store.getActiveSourceSnapshot(FAKEFILTER_SOURCE_ID)!.snapshotId).toBe(snapshots[0].snapshotId);
    expect(store.getDomainSourceEvidence('d0.test')[0].presentInCurrent).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* 10. CLI argument mapping and sequential import                      */
/* ------------------------------------------------------------------ */

describe('Phase 6B — controlled operator CLI (§11)', () => {
  it('defaults to all sources and no persistence side effects in argument mapping', () => {
    const parsed = parseIntelCliArgs([]);
    expect(parsed).toMatchObject({ ok: true, dryRun: false, statusOnly: false, json: false });
    expect(parsed.sourceIds).toEqual([FAKEFILTER_SOURCE_ID, SOURCEC_SOURCE_ID]);
  });

  it('accepts short names, canonical IDs, --dry-run, --status and --json', () => {
    expect(parseIntelCliArgs(['--source', 'fakefilter']).sourceIds).toEqual([FAKEFILTER_SOURCE_ID]);
    expect(parseIntelCliArgs(['--source', 'sourcec']).sourceIds).toEqual([SOURCEC_SOURCE_ID]);
    expect(parseIntelCliArgs(['--source', 'DESS-SRC-003']).sourceIds).toEqual([SOURCEC_SOURCE_ID]);
    expect(parseIntelCliArgs(['--dry-run', '--status', '--json'])).toMatchObject({
      dryRun: true,
      statusOnly: true,
      json: true,
    });
  });

  it('rejects unknown arguments/sources and a fixture covering multiple sources', () => {
    expect(parseIntelCliArgs(['--unknown'])).toMatchObject({ ok: false });
    expect(parseIntelCliArgs(['--source', 'sourceA'])).toMatchObject({ ok: false });
    expect(parseIntelCliArgs(['--source'])).toMatchObject({ ok: false });
    expect(parseIntelCliArgs(['--fixture', '/tmp/x', '--source', 'all'])).toMatchObject({
      ok: false,
      usage: expect.stringContaining('exactly one selected source'),
    });
  });

  it('imports selected sources sequentially against one store', async () => {
    const store = openStore();
    const results = await importSelectedSources([FAKEFILTER_SOURCE_ID], store, {
      dryRun: true,
      fixturePath: writeFixture('ff.json', fakeFilterJson({ 'alpha.test': rootDomain('alpha.test') })),
      nowMs: T0,
    });
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({ sourceId: FAKEFILTER_SOURCE_ID, ok: true, status: 'dry_run' });
    expect(store.listSourceSnapshots(FAKEFILTER_SOURCE_ID)).toHaveLength(0);
  });
});

/* ------------------------------------------------------------------ */
/* 11. Enforcement isolation through the canonical runtime             */
/* ------------------------------------------------------------------ */

function sharedMxDnsFake(): { inspectDomain(domain: string): Promise<Record<string, unknown>> } {
  return {
    inspectDomain: (domain: string) =>
      Promise.resolve({
        domain,
        dnsStatus: 'ok',
        mxRecords: [],
        mxHosts: [],
        primaryMxHost: domain,
        primaryMxIp: '192.0.2.99',
        primaryMxIps: ['192.0.2.99'],
        primaryMxIpStatus: 'ok',
        hasMx: false,
        hasARecord: true,
        aRecordIps: ['192.0.2.99'],
        usedARecordFallback: true,
        nullMx: false,
        noMailInfrastructure: false,
        hasSpf: false,
        hasDmarc: false,
        asnDatabaseAvailable: false,
        asnNumber: null,
        asnOrg: null,
        asnDatabaseBuildEpoch: null,
        latencyMs: 1,
        errors: [],
      }),
  };
}

describe('Phase 6B — imported evidence is NEVER enforcement (§3)', () => {
  it('changes no enforcement table and no verification outcome through the canonical runtime', async () => {
    const path = dbPath('enforcement.sqlite');
    const email = 'person@evidence-only.test';

    const beforeShield = new EmailShield({ dbPath: path, dnsIntel: sharedMxDnsFake() as never });
    let beforeResult;
    let beforeStats;
    try {
      beforeResult = await beforeShield.verify(email);
      beforeStats = beforeShield.getStats();
    } finally {
      beforeShield.close();
    }

    const pre = inspectDatabase(path);
    let preCounts: Record<string, number>;
    try {
      preCounts = {
        blocked_domains: (pre.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get() as { n: number }).n,
        allowed_domains: (pre.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get() as { n: number }).n,
        temporary_restrictions: (pre.prepare('SELECT COUNT(*) AS n FROM temporary_restrictions').get() as { n: number }).n,
        verification_logs: (pre.prepare('SELECT COUNT(*) AS n FROM verification_logs').get() as { n: number }).n,
        velocity_domain_observations: (pre.prepare('SELECT COUNT(*) AS n FROM velocity_domain_observations').get() as { n: number }).n,
        velocity_mxip_observations: (pre.prepare('SELECT COUNT(*) AS n FROM velocity_mxip_observations').get() as { n: number }).n,
      };
    } finally {
      pre.close();
    }

    const store = openStore(path);
    const imported = await importFixture(
      store,
      SOURCEC_SOURCE_ID,
      writeFixture('src.conf', sourceCText(['evidence-only.test', 'another-listed.test'])),
      { nowMs: T0 },
    );
    expect(imported.ok).toBe(true);
    expect(store.getActiveSourceSnapshot(SOURCEC_SOURCE_ID)).not.toBeNull();
    store.close();

    const post = inspectDatabase(path);
    try {
      expect((post.prepare('SELECT COUNT(*) AS n FROM blocked_domains').get() as { n: number }).n).toBe(preCounts.blocked_domains);
      expect((post.prepare('SELECT COUNT(*) AS n FROM allowed_domains').get() as { n: number }).n).toBe(preCounts.allowed_domains);
      expect((post.prepare('SELECT COUNT(*) AS n FROM temporary_restrictions').get() as { n: number }).n).toBe(preCounts.temporary_restrictions);
      expect((post.prepare('SELECT COUNT(*) AS n FROM verification_logs').get() as { n: number }).n).toBe(preCounts.verification_logs);
      expect((post.prepare('SELECT COUNT(*) AS n FROM velocity_domain_observations').get() as { n: number }).n).toBe(preCounts.velocity_domain_observations);
      expect((post.prepare('SELECT COUNT(*) AS n FROM velocity_mxip_observations').get() as { n: number }).n).toBe(preCounts.velocity_mxip_observations);
      expect((post.prepare("SELECT COUNT(*) AS n FROM domain_intelligence WHERE classification = 'disposable'").get() as { n: number }).n).toBe(0);
      expect((post.prepare("SELECT COUNT(*) AS n FROM source_domain_evidence WHERE source_id = ? AND canonical_hostname = 'evidence-only.test'").get(SOURCEC_SOURCE_ID) as { n: number }).n).toBe(1);
    } finally {
      post.close();
    }

    const afterShield = new EmailShield({ dbPath: path, dnsIntel: sharedMxDnsFake() as never });
    try {
      const afterResult = await afterShield.verify(email);
      const afterStats = afterShield.getStats();
      expect(afterResult.outcome).toBe(beforeResult.outcome);
      expect(afterResult.riskScore).toBe(beforeResult.riskScore);
      expect(afterResult.threshold).toBe(beforeResult.threshold);
      expect(afterResult.outcome).not.toBe('CONFIRMED_DISPOSABLE');
      expect(afterStats.blockedDomains).toBe(beforeStats.blockedDomains);
      expect(afterStats.allowedDomains).toBe(beforeStats.allowedDomains);
      expect(afterStats.blockedDomains).toBe(0);
      expect(afterStats.allowedDomains).toBe(0);
    } finally {
      afterShield.close();
    }
  });

  it('enforcement eligibility remains structurally empty after imports', async () => {
    const store = openStore();
    await importFixture(store, SOURCEC_SOURCE_ID, writeFixture('src.conf', sourceCText(['alpha.test'])));
    expect(getEnforcementEligibleSources()).toEqual([]);
    for (const sourceId of listIntelligenceSourceIds()) {
      expect(getIntelligenceSource(sourceId).enforcementEligibility).toBe('INELIGIBLE');
    }
  });
});
