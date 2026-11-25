/**
 * [DESS] dns-intel test suite (Phase 5B).
 *
 * Fully offline: DNS is exercised through deterministic MockResolver
 * doubles injected via `resolverFactory`; the ASN database through a fake
 * `AsnLoader`/`AsnReaderLike`. Test scenario numbering follows the phase
 * directive (A MX 1–10, B TXT 11–18, C failures 19–27, D ASN 28–34,
 * E general 35–38), plus unit-level checks of the exported helpers.
 */
import { describe, expect, it } from 'vitest';
import type { MxRecord } from 'node:dns';
import {
  DnsIntel,
  classifyDnsError,
  extractErrorCode,
  isDmarcRecord,
  isSpfRecord,
  joinTxtRecords,
  normalizeDomainInput,
  normalizeMxRecords,
  type AsnLoader,
  type AsnReaderLike,
  type DnsResolveCallback,
  type DnsResolverLike,
} from '../src/core/engine/dns-intel';

/* ------------------------------------------------------------------ */
/* Mocks                                                               */
/* ------------------------------------------------------------------ */

function dnsError(code: string, message = code): NodeJS.ErrnoException {
  const err: NodeJS.ErrnoException = new Error(message);
  err.code = code;
  err.errno = code;
  return err;
}

/** Decides how one resolver call behaves. Returning undefined = ENODATA. */
type Behavior = (cb: (err: NodeJS.ErrnoException | null, records: unknown) => void) => void;

const ok = (records: unknown): Behavior => (cb) => cb(null, records);
const fail = (code: string): Behavior => (cb) => cb(dnsError(code), []);
const neverRespond: Behavior = () => undefined; // stays pending until cancel()

class MockResolver implements DnsResolverLike {
  readonly calls: Array<{ method: string; name: string }> = [];
  cancelCount = 0;
  private pending: Array<() => void> = [];

  constructor(private readonly lookup: (method: string, name: string) => Behavior | undefined) {}

  resolveMx(name: string, cb: DnsResolveCallback<MxRecord[]>): void {
    this.dispatch('resolveMx', name, cb);
  }

  resolve4(name: string, cb: DnsResolveCallback<string[]>): void {
    this.dispatch('resolve4', name, cb);
  }

  resolveTxt(name: string, cb: DnsResolveCallback<string[][]>): void {
    this.dispatch('resolveTxt', name, cb);
  }

  cancel(): void {
    this.cancelCount += 1;
    const outstanding = [...this.pending];
    this.pending = [];
    for (const reject of outstanding) reject();
  }

  private dispatch<T>(method: string, name: string, cb: DnsResolveCallback<T>): void {
    this.calls.push({ method, name });
    let settled = false;
    const settle = (err: NodeJS.ErrnoException | null, records: unknown): void => {
      if (settled) return;
      settled = true;
      this.pending = this.pending.filter((rejector) => rejector !== reject);
      cb(err, records as T);
    };
    const reject = (): void => settle(dnsError('ECANCELLED', 'mock resolver cancelled'), []);
    this.pending.push(reject);
    const behavior = this.lookup(method, name);
    if (!behavior) {
      settle(dnsError('ENODATA'), []);
      return;
    }
    behavior((err, records) => settle(err, records));
  }
}

class MockReader implements AsnReaderLike {
  constructor(
    private readonly table: Map<string, { asn: number; org: string }>,
    private readonly failOnGet = false,
  ) {}

  get(ipAddress: string): { autonomous_system_number: number; autonomous_system_organization: string } | null {
    if (this.failOnGet) throw new Error('reader exploded');
    const entry = this.table.get(ipAddress);
    return entry === undefined ? null : { autonomous_system_number: entry.asn, autonomous_system_organization: entry.org };
  }
}

interface Harness {
  engine: DnsIntel;
  resolvers: MockResolver[];
  loaderCalls: string[];
  diagnostics: string[];
}

function buildEngine(config: {
  timeoutMs?: number;
  /** Builder per inspection: receives the index of the created resolver. */
  buildResolver: (index: number) => MockResolver;
  reader?: AsnReaderLike;
  loaderError?: Error;
  mmdbPath?: string;
}): Harness {
  const resolvers: MockResolver[] = [];
  const loaderCalls: string[] = [];
  const diagnostics: string[] = [];
  const loader: AsnLoader = async (path) => {
    loaderCalls.push(path);
    if (config.loaderError) throw config.loaderError;
    if (!config.reader) throw new Error('no reader configured in test');
    return config.reader;
  };
  const engine = new DnsIntel({
    timeoutMs: config.timeoutMs,
    resolverFactory: () => {
      const resolver = config.buildResolver(resolvers.length);
      resolvers.push(resolver);
      return resolver;
    },
    asnLoader: loader,
    mmdbPath: config.mmdbPath ?? '/tmp/opencode/dess-test/GeoLite2-ASN.mmdb',
    diagnostics: (message) => diagnostics.push(message),
  });
  return { engine, resolvers, loaderCalls, diagnostics };
}

/** Convenience behaviors for a fully healthy domain inspection. */
const healthyBehaviors =
  (mxRecords: MxRecord[], primaryIp: string[]) =>
  (method: string, name: string): Behavior | undefined => {
    if (method === 'resolveMx') return ok(mxRecords);
    if (method === 'resolve4' && name === 'example.com') return ok(primaryIp);
    if (method === 'resolve4') return ok(primaryIp); // primary MX host
    if (method === 'resolveTxt' && name === 'example.com') return ok([['v=spf1 -all']]);
    if (method === 'resolveTxt') return ok([['v=DMARC1; p=none']]);
    return undefined;
  };

/* ------------------------------------------------------------------ */
/* A. MX                                                               */
/* ------------------------------------------------------------------ */

describe('A. MX records', () => {
  it('1. processes valid MX records (normalize casing + trailing dots)', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method) =>
          method === 'resolveMx'
            ? ok([
                { exchange: 'MX2.Example.COM.', priority: 20 },
                { exchange: 'mx1.example.com', priority: 10 },
              ])
            : undefined,
        ),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBe(true);
    expect(result.mxRecords).toEqual([
      { exchange: 'mx1.example.com', priority: 10 },
      { exchange: 'mx2.example.com', priority: 20 },
    ]);
    expect(result.primaryMxHost).toBe('mx1.example.com');
    expect(result.dnsStatus).toBe('ok');
  });

  it('2. sorts MX records by ascending priority', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method) =>
          method === 'resolveMx'
            ? ok([
                { exchange: 'slow.example.com', priority: 50 },
                { exchange: 'fast.example.com', priority: 5 },
              ])
            : undefined,
        ),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.mxRecords.map((r) => r.exchange)).toEqual(['fast.example.com', 'slow.example.com']);
    expect(result.primaryMxHost).toBe('fast.example.com');
  });

  it('3. handles multiple MX records completely', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method) =>
          method === 'resolveMx'
            ? ok([
                { exchange: 'c.example.com', priority: 30 },
                { exchange: 'a.example.com', priority: 10 },
                { exchange: 'b.example.com', priority: 20 },
              ])
            : undefined,
        ),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.mxRecords).toHaveLength(3);
    expect(result.mxHosts).toEqual(['a.example.com', 'b.example.com', 'c.example.com']);
    expect(result.primaryMxHost).toBe('a.example.com');
  });

  it('4. breaks equal priorities deterministically (exchange ascending)', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method) =>
          method === 'resolveMx'
            ? ok([
                { exchange: 'beta.mx.example', priority: 10 },
                { exchange: 'alpha.mx.example', priority: 10 },
              ])
            : undefined,
        ),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.mxRecords.map((r) => r.exchange)).toEqual(['alpha.mx.example', 'beta.mx.example']);
    expect(result.primaryMxHost).toBe('alpha.mx.example');
  });

  it('5. reports no MX and no A record as definitive absence (noMailInfrastructure)', async () => {
    const { engine, resolvers } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined), // default: ENODATA
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBe(false);
    expect(result.hasARecord).toBe(false);
    expect(result.noMailInfrastructure).toBe(true);
    expect(result.usedARecordFallback).toBe(false);
    expect(result.primaryMxHost).toBeNull();
    expect(result.dnsStatus).toBe('ok'); // definitive absence is a successful inspection
    expect(resolvers).toHaveLength(1);
  });

  it('6. applies the implicit A-record fallback when MX is definitively absent', async () => {
    const { engine, resolvers } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return fail('ENODATA');
          if (method === 'resolve4' && name === 'example.com') return ok(['203.0.113.10', '203.0.113.11']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.usedARecordFallback).toBe(true);
    expect(result.primaryMxHost).toBe('example.com');
    expect(result.primaryMxIps).toEqual(['203.0.113.10', '203.0.113.11']);
    expect(result.primaryMxIp).toBe('203.0.113.10');
    expect(result.aRecordIps).toEqual(['203.0.113.10', '203.0.113.11']);
    expect(result.hasMx).toBe(false);
    expect(result.noMailInfrastructure).toBe(false);
    expect(result.errors.some((e) => e.includes('implicit A-record fallback'))).toBe(true);
    // The fallback reuses the domain A answer instead of spending a second
    // query inside the same overall deadline.
    expect(
      resolvers[0].calls.filter((call) => call.method === 'resolve4' && call.name === 'example.com'),
    ).toHaveLength(1);
  });

  it('7. recognizes Null MX and never falls back to the A record', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: '.', priority: 0 }]);
          if (method === 'resolve4' && name === 'example.com') return ok(['203.0.113.99']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.nullMx).toBe(true);
    expect(result.hasMx).toBe(true);
    expect(result.primaryMxHost).toBeNull();
    expect(result.mxHosts).toEqual([]);
    expect(result.usedARecordFallback).toBe(false);
    expect(result.primaryMxIp).toBeNull();
  });

  it('7b. recognizes the empty root exchange reported by Node as Null MX', async () => {
    const { engine, resolvers } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          // c-ares/Node exposes the RFC 7508 root exchange as "" on some
          // platforms; it means the same thing as "." and must not fall back.
          if (method === 'resolveMx') return ok([{ exchange: '', priority: 0 }]);
          if (method === 'resolve4' && name === 'example.com') return ok(['203.0.113.99']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.nullMx).toBe(true);
    expect(result.hasMx).toBe(true);
    expect(result.mxRecords).toEqual([{ exchange: '.', priority: 0 }]);
    expect(result.primaryMxHost).toBeNull();
    expect(result.usedARecordFallback).toBe(false);
    expect(result.primaryMxIp).toBeNull();
    expect(result.dnsStatus).toBe('ok');
    // Only the domain A query ran; no primary-mail-host A lookup was issued.
    expect(resolvers[0].calls.filter((call) => call.method === 'resolve4')).toHaveLength(1);
  });

  it('8. survives malformed mixed Null-MX configurations', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx')
            return ok([
              { exchange: 'real.mx.example', priority: 10 },
              { exchange: '.', priority: 0 },
            ]);
          if (method === 'resolve4' && name === 'example.com') return ok(['203.0.113.50']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.nullMx).toBe(true);
    expect(result.primaryMxHost).toBeNull();
    expect(result.usedARecordFallback).toBe(false); // explicit Null MX suppresses fallback
    expect(result.mxRecords.map((r) => r.exchange)).toEqual(['.', 'real.mx.example']);
    expect(result.errors.some((e) => e.includes('mixed Null-MX'))).toBe(true);
  });

  it('9. resolves the primary MX hostname to IPv4', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.primaryMxHost).toBe('mail.example.net');
    expect(result.primaryMxIp).toBe('198.51.100.7');
    expect(result.primaryMxIps).toEqual(['198.51.100.7']);
    expect(result.primaryMxIpStatus).toBe('ok');
  });

  it('10. stores all IPv4 addresses of the primary MX host', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net')
            return ok(['198.51.100.7', '198.51.100.8', '198.51.100.9']);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.primaryMxIps).toEqual(['198.51.100.7', '198.51.100.8', '198.51.100.9']);
    expect(result.primaryMxIp).toBe('198.51.100.7');
  });
});

/* ------------------------------------------------------------------ */
/* B. TXT (SPF / DMARC)                                                */
/* ------------------------------------------------------------------ */

describe('B. SPF and DMARC detection', () => {
  it('11. detects a present SPF record', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === 'example.com') return ok([['v=spf1 -all']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasSpf).toBe(true);
  });

  it('12. reports SPF absent when other TXT records exist', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === 'example.com')
            return ok([['google-site-verification=abc123']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasSpf).toBe(false);
  });

  it('13. joins SPF records split into TXT chunks', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === 'example.com')
            return ok([['v=spf1', ' ip4:198.51.100.0/24', ' ~all']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasSpf).toBe(true);
  });

  it('14. avoids SPF substring false positives', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === 'example.com')
            return ok([['v=spf10 bogus'], ['x-v=spf1'], ['v=spf2.0/mfrom prd=example.com'], ['read about v=spf1 here']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasSpf).toBe(false);
  });

  it('15. detects a present DMARC record', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === '_dmarc.example.com') return ok([['v=DMARC1; p=reject']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasDmarc).toBe(true);
  });

  it('16. reports DMARC absent when the _dmarc name does not exist', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === '_dmarc.example.com') return fail('ENOTFOUND');
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasDmarc).toBe(false);
  });

  it('17. joins DMARC records split into TXT chunks', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === '_dmarc.example.com') return ok([['v=DMAR', 'C1; p=quarantine']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasDmarc).toBe(true);
  });

  it('18. avoids DMARC substring false positives', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveTxt' && name === '_dmarc.example.com')
            return ok([['v=DMARC10'], ['see v=DMARC1 documentation'], ['v=dmarc2']]);
          return undefined;
        }),
    });
    expect((await engine.inspectDomain('example.com')).hasDmarc).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* C. DNS failures                                                     */
/* ------------------------------------------------------------------ */

describe('C. DNS failure classification', () => {
  it('19. classifies ENODATA as definitive record absence', async () => {
    expect(classifyDnsError(dnsError('ENODATA')).status).toBe('nodata');
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver((method) => (method === 'resolveMx' ? fail('ENODATA') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBe(false); // definitive: record type has no data
    expect(result.dnsStatus).toBe('ok');
  });

  it('20. classifies ENOTFOUND as definitive name absence (nxdomain)', async () => {
    expect(classifyDnsError(dnsError('ENOTFOUND')).status).toBe('nxdomain');
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver((method) => (method === 'resolveMx' ? fail('ENOTFOUND') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBe(false);
    expect(result.errors.some((e) => e.includes('ENOTFOUND'))).toBe(true);
  });

  it('21. classifies SERVFAIL as a temporary failure — indeterminate, not absent', async () => {
    expect(classifyDnsError(dnsError('ESERVFAIL')).status).toBe('temporary_failure');
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver((method) => (method === 'resolveMx' ? fail('ESERVFAIL') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBeNull(); // NOT false — the answer is unknown
    expect(result.dnsStatus).toBe('degraded');
    expect(result.errors.some((e) => e.includes('ESERVFAIL'))).toBe(true);
  });

  it('22. classifies ECONNREFUSED as a resolver/network error — indeterminate', async () => {
    expect(classifyDnsError(dnsError('ECONNREFUSED')).status).toBe('resolver_error');
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver((method) => (method === 'resolveTxt' ? fail('ECONNREFUSED') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasSpf).toBeNull();
    expect(result.hasDmarc).toBeNull();
    expect(result.dnsStatus).toBe('degraded');
  });

  it('23. classifies resolver-level ETIMEOUT as timeout — indeterminate', async () => {
    expect(classifyDnsError(dnsError('ETIMEOUT')).status).toBe('timeout');
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver((method) => (method === 'resolveMx' ? fail('ETIMEOUT') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBeNull();
    expect(result.dnsStatus).toBe('degraded');
  });

  it('24. cancels outstanding requests via Resolver.cancel() when the deadline expires', async () => {
    const { engine, resolvers } = buildEngine({
      timeoutMs: 60,
      buildResolver: () => new MockResolver((method) => (method === 'resolveMx' ? neverRespond : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    expect(resolvers).toHaveLength(1);
    expect(resolvers[0].cancelCount).toBe(1);
    expect(result.hasMx).toBeNull();
    expect(result.dnsStatus).toBe('degraded');
    expect(result.errors.some((e) => e.includes('ECANCELLED'))).toBe(true);
    expect(result.latencyMs).toBeGreaterThanOrEqual(55);
  });

  it('25. never turns a temporary failure into a definitive dead-domain verdict', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method) => (method === 'resolveMx' ? fail('ESERVFAIL') : undefined)),
    });
    const result = await engine.inspectDomain('example.com');
    // A is definitively ENODATA, but MX is unknown → infrastructure absence UNKNOWN.
    expect(result.noMailInfrastructure).toBeNull();
    expect(result.hasMx).toBeNull();
    expect(result.hasARecord).toBe(false);
  });

  it('26. concurrent inspections use dedicated resolvers and never cancel each other', async () => {
    let hungResolver: MockResolver | undefined;
    const { engine, resolvers } = buildEngine({
      timeoutMs: 80,
      buildResolver: (index) => {
        if (index === 0) {
          // Inspection A: MX hangs until its own deadline cancels it.
          const resolver = new MockResolver((method) => (method === 'resolveMx' ? neverRespond : undefined));
          hungResolver = resolver;
          return resolver;
        }
        // Inspection B: fully healthy answers, must not be affected by A.
        return new MockResolver((method, name) =>
          method === 'resolveMx' ? ok([{ exchange: 'mx.example.org', priority: 10 }]) : undefined,
        );
      },
    });
    const [resultA, resultB] = await Promise.all([
      engine.inspectDomain('example.com'),
      engine.inspectDomain('example.com'),
    ]);
    expect(resolvers).toHaveLength(2);
    expect(resolvers[0]).not.toBe(resolvers[1]);
    expect(hungResolver).toBeDefined();
    expect(hungResolver.cancelCount).toBe(1); // only inspection A was cancelled
    expect(resolvers.find((r) => r.cancelCount === 0)).toBeDefined();
    expect(resultA.dnsStatus).toBe('degraded'); // A timed out
    expect(resultB.dnsStatus).toBe('ok'); // B completed untouched
    expect(resultB.primaryMxHost).toBe('mx.example.org');
  });

  it('27. resolves the dependent primary MX while an unrelated TXT query consumes the deadline', async () => {
    const { engine } = buildEngine({
      timeoutMs: 80,
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mx1.example.com', priority: 10 }]);
          if (method === 'resolve4' && name === 'mx1.example.com') return ok(['192.0.2.1']);
          if (method === 'resolveTxt' && name === 'example.com') return neverRespond; // hangs → deadline
          if (method === 'resolveTxt') return ok([['v=DMARC1; p=none']]);
          return undefined;
        }),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.hasMx).toBe(true);
    // The hanging TXT query still times out at the shared deadline, but the
    // dependent primary-MX A lookup starts as soon as MX resolves and is not
    // starved by the unrelated policy query.
    expect(result.primaryMxIpStatus).toBe('ok');
    expect(result.primaryMxIp).toBe('192.0.2.1');
    expect(result.errors.some((e) => e.includes('overall deadline exhausted'))).toBe(false);
    expect(result.hasSpf).toBeNull(); // TXT query failed/timed out → unknown
    expect(result.hasDmarc).toBe(true);
    expect(result.dnsStatus).toBe('degraded');
    // Single-overall-deadline proof: total latency stays under 2× the budget.
    expect(result.latencyMs).toBeLessThan(160);
  });
});

/* ------------------------------------------------------------------ */
/* D. ASN                                                              */
/* ------------------------------------------------------------------ */

describe('D. Offline ASN intelligence', () => {
  it('28. reports ASN database availability', async () => {
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
      reader: new MockReader(new Map()),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnDatabaseAvailable).toBe(true);
  });

  it('29. extracts ASN number and organization for a known IP', async () => {
    const reader = new MockReader(new Map([['198.51.100.7', { asn: 64496, org: 'Example Hosting, Inc.' }]]));
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
      reader,
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnDatabaseAvailable).toBe(true);
    expect(result.asnNumber).toBe(64496);
    expect(result.asnOrg).toBe('Example Hosting, Inc.');
  });

  it('30. returns null ASN values for an IP missing from the database', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
      reader: new MockReader(new Map()),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnNumber).toBeNull();
    expect(result.asnOrg).toBeNull();
    expect(result.errors.some((e) => e.includes('not present in the ASN database'))).toBe(true);
  });

  it('31. degrades gracefully when the MMDB file is missing', async () => {
    const { engine, diagnostics } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
      loaderError: dnsError('ENOENT', "ENOENT: no such file or directory, stat '/x/GeoLite2-ASN.mmdb'"),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnDatabaseAvailable).toBe(false);
    expect(result.asnNumber).toBeNull();
    expect(result.asnOrg).toBeNull();
    expect(result.dnsStatus).toBe('ok'); // DNS inspection unaffected
    expect(result.errors.some((e) => e.includes('ASN lookup skipped'))).toBe(true);
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]).toContain('ASN database unavailable');
  });

  it('32. degrades gracefully when the MMDB file is corrupt', async () => {
    const { engine, diagnostics } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
      loaderError: new Error('Unknown type 123 at offset 1'),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnDatabaseAvailable).toBe(false);
    expect(result.asnNumber).toBeNull();
    expect(result.asnOrg).toBeNull();
    expect(diagnostics[0]).toContain('Unknown type 123');
  });

  it('33. survives an ASN reader lookup failure', async () => {
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
      reader: new MockReader(new Map([['198.51.100.7', { asn: 64496, org: 'x' }]]), true),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnNumber).toBeNull();
    expect(result.asnOrg).toBeNull();
    expect(result.errors.some((e) => e.includes('asn: lookup failed'))).toBe(true);
    expect(result.dnsStatus).toBe('ok');
  });

  it('34. loads the ASN database exactly once per engine instance', async () => {
    const { engine, loaderCalls } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
      reader: new MockReader(new Map()),
    });
    await engine.initialize();
    await engine.inspectDomain('example.com');
    await engine.inspectDomain('example.com');
    await engine.inspectDomain('example.com');
    expect(loaderCalls).toHaveLength(1);
  });

  it('exposes the MMDB build epoch when the reader provides real metadata (Phase 5C)', async () => {
    const reader = new MockReader(new Map([['198.51.100.7', { asn: 64496, org: 'Example Hosting, Inc.' }]]));
    // Real mmdb-lib readers expose metadata.buildEpoch as a Date; the mock
    // attaches the same shape so the engine can read it reflectively.
    (reader as unknown as { metadata: { buildEpoch: Date } }).metadata = { buildEpoch: new Date(1_700_000_000_000) };
    const { engine } = buildEngine({
      buildResolver: () =>
        new MockResolver((method, name) => {
          if (method === 'resolveMx') return ok([{ exchange: 'mail.example.net', priority: 10 }]);
          if (method === 'resolve4' && name === 'mail.example.net') return ok(['198.51.100.7']);
          return undefined;
        }),
      reader,
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnNumber).toBe(64496);
    expect(result.asnDatabaseBuildEpoch).toBe(1_700_000_000_000);
  });

  it('reports asnDatabaseBuildEpoch as null when no metadata exists — never invented (Phase 5C)', async () => {
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
      reader: new MockReader(new Map()), // mock without metadata
    });
    const inspected = await engine.inspectDomain('example.com');
    expect(inspected.asnDatabaseBuildEpoch).toBeNull();
    const invalid = await engine.inspectDomain('bad-domain');
    expect(invalid.asnDatabaseBuildEpoch).toBeNull();
  });
});

/* ------------------------------------------------------------------ */
/* E. General                                                          */
/* ------------------------------------------------------------------ */

describe('E. General engine behavior', () => {
  it('35. rejects invalid domain input without touching DNS', async () => {
    const { engine, resolvers } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
    });
    for (const bad of ['', '   ', 'no-at-label', 'a..b.com', 'localhost', '-bad.com', 'x'.repeat(300)]) {
      const result = await engine.inspectDomain(bad as string);
      expect(result.dnsStatus).toBe('unavailable');
      expect(result.errors[0]).toContain('invalid domain input');
      expect(result.hasMx).toBeNull();
      expect(result.latencyMs).toBe(0);
    }
    const nonString = await engine.inspectDomain(42 as unknown as string);
    expect(nonString.dnsStatus).toBe('unavailable');
    expect(resolvers).toHaveLength(0); // DNS never consulted
  });

  it('36. measures inspection latency', async () => {
    const { engine } = buildEngine({
      timeoutMs: 100,
      buildResolver: () => new MockResolver(healthyBehaviors([{ exchange: 'mx.example.com', priority: 10 }], ['198.51.100.7'])),
    });
    const result = await engine.inspectDomain('example.com');
    expect(Number.isFinite(result.latencyMs)).toBe(true);
    expect(result.latencyMs).toBeGreaterThanOrEqual(0);
  });

  it('37. reports the missing-database diagnostic exactly once (no warning spam)', async () => {
    const { engine, diagnostics } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined),
      loaderError: dnsError('ENOENT'),
    });
    await engine.initialize();
    await engine.initialize(); // idempotent
    await engine.inspectDomain('example.com');
    await engine.inspectDomain('example.com');
    expect(diagnostics).toHaveLength(1);
  });

  it('38. works after explicit initialization (no reload, full result)', async () => {
    const { engine, loaderCalls } = buildEngine({
      buildResolver: () => new MockResolver(healthyBehaviors([{ exchange: 'mx.example.com', priority: 10 }], ['198.51.100.7'])),
      reader: new MockReader(new Map([['198.51.100.7', { asn: 64496, org: 'Example Hosting, Inc.' }]])),
    });
    await engine.initialize();
    expect(loaderCalls).toHaveLength(1);
    const result = await engine.inspectDomain('example.com');
    expect(loaderCalls).toHaveLength(1); // lazy init reused
    expect(result.dnsStatus).toBe('ok');
    expect(result.hasSpf).toBe(true);
    expect(result.hasDmarc).toBe(true);
    expect(result.asnNumber).toBe(64496);
  });

  it('rejects operations after close()', async () => {
    const { engine } = buildEngine({ buildResolver: () => new MockResolver(() => undefined) });
    engine.close();
    await expect(engine.inspectDomain('example.com')).rejects.toThrow(/closed/);
    await expect(engine.initialize()).rejects.toThrow(/closed/);
  });

  it('skips the ASN lookup silently when there is no candidate IP', async () => {
    const { engine } = buildEngine({
      buildResolver: () => new MockResolver(() => undefined), // no MX, no A → no IP
      reader: new MockReader(new Map()),
    });
    const result = await engine.inspectDomain('example.com');
    expect(result.asnNumber).toBeNull();
    expect(result.asnOrg).toBeNull();
    expect(result.errors.some((e) => e.startsWith('asn:'))).toBe(false); // nothing to look up → no noise
  });
});

/* ------------------------------------------------------------------ */
/* Unit checks of the exported helpers                                 */
/* ------------------------------------------------------------------ */

describe('Unit: exported helpers', () => {
  it('normalizeDomainInput accepts registrable domains and rejects the rest', () => {
    expect(normalizeDomainInput(' EXAMPLE.COM ')).toEqual({ valid: true, value: 'example.com' });
    expect(normalizeDomainInput('sub.temp.co.uk').valid).toBe(true);
    expect(normalizeDomainInput('localhost').valid).toBe(false);
    expect(normalizeDomainInput('bad_label.com').valid).toBe(false);
    expect(normalizeDomainInput('example.com.').valid).toBe(false);
    expect(normalizeDomainInput(null).valid).toBe(false);
  });

  it('extractErrorCode is defensive (errno, aggregate, unknown)', () => {
    expect(extractErrorCode(dnsError('ENODATA'))).toBe('ENODATA');
    expect(extractErrorCode(Object.assign(new Error('x'), { errno: 'ESERVFAIL' }))).toBe('ESERVFAIL');
    expect(extractErrorCode(new AggregateError([dnsError('ECONNREFUSED')], 'aggregated'))).toBe('ECONNREFUSED');
    expect(extractErrorCode('weird')).toBe('EUNKNOWN');
  });

  it('joinTxtRecords concatenates chunks per record and trims', () => {
    expect(joinTxtRecords([['v=spf1', ' mx', ' -all'], ['hello', 'world']])).toEqual(['v=spf1 mx -all', 'helloworld']);
    expect(joinTxtRecords(undefined)).toEqual([]);
  });

  it('SPF/DMARC matchers are precise', () => {
    expect(isSpfRecord('v=spf1')).toBe(true);
    expect(isSpfRecord('v=spf1 mx -all')).toBe(true);
    expect(isSpfRecord('V=SPF1 -ALL')).toBe(true);
    expect(isSpfRecord('v=spf10')).toBe(false);
    expect(isSpfRecord('v=spf2.0/mfrom')).toBe(false);
    expect(isDmarcRecord('v=DMARC1; p=none')).toBe(true);
    expect(isDmarcRecord('v=dmarc1')).toBe(true);
    expect(isDmarcRecord('v=DMARC10')).toBe(false);
    expect(isDmarcRecord('prefix v=DMARC1')).toBe(false);
  });

  it('normalizeMxRecords drops malformed rows and flags non-finite priorities', () => {
    const diagnostics: string[] = [];
    const { records, hasNullMx } = normalizeMxRecords(
      [
        { exchange: 'GOOD.Mx.Example.', priority: 20 },
        { exchange: '.', priority: 0 },
        { exchange: '   ', priority: 10 },
        { exchange: 'bad_label_mx', priority: 30 },
        { exchange: 'finite.example', priority: Number.NaN },
      ] as unknown as MxRecord[],
      diagnostics,
    );
    expect(hasNullMx).toBe(true);
    // NaN priority normalizes to 0 → finite.example sorts with "." at 0,
    // before good.mx.example (priority 20). Deterministic either way.
    expect(records.map((r) => r.exchange)).toEqual(['.', 'finite.example', 'good.mx.example']);
    expect(records.find((r) => r.exchange === 'finite.example')?.priority).toBe(0);
    expect(diagnostics.some((d) => d.includes('non-finite priority'))).toBe(true);
    expect(diagnostics.some((d) => d.includes('dropping malformed exchange'))).toBe(true);
  });

  it('normalizes the empty root exchange as Null MX but drops a non-zero-priority empty row', () => {
    const diagnostics: string[] = [];
    const nullMx = normalizeMxRecords([{ exchange: '', priority: 0 }], diagnostics);
    expect(nullMx.hasNullMx).toBe(true);
    expect(nullMx.records).toEqual([{ exchange: '.', priority: 0 }]);
    expect(diagnostics).toEqual([]);

    const malformed = normalizeMxRecords([{ exchange: '', priority: 10 }], diagnostics);
    expect(malformed.hasNullMx).toBe(false);
    expect(malformed.records).toEqual([]);
    expect(diagnostics.some((d) => d.includes('dropping malformed exchange'))).toBe(true);
  });
});
