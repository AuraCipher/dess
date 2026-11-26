/**
 * [DESS] Phase 6K.3/6K.4 — host DNS resolver health diagnostics.
 *
 * Fully offline: resolver discovery is exercised through injected file/command
 * doubles, every DNS query through a controlled resolver factory, DnsIntel
 * through an injected fake, and time through a manual clock. No external DNS
 * access, database, server or operating-system change is required.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  DEFAULT_RESOLV_CONF_PATH,
  discoverHostDns,
  isStubAddress,
  isVpnLikeName,
  parseNmcliActiveConnections,
  parseNmcliDnsFields,
  parseResolvConf,
  parseResolvectlStatus,
} from '../src/core/dns-health/discovery';
import {
  answerSignature,
  buildConsistency,
  buildMetrics,
  buildPathComparisons,
  buildVariationSummary,
  canonicalizeAnswers,
  canonicalizeCnameChain,
  classifyHealthError,
  comparisonSignature,
  computeLatencyStats,
  computeMetrics,
  DnsHealthTimeoutError,
  isDefinitiveOutcome,
  isFailureOutcome,
  normalizeAddressResponse,
  percent,
} from '../src/core/dns-health/metrics';
import {
  buildReadiness,
  buildRecommendations,
  qualifyDnsHealth,
} from '../src/core/dns-health/qualification';
import {
  formatResolverServer,
  runDnsHealthDiagnostic,
} from '../src/core/dns-health/run';
import type {
  DiscoveredUpstream,
  DnsHealthAnswerMetadata,
  DnsHealthClock,
  DnsHealthMetrics,
  DnsHealthQueryRecord,
  DnsHealthRecordType,
  DnsHealthReport,
  DnsHealthResolver,
  DnsHealthResolverFactory,
  DnsIntelInspection,
  DnsIntelLike,
  HostDnsDiscovery,
} from '../src/core/dns-health/types';
import {
  DNS_HEALTH_RECORD_TYPES,
  DNS_INTEL_BUDGET_MS,
  DNS_INTEL_RECORD_TYPES,
} from '../src/core/dns-health/types';
import type { DnsInspectionResult } from '../src/core/engine/dns-intel';
import {
  parseDnsHealthCliArgs,
  runDnsHealthCli,
  type DnsHealthCliIo,
} from '../scripts/diagnose-dns';

/* ------------------------------------------------------------------ */
/* Doubles                                                             */
/* ------------------------------------------------------------------ */

function dnsError(code: string): NodeJS.ErrnoException {
  const error: NodeJS.ErrnoException = new Error(code);
  error.code = code;
  return error;
}

/**
 * Deterministic clock. `now` only moves when a scheduled deadline fires, so
 * successful queries have zero synthetic latency while timeouts advance the
 * clock by exactly the configured deadline. Real zero-delay timers only wake
 * the event loop; they do not decide the logical time.
 */
class TestClock implements DnsHealthClock {
  private current = 0;
  private nextId = 1;
  private readonly timers = new Map<
    number,
    { handle: ReturnType<typeof setTimeout>; due: number; callback: () => void; cancelled: boolean }
  >();

  now(): number {
    return this.current;
  }

  setTimeout(callback: () => void, ms: number): unknown {
    const id = this.nextId;
    this.nextId += 1;
    const due = this.current + ms;
    const handle = setTimeout(() => {
      const timer = this.timers.get(id);
      if (timer === undefined || timer.cancelled) return;
      this.timers.delete(id);
      this.current = Math.max(this.current, timer.due);
      timer.callback();
    }, 0);
    this.timers.set(id, { handle, due, callback, cancelled: false });
    return id;
  }

  clearTimeout(handle: unknown): void {
    const id = typeof handle === 'number' ? handle : -1;
    const timer = this.timers.get(id);
    if (timer === undefined) return;
    timer.cancelled = true;
    clearTimeout(timer.handle);
    this.timers.delete(id);
  }
}

type ResolverMethod = 'resolve4' | 'resolve6' | 'resolveMx' | 'resolveTxt';
type ResolverHandler = (
  method: ResolverMethod,
  name: string,
  servers: readonly string[],
) => unknown | Promise<unknown>;

interface RecordedCall {
  readonly method: ResolverMethod;
  readonly name: string;
  readonly servers: readonly string[];
}

function makeResolverFactory(
  handler: ResolverHandler,
  calls: RecordedCall[],
): DnsHealthResolverFactory {
  return (servers): DnsHealthResolver => {
    let cancelled = false;
    const invoke = async (method: ResolverMethod, name: string): Promise<unknown> => {
      calls.push({ method, name, servers });
      if (cancelled) throw dnsError('ECANCELLED');
      return handler(method, name, servers);
    };
    return {
      resolve4: async (name) => (await invoke('resolve4', name)) as string[],
      resolve6: async (name) => (await invoke('resolve6', name)) as string[],
      resolveMx: async (name) => (await invoke('resolveMx', name)) as { exchange: string; priority: number }[],
      resolveTxt: async (name) => (await invoke('resolveTxt', name)) as string[][],
      cancel: () => {
        cancelled = true;
      },
    };
  };
}

const healthyHandler: ResolverHandler = (method, name) => {
  switch (method) {
    case 'resolve4':
      return ['192.0.2.10'];
    case 'resolve6':
      return ['2001:db8::10'];
    case 'resolveMx':
      return [{ exchange: 'mail.example.com', priority: 10 }];
    case 'resolveTxt':
      return name.startsWith('_dmarc.') ? [['v=DMARC1; p=none']] : [['v=spf1 -all']];
  }
};

const PRIMARY: DiscoveredUpstream = {
  address: '8.8.8.8',
  role: 'primary',
  interfaceName: 'enp2s0',
  source: 'resolvectl',
  vpnAssociated: false,
};

const SECONDARY: DiscoveredUpstream = {
  address: '103.148.154.251',
  role: 'secondary',
  interfaceName: 'enp2s0',
  source: 'resolvectl',
  vpnAssociated: false,
};

function makeDiscovery(
  upstreams: readonly DiscoveredUpstream[] = [PRIMARY, SECONDARY],
  overrides: Partial<HostDnsDiscovery> = {},
): HostDnsDiscovery {
  return {
    resolvConf: {
      path: DEFAULT_RESOLV_CONF_PATH,
      available: true,
      nameservers: ['127.0.0.53'],
      invalidNameservers: [],
      options: ['edns0', 'trust-ad'],
      search: ['.'],
      stubActive: true,
      readError: null,
    },
    systemdResolved: {
      available: true,
      globalMode: 'stub',
      links: [
        {
          index: 2,
          interfaceName: 'enp2s0',
          currentScopes: ['DNS'],
          currentDnsServer: upstreams[0]?.address ?? null,
          dnsServers: upstreams.map((upstream) => upstream.address),
          dnsDomains: ['~.'],
          vpnAssociated: false,
        },
      ],
      errorCode: null,
    },
    networkManager: {
      available: true,
      activeConnections: [
        {
          name: 'Wired connection 1',
          type: '802-3-ethernet',
          device: 'enp2s0',
          ipv4Dns: [],
          ipv6Dns: [],
          ipv4IgnoreAutoDns: false,
          ipv6IgnoreAutoDns: false,
          vpnAssociated: false,
          dnsReadError: null,
        },
      ],
      errorCode: null,
    },
    vpn: { observed: false, interfaceNames: [], note: 'no VPN resolver observed' },
    upstreams,
    stubActive: true,
    limitations: [],
    readOnly: true,
    ...overrides,
  };
}

function makeDnsResult(
  domain: string,
  overrides: Partial<DnsInspectionResult> = {},
): DnsInspectionResult {
  return {
    domain,
    dnsStatus: 'ok',
    hasMx: true,
    mxRecords: [{ exchange: 'mail.example.com', priority: 10 }],
    mxHosts: ['mail.example.com'],
    primaryMxHost: 'mail.example.com',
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
    latencyMs: 40,
    errors: [],
    ...overrides,
  };
}

function makeDnsIntel(
  resultFor: (domain: string, call: number) => DnsInspectionResult = (domain) => makeDnsResult(domain),
): { factory: () => DnsIntelLike; calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    factory: () => ({
      inspectDomain: async (domain: string) => {
        calls.push(domain);
        return resultFor(domain, calls.length);
      },
      close: () => undefined,
    }),
  };
}

function baseRecord(overrides: Partial<DnsHealthQueryRecord> = {}): DnsHealthQueryRecord {
  return {
    resolverId: 'os',
    resolverKind: 'os',
    resolverRole: 'os',
    upstreamAddress: null,
    interfaceName: null,
    control: 'example.com',
    queryName: 'example.com',
    recordType: 'A',
    round: 1,
    observation: 'first',
    durationMs: 10,
    outcome: 'ok',
    errorCode: null,
    diagnostic: null,
    answers: ['192.0.2.10'],
    ...overrides,
  };
}

/** Address observation with TTL/order/CNAME metadata for semantic tests. */
function addressRecord(
  overrides: Partial<DnsHealthQueryRecord> = {},
  metadata: Partial<DnsHealthAnswerMetadata> = {},
): DnsHealthQueryRecord {
  const answers = overrides.answers ?? ['192.0.2.10'];
  return baseRecord({
    ...overrides,
    answerMetadata: {
      rawAnswers: [...answers],
      ttlSeconds: answers.map(() => 300),
      cnameChain: [],
      cnameStatus: 'absent',
      cnameErrorCode: null,
      cnameDurationMs: 1,
      malformedAnswers: [],
      ...metadata,
    },
  });
}

function answerFor(recordType: DnsHealthRecordType): string[] {
  switch (recordType) {
    case 'A':
      return ['192.0.2.10'];
    case 'AAAA':
      return ['2001:db8::10'];
    case 'MX':
      return ['10 mail.example.com'];
    case 'TXT':
      return ['v=spf1 -all'];
    case 'DMARC':
      return ['v=DMARC1; p=none'];
  }
}

function dnsIntelAnswerFor(recordType: (typeof DNS_INTEL_RECORD_TYPES)[number]): string[] {
  switch (recordType) {
    case 'A':
      return ['192.0.2.10'];
    case 'MX':
      return ['10 mail.example.com'];
    case 'TXT':
      return ['SPF_PRESENT'];
    case 'DMARC':
      return ['DMARC_PRESENT'];
  }
}

interface MatrixOptions {
  readonly controls?: readonly string[];
  readonly rounds?: number;
  readonly upstreams?: readonly DiscoveredUpstream[];
}

/** Builds a complete, healthy matrix without any I/O. */
function buildMatrix(options: MatrixOptions = {}): DnsHealthQueryRecord[] {
  const controls = options.controls ?? ['example.com'];
  const rounds = options.rounds ?? 2;
  const upstreams = options.upstreams ?? [PRIMARY, SECONDARY];
  const records: DnsHealthQueryRecord[] = [];

  for (let round = 1; round <= rounds; round += 1) {
    const observation = round === 1 ? 'first' : 'repeated';
    for (const control of controls) {
      for (const recordType of DNS_HEALTH_RECORD_TYPES) {
        records.push(
          baseRecord({
            control,
            queryName: recordType === 'DMARC' ? `_dmarc.${control}` : control,
            recordType,
            round,
            observation,
            answers: answerFor(recordType),
          }),
        );
        for (const upstream of upstreams) {
          records.push(
            baseRecord({
              resolverId: `upstream:${upstream.address}`,
              resolverKind: 'upstream',
              resolverRole: upstream.role,
              upstreamAddress: upstream.address,
              interfaceName: upstream.interfaceName,
              control,
              queryName: recordType === 'DMARC' ? `_dmarc.${control}` : control,
              recordType,
              round,
              observation,
              answers: answerFor(recordType),
            }),
          );
        }
      }
      for (const recordType of DNS_INTEL_RECORD_TYPES) {
        records.push(
          baseRecord({
            resolverId: 'dnsintel',
            resolverKind: 'dnsintel',
            resolverRole: 'dnsintel',
            control,
            queryName: recordType === 'DMARC' ? `_dmarc.${control}` : control,
            recordType,
            round,
            observation,
            answers: dnsIntelAnswerFor(recordType),
          }),
        );
      }
    }
  }
  return records;
}

function healthyInspections(controls: readonly string[], rounds: number): DnsIntelInspection[] {
  const inspections: DnsIntelInspection[] = [];
  for (let round = 1; round <= rounds; round += 1) {
    for (const control of controls) {
      inspections.push({
        control,
        round,
        durationMs: 50,
        latencyMs: 40,
        dnsStatus: 'ok',
        withinBudget: true,
        errorCode: null,
        errors: [],
      });
    }
  }
  return inspections;
}

function qualificationFor(
  records: readonly DnsHealthQueryRecord[],
  options: {
    readonly discovery?: HostDnsDiscovery;
    readonly rounds?: number;
    readonly controls?: readonly string[];
    readonly inspections?: readonly DnsIntelInspection[];
    readonly overallDeadlineExceeded?: boolean;
  } = {},
) {
  const controls = options.controls ?? ['example.com'];
  const rounds = options.rounds ?? 2;
  return qualifyDnsHealth({
    records,
    inspections: options.inspections ?? healthyInspections(controls, rounds),
    consistency: buildConsistency(records),
    discovery: options.discovery ?? makeDiscovery(),
    rounds,
    controls,
    overallDeadlineExceeded: options.overallDeadlineExceeded ?? false,
  });
}

/* ------------------------------------------------------------------ */
/* A. Discovery parsing                                                */
/* ------------------------------------------------------------------ */

describe('A. Host resolver discovery parsing', () => {
  it('1. parses resolv.conf nameservers, comments, options and search', () => {
    const info = parseResolvConf(
      [
        '# managed by systemd-resolved',
        'nameserver 127.0.0.53',
        'nameserver 8.8.8.8 # primary',
        'nameserver 2001:4860:4860::8888',
        'nameserver [2606:4700:4700::1111]',
        'nameserver not-an-ip',
        'options edns0 trust-ad',
        'search example.com',
      ].join('\n'),
    );
    expect(info.available).toBe(true);
    expect(info.nameservers).toEqual([
      '127.0.0.53',
      '8.8.8.8',
      '2001:4860:4860::8888',
      '2606:4700:4700::1111',
    ]);
    expect(info.invalidNameservers).toEqual(['not-an-ip']);
    expect(info.options).toEqual(['edns0', 'trust-ad']);
    expect(info.search).toEqual(['example.com']);
    expect(info.stubActive).toBe(true);
  });

  it('2. parses IPv4 and IPv6 link DNS and detects a stub global mode', () => {
    const info = parseResolvectlStatus(
      [
        'Global',
        '         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported',
        '  resolv.conf mode: stub',
        '',
        'Link 2 (enp2s0)',
        '    Current Scopes: DNS',
        '         Protocols: +DefaultRoute',
        'Current DNS Server: 8.8.8.8',
        '       DNS Servers: 8.8.8.8 2001:4860:4860::8888',
        '        DNS Domain: ~.',
        '',
        'Link 7 (proton0)',
        '    Current Scopes: DNS',
        '       DNS Servers: 10.2.0.1',
      ].join('\n'),
    );
    expect(info.available).toBe(true);
    expect(info.globalMode).toBe('stub');
    expect(info.links).toHaveLength(2);
    expect(info.links[0]).toMatchObject({
      index: 2,
      interfaceName: 'enp2s0',
      currentDnsServer: '8.8.8.8',
      dnsServers: ['8.8.8.8', '2001:4860:4860::8888'],
      vpnAssociated: false,
    });
    expect(info.links[1].interfaceName).toBe('proton0');
    expect(info.links[1].vpnAssociated).toBe(true);
  });

  it('3. parses escaped nmcli active connections and explicit DNS fields', () => {
    const connections = parseNmcliActiveConnections(
      [
        'Wired connection 1:a4034c32-abb8-3923-84c4-48db8d98a36b:802-3-ethernet:enp2s0',
        'Work\\: VPN:11111111-2222-3333-4444-555555555555:vpn:tun0',
      ].join('\n'),
    );
    expect(connections).toEqual([
      { name: 'Wired connection 1', type: '802-3-ethernet', device: 'enp2s0' },
      { name: 'Work: VPN', type: 'vpn', device: 'tun0' },
    ]);

    const fields = parseNmcliDnsFields(
      [
        'ipv4.dns:                               8.8.8.8,1.1.1.1',
        'ipv4.ignore-auto-dns:                   no',
        'ipv6.dns:                               2001:4860:4860::8888',
        'ipv6.ignore-auto-dns:                   yes',
      ].join('\n'),
    );
    expect(fields.ipv4Dns).toEqual(['8.8.8.8', '1.1.1.1']);
    expect(fields.ipv6Dns).toEqual(['2001:4860:4860::8888']);
    expect(fields.ipv4IgnoreAutoDns).toBe(false);
    expect(fields.ipv6IgnoreAutoDns).toBe(true);
  });

  it('4. recognizes stub addresses and VPN-like interface names', () => {
    expect(isStubAddress('127.0.0.53')).toBe(true);
    expect(isStubAddress('127.0.0.54')).toBe(true);
    expect(isStubAddress('8.8.8.8')).toBe(false);
    expect(isVpnLikeName('proton0')).toBe(true);
    expect(isVpnLikeName('wg0')).toBe(true);
    expect(isVpnLikeName('tun0')).toBe(true);
    expect(isVpnLikeName('enp2s0')).toBe(false);
  });

  it('5. discovers isolated upstreams with primary/secondary roles and no stub', async () => {
    const commands: Array<{ command: string; args: readonly string[] }> = [];
    const discovery = await discoverHostDns({
      readFile: () => 'nameserver 127.0.0.53\n',
      runCommand: async (command, args) => {
        commands.push({ command, args });
        if (command === 'resolvectl') {
          return {
            ok: true,
            stdout: [
              'Global',
              '  resolv.conf mode: stub',
              'Link 2 (enp2s0)',
              '    Current Scopes: DNS',
              'Current DNS Server: 8.8.8.8',
              '       DNS Servers: 8.8.8.8 103.148.154.251',
            ].join('\n'),
            stderr: '',
            errorCode: null,
          };
        }
        if (command === 'nmcli' && args.includes('--active')) {
          return {
            ok: true,
            stdout: 'Wired connection 1:uuid:802-3-ethernet:enp2s0\n',
            stderr: '',
            errorCode: null,
          };
        }
        return {
          ok: true,
          stdout: 'ipv4.dns:                                --\n',
          stderr: '',
          errorCode: null,
        };
      },
    });

    expect(discovery.upstreams).toEqual([
      {
        address: '8.8.8.8',
        role: 'primary',
        interfaceName: 'enp2s0',
        source: 'resolvectl',
        vpnAssociated: false,
      },
      {
        address: '103.148.154.251',
        role: 'secondary',
        interfaceName: 'enp2s0',
        source: 'resolvectl',
        vpnAssociated: false,
      },
    ]);
    expect(discovery.stubActive).toBe(true);
    expect(discovery.readOnly).toBe(true);
    expect(commands.every((entry) => entry.command === 'resolvectl' || entry.command === 'nmcli')).toBe(true);
    const readOnlyArgs = commands.flatMap((entry) => [...entry.args]).join(' ');
    expect(readOnlyArgs).not.toMatch(/\b(set|modify|add|delete|up|down|reload|restart)\b/);
  });

  it('6. reports missing utilities as limitations instead of guessing', async () => {
    const discovery = await discoverHostDns({
      readFile: () => 'nameserver 127.0.0.53\n',
      runCommand: async () => ({ ok: false, stdout: '', stderr: '', errorCode: 'ENOENT' }),
    });
    expect(discovery.systemdResolved.available).toBe(false);
    expect(discovery.systemdResolved.errorCode).toBe('ENOENT');
    expect(discovery.networkManager.available).toBe(false);
    expect(discovery.upstreams).toEqual([]);
    expect(discovery.limitations.some((line) => line.includes('resolvectl status unavailable'))).toBe(true);
    expect(discovery.limitations.some((line) => line.includes('NetworkManager DNS details unavailable'))).toBe(true);
    expect(discovery.limitations.some((line) => line.includes('no non-stub upstream'))).toBe(true);
    expect(discovery.readOnly).toBe(true);
  });

  it('7. includes explicitly configured NetworkManager DNS and VPN links', async () => {
    const discovery = await discoverHostDns({
      readFile: () => 'nameserver 127.0.0.53\n',
      runCommand: async (command, args) => {
        if (command === 'resolvectl') {
          return {
            ok: true,
            stdout: [
              'Global',
              '  resolv.conf mode: stub',
              'Link 9 (proton0)',
              '    Current Scopes: DNS',
              '       DNS Servers: 10.2.0.1',
            ].join('\n'),
            stderr: '',
            errorCode: null,
          };
        }
        if (args.includes('--active')) {
          return {
            ok: true,
            stdout: 'Wired connection 1:uuid:802-3-ethernet:enp2s0\n',
            stderr: '',
            errorCode: null,
          };
        }
        return {
          ok: true,
          stdout: [
            'ipv4.dns:                               9.9.9.9',
            'ipv4.ignore-auto-dns:                   yes',
            'ipv6.dns:                               2620:fe::fe',
            'ipv6.ignore-auto-dns:                   no',
          ].join('\n'),
          stderr: '',
          errorCode: null,
        };
      },
    });

    expect(discovery.upstreams.map((upstream) => upstream.address)).toEqual([
      '10.2.0.1',
      '9.9.9.9',
      '2620:fe::fe',
    ]);
    expect(discovery.upstreams.find((upstream) => upstream.address === '10.2.0.1')?.vpnAssociated).toBe(true);
    expect(discovery.vpn.observed).toBe(true);
    expect(discovery.vpn.interfaceNames).toContain('proton0');
  });

  it('7b. merges an opaque interface with the NetworkManager wireguard type', async () => {
    const discovery = await discoverHostDns({
      readFile: () => 'nameserver 127.0.0.53\n',
      runCommand: async (command, args) => {
        if (command === 'resolvectl') {
          return {
            ok: true,
            stdout: [
              'Global',
              '  resolv.conf mode: stub',
              'Link 13 (cissoc)',
              '    Current Scopes: DNS',
              '       DNS Servers: 1.1.1.1 8.8.8.8',
            ].join('\n'),
            stderr: '',
            errorCode: null,
          };
        }
        if (args.includes('--active')) {
          return {
            ok: true,
            stdout: 'cissoc:uuid:wireguard:cissoc\n',
            stderr: '',
            errorCode: null,
          };
        }
        return { ok: true, stdout: 'ipv4.dns: --\n', stderr: '', errorCode: null };
      },
    });
    expect(discovery.systemdResolved.links.find((link) => link.interfaceName === 'cissoc')?.vpnAssociated).toBe(
      true,
    );
    expect(
      discovery.upstreams.find((upstream) => upstream.address === '1.1.1.1'),
    ).toMatchObject({ vpnAssociated: true, interfaceName: 'cissoc' });
    expect(discovery.vpn.observed).toBe(true);
  });

  it('8. records an unreadable resolv.conf without throwing', async () => {
    const discovery = await discoverHostDns({
      readFile: () => {
        throw dnsError('EACCES');
      },
      runCommand: async () => ({ ok: false, stdout: '', stderr: '', errorCode: 'ENOENT' }),
    });
    expect(discovery.resolvConf.available).toBe(false);
    expect(discovery.resolvConf.readError).toBe('EACCES');
    expect(discovery.limitations.some((line) => line.includes('resolv.conf could not be read'))).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* B. Classification and metrics                                       */
/* ------------------------------------------------------------------ */

describe('B. Query classification and metrics', () => {
  it('9. classifies definitive absence, hard failures and cancellation', () => {
    expect(classifyHealthError(dnsError('ENODATA')).outcome).toBe('nodata');
    expect(classifyHealthError(dnsError('ENOTFOUND')).outcome).toBe('nxdomain');
    expect(classifyHealthError(dnsError('ESERVFAIL')).outcome).toBe('servfail');
    expect(classifyHealthError(dnsError('SERVFAIL')).outcome).toBe('servfail');
    expect(classifyHealthError(dnsError('EREFUSED')).outcome).toBe('refused');
    expect(classifyHealthError(dnsError('ECONNREFUSED')).outcome).toBe('refused');
    expect(classifyHealthError(dnsError('ETIMEDOUT')).outcome).toBe('timeout');
    expect(classifyHealthError(dnsError('ECANCELLED')).outcome).toBe('cancelled');
    expect(classifyHealthError(dnsError('EAI_AGAIN')).outcome).toBe('resolver_error');
    expect(classifyHealthError(new DnsHealthTimeoutError(2000))).toMatchObject({
      outcome: 'timeout',
      errorCode: 'EDESSQUERYTIMEOUT',
    });
    expect(isDefinitiveOutcome('ok')).toBe(true);
    expect(isDefinitiveOutcome('nodata')).toBe(true);
    expect(isDefinitiveOutcome('nxdomain')).toBe(true);
    expect(isDefinitiveOutcome('servfail')).toBe(false);
    expect(isFailureOutcome('timeout')).toBe(true);
  });

  it('10. canonicalizes A/AAAA/MX/TXT answers deterministically', () => {
    expect(canonicalizeAnswers('A', ['192.0.2.2', '192.0.2.1', '192.0.2.1'])).toEqual([
      '192.0.2.1',
      '192.0.2.2',
    ]);
    expect(canonicalizeAnswers('AAAA', ['2001:DB8::2', '2001:db8::1'])).toEqual([
      '2001:db8::1',
      '2001:db8::2',
    ]);
    expect(
      canonicalizeAnswers('MX', [
        { exchange: 'MX2.Example.COM.', priority: 20 },
        { exchange: 'mx1.example.com', priority: 10 },
        { exchange: '', priority: 0 },
      ]),
    ).toEqual(['0 .', '10 mx1.example.com', '20 mx2.example.com']);
    expect(canonicalizeAnswers('TXT', [['v=spf1 ', '-all'], ['v=DMARC1; p=none']])).toEqual([
      'v=DMARC1; p=none',
      'v=spf1 -all',
    ]);
    expect(answerSignature('nodata', [])).toBe('nodata:');
    expect(answerSignature('ok', ['a', 'b'])).toBe('ok:a\u0000b');
  });

  it('11. computes median, nearest-rank P95 and maximum latency', () => {
    expect(computeLatencyStats([])).toEqual({ samples: 0, medianMs: null, p95Ms: null, maxMs: null });
    expect(computeLatencyStats([10, 20, 30, 40])).toEqual({
      samples: 4,
      medianMs: 25,
      p95Ms: 40,
      maxMs: 40,
    });
    expect(computeLatencyStats([50, 10, 30, 20, 40])).toEqual({
      samples: 5,
      medianMs: 30,
      p95Ms: 50,
      maxMs: 50,
    });
    const twenty = Array.from({ length: 20 }, (_, index) => index + 1);
    expect(computeLatencyStats(twenty)).toEqual({
      samples: 20,
      medianMs: 10.5,
      p95Ms: 19,
      maxMs: 20,
    });
    expect(percent(1, 3)).toBe(33.33);
    expect(percent(0, 0)).toBe(0);
  });

  it('12. counts success, definitive absence and every failure class', () => {
    const records: DnsHealthQueryRecord[] = [
      baseRecord({ outcome: 'ok' }),
      baseRecord({ outcome: 'ok' }),
      baseRecord({ outcome: 'nodata', answers: [] }),
      baseRecord({ outcome: 'nxdomain', answers: [] }),
      baseRecord({ outcome: 'servfail', answers: [] }),
      baseRecord({ outcome: 'refused', answers: [] }),
      baseRecord({ outcome: 'timeout', answers: [] }),
      baseRecord({ outcome: 'cancelled', answers: [] }),
      baseRecord({ outcome: 'resolver_error', answers: [] }),
    ];
    const metrics = computeMetrics(records, {
      resolverId: 'upstream:8.8.8.8',
      resolverKind: 'upstream',
      resolverRole: 'primary',
      upstreamAddress: '8.8.8.8',
      interfaceName: 'enp2s0',
    });
    expect(metrics).toMatchObject({
      total: 9,
      ok: 2,
      nodata: 1,
      nxdomain: 1,
      definitive: 4,
      servfail: 1,
      refused: 1,
      timeout: 1,
      cancelled: 1,
      resolverError: 1,
      failures: 5,
      answeredPercent: 22.22,
      definitiveAbsencePercent: 22.22,
      definitivePercent: 44.44,
      failurePercent: 55.56,
    });
    expect(metrics.latency.samples).toBe(4);
  });

  it('13. detects repeated-round consistency and inconsistency', () => {
    const consistent = buildConsistency([
      baseRecord({ round: 1 }),
      baseRecord({ round: 2, observation: 'repeated' }),
    ]);
    expect(consistent).toHaveLength(1);
    expect(consistent[0].consistent).toBe(true);

    const inconsistent = buildConsistency([
      baseRecord({ round: 1, answers: ['192.0.2.10'] }),
      baseRecord({ round: 2, observation: 'repeated', answers: ['192.0.2.11'] }),
    ]);
    expect(inconsistent[0].consistent).toBe(false);

    const single = buildConsistency([baseRecord({ round: 1 })]);
    expect(single[0].consistent).toBeNull();
  });

  it('14. normalizes TXT/DMARC presence for cross-path comparison', () => {
    const rawSpf = baseRecord({ recordType: 'TXT', answers: ['v=spf1 -all'] });
    const dnsIntelSpf = baseRecord({
      resolverId: 'dnsintel',
      resolverKind: 'dnsintel',
      resolverRole: 'dnsintel',
      recordType: 'TXT',
      answers: ['SPF_PRESENT'],
    });
    const rawNoSpf = baseRecord({ recordType: 'TXT', outcome: 'nodata', answers: [] });
    const dnsIntelNoSpf = baseRecord({
      resolverId: 'dnsintel',
      resolverKind: 'dnsintel',
      resolverRole: 'dnsintel',
      recordType: 'TXT',
      outcome: 'nodata',
      answers: [],
    });
    expect(comparisonSignature(rawSpf)).toBe('SPF_PRESENT');
    expect(comparisonSignature(dnsIntelSpf)).toBe('SPF_PRESENT');
    expect(comparisonSignature(rawNoSpf)).toBe('SPF_ABSENT');
    expect(comparisonSignature(dnsIntelNoSpf)).toBe('SPF_ABSENT');

    const comparisons = buildPathComparisons([rawSpf, dnsIntelSpf], ['example.com'], 1);
    expect(comparisons.find((entry) => entry.recordType === 'TXT')?.consistent).toBe(true);
  });

  it('15. builds per-resolver, per-path and overall metrics deterministically', () => {
    const records = buildMatrix({ rounds: 1, upstreams: [PRIMARY] });
    const metrics = buildMetrics(records);
    expect(metrics.byResolver.map((entry) => entry.resolverId)).toEqual([
      'os',
      'upstream:8.8.8.8',
      'dnsintel',
    ]);
    expect(metrics.byResolver.map((entry) => entry.total)).toEqual([5, 5, 4]);
    expect(metrics.byPath.map((entry) => entry.resolverKind)).toEqual(['os', 'upstream', 'dnsintel']);
    expect(metrics.overall.total).toBe(14);
    expect(metrics.overall.failures).toBe(0);
  });
});

/* ------------------------------------------------------------------ */
/* C. Qualification and recommendations                                */
/* ------------------------------------------------------------------ */

describe('C. Qualification and operator recommendations', () => {
  it('16. qualifies a complete healthy two-round matrix', () => {
    const records = buildMatrix({ rounds: 2 });
    const result = qualificationFor(records);
    expect(result.result).toBe('QUALIFIED');
    expect(result.unmetReasons).toEqual([]);
    expect(result.conditions.every((condition) => condition.met === true)).toBe(true);
  });

  it('17. does not qualify on one successful round', () => {
    const records = buildMatrix({ rounds: 1 });
    const result = qualificationFor(records, { rounds: 1 });
    expect(result.result).toBe('INCONCLUSIVE');
    expect(result.conditions.find((condition) => condition.id === 'sufficient_rounds')?.met).toBe(false);
    expect(result.unmetReasons.some((reason) => reason.includes('single round'))).toBe(true);
  });

  it('18. does not qualify without an isolated upstream', () => {
    const records = buildMatrix({ rounds: 2, upstreams: [] });
    const result = qualificationFor(records, { discovery: makeDiscovery([]) });
    expect(result.result).toBe('INCONCLUSIVE');
    expect(result.conditions.find((condition) => condition.id === 'all_paths_complete')?.met).toBe(false);
    expect(result.unmetReasons.some((reason) => reason.includes('no non-stub upstream'))).toBe(true);
  });

  it('19. blocks qualification for one SERVFAIL, REFUSED, timeout or cancellation', () => {
    for (const outcome of ['servfail', 'refused', 'timeout', 'cancelled', 'resolver_error'] as const) {
      const records = buildMatrix({ rounds: 2 });
      records[0] = { ...records[0], outcome, answers: [], errorCode: outcome };
      const result = qualificationFor(records);
      expect(result.result, outcome).toBe('NOT_QUALIFIED');
      expect(
        result.conditions.find((condition) => condition.id === 'no_query_failures')?.met,
        outcome,
      ).toBe(false);
    }
  });

  it('20. blocks qualification for repeated failures on one path', () => {
    const records = buildMatrix({ rounds: 2 });
    const indexes = records
      .map((record, index) => ({ record, index }))
      .filter(({ record }) => record.resolverId === `upstream:${SECONDARY.address}`)
      .map(({ index }) => index);
    for (const index of indexes.slice(0, 2)) {
      records[index] = { ...records[index], outcome: 'servfail', answers: [] };
    }
    const result = qualificationFor(records);
    expect(result.result).toBe('NOT_QUALIFIED');
    const repeated = result.conditions.find((condition) => condition.id === 'no_repeated_path_failures');
    expect(repeated?.met).toBe(false);
    expect(repeated?.detail).toContain(SECONDARY.address);
  });

  it('21. accepts valid A/AAAA rotation but blocks non-address answer contradictions', () => {
    const records = buildMatrix({ rounds: 2 });
    const first = records.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'A' && record.round === 1,
    );
    const second = records.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'A' && record.round === 2,
    );
    if (first === undefined || second === undefined) throw new Error('matrix fixture incomplete');
    second.answers = ['192.0.2.99'];
    const accepted = qualificationFor(records);
    expect(accepted.result).toBe('QUALIFIED');
    const acceptedCondition = accepted.conditions.find(
      (condition) => condition.id === 'consistent_repeated_answers',
    );
    expect(acceptedCondition?.met).toBe(true);
    expect(acceptedCondition?.detail).toContain('valid address rotation');

    const nonAddress = buildMatrix({ rounds: 2 });
    const mxFirst = nonAddress.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'MX' && record.round === 1,
    );
    const mxSecond = nonAddress.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'MX' && record.round === 2,
    );
    if (mxFirst === undefined || mxSecond === undefined) throw new Error('matrix fixture incomplete');
    mxSecond.answers = ['20 mail2.example.com'];
    const blocked = qualificationFor(nonAddress);
    expect(blocked.result).toBe('NOT_QUALIFIED');
    expect(
      blocked.conditions.find((condition) => condition.id === 'consistent_repeated_answers')?.met,
    ).toBe(false);
  });

  it('22. blocks qualification for a missing matrix cell or deadline exhaustion', () => {
    const incomplete = buildMatrix({ rounds: 2 }).slice(1);
    const missing = qualificationFor(incomplete);
    expect(missing.result).toBe('NOT_QUALIFIED');
    expect(missing.conditions.find((condition) => condition.id === 'all_paths_complete')?.met).toBe(false);

    const deadline = qualificationFor(buildMatrix({ rounds: 2 }), {
      overallDeadlineExceeded: true,
    });
    expect(deadline.result).toBe('NOT_QUALIFIED');
    expect(deadline.conditions.find((condition) => condition.id === 'no_overall_deadline')?.met).toBe(false);
  });

  it('23. blocks qualification when DnsIntel is degraded or over its 800 ms budget', () => {
    const records = buildMatrix({ rounds: 2 });
    const inspections = healthyInspections(['example.com'], 2);
    inspections[0] = {
      ...inspections[0],
      dnsStatus: 'degraded',
      withinBudget: false,
      latencyMs: DNS_INTEL_BUDGET_MS + 1,
      errors: ['txt: ETIMEDOUT: query timed out'],
    };
    const result = qualificationFor(records, { inspections });
    expect(result.result).toBe('NOT_QUALIFIED');
    expect(result.conditions.find((condition) => condition.id === 'dnsintel_budget')?.met).toBe(false);
  });

  it('24. makes a secondary-only failure explicit while the primary succeeds', () => {
    const records = buildMatrix({ rounds: 2 });
    for (const record of records) {
      if (record.resolverId === `upstream:${SECONDARY.address}`) {
        records[records.indexOf(record)] = {
          ...record,
          outcome: 'servfail',
          answers: [],
          errorCode: 'ESERVFAIL',
        };
      }
    }
    const metrics = buildMetrics(records);
    const consistency = buildConsistency(records);
    const inspections = healthyInspections(['example.com'], 2);
    const qualification = qualificationFor(records);
    const recommendations = buildRecommendations({
      discovery: makeDiscovery(),
      metrics,
      consistency,
      inspections,
      qualification,
    });
    const secondary = recommendations.find(
      (entry) => entry.code === 'PRIMARY_HEALTHY_SECONDARY_UNRELIABLE',
    );
    expect(secondary).toBeDefined();
    expect(secondary?.message).toContain('SERVFAIL');
    expect(secondary?.manualApprovalRequired).toBe(true);
    expect(recommendations.some((entry) => entry.code === 'NO_ACTION_REQUIRED')).toBe(false);
  });

  it('25. recommends an OS-path investigation when direct upstreams are clean', () => {
    const records = buildMatrix({ rounds: 2 });
    for (const record of records) {
      if (record.resolverId === 'os') {
        records[records.indexOf(record)] = { ...record, outcome: 'timeout', answers: [] };
      }
    }
    const metrics = buildMetrics(records);
    const recommendations = buildRecommendations({
      discovery: makeDiscovery(),
      metrics,
      consistency: buildConsistency(records),
      inspections: healthyInspections(['example.com'], 2),
      qualification: qualificationFor(records),
    });
    expect(recommendations.some((entry) => entry.code === 'OS_RESOLVER_PATH_UNRELIABLE')).toBe(true);
  });

  it('26. recommends VPN, resolver-mismatch and DnsIntel remediation without acting', () => {
    const vpnUpstream: DiscoveredUpstream = {
      ...PRIMARY,
      address: '10.2.0.1',
      role: 'primary',
      vpnAssociated: true,
    };
    const vpnDiscovery = makeDiscovery([vpnUpstream]);
    const vpnRecords = buildMatrix({ rounds: 2, upstreams: [vpnUpstream] });
    for (const record of vpnRecords) {
      if (record.resolverId === 'upstream:10.2.0.1') {
        vpnRecords[vpnRecords.indexOf(record)] = { ...record, outcome: 'timeout', answers: [] };
      }
    }
    const vpnRecommendations = buildRecommendations({
      discovery: vpnDiscovery,
      metrics: buildMetrics(vpnRecords),
      consistency: buildConsistency(vpnRecords),
      inspections: healthyInspections(['example.com'], 2),
      qualification: qualificationFor(vpnRecords, { discovery: vpnDiscovery }),
    });
    expect(vpnRecommendations.some((entry) => entry.code === 'VPN_RESOLVER_UNREACHABLE')).toBe(true);

    const mismatchDiscovery = makeDiscovery([PRIMARY], {
      resolvConf: {
        ...makeDiscovery().resolvConf,
        nameservers: ['9.9.9.9'],
      },
    });
    const mismatchRecords = buildMatrix({ rounds: 2, upstreams: [PRIMARY] });
    const mismatchRecommendations = buildRecommendations({
      discovery: mismatchDiscovery,
      metrics: buildMetrics(mismatchRecords),
      consistency: buildConsistency(mismatchRecords),
      inspections: healthyInspections(['example.com'], 2),
      qualification: qualificationFor(mismatchRecords, { discovery: mismatchDiscovery }),
    });
    expect(mismatchRecommendations.some((entry) => entry.code === 'RESOLVER_CONFIG_MISMATCH')).toBe(true);

    const budgetInspections = healthyInspections(['example.com'], 2);
    budgetInspections[0] = {
      ...budgetInspections[0],
      dnsStatus: 'degraded',
      withinBudget: false,
      latencyMs: 900,
    };
    const budgetRecords = buildMatrix({ rounds: 2 });
    const budgetRecommendations = buildRecommendations({
      discovery: makeDiscovery(),
      metrics: buildMetrics(budgetRecords),
      consistency: buildConsistency(budgetRecords),
      inspections: budgetInspections,
      qualification: qualificationFor(budgetRecords, { inspections: budgetInspections }),
    });
    expect(budgetRecommendations.some((entry) => entry.code === 'DNSINTEL_BUDGET_EXHAUSTED')).toBe(true);

    for (const recommendation of [
      ...vpnRecommendations,
      ...mismatchRecommendations,
      ...budgetRecommendations,
    ]) {
      expect(recommendation.manualApprovalRequired).toBe(true);
      expect(recommendation.steps.length).toBeGreaterThan(0);
      expect(recommendation.steps.join(' ')).not.toMatch(/automatically edit|automatically restart/i);
    }
  });

  it('27. recommends no action only for a qualified run and maps readiness', () => {
    const records = buildMatrix({ rounds: 2 });
    const metrics = buildMetrics(records);
    const qualification = qualificationFor(records);
    const recommendations = buildRecommendations({
      discovery: makeDiscovery(),
      metrics,
      consistency: buildConsistency(records),
      inspections: healthyInspections(['example.com'], 2),
      qualification,
    });
    expect(recommendations.map((entry) => entry.code)).toEqual(['NO_ACTION_REQUIRED']);
    expect(buildReadiness(qualification)).toMatchObject({ ready: true, blocker: null });

    const failed = qualificationFor([
      { ...records[0], outcome: 'servfail', answers: [] },
      ...records.slice(1),
    ]);
    const readiness = buildReadiness(failed);
    expect(readiness.ready).toBe(false);
    expect(readiness.blocker).toContain('resolver failures');
  });
});

/* ------------------------------------------------------------------ */
/* D. Bounded execution                                                */
/* ------------------------------------------------------------------ */

describe('D. Bounded read-only execution', () => {
  it('28. runs the complete matrix for ten rounds and the maximum bound', async () => {
    for (const rounds of [10, 20]) {
      const calls: RecordedCall[] = [];
      const report = await runDnsHealthDiagnostic({
        controls: ['example.com'],
        rounds,
        discovery: makeDiscovery([PRIMARY]),
        clock: new TestClock(),
        resolverFactory: makeResolverFactory(healthyHandler, calls),
        dnsIntelFactory: makeDnsIntel().factory,
      });
      expect(report.rounds).toBe(rounds);
      expect(report.queries.filter((record) => record.resolverKind === 'os')).toHaveLength(rounds * 5);
      expect(report.queries.filter((record) => record.resolverKind === 'upstream')).toHaveLength(
        rounds * 5,
      );
      expect(report.queries.filter((record) => record.resolverKind === 'dnsintel')).toHaveLength(
        rounds * 4,
      );
      expect(report.qualification.result).toBe('QUALIFIED');
    }
  });

  it('29. treats NODATA and NXDOMAIN as definitive absence, not failure', async () => {
    const absenceHandler: ResolverHandler = (method) => {
      throw dnsError(method === 'resolve6' ? 'ENOTFOUND' : 'ENODATA');
    };
    const dnsIntel = makeDnsIntel((domain) =>
      makeDnsResult(domain, {
        hasMx: false,
        mxRecords: [],
        mxHosts: [],
        primaryMxHost: null,
        primaryMxIp: null,
        primaryMxIps: [],
        primaryMxIpStatus: null,
        hasARecord: false,
        aRecordIps: [],
        hasSpf: false,
        hasDmarc: false,
      }),
    );
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(absenceHandler, []),
      dnsIntelFactory: dnsIntel.factory,
    });
    expect(report.metrics.byResolver.every((entry) => entry.failures === 0)).toBe(true);
    expect(report.metrics.byResolver.find((entry) => entry.resolverId === 'os')?.definitiveAbsencePercent).toBe(
      100,
    );
    expect(report.qualification.result).toBe('QUALIFIED');
  });

  it('30. records a query timeout at exactly the configured deadline', async () => {
    const timeoutHandler: ResolverHandler = (method) => {
      if (method === 'resolve4') return new Promise(() => undefined);
      return healthyHandler(method, '', []);
    };
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(timeoutHandler, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    const timedOut = report.queries.filter((record) => record.outcome === 'timeout');
    expect(timedOut).toHaveLength(4); // OS + direct upstream A, both rounds
    expect(timedOut.every((record) => record.durationMs === 2000)).toBe(true);
    expect(report.qualification.result).toBe('NOT_QUALIFIED');
  });

  it('31. enforces the overall deadline and marks unstarted work as cancelled', async () => {
    const hanging: ResolverHandler = () => new Promise(() => undefined);
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      queryTimeoutMs: 1000,
      overallDeadlineMs: 10,
      resolverFactory: makeResolverFactory(hanging, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    expect(report.overallDeadlineExceeded).toBe(true);
    expect(report.queries.filter((record) => record.outcome === 'cancelled').length).toBeGreaterThan(0);
    expect(report.queries).toHaveLength(20 + 8);
    expect(report.qualification.result).toBe('NOT_QUALIFIED');
    expect(report.qualification.conditions.find((condition) => condition.id === 'no_overall_deadline')?.met).toBe(
      false,
    );
  });

  it('32. one resolver failing while another succeeds is explicit and non-qualifying', async () => {
    const handler: ResolverHandler = (method, name, servers) => {
      if (servers[0] === SECONDARY.address) throw dnsError('ESERVFAIL');
      return healthyHandler(method, name, servers);
    };
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery(),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(handler, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    const secondary = report.metrics.byResolver.find(
      (entry) => entry.resolverId === `upstream:${SECONDARY.address}`,
    );
    expect(secondary?.servfail).toBe(10);
    expect(secondary?.failures).toBe(10);
    expect(report.metrics.byResolver.find((entry) => entry.resolverId === `upstream:${PRIMARY.address}`)?.failures).toBe(0);
    expect(report.qualification.result).toBe('NOT_QUALIFIED');
    expect(report.recommendations.some((entry) => entry.code === 'PRIMARY_HEALTHY_SECONDARY_UNRELIABLE')).toBe(
      true,
    );
  });

  it('33. compares DnsIntel results with OS and direct-upstream paths', async () => {
    const dnsIntel = makeDnsIntel();
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(healthyHandler, []),
      dnsIntelFactory: dnsIntel.factory,
    });
    expect(dnsIntel.calls).toEqual(['example.com', 'example.com']);
    const dnsIntelRecords = report.queries.filter((record) => record.resolverKind === 'dnsintel');
    expect(dnsIntelRecords.find((record) => record.recordType === 'TXT')?.answers).toEqual([
      'SPF_PRESENT',
    ]);
    expect(dnsIntelRecords.find((record) => record.recordType === 'DMARC')?.answers).toEqual([
      'DMARC_PRESENT',
    ]);
    const txtComparison = report.pathComparisons.find(
      (entry) => entry.control === 'example.com' && entry.recordType === 'TXT' && entry.round === 1,
    );
    expect(txtComparison?.observations).toHaveLength(3);
    expect(txtComparison?.consistent).toBe(true);
    expect(report.qualification.result).toBe('QUALIFIED');
  });

  it('34. maps DnsIntel degraded components and budget overruns without weakening absence', async () => {
    const dnsIntel = makeDnsIntel((domain) =>
      makeDnsResult(domain, {
        dnsStatus: 'degraded',
        hasSpf: null,
        latencyMs: 900,
        errors: ['txt: ETIMEDOUT: query timed out or was cancelled'],
      }),
    );
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(healthyHandler, []),
      dnsIntelFactory: dnsIntel.factory,
    });
    const txt = report.queries.find(
      (record) =>
        record.resolverKind === 'dnsintel' && record.recordType === 'TXT' && record.round === 1,
    );
    expect(txt?.outcome).toBe('timeout');
    expect(txt?.errorCode).toBe('EDNSINTELTIMEOUT');
    expect(report.dnsIntelInspections.every((inspection) => inspection.withinBudget === false)).toBe(true);
    expect(report.qualification.result).toBe('NOT_QUALIFIED');
    expect(report.recommendations.some((entry) => entry.code === 'DNSINTEL_BUDGET_EXHAUSTED')).toBe(true);
  });

  it('35. rejects invalid round bounds and concurrent execution', async () => {
    await expect(runDnsHealthDiagnostic({ rounds: 0 })).rejects.toThrow(/between 1 and 20/);
    await expect(runDnsHealthDiagnostic({ rounds: 21 })).rejects.toThrow(/between 1 and 20/);
    await expect(runDnsHealthDiagnostic({ rounds: 1.5 })).rejects.toThrow(/between 1 and 20/);

    const slowHandler: ResolverHandler = () => new Promise(() => undefined);
    const first = runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 1,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      queryTimeoutMs: 100,
      overallDeadlineMs: 5,
      resolverFactory: makeResolverFactory(slowHandler, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    await expect(
      runDnsHealthDiagnostic({
        controls: ['example.com'],
        rounds: 1,
        discovery: makeDiscovery([PRIMARY]),
        clock: new TestClock(),
        resolverFactory: makeResolverFactory(healthyHandler, []),
        dnsIntelFactory: makeDnsIntel().factory,
      }),
    ).rejects.toThrow(/already running/);
    await first;
  });

  it('36. formats IPv4 and IPv6 resolver servers without changing addresses', () => {
    expect(formatResolverServer('8.8.8.8')).toBe('8.8.8.8');
    expect(formatResolverServer('2001:4860:4860::8888')).toBe('[2001:4860:4860::8888]');
    expect(formatResolverServer('[2001:4860:4860::8888]')).toBe('[2001:4860:4860::8888]');
  });
});

/* ------------------------------------------------------------------ */
/* E. CLI and read-only guarantees                                     */
/* ------------------------------------------------------------------ */

describe('E. CLI and read-only guarantees', () => {
  it('37. parses defaults, bounds and help', () => {
    expect(parseDnsHealthCliArgs([])).toMatchObject({ ok: true, rounds: 10, json: false, status: false });
    expect(parseDnsHealthCliArgs(['--rounds', '1'])).toMatchObject({ ok: true, rounds: 1 });
    expect(parseDnsHealthCliArgs(['--rounds', '20'])).toMatchObject({ ok: true, rounds: 20 });
    expect(parseDnsHealthCliArgs(['--rounds=10', '--json'])).toMatchObject({
      ok: true,
      rounds: 10,
      json: true,
    });
    expect(parseDnsHealthCliArgs(['--help'])).toMatchObject({ ok: true, help: true });
  });

  it('38. rejects invalid CLI arguments without side effects', () => {
    for (const argv of [
      ['--rounds', '0'],
      ['--rounds', '21'],
      ['--rounds', 'ten'],
      ['--rounds'],
      ['--rounds', '10', '--rounds', '11'],
      ['--status', '--rounds', '10'],
      ['--unknown'],
    ]) {
      const parsed = parseDnsHealthCliArgs(argv);
      expect(parsed.ok, argv.join(' ')).toBe(false);
      expect(parsed.usage).toBeTruthy();
    }
  });

  it('39. --status performs discovery only and never probes DNS', async () => {
    const lines: string[] = [];
    let diagnosticCalls = 0;
    const io: DnsHealthCliIo = { out: (line) => lines.push(line), err: (line) => lines.push(line) };
    const code = await runDnsHealthCli(['--status', '--json'], io, {
      discover: async () => makeDiscovery(),
      runDiagnostic: async () => {
        diagnosticCalls += 1;
        throw new Error('diagnostic must not run');
      },
    });
    expect(code).toBe(0);
    expect(diagnosticCalls).toBe(0);
    const parsed = JSON.parse(lines.join('\n')) as HostDnsDiscovery;
    expect(parsed.readOnly).toBe(true);
    expect(parsed.upstreams.map((upstream) => upstream.address)).toEqual([
      '8.8.8.8',
      '103.148.154.251',
    ]);
  });

  it('40. maps qualification results to exit codes and propagates rounds', async () => {
    const captures: number[] = [];
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(healthyHandler, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    const byResult = (result: DnsHealthReport['qualification']['result']): DnsHealthReport => ({
      ...report,
      qualification: { ...report.qualification, result },
    });

    for (const [result, expectedCode] of [
      ['QUALIFIED', 0],
      ['NOT_QUALIFIED', 1],
      ['INCONCLUSIVE', 3],
    ] as const) {
      const lines: string[] = [];
      const code = await runDnsHealthCli(['--rounds', '2', '--json'], {
        out: (line) => lines.push(line),
        err: (line) => lines.push(line),
      }, {
        runDiagnostic: async (options) => {
          captures.push(options.rounds ?? 0);
          return byResult(result);
        },
      });
      expect(code).toBe(expectedCode);
      expect(JSON.parse(lines.join('\n')).qualification.result).toBe(result);
    }
    expect(captures).toEqual([2, 2, 2]);
  });

  it('41. help and execution failures use exit code 2 without running probes', async () => {
    const helpLines: string[] = [];
    const helpCode = await runDnsHealthCli(['--help'], {
      out: (line) => helpLines.push(line),
      err: (line) => helpLines.push(line),
    });
    expect(helpCode).toBe(0);
    expect(helpLines.join('\n')).toContain('Usage: npm run diagnose:dns');

    let diagnosticCalls = 0;
    const invalidLines: string[] = [];
    const invalidCode = await runDnsHealthCli(['--rounds', '21'], {
      out: (line) => invalidLines.push(line),
      err: (line) => invalidLines.push(line),
    }, {
      runDiagnostic: async () => {
        diagnosticCalls += 1;
        throw new Error('must not run');
      },
    });
    expect(invalidCode).toBe(2);
    expect(diagnosticCalls).toBe(0);
    expect(invalidLines.join('\n')).toContain('between 1 and 20');

    const failureLines: string[] = [];
    const failureCode = await runDnsHealthCli([], {
      out: (line) => failureLines.push(line),
      err: (line) => failureLines.push(line),
    }, {
      runDiagnostic: async () => {
        throw new Error('controlled failure');
      },
    });
    expect(failureCode).toBe(2);
    expect(failureLines.join('\n')).toContain('controlled failure');
  });

  it('42. DNS-health code has no database, server, SMTP or mutation dependency', () => {
    const root = process.cwd();
    const sources = [
      'src/core/dns-health/types.ts',
      'src/core/dns-health/discovery.ts',
      'src/core/dns-health/metrics.ts',
      'src/core/dns-health/qualification.ts',
      'src/core/dns-health/run.ts',
      'src/core/dns-health/index.ts',
      'scripts/diagnose-dns.ts',
    ].map((path) => readFileSync(join(root, path), 'utf8'));

    for (const source of sources) {
      expect(source).not.toMatch(/from ['"]better-sqlite3['"]/);
      expect(source).not.toMatch(/from ['"].*local-store['"]/);
      expect(source).not.toMatch(/from ['"]fastify['"]/);
      expect(source).not.toMatch(/from ['"].*smtp-prober['"]/);
      expect(source).not.toMatch(/nodemailer/);
      expect(source).not.toMatch(/writeFileSync|appendFileSync|unlinkSync|rmSync/);
      expect(source).not.toMatch(/execSync|spawnSync/);
    }

    const packageJson = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
      scripts: Record<string, string>;
    };
    expect(packageJson.scripts['diagnose:dns']).toBe('tsx scripts/diagnose-dns.ts');
  });
});

/* ------------------------------------------------------------------ */
/* D. Semantic answer variability (Phase 6K.4)                         */
/* ------------------------------------------------------------------ */

describe('D. Semantic answer variability', () => {
  function osARecord(round: number): DnsHealthQueryRecord {
    const record = buildMatrix({ rounds: 2 }).find(
      (entry) =>
        entry.resolverId === 'os' && entry.recordType === 'A' && entry.round === round,
    );
    if (record === undefined) throw new Error('matrix fixture incomplete');
    return record;
  }

  it('43. identical definitive answers remain stable', () => {
    const cells = buildConsistency([
      addressRecord({ round: 1 }),
      addressRecord({ round: 2, observation: 'repeated' }),
    ]);
    expect(cells).toHaveLength(1);
    expect(cells[0]).toMatchObject({
      consistent: true,
      classification: 'stable',
      acceptable: true,
      roundsWithDefinitive: 2,
      roundsWithFailure: 0,
    });
    expect(cells[0].detail).toContain('identical answer sets');
    expect(cells[0].observedFingerprints).toHaveLength(1);
  });

  it('44. different valid A records are recorded as accepted address variability', () => {
    const cells = buildConsistency([
      addressRecord({ round: 1 }),
      addressRecord(
        { round: 2, observation: 'repeated', answers: ['192.0.2.99'] },
        { rawAnswers: ['192.0.2.99'] },
      ),
    ]);
    expect(cells[0]).toMatchObject({
      consistent: false,
      classification: 'valid_address_variation',
      acceptable: true,
      roundsWithDefinitive: 2,
    });
    expect(cells[0].signatures).toHaveLength(2);
    expect(cells[0].observedFingerprints.map((entry) => entry.observations)).toEqual([1, 1]);
    expect(cells[0].detail).toContain('address rotation alone is not treated as resolver instability');

    const summary = buildVariationSummary(cells);
    expect(summary.validAddressVariation).toBe(1);
    expect(summary.acceptedVariableCells).toBe(1);
    expect(summary.blockingCells).toBe(0);
  });

  it('45. different valid AAAA records are recorded as accepted address variability', () => {
    const cells = buildConsistency([
      addressRecord({
        recordType: 'AAAA',
        queryName: 'example.com',
        answers: ['2001:db8::10'],
      }),
      addressRecord(
        {
          recordType: 'AAAA',
          queryName: 'example.com',
          round: 2,
          observation: 'repeated',
          answers: ['2001:db8::20'],
        },
        { rawAnswers: ['2001:db8::20'] },
      ),
    ]);
    expect(cells[0]).toMatchObject({
      recordType: 'AAAA',
      classification: 'valid_address_variation',
      acceptable: true,
    });
    expect(cells[0].signatures).toHaveLength(2);
    expect(buildVariationSummary(cells).acceptedVariableCells).toBe(1);
  });

  it('46. RRset reordering is non-semantic and does not block qualification', () => {
    const first = addressRecord(
      { round: 1, answers: ['192.0.2.10', '192.0.2.11'] },
      { rawAnswers: ['192.0.2.10', '192.0.2.11'] },
    );
    const second = addressRecord(
      { round: 2, observation: 'repeated', answers: ['192.0.2.10', '192.0.2.11'] },
      { rawAnswers: ['192.0.2.11', '192.0.2.10'] },
    );
    const cells = buildConsistency([first, second]);
    expect(cells[0]).toMatchObject({
      consistent: true,
      classification: 'order_only',
      acceptable: true,
    });
    expect(cells[0].signatures).toHaveLength(1);
  });

  it('47. TTL-only changes are non-semantic and do not block qualification', () => {
    const cells = buildConsistency([
      addressRecord({ round: 1 }, { ttlSeconds: [300] }),
      addressRecord({ round: 2, observation: 'repeated' }, { ttlSeconds: [120] }),
    ]);
    expect(cells[0]).toMatchObject({
      consistent: true,
      classification: 'ttl_only',
      acceptable: true,
    });
    expect(cells[0].ttlSeconds).toEqual([120, 300]);
    expect(cells[0].detail).toContain('TTL-only');
  });

  it('48. CNAME-chain changes are inconclusive rather than automatic instability', () => {
    const cells = buildConsistency([
      addressRecord(
        { round: 1 },
        { cnameChain: ['edge-a.cdn.example'], cnameStatus: 'present' },
      ),
      addressRecord(
        { round: 2, observation: 'repeated' },
        { cnameChain: ['edge-b.cdn.example'], cnameStatus: 'present' },
      ),
    ]);
    expect(cells[0]).toMatchObject({
      consistent: true,
      classification: 'cname_chain_change',
      acceptable: null,
      cnameStatus: 'changed',
    });
    expect(cells[0].cnameChains).toEqual(['edge-a.cdn.example', 'edge-b.cdn.example']);

    const records = buildMatrix({ rounds: 2 });
    for (const record of records) {
      if (record.resolverId !== 'os' || record.recordType !== 'A') continue;
      record.answerMetadata = {
        rawAnswers: ['192.0.2.10'],
        ttlSeconds: [300],
        cnameChain: [record.round === 1 ? 'edge-a.cdn.example' : 'edge-b.cdn.example'],
        cnameStatus: 'present',
        cnameErrorCode: null,
        cnameDurationMs: 1,
        malformedAnswers: [],
      };
    }
    const result = qualificationFor(records);
    expect(result.result).toBe('INCONCLUSIVE');
    const condition = result.conditions.find(
      (entry) => entry.id === 'consistent_repeated_answers',
    );
    expect(condition?.met).toBeNull();
    expect(condition?.detail).toContain('CNAME chain');
  });

  it('49. response-code changes block qualification', () => {
    const cells = buildConsistency([
      addressRecord({ round: 1 }),
      addressRecord(
        { round: 2, observation: 'repeated', outcome: 'nodata', answers: [] },
        { rawAnswers: [], ttlSeconds: [], cnameStatus: 'absent' },
      ),
    ]);
    expect(cells[0]).toMatchObject({
      classification: 'response_code_change',
      acceptable: false,
      roundsWithDefinitive: 2,
      roundsWithFailure: 0,
    });

    const records = buildMatrix({ rounds: 2 });
    const second = records.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'A' && record.round === 2,
    );
    if (second === undefined) throw new Error('matrix fixture incomplete');
    second.outcome = 'nodata';
    second.answers = [];
    const result = qualificationFor(records);
    expect(result.result).toBe('NOT_QUALIFIED');
    expect(
      result.conditions.find((condition) => condition.id === 'consistent_repeated_answers')?.met,
    ).toBe(false);
    expect(
      result.conditions.find((condition) => condition.id === 'no_query_failures')?.met,
    ).toBe(true);
  });

  it('50. a timeout mixed with a definitive success blocks qualification', () => {
    const cells = buildConsistency([
      addressRecord({ round: 1 }),
      baseRecord({
        round: 2,
        observation: 'repeated',
        outcome: 'timeout',
        answers: [],
        errorCode: 'EDESSQUERYTIMEOUT',
        diagnostic: 'query deadline exceeded',
      }),
    ]);
    expect(cells[0]).toMatchObject({
      classification: 'mixed_outcome',
      acceptable: false,
      roundsWithDefinitive: 1,
      roundsWithFailure: 1,
    });

    const records = buildMatrix({ rounds: 2 });
    const second = records.find(
      (record) =>
        record.resolverId === 'os' && record.recordType === 'A' && record.round === 2,
    );
    if (second === undefined) throw new Error('matrix fixture incomplete');
    second.outcome = 'timeout';
    second.answers = [];
    second.errorCode = 'EDESSQUERYTIMEOUT';
    const result = qualificationFor(records);
    expect(result.result).toBe('NOT_QUALIFIED');
    expect(
      result.conditions.find((condition) => condition.id === 'no_query_failures')?.met,
    ).toBe(false);
  });

  it('51. SERVFAIL and REFUSED are operational failures, not variability', () => {
    const cells = buildConsistency([
      baseRecord({ round: 1, outcome: 'servfail', answers: [], errorCode: 'ESERVFAIL' }),
      baseRecord({
        round: 2,
        observation: 'repeated',
        outcome: 'refused',
        answers: [],
        errorCode: 'EREFUSED',
      }),
    ]);
    expect(cells[0]).toMatchObject({
      classification: 'operational_failure',
      acceptable: false,
      roundsWithDefinitive: 0,
      roundsWithFailure: 2,
    });

    const records = buildMatrix({ rounds: 2 });
    for (const record of records) {
      if (record.resolverId !== 'os' || record.recordType !== 'A') continue;
      record.outcome = record.round === 1 ? 'servfail' : 'refused';
      record.answers = [];
      record.errorCode = record.round === 1 ? 'ESERVFAIL' : 'EREFUSED';
    }
    const result = qualificationFor(records);
    expect(result.result).toBe('NOT_QUALIFIED');
    expect(
      result.conditions.find((condition) => condition.id === 'consistent_repeated_answers')?.met,
    ).toBe(false);
  });

  it('52. malformed address data is preserved and blocks qualification', async () => {
    const normalized = normalizeAddressResponse('A', [
      { address: '192.0.2.10', ttl: 300 },
      { address: 'not-an-address', ttl: 60 },
    ]);
    expect(normalized.records).toEqual([{ address: '192.0.2.10', ttlSeconds: 300 }]);
    expect(normalized.malformedAnswers).toEqual(['not-an-address']);
    expect(normalized.rawAnswers).toEqual(['192.0.2.10', 'not-an-address']);
    expect(canonicalizeCnameChain(['Edge.Example.COM.', 'edge.example.com'])).toEqual([
      'edge.example.com',
    ]);

    const cells = buildConsistency([
      addressRecord({ round: 1 }, { malformedAnswers: ['not-an-address'] }),
      addressRecord(
        { round: 2, observation: 'repeated' },
        { malformedAnswers: ['not-an-address'] },
      ),
    ]);
    expect(cells[0]).toMatchObject({
      classification: 'malformed_answer',
      acceptable: false,
    });

    const malformedHandler: ResolverHandler = (method, name, servers) => {
      if (method === 'resolve4') return ['192.0.2.10', 'not-an-address'];
      return healthyHandler(method, name, servers);
    };
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(malformedHandler, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    const addressRecords = report.queries.filter(
      (record) => record.resolverKind === 'os' && record.recordType === 'A',
    );
    expect(addressRecords.length).toBeGreaterThan(0);
    expect(
      addressRecords.every(
        (record) =>
          record.outcome === 'resolver_error' && record.errorCode === 'EDESSMALFORMEDANSWER',
      ),
    ).toBe(true);
    expect(addressRecords[0].answerMetadata?.malformedAnswers).toEqual(['not-an-address']);
    expect(report.qualification.result).toBe('NOT_QUALIFIED');
  });

  it('53. repeated legitimate variability remains qualified and summarized', () => {
    const records = buildMatrix({ rounds: 4 });
    for (const record of records) {
      if (record.resolverId !== 'os' || record.recordType !== 'A') continue;
      record.answers = record.round % 2 === 0 ? ['192.0.2.11'] : ['192.0.2.10'];
    }
    const cells = buildConsistency(records);
    const variating = cells.find(
      (cell) => cell.resolverId === 'os' && cell.recordType === 'A',
    );
    expect(variating).toMatchObject({
      classification: 'valid_address_variation',
      acceptable: true,
      roundsWithDefinitive: 4,
    });
    expect(variating?.observedFingerprints).toHaveLength(2);
    expect(variating?.observedFingerprints.map((entry) => entry.rounds)).toEqual([
      [1, 3],
      [2, 4],
    ]);
    const summary = buildVariationSummary(cells);
    expect(summary.validAddressVariation).toBeGreaterThanOrEqual(1);
    expect(summary.acceptedVariableCells).toBeGreaterThanOrEqual(1);
    expect(summary.blockingCells).toBe(0);

    const result = qualificationFor(records, { rounds: 4 });
    expect(result.result).toBe('QUALIFIED');
    expect(
      result.conditions.find((condition) => condition.id === 'consistent_repeated_answers')
        ?.detail,
    ).toContain('valid address rotation');
  });

  it('54. a genuine failure is not masked by legitimate variability', () => {
    const records = buildMatrix({ rounds: 4 });
    for (const record of records) {
      if (record.resolverId !== 'os' || record.recordType !== 'A') continue;
      record.answers = record.round % 2 === 0 ? ['192.0.2.11'] : ['192.0.2.10'];
    }
    const failing = records.find(
      (record) =>
        record.resolverId === 'os' &&
        record.recordType === 'MX' &&
        record.round === 3,
    );
    if (failing === undefined) throw new Error('matrix fixture incomplete');
    failing.outcome = 'timeout';
    failing.answers = [];
    failing.errorCode = 'EDESSQUERYTIMEOUT';

    const cells = buildConsistency(records);
    const summary = buildVariationSummary(cells);
    expect(summary.validAddressVariation).toBeGreaterThanOrEqual(1);
    expect(summary.blockingCells).toBe(1);

    const result = qualificationFor(records, { rounds: 4 });
    expect(result.result).toBe('NOT_QUALIFIED');
    expect(
      result.conditions.find((condition) => condition.id === 'no_query_failures')?.met,
    ).toBe(false);
    expect(result.unmetReasons.some((reason) => reason.includes('resolver failure'))).toBe(true);
  });

  it('55. human output shows accepted variability with fingerprints', async () => {
    const perServerCalls = new Map<string, number>();
    const alternating: ResolverHandler = (method, name, servers) => {
      if (method === 'resolve4') {
        const key = servers.join(',');
        const count = (perServerCalls.get(key) ?? 0) + 1;
        perServerCalls.set(key, count);
        return count % 2 === 0 ? ['192.0.2.11'] : ['192.0.2.10'];
      }
      return healthyHandler(method, name, servers);
    };
    const report = await runDnsHealthDiagnostic({
      controls: ['example.com'],
      rounds: 2,
      discovery: makeDiscovery([PRIMARY]),
      clock: new TestClock(),
      resolverFactory: makeResolverFactory(alternating, []),
      dnsIntelFactory: makeDnsIntel().factory,
    });
    expect(report.qualification.result).toBe('QUALIFIED');
    expect(report.variationSummary.acceptedVariableCells).toBeGreaterThanOrEqual(1);

    const lines: string[] = [];
    const io: DnsHealthCliIo = {
      out: (line) => lines.push(line),
      err: (line) => lines.push(line),
    };
    const code = await runDnsHealthCli(['--rounds', '2'], io, {
      runDiagnostic: async () => report,
    });
    const output = lines.join('\n');
    expect(code).toBe(0);
    expect(output).toContain('Repeated-round semantic variability');
    expect(output).toContain('accepted variability');
    expect(output).toContain('valid_address_variation');
    expect(output).toContain('fingerprints:');
    expect(output).not.toContain('INCONSISTENT_DNS_ANSWERS');
  });
});
