/**
 * [DESS] dns-health/discovery.ts — read-only host resolver discovery.
 *
 * Uses only `/etc/resolv.conf` reads and read-only `resolvectl`/`nmcli`
 * invocations. It never edits configuration, restarts services, changes DNS
 * servers, or emits unrelated network secrets.
 */

import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';

import type {
  DiscoveredUpstream,
  DnsHealthCommandResult,
  DnsHealthCommandRunner,
  HostDnsDiscovery,
  HostDnsDiscoveryOptions,
  NetworkManagerConnection,
  NetworkManagerInfo,
  ResolvConfInfo,
  ResolvectlInfo,
  ResolvectlLink,
  VpnResolverInfo,
} from './types';

export const DEFAULT_RESOLV_CONF_PATH = '/etc/resolv.conf';

function errorCodeOf(error: unknown): string {
  if (error !== null && typeof error === 'object') {
    const code = (error as { code?: unknown }).code;
    if (typeof code === 'string' && code.length > 0) return code;
  }
  return 'EUNKNOWN';
}

function stripBrackets(value: string): string {
  const trimmed = value.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) return trimmed.slice(1, -1);
  return trimmed;
}

/** systemd-resolved stub addresses (127.0.0.53/54). */
export function isStubAddress(value: string): boolean {
  const address = stripBrackets(value);
  return address === '127.0.0.53' || address === '127.0.0.54';
}

function validAddress(value: string): string | null {
  const address = stripBrackets(value);
  return isIP(address) === 0 ? null : address;
}

function parseIpList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((entry) => validAddress(entry))
    .filter((entry): entry is string => entry !== null);
}

/** True when an interface/connection name looks VPN-associated. */
export function isVpnLikeName(value: string): boolean {
  return /^(tun|tap|wg|ppp|vpn|proton|nordlynx|wireguard)/i.test(value.trim());
}

/** Parses `/etc/resolv.conf`; comments, options and search are retained. */
export function parseResolvConf(text: string, path: string = DEFAULT_RESOLV_CONF_PATH): ResolvConfInfo {
  const nameservers: string[] = [];
  const invalidNameservers: string[] = [];
  const options: string[] = [];
  const search: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/[;#].*$/, '').trim();
    if (line.length === 0) continue;
    const [key, ...values] = line.split(/\s+/);
    switch (key) {
      case 'nameserver': {
        const raw = values[0];
        if (raw === undefined) continue;
        const address = validAddress(raw);
        if (address === null) invalidNameservers.push(raw);
        else nameservers.push(address);
        break;
      }
      case 'options':
        options.push(...values);
        break;
      case 'search':
        search.push(...values);
        break;
      default:
        break;
    }
  }

  const uniqueNameservers = [...new Set(nameservers)];
  return {
    path,
    available: true,
    nameservers: uniqueNameservers,
    invalidNameservers,
    options,
    search,
    stubActive: uniqueNameservers.some((address) => isStubAddress(address)),
    readError: null,
  };
}

interface LinkBuilder {
  index: number;
  interfaceName: string;
  currentScopes: string[];
  currentDnsServer: string | null;
  dnsServers: string[];
  dnsDomains: string[];
}

function finalizeLink(builder: LinkBuilder): ResolvectlLink {
  return {
    index: builder.index,
    interfaceName: builder.interfaceName,
    currentScopes: [...builder.currentScopes],
    currentDnsServer: builder.currentDnsServer,
    dnsServers: [...new Set(builder.dnsServers)],
    dnsDomains: [...new Set(builder.dnsDomains)],
    vpnAssociated: isVpnLikeName(builder.interfaceName),
  };
}

/**
 * Parses `resolvectl status` text. The parser is intentionally tolerant of
 * extra sections/lines: only Global mode and Link DNS fields are consumed.
 */
export function parseResolvectlStatus(text: string): ResolvectlInfo {
  let globalMode: string | null = null;
  let globalSection = false;
  let current: LinkBuilder | null = null;
  const links: ResolvectlLink[] = [];

  const finishCurrent = (): void => {
    if (current !== null) {
      links.push(finalizeLink(current));
      current = null;
    }
  };

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.length === 0) continue;

    const linkMatch = /^Link\s+(\d+)\s+\((.+)\)\s*$/.exec(line);
    if (linkMatch !== null) {
      finishCurrent();
      globalSection = false;
      current = {
        index: Number.parseInt(linkMatch[1], 10),
        interfaceName: linkMatch[2].trim(),
        currentScopes: [],
        currentDnsServer: null,
        dnsServers: [],
        dnsDomains: [],
      };
      continue;
    }

    if (/^Global\s*$/.test(line)) {
      finishCurrent();
      globalSection = true;
      continue;
    }

    const modeMatch = /^resolv\.conf mode:\s*(.+)$/i.exec(line);
    if (modeMatch !== null) {
      globalMode = modeMatch[1].trim();
      continue;
    }

    if (current === null) {
      // Unknown global-only line; nothing to retain.
      if (globalSection) continue;
      continue;
    }

    const scopesMatch = /^Current Scopes:\s*(.+)$/i.exec(line);
    if (scopesMatch !== null) {
      current.currentScopes = scopesMatch[1]
        .split(/[\s+]+/)
        .map((scope) => scope.trim())
        .filter((scope) => scope.length > 0);
      continue;
    }

    const currentDnsMatch = /^Current DNS Server:\s*(.+)$/i.exec(line);
    if (currentDnsMatch !== null) {
      const values = parseIpList(currentDnsMatch[1]);
      current.currentDnsServer = values[0] ?? null;
      continue;
    }

    const dnsServersMatch = /^DNS Servers:\s*(.+)$/i.exec(line);
    if (dnsServersMatch !== null) {
      current.dnsServers.push(...parseIpList(dnsServersMatch[1]));
      continue;
    }

    const dnsDomainsMatch = /^DNS Domain:\s*(.+)$/i.exec(line);
    if (dnsDomainsMatch !== null) {
      current.dnsDomains.push(
        ...dnsDomainsMatch[1]
          .split(/\s+/)
          .map((domain) => domain.trim())
          .filter((domain) => domain.length > 0),
      );
    }
  }

  finishCurrent();
  return {
    available: globalMode !== null || links.length > 0,
    globalMode,
    links,
    errorCode: null,
  };
}

export interface NmcliActiveConnection {
  readonly name: string;
  readonly type: string;
  readonly device: string;
}

function splitNmcliLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (char === '\\' && index + 1 < line.length) {
      current += line[index + 1];
      index += 1;
      continue;
    }
    if (char === ':') {
      fields.push(current);
      current = '';
      continue;
    }
    current += char;
  }
  fields.push(current);
  return fields;
}

/** Parses `nmcli -t -f NAME,UUID,TYPE,DEVICE connection show --active`. */
export function parseNmcliActiveConnections(text: string): NmcliActiveConnection[] {
  const connections: NmcliActiveConnection[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.trim().length === 0) continue;
    const fields = splitNmcliLine(line);
    if (fields.length < 4) continue;
    const name = fields[0]?.trim();
    const type = fields[2]?.trim();
    const device = fields[3]?.trim();
    if (!name || !type || !device) continue;
    connections.push({ name, type, device });
  }
  return connections;
}

export interface NmcliDnsFields {
  readonly ipv4Dns: readonly string[];
  readonly ipv6Dns: readonly string[];
  readonly ipv4IgnoreAutoDns: boolean | null;
  readonly ipv6IgnoreAutoDns: boolean | null;
}

function parseYesNo(value: string | undefined): boolean | null {
  if (value === undefined) return null;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'yes') return true;
  if (normalized === 'no') return false;
  return null;
}

/** Parses the key/value output of `nmcli -f ipv4.dns,... connection show`. */
export function parseNmcliDnsFields(text: string): NmcliDnsFields {
  const values = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const separator = line.indexOf(':');
    if (separator < 0) continue;
    const key = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    if (key.length > 0) values.set(key, value);
  }

  const ipv4Dns = parseIpList(values.get('ipv4.dns') ?? '');
  const ipv6Dns = parseIpList(values.get('ipv6.dns') ?? '');
  return {
    ipv4Dns,
    ipv6Dns,
    ipv4IgnoreAutoDns: parseYesNo(values.get('ipv4.ignore-auto-dns')),
    ipv6IgnoreAutoDns: parseYesNo(values.get('ipv6.ignore-auto-dns')),
  };
}

/** Production command runner: bounded, shell-free, read-only commands. */
export const defaultDnsHealthCommandRunner: DnsHealthCommandRunner = (command, args) =>
  new Promise<DnsHealthCommandResult>((resolve) => {
    try {
      execFile(
        command,
        [...args],
        { timeout: 5_000, maxBuffer: 1_048_576, encoding: 'utf8' },
        (error, stdout, stderr) => {
          resolve({
            ok: error === null,
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
            errorCode: error === null ? null : errorCodeOf(error),
          });
        },
      );
    } catch (error) {
      resolve({ ok: false, stdout: '', stderr: '', errorCode: errorCodeOf(error) });
    }
  });

function emptyResolvConf(path: string, code: string): ResolvConfInfo {
  return {
    path,
    available: false,
    nameservers: [],
    invalidNameservers: [],
    options: [],
    search: [],
    stubActive: false,
    readError: code,
  };
}

function emptyResolvectl(code: string): ResolvectlInfo {
  return { available: false, globalMode: null, links: [], errorCode: code };
}

function emptyNetworkManager(code: string): NetworkManagerInfo {
  return { available: false, activeConnections: [], errorCode: code };
}

/**
 * Discovers host DNS configuration without changing it. If tools or upstream
 * addresses cannot be established, the result records a limitation instead
 * of guessing.
 */
export async function discoverHostDns(options: HostDnsDiscoveryOptions = {}): Promise<HostDnsDiscovery> {
  const readFile = options.readFile ?? ((path: string) => readFileSync(path, 'utf8'));
  const runCommand = options.runCommand ?? defaultDnsHealthCommandRunner;
  const resolvConfPath = options.resolvConfPath ?? DEFAULT_RESOLV_CONF_PATH;

  let resolvConf: ResolvConfInfo;
  try {
    resolvConf = parseResolvConf(readFile(resolvConfPath), resolvConfPath);
  } catch (error) {
    resolvConf = emptyResolvConf(resolvConfPath, errorCodeOf(error));
  }

  const resolvectlResult = await runCommand('resolvectl', ['status']);
  const systemdResolved: ResolvectlInfo = resolvectlResult.ok
    ? parseResolvectlStatus(resolvectlResult.stdout)
    : emptyResolvectl(resolvectlResult.errorCode ?? 'EUNKNOWN');

  const nmActiveResult = await runCommand('nmcli', [
    '-t',
    '-f',
    'NAME,UUID,TYPE,DEVICE',
    'connection',
    'show',
    '--active',
  ]);
  const activeNames = nmActiveResult.ok ? parseNmcliActiveConnections(nmActiveResult.stdout) : [];

  const activeConnections: NetworkManagerConnection[] = [];
  for (const connection of activeNames.slice(0, 32)) {
    const dnsResult = await runCommand('nmcli', [
      '-f',
      'ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns',
      'connection',
      'show',
      connection.name,
    ]);
    const fields = dnsResult.ok ? parseNmcliDnsFields(dnsResult.stdout) : null;
    activeConnections.push({
      name: connection.name,
      type: connection.type,
      device: connection.device,
      ipv4Dns: fields?.ipv4Dns ?? [],
      ipv6Dns: fields?.ipv6Dns ?? [],
      ipv4IgnoreAutoDns: fields?.ipv4IgnoreAutoDns ?? null,
      ipv6IgnoreAutoDns: fields?.ipv6IgnoreAutoDns ?? null,
      vpnAssociated: isVpnLikeName(connection.name) || isVpnLikeName(connection.type) || isVpnLikeName(connection.device),
      dnsReadError: dnsResult.ok ? null : dnsResult.errorCode ?? 'EUNKNOWN',
    });
  }

  const networkManager: NetworkManagerInfo = nmActiveResult.ok
    ? { available: true, activeConnections, errorCode: null }
    : emptyNetworkManager(nmActiveResult.errorCode ?? 'EUNKNOWN');

  // NetworkManager can expose the connection type (e.g. wireguard) even when
  // the interface name is opaque. Merge that observable association into the
  // resolvectl links so VPN-provided resolvers are labelled honestly.
  const networkManagerVpnDevices = new Set(
    activeConnections
      .filter((connection) => connection.vpnAssociated)
      .flatMap((connection) => [connection.device, connection.name]),
  );
  const effectiveSystemdResolved: ResolvectlInfo = {
    ...systemdResolved,
    links: systemdResolved.links.map((link) => ({
      ...link,
      vpnAssociated: link.vpnAssociated || networkManagerVpnDevices.has(link.interfaceName),
    })),
  };

  const candidates: Array<Omit<DiscoveredUpstream, 'role'>> = [];
  const seen = new Set<string>();
  const addUpstream = (
    address: string,
    interfaceName: string | null,
    source: DiscoveredUpstream['source'],
    vpnAssociated: boolean,
  ): void => {
    if (isStubAddress(address)) return;
    if (seen.has(address)) return;
    seen.add(address);
    candidates.push({ address, interfaceName, source, vpnAssociated });
  };

  for (const link of effectiveSystemdResolved.links) {
    if (link.dnsServers.length === 0) continue;
    if (link.currentDnsServer !== null) {
      addUpstream(link.currentDnsServer, link.interfaceName, 'resolvectl', link.vpnAssociated);
    }
    for (const server of link.dnsServers) {
      addUpstream(server, link.interfaceName, 'resolvectl', link.vpnAssociated);
    }
  }

  for (const server of resolvConf.nameservers) {
    addUpstream(server, null, 'resolv.conf', false);
  }

  for (const connection of activeConnections) {
    for (const server of [...connection.ipv4Dns, ...connection.ipv6Dns]) {
      addUpstream(server, connection.device, 'networkmanager', connection.vpnAssociated);
    }
  }

  const upstreams: DiscoveredUpstream[] = candidates.map((candidate, index) => ({
    ...candidate,
    role: index === 0 ? 'primary' : index === 1 ? 'secondary' : 'additional',
  }));

  const vpnInterfaceNames = [
    ...effectiveSystemdResolved.links
      .filter((link) => link.vpnAssociated)
      .map((link) => link.interfaceName),
    ...activeConnections.filter((connection) => connection.vpnAssociated).map((connection) => connection.device),
  ].filter((name, index, all) => name.length > 0 && all.indexOf(name) === index);
  const vpnObserved = vpnInterfaceNames.length > 0;
  const vpn: VpnResolverInfo = {
    observed: vpnObserved,
    interfaceNames: vpnInterfaceNames,
    note: vpnObserved
      ? 'VPN-associated resolver configuration was observed and is included in the upstream set.'
      : 'No VPN-associated resolver configuration was observable in resolvectl/nmcli output.',
  };

  const limitations: string[] = [];
  if (!resolvConf.available) {
    limitations.push(`resolv.conf could not be read (${resolvConf.readError ?? 'EUNKNOWN'})`);
  }
  if (!effectiveSystemdResolved.available) {
    limitations.push(`resolvectl status unavailable (${effectiveSystemdResolved.errorCode ?? 'EUNKNOWN'})`);
  }
  if (!networkManager.available) {
    limitations.push(`NetworkManager DNS details unavailable (${networkManager.errorCode ?? 'EUNKNOWN'})`);
  }
  if (resolvConf.invalidNameservers.length > 0) {
    limitations.push(`ignored ${resolvConf.invalidNameservers.length} invalid resolv.conf nameserver entries`);
  }
  if (upstreams.length === 0) {
    limitations.push('no non-stub upstream resolver could be isolated; direct upstream comparison is unavailable');
  }
  if (resolvConf.stubActive && effectiveSystemdResolved.available && upstreams.length === 0) {
    limitations.push('resolv.conf uses the systemd-resolved stub and no uplink DNS servers were reported');
  }
  if (!effectiveSystemdResolved.available && resolvConf.nameservers.some((server) => !isStubAddress(server))) {
    limitations.push('upstream roles were inferred from resolv.conf order because resolvectl was unavailable');
  }
  if (!networkManager.available) {
    limitations.push('NetworkManager DNS configuration could not be inspected');
  }
  if (!vpnObserved) {
    limitations.push('no VPN-associated resolver configuration was observable');
  }

  const resolvConfUpstreams = resolvConf.nameservers.filter((server) => !isStubAddress(server)).sort();
  const resolvectlUpstreams = effectiveSystemdResolved.links
    .flatMap((link) => link.dnsServers)
    .filter((server) => !isStubAddress(server))
    .sort();
  if (
    resolvConfUpstreams.length > 0 &&
    resolvectlUpstreams.length > 0 &&
    resolvConfUpstreams.join(',') !== resolvectlUpstreams.join(',')
  ) {
    limitations.push(
      'resolv.conf and resolvectl report different non-stub upstream sets; the OS path may not query the same servers as direct upstream paths',
    );
  }

  const stubActive =
    resolvConf.stubActive || (effectiveSystemdResolved.globalMode ?? '').toLowerCase().includes('stub');

  return {
    resolvConf,
    systemdResolved: effectiveSystemdResolved,
    networkManager,
    vpn,
    upstreams,
    stubActive,
    limitations,
    readOnly: true,
  };
}
