/**
 * [DESS] diagnose-dns CLI — Phase 6K.3/6K.4 sustained host DNS resolver health.
 *
 *   npm run diagnose:dns -- [--rounds N] [--json] [--status] [--help]
 *
 * Read-only by construction: discovery only reads `/etc/resolv.conf` and runs
 * read-only `resolvectl`/`nmcli` queries; the diagnostic only sends DNS
 * queries. It writes no SQLite row, synchronizes no source, creates no
 * assessment or campaign, sends no SMTP, starts no HTTP server and changes no
 * host, VPN, router or network-manager configuration.
 *
 * Exit codes:
 *   0 = QUALIFIED
 *   1 = NOT_QUALIFIED
 *   2 = usage or execution error
 *   3 = INCONCLUSIVE
 */

import type { DnsHealthConsistencyCell, HostDnsDiscovery } from '../src/core/dns-health/types';
import type { DnsHealthReport } from '../src/core/dns-health/types';
import {
  DNS_HEALTH_DEFAULT_ROUNDS,
  DNS_HEALTH_MAX_ROUNDS,
  DNS_HEALTH_MIN_ROUNDS,
} from '../src/core/dns-health/types';
import { discoverHostDns } from '../src/core/dns-health/discovery';
import { runDnsHealthDiagnostic } from '../src/core/dns-health/run';

const LOG_TAG = '[DESS]';

export const DNS_HEALTH_USAGE_TEXT = [
  'Usage: npm run diagnose:dns -- [options]',
  '',
  'Read-only host DNS resolver health diagnostic. Performs no database writes,',
  'source synchronization, assessments, campaigns, SMTP probes or enforcement',
  'changes, and never launches the HTTP server.',
  '',
  'Options:',
  `  --rounds N   repeated rounds (${DNS_HEALTH_MIN_ROUNDS}-${DNS_HEALTH_MAX_ROUNDS}; default ${DNS_HEALTH_DEFAULT_ROUNDS})`,
  '  --json       machine-readable JSON output',
  '  --status     read-only resolver discovery only; sends no DNS probes',
  '  --help       show this help',
  '',
  'Exit codes: 0 QUALIFIED, 1 NOT_QUALIFIED, 2 usage/execution error,',
  '            3 INCONCLUSIVE.',
].join('\n');

export interface ParsedDnsHealthCliArgs {
  readonly ok: boolean;
  readonly usage: string | null;
  readonly rounds: number;
  readonly json: boolean;
  readonly status: boolean;
  readonly help: boolean;
}

function usageError(message: string): ParsedDnsHealthCliArgs {
  return {
    ok: false,
    usage: message,
    rounds: DNS_HEALTH_DEFAULT_ROUNDS,
    json: false,
    status: false,
    help: false,
  };
}

function parseRounds(value: string): number | null {
  if (!/^[0-9]+$/.test(value)) return null;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed)) return null;
  if (parsed < DNS_HEALTH_MIN_ROUNDS || parsed > DNS_HEALTH_MAX_ROUNDS) return null;
  return parsed;
}

/** Pure argument mapping (exported for deterministic CLI tests). */
export function parseDnsHealthCliArgs(argv: readonly string[]): ParsedDnsHealthCliArgs {
  let rounds = DNS_HEALTH_DEFAULT_ROUNDS;
  let roundsSeen = false;
  let json = false;
  let status = false;
  let help = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      help = true;
      continue;
    }
    if (arg === '--json') {
      json = true;
      continue;
    }
    if (arg === '--status') {
      status = true;
      continue;
    }
    if (arg === '--rounds') {
      if (roundsSeen) return usageError('--rounds may only be specified once');
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('-')) {
        return usageError('--rounds requires a value');
      }
      const parsed = parseRounds(value);
      if (parsed === null) {
        return usageError(
          `--rounds must be an integer between ${DNS_HEALTH_MIN_ROUNDS} and ${DNS_HEALTH_MAX_ROUNDS}`,
        );
      }
      rounds = parsed;
      roundsSeen = true;
      index += 1;
      continue;
    }
    if (arg.startsWith('--rounds=')) {
      if (roundsSeen) return usageError('--rounds may only be specified once');
      const parsed = parseRounds(arg.slice('--rounds='.length));
      if (parsed === null) {
        return usageError(
          `--rounds must be an integer between ${DNS_HEALTH_MIN_ROUNDS} and ${DNS_HEALTH_MAX_ROUNDS}`,
        );
      }
      rounds = parsed;
      roundsSeen = true;
      continue;
    }
    return usageError(`unknown argument: ${arg}`);
  }

  if (help) {
    return { ok: true, usage: null, rounds, json, status, help: true };
  }
  if (status && roundsSeen) {
    return usageError('--status performs discovery only and cannot be combined with --rounds');
  }
  return { ok: true, usage: null, rounds, json, status, help: false };
}

export interface DnsHealthCliIo {
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
}

const defaultIo: DnsHealthCliIo = {
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
};

function formatTime(epochMs: number): string {
  const date = new Date(epochMs);
  return Number.isFinite(date.getTime()) ? date.toISOString() : 'unknown';
}

function formatPercent(value: number): string {
  return `${value.toFixed(2)}%`;
}

function formatLatency(value: number | null): string {
  return value === null ? '-' : `${Math.round(value * 100) / 100} ms`;
}

function formatDiscovery(discovery: HostDnsDiscovery): string[] {
  const lines: string[] = [];
  lines.push('Resolver discovery (read-only)');
  lines.push(
    `  resolv.conf: ${discovery.resolvConf.path} (${discovery.resolvConf.available ? 'readable' : `unavailable: ${discovery.resolvConf.readError ?? 'unknown'}`})`,
  );
  lines.push(
    `  nameservers: ${discovery.resolvConf.nameservers.length > 0 ? discovery.resolvConf.nameservers.join(', ') : 'none'}`,
  );
  lines.push(`  systemd-resolved stub active: ${discovery.stubActive ? 'yes' : 'no'}`);
  lines.push(
    `  resolvectl: ${discovery.systemdResolved.available ? `available (mode: ${discovery.systemdResolved.globalMode ?? 'unknown'})` : `unavailable (${discovery.systemdResolved.errorCode ?? 'unknown'})`}`,
  );
  for (const link of discovery.systemdResolved.links) {
    lines.push(
      `    link ${link.index} ${link.interfaceName}: current=${link.currentDnsServer ?? '-'} servers=${link.dnsServers.length > 0 ? link.dnsServers.join(', ') : '-'}${link.vpnAssociated ? ' (VPN-associated)' : ''}`,
    );
  }
  lines.push(
    `  NetworkManager: ${discovery.networkManager.available ? `${discovery.networkManager.activeConnections.length} active connection(s)` : `unavailable (${discovery.networkManager.errorCode ?? 'unknown'})`}`,
  );
  for (const connection of discovery.networkManager.activeConnections) {
    const dns = [...connection.ipv4Dns, ...connection.ipv6Dns];
    lines.push(
      `    ${connection.name} (${connection.type}, ${connection.device}): dns=${dns.length > 0 ? dns.join(', ') : 'auto/none'}${connection.vpnAssociated ? ' (VPN-associated)' : ''}`,
    );
  }
  lines.push(
    `  VPN resolver observed: ${discovery.vpn.observed ? discovery.vpn.interfaceNames.join(', ') : 'no'}`,
  );
  lines.push(
    `  isolated upstreams: ${discovery.upstreams.length > 0 ? discovery.upstreams.map((upstream) => `${upstream.address} (${upstream.role}${upstream.interfaceName ? `, ${upstream.interfaceName}` : ''})`).join(', ') : 'none'}`,
  );
  if (discovery.limitations.length > 0) {
    lines.push('  limitations:');
    for (const limitation of discovery.limitations) lines.push(`    - ${limitation}`);
  }
  return lines;
}

function formatFingerprints(cell: DnsHealthConsistencyCell): string {
  if (cell.observedFingerprints.length === 0) return 'no definitive fingerprint';
  return cell.observedFingerprints
    .map(
      (fingerprint) =>
        `${fingerprint.signature.replace(/\u0000/g, ', ')} x${fingerprint.observations} (rounds ${fingerprint.rounds.join(',')})`,
    )
    .join(' | ');
}

function formatReport(report: DnsHealthReport): string[] {
  const lines: string[] = [];
  lines.push('DESS host DNS resolver health diagnostic (read-only)');
  lines.push(`  generated: ${formatTime(report.generatedAt)}`);
  lines.push(`  controls: ${report.controls.join(', ')}`);
  lines.push(
    `  rounds: ${report.rounds}; query timeout: ${report.queryTimeoutMs} ms; overall deadline: ${report.overallDeadlineMs} ms; concurrency: ${report.concurrency}`,
  );
  lines.push('');

  lines.push(...formatDiscovery(report.discovery));
  lines.push('');

  lines.push('Per-resolver results');
  lines.push(
    '  resolver                         total  ok  nodata  nxdomain  servfail  refused  timeout  cancelled  resolver_error  failures  answered%  absence%  median  p95  max',
  );
  for (const metrics of report.metrics.byResolver) {
    const label = `${metrics.resolverRole === 'os' ? 'OS' : metrics.resolverRole}:${metrics.upstreamAddress ?? metrics.resolverId}`;
    lines.push(
      `  ${label.padEnd(32)} ${String(metrics.total).padStart(5)} ${String(metrics.ok).padStart(3)} ${String(metrics.nodata).padStart(7)} ${String(metrics.nxdomain).padStart(9)} ${String(metrics.servfail).padStart(9)} ${String(metrics.refused).padStart(8)} ${String(metrics.timeout).padStart(8)} ${String(metrics.cancelled).padStart(10)} ${String(metrics.resolverError).padStart(15)} ${String(metrics.failures).padStart(9)} ${formatPercent(metrics.answeredPercent).padStart(9)} ${formatPercent(metrics.definitiveAbsencePercent).padStart(8)} ${formatLatency(metrics.latency.medianMs).padStart(8)} ${formatLatency(metrics.latency.p95Ms).padStart(8)} ${formatLatency(metrics.latency.maxMs).padStart(8)}`,
    );
  }
  lines.push('');

  lines.push('Per-path summary');
  for (const metrics of report.metrics.byPath) {
    lines.push(
      `  ${metrics.resolverKind}: definitive=${metrics.definitive}/${metrics.total} (${formatPercent(metrics.definitivePercent)}), failures=${metrics.failures}, median=${formatLatency(metrics.latency.medianMs)}, p95=${formatLatency(metrics.latency.p95Ms)}, max=${formatLatency(metrics.latency.maxMs)}`,
    );
  }
  lines.push('');

  const variability = report.variationSummary;
  lines.push(
    `Repeated-round semantic variability: ${variability.totalCells} cell(s); stable=${variability.stable}, accepted-variable=${variability.acceptedVariableCells} (valid-A/AAAA=${variability.validAddressVariation}, order=${variability.orderOnly}, ttl=${variability.ttlOnly}, order+ttl=${variability.orderAndTtlOnly}), blocking=${variability.blockingCells}, inconclusive=${variability.inconclusiveCells}`,
  );
  if (
    variability.cnameChainChange > 0 ||
    variability.responseCodeChange > 0 ||
    variability.contentChange > 0 ||
    variability.malformedAnswer > 0 ||
    variability.operationalFailure > 0 ||
    variability.mixedOutcome > 0 ||
    variability.insufficientData > 0
  ) {
    lines.push(
      `  other classifications: cname-chain=${variability.cnameChainChange}, response-code=${variability.responseCodeChange}, content=${variability.contentChange}, malformed=${variability.malformedAnswer}, operational-failure=${variability.operationalFailure}, mixed-outcome=${variability.mixedOutcome}, insufficient-data=${variability.insufficientData}`,
    );
  }
  const acceptedVariable = report.consistency.filter(
    (cell) =>
      cell.acceptable === true &&
      (cell.classification === 'valid_address_variation' ||
        cell.classification === 'order_only' ||
        cell.classification === 'ttl_only' ||
        cell.classification === 'order_and_ttl_only'),
  );
  if (acceptedVariable.length > 0) {
    lines.push('  accepted variability (recorded, not treated as resolver instability):');
    for (const cell of acceptedVariable.slice(0, 12)) {
      lines.push(
        `    - ${cell.resolverId} ${cell.control} ${cell.recordType}: ${cell.classification} — ${cell.detail}`,
      );
      lines.push(`      fingerprints: ${formatFingerprints(cell)}`);
      if (cell.ttlSeconds.length > 0) {
        lines.push(`      observed TTLs: ${cell.ttlSeconds.join(', ')}`);
      }
    }
    if (acceptedVariable.length > 12) {
      lines.push(`    ... and ${acceptedVariable.length - 12} more accepted-variable cell(s); see JSON output.`);
    }
  }
  const attentionCells = report.consistency.filter(
    (cell) => cell.acceptable !== true && cell.classification !== 'insufficient_data',
  );
  if (attentionCells.length > 0) {
    lines.push('  cells requiring interpretation or blocking qualification:');
    for (const cell of attentionCells.slice(0, 12)) {
      lines.push(
        `    - ${cell.resolverId} ${cell.control} ${cell.recordType}: ${cell.classification} (${cell.acceptable === false ? 'blocking' : 'inconclusive'}) — ${cell.detail}`,
      );
      lines.push(`      fingerprints: ${formatFingerprints(cell)}`);
      if (cell.cnameChains.length > 0) {
        lines.push(`      CNAME chains: ${cell.cnameChains.join(' | ')}`);
      }
    }
    if (attentionCells.length > 12) {
      lines.push(`    ... and ${attentionCells.length - 12} more cell(s); see JSON output.`);
    }
  }
  const crossPathDifferences = report.pathComparisons.filter((entry) => entry.consistent === false);
  lines.push(
    `Cross-path same-round differences: ${crossPathDifferences.length} (informational; CDN/geo/split-horizon may differ)`,
  );
  lines.push('');

  const budgetFailures = report.dnsIntelInspections.filter(
    (inspection) => inspection.dnsStatus !== 'ok' || !inspection.withinBudget,
  );
  lines.push(
    `DnsIntel: ${report.dnsIntelInspections.length} inspection(s); ${budgetFailures.length} degraded/unavailable/over budget (existing 800 ms budget)`,
  );
  lines.push('');

  lines.push(`Qualification: ${report.qualification.result}`);
  for (const condition of report.qualification.conditions) {
    const state = condition.met === true ? 'PASS' : condition.met === false ? 'FAIL' : 'UNKNOWN';
    lines.push(`  [${state}] ${condition.description}`);
    lines.push(`          ${condition.detail}`);
  }
  if (report.qualification.unmetReasons.length > 0) {
    lines.push('  unmet reasons:');
    for (const reason of report.qualification.unmetReasons) lines.push(`    - ${reason}`);
  }
  lines.push('');

  lines.push('Operator remediation (manual approval required)');
  if (report.recommendations.length === 0) {
    lines.push('  none');
  } else {
    for (const recommendation of report.recommendations) {
      lines.push(`  [${recommendation.severity}] ${recommendation.code}: ${recommendation.title}`);
      lines.push(`    ${recommendation.message}`);
      for (const step of recommendation.steps) lines.push(`    - ${step}`);
    }
  }
  lines.push('');

  lines.push(
    `Reassessment readiness: ${report.readiness.ready ? 'READY' : 'NOT READY'} — ${report.readiness.nextStep}`,
  );
  lines.push('Read-only: no database write, source sync, assessment, campaign, SMTP probe, HTTP server or network configuration change was performed.');
  if (report.limitations.length > 0) {
    lines.push('Limitations:');
    for (const limitation of report.limitations) lines.push(`  - ${limitation}`);
  }
  return lines;
}

export interface DnsHealthCliDependencies {
  readonly discover?: typeof discoverHostDns;
  readonly runDiagnostic?: typeof runDnsHealthDiagnostic;
}

/**
 * Runs the CLI without touching global console/argv. Exported for deterministic
 * tests. Executes no SQLite or server dependency.
 */
export async function runDnsHealthCli(
  argv: readonly string[],
  io: DnsHealthCliIo = defaultIo,
  deps: DnsHealthCliDependencies = {},
): Promise<number> {
  const parsed = parseDnsHealthCliArgs(argv);
  if (!parsed.ok) {
    io.err(`${LOG_TAG} ${parsed.usage ?? 'invalid arguments'}\n${DNS_HEALTH_USAGE_TEXT}`);
    return 2;
  }
  if (parsed.help) {
    io.out(DNS_HEALTH_USAGE_TEXT);
    return 0;
  }

  const discover = deps.discover ?? discoverHostDns;
  const runDiagnostic = deps.runDiagnostic ?? runDnsHealthDiagnostic;

  try {
    if (parsed.status) {
      const discovery = await discover();
      if (parsed.json) io.out(JSON.stringify(discovery, null, 2));
      else io.out(formatDiscovery(discovery).join('\n'));
      return 0;
    }

    const report = await runDiagnostic({ rounds: parsed.rounds });
    if (parsed.json) io.out(JSON.stringify(report, null, 2));
    else io.out(formatReport(report).join('\n'));

    switch (report.qualification.result) {
      case 'QUALIFIED':
        return 0;
      case 'NOT_QUALIFIED':
        return 1;
      case 'INCONCLUSIVE':
        return 3;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.err(`${LOG_TAG} DNS health diagnostic failed: ${message}`);
    return 2;
  }
}

/* CLI entry (only when executed directly; never on import from tests). */
const invokedDirectly = typeof require !== 'undefined' && require.main === module;
if (invokedDirectly) {
  runDnsHealthCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(`${LOG_TAG} unexpected DNS health failure:`, error);
      process.exitCode = 2;
    });
}
