/**
 * [DESS] dns-health/qualification.ts — deterministic acceptance conditions,
 * operator recommendations and reassessment readiness. Pure functions.
 */

import { isStubAddress } from './discovery';
import {
  DNS_HEALTH_RECORD_TYPES,
  DNS_INTEL_BUDGET_MS,
  DNS_INTEL_RECORD_TYPES,
  type DnsHealthCondition,
  type DnsHealthConsistencyCell,
  type DnsHealthMetrics,
  type DnsHealthQualification,
  type DnsHealthReadiness,
  type DnsHealthRecommendation,
  type DnsHealthReport,
  type DnsIntelInspection,
  type HostDnsDiscovery,
} from './types';

export interface DnsHealthQualificationInput {
  readonly records: readonly DnsHealthReport['queries'][number][];
  readonly inspections: readonly DnsIntelInspection[];
  readonly consistency: readonly DnsHealthConsistencyCell[];
  readonly discovery: HostDnsDiscovery;
  readonly rounds: number;
  readonly controls: readonly string[];
  readonly overallDeadlineExceeded: boolean;
}

function describeFailures(metrics: DnsHealthMetrics): string {
  return [
    metrics.servfail > 0 ? `SERVFAIL=${metrics.servfail}` : null,
    metrics.timeout > 0 ? `timeout=${metrics.timeout}` : null,
    metrics.refused > 0 ? `REFUSED=${metrics.refused}` : null,
    metrics.cancelled > 0 ? `cancelled=${metrics.cancelled}` : null,
    metrics.resolverError > 0 ? `resolver_error=${metrics.resolverError}` : null,
  ]
    .filter((part): part is string => part !== null)
    .join(', ');
}

function groupFailureCounts(
  records: readonly DnsHealthReport['queries'][number][],
): Map<string, number> {
  const counts = new Map<string, number>();
  for (const record of records) {
    if (record.outcome === 'ok' || record.outcome === 'nodata' || record.outcome === 'nxdomain') continue;
    counts.set(record.resolverId, (counts.get(record.resolverId) ?? 0) + 1);
  }
  return counts;
}

/**
 * Deterministic qualification. Any hard failure, repeated path failure,
 * inconsistency, missing matrix cell, overall deadline exhaustion or DnsIntel
 * budget failure prevents QUALIFIED. Lack of upstream isolation or fewer
 * than two rounds is INCONCLUSIVE, never a guessed qualification.
 */
export function qualifyDnsHealth(input: DnsHealthQualificationInput): DnsHealthQualification {
  const { records, inspections, consistency, discovery, rounds, controls, overallDeadlineExceeded } = input;
  const conditions: DnsHealthCondition[] = [];

  const expectedPerFullPath = controls.length * DNS_HEALTH_RECORD_TYPES.length * rounds;
  const expectedDnsIntel = controls.length * DNS_INTEL_RECORD_TYPES.length * rounds;
  const missing: string[] = [];

  const osRecords = records.filter((record) => record.resolverKind === 'os');
  if (osRecords.length < expectedPerFullPath) {
    missing.push(`OS path: expected ${expectedPerFullPath} observations, received ${osRecords.length}`);
  }

  if (discovery.upstreams.length === 0) {
    missing.push('no non-stub upstream resolver was isolated');
  } else {
    for (const upstream of discovery.upstreams) {
      const resolverId = `upstream:${upstream.address}`;
      const actual = records.filter((record) => record.resolverId === resolverId).length;
      if (actual < expectedPerFullPath) {
        missing.push(
          `${upstream.role} upstream ${upstream.address}: expected ${expectedPerFullPath} observations, received ${actual}`,
        );
      }
    }
  }

  const dnsIntelRecords = records.filter((record) => record.resolverKind === 'dnsintel');
  if (dnsIntelRecords.length < expectedDnsIntel) {
    missing.push(
      `DnsIntel path: expected ${expectedDnsIntel} native observations, received ${dnsIntelRecords.length}`,
    );
  }

  conditions.push({
    id: 'all_paths_complete',
    description: 'OS, every isolated upstream and DnsIntel complete their control matrix',
    met: missing.length === 0,
    detail:
      missing.length === 0
        ? 'all required matrix cells are present (DnsIntel AAAA is not applicable by design)'
        : missing.join('; '),
  });

  const hardFailures = records.filter(
    (record) =>
      record.outcome === 'servfail' ||
      record.outcome === 'refused' ||
      record.outcome === 'timeout' ||
      record.outcome === 'cancelled' ||
      record.outcome === 'resolver_error',
  );
  const hardFailureResolvers = [...new Set(hardFailures.map((record) => record.resolverId))].sort();
  conditions.push({
    id: 'no_query_failures',
    description:
      'no SERVFAIL, REFUSED, timeout, cancellation or other resolver error occurs',
    met: hardFailures.length === 0,
    detail:
      hardFailures.length === 0
        ? 'no resolver failure was observed'
        : `${hardFailures.length} resolver failures on ${hardFailureResolvers.join(', ')}`,
  });

  conditions.push({
    id: 'no_overall_deadline',
    description: 'the overall diagnostic deadline is not exhausted',
    met: !overallDeadlineExceeded,
    detail: overallDeadlineExceeded
      ? 'the 5-minute overall diagnostic deadline was exhausted before every observation completed'
      : 'the overall diagnostic deadline was not exhausted',
  });

  const failureCounts = groupFailureCounts(records);
  const repeatedResolvers = [...failureCounts.entries()]
    .filter(([, count]) => count >= 2)
    .map(([resolverId, count]) => `${resolverId} (${count} failures)`)
    .sort();
  conditions.push({
    id: 'no_repeated_path_failures',
    description: 'no resolver path exhibits repeated failures',
    met: repeatedResolvers.length === 0,
    detail:
      repeatedResolvers.length === 0
        ? 'no resolver path failed more than once'
        : `repeated failures: ${repeatedResolvers.join(', ')}`,
  });

  const blockingCells = consistency.filter((cell) => cell.acceptable === false);
  const ambiguousCells = consistency.filter(
    (cell) => cell.acceptable === null && cell.classification === 'cname_chain_change',
  );
  const acceptedVariableCells = consistency.filter(
    (cell) =>
      cell.acceptable === true &&
      (cell.classification === 'valid_address_variation' ||
        cell.classification === 'order_only' ||
        cell.classification === 'ttl_only' ||
        cell.classification === 'order_and_ttl_only'),
  );
  const consistencyMet: boolean | null =
    rounds < 2 ? null : blockingCells.length > 0 ? false : ambiguousCells.length > 0 ? null : true;
  const blockingSample = blockingCells
    .slice(0, 5)
    .map((cell) => `${cell.resolverId}/${cell.control}/${cell.recordType} (${cell.classification})`)
    .join(', ');
  const ambiguousSample = ambiguousCells
    .slice(0, 5)
    .map((cell) => `${cell.resolverId}/${cell.control}/${cell.recordType}`)
    .join(', ');
  conditions.push({
    id: 'consistent_repeated_answers',
    description:
      'definitive DNS answers remain stable or vary only in legitimate address rotation, record order or TTLs',
    met: consistencyMet,
    detail:
      rounds < 2
        ? 'fewer than two rounds were requested, so repeated-round consistency cannot be established'
        : blockingCells.length > 0
          ? `${blockingCells.length} cell(s) changed in a way not explained by valid address rotation, record order or TTL: ${blockingSample}`
          : ambiguousCells.length > 0
            ? `${ambiguousCells.length} cell(s) changed their CNAME chain, so legitimate variation cannot be distinguished: ${ambiguousSample}`
            : acceptedVariableCells.length > 0
              ? `no blocking change; ${acceptedVariableCells.length} cell(s) varied only in valid address rotation, record order or TTL values`
              : 'all repeated-round cells with at least two definitive observations agree',
  });

  const expectedInspections = controls.length * rounds;
  const budgetFailures = inspections.filter(
    (inspection) =>
      inspection.dnsStatus !== 'ok' ||
      inspection.latencyMs > DNS_INTEL_BUDGET_MS ||
      !inspection.withinBudget,
  );
  conditions.push({
    id: 'dnsintel_budget',
    description: `DnsIntel completes every control assessment within its existing ${DNS_INTEL_BUDGET_MS} ms budget`,
    met: inspections.length >= expectedInspections && budgetFailures.length === 0,
    detail:
      inspections.length < expectedInspections
        ? `expected ${expectedInspections} DnsIntel inspections, received ${inspections.length}`
        : budgetFailures.length === 0
          ? `all ${inspections.length} DnsIntel inspections were ok and within ${DNS_INTEL_BUDGET_MS} ms`
          : `${budgetFailures.length} of ${inspections.length} DnsIntel inspections were degraded, unavailable or over budget`,
  });

  conditions.push({
    id: 'sufficient_rounds',
    description: 'at least two repeated rounds were requested',
    met: rounds >= 2,
    detail:
      rounds >= 2
        ? `${rounds} rounds requested`
        : 'a single round is not sufficient to establish sustained resolver health',
  });

  const upstreamMissing = discovery.upstreams.length === 0;
  const failed = conditions.filter((condition) => condition.met === false);
  const unknown = conditions.filter((condition) => condition.met === null);

  let result: DnsHealthQualification['result'];
  if (upstreamMissing || rounds < 2) result = 'INCONCLUSIVE';
  else if (failed.length > 0) result = 'NOT_QUALIFIED';
  else if (unknown.length > 0) result = 'INCONCLUSIVE';
  else result = 'QUALIFIED';

  const unmetReasons = conditions
    .filter((condition) => condition.met !== true)
    .map((condition) =>
      condition.met === null
        ? `could not evaluate ${condition.description}: ${condition.detail}`
        : `${condition.description}: ${condition.detail}`,
    );

  return {
    result,
    conditions,
    unmetReasons,
    explanation:
      result === 'QUALIFIED'
        ? `QUALIFIED: all ${conditions.length} acceptance conditions were met.`
        : `${result}: ${unmetReasons.length} condition(s) were not met.`,
  };
}

function upstreamMetrics(metrics: readonly DnsHealthMetrics[]): DnsHealthMetrics[] {
  return metrics.filter((entry) => entry.resolverKind === 'upstream');
}

function primaryFailureCount(metrics: readonly DnsHealthMetrics[]): number {
  return metrics
    .filter((entry) => entry.resolverKind === 'upstream' && entry.resolverRole === 'primary')
    .reduce((sum, entry) => sum + entry.failures, 0);
}

export interface DnsHealthRecommendationInput {
  readonly discovery: HostDnsDiscovery;
  readonly metrics: DnsHealthReport['metrics'];
  readonly consistency: readonly DnsHealthConsistencyCell[];
  readonly inspections: readonly DnsIntelInspection[];
  readonly qualification: DnsHealthQualification;
}

/**
 * Produces operator recommendations only. No recommendation is executed by
 * DESS; every remediation requires manual approval.
 */
export function buildRecommendations(input: DnsHealthRecommendationInput): DnsHealthRecommendation[] {
  const { discovery, metrics, consistency, inspections, qualification } = input;
  const recommendations: DnsHealthRecommendation[] = [];
  const upstreams = upstreamMetrics(metrics.byResolver);
  const os = metrics.byResolver.find((entry) => entry.resolverKind === 'os');
  const dnsIntel = metrics.byResolver.find((entry) => entry.resolverKind === 'dnsintel');

  if (discovery.upstreams.length === 0) {
    recommendations.push({
      code: 'UPSTREAM_ISOLATION_UNAVAILABLE',
      severity: 'high',
      title: 'Direct upstream resolvers could not be isolated',
      message:
        'The diagnostic could not identify a non-stub upstream resolver. The OS path may work, but per-upstream health cannot be assessed.',
      steps: [
        'Run npm run diagnose:dns -- --status and confirm resolvectl/nmcli are available and readable.',
        'If resolv.conf contains only the systemd-resolved stub, inspect the active uplink DNS servers through resolvectl status.',
        'Do not guess or replace DNS providers. Make any network-profile change manually through the approved network management path.',
        'Re-run npm run diagnose:dns -- --rounds 10 and require QUALIFIED before candidate reassessment.',
      ],
      manualApprovalRequired: true,
    });
    return recommendations;
  }

  const primaryFailures = primaryFailureCount(metrics.byResolver);
  for (const entry of upstreams) {
    if (entry.failures === 0) continue;
    const address = entry.upstreamAddress ?? entry.resolverId;
    const vpn = discovery.upstreams.find((upstream) => upstream.address === entry.upstreamAddress)?.vpnAssociated === true;
    const code = vpn
      ? 'VPN_RESOLVER_UNREACHABLE'
      : entry.resolverRole === 'primary'
        ? 'PRIMARY_RESOLVER_UNRELIABLE'
        : entry.resolverRole === 'secondary' && primaryFailures === 0
          ? 'PRIMARY_HEALTHY_SECONDARY_UNRELIABLE'
          : 'UPSTREAM_RESOLVER_UNRELIABLE';
    recommendations.push({
      code,
      severity: entry.failures >= 2 ? 'critical' : 'high',
      title: `${entry.resolverRole} resolver ${address} is not fully healthy`,
      message: `${entry.failures} of ${entry.total} observations failed (${describeFailures(entry)}).`,
      steps: [
        `Review the ${entry.resolverRole} DNS server ${address}${entry.interfaceName ? ` on ${entry.interfaceName}` : ''} through NetworkManager or the approved network profile.`,
        'If it is ISP/router-provided, contact the provider. If it is manually configured, replace it only after operator approval and a verified alternative exists.',
        'Do not edit /etc/resolv.conf, run resolvectl dns, restart systemd-resolved, disable a VPN, or change router settings automatically.',
        'Re-run npm run diagnose:dns -- --rounds 10 and require QUALIFIED before any candidate reassessment.',
      ],
      manualApprovalRequired: true,
    });
  }

  if (os !== undefined && os.failures > 0 && upstreams.every((entry) => entry.failures === 0)) {
    recommendations.push({
      code: 'OS_RESOLVER_PATH_UNRELIABLE',
      severity: 'high',
      title: 'The OS resolver path failed while direct upstreams succeeded',
      message: `The OS path recorded ${os.failures} failures (${describeFailures(os)}); direct upstream queries were clean.`,
      steps: [
        'Inspect systemd-resolved health and local stub forwarding read-only (resolvectl status, journalctl -u systemd-resolved).',
        'Do not restart systemd-resolved or change DNS configuration automatically; escalate to the system owner.',
        'Re-run npm run diagnose:dns -- --rounds 10 after the operator-approved fix and require QUALIFIED.',
      ],
      manualApprovalRequired: true,
    });
  }

  const budgetFailures = inspections.filter(
    (inspection) =>
      inspection.dnsStatus !== 'ok' ||
      inspection.latencyMs > DNS_INTEL_BUDGET_MS ||
      !inspection.withinBudget,
  );
  if (budgetFailures.length > 0 || (dnsIntel !== undefined && dnsIntel.failures > 0)) {
    recommendations.push({
      code: 'DNSINTEL_BUDGET_EXHAUSTED',
      severity: 'high',
      title: 'DnsIntel did not complete its control assessments within budget',
      message: `${budgetFailures.length} inspection(s) were degraded, unavailable or over the ${DNS_INTEL_BUDGET_MS} ms budget.`,
      steps: [
        'Investigate resolver latency, packet loss and the slow upstream identified by the per-resolver table.',
        'Do not raise the 800 ms DnsIntel timeout merely to make this diagnostic pass.',
        'Re-run the control diagnostic after the resolver issue is fixed; preserve timeout and unknown-versus-absent semantics.',
      ],
      manualApprovalRequired: true,
    });
  }

  const blocking = consistency.filter((cell) => cell.acceptable === false);
  if (blocking.length > 0) {
    recommendations.push({
      code: 'INCONSISTENT_DNS_ANSWERS',
      severity: 'high',
      title: 'Repeated DNS answers changed in a way that is not legitimate variability',
      message: `${blocking.length} resolver/control/record cell(s) returned contradictory response codes, malformed address data, mixed failures or non-address content changes across rounds.`,
      steps: [
        'Inspect the per-cell classification and observed fingerprints; valid A/AAAA rotation, record order and TTL changes are already separated from failures.',
        'Check whether the affected names use split-horizon DNS, short TTLs, a misbehaving cache or an unstable upstream.',
        'Repeat the diagnostic to confirm the blocking pattern persists.',
        'Do not force a single answer or flush system caches without explicit operator approval.',
      ],
      manualApprovalRequired: true,
    });
  }

  const cnameChanged = consistency.filter(
    (cell) => cell.acceptable === null && cell.classification === 'cname_chain_change',
  );
  if (cnameChanged.length > 0) {
    recommendations.push({
      code: 'CNAME_CHAIN_CHANGED',
      severity: 'medium',
      title: 'CNAME chains changed across repeated rounds',
      message: `${cnameChanged.length} A/AAAA cell(s) observed different CNAME chains; the diagnostic cannot distinguish legitimate CDN routing from an unstable delegation.`,
      steps: [
        'Review the observed CNAME chains and TTLs for the affected names in the JSON report.',
        'Compare against the authoritative zone or an independent resolver before drawing a conclusion.',
        'Do not edit DNS records or flush caches automatically; repeat the diagnostic after operator review.',
      ],
      manualApprovalRequired: true,
    });
  }

  const resolvConfUpstreams = discovery.resolvConf.nameservers
    .filter((address) => !isStubAddress(address))
    .sort();
  const resolvectlUpstreams = discovery.systemdResolved.links
    .flatMap((link) => link.dnsServers)
    .filter((address) => !isStubAddress(address))
    .sort();
  if (
    resolvConfUpstreams.length > 0 &&
    resolvectlUpstreams.length > 0 &&
    resolvConfUpstreams.join(',') !== resolvectlUpstreams.join(',')
  ) {
    recommendations.push({
      code: 'RESOLVER_CONFIG_MISMATCH',
      severity: 'medium',
      title: 'resolv.conf and resolvectl report different upstream sets',
      message: 'The OS resolver and the currently active link may not use the same DNS servers.',
      steps: [
        'Compare /etc/resolv.conf, resolvectl status and nmcli connection show read-only.',
        'Reconcile the difference only through the approved NetworkManager or systemd-resolved workflow.',
        'Do not edit /etc/resolv.conf or restart services automatically; re-run the diagnostic after approval.',
      ],
      manualApprovalRequired: true,
    });
  }

  if (recommendations.length === 0 && qualification.result === 'QUALIFIED') {
    recommendations.push({
      code: 'NO_ACTION_REQUIRED',
      severity: 'info',
      title: 'No DNS resolver remediation is required',
      message: 'All acceptance conditions were met across repeated rounds.',
      steps: [
        'Proceed to a controlled reassessment of previously unavailable observations, then a deterministic 100-domain distributed sample.',
        'Keep the sampler and campaign creation as separate operator-approved steps.',
      ],
      manualApprovalRequired: false,
    });
  }

  return recommendations;
}

/** Reassessment readiness; never starts work or integrates the sampler. */
export function buildReadiness(qualification: DnsHealthQualification): DnsHealthReadiness {
  if (qualification.result === 'QUALIFIED') {
    return {
      ready: true,
      nextStep:
        'Controlled reassessment of previously unavailable observations, then a deterministic 100-domain distributed sample. Sampler integration and campaign creation remain separate operator-approved steps.',
      blocker: null,
    };
  }
  return {
    ready: false,
    nextStep:
      'Resolve the listed DNS health blockers and re-run npm run diagnose:dns -- --rounds 10. Do not start a 100-domain pilot yet.',
    blocker: qualification.unmetReasons.join('; '),
  };
}
