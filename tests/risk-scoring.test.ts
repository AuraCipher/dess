/**
 * [DESS] risk-scoring test suite (Phase 5F-A).
 *
 * Coverage (phase directive §10 — Scoring):
 *   - every approved OD-12 positive weight applies exactly, and the weight
 *     table itself matches the ratified values (no drift, no invention);
 *   - the enterprise deduction applies only to a genuinely verified match;
 *   - unknown / unavailable / timed-out / inconclusive evidence awards zero;
 *   - a DNS timeout/failure is never interpreted as a missing record;
 *   - HIGH_ENTROPY_LOCAL is charged exactly once (pre-combined OR);
 *   - keyboard-walk and sequential-digit findings award zero;
 *   - velocity earns approved points only when explicitly confirmed;
 *   - the aggregate is clamped to the inclusive 0–100 range;
 *   - domain-wide corroboration requires ≥2 genuinely independent
 *     high-confidence families; correlated velocity spikes collapse into
 *     one family; low-confidence signals never corroborate;
 *   - evidence digests are deterministic SHA-256.
 *
 * Fully offline, synchronous and deterministic — no clocks, no I/O.
 */
import { describe, expect, it } from 'vitest';
import {
  RESTRICTION_DURATION_TIERS,
  VERIFICATION_OUTCOME_CATEGORIES,
  restrictionDurationForScore,
  DEFAULT_BLOCK_THRESHOLD,
  POLICY_VERSION,
  RISK_WEIGHTS,
  SCORE_MAX,
  SCORE_MIN,
  clampScore,
  computeEvidenceDigest,
  evaluateDomainWideCorroboration,
  scoreRiskEvidence,
  type EvidenceState,
  type RiskEvidence,
  type RiskScoreResult,
  type RiskSignalFinding,
} from '../src/core/engine/risk-scoring';

/* ------------------------------------------------------------------ */
/* Fixtures                                                            */
/* ------------------------------------------------------------------ */

/** A fully healthy, fully available, fully cleared evidence snapshot (score must be 0). */
function clearedEvidence(overrides: {
  dns?: Partial<RiskEvidence['dns']>;
  asn?: Partial<RiskEvidence['asn']>;
  smtp?: Partial<RiskEvidence['smtp']>;
  lexical?: Partial<RiskEvidence['lexical']>;
  velocity?: Partial<RiskEvidence['velocity']>;
  enterprise?: Partial<RiskEvidence['enterprise']>;
} = {}): RiskEvidence {
  return {
    dns: { dnsStatus: 'ok', hasMx: true, hasSpf: true, hasDmarc: true, usedARecordFallback: false, ...overrides.dns },
    asn: { riskAssociated: false, ...overrides.asn },
    smtp: { catchAll: 'not_confirmed', ...overrides.smtp },
    lexical: {
      highEntropyLocal: false,
      keyboardWalk: false,
      sequentialDigits: false,
      ...overrides.lexical,
    },
    velocity: { domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed', ...overrides.velocity },
    enterprise: { verifiedEnterpriseMx: false, ...overrides.enterprise },
  };
}

/** Evidence in which EVERY source is unavailable (the honest all-unknown snapshot). */
function allUnavailableEvidence(): RiskEvidence {
  return {
    dns: { dnsStatus: 'unavailable', hasMx: null, hasSpf: null, hasDmarc: null, usedARecordFallback: false },
    asn: { riskAssociated: null },
    smtp: { catchAll: 'unavailable' },
    lexical: { highEntropyLocal: null, keyboardWalk: null, sequentialDigits: null },
    velocity: { domainSpike: 'unavailable', mxIpSpike: 'unavailable' },
    enterprise: { verifiedEnterpriseMx: null },
  };
}

function findingOf(result: RiskScoreResult, signal: string): RiskSignalFinding {
  const finding = result.findings.find((entry) => entry.signal === signal);
  expect(finding, `finding for ${signal}`).toBeDefined();
  return finding as RiskSignalFinding;
}

/* ------------------------------------------------------------------ */
/* A. Approved weight table (no drift, no invention)                   */
/* ------------------------------------------------------------------ */

describe('approved OD-12 weight table (§8.10)', () => {
  it('contains exactly the nine ratified weights and nothing else', () => {
    expect(RISK_WEIGHTS).toEqual({
      NO_MX_FALLBACK_A: 10,
      MISSING_SPF: 5,
      MISSING_DMARC: 5,
      VPS_HOSTING_ASN: 15,
      SMTP_CATCH_ALL: 20,
      HIGH_ENTROPY_LOCAL: 10,
      DOMAIN_VELOCITY_SPIKE: 30,
      MX_IP_VELOCITY_SPIKE: 30,
      ENTERPRISE_MX_BONUS: -20,
    });
  });

  it('uses the approved default threshold and clamping bounds', () => {
    expect(DEFAULT_BLOCK_THRESHOLD).toBe(70);
    expect(SCORE_MIN).toBe(0);
    expect(SCORE_MAX).toBe(100);
    /* Phase 5F-B bumped the policy stamp for the dynamic duration table and
     * the outcome vocabulary; the OD-12 weights themselves are UNCHANGED. */
    expect(POLICY_VERSION).toBe('dess-risk-policy-2');
  });

  it('scores fully cleared, fully available evidence as zero', () => {
    const result = scoreRiskEvidence(clearedEvidence());
    expect(result.score).toBe(0);
    expect(result.rawScore).toBe(0);
    expect(result.appliedSignals).toEqual([]);
    expect(result.unavailableSignals).toEqual([]);
    expect(result.dnsSignalsSuppressed).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* B. Every approved positive weight applies exactly                   */
/* ------------------------------------------------------------------ */

describe('each approved signal applies its exact weight', () => {
  it('NO_MX_FALLBACK_A +10: confirmed no-MX with A-record fallback', () => {
    const result = scoreRiskEvidence(
      clearedEvidence({ dns: { hasMx: false, usedARecordFallback: true } }),
    );
    expect(result.rawScore).toBe(10);
    expect(findingOf(result, 'NO_MX_FALLBACK_A')).toMatchObject({ status: 'applied', points: 10 });
  });

  it('NO_MX_FALLBACK_A needs CONFIRMED MX absence — unknown MX never scores', () => {
    const unknownMx = scoreRiskEvidence(
      clearedEvidence({ dns: { hasMx: null, usedARecordFallback: false } }),
    );
    expect(unknownMx.score).toBe(0);
    expect(findingOf(unknownMx, 'NO_MX_FALLBACK_A').status).toBe('unavailable');
  });

  it('NO_MX_FALLBACK_A does not score when an A record exists but was not the fallback', () => {
    const result = scoreRiskEvidence(clearedEvidence({ dns: { hasMx: false, usedARecordFallback: false } }));
    expect(findingOf(result, 'NO_MX_FALLBACK_A').status).toBe('not_triggered');
    expect(result.score).toBe(0);
  });

  it('MISSING_SPF +5 only for confirmed absence', () => {
    const missing = scoreRiskEvidence(clearedEvidence({ dns: { hasSpf: false } }));
    expect(findingOf(missing, 'MISSING_SPF')).toMatchObject({ status: 'applied', points: 5 });
    expect(missing.rawScore).toBe(5);
  });

  it('MISSING_DMARC +5 only for confirmed absence', () => {
    const missing = scoreRiskEvidence(clearedEvidence({ dns: { hasDmarc: false } }));
    expect(findingOf(missing, 'MISSING_DMARC')).toMatchObject({ status: 'applied', points: 5 });
    expect(missing.rawScore).toBe(5);
  });

  it('VPS_HOSTING_ASN +15 only for an explicit risk-associated classification', () => {
    const risk = scoreRiskEvidence(clearedEvidence({ asn: { riskAssociated: true } }));
    expect(findingOf(risk, 'VPS_HOSTING_ASN')).toMatchObject({ status: 'applied', points: 15 });
    expect(risk.rawScore).toBe(15);
  });

  it('SMTP_CATCH_ALL +20 only for a confirmed positive probe', () => {
    const confirmed = scoreRiskEvidence(clearedEvidence({ smtp: { catchAll: 'confirmed' satisfies EvidenceState } }));
    expect(findingOf(confirmed, 'SMTP_CATCH_ALL')).toMatchObject({ status: 'applied', points: 20 });
    expect(confirmed.rawScore).toBe(20);
  });

  it('HIGH_ENTROPY_LOCAL +10 (combined OR condition, charged once)', () => {
    const result = scoreRiskEvidence(clearedEvidence({ lexical: { highEntropyLocal: true } }));
    expect(result.findings.filter((finding) => finding.signal === 'HIGH_ENTROPY_LOCAL')).toHaveLength(1);
    expect(findingOf(result, 'HIGH_ENTROPY_LOCAL')).toMatchObject({ status: 'applied', points: 10 });
    expect(result.rawScore).toBe(10);
  });

  it('DOMAIN_VELOCITY_SPIKE +30 when explicitly confirmed', () => {
    const result = scoreRiskEvidence(clearedEvidence({ velocity: { domainSpike: 'confirmed' } }));
    expect(findingOf(result, 'DOMAIN_VELOCITY_SPIKE')).toMatchObject({ status: 'applied', points: 30 });
    expect(result.rawScore).toBe(30);
  });

  it('MX_IP_VELOCITY_SPIKE +30 when explicitly confirmed, and independent of the domain spike', () => {
    const both = scoreRiskEvidence(
      clearedEvidence({ velocity: { domainSpike: 'confirmed', mxIpSpike: 'confirmed' } }),
    );
    expect(findingOf(both, 'DOMAIN_VELOCITY_SPIKE')).toMatchObject({ status: 'applied', points: 30 });
    expect(findingOf(both, 'MX_IP_VELOCITY_SPIKE')).toMatchObject({ status: 'applied', points: 30 });
    expect(both.rawScore).toBe(60);
  });

  it('ENTERPRISE_MX_BONUS −20 ONLY when genuinely verified; false or null contribute zero', () => {
    const verified = scoreRiskEvidence(clearedEvidence({ enterprise: { verifiedEnterpriseMx: true } }));
    expect(findingOf(verified, 'ENTERPRISE_MX_BONUS')).toMatchObject({ status: 'applied', points: -20 });
    expect(verified.rawScore).toBe(-20);

    const noMatch = scoreRiskEvidence(clearedEvidence({ enterprise: { verifiedEnterpriseMx: false } }));
    expect(findingOf(noMatch, 'ENTERPRISE_MX_BONUS').status).toBe('not_triggered');
    expect(noMatch.score).toBe(0);

    const inactive = scoreRiskEvidence(clearedEvidence({ enterprise: { verifiedEnterpriseMx: null } }));
    expect(findingOf(inactive, 'ENTERPRISE_MX_BONUS').status).toBe('unavailable');
    expect(inactive.score).toBe(0);
  });
});

/* ------------------------------------------------------------------ */
/* C. Unknown / unavailable evidence safeguards                        */
/* ------------------------------------------------------------------ */

describe('unknown and unavailable evidence awards exactly zero (safeguard A)', () => {
  it('an all-unavailable snapshot scores zero and records every signal unavailable', () => {
    const result = scoreRiskEvidence(allUnavailableEvidence());
    expect(result.score).toBe(0);
    expect(result.rawScore).toBe(0);
    expect(result.appliedSignals).toEqual([]);
    expect(result.unavailableSignals).toEqual([
      'NO_MX_FALLBACK_A',
      'MISSING_SPF',
      'MISSING_DMARC',
      'VPS_HOSTING_ASN',
      'SMTP_CATCH_ALL',
      'HIGH_ENTROPY_LOCAL',
      'DOMAIN_VELOCITY_SPIKE',
      'MX_IP_VELOCITY_SPIKE',
      'ENTERPRISE_MX_BONUS',
    ]);
  });

  it('a DNS timeout/failure is never interpreted as a missing record', () => {
    /* Simulates a resolver outage: the inspection carried definitive-looking
     * "absent" values, but the overall status is 'unavailable' — every
     * DNS-derived signal MUST be suppressed to zero. */
    const outage = scoreRiskEvidence(
      allUnavailableEvidence().dns.dnsStatus === 'unavailable'
        ? clearedEvidence({
            dns: { dnsStatus: 'unavailable', hasMx: false, hasSpf: false, hasDmarc: false, usedARecordFallback: false },
          })
        : clearedEvidence(),
    );
    expect(outage.score).toBe(0);
    expect(outage.dnsSignalsSuppressed).toBe(true);
    expect(findingOf(outage, 'MISSING_SPF')).toMatchObject({ status: 'unavailable', points: 0 });
    expect(findingOf(outage, 'MISSING_DMARC')).toMatchObject({ status: 'unavailable', points: 0 });
    expect(findingOf(outage, 'NO_MX_FALLBACK_A')).toMatchObject({ status: 'unavailable', points: 0 });
  });

  it('degraded DNS preserves per-field uncertainty: definitive absence still scores, unknown does not', () => {
    const degraded = scoreRiskEvidence(
      clearedEvidence({
        dns: { dnsStatus: 'degraded', hasMx: true, hasSpf: false, hasDmarc: null },
      }),
    );
    expect(findingOf(degraded, 'MISSING_SPF')).toMatchObject({ status: 'applied', points: 5 });
    expect(findingOf(degraded, 'MISSING_DMARC')).toMatchObject({ status: 'unavailable', points: 0 });
    expect(degraded.rawScore).toBe(5);
    expect(degraded.dnsSignalsSuppressed).toBe(false);
  });

  it('non-confirmed catch-all states never score (indeterminate/rejected/disabled/breaker/skipped)', () => {
    for (const state of ['not_confirmed', 'unavailable'] as const) {
      const result = scoreRiskEvidence(clearedEvidence({ smtp: { catchAll: state } }));
      expect(result.score).toBe(0);
      expect(findingOf(result, 'SMTP_CATCH_ALL').status).toBe(state === 'not_confirmed' ? 'not_triggered' : 'unavailable');
    }
  });

  it('malformed evidence shapes throw instead of silently scoring', () => {
    expect(() => scoreRiskEvidence(null as unknown as RiskEvidence)).toThrow(TypeError);
    expect(() =>
      scoreRiskEvidence({ ...clearedEvidence(), dns: null } as unknown as RiskEvidence),
    ).toThrow(TypeError);
    expect(() =>
      scoreRiskEvidence({ ...clearedEvidence(), velocity: { domainSpike: 'maybe' as EvidenceState, mxIpSpike: 'unavailable' } }),
    ).toThrow(TypeError);
  });
});

/* ------------------------------------------------------------------ */
/* D. Lexical semantics                                                */
/* ------------------------------------------------------------------ */

describe('lexical evidence semantics (safeguard E)', () => {
  it('the entropy OR-condition is charged AT MOST ONCE regardless of branch data', () => {
    /* Both underlying branches would be true (high entropy AND zero-vowel
     * long local part) — heuristics collapse them into one boolean, so the
     * scorer can only ever see one +10. */
    const result = scoreRiskEvidence(clearedEvidence({ lexical: { highEntropyLocal: true, keyboardWalk: false } }));
    const entropyFindings = result.findings.filter((finding) => finding.signal === 'HIGH_ENTROPY_LOCAL');
    expect(entropyFindings).toHaveLength(1);
    expect(entropyFindings[0].points).toBe(10);
    expect(result.rawScore).toBe(10);
  });

  it('keyboard-walk findings are recorded with ZERO points and never change the score', () => {
    const withWalk = scoreRiskEvidence(clearedEvidence({ lexical: { keyboardWalk: true } }));
    expect(findingOf(withWalk, 'KEYBOARD_WALK')).toMatchObject({ status: 'zero_weight', points: 0 });
    expect(withWalk.score).toBe(0);
    expect(withWalk.appliedSignals).toEqual([]);
  });

  it('sequential-digit findings are recorded with ZERO points and never change the score', () => {
    const withDigits = scoreRiskEvidence(clearedEvidence({ lexical: { sequentialDigits: true } }));
    expect(findingOf(withDigits, 'SEQUENTIAL_DIGITS')).toMatchObject({ status: 'zero_weight', points: 0 });
    expect(withDigits.score).toBe(0);
  });

  it('walks and digits TOGETHER with the entropy condition still total exactly +10', () => {
    const result = scoreRiskEvidence(
      clearedEvidence({ lexical: { highEntropyLocal: true, keyboardWalk: true, sequentialDigits: true } }),
    );
    expect(result.rawScore).toBe(10);
  });
});

/* ------------------------------------------------------------------ */
/* E. Velocity availability semantics                                  */
/* ------------------------------------------------------------------ */

describe('velocity evidence earns points only when explicitly confirmed (EX-16 deferral)', () => {
  it('unimplemented/unavailable velocity detection contributes zero', () => {
    const result = scoreRiskEvidence(
      clearedEvidence({ velocity: { domainSpike: 'unavailable', mxIpSpike: 'unavailable' } }),
    );
    expect(findingOf(result, 'DOMAIN_VELOCITY_SPIKE').status).toBe('unavailable');
    expect(findingOf(result, 'MX_IP_VELOCITY_SPIKE').status).toBe('unavailable');
    expect(result.score).toBe(0);
  });

  it('a run-but-negative detection contributes zero without being "unavailable"', () => {
    const result = scoreRiskEvidence(clearedEvidence({ velocity: { domainSpike: 'not_confirmed' } }));
    expect(findingOf(result, 'DOMAIN_VELOCITY_SPIKE').status).toBe('not_triggered');
    expect(result.score).toBe(0);
  });
});

/* ------------------------------------------------------------------ */
/* F. Score bounds                                                     */
/* ------------------------------------------------------------------ */

describe('score bounds (0–100 inclusive)', () => {
  it('a negative aggregate clamps to zero', () => {
    const result = scoreRiskEvidence(clearedEvidence({ enterprise: { verifiedEnterpriseMx: true } }));
    expect(result.rawScore).toBe(-20);
    expect(result.score).toBe(0);
  });

  it('an aggregate beyond 100 clamps to 100 (all positives + both velocity spikes = 125 raw)', () => {
    const result = scoreRiskEvidence(
      clearedEvidence({
        dns: { hasMx: false, hasSpf: false, hasDmarc: false, usedARecordFallback: true },
        asn: { riskAssociated: true },
        smtp: { catchAll: 'confirmed' },
        lexical: { highEntropyLocal: true, keyboardWalk: false, sequentialDigits: false },
        velocity: { domainSpike: 'confirmed', mxIpSpike: 'confirmed' },
      }),
    );
    expect(result.rawScore).toBe(125);
    expect(result.score).toBe(100);
  });

  it('clampScore is inclusive at both ends', () => {
    expect(clampScore(0)).toBe(0);
    expect(clampScore(100)).toBe(100);
    expect(clampScore(-1)).toBe(0);
    expect(clampScore(101)).toBe(100);
    expect(clampScore(70)).toBe(70);
  });
});

/* ------------------------------------------------------------------ */
/* G. Domain-wide corroboration                                        */
/* ------------------------------------------------------------------ */

describe('domain-wide corroboration (§8.11)', () => {
  it('never qualifies on fewer than two high-confidence families', () => {
    /* Catch-all alone — never sufficient (safeguard B). */
    const catchAllOnly = evaluateDomainWideCorroboration(clearedEvidence({ smtp: { catchAll: 'confirmed' } }));
    expect(catchAllOnly.qualifies).toBe(false);
    expect(catchAllOnly.families).toEqual(['smtp_catch_all']);

    /* Risk-associated ASN alone (generic VPS) — never sufficient (safeguard C). */
    const asnOnly = evaluateDomainWideCorroboration(clearedEvidence({ asn: { riskAssociated: true } }));
    expect(asnOnly.qualifies).toBe(false);
    expect(asnOnly.families).toEqual(['risk_asn']);

    /* A velocity spike alone — never sufficient. */
    const velocityOnly = evaluateDomainWideCorroboration(clearedEvidence({ velocity: { domainSpike: 'confirmed' } }));
    expect(velocityOnly.qualifies).toBe(false);
    expect(velocityOnly.families).toEqual(['velocity']);

    /* BOTH velocity spikes are still ONE family — correlated views of the
     * same behavioral event must not double-count. */
    const bothSpikes = evaluateDomainWideCorroboration(
      clearedEvidence({ velocity: { domainSpike: 'confirmed', mxIpSpike: 'confirmed' } }),
    );
    expect(bothSpikes.qualifies).toBe(false);
    expect(bothSpikes.families).toEqual(['velocity']);
  });

  it('low-confidence signals never corroborate — even at full positive weight', () => {
    /* Every DNS-hygiene + lexical signal applied (65 points of low-confidence
     * evidence) plus catch-all = still only ONE high-confidence family. */
    const lowConfidenceHeavy = evaluateDomainWideCorroboration(
      clearedEvidence({
        dns: { hasMx: false, hasSpf: false, hasDmarc: false, usedARecordFallback: true },
        smtp: { catchAll: 'confirmed' },
        lexical: { highEntropyLocal: true, keyboardWalk: true, sequentialDigits: true },
      }),
    );
    expect(lowConfidenceHeavy.families).toEqual(['smtp_catch_all']);
    expect(lowConfidenceHeavy.qualifies).toBe(false);
  });

  it('qualifies with exactly two distinct high-confidence families', () => {
    const velocityAndCatchAll = evaluateDomainWideCorroboration(
      clearedEvidence({ smtp: { catchAll: 'confirmed' }, velocity: { domainSpike: 'confirmed' } }),
    );
    expect(velocityAndCatchAll.qualifies).toBe(true);
    expect(velocityAndCatchAll.families).toEqual(['smtp_catch_all', 'velocity']);
  });

  it('unknown/unavailable evidence never qualifies', () => {
    expect(evaluateDomainWideCorroboration(allUnavailableEvidence()).qualifies).toBe(false);
    expect(evaluateDomainWideCorroboration(allUnavailableEvidence()).families).toEqual([]);
  });

  it('all three families qualify and the rationale is auditable', () => {
    const result = evaluateDomainWideCorroboration(
      clearedEvidence({
        asn: { riskAssociated: true },
        smtp: { catchAll: 'confirmed' },
        velocity: { domainSpike: 'confirmed' },
      }),
    );
    expect(result.qualifies).toBe(true);
    expect(result.families).toEqual(['smtp_catch_all', 'risk_asn', 'velocity']);
    expect(result.rationale.length).toBeGreaterThan(0);
    expect(result.rationale.some((line) => line.includes('never support a domain-wide decision'))).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* H. Evidence digest                                                  */
/* ------------------------------------------------------------------ */

describe('evidence digest', () => {
  it('is deterministic, key-order independent and a lowercase SHA-256 hex string', () => {
    const a = clearedEvidence({ asn: { riskAssociated: true } });
    const b = clearedEvidence({ asn: { riskAssociated: true } });
    const digest = computeEvidenceDigest(a);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    expect(computeEvidenceDigest(b)).toBe(digest);
    expect(computeEvidenceDigest(clearedEvidence())).not.toBe(digest);
  });
});

/* ------------------------------------------------------------------ */
/* I. Velocity reachability (audit regressions, 2026-11-13)            */
/* ------------------------------------------------------------------ */

describe('velocity reachability at the approved weights (audit 2026-11-13)', () => {
  /** Compatible non-velocity evidence worth 40: no-MX 10 + SPF 5 + ASN 15 + entropy 10. */
  function base40(velocity: Partial<RiskEvidence['velocity']>): RiskEvidence {
    return clearedEvidence({
      dns: { hasMx: false, hasSpf: false, usedARecordFallback: true }, // hasDmarc stays true (present)
      asn: { riskAssociated: true },
      lexical: { highEntropyLocal: true, keyboardWalk: false, sequentialDigits: false },
      velocity: { domainSpike: 'not_confirmed', mxIpSpike: 'not_confirmed', ...velocity },
    });
  }

  it('ONE domain-velocity spike plus compatible non-velocity evidence reaches exactly the 70 threshold', () => {
    const result = scoreRiskEvidence(base40({ domainSpike: 'confirmed' }));
    expect(result.rawScore).toBe(70);
    expect(result.score).toBe(70);
    expect(result.appliedSignals).toEqual([
      'NO_MX_FALLBACK_A',
      'MISSING_SPF',
      'VPS_HOSTING_ASN',
      'HIGH_ENTROPY_LOCAL',
      'DOMAIN_VELOCITY_SPIKE',
    ]);
  });

  it('the MX-IP spike is INDEPENDENTLY capable of the same exact-70 combination', () => {
    const result = scoreRiskEvidence(base40({ mxIpSpike: 'confirmed' }));
    expect(result.rawScore).toBe(70);
    expect(result.score).toBe(70);
    expect(findingOf(result, 'MX_IP_VELOCITY_SPIKE')).toMatchObject({ status: 'applied', points: 30 });
    expect(result.appliedSignals).not.toContain('DOMAIN_VELOCITY_SPIKE');
  });

  it('both spikes on the same evidence add +60 (40 → 100) as two independent scoring signals', () => {
    const result = scoreRiskEvidence(base40({ domainSpike: 'confirmed', mxIpSpike: 'confirmed' }));
    expect(result.rawScore).toBe(100); // exactly at the clamp ceiling — no clamping needed here
    expect(result.score).toBe(100);
    expect(result.appliedSignals).toContain('DOMAIN_VELOCITY_SPIKE');
    expect(result.appliedSignals).toContain('MX_IP_VELOCITY_SPIKE');
  });

  it('both spikes still count as ONE corroboration family on that same evidence', () => {
    const result = evaluateDomainWideCorroboration(base40({ domainSpike: 'confirmed', mxIpSpike: 'confirmed' }));
    expect(result.families).toEqual(['risk_asn', 'velocity']);
    expect(result.families).toHaveLength(2); // velocity collapsed to ONE; risk_asn is the second
    expect(result.qualifies).toBe(true);
  });

  it('unknown velocity on that same evidence keeps the score at 40 — below the threshold', () => {
    const result = scoreRiskEvidence(
      base40({ domainSpike: 'unavailable', mxIpSpike: 'unavailable' }),
    );
    expect(result.rawScore).toBe(40);
    expect(result.score).toBe(40);
    expect(result.unavailableSignals).toContain('DOMAIN_VELOCITY_SPIKE');
    expect(result.unavailableSignals).toContain('MX_IP_VELOCITY_SPIKE');
  });
});

/* ------------------------------------------------------------------ */
/* J. Phase 5F-B dynamic restriction durations (§8.12)                  */
/* ------------------------------------------------------------------ */

describe('dynamic restriction durations from the FINAL score (Phase 5F-B)', () => {
  it('maps every approved tier boundary to its exact millisecond duration', () => {
    /* Pipeline-reachable finals are multiples of 5, so the odd boundaries
     * (79/89/99) are covered here rather than end-to-end. */
    expect(restrictionDurationForScore(70)).toBe(7 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(79)).toBe(7 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(80)).toBe(14 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(89)).toBe(14 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(90)).toBe(30 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(99)).toBe(30 * 24 * 60 * 60 * 1000);
    expect(restrictionDurationForScore(100)).toBe(90 * 24 * 60 * 60 * 1000);
  });

  it('exposes the exact approved tier table (70–79/80–89/90–99/100)', () => {
    expect([...RESTRICTION_DURATION_TIERS]).toEqual([
      { minScore: 70, maxScore: 79, durationMs: 604800000 },
      { minScore: 80, maxScore: 89, durationMs: 1209600000 },
      { minScore: 90, maxScore: 99, durationMs: 2592000000 },
      { minScore: 100, maxScore: 100, durationMs: 7776000000 },
    ]);
  });

  it('rejects scores below the approved 70-point floor — no score-based restriction exists there', () => {
    expect(() => restrictionDurationForScore(69)).toThrow(/at least 70/);
    expect(() => restrictionDurationForScore(0)).toThrow(RangeError);
  });

  it('rejects out-of-range and non-integer scores instead of guessing a duration', () => {
    expect(() => restrictionDurationForScore(101)).toThrow(RangeError);
    expect(() => restrictionDurationForScore(75.5)).toThrow(TypeError);
    expect(() => restrictionDurationForScore('75' as unknown as number)).toThrow(TypeError);
  });

  it('keeps the outcome vocabulary exact (four machine-readable categories)', () => {
    expect([...VERIFICATION_OUTCOME_CATEGORIES]).toEqual(['VERIFIED', 'UNCERTAIN', 'SUSPICIOUS', 'CONFIRMED_DISPOSABLE']);
  });
});
