/**
 * [DESS] sync/parser-fakefilter.ts — parser for the FakeFilter offline JSON v2
 * artifact (`json/data_version2.json`, canonical source `DESS-SRC-002`).
 *
 * FORMAT (verified 2026-11-17, manifest §3.2; hash-identical at re-verification):
 *   {
 *     "version": 2,
 *     "t": <artifact generation time, epoch SECONDS>,
 *     "domains": {
 *       "<psl-domain>": {
 *         "providers": ["<monitoring site>", ...],
 *         "hosts": {
 *           "<host>": { "firstseen": <epoch seconds>, "lastseen": <epoch seconds> }
 *         }
 *       }
 *     }
 *   }
 * 4,136 PSL-domain keys / 4,785 hosts in the verified snapshot; hosts may
 * equal their PSL key (those are ordinary host entries, not a separate kind);
 * all IDN are published as punycode; multi-provider attribution is common.
 *
 * DESIGN (directive §9): parsing is PURE and separate from network retrieval
 * and from hostname validation. Structural schema violations (version drift,
 * missing/mistyped top-level sections, non-array providers, non-object hosts)
 * reject the WHOLE artifact — unexpected schema changes are never guessed at.
 * Value-level problems (missing/invalid firstseen/lastseen, bad host strings)
 * are reported PER ENTRY via `defect` and counted as rejected entries by the
 * importer. Source timestamps are preserved RAW in epoch SECONDS — they are
 * NEVER converted to DESS's millisecond convention and never fabricated.
 */

export const FAKEFILTER_PARSER_VERSION = 'fakefilter-json-v2/1';
/** The only artifact format version this parser accepts. */
export const FAKEFILTER_FORMAT_VERSION = 2;

/** Documented sanity bound for source epoch seconds (2286-11-20T01:46:40Z). */
export const MAX_SOURCE_EPOCH_SECONDS = 10_000_000_000;

export type FakeFilterParseErrorCode =
  | 'NOT_JSON'
  | 'SCHEMA_CHANGED'
  | 'EMPTY';

export interface ParsedFakeFilterEntry {
  /** Host exactly as published (validation/canonicalization happens later). */
  readonly host: string;
  /** RAW epoch SECONDS (never converted); null when absent/invalid (defect). */
  readonly firstSeen: number | null;
  /** RAW epoch SECONDS (never converted); null when absent/invalid (defect). */
  readonly lastSeen: number | null;
  /** Publisher's monitoring-site grouping (validated). */
  readonly providers: readonly string[];
  /** Set when the per-host timestamp pair is missing/invalid — the importer rejects such entries. */
  readonly defect: 'timestamps' | null;
}

export interface FakeFilterParseSuccess {
  readonly ok: true;
  readonly entries: readonly ParsedFakeFilterEntry[];
  /** RAW artifact generation time in epoch SECONDS as published (never converted). */
  readonly sourceGeneratedAtSeconds: number | null;
  readonly structuralWarnings: readonly string[];
}

export interface FakeFilterParseFailure {
  readonly ok: false;
  readonly errorCode: FakeFilterParseErrorCode;
  /** Sanitized single-line message (no raw feed content beyond metadata). */
  readonly message: string;
}

export type FakeFilterParseResult = FakeFilterParseSuccess | FakeFilterParseFailure;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Validates one source epoch-seconds value (integer within the documented bound). */
function isValidSourceEpochSeconds(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value > 0 &&
    value <= MAX_SOURCE_EPOCH_SECONDS
  );
}

/** Parses and structurally validates one FakeFilter JSON v2 artifact. */
export function parseFakeFilterV2(raw: string): FakeFilterParseResult {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { ok: false, errorCode: 'EMPTY', message: 'FakeFilter artifact is empty.' };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(raw);
  } catch {
    return { ok: false, errorCode: 'NOT_JSON', message: 'FakeFilter artifact is not valid JSON (truncated or malformed).' };
  }
  if (!isPlainObject(parsedJson)) {
    return { ok: false, errorCode: 'SCHEMA_CHANGED', message: 'FakeFilter artifact top level must be a JSON object.' };
  }

  const { version, t, domains } = parsedJson;
  if (version !== FAKEFILTER_FORMAT_VERSION) {
    return {
      ok: false,
      errorCode: 'SCHEMA_CHANGED',
      message: `FakeFilter artifact version must be ${FAKEFILTER_FORMAT_VERSION} (got ${JSON.stringify(version) ?? 'unknown'}).`,
    };
  }
  if (!isValidSourceEpochSeconds(t)) {
    return {
      ok: false,
      errorCode: 'SCHEMA_CHANGED',
      message: 'FakeFilter artifact generation timestamp "t" must be a positive epoch-seconds integer.',
    };
  }
  if (!isPlainObject(domains)) {
    return { ok: false, errorCode: 'SCHEMA_CHANGED', message: 'FakeFilter artifact "domains" must be a JSON object.' };
  }

  const entries: ParsedFakeFilterEntry[] = [];
  const structuralWarnings: string[] = [];
  for (const [domainKey, domainValue] of Object.entries(domains)) {
    if (!isPlainObject(domainValue)) {
      return {
        ok: false,
        errorCode: 'SCHEMA_CHANGED',
        message: `FakeFilter domain entry "${domainKey}" must be a JSON object.`,
      };
    }
    const { providers, hosts } = domainValue;
    if (!Array.isArray(providers) || providers.length === 0 || providers.some((p) => typeof p !== 'string' || p.length === 0)) {
      return {
        ok: false,
        errorCode: 'SCHEMA_CHANGED',
        message: `FakeFilter domain entry "${domainKey}" must carry a non-empty "providers" string array.`,
      };
    }
    if (!isPlainObject(hosts)) {
      return {
        ok: false,
        errorCode: 'SCHEMA_CHANGED',
        message: `FakeFilter domain entry "${domainKey}" must carry a "hosts" object.`,
      };
    }
    for (const [host, hostValue] of Object.entries(hosts)) {
      if (!isPlainObject(hostValue)) {
        return {
          ok: false,
          errorCode: 'SCHEMA_CHANGED',
          message: `FakeFilter host entry "${host}" must be a JSON object.`,
        };
      }
      // Value-level timestamp validation: the v2 schema publishes an integer
      // epoch-seconds pair with firstseen <= lastseen on every host. Missing
      // or invalid values mark the ENTRY defective (importer rejects it)
      // instead of rejecting the whole daily artifact.
      const { firstseen, lastseen } = hostValue;
      const firstSeen = isValidSourceEpochSeconds(firstseen) ? firstseen : null;
      const lastSeen = isValidSourceEpochSeconds(lastseen) ? lastseen : null;
      let defect: 'timestamps' | null = null;
      if (firstSeen === null || lastSeen === null) {
        defect = 'timestamps';
      } else if (lastSeen < firstSeen) {
        defect = 'timestamps';
        structuralWarnings.push(`host "${host}" publishes lastseen < firstseen`);
      }
      entries.push({ host, firstSeen, lastSeen, providers: [...(providers as string[])], defect });
    }
  }

  return {
    ok: true,
    entries,
    sourceGeneratedAtSeconds: t,
    structuralWarnings,
  };
}
