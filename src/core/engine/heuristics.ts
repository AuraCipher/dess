/**
 * [DESS] heuristics.ts — Stage 5 of the six-stage pipeline (blueprint §5
 * item 15, EX-15): lexical and character-pattern analysis of the normalized
 * email local-part.
 *
 * Phase 5E behavior (operator directive — see DESS_DECISIONS.md §8.9):
 *   - PURE, SYNCHRONOUS, DETERMINISTIC and dependency-free: this module has
 *     ZERO imports, so no network, database, SMTP, DNS or logging is even
 *     possible from here. Velocity counters (blueprint §5-15 item 3) are a
 *     documented future integration point in the pipeline/local-store, NOT
 *     implemented here.
 *   - INPUT CONTRACT: the caller passes the NORMALIZED local-part (Phase 5A
 *     `NormalizedEmail.localPart`), never a full email address. Strings
 *     containing '@' are rejected with a TypeError — this engine does not
 *     re-normalize and does not invent a second normalization policy.
 *   - MEASUREMENTS ONLY: Shannon entropy (bits per character, Unicode code
 *     points), vowel/consonant counts and ratio, keyboard-walk detection and
 *     sequential-digit detection. The result carries NO risk points, no
 *     blocking decisions and no disposable verdicts — the +15
 *     HIGH_ENTROPY_LOCAL weight belongs to the risk-scoring phase after
 *     formal weight ratification (OD-12 stays OPEN).
 *   - HIGH_ENTROPY_LOCAL (blueprint weight table L550) is the OR of the two
 *     approved branches and nothing else:
 *         entropy > 3.7  OR  (length >= 8 AND vowelCount === 0)
 *     Keyboard walks and sequential digits are reported as INDEPENDENT
 *     signals and are deliberately NOT folded into this feature.
 *   - MATHEMATICAL CLARIFICATION (blueprint untouched, recorded in
 *     DESS_DECISIONS.md §8.9): the blueprint example `x8k92mqa1z` has 10
 *     DISTINCT characters, so its maximum possible entropy is
 *     log2(10) ≈ 3.3219 bits — it does NOT exceed the 3.7 threshold, and it
 *     contains the vowel `a`, so it does not satisfy the zero-vowel branch
 *     either. No result is manipulated to force the example across a
 *     threshold.
 */

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Shannon-entropy threshold of the HIGH_ENTROPY_LOCAL entropy branch. */
export const HIGH_ENTROPY_BITS_THRESHOLD = 3.7;

/** Minimum local-part length for the zero-vowel branch (blueprint: 8+). */
export const HIGH_ENTROPY_MIN_LOCAL_PART_LENGTH = 8;

/** Shortest contiguous keyboard sequence reported as a walk. */
export const KEYBOARD_WALK_MIN_LENGTH = 3;

/** Shortest ascending/descending digit run reported as sequential. */
export const SEQUENTIAL_DIGIT_MIN_RUN = 3;

/** Which part of the keyboard layout a detected walk lives in. */
export type KeyboardWalkCategory =
  | 'number-row'
  | 'top-letter-row'
  | 'home-letter-row'
  | 'bottom-letter-row'
  | 'vertical-column';

/** Walk direction; vertical runs map down→forward and up→reverse. */
export type WalkDirection = 'forward' | 'reverse';

/** One maximal keyboard walk inside the local-part (code-point indices). */
export interface KeyboardWalkMatch {
  /** Inclusive start index (code points). */
  start: number;
  /** Inclusive end index (code points). */
  end: number;
  /** end - start + 1 — the number of keys in the walk. */
  length: number;
  /** The matched substring, verbatim from the input. */
  sequence: string;
  category: KeyboardWalkCategory;
  direction: WalkDirection;
}

/** Direction of a sequential digit run. */
export type DigitRunDirection = 'ascending' | 'descending';

/** One maximal sequential digit run inside the local-part (code-point indices). */
export interface SequentialDigitMatch {
  /** Inclusive start index (code points). */
  start: number;
  /** Inclusive end index (code points). */
  end: number;
  /** end - start + 1 — the number of digits in the run. */
  length: number;
  /** The matched substring, verbatim from the input. */
  sequence: string;
  direction: DigitRunDirection;
}

/** Vowel/consonant measurements for one local-part. */
export interface VowelConsonantAnalysis {
  vowelCount: number;
  consonantCount: number;
  /**
   * vowelCount / consonantCount; `null` when there are no consonants —
   * never Infinity or NaN (a ratio of 0 with no vowels is a real 0).
   */
  vowelConsonantRatio: number | null;
}

/** Structured Stage-5 lexical result. Measurements only — no verdicts. */
export interface HeuristicsResult {
  /** Echo of the analyzed local-part (never mutated). */
  localPart: string;
  /** Local-part length in Unicode code points (not UTF-16 units). */
  length: number;
  /** Shannon entropy in bits per character (0 for the empty local-part). */
  shannonEntropy: number;
  /** Strict `shannonEntropy > HIGH_ENTROPY_BITS_THRESHOLD` (never >=). */
  exceedsEntropyThreshold: boolean;
  vowelCount: number;
  consonantCount: number;
  /** null when consonantCount === 0. */
  vowelConsonantRatio: number | null;
  /** Zero-vowel branch: length >= 8 AND vowelCount === 0. */
  zeroVowelLongLocalPart: boolean;
  /** True when at least one keyboard walk was found. */
  keyboardWalk: boolean;
  /** Maximal walk matches (possibly empty). Independent of entropy. */
  keyboardWalkMatches: KeyboardWalkMatch[];
  /** True when at least one sequential digit run was found. */
  sequentialDigits: boolean;
  /** Maximal digit-run matches (possibly empty). Independent of entropy. */
  sequentialDigitMatches: SequentialDigitMatch[];
  /**
   * Blueprint HIGH_ENTROPY_LOCAL, entropy branch OR zero-vowel branch.
   * Keyboard walks and sequential digits are NOT part of this feature.
   */
  highEntropyLocal: boolean;
}

/* ------------------------------------------------------------------ */
/* Shannon entropy                                                     */
/* ------------------------------------------------------------------ */

/**
 * Shannon entropy of the input in BITS PER CHARACTER:
 *
 *     H(X) = -Σ p(x) · log2(p(x))
 *
 * Characters are counted by Unicode code point (surrogate pairs are one
 * character), not by UTF-16 code units. The empty string has entropy 0 —
 * never NaN or Infinity. The raw double is returned UNROUNDED; callers
 * (including this module) apply thresholds to the exact value. Pure.
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const frequencies = new Map<string, number>();
  let total = 0;
  for (const character of input) {
    frequencies.set(character, (frequencies.get(character) ?? 0) + 1);
    total += 1;
  }
  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/* ------------------------------------------------------------------ */
/* Vowels and consonants                                               */
/* ------------------------------------------------------------------ */

/** Standard English vowels; `y` is deliberately neither vowel nor consonant. */
const VOWELS: ReadonlySet<string> = new Set(['a', 'e', 'i', 'o', 'u']);

/**
 * Counts vowels and consonants in the local-part.
 *
 * Conventions (documented in DESS_DECISIONS.md §8.9):
 *   - vowels are exactly a, e, i, o, u (case-insensitive — the input is
 *     normally already lowercased, but classification does not rely on it);
 *   - `y` counts as neither;
 *   - only ASCII letters are classified — digits, punctuation/separators,
 *     and non-ASCII letters (e.g. é, ñ) are ignored rather than misread as
 *     consonants;
 *   - the ratio is null when there are no consonants (never Infinity/NaN).
 *
 * Pure; does not mutate the input.
 */
export function analyzeVowelConsonants(input: string): VowelConsonantAnalysis {
  let vowelCount = 0;
  let consonantCount = 0;
  for (const character of input) {
    const lower = character.toLowerCase();
    // Defensive: a few uppercase mappings expand to multiple code points
    // (e.g. U+0130 İ → i + combining dot). Such characters are ignored.
    if (lower.length !== 1) continue;
    if (lower < 'a' || lower > 'z') continue; // ASCII letters only
    if (VOWELS.has(lower)) {
      vowelCount += 1;
    } else if (lower !== 'y') {
      consonantCount += 1;
    }
  }
  return {
    vowelCount,
    consonantCount,
    vowelConsonantRatio: consonantCount === 0 ? null : vowelCount / consonantCount,
  };
}

/* ------------------------------------------------------------------ */
/* Keyboard layout and walk detection                                  */
/* ------------------------------------------------------------------ */

/**
 * The documented layout model: the four standard QWERTY rows as contiguous
 * strings, mapped onto an ALIGNED-COLUMN grid (row r, column c).
 *
 *     row 0: 1 2 3 4 5 6 7 8 9 0   (number row)
 *     row 1: q w e r t y u i o p   (top letter row)
 *     row 2: a s d f g h j k l     (home letter row)
 *     row 3: z x c v b n m         (bottom letter row)
 *
 * A WALK is a straight run of consecutive keys — every step moves exactly
 * one column within one row (horizontal, forward or reverse) or exactly one
 * row within one column (vertical, downward = forward or upward = reverse).
 * This captures the classic patterns (`qwerty`, `asdf`, `9876`, `qaz`,
 * `wsx`, `1qaz`) in both directions.
 *
 * Deliberate model boundaries (documented in DESS_DECISIONS.md §8.9):
 *   - Diagonal stepping is NOT modeled. On the physical staggered board a
 *     "diagonal" is ambiguous, and loose diagonal adjacency would match
 *     arbitrary neighbour pairs — exactly the false positives the phase
 *     directive forbids. Vertical sequences (via aligned columns) cover the
 *     well-known diagonal-looking gestures such as `1qaz`.
 *   - The physical half-key stagger is approximated by aligned columns; a
 *     vertical run is therefore same-column across adjacent rows.
 */
const KEYBOARD_ROWS: readonly string[] = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

/** Row index → walk category for horizontal runs. */
const ROW_CATEGORIES: readonly KeyboardWalkCategory[] = [
  'number-row',
  'top-letter-row',
  'home-letter-row',
  'bottom-letter-row',
];

interface KeyPosition {
  readonly row: number;
  readonly col: number;
}

/** key → grid position (first occurrence wins; keys never repeat across rows). */
const KEY_POSITIONS: ReadonlyMap<string, KeyPosition> = (() => {
  const positions = new Map<string, KeyPosition>();
  KEYBOARD_ROWS.forEach((row, rowIndex) => {
    let columnIndex = 0;
    for (const key of row) {
      if (!positions.has(key)) positions.set(key, { row: rowIndex, col: columnIndex });
      columnIndex += 1;
    }
  });
  return positions;
})();

interface WalkStep {
  readonly dRow: number;
  readonly dCol: number;
}

const HORIZONTAL_FORWARD: WalkStep = { dRow: 0, dCol: 1 };
const HORIZONTAL_REVERSE: WalkStep = { dRow: 0, dCol: -1 };
const VERTICAL_FORWARD: WalkStep = { dRow: 1, dCol: 0 }; // downward
const VERTICAL_REVERSE: WalkStep = { dRow: -1, dCol: 0 }; // upward

/**
 * Shared input contract for every heuristic entry point: the caller must
 * pass the normalized local-part. Non-strings and full email addresses are
 * rejected — analysis of an address would silently re-invent normalization.
 */
function assertAnalyzableLocalPart(input: string): void {
  if (typeof input !== 'string') {
    throw new TypeError('[DESS] heuristics input must be a string (the normalized local-part)');
  }
  if (input.includes('@')) {
    throw new TypeError(
      '[DESS] heuristics input must be a normalized local-part — email addresses are not accepted (pass NormalizedEmail.localPart)',
    );
  }
}

/**
 * Finds MAXIMAL keyboard walks (per direction) in the local-part.
 *
 * Only maximal runs are reported: a walk that is itself part of a longer
 * walk in the same direction is not repeated (no redundant overlapping
 * reports). Runs of different directions may overlap at their shared edge
 * keys — that is distinct, useful information. Positions are code-point
 * indices; classification lowercases per character so `QWE` is detected,
 * while characters that are not on the layout (digits outside row 0,
 * punctuation, non-ASCII letters) simply end a run. Pure and deterministic.
 */
export function findKeyboardWalks(localPart: string): KeyboardWalkMatch[] {
  assertAnalyzableLocalPart(localPart);
  const codePoints = Array.from(localPart);
  // Per-character layout lookup; null = "not a key" (terminates any run).
  const keyPositions: Array<KeyPosition | null> = codePoints.map((character) => {
    const lower = character.toLowerCase();
    if (lower.length !== 1) return null; // defensive: expanding case mappings
    return KEY_POSITIONS.get(lower) ?? null;
  });

  const scanRuns = (step: WalkStep): Array<{ start: number; end: number }> => {
    const runs: Array<{ start: number; end: number }> = [];
    const total = keyPositions.length;
    let index = 0;
    while (index < total) {
      let end = index;
      while (end + 1 < total) {
        const current = keyPositions[end];
        const next = keyPositions[end + 1];
        if (current === null || next === null) break;
        if (next.row !== current.row + step.dRow || next.col !== current.col + step.dCol) break;
        end += 1;
      }
      if (end - index + 1 >= KEYBOARD_WALK_MIN_LENGTH) runs.push({ start: index, end });
      index = end + 1; // skip past this maximal run
    }
    return runs;
  };

  const matches: KeyboardWalkMatch[] = [];
  const directions: Array<{ step: WalkStep; forward: boolean }> = [
    { step: HORIZONTAL_FORWARD, forward: true },
    { step: HORIZONTAL_REVERSE, forward: false },
    { step: VERTICAL_FORWARD, forward: true },
    { step: VERTICAL_REVERSE, forward: false },
  ];
  for (const { step, forward } of directions) {
    for (const run of scanRuns(step)) {
      const startKey = keyPositions[run.start];
      if (startKey === null) continue; // unreachable: a run starts on a key
      const category = step.dRow === 0 ? ROW_CATEGORIES[startKey.row] : 'vertical-column';
      matches.push({
        start: run.start,
        end: run.end,
        length: run.end - run.start + 1,
        sequence: codePoints.slice(run.start, run.end + 1).join(''),
        category,
        direction: forward ? 'forward' : 'reverse',
      });
    }
  }
  return matches;
}

/* ------------------------------------------------------------------ */
/* Sequential-digit detection                                          */
/* ------------------------------------------------------------------ */

/**
 * Finds MAXIMAL sequential digit runs (per direction) in the local-part:
 * contiguous ASCII digits whose numeric values step by exactly ±1
 * (`123`, `4567`, `987`, `321`). Repeated digits (`1111`) and gaps
 * (`1357`) are not sequences. Only maximal runs are reported per
 * direction; opposite-direction runs may share an edge digit (`12321`
 * → `123` ascending + `321` descending — distinct information). Runs are
 * sought INSIDE longer local-parts and multiple independent runs are all
 * reported. Positions are code-point indices. Pure and deterministic.
 */
export function findSequentialDigitRuns(localPart: string): SequentialDigitMatch[] {
  assertAnalyzableLocalPart(localPart);
  const codePoints = Array.from(localPart);
  const digitValues: Array<number | null> = codePoints.map((character) =>
    character >= '0' && character <= '9' ? Number(character) : null,
  );

  const matches: SequentialDigitMatch[] = [];
  const total = codePoints.length;
  let index = 0;
  while (index < total) {
    if (digitValues[index] === null) {
      index += 1;
      continue;
    }
    // Contiguous digit run [index..runEnd].
    let runEnd = index;
    while (runEnd + 1 < total && digitValues[runEnd + 1] !== null) runEnd += 1;
    for (const step of [1, -1] as const) {
      let start = index;
      while (start <= runEnd) {
        let end = start;
        while (end + 1 <= runEnd) {
          const current = digitValues[end];
          const next = digitValues[end + 1];
          if (current === null || next === null) break; // unreachable inside a digit run
          if (next - current !== step) break;
          end += 1;
        }
        const length = end - start + 1;
        if (length >= SEQUENTIAL_DIGIT_MIN_RUN) {
          matches.push({
            start,
            end,
            length,
            sequence: codePoints.slice(start, end + 1).join(''),
            direction: step === 1 ? 'ascending' : 'descending',
          });
        }
        start = end + 1; // next candidate start after this maximal run
      }
    }
    index = runEnd + 1;
  }
  return matches;
}

/* ------------------------------------------------------------------ */
/* Combined lexical analysis                                           */
/* ------------------------------------------------------------------ */

/**
 * Runs the complete lexical heuristic analysis on ONE normalized
 * local-part and returns a single structured result.
 *
 * HIGH_ENTROPY_LOCAL is exactly the blueprint OR-condition:
 *
 *     shannonEntropy > 3.7  OR  (length >= 8 AND vowelCount === 0)
 *
 * Keyboard walks and sequential digit runs are independent signals and are
 * NOT folded into that feature. The result intentionally contains NO risk
 * points, no thresholds-to-verdict mapping and no blocking decision — the
 * +15 HIGH_ENTROPY_LOCAL weight and any use of these signals in scoring
 * await the risk-scoring phase and formal weight ratification (OD-12).
 *
 * Pure, synchronous, offline; the input string is never mutated. Invalid
 * input (non-strings, email addresses) throws a TypeError.
 */
export function analyzeLocalPartHeuristics(localPart: string): HeuristicsResult {
  assertAnalyzableLocalPart(localPart);
  const length = Array.from(localPart).length;
  const entropy = shannonEntropy(localPart);
  const vowels = analyzeVowelConsonants(localPart);
  const walks = findKeyboardWalks(localPart);
  const digitRuns = findSequentialDigitRuns(localPart);
  const exceedsEntropyThreshold = entropy > HIGH_ENTROPY_BITS_THRESHOLD;
  const zeroVowelLongLocalPart =
    length >= HIGH_ENTROPY_MIN_LOCAL_PART_LENGTH && vowels.vowelCount === 0;
  return {
    localPart,
    length,
    shannonEntropy: entropy,
    exceedsEntropyThreshold,
    vowelCount: vowels.vowelCount,
    consonantCount: vowels.consonantCount,
    vowelConsonantRatio: vowels.vowelConsonantRatio,
    zeroVowelLongLocalPart,
    keyboardWalk: walks.length > 0,
    keyboardWalkMatches: walks,
    sequentialDigits: digitRuns.length > 0,
    sequentialDigitMatches: digitRuns,
    highEntropyLocal: exceedsEntropyThreshold || zeroVowelLongLocalPart,
  };
}

