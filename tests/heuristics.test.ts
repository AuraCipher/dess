/**
 * [DESS] heuristics test suite (Phase 5E).
 *
 * Fully deterministic and offline: `heuristics.ts` is a zero-import pure
 * module, so every test is plain CPU work — no network, no database, no
 * SMTP, no DNS, no clocks.
 *
 * Sections (phase directive §9):
 *   A. Shannon entropy (math, code points, boundaries, strict > 3.7)
 *   B. Vowels and consonants (classification, ratio, zero-vowel rule)
 *   C. Keyboard walks (layout model, directions, minimum length)
 *   D. Sequential digits (runs, directions, minimum length, dedup)
 *   E. Combined result (HIGH_ENTROPY_LOCAL OR-semantics, independence,
 *      input contract, output shape)
 *   F. Purity and regression (determinism, no mutation, no hidden state)
 */
import { describe, expect, it } from 'vitest';
import {
  HIGH_ENTROPY_BITS_THRESHOLD,
  HIGH_ENTROPY_MIN_LOCAL_PART_LENGTH,
  KEYBOARD_WALK_MIN_LENGTH,
  SEQUENTIAL_DIGIT_MIN_RUN,
  analyzeLocalPartHeuristics,
  analyzeVowelConsonants,
  findKeyboardWalks,
  findSequentialDigitRuns,
  shannonEntropy,
  type HeuristicsResult,
} from '../src/core/engine/heuristics';

/** The blueprint's §5-15 example local-part (see the §8.9 clarification). */
const BLUEPRINT_EXAMPLE = 'x8k92mqa1z';
/** A true zero-vowel analogue of the example (no a/e/i/o/u, length 10). */
const ZERO_VOWEL_EXAMPLE = 'x8k92mqlzq';

/* ------------------------------------------------------------------ */
/* A. Shannon entropy                                                  */
/* ------------------------------------------------------------------ */

describe('A. Shannon entropy', () => {
  it('returns 0 for the empty string (no NaN, no Infinity)', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(Number.isFinite(shannonEntropy(''))).toBe(true);
    expect(Number.isNaN(shannonEntropy(''))).toBe(false);
  });

  it('returns 0 for a single character', () => {
    expect(shannonEntropy('a')).toBe(0);
    expect(shannonEntropy('7')).toBe(0);
    expect(Number.isFinite(shannonEntropy('a'))).toBe(true);
  });

  it('returns 0 when every character repeats', () => {
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('7777')).toBe(0);
  });

  it('returns exactly 1 bit for two equally frequent characters', () => {
    expect(shannonEntropy('ab')).toBe(1);
    expect(shannonEntropy('abab')).toBe(1); // p = 0.5 twice
    expect(shannonEntropy('aabb')).toBe(1);
  });

  it('handles unequal character frequencies', () => {
    // 'aaab': p(a) = 3/4, p(b) = 1/4 → H = 0.8112781244591328…
    expect(shannonEntropy('aaab')).toBeCloseTo(0.8112781244591328, 12);
  });

  it('is maximal (log2 of the alphabet) when all characters are unique', () => {
    expect(shannonEntropy('abcdef')).toBeCloseTo(Math.log2(6), 12);
    expect(shannonEntropy('a1b2c3')).toBeCloseTo(Math.log2(6), 12); // digits + letters
  });

  it('counts Unicode code points, not UTF-16 units', () => {
    // '😀a' is 3 UTF-16 units but 2 code points → H = 1, not log2(3) ≈ 1.585.
    expect(shannonEntropy('😀a')).toBe(1);
    // 'é' is a single non-ASCII code point: 'aébb' → H = 1.5.
    expect(shannonEntropy('aébb')).toBeCloseTo(1.5, 12);
  });

  it('is finite and never NaN across a battery of inputs', () => {
    const inputs = ['', 'a', 'ab', 'aaaa', 'a1b2c3', '😀a', 'x8k92mqa1z', 'abc.def-1_2@x'.replace('@', '')];
    for (const input of inputs) {
      const entropy = shannonEntropy(input);
      expect(Number.isFinite(entropy), input).toBe(true);
      expect(Number.isNaN(entropy), input).toBe(false);
      expect(entropy).toBeGreaterThanOrEqual(0);
    }
  });

  it('returns the raw unrounded double (no rounding before comparisons)', () => {
    // 11 unique characters: H = log2(11) ≈ 3.4594… — compared unrounded.
    expect(shannonEntropy('abcdefghijk')).toBeCloseTo(Math.log2(11), 12);
    expect(shannonEntropy('abcdefghijk')).toBeLessThan(HIGH_ENTROPY_BITS_THRESHOLD);
  });

  it('12 unique characters stay below the 3.7 threshold', () => {
    expect(shannonEntropy('abcdefghijkl')).toBeCloseTo(Math.log2(12), 12); // ≈ 3.58496
    expect(shannonEntropy('abcdefghijkl')).toBeLessThan(HIGH_ENTROPY_BITS_THRESHOLD);
  });

  it('13 unique characters exceed 3.7 (strictly greater, near the boundary)', () => {
    const entropy = shannonEntropy('abcdefghijklm'); // log2(13) ≈ 3.70044
    expect(entropy).toBeCloseTo(Math.log2(13), 12);
    expect(entropy).toBeGreaterThan(HIGH_ENTROPY_BITS_THRESHOLD); // strict >, not >=
    expect(analyzeLocalPartHeuristics('abcdefghijklm').exceedsEntropyThreshold).toBe(true);
    expect(analyzeLocalPartHeuristics('abcdefghijkl').exceedsEntropyThreshold).toBe(false);
  });

  it('measures the blueprint example x8k92mqa1z at log2(10) ≈ 3.3219 — below 3.7', () => {
    // 10 DISTINCT characters → maximum possible entropy is log2(10).
    // The blueprint's "> 3.7" claim for this example is mathematically
    // impossible; the engine does NOT manipulate the result (§8.9).
    const entropy = shannonEntropy(BLUEPRINT_EXAMPLE);
    expect(entropy).toBeCloseTo(Math.log2(10), 12); // ≈ 3.321928094887362
    expect(entropy).toBeGreaterThan(3.3);
    expect(entropy).toBeLessThan(HIGH_ENTROPY_BITS_THRESHOLD);
    expect(analyzeLocalPartHeuristics(BLUEPRINT_EXAMPLE).exceedsEntropyThreshold).toBe(false);
  });
});

/* ------------------------------------------------------------------ */
/* B. Vowels and consonants                                            */
/* ------------------------------------------------------------------ */

describe('B. vowels and consonants', () => {
  it('counts all standard vowels', () => {
    expect(analyzeVowelConsonants('aeiou')).toEqual({
      vowelCount: 5,
      consonantCount: 0,
      vowelConsonantRatio: null,
    });
  });

  it('classifies case-insistently even though input is normally lowercased', () => {
    expect(analyzeVowelConsonants('AEIOU')).toEqual({
      vowelCount: 5,
      consonantCount: 0,
      vowelConsonantRatio: null,
    });
    expect(analyzeVowelConsonants('AbCdEf')).toEqual({
      vowelCount: 2,
      consonantCount: 4, // b, c, d, f
      vowelConsonantRatio: 0.5,
    });
  });

  it('counts consonants only', () => {
    expect(analyzeVowelConsonants('bcdfg')).toEqual({
      vowelCount: 0,
      consonantCount: 5,
      vowelConsonantRatio: 0,
    });
  });

  it('ignores digits when counting alphabetic characters', () => {
    expect(analyzeVowelConsonants('a1b2c3')).toEqual({
      vowelCount: 1,
      consonantCount: 2,
      vowelConsonantRatio: 0.5,
    });
  });

  it('ignores punctuation and separators', () => {
    expect(analyzeVowelConsonants('a.b-c_d')).toEqual({
      vowelCount: 1,
      consonantCount: 3,
      vowelConsonantRatio: 1 / 3,
    });
  });

  it('does not misclassify non-ASCII letters as ASCII consonants', () => {
    // 'é' is neither an ASCII vowel nor an ASCII consonant → ignored.
    expect(analyzeVowelConsonants('aéio')).toEqual({
      vowelCount: 3,
      consonantCount: 0,
      vowelConsonantRatio: null,
    });
    expect(analyzeVowelConsonants('éñç')).toEqual({
      vowelCount: 0,
      consonantCount: 0,
      vowelConsonantRatio: null,
    });
  });

  it('treats y as neither vowel nor consonant', () => {
    expect(analyzeVowelConsonants('y')).toEqual({
      vowelCount: 0,
      consonantCount: 0,
      vowelConsonantRatio: null,
    });
    expect(analyzeVowelConsonants('xyz')).toEqual({
      vowelCount: 0,
      consonantCount: 2,
      vowelConsonantRatio: 0,
    });
    expect(analyzeVowelConsonants('rythm')).toEqual({
      vowelCount: 0,
      consonantCount: 4,
      vowelConsonantRatio: 0,
    });
  });

  it('returns a null ratio when there are no consonants (never Infinity/NaN)', () => {
    expect(analyzeVowelConsonants('aeiou').vowelConsonantRatio).toBeNull();
    expect(Number.isFinite(analyzeVowelConsonants('aeiou').vowelConsonantRatio ?? 0)).toBe(true);
  });

  it('computes the ratio as vowelCount / consonantCount', () => {
    expect(analyzeVowelConsonants('aeiouxbcdfg').vowelConsonantRatio).toBeCloseTo(5 / 6, 12);
    expect(analyzeVowelConsonants('aaaaabcd').vowelConsonantRatio).toBeCloseTo(5 / 3, 12);
  });

  it('does NOT apply the zero-vowel rule below the 8-character minimum', () => {
    expect(analyzeLocalPartHeuristics('bcdfg').zeroVowelLongLocalPart).toBe(false); // 5 chars
    expect(analyzeLocalPartHeuristics('bcdfghj').zeroVowelLongLocalPart).toBe(false); // 7 chars
  });

  it('applies the zero-vowel rule at exactly 8 characters', () => {
    expect(analyzeLocalPartHeuristics('bcdfghjk').zeroVowelLongLocalPart).toBe(true);
    expect(analyzeLocalPartHeuristics('bcdfghjk').highEntropyLocal).toBe(true);
  });

  it('does not apply the zero-vowel rule when a vowel is present, regardless of length', () => {
    expect(analyzeLocalPartHeuristics('bcdfghja').zeroVowelLongLocalPart).toBe(false); // 8 chars, has 'a'
    expect(analyzeLocalPartHeuristics('bcdfghjkae').zeroVowelLongLocalPart).toBe(false); // 10 chars
  });

  it('keeps the entropy threshold and length constants at the approved values', () => {
    expect(HIGH_ENTROPY_BITS_THRESHOLD).toBe(3.7);
    expect(HIGH_ENTROPY_MIN_LOCAL_PART_LENGTH).toBe(8);
    expect(KEYBOARD_WALK_MIN_LENGTH).toBe(3);
    expect(SEQUENTIAL_DIGIT_MIN_RUN).toBe(3);
  });
});

/* ------------------------------------------------------------------ */
/* C. Keyboard walks                                                   */
/* ------------------------------------------------------------------ */

describe('C. keyboard walks', () => {
  it('detects a forward top-letter-row walk', () => {
    expect(findKeyboardWalks('qwerty')).toEqual([
      { start: 0, end: 5, length: 6, sequence: 'qwerty', category: 'top-letter-row', direction: 'forward' },
    ]);
  });

  it('detects the full top row forward exactly once (no duplicate reverse match)', () => {
    const matches = findKeyboardWalks('qwertyuiop');
    expect(matches).toHaveLength(1);
    expect(matches[0]).toEqual({
      start: 0,
      end: 9,
      length: 10,
      sequence: 'qwertyuiop',
      category: 'top-letter-row',
      direction: 'forward',
    });
  });

  it('detects a reverse top-letter-row walk', () => {
    expect(findKeyboardWalks('poiuytrewq')).toEqual([
      { start: 0, end: 9, length: 10, sequence: 'poiuytrewq', category: 'top-letter-row', direction: 'reverse' },
    ]);
  });

  it('detects forward and reverse home-row walks', () => {
    expect(findKeyboardWalks('asdf')).toEqual([
      { start: 0, end: 3, length: 4, sequence: 'asdf', category: 'home-letter-row', direction: 'forward' },
    ]);
    expect(findKeyboardWalks('lkjhgfdsa')).toEqual([
      { start: 0, end: 8, length: 9, sequence: 'lkjhgfdsa', category: 'home-letter-row', direction: 'reverse' },
    ]);
  });

  it('detects forward and reverse bottom-row walks', () => {
    expect(findKeyboardWalks('zxcvbnm')).toEqual([
      { start: 0, end: 6, length: 7, sequence: 'zxcvbnm', category: 'bottom-letter-row', direction: 'forward' },
    ]);
    expect(findKeyboardWalks('mnbvcxz')).toEqual([
      { start: 0, end: 6, length: 7, sequence: 'mnbvcxz', category: 'bottom-letter-row', direction: 'reverse' },
    ]);
  });

  it('detects number-row walks (ascending and descending)', () => {
    expect(findKeyboardWalks('1234')).toEqual([
      { start: 0, end: 3, length: 4, sequence: '1234', category: 'number-row', direction: 'forward' },
    ]);
    expect(findKeyboardWalks('9876')).toEqual([
      { start: 0, end: 3, length: 4, sequence: '9876', category: 'number-row', direction: 'reverse' },
    ]);
    expect(findKeyboardWalks('1234567890')).toEqual([
      { start: 0, end: 9, length: 10, sequence: '1234567890', category: 'number-row', direction: 'forward' },
    ]);
  });

  it('detects vertical column walks, including cross-row 1qaz', () => {
    expect(findKeyboardWalks('qaz')).toEqual([
      { start: 0, end: 2, length: 3, sequence: 'qaz', category: 'vertical-column', direction: 'forward' },
    ]);
    expect(findKeyboardWalks('zaq')).toEqual([
      { start: 0, end: 2, length: 3, sequence: 'zaq', category: 'vertical-column', direction: 'reverse' },
    ]);
    expect(findKeyboardWalks('1qaz')).toEqual([
      { start: 0, end: 3, length: 4, sequence: '1qaz', category: 'vertical-column', direction: 'forward' },
    ]);
    expect(findKeyboardWalks('wsx')).toEqual([
      { start: 0, end: 2, length: 3, sequence: 'wsx', category: 'vertical-column', direction: 'forward' },
    ]);
  });

  it('finds a walk inside a longer local-part', () => {
    expect(findKeyboardWalks('user_qwerty_42')).toEqual([
      { start: 5, end: 10, length: 6, sequence: 'qwerty', category: 'top-letter-row', direction: 'forward' },
    ]);
  });

  it('classifies case-insistently and echoes the original casing', () => {
    expect(findKeyboardWalks('UsEr_QwErTy')).toEqual([
      { start: 5, end: 10, length: 6, sequence: 'QwErTy', category: 'top-letter-row', direction: 'forward' },
    ]);
  });

  it('does NOT treat non-contiguous characters as a walk', () => {
    // q→1, w→2, e→3 are vertical PAIRS in the aligned-column model, but each
    // run is only 2 keys — below the documented minimum of 3 contiguous keys.
    expect(findKeyboardWalks('q1w2e3')).toEqual([]);
  });

  it('does not report walks shorter than the minimum length', () => {
    expect(findKeyboardWalks('qw')).toEqual([]); // 2-key horizontal run
    expect(findKeyboardWalks('az')).toEqual([]); // 2-key vertical run
    expect(KEYBOARD_WALK_MIN_LENGTH).toBe(3);
  });

  it('repeated keys never form a walk', () => {
    expect(findKeyboardWalks('aaaa')).toEqual([]);
    expect(findKeyboardWalks('qqa')).toEqual([]);
    expect(findKeyboardWalks('qww')).toEqual([]);
  });

  it('reports multiple independent walks in positional order', () => {
    expect(findKeyboardWalks('asdfzxcv')).toEqual([
      { start: 0, end: 3, length: 4, sequence: 'asdf', category: 'home-letter-row', direction: 'forward' },
      { start: 4, end: 7, length: 4, sequence: 'zxcv', category: 'bottom-letter-row', direction: 'forward' },
    ]);
  });

  it('deliberately does NOT model diagonal gestures', () => {
    // q(1,0) → s(2,1) → c(3,2) is a physical diagonal; the documented layout
    // model covers straight rows and aligned columns only (DESS_DECISIONS §8.9).
    expect(findKeyboardWalks('qsc')).toEqual([]);
  });

  it('common words produce no false-positive walks', () => {
    expect(findKeyboardWalks('password')).toEqual([]);
    expect(findKeyboardWalks('internet')).toEqual([]);
  });
});

/* ------------------------------------------------------------------ */
/* D. Sequential digits                                                */
/* ------------------------------------------------------------------ */

describe('D. sequential digits', () => {
  it('detects ascending runs', () => {
    expect(findSequentialDigitRuns('123')).toEqual([
      { start: 0, end: 2, length: 3, sequence: '123', direction: 'ascending' },
    ]);
    expect(findSequentialDigitRuns('4567')).toEqual([
      { start: 0, end: 3, length: 4, sequence: '4567', direction: 'ascending' },
    ]);
  });

  it('detects descending runs', () => {
    expect(findSequentialDigitRuns('987')).toEqual([
      { start: 0, end: 2, length: 3, sequence: '987', direction: 'descending' },
    ]);
    expect(findSequentialDigitRuns('abc987def')).toEqual([
      { start: 3, end: 5, length: 3, sequence: '987', direction: 'descending' },
    ]);
  });

  it('finds runs inside a longer local-part', () => {
    expect(findSequentialDigitRuns('ab123cd')).toEqual([
      { start: 2, end: 4, length: 3, sequence: '123', direction: 'ascending' },
    ]);
    expect(findSequentialDigitRuns('a9876z')).toEqual([
      { start: 1, end: 4, length: 4, sequence: '9876', direction: 'descending' },
    ]);
  });

  it('does not report runs below the minimum length of 3', () => {
    expect(findSequentialDigitRuns('12')).toEqual([]);
    expect(findSequentialDigitRuns('21')).toEqual([]);
    expect(SEQUENTIAL_DIGIT_MIN_RUN).toBe(3);
  });

  it('repeated digits are not sequential', () => {
    expect(findSequentialDigitRuns('1111')).toEqual([]);
  });

  it('a repeated prefix does not hide the real run inside it', () => {
    expect(findSequentialDigitRuns('1123')).toEqual([
      { start: 1, end: 3, length: 3, sequence: '123', direction: 'ascending' },
    ]);
  });

  it('non-contiguous digits are not sequences', () => {
    expect(findSequentialDigitRuns('1357')).toEqual([]); // gaps: 1→3→5→7
    expect(findSequentialDigitRuns('1a2b3c')).toEqual([]); // separated by letters
  });

  it('reports multiple independent runs', () => {
    expect(findSequentialDigitRuns('a123b987c')).toEqual([
      { start: 1, end: 3, length: 3, sequence: '123', direction: 'ascending' },
      { start: 5, end: 7, length: 3, sequence: '987', direction: 'descending' },
    ]);
  });

  it('opposite-direction runs may share an edge digit (distinct information)', () => {
    expect(findSequentialDigitRuns('12321')).toEqual([
      { start: 0, end: 2, length: 3, sequence: '123', direction: 'ascending' },
      { start: 2, end: 4, length: 3, sequence: '321', direction: 'descending' },
    ]);
  });

  it('reports one maximal run rather than overlapping duplicates', () => {
    expect(findSequentialDigitRuns('x12345y')).toEqual([
      { start: 1, end: 5, length: 5, sequence: '12345', direction: 'ascending' },
    ]);
  });

  it('treats 9→0 as a wrap, not an ascending step', () => {
    expect(findSequentialDigitRuns('890')).toEqual([]);
    expect(findSequentialDigitRuns('7890')).toEqual([
      { start: 0, end: 2, length: 3, sequence: '789', direction: 'ascending' },
    ]);
  });

  it('a leading zero participates in ascending runs', () => {
    expect(findSequentialDigitRuns('0123')).toEqual([
      { start: 0, end: 3, length: 4, sequence: '0123', direction: 'ascending' },
    ]);
  });
});

/* ------------------------------------------------------------------ */
/* E. Combined result                                                  */
/* ------------------------------------------------------------------ */

describe('E. combined result', () => {
  it('high entropy only: log2(15) ≈ 3.907 > 3.7 with vowels present', () => {
    const result = analyzeLocalPartHeuristics('a8b9c1d2ef3g4h5');
    expect(result.length).toBe(15);
    expect(result.shannonEntropy).toBeCloseTo(Math.log2(15), 12);
    expect(result.exceedsEntropyThreshold).toBe(true);
    expect(result.vowelCount).toBe(2); // a, e
    expect(result.consonantCount).toBe(6); // b, c, d, f, g, h
    expect(result.zeroVowelLongLocalPart).toBe(false);
    expect(result.keyboardWalk).toBe(false);
    expect(result.sequentialDigits).toBe(false);
    expect(result.highEntropyLocal).toBe(true); // entropy branch ONLY
  });

  it('zero-vowel only: the zero-vowel analogue x8k92mqlzq', () => {
    const result = analyzeLocalPartHeuristics(ZERO_VOWEL_EXAMPLE);
    expect(result.length).toBe(10);
    expect(result.shannonEntropy).toBeCloseTo(3.121928094887362, 10); // 9 distinct of 10
    expect(result.exceedsEntropyThreshold).toBe(false);
    expect(result.vowelCount).toBe(0);
    expect(result.consonantCount).toBe(7); // x, k, m, l, z + q, q (only `y` is neither)
    expect(result.vowelConsonantRatio).toBe(0);
    expect(result.zeroVowelLongLocalPart).toBe(true); // length 10 ≥ 8, no vowels
    expect(result.keyboardWalk).toBe(false);
    expect(result.sequentialDigits).toBe(false);
    expect(result.highEntropyLocal).toBe(true); // zero-vowel branch ONLY
  });

  it('both branches at once: b8c9d1f2g3h4j5k6', () => {
    const result = analyzeLocalPartHeuristics('b8c9d1f2g3h4j5k6');
    expect(result.length).toBe(16);
    expect(result.shannonEntropy).toBeCloseTo(Math.log2(16), 12); // exactly 4
    expect(result.exceedsEntropyThreshold).toBe(true);
    expect(result.vowelCount).toBe(0);
    expect(result.zeroVowelLongLocalPart).toBe(true);
    expect(result.keyboardWalk).toBe(false);
    expect(result.sequentialDigits).toBe(false);
    expect(result.highEntropyLocal).toBe(true);
  });

  it('neither branch: hello', () => {
    const result = analyzeLocalPartHeuristics('hello');
    expect(result.shannonEntropy).toBeCloseTo(1.9219280948873623, 10);
    expect(result.exceedsEntropyThreshold).toBe(false);
    expect(result.vowelCount).toBe(2); // e, o
    expect(result.consonantCount).toBe(3); // h, l, l
    expect(result.vowelConsonantRatio).toBeCloseTo(2 / 3, 12);
    expect(result.zeroVowelLongLocalPart).toBe(false);
    expect(result.keyboardWalk).toBe(false);
    expect(result.sequentialDigits).toBe(false);
    expect(result.highEntropyLocal).toBe(false);
  });

  it('the blueprint example triggers NEITHER branch (§8.9 clarification)', () => {
    const result = analyzeLocalPartHeuristics(BLUEPRINT_EXAMPLE);
    expect(result.exceedsEntropyThreshold).toBe(false); // log2(10) ≈ 3.3219 < 3.7
    expect(result.vowelCount).toBe(1); // it contains the vowel 'a'
    expect(result.zeroVowelLongLocalPart).toBe(false);
    expect(result.keyboardWalk).toBe(false);
    expect(result.sequentialDigits).toBe(false);
    expect(result.highEntropyLocal).toBe(false);
  });

  it('a keyboard walk is an independent signal, NOT part of HIGH_ENTROPY_LOCAL', () => {
    const result = analyzeLocalPartHeuristics('asdfg');
    expect(result.keyboardWalk).toBe(true);
    expect(result.keyboardWalkMatches).toEqual([
      { start: 0, end: 4, length: 5, sequence: 'asdfg', category: 'home-letter-row', direction: 'forward' },
    ]);
    expect(result.shannonEntropy).toBeCloseTo(Math.log2(5), 12); // ≈ 2.32 < 3.7
    expect(result.exceedsEntropyThreshold).toBe(false);
    expect(result.vowelCount).toBe(1); // 'a'
    expect(result.zeroVowelLongLocalPart).toBe(false);
    expect(result.highEntropyLocal).toBe(false); // the walk does NOT fold in
  });

  it('sequential digits are an independent signal, NOT part of HIGH_ENTROPY_LOCAL', () => {
    const result = analyzeLocalPartHeuristics('a123b');
    expect(result.sequentialDigits).toBe(true);
    expect(result.sequentialDigitMatches).toEqual([
      { start: 1, end: 3, length: 3, sequence: '123', direction: 'ascending' },
    ]);
    // The same '123' is ALSO a number-row keyboard walk (each detector sees
    // its own pattern); NEITHER signal folds into HIGH_ENTROPY_LOCAL.
    expect(result.keyboardWalk).toBe(true);
    expect(result.shannonEntropy).toBeCloseTo(Math.log2(5), 12); // ≈ 2.32 < 3.7
    expect(result.exceedsEntropyThreshold).toBe(false);
    expect(result.vowelCount).toBe(1);
    expect(result.zeroVowelLongLocalPart).toBe(false);
    expect(result.highEntropyLocal).toBe(false);
  });

  it('the empty local-part yields a fully zeroed result', () => {
    expect(analyzeLocalPartHeuristics('')).toEqual({
      localPart: '',
      length: 0,
      shannonEntropy: 0,
      exceedsEntropyThreshold: false,
      vowelCount: 0,
      consonantCount: 0,
      vowelConsonantRatio: null,
      zeroVowelLongLocalPart: false,
      keyboardWalk: false,
      keyboardWalkMatches: [],
      sequentialDigits: false,
      sequentialDigitMatches: [],
      highEntropyLocal: false,
    });
  });

  it('rejects full email addresses and non-string input synchronously with [DESS] TypeErrors', () => {
    expect(() => analyzeLocalPartHeuristics('user@example.com')).toThrow(/local-part/);
    expect(() => analyzeLocalPartHeuristics('user@example.com')).toThrow(TypeError);
    expect(() => analyzeLocalPartHeuristics(42 as never)).toThrow(TypeError);
    expect(() => analyzeLocalPartHeuristics(null as never)).toThrow(TypeError);
    expect(() => analyzeLocalPartHeuristics(undefined as never)).toThrow(TypeError);
    expect(() => findKeyboardWalks('a@b')).toThrow(TypeError);
    expect(() => findSequentialDigitRuns('a@b')).toThrow(TypeError);
    expect(() => findKeyboardWalks(7 as never)).toThrow(TypeError);
    expect(() => findSequentialDigitRuns(7 as never)).toThrow(TypeError);
  });

  it('exposes the exact documented output shape (measurements only)', () => {
    const result = analyzeLocalPartHeuristics('qwerty');
    expect(Object.keys(result).sort()).toEqual(
      [
        'localPart',
        'length',
        'shannonEntropy',
        'exceedsEntropyThreshold',
        'vowelCount',
        'consonantCount',
        'vowelConsonantRatio',
        'zeroVowelLongLocalPart',
        'keyboardWalk',
        'keyboardWalkMatches',
        'sequentialDigits',
        'sequentialDigitMatches',
        'highEntropyLocal',
      ].sort(),
    );
    const typed: HeuristicsResult = result; // the public type compiles as documented
    expect(typeof typed.localPart).toBe('string');
    expect(typeof typed.length).toBe('number');
    expect(typeof typed.shannonEntropy).toBe('number');
    expect(typeof typed.exceedsEntropyThreshold).toBe('boolean');
    expect(typeof typed.vowelCount).toBe('number');
    expect(typeof typed.consonantCount).toBe('number');
    expect(typed.vowelConsonantRatio === null || typeof typed.vowelConsonantRatio === 'number').toBe(true);
    expect(typeof typed.zeroVowelLongLocalPart).toBe('boolean');
    expect(typeof typed.keyboardWalk).toBe('boolean');
    expect(Array.isArray(typed.keyboardWalkMatches)).toBe(true);
    expect(typeof typed.sequentialDigits).toBe('boolean');
    expect(Array.isArray(typed.sequentialDigitMatches)).toBe(true);
    expect(typeof typed.highEntropyLocal).toBe('boolean');
  });

  it('carries no risk-scoring or blocking fields', () => {
    const result = analyzeLocalPartHeuristics(ZERO_VOWEL_EXAMPLE);
    for (const forbidden of ['riskScore', 'points', 'blockThreshold', 'isDisposable', 'isAllowed']) {
      expect(forbidden in result, forbidden).toBe(false);
      expect(Object.keys(result), forbidden).not.toContain(forbidden);
    }
    expect(JSON.stringify(result)).not.toContain('riskScore');
    expect(JSON.stringify(result)).not.toContain('blockThreshold');
  });
});

/* ------------------------------------------------------------------ */
/* F. Purity and regression                                            */
/* ------------------------------------------------------------------ */

describe('F. purity and regression', () => {
  it('the same input always produces the identical result', () => {
    const first = analyzeLocalPartHeuristics(BLUEPRINT_EXAMPLE);
    const second = analyzeLocalPartHeuristics(BLUEPRINT_EXAMPLE);
    expect(second).toEqual(first);
    expect(second.shannonEntropy).toBe(first.shannonEntropy);
  });

  it('the input string is never mutated and is echoed verbatim', () => {
    const input = 'UsEr_QwErTy_42';
    const result = analyzeLocalPartHeuristics(input);
    expect(result.localPart).toBe(input); // verbatim echo, original casing preserved
    expect(input).toBe('UsEr_QwErTy_42'); // the API never rewrites caller data
  });

  it('there is no hidden state between calls (interleaved inputs)', () => {
    const first = analyzeLocalPartHeuristics('hello');
    analyzeLocalPartHeuristics('bcdfghjk'); // would flip a counter if any existed
    const third = analyzeLocalPartHeuristics('hello');
    expect(third).toEqual(first);
    expect(analyzeLocalPartHeuristics('bcdfghjk')).toEqual(analyzeLocalPartHeuristics('bcdfghjk'));
  });

  it('every numeric output is finite — never NaN or Infinity', () => {
    const inputs = ['', 'a', 'abc', BLUEPRINT_EXAMPLE, '😀a123b', 'user_qwerty_42', '0123', 'aaaa'];
    for (const input of inputs) {
      const result = analyzeLocalPartHeuristics(input);
      expect(Number.isFinite(result.length), input).toBe(true);
      expect(Number.isFinite(result.shannonEntropy), input).toBe(true);
      expect(Number.isFinite(result.vowelCount), input).toBe(true);
      expect(Number.isFinite(result.consonantCount), input).toBe(true);
      if (result.vowelConsonantRatio !== null) {
        expect(Number.isFinite(result.vowelConsonantRatio), input).toBe(true);
      }
    }
  });

  it('purity is structural: zero imports, measurement-only exports', () => {
    // heuristics.ts contains ZERO imports — no fs, net, dns, database or
    // console module is even reachable from it, so no I/O is possible and
    // calls are pure functions of their input (proven above).
    expect(typeof shannonEntropy).toBe('function');
    expect(typeof analyzeVowelConsonants).toBe('function');
    expect(typeof findKeyboardWalks).toBe('function');
    expect(typeof findSequentialDigitRuns).toBe('function');
    expect(typeof analyzeLocalPartHeuristics).toBe('function');
    // A verdict-free result even on an unambiguous zero-vowel local-part:
    const result = analyzeLocalPartHeuristics('bcdfghjk');
    expect(result.highEntropyLocal).toBe(true); // measurement only — no blocking attached
  });
});
