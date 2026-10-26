import { describe, expect, it } from 'vitest';
import { characterSpace, codePoints, detectCharacterClasses } from '../../src/security/charset.js';
import {
  collisionProbability, entropyBits, formatBigInt, formatHumanFromLog10, formatProbability,
  formatScientificFromLog10, keyspace, keyspaceLog10, samplesForProbabilityLog10,
} from '../../src/security/math.js';

describe('character classification', () => {
  const N = (pw) => characterSpace(detectCharacterClasses(pw));

  it('detects each class and sums sizes', () => {
    expect(N('abcd')).toBe(26);
    expect(N('ABCD')).toBe(26);
    expect(N('1234')).toBe(10);
    expect(N('!@#$')).toBe(32);
    expect(N('abcDEF')).toBe(52);
    expect(N('abcDEF123')).toBe(62);
    expect(N('abcDEF123!')).toBe(94);
    expect(N('abc DEF123!')).toBe(95);
  });

  it('only counts classes actually present', () => {
    const classes = detectCharacterClasses('hello');
    expect(classes).toMatchObject({ lowercase: true, uppercase: false, digits: false, symbols: false });
  });

  it('recognises every printable ASCII symbol and unicode', () => {
    const symbols = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
    expect(symbols.length).toBe(32);
    for (const s of symbols) expect(detectCharacterClasses(s).symbols).toBe(true);
    expect(detectCharacterClasses('pässwörd').unicode).toBe(true);
  });

  it('counts code points, not UTF-16 units', () => {
    expect(codePoints('a😀b')).toHaveLength(3);
  });
});

describe('keyspace K = N^L', () => {
  it('26^4', () => {
    expect(keyspace(26, 4)).toBe(26n ** 4n);
    expect(keyspace(26, 4)).toBe(456976n);
  });

  it('is exact beyond Number.MAX_SAFE_INTEGER', () => {
    const k = keyspace(95, 20);
    expect(k > BigInt(Number.MAX_SAFE_INTEGER)).toBe(true);
    expect(k.toString()).toBe('3584859224085422343574104404449462890625');
  });

  it('handles keyspaces beyond double range', () => {
    const k = keyspace(95, 200);
    expect(k.toString().length).toBe(396);
    expect(keyspaceLog10(95, 200)).toBeCloseTo(395.54, 2);
  });

  it('formats large numbers', () => {
    expect(formatBigInt(456976n)).toBe('456,976');
    expect(formatScientificFromLog10(keyspaceLog10(62, 12))).toBe('3.23 × 10²¹');
    expect(formatHumanFromLog10(keyspaceLog10(62, 12))).toBe('3.2 sextillion');
    expect(formatHumanFromLog10(100)).toContain('10¹⁰⁰');
  });
});

describe('entropy H = L·log2(N)', () => {
  it('matches the formula', () => {
    expect(entropyBits(26, 4)).toBeCloseTo(4 * Math.log2(26), 10);
    expect(entropyBits(62, 12)).toBeCloseTo(71.45, 2);
    expect(entropyBits(95, 16)).toBeCloseTo(105.12, 2);
    expect(entropyBits(2, 8)).toBe(8);
  });

  it('is zero for empty or single-symbol alphabets', () => {
    expect(entropyBits(0, 0)).toBe(0);
    expect(entropyBits(1, 10)).toBe(0);
  });
});

describe('birthday collision P ≈ 1 − e^(−n(n−1)/2N)', () => {
  it('classic birthday problem: 23 people, 365 days ≈ 50%', () => {
    expect(collisionProbability(23, Math.log10(365)).probability).toBeCloseTo(1 - Math.exp(-(23 * 22) / 730), 12);
    expect(collisionProbability(23, Math.log10(365)).probability).toBeGreaterThan(0.49);
  });

  it('is near zero for tiny n relative to N', () => {
    const p = collisionProbability(2, 20);
    expect(p.probability).toBeGreaterThan(0);
    expect(p.probability).toBeLessThan(1e-19);
    expect(p.log10Probability).toBeCloseTo(-20, 6);
  });

  it('avoids catastrophic cancellation for very small x', () => {
    // 1 - Math.exp(-1e-20) === 0 in doubles; expm1 keeps the value.
    expect(1 - Math.exp(-1e-20)).toBe(0);
    expect(collisionProbability(2, 20).probability).toBeCloseTo(1e-20, 30);
  });

  it('reports log10 P even when P underflows a double (huge keyspaces)', () => {
    const p = collisionProbability(1e6, keyspaceLog10(95, 200));
    expect(p.probability).toBe(0);
    expect(p.log10Probability).toBeCloseTo(12 - Math.log10(2) - 395.54, 1);
    expect(formatProbability(p)).toMatch(/10⁻³⁸⁴/);
  });

  it('increases monotonically with n', () => {
    let previous = 0;
    for (const n of [2, 10, 100, 1000, 10000]) {
      const { probability } = collisionProbability(n, 6);
      expect(probability).toBeGreaterThan(previous);
      previous = probability;
    }
    expect(collisionProbability(1e5, 6).probability).toBeCloseTo(1, 6);
  });

  it('is zero for n < 2 and inverts correctly', () => {
    expect(collisionProbability(1, 4).probability).toBe(0);
    const n = 10 ** samplesForProbabilityLog10(0.5, Math.log10(365));
    expect(n).toBeCloseTo(22.5, 0);
  });

  it('4-digit PIN: 100 people give ≈ 39%', () => {
    expect(collisionProbability(100, 4).probability).toBeCloseTo(0.39, 2);
  });
});
