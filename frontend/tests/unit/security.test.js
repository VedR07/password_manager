import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzePassword } from '../../src/security/analyzePassword.js';
import { generatePassword, GENERATOR_SETS } from '../../src/security/generator.js';
import { checkPwnedPassword, clearRangeCache, HibpLookupError, matchSuffix, splitHash } from '../../src/security/hibp.js';
import { detectPatterns, longestSequence } from '../../src/security/patterns.js';
import { analyzeReuse, sharedWith } from '../../src/security/reuse.js';
import { sha1Hex } from '../../src/security/sha1.js';
import { statusBadge } from '../../src/security/strength.js';
import { displayDomain, normalizeWebsiteUrl } from '../../src/security/url.js';
import { buildCredentialReport } from '../../src/security/report.js';

describe('SHA-1 (local Web Crypto)', () => {
  it('matches FIPS 180 test vectors', async () => {
    expect(await sha1Hex('abc')).toBe('A9993E364706816ABA3E25717850C26C9CD0D89D');
    expect(await sha1Hex('')).toBe('DA39A3EE5E6B4B0D3255BFEF95601890AFD80709');
    expect(await sha1Hex('password')).toBe('5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
  });

  it('hashes UTF-8', async () => {
    expect(await sha1Hex('pässwörd')).toMatch(/^[0-9A-F]{40}$/);
  });
});

describe('HIBP k-anonymity', () => {
  afterEach(() => clearRangeCache());
  const SHA = '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8';

  it('splits the hash 5 / 35', () => {
    expect(splitHash(SHA)).toEqual({ prefix: '5BAA6', suffix: '1E4C9B93F3F0682250B6CF8331B7EE68FD8' });
    expect(() => splitHash('password')).toThrow();
  });

  it('matches suffixes', () => {
    const suffixes = { '1E4C9B93F3F0682250B6CF8331B7EE68FD8': 52372427, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA': 2 };
    expect(matchSuffix(suffixes, '1E4C9B93F3F0682250B6CF8331B7EE68FD8')).toBe(52372427);
    expect(matchSuffix(suffixes, 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB')).toBe(0);
    expect(() => matchSuffix(null, 'x')).toThrow(HibpLookupError);
  });

  it('sends ONLY the 5-character prefix — never the password, suffix or full hash', async () => {
    const fetchRange = vi.fn(async () => ({ '1E4C9B93F3F0682250B6CF8331B7EE68FD8': 52372427 }));
    const result = await checkPwnedPassword('password', fetchRange);
    expect(result).toMatchObject({ status: 'found', count: 52372427, prefix: '5BAA6' });

    expect(fetchRange).toHaveBeenCalledTimes(1);
    const args = fetchRange.mock.calls[0];
    expect(args).toEqual(['5BAA6']);
    const sent = JSON.stringify(args);
    expect(sent).not.toContain('password');
    expect(sent).not.toContain('1E4C9B93');
    expect(sent).not.toContain(SHA);
  });

  it('reports not_found when the suffix is absent', async () => {
    const result = await checkPwnedPassword('password', async () => ({ ['A'.repeat(35)]: 3 }));
    expect(result.status).toBe('not_found');
    expect(result.count).toBe(0);
  });

  it('propagates lookup failures instead of reporting "not found"', async () => {
    await expect(checkPwnedPassword('password', async () => { throw new HibpLookupError('offline', 'x'); }))
      .rejects.toMatchObject({ code: 'offline' });
  });

  it('caches by prefix only', async () => {
    const fetchRange = vi.fn(async () => ({}));
    await checkPwnedPassword('password', fetchRange);
    await checkPwnedPassword('password', fetchRange);
    expect(fetchRange).toHaveBeenCalledTimes(1);
  });
});

describe('reuse detection', () => {
  it('unique passwords', () => {
    const r = analyzeReuse([{ id: 'a', password: 'x' }, { id: 'b', password: 'y' }]);
    expect(r.groups).toEqual([]);
    expect(r.edges).toEqual([]);
    expect(r.countById).toEqual({ a: 1, b: 1 });
  });

  it('duplicates form edges', () => {
    const r = analyzeReuse([{ id: 'a', password: 'x' }, { id: 'b', password: 'x' }, { id: 'c', password: 'y' }]);
    expect(r.groups).toEqual([['a', 'b']]);
    expect(r.edges).toEqual([['a', 'b']]);
    expect(r.countById).toMatchObject({ a: 2, b: 2, c: 1 });
    expect(sharedWith(r, 'a')).toEqual(['b']);
  });

  it('multiple duplicate groups form cliques', () => {
    const r = analyzeReuse([
      { id: 'a', password: 'x' }, { id: 'b', password: 'x' }, { id: 'c', password: 'x' },
      { id: 'd', password: 'y' }, { id: 'e', password: 'y' }, { id: 'f', password: 'z' },
    ]);
    expect(r.groups).toHaveLength(2);
    expect(r.edges).toHaveLength(3 + 1); // C(3,2) + C(2,2)
    expect(r.reusedCredentials).toBe(5);
    expect(r.uniquePasswords).toBe(3);
  });
});

describe('patterns', () => {
  const ids = (pw, ctx) => detectPatterns(pw, ctx).map((w) => w.id);

  it('detects common passwords and leet variants', () => {
    expect(ids('password')).toContain('common');
    expect(ids('P@ssw0rd')).toContain('common');
    expect(ids('Password123!')).toContain('common');
  });

  it('detects sequences, repeats, keyboard walks, years and personal info', () => {
    expect(longestSequence([...'xxabcdyy'])).toEqual({ length: 4, text: 'abcd' });
    expect(longestSequence([...'k9876'])).toEqual({ length: 4, text: '9876' });
    expect(ids('Zq!aaaa7Lm')).toContain('repeat');
    expect(ids('zxcvbn!R7')).toContain('keyboard');
    expect(ids('Kt!m1987Lp')).toContain('year');
    expect(ids('vedrane!92X', { username: 'vedrane' })).toContain('personal');
    expect(ids('xyzXYZxyzXYZ')).toContain('repeated-block');
  });

  it('finds nothing in a random password', () => {
    expect(ids('q7$Lw!Zp2#Nm8Rt^')).toEqual([]);
  });
});

describe('classification', () => {
  it('weak password', () => {
    const a = analyzePassword('sunflower', { hibp: { status: 'not_found' } });
    expect(a.flags.weak).toBe(true);
    expect(['critical', 'high_risk']).toContain(a.strengthLevel);
  });

  it('strong random password', () => {
    const a = analyzePassword('q7$Lw!Zp2#Nm8Rt^', { hibp: { status: 'not_found', count: 0 } });
    expect(a.characterSpace).toBe(94);
    expect(a.length).toBe(16);
    expect(a.entropy).toBeCloseTo(16 * Math.log2(94), 6);
    expect(a.strengthLevel).toBe('very_strong');
    expect(a.badge.label).toBe('Secure');
    expect(a.recommendations[0].severity).toBe('ok');
  });

  it('mathematically strong but breached is still critical', () => {
    const a = analyzePassword('q7$Lw!Zp2#Nm8Rt^', { hibp: { status: 'found', count: 3 } });
    expect(a.strengthLevel).toBe('critical');
    expect(a.recommendations[0].text).toMatch(/breach/);
  });

  it('mathematically strong but reused is still flagged', () => {
    const a = analyzePassword('q7$Lw!Zp2#Nm8Rt^', { hibp: { status: 'not_found' }, reuseCount: 3 });
    expect(a.strengthLevel).toBe('high_risk');
    expect(a.badge.label).toBe('Reused');
    expect(a.recommendations[0].text).toMatch(/2 other saved accounts/);
  });

  it('weak but not in HIBP is still weak', () => {
    const a = analyzePassword('abc', { hibp: { status: 'not_found' } });
    expect(a.flags.weak).toBe(true);
    expect(a.strengthLevel).toBe('critical');
  });

  it('unverified breach status is never reported as not breached', () => {
    const a = analyzePassword('q7$Lw!Zp2#Nm8Rt^', { hibp: { status: 'unavailable' } });
    expect(a.verified).toBe(false);
    expect(a.flags.unverified).toBe(true);
    expect(a.recommendations.some((r) => /could not be verified/.test(r.text))).toBe(true);
  });

  it('status badges combine flags', () => {
    expect(statusBadge({ weak: true, reused: true, breached: true }).label).toBe('Critical');
    expect(statusBadge({ weak: true, reused: false, breached: true }).label).toBe('Weak + Breached');
    expect(statusBadge({ weak: false, reused: true, breached: true }).label).toBe('Reused + Breached');
  });
});

describe('password generator', () => {
  it('uses crypto.getRandomValues, never Math.random', () => {
    const mathRandom = vi.spyOn(Math, 'random');
    const spy = vi.spyOn(globalThis.crypto, 'getRandomValues');
    generatePassword({ length: 20, lowercase: true, uppercase: true, digits: true, symbols: true });
    expect(spy).toHaveBeenCalled();
    expect(mathRandom).not.toHaveBeenCalled();
    spy.mockRestore();
    mathRandom.mockRestore();
  });

  it('honours length and classes', () => {
    for (let i = 0; i < 50; i += 1) {
      const pw = generatePassword({ length: 12, lowercase: true, uppercase: true, digits: true, symbols: true });
      expect(pw).toHaveLength(12);
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/);
      expect([...pw].some((c) => GENERATOR_SETS.symbols.includes(c))).toBe(true);
    }
    expect(generatePassword({ length: 10, digits: true })).toMatch(/^\d{10}$/);
  });

  it('rejects invalid options', () => {
    expect(() => generatePassword({ length: 4, lowercase: true })).toThrow();
    expect(() => generatePassword({ length: 16 })).toThrow();
  });

  it('is roughly uniform (no modulo bias)', () => {
    const counts = {};
    for (let i = 0; i < 400; i += 1) {
      for (const c of generatePassword({ length: 50, digits: true })) counts[c] = (counts[c] ?? 0) + 1;
    }
    for (const c of '0123456789') expect(counts[c] / 20000).toBeGreaterThan(0.085);
  });
});

describe('URL handling', () => {
  it('normalises safe URLs', () => {
    expect(normalizeWebsiteUrl('github.com')).toBe('https://github.com/');
    expect(normalizeWebsiteUrl('http://example.com/login')).toBe('http://example.com/login');
    expect(displayDomain('https://www.github.com/login')).toBe('github.com');
  });

  it('refuses dangerous or malformed input', () => {
    for (const bad of ['javascript:alert(1)', 'data:text/html,x', 'file:///etc/passwd', 'not a url', 'foo', '', 'https://user:pw@evil.com', 'ftp://x.com']) {
      expect(normalizeWebsiteUrl(bad)).toBeNull();
    }
  });
});

describe('security report', () => {
  it('never contains the plaintext password or full SHA-1', () => {
    const credential = { id: '1', title: 'Example', website: 'example.com', username: 'me', password: 'SuperSecretMarker!23' };
    const analysis = analyzePassword(credential.password, { hibp: { status: 'not_found' } });
    const html = buildCredentialReport(credential, analysis, { sha1Prefix: 'ABCDE' });
    expect(html).not.toContain('SuperSecretMarker');
    expect(html).toContain('ABCDE');
    expect(html).toContain('Keyspace');
    expect(html).toContain('Entropy');
  });

  it('escapes HTML in credential fields', () => {
    const credential = { id: '1', title: '<script>alert(1)</script>', password: 'x' };
    const html = buildCredentialReport(credential, analyzePassword('x'), {});
    expect(html).not.toContain('<script>alert(1)</script>');
  });
});

describe('vault summary', () => {
  it('computes metrics from real items only', async () => {
    const { summarizeVault } = await import('../../src/security/summary.js');
    const creds = [
      { id: 'a', password: 'q7$Lw!Zp2#Nm8Rt^', hibp: { status: 'not_found' } },
      { id: 'b', password: 'sunshine', hibp: { status: 'found', count: 5 } },
      { id: 'c', password: 'sunshine', hibp: { status: 'found', count: 5 } },
    ];
    const reuse = analyzeReuse(creds);
    const items = creds.map((c) => ({ credential: c, analysis: analyzePassword(c.password, { hibp: c.hibp, reuseCount: reuse.countById[c.id] }) }));
    const s = summarizeVault(items, reuse);
    expect(s.total).toBe(3);
    expect(s.breached).toBe(2);
    expect(s.reused).toBe(2);
    expect(s.attention).toBe(2);
    expect(s.strong).toBe(1);
    expect(s.uniquePasswords).toBe(2);
    expect(s.uniquePercent).toBeCloseTo(100 / 3, 6);
    expect(s.highest.credential.id).toBe('a');
    expect(s.lowest.credential.id).toBe('b');
    expect(s.averageLength).toBeCloseTo((16 + 8 + 8) / 3, 6);
    expect(s.averageKeyspaceLog10).toBeCloseTo((16 * Math.log10(94) + 2 * 8 * Math.log10(26)) / 3, 6);
  });

  it('handles an empty vault', async () => {
    const { summarizeVault } = await import('../../src/security/summary.js');
    const s = summarizeVault([], analyzeReuse([]));
    expect(s).toMatchObject({ total: 0, uniquePercent: 0, averageEntropy: 0, highest: null });
  });
});
