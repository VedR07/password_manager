/**
 * Central password-analysis engine. Pure functions — no UI, no network.
 *
 * Pipeline (matches the project methodology):
 *   password → characteristics → character space N → length L
 *   → keyspace K = N^L → entropy H = L·log2 N → collision probability
 *   → (async, see runBreachCheck) local SHA-1 → 5-char prefix → HIBP → local suffix match
 *   → reuse analysis → classification → recommendations
 */

import { CHARACTER_CLASSES, characterSpace, codePoints, detectCharacterClasses } from './charset.js';
import { collisionProbability, entropyBits, keyspace, keyspaceLog10 } from './math.js';
import { detectPatterns } from './patterns.js';
import { intrinsicStrength, LEVELS, overallLevel, statusBadge, THRESHOLDS } from './strength.js';

/** Default n for the collision estimate: one million independent users. */
export const DEFAULT_COLLISION_SAMPLES = 1_000_000;

/** Offline attacker model for the time estimate: 10^10 guesses/second (fast-hash GPU rig). */
export const GUESSES_PER_SECOND_LOG10 = 10;

/**
 * @param {string} password
 * @param {object} context  { username, email, website, title, hibp: {status, count}, reuseCount, collisionSamples }
 */
export function analyzePassword(password, context = {}) {
  const chars = codePoints(password);
  const length = chars.length;
  const characterSets = detectCharacterClasses(password);
  const classCount = Object.values(characterSets).filter(Boolean).length;
  const N = characterSpace(characterSets);
  const log10K = keyspaceLog10(N, length);
  const entropy = entropyBits(N, length);
  const samples = context.collisionSamples ?? DEFAULT_COLLISION_SAMPLES;
  const collision = collisionProbability(samples, log10K);
  const patternWarnings = detectPatterns(password, context);

  const hibp = context.hibp ?? { status: 'unchecked', count: 0 };
  const reuseCount = context.reuseCount ?? 1;
  const intrinsic = intrinsicStrength({ entropy, length, classCount, warnings: patternWarnings });
  const overall = overallLevel(intrinsic, { hibp, reuseCount });

  const analysis = {
    length,
    characterSets,
    classCount,
    characterSpace: N,
    keyspace: length > 0 ? keyspace(N, length) : 0n,
    keyspaceLog10: log10K,
    entropy,
    collisionSamples: samples,
    collisionProbability: collision,
    // Expected brute-force time = (K / 2) / rate, in log10 seconds.
    crackTimeLog10: log10K - Math.log10(2) - GUESSES_PER_SECOND_LOG10,
    patternWarnings,
    hibpStatus: hibp.status,
    hibpCount: hibp.status === 'found' ? hibp.count : 0,
    reused: reuseCount > 1,
    reuseCount,
    intrinsicLevel: intrinsic.level,
    intrinsicReason: intrinsic.reason,
    strengthLevel: overall.level,
    strengthLabel: LEVELS[overall.level].label,
    strengthTone: LEVELS[overall.level].tone,
    strengthReason: overall.reason,
    verified: overall.verified,
    flags: overall.flags,
    badge: statusBadge(overall.flags, intrinsic.level),
  };
  analysis.recommendations = buildRecommendations(analysis);
  return analysis;
}

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function buildRecommendations(a) {
  const recs = [];
  if (a.length === 0) return recs;
  if (a.hibpStatus === 'found') {
    recs.push({
      severity: 'critical',
      text: `Change this password because it appears in known breach data (seen ${a.hibpCount.toLocaleString('en-US')} times in HIBP Pwned Passwords). Attackers try breached passwords first, regardless of their theoretical entropy.`,
    });
  }
  if (a.reused) {
    recs.push({
      severity: 'high',
      text: `Generate a unique password for this account. It is shared with ${plural(a.reuseCount - 1, 'other saved account')}, so a breach of one exposes them all.`,
    });
  }
  if (a.length < THRESHOLDS.fairLength) {
    recs.push({
      severity: a.length < THRESHOLDS.weakLength ? 'high' : 'medium',
      text: `Increase the password length to at least ${THRESHOLDS.fairLength} characters (16+ is better). Each extra character multiplies the keyspace by N = ${a.characterSpace}.`,
    });
  }
  if (a.entropy < THRESHOLDS.fairBits) {
    recs.push({
      severity: a.entropy < THRESHOLDS.weakBits ? 'high' : 'medium',
      text: `Estimated entropy is ${a.entropy.toFixed(1)} bits. Aim for at least ${THRESHOLDS.fairBits} bits (${THRESHOLDS.veryStrongBits}+ for important accounts).`,
    });
  }
  const missing = CHARACTER_CLASSES.filter((c) => ['lowercase', 'uppercase', 'digits', 'symbols'].includes(c.id) && !a.characterSets[c.id]);
  if (missing.length && a.entropy < THRESHOLDS.veryStrongBits) {
    const grownN = a.characterSpace + missing.reduce((s, c) => s + c.size, 0);
    recs.push({
      severity: 'low',
      text: `Add ${missing.map((c) => c.label.toLowerCase()).join(', ')} to enlarge the character space from N = ${a.characterSpace} to N = ${grownN}.`,
    });
  }
  for (const warning of a.patternWarnings) {
    recs.push({ severity: warning.severity === 'critical' ? 'critical' : warning.severity === 'high' ? 'high' : 'medium', text: `${warning.message} ${warning.advice}` });
  }
  if (a.patternWarnings.length || a.intrinsicLevel === 'very_weak' || a.intrinsicLevel === 'weak') {
    recs.push({ severity: 'medium', text: 'Use a generated password instead of a human-chosen password — generated passwords have no patterns to exploit.' });
  }
  if (a.hibpStatus === 'unavailable') {
    recs.push({ severity: 'medium', text: 'Breach status could not be verified. Re-run the Have I Been Pwned check when you are online.' });
  } else if (a.hibpStatus === 'unchecked') {
    recs.push({ severity: 'low', text: 'Run a Have I Been Pwned check to verify this password is not in known breach data.' });
  }
  if (recs.length === 0) {
    recs.push({ severity: 'ok', text: 'No immediate password changes required. This password has a large theoretical search space, high estimated entropy, no HIBP match and is unique in your vault.' });
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, ok: 4 };
  return recs.sort((x, y) => order[x.severity] - order[y.severity]);
}
