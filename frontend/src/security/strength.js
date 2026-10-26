/**
 * Transparent security classification. No opaque numeric score: every level
 * comes from the explicit rules below, and the UI shows which rule applied.
 *
 * Step 1 — intrinsic strength (maths + human patterns only):
 *   very_weak   H < 28 bits, or L < 6, or a common/near-common password
 *   weak        H < 40 bits, or L < 8, or any high-severity pattern
 *   fair        H < 60 bits, or L < 12, or any medium-severity pattern
 *   very_strong H ≥ 80 bits and L ≥ 16 and ≥ 3 character classes (no patterns)
 *   strong      everything else (H ≥ 60, L ≥ 12, no patterns)
 *
 * Step 2 — overall level combines the independent real-world signals; the
 * worst applicable rule wins, because theoretical strength ≠ real security:
 *   critical    breached (found in HIBP), or intrinsic very_weak, or weak AND reused
 *   high_risk   reused on another saved account, or intrinsic weak
 *   moderate    intrinsic fair
 *   strong      intrinsic strong
 *   very_strong intrinsic very_strong
 *
 * If the breach check could not run, the level is kept but marked
 * "unverified" — an unchecked password is never reported as not breached.
 */

export const THRESHOLDS = {
  veryWeakBits: 28,
  weakBits: 40,
  fairBits: 60,
  veryStrongBits: 80,
  veryWeakLength: 6,
  weakLength: 8,
  fairLength: 12,
  veryStrongLength: 16,
};

export const LEVELS = {
  critical: { label: 'Critical', rank: 0, tone: 'critical' },
  high_risk: { label: 'High Risk', rank: 1, tone: 'danger' },
  moderate: { label: 'Moderate', rank: 2, tone: 'warning' },
  strong: { label: 'Strong', rank: 3, tone: 'good' },
  very_strong: { label: 'Very Strong', rank: 4, tone: 'good' },
};

export const INTRINSIC_LABELS = {
  very_weak: 'Very weak',
  weak: 'Weak',
  fair: 'Fair',
  strong: 'Strong',
  very_strong: 'Very strong',
};

export function intrinsicStrength({ entropy, length, classCount, warnings }) {
  const t = THRESHOLDS;
  const has = (severity) => warnings.some((w) => w.severity === severity);
  if (has('critical')) return { level: 'very_weak', reason: 'Matches a common password' };
  if (entropy < t.veryWeakBits) return { level: 'very_weak', reason: `Entropy below ${t.veryWeakBits} bits` };
  if (length < t.veryWeakLength) return { level: 'very_weak', reason: `Shorter than ${t.veryWeakLength} characters` };
  if (entropy < t.weakBits) return { level: 'weak', reason: `Entropy below ${t.weakBits} bits` };
  if (length < t.weakLength) return { level: 'weak', reason: `Shorter than ${t.weakLength} characters` };
  if (has('high')) return { level: 'weak', reason: 'Contains a predictable human pattern' };
  if (entropy < t.fairBits) return { level: 'fair', reason: `Entropy below ${t.fairBits} bits` };
  if (length < t.fairLength) return { level: 'fair', reason: `Shorter than ${t.fairLength} characters` };
  if (has('medium')) return { level: 'fair', reason: 'Contains a minor predictable pattern' };
  if (entropy >= t.veryStrongBits && length >= t.veryStrongLength && classCount >= 3) {
    return { level: 'very_strong', reason: `≥ ${t.veryStrongBits} bits, ≥ ${t.veryStrongLength} characters, ≥ 3 character classes` };
  }
  return { level: 'strong', reason: `≥ ${t.fairBits} bits and ≥ ${t.fairLength} characters` };
}

/** hibp: { status: 'found' | 'not_found' | 'unavailable' | 'unchecked' | 'checking', count } */
export function overallLevel(intrinsic, { hibp, reuseCount }) {
  const breached = hibp?.status === 'found';
  const reused = reuseCount > 1;
  const weak = intrinsic.level === 'very_weak' || intrinsic.level === 'weak';
  const verified = hibp?.status === 'found' || hibp?.status === 'not_found';

  let level;
  let reason;
  if (breached) [level, reason] = ['critical', 'Found in the HIBP Pwned Passwords breach dataset'];
  else if (intrinsic.level === 'very_weak') [level, reason] = ['critical', intrinsic.reason];
  else if (weak && reused) [level, reason] = ['critical', 'Weak and reused across accounts'];
  else if (reused) [level, reason] = ['high_risk', `Reused on ${reuseCount} saved accounts`];
  else if (weak) [level, reason] = ['high_risk', intrinsic.reason];
  else if (intrinsic.level === 'fair') [level, reason] = ['moderate', intrinsic.reason];
  else [level, reason] = [intrinsic.level, intrinsic.reason];

  return { level, reason, verified, flags: { weak, reused, breached, unverified: !verified } };
}

/** List badge text built from the independent flags (never colour alone). */
export function statusBadge(flags, intrinsicLevel) {
  const parts = [];
  if (flags.weak) parts.push('Weak');
  if (flags.reused) parts.push('Reused');
  if (flags.breached) parts.push('Breached');
  if (parts.length === 3) return { label: 'Critical', tone: 'critical' };
  if (parts.length) return { label: parts.join(' + '), tone: flags.breached || parts.length > 1 ? 'critical' : 'danger' };
  if (intrinsicLevel === 'fair') return { label: 'Moderate', tone: 'warning' };
  return { label: 'Secure', tone: 'good' };
}
