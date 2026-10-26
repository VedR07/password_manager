/**
 * Cryptographically secure password generation (Web Crypto getRandomValues).
 *
 * Uniform choice uses rejection sampling: a random 32-bit value is accepted
 * only if it lies below the largest multiple of the alphabet size, which
 * removes the modulo bias of `value % size`.
 *
 * One character from each selected class is guaranteed, then the result is
 * shuffled with a secure Fisher–Yates shuffle. That guarantee removes the
 * (vanishingly small) set of outputs missing a class, so the true entropy is
 * very slightly below L·log2(N); the difference is under 1 bit for L ≥ 12.
 */

export const GENERATOR_SETS = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~',
};

export const GENERATOR_LIMITS = { min: 8, max: 64 };

function secureRandomBelow(size, getRandomValues) {
  const limit = Math.floor(0x100000000 / size) * size;
  const buffer = new Uint32Array(1);
  for (;;) {
    getRandomValues(buffer);
    if (buffer[0] < limit) return buffer[0] % size;
  }
}

export function generatePassword(options, getRandomValues = (a) => globalThis.crypto.getRandomValues(a)) {
  const length = Math.round(options.length);
  if (!(length >= GENERATOR_LIMITS.min && length <= GENERATOR_LIMITS.max)) {
    throw new RangeError(`Length must be between ${GENERATOR_LIMITS.min} and ${GENERATOR_LIMITS.max}`);
  }
  const sets = Object.keys(GENERATOR_SETS).filter((k) => options[k]).map((k) => GENERATOR_SETS[k]);
  if (sets.length === 0) throw new RangeError('Select at least one character type');

  const alphabet = sets.join('');
  const chars = sets.map((set) => set[secureRandomBelow(set.length, getRandomValues)]);
  while (chars.length < length) chars.push(alphabet[secureRandomBelow(alphabet.length, getRandomValues)]);

  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomBelow(i + 1, getRandomValues);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}
