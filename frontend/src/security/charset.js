/**
 * Character-class detection and the character-space size N.
 *
 * N is the sum of the sizes of the character classes that actually appear in
 * the password. This models an attacker who knows which classes were used and
 * brute-forces over exactly those — an estimate of theoretical search space,
 * not a model of how humans actually choose passwords.
 */

export const CHARACTER_CLASSES = [
  { id: 'lowercase', label: 'Lowercase', example: 'a–z', size: 26, test: (c) => c >= 'a' && c <= 'z' },
  { id: 'uppercase', label: 'Uppercase', example: 'A–Z', size: 26, test: (c) => c >= 'A' && c <= 'Z' },
  { id: 'digits', label: 'Digits', example: '0–9', size: 10, test: (c) => c >= '0' && c <= '9' },
  // The 32 printable ASCII punctuation symbols: ! " # $ % & ' ( ) * + , - . / : ; < = > ? @ [ \ ] ^ _ ` { | } ~
  { id: 'symbols', label: 'Symbols', example: '!@#$…', size: 32, test: (c) => /^[!-/:-@[-`{-~]$/.test(c) },
  // Space completes the 95 printable ASCII characters (26 + 26 + 10 + 32 + 1).
  { id: 'space', label: 'Space', example: '␠', size: 1, test: (c) => c === ' ' },
  // Anything outside printable ASCII. 128 is a deliberately conservative
  // estimate: the real alphabet depends on the script(s) used.
  { id: 'unicode', label: 'Unicode', example: 'é, ß, 密…', size: 128, test: (c) => c.codePointAt(0) > 0x7e || c.codePointAt(0) < 0x20 },
];

/** Split into Unicode code points so "😀" counts as one character, not two UTF-16 units. */
export function codePoints(password) {
  return Array.from(password ?? '');
}

export function detectCharacterClasses(password) {
  const chars = codePoints(password);
  const present = {};
  for (const cls of CHARACTER_CLASSES) present[cls.id] = false;
  for (const ch of chars) {
    const cls = CHARACTER_CLASSES.find((c) => c.test(ch));
    if (cls) present[cls.id] = true;
  }
  return present;
}

/** N = Σ size(class) over the classes present in the password. */
export function characterSpace(classes) {
  return CHARACTER_CLASSES.reduce((n, cls) => (classes[cls.id] ? n + cls.size : n), 0);
}
