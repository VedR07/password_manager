/**
 * Human-pattern detection. Theoretical entropy assumes every character is
 * chosen uniformly at random; these checks flag the structures that make
 * real human-chosen passwords far easier to guess than K = N^L suggests.
 *
 * Each warning: { id, severity: 'critical' | 'high' | 'medium', message, advice }.
 */

import { codePoints } from './charset.js';

// Frequently-seen passwords and base words (lower-case, compared after
// undoing common "leet" substitutions and trimming trailing digits/symbols).
const COMMON_PASSWORDS = new Set([
  '123456', '123456789', '12345678', '12345', '1234567', '1234567890', '1234', '111111', '000000', '123123',
  '654321', '666666', '121212', '112233', '159753', '987654321', '11111111', '88888888', '147258369',
  'password', 'passw0rd', 'qwerty', 'qwertyuiop', 'qwerty123', 'abc123', 'abcdef', 'iloveyou', 'admin',
  'welcome', 'letmein', 'monkey', 'dragon', 'football', 'baseball', 'soccer', 'hockey', 'master', 'login',
  'princess', 'sunshine', 'shadow', 'superman', 'batman', 'trustno1', 'starwars', 'whatever', 'freedom',
  'hello', 'charlie', 'donald', 'secret', 'michael', 'jordan', 'jennifer', 'hunter', 'ashley', 'killer',
  'pokemon', 'naruto', 'flower', 'cookie', 'cheese', 'computer', 'internet', 'samsung', 'google', 'apple',
  'summer', 'winter', 'spring', 'autumn', 'purple', 'orange', 'banana', 'chocolate', 'loveme', 'lovely',
  'mustang', 'harley', 'ranger', 'buster', 'tigger', 'ginger', 'pepper', 'maggie', 'daniel', 'thomas',
  'robert', 'matrix', 'access', 'zaq12wsx', '1q2w3e4r', '1qaz2wsx', 'asdfgh', 'asdfghjkl', 'zxcvbnm',
  'changeme', 'default', 'guest', 'test', 'root', 'user', 'india', 'cricket', 'pass', 'mypassword',
]);

const LEET = { '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i', '|': 'i' };

const KEYBOARD_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./', '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p'];

function deLeet(text) {
  return text.split('').map((c) => LEET[c] ?? c).join('');
}

function stripDecorations(text) {
  return text.replace(/^[^a-z]+|[^a-z]+$/g, '');
}

/** Longest run of characters whose code points step by +1 or −1 (abc, 987). */
export function longestSequence(chars) {
  let best = { length: 1, start: 0 };
  let runStart = 0;
  let direction = 0;
  for (let i = 1; i < chars.length; i += 1) {
    const step = chars[i].toLowerCase().codePointAt(0) - chars[i - 1].toLowerCase().codePointAt(0);
    if (step !== 1 && step !== -1) {
      direction = 0;
      continue;
    }
    if (step !== direction) {
      runStart = i - 1;
      direction = step;
    }
    const length = i - runStart + 1;
    if (length > best.length) best = { length, start: runStart };
  }
  return best.length >= 3 ? { length: best.length, text: chars.slice(best.start, best.start + best.length).join('') } : null;
}

/** Longest run of one repeated character (aaaa, 1111). */
export function longestRepeat(chars) {
  let best = { length: 1, char: chars[0] };
  let run = 1;
  for (let i = 1; i < chars.length; i += 1) {
    run = chars[i] === chars[i - 1] ? run + 1 : 1;
    if (run > best.length) best = { length: run, char: chars[i] };
  }
  return best.length >= 3 ? best : null;
}

/** Longest substring (≥ 4) that walks along a keyboard row, forwards or backwards. */
export function longestKeyboardWalk(password) {
  const lower = password.toLowerCase();
  let best = '';
  for (const row of KEYBOARD_ROWS) {
    for (const line of [row, [...row].reverse().join('')]) {
      for (let i = 0; i < lower.length; i += 1) {
        let j = i;
        while (j < lower.length && line.includes(lower.slice(i, j + 1))) j += 1;
        if (j - i > best.length) best = lower.slice(i, j);
      }
    }
  }
  return best.length >= 4 ? best : null;
}

/** Tokens from the account (username, email local part, site name) that a targeted attacker would try. */
function personalTokens(context = {}) {
  const tokens = new Set();
  const add = (value) => {
    if (typeof value !== 'string') return;
    for (const part of value.toLowerCase().split(/[^a-z0-9]+/)) {
      if (part.length >= 3 && !['www', 'com', 'org', 'net', 'http', 'https', 'app', 'mail', 'gmail', 'outlook', 'yahoo', 'hotmail'].includes(part)) {
        tokens.add(part);
      }
    }
  };
  add(context.username);
  add(context.email?.split('@')[0]);
  add(context.title);
  if (context.website) add(context.website.replace(/^https?:\/\//i, '').split('/')[0]);
  return [...tokens];
}

export function detectPatterns(password, context = {}) {
  const warnings = [];
  if (!password) return warnings;
  const chars = codePoints(password);
  const lower = password.toLowerCase();
  // Try the password as typed, de-leeted, and with leading/trailing digits and
  // symbols removed (before and after de-leeting, since "123!" de-leets to letters).
  const candidates = [lower, deLeet(lower), stripDecorations(deLeet(lower)), deLeet(stripDecorations(lower))];

  if (candidates.some((c) => c.length >= 4 && COMMON_PASSWORDS.has(c))) {
    warnings.push({
      id: 'common',
      severity: 'critical',
      message: 'This is one of the most common passwords (or a light variation of one).',
      advice: 'Attackers try common passwords and their obvious variations first, so its real guessability is far lower than its theoretical entropy.',
    });
  } else {
    const word = [...COMMON_PASSWORDS].filter((w) => w.length >= 5 && /[a-z]/.test(w)).find((w) => deLeet(lower).includes(w));
    if (word) {
      warnings.push({
        id: 'dictionary',
        severity: 'high',
        message: `Contains the common word “${word}”.`,
        advice: 'Dictionary attacks combine common words with digits and symbols; avoid well-known words as the core of a password.',
      });
    }
  }

  const personal = personalTokens(context).find((t) => lower.includes(t) || deLeet(lower).includes(t));
  if (personal) {
    warnings.push({
      id: 'personal',
      severity: 'high',
      message: 'Contains part of the username, email or site name.',
      advice: 'Targeted attacks try account-specific words first. Keep account details out of the password.',
    });
  }

  const walk = longestKeyboardWalk(password);
  if (walk) {
    warnings.push({
      id: 'keyboard',
      severity: walk.length * 2 >= chars.length ? 'high' : 'medium',
      message: `Contains a keyboard pattern (“${walk}”).`,
      advice: 'Keyboard walks like qwerty or asdf are in every cracking wordlist.',
    });
  }

  const sequence = longestSequence(chars);
  if (sequence && !(walk && walk.includes(sequence.text.toLowerCase()))) {
    warnings.push({
      id: 'sequence',
      severity: sequence.length * 2 >= chars.length ? 'high' : 'medium',
      message: `Contains a sequential run (“${sequence.text}”).`,
      advice: 'Sequences such as abc or 1234 add almost no real unpredictability.',
    });
  }

  const repeat = longestRepeat(chars);
  if (repeat) {
    warnings.push({
      id: 'repeat',
      severity: repeat.length * 2 >= chars.length ? 'high' : 'medium',
      message: `Repeats the same character ${repeat.length} times in a row.`,
      advice: 'Repeated characters shrink the effective search space.',
    });
  }

  const block = /^(.{2,}?)\1+$/.exec(password);
  if (block) {
    warnings.push({
      id: 'repeated-block',
      severity: 'high',
      message: `Is the same block (“${block[1].length > 6 ? block[1].slice(0, 6) + '…' : block[1]}”) repeated.`,
      advice: 'A repeated block is only as strong as one copy of it.',
    });
  }

  if (/(19[4-9]\d|20[0-4]\d)/.test(password)) {
    warnings.push({
      id: 'year',
      severity: 'medium',
      message: 'Contains what looks like a year.',
      advice: 'Years (birth years, current year) are among the first things attackers append.',
    });
  }

  return warnings;
}
