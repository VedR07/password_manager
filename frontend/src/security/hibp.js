/**
 * Have I Been Pwned — k-anonymity breach check.
 *
 *   password ──SHA-1 (local)──▶ 40 hex chars
 *            ├─ prefix: first 5 chars ──▶ sent to HIBP (via the local proxy)
 *            └─ suffix: last 35 chars ──▶ stays in this browser
 *   HIBP returns every known suffix for that prefix; we look for ours locally.
 *
 * Only the prefix ever leaves this module. 16^5 = 1,048,576 possible prefixes,
 * so each prefix corresponds to hundreds of breached hashes (and the proxy
 * requests padded responses), giving k-anonymity to the lookup.
 */

import { sha1Hex } from './sha1.js';

export const PREFIX_LENGTH = 5;
const CACHE_MS = 10 * 60 * 1000;

export class HibpLookupError extends Error {
  constructor(code, message, retryAfter = null) {
    super(message);
    this.code = code; // timeout | offline | rate_limited | unavailable | malformed | unsupported | locked
    this.retryAfter = retryAfter;
  }
}

export function splitHash(sha1) {
  if (!/^[0-9A-F]{40}$/.test(sha1)) throw new Error('expected an upper-case SHA-1 hex digest');
  return { prefix: sha1.slice(0, PREFIX_LENGTH), suffix: sha1.slice(PREFIX_LENGTH) };
}

/** Occurrence count for `suffix` in a range result ({ SUFFIX: count }), 0 if absent. */
export function matchSuffix(suffixes, suffix) {
  if (!suffixes || typeof suffixes !== 'object') throw new HibpLookupError('malformed', 'Unexpected breach-check response.');
  const count = suffixes[suffix.toUpperCase()];
  return Number.isInteger(count) && count > 0 ? count : 0;
}

// Prefix → range result. Only public prefix data is cached, never passwords or hashes.
const rangeCache = new Map();

export function clearRangeCache() {
  rangeCache.clear();
}

/**
 * @param password  plaintext, used only locally
 * @param fetchRange async (prefix) => ({ SUFFIX: count }); the only network call
 */
export async function checkPwnedPassword(password, fetchRange) {
  const sha1 = await sha1Hex(password);
  const { prefix, suffix } = splitHash(sha1);

  let cached = rangeCache.get(prefix);
  if (!cached || Date.now() - cached.at > CACHE_MS) {
    cached = { at: Date.now(), suffixes: await fetchRange(prefix) };
    rangeCache.set(prefix, cached);
  }
  const count = matchSuffix(cached.suffixes, suffix);
  return {
    status: count > 0 ? 'found' : 'not_found',
    count,
    prefix,
    rangeSize: Object.keys(cached.suffixes).length,
    checked_at: new Date().toISOString(),
  };
}

export const HIBP_MESSAGES = {
  found: 'This password has appeared in known breach datasets.',
  not_found: 'Not found in the HIBP Pwned Passwords dataset.',
  unavailable: 'Breach check unavailable — breach status could not be verified.',
  unchecked: 'Not yet checked against Have I Been Pwned.',
  checking: 'Checking Have I Been Pwned…',
};
