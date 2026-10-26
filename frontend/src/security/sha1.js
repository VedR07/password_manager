/**
 * Local SHA-1 via the Web Crypto API.
 *
 * SHA-1 is used ONLY because the HIBP Pwned Passwords range API indexes
 * passwords by SHA-1. SHA-1 is not collision-resistant (a practical collision
 * was published in 2017 — "SHAttered") and is never used for vault encryption,
 * which uses PBKDF2-HMAC-SHA256 and AES-256-GCM.
 */

export class UnsupportedBrowserError extends Error {}

export async function sha1Hex(text) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new UnsupportedBrowserError('This browser does not provide the Web Crypto API needed to hash passwords locally.');
  }
  const digest = await subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
