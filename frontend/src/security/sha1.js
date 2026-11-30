


export class UnsupportedBrowserError extends Error {}

export async function sha1Hex(text) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new UnsupportedBrowserError('This browser does not provide the Web Crypto API needed to hash passwords locally.');
  }
  const digest = await subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
