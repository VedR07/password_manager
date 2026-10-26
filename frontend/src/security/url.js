/**
 * Safe website handling. Only http(s) URLs with a plausible hostname are ever
 * opened; anything else (javascript:, data:, file:, malformed input) is refused.
 */

export function normalizeWebsiteUrl(input) {
  if (typeof input !== 'string') return null;
  const trimmed = input.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed);
  if (hasScheme && !/^https?:\/\//i.test(trimmed)) return null;
  let url;
  try {
    url = new URL(hasScheme ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password) return null; // no embedded credentials
  const host = url.hostname;
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');
  if (!isIp && host !== 'localhost' && !/^([a-z0-9-]+\.)+[a-z0-9-]{2,}$/i.test(host)) return null;
  return url.href;
}

/** "https://www.github.com/login" → "github.com" (display only). */
export function displayDomain(input) {
  const href = normalizeWebsiteUrl(input);
  if (!href) return '';
  return new URL(href).hostname.replace(/^www\./, '');
}
