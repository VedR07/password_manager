import { HibpLookupError } from '../security/hibp.js';

let sessionToken = null;
let onSessionExpired = () => {};

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.error || (status === 0 ? 'Could not reach the vault service. Is the backend running?' : `Request failed (${status})`));
    this.status = status;
    this.code = body?.code ?? (status === 0 ? 'network' : 'http_error');
    this.body = body ?? {};
  }
}

export function setSessionToken(token) {
  sessionToken = token;
}

export function hasSession() {
  return sessionToken !== null;
}

export function setSessionExpiredHandler(handler) {
  onSessionExpired = handler;
}

async function request(method, path, body, { timeoutMs = 20000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (sessionToken) headers.Authorization = `Bearer ${sessionToken}`;
  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      cache: 'no-store',
      credentials: 'omit',
    });
  } catch (err) {
    throw new ApiError(0, { error: err.name === 'AbortError' ? 'The request timed out.' : undefined, code: err.name === 'AbortError' ? 'timeout' : 'network' });
  } finally {
    clearTimeout(timer);
  }
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  if (!response.ok) {
    const error = new ApiError(response.status, data);
    if (response.status === 401 && error.code === 'locked' && sessionToken) {
      sessionToken = null;
      onSessionExpired();
    }
    throw error;
  }
  return data;
}

export const api = {
  status: () => request('GET', '/api/auth/status'),
  setup: (pin) => request('POST', '/api/auth/setup', { pin }, { timeoutMs: 60000 }),
  unlock: (pin) => request('POST', '/api/auth/unlock', { pin }, { timeoutMs: 60000 }),
  lock: () => request('POST', '/api/auth/lock', {}),
  ping: () => request('POST', '/api/auth/ping', {}),
  changePin: (currentPin, newPin) => request('POST', '/api/auth/change-pin', { current_pin: currentPin, new_pin: newPin }, { timeoutMs: 60000 }),
  resetVault: (pin) => request('POST', '/api/auth/reset', { pin }, { timeoutMs: 60000 }),

  listCredentials: () => request('GET', '/api/vault/credentials'),
  createCredential: (payload) => request('POST', '/api/vault/credentials', payload),
  updateCredential: (id, changes) => request('PUT', `/api/vault/credentials/${encodeURIComponent(id)}`, changes),
  deleteCredential: (id) => request('DELETE', `/api/vault/credentials/${encodeURIComponent(id)}`),
  exportVault: () => request('GET', '/api/vault/export'),
  importVault: (exportFile, pin) => request('POST', '/api/vault/import', { export: exportFile, pin }, { timeoutMs: 120000 }),

  getSettings: () => request('GET', '/api/settings'),
  updateSettings: (changes) => request('PUT', '/api/settings', changes),
};

/**
 * HIBP range lookup through the local proxy. The ONLY value sent is the
 * 5-character SHA-1 prefix; the suffix match happens in security/hibp.js.
 */
export async function fetchHibpRange(prefix) {
  if (!/^[0-9A-F]{5}$/.test(prefix)) throw new HibpLookupError('malformed', 'Invalid SHA-1 prefix.');
  try {
    const data = await request('POST', '/api/hibp/check', { prefix }, { timeoutMs: 12000 });
    if (!data || typeof data.suffixes !== 'object') throw new HibpLookupError('malformed', 'Unexpected breach-check response.');
    return data.suffixes;
  } catch (err) {
    if (err instanceof HibpLookupError) throw err;
    const code = err.code === 'network' ? 'offline' : err.code;
    throw new HibpLookupError(code, err.message, err.body?.retry_after ?? null);
  }
}
