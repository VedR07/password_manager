import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { api, ApiError, fetchHibpRange, setSessionExpiredHandler, setSessionToken } from '../api/client.js';
import { analyzePassword } from '../security/analyzePassword.js';
import { generatePassword } from '../security/generator.js';
import { checkPwnedPassword, clearRangeCache } from '../security/hibp.js';
import { analyzeReuse } from '../security/reuse.js';
import { summarizeVault } from '../security/summary.js';

const VaultContext = createContext(null);

const DEFAULT_SETTINGS = { theme: 'system', auto_lock_seconds: 300, lock_on_hide: false, clipboard_seconds: 30, max_attempts: 5 };

/** Run the k-anonymity breach check; failures become an explicit "unavailable" result, never "not found". */
export async function lookupBreach(password) {
  try {
    const result = await checkPwnedPassword(password, fetchHibpRange);
    return { hibp: { status: result.status, count: result.count, checked_at: result.checked_at }, prefix: result.prefix, rangeSize: result.rangeSize };
  } catch (err) {
    return { hibp: { status: 'unavailable', count: 0, checked_at: new Date().toISOString() }, error: err };
  }
}

export function VaultProvider({ children }) {
  const [phase, setPhase] = useState('loading'); // loading | offline | setup | locked | unlocked
  const [authStatus, setAuthStatus] = useState(null);
  const [settings, setSettings] = useState(DEFAULT_SETTINGS);
  const [credentials, setCredentials] = useState([]);
  const [lockReason, setLockReason] = useState(null);
  const [bulkCheck, setBulkCheck] = useState(null); // { done, total } while "check all" runs
  const bulkCancel = useRef(false);

  const wipe = useCallback(() => {
    setSessionToken(null);
    setCredentials([]);
    clearRangeCache();
    bulkCancel.current = true;
    setBulkCheck(null);
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      const [status, loadedSettings] = await Promise.all([api.status(), api.getSettings()]);
      setAuthStatus(status);
      setSettings(loadedSettings);
      setPhase((current) => (!status.initialized ? 'setup' : current === 'unlocked' && status.unlocked ? 'unlocked' : 'locked'));
      return status;
    } catch (err) {
      setPhase('offline');
      return null;
    }
  }, []);

  useEffect(() => {
    refreshStatus();
  }, [refreshStatus]);

  const lock = useCallback(async (reason = null) => {
    try {
      await api.lock();
    } catch {
      /* the session is discarded locally either way */
    }
    wipe();
    setLockReason(reason);
    setPhase('locked');
    refreshStatus();
  }, [wipe, refreshStatus]);

  useEffect(() => {
    setSessionExpiredHandler(() => {
      wipe();
      setLockReason('Your session expired. Unlock to continue.');
      setPhase('locked');
    });
  }, [wipe]);

  const loadCredentials = useCallback(async () => {
    const data = await api.listCredentials();
    setCredentials(data.credentials);
  }, []);

  const startSession = useCallback(async (response) => {
    setSessionToken(response.token);
    setSettings(response.settings);
    setLockReason(null);
    await loadCredentials();
    setPhase('unlocked');
  }, [loadCredentials]);

  const setup = useCallback(async (pin) => startSession(await api.setup(pin)), [startSession]);
  const unlock = useCallback(async (pin) => startSession(await api.unlock(pin)), [startSession]);

  // ------------------------------------------------------------ analysis
  const valid = useMemo(() => credentials.filter((c) => !c.corrupt), [credentials]);
  const corrupt = useMemo(() => credentials.filter((c) => c.corrupt), [credentials]);
  const reuse = useMemo(() => analyzeReuse(valid), [valid]);
  const items = useMemo(
    () =>
      valid.map((credential) => ({
        credential,
        analysis: analyzePassword(credential.password, {
          username: credential.username,
          email: credential.email,
          website: credential.website,
          title: credential.title,
          hibp: credential.hibp,
          reuseCount: reuse.countById[credential.id] ?? 1,
        }),
      })),
    [valid, reuse],
  );
  const itemsById = useMemo(() => Object.fromEntries(items.map((i) => [i.credential.id, i])), [items]);
  const summary = useMemo(() => summarizeVault(items, reuse), [items, reuse]);

  // --------------------------------------------------------------- CRUD
  const replaceCredential = (updated) => setCredentials((list) => list.map((c) => (c.id === updated.id ? updated : c)));

  const createCredential = useCallback(async (payload) => {
    const { credential } = await api.createCredential(payload);
    setCredentials((list) => [...list, credential]);
    return credential;
  }, []);

  const updateCredential = useCallback(async (id, changes) => {
    const { credential } = await api.updateCredential(id, changes);
    replaceCredential(credential);
    return credential;
  }, []);

  const deleteCredential = useCallback(async (id) => {
    await api.deleteCredential(id);
    setCredentials((list) => list.filter((c) => c.id !== id));
  }, []);

  const recheckBreach = useCallback(async (credential) => {
    const result = await lookupBreach(credential.password);
    await updateCredential(credential.id, { hibp: result.hibp });
    return result;
  }, [updateCredential]);

  const checkAllBreaches = useCallback(async (list) => {
    bulkCancel.current = false;
    let failures = 0;
    setBulkCheck({ done: 0, total: list.length });
    for (let i = 0; i < list.length; i += 1) {
      if (bulkCancel.current) break;
      const result = await recheckBreach(list[i]);
      if (result.error) failures += 1;
      setBulkCheck({ done: i + 1, total: list.length });
    }
    setBulkCheck(null);
    return { failures, total: list.length };
  }, [recheckBreach]);

  const loadDemoData = useCallback(async () => {
    const strong = generatePassword({ length: 20, lowercase: true, uppercase: true, digits: true, symbols: true });
    const wifi = generatePassword({ length: 16, lowercase: true, uppercase: true, digits: true, symbols: false });
    const shared = 'Blue-Coffee-Mug-42';
    const note = 'Demo data for presentations — not a real account.';
    const demo = [
      { title: 'Demo · Weak example', website: 'weak.example.com', username: 'demo.weak', password: 'sunshine', category: 'passwords' },
      { title: 'Demo · Breached (high entropy)', website: 'breached.example.com', email: 'demo@example.com', password: 'Password123!', category: 'passwords' },
      { title: 'Demo · Reused — Shop', website: 'shop.example.com', username: 'demo.shopper', password: shared, category: 'passwords' },
      { title: 'Demo · Reused — Forum', website: 'forum.example.org', username: 'demo_poster', password: shared, category: 'passwords' },
      { title: 'Demo · Reused — News', website: 'news.example.net', email: 'demo@example.com', password: shared, category: 'other' },
      { title: 'Demo · Strong example', website: 'strong.example.com', username: 'demo.strong', password: strong, category: 'passwords', favorite: true },
      { title: 'Demo · Home Wi-Fi', website: '', username: 'DemoNetwork-5G', password: wifi, category: 'wifi' },
    ];
    const created = [];
    for (const entry of demo) created.push(await createCredential({ notes: note, ...entry }));
    return checkAllBreaches(created);
  }, [createCredential, checkAllBreaches]);

  // ------------------------------------------------------------ settings
  const updateSettings = useCallback(async (changes) => {
    const previous = settings;
    setSettings((s) => ({ ...s, ...changes }));
    try {
      setSettings(await api.updateSettings(changes));
    } catch (err) {
      setSettings(previous);
      throw err;
    }
  }, [settings]);

  const changePin = useCallback((currentPin, newPin) => api.changePin(currentPin, newPin), []);

  const resetVault = useCallback(async (pin) => {
    await api.resetVault(pin);
    wipe();
    await refreshStatus();
  }, [wipe, refreshStatus]);

  const importVault = useCallback(async (file, pin) => {
    const result = await api.importVault(file, pin);
    await loadCredentials();
    return result.imported;
  }, [loadCredentials]);

  const value = {
    phase, authStatus, settings, lockReason, bulkCheck,
    credentials: valid, corrupt, items, itemsById, reuse, summary,
    refreshStatus, setup, unlock, lock,
    createCredential, updateCredential, deleteCredential, recheckBreach, checkAllBreaches, loadDemoData,
    updateSettings, changePin, resetVault, importVault, exportVault: api.exportVault,
  };
  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault() {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error('useVault must be used inside VaultProvider');
  return ctx;
}

export function errorMessage(err) {
  if (err instanceof ApiError) return err.message;
  return 'Something went wrong. Please try again.';
}
