import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { analyzePassword } from '../security/analyzePassword.js';
import { useSha1 } from './useSha1.js';
import { lookupBreach } from '../state/VaultContext.jsx';

const HIBP_DEBOUNCE_MS = 800;

/**
 * Live analysis for a password being typed. The maths runs synchronously on
 * every change (it is cheap); SHA-1 is computed locally; the HIBP lookup is
 * debounced so it runs once typing pauses, not on every keystroke.
 *
 * @param initialHibp  a stored result for `password` (e.g. when opening a saved credential)
 */
export function usePasswordAnalysis(password, context = {}, { initialHibp = null } = {}) {
  const { sha1, error: sha1Error } = useSha1(password);
  const [breach, setBreach] = useState(() => (initialHibp && initialHibp.status !== 'unchecked' ? { forPassword: password, hibp: initialHibp } : null));
  const [checkingFor, setCheckingFor] = useState(null);
  const inflight = useRef(new Map()); // password -> promise (memory only, cleared on completion)
  const latestPassword = useRef(password);
  latestPassword.current = password;

  const runCheck = useCallback(() => {
    const target = latestPassword.current;
    if (!target) return Promise.resolve(null);
    if (inflight.current.has(target)) return inflight.current.get(target);
    setCheckingFor(target);
    const promise = lookupBreach(target).then((result) => {
      inflight.current.delete(target);
      if (latestPassword.current === target) setBreach({ forPassword: target, ...result });
      setCheckingFor((current) => (current === target ? null : current));
      return result;
    });
    inflight.current.set(target, promise);
    return promise;
  }, []);

  useEffect(() => {
    if (!password || breach?.forPassword === password) return undefined;
    const timer = setTimeout(runCheck, HIBP_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [password, breach, runCheck]);

  // Never show a breach result that belongs to a different password.
  const current = breach?.forPassword === password ? breach : null;
  const checking = !current && checkingFor === password && Boolean(password);
  const hibp = current?.hibp ?? { status: checking ? 'checking' : 'unchecked', count: 0 };

  const { username, email, website, title, reuseCount, collisionSamples } = context;
  const analysis = useMemo(
    () => analyzePassword(password, {
      username, email, website, title, reuseCount, collisionSamples,
      hibp: hibp.status === 'checking' ? { status: 'unchecked', count: 0 } : hibp,
    }),
    [password, username, email, website, title, reuseCount, collisionSamples, hibp.status, hibp.count],
  );

  return {
    analysis,
    sha1,
    sha1Error,
    hibp,
    hibpError: current?.error ?? null,
    rangeSize: current?.rangeSize ?? null,
    checking,
    runCheck,
    /** Resolve the breach result for the current password (reuses an in-flight check). */
    ensureChecked: () => (current ? Promise.resolve(current) : runCheck()),
  };
}
