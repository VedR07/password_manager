import { useEffect, useState } from 'react';
import { sha1Hex } from '../security/sha1.js';

/** Local SHA-1 of `text` (Web Crypto). Returns { sha1, error }. */
export function useSha1(text) {
  const [state, setState] = useState({ sha1: null, error: null });
  useEffect(() => {
    let cancelled = false;
    setState({ sha1: null, error: null });
    if (!text) return undefined;
    sha1Hex(text).then(
      (sha1) => !cancelled && setState({ sha1, error: null }),
      (err) => !cancelled && setState({ sha1: null, error: err.message }),
    );
    return () => {
      cancelled = true;
    };
  }, [text]);
  return state;
}
