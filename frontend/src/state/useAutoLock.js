import { useEffect, useRef } from 'react';
import { api } from '../api/client.js';

const ACTIVITY_EVENTS = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'scroll'];
const PING_INTERVAL_MS = 20000;
// "Immediately" locks when the app is hidden; while visible it still locks after one idle minute.
const IMMEDIATE_IDLE_MS = 60000;

/**
 * Client-side auto-lock: locks after `autoLockSeconds` without user activity,
 * and when the page is hidden if `lockOnHide` (or "Immediately") is set.
 * While the user is active it pings the server so the server-side idle
 * timeout (defence in depth) does not expire an in-use session.
 */
export function useAutoLock({ enabled, autoLockSeconds, lockOnHide, onLock }) {
  const lastActivity = useRef(Date.now());
  const lastPing = useRef(Date.now());
  const onLockRef = useRef(onLock);
  onLockRef.current = onLock;

  useEffect(() => {
    if (!enabled) return undefined;
    lastActivity.current = Date.now();
    const idleMs = autoLockSeconds === 0 ? IMMEDIATE_IDLE_MS : autoLockSeconds * 1000;

    const markActive = () => {
      lastActivity.current = Date.now();
      if (Date.now() - lastPing.current > PING_INTERVAL_MS) {
        lastPing.current = Date.now();
        api.ping().catch(() => {});
      }
    };
    const onVisibility = () => {
      if (document.visibilityState === 'hidden' && (lockOnHide || autoLockSeconds === 0)) {
        onLockRef.current('The vault locked when the app was hidden.');
      } else if (document.visibilityState === 'visible' && Date.now() - lastActivity.current > idleMs) {
        onLockRef.current('The vault locked after a period of inactivity.');
      }
    };
    const timer = setInterval(() => {
      if (Date.now() - lastActivity.current > idleMs) onLockRef.current('The vault locked after a period of inactivity.');
    }, 1000);

    for (const event of ACTIVITY_EVENTS) window.addEventListener(event, markActive, { passive: true });
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      clearInterval(timer);
      for (const event of ACTIVITY_EVENTS) window.removeEventListener(event, markActive);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [enabled, autoLockSeconds, lockOnHide]);
}
