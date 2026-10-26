import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { useEffect, useRef } from 'react';
import { clearClipboardNow } from '../hooks/useClipboard.js';
import { useAutoLock } from '../state/useAutoLock.js';
import { useVault } from '../state/VaultContext.jsx';
import { ErrorBoundary } from './ui/ErrorBoundary.jsx';
import { Icon } from './ui/Icon.jsx';

const TABS = [
  { to: '/', label: 'Passwords', icon: 'key', end: true, match: (p) => p === '/' || p.startsWith('/list') || p.startsWith('/item') },
  { to: '/security', label: 'Security', icon: 'shield' },
  { to: '/settings', label: 'Settings', icon: 'gear' },
];

export function AppShell() {
  const { settings, lock, summary } = useVault();
  const { pathname } = useLocation();
  const mainRef = useRef(null);

  const lockVault = (reason) => {
    clearClipboardNow();
    lock(reason);
  };

  useAutoLock({
    enabled: true,
    autoLockSeconds: settings.auto_lock_seconds,
    lockOnHide: settings.lock_on_hide,
    onLock: lockVault,
  });

  // Move focus to the page on navigation so screen-reader and keyboard users start at the top.
  useEffect(() => {
    window.scrollTo(0, 0);
    mainRef.current?.focus({ preventScroll: true });
  }, [pathname]);

  return (
    <div className="app-shell">
      <a href="#main" className="skip-link">Skip to content</a>
      <nav className="app-nav" aria-label="Main">
        <div className="nav-brand" aria-hidden="true"><Icon name="lock" size={20} /> Secure Password Vault</div>
        <ul>
          {TABS.map((tab) => {
            const active = tab.match ? tab.match(pathname) : pathname.startsWith(tab.to);
            return (
              <li key={tab.to}>
                <NavLink to={tab.to} end={tab.end} className={active ? 'active' : ''} aria-current={active ? 'page' : undefined}>
                  <span className="nav-icon">
                    <Icon name={tab.icon} size={22} />
                    {tab.to === '/security' && summary.attention > 0 && <span className="nav-dot" aria-label={`${summary.attention} need attention`}>{summary.attention}</span>}
                  </span>
                  <span className="nav-label">{tab.label}</span>
                </NavLink>
              </li>
            );
          })}
        </ul>
        <button type="button" className="nav-lock" onClick={() => lockVault('Vault locked.')}>
          <Icon name="lock" size={18} /> <span>Lock</span>
        </button>
      </nav>
      <main id="main" className="app-main" ref={mainRef} tabIndex={-1}>
        <ErrorBoundary resetKey={pathname}>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  );
}
