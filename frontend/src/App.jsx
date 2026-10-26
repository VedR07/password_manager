import { useEffect } from 'react';
import { HashRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell.jsx';
import { LockScreen } from './components/auth/LockScreen.jsx';
import { Onboarding } from './components/auth/Onboarding.jsx';
import { PasswordDetail } from './components/passwords/PasswordDetail.jsx';
import { PasswordList } from './components/passwords/PasswordList.jsx';
import { PasswordsHome } from './components/passwords/PasswordsHome.jsx';
import { SecurityDashboard } from './components/security/SecurityDashboard.jsx';
import { SettingsPage } from './components/settings/SettingsPage.jsx';
import { ErrorBoundary } from './components/ui/ErrorBoundary.jsx';
import { ErrorState, LoadingState } from './components/ui/primitives.jsx';
import { ToastProvider } from './state/ToastContext.jsx';
import { useVault, VaultProvider } from './state/VaultContext.jsx';

export const THEME_CACHE_KEY = 'spv-theme';

export function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
}

function Gate() {
  const { phase, settings, refreshStatus } = useVault();

  useEffect(() => {
    applyTheme(settings.theme);
    try {
      localStorage.setItem(THEME_CACHE_KEY, settings.theme);
    } catch {
      /* storage unavailable: the theme still applies for this session */
    }
  }, [settings.theme]);

  if (phase === 'loading') return <main className="auth-screen"><LoadingState label="Opening vault…" /></main>;
  if (phase === 'offline') {
    return (
      <main className="auth-screen">
        <ErrorState title="Vault service unavailable" onRetry={refreshStatus}>
          The local vault service is not responding. Start the backend (<code>python app.py</code> in the backend folder) and try again.
        </ErrorState>
      </main>
    );
  }
  if (phase === 'setup') return <Onboarding />;
  if (phase === 'locked') return <LockScreen />;

  return (
    <HashRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<PasswordsHome />} />
          <Route path="list/:filter" element={<PasswordList />} />
          <Route path="item/:id" element={<PasswordDetail />} />
          <Route path="security" element={<SecurityDashboard />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </HashRouter>
  );
}

export function App() {
  return (
    <ToastProvider>
      <VaultProvider>
        <ErrorBoundary>
          <Gate />
        </ErrorBoundary>
      </VaultProvider>
    </ToastProvider>
  );
}
