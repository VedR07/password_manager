import { useEffect, useState } from 'react';
import { errorMessage, useVault } from '../../state/VaultContext.jsx';
import { Icon } from '../ui/Icon.jsx';
import { PinEntry } from './PinEntry.jsx';

function formatWait(seconds) {
  const s = Math.ceil(seconds);
  return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60}s` : `${s}s`;
}

/** Vault lock screen with server-enforced attempt limiting and progressive lockout. */
export function LockScreen() {
  const { authStatus, unlock, lockReason, refreshStatus } = useVault();
  const [pin, setPin] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [lockoutUntil, setLockoutUntil] = useState(null);
  const [now, setNow] = useState(Date.now());
  const [remaining, setRemaining] = useState(authStatus?.remaining_attempts ?? null);

  useEffect(() => {
    if (authStatus?.lockout_seconds > 0) setLockoutUntil(Date.now() + authStatus.lockout_seconds * 1000);
    if (authStatus) setRemaining(authStatus.remaining_attempts);
  }, [authStatus]);

  useEffect(() => {
    if (!lockoutUntil) return undefined;
    const timer = setInterval(() => {
      setNow(Date.now());
      if (Date.now() >= lockoutUntil) {
        setLockoutUntil(null);
        setError(null);
        refreshStatus();
      }
    }, 250);
    return () => clearInterval(timer);
  }, [lockoutUntil, refreshStatus]);

  const lockedOut = lockoutUntil && now < lockoutUntil;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await unlock(pin);
    } catch (err) {
      setPin('');
      const body = err.body ?? {};
      if (err.code === 'invalid_pin') {
        setRemaining(body.remaining_attempts);
        if (body.lockout_seconds > 0) {
          setLockoutUntil(Date.now() + body.lockout_seconds * 1000);
          setError('Too many incorrect attempts.');
        } else {
          setError(`Incorrect PIN. ${body.remaining_attempts} attempt${body.remaining_attempts === 1 ? '' : 's'} remaining before a lockout.`);
        }
      } else if (err.code === 'locked_out') {
        setLockoutUntil(Date.now() + (body.retry_after ?? 30) * 1000);
        setError('Too many incorrect attempts.');
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="auth-screen">
      <div className="auth-card">
        <div className="vault-icon" aria-hidden="true"><Icon name="lock" size={34} /></div>
        <h1>Secure Password Vault</h1>
        <p className="auth-subtitle">{lockReason ?? 'Enter your PIN to unlock your passwords.'}</p>
        <PinEntry value={pin} onChange={setPin} onSubmit={submit} disabled={Boolean(lockedOut) || busy} busy={busy} error={error} />
        <div id="pin-feedback" className="pin-feedback" role="alert" aria-live="assertive">
          {lockedOut ? (
            <p className="text-danger"><Icon name="alert" size={15} /> Too many incorrect attempts. Try again in <strong>{formatWait((lockoutUntil - now) / 1000)}</strong>.</p>
          ) : error ? (
            <p className="text-danger"><Icon name="alert" size={15} /> {error}</p>
          ) : remaining !== null && authStatus && remaining < authStatus.max_attempts ? (
            <p className="muted">{remaining} attempt{remaining === 1 ? '' : 's'} remaining before a lockout.</p>
          ) : null}
        </div>
        <p className="auth-footnote">
          <Icon name="shield" size={14} /> Your PIN is never stored. It derives the encryption key with PBKDF2-HMAC-SHA256; after {authStatus?.max_attempts ?? 5} wrong attempts the vault locks with a delay that doubles on each further failure.
        </p>
      </div>
    </main>
  );
}
