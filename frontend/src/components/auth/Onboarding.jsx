import { useState } from 'react';
import { formatBigInt, keyspace } from '../../security/math.js';
import { errorMessage, useVault } from '../../state/VaultContext.jsx';
import { Icon } from '../ui/Icon.jsx';
import { PIN_MIN, PinEntry } from './PinEntry.jsx';

const FEATURES = [
  ['lock', 'Encrypted vault', 'Every credential is encrypted with AES-256-GCM using a key derived from your PIN. Nothing is stored in plaintext.'],
  ['sigma', 'Local analysis', 'Keyspace, entropy and collision probability are calculated on this device as you type.'],
  ['shield', 'Private breach checks', 'Have I Been Pwned is queried with only the first 5 characters of a SHA-1 hash (k-anonymity).'],
  ['refresh', 'Auto-lock', 'The vault locks itself after inactivity, and limits PIN attempts.'],
];

/** First run: welcome → create PIN → confirm PIN → vault. */
export function Onboarding() {
  const { setup } = useVault();
  const [step, setStep] = useState('welcome');
  const [pin, setPin] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const create = async () => {
    if (confirm !== pin) {
      setError('The PINs do not match. Try again.');
      setConfirm('');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await setup(pin);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  if (step === 'welcome') {
    return (
      <main className="auth-screen">
        <div className="auth-card onboarding">
          <div className="vault-icon" aria-hidden="true"><Icon name="key" size={34} /></div>
          <h1>Welcome to Secure Password Vault</h1>
          <p className="auth-subtitle">Your credentials stay protected while every password is analyzed using mathematics and real-world breach data.</p>
          <ul className="feature-list">
            {FEATURES.map(([icon, title, text]) => (
              <li key={title}>
                <span className="feature-icon"><Icon name={icon} size={20} /></span>
                <span><strong>{title}</strong><span>{text}</span></span>
              </li>
            ))}
          </ul>
          <button type="button" className="btn btn-primary btn-large full" onClick={() => setStep('create')}>Create PIN</button>
        </div>
      </main>
    );
  }

  const L = pin.length;
  const creating = step === 'create';
  return (
    <main className="auth-screen">
      <div className="auth-card">
        <div className="vault-icon" aria-hidden="true"><Icon name="lock" size={34} /></div>
        <h1>{creating ? 'Create a PIN' : 'Confirm your PIN'}</h1>
        <p className="auth-subtitle">{creating ? 'Choose 4–12 digits. 6 or more is recommended.' : 'Enter the same PIN again.'}</p>
        {creating ? (
          <PinEntry
            key="create"
            value={pin}
            onChange={(v) => {
              setPin(v);
              setError(null);
            }}
            onSubmit={() => setStep('confirm')}
            submitLabel="Continue"
            label="New PIN"
          />
        ) : (
          <PinEntry key="confirm" value={confirm} onChange={setConfirm} onSubmit={create} submitLabel="Create encrypted vault" label="Confirm PIN" busy={busy} disabled={busy} error={error} />
        )}
        <div id="pin-feedback" className="pin-feedback" role="alert">
          {error && <p className="text-danger"><Icon name="alert" size={15} /> {error}</p>}
          {busy && <p className="muted">Deriving your key with PBKDF2-HMAC-SHA256 and creating the encrypted vault…</p>}
        </div>
        {creating && L >= PIN_MIN && (
          <p className="auth-footnote">
            <Icon name="sigma" size={14} /> PIN keyspace: 10<sup>{L}</sup> = {formatBigInt(keyspace(10, L))} possible PINs ({(L * Math.log2(10)).toFixed(1)} bits). A small keyspace like this is protected by the slow key derivation and the attempt limit, not by its size.
          </p>
        )}
        {!creating && <button type="button" className="btn btn-plain" onClick={() => { setStep('create'); setConfirm(''); setError(null); }} disabled={busy}>Back</button>}
      </div>
    </main>
  );
}
