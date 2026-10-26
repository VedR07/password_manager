import { useState } from 'react';
import { errorMessage, useVault } from '../../state/VaultContext.jsx';
import { PIN_MAX, PIN_MIN } from '../auth/PinEntry.jsx';
import { Icon } from '../ui/Icon.jsx';
import { PageHeader } from '../ui/primitives.jsx';
import { useToast } from '../../state/ToastContext.jsx';

const digits = (v) => v.replace(/\D/g, '').slice(0, PIN_MAX);

export function SettingsPage() {
  const { changePin } = useVault();
  const toast = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (next.length < PIN_MIN) return setError(`The new PIN needs at least ${PIN_MIN} digits.`);
    if (next !== confirm) return setError('The new PINs do not match.');
    setBusy(true);
    setError(null);
    try {
      await changePin(current, next);
      setCurrent('');
      setNext('');
      setConfirm('');
      toast?.('PIN changed');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const field = (label, value, set, autoComplete) => (
    <label className="field">
      <span className="field-label">{label}</span>
      <input type="password" inputMode="numeric" autoComplete={autoComplete} value={value} maxLength={PIN_MAX} onChange={(e) => { set(digits(e.target.value)); setError(null); }} disabled={busy} />
    </label>
  );

  return (
    <div className="page">
      <PageHeader title="Settings" />
      <form onSubmit={submit}>
        <div className="section">
          <h2 className="section-title">Change PIN</h2>
          <div className="group form-group">
            {field('Current PIN', current, setCurrent, 'current-password')}
            {field('New PIN (4–12 digits)', next, setNext, 'new-password')}
            {field('Confirm new PIN', confirm, setConfirm, 'new-password')}
          </div>
        </div>
        <div role="alert">{error && <p className="text-danger"><Icon name="alert" size={15} /> {error}</p>}</div>
        <button type="submit" className="btn btn-primary" disabled={busy || current.length < PIN_MIN || next.length < PIN_MIN}>{busy ? 'Changing…' : 'Change PIN'}</button>
      </form>
    </div>
  );
}
