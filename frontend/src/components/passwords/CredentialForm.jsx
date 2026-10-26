import { useMemo, useState } from 'react';
import { usePasswordAnalysis } from '../../hooks/usePasswordAnalysis.js';
import { useClipboard } from '../../hooks/useClipboard.js';
import { normalizeWebsiteUrl } from '../../security/url.js';
import { errorMessage, useVault } from '../../state/VaultContext.jsx';
import { useToast } from '../../state/ToastContext.jsx';
import { PasswordAnalysisPanel } from '../analysis/PasswordAnalysisPanel.jsx';
import { PasswordGenerator } from '../generator/PasswordGenerator.jsx';
import { Icon } from '../ui/Icon.jsx';
import { Sheet, Spinner, Toggle } from '../ui/primitives.jsx';

export const CATEGORY_OPTIONS = [
  { value: 'passwords', label: 'Passwords' },
  { value: 'wifi', label: 'Wi-Fi' },
  { value: 'security', label: 'Security' },
  { value: 'other', label: 'Other' },
];

const EMPTY = { title: '', website: '', username: '', email: '', password: '', notes: '', category: 'passwords', favorite: false };

/**
 * Add / Edit credential sheet. The password is analysed locally as it is
 * typed; on save the (debounced) HIBP result for the exact password being
 * saved is stored with it, so no stale breach data is ever kept.
 */
export function CredentialForm({ credential, initialPassword, onClose, onSaved }) {
  const { credentials, createCredential, updateCredential } = useVault();
  const copy = useClipboard();
  const toast = useToast();
  const editing = Boolean(credential);
  const [form, setForm] = useState(() => (editing
    ? { ...EMPTY, ...Object.fromEntries(Object.keys(EMPTY).map((k) => [k, credential[k] ?? EMPTY[k]])) }
    : { ...EMPTY, password: initialPassword ?? '' }));
  const [showPassword, setShowPassword] = useState(!editing);
  const [showGenerator, setShowGenerator] = useState(false);
  const [showFullAnalysis, setShowFullAnalysis] = useState(false);
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(null); // null | 'checking' | 'saving'
  const [saveError, setSaveError] = useState(null);

  const set = (field) => (e) => setForm((f) => ({ ...f, [field]: e?.target ? (e.target.type === 'checkbox' ? e.target.checked : e.target.value) : e }));

  // Reuse is computed locally against the other decrypted credentials in memory.
  const sharedWith = useMemo(
    () => (form.password ? credentials.filter((c) => c.password === form.password && c.id !== credential?.id) : []),
    [credentials, form.password, credential],
  );
  const passwordUnchanged = editing && form.password === credential.password;
  const result = usePasswordAnalysis(
    form.password,
    { username: form.username, email: form.email, website: form.website, title: form.title, reuseCount: sharedWith.length + 1 },
    { initialHibp: editing ? credential.hibp : null },
  );

  const validate = () => {
    const next = {};
    if (!form.title.trim() && !form.website.trim()) next.title = 'Enter a name or a website.';
    if (form.website.trim() && !normalizeWebsiteUrl(form.website)) next.website = 'Enter a valid website, e.g. example.com';
    if (!form.password) next.password = 'Enter or generate a password.';
    if (form.email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email.trim())) next.email = 'Enter a valid email address.';
    setErrors(next);
    return Object.keys(next).length === 0;
  };

  const save = async (e) => {
    e.preventDefault();
    setSaveError(null);
    if (!validate()) return;
    try {
      let hibp;
      if (passwordUnchanged && credential.hibp?.status !== 'unchecked' && result.hibp.status === credential.hibp?.status) {
        hibp = credential.hibp;
      } else {
        setSaving('checking');
        hibp = (await result.ensureChecked()).hibp;
      }
      setSaving('saving');
      const payload = { ...form, title: form.title.trim(), website: form.website.trim(), hibp };
      const saved = editing ? await updateCredential(credential.id, payload) : await createCredential(payload);
      toast(editing ? 'Changes saved' : 'Password saved');
      onSaved?.(saved);
    } catch (err) {
      setSaveError(errorMessage(err));
      setSaving(null);
    }
  };

  const isWifi = form.category === 'wifi';
  return (
    <Sheet
      title={editing ? 'Edit Password' : 'New Password'}
      onClose={saving ? () => {} : onClose}
      wide
      footer={(
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={Boolean(saving)}>Cancel</button>
          <button type="submit" form="credential-form" className="btn btn-primary" disabled={Boolean(saving)}>
            {saving ? <><Spinner label={saving === 'checking' ? 'Checking breach data' : 'Saving'} /> {saving === 'checking' ? 'Checking breaches…' : 'Saving…'}</> : 'Save'}
          </button>
        </>
      )}
    >
      <div className="form-layout">
        <form id="credential-form" className="credential-form" onSubmit={save} noValidate>
          <div className="group form-group">
            <Field label={isWifi ? 'Network name' : 'Title'} error={errors.title}>
              <input value={form.title} onChange={set('title')} placeholder={isWifi ? 'Home Wi-Fi' : 'e.g. GitHub'} autoComplete="off" maxLength={200} autoFocus={!editing} />
            </Field>
            <Field label="Website" error={errors.website}>
              <input value={form.website} onChange={set('website')} placeholder={isWifi ? 'Optional' : 'example.com'} autoComplete="off" inputMode="url" maxLength={2048} />
            </Field>
            <Field label={isWifi ? 'SSID' : 'Username'}>
              <input value={form.username} onChange={set('username')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={320} />
            </Field>
            <Field label="Email" error={errors.email}>
              <input type="email" value={form.email} onChange={set('email')} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={320} />
            </Field>
            <Field label="Password" error={errors.password}>
              <div className="password-input">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={form.password}
                  onChange={set('password')}
                  autoComplete="new-password"
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={1024}
                  className="mono"
                />
                <button type="button" className="icon-btn" onClick={() => setShowPassword((s) => !s)} aria-label={showPassword ? 'Hide password' : 'Show password'} aria-pressed={showPassword}>
                  <Icon name={showPassword ? 'eyeOff' : 'eye'} size={18} />
                </button>
                <button type="button" className="icon-btn" onClick={() => copy(form.password, 'Password', { secret: true })} disabled={!form.password} aria-label="Copy password">
                  <Icon name="copy" size={18} />
                </button>
              </div>
            </Field>
          </div>
          <button type="button" className="btn btn-tinted full" onClick={() => setShowGenerator((s) => !s)} aria-expanded={showGenerator}>
            <Icon name="dice" size={17} /> {showGenerator ? 'Hide password generator' : 'Generate a strong password'}
          </button>
          {showGenerator && (
            <PasswordGenerator
              password={form.password}
              onGenerated={(pw) => {
                setForm((f) => ({ ...f, password: pw }));
                setShowPassword(true);
              }}
              onCopy={(pw) => copy(pw, 'Password', { secret: true })}
            />
          )}
          <div className="group form-group">
            <Field label="Category">
              <select value={form.category} onChange={set('category')}>
                {CATEGORY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
            </Field>
            <div className="field field-inline">
              <span className="field-label" id="favorite-label">Favorite</span>
              <Toggle checked={form.favorite} onChange={set('favorite')} label="Favorite" />
            </div>
            <Field label="Notes">
              <textarea value={form.notes} onChange={set('notes')} rows={3} maxLength={10000} placeholder="Encrypted like everything else" />
            </Field>
          </div>
          {saveError && <p className="field-error" role="alert">{saveError}</p>}
        </form>
        <div className="form-analysis">
          <h3 className="analysis-heading">Live security analysis</h3>
          <PasswordAnalysisPanel result={result} sharedWith={sharedWith} detailed={showFullAnalysis} />
          {form.password && (
            <button type="button" className="btn btn-secondary full" onClick={() => setShowFullAnalysis((s) => !s)} aria-expanded={showFullAnalysis}>
              <Icon name="sigma" size={16} /> {showFullAnalysis ? 'Hide' : 'Show'} keyspace, collision and hash analysis
            </button>
          )}
        </div>
      </div>
    </Sheet>
  );
}

function Field({ label, error, children }) {
  return (
    <label className={`field ${error ? 'has-error' : ''}`}>
      <span className="field-label">{label}</span>
      {children}
      {error && <span className="field-error" role="alert">{error}</span>}
    </label>
  );
}
