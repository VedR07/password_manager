import { useCallback, useEffect, useRef, useState } from 'react';
import { GENERATOR_LIMITS, generatePassword } from '../../security/generator.js';
import { Icon } from '../ui/Icon.jsx';
import { Toggle } from '../ui/primitives.jsx';

const OPTION_ROWS = [
  ['uppercase', 'Uppercase (A–Z)'],
  ['lowercase', 'Lowercase (a–z)'],
  ['digits', 'Numbers (0–9)'],
  ['symbols', 'Symbols (!@#…)'],
];

export const DEFAULT_GENERATOR_OPTIONS = { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true };

/** Generator controls + output. Generation uses crypto.getRandomValues (see security/generator.js). */
export function PasswordGenerator({ onGenerated, onUse, onCopy, password }) {
  const [options, setOptions] = useState(DEFAULT_GENERATOR_OPTIONS);
  const [error, setError] = useState(null);

  const regenerate = useCallback((opts) => {
    try {
      onGenerated(generatePassword(opts));
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }, [onGenerated]);

  // Generate once on mount when no password has been supplied yet.
  const hasInitialPassword = useRef(Boolean(password));
  useEffect(() => {
    if (hasInitialPassword.current) return;
    hasInitialPassword.current = true;
    regenerate(DEFAULT_GENERATOR_OPTIONS);
  }, [regenerate]);

  const update = (changes) => {
    const next = { ...options, ...changes };
    const anyClass = OPTION_ROWS.some(([key]) => next[key]);
    if (!anyClass) {
      setError('Select at least one character type.');
      return;
    }
    setOptions(next);
    regenerate(next);
  };

  return (
    <div className="generator">
      <div className="generated-output">
        <output className="generated-password" aria-live="polite" aria-label="Generated password">{password || '—'}</output>
        <div className="generated-actions">
          <button type="button" className="btn btn-secondary" onClick={() => regenerate(options)}><Icon name="refresh" size={16} /> Regenerate</button>
          {onCopy && <button type="button" className="btn btn-secondary" onClick={() => onCopy(password)} disabled={!password}><Icon name="copy" size={16} /> Copy</button>}
          {onUse && <button type="button" className="btn btn-primary" onClick={() => onUse(password)} disabled={!password}><Icon name="check" size={16} /> Use password</button>}
        </div>
      </div>
      {error && <p className="field-error" role="alert">{error}</p>}
      <div className="group">
        <label className="row slider-row">
          <span className="row-main"><span className="row-title">Length</span></span>
          <input
            type="range"
            min={GENERATOR_LIMITS.min}
            max={GENERATOR_LIMITS.max}
            value={options.length}
            onChange={(e) => update({ length: Number(e.target.value) })}
            aria-label="Password length"
          />
          <span className="row-value length-value">{options.length}</span>
        </label>
        {OPTION_ROWS.map(([key, label]) => (
          <div className="row" key={key}>
            <span className="row-main"><span className="row-title">{label}</span></span>
            <Toggle checked={options[key]} onChange={(v) => update({ [key]: v })} label={label} />
          </div>
        ))}
      </div>
    </div>
  );
}
