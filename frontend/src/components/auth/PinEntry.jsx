import { useEffect, useRef } from 'react';
import { Icon } from '../ui/Icon.jsx';
import { PinDots } from '../ui/primitives.jsx';

export const PIN_MIN = 4;
export const PIN_MAX = 12;

/**
 * PIN field: a real numeric input (keyboard, screen readers, password
 * managers) plus an on-screen keypad for touch. Digits only, 4–12 long.
 */
export function PinEntry({ value, onChange, onSubmit, disabled, error, label = 'PIN', submitLabel = 'Unlock', busy }) {
  const inputRef = useRef(null);
  useEffect(() => {
    if (!disabled) inputRef.current?.focus();
  }, [disabled]);

  const press = (digit) => {
    if (value.length < PIN_MAX) onChange(value + digit);
    inputRef.current?.focus();
  };

  return (
    <form
      className="pin-entry"
      onSubmit={(e) => {
        e.preventDefault();
        if (value.length >= PIN_MIN && !disabled) onSubmit();
      }}
    >
      <label className="visually-hidden" htmlFor="pin-input">{label}</label>
      <input
        id="pin-input"
        ref={inputRef}
        className="pin-input"
        type="password"
        inputMode="numeric"
        autoComplete="off"
        pattern="[0-9]*"
        maxLength={PIN_MAX}
        value={value}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value.replace(/\D/g, '').slice(0, PIN_MAX))}
        aria-invalid={Boolean(error)}
        aria-describedby="pin-feedback"
      />
      <PinDots length={Math.max(6, value.length)} filled={value.length} error={Boolean(error)} />
      <div className="keypad" aria-hidden="true">
        {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((d) => (
          <button key={d} type="button" tabIndex={-1} disabled={disabled} onClick={() => press(d)}>{d}</button>
        ))}
        <button type="button" tabIndex={-1} disabled={disabled || !value} onClick={() => onChange('')} className="keypad-text">Clear</button>
        <button type="button" tabIndex={-1} disabled={disabled} onClick={() => press('0')}>0</button>
        <button type="button" tabIndex={-1} disabled={disabled || !value} onClick={() => onChange(value.slice(0, -1))} className="keypad-text" aria-label="Delete digit">
          <Icon name="chevronLeft" size={22} />
        </button>
      </div>
      <button type="submit" className="btn btn-primary btn-large full" disabled={disabled || value.length < PIN_MIN || busy}>
        {busy ? <span className="spinner" role="status" aria-label="Working" /> : submitLabel}
      </button>
    </form>
  );
}
