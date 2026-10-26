/** Small reusable building blocks for the grouped-list, card-based UI. */

import { useEffect, useId, useRef } from 'react';
import { Link } from 'react-router-dom';
import { Icon } from './Icon.jsx';

export function Spinner({ label = 'Loading', size = 18 }) {
  return <span className="spinner" style={{ width: size, height: size }} role="status" aria-label={label} />;
}

export function LoadingState({ label = 'Loading…' }) {
  return (
    <div className="state-block" role="status" aria-live="polite">
      <Spinner size={26} label={label} />
      <p>{label}</p>
    </div>
  );
}

export function EmptyState({ icon = 'key', title, children, action }) {
  return (
    <div className="state-block">
      <div className="state-icon"><Icon name={icon} size={30} /></div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ title = 'Something went wrong', children, onRetry }) {
  return (
    <div className="state-block state-error" role="alert">
      <div className="state-icon"><Icon name="alert" size={30} /></div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {onRetry && <button type="button" className="btn btn-primary" onClick={onRetry}>Try again</button>}
    </div>
  );
}

export function PageHeader({ title, back, actions, subtitle }) {
  return (
    <header className="page-header">
      <div className="page-header-bar">
        {back ? (
          <Link to={back.to} className="back-link"><Icon name="chevronLeft" size={22} />{back.label}</Link>
        ) : <span />}
        <div className="page-header-actions">{actions}</div>
      </div>
      <h1 className="large-title">{title}</h1>
      {subtitle && <p className="page-subtitle">{subtitle}</p>}
    </header>
  );
}

export function Section({ title, footer, children, className = '' }) {
  return (
    <section className={`section ${className}`}>
      {title && <h2 className="section-title">{title}</h2>}
      <div className="group">{children}</div>
      {footer && <p className="section-footer">{footer}</p>}
    </section>
  );
}

/** A grouped-list row. Renders as a link, button or static row. */
export function Row({ icon, iconTone, title, detail, value, to, onClick, chevron, children, danger, disabled, ariaLabel }) {
  const content = (
    <>
      {icon && <span className={`row-icon tone-${iconTone ?? 'accent'}`}><Icon name={icon} size={17} /></span>}
      <span className="row-main">
        <span className={`row-title ${danger ? 'text-danger' : ''}`}>{title}</span>
        {detail && <span className="row-detail">{detail}</span>}
      </span>
      {value !== undefined && <span className="row-value">{value}</span>}
      {children}
      {(chevron ?? Boolean(to)) && <Icon name="chevronRight" size={16} className="row-chevron" />}
    </>
  );
  if (to) return <Link className="row row-action" to={to} aria-label={ariaLabel}>{content}</Link>;
  if (onClick) return <button type="button" className="row row-action" onClick={onClick} disabled={disabled} aria-label={ariaLabel}>{content}</button>;
  return <div className="row">{content}</div>;
}

export function Toggle({ checked, onChange, label, disabled }) {
  return (
    <label className="toggle">
      <input type="checkbox" role="switch" checked={checked} onChange={(e) => onChange(e.target.checked)} disabled={disabled} aria-label={label} />
      <span className="toggle-track" aria-hidden="true"><span className="toggle-thumb" /></span>
    </label>
  );
}

export function Segmented({ options, value, onChange, label }) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          className={value === o.value ? 'active' : ''}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

const TONE_ICON = { good: 'shieldCheck', warning: 'alert', danger: 'alert', critical: 'alert', neutral: 'info', info: 'info' };

/** Status never relies on colour alone: every badge carries an icon and text. */
export function Badge({ tone = 'neutral', children, icon }) {
  return (
    <span className={`badge badge-${tone}`}>
      <Icon name={icon ?? TONE_ICON[tone]} size={13} />
      {children}
    </span>
  );
}

/** Generated site icon — a letter tile coloured from the name. No favicons are fetched (privacy). */
export function SiteIcon({ name, category, size = 40 }) {
  const text = (name || '?').replace(/^demo\s*·\s*/i, '').trim();
  let hash = 0;
  for (const ch of text) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  const hue = hash % 360;
  const icon = category === 'wifi' ? 'wifi' : null;
  return (
    <span
      className="site-icon"
      style={{ width: size, height: size, fontSize: size * 0.44, '--site-hue': hue }}
      aria-hidden="true"
    >
      {icon ? <Icon name={icon} size={size * 0.5} /> : text.charAt(0).toUpperCase()}
    </span>
  );
}

/** Modal sheet with focus management: focuses the first field, traps Tab, closes on Escape, restores focus. */
export function Sheet({ title, onClose, children, footer, wide }) {
  const ref = useRef(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  useEffect(() => {
    const previous = document.activeElement;
    const node = ref.current;
    const focusables = () => [...node.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')].filter((el) => !el.disabled);
    (node.querySelector('[autofocus]') ?? focusables()[0])?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onCloseRef.current();
      } else if (e.key === 'Tab') {
        const items = focusables();
        if (!items.length) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    node.addEventListener('keydown', onKey);
    document.body.classList.add('sheet-open');
    return () => {
      node.removeEventListener('keydown', onKey);
      document.body.classList.remove('sheet-open');
      previous?.focus?.();
    };
  }, []);

  return (
    <div className="sheet-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className={`sheet ${wide ? 'sheet-wide' : ''}`} role="dialog" aria-modal="true" aria-labelledby={titleId} ref={ref}>
        <div className="sheet-header">
          <h2 id={titleId}>{title}</h2>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
        </div>
        <div className="sheet-body">{children}</div>
        {footer && <div className="sheet-footer">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmDialog({ title, message, confirmLabel = 'Delete', onConfirm, onCancel, busy, danger = true, children }) {
  return (
    <Sheet
      title={title}
      onClose={busy ? () => {} : onCancel}
      footer={(
        <>
          <button type="button" className="btn btn-secondary" onClick={onCancel} disabled={busy}>Cancel</button>
          <button type="button" className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} onClick={onConfirm} disabled={busy}>
            {busy ? <Spinner label="Working" /> : confirmLabel}
          </button>
        </>
      )}
    >
      <p className="confirm-message">{message}</p>
      {children}
    </Sheet>
  );
}

/** Expandable panel (native <details> for built-in keyboard and screen-reader support). */
export function Disclosure({ summary, children, defaultOpen = false, icon = 'info' }) {
  return (
    <details className="disclosure" open={defaultOpen}>
      <summary><Icon name={icon} size={16} /><span>{summary}</span><Icon name="chevronDown" size={16} className="disclosure-chevron" /></summary>
      <div className="disclosure-body">{children}</div>
    </details>
  );
}

export function PinDots({ length, filled, error }) {
  return (
    <div className={`pin-dots ${error ? 'shake' : ''}`} aria-hidden="true">
      {Array.from({ length }, (_, i) => <span key={i} className={i < filled ? 'filled' : ''} />)}
    </div>
  );
}
