import { THRESHOLDS } from '../../security/strength.js';

const MAX_BITS = 128;
const BANDS = [
  { from: 0, to: THRESHOLDS.veryWeakBits, label: 'Very weak', tone: 'critical' },
  { from: THRESHOLDS.veryWeakBits, to: THRESHOLDS.weakBits, label: 'Weak', tone: 'serious' },
  { from: THRESHOLDS.weakBits, to: THRESHOLDS.fairBits, label: 'Fair', tone: 'warning' },
  { from: THRESHOLDS.fairBits, to: THRESHOLDS.veryStrongBits, label: 'Strong', tone: 'good' },
  { from: THRESHOLDS.veryStrongBits, to: MAX_BITS, label: 'Very strong', tone: 'good' },
];

/**
 * Entropy on a 0–128-bit scale with the classification thresholds marked.
 * Rendered as an accessible <meter>-style bar rather than a chart: it shows a
 * single value, and the thresholds must be exact.
 */
export function EntropyScale({ bits }) {
  const clamped = Math.min(bits, MAX_BITS);
  const band = BANDS.find((b) => clamped >= b.from && clamped < b.to) ?? BANDS[BANDS.length - 1];
  return (
    <div className="entropy-scale">
      <div
        className="entropy-track"
        role="meter"
        aria-valuemin={0}
        aria-valuemax={MAX_BITS}
        aria-valuenow={Number(bits.toFixed(1))}
        aria-valuetext={`${bits.toFixed(1)} bits, ${band.label} band`}
        aria-label="Entropy"
      >
        {BANDS.map((b) => (
          <span key={b.label} className={`entropy-band band-${b.tone}`} style={{ left: `${(b.from / MAX_BITS) * 100}%`, width: `${((b.to - b.from) / MAX_BITS) * 100}%` }} />
        ))}
        <span className="entropy-fill" style={{ width: `${(clamped / MAX_BITS) * 100}%` }} />
        <span className="entropy-marker" style={{ left: `${(clamped / MAX_BITS) * 100}%` }} />
      </div>
      <div className="entropy-ticks" aria-hidden="true">
        {[0, THRESHOLDS.veryWeakBits, THRESHOLDS.weakBits, THRESHOLDS.fairBits, THRESHOLDS.veryStrongBits, MAX_BITS].map((v) => (
          <span key={v} style={{ left: `${(v / MAX_BITS) * 100}%` }}>{v}{v === MAX_BITS ? '+' : ''}</span>
        ))}
      </div>
      <p className="entropy-band-label">Entropy band: <strong>{band.label}</strong> (thresholds in bits: {THRESHOLDS.veryWeakBits} / {THRESHOLDS.weakBits} / {THRESHOLDS.fairBits} / {THRESHOLDS.veryStrongBits})</p>
    </div>
  );
}
