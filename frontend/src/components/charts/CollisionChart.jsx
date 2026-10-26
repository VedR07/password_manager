import { Line } from 'react-chartjs-2';
import { collisionProbability, formatProbability, superscript } from '../../security/math.js';
import { axis, baseOptions, useChartTheme } from './chartTheme.js';

/**
 * P(collision) against the number of samples n (log scale on x). The curve
 * rises from ~0 to ~1 around n ≈ √N — the birthday bound.
 */
export function CollisionChart({ log10N, n }) {
  const t = useChartTheme();
  const xMax = Math.max(2, Math.ceil(log10N / 2 + 1.5));
  const steps = 120;
  const points = [];
  for (let i = 0; i <= steps; i += 1) {
    const x = (xMax * i) / steps;
    points.push({ x, y: collisionProbability(10 ** x, log10N).probability });
  }
  const selectedX = Math.log10(Math.max(n, 1));
  const selected = collisionProbability(n, log10N);

  const options = baseOptions(t);
  options.interaction = { mode: 'nearest', axis: 'x', intersect: false };
  options.scales = {
    x: axis(t, {
      type: 'linear', min: 0, max: xMax,
      title: { display: true, text: 'samples n (log scale)', color: t.muted, font: { size: 11 } },
      ticks: { color: t.muted, font: { size: 11 }, maxTicksLimit: 7, callback: (v) => (Number.isInteger(v) ? `10${superscript(v)}` : '') },
    }),
    y: axis(t, {
      min: 0, max: 1,
      title: { display: true, text: 'P(collision)', color: t.muted, font: { size: 11 } },
      ticks: { color: t.muted, font: { size: 11 }, callback: (v) => `${Math.round(v * 100)}%` },
    }),
  };
  options.plugins.tooltip.callbacks = {
    title: (items) => `n ≈ 10${superscript(items[0].parsed.x.toFixed(1))}`,
    label: (ctx) => `P ≈ ${formatProbability(collisionProbability(10 ** ctx.parsed.x, log10N))}`,
  };

  return (
    <div className="chart-box" style={{ height: 220 }}>
      <Line
        role="img"
        aria-label={`Collision probability curve. At the selected n, P is ${formatProbability(selected)}.`}
        options={options}
        data={{
          datasets: [
            {
              data: points,
              borderColor: t.accent,
              backgroundColor: t.accentSoft,
              fill: 'origin',
              borderWidth: 2,
              pointRadius: 0,
              pointHitRadius: 8,
              tension: 0,
            },
            {
              data: [{ x: Math.min(selectedX, xMax), y: selected.probability }],
              borderColor: t.surface,
              backgroundColor: t.text,
              pointRadius: 6,
              pointBorderWidth: 2,
              showLine: false,
            },
          ],
        }}
      />
    </div>
  );
}
