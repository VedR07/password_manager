import { Bar } from 'react-chartjs-2';
import { THRESHOLDS } from '../../security/strength.js';
import { axis, baseOptions, LEVEL_COLORS, useChartTheme } from './chartTheme.js';

const LEVEL_ROWS = [
  ['critical', 'Critical'],
  ['high_risk', 'High risk'],
  ['moderate', 'Moderate'],
  ['strong', 'Strong'],
  ['very_strong', 'Very strong'],
];

/** How many saved credentials fall into each overall level. Each bar is labelled; colour is secondary. */
export function LevelBreakdownChart({ byLevel }) {
  const t = useChartTheme();
  const options = baseOptions(t);
  options.indexAxis = 'y';
  options.scales = {
    x: axis(t, { beginAtZero: true, ticks: { color: t.muted, precision: 0, font: { size: 11 } } }),
    y: axis(t, { grid: { display: false }, ticks: { color: t.textSecondary, font: { size: 12 } } }),
  };
  options.plugins.tooltip.callbacks = { label: (ctx) => `${ctx.parsed.x} credential${ctx.parsed.x === 1 ? '' : 's'}` };
  return (
    <div className="chart-box" style={{ height: 200 }}>
      <Bar
        role="img"
        aria-label={`Credentials by security level: ${LEVEL_ROWS.map(([k, l]) => `${l} ${byLevel[k]}`).join(', ')}.`}
        options={options}
        data={{
          labels: LEVEL_ROWS.map(([key, label]) => `${label} (${byLevel[key]})`),
          datasets: [{
            data: LEVEL_ROWS.map(([key]) => byLevel[key]),
            backgroundColor: LEVEL_ROWS.map(([key]) => LEVEL_COLORS[key]),
            borderRadius: 4,
            borderSkipped: 'start',
            barThickness: 16,
          }],
        }}
      />
    </div>
  );
}

/** Draws the entropy classification thresholds as hairlines behind the bars. */
const thresholdLines = {
  id: 'entropyThresholds',
  beforeDatasetsDraw(chart, _args, opts) {
    const { ctx, chartArea, scales } = chart;
    ctx.save();
    ctx.strokeStyle = opts.color;
    ctx.setLineDash([3, 3]);
    ctx.fillStyle = opts.color;
    ctx.font = '10px system-ui, sans-serif';
    for (const v of [THRESHOLDS.weakBits, THRESHOLDS.fairBits, THRESHOLDS.veryStrongBits]) {
      const x = scales.x.getPixelForValue(v);
      if (x < chartArea.left || x > chartArea.right) continue;
      ctx.beginPath();
      ctx.moveTo(x, chartArea.top);
      ctx.lineTo(x, chartArea.bottom);
      ctx.stroke();
      ctx.fillText(`${v}`, x + 3, chartArea.top - 4);
    }
    ctx.restore();
  },
};

/** Entropy of each saved password, coloured by its overall level. */
export function EntropyByCredentialChart({ items }) {
  const t = useChartTheme();
  const sorted = [...items].sort((a, b) => b.analysis.entropy - a.analysis.entropy);
  const options = baseOptions(t);
  options.indexAxis = 'y';
  options.scales = {
    x: axis(t, { beginAtZero: true, suggestedMax: 100, title: { display: true, text: 'Entropy H (bits)', color: t.muted, font: { size: 11 } } }),
    y: axis(t, { grid: { display: false }, ticks: { color: t.textSecondary, font: { size: 11 }, callback: (_v, i) => truncate(sorted[i].credential.title || 'Untitled') } }),
  };
  options.plugins.entropyThresholds = { color: t.muted };
  options.layout = { padding: { top: 14 } };
  options.plugins.tooltip.callbacks = {
    title: (ctx) => sorted[ctx[0].dataIndex].credential.title,
    label: (ctx) => {
      const a = sorted[ctx.dataIndex].analysis;
      return [`H = ${a.entropy.toFixed(1)} bits (N = ${a.characterSpace}, L = ${a.length})`, `Level: ${a.strengthLabel}`];
    },
  };
  return (
    <div className="chart-box" style={{ height: Math.max(140, sorted.length * 30 + 50) }}>
      <Bar
        role="img"
        aria-label="Entropy of each saved password in bits, with thresholds at 40, 60 and 80 bits."
        options={options}
        plugins={[thresholdLines]}
        data={{
          labels: sorted.map((i) => i.credential.title),
          datasets: [{
            data: sorted.map((i) => i.analysis.entropy),
            backgroundColor: sorted.map((i) => LEVEL_COLORS[i.analysis.strengthLevel]),
            borderRadius: 4,
            borderSkipped: 'start',
            barThickness: 14,
          }],
        }}
      />
    </div>
  );
}

function truncate(text, max = 22) {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}
