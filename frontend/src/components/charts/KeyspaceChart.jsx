import { Bar } from 'react-chartjs-2';
import { formatScientificFromLog10, superscript } from '../../security/math.js';
import { axis, baseOptions, useChartTheme } from './chartTheme.js';

/** Reference points computed from the same formula K = N^L. */
const REFERENCES = [
  { label: '4-digit PIN (10⁴)', N: 10, L: 4 },
  { label: '8 lowercase (26⁸)', N: 26, L: 8 },
  { label: '12 letters+digits (62¹²)', N: 62, L: 12 },
  { label: '16 printable (95¹⁶)', N: 95, L: 16 },
  { label: 'AES-128 key (2¹²⁸)', N: 2, L: 128 },
];

/** Horizontal bars on a logarithmic scale: bar length = log10(K) = number of decimal digits. */
export function KeyspaceChart({ analysis }) {
  const t = useChartTheme();
  const rows = [
    ...REFERENCES.map((r) => ({ label: r.label, log10: r.L * Math.log10(r.N), bits: r.L * Math.log2(r.N), current: false })),
    { label: `This password (${analysis.characterSpace}${superscript(analysis.length)})`, log10: analysis.keyspaceLog10, bits: analysis.entropy, current: true },
  ].sort((a, b) => a.log10 - b.log10);

  const options = baseOptions(t);
  options.indexAxis = 'y';
  options.scales = {
    x: axis(t, { beginAtZero: true, title: { display: true, text: 'log₁₀ K  (≈ number of digits in K)', color: t.muted, font: { size: 11 } } }),
    y: axis(t, { grid: { display: false }, ticks: { color: t.textSecondary, font: { size: 11 } } }),
  };
  options.plugins.tooltip.callbacks = {
    label: (ctx) => {
      const row = rows[ctx.dataIndex];
      return [`K ≈ ${formatScientificFromLog10(row.log10)}`, `H = ${row.bits.toFixed(1)} bits`];
    },
  };

  return (
    <div className="chart-box" style={{ height: 250 }}>
      <Bar
        aria-label={`Keyspace comparison on a logarithmic scale. This password: about ${formatScientificFromLog10(analysis.keyspaceLog10)} combinations.`}
        role="img"
        options={options}
        data={{
          labels: rows.map((r) => r.label),
          datasets: [{
            data: rows.map((r) => Math.max(r.log10, 0)),
            backgroundColor: rows.map((r) => (r.current ? t.accent : t.accentSoft)),
            borderRadius: 4,
            borderSkipped: 'start',
            barThickness: 16,
          }],
        }}
      />
    </div>
  );
}
