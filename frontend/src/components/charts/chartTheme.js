import { useEffect, useState } from 'react';
import { BarElement, CategoryScale, Chart, Filler, LinearScale, LineElement, PointElement, Tooltip } from 'chart.js';

Chart.register(BarElement, CategoryScale, LinearScale, LineElement, PointElement, Tooltip, Filler);
Chart.defaults.font.family = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
Chart.defaults.animation.duration = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 250;

/** Status palette (fixed, never used for categorical series); always paired with a text label. */
export const STATUS_COLORS = {
  good: '#0ca30c',
  warning: '#fab219',
  serious: '#ec835a',
  critical: '#d03b3b',
};

export const LEVEL_COLORS = {
  critical: STATUS_COLORS.critical,
  high_risk: STATUS_COLORS.serious,
  moderate: STATUS_COLORS.warning,
  strong: STATUS_COLORS.good,
  very_strong: STATUS_COLORS.good,
};

function readTokens() {
  const css = getComputedStyle(document.documentElement);
  const v = (name) => css.getPropertyValue(name).trim();
  return {
    text: v('--text'),
    textSecondary: v('--text-secondary'),
    muted: v('--chart-muted'),
    grid: v('--chart-grid'),
    axis: v('--chart-axis'),
    accent: v('--chart-accent'),
    accentSoft: v('--chart-accent-soft'),
    surface: v('--card'),
  };
}

/** Chart colours come from CSS tokens; re-read whenever the theme changes. */
export function useChartTheme() {
  const [tokens, setTokens] = useState(readTokens);
  useEffect(() => {
    const update = () => setTokens(readTokens());
    const observer = new MutationObserver(update);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    media.addEventListener('change', update);
    return () => {
      observer.disconnect();
      media.removeEventListener('change', update);
    };
  }, []);
  return tokens;
}

export function baseOptions(t) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: t.surface,
        titleColor: t.text,
        bodyColor: t.textSecondary,
        borderColor: t.grid,
        borderWidth: 1,
        padding: 10,
        displayColors: false,
      },
    },
    scales: {},
  };
}

export function axis(t, extra = {}) {
  return {
    grid: { color: t.grid, drawTicks: false },
    border: { color: t.axis },
    ticks: { color: t.muted, padding: 6, font: { size: 11 } },
    ...extra,
  };
}
