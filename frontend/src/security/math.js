


export function keyspace(N, L) {
  if (!Number.isInteger(N) || !Number.isInteger(L) || N < 0 || L < 0) throw new RangeError('N and L must be non-negative integers');
  return BigInt(N) ** BigInt(L);
}


export function keyspaceLog10(N, L) {
  if (N <= 0 || L <= 0) return N === 0 && L > 0 ? -Infinity : 0;
  return L * Math.log10(N);
}


export function entropyBits(N, L) {
  if (N <= 1 || L <= 0) return 0;
  return L * Math.log2(N);
}


export function collisionProbability(n, log10N) {
  if (!(n >= 2) || !Number.isFinite(log10N)) {
    return { probability: 0, log10Probability: -Infinity, exponentLog10: -Infinity };
  }
  
  const exponentLog10 = Math.log10(n) + Math.log10(n - 1) - Math.log10(2) - log10N;
  if (exponentLog10 < -300) {
    
    return { probability: 0, log10Probability: exponentLog10, exponentLog10 };
  }
  const x = 10 ** exponentLog10;
  const probability = -Math.expm1(-x);
  const log10Probability = x < 1e-6 ? exponentLog10 + Math.log10(1 - x / 2) : Math.log10(probability);
  return { probability, log10Probability, exponentLog10 };
}


export function samplesForProbabilityLog10(p, log10N) {
  return 0.5 * (Math.log10(2) + log10N + Math.log10(-Math.log(1 - p)));
}


const SUPERSCRIPT = { '0': '⁰', '1': '¹', '2': '²', '3': '³', '4': '⁴', '5': '⁵', '6': '⁶', '7': '⁷', '8': '⁸', '9': '⁹', '-': '⁻' };

export function superscript(n) {
  return String(n).split('').map((d) => SUPERSCRIPT[d] ?? d).join('');
}


export function formatScientificFromLog10(log10Value, digits = 2) {
  if (log10Value === -Infinity) return '0';
  if (!Number.isFinite(log10Value)) return '∞';
  let exponent = Math.floor(log10Value);
  let mantissa = 10 ** (log10Value - exponent);
  if (Number(mantissa.toFixed(digits)) >= 10) {
    mantissa /= 10;
    exponent += 1;
  }
  if (exponent === 0) return mantissa.toFixed(digits);
  return `${mantissa.toFixed(digits)} × 10${superscript(exponent)}`;
}


export function formatBigInt(value) {
  return value.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

const SCALE_NAMES = [
  [3, 'thousand'], [6, 'million'], [9, 'billion'], [12, 'trillion'], [15, 'quadrillion'], [18, 'quintillion'],
  [21, 'sextillion'], [24, 'septillion'], [27, 'octillion'], [30, 'nonillion'], [33, 'decillion'],
];


export function formatHumanFromLog10(log10Value) {
  if (!Number.isFinite(log10Value) || log10Value < 3) {
    return Number.isFinite(log10Value) ? Math.round(10 ** log10Value).toLocaleString('en-US') : '0';
  }
  const named = [...SCALE_NAMES].reverse().find(([exp]) => log10Value >= exp);
  if (named && log10Value < 36) {
    return `${(10 ** (log10Value - named[0])).toFixed(1)} ${named[1]}`;
  }
  return `about 10${superscript(Math.floor(log10Value))} (a ${Math.floor(log10Value) + 1}-digit number)`;
}


export function formatProbability({ probability, log10Probability }) {
  if (log10Probability === -Infinity) return '0';
  if (probability >= 0.9999995) return '≈ 1 (virtually certain)';
  if (log10Probability >= -3) return `${(probability * 100).toFixed(probability >= 0.1 ? 1 : 3)}%`;
  return formatScientificFromLog10(log10Probability, 2);
}

const SECONDS = [
  [60, 'seconds', 1], [3600, 'minutes', 60], [86400, 'hours', 3600], [86400 * 365.25, 'days', 86400],
  [86400 * 365.25 * 1e3, 'years', 86400 * 365.25],
];


export function formatDurationFromLog10(log10Seconds) {
  if (!Number.isFinite(log10Seconds)) return 'instant';
  const seconds = 10 ** log10Seconds;
  if (seconds < 1) return 'less than a second';
  for (const [limit, unit, size] of SECONDS) {
    if (seconds < limit) return `${(seconds / size).toFixed(seconds / size < 10 ? 1 : 0)} ${unit}`;
  }
  const yearsLog10 = log10Seconds - Math.log10(86400 * 365.25);
  return `${formatScientificFromLog10(yearsLog10, 1)} years`;
}
