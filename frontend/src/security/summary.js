/** Vault-wide security metrics, computed from real saved credentials only. */

export function summarizeVault(items, reuse) {
  const total = items.length;
  const count = (predicate) => items.filter(predicate).length;
  const entropies = items.map((i) => i.analysis.entropy);
  const lengths = items.map((i) => i.analysis.length);
  const mean = (values) => (values.length ? values.reduce((s, v) => s + v, 0) / values.length : 0);

  const byLevel = { critical: 0, high_risk: 0, moderate: 0, strong: 0, very_strong: 0 };
  for (const item of items) byLevel[item.analysis.strengthLevel] += 1;

  const highest = items.reduce((best, i) => (!best || i.analysis.entropy > best.analysis.entropy ? i : best), null);
  const lowest = items.reduce((best, i) => (!best || i.analysis.entropy < best.analysis.entropy ? i : best), null);

  return {
    total,
    byLevel,
    breached: count((i) => i.analysis.flags.breached),
    reused: count((i) => i.analysis.flags.reused),
    weak: count((i) => i.analysis.flags.weak),
    strong: byLevel.strong + byLevel.very_strong,
    unverified: count((i) => i.analysis.flags.unverified),
    attention: count((i) => i.analysis.flags.weak || i.analysis.flags.reused || i.analysis.flags.breached),
    uniquePasswords: reuse.uniquePasswords,
    uniquePercent: total ? (count((i) => !i.analysis.reused) / total) * 100 : 0,
    averageEntropy: mean(entropies),
    highest,
    lowest,
    averageLength: mean(lengths),
    // Geometric mean of the keyspaces: 10^(mean of log10 K). An arithmetic mean
    // would be dominated entirely by the single largest keyspace.
    averageKeyspaceLog10: mean(items.map((i) => i.analysis.keyspaceLog10)),
  };
}
