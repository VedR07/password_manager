import {
  BreachStatusCard, CollisionCard, FormulaExplainer, HashCard, KeyspaceCard, MetricsCard, RecommendationsCard, ReuseCard, StrengthCard,
} from './AnalysisCards.jsx';

/**
 * The full analysis pipeline for one password, as used in Add/Edit, the
 * generator and the credential detail page. `result` comes from usePasswordAnalysis.
 */
export function PasswordAnalysisPanel({ result, sharedWith, detailed = true }) {
  const { analysis, sha1, sha1Error, hibp, hibpError, rangeSize, checking, runCheck } = result;
  if (analysis.length === 0) {
    return <p className="analysis-empty">Start typing a password to see its live mathematical and breach analysis.</p>;
  }
  return (
    <div className="analysis-panel" aria-label="Password security analysis">
      <StrengthCard analysis={analysis} hibpStatus={checking ? 'checking' : hibp.status} />
      <BreachStatusCard hibp={hibp} analysis={analysis} sha1={sha1} rangeSize={rangeSize} error={hibpError} onRecheck={runCheck} checking={checking} />
      <MetricsCard analysis={analysis} />
      <RecommendationsCard analysis={analysis} />
      {sharedWith !== undefined && <ReuseCard analysis={analysis} sharedWith={sharedWith} />}
      {detailed && (
        <>
          <KeyspaceCard analysis={analysis} />
          <CollisionCard analysis={analysis} />
          <HashCard sha1={sha1} sha1Error={sha1Error} />
          <FormulaExplainer />
        </>
      )}
    </div>
  );
}
