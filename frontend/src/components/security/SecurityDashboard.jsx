import { useEffect } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useVault } from '../../state/VaultContext.jsx';
import { useToast } from '../../state/ToastContext.jsx';
import { Card } from '../analysis/AnalysisCards.jsx';
import { EntropyByCredentialChart, LevelBreakdownChart } from '../charts/VaultCharts.jsx';
import { Icon } from '../ui/Icon.jsx';
import { Badge, EmptyState, PageHeader, SiteIcon, Spinner } from '../ui/primitives.jsx';
import { ReuseGraph } from './ReuseGraph.jsx';

function StatTile({ label, value, tone, icon, to }) {
  const body = (
    <>
      <span className={`stat-icon tone-${tone}`}><Icon name={icon} size={18} /></span>
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </>
  );
  return to ? <Link to={to} className="stat-tile">{body}</Link> : <div className="stat-tile">{body}</div>;
}

function IssueList({ title, items, empty, render }) {
  return (
    <section className="section">
      <h2 className="section-title">{title}</h2>
      {items.length === 0 ? (
        <div className="group"><div className="row"><span className="row-icon tone-good"><Icon name="check" size={17} /></span><span className="row-main"><span className="row-title">{empty}</span></span></div></div>
      ) : (
        <ul className="group list">
          {items.map((item) => (
            <li key={item.credential.id}>
              <Link to={`/item/${item.credential.id}`} className="row row-action credential-row">
                <SiteIcon name={item.credential.title} category={item.credential.category} size={34} />
                <span className="row-main">
                  <span className="row-title">{item.credential.title || 'Untitled'}</span>
                  <span className="row-detail">{render(item)}</span>
                </span>
                <Icon name="chevronRight" size={16} className="row-chevron" />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function SecurityDashboard() {
  const { items, reuse, summary, checkAllBreaches, bulkCheck } = useVault();
  const toast = useToast();
  const location = useLocation();

  useEffect(() => {
    if (location.hash === '#reuse-graph') document.getElementById('reuse-graph')?.scrollIntoView();
  }, [location.hash]);

  if (items.length === 0) {
    return (
      <div className="page">
        <PageHeader title="Security" />
        <EmptyState icon="shield" title="Nothing to analyze yet" action={<Link to="/" className="btn btn-primary">Go to Passwords</Link>}>
          Add passwords (or load the demo data) to see breach, reuse and entropy analysis for your whole vault.
        </EmptyState>
      </div>
    );
  }

  const breached = items.filter((i) => i.analysis.flags.breached);
  const reused = items.filter((i) => i.analysis.flags.reused);
  const weak = items.filter((i) => i.analysis.flags.weak);
  const unverified = items.filter((i) => i.analysis.flags.unverified);

  const checkAll = async () => {
    const { failures, total } = await checkAllBreaches(items.map((i) => i.credential));
    toast(failures ? `${failures} of ${total} checks could not be completed` : `Checked ${total} password${total === 1 ? '' : 's'} against HIBP`, failures ? 'error' : 'info');
  };

  return (
    <div className="page page-wide">
      <PageHeader title="Security" subtitle="Every figure below is calculated from the passwords saved in this vault." />

      <div className="stat-grid">
        <StatTile label="Need attention" value={summary.attention} tone={summary.attention ? 'danger' : 'good'} icon={summary.attention ? 'alert' : 'shieldCheck'} to="/list/attention" />
        <StatTile label="Breached" value={summary.breached} tone={summary.breached ? 'critical' : 'good'} icon="shield" />
        <StatTile label="Reused" value={summary.reused} tone={summary.reused ? 'danger' : 'good'} icon="graph" />
        <StatTile label="Weak" value={summary.weak} tone={summary.weak ? 'warning' : 'good'} icon="alert" />
        <StatTile label="Strong" value={summary.strong} tone="good" icon="shieldCheck" />
        <StatTile label="Not reused" value={`${summary.uniquePercent.toFixed(0)}%`} tone="accent" icon="key" />
      </div>

      <Card title="Breach monitoring" icon="shield" aside={unverified.length ? <Badge tone="warning">{unverified.length} unverified</Badge> : <Badge tone="good">All verified</Badge>}>
        <p className="muted">
          {unverified.length
            ? `${unverified.length} password${unverified.length === 1 ? ' has' : 's have'} not been verified against HIBP (never checked, or the last check failed). They are not assumed safe.`
            : 'Every saved password has a completed HIBP check.'}
        </p>
        {bulkCheck ? (
          <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={bulkCheck.total} aria-valuenow={bulkCheck.done} aria-label="Breach check progress">
            <Spinner /> Checking {bulkCheck.done}/{bulkCheck.total}…
          </div>
        ) : (
          <button type="button" className="btn btn-secondary" onClick={checkAll}><Icon name="refresh" size={16} /> Check all passwords</button>
        )}
        <p className="fine-print">Only 5-character SHA-1 prefixes are sent, one per password.</p>
      </Card>

      <div className="dashboard-grid">
        <Card title="Vault security overview" icon="chart">
          <LevelBreakdownChart byLevel={summary.byLevel} />
          <p className="fine-print">Overall levels combine entropy, length, patterns, HIBP and reuse.</p>
        </Card>
      </div>

      <Card title="Entropy by password" icon="chart">
        <EntropyByCredentialChart items={items} />
        <p className="fine-print">Dashed lines mark the 40, 60 and 80-bit thresholds. Bar colour shows the overall level (which also accounts for breaches and reuse).</p>
      </Card>

      <section id="reuse-graph" className="card">
        <div className="card-head"><Icon name="graph" size={18} className="card-head-icon" /><h3>Password reuse graph</h3><span className="formula-chip">G = (V, E)</span></div>
        <p className="muted">Accounts connected by an edge share the same stored password. V = saved accounts, E = shared-password relationships. Passwords are never shown.</p>
        <ReuseGraph items={items} reuse={reuse} />
      </section>

      <h2 className="page-section-heading">Security recommendations</h2>
      <IssueList
        title={`Breached (${breached.length})`}
        items={breached}
        empty="No breached passwords"
        render={(i) => `Change this password — seen ${i.analysis.hibpCount.toLocaleString('en-US')} times in known breach data.`}
      />
      <IssueList
        title={`Reused (${reused.length})`}
        items={reused}
        empty="No reused passwords"
        render={(i) => `Generate a unique password — shared by ${i.analysis.reuseCount} saved accounts.`}
      />
      <IssueList
        title={`Weak (${weak.length})`}
        items={weak}
        empty="No weak passwords"
        render={(i) => `${i.analysis.intrinsicReason} · ${i.analysis.entropy.toFixed(1)} bits. ${i.analysis.recommendations.find((r) => /length|entropy|generated/i.test(r.text))?.text.split('.')[0] ?? 'Use a generated password'}.`}
      />
      {summary.attention === 0 && (
        <EmptyState icon="shieldCheck" title="No security issues">None of your saved passwords are weak, reused or found in breach data.</EmptyState>
      )}

    </div>
  );
}
