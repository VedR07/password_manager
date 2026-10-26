import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CHARACTER_CLASSES } from '../../security/charset.js';
import { HIBP_MESSAGES, PREFIX_LENGTH } from '../../security/hibp.js';
import {
  collisionProbability, formatBigInt, formatDurationFromLog10, formatHumanFromLog10, formatProbability,
  formatScientificFromLog10, samplesForProbabilityLog10, superscript,
} from '../../security/math.js';
import { INTRINSIC_LABELS } from '../../security/strength.js';
import { CollisionChart } from '../charts/CollisionChart.jsx';
import { EntropyScale } from '../charts/EntropyScale.jsx';
import { KeyspaceChart } from '../charts/KeyspaceChart.jsx';
import { Icon } from '../ui/Icon.jsx';
import { Badge, Disclosure, Spinner } from '../ui/primitives.jsx';

export function Card({ title, icon, children, aside, className = '' }) {
  return (
    <section className={`card ${className}`}>
      {(title || aside) && (
        <div className="card-head">
          {icon && <Icon name={icon} size={18} className="card-head-icon" />}
          <h3>{title}</h3>
          {aside && <div className="card-aside">{aside}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

// -------------------------------------------------------------- strength
export function StrengthCard({ analysis, hibpStatus }) {
  const { flags } = analysis;
  const checking = hibpStatus === 'checking';
  return (
    <Card
      title="Security assessment"
      icon="shield"
      aside={(
        <>
          <Badge tone={analysis.strengthTone}>{analysis.strengthLabel}</Badge>
          {flags.unverified && !checking && <Badge tone="warning">Breach unverified</Badge>}
        </>
      )}
    >
      <p className="assessment-reason">{analysis.strengthReason}.</p>
      <ul className="signal-list" aria-label="Independent security signals">
        <Signal ok={!flags.weak} label="Mathematical strength" value={INTRINSIC_LABELS[analysis.intrinsicLevel]} detail={analysis.intrinsicReason} />
        <Signal
          ok={checking || flags.unverified ? null : !flags.breached}
          label="Breach data (HIBP)"
          value={checking ? 'Checking…' : flags.breached ? `Breached (${analysis.hibpCount.toLocaleString('en-US')}×)` : flags.unverified ? 'Unverified' : 'No match'}
        />
        <Signal ok={!flags.reused} label="Reuse" value={flags.reused ? `Used by ${analysis.reuseCount} accounts` : 'Unique'} />
      </ul>
      <p className="fine-print">These are independent signals. A mathematically strong password can still be breached or reused, and a password not found in breach data can still be weak.</p>
    </Card>
  );
}

function Signal({ ok, label, value, detail }) {
  const tone = ok === null ? 'neutral' : ok ? 'good' : 'danger';
  const icon = ok === null ? 'info' : ok ? 'check' : 'alert';
  return (
    <li className={`signal signal-${tone}`}>
      <Icon name={icon} size={16} />
      <span className="signal-label">{label}</span>
      <span className="signal-value">{value}</span>
      {detail && <span className="signal-detail">{detail}</span>}
    </li>
  );
}

// --------------------------------------------------------------- metrics
export function MetricsCard({ analysis }) {
  // Always list the four main classes; space and Unicode only when present.
  const classes = CHARACTER_CLASSES.filter((c) => !['space', 'unicode'].includes(c.id) || analysis.characterSets[c.id]);
  return (
    <Card title="Password characteristics" icon="sigma">
      <div className="metric-grid">
        <Metric label="Length L" value={analysis.length} unit="characters" />
        <Metric label="Character space N" value={analysis.characterSpace} unit="symbols" />
        <Metric label="Entropy H" value={analysis.entropy.toFixed(2)} unit="bits" />
        <Metric label="Keyspace K" value={analysis.length ? formatScientificFromLog10(analysis.keyspaceLog10) : '0'} unit="combinations" />
      </div>
      <div className="class-chips" aria-label="Character classes">
        {classes.map((c) => (
          <span key={c.id} className={`class-chip ${analysis.characterSets[c.id] ? 'on' : 'off'}`}>
            <Icon name={analysis.characterSets[c.id] ? 'check' : 'x'} size={12} />
            {c.label} <span className="muted">+{c.size}</span>
          </span>
        ))}
      </div>
      <p className="formula-line">
        N = {CHARACTER_CLASSES.filter((c) => analysis.characterSets[c.id]).map((c) => c.size).join(' + ') || '0'} = <strong>{analysis.characterSpace}</strong>
      </p>
      <EntropyScale bits={analysis.entropy} />
      <p className="formula-line">
        H = L · log₂N = {analysis.length} × log₂({analysis.characterSpace}) = <strong>{analysis.entropy.toFixed(2)} bits</strong>
      </p>
      <p className="fine-print">
        N counts only the character classes this password actually uses — an estimate of the theoretical search space, not a model of how people really choose passwords. Average brute-force time at 10¹⁰ guesses/second: <strong>{formatDurationFromLog10(analysis.crackTimeLog10)}</strong>.
      </p>
    </Card>
  );
}

function Metric({ label, value, unit }) {
  return (
    <div className="metric">
      <span className="metric-label">{label}</span>
      <span className="metric-value">{value}</span>
      <span className="metric-unit">{unit}</span>
    </div>
  );
}

// -------------------------------------------------------------- keyspace
export function KeyspaceCard({ analysis }) {
  const digits = analysis.length ? analysis.keyspace.toString().length : 1;
  return (
    <Card title="Keyspace" icon="chart" aside={<span className="formula-chip">K = N<sup>L</sup></span>}>
      <p className="formula-line big">
        K = {analysis.characterSpace}<sup>{analysis.length}</sup> ≈ <strong>{formatScientificFromLog10(analysis.keyspaceLog10)}</strong>
      </p>
      <p className="muted">{formatHumanFromLog10(analysis.keyspaceLog10)} possible passwords of this length and character set.</p>
      {analysis.length > 0 && (
        digits <= 40
          ? <p className="exact-number" aria-label="Exact keyspace">{formatBigInt(analysis.keyspace)}</p>
          : (
            <Disclosure summary={`Show all ${digits} digits (exact BigInt value)`} icon="hash">
              <p className="exact-number">{formatBigInt(analysis.keyspace)}</p>
            </Disclosure>
          )
      )}
      <KeyspaceChart analysis={analysis} />
      <p className="fine-print">Logarithmic scale: each unit on the axis is ten times more combinations. Values are computed exactly with arbitrary-precision integers (BigInt).</p>
    </Card>
  );
}

// ------------------------------------------------------------- collision
const SPACES = {
  password: { label: 'This keyspace', describe: (a) => `N = K = ${a.characterSpace}${superscript(a.length)}` },
  sha1: { label: 'SHA-1 outputs', describe: () => 'N = 2¹⁶⁰ possible SHA-1 hashes' },
  pin: { label: '4-digit PINs', describe: () => 'N = 10⁴ = 10,000 PINs' },
  birthday: { label: 'Birthdays', describe: () => 'N = 365 days' },
};

export function CollisionCard({ analysis }) {
  const [space, setSpace] = useState('password');
  const [nLog10, setNLog10] = useState(6);
  const log10N = {
    password: analysis.keyspaceLog10,
    sha1: 160 * Math.log10(2),
    pin: 4,
    birthday: Math.log10(365),
  }[space];
  const maxSlider = Math.max(3, Math.min(Math.ceil(log10N / 2 + 2), 40));
  const clampedLog = Math.min(nLog10, maxSlider);
  const n = Math.max(2, Math.round(10 ** clampedLog));
  const result = collisionProbability(n, log10N);
  const halfway = samplesForProbabilityLog10(0.5, log10N);

  return (
    <Card title="Birthday-collision probability" icon="graph" aside={<span className="formula-chip">P ≈ 1 − e<sup>−n(n−1)/2N</sup></span>}>
      <div className="segmented-scroll">
        <div className="segmented small" role="radiogroup" aria-label="Output space N">
          {Object.entries(SPACES).map(([key, s]) => (
            <button key={key} type="button" role="radio" aria-checked={space === key} className={space === key ? 'active' : ''} onClick={() => setSpace(key)}>{s.label}</button>
          ))}
        </div>
      </div>
      <label className="slider-field">
        <span>Samples n = <strong>{n.toLocaleString('en-US')}</strong></span>
        <input type="range" min="0.3" max={maxSlider} step="0.1" value={clampedLog} onChange={(e) => setNLog10(Number(e.target.value))} aria-valuetext={`n = ${n}`} />
      </label>
      <p className="formula-line big" aria-live="polite">P(collision) ≈ <strong>{formatProbability(result)}</strong></p>
      <p className="muted small">{SPACES[space].describe(analysis)} · 50% is reached near n ≈ {formatScientificFromLog10(halfway, 1)} ≈ √N</p>
      {space === 'password' && analysis.length === 0 ? null : <CollisionChart log10N={log10N} n={n} />}
      <dl className="definitions">
        <dt>N</dt><dd>the size of the space values are drawn from (here: {SPACES[space].label.toLowerCase()}).</dd>
        <dt>n</dt><dd>how many values are drawn independently at random — e.g. {space === 'password' ? 'users each generating a password with this length and character set' : space === 'sha1' ? 'passwords hashed with SHA-1' : space === 'pin' ? 'people each choosing a random PIN' : 'people in a room'}.</dd>
        <dt>Collision</dt><dd>any two of the n values being identical.</dd>
      </dl>
      <p className="fine-print">This demonstrates the birthday paradox for the space; it is not a measure of this password's strength. Computed as −expm1(−x) in the log domain so tiny probabilities do not round to zero.</p>
    </Card>
  );
}

// ---------------------------------------------------------------- breach
export function BreachStatusCard({ hibp, analysis, sha1, rangeSize, error, onRecheck, checking }) {
  const status = checking ? 'checking' : hibp.status;
  const tone = { found: 'critical', not_found: 'good', unavailable: 'warning', unchecked: 'neutral', checking: 'neutral' }[status];
  const label = { found: 'Breached', not_found: 'No match', unavailable: 'Unverified', unchecked: 'Not checked', checking: 'Checking' }[status];
  return (
    <Card title="Have I Been Pwned" icon="shield" aside={checking ? <Spinner label="Checking breach data" /> : <Badge tone={tone}>{label}</Badge>} className={`breach-${status}`}>
      <p className="breach-message" role="status" aria-live="polite">{HIBP_MESSAGES[status]}</p>
      {status === 'found' && (
        <>
          <p className="breach-count"><strong>{analysis.hibpCount.toLocaleString('en-US')}</strong> occurrences in the Pwned Passwords dataset</p>
          <p>This does not prove that your account was compromised — it means this exact password is known to attackers and appears in cracking wordlists. Change it, even if it looks mathematically strong.</p>
        </>
      )}
      {status === 'not_found' && <p className="muted">No match was found in the HIBP Pwned Passwords dataset. That is not a guarantee of safety — check the other signals too.</p>}
      {status === 'unavailable' && (
        <p className="muted">{error?.code === 'rate_limited' ? 'HIBP is rate-limiting requests.' : error?.code === 'timeout' ? 'The lookup timed out.' : error?.code === 'offline' ? 'Have I Been Pwned could not be reached.' : 'The lookup failed.'} This password has <strong>not</strong> been marked safe.</p>
      )}
      {onRecheck && !checking && <button type="button" className="btn btn-secondary btn-small" onClick={onRecheck}><Icon name="refresh" size={15} /> {status === 'unchecked' ? 'Check now' : 'Check again'}</button>}
      <div className="privacy-note">
        <Icon name="lock" size={15} />
        <span>Privacy protected: only the first {PREFIX_LENGTH} characters of the SHA-1 hash{sha1 ? <> (<code>{sha1.slice(0, PREFIX_LENGTH)}</code>)</> : null} are sent to Have I Been Pwned.</span>
      </div>
      <Disclosure summary="How the k-anonymity lookup works">
        <ol className="steps-list">
          <li>The password is hashed with SHA-1 <strong>on this device</strong>: {sha1 ? <code className="hash"><span className="hash-prefix">{sha1.slice(0, 5)}</span>{'•'.repeat(35)}</code> : '…'}</li>
          <li>Only the 5-character prefix is sent (via the local proxy) to <code>api.pwnedpasswords.com/range/{sha1 ? sha1.slice(0, 5) : 'XXXXX'}</code>.</li>
          <li>HIBP returns every breached hash suffix starting with that prefix{rangeSize ? <> — <strong>{rangeSize.toLocaleString('en-US')}</strong> suffixes this time</> : null}, plus random padding entries.</li>
          <li>The remaining 35 characters are compared <strong>locally</strong>. HIBP never learns which (if any) of those hashes you were checking.</li>
        </ol>
        <p className="fine-print">Never transmitted: the password, the full hash, the suffix, the username, the email or the website. 16⁵ = 1,048,576 possible prefixes, so each one is shared by hundreds of breached passwords.</p>
      </Disclosure>
    </Card>
  );
}

// ------------------------------------------------------------------ hash
export function HashCard({ sha1, sha1Error }) {
  const [revealed, setRevealed] = useState(false);
  return (
    <Card title="SHA-1 hash" icon="hash" aside={<span className="formula-chip">H(x₁) = H(x₂), x₁ ≠ x₂</span>}>
      {sha1Error ? <p className="text-danger">{sha1Error}</p> : (
        <div className="hash-row">
          <code className="hash" aria-label={revealed ? 'Full SHA-1 hash' : 'SHA-1 hash, suffix hidden'}>
            {sha1 ? <><span className="hash-prefix">{sha1.slice(0, 5)}</span>{revealed ? sha1.slice(5) : '•'.repeat(35)}</> : '—'}
          </code>
          {sha1 && (
            <button type="button" className="icon-btn" onClick={() => setRevealed((r) => !r)} aria-label={revealed ? 'Hide hash suffix' : 'Reveal hash suffix'} aria-pressed={revealed}>
              <Icon name={revealed ? 'eyeOff' : 'eye'} size={18} />
            </button>
          )}
        </div>
      )}
      <p className="muted small">Computed locally with the Web Crypto API. Highlighted: the 5-character prefix used for the HIBP lookup.</p>
      <Disclosure summary="Hash collisions and why SHA-1 is used here">
        <p>A <strong>hash collision</strong> is two different inputs with the same output: H(x₁) = H(x₂) with x₁ ≠ x₂. Because SHA-1 maps unlimited inputs onto 2¹⁶⁰ outputs, collisions must exist (pigeonhole principle).</p>
        <p><strong>SHA-1 is not collision-resistant.</strong> A practical collision was published in 2017, so it must not be used for signatures or certificates. It is used here only because the HIBP Pwned Passwords range API indexes passwords by SHA-1. The vault itself is protected with PBKDF2-HMAC-SHA256 and AES-256-GCM.</p>
        <p>For breach lookups, an accidental SHA-1 collision between a real password and a breached one is astronomically unlikely (the birthday bound for 2¹⁶⁰ outputs is about 2⁸⁰ ≈ 1.2 × 10²⁴ hashes).</p>
        <p className="fine-print">Three different ideas: <em>password search space</em> (K = N^L, how many guesses brute force needs), <em>birthday collisions</em> (how soon random samples repeat), and <em>cryptographic hash collisions</em> (distinct inputs with equal hashes).</p>
      </Disclosure>
    </Card>
  );
}

// ----------------------------------------------------------------- reuse
export function ReuseCard({ analysis, sharedWith = [] }) {
  return (
    <Card title="Password reuse" icon="graph" aside={<Badge tone={analysis.reused ? 'danger' : 'good'}>{analysis.reused ? 'Reused' : 'Unique'}</Badge>}>
      {analysis.reused ? (
        <>
          <p><strong>Reused password</strong> — used by {analysis.reuseCount} saved accounts. A breach of any one of them exposes the others.</p>
          {sharedWith.length > 0 && (
            <ul className="link-list">
              {sharedWith.map((c) => <li key={c.id}><Link to={`/item/${c.id}`}>{c.title || 'Untitled'}</Link></li>)}
            </ul>
          )}
          <Link to="/security#reuse-graph" className="text-link">View the reuse graph</Link>
        </>
      ) : (
        <p className="muted">This password is not used by any other saved account. Compared locally in memory — passwords are never sent anywhere for reuse detection.</p>
      )}
    </Card>
  );
}

// --------------------------------------------------------- recommendations
const SEVERITY_TONE = { critical: 'critical', high: 'danger', medium: 'warning', low: 'neutral', ok: 'good' };

export function RecommendationsCard({ analysis }) {
  return (
    <Card title="Recommendations" icon="list">
      <ul className="recommendations">
        {analysis.recommendations.map((r) => (
          <li key={r.text} className={`rec rec-${SEVERITY_TONE[r.severity]}`}>
            <Icon name={r.severity === 'ok' ? 'check' : 'alert'} size={16} />
            <span>{r.text}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function FormulaExplainer() {
  return (
    <Disclosure summary="Technical analysis: the formulas" icon="sigma">
      <dl className="formula-list">
        <dt>Keyspace K = N<sup>L</sup></dt>
        <dd>The number of strings of length L over an alphabet of N symbols — the theoretical number of guesses for an exhaustive search under this character model.</dd>
        <dt>Entropy H = L · log₂N</dt>
        <dd>The same search space measured in bits of uncertainty (H = log₂K). Each extra bit doubles the brute-force work; it assumes every character was chosen uniformly at random.</dd>
        <dt>Collision P ≈ 1 − e<sup>−n(n−1)/2N</sup></dt>
        <dd>The birthday-paradox approximation: the chance that at least two of n random draws from N possibilities coincide. It becomes likely around n ≈ √N.</dd>
        <dt>Hash collision H(x₁) = H(x₂), x₁ ≠ x₂</dt>
        <dd>Two different inputs with the same hash. SHA-1 is used only for HIBP compatibility and is not considered collision-resistant.</dd>
        <dt>HIBP k-anonymity</dt>
        <dd>SHA-1 locally → send 5-character prefix → receive all matching suffixes → match the 35-character suffix locally.</dd>
      </dl>
    </Disclosure>
  );
}
