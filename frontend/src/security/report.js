/**
 * Exportable security reports (self-contained HTML, printable to PDF).
 *
 * Privacy rules enforced here: the plaintext password is never written, the
 * SHA-1 appears only as its 5-character prefix (the same value HIBP already
 * saw), and account usernames are omitted.
 */

import { formatBigInt, formatDurationFromLog10, formatProbability, formatScientificFromLog10 } from './math.js';
import { CHARACTER_CLASSES } from './charset.js';
import { INTRINSIC_LABELS } from './strength.js';
import { displayDomain } from './url.js';

const escapeHtml = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function hibpSummary(analysis) {
  switch (analysis.hibpStatus) {
    case 'found': return `Found — appears ${analysis.hibpCount.toLocaleString('en-US')} times in the HIBP Pwned Passwords dataset`;
    case 'not_found': return 'No match found in the HIBP Pwned Passwords dataset';
    case 'unavailable': return 'Breach check unavailable — status could not be verified';
    default: return 'Not checked';
  }
}

export function keyspaceSummary(analysis) {
  if (analysis.length === 0) return '0';
  const exact = analysis.keyspaceLog10 <= 30 ? ` = ${formatBigInt(analysis.keyspace)}` : '';
  return `${analysis.characterSpace}^${analysis.length}${exact} ≈ ${formatScientificFromLog10(analysis.keyspaceLog10)}`;
}

const STYLE = `
body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1c1c1e;max-width:820px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px;border-bottom:1px solid #e5e5ea;padding-bottom:4px}
.muted{color:#6e6e73}table{border-collapse:collapse;width:100%}td{padding:6px 8px;border-bottom:1px solid #f0f0f3;vertical-align:top}
td:first-child{color:#6e6e73;width:42%}code{font-family:ui-monospace,Menlo,Consolas,monospace;background:#f2f2f7;padding:1px 5px;border-radius:4px}
.level{font-weight:600}.card{border:1px solid #e5e5ea;border-radius:12px;padding:14px 18px;margin:14px 0}
li{margin:4px 0}@media print{body{margin:0}.card{break-inside:avoid}}`;

function credentialSection(credential, analysis, { sha1Prefix } = {}) {
  const classes = CHARACTER_CLASSES.filter((c) => analysis.characterSets[c.id]).map((c) => `${c.label} (${c.size})`).join(' + ') || '—';
  const reuse = analysis.reused ? `Reused — shared by ${analysis.reuseCount} saved accounts` : 'Unique in this vault';
  const rows = [
    ['Site', `${escapeHtml(credential.title || displayDomain(credential.website) || 'Untitled')}${credential.website ? ` <span class="muted">(${escapeHtml(displayDomain(credential.website) || credential.website)})</span>` : ''}`],
    ['Password', '•'.repeat(Math.min(analysis.length, 16)) + ' <span class="muted">(never included in reports)</span>'],
    ['Length L', analysis.length],
    ['Character classes', escapeHtml(classes)],
    ['Character space N', analysis.characterSpace],
    ['Keyspace K = N^L', escapeHtml(keyspaceSummary(analysis))],
    ['Entropy H = L·log₂N', `${analysis.entropy.toFixed(2)} bits`],
    [`Birthday collision (n = ${analysis.collisionSamples.toLocaleString('en-US')})`, escapeHtml(formatProbability(analysis.collisionProbability))],
    ['Brute-force estimate (10¹⁰ guesses/s, average)', escapeHtml(formatDurationFromLog10(analysis.crackTimeLog10))],
    ['SHA-1 prefix sent to HIBP', sha1Prefix ? `<code>${escapeHtml(sha1Prefix)}</code> + 35 hidden characters` : '—'],
    ['HIBP', escapeHtml(hibpSummary(analysis))],
    ['Reuse', escapeHtml(reuse)],
    ['Pattern warnings', analysis.patternWarnings.length ? escapeHtml(analysis.patternWarnings.map((w) => w.message).join(' ')) : 'None detected'],
    ['Intrinsic strength', escapeHtml(INTRINSIC_LABELS[analysis.intrinsicLevel])],
    ['Overall analysis', `<span class="level">${escapeHtml(analysis.strengthLabel)}</span> — ${escapeHtml(analysis.strengthReason)}${analysis.verified ? '' : ' (breach status unverified)'}`],
  ];
  return `<div class="card"><table>${rows.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')}</table>
<h3>Recommendations</h3><ul>${analysis.recommendations.map((r) => `<li>${escapeHtml(r.text)}</li>`).join('')}</ul></div>`;
}

const MATH_SECTION = `
<h2>How the mathematics works</h2>
<p><b>Keyspace K = N<sup>L</sup>.</b> N is the size of the character set detected in the password, L its length. K counts every string of that length over that alphabet — the theoretical search space for brute force under this character model.</p>
<p><b>Entropy H = L · log₂ N.</b> The same quantity in bits (H = log₂ K). Each bit doubles the work of an exhaustive search. These figures assume uniformly random characters; human-chosen passwords are usually far weaker, which is why pattern checks and breach data are reported separately.</p>
<p><b>Birthday collision P ≈ 1 − e<sup>−n(n−1)/2N</sup>.</b> The probability that at least two of n values drawn uniformly from a space of size N coincide. Collisions become likely once n approaches √N — far sooner than intuition suggests. This is a statement about the space, not about the strength of one password.</p>
<p><b>Hash collision H(x₁) = H(x₂), x₁ ≠ x₂.</b> Any hash with a fixed-size output must have collisions (pigeonhole principle). SHA-1 is <i>not</i> considered collision-resistant (a practical collision was demonstrated in 2017); it is used here only because the HIBP Pwned Passwords range API indexes passwords by SHA-1. Vault encryption uses PBKDF2-HMAC-SHA256 and AES-256-GCM.</p>
<h2>How the HIBP privacy check works</h2>
<p>The password is hashed with SHA-1 on the device. Only the first 5 hex characters of the 40-character hash are sent to Have I Been Pwned; the remaining 35 characters are compared locally against the list of suffixes HIBP returns. A match means the password appears in known breach data — not that this particular account was compromised.</p>`;

function wrap(title, body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body>${body}</body></html>`;
}

export function buildCredentialReport(credential, analysis, options = {}) {
  const generated = options.generatedAt ?? new Date();
  return wrap('Password Security Report', `<h1>Password Security Report</h1>
<p class="muted">Secure Password Vault · generated ${escapeHtml(generated.toLocaleString())}</p>
${credentialSection(credential, analysis, options)}${MATH_SECTION}`);
}

/** items: [{ credential, analysis, sha1Prefix }], summary: output of summarizeVault */
export function buildVaultReport(items, summary, options = {}) {
  const generated = options.generatedAt ?? new Date();
  const stats = [
    ['Saved credentials', summary.total],
    ['Needing attention', summary.attention],
    ['Breached', summary.breached],
    ['Reused', summary.reused],
    ['Weak', summary.weak],
    ['Strong / very strong', summary.strong],
    ['Breach status unverified', summary.unverified],
    ['Credentials with a unique password', `${summary.uniquePercent.toFixed(0)}%`],
    ['Distinct passwords', summary.uniquePasswords],
    ['Average entropy', `${summary.averageEntropy.toFixed(1)} bits`],
    ['Average length', summary.averageLength.toFixed(1)],
  ];
  return wrap('Vault Security Report', `<h1>Vault Security Report</h1>
<p class="muted">Secure Password Vault · generated ${escapeHtml(generated.toLocaleString())} · passwords are never included</p>
<div class="card"><table>${stats.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')}</table></div>
<h2>Credentials</h2>${items.map((i) => credentialSection(i.credential, i.analysis, i)).join('')}${MATH_SECTION}`);
}
