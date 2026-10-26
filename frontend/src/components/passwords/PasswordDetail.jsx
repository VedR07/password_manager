import { useEffect, useRef, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useClipboard } from '../../hooks/useClipboard.js';
import { useSha1 } from '../../hooks/useSha1.js';
import { sharedWith as sharedWithIds } from '../../security/reuse.js';
import { displayDomain, normalizeWebsiteUrl } from '../../security/url.js';
import { errorMessage, useVault } from '../../state/VaultContext.jsx';
import { useToast } from '../../state/ToastContext.jsx';
import { PasswordAnalysisPanel } from '../analysis/PasswordAnalysisPanel.jsx';
import { Icon } from '../ui/Icon.jsx';
import { Badge, ConfirmDialog, EmptyState, PageHeader, Section, SiteIcon } from '../ui/primitives.jsx';
import { CredentialForm } from './CredentialForm.jsx';

export function PasswordDetail() {
  const { id } = useParams();
  const { itemsById, reuse, credentials, updateCredential, deleteCredential, recheckBreach } = useVault();
  const item = itemsById[id];
  const navigate = useNavigate();
  const copy = useClipboard();
  const toast = useToast();
  const [revealed, setRevealed] = useState(false);
  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [checking, setChecking] = useState(false);
  const [breachError, setBreachError] = useState(null);
  const [rangeSize, setRangeSize] = useState(null);
  const { sha1, error: sha1Error } = useSha1(item?.credential.password);
  const autoChecked = useRef(null);

  const recheck = async () => {
    if (!item) return;
    setChecking(true);
    try {
      const result = await recheckBreach(item.credential);
      setBreachError(result.error ?? null);
      setRangeSize(result.rangeSize ?? null);
    } catch (err) {
      toast(errorMessage(err), 'error');
    } finally {
      setChecking(false);
    }
  };

  const password = item?.credential.password;
  const hibpStatus = item?.credential.hibp?.status;

  // Lookup details belong to one specific password; drop them when it changes.
  useEffect(() => {
    setBreachError(null);
    setRangeSize(null);
  }, [password]);

  // A never-checked credential (e.g. freshly imported) is checked once when opened.
  useEffect(() => {
    if (hibpStatus === 'unchecked' && autoChecked.current !== id) {
      autoChecked.current = id;
      recheck();
    }
  }, [id, hibpStatus]);

  if (!item) {
    return (
      <div className="page">
        <PageHeader title="" back={{ to: '/', label: 'Passwords' }} />
        <EmptyState icon="key" title="Password not found">It may have been deleted.</EmptyState>
      </div>
    );
  }

  const { credential, analysis } = item;
  const domain = displayDomain(credential.website);
  const url = normalizeWebsiteUrl(credential.website);
  const name = credential.title || domain || 'Untitled';
  const others = sharedWithIds(reuse, credential.id).map((otherId) => credentials.find((c) => c.id === otherId)).filter(Boolean);

  const toggleFavorite = async () => {
    try {
      await updateCredential(credential.id, { favorite: !credential.favorite });
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
  };

  const remove = async () => {
    setDeleting(true);
    try {
      await deleteCredential(credential.id);
      toast('Password deleted');
      navigate('/', { replace: true });
    } catch (err) {
      toast(errorMessage(err), 'error');
      setDeleting(false);
      setConfirmDelete(false);
    }
  };

  const openWebsite = () => {
    if (!url) {
      toast('This website address is not a valid http(s) URL.', 'error');
      return;
    }
    window.open(url, '_blank', 'noopener,noreferrer');
  };

  const result = {
    analysis,
    sha1,
    sha1Error,
    hibp: credential.hibp,
    hibpError: breachError,
    rangeSize,
    checking,
    runCheck: recheck,
  };

  return (
    <div className="page">
      <PageHeader
        title=""
        back={{ to: '/', label: 'Passwords' }}
        actions={(
          <>
            <button type="button" className={`icon-btn ${credential.favorite ? 'favorite-on' : ''}`} onClick={toggleFavorite} aria-pressed={credential.favorite} aria-label={credential.favorite ? 'Remove from favorites' : 'Add to favorites'}>
              <Icon name="star" filled={credential.favorite} />
            </button>
            <button type="button" className="btn btn-plain" onClick={() => setEditing(true)}>Edit</button>
          </>
        )}
      />
      <div className="detail-hero">
        <SiteIcon name={name} category={credential.category} size={64} />
        <h1>{name}</h1>
        {domain && <p className="muted">{domain}</p>}
        <div className="detail-badges">
          <Badge tone={analysis.strengthTone}>{analysis.strengthLabel}</Badge>
          <Badge tone={analysis.badge.tone}>{analysis.badge.label}</Badge>
          {analysis.flags.unverified && <Badge tone="warning">Breach unverified</Badge>}
        </div>
      </div>

      <Section title="Login">
        {credential.username && (
          <div className="row">
            <span className="row-main"><span className="row-detail">{credential.category === 'wifi' ? 'SSID' : 'Username'}</span><span className="row-title selectable">{credential.username}</span></span>
            <button type="button" className="icon-btn" onClick={() => copy(credential.username, 'Username')} aria-label="Copy username"><Icon name="copy" size={18} /></button>
          </div>
        )}
        {credential.email && (
          <div className="row">
            <span className="row-main"><span className="row-detail">Email</span><span className="row-title selectable">{credential.email}</span></span>
            <button type="button" className="icon-btn" onClick={() => copy(credential.email, 'Email')} aria-label="Copy email"><Icon name="copy" size={18} /></button>
          </div>
        )}
        <div className="row">
          <span className="row-main">
            <span className="row-detail">Password</span>
            <span className={`row-title mono ${revealed ? 'selectable' : ''}`} aria-label={revealed ? undefined : 'Password hidden'}>
              {revealed ? credential.password : '•'.repeat(Math.min(analysis.length, 16))}
            </span>
          </span>
          <button type="button" className="icon-btn" onClick={() => setRevealed((r) => !r)} aria-pressed={revealed} aria-label={revealed ? 'Hide password' : 'Show password'}>
            <Icon name={revealed ? 'eyeOff' : 'eye'} size={18} />
          </button>
          <button type="button" className="icon-btn" onClick={() => copy(credential.password, 'Password', { secret: true })} aria-label="Copy password"><Icon name="copy" size={18} /></button>
        </div>
        {credential.website && (
          <div className="row">
            <span className="row-main"><span className="row-detail">Website</span><span className="row-title">{url ? domain : credential.website}</span></span>
            <button type="button" className="icon-btn" onClick={openWebsite} aria-label="Open website"><Icon name="external" size={18} /></button>
          </div>
        )}
      </Section>

      <div className="action-bar">
        {credential.username && <button type="button" className="btn btn-secondary" onClick={() => copy(credential.username, 'Username')}><Icon name="copy" size={16} /> Copy Username</button>}
        <button type="button" className="btn btn-secondary" onClick={() => copy(credential.password, 'Password', { secret: true })}><Icon name="copy" size={16} /> Copy Password</button>
        {credential.website && <button type="button" className="btn btn-secondary" onClick={openWebsite} disabled={!url}><Icon name="globe" size={16} /> Open Website</button>}
      </div>

      {credential.notes && (
        <Section title="Notes">
          <div className="row"><p className="notes-text selectable">{credential.notes}</p></div>
        </Section>
      )}

      <section className="section">
        <h2 className="section-title">Security analysis</h2>
        <PasswordAnalysisPanel result={result} sharedWith={others} />
      </section>

      <div className="section">
        <div className="group">
          <button type="button" className="row row-action" onClick={() => setEditing(true)}><span className="row-icon tone-accent"><Icon name="edit" size={17} /></span><span className="row-main"><span className="row-title">Edit Password</span></span></button>
          <button type="button" className="row row-action" onClick={() => setConfirmDelete(true)}><span className="row-icon tone-danger"><Icon name="trash" size={17} /></span><span className="row-main"><span className="row-title text-danger">Delete Password</span></span></button>
        </div>
      </div>

      {editing && <CredentialForm credential={credential} onClose={() => setEditing(false)} onSaved={() => setEditing(false)} />}
      {confirmDelete && (
        <ConfirmDialog
          title="Delete this password?"
          message={`“${name}” will be permanently deleted. Deleted credentials cannot be recovered.`}
          onConfirm={remove}
          onCancel={() => setConfirmDelete(false)}
          busy={deleting}
        />
      )}
    </div>
  );
}
