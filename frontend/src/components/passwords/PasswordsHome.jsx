import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useVault } from '../../state/VaultContext.jsx';
import { useToast } from '../../state/ToastContext.jsx';
import { Icon } from '../ui/Icon.jsx';
import { EmptyState, PageHeader, Spinner } from '../ui/primitives.jsx';
import { CredentialForm } from './CredentialForm.jsx';
import { FILTERS, matchesSearch, sortItems } from './filters.js';
import { PasswordListItem } from './PasswordListItem.jsx';
import { SearchBar } from './SearchBar.jsx';

const TILE_ORDER = ['all', 'passwords', 'passkeys', 'wifi', 'security', 'other', 'favorites', 'attention'];

export function PasswordsHome() {
  const { items, corrupt, loadDemoData, bulkCheck } = useVault();
  const [query, setQuery] = useState('');
  const [adding, setAdding] = useState(false);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const navigate = useNavigate();
  const toast = useToast();

  const loadDemo = async () => {
    setLoadingDemo(true);
    try {
      const { failures } = await loadDemoData();
      toast(failures ? 'Demo data added — some breach checks were unavailable' : 'Demo data added and checked against HIBP');
    } catch {
      toast('Could not add demo data.', 'error');
    } finally {
      setLoadingDemo(false);
    }
  };

  const results = query.trim() ? sortItems(items.filter((i) => matchesSearch(i, query))) : null;

  return (
    <div className="page">
      <PageHeader
        title="Passwords"
        actions={(
          <>
            <button type="button" className="icon-btn accent" onClick={() => setAdding(true)} aria-label="Add password"><Icon name="plus" size={24} /></button>
          </>
        )}
      />
      <SearchBar value={query} onChange={setQuery} />

      {results ? (
        results.length ? (
          <section className="section">
            <h2 className="section-title">{results.length} result{results.length === 1 ? '' : 's'}</h2>
            <ul className="group list">{results.map((item) => <PasswordListItem key={item.credential.id} item={item} />)}</ul>
          </section>
        ) : (
          <EmptyState icon="search" title="No results">No saved passwords match “{query.trim()}”. Search covers names, websites, usernames, emails, notes and categories.</EmptyState>
        )
      ) : (
        <>
          <div className="tiles">
            {TILE_ORDER.map((key) => {
              const f = FILTERS[key];
              const count = key === 'passkeys' ? null : items.filter(f.match).length;
              return (
                <Link key={key} to={`/list/${key}`} className={`tile tile-${f.tone}`}>
                  <span className="tile-icon"><Icon name={f.icon} size={20} /></span>
                  <span className="tile-count">{count ?? '—'}</span>
                  <span className="tile-title">{f.title}</span>
                </Link>
              );
            })}
          </div>

          {bulkCheck && (
            <p className="inline-status" role="status"><Spinner /> Checking breach data… {bulkCheck.done}/{bulkCheck.total}</p>
          )}

          {corrupt.length > 0 && (
            <div className="banner banner-danger" role="alert">
              <Icon name="alert" /> {corrupt.length} saved item{corrupt.length === 1 ? '' : 's'} could not be decrypted (the stored data is damaged). Other items are unaffected.
            </div>
          )}

          {items.length === 0 ? (
            <EmptyState
              icon="key"
              title="Your vault is empty"
              action={(
                <div className="empty-actions">
                  <button type="button" className="btn btn-primary" onClick={() => setAdding(true)}><Icon name="plus" size={17} /> Add Password</button>
                  <button type="button" className="btn btn-secondary" onClick={loadDemo} disabled={loadingDemo}>
                    {loadingDemo ? <><Spinner /> Adding demo data…</> : <><Icon name="sparkles" size={17} /> Load demo data</>}
                  </button>
                </div>
              )}
            >
              Add your first password to start securing your accounts. Demo data adds clearly labelled weak, reused, breached and strong examples for presentations.
            </EmptyState>
          ) : (
            <section className="section">
              <h2 className="section-title">Recently added</h2>
              <ul className="group list">
                {[...items].sort((a, b) => b.credential.created_at.localeCompare(a.credential.created_at)).slice(0, 5)
                  .map((item) => <PasswordListItem key={item.credential.id} item={item} />)}
              </ul>
            </section>
          )}
        </>
      )}

      {adding && <CredentialForm onClose={() => setAdding(false)} onSaved={(c) => { setAdding(false); navigate(`/item/${c.id}`); }} />}
    </div>
  );
}
