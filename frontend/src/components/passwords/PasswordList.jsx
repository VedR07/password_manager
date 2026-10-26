import { useState } from 'react';
import { Navigate, useNavigate, useParams } from 'react-router-dom';
import { useVault } from '../../state/VaultContext.jsx';
import { Icon } from '../ui/Icon.jsx';
import { EmptyState, PageHeader } from '../ui/primitives.jsx';
import { CredentialForm } from './CredentialForm.jsx';
import { FILTERS, matchesSearch, sortItems } from './filters.js';
import { PasswordListItem } from './PasswordListItem.jsx';
import { SearchBar } from './SearchBar.jsx';

const EMPTY_COPY = {
  all: ['Your vault is empty', 'Add your first password to start securing your accounts.'],
  passwords: ['No passwords', 'Website and app logins you save in the Passwords category appear here.'],
  wifi: ['No Wi-Fi networks', 'Save a network with the Wi-Fi category to keep its password here.'],
  security: ['No security items', 'Use the Security category for recovery codes, PINs and security keys.'],
  other: ['Nothing in Other', 'Items saved with the Other category appear here.'],
  favorites: ['No favorites', 'Mark a password as a favorite (★) to find it here quickly.'],
  attention: ['No security issues', 'None of your saved passwords are weak, reused or found in breach data.'],
};

export function PasswordList() {
  const { filter } = useParams();
  const { items } = useVault();
  const [query, setQuery] = useState('');
  const [adding, setAdding] = useState(false);
  const navigate = useNavigate();
  const def = FILTERS[filter];
  if (!def) return <Navigate to="/" replace />;

  if (filter === 'passkeys') {
    return (
      <div className="page">
        <PageHeader title="Passkeys" back={{ to: '/', label: 'Passwords' }} />
        <EmptyState icon="passkey" title="Passkeys are not supported">
          A passkey is a public/private key pair created by your device's platform authenticator (WebAuthn) for one specific website, and only that website can request a signature with it. A standalone web vault cannot create or use passkeys on behalf of other sites, so this vault stores passwords only — it does not pretend to store passkeys.
        </EmptyState>
      </div>
    );
  }

  const inCategory = items.filter(def.match);
  const visible = sortItems(inCategory.filter((i) => matchesSearch(i, query)));
  const [emptyTitle, emptyText] = EMPTY_COPY[filter];

  return (
    <div className="page">
      <PageHeader
        title={def.title}
        back={{ to: '/', label: 'Passwords' }}
        actions={<button type="button" className="icon-btn accent" onClick={() => setAdding(true)} aria-label="Add password"><Icon name="plus" size={24} /></button>}
      />
      {inCategory.length > 0 && <SearchBar value={query} onChange={setQuery} placeholder={`Search ${def.title}`} />}
      {inCategory.length === 0 ? (
        <EmptyState icon={filter === 'attention' ? 'shieldCheck' : def.icon} title={emptyTitle}>{emptyText}</EmptyState>
      ) : visible.length === 0 ? (
        <EmptyState icon="search" title="No results">Nothing in {def.title} matches “{query.trim()}”.</EmptyState>
      ) : (
        <section className="section">
          <h2 className="section-title">{visible.length} item{visible.length === 1 ? '' : 's'}</h2>
          <ul className="group list">{visible.map((item) => <PasswordListItem key={item.credential.id} item={item} />)}</ul>
        </section>
      )}
      {adding && <CredentialForm onClose={() => setAdding(false)} onSaved={(c) => { setAdding(false); navigate(`/item/${c.id}`); }} />}
    </div>
  );
}
