import { Link } from 'react-router-dom';
import { displayDomain } from '../../security/url.js';
import { Icon } from '../ui/Icon.jsx';
import { Badge, SiteIcon } from '../ui/primitives.jsx';

export function PasswordListItem({ item }) {
  const { credential, analysis } = item;
  const domain = displayDomain(credential.website);
  const name = credential.title || domain || 'Untitled';
  const account = credential.username || credential.email || (domain && credential.title ? domain : '');
  return (
    <li>
      <Link to={`/item/${credential.id}`} className="row row-action credential-row">
        <SiteIcon name={name} category={credential.category} />
        <span className="row-main">
          <span className="row-title">
            {name}
            {credential.favorite && <Icon name="star" size={13} filled label="Favorite" className="fav-star" />}
          </span>
          <span className="row-detail">{account || '—'}{domain && account !== domain ? ` · ${domain}` : ''}</span>
          <span className="row-badges">
            <Badge tone={analysis.badge.tone}>{analysis.badge.label}</Badge>
            {analysis.flags.unverified && !analysis.flags.breached && <span className="unverified-note">Breach status unverified</span>}
          </span>
        </span>
        <Icon name="chevronRight" size={16} className="row-chevron" />
      </Link>
    </li>
  );
}
