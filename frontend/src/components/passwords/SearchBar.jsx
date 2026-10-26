import { Icon } from '../ui/Icon.jsx';

export function SearchBar({ value, onChange, placeholder = 'Search' }) {
  return (
    <div className="search-bar" role="search">
      <Icon name="search" size={17} />
      <input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label="Search passwords"
        autoComplete="off"
        spellCheck={false}
      />
      {value && (
        <button type="button" className="search-clear" onClick={() => onChange('')} aria-label="Clear search">
          <Icon name="x" size={14} />
        </button>
      )}
    </div>
  );
}
