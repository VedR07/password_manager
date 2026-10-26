/** Category/filter definitions shared by the home tiles and list pages. */

export const FILTERS = {
  all: { title: 'All', icon: 'key', tone: 'blue', match: () => true },
  passwords: { title: 'Passwords', icon: 'lock', tone: 'indigo', match: (i) => i.credential.category === 'passwords' },
  passkeys: { title: 'Passkeys', icon: 'passkey', tone: 'teal', match: () => false },
  wifi: { title: 'Wi-Fi', icon: 'wifi', tone: 'cyan', match: (i) => i.credential.category === 'wifi' },
  security: { title: 'Security', icon: 'shield', tone: 'green', match: (i) => i.credential.category === 'security' },
  other: { title: 'Other', icon: 'folder', tone: 'gray', match: (i) => i.credential.category === 'other' },
  favorites: { title: 'Favorites', icon: 'star', tone: 'yellow', match: (i) => i.credential.favorite },
  attention: { title: 'Needs Attention', icon: 'alert', tone: 'red', match: (i) => i.analysis.flags.weak || i.analysis.flags.reused || i.analysis.flags.breached },
};

const CATEGORY_LABELS = { passwords: 'passwords', wifi: 'wi-fi wifi', security: 'security', other: 'other' };

/** Case-insensitive search across name, website, username, email, notes and category. */
export function matchesSearch(item, query) {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const c = item.credential;
  return [c.title, c.website, c.username, c.email, c.notes, CATEGORY_LABELS[c.category]]
    .some((field) => field && field.toLowerCase().includes(q));
}

export function sortItems(items) {
  return [...items].sort((a, b) => (a.credential.title || a.credential.website).localeCompare(b.credential.title || b.credential.website, undefined, { sensitivity: 'base' }));
}
