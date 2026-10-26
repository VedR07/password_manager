/**
 * Password-reuse detection and the reuse graph G = (V, E):
 *   V = saved accounts
 *   E = {(u, v) : u ≠ v and password(u) = password(v)}
 * Each group of accounts sharing one password forms a complete subgraph
 * (a clique). Comparison happens in browser memory only.
 */

export function analyzeReuse(credentials) {
  const byPassword = new Map();
  for (const credential of credentials) {
    if (!credential.password) continue;
    const ids = byPassword.get(credential.password) ?? [];
    ids.push(credential.id);
    byPassword.set(credential.password, ids);
  }

  const groups = [...byPassword.values()].filter((ids) => ids.length > 1);
  const countById = {};
  const groupById = {};
  for (const credential of credentials) countById[credential.id] = credential.password ? 1 : 0;
  groups.forEach((ids, index) => {
    for (const id of ids) {
      countById[id] = ids.length;
      groupById[id] = index;
    }
  });

  const edges = [];
  for (const ids of groups) {
    for (let i = 0; i < ids.length; i += 1) {
      for (let j = i + 1; j < ids.length; j += 1) edges.push([ids[i], ids[j]]);
    }
  }

  return {
    groups,
    countById,
    groupById,
    edges,
    uniquePasswords: byPassword.size,
    reusedCredentials: groups.reduce((sum, ids) => sum + ids.length, 0),
  };
}

/** Ids of the other accounts sharing this credential's password. */
export function sharedWith(reuse, id) {
  const group = reuse.groups[reuse.groupById[id]];
  return group ? group.filter((other) => other !== id) : [];
}
