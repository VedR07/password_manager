import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';

const GROUP_CELL_H = 230;
const SINGLE_CELL_H = 70;

/**
 * Deterministic layout. Each reuse group — a complete subgraph K_k — is drawn
 * as a regular k-gon so the clique structure is visible; accounts with a
 * unique password (isolated vertices) sit in a grid underneath. The same
 * vault always produces the same picture, and nothing overlaps the edges.
 */
function layout(nodes, groups, width) {
  const positions = {};
  const narrow = width < 520;
  const cols = Math.min(Math.max(groups.length, 1), narrow ? 1 : 2);
  const cellW = width / cols;
  groups.forEach((ids, g) => {
    const cx = cellW * (g % cols) + cellW / 2;
    const cy = GROUP_CELL_H * Math.floor(g / cols) + GROUP_CELL_H / 2;
    const r = Math.max(50, Math.min(cellW / 2 - 70, 60 + 12 * ids.length));
    ids.forEach((id, i) => {
      // Start at the top and go clockwise; a pair is drawn side by side.
      const angle = ids.length === 2 ? Math.PI * i : -Math.PI / 2 + (2 * Math.PI * i) / ids.length;
      // Vertices in the upper half get their label above, so it never crosses the polygon's edges.
      positions[id] = { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle) * 0.8, labelAbove: Math.sin(angle) < -0.3 };
    });
  });
  const groupRows = Math.ceil(groups.length / cols);
  const top = groupRows * GROUP_CELL_H + (groupRows ? 10 : 0);
  const singles = nodes.filter((n) => n.group === undefined);
  const singleCols = narrow ? 2 : 3;
  const singleW = width / singleCols;
  singles.forEach((node, i) => {
    positions[node.id] = {
      x: singleW * (i % singleCols) + singleW / 2,
      y: top + SINGLE_CELL_H * Math.floor(i / singleCols) + SINGLE_CELL_H / 2 - 10,
    };
  });
  const height = top + Math.ceil(singles.length / singleCols) * SINGLE_CELL_H || GROUP_CELL_H;
  return { positions, height };
}

const short = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

/** G = (V, E): V = saved accounts, E = pairs of accounts that share the same stored password. */
export function ReuseGraph({ items, reuse, showIsolated = true }) {
  const nodes = useMemo(
    () => items
      .filter((i) => showIsolated || reuse.groupById[i.credential.id] !== undefined)
      .map((i) => ({ id: i.credential.id, label: i.credential.title || 'Untitled', group: reuse.groupById[i.credential.id] })),
    [items, reuse, showIsolated],
  );
  // Lay out in real pixels at the container's width so labels stay readable on phones.
  const canvasRef = useRef(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    const node = canvasRef.current;
    if (!node || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(300, Math.round(entry.contentRect.width))));
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  const { positions, height } = useMemo(() => layout(nodes, reuse.groups, width), [nodes, reuse.groups, width]);
  const labelMax = width < 520 ? 18 : 26;
  const components = reuse.groups.length + nodes.filter((n) => n.group === undefined).length;

  return (
    <div className="reuse-graph">
      <div className="graph-stats" aria-label="Graph statistics">
        <span><strong>|V|</strong> = {nodes.length} accounts</span>
        <span><strong>|E|</strong> = {reuse.edges.length} shared-password edges</span>
        <span><strong>{components}</strong> connected components</span>
      </div>
      <div className="graph-canvas" ref={canvasRef}>
        <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-labelledby="reuse-graph-desc">
          <desc id="reuse-graph-desc">
            {reuse.groups.length === 0
              ? 'No edges: every saved account uses a different password.'
              : `Password reuse graph with ${reuse.groups.length} group(s) of accounts sharing a password. A text list of the groups follows the graph.`}
          </desc>
          <g className="graph-edges">
            {reuse.edges.map(([a, b]) => positions[a] && positions[b] && (
              <line key={`${a}-${b}`} x1={positions[a].x} y1={positions[a].y} x2={positions[b].x} y2={positions[b].y} />
            ))}
          </g>
          <g>
            {nodes.map((node) => {
              const p = positions[node.id];
              const reused = node.group !== undefined;
              return (
                <Link key={node.id} to={`/item/${node.id}`} className={`graph-node ${reused ? 'reused' : 'isolated'}`} aria-label={`${node.label}${reused ? ', shares its password' : ', unique password'}`}>
                  {reused
                    ? <rect x={p.x - 9} y={p.y - 9} width={18} height={18} rx={4} transform={`rotate(45 ${p.x} ${p.y})`} />
                    : <circle cx={p.x} cy={p.y} r={7} />}
                  <text x={p.x} y={p.labelAbove ? p.y - 16 : p.y + 24} textAnchor="middle">{short(node.label, labelMax)}</text>
                </Link>
              );
            })}
          </g>
        </svg>
      </div>
      <div className="graph-legend" aria-hidden="true">
        <span><svg width="14" height="14" viewBox="0 0 14 14"><rect x="3" y="3" width="8" height="8" rx="2" transform="rotate(45 7 7)" className="legend-reused" /></svg> shares a password</span>
        <span><svg width="14" height="14" viewBox="0 0 14 14"><circle cx="7" cy="7" r="4" className="legend-isolated" /></svg> unique password</span>
        <span><svg width="22" height="10" viewBox="0 0 22 10"><line x1="1" y1="5" x2="21" y2="5" className="legend-edge" /></svg> edge = same stored password</span>
      </div>
      {reuse.groups.length > 0 && (
        <ol className="graph-groups">
          {reuse.groups.map((ids, i) => (
            <li key={ids.join()}>
              <strong>Group {i + 1}</strong> — {ids.length} accounts, {(ids.length * (ids.length - 1)) / 2} edges (a complete subgraph K<sub>{ids.length}</sub>):{' '}
              {ids.map((id, j) => {
                const item = items.find((x) => x.credential.id === id);
                return <span key={id}>{j > 0 && ', '}<Link to={`/item/${id}`}>{item?.credential.title || 'Untitled'}</Link></span>;
              })}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
