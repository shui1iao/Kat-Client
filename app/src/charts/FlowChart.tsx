import { useId, useMemo, useState, type ReactNode } from 'react';
import { ProcessIcon } from '../components/EntityIcons';
import { Icon } from '../components/Icon';
import { metric } from '../components/metric';
import { useSize } from '../components/ui';
import { exitLabels, FLOW_REST, type FlowModel, type FlowPath, type FlowPick } from '../client/flow';
import { countStr, showRate } from '../client/display';
import { nodeBesideFlag, isoToFlag, regionOf } from '../lib/region';
import { tip } from '../components/Tooltip';

export type { FlowPick } from '../client/flow';

const HUES = ['--ic-blue', '--ic-purple', '--ic-sky', '--ic-rose', '--ic-indigo', '--ic-orange', '--ic-cyan', '--ic-green'];
const REST = ['其他程序', '其他策略', '其他节点'];

interface Link {
  id: string;
  from: 0 | 1;
  a: string;
  b: string;
  width: number;
  share: number;
  y0: number;
  y1: number;
}

/** Slots remember order across samples, but they are not empty rows on screen.
 * Curves, caps and buttons use exactly the same centres, independent of speed. */
function flowLayout(m: FlowModel, height: number) {
  const columns = m.slots.map((slots, column) => {
    const live = new Set(m.paths.map(p => p.keys[column]));
    const keys = slots.filter((key): key is string => key !== null && live.has(key));
    if (live.has(FLOW_REST)) keys.push(FLOW_REST);
    const pitch = Math.min(height / Math.max(1, keys.length), 116);
    const middle = (i: number) => height / 2 + (i - (keys.length - 1) / 2) * pitch;
    return { keys, middle, pitch, detailed: column !== 1 && keys.length <= 4 && pitch >= 52 };
  });
  const row = (column: number, key: string) => columns[column].keys.indexOf(key);
  const links = new Map<string, Link>();
  // Flattened, so a thin stream is still a stream beside a wide one.
  const flat = m.paths.map((p) => p.share ** 0.75);
  const total = flat.reduce((s, v) => s + v, 0) || 1;
  m.paths.forEach((p, n) => {
    for (const from of [0, 1] as const) {
      const [a, b] = [p.keys[from], p.keys[from + 1]];
      const id = JSON.stringify([from, a, b]);
      const link = links.get(id) ?? { id, from, a, b, width: 0, share: 0, y0: 0, y1: 0 };
      link.share += flat[n] / total;
      links.set(id, link);
    }
  });
  const all = [...links.values()];
  // Every bundle that meets at one row, on one side of it.
  const ends = new Map<string, { links: Link[]; column: number; key: string; out: boolean }>();
  for (const l of all) {
    for (const out of [true, false]) {
      const column = out ? l.from : l.from + 1;
      const key = out ? l.a : l.b;
      const id = JSON.stringify([column, key, out]);
      const end = ends.get(id) ?? { links: [], column, key, out };
      end.links.push(l);
      ends.set(id, end);
    }
  }
  const gap = (column: number) => (column === 1 ? 0 : 2);
  let scale = Infinity;
  for (const e of ends.values()) {
    const limit = Math.min(48, columns[e.column].pitch - 8);
    const share = e.links.reduce((s, l) => s + l.share, 0);
    scale = Math.min(scale, Math.max(4, limit - gap(e.column) * (e.links.length - 1)) / share);
  }
  for (const l of all) l.width = Math.max(1.5, l.share * scale);
  for (const e of ends.values()) {
    const other = (l: Link) => (e.out ? row(e.column + 1, l.b) : row(e.column - 1, l.a));
    e.links.sort((x, y) => other(x) - other(y));
    const spread = e.links.reduce((s, l) => s + l.width, 0) + gap(e.column) * (e.links.length - 1);
    let y = columns[e.column].middle(row(e.column, e.key)) - spread / 2;
    for (const l of e.links) {
      l[e.out ? 'y0' : 'y1'] = y + l.width / 2;
      y += l.width + gap(e.column);
    }
  }
  return { columns, links: all.sort((x, y) => (x.id < y.id ? -1 : 1)) };
}

const px = (v: number) => v.toFixed(1);
const curve = (x0: number, y0: number, x1: number, y1: number) => `C${px((x0 + x1) / 2)},${px(y0)} ${px((x0 + x1) / 2)},${px(y1)} ${px(x1)},${px(y1)}`;

/** Programs, policies and exits, joined by what flows between them right now. */
export function FlowChart({ model, groups, groupIcon, label, paths, moving, onPick }: {
  model: FlowModel;
  /** Group names in configuration order; a group keeps its colour. */
  groups: readonly string[];
  groupIcon: (name: string) => ReactNode;
  label: (name: string) => string;
  /** Executable of each program, for its icon. */
  paths: ReadonlyMap<string, string | undefined>;
  moving: boolean;
  onPick: (pick: FlowPick) => void;
}) {
  const [ref, { w, h }] = useSize<HTMLDivElement>();
  const [hot, setHot] = useState<{ column: number; key: string } | null>(null);
  const { columns, links } = useMemo(() => flowLayout(model, h), [model, h]);
  const exits = useMemo(() => exitLabels(model.exits, label), [model.exits, label]);
  const lit = hot ? model.paths.filter((p) => p.keys[hot.column] === hot.key) : [];
  const picked = lit.length > 0;
  const seen: readonly FlowPath[] = picked ? lit : model.paths;

  const id = useId().replace(/\W/g, '');
  // Names may hold anything; a gradient is found by the row of its policy.
  const paint = (from: number, policy: string) => `${id}-${from}-${model.slots[1].indexOf(policy)}`;
  const side = Math.min(204, Math.max(156, Math.floor(w * 0.235)));
  // Keep room for a node name and its rate without encroaching on the policy pill.
  const exitWidth = Math.min(276, Math.floor(w * 0.30));
  const x = [side + 10, (w + side - exitWidth) / 2, w - exitWidth - 10];
  const hue = (policy: string) =>
    policy === 'direct' ? 'var(--direct)' : policy === 'reject' ? 'var(--bad)' : policy === FLOW_REST ? 'var(--ic-gray)'
      : `var(${HUES[Math.max(0, groups.indexOf(policy)) % HUES.length]})`;
  const text = (column: number, key: string) =>
    key === FLOW_REST ? REST[column]
      : key === 'direct' ? 'Direct'
        : key === 'reject' ? 'Reject'
          : !key ? (column === 0 ? '未知程序' : '未知')
            : column === 0 ? key.replace(/\.exe$/i, '')
              : label(key);
  const mark = (column: number, key: string, iso?: string) => {
    if (key === 'direct') return <Icon name="direct" size={17} />;
    if (key === 'reject') return <Icon name="x" size={16} />;
    if (column === 0) return key === FLOW_REST ? <Icon name="window" size={18} /> : <ProcessIcon name={key || undefined} path={paths.get(key)} size="sm" />;
    if (column === 1) return key === FLOW_REST || !key ? <Icon name="layers" size={16} /> : groupIcon(key);
    return iso ? <span className="stream-flag">{isoToFlag(iso)}</span> : <Icon name={key === FLOW_REST ? 'more' : 'nodes'} size={17} />;
  };
  return (
    <div className="streams" ref={ref} onMouseLeave={() => setHot(null)}>
      {w > 0 && h > 0 && (
        <svg width={w} height={h} aria-hidden="true">
          <defs>
            {[...new Set(links.map((l) => (l.from ? l.a : l.b)))].flatMap((policy) => [0, 1].map((from) => (
              // Densest at the policy, thinning out towards both ends.
              <linearGradient key={from + policy} id={paint(from, policy)} gradientUnits="userSpaceOnUse" x1={x[from]} x2={x[from + 1]} y1="0" y2="0">
                <stop offset="0" stopColor={hue(policy)} stopOpacity={from ? 0.38 : 0.14} />
                <stop offset="1" stopColor={hue(policy)} stopOpacity={from ? 0.14 : 0.38} />
              </linearGradient>
            )))}
          </defs>
          {links.map((l) => {
            const policy = l.from ? l.a : l.b;
            const [x0, x1, half] = [x[l.from], x[l.from + 1], l.width / 2];
            const on = !picked || lit.some((p) => p.keys[l.from] === l.a && p.keys[l.from + 1] === l.b);
            return (
              <g key={l.id} className={on ? undefined : 'is-dim'} style={{ color: hue(policy) }}>
                <path
                  className="stream-band"
                  fill={`url(#${paint(l.from, policy)})`}
                  d={`M${px(x0)},${px(l.y0 - half)}${curve(x0, l.y0 - half, x1, l.y1 - half)}L${px(x1)},${px(l.y1 + half)}${curve(x1, l.y1 + half, x0, l.y0 + half)}Z`}
                />
                <path
                  className="stream-cap"
                  d={`M${px(l.from ? x1 + 2 : x0 - 2)},${px((l.from ? l.y1 : l.y0) - Math.max(0.1, half - 2))}v${px(Math.max(0.2, l.width - 4))}`}
                />
                {moving && (
                  <path
                    className="stream-streak"
                    pathLength={100}
                    style={{ animationDuration: `${(5.4 - 2.6 * Math.min(1, l.share * 2)).toFixed(2)}s`, animationDelay: `${((l.y0 * 37 + l.y1 * 11) % 5).toFixed(2)}s` }}
                    d={`M${px(x0)},${px(l.y0)}${curve(x0, l.y0, x1, l.y1)}`}
                  />
                )}
              </g>
            );
          })}
        </svg>
      )}
      {h > 0 && ([0, 1, 2] as const).map((column) =>
        columns[column].keys.map((key, i) => {
          const { middle, detailed } = columns[column];
          const alias = text(column, key);
          const iso = column === 2 && key !== FLOW_REST && key ? (regionOf(alias) ?? regionOf(key))?.iso : undefined;
          const name = column === 2 ? exits.get(key) ?? alias : alias;
          const display = nodeBesideFlag(name, iso);
          const own = seen.filter(p => p.keys[column] === key);
          const dim = !own.length;
          const rows = dim ? model.paths.filter(p => p.keys[column] === key) : own;
          const count = countStr(rows.reduce((sum, p) => sum + p.connections, 0));
          const value = rows.reduce<number | null>((sum, p) => sum == null || p.rate == null ? null : sum + p.rate, 0);
          const enter = () => setHot({ column, key });
          return (
            <button
              key={column + key}
              type="button"
              className={'stream-row ' + ['is-app', 'is-policy', 'is-exit'][column] + (dim ? ' is-dim' : '') + (detailed ? ' has-count' : '')}
              style={{ top: middle(i), ...(column === 1 ? { color: hue(key), left: x[1], maxWidth: Math.min(w * 0.30, x[2] - x[0] - 32) } : { width: column === 2 ? exitWidth : side }) }}
              disabled={key === FLOW_REST}
              aria-label={`${name}，${count} 个连接，${showRate(value)}${key === FLOW_REST ? '' : '，查看连接'}`}
              onMouseEnter={enter}
              onFocus={enter}
              onBlur={() => setHot(null)}
              onClick={() => onPick({ column, key, label: name })}
            >
              <span className="stream-mark">{mark(column, key, iso)}</span>
              <span className="stream-info">
                <span className="stream-name" {...tip(name, true)}>{display}</span>
                {detailed && <span className="stream-count num">{count} 个连接</span>}
              </span>
              {column !== 1 && <span className="stream-rate num">{metric(showRate(value))}</span>}
            </button>
          );
        }),
      )}
    </div>
  );
}
