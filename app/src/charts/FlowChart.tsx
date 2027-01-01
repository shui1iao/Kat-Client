import { useId, useMemo, useState, type ReactNode } from 'react';
import { ProcessIcon } from '../components/EntityIcons';
import { Icon } from '../components/Icon';
import { metric } from '../components/metric';
import { useSize } from '../components/ui';
import { exitLabels, FLOW_REST, type FlowModel, type FlowPath, type FlowPick } from '../client/flow';
import { countStr, showRate } from '../client/display';
import { nodeBesideFlag, isoToFlag, regionOf } from '../lib/region';
import { tip } from '../components/Tooltip';
import { useResetHover } from '../lib/useResetHover';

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
  // One persistent layer per policy. Never retime a moving highlight when a sample arrives.
  const bundles = columns[1].keys.map(policy => ({
    policy,
    delay: sweepDelay(policy),
    links: all.filter(l => (l.from ? l.a : l.b) === policy),
  }));
  return { columns, bundles };
}

// X is local to the strip BETWEEN the two label columns. CSS resizes the
// strip and the labels together; only data changes interpolate path geometry.
const PLOT_WIDTH = 360;
const x = [5, PLOT_WIDTH / 2, PLOT_WIDTH - 5];
const px = (v: number) => v.toFixed(2);

// Colour and phase belong to a policy, not to its transient slot in the top six.
function sweepDelay(policy: string) {
  let phase = 0;
  for (let i = 0; i < policy.length; i++) phase = (phase * 31 + policy.charCodeAt(i)) % 3800;
  return `-${(phase * 997) % 3800}ms`;
}

/** Horizontal tangents at both ends, with round outer tips instead of cut edges. */
function ribbon(l: Link) {
  const a = x[l.from], b = x[l.from + 1], r = l.width / 2;
  const reach = (b - a) * 0.44;
  const start = l.from ? 0 : Math.min(5, r);
  const end = l.from ? Math.min(5, r) : 0;
  const edge = (x0: number, y0: number, x1: number, y1: number, bend: number) =>
    `C${px(x0 + bend)},${px(y0)} ${px(x1 - bend)},${px(y1)} ${px(x1)},${px(y1)}`;
  const tip = (cx: number, cy: number, dx: number, dy: number) =>
    `C${px(cx + dx * 4 / 3)},${px(cy - dy)} ${px(cx + dx * 4 / 3)},${px(cy + dy)} ${px(cx)},${px(cy + dy)}`;
  return `M${px(a)},${px(l.y0 - r)}` + edge(a, l.y0 - r, b, l.y1 - r, reach)
    + tip(b, l.y1, end, r) + edge(b, l.y1 + r, a, l.y0 + r, -reach) + tip(a, l.y0, -start, -r) + 'Z';
}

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
  type Target = { column: number; key: string };
  const [hover, setHover] = useState<Target | null>(null);
  const [focus, setFocus] = useState<Target | null>(null);
  useResetHover(() => setHover(null));
  const hot = hover ?? focus;
  const { columns, bundles } = useMemo(() => flowLayout(model, h), [model, h]);
  const { exits, policies } = useMemo(() => {
    const display = (key: string) => key === 'direct' ? '直连' : label(key);
    return {
      exits: exitLabels(model.exits, display),
      policies: exitLabels(model.paths.map(p => p.keys[1]).filter(k => k !== FLOW_REST), display),
    };
  }, [model, label]);
  const lit = hot ? model.paths.filter((p) => p.keys[hot.column] === hot.key) : [];
  const picked = lit.length > 0;
  const seen: readonly FlowPath[] = picked ? lit : model.paths;

  const id = useId().replace(/\W/g, '');
  const hue = (policy: string) =>
    policy === 'direct' ? 'var(--direct)' : policy === 'reject' ? 'var(--bad)' : policy === FLOW_REST ? 'var(--ic-gray)'
      : `var(${HUES[Math.max(0, groups.indexOf(policy)) % HUES.length]})`;
  const text = (column: number, key: string) =>
    key === FLOW_REST ? REST[column]
      : key === 'direct' ? '直连'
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
    <div className="streams" ref={ref} onMouseLeave={() => setHover(null)}>
      {w > 0 && h > 0 && (
        <svg height={h} viewBox={`0 0 ${PLOT_WIDTH} ${h}`} preserveAspectRatio="none" aria-hidden="true">
          {bundles.map(({ policy, links, delay }) => {
            const index = model.slots[1].indexOf(policy);
            const base = `${id}-p${index}`;
            // The same fixed phase runs through both halves, even when their widths change.
            const span = x[2] - x[0];
            const sweep = span * 0.4;
            return (
              <g key={policy} style={{ color: hue(policy) }}>
                <defs>
                  <linearGradient id={base} gradientUnits="userSpaceOnUse" x1={x[0]} x2={x[2]} y1="0" y2="0">
                    <stop offset="0" stopColor="currentColor" stopOpacity="0.38" />
                    <stop offset="0.26" stopColor="currentColor" stopOpacity="0.29" />
                    <stop offset="0.44" stopColor="currentColor" stopOpacity="0.085" />
                    <stop offset="0.50" stopColor="currentColor" stopOpacity="0.055" />
                    <stop offset="0.56" stopColor="currentColor" stopOpacity="0.085" />
                    <stop offset="0.74" stopColor="currentColor" stopOpacity="0.29" />
                    <stop offset="1" stopColor="currentColor" stopOpacity="0.38" />
                  </linearGradient>
                  {moving && (
                    <>
                      <linearGradient id={`${base}-light`}>
                        <stop offset="0" stopColor="currentColor" stopOpacity="0" />
                        <stop offset="0.35" stopColor="currentColor" stopOpacity="0.28" />
                        <stop offset="0.66" stopColor="currentColor" stopOpacity="0.96" />
                        <stop offset="0.82" stopColor="currentColor" stopOpacity="0.53" />
                        <stop offset="1" stopColor="currentColor" stopOpacity="0" />
                      </linearGradient>
                      <mask id={`${base}-mask`} maskUnits="userSpaceOnUse" x={x[0] - 6} width={span + 12} y="0" height={h} style={{ maskType: 'alpha' }}>
                        <use href={`#${base}-ribbons`} />
                      </mask>
                    </>
                  )}
                </defs>
                <g id={`${base}-ribbons`}>
                  {links.map(l => {
                    const on = !picked || lit.some(p => p.keys[l.from] === l.a && p.keys[l.from + 1] === l.b);
                    return <path key={l.id} className={'stream-band' + (on ? '' : ' is-dim')} fill={`url(#${base})`} d={ribbon(l)} />;
                  })}
                </g>
                {moving && (
                  <g mask={`url(#${base}-mask)`}>
                    <rect className="stream-streak" x={x[0] - sweep - 6} y="0" width={sweep} height={h}
                      fill={`url(#${base}-light)`} style={{ animationDelay: delay, '--travel': `${span + sweep + 12}px` } as React.CSSProperties} />
                  </g>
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
          const name = column === 2 ? exits.get(key) ?? alias : column === 1 ? policies.get(key) ?? alias : alias;
          const display = nodeBesideFlag(name, iso);
          const own = seen.filter(p => p.keys[column] === key);
          const dim = !own.length;
          const rows = dim ? model.paths.filter(p => p.keys[column] === key) : own;
          const count = countStr(rows.reduce((sum, p) => sum + p.connections, 0));
          const value = rows.reduce<number | null>((sum, p) => sum == null || p.rate == null ? null : sum + p.rate, 0);
          const enter = () => {
            if (hover?.column !== column || hover.key !== key) setHover({ column, key });
          };
          return (
            <button
              key={column + key}
              type="button"
              className={'stream-row ' + ['is-app', 'is-policy', 'is-exit'][column] + (dim ? ' is-dim' : '') + (detailed ? ' has-count' : '')}
              style={{ top: middle(i), color: column === 1 ? hue(key) : undefined }}
              disabled={key === FLOW_REST}
              aria-label={`${name}，${count} 个连接，${showRate(value)}${key === FLOW_REST ? '' : '，查看连接'}`}
              onMouseEnter={enter}
              onMouseMove={enter}
              onFocus={(e) => {
                if (e.currentTarget.matches(':focus-visible')) {
                  setHover(null);
                  setFocus({ column, key });
                }
              }}
              onBlur={(e) => {
                if (document.activeElement !== e.currentTarget) setFocus(null);
              }}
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
