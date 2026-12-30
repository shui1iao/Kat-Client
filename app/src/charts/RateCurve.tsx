import { useEffect, useId, useMemo, type ReactNode } from 'react';
import { useSize } from '../components/ui';
import { speedColumnsInWindow, type TimedSpeedSample } from './speedColumns';

type Column = ReturnType<typeof speedColumnsInWindow>[number];

/** Share of the height above the axis; downloads are the larger half. */
const ABOVE = 0.7;
/** A quiet line stays a line instead of being blown up to full height. */
const FLOOR = 64 * 1024;

/** Smooth through what was measured; a pause or a restart leaves a gap. */
function trace(columns: readonly Column[], key: 'down' | 'up', axis: number, height: number) {
  const peak = Math.max(FLOOR, ...columns.map((c) => c[key] ?? 0));
  const at = (c: Column) => [(c.x0 + c.x1) / 2, axis - (height * c[key]!) / peak] as const;
  let line = '';
  let fill = '';
  for (let i = 0; i < columns.length; ) {
    if (columns[i][key] == null) { i++; continue; }
    const first = columns[i];
    let [px, py] = at(first);
    // The run starts and ends at the edges of its measurements, so a single one is a short stroke.
    let part = `M${first.x0.toFixed(1)},${py.toFixed(1)}L${px.toFixed(1)},${py.toFixed(1)}`;
    for (i++; i < columns.length && columns[i][key] != null; i++) {
      const [x, y] = at(columns[i]);
      const mid = ((px + x) / 2).toFixed(1);
      part += `C${mid},${py.toFixed(1)} ${mid},${y.toFixed(1)} ${x.toFixed(1)},${y.toFixed(1)}`;
      [px, py] = [x, y];
    }
    const end = columns[i - 1].x1;
    part += `L${end.toFixed(1)},${py.toFixed(1)}`;
    line += part;
    fill += `${part}L${end.toFixed(1)},${axis}L${first.x0.toFixed(1)},${axis}Z`;
  }
  return { line, fill, y: (c: Column) => (c[key] == null ? null : at(c)[1]) };
}

/** The one picture of speed: downloads above the axis, uploads below. The sidebar and the overview share it. */
export function RateCurve({ samples, now, windowMs, slotMs, mark = null, onColumns, children }: {
  samples: readonly TimedSpeedSample[];
  now: number;
  windowMs: number;
  /** The shortest interval the source measures. */
  slotMs: number;
  /** Column under the pointer. */
  mark?: number | null;
  onColumns?: (columns: readonly Column[]) => void;
  children?: ReactNode;
}) {
  const [ref, { w, h }] = useSize<HTMLDivElement>();
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const drawn = useMemo(() => {
    const columns = speedColumnsInWindow(samples, now - windowMs, now, w, 0, 4, slotMs);
    const axis = Math.round(h * ABOVE);
    return { columns, axis, down: trace(columns, 'down', axis - 1, axis - 4), up: trace(columns, 'up', axis + 1, axis + 3 - h) };
  }, [samples, now, windowMs, slotMs, w, h]);
  const { columns, axis, down, up } = drawn;
  useEffect(() => onColumns?.(columns), [columns]);
  const column = mark == null ? undefined : columns[mark];
  const x = column ? (column.x0 + column.x1) / 2 : 0;
  return (
    <div className="rate-curve" ref={ref}>
      {w > 0 && h > 0 && (
        <svg width={w} height={h} aria-hidden="true">
          <defs>
            <linearGradient id={id + 'd'} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="var(--down)" stopOpacity="0.34" />
              <stop offset="1" stopColor="var(--down)" stopOpacity="0.03" />
            </linearGradient>
            <linearGradient id={id + 'u'} x1="0" y1="1" x2="0" y2="0">
              <stop offset="0" stopColor="var(--up)" stopOpacity="0.34" />
              <stop offset="1" stopColor="var(--up)" stopOpacity="0.04" />
            </linearGradient>
          </defs>
          <path d={down.fill} fill={`url(#${id}d)`} />
          <path d={up.fill} fill={`url(#${id}u)`} />
          <line x2={w} y1={axis} y2={axis} />
          <path className="is-down" d={down.line} />
          <path className="is-up" d={up.line} />
          {column && (
            <g>
              <line className="is-mark" x1={x} x2={x} y2={h} />
              {[[down.y(column), 'var(--down)'], [up.y(column), 'var(--up)']].map(([y, fill]) =>
                y != null && <circle key={fill} cx={x} cy={y} r="3.5" fill={fill as string} />)}
            </g>
          )}
        </svg>
      )}
      {children}
    </div>
  );
}
