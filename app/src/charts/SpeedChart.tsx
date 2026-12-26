import { useEffect, useId, useLayoutEffect, useRef, useState, type MouseEvent } from 'react';
import { Empty, useSize } from '../components/ui';
import { rateStr, clock } from '../lib/format';
import { speedAxis, axisLabel, speedTimeTicks } from './scale';
import {
  speedColumns,
  speedColumnsInWindow,
  columnAt,
  speedBar,
  columnPath,
  type TimedSpeedSample,
} from './speedColumns';

const PAD = { l: 64, r: 2, t: 8, b: 20 };
const DENSITY = { default: { pitch: 4, fill: 0.7 }, relaxed: { pitch: 6, fill: 0.52 } } as const;

function msClock(ms: number, withSec: boolean): string {
  const d = new Date(ms);
  return clock(d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds(), withSec);
}

export function SpeedChart({
  down = [],
  up = [],
  times = [],
  samples,
  windowMs,
  nowMs,
  minSlotMs = 0,
  height: fixedH,
  withSec = true,
  density = 'default',
}: {
  down?: number[];
  up?: number[];
  times?: number[];
  samples?: readonly TimedSpeedSample[];
  windowMs?: number;
  nowMs?: number;
  minSlotMs?: number;
  height?: number;
  withSec?: boolean;
  density?: keyof typeof DENSITY;
}) {
  const [ref, { w, h }] = useSize<HTMLDivElement>();
  const height = fixedH ?? Math.max(96, h);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => { setHover(null); }, [windowMs]);
  const [tipWidth, setTipWidth] = useState(240);
  const tipRef = useRef<HTMLDivElement>(null);
  // Per-bar gradient: full colour at the bar tip, fading toward the zero line.
  const gradId = 'kat-speed-' + useId().replace(/[^a-zA-Z0-9_-]/g, '');

  const windowed = typeof windowMs === 'number' && Number.isFinite(windowMs) && windowMs > 0;
  const windowEnd = nowMs ?? Date.now();
  const windowStart = windowed ? windowEnd - windowMs : 0;

  const iw = Math.max(0, w - PAD.l - PAD.r);
  const ih = Math.max(20, height - PAD.t - PAD.b);
  const half = ih / 2;
  const base = PAD.t + half;
  const d = DENSITY[density];

  const validWindowSamples = windowed
    ? (samples ?? []).filter(
        (s) =>
          Number.isFinite(s?.at) &&
          s.at > windowStart &&
          s.at <= windowEnd &&
          Number.isFinite(s.down) &&
          s.down >= 0 &&
          Number.isFinite(s.up) &&
          s.up >= 0,
      )
    : [];

  const timedCols = windowed
    ? speedColumnsInWindow(validWindowSamples, windowStart, windowEnd, iw, PAD.l, d.pitch, minSlotMs)
    : [];
  const legacyCols = windowed ? [] : speedColumns(down, up, iw, PAD.l, d.pitch);
  const columns = windowed ? timedCols : legacyCols;

  const downValues = windowed
    ? timedCols.length > 0
      ? timedCols.map((c) => c.down ?? 0)
      : validWindowSamples.map((s) => s.down)
    : down;
  const upValues = windowed
    ? timedCols.length > 0
      ? timedCols.map((c) => c.up ?? 0)
      : validWindowSamples.map((s) => s.up)
    : up;

  const hasData = windowed ? validWindowSamples.length > 0 : down.length >= 2;
  const downAxis = speedAxis(downValues);
  const upAxis = speedAxis(upValues);
  const downMax = downAxis.top * downAxis.unit;
  const upMax = upAxis.top * upAxis.unit;

  const column = hover == null ? undefined : columns[hover];
  const timedCol = windowed && hover != null ? timedCols[hover] : undefined;
  const legacyCol = !windowed && hover != null ? legacyCols[hover] : undefined;

  const bar = (c: { x0: number; x1: number; down: number | null; up: number | null }, series: 'down' | 'up') =>
    speedBar(c, c[series], series === 'down' ? downMax : upMax, half, base, series === 'down' ? -1 : 1, d.fill);
  const center = column ? (column.x0 + column.x1) / 2 : 0;

  useLayoutEffect(() => {
    if (tipRef.current) setTipWidth(tipRef.current.offsetWidth);
  }, [hover, column?.x0, column?.down, column?.up, w]);

  const onMove = (e: MouseEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const z = Number((e.currentTarget as unknown as { currentCSSZoom?: number }).currentCSSZoom) || 1;
    const y = (e.clientY - r.top) / z;
    setHover(y < PAD.t || y > height - PAD.b ? null : columnAt(columns, (e.clientX - r.left) / z));
  };
  const rate = (v: number | null) => (v == null ? '—' : rateStr(v));

  return (
    <div className={'speedchart' + (fixedH ? '' : ' fill')} ref={ref} style={fixedH ? { height: fixedH } : undefined}>
      {!hasData ? (
        <Empty>无数据</Empty>
      ) : (
        w > 0 && (
          <svg
            width={w}
            height={height}
            onMouseMove={onMove}
            onMouseLeave={() => setHover(null)}
            tabIndex={columns.length ? 0 : undefined}
            onFocus={() => setHover(columns.length ? columns.length - 1 : null)}
            onBlur={() => setHover(null)}
            onKeyDown={e => {
              if (!columns.length) return;
              const i = hover ?? columns.length - 1;
              if (e.key === 'ArrowLeft') setHover(Math.max(0, i - 1));
              else if (e.key === 'ArrowRight') setHover(Math.min(columns.length - 1, i + 1));
              else if (e.key === 'Home') setHover(0);
              else if (e.key === 'End') setHover(columns.length - 1);
              else if (e.key === 'Escape') setHover(null);
              else return;
              e.preventDefault();
            }}
            role="img"
            aria-label="实时速率柱状图，使用左右方向键查看各时段的下载和上传速率"
            data-axis-unit={downAxis.label}
            data-axis-max={downMax}
            data-down-axis-unit={downAxis.label}
            data-down-axis-max={downMax}
            data-up-axis-unit={upAxis.label}
            data-up-axis-max={upMax}
            data-columns={columns.length}
            data-window-ms={windowed ? windowMs : undefined}
          >
            <defs>
              <linearGradient id={`${gradId}-down`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" style={{ stopColor: 'var(--down)' }} />
                <stop offset="1" style={{ stopColor: 'var(--down)', stopOpacity: 0.28 }} />
              </linearGradient>
              <linearGradient id={`${gradId}-up`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" style={{ stopColor: 'var(--up)', stopOpacity: 0.28 }} />
                <stop offset="1" style={{ stopColor: 'var(--up)' }} />
              </linearGradient>
            </defs>
            {[-1, -0.5, 0, 0.5, 1].map((t) => {
              const axis = t < 0 ? downAxis : upAxis;
              const gy = base + t * half;
              return (
                <g key={t}>
                  <line
                    x1={PAD.l}
                    x2={w - PAD.r}
                    y1={gy}
                    y2={gy}
                    className={'speed-grid-line' + (t === 0 ? ' speed-zero-line' : ' dashed')}
                  />
                  {Math.abs(t) === 1 && (
                    // Only the two scale ends are labelled: download max above, upload max below.
                    <text
                      x={PAD.l - 8}
                      y={t < 0 ? gy + 9 : gy - 1}
                      className="speed-axis-text"
                      textAnchor="end"
                      style={t < 0 ? { fill: 'var(--down)' } : { fill: 'var(--up)' }}
                    >
                      {`${axisLabel(axis.top)} ${axis.label}`}
                    </text>
                  )}
                </g>
              );
            })}
            {windowed
              ? [0, 0.5, 1].map((frac, idx) => (
                  <text
                    key={idx}
                    x={PAD.l + frac * iw}
                    y={height - 4}
                    className="speed-axis-text"
                    textAnchor={idx === 0 ? 'start' : idx === 2 ? 'end' : 'middle'}
                  >
                    {msClock(windowStart + frac * (windowEnd - windowStart), withSec)}
                  </text>
                ))
              : speedTimeTicks(down.length).map((i) => (
                  <text
                    key={i}
                    x={PAD.l + (i * iw) / Math.max(1, down.length - 1)}
                    y={height - 4}
                    className="speed-axis-text"
                    textAnchor={i === 0 ? 'start' : i === down.length - 1 ? 'end' : 'middle'}
                  >
                    {clock(times[i], withSec)}
                  </text>
                ))}
            {column && <line x1={center} x2={center} y1={PAD.t} y2={height - PAD.b} className="speed-cross" />}
            {(['down', 'up'] as const).map((series) =>
              columns.map((c, i) => {
                const shape = bar(c, series);
                const baseOpacity = 0.48 + (0.52 * i) / Math.max(1, columns.length - 1);
                const opacity = hover == null ? baseOpacity : hover === i ? 1 : baseOpacity * 0.42;
                return (
                  shape && (
                    <path
                      key={`${series}-${i}`}
                      data-series={series}
                      data-column={i}
                      d={columnPath(shape)}
                      fill={`url(#${gradId}-${series})`}
                      opacity={opacity}
                    />
                  )
                );
              }),
            )}
          </svg>
        )
      )}
      {hasData && column && (
        <div
          ref={tipRef}
          className="tip speed-tip num"
          role="status"
          style={{ left: Math.max(0, Math.min(center - tipWidth / 2, w - tipWidth)), top: 2 }}
        >
          {timedCol ? (
            <>
              <time>
                {msClock(timedCol.startAt, withSec || timedCol.endAt - timedCol.startAt < 60000)}–
                {msClock(timedCol.endAt, withSec || timedCol.endAt - timedCol.startAt < 60000)}
              </time>
              {(timedCol.count > 1 || timedCol.endAt - timedCol.startAt >= 30000) && timedCol.count > 0 && (
                <span className="speed-average">平均</span>
              )}
            </>
          ) : (
            legacyCol && (
              <>
                <time>
                  {clock(times[legacyCol.start], true)}
                  {legacyCol.end - legacyCol.start > 1 ? `–${clock(times[legacyCol.end - 1], true)}` : ''}
                </time>
                {legacyCol.end - legacyCol.start > 1 && <span className="speed-average">平均</span>}
              </>
            )
          )}
          <span className="down">↓ {rate(column.down)}</span>
          <span className="up">↑ {rate(column.up)}</span>
        </div>
      )}
    </div>
  );
}
