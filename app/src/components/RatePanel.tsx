import { useMemo, useState, type KeyboardEvent, type MouseEvent, type ReactNode } from 'react';
import { RateCurve } from '../charts/RateCurve';
import { useResetHover } from '../lib/useResetHover';
import { columnAt } from '../charts/speedColumns';
import { clockStr, hmStr, showRate } from '../client/display';
import { RATE_BEAT_MS, windowSamples } from '../client/realtime';
import type { SpeedSample } from '../client/types';
import type { Client } from '../client/useClient';
import { Icon } from './Icon';
import { metric } from './metric';
import { Segmented } from './ui';
import { tip } from './Tooltip';

const RANGES = { '5m': 300000, '1h': 3600000, '12h': 43200000 } as const;
type Range = keyof typeof RANGES;
type Columns = Parameters<NonNullable<Parameters<typeof RateCurve>[0]['onColumns']>>[0];

/** The highest measurement itself; a column of the curve is already an average. */
const peak = (samples: readonly SpeedSample[], since: number, key: 'down' | 'up') =>
  samples.reduce<number | null>((m, x) => (x.at > since && Number.isFinite(x[key]) && x[key] >= 0 ? Math.max(m ?? 0, x[key]) : m), null);

/** Speed over time beside the planet: the peak of the range, or the moment under the pointer. */
export function RatePanel({ c, status, action, children }: {
  c: Client;
  status: ReactNode;
  action: ReactNode;
  children: ReactNode;
}) {
  const [range, setRange] = useState<Range>('5m');
  const [columns, setColumns] = useState<Columns>([]);
  const [hover, setHover] = useState<number | null>(null);
  const [keyMark, setKeyMark] = useState<number | null>(null);
  useResetHover(() => setHover(null));
  const mark = hover ?? keyMark;
  const now = c.rateAt;
  const windowMs = RANGES[range];
  const fine = c.speedHistory?.fine;
  const coarse = c.speedHistory?.coarse;
  const samples = useMemo(() => {
    if (range === '5m') return fine?.length ? fine : c.samples;
    return coarse?.length ? windowSamples(c.samples, coarse, now - windowMs, now) : c.samples;
  }, [range, fine, coarse, c.samples, now, windowMs]);

  const at = mark == null ? undefined : columns[mark];
  // A short column names its seconds, or both ends could read the same.
  const when = !at ? '峰值' : at.endAt - at.startAt < 60000 ? `${clockStr(at.startAt)}–${clockStr(at.endAt).slice(-2)}` : `${hmStr(at.startAt)}–${hmStr(at.endAt)}`;
  // The 30-second history only fills in for what this window has not measured itself.
  const top = useMemo(() => {
    const since = now - windowMs;
    let i = 0;
    const gaps = range === '5m' ? [] : (coarse ?? []).filter((x) => {
      const from = x.from ?? x.at;
      if (from < since || x.at > now) return false;
      while (i < c.samples.length && c.samples[i].at <= from) i++;
      return !(i < c.samples.length && (c.samples[i].from ?? c.samples[i].at) < x.at);
    });
    const all = [...c.samples, ...gaps];
    return { down: peak(all, since, 'down'), up: peak(all, since, 'up') };
  }, [c.samples, coarse, range, now, windowMs]);
  const { down, up } = at ?? top;

  const onMove = (e: MouseEvent<HTMLDivElement>) => setHover(columnAt(columns, e.clientX - e.currentTarget.getBoundingClientRect().left));
  const onKeyDown = (e: KeyboardEvent) => {
    const last = columns.length - 1;
    const to = { ArrowLeft: Math.max(0, (mark ?? last + 1) - 1), ArrowRight: Math.min(last, (mark ?? last - 1) + 1), Home: 0, End: last }[e.key];
    if (e.key === 'Escape') setKeyMark(null);
    else if (to == null || last < 0) return;
    else setKeyMark(to);
    setHover(null);
    e.preventDefault();
  };

  return (
    <>
      <div className="hero-state rate-bar">
        {status}
        <Segmented
          ariaLabel="速率时段"
          value={range}
          onChange={(next) => {
            setRange(next);
            setHover(null);
            setKeyMark(null);
            if (next !== '5m') void c.refreshSpeedHistory?.(!coarse?.length);
          }}
          options={[
            { value: '5m', label: '5 分钟' },
            { value: '1h', label: '1 小时' },
            { value: '12h', label: '12 小时' },
          ]}
        />
      </div>
      {children}
      <div className="rate-panel">
        <div className="rate-meta">
          <div className="rate-read num" {...tip(at ? '该时段的平均速率' : '所选时段内的最高速率')}>
            <span>{when}</span>
            <span className="is-down"><Icon name="arrowDown" size={13} />{metric(showRate(down))}</span>
            <span className="is-up"><Icon name="arrowUp" size={13} />{metric(showRate(up))}</span>
          </div>
          {action}
        </div>
        <div
          className="rate-plot"
          role="img"
          tabIndex={0}
          aria-label={`速率曲线，${when}${at ? '平均' : ''}下载 ${showRate(down)}，上传 ${showRate(up)}。左右方向键查看各时刻`}
          onMouseMove={onMove}
          onMouseLeave={() => setHover(null)}
          onKeyDown={onKeyDown}
          onFocus={(e) => {
            if (e.currentTarget.matches(':focus-visible') && columns.length > 0) {
              setHover(null);
              setKeyMark(prev => prev ?? columns.length - 1);
            }
          }}
          onBlur={(e) => {
            if (document.activeElement !== e.currentTarget) setKeyMark(null);
          }}
        >
          <RateCurve samples={samples} now={now} windowMs={windowMs} slotMs={range === '5m' ? RATE_BEAT_MS : 30000} mark={mark} onColumns={setColumns} />
        </div>
      </div>
    </>
  );
}
