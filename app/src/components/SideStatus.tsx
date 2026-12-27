import { metric } from './metric';
import { memo, useId } from 'react';
import { Icon } from './Icon';
import { tip } from './Tooltip';
import { showBytes, showRate } from '../client/display';
import { stateLabel, type SpeedSample } from '../client/types';
import { RATE_BEAT_MS, type Client } from '../client/useClient';

const W = 180;
const AXIS = 27;
const SPAN_MS = 44 * RATE_BEAT_MS;

/** Use actual timestamps. Do not connect a pause, a sleep or a restarted core
 * across the chart as though it had been continuously sampled. */
function trace(samples: SpeedSample[], now: number, key: 'down' | 'up', height: number) {
  const peak = Math.max(64 * 1024, ...samples.map(s => s[key]));
  let line = '', fill = '', part = '', from = 0, px = 0, py = 0;
  const finish = () => {
    if (!part) return;
    line += part;
    fill += `${part}L${px.toFixed(1)},${AXIS}L${from.toFixed(1)},${AXIS}Z`;
  };
  samples.forEach((s, i) => {
    const x = W * (1 - (now - s.at) / SPAN_MS);
    const y = AXIS - height * s[key] / peak;
    if (!i || (s.from != null ? s.from > samples[i - 1].at : s.at - samples[i - 1].at > RATE_BEAT_MS * 1.25)) {
      finish();
      from = Math.max(0, W * (1 - (now - (s.from ?? s.at)) / SPAN_MS));
      part = `M${from.toFixed(1)},${y.toFixed(1)}L${x.toFixed(1)},${y.toFixed(1)}`;
    } else {
      const mid = ((px + x) / 2).toFixed(1);
      part += `C${mid},${py.toFixed(1)} ${mid},${y.toFixed(1)} ${x.toFixed(1)},${y.toFixed(1)}`;
    }
    px = x;
    py = y;
  });
  finish();
  return { line, fill };
}

function RateCurve({ samples, now }: { samples: SpeedSample[]; now: number }) {
  const id = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const recent = samples.filter(s => s.at >= now - SPAN_MS && s.at <= now);
  const down = trace(recent, now, 'down', 24);
  const up = trace(recent, now, 'up', -11);
  return (
    <svg className="ss-curve" viewBox={`0 0 ${W} 40`} preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id={id + 'd'} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="var(--down)" stopOpacity="0.42" />
          <stop offset="1" stopColor="var(--down)" stopOpacity="0.04" />
        </linearGradient>
        <linearGradient id={id + 'u'} x1="0" y1="1" x2="0" y2="0">
          <stop offset="0" stopColor="var(--up)" stopOpacity="0.36" />
          <stop offset="1" stopColor="var(--up)" stopOpacity="0.04" />
        </linearGradient>
      </defs>
      <line x1="0" x2={W} y1={AXIS} y2={AXIS} />
      {recent.length > 1 && (
        <>
          <path className="is-fill" d={down.fill} style={{ fill: `url(#${id}d)` }} />
          <path className="is-fill" d={up.fill} style={{ fill: `url(#${id}u)` }} />
          <path className="is-down" d={down.line} />
          <path className="is-up" d={up.line} />
        </>
      )}
    </svg>
  );
}

export const SideStatus = memo(function SideStatus({ c }: { c: Client }) {
  const s = c.status;
  const state = s?.runtime.state;
  const running = state === 'running';
  const starting = c.kernelRestarting || c.busy.has('core') || state === 'starting';
  // An unreachable core (no status, IPC failure) or a core reporting `error` is a
  // fault; a healthy core that is simply stopped is not.
  const unreachable = !starting && c.coreUnreachable;
  const faulted = !starting && (unreachable || state === 'error');
  const stopped = !starting && !faulted && state !== 'running';
  const label = starting ? '重启中…' : unreachable ? '内核未响应' : faulted ? '内核错误' : stopped ? '已停止' : c.rateStale ? '速率已过期' : stateLabel(state);
  const reason = unreachable ? c.statusError || c.error : '';
  const disabled = !c.hasHost || starting;
  const memory = running ? showBytes(s?.runtime.memory_bytes) : '—';

  return (
    <section
      className="side-status"
      data-state={starting ? 'starting' : faulted ? 'error' : stopped ? 'stopped' : state ?? 'stopped'}
      aria-label={'内核：' + label + (reason ? '（' + reason + '）' : '')}
    >
      <div className="ss-line" {...(reason ? tip(reason) : {})}>
        <i className="ss-dot" />
        <span className="ss-state">{label}</span>
        <span className="ss-mem num">{metric(memory)}</span>
      </div>
      <RateCurve now={c.rateAt} samples={running ? c.speedHistory?.fine ?? [] : []} />
      <div className="ss-rates num">
        <span className="is-down"><i aria-hidden="true">↓</i>{metric(running ? showRate(s?.traffic.down_rate) : '—')}</span>
        <span className="is-up"><i aria-hidden="true">↑</i>{metric(running ? showRate(s?.traffic.up_rate) : '—')}</span>
      </div>
      <button
        type="button"
        className={'ss-restart' + (starting ? ' spin' : '')}
        disabled={disabled}
        {...tip(starting ? '重启中…' : '重启内核')}
        aria-label={starting ? '重启中…' : '重启内核'}
        onClick={() => void c.restartCore()}
      >
        <Icon name="refresh" size={13} />
      </button>
    </section>
  );
});
