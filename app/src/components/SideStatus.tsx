import { metric } from './metric';
import { memo, useId } from 'react';
import { Menu } from './Menu';
import { IconButton, MenuItem } from './ui';
import { tip } from './Tooltip';
import { showBytes, showRate } from '../client/display';
import type { Client } from '../client/useClient';
import { memoryPlot } from '../client/realtime';

// Relative core memory trend. Keep time gaps visible and avoid magnifying tiny fluctuations.
const MemoryCurve = memo(function MemoryCurve({ recent, samples, now, running }: {
  recent: Client['recentMemory']; samples: Client['memorySamples']; now: number; running: boolean;
}) {
  const points = memoryPlot(recent, samples, now);
  const values = points.map(p => p.bytes);
  const low = values.length ? Math.min(...values) : 0;
  const high = values.length ? Math.max(...values) : 0;
  const span = Math.max(high - low, 4 * 1024 * 1024, high * 0.08);
  const center = Math.max(span / 2, (low + high) / 2);
  const y = (bytes: number) => 16 - 23 * (bytes - center) / span;
  const gradient = useId();
  let path = '', area = '';
  // Close each continuous run separately so missing samples leave the fill empty too.
  for (let i = 0; i < points.length;) {
    const start = points[i].x.toFixed(2);
    let run = `M${start} ${y(points[i].bytes).toFixed(2)}h0`;
    for (i++; i < points.length && !points[i].gap; i++) {
      run += `L${points[i].x.toFixed(2)} ${y(points[i].bytes).toFixed(2)}`;
    }
    path += run;
    area += `${run}V32H${start}Z`;
  }
  const last = points.at(-1);
  const range = recent === undefined ? '最近 1 分钟' : '最近 1 分钟运行采样';
  const label = `内核内存 · ${range}` + (last ? ` · ${showBytes(low)} – ${showBytes(high)}` : ' · 暂无数据')
    + (last && !running ? ' · 上次记录' : points.some(p => p.gap) ? ' · 断开处无采样' : '');
  return (
    <div className="ss-memory" {...tip(label)}>
      <svg width="100%" height="100%" viewBox="0 0 154 32" preserveAspectRatio="none" role="img" aria-label={label}>
        <defs>
          <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="currentColor" stopOpacity="0.36" />
            <stop offset="1" stopColor="currentColor" stopOpacity="0.03" />
          </linearGradient>
        </defs>
        <path d={area} fill={`url(#${gradient})`} />
        <path d={path} stroke="currentColor" fill="none" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
        {running && last?.live && <circle cx={last.x} cy={y(last.bytes)} r="2.5" fill="currentColor" />}
      </svg>
    </div>
  );
});

/** Live rates, then the core: its state, its memory, its menu and its power key. */
export const SideStatus = memo(function SideStatus({ c, ratesShown, onSettings }: {
  c: Client;
  /** The expanded sidebar always shows its own live rates, including on the overview. */
  ratesShown: boolean;
  onSettings: () => void;
}) {
  const s = c.status;
  const state = s?.runtime.state;
  const running = state === 'running';
  const starting = c.kernelRestarting || c.busy.has('core') || state === 'starting';
  // An unreachable core (no status, IPC failure) or a core reporting `error` is a
  // fault; a healthy core that is simply stopped is not.
  const unreachable = !starting && c.coreUnreachable;
  const faulted = !starting && (unreachable || state === 'error');
  // Before the first reading nothing is known, so nothing can be started either.
  const unread = !s && !unreachable;
  const label = starting ? '处理中…' : unread ? '连接中…' : unreachable ? '未响应' : faulted ? '错误' : !running ? '已停止' : c.rateStale ? '数据过期' : '运行中';
  const reason = unreachable ? c.statusError || c.error : '';
  const locked = !c.hasHost || c.checkingStatus || starting || unread || c.busy.has('network');
  const memory = showBytes(s?.runtime.memory_bytes);
  const power = running ? '停止内核' : '启动内核';

  return (
    <section
      className="side-status"
      data-state={starting ? 'starting' : faulted ? 'error' : running ? 'running' : 'stopped'}
      aria-label={'内核：' + label + (reason ? '（' + reason + '）' : '')}
    >
      {ratesShown && (
        <dl className="ss-rates num">
          <dt className="is-down">下载</dt>
          <dd>{metric(running ? showRate(s?.traffic.down_rate) : '—')}</dd>
          <dt className="is-up">上传</dt>
          <dd>{metric(running ? showRate(s?.traffic.up_rate) : '—')}</dd>
        </dl>
      )}
      {ratesShown && <MemoryCurve now={c.memoryAt} recent={c.recentMemory} samples={c.memorySamples ?? []} running={running} />}
      <div className="ss-line">
        <Menu
          label="内核"
          align="start"
          trigger={(props) => (
            <button type="button" className="ss-core" aria-label="内核菜单" {...props} {...tip(reason || null)}>
              <i className="ss-dot" />
              <span>内核</span>
              <span className="ss-mem num">{running && !c.rateStale && !starting ? metric(memory) : label}</span>
            </button>
          )}
        >
          {running || faulted ? (
            <MenuItem icon="refresh" disabled={locked} onClick={() => void c.restartCore()}>重启内核</MenuItem>
          ) : null}
          <MenuItem icon="power" disabled={locked || unreachable} onClick={() => void (running ? c.stopCore() : c.startCore())}>{power}</MenuItem>
          <MenuItem icon="settings" onClick={onSettings}>内核设置</MenuItem>
        </Menu>
        <IconButton
          icon="power"
          label={power}
          className={'ss-power' + (running ? ' is-on' : '')}
          disabled={locked || unreachable}
          onClick={() => void (running ? c.stopCore() : c.startCore())}
        />
      </div>
    </section>
  );
});
