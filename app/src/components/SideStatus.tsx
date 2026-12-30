import { metric } from './metric';
import { memo } from 'react';
import { RateCurve } from '../charts/RateCurve';
import { Menu } from './Menu';
import { IconButton, MenuItem } from './ui';
import { tip } from './Tooltip';
import { showBytes, showDuration, showRate } from '../client/display';
import type { SpeedSample } from '../client/types';
import { RATE_BEAT_MS } from '../client/realtime';
import type { Client } from '../client/useClient';

const NO_SAMPLES: SpeedSample[] = [];

/** Live rates, then the core: its state, its memory, its menu and its power key. */
export const SideStatus = memo(function SideStatus({ c, ratesShown, onSettings }: {
  c: Client;
  /** The overview has the full chart; there the small one keeps its place but is not drawn. */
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
  const locked = !c.hasHost || starting || unread || c.busy.has('network');
  const memory = showBytes(s?.runtime.memory_bytes);
  const power = running ? '停止内核' : '启动内核';

  return (
    <section
      className="side-status"
      data-state={starting ? 'starting' : faulted ? 'error' : running ? 'running' : 'stopped'}
      aria-label={'内核：' + label + (reason ? '（' + reason + '）' : '')}
    >
      <div className={'ss-live' + (ratesShown ? '' : ' is-away')}>
        <RateCurve now={c.rateAt} samples={running && ratesShown ? c.speedHistory?.fine ?? NO_SAMPLES : NO_SAMPLES} windowMs={44 * RATE_BEAT_MS} slotMs={RATE_BEAT_MS} />
        <dl className="ss-rates num">
          <dt className="is-down">下载</dt>
          <dd>{metric(running ? showRate(s?.traffic.down_rate) : '—')}</dd>
          <dt className="is-up">上传</dt>
          <dd>{metric(running ? showRate(s?.traffic.up_rate) : '—')}</dd>
        </dl>
      </div>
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
          <div className="core-card">
            <b>内核{label}</b>
            <dl className="num">
              <dt>版本</dt>
              <dd>{s?.runtime.core_version ?? '—'}</dd>
              <dt>内存占用</dt>
              <dd>{running ? metric(memory) : '—'}</dd>
              <dt>已运行</dt>
              <dd>{running ? showDuration(s?.runtime.uptime_ms) : '—'}</dd>
            </dl>
          </div>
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
