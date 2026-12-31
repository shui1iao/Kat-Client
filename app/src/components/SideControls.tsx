import { memo, useState } from 'react';
import { tip } from './Tooltip';
import { Icon } from './Icon';
import { Segmented, Select, Switch } from './ui';
import { MODE_LABEL, type Mode } from '../client/types';
import { resolveGroupPath } from '../client/groupDisplay';
import { tunControl, tunPhase } from '../client/tray';
import { errorText } from '../lib/errors';
import type { Client } from '../client/useClient';

/** System proxy and TUN switches; icon buttons when the sidebar is collapsed. */
export const NetToggles = memo(function NetToggles({ c, collapsed = false }: { c: Client; collapsed?: boolean }) {
  const network = c.network;
  const sys = network?.system_proxy;
  const tun = network?.tun;
  const service = network?.service;
  const busy = c.checkingNetwork || c.busy.has('network') || c.busy.has('core');
  const running = c.status?.runtime.state === 'running';
  // A stopped core is started first; one that is starting, failing or unreachable is not.
  const startable = c.status?.runtime.state === 'stopped' && !c.busy.has('core');
  const sysReady = running && Boolean(c.status?.local?.http?.ready);
  const tunReady = running && Boolean(c.status?.local?.socks?.ready);
  const [netPending, setNetPending] = useState<{ key: 'sysproxy' | 'tun'; enabled: boolean } | null>(null);

  const toggle = (key: 'sysproxy' | 'tun', enabled: boolean) => {
    if (netPending || busy) return;
    setNetPending({ key, enabled });
    void c.intercept(key === 'tun' ? 'tun' : 'proxy', enabled).finally(() => setNetPending(null));
  };

  // Until a stopped core runs, nothing goes through it: the switch waits.
  const sysWaits = netPending?.key === 'sysproxy' && netPending.enabled && !running;
  const sysShown = netPending?.key === 'sysproxy' ? netPending.enabled && !sysWaits : !!sys?.enabled;
  const { on: tunOn, cleaning } = tunControl(tun);
  const tunState = netPending?.key === 'tun' ? (netPending.enabled ? 'starting' : 'stopping') : tunPhase(tun);
  const tunShown = !tunState && !!tun?.enabled;
  const tunDisabled = !tun || busy || !!netPending || cleaning || (!tun.error && !tunOn && (!(tunReady || startable) || !service?.installed));
  const cleanupHint = cleaning ? '正在清理 TUN，请稍后再切换' : '';
  const tunTransition = !!tunState && tunState !== 'error';
  const tunLabel = tunState ? `TUN ${{
    waiting_network: '等待网络', recovering: '恢复中', starting: '启动中', stopping: '关闭中',
    cleanup_pending: '清理中', error: '异常',
  }[tunState]}` : 'TUN';

  const sysError = sys?.error ? errorText({ code: sys.error }) : '';
  const tunError = tunState !== 'error' ? '' : tun?.error ? errorText({ code: tun.error })
    : tun?.state === 'egress_bind_unsafe' ? '物理出口校验未通过，TUN 暂停接管' : 'TUN 接管异常';
  const tunHint = cleanupHint || tunError || (tunState ? tunLabel : '');
  const tunHelp = tunHint && tunOn && !cleaning && !netPending && !busy ? `${tunHint}，点击关闭 TUN` : tunHint;

  const sysDisabled = !sys || busy || !!netPending || (!sys.error && !sys.enabled && !(sysReady || startable));
  if (collapsed) {
    return (
      <div className="side-rail-controls" role="group" aria-label="入站接管开关">
        <button
          type="button"
          className={'rail-btn' + (sysShown ? ' on' : '') + (netPending?.key === 'sysproxy' ? ' is-transition' : '') + (sysError ? ' has-error' : '')}
          disabled={sysDisabled}
          onClick={() => toggle('sysproxy', !sys?.enabled)}
          aria-pressed={sysShown}
          aria-label="系统代理"
          data-toggle="sysproxy"
          {...tip(sysError || '系统代理：' + (!sys ? '状态未知' : sysShown ? '开' : '关'))}
        >
          <Icon name="shield" size={18} />
        </button>
        <button
          type="button"
          className={'rail-btn' + (tunShown ? ' on' : '') + (tunTransition ? ' is-transition' : '') + (tunError ? ' has-error' : '')}
          disabled={tunDisabled}
          onClick={() => toggle('tun', !tunOn)}
          aria-pressed={tunShown}
          aria-label={tunHelp || 'TUN'}
          data-toggle="tun"
          {...tip(tunHelp || (!tun ? 'TUN：状态未知' : !service?.installed && !tunShown ? 'TUN：需先在设置中安装网络服务' : 'TUN：' + (tunShown ? '开' : '关')))}
        >
          <Icon name="tun" size={18} />
        </button>
      </div>
    );
  }

  return (
      <div className="net-toggles" role="group" aria-label="入站接管开关">
        <button
          type="button"
          className={'net-switch' + (sysShown ? ' on' : '') + (sysWaits ? ' is-transition' : '') + (sysError ? ' has-error' : '')}
          disabled={sysDisabled}
          onClick={() => toggle('sysproxy', !sys?.enabled)}
          aria-pressed={sysShown}
          data-toggle="sysproxy"
          {...tip(sysError || null)}
        >
          {sysError && (
            <span className="net-warning" {...tip(sysError)}>
              <Icon name="alert" size={13} />
            </span>
          )}
          <Icon name="shield" size={18} stroke={1.6} />
          <span className="ns-label">系统代理</span>
          <Switch on={sysShown} />
        </button>

        <button
          type="button"
          className={
            'net-switch' +
            (tunShown ? ' on' : '') +
            (tunTransition ? ' is-transition' : '') +
            (tunError ? ' has-error' : '')
          }
          disabled={tunDisabled}
          onClick={() => toggle('tun', !tunOn)}
          aria-pressed={tunShown}
          data-toggle="tun"
          aria-label={tunHelp || 'TUN'}
          {...tip(
            tunHelp ||
              (tun && !service?.installed && !tunShown ? 'TUN：需先在设置中安装网络服务' : null),
          )}
        >
          {tunError && (
            <span className="net-warning" {...tip(tunError)}>
              <Icon name="alert" size={13} />
            </span>
          )}
          <Icon name="tun" size={18} stroke={1.6} />
          <span className="ns-label">{tunLabel}</span>
          <Switch on={tunShown} />
        </button>
      </div>
  );
});

/** Proxy mode at the top of the sidebar. The row below says where traffic goes; it is there in every mode,
 *  so nothing under it moves when the mode changes. */
export const ModeControl = memo(function ModeControl({ c, collapsed = false, onOpenGlobalGroup, onOpenRules }: { c: Client; collapsed?: boolean; onOpenGlobalGroup: (groupName?: string) => void; onOpenRules: () => void }) {
  const mode = c.status?.mode ?? c.source?.client.mode;
  const [pending, setPending] = useState<Mode | null>(null);
  const shown = pending ?? mode;
  const saving = !!pending || c.doc.saving || c.busy.has('save');
  const locked = !c.connected || c.checkingStatus || saving || c.doc.installing || c.doc.uncertain || c.appRestarting;
  const pick = (m: Mode) => {
    if (mode === m || locked) return;
    setPending(m);
    void c.edit((d) => {
      d.client.mode = m;
      if (m === 'global') {
        const gs = d.kernel.groups ?? [];
        if (gs.length && (!d.client.global_group || !gs.some((g) => g.name === d.client.global_group))) {
          d.client.global_group = gs[0].name;
        }
      }
    }, c.reportOperationError).finally(() => setPending(null));
  };

  if (collapsed) {
    const label = '代理模式：' + (shown ? MODE_LABEL[shown] : '未连接');
    return (
      <div className="side-rail-controls rail-mode">
        <Select
          className="rail-btn"
          trigger={shown ? MODE_LABEL[shown].slice(0, 1) : '—'}
          ariaLabel={label}
          tipText={label}
          beside
          live={false}
          disabled={locked}
          value={shown ?? 'rule'}
          onChange={pick}
          options={MODES.map((m) => ({ value: m, label: MODE_LABEL[m] }))}
        />
        {shown === 'global' && <GlobalGroup c={c} locked={locked} onOpen={onOpenGlobalGroup} collapsed />}
      </div>
    );
  }

  return (
    <div className="mode-control">
      <Segmented
        block
        role="radiogroup"
        ariaLabel="代理模式"
        className="mode-seg"
        busy={saving}
        disabled={locked}
        value={shown}
        onChange={pick}
        options={MODES.map((m) => ({
          value: m,
          label: MODE_LABEL[m],
          checked: mode === m,
          itemProps: { 'data-mode': m },
        }))}
      />
      {shown === 'global' ? (
        <GlobalGroup c={c} locked={locked} onOpen={onOpenGlobalGroup} />
      ) : shown === 'direct' ? (
        <div className="mode-to">
          <Icon name="direct" size={16} />
          <span>全部直连</span>
        </div>
      ) : (
        <button type="button" className="mode-to is-link" onClick={onOpenRules}>
          <Icon name="rules" size={16} />
          <span>按规则分流</span>
          <Icon name="chevRight" size={14} />
        </button>
      )}
    </div>
  );
});

const MODES: Mode[] = ['rule', 'global', 'direct'];

function GlobalGroup({ c, locked, onOpen, collapsed = false }: { c: Client; locked: boolean; onOpen: (groupName?: string) => void; collapsed?: boolean }) {
  const groups = c.source?.kernel.groups ?? [];
  const current = c.source?.client.global_group || groups[0]?.name;
  const running = c.status?.runtime.state === 'running' ? c.status.groups ?? [] : [];
  const nodeNames = (c.status?.nodes ?? []).map((n) => n.name);
  const groupNames = groups.map((g) => g.name);
  const leaf = (name: string) => {
    const node = resolveGroupPath(name, running, nodeNames, groupNames).node;
    return node && node !== name ? c.label(node) : null;
  };
  return (
    <Select
      {...(collapsed && { className: 'rail-btn', trigger: <Icon name="layers" size={17} />, tipText: `全局策略组：${current ? c.label(current) : '未选择'}`, beside: true })}
      ariaLabel="全局策略组"
      placeholder="选择策略组"
      live={false}
      disabled={locked}
      value={current ?? ''}
      onChange={(name) => {
        if (locked || name === c.source?.client.global_group) return;
        void c.edit((d) => {
          d.client.global_group = name;
        }, c.reportOperationError);
      }}
      options={[
        ...groups.map((g) => ({ value: g.name, label: c.label(g.name), hint: () => leaf(g.name) })),
        { value: '\0open', label: '在策略组中切换节点…', action: () => onOpen(current) },
      ]}
    />
  );
}
