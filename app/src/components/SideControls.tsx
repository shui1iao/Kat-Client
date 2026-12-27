import { memo, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { tip } from './Tooltip';
import { Icon } from './Icon';
import { Segmented, Switch } from './ui';
import { measureDropdown, useDismissablePopup } from '../lib/floating';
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
  const busy = c.busy.has('network');
  const running = c.status?.runtime.state === 'running';
  const sysReady = running && Boolean(c.status?.local?.http?.ready);
  const tunReady = running && Boolean(c.status?.local?.socks?.ready);
  const [netPending, setNetPending] = useState<{ key: 'sysproxy' | 'tun'; enabled: boolean } | null>(null);

  const toggle = (key: 'sysproxy' | 'tun', enabled: boolean) => {
    if (netPending || busy) return;
    setNetPending({ key, enabled });
    void c.os(key === 'tun' ? 'tun_set' : 'system_proxy_set', { enabled }).finally(() => setNetPending(null));
  };

  const sysShown = netPending?.key === 'sysproxy' ? netPending.enabled : !!sys?.enabled;
  const { on: tunOn, cleaning } = tunControl(tun);
  const tunState = netPending?.key === 'tun' ? (netPending.enabled ? 'starting' : 'stopping') : tunPhase(tun);
  const tunShown = !tunState && !!tun?.enabled;
  const tunDisabled = !tun || busy || !!netPending || cleaning || (!tun.error && !tunOn && (!tunReady || !service?.installed));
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
  const tunHelp = tunHint && tunOn && !cleaning && !netPending ? `${tunHint}，点击关闭 TUN` : tunHint;

  if (collapsed) {
    const sysDisabled = !sys || busy || !!netPending || (!sys.error && !sys.enabled && !sysReady);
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
          {...tip(sysError || '系统代理：' + (sysShown ? '开' : '关'))}
        >
          <Icon name="monitor" size={17} />
        </button>
        <button
          type="button"
          className={'rail-btn' + (tunShown ? ' on' : '') + (tunTransition ? ' is-transition' : '') + (tunError ? ' has-error' : '')}
          disabled={tunDisabled}
          onClick={() => toggle('tun', !tunOn)}
          aria-pressed={tunShown}
          aria-label={tunHelp || 'TUN'}
          data-toggle="tun"
          {...tip(tunHelp || (!service?.installed && !tunShown ? 'TUN：需先在设置中安装网络服务' : 'TUN：' + (tunShown ? '开' : '关')))}
        >
          <Icon name="shield" size={17} />
        </button>
      </div>
    );
  }

  return (
      <div className="net-toggles" role="group" aria-label="入站接管开关">
        <button
          type="button"
          className={'net-switch' + (sysShown ? ' on' : '') + (sysError ? ' has-error' : '')}
          disabled={!sys || busy || !!netPending || (!sys.error && !sys.enabled && !sysReady)}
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
              (!service?.installed && !tunShown ? 'TUN：需先在设置中安装网络服务' : null),
          )}
        >
          {tunError && (
            <span className="net-warning" {...tip(tunError)}>
              <Icon name="alert" size={13} />
            </span>
          )}
          <span className="ns-label">{tunLabel}</span>
          <Switch on={tunShown} />
        </button>
      </div>
  );
});

/** Proxy mode, always at the same place in the title bar; global mode adds its exit group to the left. */
export const ModeControl = memo(function ModeControl({ c, onOpenGlobalGroup }: { c: Client; onOpenGlobalGroup?: (groupName?: string) => void }) {
  const mode = c.status?.mode ?? c.source?.client.mode;
  const running = c.status?.runtime.state === 'running';
  const modes: Mode[] = ['rule', 'global', 'direct'];
  const [pending, setPending] = useState<Mode | null>(null);
  const [menuPos, setMenuPos] = useState<ReturnType<typeof measureDropdown>>(null);
  const pillRef = useRef<HTMLButtonElement>(null);
  const popRef = useRef<HTMLDivElement>(null);

  const shown = pending ?? mode;
  const saving = !!pending || c.doc.saving || c.busy.has('save');
  const locked = !c.connected || saving || c.doc.installing || c.doc.uncertain || c.appRestarting;
  useEffect(() => {
    if (locked || shown !== 'global') setMenuPos(null);
  }, [locked, shown]);
  const pick = (m: Mode) => {
    if (mode === m || locked) return;
    setMenuPos(null);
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

  const groups = c.source?.kernel.groups ?? [];
  const globalGroup = c.source?.client.global_group || groups[0]?.name;
  const runningGroups = running ? c.status?.groups ?? [] : [];
  const runtimeNodeNames = (c.status?.nodes ?? []).map((n) => n.name);
  const groupNames = groups.map((g) => g.name);
  const resolvedGlobalNode = globalGroup
    ? resolveGroupPath(globalGroup, runningGroups, runtimeNodeNames, groupNames).node
    : null;

  useDismissablePopup(!!menuPos, pillRef, popRef, () => setMenuPos(null));

  // Keyboard model of a listbox popup: focus enters the current option, arrows
  // move, Home/End jump, Enter/Space choose (native button), Tab/Escape close.
  useEffect(() => {
    if (!menuPos) return;
    const pop = popRef.current;
    const target = pop?.querySelector<HTMLElement>('.kat-opt[aria-selected="true"]') ?? pop?.querySelector<HTMLElement>('.kat-opt');
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'nearest' });
  }, [!!menuPos]);
  const onPopKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const items = [...(popRef.current?.querySelectorAll<HTMLElement>('.kat-opt:not(:disabled)') ?? [])];
    if (!items.length) return;
    const i = items.indexOf(document.activeElement as HTMLElement);
    const go = (n: number) => { e.preventDefault(); items[(n + items.length) % items.length].focus(); };
    if (e.key === 'ArrowDown') go(i + 1);
    else if (e.key === 'ArrowUp') go(i < 0 ? items.length - 1 : i - 1);
    else if (e.key === 'Home') go(0);
    else if (e.key === 'End') go(items.length - 1);
    else if (e.key === 'Tab' || e.key === 'Escape') { e.preventDefault(); setMenuPos(null); pillRef.current?.focus({ preventScroll: true }); }
  };

  const toggleGlobalMenu = () => {
    if (locked || menuPos || !pillRef.current) {
      setMenuPos(null);
      return;
    }
    setMenuPos(measureDropdown(pillRef.current, { gap: 6, margin: 10, minBelow: 220, minMaxH: 120, capMaxH: 300 }));
  };

  const selectGlobalGroup = (name: string) => {
    if (locked || c.doc.saving) return;
    setMenuPos(null);
    pillRef.current?.focus({ preventScroll: true });
    if (name === c.source?.client.global_group) return;
    void c.edit((d) => {
      d.client.global_group = name;
    }, c.reportOperationError);
  };

  return (
    <div className="mode-control">
      {shown === 'global' && (
        <button
          ref={pillRef}
          type="button"
          className={'global-group-pill' + (menuPos ? ' is-open' : '')}
          aria-haspopup="listbox"
          aria-expanded={!!menuPos}
          disabled={locked}
          onClick={toggleGlobalMenu}
          onKeyDown={(e) => {
            if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !menuPos) {
              e.preventDefault();
              toggleGlobalMenu();
            }
          }}
          {...tip(
            globalGroup
              ? `全局出口：${c.label(globalGroup)}${resolvedGlobalNode ? ' → ' + c.label(resolvedGlobalNode) : ''}`
              : '选择全局策略组',
          )}
        >
          <span className="global-pill-label">
            {globalGroup ? c.label(globalGroup) : '选择策略组'}
            {resolvedGlobalNode && resolvedGlobalNode !== globalGroup ? ` · ${c.label(resolvedGlobalNode)}` : ''}
          </span>
          <Icon name="chevDown" size={12} />
        </button>
      )}
      <Segmented
        role="radiogroup"
        ariaLabel="代理模式"
        className="mode-seg"
        busy={saving}
        disabled={locked}
        value={shown}
        onChange={pick}
        options={modes.map((m) => ({
          value: m,
          label: MODE_LABEL[m],
          checked: mode === m,
          itemProps: { 'data-mode': m },
        }))}
      />
      {shown === 'global' && !locked &&
        menuPos &&
        createPortal(
          <div
            ref={popRef}
            className={'kat-pop global-pop' + (menuPos.up ? ' up' : '')}
            role="listbox"
            aria-label="全局策略组"
            onKeyDown={onPopKey}
            style={{ left: menuPos.left, top: menuPos.top, bottom: menuPos.bottom, width: menuPos.width, minWidth: menuPos.width, maxHeight: menuPos.maxHeight }}
          >
            {groups.map((g) => {
              const cur = g.name === globalGroup;
              const leaf = resolveGroupPath(g.name, runningGroups, runtimeNodeNames, groupNames).node;
              return (
                <button
                  key={g.name}
                  type="button"
                  role="option"
                  aria-selected={cur}
                  className={'kat-opt' + (cur ? ' cur' : '')}
                  onClick={() => selectGlobalGroup(g.name)}
                  {...tip(c.label(g.name) + (leaf ? ' → ' + c.label(leaf) : ''), true)}
                >
                  <span className="global-opt-copy">
                    <b>{c.label(g.name)}</b>
                    {leaf && <em>{c.label(leaf)}</em>}
                  </span>
                </button>
              );
            })}
            {onOpenGlobalGroup && (
              <>
                <div className="kat-pop-sep" />
                <button
                  type="button"
                  className="kat-opt global-opt-more"
                  onClick={() => {
                    setMenuPos(null);
                    onOpenGlobalGroup(globalGroup);
                  }}
                >
                  <span>在策略组中切换节点…</span>
                  <Icon name="chevRight" size={13} />
                </button>
              </>
            )}
          </div>,
          document.body,
        )}
    </div>
  );
});
