import { metric } from '../components/metric';
import { formatHostPort } from '../lib/netAddr';
import { SoftwareUpdateCard, type SoftwareUpdateController } from '../components/SoftwareUpdates';
import { showBytes, showDuration } from '../client/display';
import { useEffect, useRef, useState, type RefObject } from 'react';
import { PageBar } from '../components/PageBar';
import { reducedMotion } from '../lib/continuity';
import { Icon } from '../components/Icon';
import { ProbeSettings } from '../components/ProbeSettings';
import { ProxyBypass } from '../components/ProxyBypass';
import { desktopExtras } from '../client/settings';
import { NetworkSettings, TunExcludeSettings } from '../components/NetworkSettings';
import { HotkeySettings } from '../components/HotkeySettings';
import { SniffSettingsCard } from '../components/DnsTools';
import { RoutingDatabases } from '../components/RoutingDatabases';
import { Diagnostics } from '../components/Diagnostics';
import { Card, SettingRow, Empty, Segmented, Select, SettingSwitch, StableText } from '../components/ui';
import { KState } from '../components/labels';
import { LocalError, Modal } from '../components/Editors';
import { host } from '../client/ipc';
import { stateLabel } from '../client/types';
import type { Client } from '../client/useClient';
import type { Theme } from '../lib/theme';

export type SettingsSection = 'general' | 'network' | 'dns' | 'databases' | 'kernel' | 'updates';

export const SETTINGS_SECTIONS: { value: SettingsSection; label: string }[] = [
  { value: 'general', label: '常规' },
  { value: 'network', label: '网络与测速' },
  { value: 'dns', label: '域名嗅探' },
  { value: 'databases', label: '路由数据库' },
  { value: 'kernel', label: '内核与服务' },
  { value: 'updates', label: '更新与诊断' },
];

function KernelCard({ c }: { c: Client }) {
  const s = c.status;
  const running = s?.runtime.state === 'running';
  const restarting = c.kernelRestarting || c.busy.has('core');
  return (
    <Card
      icon="traffic" title="内核状态"
      className="kernel-settings"
      extra={
        <button
          type="button"
          className={'btn sm' + (restarting ? ' spin' : '')}
          disabled={!c.hasHost || c.checkingStatus || restarting || c.busy.has('network')}
          onClick={() => void c.restartCore()}
        >
          <Icon name="refresh" size={13} />
          <StableText current={restarting ? '重启中…' : '重启内核'} items={['重启内核', '重启中…']} />
        </button>
      }
    >
      {!c.connected && c.error && <LocalError text={c.error} />}
      <dl className="kernel-info">
        <div>
          <dt>状态</dt>
          <dd>
            <KState
              tone={running ? 'ok' : s?.runtime.state === 'starting' ? 'warn' : 'bad'}
              label={stateLabel(s?.runtime.state)}
            />
          </dd>
        </div>
        <div>
          <dt>内核版本</dt>
          <dd className="num">{s?.runtime.core_version ?? '—'}</dd>
        </div>
        <div>
          <dt>PID</dt>
          <dd className="num">{s?.runtime.pid ?? '—'}</dd>
        </div>
        <div>
          <dt>运行时长</dt>
          <dd className="num">{running ? showDuration(s?.runtime.uptime_ms) : '—'}</dd>
        </div>
        <div>
          <dt>内存占用</dt>
          <dd className="num">{metric(running ? showBytes(s?.runtime.memory_bytes) : '—')}</dd>
        </div>
      </dl>

      <div className="kernel-entries">
        {(['http', 'socks', ...((c.source?.client.mixed_port ?? 0) > 0 || (s?.local?.mixed?.port ?? 0) > 0 ? ['mixed' as const] : [])] as const).map((k) => (
          <div key={k}>
            <span>{k === 'mixed' ? 'Mixed' : k.toUpperCase()} 监听地址</span>
            <span className="kernel-entry-value">
              <b className="num">{s?.local?.[k] ? formatHostPort(s.local[k].host, s.local[k].port) || '—' : '—'}</b>
              <KState tone={s?.local?.[k]?.ready ? 'ok' : 'muted'} label={s?.local?.[k]?.ready ? '就绪' : '未就绪'} />
            </span>
          </div>
        ))}
      </div>

      <div className="kernel-file">
        <div>
          <span>配置文件</span>
          <span className="path-text">{c.doc.path || '未连接'}</span>
        </div>
        <button
          type="button"
          className="btn sm"
          {...c.workspaceAction}
        >
          <Icon name="folder" size={13} />
          打开配置目录
        </button>
      </div>
    </Card>
  );
}

export interface SettingsNavigation {
  key: SettingsSection;
  open?: (key: SettingsSection) => void;
}

// A scroll should only update the tab strip, never re-render the entire form.
function SettingsTabs({ scrollRef, navigation }: {
  scrollRef: RefObject<HTMLDivElement | null>;
  navigation: RefObject<SettingsNavigation>;
}) {
  const [active, setActive] = useState<SettingsSection>(() => navigation.current.key);
  const current = useRef(active);
  const positions = useRef<{ key: SettingsSection; top: number }[]>([]);
  const target = useRef<number | null>(null);
  const naturalEnd = useRef(0);
  const endSlack = 16;
  const trimSpace = (el: HTMLElement) => {
    // Never clamp a scroll in progress. Remove the temporary tail once the
    // viewport fits inside the real settings again, including after wheel input.
    if (!el.hasAttribute('data-end-jump') || el.scrollTop > Math.max(0, naturalEnd.current - endSlack)) return;
    el.removeAttribute('data-end-jump');
    el.style.removeProperty('--jump-top');
  };
  const select = (key: SettingsSection) => {
    if (current.current === key) return;
    current.current = key;
    setActive(key);
  };
  const jump = (key: SettingsSection, smooth: boolean) => {
    const el = scrollRef.current;
    const pos = positions.current.find(p => p.key === key);
    if (!el || !pos) return;
    select(key);
    const top = pos.top;
    const from = el.scrollTop;
    if (top > naturalEnd.current) {
      // In tall windows several groups can lie beyond the last natural scroll
      // position. Keep the previous anchor reachable during a smooth return.
      el.style.setProperty('--jump-top', `${Math.max(top, Math.ceil(from))}px`);
      el.setAttribute('data-end-jump', '');
    }
    // Only animate the arrival. Rasterizing every intervening screen on a
    // long jump takes over a second; the native scroller can settle one row.
    const distance = top - from;
    const approach = 64;
    target.current = smooth && Math.abs(distance) > 1 ? top : null;
    if (smooth && Math.abs(distance) > approach) {
      el.scrollTo({ top: top - Math.sign(distance) * approach, behavior: 'instant' });
    }
    el.scrollTo({ top, behavior: smooth ? 'smooth' : 'instant' });
  };
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const groups = [...el.querySelectorAll<HTMLElement>('[data-sec-id]')];
    const measure = () => {
      positions.current = groups.map(g => ({ key: g.dataset.secId as SettingsSection, top: g.offsetTop }));
      const last = groups.at(-1);
      if (!last) return;
      const visible = el.clientHeight - parseFloat(getComputedStyle(el).paddingBottom);
      naturalEnd.current = Math.max(0, last.offsetTop + last.offsetHeight - visible);
      // A resize during the short approach can clamp the scroll before its
      // destination. Resolve against the new layout, without another animation.
      if (target.current !== null) {
        const dest = positions.current.find(p => p.key === current.current);
        if (dest && (dest.top !== target.current || dest.top > el.scrollHeight - el.clientHeight + 1)) {
          jump(dest.key, false);
        }
      }
      if (target.current === null) trimSpace(el);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    groups.forEach(g => ro.observe(g));
    const release = () => { target.current = null; trimSpace(el); };
    const update = () => {
      const y = el.scrollTop;
      // The instant leg emits its own scrollend. Only the actual destination
      // or user input may release the anchor and its extra scroll room.
      if (target.current !== null) {
        if (Math.abs(y - target.current) <= 1) release();
        return;
      }
      trimSpace(el);
      let key: SettingsSection = 'general';
      if (!el.hasAttribute('data-end-jump') && el.scrollHeight - y - el.clientHeight < endSlack) key = 'updates';
      else for (const pos of positions.current) if (pos.top <= y + 72) key = pos.key;
      select(key);
    };
    const controller = new AbortController();
    const options = { passive: true, signal: controller.signal };
    el.addEventListener('scroll', update, options);
    for (const event of ['wheel', 'touchstart', 'pointerdown', 'keydown']) el.addEventListener(event, release, options);
    const nav = navigation.current;
    nav.open = key => jump(key, false);
    nav.open(nav.key);
    return () => { delete nav.open; ro.disconnect(); controller.abort(); };
  }, [scrollRef, navigation]);
  return <PageBar tabs={<Segmented value={active} options={SETTINGS_SECTIONS} onChange={(key) => {
    navigation.current.key = key;
    jump(key, !reducedMotion());
  }} />} />;
}

export function Settings({
  c,
  theme,
  onTheme,
  motion,
  onMotion,
  locate,
  onLocate,
  updates,
  navigation,
}: {
  c: Client;
  updates: SoftwareUpdateController;
  theme: Theme;
  onTheme: (t: Theme) => void;
  motion: boolean;
  onMotion: (on: boolean) => void;
  locate: boolean;
  onLocate: (on: boolean) => void;
  navigation: RefObject<SettingsNavigation>;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  // Re-read desktop preferences (autostart etc. can change outside Kat) whenever Settings opens.
  useEffect(() => {
    if (c.hasHost && !c.busy.has('preferences')) void c.refreshDesktop().catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [confirm, setConfirm] = useState<'install' | 'update' | 'uninstall' | 'quit' | null>(null);
  const service = c.network?.service;
  const serviceLocked = !c.hasHost || !service || c.checkingNetwork || c.busy.has('network') || c.busy.has('core');
  const prefs = c.desktop?.preferences;
  const extraPrefs = prefs ? desktopExtras(prefs) : null;
  const prefsLocked = !prefs || c.busy.has('preferences');
  const setupInfo = confirm === 'install' || confirm === 'update';

  const action = async () => {
    if (confirm !== 'quit' && confirm !== 'uninstall') return;
    const ok =
      confirm === 'quit'
        ? await c.run('window', () => host('window_action', { action: 'quit' }))
        : await c.os('network_service_uninstall');
    if (ok) setConfirm(null);
  };

  const startup = c.desktop?.autostart;
  const startupHint = startup && (startup.state === 'foreign' || startup.state === 'disabled' ||
    startup.state === 'error' || startup.enabled !== prefs?.launch_at_login)
    ? `Windows 启动项：${stateLabel(startup.state)}` : null;

  return (
    <div className="settings-page-v2">
      {/* Top Horizontal Quick-Jump Bar */}
      <SettingsTabs scrollRef={scrollRef} navigation={navigation} />

      {/* Single-Column Full-Width Card Stream */}
      <div className="settings-scroll" ref={scrollRef}>
        <div className="settings-stack">
          {/* 1. 常规 */}
          <div className="settings-group" data-sec-id="general">
            <Card icon="window" title="外观与启动">
              {!prefs && <Empty>未连接</Empty>}
              <SettingRow title="界面主题">
                <Segmented
                  ariaLabel="界面主题"
                  value={theme}
                  onChange={onTheme}
                  options={[
                    { value: 'system', label: '跟随系统' },
                    { value: 'dark', label: '深色' },
                    { value: 'light', label: '浅色' },
                  ]}
                />
              </SettingRow>

              <SettingRow title="航线动画">
                <SettingSwitch ariaLabel="航线动画" on={motion} onToggle={onMotion} />
              </SettingRow>
              <SettingRow title="自动定位航线起点" hint="打开概览时直连 ipwho.is 估算所在城市。结果仅在内存保留 1 小时，关闭即清除。">
                <SettingSwitch ariaLabel="自动定位航线起点" on={locate} onToggle={onLocate} />
              </SettingRow>

              <SettingRow title="开机自启" hint={startupHint}>
                <SettingSwitch
                  ariaLabel="开机自启"
                  on={prefs?.launch_at_login ?? false}
                  locked={prefsLocked}
                  onToggle={(next) => c.setPreferences({ launch_at_login: next })}
                />
              </SettingRow>
              {c.desktop?.autostart.error && <LocalError text={c.desktop.autostart.error} />}
              {!prefs && (['hotkeys', 'proxy-bypass'] as const).map(key => c.doc.formDrafts.has(key) && (
                <SettingRow key={key} title={key === 'hotkeys' ? '快捷键有未保存的更改' : '代理例外有未保存的更改'} hint="暂时无法读取桌面设置。">
                  <div className="row-actions">
                    <button type="button" className="btn sm" disabled={c.busy.has('preferences')} onClick={() => void c.refreshDesktop().catch(c.reportOperationError)}>重新读取</button>
                    <button type="button" className="btn sm" disabled={c.busy.has('preferences')} onClick={() => c.doc.discardUnavailableForm(key)}>取消更改</button>
                  </div>
                </SettingRow>
              ))}

              <SettingRow title="静默启动" hint="开机自启时只显示托盘图标。">
                <SettingSwitch
                  ariaLabel="静默启动"
                  on={prefs?.start_hidden ?? false}
                  locked={prefsLocked}
                  onToggle={(next) => c.setPreferences({ start_hidden: next })}
                />
              </SettingRow>

              <SettingRow title="关闭窗口时">
                <Select
                  className="inp set-inp-md"
                  ariaLabel="关闭窗口时"
                  disabled={prefsLocked}
                  value={prefs?.close_action ?? 'tray'}
                  onChange={(v) => void c.setPreferences({ close_action: v as 'tray' | 'quit' })}
                  options={[
                    { value: 'tray', label: '最小化到托盘' },
                    { value: 'quit', label: '恢复网络并退出' },
                  ]}
                />
              </SettingRow>

              <SettingRow title="记住窗口位置和大小">
                <SettingSwitch
                  ariaLabel="记住窗口位置和大小"
                  on={extraPrefs?.remember_window ?? false}
                  locked={prefsLocked}
                  onToggle={(next) => c.setPreferences({ remember_window: next })}
                />
              </SettingRow>

              <SettingRow title="单击托盘图标时">
                <Select
                  className="inp set-inp-md"
                  ariaLabel="单击托盘图标时"
                  disabled={prefsLocked}
                  value={extraPrefs?.tray_click ?? 'show'}
                  onChange={(v) => void c.setPreferences({ tray_click: v as 'show' | 'toggle' })}
                  options={[
                    { value: 'show', label: '显示窗口' },
                    { value: 'toggle', label: '显示或隐藏窗口' },
                  ]}
                />
              </SettingRow>

              <SettingRow title="恢复网络并退出">
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn sm danger"
                    disabled={!c.hasHost || c.busy.has('window')}
                    onClick={() => setConfirm('quit')}
                  >
                    退出 Kat
                  </button>
                </div>
              </SettingRow>
            </Card>
            <HotkeySettings c={c} />
          </div>

          {/* 2. 网络与测速 */}
          <div className="settings-group" data-sec-id="network">
            <NetworkSettings c={c} section="ports" />
            <TunExcludeSettings c={c} />
            <ProxyBypass c={c} />
            <ProbeSettings c={c} />
          </div>

          {/* 3. 域名嗅探 */}
          <div className="settings-group" data-sec-id="dns">
            <SniffSettingsCard c={c} />
          </div>

          {/* 4. 路由数据库 */}
          <div className="settings-group" data-sec-id="databases">
            <RoutingDatabases c={c} />
          </div>

          {/* 4. 内核与服务 */}
          <div className="settings-group" data-sec-id="kernel">
            <KernelCard c={c} />
            <Card icon="shield" title="Windows 网络服务">
              <SettingRow title="服务状态" hint="安装后，切换 TUN 无需每次授权。">
                <KState
                  tone={service?.state === 'running' ? 'ok' : service?.installed ? 'warn' : 'muted'}
                  label={stateLabel(service?.state)}
                />
              </SettingRow>
              <SettingRow title="系统代理">
                <span className="muted">{stateLabel(c.network?.system_proxy.state)}</span>
              </SettingRow>
              <SettingRow title="TUN 虚拟网卡">
                <span className="muted">{stateLabel(c.network?.tun.state)}</span>
              </SettingRow>
              {c.network?.system_proxy.error && <LocalError text={c.network.system_proxy.error} />}
              {c.network?.tun.error && <LocalError text={c.network.tun.error} />}
              <LocalError text={typeof (service as any)?.error === 'string' ? (service as any).error : ''} />
              <SettingRow title="管理网络服务">
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn sm"
                    disabled={serviceLocked}
                    onClick={() => setConfirm(service?.installed ? 'update' : 'install')}
                  >
                    <StableText current={service?.installed ? '更新服务' : '安装服务'} items={['安装服务', '更新服务']} />
                  </button>
                  <button
                    type="button"
                    className="btn sm danger"
                    disabled={serviceLocked || !service?.installed}
                    onClick={() => setConfirm('uninstall')}
                  >
                    卸载服务
                  </button>
                </div>
              </SettingRow>
            </Card>
          </div>

          {/* 5. 更新与诊断 */}
          <div className="settings-group" data-sec-id="updates">
            <SoftwareUpdateCard u={updates} />
            <Diagnostics c={c} part="summary" />
          </div>
        </div>
      </div>

      {confirm && (
        <Modal
          readOnly
          danger={confirm === 'uninstall'}
          size={confirm === 'quit' || confirm === 'uninstall' ? 'sm' : 'md'}
          title={
            confirm === 'update'
              ? '更新网络服务'
              : confirm === 'install'
                ? '安装网络服务'
                : confirm === 'uninstall'
                  ? '卸载网络服务'
                  : '退出 Kat'
          }
          close={() => setConfirm(null)}
          busy={!setupInfo && (c.busy.has('network') || c.busy.has('window'))}
          closeLabel={setupInfo ? '知道了' : '取消'}
          save={setupInfo ? undefined : () => void action()}
          saveDisabled={confirm === 'uninstall' && (serviceLocked || !service?.installed)}
          saveLabel={confirm === 'uninstall' ? '确认卸载' : '确认退出'}
        >
          <span>
            {confirm === 'quit'
              ? '退出前将关闭系统代理和 TUN，恢复原有网络设置。'
              : confirm === 'update'
                ? '请先保存或放弃草稿，再运行 Kat Setup。按提示确认退出；旧版若无提示，请先手动退出。更新会短暂中断代理，完成后恢复原运行状态，保留安装目录、配置和历史记录。'
                : confirm === 'install'
                  ? '请运行 Kat Setup，选择专用安装目录，并按 Windows 提示授权。如果 Kat 正在运行，请按提示退出；旧版请先手动退出。'
                  : '仅卸载网络服务，保留 Kat 和配置。请按 Windows 提示授权。如需卸载 Kat，请先退出，再到 Windows 设置的“已安装的应用”中卸载。'}
          </span>
          {!setupInfo && <LocalError text={c.error} />}
        </Modal>
      )}
    </div>
  );
}
