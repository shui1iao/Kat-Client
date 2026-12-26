import { formatHostPort } from '../lib/netAddr';
import { SoftwareUpdateCard, type SoftwareUpdateController } from '../components/SoftwareUpdates';
import { showBytes, showUptime } from '../client/display';
import { useEffect, useRef, useState, type RefObject } from 'react';
import { PageBar } from '../components/PageBar';
import { Icon } from '../components/Icon';
import { ProbeSettings } from '../components/ProbeSettings';
import { ProxyBypass } from '../components/ProxyBypass';
import { desktopExtras } from '../client/settings';
import { NetworkSettings, TunExcludeSettings } from '../components/NetworkSettings';
import { HotkeySettings } from '../components/HotkeySettings';
import { SniffSettingsCard } from '../components/DnsTools';
import { RoutingDatabases } from '../components/RoutingDatabases';
import { Diagnostics } from '../components/Diagnostics';
import { Card, Empty, Segmented, Select, SettingSwitch, StableText } from '../components/ui';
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
      title="内核运行状态"
      className="kernel-settings"
      extra={
        <button
          type="button"
          className={'btn sm' + (restarting ? ' spin' : '')}
          disabled={!c.hasHost || restarting}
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
          <dd className="num">{running ? showUptime(s?.runtime.uptime_ms) : '—'}</dd>
        </div>
        <div>
          <dt>内存占用</dt>
          <dd className="num">{running ? showBytes(s?.runtime.memory_bytes) : '—'}</dd>
        </div>
      </dl>

      <div className="kernel-entries">
        {(['http', 'socks', ...((c.source?.client.mixed_port ?? 0) > 0 || (s?.local?.mixed?.port ?? 0) > 0 ? ['mixed' as const] : [])] as const).map((k) => (
          <div key={k}>
            <span>{k === 'mixed' ? 'Mixed' : k.toUpperCase()} 本地监听入口</span>
            <span className="kernel-entry-value">
              <b className="num">{s?.local?.[k] ? formatHostPort(s.local[k].host, s.local[k].port) || '—' : '—'}</b>
              <KState tone={s?.local?.[k]?.ready ? 'ok' : 'muted'} label={s?.local?.[k]?.ready ? '就绪' : '未就绪'} />
            </span>
          </div>
        ))}
      </div>

      <div className="kernel-file">
        <div>
          <span>配置文件路径</span>
          <span className="path-text">{c.doc.path || '未连接'}</span>
        </div>
        <button
          type="button"
          className="btn sm"
          disabled={!c.hasHost || c.busy.has('workspace')}
          onClick={() =>
            void c.run('workspace', async () => {
              await host<{ opened: boolean }>('workspace_open');
            })
          }
        >
          <Icon name="folder" size={13} />
          打开配置目录
        </button>
      </div>
    </Card>
  );
}

// A scroll should only update the tab strip, never re-render the entire form.
function SettingsTabs({ scrollRef, section, onSection }: {
  scrollRef: RefObject<HTMLDivElement | null>;
  section?: SettingsSection;
  onSection?: (s: SettingsSection) => void;
}) {
  const [active, setActive] = useState<SettingsSection>(section ?? 'general');
  const current = useRef(active);
  const localJump = useRef<SettingsSection | null>(null);
  const positions = useRef<{ key: SettingsSection; top: number }[]>([]);
  const target = useRef<SettingsSection | null>(null);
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
    const top = Math.min(pos.top, el.scrollHeight - el.clientHeight);
    target.current = smooth && Math.abs(el.scrollTop - top) > 1 ? key : null;
    el.scrollTo({ top, behavior: smooth ? 'smooth' : 'instant' });
  };
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const groups = [...el.querySelectorAll<HTMLElement>('[data-sec-id]')];
    const measure = () => {
      positions.current = groups.map(g => ({ key: g.dataset.secId as SettingsSection, top: g.offsetTop }));
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    groups.forEach(g => ro.observe(g));
    const release = () => { target.current = null; };
    const update = () => {
      if (target.current) return;
      const y = el.scrollTop;
      let key: SettingsSection = 'general';
      if (el.scrollHeight - y - el.clientHeight < 16) key = 'updates';
      else for (const pos of positions.current) if (pos.top <= y + 72) key = pos.key;
      select(key);
    };
    const controller = new AbortController();
    const options = { passive: true, signal: controller.signal };
    el.addEventListener('scroll', update, options);
    for (const event of ['scrollend', 'wheel', 'touchstart', 'pointerdown', 'keydown']) el.addEventListener(event, release, options);
    return () => { ro.disconnect(); controller.abort(); };
  }, [scrollRef]);
  useEffect(() => {
    if (section && localJump.current !== section) jump(section, false);
    localJump.current = null;
  }, [section]);
  return <PageBar tabs={<Segmented value={active} options={SETTINGS_SECTIONS} onChange={(key) => {
    localJump.current = section === key ? null : key;
    onSection?.(key);
    jump(key, !window.matchMedia('(prefers-reduced-motion: reduce)').matches);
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
  section,
  onSection,
}: {
  c: Client;
  updates: SoftwareUpdateController;
  theme: Theme;
  onTheme: (t: Theme) => void;
  motion: boolean;
  onMotion: (on: boolean) => void;
  locate: boolean;
  onLocate: (on: boolean) => void;
  section?: SettingsSection;
  onSection?: (s: SettingsSection) => void;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  // Re-read desktop preferences (autostart etc. can change outside Kat) whenever Settings opens.
  useEffect(() => {
    if (c.hasHost) void c.refreshDesktop().catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const [confirm, setConfirm] = useState<'install' | 'update' | 'uninstall' | 'quit' | null>(null);
  const service = c.network?.service;
  const prefs = c.desktop?.preferences;
  const extraPrefs = prefs ? desktopExtras(prefs) : null;

  const action = async () => {
    if (!confirm) return;
    const ok =
      confirm === 'quit'
        ? await c.run('window', () => host('window_action', { action: 'quit' }))
        : await c.os(confirm === 'install' || confirm === 'update' ? 'network_service_install' : 'network_service_uninstall');
    if (ok) setConfirm(null);
  };

  const autostartSub = c.desktop
    ? `Windows 启动项：${stateLabel(c.desktop.autostart.state)} · ${c.desktop.autostart.enabled ? '已注册' : '未注册'}`
    : '未连接桌面宿主';

  return (
    <div className="settings-page-v2">
      {/* Top Horizontal Quick-Jump Bar */}
      <SettingsTabs scrollRef={scrollRef} section={section} onSection={onSection} />

      {/* Single-Column Full-Width Card Stream */}
      <div className="settings-scroll" ref={scrollRef}>
        <div className="settings-stack">
          {/* 1. 常规 */}
          <div className="settings-group" data-sec-id="general">
            <Card title="外观与启动">
              {!prefs && <Empty>未连接</Empty>}
              <div className="set-row">
                <span className="set-row-copy">
                  <b>界面主题</b>
                  <small>切换深色、浅色或自动跟随 Windows 系统配色</small>
                </span>
                <Segmented
                  size="sm"
                  value={theme}
                  onChange={onTheme}
                  options={[
                    { value: 'system', label: '跟随系统' },
                    { value: 'dark', label: '深色' },
                    { value: 'light', label: '浅色' },
                  ]}
                />
              </div>

              <div className="set-row">
                <span className="set-row-copy">
                  <b>动态背景</b>
                  <small>新航线只绘制一次，关闭后直接显示静态航线</small>
                </span>
                <SettingSwitch ariaLabel="动态背景" on={motion} onToggle={onMotion} />
              </div>
              <div className="set-row">
                <span className="set-row-copy">
                  <b>自动定位航线起点</b>
                  <small>概览直连 ipwho.is，按公网 IP 估算城市。结果仅在内存保留一小时，关闭即清除。</small>
                </span>
                <SettingSwitch ariaLabel="自动定位航线起点" on={locate} onToggle={onLocate} />
              </div>

              <div className="set-row">
                <span className="set-row-copy">
                  <b>登录时启动</b>
                  <small>{autostartSub}</small>
                </span>
                <SettingSwitch
                  ariaLabel="登录时启动"
                  on={prefs?.launch_at_login ?? false}
                  locked={!prefs}
                  onToggle={(next) => c.setPreferences({ launch_at_login: next })}
                />
              </div>
              {c.desktop?.autostart.error && <LocalError text={c.desktop.autostart.error} />}

              <div className="set-row">
                <span className="set-row-copy">
                  <b>静默启动</b>
                  <small>开机登录自启时静默驻留系统托盘，平时手动打开仍正常显示主窗口</small>
                </span>
                <SettingSwitch
                  ariaLabel="静默启动"
                  on={prefs?.start_hidden ?? false}
                  locked={!prefs}
                  onToggle={(next) => c.setPreferences({ start_hidden: next })}
                />
              </div>

              <label className="set-row">
                <span className="set-row-copy">
                  <b>关闭窗口行为</b>
                  <small>点击右上角关闭按钮时的默认动作</small>
                </span>
                <Select
                  className="inp set-inp-md"
                  ariaLabel="关窗行为"
                  disabled={!prefs}
                  value={prefs?.close_action ?? 'tray'}
                  onChange={(v) => void c.setPreferences({ close_action: v as 'tray' | 'quit' })}
                  options={[
                    { value: 'tray', label: '最小化到托盘' },
                    { value: 'quit', label: '恢复网络并退出' },
                  ]}
                />
              </label>

              <div className="set-row">
                <span className="set-row-copy">
                  <b>记忆窗口位置与尺寸</b>
                  <small>下次打开主窗口时恢复上次关闭时的屏幕位置与宽高</small>
                </span>
                <SettingSwitch
                  ariaLabel="记忆窗口"
                  on={extraPrefs?.remember_window ?? false}
                  locked={!prefs}
                  onToggle={(next) => c.setPreferences({ remember_window: next })}
                />
              </div>

              <label className="set-row">
                <span className="set-row-copy">
                  <b>托盘图标左键点击</b>
                  <small>单击任务栏通知区域 Kat 图标的响应方式</small>
                </span>
                <Select
                  className="inp set-inp-md"
                  ariaLabel="托盘左击"
                  disabled={!prefs}
                  value={extraPrefs?.tray_click ?? 'show'}
                  onChange={(v) => void c.setPreferences({ tray_click: v as 'show' | 'toggle' })}
                  options={[
                    { value: 'show', label: '显示窗口' },
                    { value: 'toggle', label: '显示 / 隐藏' },
                  ]}
                />
              </label>

              <div className="set-row">
                <span className="set-row-copy">
                  <b>应用生命周期</b>
                  <small>退出 Kat 时会自动清理系统代理与 TUN 接管路由</small>
                </span>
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
              </div>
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
            <Card title="Windows 网络服务">
              <div className="set-row">
                <span className="set-row-copy">
                  <b>特权服务状态</b>
                  <small>负责免 UAC 弹窗快速切换 TUN 虚拟网卡与底层路由</small>
                </span>
                <KState
                  tone={service?.state === 'running' ? 'ok' : service?.installed ? 'warn' : 'muted'}
                  label={stateLabel(service?.state)}
                />
              </div>
              <div className="set-row">
                <b>系统代理底层状态</b>
                <span className="muted">{stateLabel(c.network?.system_proxy.state)}</span>
              </div>
              <div className="set-row">
                <b>TUN 虚拟网卡状态</b>
                <span className="muted">{stateLabel(c.network?.tun.state)}</span>
              </div>
              {c.network?.system_proxy.error && <LocalError text={c.network.system_proxy.error} />}
              {c.network?.tun.error && <LocalError text={c.network.tun.error} />}
              <LocalError text={typeof (service as any)?.error === 'string' ? (service as any).error : ''} />
              <div className="set-row">
                <span className="set-row-copy">
                  <b>服务安装维护</b>
                  <small>更新或卸载 Windows 系统服务</small>
                </span>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn sm"
                    disabled={!c.hasHost || !service || c.busy.has('network')}
                    onClick={() => setConfirm(service?.installed ? 'update' : 'install')}
                  >
                    <StableText current={service?.installed ? '更新服务' : '安装服务'} items={['安装服务', '更新服务']} />
                  </button>
                  <button
                    type="button"
                    className="btn sm danger"
                    disabled={!c.hasHost || !service?.installed || c.busy.has('network')}
                    onClick={() => setConfirm('uninstall')}
                  >
                    卸载服务
                  </button>
                </div>
              </div>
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
              ? '更新 Kat · 安装程序'
              : confirm === 'install'
                ? '安装 Kat · 安装程序'
                : confirm === 'uninstall'
                  ? '卸载网络服务 · UAC'
                  : '退出 Kat'
          }
          close={() => setConfirm(null)}
          busy={c.busy.has('network') || c.busy.has('window')}
          save={() => void action()}
          saveLabel={
            confirm === 'update'
              ? '查看安装说明'
              : confirm === 'install'
                ? '查看安装说明'
                : confirm === 'uninstall'
                  ? '确认卸载'
                  : '确认退出'
          }
        >
          <span>
            {confirm === 'quit'
              ? '恢复网络并退出'
              : confirm === 'update'
                ? '请先保存或取消草稿，然后运行 Kat Setup 安装程序。新版支持运行中请求确认并正常保存退出；更新会短暂中断代理连接，完成后恢复原运行状态。旧 c22/c24 首次升级需手动正常退出。更新沿用原安装目录，不删除配置和历史。'
                : confirm === 'install'
                  ? '双击 Kat Setup 安装程序安装程序和网络服务。首次安装可选择安全的专用目录；实际系统变更单独请求 Windows 授权。旧版正在运行时请先正常退出；支持安全交接的新版会在 Kat 中请求确认。'
                  : '此操作仅卸载网络服务，不删除程序和用户配置。完整卸载请正常退出 Kat 后，在 Windows 设置的“已安装的应用”中卸载 Kat。'}
          </span>
          <LocalError text={c.error} />
        </Modal>
      )}
    </div>
  );
}
