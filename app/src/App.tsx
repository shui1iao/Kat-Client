import { useSoftwareUpdates, SoftwareUpdateLayer } from './components/SoftwareUpdates';
import { OperationError } from './components/OperationError';
import { Modal } from './components/Editors';
import { useEffect, useState } from 'react';
import { TitleBar, useWindowDrag } from './components/TitleBar';
import { Sidebar, PAGE_IDS, PAGE_LABEL, type PageId } from './components/Sidebar';
import { ModeControl, NetToggles } from './components/SideControls';
import { Orbit } from './components/Orbit';
import { useOrbitOrigin } from './client/useOrbitOrigin';
import { useMotion } from './lib/motion';
import { SideStatus } from './components/SideStatus';
import { Dashboard, type ConnTab } from './pages/Dashboard';
import { useNetworkDiagnostics } from './components/NetworkDiagnostics';
import { Policies } from './pages/Policies';
import { Rules } from './pages/Rules';
import { Config } from './pages/Config';
import { Nodes } from './pages/Nodes';
import { Settings, type SettingsSection } from './pages/Others';
import { Connections } from './pages/Connections';
import { Logs, type LogTab } from './pages/Logs';
import { Dns, type DnsTab } from './pages/Dns';
import { useClient } from './client/useClient';
import { useTheme } from './lib/theme';
import { useSidebar } from './lib/sidebar';
import { TooltipHost } from './components/Tooltip';
import { installInputModality } from './lib/inputModality';
import { installExitGhosts } from './lib/exitGhost';
import { trackPress } from './lib/continuity';
import { installScrollFade } from './lib/scrollFade';
import { EditorSessionContext } from './components/Editors';
import { ErrorBoundary } from './components/ErrorBoundary';
import { CoreFaultBanner } from './components/CoreFault';

function parseRouteHash(): {
  page: PageId;
  rulesTab?: 'rules' | 'resources';
  settingsSection?: SettingsSection;
  logTab?: LogTab;
  dnsTab?: DnsTab;
} {
  const raw = location.hash.replace('#', '');
  if (raw === 'resources') return { page: 'rules', rulesTab: 'resources' };
  if (raw === 'kernel') return { page: 'settings', settingsSection: 'kernel' };
  if (raw.startsWith('settings-')) {
    const sec = raw.slice('settings-'.length) as SettingsSection;
    if (['general', 'network', 'dns', 'kernel', 'updates'].includes(sec)) {
      return { page: 'settings', settingsSection: sec };
    }
  }
  if (raw === 'logs-kernel') return { page: 'logs', logTab: 'kernel' };
  if (raw === 'logs-conn') return { page: 'logs', logTab: 'conn' };
  if (raw === 'logs-events') return { page: 'logs', logTab: 'events' };
  if (raw === 'dns-cache') return { page: 'dns', dnsTab: 'cache' };
  if (raw === 'dns-settings') return { page: 'dns', dnsTab: 'settings' };
  if (PAGE_IDS.includes(raw as PageId)) return { page: raw as PageId };
  return { page: 'overview' };
}

export default function App() {
  useEffect(installInputModality, []);
  useEffect(installExitGhosts, []);
  useEffect(trackPress, []);
  useEffect(installScrollFade, []);
  const initial = parseRouteHash();
  const [page, setPage] = useState<PageId>(initial.page);
  const [rulesTab, setRulesTab] = useState<'rules' | 'resources'>(initial.rulesTab ?? 'rules');
  const [settingsSection, setSettingsSection] = useState<SettingsSection>(initial.settingsSection ?? 'general');
  const [logTab, setLogTab] = useState<LogTab>(initial.logTab ?? 'conn');
  const [dnsTab, setDnsTab] = useState<DnsTab>(initial.dnsTab ?? 'recent');
  const [connTab, setConnTab] = useState<ConnTab>('active');
  const [selectedConnId, setSelectedConnId] = useState<number | null>(null);
  const [selectedGroupName, setSelectedGroupName] = useState<string | null>(null);

  const [theme, setTheme] = useTheme();
  const [motion, setMotion] = useMotion();
  const c = useClient(page === 'connections');
  const diagnostics = useNetworkDiagnostics();
  const sidebar = useSidebar();

  useEffect(() => {
    const onHash = () => {
      const next = parseRouteHash();
      setPage(next.page);
      if (next.rulesTab) setRulesTab(next.rulesTab);
      if (next.settingsSection) setSettingsSection(next.settingsSection);
      if (next.logTab) setLogTab(next.logTab);
      if (next.dnsTab) setDnsTab(next.dnsTab);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => {
      if (c.doc.dirty || c.doc.draftFilename || c.doc.editing || c.doc.saving) {
        e.preventDefault();
        e.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [c.doc]);

  const drag = useWindowDrag(c);
  const updates = useSoftwareUpdates(c);

  const go = (p: PageId) => {
    if (p === 'rules' && location.hash === '#resources') {
      // keep hash if explicitly opened via #resources unless user clicked sidebar
    }
    if (location.hash !== '#' + p) location.hash = p;
    setPage(p);
  };

  const running = c.status?.runtime.state === 'running';
  const orbitOrigin = useOrbitOrigin(page === 'overview' && c.hasHost && running);
  const activeCount = running ? c.status?.connections?.active ?? c.status?.connections?.items?.length ?? 0 : 0;

  return (
    <EditorSessionContext.Provider value={c.doc}>
      <div className="app" inert={c.doc.installing || c.appRestarting || c.quitCleanupPending || c.errorQueue.length > 0}>
        <div inert={!!updates.data?.preparing} className={'body ' + (sidebar.collapsed ? 'sidebar-collapsed' : 'sidebar-expanded')}>
          <Orbit
            c={c}
            open={page === 'overview'}
            animated={motion}
            origin={orbitOrigin.origin}
            collapsed={sidebar.collapsed}
          />
          <Sidebar
            collapsed={sidebar.collapsed}
            onToggle={sidebar.toggle}
            page={page}
            onGo={(p) => {
              if (p === 'rules') setRulesTab('rules');
              go(p);
            }}
            onDrag={drag}
            activeConnections={running ? activeCount : null}
            configDirty={c.doc.dirty}
            hasUpdate={(updates.data?.rows ?? []).some((r) => Boolean(r && r.offer && r.latest && r.latest !== r.current))}
            controls={<NetToggles c={c} collapsed={sidebar.collapsed} />}
            footer={<SideStatus c={c} />}
          />
          <div className="workspace">
            <TitleBar c={c} title={PAGE_LABEL[page]}>
              <ModeControl
                c={c}
                onOpenGlobalGroup={(groupName) => {
                  if (groupName) setSelectedGroupName(groupName);
                  go('policies');
                }}
              />
            </TitleBar>
            <main className="main">
              <div className={'content page-' + page}>
                <CoreFaultBanner c={c} />
                <ErrorBoundary scope="page" resetKey={page} onHome={page === 'overview' ? undefined : () => go('overview')}>
                {page === 'overview' && (
                  <Dashboard
                    c={c}
                    diagnostics={diagnostics}
                    origin={orbitOrigin}
                    onConnections={(tab, connId) => {
                      setConnTab(tab);
                      if (connId !== undefined) setSelectedConnId(connId);
                      go('connections');
                    }}
                  />
                )}
                {page === 'policies' && (
                  <Policies c={c} selectedGroup={selectedGroupName} onSelectGroup={setSelectedGroupName} />
                )}
                {page === 'nodes' && <Nodes c={c} />}
                {page === 'rules' && <Rules c={c} view={rulesTab} onView={setRulesTab} />}
                {page === 'connections' && (
                  <Connections
                    c={c}
                    tab={connTab}
                    onTab={setConnTab}
                    selectedId={selectedConnId}
                    onSelectId={setSelectedConnId}
                  />
                )}
                {page === 'dns' && <Dns c={c} tab={dnsTab} onTab={setDnsTab} />}
                {page === 'logs' && <Logs c={c} tab={logTab} onTab={setLogTab} />}
                {page === 'config' && <Config c={c} />}
                {page === 'settings' && (
                  <Settings
                    c={c}
                    updates={updates}
                    theme={theme}
                    onTheme={setTheme}
                    motion={motion}
                    onMotion={setMotion}
                    locate={orbitOrigin.enabled}
                    onLocate={orbitOrigin.toggle}
                    section={settingsSection}
                    onSection={setSettingsSection}
                  />
                )}
                </ErrorBoundary>
              </div>
            </main>
          </div>
        </div>
        <TooltipHost />
        <SoftwareUpdateLayer
          u={updates}
          onOpen={() => {
            setSettingsSection('updates');
            go('settings');
            requestAnimationFrame(() => document.querySelector('.software-update-card')?.scrollIntoView({ block: 'nearest' }));
          }}
        />
      </div>
      {c.errorQueue[0] && <OperationError key={c.errorQueue[0]} error={c.errorQueue[0]} close={c.dismissError} />}
      {c.quitCleanupPending && (
        <Modal title="退出 Kat" size="sm" closable={false}>
          <p>正在完成网络清理…</p>
        </Modal>
      )}
      {c.doc.installing && !updates.data?.preparing && (
        <Modal title="安装 / 更新网络服务" size="sm" closable={false}>
          <p>正在安装，请完成 Windows 授权。</p>
        </Modal>
      )}
    </EditorSessionContext.Provider>
  );
}
