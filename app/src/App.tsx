import { useSoftwareUpdates, SoftwareUpdateLayer, UpdateNotices } from './components/SoftwareUpdates';
import { ToastHost } from './components/Toast';
import { OperationError } from './components/OperationError';
import { Modal } from './components/Editors';
import { startTransition, useCallback, useEffect, useRef, useState } from 'react';
import { TitleBar, useWindowDrag } from './components/TitleBar';
import { Sidebar, PAGE_IDS, PAGE_LABEL, type PageId } from './components/Sidebar';
import { ModeControl, NetToggles } from './components/SideControls';
import { Orbit } from './components/Orbit';
import { useOrbitOrigin } from './client/useOrbitOrigin';
import { useMotion } from './lib/motion';
import { SideStatus } from './components/SideStatus';
import { Dashboard } from './pages/Dashboard';
import type { FlowPick } from './charts/FlowChart';
import { useNetworkDiagnostics } from './components/NetworkDiagnostics';
import { Policies } from './pages/Policies';
import { Rules } from './pages/Rules';
import { Config } from './pages/Config';
import { Nodes } from './pages/Nodes';
import { Settings, SETTINGS_SECTIONS, type SettingsNavigation, type SettingsSection } from './pages/Others';
import { Connections, type ConnTab } from './pages/Connections';
import { Logs, type LogTab } from './pages/Logs';
import { Dns, type DnsTab } from './pages/Dns';
import { useClient } from './client/useClient';
import { useTheme } from './lib/theme';
import { useSidebar } from './lib/sidebar';
import { TooltipHost } from './components/Tooltip';
import { installInputModality } from './lib/inputModality';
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
    if (SETTINGS_SECTIONS.some(({ value }) => value === sec)) {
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
  useEffect(trackPress, []);
  useEffect(installScrollFade, []);
  const [initial] = useState(parseRouteHash);
  const [page, selectPage] = useState<PageId>(initial.page);
  // The long settings form and the editor can yield between components. Keep
  // the previous page intact until the next one is actually ready to show.
  const setPage = useCallback((next: PageId) => {
    if (next === 'settings' || next === 'config') startTransition(() => selectPage(next));
    else selectPage(next);
  }, []);
  const [rulesTab, setRulesTab] = useState<'rules' | 'resources'>(initial.rulesTab ?? 'rules');
  // Remember the selected section across pages. A local tab click must not
  // invalidate the app and every control in the long settings form.
  const settingsNav = useRef<SettingsNavigation>({ key: initial.settingsSection ?? 'general' });
  const requestSettings = useCallback((key: SettingsSection) => {
    settingsNav.current.key = key;
    settingsNav.current.open?.(key);
  }, []);
  const [logTab, setLogTab] = useState<LogTab>(initial.logTab ?? 'conn');
  const [dnsTab, setDnsTab] = useState<DnsTab>(initial.dnsTab ?? 'recent');
  const [connTab, setConnTab] = useState<ConnTab>('active');
  // Connection IDs start over in every kernel instance. Keep the selection
  // across page changes, but never open an unrelated row with the same ID.
  const [selectedConn, setSelectedConn] = useState<{ instance?: string; id: number } | null>(null);
  const [connPick, setConnPick] = useState<FlowPick | null>(null);
  const [selectedGroupName, setSelectedGroupName] = useState<string | null>(null);

  const [theme, setTheme] = useTheme();
  const [motion, setMotion] = useMotion();
  const c = useClient(page === 'connections', page === 'overview');
  const connectionInstance = c.connectionSnapshot?.connection_instance;
  const diagnostics = useNetworkDiagnostics();
  const sidebar = useSidebar();

  useEffect(() => {
    const onHash = () => {
      const next = parseRouteHash();
      setPage(next.page);
      if (next.rulesTab) setRulesTab(next.rulesTab);
      if (next.settingsSection) requestSettings(next.settingsSection);
      if (next.logTab) setLogTab(next.logTab);
      if (next.dnsTab) setDnsTab(next.dnsTab);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, [setPage, requestSettings]);

  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => {
      if (c.doc.dirty || c.doc.draftFilename || c.doc.hasFormDrafts || c.doc.editing || c.doc.saving) {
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
    if (location.hash !== '#' + p) location.hash = p;
    setPage(p);
  };

  const openConnections = (pick: FlowPick | null) => {
    setConnPick(pick);
    setConnTab('active');
    go('connections');
  };

  const running = c.status?.runtime.state === 'running';
  const orbitOrigin = useOrbitOrigin(page === 'overview' && c.hasHost && running);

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
            onConnections={openConnections}
          />
          <Sidebar
            collapsed={sidebar.collapsed}
            onToggle={sidebar.toggle}
            page={page}
            onGo={(p) => {
              if (p === 'rules') setRulesTab('rules');
              if (p === 'connections') setConnPick(null);
              go(p);
            }}
            onDrag={drag}
            configDirty={c.doc.dirty}
            hasUpdate={(updates.data?.rows ?? []).some((r) => Boolean(r && r.offer && r.latest && r.latest !== r.current))}
            connections={running ? c.status?.connections.active : undefined}
            controls={
              <>
                <ModeControl
                  c={c}
                  collapsed={sidebar.collapsed}
                  onOpenGlobalGroup={(groupName) => {
                    if (groupName) setSelectedGroupName(groupName);
                    go('policies');
                  }}
                  onOpenRules={() => {
                    setRulesTab('rules');
                    go('rules');
                  }}
                />
                <NetToggles c={c} collapsed={sidebar.collapsed} />
              </>
            }
            footer={
              <SideStatus
                c={c}
                ratesShown={!sidebar.collapsed}
                onSettings={() => {
                  requestSettings('kernel');
                  go('settings');
                }}
              />
            }
          />
          <div className="workspace">
            <TitleBar c={c} title={PAGE_LABEL[page]} onTheme={setTheme} />
            <main className={page === 'overview' ? 'main is-home' : 'main'}>
              <div className={'content page-' + page}>
                <CoreFaultBanner c={c} />
                <ErrorBoundary scope="page" resetKey={page} onHome={page === 'overview' ? undefined : () => go('overview')}>
                {page === 'overview' && (
                  <Dashboard
                    c={c}
                    diagnostics={diagnostics}
                    moving={motion}
                    onConnections={openConnections}
                    onSubscriptions={() => go('nodes')}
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
                    pick={connPick}
                    onClearPick={() => setConnPick(null)}
                    selectedId={selectedConn && selectedConn.instance === connectionInstance ? selectedConn.id : null}
                    onSelectId={id => setSelectedConn(id === null ? null : { instance: connectionInstance, id })}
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
                    navigation={settingsNav}
                  />
                )}
                </ErrorBoundary>
              </div>
            </main>
          </div>
        </div>
        <TooltipHost />
        <SoftwareUpdateLayer u={updates} />
      </div>
      <ToastHost>
        <UpdateNotices
          u={updates}
          onOpen={() => {
            requestSettings('updates');
            go('settings');
          }}
        />
      </ToastHost>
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
