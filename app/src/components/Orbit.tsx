import { memo, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { OrbitOrigin } from '../client/useOrbitOrigin';
import { latencyTone } from '../lib/format';
import { orbitPins } from '../client/orbit';
import { MAIN_WINDOW_SHOWN_EVENT, type Client } from '../client/useClient';
import { Globe, type GlobeState } from '../lib/globe';
import { bareName, isoToFlag, regionName, regionOf } from '../lib/region';
import type { FlowPick } from '../charts/FlowChart';
import { useContextMenu } from './Menu';
import { MenuItem } from './ui';
import { showRate } from '../client/display';
import { tip } from './Tooltip';

const LAND = './orbit/land.jpg';
// Time-zone fallback when the city is unavailable.
const HOME = { lat: 31, lon: -new Date().getTimezoneOffset() / 4 };

/** The planet behind 概览. Away from it the canvas is hidden and draws nothing. */
export const Orbit = memo(function Orbit({
  c,
  open: home,
  origin,
  animated,
  collapsed,
  onConnections,
}: {
  c: Client;
  open: boolean;
  origin: OrbitOrigin | null;
  animated: boolean;
  collapsed: boolean;
  onConnections: (pick: FlowPick) => void;
}) {
  const base = useRef<HTMLCanvasElement>(null);
  const fx = useRef<HTMLCanvasElement>(null);
  const fallback = useRef<HTMLCanvasElement>(null);
  const labels = useRef(new Map<string, HTMLElement>());
  const globe = useRef<Globe | null>(null);

  const [shown, setShown] = useState<string | null>(null);

  const pins = home ? orbitPins(c) : [];
  const picked = pins.some((p) => p.id === shown) ? shown : null;
  const state: GlobeState = {
    focus: picked,
    left: collapsed ? 70 : 210,
    light: document.documentElement.dataset.theme === 'light',
    animated,
    home: origin ?? HOME,
    pins,
  };
  const menu = useContextMenu(c.source);
  // The canvas reports a mark by its region; the label registers what that region offers.
  const menuFor = useRef(menu.open);
  menuFor.current = menu.open;
  const openNow = useRef(home);
  const syncVisible = useRef(() => {});
  const latest = useRef(state);
  latest.current = state;

  useLayoutEffect(() => {
    if (!base.current || !fx.current || !fallback.current) return;
    const g = new Globe(
      base.current, fx.current, fallback.current, LAND,
      (id) => labels.current.get(id) ?? null,
      (id) => setShown((old) => (id && id !== old ? id : null)),
      (id, x, y) => menuFor.current(id, regionName(id) ?? id, { x, y }, labels.current.get(id) ?? null),
      latest.current,
    );
    globe.current = g;
    const root = document.documentElement;
    // High contrast hides the planet; it must not keep drawing underneath.
    const contrast = window.matchMedia('(forced-colors: active)');
    const visibility = () => g.setVisible(openNow.current && !contrast.matches && !document.hidden && root.dataset.katWindowHidden !== 'true');
    syncVisible.current = visibility;
    const observer = new MutationObserver((changes) => {
      if (changes.some(change => change.attributeName === 'data-kat-window-hidden')) visibility();
      g.set({ ...latest.current, light: root.dataset.theme === 'light' });
    });
    observer.observe(root, { attributes: true, attributeFilter: ['data-theme', 'data-kat-window-hidden'] });
    contrast.addEventListener('change', visibility);
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, visibility);
    visibility();
    return () => {
      observer.disconnect();
      contrast.removeEventListener('change', visibility);
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, visibility);
      g.dispose();
      globe.current = null;
    };
  }, []);

  useLayoutEffect(() => globe.current?.set(state));
  useLayoutEffect(() => {
    openNow.current = home;
    syncVisible.current();
    if (!home) globe.current?.leave();
  }, [home]);

  useEffect(() => setShown(null), [home]);
  useEffect(() => {
    if (!picked) return;
    const close = (e: KeyboardEvent) => e.key === 'Escape' && setShown(null);
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [picked]);

  return (
    <div className={home ? 'orbit' : 'orbit is-away'}>
      <canvas ref={base} aria-hidden="true" />
      <canvas ref={fx} className="orbit-routes" aria-hidden="true" />
      <canvas ref={fallback} className="orbit-static" aria-hidden="true" hidden />
      {pins.map((p) => (
        <button
          key={p.id}
          type="button"
          // The same facts are in the panels; the planet stays out of the tab order.
          tabIndex={-1}
          className={'orbit-pin' + (picked === p.id ? ' is-open' : '')}
          aria-label={`${regionName(p.id)}，主要节点 ${p.label}，节点延迟 ${p.probe == null ? '未知' : p.probe + ' ms'}，地区速率 ${p.rate == null ? '未知' : showRate(p.rate)}，地区连接 ${p.connections}`}
          {...tip(picked === p.id ? undefined : `主要节点 ${p.label}，延迟 ${p.probe == null ? '未知' : p.probe + ' ms'}`)}
          data-short={p.probe != null && p.probe >= 1000 ? true : undefined}
          aria-expanded={picked === p.id}
          onClick={() => setShown(picked === p.id ? null : p.id)}
          onContextMenu={menu.on(p.id, regionName(p.id) ?? p.id, () => (
            <RegionMenu c={c} region={p.id} onConnections={p.connections ? () => onConnections({ column: 'region', key: p.id, label: regionName(p.id) ?? p.id }) : undefined} />
          ))}
          ref={(el) => {
            if (el) labels.current.set(p.id, el);
            else labels.current.delete(p.id);
          }}
        >
          <span className="op-line op-head">
            <span>{isoToFlag(p.id)} {regionName(p.id)}</span>
            <b className="num op-latency"><small aria-hidden="true">节点延迟</small><span className={'lat-' + latencyTone(p.probe)}>{p.probe == null ? '—' : `${Math.round(p.probe)} ms`}</span></b>
          </span>
          <span className="op-line"><span>主要节点</span><b {...tip(picked === p.id ? p.label : undefined, true)}>{bareName(p.label)}</b></span>
          <span className="op-line"><span>地区速率</span><b className="num">{showRate(p.rate)}</b></span>
          <span className="op-line"><span>地区连接</span><b className="num">{p.connections}</b></span>
        </button>
      ))}
      {menu.element}
    </div>
  );
});

/** What can be done with a region: measure it, look at its connections, or send a policy group there. */
function RegionMenu({ c, region, onConnections }: { c: Client; region: string; onConnections?: () => void }) {
  const here = (name: string) => (regionOf(c.label(name)) ?? regionOf(name))?.iso === region;
  const nodes = (c.status?.nodes ?? []).filter((n) => here(n.name));
  // Pick the first fastest member in configuration order. Avoid a full
  // node scan on every sort comparison when opening a large region menu.
  const latency = new Map(nodes.map(n => [n.name, n.probe_error ? Infinity : n.probe_ms ?? Infinity]));
  const targets = (c.status?.groups ?? []).filter((g) => g.type === 'select').flatMap((g) => {
    let best: string | undefined, lowest = Infinity;
    for (const { name } of g.members) {
      if (!here(name)) continue;
      const ms = latency.get(name) ?? Infinity;
      if (best === undefined || ms < lowest) { best = name; lowest = ms; }
    }
    return best ? [{ group: g.name, best, current: !!g.current && here(g.current) }] : [];
  });
  return (
    <>
      <MenuItem icon="bolt" disabled={c.probeLocked || !nodes.length || c.busy.has('probe.nodes')} onClick={() => void c.probeNodes(nodes.map((n) => n.name))}>测速</MenuItem>
      <MenuItem icon="connections" disabled={!onConnections} onClick={onConnections}>查看连接</MenuItem>
      {targets.map((t) => (
        <MenuItem key={t.group} icon="layers" disabled={c.checkingStatus || t.current} onClick={() => void c.selectMember(t.group, t.best)}>
          {t.current ? `${c.label(t.group)} 已在使用此地区` : `${c.label(t.group)} 切换到 ${c.label(t.best)}`}
        </MenuItem>
      ))}
    </>
  );
}
