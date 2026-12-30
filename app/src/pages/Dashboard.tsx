import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { FlowChart, type FlowPick } from '../charts/FlowChart';
import { DomainRankList, TrafficDistribution } from '../charts/TrafficDistribution';
import { domainRanking, todayTraffic, usageStats, type UsageRange } from '../charts/traffic';
import { WeekBars } from '../charts/WeekBars';
import { SERIES_COLORS, countStr, showBytes, showDuration, showRate, trafficClock, trafficSlices } from '../client/display';
import { flowModel, type FlowSlots } from '../client/flow';
import type { ConnectionInfo, CoreStatus, Group } from '../client/types';
import type { Client } from '../client/useClient';
import { PolicyMiniIcon } from '../components/EntityIcons';
import { Icon } from '../components/Icon';
import { metric } from '../components/metric';
import { NetworkDiagnostics, type useNetworkDiagnostics } from '../components/NetworkDiagnostics';
import { RatePanel } from '../components/RatePanel';
import { Card, Empty, Segmented, Swap } from '../components/ui';
import { tip } from '../components/Tooltip';

type Panel = 'flow' | 'usage' | 'check';
type Rank = 'domain' | 'policy';
const PANELS: Panel[] = ['flow', 'usage', 'check'];
const NO_ITEMS: ConnectionInfo[] = [];

function policyDistribution(t: CoreStatus['traffic'] | undefined, groups: Group[] | undefined, label: Client['label']) {
  const meta = new Map((groups ?? []).map((g) => [label(g.name), { icon: g.icon as string | undefined, type: g.type }]));
  const raw = (t?.groups ?? []).map((g) => ({ ...g, name: label(g.name) }));
  if ((t?.direct_up || t?.direct_down) && !raw.some((g) => g.name.toLowerCase() === 'direct')) {
    raw.push({ name: 'direct', up: t?.direct_up ?? 0, down: t?.direct_down ?? 0 });
  }
  let n = 0;
  const slices = trafficSlices(raw).map((s) => {
    const kind = s.label === '直连' ? 'direct' : s.label.toLowerCase();
    const own = meta.get(s.label);
    if (kind === 'direct' || kind === 'reject') {
      return { ...s, label: kind === 'direct' ? 'Direct' : 'Reject', iconUrl: own?.icon, groupType: kind, color: kind === 'direct' ? 'var(--direct)' : 'var(--bad)' };
    }
    return { ...s, iconUrl: own?.icon, groupType: own?.type ?? 'select', color: SERIES_COLORS[n++ % SERIES_COLORS.length] };
  });
  return { slices, total: slices.reduce((sum, d) => sum + d.value, 0) };
}

/** One line on whether Kat is in the way of the traffic, and since when. */
function connectionState(c: Client): { tone: 'on' | 'wait' | 'bad' | 'off'; text: string; connected: boolean } {
  const state = c.status?.runtime.state;
  const { system_proxy: proxy, tun } = c.network ?? {};
  if (c.kernelRestarting || c.busy.has('core') || state === 'starting') return { tone: 'wait', text: '正在处理内核', connected: false };
  if (c.coreUnreachable) return { tone: 'bad', text: '内核没有响应', connected: false };
  if (state === 'error') return { tone: 'bad', text: '内核出错', connected: false };
  if (state !== 'running') return { tone: 'off', text: '内核已停止', connected: false };
  // The switches are unknown for now, which is not the same as off.
  if (!c.network) return { tone: 'wait', text: c.networkStale ? '无法读取代理状态' : '正在读取代理状态', connected: true };
  // A fault on one side is said even while the other one carries the traffic.
  const connected = !!(proxy?.enabled || tun?.enabled);
  if (proxy?.error || tun?.error) return { tone: 'bad', text: proxy?.error ? '系统代理异常' : 'TUN 异常', connected };
  if (tun?.state === 'waiting_network') return { tone: 'wait', text: '等待网络恢复', connected: true };
  if (connected) return { tone: 'on', text: '已连接', connected };
  return { tone: 'off', text: '系统代理和 TUN 未开启', connected: false };
}

/** Three digits at most, so the number never pushes its unit. */
function Reading({ value, size }: { value: string; size: 'big' | 'small' }) {
  const [digits, unit] = value.split(' ');
  const length = digits.replace('.', '').length;
  return (
    <span className={`reading is-${size} num` + (unit ? '' : ' is-none')}>
      <b><span style={length > 3 ? { fontSize: `${3 / length}em` } : undefined}>{digits}</span></b>
      <small>{unit ?? ''}</small>
    </span>
  );
}

function Ring({ part }: { part: number }) {
  return (
    <svg className="ring" width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
      <circle cx="9" cy="9" r="7" />
      <circle cx="9" cy="9" r="7" pathLength={100} strokeDasharray={`${Math.max(0, Math.min(1, part)) * 100} 100`} opacity={part > 0 ? 1 : 0} />
    </svg>
  );
}

export function Dashboard({ c, diagnostics, moving, onConnections, onSubscriptions }: {
  c: Client;
  diagnostics: ReturnType<typeof useNetworkDiagnostics>;
  /** Moving light in the streams, together with the planet's routes. */
  moving: boolean;
  onConnections: (pick: FlowPick | null) => void;
  onSubscriptions: () => void;
}) {
  const [panel, setPanel] = useState<Panel>('flow');
  const [usageRange, setUsageRange] = useState<UsageRange>('today');
  const [rank, setRank] = useState<Rank>('domain');
  const [toolSlot, setToolSlot] = useState<HTMLElement | null>(null);

  const s = c.status;
  const t = s?.traffic;
  const running = s?.runtime.state === 'running';
  const link = connectionState(c);
  const groups = c.source?.kernel.groups;
  const empty = !!c.source && !c.source.kernel.outbounds?.length && !c.source.subscriptions?.length;

  const { date, hour } = trafficClock(Date.now());
  const today = useMemo(() => todayTraffic(t, date), [t, date]);
  const month = useMemo(() => usageStats(t, 'month', today, hour), [t, today, hour]);
  const usage = useMemo(() => (panel === 'usage' ? usageStats(t, usageRange, today, hour) : null), [panel, t, usageRange, today, hour]);
  const domains = useMemo(() => (panel === 'usage' && rank === 'domain' ? domainRanking(t, usageRange, date) : null), [panel, rank, t, usageRange, date]);
  const policies = useMemo(() => (panel === 'usage' && rank === 'policy' ? policyDistribution(t, groups, c.label) : null), [panel, rank, t, groups, c.label]);
  const lifetime = t?.total_down == null || t.total_up == null ? null : t.total_down + t.total_up;

  let { tcp, udp } = s?.connections ?? {};
  const items = running && !c.connectionError ? s?.connections.items ?? NO_ITEMS : NO_ITEMS;
  if (items.length && (tcp == null || udp == null)) {
    udp ??= items.reduce((n, x) => n + Number(x.network === 'udp'), 0);
    tcp ??= items.length - udp;
  }
  const slots = useRef<FlowSlots>([[], [], []]);
  const flow = useMemo(
    () => flowModel(panel === 'flow' ? items : NO_ITEMS, c.connectionSpeeds, c.label, slots.current),
    [panel, items, c.connectionSpeeds, c.label],
  );
  useLayoutEffect(() => {
    if (panel === 'flow') slots.current = flow.slots;
  }, [panel, flow]);
  const programs = useMemo(() => new Map((panel === 'flow' ? items : NO_ITEMS).map((x) => [x.process_name || '', x.process_path])), [panel, items]);
  const names = useMemo(() => (groups ?? []).map((g) => g.name), [groups]);
  const proxiedPart = flow.proxied;

  const openUsage = (range: UsageRange) => {
    setUsageRange(range);
    setPanel('usage');
  };
  const connecting = c.busy.has('core') || c.busy.has('network');

  return (
    <div className="overview">
      <section className="hero" aria-label="实时速率">
        <div className="hero-state">
          <i className={'state-dot is-' + link.tone} />
          <span>{link.text}</span>
          {running && <span className="muted num">已运行 {showDuration(s?.runtime.uptime_ms)}</span>}
        </div>
        <div className="hero-rates">
          <div className="is-down">
            <span className="hero-label"><Icon name="arrowDown" size={15} stroke={2} />下载</span>
            <Reading value={running ? showRate(t?.down_rate) : '—'} size="big" />
          </div>
          <div className="is-up">
            <span className="hero-label"><Icon name="arrowUp" size={15} stroke={2} />上传</span>
            <Reading value={running ? showRate(t?.up_rate) : '—'} size="small" />
          </div>
        </div>
        <RatePanel c={c} />
        <div className="hero-foot">
          {([['today', '今天', today], ['month', '本月', month]] as const).map(([range, label, v]) => (
            <button key={range} type="button" className="hero-usage" onClick={() => openUsage(range)} aria-label={`${label} ${showBytes(t ? v.total : null)}，查看用量`}>
              <Ring part={v.total > 0 ? v.proxy / v.total : 0} />
              <span className="muted">{label}</span>
              <span className="num">{metric(showBytes(t ? v.total : null))}</span>
            </button>
          ))}
          {!link.connected && (
            empty ? (
              <button type="button" className="btn primary" onClick={onSubscriptions}><Icon name="plus" size={16} />添加订阅</button>
            ) : (
              <button type="button" className="btn primary" disabled={connecting || c.coreUnreachable || !c.network} onClick={() => void c.intercept('proxy', true)}>
                <Icon name="power" size={16} />{connecting ? '正在连接' : '连接'}
              </button>
            )
          )}
        </div>
      </section>

      <Card
        className="ov-panel"
        extra={
          <>
            <Segmented
              ariaLabel="概览面板"
              value={panel}
              onChange={setPanel}
              options={[
                { value: 'flow', label: '流向' },
                { value: 'usage', label: '用量' },
                { value: 'check', label: '检测' },
              ]}
            />
            {/* Each view brings its own control; the network check fills the slot itself. */}
            <div className="ov-tools" ref={setToolSlot}>
              {panel === 'flow' && (
                <div className="flow-sum num">
                  <button type="button" className="flow-count" onClick={() => onConnections(null)}
                    {...tip(running ? `TCP ${countStr(tcp)} · UDP ${countStr(udp)} · 累计 ${countStr(s?.connections.total)}` : null)}>
                    <Icon name="connections" size={15} />
                    <b>{running ? countStr(c.connectionError ? null : s?.connections.active) : '—'}</b>个连接
                  </button>
                  <span className="key is-proxy">代理<b>{proxiedPart == null ? '—' : `${proxiedPart}%`}</b></span>
                  <span className="key is-direct">Direct<b>{proxiedPart == null ? '—' : `${100 - proxiedPart}%`}</b></span>
                  <span className="flow-share" aria-hidden="true">
                    {proxiedPart != null && proxiedPart > 0 && <i style={{ flexGrow: proxiedPart, background: 'var(--proxy)' }} />}
                    {proxiedPart != null && proxiedPart < 100 && <i style={{ flexGrow: 100 - proxiedPart, background: 'var(--direct)' }} />}
                  </span>
                </div>
              )}
              {panel === 'usage' && (
                <Segmented
                  ariaLabel="用量时段"
                  value={usageRange}
                  onChange={setUsageRange}
                  options={[
                    { value: 'today', label: '今天' },
                    { value: '7d', label: '7 天' },
                    { value: 'month', label: '本月' },
                  ]}
                />
              )}
            </div>
          </>
        }
      >
        <Swap id={panel} order={PANELS.indexOf(panel)}>
          {panel === 'flow' && (flow.connections ? (
            <FlowChart
              model={flow}
              groups={names}
              groupIcon={(name) => {
                const g = groups?.find((x) => x.name === name);
                return <PolicyMiniIcon name={c.label(name)} iconUrl={g?.icon} groupType={g?.type} running={running} />;
              }}
              label={c.label}
              paths={programs}
              moving={moving}
              onPick={onConnections}
            />
          ) : (
            <Empty>{c.coreUnreachable ? '内核没有响应' : !running ? link.text : c.connectionError ? '连接数据已过期' : !c.connectionSnapshot ? '正在读取连接…' : '有连接后，这里显示流量去向'}</Empty>
          ))}
          {usage && (
            <div className="usage">
              <div className="usage-chart">
                <dl className="usage-sum num">
                  <div><dt>合计</dt><dd>{metric(showBytes(t ? usage.total : null))}</dd></div>
                  <div><dt className="key is-proxy">代理</dt><dd>{metric(showBytes(t ? usage.proxy : null))}</dd></div>
                  <div><dt className="key is-direct">Direct</dt><dd>{metric(showBytes(t ? usage.direct : null))}</dd></div>
                </dl>
                <WeekBars data={usage.bars} mode={usageRange} />
              </div>
              <div className="usage-rank">
                <Segmented
                  ariaLabel="排行分类"
                  value={rank}
                  onChange={setRank}
                  options={[
                    { value: 'domain', label: '网站' },
                    { value: 'policy', label: '策略组' },
                  ]}
                />
                {domains && <DomainRankList items={domains.items} />}
                {policies && <TrafficDistribution items={policies.slices} total={policies.total} running={running} />}
                <footer className="usage-foot num">
                  {domains
                    ? <span>{domains.runtime ? '本次运行' : '每天最多记录前 12 个网站'}<b>共 {t ? countStr(domains.items.length) : '—'} 个</b></span>
                    : <span>本次运行<b>{metric(showBytes(policies?.total))}</b></span>}
                  <span>累计<b>{metric(showBytes(lifetime))}</b></span>
                </footer>
              </div>
            </div>
          )}
          {panel === 'check' && <NetworkDiagnostics c={c} tools={toolSlot} state={diagnostics} />}
        </Swap>
      </Card>
    </div>
  );
}
