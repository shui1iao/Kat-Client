import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { FlowChart, type FlowPick } from '../charts/FlowChart';
import { DomainRankList, TrafficDistribution } from '../charts/TrafficDistribution';
import { domainRanking, policyDistribution, todayTraffic, usageStats, type UsageRange } from '../charts/traffic';
import { WeekBars } from '../charts/WeekBars';
import { countStr, showBytes, showDuration, showRate, trafficClock } from '../client/display';
import { activeCounts, flowModel, type FlowSlots } from '../client/flow';
import { diagnosticIcon } from '../client/diagnostics';
import { tunPhase, tunPhaseLabel } from '../client/tray';
import type { ConnectionInfo } from '../client/types';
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
const RANGE_LABEL: Record<UsageRange, string> = { today: '今天', '7d': '7 天', month: '本月' };
const NO_ITEMS: ConnectionInfo[] = [];

/** One line on whether Kat is in the way of the traffic, and since when. */
function connectionState(c: Client): { tone: 'on' | 'wait' | 'bad' | 'off'; text: string; connected: boolean } {
  const state = c.status?.runtime.state;
  const { system_proxy: proxy, tun } = c.network ?? {};
  if (c.kernelRestarting || c.busy.has('core') || state === 'starting') return { tone: 'wait', text: '正在处理内核', connected: false };
  if (c.coreUnreachable) return { tone: 'bad', text: '内核没有响应', connected: false };
  if (!state && c.hasHost) return { tone: 'wait', text: '正在读取内核状态', connected: false };
  if (state === 'error') return { tone: 'bad', text: '内核出错', connected: false };
  if (state !== 'running') return { tone: 'off', text: '内核已停止', connected: false };
  // The switches are unknown for now, which is not the same as off.
  if (!c.network) return { tone: 'wait', text: c.networkStale ? '无法读取代理状态' : '正在读取代理状态', connected: true };
  // A fault on one side is said even while the other one carries the traffic.
  const connected = !!(proxy?.enabled || tun?.enabled);
  const phase = tunPhase(tun);
  if (proxy?.error || phase === 'error') return { tone: 'bad', text: proxy?.error ? '系统代理异常' : 'TUN 异常', connected: connected || !!phase };
  // The overview action starts the system proxy. Do not offer it as a way to
  // complete an already pending TUN transition.
  if (phase) return { tone: 'wait', text: phase === 'waiting_network' ? '等待网络恢复' : `TUN ${tunPhaseLabel[phase]}`, connected: true };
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
  const items = running && !c.connectionError && c.connectionSnapshot ? s?.connections.items ?? NO_ITEMS : NO_ITEMS;
  if (items.length && (tcp == null || udp == null)) {
    const counts = activeCounts(items);
    udp ??= counts.udp;
    tcp ??= counts.tcp;
  }
  const slots = useRef<FlowSlots>([[], [], []]);
  const flow = useMemo(
    () => flowModel(panel === 'flow' ? items : NO_ITEMS, c.connectionSpeeds, slots.current, c.policyIndex.nodes),
    [panel, items, c.connectionSpeeds, c.policyIndex.nodes],
  );
  useLayoutEffect(() => {
    if (panel === 'flow') slots.current = flow.slots;
  }, [panel, flow]);
  const programs = useMemo(() => new Map((panel === 'flow' ? items : NO_ITEMS).map((x) => [x.process_name || '', x.process_path])), [panel, items]);
  const names = useMemo(() => (groups ?? []).map((g) => g.name), [groups]);
  const proxiedPart = flow.proxied;
  const shareHint = '按已确定出口的活跃连接数计算，不计入内部 DNS 查询、已拒绝和出口未定的连接。';
  const groupIcon = (name: string) => {
    const group = groups?.find(g => g.name === name);
    const icon = panel === 'check' ? diagnosticIcon(group?.icon) : group?.icon;
    return <PolicyMiniIcon name={c.label(name)} iconUrl={icon} groupType={group?.type} running={running} />;
  };

  const openUsage = (range: UsageRange) => {
    setUsageRange(range);
    setPanel('usage');
  };
  const connecting = c.busy.has('core') || c.busy.has('network');

  return (
    <div className="overview">
      <section className="hero" aria-label="实时速率">
        <RatePanel
          c={c}
          status={
            <>
              <i className={'state-dot is-' + link.tone} />
              <span className="ell" {...tip(link.text, true)}>{link.text}</span>
              {running && <span className="muted num">已运行 {showDuration(s?.runtime.uptime_ms)}</span>}
            </>
          }
          action={!link.connected && (
            empty ? (
              <button type="button" className="btn primary" onClick={onSubscriptions}><Icon name="plus" size={16} />添加订阅</button>
            ) : (
              <button type="button" className="btn primary" disabled={connecting || c.checkingNetwork || !s || c.coreUnreachable || !c.network} onClick={() => void c.intercept('proxy', true)}>
                <Icon name="power" size={16} />{connecting ? '正在连接' : '连接'}
              </button>
            )
          )}
        >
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
        </RatePanel>
        <div className="hero-foot">
          {([['today', '今天', today], ['month', '本月', month]] as const).map(([range, label, v]) => (
            <button key={range} type="button" className="hero-usage" onClick={() => openUsage(range)} aria-label={`${label} ${showBytes(t ? v.total : null)}，查看用量`}>
              <Ring part={v.total > 0 ? v.proxy / v.total : 0} />
              <span className="muted">{label}</span>
              <span className="num">{metric(showBytes(t ? v.total : null))}</span>
            </button>
          ))}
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
                    {...tip(running ? `TCP ${countStr(tcp)} · UDP ${countStr(udp)} · 累计 ${countStr(s?.connections.total)}\n相同连接可能合并显示，活跃数按连接 ID 统计；旧内核未提供时按行统计。` : null)}>
                    <Icon name="connections" size={15} />
                    <span><b>{running ? countStr(c.connectionError ? null : s?.connections.active) : '—'}</b>个连接</span>
                  </button>
                  <span className="key is-proxy" {...tip(shareHint)}>代理<b>{proxiedPart == null ? '—' : `${proxiedPart}%`}</b></span>
                  <span className="key is-direct" {...tip(shareHint)}>直连<b>{proxiedPart == null ? '—' : `${100 - proxiedPart}%`}</b></span>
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
                    { value: 'today', label: RANGE_LABEL['today'] },
                    { value: '7d', label: RANGE_LABEL['7d'] },
                    { value: 'month', label: RANGE_LABEL['month'] },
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
              groupIcon={groupIcon}
              label={c.label}
              paths={programs}
              moving={moving}
              onPick={onConnections}
            />
          ) : (
            <Empty>{c.coreUnreachable ? '内核没有响应' : !running ? link.text : c.connectionError ? '连接数据已过期' : c.checkingConnections || !c.connectionSnapshot ? '正在读取连接…' : '有连接后，这里显示流量去向'}</Empty>
          ))}
          {usage && (
            <div className="usage">
              <div className="usage-chart">
                <dl className="usage-sum num">
                  <div><dt>合计</dt><dd>{metric(showBytes(t ? usage.total : null))}</dd></div>
                  <div><dt className="key is-proxy">代理</dt><dd>{metric(showBytes(t ? usage.proxy : null))}</dd></div>
                  <div><dt className="key is-direct">直连</dt><dd>{metric(showBytes(t ? usage.direct : null))}</dd></div>
                </dl>
                <WeekBars data={usage.bars} mode={usageRange} />
              </div>
              <div className="usage-rank">
                <div className="rank-header">
                  <Segmented
                    ariaLabel="排行分类"
                    value={rank}
                    onChange={setRank}
                    options={[
                      { value: 'domain', label: '网站' },
                      { value: 'policy', label: '策略组' },
                    ]}
                  />
                  <span className="muted num">{policies || domains?.runtime ? '本次运行用量' : `${RANGE_LABEL[usageRange]} · ${t ? countStr(domains?.items.length ?? 0) : '—'} 个网站`}</span>
                </div>
                {domains && <DomainRankList items={domains.items} />}
                {policies && <TrafficDistribution items={policies.slices} total={policies.total} running={running} />}
                <footer className="usage-foot num">
                  {domains
                    ? <span>{domains.runtime ? '网站用量' : '每日记录前 12 个网站'}</span>
                    : <span {...tip('仅统计本次内核运行期间的用量，按策略组和直连分别累计。经过多个策略组时会分别计入。')}>策略合计<b>{metric(showBytes(t ? policies?.total : null))}</b></span>}
                  <span>历史累计<b>{metric(showBytes(lifetime))}</b></span>
                </footer>
              </div>
            </div>
          )}
          {panel === 'check' && <NetworkDiagnostics c={c} tools={toolSlot} state={diagnostics} groupIcon={groupIcon} />}
        </Swap>
      </Card>
    </div>
  );
}
