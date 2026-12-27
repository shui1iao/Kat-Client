import { metric } from '../components/metric';
import { NetworkDiagnostics, type useNetworkDiagnostics } from '../components/NetworkDiagnostics';
import { parseConnectionRule, topConnections } from '../client/presentation';
import { useMemo, useState } from 'react';
import { Icon } from '../components/Icon';
import { DomainIcon } from '../components/EntityIcons';
import { tip } from '../components/Tooltip';
import { Card, Empty, Segmented, Swap } from '../components/ui';
import { SpeedChart } from '../charts/SpeedChart';
import { WeekBars } from '../charts/WeekBars';
import { DomainRankList, TrafficDistribution } from '../charts/TrafficDistribution';
import { countStr, trafficClock, showBytes, showRate, showDuration, trafficSlices, SERIES_COLORS } from '../client/display';
import { domainRanking, todayTraffic, usageStats, type UsageRange } from '../charts/traffic';
import type { CoreStatus, Group } from '../client/types';
import type { Client } from '../client/useClient';
import { windowSamples } from '../client/realtime';

export type ConnTab = 'active' | 'closed';
type SpeedRange = '5m' | '1h' | '12h';
type DestTab = 'domain' | 'policy';
type Panel = 'rate' | 'usage' | 'dest' | 'check';

function policyDistribution(t: CoreStatus['traffic'] | undefined, groups: Group[] | undefined, label: Client['label']) {
  // Policy distribution slices (reusing real configured group icons & types)
  const groupMeta = new Map<string, { icon?: string; type: string }>();
  for (const g of groups ?? []) {
    const meta = { icon: g.icon, type: g.type };
    groupMeta.set(g.name, meta);
    groupMeta.set(label(g.name), meta);
  }
  const rawGroups = (t?.groups ?? []).map((g) => ({ ...g, name: label(g.name) }));
  if ((t?.direct_up || t?.direct_down) && !rawGroups.some((g) => g.name === 'direct' || g.name === 'Direct')) {
    rawGroups.push({ name: 'direct', up: t?.direct_up ?? 0, down: t?.direct_down ?? 0 });
  }
  let paletteIdx = 0;
  const distribution = trafficSlices(rawGroups).map((sl) => {
    const lower = sl.label.toLowerCase();
    const meta = groupMeta.get(sl.label);
    if (sl.label === '直连' || lower === 'direct') {
      return { ...sl, iconUrl: meta?.icon, groupType: 'direct', color: 'var(--direct)' };
    }
    if (lower === 'reject') {
      return { ...sl, iconUrl: meta?.icon, groupType: 'reject', color: '#DE5B5B' };
    }
    return {
      ...sl,
      iconUrl: meta?.icon,
      groupType: meta?.type ?? 'select',
      color: SERIES_COLORS[paletteIdx++ % SERIES_COLORS.length],
    };
  });
  const distTotal = distribution.reduce((sum, d) => sum + d.value, 0);

  const total = t?.total_down == null || t.total_up == null ? null : t.total_down + t.total_up;
  return { distribution, distTotal, total };
}

export function Dashboard({ c, diagnostics, onConnections }: {
  c: Client;
  diagnostics: ReturnType<typeof useNetworkDiagnostics>;
  onConnections: (tab: ConnTab, connId?: number) => void;
}) {
  const [range, setRange] = useState<SpeedRange>('5m');
  const [usageRange, setUsageRange] = useState<UsageRange>('today');
  const [panel, setPanel] = useState<Panel>('rate');
  const [destTab, setDestTab] = useState<DestTab>('domain');

  const s = c.status;
  const t = s?.traffic;
  const nowMs = c.rateAt;
  const windowMs = { '5m': 300000, '1h': 3600000, '12h': 43200000 }[range];
  const minSlotMs = range === '5m' ? 2500 : 30000;
  const windowStart = nowMs - windowMs;
  const speedFine = c.speedHistory?.fine;
  const speedCoarse = c.speedHistory?.coarse;
  const history = useMemo(() => {
    if (panel !== 'rate') return null;
    // The chart clips fine samples as it bins them. Merge only when
    // integrated buckets may displace part of a fine measurement.
    if (range === '5m') return speedFine?.length ? speedFine : c.samples;
    return speedCoarse?.length ? windowSamples(c.samples, speedCoarse, windowStart, nowMs) : c.samples;
  }, [panel, range, speedFine, speedCoarse, c.samples, windowStart, nowMs]);
  const onSpeedRangeChange = (next: SpeedRange) => {
    setRange(next);
    if (next !== '5m') void c.refreshSpeedHistory?.(!speedCoarse?.length);
  };
  const running = s?.runtime.state === 'running';
  const { date, hour } = trafficClock(Date.now());
  const today = useMemo(() => todayTraffic(t, date), [t, date]);
  const usage = useMemo(() => panel === 'usage' ? usageStats(t, usageRange, today, hour) : null,
    [panel, t, usageRange, today, hour]);
  const domains = useMemo(() => panel === 'dest' && destTab === 'domain' ? domainRanking(t, usageRange, date) : null,
    [panel, destTab, t, usageRange, date]);
  const groups = c.source?.kernel.groups;
  const policy = useMemo(() => panel === 'dest' && destTab === 'policy' ? policyDistribution(t, groups, c.label) : null,
    [panel, destTab, t, groups, c.label]);

  const items = c.connectionError ? [] : s?.connections.items ?? [];
  let { tcp, udp } = s?.connections ?? {};
  if (items.length && (tcp == null || udp == null)) {
    const udpRows = items.reduce((n, x) => n + Number(x.network === 'udp'), 0);
    tcp ??= items.length - udpRows;
    udp ??= udpRows;
  }
  const all = running ? s?.connections.total ?? null : null;

  const topRows = useMemo(() => running ? topConnections(items, c.connectionSpeeds, 3) : [],
    [running, items, c.connectionSpeeds]);
  const rangeLabel = { today: '今天', '7d': '7 天', month: '本月' }[usageRange];

  const [downValue, downUnit] = (running ? showRate(t?.down_rate) : '—').split(' ');
  const digits = downValue.replace('.', '').length;

  const panelView = panel === 'rate' ? range : panel === 'usage' ? usageRange : panel === 'dest' ? destTab : 'check';
  const [toolSlot, setToolSlot] = useState<HTMLElement | null>(null);

  const panelTabs = (
    <Segmented
      size="sm"
      ariaLabel="流量面板"
      value={panel}
      onChange={setPanel}
      options={[
        { value: 'rate', label: '速率' },
        { value: 'usage', label: '用量' },
        { value: 'dest', label: '去向' },
        { value: 'check', label: '检测' },
      ]}
    />
  );
  return (
    <div className="overview">
      <section className="hero" aria-label="实时速率">
        <div className="hero-rate" aria-label="下载速率">
          <span className="hero-value"><span style={digits > 3 ? { fontSize: `${3 / digits}em` } : undefined}>{downValue}</span></span>
          <span className="rate-unit"><small><Icon name="download" size={16} stroke={2} />下载</small>{downUnit ?? '—'}</span>
        </div>
        <dl>
          <dt><Icon name="upload" size={16} stroke={2} />上传</dt>
          <dd className="num">{metric(running ? showRate(t?.up_rate) : '—')}</dd>
          <dt><Icon name="traffic" size={16} stroke={2} />今天</dt>
          <dd className="num">{metric(showBytes(t ? today.total : null))}</dd>
          <dt><Icon name="clock" size={16} stroke={2} />已运行</dt>
          <dd className="num">{running ? showDuration(s?.runtime.uptime_ms) : '—'}</dd>
        </dl>
      </section>

      <div className="split">
        <Card
          title="活跃连接"
          extra={
            <button
              type="button"
              className="link-btn num"
              aria-label="查看全部连接"
              onClick={() => onConnections('active')}
              {...tip(`TCP ${countStr(tcp)} · UDP ${countStr(udp)} · 累计 ${countStr(all)} 条`)}
            >
              {c.coreUnreachable ? '未响应' : running ? countStr(c.connectionError ? null : s?.connections.active) : '未运行'}
              <Icon name="chevRight" size={13} />
            </button>
          }
        >
          <div className="ac-list">
            {topRows.map((x) => {
              const chain = x.chain ?? [];
                const rawExit = chain.at(-1);
                const exit = chain.length ? (rawExit === 'direct' ? 'direct' : c.label(rawExit)) : null;
                const target = x.dest_host || x.host || x.target;
                const parsedRule = parseConnectionRule(x.rule);
                const hoverDetail = [
                x.process_name,
                x.network ? x.network.toUpperCase() : '',
                parsedRule ? `${parsedRule.type}${parsedRule.payload ? ' ' + parsedRule.payload : ''}` : x.rule,
                chain.map(c.label).join(' → '),
              ]
                .filter(Boolean)
                .join(' · ');
                const spd = c.connectionSpeeds[x.id];
                const spdText = spd == null ? '—' : spd === 0 ? '0 B/s' : showRate(spd);
              return (
                <button
                  key={x.id}
                  type="button"
                  className="ac-row"
                  aria-label={`${target || '无目标'}，${hoverDetail}，打开连接详情`}
                  onClick={() => onConnections('active', x.id)}
                  {...tip(hoverDetail)}
                >
                  <DomainIcon domain={target} ip={x.dest_ip} rule={x.rule} />
                  <span className="ac-text">
                    <span>{target || '—'}</span>
                    <span className="ac-exit">{exit || '—'}</span>
                  </span>
                  <span className={'ac-rate num' + (!spd ? ' is-zero' : '')}>{metric(spdText)}</span>
                </button>
              );
            })}
            {!topRows.length && <Empty>{c.coreUnreachable ? '内核未响应' : !running ? '内核未运行' : c.connectionError ? '连接数据已过期' : !c.connectionSnapshot ? '正在读取连接…' : '暂无活跃连接'}</Empty>}
          </div>
        </Card>

        <Card
          className="ov-panel"
          extra={
            <>
              {panelTabs}
              {/* Each view brings its own control; the diagnostics view fills the slot itself. */}
              <div className="ov-tools" ref={setToolSlot}>
                {panel === 'rate' && (
            <Segmented
              size="sm"
              ariaLabel="速率时段"
              value={range}
              onChange={onSpeedRangeChange}
              options={[
                { value: '5m', label: '5 分钟' },
                { value: '1h', label: '1 小时' },
                { value: '12h', label: '12 小时' },
              ]}
            />
                )}
                {panel === 'usage' && (
            <Segmented
              size="sm"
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
                {panel === 'dest' && (
            <Segmented
              size="sm"
              ariaLabel="去向分类"
              value={destTab}
              onChange={setDestTab}
              options={[
                { value: 'domain', label: '域名' },
                { value: 'policy', label: '策略' },
              ]}
            />
                )}
              </div>
            </>
          }
        >
          <Swap id={panelView} order={PANELS.indexOf(panel) * 10 + PANEL_VIEWS.indexOf(panelView)}>
            {history && (
              <div className="speed-chart-box">
                <SpeedChart
                  samples={history}
                  windowMs={windowMs}
                  nowMs={nowMs}
                  minSlotMs={minSlotMs}
                  withSec={range === '5m'}
                  density={range === '5m' ? 'relaxed' : 'default'}
                />
              </div>
            )}
            {usage && (
              <>
                <div className="usage-overview">
                  <div className="usage-top-row num">
                    <div className="usage-big-total">
                      <RateValue value={showBytes(t ? usage.total : null)} />
                    </div>
                    <div className="usage-split-legend">
                      <span className="us-leg-item">
                        <i className="dot-proxy" />
                        <em>代理</em>
                        <b>{metric(showBytes(t ? usage.proxy : null))}</b>
                      </span>
                      <span className="us-leg-item">
                        <i className="dot-direct" />
                        <em>直连</em>
                        <b>{metric(showBytes(t ? usage.direct : null))}</b>
                      </span>
                    </div>
                  </div>
                </div>
                <WeekBars data={usage.bars} mode={usageRange} />
              </>
            )}
            {policy && (
              <>
                <TrafficDistribution items={policy.distribution} total={policy.distTotal} running={running} />
                <footer className="analytics-foot num">
                  <span>本次运行<b>{metric(policy.distTotal > 0 ? showBytes(policy.distTotal) : '—')}</b></span>
                  <span>累计<b>{metric(showBytes(policy.total))}</b></span>
                </footer>
              </>
            )}
            {domains && (
              <>
                <DomainRankList items={domains.items} />
                <footer className="analytics-foot num">
                  <span>{domains.runtime ? '本次运行' : `${rangeLabel} · 每天最多保留前 12 名`}</span>
                  <span>已记录域名<b>{t ? countStr(domains.items.length) : '—'}</b></span>
                </footer>
              </>
            )}
            {panel === 'check' && <NetworkDiagnostics c={c} tools={toolSlot} state={diagnostics} />}
          </Swap>
        </Card>
      </div>
    </div>
  );
}

const PANELS = ['rate', 'usage', 'dest', 'check'];
/** Left-to-right position of each view inside its panel. */
const PANEL_VIEWS = ['5m', '1h', '12h', 'today', '7d', 'month', 'domain', 'policy', 'check'];

function RateValue({ value }: { value: string }) {
  const split = value.lastIndexOf(' ');
  return split < 0 ? (
    <>{value}</>
  ) : (
    <>
      {value.slice(0, split)}
      <span className="rate-unit">{value.slice(split + 1)}</span>
    </>
  );
}
