import type { useOrbitOrigin } from '../client/useOrbitOrigin';
import { NetworkDiagnostics, type useNetworkDiagnostics } from '../components/NetworkDiagnostics';
import { parseConnectionRule, topConnections } from '../client/presentation';
import { useState } from 'react';
import { Icon } from '../components/Icon';
import { DomainIcon } from '../components/EntityIcons';
import { tip } from '../components/Tooltip';
import { Card, Empty, Segmented, Swap } from '../components/ui';
import { SpeedChart } from '../charts/SpeedChart';
import { WeekBars, type Bar } from '../charts/WeekBars';
import { DomainRankList, TrafficDistribution, type DomainRankItem } from '../charts/TrafficDistribution';
import { countStr, dateStr, showBytes, showRate, showUptime, trafficSlices, SERIES_COLORS } from '../client/display';
import type { Client } from '../client/useClient';
import { windowSamples } from '../client/realtime';

export type ConnTab = 'active' | 'closed';
type SpeedRange = '5m' | '1h' | '12h';
type UsageRange = 'today' | '7d' | 'month';
type DestTab = 'domain' | 'policy';
type Panel = 'rate' | 'usage' | 'dest' | 'check';

function splitDayTraffic(d: { up?: number; down?: number; direct_up?: number; direct_down?: number; proxy_up?: number; proxy_down?: number }) {
  const up = d.up ?? 0;
  const down = d.down ?? 0;
  const sum = up + down;
  const direct = (d.direct_up ?? 0) + (d.direct_down ?? 0);
  const recordedProxy = (d.proxy_up ?? 0) + (d.proxy_down ?? 0);
  const proxy = direct + recordedProxy < sum ? Math.max(0, sum - direct) : recordedProxy;
  return { up, down, direct, proxy, total: direct + proxy };
}

export function Dashboard({ c, diagnostics, origin, onConnections }: {
  origin: ReturnType<typeof useOrbitOrigin>;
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
  const speedFine = c.speedHistory?.fine ?? [];
  const speedCoarse = c.speedHistory?.coarse ?? [];
  const history = range === '5m'
    ? windowSamples(speedFine.length ? speedFine : c.samples, [], windowStart, nowMs)
    : windowSamples(c.samples, speedCoarse, windowStart, nowMs);
  const onSpeedRangeChange = (next: SpeedRange) => {
    setRange(next);
    if (next !== '5m') void c.refreshSpeedHistory?.(speedCoarse.length === 0);
  };
  const running = s?.runtime.state === 'running';

  const nowDate = new Date();
  const todayStr = dateStr(nowDate);
  const currentMonthPrefix = todayStr.slice(0, 7);
  const currentHour = nowDate.getHours();

  const dailyList = t?.daily ?? [];
  const todayEntry = dailyList.find((d) => d.date === todayStr);

  // Build bars and totals for Usage Card (today / 7d / month)
  let usageBars: Bar[] = [];
  let rangeDown = 0;
  let rangeUp = 0;
  let rangeProxy = 0;
  let rangeDirect = 0;

  if (usageRange === 'today') {
    const hourMap = new Map((t?.hourly ?? []).map((h) => [h.hour, h]));
    const splitToday = todayEntry
      ? splitDayTraffic(todayEntry)
      : splitDayTraffic({
          up: t?.today_up ?? 0,
          down: t?.today_down ?? 0,
          direct_up: t?.today_direct_up ?? 0,
          direct_down: t?.today_direct_down ?? 0,
          proxy_up: t?.today_proxy_up ?? 0,
          proxy_down: t?.today_proxy_down ?? 0,
        });
    rangeDown = splitToday.down;
    rangeUp = splitToday.up;
    rangeProxy = splitToday.proxy;
    rangeDirect = splitToday.direct;

    let hourlyKnownSum = 0;
    for (const h of hourMap.values()) hourlyKnownSum += (h.up ?? 0) + (h.down ?? 0);

    usageBars = Array.from({ length: 24 }, (_, hr) => {
      const item = hourMap.get(hr);
      if (item) {
        const sp = splitDayTraffic(item);
        return {
          label: `${String(hr).padStart(2, '0')}:00`,
          title: `今天 ${String(hr).padStart(2, '0')}:00–${String(hr).padStart(2, '0')}:59`,
          down: sp.down,
          up: sp.up,
          proxy: sp.proxy,
          direct: sp.direct,
          today: hr === currentHour,
          elapsed: hr <= currentHour,
        };
      }
      if (hr === currentHour && hourlyKnownSum === 0 && splitToday.total > 0) {
        return {
          label: `${String(hr).padStart(2, '0')}:00`,
          title: `今天 ${String(hr).padStart(2, '0')}:00–${String(hr).padStart(2, '0')}:59`,
          down: splitToday.down,
          up: splitToday.up,
          proxy: splitToday.proxy,
          direct: splitToday.direct,
          today: true,
          elapsed: true,
        };
      }
      return {
        label: `${String(hr).padStart(2, '0')}:00`,
        title: `今天 ${String(hr).padStart(2, '0')}:00–${String(hr).padStart(2, '0')}:59`,
        down: 0,
        up: 0,
        proxy: 0,
        direct: 0,
        today: hr === currentHour,
        elapsed: hr <= currentHour,
      };
    });
  } else if (usageRange === '7d') {
    const byDate = new Map(dailyList.map((d) => [d.date, d]));
    usageBars = Array.from({ length: 7 }, (_, idx) => {
      const dt = new Date(nowDate);
      dt.setDate(nowDate.getDate() - (6 - idx));
      const dStr = dateStr(dt);
      const entry = byDate.get(dStr);
      const sp = entry ? splitDayTraffic(entry) : { up: 0, down: 0, direct: 0, proxy: 0, total: 0 };
      rangeDown += sp.down;
      rangeUp += sp.up;
      rangeProxy += sp.proxy;
      rangeDirect += sp.direct;
      return {
        label: dStr.slice(5),
        down: sp.down,
        up: sp.up,
        proxy: sp.proxy,
        direct: sp.direct,
        today: dStr === todayStr,
        elapsed: true,
      };
    });
  } else {
    const monthDays = dailyList.filter((d) => d.date.startsWith(currentMonthPrefix));
    const byDate = new Map(monthDays.map((d) => [d.date, d]));
    const curDayNum = nowDate.getDate();
    usageBars = Array.from({ length: curDayNum }, (_, idx) => {
      const dayNum = idx + 1;
      const dStr = `${currentMonthPrefix}-${String(dayNum).padStart(2, '0')}`;
      const entry = byDate.get(dStr);
      const sp = entry ? splitDayTraffic(entry) : { up: 0, down: 0, direct: 0, proxy: 0, total: 0 };
      rangeDown += sp.down;
      rangeUp += sp.up;
      rangeProxy += sp.proxy;
      rangeDirect += sp.direct;
      return {
        label: dStr.slice(5),
        down: sp.down,
        up: sp.up,
        proxy: sp.proxy,
        direct: sp.direct,
        today: dStr === todayStr,
        elapsed: true,
      };
    });
  }

  const rangeTotal = rangeDown + rangeUp;

  // Policy distribution slices (reusing real configured group icons & types)
  const groupMeta = new Map<string, { icon?: string; type: string }>();
  for (const g of c.source?.kernel.groups ?? []) {
    const meta = { icon: g.icon, type: g.type };
    groupMeta.set(g.name, meta);
    groupMeta.set(c.label(g.name), meta);
  }
  const rawGroups = [...(t?.groups ?? [])].map((g) => ({ ...g, name: c.label(g.name) }));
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

  // Domain ranking aggregation synced with usageRange (strict per-window isolation across midnight)
  const domainAgg = new Map<string, DomainRankItem>();
  const sevenDaysStart = new Date(nowDate);
  sevenDaysStart.setDate(nowDate.getDate() - 6);
  const sevenDaysStartStr = dateStr(sevenDaysStart);
  const relevantDays =
    usageRange === 'today'
      ? dailyList.filter((d) => d.date === todayStr)
      : usageRange === '7d'
        ? dailyList.filter((d) => d.date >= sevenDaysStartStr && d.date <= todayStr)
        : dailyList.filter((d) => d.date.startsWith(currentMonthPrefix));

  for (const d of relevantDays) {
    for (const dom of d.domains ?? []) {
      const sp = splitDayTraffic(dom);
      const prev = domainAgg.get(dom.name) ?? { name: dom.name, total: 0, up: 0, down: 0, proxy: 0, direct: 0 };
      prev.up += sp.up;
      prev.down += sp.down;
      prev.proxy += sp.proxy;
      prev.direct += sp.direct;
      prev.total = prev.up + prev.down;
      domainAgg.set(dom.name, prev);
    }
  }
  const useRuntimeDomainFallback = dailyList.length === 0 && (t?.domains?.length ?? 0) > 0;
  if (useRuntimeDomainFallback) {
    for (const dom of t!.domains!) {
      const sp = splitDayTraffic(dom);
      if (sp.total > 0) {
        domainAgg.set(dom.name, { name: dom.name, total: sp.total, up: sp.up, down: sp.down, proxy: sp.proxy, direct: sp.direct });
      }
    }
  }
  const domainRankList = [...domainAgg.values()].sort((a, b) => b.total - a.total || (a.name < b.name ? -1 : 1));
  const total = t?.total_down == null || t.total_up == null ? null : t.total_down + t.total_up;
  const items = c.connectionError ? [] : s?.connections.items ?? [];
  const tcp = s?.connections.tcp ?? (items.length ? items.filter((x) => x.network !== 'udp').length : null);
  const udp = s?.connections.udp ?? (items.length ? items.filter((x) => x.network === 'udp').length : null);
  const all = running ? s?.connections.total ?? null : null;

  const topRows = topConnections(running ? items : [], c.connectionSpeeds, 3);
  const rangeLabel = { today: '今天', '7d': '7 天', month: '本月' }[usageRange];

  const [downValue, downUnit] = (running ? showRate(t?.down_rate) : '—').split(' ');
  const digits = downValue.replace('.', '').length;
  const todayTotal = todayEntry ? splitDayTraffic(todayEntry).total : t ? (t.today_up ?? 0) + (t.today_down ?? 0) : null;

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
          <span className="rate-unit"><small>下载</small>{downUnit ?? '—'}</span>
        </div>
        <dl>
          <dt>上传</dt>
          <dd className="num">{running ? showRate(t?.up_rate) : '—'}</dd>
          <dt>今天</dt>
          <dd className="num">{showBytes(todayTotal)}</dd>
          <dt>已运行</dt>
          <dd className="num">{running ? showUptime(s?.runtime.uptime_ms) : '—'}</dd>
        </dl>
        <span className="hero-origin" {...tip(origin.origin ? `直连公网 IP 的大致位置：${origin.origin.city}，不代表设备定位` : origin.enabled ? '未取得直连城市时，按时区示意起点' : '自动查询已关闭，按时区示意起点')}>
          <i aria-hidden="true" />
          <span className="ell">{origin.origin ? `起点 · ${origin.origin.city}` : origin.pending && running ? '正在查询起点…' : '示意起点'}</span>
        </span>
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
                  <span className={'ac-rate num' + (!spd ? ' is-zero' : '')}>{spdText}</span>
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
              <div className="ov-tools" key={panel} ref={setToolSlot}>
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
            {panel === 'rate' && (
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
            {panel === 'usage' && (
            <>
        <div className="usage-overview">
          <div className="usage-top-row num">
            <div className="usage-big-total">
              <RateValue value={showBytes(t ? rangeTotal : null)} />
            </div>
            <div className="usage-split-legend">
              <span className="us-leg-item">
                <i className="dot-proxy" />
                <em>代理</em>
                <b>{showBytes(t ? rangeProxy : null)}</b>
              </span>
              <span className="us-leg-item">
                <i className="dot-direct" />
                <em>直连</em>
                <b>{showBytes(t ? rangeDirect : null)}</b>
              </span>
            </div>
          </div>
        </div>

        <WeekBars data={usageBars} mode={usageRange} />
            </>
            )}
            {panel === 'dest' && (
            <>
        {destTab === 'policy' ? (
          <TrafficDistribution items={distribution} running={!!running} />
        ) : (
          <DomainRankList items={domainRankList} />
        )}
        <footer className="analytics-foot num">
          {destTab === 'policy' ? (
            <>
              <span>
                本次运行<b>{distTotal > 0 ? showBytes(distTotal) : '—'}</b>
              </span>
              <span>
                累计<b>{showBytes(total)}</b>
              </span>
            </>
          ) : (
            <>
              <span>{useRuntimeDomainFallback ? '本次运行' : `${rangeLabel} · 每天最多保留前 12 名`}</span>
              <span>已记录域名<b>{t ? countStr(domainRankList.length) : '—'}</b></span>
            </>
          )}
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
