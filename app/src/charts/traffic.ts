import { exitLabels } from '../client/flow';
import { SERIES_COLORS, trafficSlices } from '../client/display';
import type { CoreStatus, Group } from '../client/types';
import type { Bar } from './WeekBars';
import type { DomainRankItem } from './TrafficDistribution';

type Traffic = CoreStatus['traffic'];
export type UsageRange = 'today' | '7d' | 'month';

function split(d: { up: number; down: number; direct_up?: number; direct_down?: number; proxy_up?: number; proxy_down?: number }) {
  const up = d.up ?? 0;
  const down = d.down ?? 0;
  const direct = (d.direct_up ?? 0) + (d.direct_down ?? 0);
  const recordedProxy = (d.proxy_up ?? 0) + (d.proxy_down ?? 0);
  const proxy = Math.max(recordedProxy, up + down - direct);
  return { up, down, direct, proxy, total: up + down };
}

export function todayTraffic(t: Traffic | undefined, date: string) {
  const entry = t?.daily.find((d) => d.date === date);
  const counters = entry ?? {
    up: t?.today_up ?? 0,
    down: t?.today_down ?? 0,
    direct_up: t?.today_direct_up ?? 0,
    direct_down: t?.today_direct_down ?? 0,
    proxy_up: t?.today_proxy_up ?? 0,
    proxy_down: t?.today_proxy_down ?? 0,
  };
  const values = split(counters);
  return { date, ...values };
}

// The key is already a Shanghai calendar date. Step through date-only keys
// in UTC, independent of the WebView's time zone and daylight-saving changes.
function datesThrough(today: string, range: UsageRange) {
  if (range === 'today') return [today];
  if (range === 'month') {
    const prefix = today.slice(0, 8);
    return Array.from({ length: Number(today.slice(-2)) }, (_, i) => prefix + String(i + 1).padStart(2, '0'));
  }
  const last = Date.parse(today);
  return Array.from({ length: 7 }, (_, i) => new Date(last - (6 - i) * 86400000).toISOString().slice(0, 10));
}

export function usageStats(t: Traffic | undefined, range: UsageRange, today: ReturnType<typeof todayTraffic>, currentHour: number) {
  if (range === 'today') {
    const byHour = new Map(t?.hourly?.map((h) => [h.hour, h]));
    const bars: Bar[] = Array.from({ length: 24 }, (_, i) => {
      const h = byHour.get(i);
      const hour = String(i).padStart(2, '0');
      // Daily totals cannot tell us when traffic occurred. Distinguish a
      // missing measurement from a reported zero, including the current hour.
      const values = h && Number.isFinite(h.up) && h.up >= 0 && Number.isFinite(h.down) && h.down >= 0
        ? split(h)
        : { down: null, up: null, proxy: null, direct: null };
      return { label: `${hour}:00`, title: `今天 ${hour}:00–${hour}:59`, ...values, today: i === currentHour, elapsed: i <= currentHour };
    });
    return { bars, total: today.total, proxy: today.proxy, direct: today.direct };
  }

  const byDate = new Map(t?.daily.map((d) => [d.date, d]));
  let total = 0, proxy = 0, direct = 0;
  const bars: Bar[] = datesThrough(today.date, range).map((date) => {
    // Legacy cores may have only today's counters. When dated history exists,
    // don't count an old snapshot twice as the Shanghai day rolls over.
    const values = !byDate.size && date === today.date ? today : split(byDate.get(date) ?? { up: 0, down: 0 });
    total += values.total;
    proxy += values.proxy;
    direct += values.direct;
    return { label: date.slice(5), ...values, today: date === today.date, elapsed: true };
  });
  return { bars, total, proxy, direct };
}

export function domainRanking(t: Traffic | undefined, range: UsageRange, today: string) {
  const daily = t?.daily ?? [];
  const runtimeDomains = t?.domains ?? [];
  const runtime = daily.length === 0 && runtimeDomains.length > 0;
  const byName = new Map<string, DomainRankItem>();
  if (runtime) {
    for (const dom of runtimeDomains) {
      const values = split(dom);
      const total = values.direct + values.proxy;
      if (total > 0) byName.set(dom.name, { name: dom.name, ...values, total });
    }
  } else {
    const dates = new Set(datesThrough(today, range));
    for (const day of daily) {
      if (!dates.has(day.date)) continue;
      for (const dom of day.domains ?? []) {
        const values = split(dom);
        const prev = byName.get(dom.name);
        if (!prev) byName.set(dom.name, { name: dom.name, ...values });
        else {
          prev.up += values.up;
          prev.down += values.down;
          prev.proxy += values.proxy;
          prev.direct += values.direct;
          prev.total += values.total;
        }
      }
    }
  }
  const items = [...byName.values()].filter((item) => item.total > 0).sort((a, b) => b.total - a.total || (a.name < b.name ? -1 : 1));
  return { items, runtime };
}

/** Group counters are keyed by the configured name. Aliases may repeat, or
 * even be called Direct; neither changes which counter is the built-in one. */
export function policyDistribution(t: Traffic | undefined, groups: Group[] | undefined, label: (name: string) => string) {
  const meta = new Map((groups ?? []).map((g) => [g.name, g]));
  const raw = [...(t?.groups ?? [])];
  if ((t?.direct_up || t?.direct_down) && !raw.some((g) => g.name === 'direct')) {
    raw.push({ name: 'direct', up: t.direct_up ?? 0, down: t.direct_down ?? 0 });
  }
  let n = 0;
  const measured = trafficSlices(raw);
  const names = exitLabels(measured.map(s => s.label), key => key === 'direct' ? '直连' : key === 'reject' ? 'Reject' : label(key));
  const slices = measured.map((s) => {
    const id = s.label;
    const name = names.get(id) ?? label(id);
    if (id === 'direct' || id === 'reject') {
      return { ...s, id, label: name, groupType: id, color: id === 'direct' ? 'var(--direct)' : 'var(--bad)' };
    }
    const own = meta.get(id);
    return { ...s, id, label: name, iconUrl: own?.icon, groupType: own?.type ?? 'select', color: SERIES_COLORS[n++ % SERIES_COLORS.length] };
  });
  return { slices, total: slices.reduce((sum, d) => sum + d.value, 0) };
}
