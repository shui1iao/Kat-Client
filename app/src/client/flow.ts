import { regionOf } from '../lib/region';
import type { ConnectionInfo } from './types';

/** Rows in each column. The last one collects whatever has no row of its own. */
export const FLOW_ROWS = 6;
export const FLOW_REST = '\0rest';

/** Program, policy and exit of one stream. */
type FlowKeys = [app: string, policy: string, exit: string];
export type FlowSlots = [apps: (string | null)[], policies: (string | null)[], exits: (string | null)[]];

export interface FlowPath {
  keys: FlowKeys;
  /** Share of the picture, 0..1. Quiet connections keep a visible sliver. */
  share: number;
  /** Null when a connection on this path has no second sample yet. */
  rate: number | null;
  connections: number;
}

export interface FlowModel {
  paths: FlowPath[];
  slots: FlowSlots;
  /** Include folded exits so the same name stays unambiguous when a row changes hands. */
  exits: string[];
  connections: number;
  /** Proxy share of classified active connections, 0..100. Independent of rate samples. */
  proxied: number | null;
}

/** Rows keep their place while the traffic changes; one is given away only when something else needs it. */
export function keepSlots(previous: readonly (string | null)[], weights: ReadonlyMap<string, number>, rows: number) {
  const ranked = [...weights].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([k]) => k);
  const wanted = ranked.length > rows ? new Set(ranked.slice(0, rows - 1)) : new Set(ranked);
  const limit = ranked.length > rows ? rows - 1 : rows;
  const next: (string | null)[] = Array.from({ length: limit }, (_, i) => previous[i] ?? null);
  // An unnamed program has the empty name; only null is a free row.
  for (const key of next) if (key !== null) wanted.delete(key);
  // A key moved out of range by the shorter limit is placed again like a new one.
  for (const key of wanted) {
    let i = next.indexOf(null);
    if (i < 0) i = next.findIndex((k) => !weights.has(k!));
    if (i < 0) {
      // Every row is in use: replace the quietest, and only by something clearly busier.
      let low = 0;
      next.forEach((k, j) => { if (weights.get(k!)! < weights.get(next[low]!)!) low = j; });
      if (weights.get(key)! <= weights.get(next[low]!)! * 1.5) continue;
      i = low;
    }
    next[i] = key;
  }
  return next;
}

const usable = (v: number | null | undefined): v is number => v != null && Number.isFinite(v) && v >= 0;

/** Keep the actual last hop as identity. A display alias or country can describe several nodes. */
export function flowExit(chain: readonly string[] | null | undefined): string {
  return Array.isArray(chain) ? chain.at(-1) ?? '' : '';
}

/** Active lists partition logical connections into disjoint rows. Legacy snapshots
 * without member IDs can confirm only one connection per row, never a close capability. */
export function activeMultiplicity(row: { member_ids?: number[] }) {
  const ids = row.member_ids;
  // normalizeConnections rejects malformed lists as a whole; the core emits each ID once.
  return ids?.length ? ids.length : 1;
}

export function activeCounts(items: readonly ConnectionInfo[]) {
  let tcp = 0, udp = 0;
  for (const row of items) {
    if (row.network === 'udp') udp += activeMultiplicity(row);
    else tcp += activeMultiplicity(row);
  }
  return { active: tcp + udp, tcp, udp };
}

/** Resolve display collisions without changing the raw identities or the region lookup. */
export function exitLabels(exits: readonly string[], label: (key: string) => string) {
  const names = new Map<string, string>();
  const seen = new Set<string>();
  const repeated = new Set<string>();
  for (const key of exits) {
    if (!key || names.has(key)) continue;
    const name = label(key);
    if (seen.has(name)) repeated.add(name);
    seen.add(name);
    names.set(key, name);
  }
  const qualify = (key: string, name: string, suffix: string) => {
    let candidate = `${name}（${suffix}）`;
    for (let n = 2; seen.has(candidate); n++) candidate = `${name}（${suffix} ${n}）`;
    seen.add(candidate);
    names.set(key, candidate);
  };
  // Reserve both literal labels and the final qualified aliases before naming
  // the built-in. A node with ID 内置 can itself render as 直连（内置）.
  const direct = names.get('direct') === '直连' && repeated.has('直连');
  for (const [key, name] of names) {
    if (!repeated.has(name) || key === name || (direct && key === 'direct')) continue;
    qualify(key, name, key);
  }
  if (direct) qualify('direct', '直连', seen.has('直连（内置）') ? 'direct' : '内置');
  return names;
}

export interface FlowPick {
  /** 0 program, 1 policy, 2 node. Only the globe groups by region. */
  column: 0 | 1 | 2 | 'region';
  key: string;
  label: string;
}

function flowKeys(x: ConnectionInfo): FlowKeys {
  return [x.process_name || '', x.chain?.[0] ?? '', flowExit(x.chain)];
}

/** Match the uncollapsed path, never the display text or a middle relay. */
export function matchesFlow(x: ConnectionInfo, pick: FlowPick, label: (name: string) => string) {
  const keys = flowKeys(x);
  if (pick.column !== 'region') return pick.key === keys[pick.column];
  const exit = keys[2];
  return !!exit && pick.key === (regionOf(label(exit)) ?? regionOf(exit))?.iso;
}

export function flowModel(
  items: readonly ConnectionInfo[],
  speeds: Readonly<Record<number, number | null>>,
  previous: FlowSlots,
  nodes: { has(name: string): boolean },
): FlowModel {
  let proxy = 0, direct = 0;
  const rows = items.map((x) => {
    const speed = speeds[x.id];
    const keys = flowKeys(x);
    const count = activeMultiplicity(x);
    const exit = keys[2];
    // A dialing group may not have selected its leaf. Only count a known
    // outbound, never a policy name or the internal DNS gateway. A user
    // node named "dns" remains valid when the routing rule is not "dns".
    if (exit === 'direct') direct += count;
    else if (exit && exit !== 'reject' && !(x.rule === 'dns' && exit === 'dns') && nodes.has(exit)) proxy += count;
    return { keys, count, rate: usable(speed) ? speed : null };
  });
  const total = rows.reduce((sum, r) => sum + (r.rate ?? 0), 0);
  const connections = rows.reduce((sum, r) => sum + r.count, 0);
  // Bytes are already aggregated. Only the head-count part is weighted by member IDs.
  const weigh = ({ rate, count }: typeof rows[number]) => (total > 0 ? 0.85 * (rate ?? 0) / total : 0) + (total > 0 ? 0.15 : 1) * count / connections;

  const weights = [0, 1, 2].map(() => new Map<string, number>());
  for (const r of rows) r.keys.forEach((k, i) => weights[i].set(k, (weights[i].get(k) ?? 0) + weigh(r)));
  const slots = weights.map((w, i) => keepSlots(previous[i], w, FLOW_ROWS)) as FlowSlots;

  const paths = new Map<string, FlowPath>();
  for (const r of rows) {
    const keys = r.keys.map((k, i) => (slots[i].includes(k) ? k : FLOW_REST)) as FlowKeys;
    const id = JSON.stringify(keys);
    const old = paths.get(id);
    if (!old) paths.set(id, { keys, share: weigh(r), rate: r.rate, connections: r.count });
    else {
      old.share += weigh(r);
      old.rate = old.rate != null && r.rate != null ? old.rate + r.rate : null;
      old.connections += r.count;
    }
  }
  const classified = proxy + direct;
  const proxied = classified ? Math.round(100 * proxy / classified) : null;
  return { paths: [...paths.values()], slots, exits: [...weights[2].keys()], connections, proxied };
}
