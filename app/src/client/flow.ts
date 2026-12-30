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
  connections: number;
  /** Share of the measured speed that left through a proxy, 0..100. Null while one side is still unmeasured. */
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

/** Exits are regions; a node whose name tells no region stands for itself. */
export function flowExit(chain: readonly string[] | undefined, label: (name: string) => string) {
  const last = chain?.at(-1);
  if (!last) return '';
  if (last === 'direct' || last === 'reject') return last;
  const name = label(last);
  return (regionOf(name) ?? regionOf(last))?.iso ?? name;
}

export function flowModel(
  items: readonly ConnectionInfo[],
  speeds: Readonly<Record<number, number | null>>,
  label: (name: string) => string,
  previous: FlowSlots,
): FlowModel {
  // Thousands of connections share a few exits.
  const exits = new Map<string, string>();
  const exitOf = (chain: readonly string[] | undefined) => {
    const last = chain?.at(-1) ?? '';
    let exit = exits.get(last);
    if (exit === undefined) exits.set(last, (exit = flowExit(chain, label)));
    return exit;
  };
  const rows = items.map((x) => {
    const speed = speeds[x.id];
    const first = x.chain?.[0] ?? '';
    return {
      keys: [x.process_name || '', first, exitOf(x.chain)] as FlowKeys,
      rate: usable(speed) ? speed : null,
    };
  });
  const total = rows.reduce((sum, r) => sum + (r.rate ?? 0), 0);
  // Mostly speed, a little head count: an idle program is still seen where it goes.
  const weigh = (rate: number | null) => (total > 0 ? 0.85 * (rate ?? 0) / total : 0) + (total > 0 ? 0.15 : 1) / rows.length;

  const weights = [0, 1, 2].map(() => new Map<string, number>());
  for (const r of rows) r.keys.forEach((k, i) => weights[i].set(k, (weights[i].get(k) ?? 0) + weigh(r.rate)));
  const slots = weights.map((w, i) => keepSlots(previous[i], w, FLOW_ROWS)) as FlowSlots;

  const paths = new Map<string, FlowPath>();
  const sides = { proxy: { rate: 0, unread: false }, direct: { rate: 0, unread: false } };
  for (const r of rows) {
    if (r.keys[2] && r.keys[2] !== 'reject') {
      const side = r.keys[2] === 'direct' ? sides.direct : sides.proxy;
      if (r.rate == null) side.unread = true;
      else side.rate += r.rate;
    }
    const keys = r.keys.map((k, i) => (slots[i].includes(k) ? k : FLOW_REST)) as FlowKeys;
    const id = JSON.stringify(keys);
    const old = paths.get(id);
    if (!old) paths.set(id, { keys, share: weigh(r.rate), rate: r.rate, connections: 1 });
    else {
      old.share += weigh(r.rate);
      old.rate = old.rate != null && r.rate != null ? old.rate + r.rate : null;
      old.connections++;
    }
  }
  const { proxy, direct } = sides;
  const moved = proxy.rate + direct.rate;
  // A side nobody has measured yet is unknown, not zero.
  const known = moved > 0 && [proxy, direct].every((side) => side.rate > 0 || !side.unread);
  return { paths: [...paths.values()], slots, connections: rows.length, proxied: known ? Math.round((proxy.rate / moved) * 100) : null };
}
