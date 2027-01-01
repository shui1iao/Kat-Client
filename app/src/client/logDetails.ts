import { parseInstant } from '../lib/instant';
import type {ConnLogEntry,ConnectionsReply} from './types';
import {isValidIPv4,splitHostPort} from '../lib/netAddr';
function lanSubnetTarget(target?:string){
 if(!target)return '';
 if(target.includes('/16:'))return target;
 const {host,port}=splitHostPort(target);
 if(!port||!isValidIPv4(host))return '';
 const parts=host.split('.').map(Number);
 const a=parts[0],b=parts[1];
 if(a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===100&&b>=64&&b<=127)||(a===169&&b===254)){
  return `${a}.${b}.0.0/16:${port}`;
 }
 return '';
}
function connBaseKey(e:ConnLogEntry){
 const host=e.dest_host||e.host||'';
 const sub=!host?lanSubnetTarget(e.target):'';
 const name=host||sub||e.target||'';
 if(!name||!e.target)return '';
 return [e.network,name,sub||e.target,e.rule,(e.chain||[]).join('>'),e.outcome].join('|');
}
const baseKeyCache=new WeakMap<ConnLogEntry,string>();
function cachedBaseKey(e:ConnLogEntry){
 let k=baseKeyCache.get(e);
 if(k===undefined){k=connBaseKey(e);baseKeyCache.set(e,k);}
 return k;
}
function sameGroupKey(a:ConnLogEntry,kb:string,bProc?:string){
 const ka=cachedBaseKey(a);
 if(!ka||ka!==kb)return false;
 return !a.process_name||!bProc||a.process_name===bProc;
}

const KEEP = 2000; // connectionRing capacity and visible log window
const BATCH = 500;
type Reading = Pick<ConnLogEntry, 'up' | 'down' | 'duration_ms' | 'start' | 'end'>;
// Keep exact timestamps inside the fold only. Never put bigint on a UI/IPC row.
type Counters = Reading & { first?: bigint; last?: bigint };
function instant(text?: string) {
  const t = text && parseInstant(text);
  return t ? BigInt(t.ms) * 1000000n + BigInt(t.nanos) : undefined;
}
function counters(e: Reading): Counters {
  const { up, down, start, end, duration_ms } = e;
  const first = instant(start);
  const last = end ? instant(end) : first != null && duration_ms != null && Number.isSafeInteger(duration_ms) && duration_ms >= 0
    ? first + BigInt(duration_ms) * 1000000n : undefined;
  return { up, down, start, end, duration_ms, first, last };
}
interface RowFlows {
  fixed?: Counters;
  anonymousOpen: boolean;
  active: Map<string, Counters>;
}
const mergedFlows = new WeakMap<ConnLogEntry, RowFlows>();
// The ring emits increasing seq and flow.end emits exactly one terminal event.
// Fence replays by seq, plus a bounded batch of IDs for repeated notifications.
// Attach both to the result, never to a global stream (clear/reset starts at []).
const cursors = new WeakMap<ConnLogEntry[], { after: number; ended: Set<string> }>();

function isFinal(e: ConnLogEntry) {
  return e.ended === true || (e.ended == null && !!e.end);
}
function sum(a?: number, b?: number) {
  return a == null || b == null ? undefined : a + b;
}
// Sum bytes but span the union's outer boundaries, including gaps. Partial
// legacy timestamps cannot establish a duration for the whole group.
function add(a: Counters | undefined, b: Counters): Counters {
  if (!a) return b;
  const from = a.first == null || b.first == null ? undefined : a.first <= b.first ? a : b;
  const to = a.last == null || b.last == null ? undefined : a.last >= b.last ? a : b;
  const first = from?.first, last = to?.last;
  return {
    up: sum(a.up, b.up), down: sum(a.down, b.down), first, last,
    start: from?.start, end: a.end && b.end ? to?.end : undefined,
    duration_ms: first != null && last != null && last >= first ? Number((last - first) / 1000000n) : undefined,
  };
}
function record(state: RowFlows, e: ConnLogEntry) {
  const id = e.flow_id;
  if (isFinal(e)) {
    const previous = id ? state.active.get(id) : undefined;
    if (id) state.active.delete(id);
    state.fixed = add(state.fixed, counters(e.start || !previous ? e : { ...e, start: previous.start }));
  } else if (!id) {
    // A legacy anonymous event cannot be paired with a future terminal event.
    state.anonymousOpen = true;
    state.fixed = add(state.fixed, counters(e));
  } else {
    // A missed terminal event (ring overrun, old core) must not pin a snapshot
    // forever. Never fold evicted provisional bytes into the terminal total.
    state.active.delete(id);
    state.active.set(id, counters(e));
    if (state.active.size > KEEP) state.active.delete(state.active.keys().next().value!);
  }
}
function single(e: ConnLogEntry): RowFlows {
  const state: RowFlows = { anonymousOpen: false, active: new Map() };
  record(state, e);
  return state;
}
function totals(fixed: Counters | undefined, active: Map<string, Counters>) {
  let result = fixed;
  for (const v of active.values()) result = add(result, v);
  if (!result) return {};
  const { up, down, start, end, duration_ms } = result;
  return { up, down, start, end, duration_ms };
}

export function mergeConnectionLogs(old: ConnLogEntry[], incoming: ConnLogEntry[]) {
  if (!incoming.length) return old.length <= KEEP ? old : old.slice(0, KEEP);
  const out = [...old];
  const previous = cursors.get(old);
  let after = previous?.after ?? 0;
  const ended = new Set(previous?.ended);
  // Copy active members and sum them only once per touched row per poll.
  // Previous React snapshots must remain independently readable.
  const pending = new Map<ConnLogEntry, RowFlows>();
  function edit(x: ConnLogEntry) {
    const draft = pending.get(x);
    if (draft) {
      pending.delete(x);
      return draft;
    }
    const state = mergedFlows.get(x);
    return state ? { ...state, active: new Map(state.active) } : single(x);
  }

  for (const e of incoming) {
    if (e.seq > 0 && e.seq <= after) continue;
    if (e.seq > after) after = e.seq;
    const fid = e.flow_id;
    if (fid && ended.has(fid)) continue;
    if (fid && isFinal(e)) {
      ended.add(fid);
      if (ended.size > BATCH) ended.delete(ended.keys().next().value!);
      // A UDP association can appear under several different targets.
      let matched = false;
      for (let i = 0; i < out.length; i++) {
        const x = out[i];
        const state = pending.get(x) ?? mergedFlows.get(x);
        if (state ? !state.active.has(fid) : x.flow_id !== fid || isFinal(x)) continue;
        matched = true;
        const draft = edit(x);
        record(draft, e);
        out[i] = {
          ...x,
          process_name: e.process_name || x.process_name,
          process_path: e.process_path || x.process_path,
          source_addr: e.source_addr || x.source_addr,
          inbound_kind: e.inbound_kind || x.inbound_kind,
          dest_ip: e.dest_ip || x.dest_ip,
          dest_ips: e.dest_ips?.length ? e.dest_ips : x.dest_ips,
          ...(x.outcome === 'ok' && e.outcome !== 'ok'
            ? { outcome: e.outcome, code: e.code, error_text: e.error_text, error_stage: e.error_stage } : {}),
        };
        pending.set(out[i], draft);
      }
      if (matched) continue;
    }
    const key = cachedBaseKey(e);
    const index = key ? out.findIndex(x => sameGroupKey(x, key, e.process_name)) : -1;
    if (index < 0) {
      out.unshift({ ...e });
      continue;
    }
    const x = out[index];
    const draft = edit(x);
    record(draft, e);
    const sub = !(x.dest_host || x.host || e.dest_host || e.host) && x.target !== e.target ? lanSubnetTarget(e.target) : '';
    const ips = Array.from(new Set([...(x.dest_ips ?? (x.dest_ip ? [x.dest_ip] : [])), ...(e.dest_ips ?? (e.dest_ip ? [e.dest_ip] : []))])).slice(0, 16);
    const merged = {
      ...x, target: sub || x.target, time: e.time || x.time, flow_id: fid || x.flow_id,
      process_name: x.process_name || e.process_name, process_path: x.process_path || e.process_path,
      source_addr: x.source_addr || e.source_addr, inbound_kind: x.inbound_kind || e.inbound_kind,
      dest_ip: sub ? sub.split(':')[0] : x.dest_ip || e.dest_ip,
      dest_ips: ips.length ? ips : undefined,
    };
    pending.set(merged, draft);
    out.splice(index, 1);
    out.unshift(merged);
  }
  for (const [row, state] of pending) {
    Object.assign(row, totals(state.fixed, state.active));
    row.ended = !state.anonymousOpen && !state.active.size;
    mergedFlows.set(row, state);
  }
  if (out.length > KEEP) out.length = KEEP;
  cursors.set(out, { after, ended });
  return out;
}

// mergeClosedConns sums multiple flows under one flow_id with no member list.
// It is never a per-flow reading, even when only one log event is visible.
type Active = ConnectionsReply['active'][number];
const flowReplyIndex = new WeakMap<ConnectionsReply, Map<string, Active>>();
function getFlowLookup(list: ConnectionsReply) {
  let map = flowReplyIndex.get(list);
  if (map) return map;
  map = new Map();
  for (const x of list.active ?? []) if (x?.flow_id && !map.has(x.flow_id)) map.set(x.flow_id, x);
  flowReplyIndex.set(list, map);
  return map;
}

export function flowLog(e: ConnLogEntry, list: ConnectionsReply | null) {
  if (!e.flow_id || !list || isFinal(e)) return e;
  const state = mergedFlows.get(e) ?? single(e);
  const lookup = getFlowLookup(list);
  let live: Map<string, Counters> | undefined;
  for (const [fid, v] of state.active) {
    const f = lookup.get(fid);
    if (!f) continue;
    const ids = f.member_ids;
    let base = v;
    if (ids !== undefined) {
      if (!ids?.length || ids[0] !== f.id) continue;
      if (ids.length > 1) {
        // mergeActiveConns keeps the first flow_id (server-start-ns:id).
        // Use the aggregate exactly once, only for a complete set in this row.
        if (ids.length > state.active.size || !fid.endsWith(`:${f.id}`)) continue;
        const prefix = fid.slice(0, fid.lastIndexOf(':') + 1);
        const members = ids.map(id => prefix + id);
        if (new Set(members).size !== members.length || !members.every(id => state.active.has(id))) continue;
        live ??= new Map(state.active);
        for (const id of members.slice(1)) {
          base = add(base, state.active.get(id)!);
          live.delete(id);
        }
      }
    }
    live ??= new Map(state.active);
    // A complete live aggregate already supplies the oldest start and the
    // longest elapsed time. It replaces, rather than adds to, its members.
    live.set(fid, counters({
      up: f.up ?? base.up, down: f.down ?? base.down,
      start: f.start ?? base.start, duration_ms: f.duration_ms ?? base.duration_ms,
    }));
  }
  return live ? { ...e, ...totals(state.fixed, live) } : e;
}
export const inboundLabel=(s?:string)=>({tun:'TUN',system_proxy:'系统代理(HTTP)',socks:'SOCKS',http:'HTTP'}[s??'']??'—');
