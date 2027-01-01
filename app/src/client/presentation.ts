import type {ConnectionInfo,ConnectionsReply,CoreStatus,SourceObject} from './types';
import {trafficSlices} from './display';
import { activeCounts } from './flow';
import {MATCH_FIELDS,simpleMatch,targetOf} from './rules';
const policyColorCache=new WeakMap<CoreStatus,{labelRef:(n:string)=>string;colors:Map<string,string>}>();
export function policyColor(name:string,status:CoreStatus|null,label:(n:string)=>string=(n)=>n){
 if(name==='direct')return 'var(--direct)';
 if(name==='reject'||!status)return '#64748B';
 let cached=policyColorCache.get(status);
 if(!cached||cached.labelRef!==label){
  const colors=new Map<string,string>();
  for(const g of trafficSlices(status.traffic.groups?.map(g=>({...g,name:label(g.name)}))))if(!colors.has(g.label))colors.set(g.label,g.color);
  cached={labelRef:label,colors};policyColorCache.set(status,cached);
 }
 return cached.colors.get(label(name))??'#64748B';
}
// Byte counters are comparable only for an unchanged set of flows. The core
// can reorder members, or retain the same representative ID as members leave.
function sameMembers(a?: number[], b?: number[]) {
  if (a === undefined && b === undefined) return true; // legacy single flow
  if (!a?.length || !b?.length || a.length !== b.length) return false;
  if (a.length === 1) return a[0] === b[0];
  const ids = new Set(a);
  return ids.size === a.length && b.every(id => ids.delete(id));
}
function comparable(p: ConnectionInfo | undefined, c: ConnectionInfo): p is ConnectionInfo {
  // SOCKS UDP can change its route without changing the association ID.
  // The delta straddling a change cannot be attributed to either path.
  return !!p && p.start === c.start && sameMembers(p.member_ids, c.member_ids) &&
    p.chain?.length === c.chain?.length && (p.chain === c.chain || !!c.chain?.every((hop, i) => hop === p.chain[i])) &&
    Number.isFinite(c.up) && Number.isFinite(c.down) && Number.isFinite(p.up) && Number.isFinite(p.down) &&
    c.up >= p.up && c.down >= p.down;
}

// A wake snapshot establishes a new baseline, not an average over the hidden
// interval. Only the same, positively identified flows can keep their last
// displayed reading until the second visible sample arrives.
export function resumeConnectionRates(before: ConnectionsReply, after: ConnectionsReply, displayed: Readonly<Record<number, number | null>>) {
  const result: Record<number, number | null> = {};
  if (!before.connection_instance || before.connection_instance !== after.connection_instance ||
      before.sampled_at == null || after.sampled_at == null || after.sampled_at <= before.sampled_at) return result;
  const old = new Map((before.active ?? []).map(row => [row.id, row]));
  for (const row of after.active ?? []) {
    const value = displayed[row.id];
    const prior = old.get(row.id);
    if (value != null && Number.isFinite(value) && value >= 0 && row.start && row.member_ids?.length &&
        comparable(prior, row) && prior.process_name === row.process_name && prior.process_path === row.process_path) {
      result[row.id] = value;
    }
  }
  return result;
}

interface ConnectionSample { at: number; instance?: string; items: ConnectionInfo[] }
export function connectionRates(previous: ConnectionSample | null, next: ConnectionSample) {
  const result: Record<number, number | null> = {};
  const dt = previous && previous.instance === next.instance ? (next.at - previous.at) / 1000 : 0;
  const old = new Map((previous?.items ?? []).map(x => [x.id, x]));
  for (const c of next.items ?? []) {
    const p = old.get(c.id);
    result[c.id] = comparable(p, c) && dt > 0 && Number.isFinite(dt)
      ? ((c.up - p.up) + (c.down - p.down)) / dt : null;
  }
  return result;
}
// Only prune wholly closed frozen rows after a read-back. A partial overlap
// with a newly frozen group is not evidence the whole group was closed.
export function confirmedClosures(frozen: ConnectionsReply, latest: ConnectionsReply, ids: readonly number[]) {
  if (!frozen.connection_instance || frozen.connection_instance !== latest.connection_instance) return frozen;
  const gone = new Set(ids);
  for (const row of latest.active ?? []) {
    if (!row.member_ids?.length) return frozen;
    for (const id of row.member_ids) gone.delete(id);
  }
  const active = (frozen.active ?? []).filter(row => !row.member_ids?.length || !row.member_ids.every(id => gone.has(id)));
  return { ...frozen, active };
}

/** Retain the entire target of an unresolved aggregate, including members
 * already gone. Only a wholly confirmed frozen row retires its target. */
export function checkFrozenClosures<T extends { data: ConnectionsReply; pending: number[] }>(frozen: T, latest: ConnectionsReply): T {
  const data = confirmedClosures(frozen.data, latest, frozen.pending);
  if (data.active.length === frozen.data.active.length) return frozen;
  const remaining = new Set<number>();
  for (const row of data.active) for (const id of row.member_ids ?? []) remaining.add(id);
  return { ...frozen, data, pending: frozen.pending.filter(id => remaining.has(id)) };
}

export function ruleKindLabel(kind:string,payload=''){return ({final:'FINAL',ip_cidr:payload.includes(':')?'IP-CIDR6':'IP-CIDR',ip_asn:'IP-ASN',src_ip_cidr:'SRC-IP',dst_port:'DST-PORT',process_name:'PROCESS-NAME'} as Record<string,string>)[kind]??kind.toUpperCase().replaceAll('_','-');}
export function ruleType(r:SourceObject){const f=simpleMatch(r);return f?ruleKindLabel(f,String(r[f])):'COMPLEX';}
// Display only: preserve the original string in title and never rewrite routing data.
export function parseConnectionRule(raw:string){const m=/^([a-z][a-z0-9_]*)(?::(.*))?->(.+)$/.exec(raw);if(!m||!(m[1]==='final'||MATCH_FIELDS.includes(m[1])))return null;return {type:ruleKindLabel(m[1],m[2]??''),payload:m[1]==='final'?'':m[2]??''};}
// status.items is opt-in kernel diagnostics; the client list is the authoritative
// connection snapshot already used by the Connections page (no kernel flag changes).
export function withConnectionSnapshot(s: CoreStatus, r: ConnectionsReply): CoreStatus {
  const items = Array.isArray(r?.active) ? r.active : [];
  return { ...s, connections: { ...activeCounts(items), total: r?.total ?? null, items } };
}

export function ruleColor(type:string){return type.startsWith('DOMAIN')?'#3B82F6':['IP-CIDR','IP-CIDR6','GEOIP','IP-ASN','SRC-IP'].includes(type)?'#CA8A35':type.startsWith('PROCESS-')?'#DE5B5B':type==='RULE-SET'?'#5C7CFA':'#64748B';}
function conditionKey(r:SourceObject):string{if(r.and)return 'and('+r.and.map(conditionKey).join(',')+')';if(r.or)return 'or('+r.or.map(conditionKey).join(',')+')';if(r.not)return 'not('+conditionKey(r.not)+')';const f=simpleMatch(r);return f?f+':'+r[f]+(r.no_resolve&&['ip_cidr','ip_suffix','ip_asn','geoip','rule_set'].includes(f)?',no_resolve':''):'unknown';}
// Same statistics identity as route.RuleKeys, not row position; no inferred hits.
export function ruleKeys(rules:SourceObject[]){const seen=new Map<string,number>();return rules.map(r=>{const key=conditionKey(r)+'->'+targetOf(r),n=(seen.get(key)??0)+1;seen.set(key,n);return key+(n>1?'#'+n:'');});}
export function reorderRule<T>(rules:T[],from:number,to:number){if(from<0||to<0||from>=rules.length||to>=rules.length||from===to)return;rules.splice(to,0,rules.splice(from,1)[0]);}
export function moveItem<T>(list: readonly T[], index: number, delta: -1 | 1): T[] {
  const next = [...list];
  const j = index + delta;
  if (index < 0 || index >= next.length || j < 0 || j >= next.length) return next;
  [next[index], next[j]] = [next[j], next[index]];
  return next;
}
