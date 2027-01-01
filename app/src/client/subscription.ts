import { readDocument } from './document';
import type { DocumentFormat, DocumentSource, FullSubscription, SubscriptionPreview, SubscriptionStatus } from './types';
import type { DocumentSession } from './session';
export function importKind(text:string, format:DocumentFormat='yaml'):'native'|'clash'|'nodes' {
 try {const d=readDocument(text,format);if(d?.schema_version===1)return 'native';if(d&&typeof d==='object'&&['proxies','proxy-groups','rule-providers','rules'].some(k=>Object.hasOwn(d,k)))return 'clash';}catch { /* core returns the authoritative safe error */ }
 return 'nodes';
}
export function assertSubscriptionWritable(doc:DocumentSession) {
 if(doc.saved===null)throw new Error('配置未连接');
 if(doc.dirty||doc.draftFilename)throw new Error('请先保存或取消原文草稿；导入不会覆盖草稿');
 if(doc.saving||doc.installing||doc.uncertain)throw new Error('请等待当前保存或安装完成');
}
export async function acceptSubscription(doc:DocumentSession,p:SubscriptionPreview,revision:number) {
 assertSubscriptionWritable(doc);
 if(doc.revision!==revision)throw new Error('配置或草稿已变化，请重新预览');
 if(!p.token||!p.text||!p.format||(p.issues??[]).length)throw new Error('没有可接纳的完整候选');
 return doc.save(p.text,p.format);
}
export function dueSubscriptions(source: DocumentSource | null, now: number, attempts: Map<string, number>,
  statuses: Record<string, SubscriptionStatus> = {}, busy: Set<string> = new Set(), pending: ReadonlySet<string> = new Set()) {
  return (source?.subscriptions ?? []).filter(s => {
    if (!s.url || s.auto_update === false || busy.has('subscription:' + s.id) || pending.has(s.id)) return false;
    const state = statuses[s.id], retry = Math.min(s.interval, 1800);
    // A preview/transport failure may not have reached the persisted ledger.
    // Its earlier next_due must not override the latest local completion.
    const local = attempts.get(s.id);
    // Saving settings alone does not record a new download. Recalculate from
    // its real completion so changing a 24h interval to 1h takes effect now.
    const deadline = state && Number.isFinite(state.finished) && state.finished > 0
      ? state.finished + (state.success ? s.interval : retry)
      : state?.next_due ?? (local === undefined ? s.updated + s.interval : 0);
    return now >= Math.max(deadline, local === undefined ? 0 : local + retry);
  }).sort((a, b) => (attempts.get(a.id) ?? 0) - (attempts.get(b.id) ?? 0));
}
export function intervalLabel(seconds:number){
  if (seconds % 60 !== 0) return `每 ${seconds} 秒`;
  const minutes=seconds/60;
  return '每 '+(minutes>=1440&&minutes%1440===0?minutes/1440+' 天':minutes>=60&&minutes%60===0?minutes/60+' 小时':minutes+' 分钟');
}

interface SubscriptionTransport{preview(params:Record<string,unknown>):Promise<SubscriptionPreview>;cancel(token:string):Promise<unknown>}
export interface SubscriptionReview {
  readonly preview: SubscriptionPreview;
  readonly revision: number;
  readonly params: Readonly<Record<string, unknown>>;
}
// Only the exact review returned to the UI is redeemable, once. Never infer
// approval from a shared modal key, matching document text or revision alone.
const reviews = new WeakMap<SubscriptionReview, { source: DocumentSource | null; request: string; token: string }>();
export function releaseReview(review: SubscriptionReview) {
  const issued = reviews.get(review);
  reviews.delete(review);
  return issued?.token;
}

// ID-less preview reuses a matching URL in the core. Adding must not turn
// into an edit with the new form's default interval and download mode.
const duplicateLink = '此链接已添加，请编辑已有订阅';
function hasSubscription(source: DocumentSource | null, field: 'url' | 'id', value: string) {
  // Go matches JSON field names case-insensitively. Keep the values exact:
  // changing case in a path, token or subscription ID can change its identity.
  return Object.entries(source ?? {}).some(([key, list]) =>
    key.toLowerCase() === 'subscriptions' && Array.isArray(list) && list.some(s =>
      s && Object.entries(s).some(([name, v]) => name.toLowerCase() === field && v === value)));
}
export function duplicateSubscription(source: DocumentSource | null, url: unknown) {
  const link = typeof url === 'string' ? url.trim() : '';
  if (link && hasSubscription(source, 'url', link)) return duplicateLink;
}

export async function backgroundSubscription(doc: DocumentSession, api: SubscriptionTransport,
  params: Record<string, unknown>, approved?: SubscriptionReview) {
  const request = Object.freeze(structuredClone(params));
  // Only a refresh of an existing remote profile depends on it still being
  // remote. Explicit imports, edits and approved reviews have their own inputs.
  const refresh = !approved && request.id && request.url === undefined && request.text === undefined &&
    doc.source?.subscriptions?.some(s => s.id === request.id && s.url);
  const issued = approved && reviews.get(approved);
  const token = approved && releaseReview(approved);
  for (let attempt = 0; attempt < 2; attempt++) {
    while (doc.saving) await new Promise(r => setTimeout(r, 20));
    const revision = doc.revision, source = doc.source;
    const authorized = attempt === 0 && approved && issued && issued.source === source && approved.revision === revision &&
      issued.request === stableSubscriptionKey(request) && token === approved.preview.token;
    let p = authorized ? approved?.preview : undefined;
    try {
      if (attempt === 0 && token && !authorized) await api.cancel(token).catch(() => {});
      if (doc.saved === null || doc.installing || doc.uncertain) throw new Error('请先连接并完成当前安装或配置核对');
      // Recheck after queueing, waiting for a save or retrying a stale preview.
      if (refresh && !source?.subscriptions?.some(s => s.id === request.id && s.url)) return {skipped: true};
      if (!request.id) {
        const duplicate = duplicateSubscription(doc.source, request.url);
        if (duplicate) return {error: duplicate};
      }
      p ??= await api.preview(request);
      if (doc.revision !== revision || doc.source !== source) {
        if (attempt === 0) continue;
        throw new Error('配置再次变化，请重新更新订阅；原配置已保留');
      }
      // Even a no-confirmation candidate may resolve to an existing ID. Leave
      // the token with finally rather than passing it to a review or apply.
      if (!request.id && request.url && p.id && hasSubscription(source, 'id', p.id)) return {error: duplicateLink};
      if (p.kind === 'native') throw {code:'subscription_native_config'};
      if (p.kind && p.kind !== 'full') throw {code:'subscription_format_unsupported'};
      if (p.issues?.length) throw new Error(p.issues[0]);
      if (typeof p.token !== 'string' || !p.token || typeof p.text !== 'string' || !p.text || !p.format) throw new Error('没有可接纳的完整候选');
      if (request.id && p.id && request.id !== p.id) throw new Error('订阅与预览不匹配，请重新预览');
      if (!authorized && (p.needs_confirmation || approved)) {
        const review = Object.freeze({ preview: Object.freeze({...p, changes: [...(p.changes ?? [])]}), revision, params: request });
        reviews.set(review, { source, request: stableSubscriptionKey(request), token: p.token });
        p = undefined; // transfer cancellation to the review owner
        return {confirmation: review};
      }
      await doc.save(p.text, p.format, true);
      return {done:true};
    } catch (e) {
      if (attempt === 0 && ['subscription_stale', 'candidate_expired'].includes((e as any)?.code)) continue;
      throw e;
    } finally {
      if (p?.token) await api.cancel(p.token).catch(() => {});
    }
  }
  throw new Error('配置变化，请重新更新订阅；原配置已保留');
}

export function routeLabel(route?:string){return route==='kernel_rules'?'经 Kat 内核下载':route==='windows_static_http'?'经第三方系统代理下载':route==='direct'?'直连下载':'尚无成功路线';}
export function subscriptionUsage(s:{userinfo?:{upload:number;download:number;total?:number;expire?:number}},now=Date.now()/1000){
 const u=s.userinfo;if(!u)return null;const used=u.upload+u.download,total=u.total&&u.total>0?u.total:undefined,percent=total?used/total*100:undefined;
 const days=u.expire?Math.ceil((u.expire-now)/86400):undefined;
 return {used,total,percent,days,expired:u.expire!==undefined&&u.expire<=now,tone:percent===undefined||percent<70?'normal':percent<=90?'warn':'bad'};
}
export function subscriptionGroup(source:DocumentSource|null,name?:string){return name?source?.subscriptions?.find(s=>s.active!==false&&s.snapshot.groups?.some((g:{name:string})=>g.name===name)):undefined;}

const stableSubscriptionValue=(v:any):any=>Array.isArray(v)?v.map(stableSubscriptionValue):v&&typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,stableSubscriptionValue(v[k])])):v;
const stableSubscriptionKey=(v:unknown)=>JSON.stringify(stableSubscriptionValue(v));
interface OwnedRule { patch: number; remote: number }
const ownedRules = new WeakMap<object, { overlay: unknown; snapshot: unknown; rows: Map<string, OwnedRule[]> }>();
/** What each visible rule of the subscription comes from, in the order the core shows them. Must match
 *  effectiveSubscription in the core: changes that are off, deleted or no longer valid show nothing. */
function visibleRules(s: FullSubscription) {
  const overlay = s.overlay, snapshot = s.snapshot?.rules;
  const cached = ownedRules.get(s);
  if (cached && cached.overlay === overlay && cached.snapshot === snapshot) return cached.rows;
  const remotes = (Array.isArray(snapshot) ? snapshot : []).map(stableSubscriptionKey);
  const patches = overlay?.rules ?? [];
  const invalid = new Set(overlay?.invalid);
  const originals = patches.map((p) => (p.original ? stableSubscriptionKey(p.original) : null));
  // Exact places first, then the first free rule of the same text.
  const taken = new Set<number>();
  const origins = patches.map((p, i) => {
    if (originals[i] === null || remotes[p.position] !== originals[i] || taken.has(p.position)) return -1;
    taken.add(p.position);
    return p.position;
  });
  const free = new Map<string, number[]>();
  remotes.forEach((key, n) => {
    if (taken.has(n)) return;
    const same = free.get(key);
    if (same) same.push(n);
    else free.set(key, [n]);
  });
  const used = new Map<string, number>();
  origins.forEach((n, i) => {
    const key = originals[i];
    if (n >= 0 || key === null) return;
    const at = used.get(key) ?? 0;
    used.set(key, at + 1);
    origins[i] = free.get(key)?.[at] ?? -1;
  });
  const replaced = new Set<number>();
  const shown: (OwnedRule & { key: string; position: number; order: number })[] = [];
  patches.forEach((p, i) => {
    if (invalid.has('rule:' + i)) return;
    if (origins[i] >= 0) replaced.add(origins[i]);
    const key = stableSubscriptionKey(p.value);
    // Off and on again, it is the subscription's own rule in its own place.
    const unchanged = key === originals[i] && origins[i] === p.position;
    if (!p.deleted && !p.disabled) shown.push({ key, patch: unchanged ? -1 : i, remote: origins[i], position: p.position, order: i - patches.length });
  });
  remotes.forEach((key, n) => {
    if (!replaced.has(n)) shown.push({ key, patch: -1, remote: n, position: n, order: n });
  });
  const rows = new Map<string, OwnedRule[]>();
  for (const { key, patch, remote } of shown.sort((a, b) => a.position - b.position || a.order - b.order)) {
    const same = rows.get(key);
    if (same) same.push({ patch, remote });
    else rows.set(key, [{ patch, remote }]);
  }
  ownedRules.set(s, { overlay, snapshot, rows });
  return rows;
}
const ordinals = new WeakMap<object, number[]>();
/** For each rule, how many above it read the same. */
function occurrences(rules: unknown[] | undefined) {
  if (!rules) return [];
  let found = ordinals.get(rules);
  if (!found) {
    const seen = new Map<string, number>();
    found = rules.map((rule) => {
      const key = stableSubscriptionKey(rule), n = seen.get(key) ?? 0;
      seen.set(key, n + 1);
      return n;
    });
    ordinals.set(rules, found);
  }
  return found;
}
/** Which subscription rule a visible row is. `index` tells rows with the same text apart. */
export function subscriptionRule(source: DocumentSource | null, rule: unknown, index?: number) {
  const owner = source?.subscriptions?.find((s) => s.active !== false);
  if (!owner) return undefined;
  const key = stableSubscriptionKey(rule);
  const same = visibleRules(owner).get(key);
  if (!same) return undefined;
  const before = index && same.length > 1 ? occurrences(source!.kernel.routing?.rules)[index] ?? 0 : 0;
  return { owner, ...same[Math.min(before, same.length - 1)] };
}

export function subscriptionFieldErrors(p:{mode:'remote'|'local';text:string;name:string;interval:string}){
 const errors:Record<string,string>={};if(p.mode==='remote'){try{const u=new URL(p.text.trim());if(u.protocol!=='https:'||!u.hostname||u.username||u.password||u.hash)throw Error();}catch{errors.url='请输入不含账号密码或片段的 HTTPS 订阅链接';}}
 else if(!p.text.trim())errors.text='请选择文件或粘贴完整 Clash 配置';
 if(new TextEncoder().encode(p.name).length>128||/[\r\n\0]/.test(p.name))errors.name='名称须在 128 字节以内且不能换行';
 if(p.mode==='remote'&&!['0','follow'].includes(p.interval)&&(!Number.isInteger(Number(p.interval))||Number(p.interval)<60||Number(p.interval)>2592000))errors.interval='自动更新间隔须为 1 分钟至 30 天';
 return errors;
}
