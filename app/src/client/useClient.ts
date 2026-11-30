import { normalizeDesktopSettings, normalizeNetworkStatus } from './normalize';
import {handleTrayAction,selectGroupMember,traySnapshot,type TrayAPI} from './tray';
import {connectionRates,withConnectionSnapshot} from './presentation';
import { useEffect, useMemo, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { watchNetworkEvents } from './networkEvents';
import {hydrateIcons,cachedIcon} from './iconCache';
import {originalNames} from './names';
import { acceptSubscription, backgroundSubscription, dueSubscriptions } from './subscription';
import { core, hasHost, host } from './ipc';
import { normalizeConnections, normalizePreview, normalizeSpeedHistory, normalizeStatus } from './normalize';
import { errorText, isMutationUncertain, subscriptionFailureText } from '../lib/errors';
import { updatePreferences } from './daily';
import { DocumentSession } from './session';
import type { ConnectionsReply, DesktopPreferences, DesktopSettingsReply, CoreMethod, CoreStatus, DocumentReply, DocumentSource, HostCommand, NetworkStatus, ProbeResult, SpeedHistoryReply, SpeedSample, SubscriptionPreview, SubscriptionStatus } from './types';
type Sample = SpeedSample;
function mergeSamples(base: readonly Sample[], incoming: readonly Sample[], now: number, windowMs: number, maxCount: number): Sample[] {
  const cutoff = now - windowMs, future = now + 35000;
  const combined: Sample[] = [];
  for (const s of base) if (s.at > cutoff && s.at <= future) combined.push(s);
  for (const s of incoming) if (s.at > cutoff && s.at <= future) combined.push(s);
  if (combined.length === 0) return [];
  combined.sort((a, b) => a.at - b.at);
  const dedup: Sample[] = [];
  for (const s of combined) {
    const prev = dedup[dedup.length - 1];
    if (prev && s.at - prev.at < 500) {
      dedup[dedup.length - 1] = s;
    } else {
      dedup.push(s);
    }
  }
  return dedup.length > maxCount ? dedup.slice(dedup.length - maxCount) : dedup;
}
function appendSample(old: readonly Sample[], sample: Sample, now = sample.at, windowMs = 3600000, maxCount = 1801): Sample[] {
  const cutoff = now - windowMs, keepLast = sample.at > cutoff ? 1 : 0;
  let count = keepLast, start = old.length;
  while (start > 0 && count < maxCount) {
    start--;
    if (old[start].at > cutoff) count++;
  }
  const out = new Array<Sample>(count);
  let w = 0;
  for (let i = start; i < old.length; i++) {
    if (old[i].at > cutoff) out[w++] = old[i];
  }
  if (keepLast) out[w] = sample;
  return out;
}
const MAIN_WINDOW_HIDDEN_EVENT = 'main-window-hidden';
export const MAIN_WINDOW_SHOWN_EVENT = 'kat-main-window-shown';
export function applyMainWindowHidden(hidden: unknown, root: { dataset?: DOMStringMap | Record<string, string | undefined> } | null = typeof document !== 'undefined' ? document.documentElement : null) {
  if (typeof hidden !== 'boolean' || !root?.dataset) return;
  const wasHidden = root.dataset.katWindowHidden === 'true';
  if (hidden) root.dataset.katWindowHidden = 'true';
  else delete root.dataset.katWindowHidden;
  // Lets the polling loop refresh at once when the window comes back.
  if (wasHidden && root.dataset.katWindowHidden !== 'true' && typeof window !== 'undefined') window.dispatchEvent(new Event(MAIN_WINDOW_SHOWN_EVENT));
}
/** True while the main window is hidden to the tray or the page is not visible. */
function mainWindowHidden(): boolean {
  if (typeof document === 'undefined') return false;
  return document.hidden || document.documentElement.dataset.katWindowHidden === 'true';
}
/** Hidden windows keep a slow status heartbeat (tray snapshot, auto-recovery) instead of the 2 s poll. */
export const HIDDEN_POLL_MS = 10000;
/** Independent ~2 s cadence for runtime.memory_bytes display (with 200 ms jitter tolerance for the 2 s poll). */
export const MEMORY_DISPLAY_INTERVAL_MS = 1800;
export interface MemoryDisplayState {
  value: number | null;
  at: number;
  pid: number | null;
}
export function nextMemoryDisplay(
  prev: MemoryDisplayState,
  status: CoreStatus,
  now: number,
  intervalMs = MEMORY_DISPLAY_INTERVAL_MS,
): { state: MemoryDisplayState; status: CoreStatus } {
  if (status.runtime.state !== 'running') {
    return { state: { value: null, at: 0, pid: null }, status };
  }
  const raw = status.runtime.memory_bytes;
  const valid = typeof raw === 'number' && Number.isFinite(raw) && raw >= 0 ? raw : null;
  const pid = status.runtime.pid ?? null;
  if (valid === null) {
    return { state: { value: null, at: 0, pid }, status };
  }
  const pidChanged = prev.pid !== null && pid !== null && prev.pid !== pid;
  if (prev.value === null || pidChanged || now < prev.at || now - prev.at >= intervalMs) {
    return { state: { value: valid, at: now, pid }, status };
  }
  if (prev.value === raw) {
    return { state: prev, status };
  }
  return {
    state: prev,
    status: {
      ...status,
      runtime: { ...status.runtime, memory_bytes: prev.value },
    },
  };
}
function watchMainWindowHidden(subscribe: typeof listen = listen, root?: { dataset?: DOMStringMap | Record<string, string | undefined> } | null) {
  applyMainWindowHidden(false, root);
  let live = true, stop: (() => void) | undefined;
  void subscribe<boolean>(MAIN_WINDOW_HIDDEN_EVENT, e => { if (live) applyMainWindowHidden(e.payload, root); })
    .then(unlisten => { if (live) stop = unlisten; else unlisten(); })
    .catch(() => applyMainWindowHidden(false, root));
  return () => { live = false; stop?.(); applyMainWindowHidden(false, root); };
}
function useMainWindowHidden() {
  useEffect(() => {
    applyMainWindowHidden(false);
    if (!hasHost()) return;
    return watchMainWindowHidden(listen);
  }, []);
}

/** Shared visibility- and tray-aware polling loop: pauses while the window is hidden to tray
 *  or minimized, never overlaps in-flight ticks, and refreshes immediately when shown again. */
export function useWindowPoll(enabled: boolean, intervalMs: number, task: () => Promise<void> | void) {
  const taskRef = useRef(task);
  taskRef.current = task;
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    let busy = false;
    let timer = 0;
    const schedule = () => {
      window.clearTimeout(timer);
      if (alive) timer = window.setTimeout(run, intervalMs);
    };
    const run = async () => {
      window.clearTimeout(timer);
      if (!alive || busy) return;
      if (mainWindowHidden()) {
        schedule();
        return;
      }
      busy = true;
      try {
        await taskRef.current();
      } finally {
        busy = false;
        schedule();
      }
    };
    const wake = () => {
      if (alive && !mainWindowHidden()) void run();
    };
    void run();
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, wake);
    document.addEventListener('visibilitychange', wake);
    return () => {
      alive = false;
      window.clearTimeout(timer);
      window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, wake);
      document.removeEventListener('visibilitychange', wake);
    };
  }, [enabled, intervalMs]);
}
export function useClient() {
  useMainWindowHidden();
  const [, redraw] = useState(0);
  const [status, setStatus] = useState<CoreStatus | null>(null);
  const statusRef = useRef<CoreStatus | null>(null);
  statusRef.current = status;
  // Process reachability is separate from a healthy core's stopped engine.
  const coreReachable = useRef(false);
  const [desktop, setDesktop] = useState<DesktopSettingsReply | null>(null);
  const [network, setNetwork] = useState<NetworkStatus | null>(null);
  const [error, setErrorState] = useState('');
  // Last failure to read core status (unreachable core, invalid reply). Empty
  // after any successful read; kept separate from a healthy core that is stopped.
  const [statusError, setStatusError] = useState('');
  const [errorQueue,setErrorQueue]=useState<string[]>([]);

  const selectionSequence=useRef(0);
  const [selections,setSelections]=useState<Record<string,{member:string;unpin:boolean;id:number}>>({});
  const [busy, setBusy] = useState<Set<string>>(new Set());
  const [connectionSpeeds,setConnectionSpeeds]=useState<Record<number,number|null>>({});
  const lastConnections=useRef<{at:number;items:CoreStatus['connections']['items']}|null>(null);
  const [samples, setSamples] = useState<Sample[]>(() => Array.isArray((globalThis as any).__KAT_INITIAL_SAMPLES) ? (globalThis as any).__KAT_INITIAL_SAMPLES : []);
  const [speedHistory, setSpeedHistory] = useState<SpeedHistoryReply>(() => ({
    fine: Array.isArray((globalThis as any).__KAT_INITIAL_SAMPLES) ? (globalThis as any).__KAT_INITIAL_SAMPLES : [],
    coarse: [],
  }));
  const lastSpeedSync = useRef(0);
  const [kernelRestarting,setKernelRestarting]=useState(false);
  const [appRestarting,setAppRestarting]=useState(false);
  const [quitCleanupPending,setQuitCleanupPending]=useState(false);
  const appRestartingRef=useRef(false);
  const [legacyNotices,setLegacyNotices]=useState<Record<string,string>>({});
 const [probingAll,setProbingAll]=useState(false);
 const [subscriptionResults,setSubscriptionResults]=useState<Record<string,SubscriptionStatus>>({});
 const subscriptionResultsRef=useRef(subscriptionResults);subscriptionResultsRef.current=subscriptionResults;
 const showSubscriptionFailure=(e:unknown)=>{const text=subscriptionFailureText(e);setErrorState(text);setErrorQueue(q=>[...q,text]);};
 async function refreshSubscriptionResults(){if(!coreReachable.current)return;try{const r=await core<Record<string,SubscriptionStatus>>('subscription.status');if(mounted.current){subscriptionResultsRef.current=r;setSubscriptionResults(r);}}catch{/* older host cannot provide persisted attempt details */}}
 async function refreshSpeedHistory(force = false){
  if(!coreReachable.current)return;
  const now=Date.now();
  if(!force && now - lastSpeedSync.current < 5000)return;
  lastSpeedSync.current=now;
  try{
   const r=normalizeSpeedHistory(await core<unknown>('traffic.speed_history'));
   if(!mounted.current)return;
   const t=Date.now();
   setSpeedHistory(old=>{
    const fineLast = r.fine.length > 0 ? r.fine[r.fine.length - 1].at : 0;
    const liveFineTail = fineLast > 0 ? old.fine.filter(x => x.at > fineLast + 500) : old.fine;
    return {
     fine: mergeSamples(r.fine, liveFineTail, t, 310000, 360),
     coarse: mergeSamples([], r.coarse, t, 12 * 3600000 + 60000, 1500),
    };
   });
   setSamples(old=>mergeSamples(old, r.fine, t, 12 * 3600000, 21601));
  }catch{/* older core without traffic.speed_history falls back to in-memory samples */}
 }
 const [subscriptionNotices,setSubscriptionNotices]=useState<Record<string,string>>({});
  const subscriptionPause=useRef(0),subscriptionAttempts=useRef(new Map<string,number>());
  const pauseSubscriptions=(paused:boolean)=>{subscriptionPause.current=Math.max(0,subscriptionPause.current+(paused?1:-1));};
  const jobs = useRef(new Set<string>());
  const mounted = useRef(true), lifetime = useRef(0);
  const session = useRef<DocumentSession | null>(null);
  if (!session.current) session.current = new DocumentSession({ validate: (text, format) => core('document.validate', { text, format }), apply: (text, format) => core<DocumentReply>('document.apply', { text, format }) }, () => { if (mounted.current) redraw(x => x + 1); });
  const doc = session.current;
  const setError=(text:string)=>{setErrorState(text);if(text&&!doc.editing)setErrorQueue(q=>[...q,errorText(text)]);};
  const reportOperationError=(e:unknown)=>{const text=errorText(e);setErrorState(text);setErrorQueue(q=>[...q,text]);};
 const dismissError=()=>{setErrorState('');setErrorQueue(q=>q.slice(1));};
  const subscriptionTail=useRef<Promise<unknown>>(Promise.resolve());
  const [subscriptionReviews,setSubscriptionReviews]=useState<Record<string,{preview:SubscriptionPreview;revision:number}>>({});
  const reviewRef=useRef(subscriptionReviews);reviewRef.current=subscriptionReviews;

  const statusRequest = useRef(0), networkRequest = useRef(0);
  const memoryDisplay = useRef<MemoryDisplayState>({ value: null, at: 0, pid: null });
  const reconciliation = useRef<Promise<void> | null>(null);
  const active = (life: number) => mounted.current && lifetime.current === life;
  const observeUncertain = (e: unknown, revision = doc.revision) => { if (isMutationUncertain(e)) doc.markUncertain(revision); };
  function stabilizeMemory(s: CoreStatus): CoreStatus {
    const next = nextMemoryDisplay(memoryDisplay.current, s, Date.now());
    memoryDisplay.current = next.state;
    return next.status;
  }
  async function refreshStatus() {
    const request=++statusRequest.current, life=lifetime.current;let s:CoreStatus;
    try {
      s=normalizeStatus(await core<unknown>('status'));
      if(s.runtime.state==='running'){
        if(!coreReachable.current&&active(life)&&request===statusRequest.current){coreReachable.current=true;setStatus(stabilizeMemory(s));}
        try { s=withConnectionSnapshot(s,normalizeConnections(await core<ConnectionsReply>('connections.list',{closed_limit:1}))); }
        catch(e) {
          if(active(life)&&request===statusRequest.current)observeUncertain(e);
          // A supplemental connection read is not the runtime/measurement
          // snapshot. Reconfirm actual status rather than clearing valid probes
          // or retaining an old Running value if the core really stopped/exited.
          s=normalizeStatus(await core<unknown>('status'));
        }
      }
    } catch(e) { if(active(life)&&request===statusRequest.current){observeUncertain(e);coreReachable.current=false;memoryDisplay.current={value:null,at:0,pid:null};setStatus(null);const text=errorText(e);setStatusError(old=>old===text?old:text);}throw e; }
    if(!active(life)||request!==statusRequest.current)return s;
    const next={at:Date.now(),items:s.runtime.state==='running'?s.connections.items:[]};
    const nextRates=connectionRates(lastConnections.current,next);
    setConnectionSpeeds(old=>Object.keys(old).length===0&&Object.keys(nextRates).length===0?old:nextRates);lastConnections.current=next;
    const reconnected = !coreReachable.current;
    coreReachable.current=true;
    s=stabilizeMemory(s);
    setStatus(s);
    setStatusError(old=>old?'':old);
    if (s.runtime.state === 'running' && s.traffic?.down_rate != null && s.traffic?.up_rate != null) {
      const now = Date.now();
      const point = { at: now, down: s.traffic.down_rate!, up: s.traffic.up_rate! };
      setSamples(old => appendSample(old, point, now, 12 * 3600000, 21601));
      setSpeedHistory(old => ({
        fine: appendSample(old.fine, point, now, 310000, 360),
        coarse: old.coarse,
      }));
    }
    if (reconnected) void refreshSpeedHistory(true);
    return s;
  }
  async function refreshNetwork() { const request=++networkRequest.current,life=lifetime.current;try { const n=normalizeNetworkStatus(await host<unknown>('network_status'));if(active(life)&&request===networkRequest.current)setNetwork(n);return n; } catch(e) { if(active(life)&&request===networkRequest.current){observeUncertain(e);setNetwork(null);}throw e; } }
  // Shared by the existing poll and reconnect. Only a stable public get may
  // release this local gate; status/diagnostics and ordinary refreshes cannot.
  async function reconcileAccepted() {
    if (!doc.uncertain) return;
    if (reconciliation.current) return reconciliation.current;
    const life=lifetime.current, version=doc.uncertainVersion;
    const pending=(async()=>{
      const reply=await core<DocumentReply>('document.get');
      if(!active(life)||!doc.uncertain||version!==doc.uncertainVersion)return;
      if(!doc.reconcileAccepted(reply))throw new Error('CORE_MUTATION_UNCERTAIN');
      // Invalidate older polling before refreshing the newly reconciled runtime.
      statusRequest.current++;networkRequest.current++;
      try { await refreshStatus(); } catch { /* ordered refresh owns failure projection */ }
      if(!active(life))return;
      try { await refreshNetwork(); } catch { /* ordered refresh owns failure projection */ }
      if(active(life)&&!doc.uncertain)setErrorState(old=>isMutationUncertain(old)?'':old);
    })();
    reconciliation.current=pending;
    try { await pending; } finally { if(reconciliation.current===pending)reconciliation.current=null; }
  }
  async function run(key: string, task: () => Promise<unknown>, onError?: (e:unknown)=>void): Promise<boolean> {
    if (!mounted.current || jobs.current.has(key) || doc.installing || appRestartingRef.current) return false;
    const life=lifetime.current,revision=doc.revision;
    jobs.current.add(key); if(active(life)){setBusy(new Set(jobs.current));setError('');}
    try { await task(); return true; }
    catch (e) { if(active(life)){observeUncertain(e,revision);if(onError)onError(e);else setError(errorText(e));} return false; }
    finally { jobs.current.delete(key);if(active(life))setBusy(new Set(jobs.current)); }
  }
  async function refreshDesktop() { const life=lifetime.current;try { const r=normalizeDesktopSettings(await host<unknown>('desktop_settings_get'));if(active(life))setDesktop(r);return r; } catch(e) { if(active(life)){observeUncertain(e);setDesktop(null);}throw e; } }
  const setPreferences=(patch:Partial<DesktopPreferences>)=>run('preferences',()=>updatePreferences({get:async()=>normalizeDesktopSettings(await host<unknown>('desktop_settings_get')),set:async p=>normalizeDesktopSettings(await host<unknown>('desktop_settings_set',{patch:p}))},patch,setDesktop));
  async function connect() {
    const life=lifetime.current;
    await run('connect', async () => {
      if (!hasHost()) throw new Error('未连接 · 需要桌面宿主');
      const hello = await core<{ protocol: number }>('hello');
      if(!active(life))return;
      if (hello.protocol !== 1) throw new Error('不支持的核心协议');
      if (doc.uncertain) await reconcileAccepted();
      else if (doc.saved === null) {
        const reply=await core<DocumentReply>('document.get');
        if(!active(life))return;
        if(doc.uncertain)await reconcileAccepted();else if(doc.saved===null)doc.load(reply);
        // Load disk/remote group icons asynchronously after publishing accepted config
        // so large icon caches never block first-screen rendering or status refresh.
        void (async()=>{
          try{const cached=await core<Record<string,string>>('icon.cached');if(active(life)){hydrateIcons(cached);redraw(x=>x+1);}}catch{/* missing cache never blocks accepted configuration */}
          const seen=new Set<string>();
          for(const g of doc.source?.kernel.groups??[]){if(!active(life))break;if(!g.icon||seen.has(g.icon)||!cachedIcon(g.icon))continue;seen.add(g.icon);try{const r=await core<{data_uri:string}>('icon.get',{url:g.icon,group:g.name});if(active(life)){hydrateIcons({[g.icon]:r.data_uri});redraw(x=>x+1);}}catch{/* quiet icon task */}}
        })();
      }
      if(active(life)){
       setErrorState('');
       for(const p of [...(doc.source?.kernel.providers??[])]){if(!active(life))break;await migrateOne(p.name);}
       await refreshStatus();
       await Promise.all([refreshSubscriptionResults(), refreshSpeedHistory(true)]);
      }
    },e=>{
      if(active(life)){
        setErrorState(errorText(e));
        if(hasHost())void refreshStatus().catch(()=>{});
      }
    });
  }
  useEffect(() => {
    mounted.current=true;
    if (hasHost()) {
      void refreshDesktop().catch(e=>{if(mounted.current)setErrorState(errorText(e));});
      void refreshNetwork().catch(e=>{if(mounted.current)setErrorState(errorText(e));});
    }
    void connect();
    if (!hasHost()) return () => { mounted.current=false;lifetime.current++; };
    let live = true, polling = false, burstTimer = 0, burstTicks = 0;
    const needsStartupBurst = (s: CoreStatus | null): boolean => {
      if (!s) return burstTicks < 10;
      if (s.runtime.state === 'starting') return burstTicks < 25;
      if (s.runtime.state === 'stopped') return burstTicks < 4;
      if (s.runtime.state !== 'running') return false;
      const autoGroups = (s.groups ?? []).filter(
        (g) => (g.type === 'url-test' || g.type === 'smart' || g.type === 'fallback') && (g.members?.length ?? 0) > 0,
      );
      return autoGroups.some(
        (g) => !g.current || !g.members.some((m) => m.probe_ms != null || !!m.probe_error),
      );
    };
    const scheduleBurst = () => {
      if (!live || burstTicks >= 25) return;
      burstTimer = window.setTimeout(async () => {
        if (!live) return;
        burstTicks++;
        if (!needsStartupBurst(statusRef.current)) return;
        if (!polling) {
          polling = true;
          try {
            await Promise.allSettled([refreshStatus(), burstTicks <= 4 ? refreshNetwork() : Promise.resolve()]);
            if (live && coreReachable.current && doc.saved === null && !jobs.current.has('connect')) void connect();
          } finally {
            polling = false;
          }
        }
        if (live && needsStartupBurst(statusRef.current)) scheduleBurst();
      }, 200);
    };
    scheduleBurst();
    let lastPoll = 0;
    const poll = async (force = false) => {
      if (!live || polling) return;
      // Hidden to tray: keep a slow heartbeat (tray snapshot, recovery) instead
      // of the 2 s foreground poll; showing the window refreshes at once.
      if (!force && mainWindowHidden() && Date.now() - lastPoll < HIDDEN_POLL_MS) return;
      polling = true; lastPoll = Date.now();
      try {
        await Promise.allSettled([refreshStatus(), refreshNetwork()]);
        if(!live)return;
        // Do not await the get: normal read-only polling continues while it is in flight.
        if(live&&coreReachable.current&&doc.uncertain)void reconcileAccepted().catch(()=>{ /* keep gate and draft; next existing poll may read again */ });
        else if(live&&coreReachable.current&&doc.saved===null&&!jobs.current.has('connect'))void connect();
      } finally { polling = false; }
    };
    const id = setInterval(() => { void poll(); if (!mainWindowHidden() && Date.now() - lastSpeedSync.current >= 30000) void refreshSpeedHistory(); }, 2000);
    const shown = () => { if (!mainWindowHidden()) { void poll(true); void refreshSpeedHistory(true); } };
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, shown);
    document.addEventListener('visibilitychange', shown);
    return () => { live = false;mounted.current=false;lifetime.current++;statusRequest.current++;networkRequest.current++;window.clearTimeout(burstTimer);clearInterval(id);window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, shown);document.removeEventListener('visibilitychange', shown); };
  }, []);
  useEffect(()=> {
    if (!hasHost()) return;
    return watchNetworkEvents(listen, setError, () => { void refreshNetwork().catch(()=>{});void refreshStatus().then(()=>{if(mounted.current&&doc.saved===null&&!jobs.current.has('connect'))void connect();}).catch(()=>{}); },setKernelRestarting,setQuitCleanupPending);
  }, []);
  useEffect(()=>{
    if(!hasHost())return;let live=true;const stops:Array<()=>void>=[];
    for(const name of ['app-restarting','app-restart-failed'])void listen(name,e=>{
      if(!live)return;
      if(name==='app-restarting'&&typeof e.payload==='boolean'){appRestartingRef.current=e.payload;setAppRestarting(e.payload);}
      if(name==='app-restart-failed'){appRestartingRef.current=false;setAppRestarting(false);reportOperationError(e.payload);void refreshNetwork().catch(()=>{});void refreshStatus().catch(()=>{});}
    }).then(stop=>{if(live)stops.push(stop);else stop();}).catch(reportOperationError);
    return()=>{live=false;for(const stop of stops)stop();};
  },[]);
  async function readActualNetwork() { if(!mounted.current)return;try { await refreshNetwork(); } catch { /* refresh owns ordering and failure projection */ } }
  const edit = (fn: (d: DocumentSource) => void,onError?:(e:unknown)=>void) => run('save', async () => { try { await doc.edit(fn); } finally { await readActualNetwork(); } try { await refreshStatus(); } catch { /* refresh owns failure projection */ } },onError);
  const save = (onError?:(e:unknown)=>void) => run('save', async () => { try { await doc.save(); } finally { await readActualNetwork(); } try { await refreshStatus(); } catch { /* refresh owns failure projection */ } },onError);
  async function migrateOne(name:string){
    if(doc.dirty||doc.draftFilename||doc.editing||doc.saving||doc.uncertain)throw new Error('请先关闭编辑并保存或取消草稿');
    const revision=doc.revision;let p:SubscriptionPreview|undefined;
    try{p=normalizePreview(await core<unknown>('subscription.migrate',{name}));await acceptSubscription(doc,p,revision);setLegacyNotices(old=>{const n={...old};delete n[name];return n;});}
    catch(e){setLegacyNotices(old=>({...old,[name]:errorText(e)}));observeUncertain(e,revision);}
    finally{if(p?.token)await core('subscription.cancel',{token:p.token});}
  }
  const migrate=(name:string)=>run('migration',async()=>{await migrateOne(name);await refreshStatus();});
  const probeOutcomeError=(outcome:{error?:string}|null|undefined)=>{
    // Member failures are already shown with each node. Only an operation-level
    // failure belongs in the global error dialog.
    if(outcome?.error)throw new Error(outcome.error);
  };
  const probeAll=()=>run('probe.all',async()=>{
    setProbingAll(true);
    try{
      const admitted=await core<{id:string}>('probe.all');
      while(mounted.current){
        const s=await refreshStatus();
        if(s.runtime.state!=='running')break;
        if(s.probe_round?.id!==admitted.id){
          if(s.probe_round_result?.id===admitted.id)probeOutcomeError(s.probe_round_result);
          break;
        }
        await new Promise(resolve=>window.setTimeout(resolve,250));
      }
    }finally{if(mounted.current)setProbingAll(false);}
  },reportOperationError);
  const statusNodes=status?.nodes??[];
  const probeAllProgress=status?.probe_round??(probingAll?{done:0,total:statusNodes.filter(n=>!['direct','reject'].includes(n.type)).length,names:statusNodes.map(n=>n.name)}:null);
  const probeGroupProgress:NonNullable<CoreStatus['probe_group_rounds']>=status?.probe_group_rounds??{};
  // Frozen Policies interface: a group operation never globally locks peers.
  const groupProbing=(name:string)=>busy.has('probe.group:'+name)||!!probeGroupProgress[name];
  const probingNames=new Set<string>(probeAllProgress?.names);for(const k of Object.keys(probeGroupProgress))for(const n of probeGroupProgress[k]?.names??[])probingNames.add(n);
  const memberProbing=(name:string)=>busy.has('probe.node:'+name)||probingNames.has(name);
  const probeLocked=status?.runtime.state!=='running'||!!probeAllProgress||doc.installing||kernelRestarting||appRestarting;
  const probe = (kind: 'node' | 'group', name: string) => run(`probe.${kind}:${name}`, async () => {
    if(kind==='group'){
      const admitted=await core<{id:string}>('probe.group',{name});
      while(mounted.current){
        const s=await refreshStatus();
        if(s.runtime.state!=='running')break;
        if(s.probe_group_rounds?.[name]?.id!==admitted.id){
          const outcome=s.probe_group_results?.[name];
          if(outcome?.id===admitted.id)probeOutcomeError(outcome);
          break;
        }
        await new Promise(resolve=>window.setTimeout(resolve,250));
      }
    }else{
      await core<ProbeResult>('probe.node',{name});
      await refreshStatus();
    }
  },reportOperationError);
  // Optional existing-layout cancel action: an old ID can never cancel a newer
  // round. Route changes alone do not cancel Host-owned measurements.
  const cancelProbeGroup=(name:string,id:string)=>run(`probe.group.cancel:${name}`,async()=>{
    await core('probe.group',{name,cancel_id:id});
    await refreshStatus();
  },reportOperationError);

  const os = (cmd: HostCommand, params: Record<string, unknown> = {}) => run('network', async () => {
    const revision=doc.revision;let failure:unknown;
    const installing=cmd==='network_service_install';
    if(installing){if(jobs.current.size>1)throw new Error('请等待当前操作完成后再安装或更新');doc.beginInstall();}
    try { await host(cmd, params); } catch(e){if(installing)doc.endInstall();observeUncertain(e,revision);failure=e;}
    // Success exits this source GUI. Keep editing locked until the native process
    // actually exits; cancellations/errors unlock without discarding any draft.
    try { await refreshNetwork(); } catch(e) { if(!failure)failure=e; }
    if(failure)throw failure;
  });
  // A download occupies only its own subscription job, not the document or
  // network controls. Core's single staged candidate is serialized separately.
  async function startSubscription(params:Record<string,unknown>,key:string,automatic=false,onFailure?:(text:string)=>boolean,confirm=false){
   if(automatic&&!coreReachable.current)return;
   let skippedUnavailable=false;
   let result:{done?:boolean;confirmation?:{preview:SubscriptionPreview;revision:number};error?:string}|undefined;
   await run('subscription:'+key,async()=>{
    const work=subscriptionTail.current.then(async()=>{
     if(automatic&&!coreReachable.current){skippedUnavailable=true;return;}
     const approved=confirm?reviewRef.current[key]:undefined;
     const r=await backgroundSubscription(doc,{preview:async p=>normalizePreview(await core<unknown>('subscription.preview',p)),cancel:token=>core('subscription.cancel',{token})},params,approved);
     result=r;
     setSubscriptionReviews(old=>{const n={...old};if(r.confirmation)n[key]=r.confirmation;else delete n[key];return n;});
     setSubscriptionNotices(old=>{const n={...old};if(r.confirmation)n[key]='订阅变化需要确认；请点击编辑查看';else delete n[key];return n;});
     if(r.done){try{await refreshStatus();await refreshNetwork();}catch{/* actual state poll recovers */}}
    });
    subscriptionTail.current=work.catch(()=>{});await work;
   },e=>{const text=subscriptionFailureText(e);result={error:text};setSubscriptionNotices(old=>({...old,[key]:text}));if(!automatic){if((e as any)?.code==='invalid_params'&&onFailure?.(text))return;showSubscriptionFailure(e);}});
   if(skippedUnavailable)return result;
   subscriptionAttempts.current.set(key,Date.now()/1000);
   await refreshSubscriptionResults();
   return result;
  }
  const clearSubscriptionReview=(key:string)=>{const r=reviewRef.current[key];if(r?.preview.token)void core('subscription.cancel',{token:r.preview.token}).catch(()=>{});const next={...reviewRef.current};delete next[key];reviewRef.current=next;setSubscriptionReviews(old=>{const n={...old};delete n[key];return n;});if(r)setSubscriptionNotices(old=>{if(!old[key]?.includes('订阅变化需要确认'))return old;const n={...old};delete n[key];return n;});};
  useEffect(()=>{
   if(!hasHost())return;
   const timer=setInterval(()=>{
    if(!mounted.current||!coreReachable.current||appRestartingRef.current||subscriptionPause.current||doc.editing||doc.saved===null||doc.installing||doc.uncertain)return;
    const now=Date.now()/1000,sub=dueSubscriptions(doc.source,now,subscriptionAttempts.current,subscriptionResultsRef.current,jobs.current)[0];if(!sub)return;
    void startSubscription({id:sub.id,download_mode:sub.download_mode??'auto',full_only:true},sub.id,true);
   },30000);return()=>clearInterval(timer);
  },[]);
  // Native remains responsible for core/OS write gating and safe network shutdown.
  const restartCore=()=>run('core',async()=>{const revision=doc.revision;try{await host('core_restart');}catch(e){observeUncertain(e,revision);throw e;}finally{await readActualNetwork();try{await refreshStatus();if(mounted.current&&doc.saved===null&&!jobs.current.has('connect'))void connect();}catch{/* final state owns the stopped/error projection */}}},reportOperationError);
  const control = (method: CoreMethod) => run('core', async () => { const revision=doc.revision;try { await core(method); } catch(e){observeUncertain(e,revision);throw e;} finally { await readActualNetwork(); } await refreshStatus(); });
  async function updateSubscription(id:string):Promise<'confirmation'|'done'> {
   const sub=doc.source?.subscriptions?.find(s=>s.id===id);if(!sub)return 'done';
   const r=await startSubscription({id,download_mode:sub.download_mode??'auto',full_only:true},id);
   return r?.confirmation?'confirmation':'done';
  }
  async function selectSubscription(id:string,patch:Record<string,unknown>={},onError?:(e:unknown)=>void){
   return run('subscription:'+id,async()=>{const revision=doc.revision;let p:SubscriptionPreview|undefined;try{p=normalizePreview(await core<unknown>('subscription.select',{id,...patch}));await acceptSubscription(doc,p,revision);await refreshStatus();}finally{if(p?.token)await core('subscription.cancel',{token:p.token}).catch(()=>{});}},onError??showSubscriptionFailure);
  }
  async function updateAllSubscriptions(){for(const sub of [...(doc.source?.subscriptions??[])]){if(sub.url&&!jobs.current.has('subscription:'+sub.id))await startSubscription({id:sub.id,download_mode:sub.download_mode??'auto',full_only:true},sub.id);}}
  // Optimistic per-group projection; never writes source/drafts before native
  // acceptance and never reads/reconfigures OS network for a manual selection.
  const selectMember=(group:string,member:string,unpin=false)=>{
    const id=++selectionSequence.current,key='select:'+group+':'+id;
    setSelections(old=>({...old,[group]:{member,unpin,id}}));
    return run(key,async()=>{
      await doc.select(d=>selectGroupMember(d,group,member,unpin,(status?.nodes??[]).map(n=>n.name)));
      try{await refreshStatus();}catch{/* polling owns actual stopped state */}
    },reportOperationError).finally(()=>setSelections(old=>{if(old[group]?.id!==id)return old;const next={...old};delete next[group];return next;}));
  };
  let projectedSource=doc.source,projectedStatus=status;
  if(Object.keys(selections).length){
    if(projectedSource){
      // Only selection fields are projected; accepted rules/subscription snapshots
      // and all untouched groups stay read-only and need no deep copy.
      const kernel={...projectedSource.kernel};
      if(kernel.groups){kernel.groups=[...kernel.groups];for(const [group,p]of Object.entries(selections)){const i=kernel.groups.findIndex(g=>g.name===group);if(i>=0){const g={...kernel.groups[i]};if(p.unpin)delete g.fixed;else if(g.type==='select')g.selected=p.member;else g.fixed=p.member;kernel.groups[i]=g;}}}
      projectedSource={...projectedSource,kernel};
    }
    if(projectedStatus)projectedStatus={...projectedStatus,groups:(projectedStatus.groups??[]).map(g=>{const p=selections[g.name];return p&&!p.unpin?{...g,current:p.member}:g;})};
  }
  const labels=useMemo(()=>originalNames(doc.source),[doc.source]),label=(name:string|null|undefined)=>name?labels.get(name)??name:'—';
  // Host owns its app-restarting flag. Do not echo our own accepted restart as
  // an external snapshot busy condition into its second pre-cleanup check.
  const trayProjectionBlocked=()=>kernelRestarting||doc.saving||doc.uncertain||doc.installing||jobs.current.has('save')||jobs.current.has('network')||jobs.current.has('core');
  const trayBlocked=()=>appRestartingRef.current||trayProjectionBlocked();
  // Quitting restores OS network and exits; never block quit on drafts/background jobs.
  const lifecycleBlocked=(action?:'quit'|'restart_core'|'restart_app')=>action==='quit'?false:action==='restart_app'?(appRestartingRef.current||kernelRestarting||doc.saving||doc.installing||jobs.current.has('save')):(appRestartingRef.current||kernelRestarting||doc.saving||doc.installing||jobs.current.has('save')||jobs.current.has('core'));
  const restartApp=async()=>{
    if(lifecycleBlocked('restart_app')){reportOperationError(Error('正在保存配置或执行网络操作，请稍后再试'));return false;}
    return run('app-restart',async()=>{
      // Lock locally before IPC; success is only native acceptance. Async
      // failure unlocks through app-restarting/app-restart-failed above.
      appRestartingRef.current=true;setAppRestarting(true);
      try{await host('window_action',{action:'restart-app'});}
      catch(e){appRestartingRef.current=false;setAppRestarting(false);throw e;}
    },reportOperationError);
  };
  const trayAPI=useRef<TrayAPI|null>(null);trayAPI.current={blocked:trayBlocked,lifecycleBlocked,restartCore,restartApp,quit:()=>run('window',()=>host('window_action',{action:'quit'}),reportOperationError),mode:m=>edit(d=>{d.client.mode=m;if(m==='global'){const gs=d.kernel.groups??[];if(gs.length&&(!d.client.global_group||!gs.some(g=>g.name===d.client.global_group)))d.client.global_group=gs[0].name;}},reportOperationError),select:selectMember,network:(cmd,enabled)=>os(cmd,{enabled}),show:()=>host('window_action',{action:'show'}),error:reportOperationError};
  const trayListenerReady=useRef(false);
  const lastTray=useRef<{state:string;payload:ReturnType<typeof traySnapshot>}|null>(null);
  const trayBlockedNow = trayProjectionBlocked();
  const statusRuntimeState = projectedStatus?.runtime.state;
  const statusMode = projectedStatus?.mode;
  const statusGroups = projectedStatus?.groups;
  const trayStatusNodes = projectedStatus?.nodes;
  const statusLocal = projectedStatus?.local;
  const { nextTray, trayState } = useMemo(() => {
    const snap = traySnapshot(
      projectedSource,
      statusRuntimeState ? ({ runtime: { state: statusRuntimeState }, mode: statusMode, groups: statusGroups, nodes: trayStatusNodes, local: statusLocal } as CoreStatus) : null,
      network,
      trayBlockedNow,
      label,
    );
    return { nextTray: snap, trayState: JSON.stringify(snap) };
  }, [projectedSource, statusRuntimeState, statusMode, statusGroups, trayStatusNodes, statusLocal, network, trayBlockedNow, label]);
  if(lastTray.current?.state!==trayState)lastTray.current={state:trayState,payload:nextTray};
  const trayPayload=lastTray.current.payload;
  const trayStateRef=useRef(trayPayload);trayStateRef.current=trayPayload;
  useEffect(()=>{
    if(!hasHost())return;let live=true;const stops:Array<()=>void>=[];
    const keep=(stop:()=>void)=>{if(live)stops.push(stop);else stop();};
    const actionListener=listen('tray-action',e=>{
      if(!live||!trayAPI.current)return;
      const payload=e.payload as {delivery_id?:unknown};
      void(async()=>{
        try{
          if(typeof payload?.delivery_id!=='string'||!payload.delivery_id)throw Error('托盘动作缺少有效送达标识，请重新打开菜单');
          // ACK only means this main listener now owns validation. Never replay
          // an old action after a stale/failed delivery acknowledgement.
          await host('tray_sync',{listener_ready:true,delivery_ack:payload.delivery_id});
          if(live&&trayAPI.current)await handleTrayAction(e.payload,trayAPI.current);
        }catch(error){if(live&&trayAPI.current){trayAPI.current.error(error);await trayAPI.current.show().catch(()=>{});}}
      })();
    }).then(keep);
    const errorListener=listen('tray-menu-error',e=>{if(live&&trayAPI.current)trayAPI.current.error(e.payload);}).then(keep);
    void Promise.all([actionListener,errorListener]).then(()=>{
      if(!live)return;trayListenerReady.current=true;
      void host('tray_sync',{snapshot:trayStateRef.current,listener_ready:true}).catch(reportOperationError);
    }).catch(e=>{trayListenerReady.current=false;for(const stop of stops.splice(0))stop();if(live)reportOperationError(e);});
    return()=>{live=false;trayListenerReady.current=false;for(const stop of stops.splice(0))stop();void host('tray_sync',{listener_ready:false}).catch(()=>{});};
  },[]);
  useEffect(()=>{if(hasHost())void host('tray_sync',{snapshot:trayPayload,listener_ready:trayListenerReady.current}).catch(()=>{/* native tray errors must not alter confirmed configuration */});},[trayState]);
  const dbAutoUpdateDays = desktop?.preferences?.routing_db_update_days ?? 7;
  const dbAutoAttemptedRef = useRef<Record<string, number>>({});
  useEffect(() => {
    if (!hasHost() || doc.saved === null || dbAutoUpdateDays <= 0) return;
    let alive = true;
    let running = false;
    const intervalMs = dbAutoUpdateDays * 86_400_000;
    const retryCooldownMs = 6 * 3_600_000;
    const tick = async () => {
      if (!alive || running) return;
      running = true;
      try {
        const res = await core<{ items?: Array<{ kind?: string; state?: string; updated_at?: string }> }>('resources.list');
        if (!alive) return;
        const items = Array.isArray(res?.items) ? res.items : [];
        const now = Date.now();
        for (const item of items) {
          if (!alive) return;
          if ((item.kind !== 'geoip' && item.kind !== 'asn') || item.state !== 'ok' || !item.updated_at) continue;
          const updatedMs = Date.parse(item.updated_at);
          if (!Number.isFinite(updatedMs) || now - updatedMs < intervalMs) continue;
          const lastTry = dbAutoAttemptedRef.current[item.kind] ?? 0;
          if (now - lastTry < retryCooldownMs) continue;
          dbAutoAttemptedRef.current[item.kind] = now;
          try {
            await core('resources.refresh', { kind: item.kind, name: item.kind });
          } catch {
            // Silent background retry after cooldown; manual refresh surfaces full details.
          }
        }
      } catch {
        // Ignore transient disconnect while checking shared DB freshness.
      } finally {
        running = false;
      }
    };
    const initial = window.setTimeout(() => void tick(), 20_000);
    const periodic = window.setInterval(() => void tick(), retryCooldownMs);
    return () => {
      alive = false;
      window.clearTimeout(initial);
      window.clearInterval(periodic);
    };
  }, [doc.saved !== null, dbAutoUpdateDays]);
  return { selectMember,kernelRestarting,appRestarting,quitCleanupPending,restartCore,restartApp,reportOperationError, subscriptionResults,showSubscriptionFailure,selectSubscription,updateAllSubscriptions, connectionSpeeds,label, startSubscription,subscriptionReviews,clearSubscriptionReview,errorQueue,dismissError, updateSubscription,legacyNotices, migrate, probeAll, probeAllProgress, probeGroupProgress, groupProbing, memberProbing, probeLocked, cancelProbeGroup, pauseSubscriptions, subscriptionNotices, desktop, refreshDesktop, setPreferences, doc, source: projectedSource, status:projectedStatus, network, busy, error:doc.uncertain?errorText('CORE_MUTATION_UNCERTAIN'):error, statusError, coreUnreachable:hasHost()&&!status&&(!!statusError||(doc.saved===null&&!!error&&!busy.has('connect'))), samples, speedHistory, refreshSpeedHistory, hasHost: hasHost(), connected: doc.saved !== null, edit, save, run, probe, os, control, connect, setError, refreshStatus, refreshNetwork };
}
export type Client = ReturnType<typeof useClient>;
