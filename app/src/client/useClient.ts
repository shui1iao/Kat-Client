import { clearToast, currentToast, toast } from '../lib/toast';
import { normalizeDesktopSettings, normalizeNetworkStatus } from './normalize';
import {handleTrayAction,selectGroupMember,traySnapshot,tunControl,type TrayAPI} from './tray';
import {probeInterruption} from './policyProbe';
import { PolicyIndex } from './policyIndex';
import { connectionRates, resumeConnectionRates, withConnectionSnapshot } from './presentation';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { listen } from '@tauri-apps/api/event';
import { watchNetworkEvents } from './networkEvents';
import {hydrateIcons,cachedIcon} from './iconCache';
import {originalNames} from './names';
import { acceptSubscription, assertSubscriptionWritable, backgroundSubscription, dueSubscriptions, releaseReview, type SubscriptionReview } from './subscription';
import { core, hasHost, host } from './ipc';
import { normalizeConnections, normalizePreview, normalizeSpeedHistory, normalizeStatus } from './normalize';
import { errorText, isMutationUncertain, subscriptionFailureText, transientReadFailure } from '../lib/errors';
import { updatePreferences } from './daily';
import { DocumentSession, sameVersion, type Commit } from './session';
import { createSniffWrites, patchSniff } from './sniff';
import type { ConnectionsReply, DesktopPreferences, DesktopSettingsReply, CoreMethod, CoreStatus, DocumentReply, DocumentSource, NetworkStatus, ProbeResult, SpeedHistoryReply, SpeedSample, SubscriptionPreview, SubscriptionStatus } from './types';
import { ReadClock, ReadLane, RATE_BEAT_MS, FRESH_MS, MEMORY_WINDOW_MS, RATE_NOTICE_MS, closedLimit, expired, mergeFine, rateTime } from './realtime';
export { RATE_BEAT_MS };
type Sample = SpeedSample;
const MAIN_WINDOW_HIDDEN_EVENT = 'main-window-hidden';
export const SUSPEND_EVENT = 'kat-main-window-suspended';
export const MAIN_WINDOW_SHOWN_EVENT = 'kat-main-window-shown';
export function applyMainWindowHidden(hidden: unknown, root: { dataset?: DOMStringMap | Record<string, string | undefined> } | null = typeof document !== 'undefined' ? document.documentElement : null) {
  if (typeof hidden !== 'boolean' || !root?.dataset) return;
  const wasHidden = root.dataset.katWindowHidden === 'true';
  if (hidden) root.dataset.katWindowHidden = 'true';
  else delete root.dataset.katWindowHidden;
  if (hidden && !wasHidden && typeof window !== 'undefined') window.dispatchEvent(new Event(SUSPEND_EVENT));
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
interface MemorySample { at: number; bytes: number }
/** A pending traffic read may outlive the visible beat that requested it. */
export function currentMemoryRead(read: { at: number; epoch: number }, now: number, epoch: number) {
  return read.epoch === epoch && read.at <= now && now - read.at <= RATE_BEAT_MS;
}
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
    let hidden = mainWindowHidden(), busy = false, catchUp = false;
    let timer = 0;
    const run = async () => {
      if (!alive || hidden) return;
      if (busy) { catchUp = true; return; }
      busy = true;
      try {
        await taskRef.current();
      } finally {
        busy = false;
        if (alive && !hidden) timer = window.setTimeout(run, catchUp ? 0 : intervalMs);
        catchUp = false;
      }
    };
    const visibility = () => {
      const next = mainWindowHidden();
      if (hidden === next) return;
      hidden = next;
      window.clearTimeout(timer);
      if (!hidden) void run();
    };
    void run();
    window.addEventListener(SUSPEND_EVENT, visibility);
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, visibility);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      alive = false;
      window.clearTimeout(timer);
      window.removeEventListener(SUSPEND_EVENT, visibility);
      window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, visibility);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [enabled, intervalMs]);
}
export function useClient(connectionsVisible = false, overviewVisible = false) {
  useMainWindowHidden();
  const [, redraw] = useState(0);
  const [status, setStatus] = useState<CoreStatus | null>(null);
  const statusRef = useRef<CoreStatus | null>(null);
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
  const [connectionSnapshot, setConnectionSnapshot] = useState<ConnectionsReply | null>(null);
  const [connectionError, setConnectionError] = useState('');
  const lastConnections = useRef<Parameters<typeof connectionRates>[0]>(null);
  const showConnections = useRef(connectionsVisible);
  const closedVisit = useRef(0);
  const [closedReady, setClosedReady] = useState(false);
  const awaitingClosed = useRef(connectionsVisible);
  const [checkingConnections, setCheckingConnections] = useState(false);
  const [networkStale, setNetworkStale] = useState(false);
  const [rateStale, setRateStale] = useState(false);
  const [rateAt, setRateAt] = useState(Date.now);
  const [samples, setSamples] = useState<Sample[]>(() =>
    normalizeSpeedHistory({fine: (globalThis as any).__KAT_INITIAL_SAMPLES}).fine.sort((a, b) => a.at - b.at));
  const [coarse, setCoarse] = useState<Sample[]>([]);
  const speedHistory = useMemo(() => ({ fine: samples.filter(x => x.at > rateAt - 310000), coarse }), [samples, coarse, rateAt]);
  const pendingHistory = useRef<SpeedHistoryReply | null>(null);
  // A published number belongs to the 12-hour series even when its chart
  // frame is still waiting for history and another hide cancels that wait.
  const measuredSeries = useRef(samples);
  const chartAt = useRef(rateAt);
  const lastPoll = useRef(Date.now());
  const onResume = useRef<(() => void) | null>(null);
  // IPC callbacks can precede every queued timer after a suspended renderer.
  // Fence the old generation before accepting either success or timeout.
  function checkResume(life: number) {
    if (active(life) && !mainWindowHidden() && expired(lastPoll.current, Date.now())) onResume.current?.();
  }
  const historyReads = useRef(new ReadLane());
  const lastSpeedSync = useRef(0);
  const [kernelRestarting,setKernelRestarting]=useState(false);
  const [appRestarting,setAppRestarting]=useState(false);
  const [quitWaiting,setQuitCleanupPending]=useState(false);
  const [quitApproved,setQuitApproved]=useState(false);
  const quitting=useRef(false);
  const quitCleanupPending=quitApproved || quitWaiting;
  const appRestartingRef=useRef(false);
  const [legacyNotices,setLegacyNotices]=useState<Record<string,string>>({});
 const [probingAll,setProbingAll]=useState(false);
 const [subscriptionResults,setSubscriptionResults]=useState<Record<string,SubscriptionStatus>>({});
 const subscriptionResultsRef=useRef(subscriptionResults);subscriptionResultsRef.current=subscriptionResults;
 const showSubscriptionFailure=(e:unknown)=>{const text=subscriptionFailureText(e);setErrorState(text);setErrorQueue(q=>[...q,text]);};
 async function refreshSubscriptionResults(){if(!coreReachable.current)return;try{const r=await core<Record<string,SubscriptionStatus>>('subscription.status');if(mounted.current){subscriptionResultsRef.current=r;setSubscriptionResults(r);}}catch{/* older host cannot provide persisted attempt details */}}
  async function refreshSpeedHistory(force = false) {
    if (!coreReachable.current) return;
    const now = Date.now(), epoch = memoryEpoch.current, life = lifetime.current;
    if (!force && now - lastSpeedSync.current < 5000) return;
    await historyReads.current.poll(async () => {
      lastSpeedSync.current = now;
      const request = historyReads.current.begin();
      try {
        const history = normalizeSpeedHistory(await core<unknown>('traffic.speed_history'));
        if (!active(life) || !historyReads.current.accept(request)) return;
        // An overdue IPC can run before visibility/poll callbacks after sleep.
        // Let the normal wake fence request a current snapshot in that case.
        if (expired(lastPoll.current, Date.now())) return;
        pendingHistory.current = history;
        // If the visible beat came first, finish that frame now, not two
        // seconds later. Ordinary history reads never move the display clock.
        if (wake.current?.chart === 'waiting' && !mainWindowHidden()) publishHistory(Date.now());
      } catch { /* No backfill on older cores: the wake deadline releases live samples. */ }
    }, force && wake.current?.chart ? () => {
      // Both reads may predate this wake. Retry when a slot opens even if
      // the six-second display hold has already ended.
      if (active(life) && epoch === memoryEpoch.current && !mainWindowHidden()) {
        void refreshSpeedHistory(true);
      }
    } : undefined);
  }
  function publishHistory(at: number, point?: Sample) {
    const history = pendingHistory.current, frame = wake.current;
    const chart = frame?.chart;
    // Keep the plotted interval, its peaks and its samples together. Rate
    // numbers and memory have already been published independently of this.
    if (chart && frame && !history && !expired(frame.at, at)) {
      frame.chart = 'waiting';
      if (point) measuredSeries.current = mergeFine(measuredSeries.current, [], point, at);
      return;
    }
    if (frame) frame.chart = undefined;
    pendingHistory.current = null;
    chartAt.current = at;
    setRateAt(at);
    if (history) setCoarse(history.coarse.filter(x => x.at > at - 12 * 3600000 - 60000 && x.at <= at).sort((a,b) => a.at - b.at));
    measuredSeries.current = mergeFine(measuredSeries.current, history?.fine ?? [], point, at);
    setSamples(measuredSeries.current);
  }
 const [subscriptionNotices,setSubscriptionNotices]=useState<Record<string,string>>({});
  const subscriptionPause=useRef(0),subscriptionAttempts=useRef(new Map<string,number>());
  const pauseSubscriptions=(paused:boolean)=>{subscriptionPause.current=Math.max(0,subscriptionPause.current+(paused?1:-1));};
  const jobs = useRef(new Set<string>());
  const stopNotice = useRef(0);
  const mounted = useRef(true), lifetime = useRef(0);
  const session = useRef<DocumentSession | null>(null);
  if (!session.current) session.current = new DocumentSession({ validate: (text, format) => core('document.validate', { text, format }), apply: (text, format) => core<DocumentReply>('document.apply', { text, format }) }, () => { if (mounted.current) redraw(x => x + 1); });
  const doc = session.current;
  const setError=(text:string)=>{setErrorState(text);if(text&&!doc.editing)setErrorQueue(q=>[...q,errorText(text)]);};
  const reportOperationError=(e:unknown)=>{const text=errorText(e);setErrorState(text);setErrorQueue(q=>[...q,text]);};
 const dismissError=()=>{setErrorState('');setErrorQueue(q=>q.slice(1));};
  const subscriptionTail=useRef<Promise<unknown>>(Promise.resolve());
  const [subscriptionReviews,setSubscriptionReviews]=useState<Record<string,SubscriptionReview>>({});
  const reviewRef=useRef(subscriptionReviews);

  const statusReads = useRef(new ReadLane()), networkReads = useRef(new ReadLane());
  const listReads = useRef(new ReadLane());
  const statusClock = useRef(new ReadClock()).current, networkClock = useRef(new ReadClock()).current;
  const memoryEpoch = useRef(0);
  const [memoryAt, setMemoryAt] = useState(Date.now);
  // The core owns history across visibility changes. Keep its last graph while
  // waiting for a wake read, independently of the live status/traffic fences.
  const [recentMemory, setRecentMemory] = useState<CoreStatus['memory_recent']>();
  const [memorySamples, setMemorySamples] = useState<MemorySample[]>([]); // legacy cores
  const memoryDisplay = useRef<MemoryDisplayState>({ value: null, at: 0, pid: null });
  const reconciliation = useRef<Promise<void> | null>(null);
  const active = (life: number) => mounted.current && lifetime.current === life;
  const observeUncertain = (e: unknown, revision = doc.revision) => { if (isMutationUncertain(e)) doc.markUncertain(revision); };
  function stabilizeMemory(s: CoreStatus): CoreStatus {
    // Publication already happens on the 2s clock, including after sleep.
    const next = nextMemoryDisplay(memoryDisplay.current, s, Date.now());
    memoryDisplay.current = next.state;
    return next.status;
  }
  // Regular updates use the display beat. Publish an initial connection list
  // immediately, without moving the rate, memory or traffic history clocks.
  const rateApplied = useRef(0), measuredAt = useRef(0);
  const rateNotice = useRef<number | undefined>(undefined);
  function cancelRateNotice() {
    if (rateNotice.current !== undefined) window.clearTimeout(rateNotice.current);
    rateNotice.current = undefined;
  }
  function updateRateNotice(stale: boolean, awaitingReply = false) {
    if (!stale || !awaitingReply) {
      cancelRateNotice();
      setRateStale(stale);
    } else if (rateNotice.current === undefined) {
      rateNotice.current = window.setTimeout(() => {
        rateNotice.current = undefined;
        if (!mainWindowHidden() && statusRef.current?.runtime.state === 'running') setRateStale(true);
      }, RATE_NOTICE_MS);
    }
  }
  const pendingRate = useRef<{ at: number; epoch: number; status: CoreStatus } | null>(null);
  type ListReading = { at: number; list: ConnectionsReply; visit: number | null; readOnly?: boolean };
  const pendingList = useRef<ListReading | null>(null);
  // The latest list wins for display. Retain evidence of an intermediate
  // route change until the next baseline, including across a short hide.
  const changedPaths = useRef(new Set<number>());
  function retirePendingList() {
    const pending = pendingList.current;
    pendingList.current = null;
    if (pending) observeReplacedList(pending.list);
  }
  function observeReplacedList(list: ConnectionsReply) {
    const prior = connectionsRef.current;
    if (!prior) return;
    const observed = new Map(list.active.map(row => [row.id, row]));
    for (const row of prior.active) {
      if (row.network !== 'udp') continue;
      const next = observed.get(row.id);
      if (!next || list.connection_instance !== prior.connection_instance ||
          row.chain.length !== next.chain.length || row.chain.some((h, i) => next.chain[i] !== h)) {
        changedPaths.current.add(row.id);
      }
    }
  }
  const refreshingSince = useRef<number | null>(null);
  // The display may wait for a wake reply. Action gates always consult the
  // original read clocks, including between the visibility event and render.
  const wake = useRef<{
    at: number;
    resume?: () => void;
    chart?: 'armed' | 'waiting';
  } | null>(null);
  // The tray has its own slower heartbeat. Never apply the foreground gate
  // to a hidden window; the ordinary tray/host checks still apply there.
  const waitingForStatus = () => statusClock.blocked(Date.now(), mainWindowHidden());
  const waitingForNetwork = () => networkClock.blocked(Date.now(), mainWindowHidden());
  const checkingStatus = waitingForStatus();
  const checkingNetwork = checkingStatus || waitingForNetwork();
  const statusSource = useRef<DocumentSource | null>(null);
  const connectionsRef = useRef<ConnectionsReply | null>(null);
  // A borrowed display is never a measurement for another wake.
  const measuredSpeeds = useRef<Record<number, number | null> | null>(null);
  const listAt = useRef<number | null>(null), canClose = useRef(false);
  function commitStatus(next: CoreStatus | null) {
    statusRef.current = next;
    setStatus(next);
  }
  function staleConnections(waiting = false, keepDisplay = false) {
    // Keep the last snapshot for a paused/hovered table, never as live data.
    if (keepDisplay) retirePendingList();
    else {
      pendingList.current = null;
      changedPaths.current.clear();
    }
    lastConnections.current = null;
    listAt.current = null;
    refreshingSince.current = null;
    canClose.current = false;
    setCheckingConnections(waiting);
    setConnectionError(waiting ? '' : '连接数据已过期，刷新前无法断开连接');
    if (!keepDisplay) {
      measuredSpeeds.current = null;
      setConnectionSpeeds({});
    } else if (!measuredSpeeds.current) {
      setConnectionSpeeds({});
    }
  }
  function resetRates(request: number, keepSnapshot = false) {
    pendingRate.current = null;
    if (wake.current) wake.current.chart = undefined;
    setMemorySamples(old => old.length ? [] : old);
    rateApplied.current = request;
    measuredAt.current = Date.now();
    updateRateNotice(false);
    listReads.current.invalidate();
    staleConnections();
    if (!keepSnapshot) {
      connectionsRef.current = null;
      setConnectionSnapshot(null);
      setClosedReady(false);
      setConnectionError('');
    }
  }
  function unavailable(reason: string, request: number) {
    statusClock.settle(null);
    if (wake.current) wake.current.resume = undefined;
    coreReachable.current = false;
    memoryDisplay.current = {value:null,at:0,pid:null};
    commitStatus(null);
    resetRates(request, true);
    setStatusError(reason);
  }
  function beginListRefresh(now: number, keepDisplay = false) {
    // Drop close permission and the rate baseline even when preserving the last paint.
    staleConnections(true, keepDisplay);
    refreshingSince.current = now;
  }
  function applyList(status: CoreStatus, { at, list, visit, readOnly = false }: ListReading) {
    const sample = { at, instance: list.connection_instance, items: list.active };
    const baseline = lastConnections.current;
    const before = connectionsRef.current;
    if (!baseline && before && measuredSpeeds.current && wake.current && refreshingSince.current === wake.current.at) {
      // Only preserve the display. The new list owns all rows and actions;
      // the next delta will use this sample, never the pre-hide counters.
      const display = resumeConnectionRates(before, list, measuredSpeeds.current);
      for (const id of changedPaths.current) delete display[id];
      setConnectionSpeeds(display);
      measuredSpeeds.current = null;
    } else {
      const rates = connectionRates(baseline && !expired(baseline.at, at) ? baseline : null, sample);
      for (const id of changedPaths.current) delete rates[id];
      measuredSpeeds.current = rates;
      setConnectionSpeeds(rates);
    }
    changedPaths.current.clear();
    lastConnections.current = sample;
    listAt.current = at;
    refreshingSince.current = null;
    connectionsRef.current = list;
    canClose.current = !readOnly;
    setConnectionSnapshot(list);
    const complete = visit === closedVisit.current && showConnections.current;
    if (complete) awaitingClosed.current = false;
    setClosedReady(complete);
    setConnectionError('');
    setCheckingConnections(readOnly);
    return withConnectionSnapshot(status, list);
  }
  function readConnections(catchUp = false) {
    if (statusRef.current?.runtime.state !== 'running' || mainWindowHidden()) return;
    const owner = lifetime.current;
    const read = async (retry: boolean): Promise<void> => {
      const request = listReads.current.begin(), life = lifetime.current, start = Date.now();
      const limit = closedLimit(showConnections.current, mainWindowHidden());
      const visit = limit > 1 ? closedVisit.current : null;
      try {
        const raw = await core<ConnectionsReply>('connections.list', { closed_limit: limit });
        if (!raw || !Object.hasOwn(raw, 'active') || (raw.active !== null && !Array.isArray(raw.active))) throw Error('CORE_REPLY_INVALID');
        const list = normalizeConnections(raw);
        const at = list.sampled_at ?? start;
        const now = Date.now();
        if (expired(at, now)) throw Error('CORE_TIMEOUT');
        checkResume(life);
        if (!active(life) || !listReads.current.inGeneration(request)) return;
        // A late intermediate observation may disprove route continuity, but
        // must never change the list, its freshness or its close capability.
        const prior = connectionsRef.current, staged = pendingList.current?.list;
        const latest = staged?.sampled_at ?? (lastConnections.current && prior?.sampled_at);
        if (!listReads.current.accept(request) || (list.sampled_at != null && latest != null &&
            !expired(latest, now) && list.sampled_at < latest)) {
          if (list.connection_instance && prior?.connection_instance === list.connection_instance &&
              staged?.connection_instance === list.connection_instance && prior.sampled_at != null &&
              staged.sampled_at != null && list.sampled_at != null && prior.sampled_at < at && at < staged.sampled_at) {
            observeReplacedList(list);
          }
          return;
        }
        retirePendingList();
        const snapshot = { at, list, visit };
        const current = statusRef.current;
        const firstFull = visit === closedVisit.current && showConnections.current && awaitingClosed.current;
        // Stage an early list until the wake status confirms the instance.
        if (current?.runtime.state === 'running' && !mainWindowHidden() && !wake.current?.resume &&
            statusClock.at !== null && !expired(statusClock.at, now)) {
          const live = connectionsRef.current;
          if (!lastConnections.current || !canClose.current || catchUp || (firstFull && (!live || live.connection_instance !== list.connection_instance))) {
            commitStatus(applyList(current, snapshot));
            return;
          }
          // On page entry publish the complete closed tab immediately, without
          // changing the active rate baseline, close permission or its expiry.
          if (firstFull && live && live.connection_instance === list.connection_instance) {
            awaitingClosed.current = false;
            setConnectionSnapshot({ ...live, closed: list.closed });
            setClosedReady(true);
          }
        }
        pendingList.current = snapshot;
        // Do not use the previous instance's capability before publication.
        if (connectionsRef.current?.connection_instance !== list.connection_instance) {
          canClose.current = false;
          setCheckingConnections(true);
        }
      } catch (e) {
        if (transientReadFailure(e)) checkResume(life);
        if (!active(life) || !listReads.current.accept(request)) return;
        observeUncertain(e);
        // Revoke actions before retrying. Never let an older staged list restore
        // close permission, or let another miss renew the display deadline.
        const staged = pendingList.current;
        const last = staged?.at ?? listAt.current ?? refreshingSince.current;
        if (transientReadFailure(e) && last !== null && !expired(last, Date.now())) {
          if (staged) staged.readOnly = true;
          canClose.current = false;
          setCheckingConnections(true);
          if (retry && listReads.current.latest(request) && !mainWindowHidden()) await read(false);
          return;
        }
        staleConnections();
        const current = statusRef.current;
        if (current) commitStatus({ ...current, connections: { active: null, items: [] } });
      }
    };
    void listReads.current.poll(() => read(true), refreshingSince.current === null && !awaitingClosed.current ? undefined : () => {
      if (active(owner) && (refreshingSince.current !== null || awaitingClosed.current)) readConnections();
    });
  }
  async function closeConnections(target: { connection_instance: string; ids: number[] }) {
    const life = lifetime.current;
    if (!canClose.current || statusClock.at === null || statusClock.blocked(Date.now(), false) ||
        listAt.current === null || expired(listAt.current, Date.now()) ||
        !target.connection_instance || target.connection_instance !== connectionsRef.current?.connection_instance ||
        !target.ids?.length) throw Error('CORE_NOT_READY');
    await core('connections.close', { connection_instance: target.connection_instance, ids: target.ids });
    if (!active(life) || statusRef.current?.runtime.state !== 'running' ||
        connectionsRef.current?.connection_instance !== target.connection_instance) return;
    // Never reconstruct a group from a subset of IDs. Fence all pre-close
    // responses and read back actual rows, preserving unrelated baselines.
    listReads.current.invalidate();
    retirePendingList();
    canClose.current = false;
    refreshingSince.current = Date.now();
    setCheckingConnections(true);
    readConnections();
  }
  const refreshStatus = () => readStatus();
  async function readStatus(retry = true, catchUp = false): Promise<CoreStatus> {
    const request = statusReads.current.begin(), life = lifetime.current, at = Date.now(), source = doc.source;
    const epoch = memoryEpoch.current;
    let s: CoreStatus;
    try {
      s = normalizeStatus(await core<unknown>('status'));
      checkResume(life);
      if (expired(at, Date.now())) throw Error('CORE_TIMEOUT');
    } catch (e) {
      if (transientReadFailure(e)) checkResume(life);
      if (active(life) && statusReads.current.accept(request)) {
        observeUncertain(e);
        if (transientReadFailure(e) && statusRef.current?.runtime.state === 'running' &&
            statusClock.beginRecovery(Date.now(), mainWindowHidden())) {
          // An older in-flight status must not bypass the instance check by
          // entering the separate rate / memory publication path.
          rateApplied.current = Math.max(rateApplied.current, request);
          redraw(x => x + 1);
          if (retry && statusReads.current.latest(request)) return readStatus(false, catchUp);
          throw e;
        }
        unavailable(errorText(e), request);
      }
      throw e;
    }
    if (!active(life)) return s;
    const previous = statusRef.current;
    const running = s.runtime.state === 'running';
    const accepted = statusReads.current.accept(request);
    // A host event or an explicit refresh can settle before the forced poll.
    // Only the first ordered, visible status may restart the display clock.
    const resume = accepted && !mainWindowHidden() ? wake.current?.resume : undefined;
    if (accepted) {
      if (wake.current) wake.current.resume = undefined;
      statusClock.settle(at);
      statusSource.current = source;
      const reconnected = !coreReachable.current;
      coreReachable.current = true;
      setStatusError('');
      const fresh = running && (previous?.runtime.state !== 'running' ||
        (s.runtime.pid != null && previous.runtime.pid != null && s.runtime.pid !== previous.runtime.pid) ||
        (s.runtime.uptime_ms != null && previous.runtime.uptime_ms != null && s.runtime.uptime_ms < previous.runtime.uptime_ms));
      if (fresh || previous?.runtime.state !== s.runtime.state) {
        resetRates(request, reconnected && running && !!connectionsRef.current);
        if (running) beginListRefresh(at);
      }
      // Optional history may be omitted by the frame budget. Carry it only
      // within the same running instance, never across a restart or downgrade.
      const held = fresh ? null : previous;
      if (running && !s.memory_recent && held?.memory_recent) {
        s = { ...s, memory_recent: held.memory_recent };
      }
      setRecentMemory(running ? s.memory_recent : undefined);
      if (running && s.memory_recent !== undefined) setMemoryAt(Date.now());
      if (fresh) memoryDisplay.current = { value: null, at: 0, pid: null };
      // The first usable measurement need not wait for a second display beat.
      // Never borrow counters from another instance, or date a held value anew.
      const sampleAt = rateTime(s.traffic, at);
      const now = Date.now();
      // The tray heartbeat must not advance the visible rate clock.
      const immediate = running && !mainWindowHidden() && sampleAt !== null && !expired(sampleAt, now) &&
        (held?.traffic.down_rate == null || held.traffic.up_rate == null || expired(measuredAt.current, now) ||
          (catchUp && sampleAt > measuredAt.current));
      if (immediate) {
        measuredAt.current = sampleAt;
        updateRateNotice(false);
      }
      commitStatus(running ? {
        ...s, connections: held?.connections ?? s.connections,
        runtime: { ...s.runtime, memory_bytes: held?.runtime.memory_bytes ?? null },
        traffic: immediate ? s.traffic : { ...s.traffic, rate_sample: held?.traffic.rate_sample,
          down_rate: held?.traffic.down_rate ?? null, up_rate: held?.traffic.up_rate ?? null },
      } : stabilizeMemory(s));
      if (fresh) readConnections();
      if (reconnected) void refreshSpeedHistory(true);
    }
    if (accepted && running && !mainWindowHidden() && request >= rateApplied.current) {
      // Native events and explicit read-backs can be the only fresh sample
      // before a beat. Keep them on that beat, fencing older in-flight polls.
      rateApplied.current = request;
      const staged = pendingRate.current;
      const priorAt = staged && rateTime(staged.status.traffic, staged.at);
      const incomingAt = rateTime(s.traffic, at);
      if (!staged || priorAt === null || expired(priorAt, Date.now()) ||
          (incomingAt !== null && !expired(incomingAt, Date.now()) && incomingAt >= priorAt)) {
        pendingRate.current = { at, epoch, status: s };
      }
      // A probe or save still cannot move the display clock.
      const sampleAt = incomingAt;
      if (sampleAt !== null && !expired(sampleAt, Date.now())) {
        cancelRateNotice();
        // A sample about to expire may be stale again by the beat that shows it.
        if (!expired(sampleAt, Date.now() + RATE_BEAT_MS)) setRateStale(false);
      }
      resume?.();
    }
    return s;
  }
  const refreshNetwork = () => readNetwork(true);
  async function readNetwork(retry: boolean): Promise<NetworkStatus> {
    const request = networkReads.current.begin(), life = lifetime.current, at = Date.now();
    try {
      const raw = await host<NetworkStatus>('network_status');
      if (!raw?.system_proxy || !raw.tun) throw Error('CORE_REPLY_INVALID');
      const n = normalizeNetworkStatus(raw);
      checkResume(life);
      if (expired(at, Date.now())) throw Error('CORE_TIMEOUT');
      if (active(life) && networkReads.current.accept(request)) {
        networkClock.settle(at);
        setNetworkStale(false);
        setNetwork(n);
      }
      return n;
    } catch (e) {
      if (transientReadFailure(e)) checkResume(life);
      if (active(life) && networkReads.current.accept(request)) {
        observeUncertain(e);
        if (transientReadFailure(e) && networkClock.beginRecovery(Date.now(), mainWindowHidden())) {
          redraw(x => x + 1);
          if (retry && networkReads.current.latest(request)) return readNetwork(false);
          throw e;
        }
        networkUnavailable();
      }
      throw e;
    }
  }
  function networkUnavailable() {
    networkClock.settle(null);
    setNetwork(null);
    setNetworkStale(true);
  }
  function checkFreshness(now: number) {
    if (wake.current && expired(wake.current.at, now)) {
      if (wake.current.chart === 'waiting') publishHistory(now);
      wake.current = null;
    }
    if (statusClock.overdue(now)) unavailable('运行数据已过期，正在重试', rateApplied.current);
    if (networkClock.overdue(now)) networkUnavailable();
    // The list can expire independently, including while status is still
    // pending. A fresh staged sample takes precedence over an old deadline.
    const since = refreshingSince.current;
    if (since !== null && expired(since, now) && (!pendingList.current || expired(pendingList.current.at, now))) {
      staleConnections();
      const current = statusRef.current;
      if (current) commitStatus({ ...current, connections: { active: null, items: [] } });
    }
  }
  function publish(now: number, resumed = false) {
    checkFreshness(now);
    if (wake.current?.resume) return;
    const reading = pendingRate.current, snapshot = pendingList.current;
    pendingRate.current = null;
    pendingList.current = null;
    let next = statusRef.current;
    if (next?.runtime.state !== 'running') { publishHistory(now); return; }
    setMemoryAt(now);
    const traffic = reading?.status.traffic;
    const point = traffic?.rate_sample;
    const sampleAt = reading ? rateTime(reading.status.traffic, reading.at) : null;
    // A status reply with no measurement can update memory, not overwrite a
    // valid rate. Age out the last real sample, not the latest poll attempt.
    const measured = sampleAt !== null && !expired(sampleAt, now) &&
      (sampleAt >= measuredAt.current || expired(measuredAt.current, now) || next.traffic.down_rate == null);
    if (measured) measuredAt.current = sampleAt;
    const stale = expired(measuredAt.current, now);
    updateRateNotice(stale, !reading);
    if (reading || stale) {
      const previousMemory = memoryDisplay.current;
      // An immediate wake publication just passed the IPC age/epoch fence.
      // A queued reading still has to belong to this display beat.
      const freshMemory = reading && (resumed || currentMemoryRead(reading, now, memoryEpoch.current));
      next = stabilizeMemory({ ...next,
        runtime: { ...next.runtime, memory_bytes: freshMemory ? reading.status.runtime.memory_bytes ?? null : null },
        traffic: !measured && !stale ? next.traffic : { ...next.traffic, rate_sample: stale ? null : point,
          down_rate: stale ? null : traffic?.down_rate ?? null,
          up_rate: stale ? null : traffic?.up_rate ?? null },
      });
      // Sample only a newly accepted reading, never the held display value or a traffic sample.
      const { value } = memoryDisplay.current;
      if (next.memory_recent === undefined && freshMemory && value !== null && previousMemory !== memoryDisplay.current) {
        setMemorySamples(old => {
          const history = old.length && old[old.length - 1].at >= now ? [] : old.filter(p => now - p.at <= MEMORY_WINDOW_MS);
          return [...history, { at: now, bytes: value }];
        });
      }
    }
    if (snapshot && !expired(snapshot.at, now)) {
      next = applyList(next, snapshot);
    } else if (listAt.current !== null && expired(listAt.current, now)) {
      staleConnections();
      next = { ...next, connections: { active: null, items: [] } };
    }
    commitStatus(next);
    publishHistory(now, measured ? point ?? undefined : undefined);
  }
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
      rateApplied.current = statusReads.current.invalidate(); networkReads.current.invalidate();
      pendingRate.current = null;
      try { await refreshStatus(); } catch { /* ordered refresh owns failure projection */ }
      if(!active(life))return;
      try { await refreshNetwork(); } catch { /* ordered refresh owns failure projection */ }
      if(active(life)&&!doc.uncertain)setErrorState(old=>isMutationUncertain(old)?'':old);
    })();
    reconciliation.current=pending;
    try { await pending; } finally { if(reconciliation.current===pending)reconciliation.current=null; }
  }
  function awaitingRefresh(key: string) {
    const needsStatus = key === 'core' || key === 'network' || key === 'diagnostics.network' ||
      key === 'dns-clear' || key === 'dns-quick-query' || key === 'resources.update' ||
      key.startsWith('probe.') || key.startsWith('select:');
    const blocked = (needsStatus && waitingForStatus()) || (key === 'network' && waitingForNetwork());
    if (!blocked) return false;
    // A native event can race the disabled-state render. Never queue a click.
    toast.note('正在刷新状态，请稍后重试');
    redraw(x => x + 1);
    return true;
  }
  async function run(key: string, task: () => Promise<unknown>, onError?: (e:unknown)=>void): Promise<boolean> {
    if (!mounted.current || jobs.current.has(key) || doc.installing || appRestartingRef.current || quitting.current || awaitingRefresh(key)) return false;
    // The core and the network change one at a time.
    if ((key === 'core' && jobs.current.has('network')) || (key === 'network' && jobs.current.has('core'))) return false;
    const life=lifetime.current,revision=doc.revision;
    // Another core or network action outdates the offer to undo the last stop.
    if (key === 'core' || key === 'network') clearToast(stopNotice.current);
    jobs.current.add(key); if(active(life)){setBusy(new Set(jobs.current));setError('');}
    try { await task(); return true; }
    catch (e) {
      if (active(life)) {
        observeUncertain(e, revision);
        if (doc.uncertain) void reconcileAccepted().catch(() => { /* retry on the existing poll */ });
        if (onError) onError(e); else setError(errorText(e));
      }
      return false;
    }
    finally { jobs.current.delete(key);if(active(life))setBusy(new Set(jobs.current)); }
  }
  // A settings page can be reopened while its first read is still in flight.
  // A late read (including a failure) must not replace a committed preference.
  const desktopReads = useRef(new ReadLane());
  const readDesktop = async () => normalizeDesktopSettings(await host<unknown>('desktop_settings_get'));
  async function refreshDesktop() {
    const life = lifetime.current, request = desktopReads.current.begin();
    try {
      const reply = await readDesktop();
      if (active(life) && desktopReads.current.accept(request)) setDesktop(reply);
      return reply;
    } catch (e) {
      if (active(life) && desktopReads.current.accept(request)) {
        observeUncertain(e);
        setDesktop(null);
        throw e;
      }
    }
  }
  const setPreferences = (patch: Partial<DesktopPreferences>) => run('preferences', () => {
    const life = lifetime.current;
    desktopReads.current.invalidate();
    return updatePreferences({
      get: readDesktop,
      set: async p => normalizeDesktopSettings(await host<unknown>('desktop_settings_set', { patch: p })),
    }, patch, reply => {
      if (!active(life)) return;
      desktopReads.current.invalidate();
      setDesktop(reply);
    });
  });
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
       await refreshSubscriptionResults();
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
      void networkReads.current.poll(refreshNetwork).catch(() => {});
    }
    void connect();
    if (!hasHost()) return () => { mounted.current=false;lifetime.current++; };
    let live = true, burstTimer = 0, burstTicks = 0;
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
        if (!needsStartupBurst(statusRef.current) || mainWindowHidden()) return;
        if (jobs.current.has('connect')) { scheduleBurst(); return; }
        await Promise.allSettled([statusReads.current.poll(refreshStatus), burstTicks <= 4 ? networkReads.current.poll(refreshNetwork) : Promise.resolve()]);
        if (live && coreReachable.current && doc.saved === null && !jobs.current.has('connect')) void connect();
        if (live && needsStartupBurst(statusRef.current)) scheduleBurst();
      }, 200);
    };
    scheduleBurst();
    lastPoll.current = Date.now();
    let wakeTimer = 0;
    let resumePending = mainWindowHidden();
    const pollNetwork = (force: boolean) => {
      const epoch = memoryEpoch.current;
      void networkReads.current.poll(refreshNetwork, force ? () => {
        if (live && !mainWindowHidden() && epoch === memoryEpoch.current) pollNetwork(true);
      } : undefined).catch(() => {});
    };
    const pollStatus = (force: boolean) => {
      const epoch = memoryEpoch.current;
      void statusReads.current.poll(async () => {
        await refreshStatus();
        if (!live || !coreReachable.current) return;
        if (doc.uncertain) void reconcileAccepted().catch(() => { /* retry on next poll */ });
        else if (doc.saved === null && !jobs.current.has('connect')) void connect();
      }, force ? () => {
        if (live && !mainWindowHidden() && epoch === memoryEpoch.current) pollStatus(true);
      } : undefined).catch(() => { /* status owns failure projection */ });
    };
    const poll = (force = false) => {
      if (!live) return;
      const hidden = mainWindowHidden();
      if (hidden) resumePending = true;
      if (!hidden && !force && (resumePending || expired(lastPoll.current, Date.now()))) { shown(); return; }
      if (!force && hidden && Date.now() - lastPoll.current < HIDDEN_POLL_MS) return;
      lastPoll.current = Date.now();
      pollNetwork(force);
      pollStatus(force);
      readConnections();
      if (force || (!hidden && lastPoll.current - lastSpeedSync.current >= 30000)) void refreshSpeedHistory(force);
    };
    // Prefetch in parallel. A delayed IPC never moves the publication clock.
    const prefetch = () => window.setTimeout(() => {
      nextRead = 0;
      poll();
    }, RATE_BEAT_MS / 2);
    let nextRead: number = prefetch();
    const beat = () => {
      const visible = !mainWindowHidden(), now = Date.now();
      // A suspended renderer may not receive a visibility event at all.
      if (visible && (resumePending || expired(lastPoll.current, now))) shown();
      // The renderer can resume with both timers overdue. Don't cancel the
      // sole prefetch and silently skip another turn of the status reader.
      if (nextRead) {
        window.clearTimeout(nextRead);
        if (visible && now - lastPoll.current >= RATE_BEAT_MS) poll();
      }
      if (visible) publish(Date.now());
      nextRead = prefetch();
    };
    let id = window.setInterval(beat, RATE_BEAT_MS);
    const resume = () => {
      publish(Date.now(), true);
      window.clearInterval(id);
      window.clearTimeout(nextRead);
      nextRead = prefetch();
      id = window.setInterval(beat, RATE_BEAT_MS);
    };
    const shown = () => {
      // Tray and document notifications can describe the same wake. Only the
      // first visible edge may invalidate the previous generation of reads.
      if (mainWindowHidden()) {
        resumePending = true;
        window.clearTimeout(wakeTimer);
        if (wake.current) redraw(x => x + 1); // release any wake-only tray busy projection
        wake.current = null;
        cancelRateNotice();
        return;
      }
      const now = Date.now();
      if (!resumePending && !expired(lastPoll.current, now)) return;
      resumePending = false;
      window.clearTimeout(wakeTimer);
      // Fence even a short hide. Neither in-flight nor staged results belong
      // to the new visible generation. Keep only the published snapshots.
      rateApplied.current = statusReads.current.invalidate();
      networkReads.current.invalidate();
      listReads.current.invalidate();
      historyReads.current.invalidate();
      pendingRate.current = null;
      retirePendingList();
      pendingHistory.current = null;
      memoryEpoch.current++;
      const running = statusRef.current?.runtime.state === 'running';
      const statusDue = waitingForStatus();
      // A valid reading that will expire by the very next beat also needs
      // protection; the display must not race its replacement by a few ms.
      const due = (at: number) => expired(at, now) || expired(at, now + RATE_BEAT_MS);
      const rateDue = statusDue || (running && due(measuredAt.current));
      const listDue = running && (statusDue || !canClose.current || listAt.current === null || due(listAt.current));
      statusClock.wake(now);
      networkClock.wake(now);
      if (listDue) {
        // Preserve the original deadline on repeat hides, including a failed
        // refresh of a still-visible sample. Never revive an expired list.
        const since = refreshingSince.current ?? (canClose.current ? now : listAt.current);
        if (since !== null) beginListRefresh(since, true);
      }
      const chartDue = running && (rateDue || expired(chartAt.current, now));
      if (rateDue || listDue || chartDue || waitingForNetwork()) {
        wake.current = {
          at: now, resume: rateDue ? resume : undefined,
          chart: chartDue ? 'armed' : undefined,
        };
        redraw(x => x + 1);
        // Re-arm against the original deadlines, not the latest visibility
        // event. A second wake may have a different deadline for each read.
        const expire = (initial = false) => {
          if (!live || mainWindowHidden()) return;
          const stamp = Date.now();
          if (!initial && expired(lastPoll.current, stamp)) { shown(); return; }
          checkFreshness(stamp);
          const starts = [statusClock.hold, networkClock.hold, refreshingSince.current, wake.current?.at];
          const remaining = starts.filter((a): a is number => a != null && !expired(a, stamp));
          if (remaining.length) wakeTimer = window.setTimeout(expire, Math.min(...remaining) + FRESH_MS - stamp);
        };
        expire(true);
      }
      poll(true);
    };
    onResume.current = shown;
    window.addEventListener(SUSPEND_EVENT, shown);
    window.addEventListener(MAIN_WINDOW_SHOWN_EVENT, shown);
    document.addEventListener('visibilitychange', shown);
    return () => {
      onResume.current = null;
      live = false; mounted.current = false; lifetime.current++;
      window.clearTimeout(burstTimer); window.clearTimeout(nextRead); clearInterval(id);
      window.clearTimeout(wakeTimer); wake.current = null;
      cancelRateNotice();
      pendingRate.current = null; pendingList.current = null; pendingHistory.current = null;
      window.removeEventListener(SUSPEND_EVENT, shown);
      window.removeEventListener(MAIN_WINDOW_SHOWN_EVENT, shown);
      document.removeEventListener('visibilitychange', shown);
    };
  }, []);
  useLayoutEffect(() => {
    // Only closed history belongs to a page visit. Active snapshots and their
    // rate baselines belong to the running core, including staged replies.
    closedVisit.current++;
    showConnections.current = connectionsVisible;
    awaitingClosed.current = connectionsVisible;
    setClosedReady(false);
    if (connectionsVisible && hasHost()) readConnections();
  }, [connectionsVisible]);
  const lastCatchUp = useRef(0);
  useLayoutEffect(() => {
    const current = statusRef.current;
    if (!overviewVisible || !hasHost() || mainWindowHidden() || wake.current?.resume ||
        current?.runtime.state !== 'running') return;
    // Reuse healthy in-flight or staged work. Rapid navigation must not reset
    // the sampling clock, consume both IPC slots or prolong the stale deadline.
    const now = Date.now();
    if (now >= lastCatchUp.current && now - lastCatchUp.current < RATE_BEAT_MS) return;
    const rateDue = statusClock.recovering || current.traffic.down_rate == null || current.traffic.up_rate == null ||
      now - measuredAt.current >= RATE_BEAT_MS;
    const listDue = !canClose.current || listAt.current === null || now - listAt.current >= RATE_BEAT_MS;
    const queued = pendingRate.current;
    const nextRate = queued ? rateTime(queued.status.traffic, queued.at) : null;
    const wantRate = rateDue && !statusReads.current.busy && (nextRate === null || expired(nextRate, now));
    const wantList = listDue && !listReads.current.busy && (!pendingList.current || expired(pendingList.current.at, now));
    if (!wantRate && !wantList) return;
    lastCatchUp.current = now;
    if (wantRate) void statusReads.current.poll(() => readStatus(true, true)).catch(() => {});
    if (wantList) readConnections(true);
  }, [overviewVisible]);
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
  const write = (task: () => Promise<unknown>, onError?: (e: unknown) => void) => run('save', async () => {
    try { await task(); } finally { await readActualNetwork(); }
    try { await refreshStatus(); } catch { /* refresh owns failure projection */ }
  }, onError);
  const edit = (fn: (d: DocumentSource) => void, onError?: (e: unknown) => void, commits?: Commit[]) => write(async () => {
    const commit = await doc.edit(fn);
    if (commit) commits?.push(commit);
  }, onError);
  /** Waits until nothing is being written and the last save has read its results back. */
  const quiet = async () => {
    do await doc.idle(); while (jobs.current.has('save') && await new Promise(r => setTimeout(r, 30, true)));
  };
  /** Everything a change may address by its number. */
  const numbered = (source: DocumentSource | null) => JSON.stringify([source?.kernel.routing?.rules, source?.subscriptions?.map(s => [s.id, s.active, s.overlay?.rules, s.overlay?.invalid])]);
  const shownSource = doc.source;
  /** A change that can be taken back. The whole earlier document returns, and with it the origin and
   *  place of every rule, shown or hidden. `change` collects the saves it makes itself; the offer is
   *  void once anything else has changed. */
  const undoable = async (text: string, change: (commits: Commit[]) => Promise<boolean>) => {
    // What is still being written comes first. If the rules are no longer as they were shown, the number
    // clicked on is another rule now.
    await quiet();
    if (doc.source !== shownSource && numbered(doc.source) !== numbered(shownSource)) {
      toast.note('规则刚刚有变化，请重试');
      return false;
    }
    const commits: Commit[] = [];
    if (!(await change(commits))) return false;
    const own = commits.every((x, i) => !i || sameVersion(x.before, commits[i - 1].after));
    const before = commits[0]?.before, after = commits.at(-1)?.after;
    toast.done(text, !before || !own ? undefined : () => void (async () => {
      // Another change being saved right now decides whether this one can still be taken back.
      await quiet();
      if (doc.saved === null || !after || !sameVersion({ text: doc.saved, format: doc.savedFormat }, after)) toast.note('配置已有新的变化，无法撤销');
      else await write(() => {
        if (doc.dirty || doc.draftFilename) throw Error('请先保存或取消当前草稿');
        return doc.save(before.text, before.format);
      }, reportOperationError);
    })());
    return true;
  };
  const sniffWrites = useMemo(() => createSniffWrites(
    () => patchSniff(doc.source?.client.sniff, {}),
    () => jobs.current.has('save') || doc.saving,
    (patch, onError) => edit(d => {
      if (doc.draftFilename) throw Error('请先保存或取消当前草稿');
      d.client.sniff = patchSniff(d.client.sniff, patch);
    }, onError),
    reportOperationError,
    () => { if (mounted.current) redraw(n => n + 1); },
  ), [doc]);
  // A different editor can still own the save lane after document.apply.
  useEffect(() => { void sniffWrites.flush(); }, [sniffWrites, busy, doc.saving]);
  const save = (onError?: (e: unknown) => void) => write(() => doc.save(), onError);
  async function migrateOne(name:string){
    if(doc.dirty||doc.draftFilename||doc.editing||doc.saving||doc.uncertain)throw new Error('请先关闭编辑并保存或取消草稿');
    const revision=doc.revision;let p:SubscriptionPreview|undefined;
    try{p=normalizePreview(await core<unknown>('subscription.migrate',{name}));await acceptSubscription(doc,p,revision);setLegacyNotices(old=>{const n={...old};delete n[name];return n;});}
    catch(e){setLegacyNotices(old=>({...old,[name]:errorText(e)}));observeUncertain(e,revision);}
    finally{if(p?.token)await core('subscription.cancel',{token:p.token});}
  }
  const migrate=(name:string)=>run('migration',async()=>{await migrateOne(name);await refreshStatus();});
  const groupProbeNotice = useRef<{id: number; counts: Map<string, number>} | null>(null);
  const reportProbeOutcome = (outcome: CoreStatus['probe_round_result'], group?: string) => {
    if (outcome?.error) throw new Error(outcome.error);
    // Target failures are already shown on the rows. Older cores only return
    // a combined failure count, which cannot tell us whose reading was kept.
    if (!outcome) return;
    const count = outcome.interrupted ?? 0;
    if (!Number.isSafeInteger(count) || count < 0) return;
    const names = Array.isArray(outcome.interrupted_names)
      ? outcome.interrupted_names.filter(n => typeof n === 'string' && n).slice(0, 3).map(label) : [];
    const examples = names.length ? `：${names.join('、')}${count > names.length ? '等' : ''}` : '';
    if (!group) {
      if (count) toast.note(`本轮测速有 ${count} 个节点未更新延迟${examples}`);
      return;
    }
    // Concurrent groups share a single visible note. Never resurrect a note
    // that has already left or been replaced, or add a group's retry twice.
    const prior = groupProbeNotice.current;
    const counts = prior && currentToast()?.id === prior.id ? prior.counts : new Map<string, number>();
    if (count) counts.set(group, count);
    else {
      if (!prior || !counts.delete(group)) return;
      if (!counts.size) {
        clearToast(prior.id);
        groupProbeNotice.current = null;
        return;
      }
    }
    let text = `「${label(group)}」本轮测速有 ${count} 个成员未更新延迟${examples}`;
    if (!count || counts.size > 1) {
      const total = [...counts.values()].reduce((sum, n) => sum + n, 0);
      const groups = [...counts.keys()].slice(0, 3).map(name => {
        const chars = Array.from(label(name));
        return chars.length > 10 ? chars.slice(0, 9).join('') + '…' : chars.join('');
      });
      const scope = groups.join('、') + (counts.size > groups.length ? `等 ${counts.size} 组` : '');
      text = `${scope} 共 ${total} 个成员未更新延迟`;
    }
    groupProbeNotice.current = {id: toast.note(text), counts};
  };
  const probeAll=()=>run('probe.all',async()=>{
    setProbingAll(true);
    try{
      const admitted=await core<{id?:string}>('probe.all');
      while(mounted.current){
        const s=await refreshStatus();
        if(s.runtime.state!=='running')break;
        if(!s.probe_round || s.probe_round.id!==admitted.id){
          if(admitted.id && s.probe_round_result?.id===admitted.id)reportProbeOutcome(s.probe_round_result);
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
  const groupProbing=(name:string)=>busy.has('probe.group:'+name)||Object.hasOwn(probeGroupProgress,name);
  const allNames = useMemo(() => new Set(probeAllProgress?.names), [probeAllProgress?.names]);
  const groupNames = new Set<string>();
  for (const round of Object.values(probeGroupProgress)) for (const name of round?.names ?? []) groupNames.add(name);
  const nodeProbing = (name: string) => busy.has('probe.node:' + name) || allNames.has(name);
  const memberProbing = (name: string) => nodeProbing(name) || groupNames.has(name);
  const probeLocked=checkingStatus||status?.runtime.state!=='running'||!!probeAllProgress||doc.installing||kernelRestarting||appRestarting;
  // An interrupted request isn't a node sample. Keep its feedback visible
  // until a retry or a newer observation; do not rewrite core health or latency.
  const [interruptions, setInterruptions] = useState(new Map<string, {text:string; at:string}>());
  useEffect(() => { setInterruptions(old => old.size ? new Map() : old); }, [doc.source, status?.runtime.state, status?.runtime.pid]);
  const nodeProbeFeedback = (name:string, measuredAt?:string|null) => {
    const issue = interruptions.get(name);
    if (!issue || (measuredAt && Date.parse(measuredAt) > Date.parse(issue.at))) return;
    return issue.text;
  };
  const probe = (kind: 'node' | 'group', name: string) => run(`probe.${kind}:${name}`, async () => {
    if(kind==='group'){
      const admitted=await core<{id?:string}>('probe.group',{name});
      while(mounted.current){
        const s=await refreshStatus();
        if(s.runtime.state!=='running')break;
        const round=s.probe_group_rounds && Object.hasOwn(s.probe_group_rounds,name) ? s.probe_group_rounds[name] : undefined;
        if(!round || round.id!==admitted.id){
          const outcome=s.probe_group_results?.[name];
          if(admitted.id && outcome?.id===admitted.id)reportProbeOutcome(outcome, name);
          break;
        }
        await new Promise(resolve=>window.setTimeout(resolve,250));
      }
    }else{
      const source = doc.source;
      const result = await core<ProbeResult>('probe.node',{name});
      const text = probeInterruption(result);
      if (mounted.current && source === doc.source && result.name === name) {
        setInterruptions(old => {
          if (!text && !old.has(name)) return old;
          const next = new Map(old);
          if (text) next.set(name, {text, at: result.at});
          else next.delete(name);
          return next;
        });
      }
      await refreshStatus();
      if (text) throw new Error(`${text}，未取得新的节点延迟`);
    }
  },reportOperationError);
  /** Measures many nodes, a few at a time. Another configuration or a failed request ends the round. */
  const probeNodes = (nodes: string[]) => run('probe.nodes', async () => {
    const source = doc.source, waiting = nodes.filter(n => !nodeProbing(n));
    const next = async () => {
      for (let n; mounted.current && doc.source === source && (n = waiting.shift()); ) if (!(await probe('node', n))) waiting.length = 0;
    };
    await Promise.all(Array.from({ length: 6 }, next));
  });
  // Optional existing-layout cancel action: an old ID can never cancel a newer
  // round. Route changes alone do not cancel Host-owned measurements.
  const cancelProbeGroup=(name:string,id:string)=>run(`probe.group.cancel:${name}`,async()=>{
    await core('probe.group',{name,cancel_id:id});
    await refreshStatus();
  },reportOperationError);

  const os = (cmd: 'network_service_uninstall' | 'system_proxy_set' | 'tun_set', params: Record<string, unknown> = {}) => run('network', async () => {
    const revision=doc.revision;let failure:unknown;
    try { await host(cmd, params); } catch(e){observeUncertain(e,revision);failure=e;}
    try { await refreshNetwork(); } catch(e) { if(!failure)failure=e; }
    if(failure)throw failure;
  });
  function clearSubscriptionReview(key: string, review = reviewRef.current[key]) {
    if (!review) return;
    const token = releaseReview(review);
    if (token) void core('subscription.cancel', {token}).catch(() => {});
    if (reviewRef.current[key] !== review) return;
    const next = {...reviewRef.current};
    delete next[key];
    reviewRef.current = next;
    setSubscriptionReviews(next);
    setSubscriptionNotices(old => {
      if (!old[key]?.includes('订阅变化需要确认')) return old;
      const n = {...old}; delete n[key]; return n;
    });
  }
  // New imports belong to their initiating window, never to a shared 'new'
  // approval. Existing subscriptions may also have an unattended review.
  async function startSubscription(params: Record<string, unknown>, key: string, automatic = false,
    onFailure?: (text: string) => boolean, approved?: SubscriptionReview) {
    if (automatic && !coreReachable.current) return;
    const request = structuredClone(params);
    let result: {done?: boolean; confirmation?: SubscriptionReview; error?: string} | undefined;
    await run('subscription:' + key, async () => {
      const work = subscriptionTail.current.then(async () => {
        const pending = reviewRef.current[key];
        if (automatic && (!coreReachable.current || pending || subscriptionPause.current || doc.editing || doc.uncertain)) return;
        if (!approved && request.id && request.url === undefined && request.text === undefined &&
            !doc.source?.subscriptions?.find(s => s.id === request.id)?.url) return;
        if (pending && pending !== approved) {
          result = {confirmation: pending};
          return;
        }
        const r = await backgroundSubscription(doc, {
          preview: async p => normalizePreview(await core<unknown>('subscription.preview', p)),
          cancel: token => core('subscription.cancel', {token}),
        }, request, approved);
        if (r.skipped) return;
        result = r;
        if (approved) clearSubscriptionReview(key, approved);
        if (r.error) {
          if (!onFailure?.(r.error)) toast.note(r.error);
          return;
        }
        if (r.confirmation && request.id) {
          const next = {...reviewRef.current, [key]: r.confirmation};
          reviewRef.current = next;
          setSubscriptionReviews(next);
          setSubscriptionNotices(old => ({...old, [key]: '订阅变化需要确认；请点击编辑查看'}));
        } else if (request.id) {
          setSubscriptionNotices(old => { const n = {...old}; delete n[key]; return n; });
        }
        if (r.done) {
          try { await refreshStatus(); await refreshNetwork(); } catch { /* actual state poll recovers */ }
        }
      });
      subscriptionTail.current = work.catch(() => {});
      await work;
    }, e => {
      if (approved) clearSubscriptionReview(key, approved);
      const text = subscriptionFailureText(e);
      result = {error: text};
      if (request.id) setSubscriptionNotices(old => ({...old, [key]: text}));
      if (!automatic || doc.uncertain || text.startsWith('配置已提交')) {
        if ((e as any)?.code === 'invalid_params' && onFailure?.(text)) return;
        showSubscriptionFailure(e);
      }
    });
    if (result) {
      if (request.id) subscriptionAttempts.current.set(key, Date.now() / 1000);
      await refreshSubscriptionResults();
    }
    return result;
  }
  useEffect(() => {
    if (!hasHost()) return;
    const timer = setInterval(() => {
      if (!mounted.current || !coreReachable.current || appRestartingRef.current || subscriptionPause.current ||
          doc.editing || doc.saved === null || doc.installing || doc.uncertain) return;
      const pending = new Set(Object.keys(reviewRef.current));
      const [sub] = dueSubscriptions(doc.source, Date.now() / 1000, subscriptionAttempts.current, subscriptionResultsRef.current, jobs.current, pending);
      if (sub) void startSubscription({id: sub.id, full_only: true}, sub.id, true);
    }, 30000);
    return () => clearInterval(timer);
  }, []);
  // Native remains responsible for core/OS write gating and safe network shutdown.
  const restartCore=()=>run('core',async()=>{const revision=doc.revision;try{await host('core_restart');}catch(e){observeUncertain(e,revision);throw e;}finally{await readActualNetwork();try{await refreshStatus();if(mounted.current&&doc.saved===null&&!jobs.current.has('connect'))void connect();}catch{/* final state owns the stopped/error projection */}}},reportOperationError);
  const control = async (method: CoreMethod, prepare?: () => Promise<void>) => {
    let done = false;
    await run('core', async () => {
      await prepare?.();
      const revision = doc.revision;
      try { await core(method); done = true; }
      catch (e) { observeUncertain(e, revision); throw e; }
      finally { await readActualNetwork(); }
      try { await refreshStatus(); } catch { /* polling owns the status error; the command itself succeeded */ }
    }, reportOperationError);
    return done;
  };
  const startCore = () => control('core.start');
  /** Turns the system proxy or TUN on or off; a stopped core is started first. */
  const intercept = async (target: 'proxy' | 'tun', enabled: boolean) => {
    if (enabled && statusRef.current?.runtime.state === 'stopped') {
      if (awaitingRefresh('network') || !(await startCore())) return false;
    }
    return os(target === 'tun' ? 'tun_set' : 'system_proxy_set', { enabled });
  };
  // The host restores the system proxy and removes TUN before it stops the core.
  const stopCore = async () => {
    // What to bring back is read now, under the same lock, not remembered from the last poll.
    let before: NetworkStatus | null = null;
    if (!(await control('core.stop', async () => { before = await refreshNetwork().catch(() => null); }))) return;
    const { system_proxy, tun: was } = before ?? {} as Partial<NetworkStatus>;
    const proxy = system_proxy?.enabled, tun = tunControl(was).on;
    stopNotice.current = toast.done('内核已停止，系统代理和 TUN 已关闭', before ? () => void (async () => {
      if (!(await startCore())) return;
      if (proxy && !(await os('system_proxy_set', { enabled: true }))) return;
      if (tun) await os('tun_set', { enabled: true });
    })() : undefined);
  };
  async function updateSubscription(id:string):Promise<'confirmation'|'done'> {
    if (!doc.source?.subscriptions?.find(s => s.id === id)?.url) return 'done';
    // ID-only refresh lets the core read the accepted URL and download mode
    // on every preview, even after waiting in the queue or retrying a conflict.
    const r = await startSubscription({id, full_only: true}, id);
    return r?.confirmation ? 'confirmation' : 'done';
  }
  async function selectSubscription(id:string,patch:Record<string,unknown>={},onError?:(e:unknown)=>void,commits?:Commit[]){
    return run('subscription:' + id, async () => {
      assertSubscriptionWritable(doc);
      const revision = doc.revision;
      let p: SubscriptionPreview | undefined;
      try {
        p = normalizePreview(await core<unknown>('subscription.select', {id, ...patch}));
        const commit = await acceptSubscription(doc,p,revision);
        commits?.push(commit);
        clearSubscriptionReview(id);
        try { await refreshStatus(); } catch { /* poll owns the status error, apply succeeded */ }
      } finally {
        if (p?.token) await core('subscription.cancel', {token: p.token}).catch(() => {});
      }
    }, onError ?? showSubscriptionFailure);
  }
  async function updateAllSubscriptions() {
    const ids = doc.source?.subscriptions?.map(s => s.id) ?? [];
    for (const id of ids) {
      if (!jobs.current.has('subscription:' + id)) await updateSubscription(id);
    }
  }
  // Pending choices drive the row animation only. The tray, global mode,
  // headers and probe targets must see acknowledged state, never intent.
  const selectMember=(group:string,member:string,unpin=false)=>{
    const id=++selectionSequence.current,key='select:'+group+':'+id;
    return run(key,async()=>{
      setSelections(old=>({...old,[group]:{member:unpin?'':member,unpin,id}}));
      await doc.select(d=>selectGroupMember(d,group,member,unpin,(status?.nodes??[]).map(n=>n.name)));
      try{await refreshStatus();}catch{/* polling owns actual stopped state */}
    },reportOperationError).finally(()=>setSelections(old=>{if(old[group]?.id!==id)return old;const next={...old};delete next[group];return next;}));
  };
  // Resolve probe paths only through acknowledged runtime choices. Removing a
  // pending hop blocks that path (including unpins) without locking peer groups.
  const statusGroups = status?.groups;
  const probeReady = status?.runtime.state === 'running' && !doc.uncertain && statusSource.current === doc.source;
  const probeGroups = useMemo(() => {
    if (!probeReady || !Array.isArray(statusGroups)) return [];
    return Object.keys(selections).length ? statusGroups.filter(g => !Object.hasOwn(selections, g.name)) : statusGroups;
  }, [probeReady, statusGroups, selections]);
  const pendingSelection = (group:string) => Object.hasOwn(selections, group) ? selections[group] : undefined;
  const label = useMemo(() => {
    const labels = originalNames(doc.source);
    labels.set('direct', 'Direct').set('reject', 'Reject');
    return (name: string | null | undefined) => name ? labels.get(name) ?? name : '—';
  }, [doc.source]);
  // Host owns its app-restarting flag. Do not echo our own accepted restart as
  // an external snapshot busy condition into its second pre-cleanup check.
  const trayProjectionBlocked=()=>waitingForStatus()||waitingForNetwork()||kernelRestarting||doc.saving||doc.uncertain||doc.installing||jobs.current.has('save')||jobs.current.has('network')||jobs.current.has('core');
  const trayBlocked=()=>quitting.current||appRestartingRef.current||trayProjectionBlocked();
  // Consult the live session, not the last tray snapshot. An editor can open
  // without changing the document revision, and an import can match saved text.
  function exitBlockReason(action: '退出' | '重启应用') {
    if (doc.editing) return `已取消${action}。请先保存或取消当前编辑。`;
    if (doc.dirty || doc.draftFilename) return `配置草稿尚未保存，已取消${action}。请回到「配置」，选择「保存」或「取消更改」。`;
    if (doc.hasFormDrafts) {
      const page = doc.formDrafts.has('dns') ? 'DNS 设置' : '设置';
      return `已取消${action}。请先在「${page}」中保存或取消未提交的更改。`;
    }
    if (doc.saving || doc.installing || jobs.current.has('save') || jobs.current.has('files') || jobs.current.has('preferences')) {
      return `已取消${action}。请等待当前操作完成后再试。`;
    }
    return '';
  }
  useEffect(() => {
    if (!hasHost()) return;
    let live = true;
    const stops: Array<() => void> = [];
    const unlock = () => { quitting.current = false; setQuitApproved(false); };
    const respond = async (request: string) => {
      let reason = exitBlockReason('退出');
      if (!reason && !appRestartingRef.current) {
        // Make the editor inert before approving teardown. A layout effect
        // flushed here may have just registered a new editing session.
        quitting.current = true;
        flushSync(() => setQuitApproved(true));
        reason = exitBlockReason('退出');
        if (reason) unlock();
      }
      const approved = !reason && quitting.current;
      if (reason) reportOperationError(Error(reason));
      try {
        await host('window_action', { action: 'quit', quitReply: { request, approved } });
      } catch (e) {
        if (!live) return;
        if (approved) unlock();
        reportOperationError(e);
      }
    };
    void (async () => {
      const cancel = await listen('quit-cancelled', () => { if (live) unlock(); });
      if (!live) { cancel(); return; }
      stops.push(cancel);
      const check = await listen('quit-requested', e => {
        if (live && typeof e.payload === 'string' && !quitting.current) void respond(e.payload);
      });
      if (live) stops.push(check); else check();
    })().catch(e => { if (live) reportOperationError(e); });
    return () => { live = false; for (const stop of stops) stop(); };
  }, []);
  const lifecycleBlocked=(action?:'quit'|'restart_core'|'restart_app')=>action==='quit'?false:action==='restart_app'?(appRestartingRef.current||kernelRestarting||doc.saving||doc.installing||jobs.current.has('save')):(appRestartingRef.current||kernelRestarting||doc.saving||doc.installing||jobs.current.has('save')||jobs.current.has('core'));
  const restartApp=async()=>{
    const reason=exitBlockReason('重启应用');
    if(reason){reportOperationError(Error(reason));return false;}
    if(lifecycleBlocked('restart_app')){reportOperationError(Error('正在保存配置或执行网络操作，请稍后再试'));return false;}
    return run('app-restart',async()=>{
      // Lock locally before IPC; success is only native acceptance. Async
      // failure unlocks through app-restarting/app-restart-failed above.
      appRestartingRef.current=true;
      try{
        flushSync(()=>setAppRestarting(true));
        const blocked=exitBlockReason('重启应用');
        if(blocked)throw Error(blocked);
        await host('window_action',{action:'restart-app'});
      }
      catch(e){appRestartingRef.current=false;setAppRestarting(false);throw e;}
    },reportOperationError);
  };
  const trayAPI=useRef<TrayAPI|null>(null);trayAPI.current={blocked:trayBlocked,editing:()=>doc.editing,lifecycleBlocked,restartCore,restartApp,quit:()=>run('window',()=>host('window_action',{action:'quit'}),reportOperationError),mode:m=>edit(d=>{d.client.mode=m;if(m==='global'){const gs=d.kernel.groups??[];if(gs.length&&(!d.client.global_group||!gs.some(g=>g.name===d.client.global_group)))d.client.global_group=gs[0].name;}},reportOperationError),select:selectMember,network:(cmd,enabled)=>intercept(cmd==='tun_set'?'tun':'proxy',enabled),show:()=>host('window_action',{action:'show'}),error:reportOperationError};
  const trayListenerReady=useRef(false);
  const lastTray=useRef<{state:string;payload:ReturnType<typeof traySnapshot>}|null>(null);
  const trayBlockedNow = trayProjectionBlocked();
  const statusRuntimeState = status?.runtime.state;
  const statusMode = status?.mode;
  const trayStatusNodes = status?.nodes;
  const policyIndex = useMemo(() => new PolicyIndex(statusGroups, trayStatusNodes), [statusGroups, trayStatusNodes]);
  const statusLocal = status?.local;
  const { nextTray, trayState } = useMemo(() => {
    const snap = traySnapshot(
      doc.source,
      statusRuntimeState ? ({ runtime: { state: statusRuntimeState }, mode: statusMode, groups: statusGroups, nodes: trayStatusNodes, local: statusLocal } as CoreStatus) : null,
      network,
      trayBlockedNow,
      label,
      policyIndex,
    );
    return { nextTray: snap, trayState: JSON.stringify(snap) };
  }, [doc.source, statusRuntimeState, statusMode, statusGroups, trayStatusNodes, statusLocal, network, trayBlockedNow, label, policyIndex]);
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
  // Never start a refresh before the host has returned the user's preference.
  const dbAutoUpdateDays = desktop ? (desktop.preferences.routing_db_update_days ?? 7) : 0;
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
  const workspaceAction = {
    disabled: !hasHost() || busy.has('workspace'),
    onClick: () => void run('workspace', () => host<{ opened: boolean }>('workspace_open')),
  };
  return { workspaceAction, checkingStatus, checkingNetwork, awaitingRefresh, recentMemory, memorySamples, memoryAt, rateAt, rateStale, networkStale, closedReady, checkingConnections: checkingConnections || statusClock.recovering, policyIndex, probeGroups, connectionSnapshot, connectionError, closeConnections, selectMember,kernelRestarting,appRestarting,quitCleanupPending,restartCore,restartApp,reportOperationError, subscriptionResults,showSubscriptionFailure,selectSubscription,updateAllSubscriptions, connectionSpeeds,label, startSubscription,subscriptionReviews,clearSubscriptionReview,errorQueue,dismissError, updateSubscription,legacyNotices, migrate, probeAll, probeAllProgress, probeGroupProgress, groupProbing, nodeProbing, memberProbing, probeLocked, cancelProbeGroup, pauseSubscriptions, subscriptionNotices, desktop, refreshDesktop, setPreferences, doc, undoable, probeNodes, source: doc.source, status, pendingSelection, nodeProbeFeedback, network, busy, error:doc.uncertain?errorText('CORE_MUTATION_UNCERTAIN'):error, statusError, coreUnreachable:hasHost()&&!status&&(!!statusError||(doc.saved===null&&!!error&&!busy.has('connect'))), samples, speedHistory, refreshSpeedHistory, hasHost: hasHost(), connected: doc.saved !== null, edit, sniffWrites, save, run, probe, os, intercept, startCore, stopCore, connect, setError, refreshStatus, refreshNetwork };
}
export type Client = ReturnType<typeof useClient>;
