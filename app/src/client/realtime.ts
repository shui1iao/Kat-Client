import type { CoreStatus, SpeedSample } from './types';

/** A pending read is not a result. Only a newer settled response (or a
 * lifecycle fence) can supersede a success or failure. Limit automatic reads
 * without making user actions share a pre-action IPC result. */
export class ReadLane {
  private issued = 0;
  private settled = 0;
  private fence = 0;
  private pending = 0;
  private onSlot?: () => void;

  begin() { return ++this.issued; }
  latest(id: number) { return id === this.issued; }
  // A native event or action read-back may be in flight outside poll().
  get busy() { return this.pending > 0 || this.issued !== this.settled; }
  accept(id: number) {
    if (id <= this.settled) return false;
    this.settled = id;
    return true;
  }
  inGeneration(id: number) { return id > this.fence; }
  invalidate() { this.onSlot = undefined; return this.fence = this.settled = ++this.issued; }

  async poll(task: () => Promise<unknown>, onSlot?: () => void) {
    if (this.pending >= 2) {
      // A lifecycle refresh must not be lost behind two fenced reads. Coalesce
      // that intent only; ordinary polling still drops excess work.
      if (onSlot) this.onSlot = onSlot;
      return;
    }
    this.pending++;
    try { await task(); } finally {
      this.pending--;
      const resume = this.onSlot;
      this.onSlot = undefined;
      resume?.();
    }
  }
}

export const RATE_BEAT_MS = 2000;
export const FRESH_MS = 3 * RATE_BEAT_MS;
export const MEMORY_WINDOW_MS = 60_000;

// The native series advances only on real sampler ticks. Keep the wall-clock
// timestamps for breaks and freshness, never interpolate across sleep. Older
// cores supply no series: their visible samples still use elapsed wall time.
export function memoryPlot(recent: CoreStatus['memory_recent'], legacy: readonly { at: number; bytes: number }[], now: number) {
  const ticks = Array.isArray(recent);
  const rows = ticks ? recent : legacy;
  const points: { x: number; bytes: number; gap: boolean; live: boolean }[] = [];
  let previous = -1;
  for (let i = 0; i < rows.length; i++) {
    const { at, bytes } = rows[i];
    const age = ticks ? (rows.length - 1 - i) * RATE_BEAT_MS : now - at;
    if (bytes === null || at > now || age > MEMORY_WINDOW_MS) continue;
    const gap = previous >= 0 && (recent?.[i]?.gap === true || i !== previous + 1 || at - rows[previous].at > RATE_BEAT_MS * 1.5);
    points.push({ x: 151 - 148 * age / MEMORY_WINDOW_MS, bytes, gap, live: age === 0 && now - at <= RATE_BEAT_MS * 1.5 });
    previous = i;
  }
  return points;
}

export function expired(at: number, now: number) {
  return !Number.isFinite(at) || now < at || now - at >= FRESH_MS;
}

/** Validity for reads and for actions are separate. Only a successful read
 * resets a wake allowance. Hiding again cannot grant another six seconds. */
export class ReadClock {
  at: number | null = Date.now();
  hold: number | null = null;
  recovering = false;

  settle(at: number | null) {
    this.at = at;
    this.hold = null;
    this.recovering = false;
  }
  blocked(now: number, hidden: boolean) {
    return this.recovering || (!hidden && this.at !== null && expired(this.at, now));
  }
  wake(now: number) {
    // Even a valid tray heartbeat may expire between visibility and the
    // first foreground reply. Keep the old action deadline independent.
    if (this.at !== null) this.hold ??= this.recovering ? this.at : now;
  }
  overdue(now: number) {
    const since = this.hold ?? this.at;
    return since !== null && expired(since, now);
  }
  // The ten-second tray heartbeat is slower than the foreground validity
  // window. Allow one retry there too, without refreshing the sample time.
  beginRecovery(now: number, hidden: boolean) {
    if (this.at === null) return false;
    if (this.overdue(now)) {
      if (!hidden || this.recovering || this.hold !== null) return false;
      this.hold = now;
    }
    this.recovering = true;
    return true;
  }
}

/** Only an old core without a measurement clock may use the request time.
 * A null/invalid modern sample is not a new measurement, even on a quick IPC. */
export function rateTime(traffic: CoreStatus['traffic'], requestedAt: number) {
  if (traffic.rate_sample !== undefined) return traffic.rate_sample?.at ?? null;
  return traffic.down_rate != null || traffic.up_rate != null ? requestedAt : null;
}

// A stalled renderer may run the beat before already queued IPC callbacks.
// Only debounce the notice in that race, never the validity of the numbers.
export const RATE_NOTICE_MS = 350;

export function closedLimit(visible: boolean, hidden: boolean) {
  return visible && !hidden ? 500 : 1;
}

/** The fine series and status now share one kernel clock. Keep a sample once,
 * at its source timestamp. Never turn legacy smoothed rates into history. */
export function mergeFine(previous: readonly SpeedSample[], backfill: readonly SpeedSample[], point: SpeedSample | undefined, now: number) {
  const cutoff = now - 12 * 3600000;
  const out = (previous ?? []).filter(x => x.at > cutoff && x.at <= now);
  // Only the recent tail intersects a backfill. Avoid rebuilding a 12-hour
  // index on every tick when a single point has been appended or repeated.
  if (!backfill?.length && (!point || point.at > (out.at(-1)?.at ?? 0))) {
    if (point && point.at > cutoff && point.at <= now) out.push(point);
    return out.slice(-21601);
  }
  const recent = new Map<number, SpeedSample>();
  const add = (x: SpeedSample) => {
    if (x.at <= now - 310000 || x.at > now) return;
    const old = recent.get(x.at);
    // Equal endpoints: keep the full measurement, not a shorter duplicate.
    if (!old || (x.from != null && (old.from == null || x.from <= old.from))) recent.set(x.at, x);
  };
  while (out.length && out[out.length - 1].at > now - 310000) add(out.pop()!);
  backfill?.forEach(add);
  if (point) add(point);
  return out.concat([...recent.values()].sort((a,b) => a.at - b.at)).slice(-21601);
}

/** Both inputs are in source-time order. Prefer integrated buckets where
 * present. Keep fine intervals in holes and at the tail without re-averaging
 * them into a fictitious continuous interval. */
export function windowSamples(fine: readonly SpeedSample[], coarse: readonly SpeedSample[], start: number, end: number) {
  const buckets = (coarse ?? []).filter(x => x.at > start && x.at <= end);
  const points = (fine ?? []).filter(x => x.at > start && x.at <= end);
  if (!buckets.length) return points;
  const result = [...buckets];
  const lastBucket = buckets[buckets.length - 1].at;
  let first = 0;
  for (const x of points) {
    if (x.from == null) {
      if (x.at > lastBucket) result.push(x);
      continue;
    }
    let from = Math.max(start, x.from);
    while (first < buckets.length && buckets[first].at <= from) first++;
    for (let i = first; i < buckets.length && from < x.at; i++) {
      const bucket = buckets[i];
      const left = bucket.from ?? bucket.at;
      if (left >= x.at) break;
      if (left > from) result.push({ ...x, from, at: left });
      from = Math.max(from, bucket.at);
    }
    if (from < x.at) result.push(from === x.from ? x : { ...x, from });
  }
  return result.sort((a, b) => a.at - b.at);
}
