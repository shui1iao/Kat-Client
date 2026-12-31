import type { CoreStatus, SpeedSample } from './types';

/** A pending read is not a result. Only a newer settled response (or a
 * lifecycle fence) can supersede a success or failure. Limit automatic reads
 * without making user actions share a pre-action IPC result. */
export class ReadLane {
  private issued = 0;
  private settled = 0;
  private pending = 0;
  private onSlot?: () => void;

  begin() { return ++this.issued; }
  accept(id: number) {
    if (id <= this.settled) return false;
    this.settled = id;
    return true;
  }
  invalidate() { this.onSlot = undefined; return this.settled = ++this.issued; }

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
export function expired(at: number, now: number) {
  return !Number.isFinite(at) || now < at || now - at >= 3 * RATE_BEAT_MS;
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
