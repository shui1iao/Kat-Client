// Display aggregation only. Integer boundaries cover every original sample once.
// SPEC9 keeps real time-group means at every range, at a target 4px pitch; sparse input stays sparse.
interface SpeedColumn { start:number; end:number; x0:number; x1:number; down:number|null; up:number|null }
export interface TimedSpeedSample { from?:number; at:number; down:number; up:number }
interface TimedSpeedColumn { startAt:number; endAt:number; x0:number; x1:number; down:number|null; up:number|null; count:number }

export function speedColumns(down:number[],up:number[],width:number,left=74,targetPitch=4):SpeedColumn[] {
  const n=down.length,iw=Number.isFinite(width)?Math.max(0,width):0;
  const count=iw<3?0:Math.min(n,Math.max(1,Math.floor(iw/targetPitch)));
  if(!count)return [];
  const pitch=iw/count;
  const average=(values:number[],start:number,end:number)=>{
    let sum=0;for(let j=start;j<end;j++){if(!Number.isFinite(values[j])||values[j]<0)return null;sum+=values[j];}return sum/(end-start);
  };
  return Array.from({length:count},(_,i)=>{
    const start=Math.floor(i*n/count),end=Math.floor((i+1)*n/count);
    return {start,end,x0:left+i*pitch,x1:left+(i+1)*pitch,down:average(down,start,end),up:average(up,start,end)};
  });
}

// windowSamples already returns chronological data. Only copy and sort on
// an inversion; skip invalid timestamps without hiding an out-of-order pair.
function chronological(samples: readonly TimedSpeedSample[]) {
  let last = -Infinity;
  for (const s of samples) {
    if (!Number.isFinite(s?.at)) continue;
    if (s.at < last) return samples.filter(x => Number.isFinite(x?.at)).sort((a, b) => a.at - b.at);
    last = s.at;
  }
  return samples;
}

export function speedColumnsInWindow(
  samples: readonly TimedSpeedSample[],
  windowStart: number,
  windowEnd: number,
  width: number,
  left = 64,
  targetPitch = 4,
  minSlotMs = 0,
): TimedSpeedColumn[] {
  const iw = Number.isFinite(width) ? Math.max(0, width) : 0;
  const span = windowEnd - windowStart;
  if (iw < 3 || !Number.isFinite(span) || span <= 0) return [];
  const maxBySample = minSlotMs > 0 ? Math.max(1, Math.floor(span / minSlotMs)) : Number.POSITIVE_INFINITY;
  const count = Math.max(1, Math.min(Math.floor(iw / targetPitch), maxBySample));
  if (!Number.isFinite(count) || count <= 0) return [];
  const pitch = iw / count;
  const slotMs = span / count;
  const sumDown = new Float64Array(count);
  const sumUp = new Float64Array(count);
  const counts = new Uint32Array(count);
  const durations = new Float64Array(count);
  // Each measured millisecond contributes at most once. A legacy timestamp
  // is only a point in its own bin, not evidence for a 2 or 30 second interval.
  const legacyDown = new Float64Array(count), legacyUp = new Float64Array(count);
  const legacyCounts = new Uint32Array(count);
  let previous = windowStart, lastPoint = -Infinity;
  for (const s of chronological(samples ?? [])) {
    if (!Number.isFinite(s?.at) || s.at <= previous || s.at > windowEnd) continue;
    if (!Number.isFinite(s.down) || s.down < 0 || !Number.isFinite(s.up) || s.up < 0) continue;
    if (s.from === undefined) {
      if (s.at === lastPoint) continue;
      lastPoint = s.at;
      const i = Math.min(count - 1, Math.ceil((s.at - windowStart) / slotMs) - 1);
      legacyDown[i] += s.down;
      legacyUp[i] += s.up;
      legacyCounts[i]++;
      continue;
    }
    if (!Number.isFinite(s.from) || s.from >= s.at) continue;
    const start = Math.max(previous, s.from);
    const first = Math.max(0, Math.floor((start - windowStart) / slotMs));
    const last = Math.min(count - 1, Math.ceil((s.at - windowStart) / slotMs) - 1);
    for (let i = first; i <= last; i++) {
      const from = Math.max(start, windowStart + i * slotMs);
      const until = Math.min(s.at, windowStart + (i + 1) * slotMs);
      const weight = until - from;
      if (weight <= 0) continue;
      sumDown[i] += s.down * weight;
      sumUp[i] += s.up * weight;
      durations[i] += weight;
      counts[i]++;
    }
    previous = s.at;
  }
  const out: TimedSpeedColumn[] = new Array(count);
  for (let i = 0; i < count; i++) {
    const c = counts[i] || legacyCounts[i];
    const down = counts[i] ? sumDown[i] / durations[i] : c ? legacyDown[i] / c : null;
    const up = counts[i] ? sumUp[i] / durations[i] : c ? legacyUp[i] / c : null;
    out[i] = {
      startAt: windowStart + i * slotMs,
      endAt: windowStart + (i + 1) * slotMs,
      x0: left + i * pitch,
      x1: left + (i + 1) * pitch,
      down, up,
      count: c,
    };
  }
  return out;
}

export function columnAt(columns:readonly {x0:number;x1:number}[],x:number):number|null {
  if(!columns.length||!Number.isFinite(x)||x<columns[0].x0||x>columns.at(-1)!.x1)return null;
  let left = 0, right = columns.length - 1;
  while (left < right) {
    const mid = Math.floor((left + right) / 2);
    if (x < columns[mid].x1) right = mid;
    else left = mid + 1;
  }
  return left;
}
export function speedBar(column:{x0:number;x1:number},value:number|null,max:number,half:number,base:number,direction:-1|1,fill=.7) {
  if(value==null||!Number.isFinite(value)||value<=0||!Number.isFinite(max)||max<=0||half<=2)return null;
  const pitch=column.x1-column.x0;
  if(!Number.isFinite(pitch)||pitch<=0)return null;
  // Small rounded column (2-5px), never wider than its slot. Only the outer
  // end is a half-round cap; the baseline end stays flat, so a small value is a
  // low flat top, never a dot. A non-zero value keeps the 1px visibility floor
  // only; heights are otherwise the real proportion.
  const width=Math.min(pitch,5,Math.max(2,pitch*fill));
  const height=Math.min(half-2,Math.max(1,value/max*(half-2)));
  const radius=Math.min(width/2,height/2);
  return {x:(column.x0+column.x1-width)/2,y:direction===-1?base-2-height:base+2,width,height,radius,cap:direction===-1?'top' as const:'bottom' as const};
}
/** SVG path for one column: outer end rounded, baseline end flat. */
export function columnPath(b:{x:number;y:number;width:number;height:number;radius:number;cap:'top'|'bottom'}) {
  const f=(v:number)=>Math.round(v*100)/100,{x,y,width:w,height:h}=b,r=Math.max(0,Math.min(b.radius,w/2,h/2));
  return b.cap==='top'
    ?`M${f(x)} ${f(y+h)}V${f(y+r)}A${f(r)} ${f(r)} 0 0 1 ${f(x+r)} ${f(y)}H${f(x+w-r)}A${f(r)} ${f(r)} 0 0 1 ${f(x+w)} ${f(y+r)}V${f(y+h)}Z`
    :`M${f(x)} ${f(y)}H${f(x+w)}V${f(y+h-r)}A${f(r)} ${f(r)} 0 0 1 ${f(x+w-r)} ${f(y+h)}H${f(x+r)}A${f(r)} ${f(r)} 0 0 1 ${f(x)} ${f(y+h-r)}Z`;
}
