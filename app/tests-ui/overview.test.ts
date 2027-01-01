import test from 'node:test';
import assert from 'node:assert/strict';
import { byteAxis } from '../src/charts/scale.ts';
import { clockStr, dateStr, hmStr, showBytes, trafficClock, trafficSlices } from '../src/client/display.ts';
import { domainRanking, policyDistribution, todayTraffic, usageStats } from '../src/charts/traffic.ts';
import { normalizeConnections, normalizeSpeedHistory, normalizeStatus, captureCloseTargets } from '../src/client/normalize.ts';
import { connectionRates, confirmedClosures, resumeConnectionRates } from '../src/client/presentation.ts';
import { ReadLane, closedLimit, expired, memoryPlot, mergeFine, rateTime, windowSamples } from '../src/client/realtime.ts';
import { columnAt, speedColumnsInWindow } from '../src/charts/speedColumns.ts';

const trafficOf = (traffic: object) => normalizeStatus({ runtime: { state: 'running' }, traffic }).traffic;

test('memory history survives suspend, splits at gaps and does not backfill missing readings', () => {
  const readings = (memory_recent: unknown) => normalizeStatus({ runtime: { state: 'running' }, memory_recent }).memory_recent;
  const points = Array.from({ length: 35 }, (_, i) => ({ at: 2000 * (i + 1), bytes: 100 + i }));
  const wake = 3_670_000;
  const old = memoryPlot(readings(points), [], wake);
  assert.equal(old.length, 31);
  assert.equal(old[0].x, 3);
  assert.equal(old.at(-1)?.live, false);
  const current = memoryPlot(readings([...points, { at: wake, bytes: 105 }]), [], wake);
  assert.equal(current.length, 31);
  assert.deepEqual(current.at(-1), { x: 151, bytes: 105, gap: true, live: true });
  const missed = readings([{ at: 1000, bytes: 6 }, { at: 2000, bytes: null }, { at: 3000, bytes: 0 }]);
  assert.deepEqual(memoryPlot(missed, [], 3000).map(p => [p.bytes, p.gap]), [[6, false], [0, true]]);
  const broken = readings([{ at: 1000, bytes: 6 }, null, { at: 900, bytes: 9 }, { at: 3000, bytes: 5 }]);
  assert.equal(memoryPlot(broken, [], 3000)[1].gap, true);
  assert.deepEqual(readings(null), []);
  assert.deepEqual(readings([null, {}, { at: -1, bytes: 2 }]), []);
  assert.equal(memoryPlot(undefined, points, wake).length, 0);
  assert.equal(memoryPlot(undefined, points, 70000).length, 31);
});

test('UTC+8 midnight rolls the date, hourly highlight and speed labels together', () => {
  const midnight = Date.parse('2026-12-31T16:00:00Z');
  assert.deepEqual(trafficClock(midnight - 1), { date: '2026-12-31', hour: 23 });
  const { date, hour } = trafficClock(midnight);
  assert.equal(date, '2027-01-01');
  assert.equal(date, dateStr(midnight));
  assert.equal(hour, 0);
  assert.equal(clockStr(midnight - 1), '23:59:59');
  assert.equal(hmStr(midnight), '00:00');
  const t = trafficOf({ today_up: 3, today_down: 7 });
  const usage = usageStats(t, 'today', todayTraffic(t, date), hour);
  assert.equal(usage.total, 10);
  assert.equal(usage.bars.length, 24);
  assert.equal(usage.bars[0].today, true);
  assert.equal(usage.bars.filter(b => b.elapsed).length, 1);
  assert.ok(usage.bars.every(b => b.up === null && b.down === null && b.proxy === null && b.direct === null));
});

test('a daily total never fills missing hours, even when all known hours report zero', () => {
  const date = '2026-12-01';
  const daily = [{ date, up: 11, down: 89, direct_down: 20 }];
  const t = trafficOf({ daily, today_up: 1, today_down: 1, hourly: [
    { hour: 3, up: 0, down: 0 }, { hour: 4, up: -1, down: 3 }, { hour: 5, down: 8 },
  ] });
  const usage = usageStats(t, 'today', todayTraffic(t, date), 6);
  assert.deepEqual([usage.total, usage.proxy, usage.direct], [100, 80, 20]);
  assert.equal(showBytes(usage.bars[3].down), '0 B');
  for (const i of [4, 5, 6]) assert.equal(showBytes(usage.bars[i].down), '—');
  assert.equal(usage.bars[6].today, true);
  const measured = trafficOf({ daily, hourly: [{ hour: 6, up: 2, down: 8, direct_up: 1 }] });
  const bar = usageStats(measured, 'today', todayTraffic(measured, date), 6).bars[6];
  assert.deepEqual([bar.up, bar.down, bar.proxy, bar.direct], [2, 8, 9, 1]);
});

test('usage and domain ranks stop at the same Shanghai date across month and leap-day boundaries', () => {
  const day = (date: string, down: number) => ({ date, up: 0, down, domains: [{ name: 'a', up: 0, down }] });
  const t = trafficOf({ daily: [
    day('2024-02-23', 1), day('2024-02-24', 2), day('2024-02-29', 4), day('2024-03-01', 8), day('2024-03-02', 16),
  ] });
  const rollover = Date.parse('2024-02-29T16:00:00Z');
  const before = trafficClock(rollover - 1);
  assert.equal(usageStats(t, 'month', todayTraffic(t, before.date), before.hour).bars.length, 29);
  const { date, hour } = trafficClock(rollover);
  const today = todayTraffic(t, date);
  const month = usageStats(t, 'month', today, hour);
  assert.deepEqual(month.bars.map(b => b.label), ['03-01']);
  assert.equal(month.total, 8);
  assert.equal(domainRanking(t, 'month', date).items[0].total, month.total);
  const week = usageStats(t, '7d', today, hour);
  assert.deepEqual(week.bars.map(b => b.label), ['02-24', '02-25', '02-26', '02-27', '02-28', '02-29', '03-01']);
  assert.equal(week.total, 14);
  assert.equal(domainRanking(t, '7d', date).items[0].total, week.total);
});

test('when the daily series is absent, today counters count once in this month and the last week', () => {
  const t = trafficOf({ daily: null, today_up: 4, today_down: 8, today_direct_up: 3 });
  const today = todayTraffic(t, '2026-12-05');
  for (const range of ['today', '7d', 'month'] as const) {
    const usage = usageStats(t, range, today, 10);
    assert.deepEqual([usage.total, usage.direct, usage.proxy], [12, 3, 9]);
  }
  const prior = trafficOf({ daily: [{ date: '2026-12-04', up: 4, down: 8 }], today_up: 4, today_down: 8 });
  assert.equal(usageStats(prior, '7d', todayTraffic(prior, '2026-12-05'), 0).total, 12);
});

test('policy counters follow raw group identities, even for identical display labels and Direct aliases', () => {
  const t = trafficOf({ groups: [{ name: 'a', up: 4, down: 6 }, { name: 'b', up: 1, down: 2 }], direct_down: 5, direct_up: 0 });
  const meta = [{ name: 'a', type: 'smart', icon: 'one' }, { name: 'b', type: 'select', icon: 'two' }];
  const distribution = policyDistribution(t, meta, () => 'Direct');
  assert.equal(distribution.total, 18);
  assert.deepEqual(distribution.slices.map(s => [s.id, s.groupType, s.iconUrl]), [
    ['a', 'smart', 'one'], ['direct', 'direct', undefined], ['b', 'select', 'two'],
  ]);
  assert.equal(t.groups?.length, 2);
  const legacy = trafficOf({ groups: [{ name: 'direct', up: 0, down: 5 }], direct_down: 5 });
  assert.equal(policyDistribution(legacy, [], x => x).total, 5);
});

test('a group named 直连 stays separate from the built-in route', () => {
  const t = trafficOf({ groups: [{ name: '直连', up: 1, down: 9 }], direct_down: 5, direct_up: 0 });
  const { slices } = policyDistribution(t, [], key => key);
  assert.deepEqual(slices.map(s => [s.id, s.label, s.value]), [['直连', '直连', 10], ['direct', '直连（内置）', 5]]);
});

test('the domain count and ranking include only sites with recorded traffic', () => {
  const date = '2026-12-05';
  const t = trafficOf({ daily: [{ date, up: 4, down: 1, domains: [null, { name: 'empty', up: 0, down: 0 }, { name: 'site', up: 4, down: 1 }] }] });
  assert.deepEqual(domainRanking(t, 'today', date).items.map(x => x.name), ['site']);
});

test('domain fallback is runtime-only and never leaks into an empty historical window', () => {
  const domains = [{ name: 'b', up: 1, down: 2 }, { name: 'a', up: 2, down: 1 }];
  const fallback = domainRanking(trafficOf({ domains }), 'today', '2027-01-01');
  assert.ok(fallback.runtime);
  assert.deepEqual(fallback.items.map(x => x.name), ['a', 'b']);
  const t = trafficOf({ domains, daily: [{ date: '2026-12-31', up: 3, down: 3, domains }] });
  assert.deepEqual(domainRanking(t, 'month', '2027-01-01'), { items: [], runtime: false });
});

test('ordered and unsorted speed samples give the same bins; hit testing keeps exact edges', () => {
  const p = (at: number) => ({ from: at - 100, at, down: at, up: 0 });
  const unsorted = Object.freeze([p(400), p(NaN), p(100), p(100), p(300)]);
  const cols = speedColumnsInWindow(unsorted, 0, 400, 16, 64, 4);
  assert.deepEqual(cols, speedColumnsInWindow([p(100), p(300), p(400)], 0, 400, 16, 64, 4));
  assert.deepEqual(cols.map(c => c.down), [100, null, 300, 400]);
  assert.deepEqual([63, 64, 67.99, 68, 72, 76, 80, 81, NaN].map(x => columnAt(cols, x)),
    [null, 0, 0, 1, 2, 3, 3, null, null]);
  assert.equal(columnAt([], 0), null);
});

test('a newer pending read does not hide a slow failure, but a newer result or lifecycle does', async () => {
  const reads = new ReadLane();
  const slow = reads.begin(), pending = reads.begin();
  assert.equal(reads.accept(slow), true);
  assert.equal(reads.accept(pending), true);
  const obsolete = reads.begin(), recovered = reads.begin();
  assert.equal(reads.accept(recovered), true);
  assert.equal(reads.accept(obsolete), false);
  const beforeClose = reads.begin();
  reads.invalidate();
  assert.equal(reads.accept(beforeClose), false);
  const release: (() => void)[] = [];
  const task = () => new Promise<void>(resolve => release.push(resolve));
  const jobs = [reads.poll(task), reads.poll(task), reads.poll(task)];
  assert.equal(release.length, 2);
  release.forEach(done => done());
  await Promise.all(jobs);
  assert.equal(expired(1000, 6999), false);
  assert.equal(expired(1000, 7000), true);
});

test('saturated connection lane keeps one wake request and drops obsolete retries', async () => {
  const lane = new ReadLane();
  const release: (() => void)[] = [];
  const task = () => new Promise<void>(resolve => release.push(resolve));
  const jobs = [lane.poll(task), lane.poll(task)];
  let fired = 0;
  await lane.poll(task, () => { fired += 10; });
  lane.invalidate();
  await lane.poll(task, () => { fired += 2; });
  await lane.poll(task, () => { fired++; });
  await lane.poll(task);
  assert.equal(release.length, 2);
  release[1](); await jobs[1];
  assert.equal(fired, 1);
  release[0](); await jobs[0];
  assert.equal(fired, 1);
});

test('only an absent rate_sample permits legacy smoothing; null or malformed samples stay unknown', () => {
  const point = { from: 1100, at: 3140, down: 123, up: 0 };
  const rates = (patch: object) => normalizeStatus({runtime:{state:'running'}, traffic:{down_rate:5, up_rate:6, ...patch}}).traffic;
  assert.equal(rates({}).down_rate, 5);
  assert.equal(rates({rate_sample:null}).down_rate, null);
  assert.equal(rates({rate_sample:{...point, from:point.at}}).up_rate, null);
  assert.equal(rates({rate_sample:point}).up_rate, 0);
  assert.deepEqual(rates({rate_sample:point}).rate_sample, point);
  assert.equal(rateTime(rates({}), 9000), 9000);
  assert.equal(rateTime(rates({up_rate:null, down_rate:null}), 9000), null);
  assert.equal(rateTime(rates({rate_sample:null}), 9000), null);
  assert.equal(rateTime(rates({rate_sample:{...point, from:point.at}}), 9000), null);
  assert.equal(rateTime(rates({rate_sample:point}), 9000), point.at);
  assert.equal(expired(point.at, point.at - 1), true);
  const history = normalizeSpeedHistory({fine:[null,point], coarse:[point]});
  assert.deepEqual(history, {fine:[point], coarse:[point]});
  assert.deepEqual(normalizeSpeedHistory({fine:null}), {fine:[], coarse:[]});
  const short = { ...point, from: 3140, at: 3550 };
  assert.deepEqual(mergeFine([point], [point,short], short, 4000), [point,short]);
});

test('actual interval weights, coarse overlap and missing bins survive range changes', () => {
  const p = (from:number, at:number, down:number) => ({from, at, down, up:0});
  const samples = windowSamples([p(500,1500,30),p(5100,5200,4)], [p(0,1000,10),p(6000,7000,8)], 0, 8000);
  assert.deepEqual(samples,[p(0,1000,10),p(1000,1500,30),p(5100,5200,4),p(6000,7000,8)]);
  const bins = speedColumnsInWindow([...samples,samples[1]],0,8000,16,0,4);
  assert.deepEqual(bins.map(c => c.down), [25000/1500,null,4,8]);
  assert.deepEqual(speedColumnsInWindow([{at:8000,down:9,up:1}],0,8000,16,0,4).map(c => c.down), [null,null,null,9]);
});

test('connection samples use stable member sets and instance; closing A/B never removes B/C', () => {
  const list = (ids:number[], down:number) => normalizeConnections({sampled_at:4500,connection_instance:'x',active:[{id:1,member_ids:ids,start:'t',up:0,down}],closed:null});
  const old = list([1,2],1000), a = list([1],1100), mixed = list([2,3],1200), survivor = list([3],1300);
  assert.equal(old.sampled_at,4500);
  const baseline = {at:2500,instance:'x',items:old.active};
  const rate = (items:typeof old.active,instance='x') => connectionRates(baseline,{at:4500,instance,items})[1];
  assert.equal(rate(a.active), null);
  assert.equal(rate(mixed.active), null);
  assert.equal(rate(list([2,1],1100).active), 50);
  assert.equal(rate(list([2,1],1100).active,'y'), null);
  assert.deepEqual(confirmedClosures(mixed,survivor,[1,2]).active,mixed.active);
  assert.deepEqual(confirmedClosures(old,survivor,[1,2]).active,[]);
  assert.deepEqual(confirmedClosures(old,mixed,[1,2]).active,old.active);
  assert.equal(captureCloseTargets(old,list([1,0],0).active),null);
  assert.equal(closedLimit(false,false),1);
  assert.equal(closedLimit(true,true),1);
  assert.equal(closedLimit(true,false),500);
});

test('wake display requires the same instance, members, owner, route and monotonic counters', () => {
  const flow = {id: 1, start: 't', member_ids: [1,2], process_name: 'app', process_path: 'a', chain: ['G','HK'], up: 20, down: 200};
  const before = normalizeConnections({sampled_at: 1000, connection_instance: 'a', active: [flow]});
  const after = normalizeConnections({sampled_at: 601000, connection_instance: 'a', active: [{...flow, member_ids: [2,1], down: 600200}]});
  const oldRate = {1: 42};
  assert.deepEqual(resumeConnectionRates(before, after, oldRate), oldRate);
  assert.deepEqual(resumeConnectionRates(before, after, {1: 0}), {1: 0});
  for (const patch of [{connection_instance: 'b'}, {connection_instance: undefined}, {sampled_at: 1000}, {sampled_at: undefined}, {active: []}]) {
    assert.deepEqual(resumeConnectionRates(before, {...after, ...patch}, oldRate), {});
  }
  for (const patch of [{id: 2}, {start: 'u'}, {up: 19}, {down: 199}, {member_ids: [1,3]}, {member_ids: []},
    {process_name: 'other'}, {process_path: 'b'}, {chain: ['direct']}, {chain: ['G','JP']}, {chain: ['other','HK']}]) {
    assert.deepEqual(resumeConnectionRates(before, {...after, active: [{...after.active[0], ...patch}]}, oldRate), {});
  }
});

test('2 KB/s has a proportional KB/s axis rather than a 600 KB/s floor',()=>{
  const a=byteAxis([2048,1024,2048],true);
  assert.equal(a.label,'KB/s');assert.equal(a.unit,1024);
  assert.ok(a.top*a.unit>=2048&&a.top*a.unit<=4096);
});
test('sparse 6 KB day remains visible; bytes and MB choose matching units',()=>{
  const a=byteAxis([4096+2048]);assert.equal(a.label,'KB');
  assert.ok(6144/(a.top*a.unit)>=0.5);
  assert.equal(byteAxis([12]).label,'B');
  assert.equal(byteAxis([3*1024*1024],true).label,'MB/s');
});
test('empty/zero axes stay finite and do not manufacture a sample',()=>{
  for(const values of [[],[0],[0,0],[NaN,Infinity,-1]]){
    const a=byteAxis(values);assert.ok(Number.isFinite(a.top)&&a.top>0);assert.ok(a.ticks.every(Number.isFinite));assert.equal(a.label,'B');
  }
});
test('distribution uses only actual cumulative group up+down, no daily inference',()=>{
  const slices=trafficSlices([{name:'group',up:1024,down:3072},{name:'direct',up:1024,down:1024}]);
  assert.deepEqual(slices.map(s=>[s.label,s.value]),[['group',4096],['direct',2048]]);
  assert.equal(slices[0].value/slices.reduce((s,v)=>s+v.value,0),2/3);
  assert.deepEqual(trafficSlices(undefined),[]);assert.deepEqual(trafficSlices([]),[]);
  assert.deepEqual(trafficSlices([{name:'unknown',up:null,down:100},{name:'zero',up:0,down:0},{name:'bad',up:-1,down:2}]),[]);
});

test('an interval crossing a UDP exit change is unknown; subsequent stable deltas remain measurable', () => {
  const sample = (at:number, chain:string[]) => ({at, instance:'s', items:normalizeConnections({
    active:[{id:9, member_ids:[9], start:'t', network:'udp', chain, up:at, down:0}]
  }).active});
  for (const chain of [['G','HK'],['dns'],['reject']]) {
    const next=sample(3000,chain);
    assert.equal(connectionRates(sample(1000,['direct']),next)[9],null);
    assert.equal(connectionRates(next,sample(5000,[...chain]))[9],1000);
    assert.equal(connectionRates(next,sample(5000,['G','JP']))[9],null);
  }
});
