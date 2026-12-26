import test from 'node:test';
import assert from 'node:assert/strict';
import { byteAxis } from '../src/charts/scale.ts';
import { trafficSlices } from '../src/client/display.ts';
import { normalizeConnections, normalizeSpeedHistory, normalizeStatus, captureCloseTargets } from '../src/client/normalize.ts';
import { connectionRates, confirmedClosures } from '../src/client/presentation.ts';
import { ReadLane, closedLimit, expired, mergeFine, windowSamples } from '../src/client/realtime.ts';
import { speedColumnsInWindow } from '../src/charts/speedColumns.ts';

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

test('only an absent rate_sample permits legacy smoothing; null or malformed samples stay unknown', () => {
  const point = { from: 1100, at: 3140, down: 123, up: 0 };
  const rates = (patch: object) => normalizeStatus({runtime:{state:'running'}, traffic:{down_rate:5, up_rate:6, ...patch}}).traffic;
  assert.equal(rates({}).down_rate, 5);
  assert.equal(rates({rate_sample:null}).down_rate, null);
  assert.equal(rates({rate_sample:{...point, from:point.at}}).up_rate, null);
  assert.equal(rates({rate_sample:point}).up_rate, 0);
  assert.deepEqual(rates({rate_sample:point}).rate_sample, point);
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
