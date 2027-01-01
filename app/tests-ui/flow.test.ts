import test from 'node:test';
import assert from 'node:assert/strict';
import { FLOW_REST, FLOW_ROWS, flowExit, flowModel, keepSlots, matchesFlow, type FlowPick, type FlowSlots } from '../src/client/flow.ts';
import { regionOf } from '../src/lib/region.ts';
import type { ConnectionInfo } from '../src/client/types.ts';

const nodes = new Set(['🇺🇸 美国 01', '🇭🇰 香港 01', '🇭🇰 香港 02', 'n1', 'n2', 'x', 'y', ...Array.from({ length: 9 }, (_, i) => `node-${i}`)]);
const none: FlowSlots = [[], [], []];
const conn = (id: number, process_name: string | undefined, chain: string[]) =>
  ({ id, process_name, chain, network: 'tcp', inbound: '', source: '', target: '', rule: '', start: '', duration_ms: 0, up: 0, down: 0 }) as ConnectionInfo;

test('a stream runs from its program through the first policy to the actual last node', () => {
  const m = flowModel([conn(1, 'chrome.exe', ['AI', 'US', '🇺🇸 美国 01'])], { 1: 1000 }, none, nodes);
  assert.deepEqual(m.paths, [{ keys: ['chrome.exe', 'AI', '🇺🇸 美国 01'], share: 1, rate: 1000, connections: 1 }]);
  assert.equal(m.proxied, 100);
});

test('nodes in one region have independent rates and aggregate only identical exits', () => {
  const a = '🇭🇰 香港 01', b = '🇭🇰 香港 02';
  const items = [conn(1, 'a', ['P', 'HK', a]), conn(2, 'a', ['P', 'HK', b]), conn(3, 'a', ['P', a])];
  const m = flowModel(items, { 1: 50, 2: 80, 3: 20 }, none, nodes);
  assert.deepEqual(m.paths.map(p => [p.keys[2], p.rate, p.connections]), [[a, 70, 2], [b, 80, 1]]);
  assert.equal(flowExit(null), '');
});

test('connection picks reuse the exact stream keys; only a globe pick groups equal regional labels', () => {
  const rows = [conn(1, 'a.exe', ['policy', 'relay', 'n1']), conn(2, 'b', ['policy', 'n2']),
    conn(3, 'a.exe', ['n1', 'direct']), conn(4, undefined, []), conn(5, 'c', ['policy', 'n1'])];
  const label = (name: string) => ['n1', 'n2'].includes(name) ? '🇭🇰 same' : name;
  const matched = (column: FlowPick['column'], key: string) => rows.filter(x => matchesFlow(x, { column, key, label: label(key) }, label)).map(x => x.id);
  const path = flowModel(rows, {}, none, nodes).paths[0];
  assert.deepEqual(matched(0, path.keys[0]), [1, 3]);
  assert.deepEqual(matched(1, path.keys[1]), [1, 2, 5]);
  assert.deepEqual(matched(2, path.keys[2]), [1, 5]);
  assert.deepEqual(matched(2, 'HK'), []);
  assert.deepEqual(matched('region', 'HK'), [1, 2, 5]);
  assert.deepEqual(matched(2, 'direct'), [3]);
  assert.deepEqual(matched(2, ''), [4]);
});

test('direct, reject, unknown nodes and missing chains stay distinct', () => {
  assert.equal(flowExit(['direct']), 'direct');
  assert.equal(flowExit(['AI', 'reject']), 'reject');
  assert.equal(flowExit(['AI', 'my-relay']), 'my-relay');
  assert.equal(flowExit([]), '');
  assert.equal(flowExit(undefined), '');
  const m = flowModel([conn(1, 'a', ['direct']), conn(2, 'a', ['reject'])], { 1: 50, 2: 0 }, none, nodes);
  assert.equal(m.proxied, 0);
});

test('shares always add up to one, also without any speed', () => {
  for (const speeds of [{}, { 1: 0, 2: 0, 3: 0 }, { 1: 900, 2: null, 3: 100 }] as Record<number, number | null>[]) {
    const m = flowModel([conn(1, 'a', ['P', 'x']), conn(2, 'b', ['P', 'x']), conn(3, 'c', ['Q', 'y'])], speeds, none, nodes);
    assert.ok(Math.abs(m.paths.reduce((s, p) => s + p.share, 0) - 1) < 1e-9);
    assert.ok(m.paths.every((p) => p.share > 0), 'an idle connection keeps a sliver');
  }
});

test('a rate with an unmeasured connection is unknown, not zero', () => {
  const m = flowModel([conn(1, 'a', ['P', 'x']), conn(2, 'a', ['P', 'x'])], { 1: 10, 2: null }, none, nodes);
  assert.equal(m.paths[0].rate, null);
  assert.equal(m.paths[0].connections, 2);
});

test('no connections give an empty picture', () => {
  const m = flowModel([], {}, none, nodes);
  assert.deepEqual([m.paths, m.connections, m.proxied], [[], 0, null]);
});

test('rows keep their place when the order of traffic changes', () => {
  const first = keepSlots([], new Map([['a', 3], ['b', 2], ['c', 1]]), 6);
  assert.deepEqual(first.slice(0, 3), ['a', 'b', 'c']);
  assert.deepEqual(keepSlots(first, new Map([['c', 9], ['a', 1], ['b', 2]]), 6), first);
  // Gone for now: its row waits, and the others do not move up.
  assert.deepEqual(keepSlots(first, new Map([['c', 9], ['a', 1]]), 6), first);
});

test('too many rows leave one for the rest and never lose a stream', () => {
  const items = Array.from({ length: 9 }, (_, i) => conn(i + 1, 'app' + i, ['P', 'x']));
  const m = flowModel(items, Object.fromEntries(items.map((x, i) => [x.id, 900 - i * 100])), none, nodes);
  assert.equal(m.slots[0].length, FLOW_ROWS - 1);
  assert.equal(m.paths.filter((p) => p.keys[0] === FLOW_REST).length, 1);
  assert.equal(m.paths.reduce((n, p) => n + p.connections, 0), 9);
});

test('a full column changes hands only for something clearly busier', () => {
  const kept = ['a', 'b', 'c', 'd', 'e'];
  const base = new Map(kept.map((k) => [k, 10] as [string, number]));
  assert.deepEqual(keepSlots(kept, new Map([...base, ['f', 12], ['g', 1]]), 6), kept);
  assert.ok(keepSlots(kept, new Map([...base, ['f', 40], ['g', 1]]), 6).includes('f'));
});

test('share uses active members on the first snapshot, independent of rate and visual folding', () => {
  const items = [
    { ...conn(1, 'a', ['P', 'x']), member_ids: [1, 2] },
    { ...conn(3, 'b', ['G', 'direct']), member_ids: Array.from({ length: 18 }, (_, i) => i + 3) },
  ];
  for (const speeds of [{}, { 1: 0, 3: 0 }, { 1: 1000000, 3: null }, { 1: 0, 3: 1000 }] as Record<number, number | null>[]) {
    const m = flowModel(items, speeds, none, nodes);
    assert.deepEqual([m.connections, m.proxied], [20, 10]);
  }
  const many = Array.from({ length: 9 }, (_, i) => conn(i + 21, 'app', ['P', `node-${i}`]));
  assert.equal(flowModel([...many, conn(30, 'other', ['direct'])], {}, none, nodes).proxied, 90);
});

test('unresolved and rejected connections do not inflate either side', () => {
  const other = [conn(1, 'a', []), conn(2, 'b', ['G', 'reject'])];
  assert.equal(flowModel(other, {}, none, nodes).proxied, null);
  assert.equal(flowModel([...other, conn(3, 'a', ['direct']), conn(4, 'b', ['P', 'x'])], {}, none, nodes).proxied, 50);
});

test('only confirmed exits contribute: group dial, internal DNS and a real node named dns', () => {
  const known = new Set(['dns', 'leaf']);
  const pending = { ...conn(1, 'a', ['G']), rule: 'final->G' };
  const internal = { ...conn(2, 'b', ['dns']), rule: 'dns', up: 46 };
  const direct = { ...pending, chain: ['G', 'direct'] };
  const proxy = { ...conn(3, 'c', ['dns']), rule: 'final->dns' };
  const share = (rows: ConnectionInfo[]) => flowModel(rows, {}, none, known).proxied;
  assert.equal(share([pending]), null);
  assert.equal(share([internal]), null);
  assert.equal(share([pending, internal, conn(4, 'd', ['nested', 'G'])]), null);
  assert.equal(share([direct, internal]), 0);
  assert.equal(share([proxy]), 100);
  assert.equal(share([proxy, direct, internal, conn(4, 'd', ['missing'])]), 50);
  assert.equal(share([conn(5, 'e', ['G', 'inner', 'leaf'])]), 100);
  assert.equal(flowModel([direct, internal], {}, none, known).connections, 2);
});

test('a program without a name keeps one row', () => {
  let slots = none;
  for (let i = 0; i < 8; i++) slots = flowModel([conn(1, undefined, ['P', 'x'])], { 1: 10 }, slots, nodes).slots;
  assert.equal(slots[0].filter((k) => k === '').length, 1);
});

test('Indonesia is not India', () => {
  for (const name of ['印度尼西亚 01', '印尼 02', 'Indonesia-3', '🇮🇩 Jakarta']) assert.equal(regionOf(name)?.iso, 'ID', name);
  for (const name of ['印度 01', 'India-2', '🇮🇳 孟买']) assert.equal(regionOf(name)?.iso, 'IN', name);
});
