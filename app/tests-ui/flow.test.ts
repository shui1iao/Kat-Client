import test from 'node:test';
import assert from 'node:assert/strict';
import { FLOW_REST, FLOW_ROWS, flowExit, flowModel, keepSlots, type FlowSlots } from '../src/client/flow.ts';
import { regionOf } from '../src/lib/region.ts';
import type { ConnectionInfo } from '../src/client/types.ts';

const same = (s: string) => s;
const none: FlowSlots = [[], [], []];
const conn = (id: number, process_name: string | undefined, chain: string[]) =>
  ({ id, process_name, chain, network: 'tcp', inbound: '', source: '', target: '', rule: '', start: '', duration_ms: 0, up: 0, down: 0 }) as ConnectionInfo;

test('a stream runs from its program through the first policy to the region of the last node', () => {
  const m = flowModel([conn(1, 'chrome.exe', ['AI', 'US', '🇺🇸 美国 01'])], { 1: 1000 }, same, none);
  assert.deepEqual(m.paths, [{ keys: ['chrome.exe', 'AI', 'US'], share: 1, rate: 1000, connections: 1 }]);
  assert.equal(m.proxied, 100);
});

test('direct, reject, unknown regions and missing chains stay distinct', () => {
  assert.equal(flowExit(['direct'], same), 'direct');
  assert.equal(flowExit(['AI', 'reject'], same), 'reject');
  assert.equal(flowExit(['AI', 'my-relay'], same), 'my-relay');
  assert.equal(flowExit([], same), '');
  assert.equal(flowExit(undefined, same), '');
  const m = flowModel([conn(1, 'a', ['direct']), conn(2, 'a', ['reject'])], { 1: 50, 2: 0 }, same, none);
  assert.equal(m.proxied, 0);
});

test('shares always add up to one, also without any speed', () => {
  for (const speeds of [{}, { 1: 0, 2: 0, 3: 0 }, { 1: 900, 2: null, 3: 100 }] as Record<number, number | null>[]) {
    const m = flowModel([conn(1, 'a', ['P', 'x']), conn(2, 'b', ['P', 'x']), conn(3, 'c', ['Q', 'y'])], speeds, same, none);
    assert.ok(Math.abs(m.paths.reduce((s, p) => s + p.share, 0) - 1) < 1e-9);
    assert.ok(m.paths.every((p) => p.share > 0), 'an idle connection keeps a sliver');
  }
});

test('a rate with an unmeasured connection is unknown, not zero', () => {
  const m = flowModel([conn(1, 'a', ['P', 'x']), conn(2, 'a', ['P', 'x'])], { 1: 10, 2: null }, same, none);
  assert.equal(m.paths[0].rate, null);
  assert.equal(m.paths[0].connections, 2);
});

test('no connections give an empty picture', () => {
  const m = flowModel([], {}, same, none);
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
  const m = flowModel(items, Object.fromEntries(items.map((x, i) => [x.id, 900 - i * 100])), same, none);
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

test('the proxy share waits until both sides have been measured', () => {
  const items = [conn(1, 'a', ['direct']), conn(2, 'b', ['P', 'x'])];
  assert.equal(flowModel(items, { 1: 300, 2: null }, same, none).proxied, null, 'an unmeasured proxy is not 0 %');
  assert.equal(flowModel(items, { 1: 300, 2: 100 }, same, none).proxied, 25);
  assert.equal(flowModel([...items, conn(3, 'c', ['reject'])], { 1: 300, 2: 100 }, same, none).proxied, 25, 'rejected traffic is on neither side');
});

test('a program without a name keeps one row', () => {
  let slots = none;
  for (let i = 0; i < 8; i++) slots = flowModel([conn(1, undefined, ['P', 'x'])], { 1: 10 }, same, slots).slots;
  assert.equal(slots[0].filter((k) => k === '').length, 1);
});

test('Indonesia is not India', () => {
  for (const name of ['印度尼西亚 01', '印尼 02', 'Indonesia-3', '🇮🇩 Jakarta']) assert.equal(regionOf(name)?.iso, 'ID', name);
  for (const name of ['印度 01', 'India-2', '🇮🇳 孟买']) assert.equal(regionOf(name)?.iso, 'IN', name);
});
