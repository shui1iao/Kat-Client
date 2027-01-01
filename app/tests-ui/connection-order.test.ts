import assert from 'node:assert/strict';
import test from 'node:test';
import { connectionOrder, pressedIntent, retainedOrder } from '../src/client/connectionOrder.ts';
import { captureCloseTargets, normalizeConnections } from '../src/client/normalize.ts';
import { checkFrozenClosures } from '../src/client/presentation.ts';

const id = (row: { id: number }) => row.id;
const fastest = (a: { rate: number }, b: { rate: number }) => b.rate - a.rate;

test('hover keeps the latest objects, drops ended rows and appends each arrival batch', () => {
  const incoming = [
    { id: 4, rate: 90, duration_ms: 100 }, { id: 3, rate: 70, duration_ms: 1200 },
    { id: 5, rate: 150, duration_ms: 500 }, { id: 1, rate: 0, duration_ms: 2000 },
  ];
  const first = connectionOrder(incoming, [1, 2, 3], id, fastest);
  assert.deepEqual(first.map(id), [1, 3, 5, 4]);
  assert.equal(first[0], incoming[3]);
  assert.equal(first[1], incoming[1]);

  const next = [{ id: 6, rate: 200 }, { id: 4, rate: 120 }, { id: 3, rate: 80 }, { id: 5, rate: 0 }];
  assert.deepEqual(connectionOrder(next, first.map(id), id, fastest).map(id), [3, 5, 4, 6]);
  assert.deepEqual(connectionOrder(next, undefined, id, fastest).map(id), [6, 4, 3, 5]);
  assert.deepEqual(next.map(id), [6, 4, 3, 5]);
});

test('process order survives changing totals, independent of member order', () => {
  const buckets = [{ key: 'new', rate: 99 }, { key: 'b', rate: 45 }, { key: 'a', rate: 0 }];
  const sorted = connectionOrder(buckets, ['a', 'gone', 'b'], b => b.key, fastest);
  assert.deepEqual(sorted, [buckets[2], buckets[1], buckets[0]]);
});

test('a large refresh with no arrivals never invokes the sort comparator', () => {
  const ids = Array.from({ length: 10000 }, (_, i) => i + 1);
  const latest = ids.map(id => ({ id })).reverse();
  const ordered = connectionOrder(latest, ids, id, () => assert.fail('resorted existing rows'));
  assert.deepEqual(ordered.map(id), ids);
});

const snapshot = (...groups: number[][]) => normalizeConnections({
  connection_instance: 'a', active: groups.map(member_ids => ({ id: member_ids[0], member_ids })),
});
const display = (...groups: number[][]) => ({ instance: 'a', scope: 'rate', groups: ['p'], rows: snapshot(...groups).active });

test('pointer, Space and context menu keep the press members and the original filter description', () => {
  const before = snapshot([1, 2]), after = snapshot([1, 2, 3], [4]);
  const original = { target: captureCloseTargets(before, before.active)!, prompt: { matched: true, label: 'p 的 2 个活跃连接' } };
  const current = { target: captureCloseTargets(after, after.active)!, prompt: { matched: false } };
  const element = {} as HTMLElement;
  for (const kind of ['pointer', 'keyboard', 'menu'] as const) {
    const down = { kind, element, intent: original };
    assert.equal(pressedIntent(down, element, kind, current, kind === 'keyboard'), original);
    assert.equal(pressedIntent(down, {} as HTMLElement, kind, current, true), null);
    assert.equal(pressedIntent(down, element, kind, null), null);
    const restarted = { target: { connection_instance: 'b', ids: [1] } };
    assert.equal(pressedIntent(down, element, kind, restarted, true), null);
    assert.equal(pressedIntent(null, element, kind, current), null);
  }
  assert.equal(pressedIntent(null, element, 'keyboard', current, true), current);
  assert.deepEqual(original.target.ids, [1, 2]);
});

test('unique surviving members inherit the slot and expansion, but not the previous close target', () => {
  const prior = display([1, 2, 3], [4], [5]);
  const now = snapshot([6], [5], [2, 3, 7]);
  const moved = new Map<number, number>();
  const held = retainedOrder(prior, 'a', 'rate', now.active, 1, moved);
  assert.deepEqual([...moved], [[1, 2]]);
  assert.deepEqual(held, { ids: [2, 5], groups: ['p'], selected: 2 });
  const rows = connectionOrder(now.active, held.ids, id, (a, b) => b.id - a.id);
  assert.deepEqual(rows.map(id), [2, 5, 6]);
  assert.equal(rows[0], now.active[2]);
  assert.deepEqual(captureCloseTargets(now, [rows[0]])?.ids, [2, 3, 7]);
  assert.deepEqual(retainedOrder(prior, 'b', 'rate', now.active, null), { selected: null });
  assert.deepEqual(retainedOrder(prior, 'a', 'search', now.active, 1), { selected: 1 });
});

test('a split, merge or disjoint replacement is not the expanded aggregate', () => {
  const prior = display([1, 2], [3, 4], [5]);
  for (const now of [snapshot([1], [2], [5]), snapshot([2, 4], [5]), snapshot([6, 7], [5])]) {
    const held = retainedOrder(prior, 'a', 'rate', now.active, 1);
    assert.deepEqual(held.ids, [5]);
    assert.equal(held.selected, null);
  }
});

test('each committed paused scope replaces the last one; hovered resume appends new arrivals', () => {
  let previous = display([1], [2]);
  const commit = (scope: string, rows = previous.rows) => {
    const held = retainedOrder(previous, 'a', scope, rows, null);
    const sorted = connectionOrder(rows, held.ids, id, (a, b) => b.id - a.id);
    previous = { ...previous, rows: sorted, scope };
    return sorted.map(id);
  };
  assert.deepEqual(commit('rate'), [1, 2]);
  assert.deepEqual(commit('traffic'), [2, 1]);
  assert.deepEqual(commit('rate'), [2, 1]);
  assert.deepEqual(commit('rate', snapshot([3], [1], [2]).active), [2, 1, 3]);
});

test('delayed unregister retires only wholly closed frozen groups, without importing live members', () => {
  const frozen = { data: snapshot([1, 2], [3], [4, 5]), pending: [1, 2, 3] };
  const first = checkFrozenClosures(frozen, snapshot([2, 6], [3], [4, 5]));
  assert.equal(first, frozen);
  const partial = checkFrozenClosures(first, snapshot([2, 6], [5]));
  assert.deepEqual(partial.pending, [1, 2]);
  assert.deepEqual(partial.data.active.map(x => x.member_ids), [[1, 2], [4, 5]]);
  assert.equal(checkFrozenClosures(partial, { ...snapshot(), connection_instance: 'b' }), partial);
  const last = checkFrozenClosures(partial, snapshot([6], [7]));
  assert.deepEqual(last.pending, []);
  assert.deepEqual(last.data.active, [frozen.data.active[2]]);
  const mixed = { data: snapshot([2, 6]), pending: [1, 2] };
  assert.equal(checkFrozenClosures(mixed, snapshot([6])), mixed);
});

test('ten thousand changed representatives keep their order without a full sort', () => {
  const groups = Array.from({ length: 10000 }, (_, i) => [i + 1, i + 10001]);
  const prior = display(...groups);
  const latest = snapshot(...groups.map(([, survivor]) => [survivor]).reverse());
  const held = retainedOrder(prior, 'a', 'rate', latest.active, 10000);
  const rows = connectionOrder(latest.active, held.ids, id, () => assert.fail('resorted surviving groups'));
  assert.equal(held.selected, 20000);
  assert.deepEqual(rows.map(id), groups.map(group => group[1]));
});
