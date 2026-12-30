import test from 'node:test';
import assert from 'node:assert/strict';
import { localChanges, restoreField, restoreGroup } from '../src/client/localChanges.ts';
import { subscriptionRule } from '../src/client/subscription.ts';
import type { DocumentSource } from '../src/client/types.ts';

const original = { name: 'AI', type: 'smart', members: ['a', 'b'], tolerance: '20ms', probe: { url: 'https://x', interval: '5m' } };
const source = (current: object, overlay: object, snapshot: object = {}) => ({
  schema_version: 1, client: { mode: 'rule' }, kernel: { groups: [current] },
  subscriptions: [{ id: 's', name: 's', active: true, interval: 0, updated: 0, overlay, snapshot: { groups: [original], final: 'AI', ...snapshot } }],
}) as unknown as DocumentSource;

test('each changed group field shows the subscription value beside the local one', () => {
  const now = { ...original, type: 'fallback', members: ['b', 'c'], tolerance: undefined, probe: { url: 'https://y', interval: '5m' } };
  const { groups } = localChanges(source(now, { groups: { AI: { type: 'fallback', members_add: ['c'], members_remove: ['a'], tolerance: null, probe: { url: 'https://y' } } } }));
  assert.deepEqual(groups[0].fields.map((f) => [f.key, f.before, f.after]), [
    ['type', 'smart', 'fallback'], ['members', ['a', 'b'], ['b', 'c']], ['tolerance', '20ms', undefined], ['probe.url', 'https://x', 'https://y'],
  ]);
  assert.deepEqual([groups[0].fields[1].added, groups[0].fields[1].removed], [['c'], ['a']]);
});

test('restoring one field leaves the others, and restoring all gives the subscription group', () => {
  const now = { ...original, type: 'fallback', members: ['b'], probe: { url: 'https://y', interval: '5m', timeout: '3s' } };
  const once = restoreField(now, original, 'probe.url');
  assert.deepEqual(once.probe, { url: 'https://x', interval: '5m', timeout: '3s' });
  assert.equal(once.type, 'fallback');
  const all = ['type', 'members', 'probe.url', 'probe.timeout'].reduce((g, k) => restoreField(g, original, k), now as any);
  assert.deepEqual(all, original);
  assert.equal(now.probe.url, 'https://y', 'the edited group itself is untouched');
  assert.equal('damping' in restoreField({ ...original, damping: { confirm_rounds: 3 } }, original, 'damping.confirm_rounds'), false);
});

test('rules tell added, edited, moved, disabled and deleted apart', () => {
  const r = { domain: 'x', outbound: 'AI' };
  const rules = [{ value: r }, { original: r, value: { ...r, outbound: 'direct' } }, { original: r, value: { outbound: 'AI', domain: 'x' } }, { original: r, value: r, disabled: true }, { original: r, deleted: true }];
  assert.deepEqual(localChanges(source(original, { rules })).rules.map((x) => [x.index, x.state]), [[0, 'added'], [1, 'edited'], [2, 'moved'], [3, 'disabled'], [4, 'deleted']]);
});

test('the final route counts only when it differs; without a subscription there is nothing', () => {
  assert.deepEqual(localChanges(source(original, { final: 'direct' })).final, { before: 'AI', after: 'direct' });
  assert.equal(localChanges(source(original, { final: 'AI' })).final, undefined);
  assert.deepEqual(localChanges(null), { groups: [], rules: [] });
  const idle = source(original, { rules: [{ value: {} }] });
  idle.subscriptions![0].active = false;
  assert.deepEqual(localChanges(idle), { groups: [], rules: [] });
});

test('what no longer applies is not shown as a change in effect', () => {
  const r = { domain: 'x', outbound: 'AI' };
  const now = { ...original, type: 'fallback' };
  const overlay = { groups: { AI: { type: 'fallback' } }, final: 'gone', rules: [{ original: r, value: { ...r, outbound: 'gone' } }, { value: r }], invalid: ['group:AI', 'final', 'rule:0'] };
  const found = localChanges(source(now, overlay));
  assert.deepEqual([found.groups, found.final, found.rules.map((x) => x.index)], [[], undefined, [1]]);
});

test('restoring members keeps a choice that is still possible and drops what is not', () => {
  const now = { ...original, members: ['b', 'c'], fixed: 'c', priority: { b: 2, c: 3 } };
  const back = restoreField(now, original, 'members');
  assert.deepEqual([back.members, back.fixed, back.priority], [['a', 'b'], undefined, { b: 2 }]);
  const auto = { name: 'S', type: 'select', members: ['b', 'a'], include_all: true, selected: 'node-from-subscription' };
  assert.equal(restoreField(auto, { ...auto, members: ['a', 'b'] }, 'members').selected, 'node-from-subscription');
  const whole = restoreGroup({ current: { ...now, fixed: 'b' }, original });
  assert.deepEqual(whole, { ...original, fixed: 'b', priority: { b: 2 } }, 'the pin and the weights are not a change to the group');
});

test('a visible rule belongs to the change that produced it, not to one that replaced its text', () => {
  const a = { domain: 'a', outbound: 'AI' }, b = { domain: 'b', outbound: 'AI' }, x = { domain: 'x', outbound: 'AI' };
  const s = source(original, { rules: [{ original: a, value: x }, { original: b, value: a }] }, { rules: [a, b] });
  assert.equal(subscriptionRule(s, a)?.patch, 1);
  assert.equal(subscriptionRule(s, x)?.patch, 0);
});

test('rows are matched to what the core shows, not to hidden or invalid changes', () => {
  const a = { domain: 'a', outbound: 'AI' }, b = { domain: 'b', outbound: 'AI' }, gone = { domain: 'a', outbound: 'gone' };
  const of = (overlay: object, rule: object, rows?: object[], index?: number) => {
    const s = source(original, overlay, { rules: [a, b] });
    if (rows) s.kernel.routing = { rules: rows } as any;
    const hit = subscriptionRule(s, rule, index);
    return hit && [hit.patch, hit.remote];
  };
  // The first change is invalid, so the core shows the remote rule; the second one says the same but is off.
  assert.deepEqual(of({ rules: [{ original: a, value: gone, position: 0 }, { original: b, value: a, disabled: true, position: 1 }], invalid: ['rule:0'] }, a), [-1, 0]);
  // The first rule is off; the visible one is the edit of the second.
  assert.deepEqual(of({ rules: [{ original: a, value: a, disabled: true, position: 0 }, { original: b, value: a, position: 1 }] }, a), [1, 1]);
  // Two visible rows with the same text are told apart by their place.
  const twice = { rules: [{ original: b, value: a, position: 1 }] };
  assert.deepEqual([of(twice, a, [a, a], 0), of(twice, a, [a, a], 1)], [[-1, 0], [0, 1]]);
  assert.equal(of({ rules: [{ original: a, deleted: true, position: 0 }] }, a), undefined);
});

test('a rule switched off and on again is no change', () => {
  const a = { domain: 'a', outbound: 'AI' }, b = { domain: 'b', outbound: 'AI' };
  const s = source(original, { rules: [{ original: b, value: b, position: 1 }, { original: a, value: a, position: 1 }] }, { rules: [a, b] });
  assert.deepEqual(localChanges(s).rules.map((r) => [r.index, r.state]), [[1, 'moved']]);
});
