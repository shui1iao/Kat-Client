import test from 'node:test';
import assert from 'node:assert/strict';
import { exitLabels, flowModel, matchesFlow, type FlowPick } from '../src/client/flow.ts';
import { flowRuleDraft, processCounts } from '../src/client/flowRule.ts';
import { captureCloseTargets, normalizeConnections, normalizeStatus } from '../src/client/normalize.ts';
import { orbitPins } from '../src/client/orbit.ts';
import { withConnectionSnapshot } from '../src/client/presentation.ts';
import { diagnosticIcon } from '../src/client/diagnostics.ts';
import { forgetIcon, rememberIcon } from '../src/client/iconCache.ts';
import type { Client } from '../src/client/useClient.ts';

const label = (name: string) => name.startsWith('node-') ? '🇭🇰 同名' : name;
const nodes = new Set(['node-a', 'node-b']);
const snapshot = () => normalizeConnections({
  connection_instance: 'instance', total: 42,
  active: [
    { id: 1, member_ids: [1, 2, 3], process_name: 'a', network: 'tcp', chain: ['group', 'node-a'] },
    { id: 4, member_ids: [4], process_name: 'a', network: 'udp', chain: ['group', 'node-a'] },
    { id: 5, member_ids: [5, 6], process_name: 'b', network: 'tcp', chain: ['group', 'node-b'] },
  ], closed: [],
});

test('active totals, program, region and path count logical members but never multiply row rates', () => {
  const list = snapshot();
  const status = withConnectionSnapshot(normalizeStatus({ runtime: { state: 'running' } }), list);
  const connectionSpeeds = { 1: 10, 4: 23, 5: 1 };
  assert.deepEqual(status.connections, { active: 6, total: 42, tcp: 5, udp: 1, items: list.active });
  assert.deepEqual(processCounts(list.active), [['a', 4], ['b', 2]]);
  const model = flowModel(list.active, connectionSpeeds, [[], [], []], nodes);
  assert.equal(model.connections, 6);
  assert.deepEqual(model.paths.map(p => [p.connections, p.rate]), [[4, 33], [2, 1]]);
  const pins = orbitPins({ status, label, connectionSpeeds } as Client);
  assert.deepEqual(pins.map(p => [p.id, p.connections, p.rate]), [['HK', 6, 34]]);
});

test('same-name exits stay distinct through the filter and capture all and only its member IDs', () => {
  const list = snapshot();
  const model = flowModel(list.active, {}, [[], [], []], nodes);
  const names = exitLabels(model.exits, label);
  assert.deepEqual([...names.values()], ['🇭🇰 同名（node-a）', '🇭🇰 同名（node-b）']);
  const pick: FlowPick = { column: 2, key: 'node-b', label: names.get('node-b')! };
  const rows = list.active.filter(x => matchesFlow(x, pick, label));
  const captured = captureCloseTargets(list, rows)!;
  assert.equal(rows.length, 1);
  assert.deepEqual(captured.ids, [5, 6]);
  assert.equal(captured.ids.length, model.paths.find(p => p.keys[2] === pick.key)?.connections);
  assert.equal(exitLabels(['node-b', 'node-b'], label).get('node-b'), '🇭🇰 同名');
  assert.deepEqual([...exitLabels(['direct', 'alias'], () => 'Direct').values()], ['Direct（direct）', 'Direct（alias）']);
});

test('a qualified node alias cannot collide with built-in direct, in either order', () => {
  for (const keys of [['direct', '内置'], ['内置', 'direct'], ['内置', 'direct', '直连（direct）', '直连（direct 2）']]) {
    const names = exitLabels(keys, k => k === '内置' || k === 'direct' ? '直连' : k);
    assert.equal(names.get('内置'), '直连（内置）');
    assert.equal(new Set(names.values()).size, keys.length);
  }
});

test('legacy and malformed lists retain visible rows, but cannot grant partial disconnects', () => {
  const list = normalizeConnections({ connection_instance: 'old', active: [
    { id: 1, chain: null }, { id: 2, member_ids: [2, -1], chain: ['direct'] },
  ] });
  assert.equal(flowModel(list.active, {}, [[], [], []], nodes).connections, 2);
  assert.equal(captureCloseTargets(list, list.active), null);
});

test('a rejected connection without a current policy does not seed a direct rule', () => {
  const seed = (chain: string[]) => flowRuleDraft({ target: '192.0.2.1:443', chain }, null).value;
  assert.deepEqual(seed(['reject']), { ip_cidr: '192.0.2.1/32', action: 'reject' });
  assert.equal(seed(['removed-group', 'reject']).action, 'reject');
  assert.equal(seed(['direct']).action, 'direct');
});

test('diagnostic group icons only supply cached data or a semantic fallback, never URLs', () => {
  const url = 'https://example.invalid/icon.png';
  const image = 'data:image/png;base64,AAAA';
  assert.equal(diagnosticIcon(url), undefined);
  assert.equal(diagnosticIcon(), undefined);
  assert.equal(diagnosticIcon(image), image);
  rememberIcon(url, image);
  try { assert.equal(diagnosticIcon(url), image); } finally { forgetIcon(url); }
});
