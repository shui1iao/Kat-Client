import test from 'node:test';
import assert from 'node:assert/strict';
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { useClient } from '../src/client/useClient.ts';
import { duplicateSubscription } from '../src/client/subscription.ts';
import { clearToast, currentToast, toast } from '../src/lib/toast.ts';

// Exercise the real queue, acknowledgement and status paths against memory-only IPC.
async function setup(t) {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout', 'setInterval'], now: 1_800_000_000_000 });
  const document = new EventTarget(), window = new EventTarget();
  Object.assign(document, { hidden: false, documentElement: { dataset: {} }, defaultView: window });
  Object.assign(window, { document, HTMLIFrameElement: class {}, setTimeout, clearTimeout, setInterval, clearInterval,
    __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener() {} } });
  Object.assign(globalThis, { document, window, isTauri: true, IS_REACT_ACT_ENVIRONMENT: true });
  const sim = {
    source: {schema_version: 1, client: {mode: 'rule'}, kernel: {}, subscriptions: ['a','b','c'].map(id => ({
      id, name: id, url: `https://${id}.invalid`, active: id === 'a', interval: 86400, updated: 0,
      auto_update: false, download_mode: 'auto', snapshot: {},
    }))},
    previews: [], canceled: [], applies: 0, beforePreview: async () => {}, confirm: false,
    status: {runtime: {state: 'running', pid: 1}, nodes: [{name: 'old', probe_ms: 17}]},
  };
  window.__TAURI_INTERNALS__ = {
    transformCallback: fn => fn,
    async invoke(cmd, args = {}) {
      const p = args.params;
      switch (args.method ?? cmd) {
        case 'hello': return {protocol: 1};
        case 'desktop_settings_get': return {preferences: {routing_db_update_days: 0}};
        case 'network_status': return {system_proxy: {}, tun: {}, service: {}};
        case 'document.get': return {text: JSON.stringify(sim.source)};
        case 'document.apply': sim.source = JSON.parse(p.text); sim.applies++; return p;
        case 'status': return structuredClone(sim.status);
        case 'probe.all': case 'probe.group': return {id: 'round'};
        case 'subscription.cancel': sim.canceled.push(p.token); return {};
        case 'subscription.preview': case 'subscription.select': {
          const next = structuredClone(sim.source);
          if (args.method === 'subscription.preview') {
            sim.previews.push(p);
            await sim.beforePreview(p);
          }
          const id = p.id ?? sim.previewId;
          const sub = next.subscriptions.find(s => s.id === id);
          if (p.delete_id) next.subscriptions = next.subscriptions.filter(s => s.id !== p.delete_id);
          if (p.download_mode) sub.download_mode = p.download_mode;
          return {kind: 'full', id, token: 'token', text: JSON.stringify(next), format: 'json', needs_confirmation: sim.confirm};
        }
        default: return {};
      }
    },
  };
  const root = createRoot(Object.assign(new EventTarget(), {
    nodeType: 1, ownerDocument: document, tagName: 'DIV', namespaceURI: 'http://www.w3.org/1999/xhtml',
  }));
  function Viewer() { sim.client = useClient(false, false); return null; }
  t.after(async () => {
    await act(async () => root.unmount());
    if (currentToast()) clearToast(currentToast().id);
    for (const key of ['window','document','isTauri','IS_REACT_ACT_ENVIRONMENT']) delete globalThis[key];
  });
  await act(async () => root.render(createElement(Viewer)));
  assert.ok(sim.client.connected);
  return sim;
}

test('update all re-reads later IDs, skips deleted profiles and never replays a stale download mode', async t => {
  const s = await setup(t);
  s.beforePreview = async () => {
    if (s.previews.length !== 1) return;
    await s.client.selectSubscription('b', {edit_only: true, download_mode: 'proxy'});
    await s.client.selectSubscription('c', {delete_id: 'c'});
    throw {code: 'subscription_stale'};
  };
  await act(async () => { await s.client.updateAllSubscriptions(); });
  assert.deepEqual(s.previews, ['a','a','b'].map(id => ({id, full_only: true})));
  assert.deepEqual(s.source.subscriptions.map(x => x.download_mode), ['auto','proxy']);
  assert.deepEqual(s.client.errorQueue, []);
});

test('queued refresh and stale retry follow the current profile; a profile made local while waiting is skipped', async t => {
  const s = await setup(t);
  s.beforePreview = async () => {
    if (s.previews.length !== 1) return;
    s.source.subscriptions[0].download_mode = 'direct';
    s.source.subscriptions[1].download_mode = 'proxy';
    delete s.source.subscriptions[2].url;
    s.client.doc.load({text: JSON.stringify(s.source)});
    throw {code: 'subscription_stale'};
  };
  await act(async () => { await Promise.all(['a','b','c'].map(id => s.client.updateSubscription(id))); });
  assert.deepEqual(s.previews, ['a','a','b'].map(id => ({id, full_only: true})));
  assert.deepEqual(s.source.subscriptions.map(x => x.download_mode), ['direct','proxy','auto']);
  assert.deepEqual(s.client.errorQueue, []);
});

test('duplicate URL rejected before preview, including inactive profiles; explicit edits and approval still work', async t => {
  const s = await setup(t);
  const url = 'https://b.invalid';
  assert.match(duplicateSubscription(s.source, ` ${url} `), /编辑已有订阅/);
  const original = structuredClone(s.source);
  await act(async () => {
    let local;
    const r = await s.client.startSubscription({url, interval: 3600, auto_update: true}, 'new', false, text => { local = text; return true; });
    assert.match(local, /编辑已有订阅/);
    assert.equal(r.error, local);
    assert.deepEqual(s.previews, []);
    assert.equal(s.applies, 0);
    assert.deepEqual(s.source, original);
    s.confirm = true;
    const edit = {id: 'b', url, full_only: true, download_mode: 'direct'};
    const pending = await s.client.startSubscription(edit, 'b');
    assert.ok(pending.confirmation);
    assert.equal(s.applies, 0);
    await s.client.startSubscription(edit, 'b', false, undefined, pending.confirmation);
  });
  assert.equal(s.source.subscriptions[1].download_mode, 'direct');
  assert.equal(s.previews.length, 1);
  assert.equal(s.applies, 1);
  assert.deepEqual(s.client.errorQueue, []);
});

test('a stale add checks the accepted links again before retrying', async t => {
  const s = await setup(t);
  const url = 'https://added.invalid';
  s.beforePreview = async () => {
    s.source.subscriptions[1].url = url;
    s.client.doc.load({text: JSON.stringify(s.source)});
    throw {code: 'subscription_stale'};
  };
  await act(async () => {
    const result = await s.client.startSubscription({url}, 'new');
    assert.match(result.error, /编辑已有订阅/);
  });
  assert.equal(s.previews.length, 1);
  assert.equal(s.applies, 0);
});

test('remote adds match stored URL field names case-insensitively, not token values', async t => {
  const s = await setup(t);
  const url = 'https://b.invalid/path?token=Ab';
  const sub = s.source.subscriptions[1];
  delete sub.url;
  sub.URL = url;
  sub.download_mode = 'proxy';
  assert.match(duplicateSubscription({subscriptions: [{UrL: url}]}, url), /编辑已有订阅/);
  assert.equal(duplicateSubscription(s.source, url.toLowerCase()), undefined);
  await act(async () => {
    s.client.doc.load({text: JSON.stringify(s.source)});
    const r = await s.client.startSubscription({url, download_mode: 'auto'}, 'new');
    assert.match(r.error, /编辑已有订阅/);
  });
  assert.deepEqual(s.previews, []);
  assert.equal(s.applies, 0);
  assert.equal(sub.download_mode, 'proxy');
});

for (const [confirm, retry] of [[false, false], [true, false], [false, true], [true, true]]) {
  test(`remote add cannot take over an existing ID (confirmation: ${confirm}, retry: ${retry})`, async t => {
    const s = await setup(t);
    s.previewId = 'b';
    s.confirm = confirm;
    s.source.subscriptions[1].download_mode = 'proxy';
    s.beforePreview = async () => { if (retry && s.previews.length === 1) throw {code: 'subscription_stale'}; };
    await act(async () => {
      s.client.doc.load({text: JSON.stringify(s.source)});
      const r = await s.client.startSubscription({url: 'https://alias.invalid', download_mode: 'auto'}, 'new');
      assert.match(r.error, /编辑已有订阅/);
      assert.equal(r.confirmation, undefined);
    });
    assert.equal(s.previews.length, retry ? 2 : 1);
    assert.deepEqual(s.canceled, ['token']);
    assert.equal(s.applies, 0);
    assert.equal(s.source.subscriptions[1].download_mode, 'proxy');
    assert.deepEqual(s.client.errorQueue, []);
  });
}

for (const change of ['deleted', 'local']) {
  test(`ID-only refresh skips a ${change} profile on retry without an invalid import error`, async t => {
    const s = await setup(t);
    s.beforePreview = async () => {
      if (s.previews.length > 1) throw {code: 'invalid_params'};
      if (change === 'deleted') s.source.subscriptions.shift();
      else delete s.source.subscriptions[0].url;
      s.client.doc.load({text: JSON.stringify(s.source)});
      if (change === 'local') throw {code: 'subscription_stale'};
    };
    await act(async () => { await s.client.updateSubscription('a'); });
    assert.deepEqual(s.previews, [{id: 'a', full_only: true}]);
    assert.deepEqual(s.canceled, change === 'deleted' ? ['token'] : []);
    assert.equal(s.applies, 0);
    assert.deepEqual(s.client.errorQueue, []);
    assert.equal(s.client.subscriptionNotices.a, undefined);
  });
}

test('parallel group interruptions share only the current note and never revive dismissed or replaced results', async t => {
  const s = await setup(t);
  const outcome = interrupted => ({id: 'round', failed: interrupted + 1, interrupted, interrupted_names: ['old']});
  s.status.probe_group_results = {alpha: outcome(2), beta: outcome(3), gamma: outcome(1)};
  const probe = name => s.client.probe('group', name);
  await act(async () => { await Promise.all([probe('alpha'), probe('beta')]); });
  assert.match(currentToast().text, /alpha/);
  assert.match(currentToast().text, /beta/);
  assert.match(currentToast().text, /5 个成员未更新延迟/);
  s.status.probe_group_results.alpha = {id: 'round', failed: 0};
  await act(async () => { await probe('alpha'); });
  assert.doesNotMatch(currentToast().text, /alpha/);
  assert.match(currentToast().text, /beta.*3 个成员未更新延迟/);
  s.status.probe_group_results.beta = outcome(1);
  await act(async () => { await probe('beta'); });
  assert.match(currentToast().text, /beta.*1 个成员未更新延迟/);
  s.status.probe_group_results.beta = {id: 'round', failed: 0};
  await act(async () => { await probe('beta'); });
  assert.equal(currentToast(), null);
  s.status.probe_group_results.beta = outcome(3);
  await act(async () => { await probe('beta'); });
  clearToast(currentToast().id);
  await act(async () => { await probe('gamma'); });
  assert.match(currentToast().text, /gamma.*1 个成员未更新延迟：old/);
  assert.doesNotMatch(currentToast().text, /alpha|beta/);
  toast.done('已保存');
  await act(async () => { await probe('beta'); });
  assert.match(currentToast().text, /beta.*3 个成员未更新延迟：old/);
  assert.doesNotMatch(currentToast().text, /gamma/);
  assert.deepEqual(s.client.errorQueue, []);
});

test('only matching interrupted batches announce missing readings; target failures and history stay separate', async t => {
  const s = await setup(t);
  const interrupted = {id: 'round', failed: 2, interrupted: 1, interrupted_names: ['old']};
  s.status.probe_round_result = {id: 'round', failed: 1};
  await act(async () => { await s.client.probeAll(); });
  assert.equal(currentToast(), null);
  s.status.probe_group_results = {group: {...interrupted, id: 'another'}};
  await act(async () => { await s.client.probe('group', 'group'); });
  assert.equal(currentToast(), null);
  s.status.probe_round_result = interrupted;
  await act(async () => { await s.client.probeAll(); });
  assert.match(currentToast().text, /1 个节点未更新延迟：old/);
  s.status.probe_group_results = {group: interrupted};
  await act(async () => { await s.client.probe('group', 'group'); });
  assert.match(currentToast().text, /group.*1 个成员未更新延迟：old/);
  assert.deepEqual(s.client.status.nodes, [{name: 'old', probe_ms: 17}]);
  assert.equal(s.client.nodeProbeFeedback('old'), undefined);
  assert.deepEqual(s.client.errorQueue, []);
});
