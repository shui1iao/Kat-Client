import test from 'node:test';
import assert from 'node:assert/strict';
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { useClient, applyMainWindowHidden } from '../src/client/useClient.ts';

// Real hook, virtual clock and IPC. Record *every* render, not just eventual recovery.
const STATUS = 'status', LIST = 'connections.list';
async function setup(t, lag = 0) {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout', 'setInterval'], now: 1_800_000_000_000 });
  const document = new EventTarget(), window = new EventTarget();
  Object.assign(document, { hidden: false, documentElement: { dataset: {} }, defaultView: window });
  Object.assign(window, { document, HTMLIFrameElement: class {}, setTimeout, clearTimeout, setInterval, clearInterval,
    __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener() {} } });
  Object.assign(globalThis, { document, window, isTauri: true, IS_REACT_ACT_ENVIRONMENT: true });
  const calls = [], frames = [], listeners = new Map();
  const sim = { speed: 42, pid: 1, instance: 'a', intercept: async () => {} };
  window.__TAURI_INTERNALS__ = {
    transformCallback: f => f,
    async invoke(cmd, args = {}) {
      const method = args.method ?? cmd, at = Date.now();
      calls.push(method);
      if (cmd === 'plugin:event|listen') listeners.set(args.event, args.handler);
      if (method === 'hello') return { protocol: 1 };
      if (method === 'document.get') return { text: JSON.stringify({schema_version:1, kernel:{}, client:{mode:'rule'}}) };
      if (method === 'desktop_settings_get') return { preferences: { routing_db_update_days: 0 } };
      if (method === 'network_status') {
        await sim.intercept(method, false);
        return { system_proxy: {enabled:true}, tun: {}, service: {} };
      }
      if (method === STATUS || method === LIST) {
        const full = args.params?.closed_limit > 1;
        const sampled = at - lag;
        const reply = method === STATUS ? {
          runtime: { state: 'running', pid: sim.pid, uptime_ms: 60000 },
          traffic: { rate_sample: sim.speed == null ? null : { from: sampled - 2000, at: sampled, down: sim.speed, up: 1 } },
        } : {
          sampled_at: at, connection_instance: sim.instance,
          active: [{ id: 1, member_ids: [1], network: 'udp', chain: [sim.exit ?? 'direct'], up: at, down: 10 }], closed: full ? [{ id: at }] : [],
        };
        await sim.intercept(method, full);
        return reply;
      }
      return {};
    },
  };
  const root = createRoot(Object.assign(new EventTarget(), {
    nodeType: 1, ownerDocument: document, tagName: 'DIV', namespaceURI: 'http://www.w3.org/1999/xhtml',
  }));
  function Viewer({ page }) {
    sim.client = useClient(page === 'connections', page === 'overview');
    const c = sim.client;
    frames.push({ rate: c.status?.traffic.down_rate, active: c.status?.connections.active, error: c.connectionError });
    return null;
  }
  t.after(async () => {
    await act(async () => root.unmount());
    for (const key of ['window', 'document', 'isTauri', 'IS_REACT_ACT_ENVIRONMENT']) delete globalThis[key];
  });
  sim.go = page => act(async () => root.render(createElement(Viewer, { page })));
  sim.tick = ms => act(async () => { t.mock.timers.tick(ms); });
  sim.count = method => calls.filter(x => x === method).length;
  sim.emit = name => act(async () => listeners.get(name)({payload:null}));
  sim.hidden = value => act(async () => applyMainWindowHidden(value));
  sim.noGaps = () => assert.deepEqual(frames.filter(f => f.rate == null || f.active !== 1 || f.error), []);
  sim.blocked = async () => {
    await assert.rejects(sim.client.closeConnections({ connection_instance: 'a', ids: [1] }), /CORE_NOT_READY/);
    assert.equal(sim.count('connections.close'), 0);
  };
  await sim.go('overview');
  for (let i = 0; i < 4; i++) await sim.tick(1000);
  assert.equal(sim.client.status.traffic.down_rate, 42);
  assert.equal(sim.client.status.connections.active, 1);
  frames.length = calls.length = 0;
  return sim;
}

test('opening closed history between prefetch and publication cannot discard active snapshots', async t => {
  const s = await setup(t);
  s.intercept = async (method, full) => { if (full) await new Promise(r => setTimeout(r, 500)); };
  for (let i = 0; i < 12; i++) {
    // The previous iteration finished 200 ms after its publication beat.
    await s.tick(i === 0 ? 1000 : 800); await s.tick(700);
    await s.go('connections'); await s.tick(300); await s.tick(50); await s.go('overview');
    await s.tick(150);
    assert(!s.client.closedReady);
    assert.equal(Date.now() - s.client.connectionSnapshot.sampled_at, 1200);
  }
  s.noGaps();
});

test('an older visit can update active data but cannot satisfy a new visit’s closed tab', async t => {
  const s = await setup(t), replies = [];
  s.intercept = async (_, full) => { if (full) await new Promise(r => replies.push(r)); };
  await s.go('connections'); await s.go('nodes'); await s.tick(50);
  const since = Date.now();
  await s.go('connections');
  await act(async () => replies.shift()());
  assert(!s.client.closedReady);
  await act(async () => replies.shift()());
  assert(s.client.closedReady);
  assert.equal(s.client.connectionSnapshot.closed[0].id, since);
  s.noGaps();
});

for (const lane of [LIST, STATUS]) {
  test(`${lane}: one busy response keeps the paint read-only, then uses exactly one retry`, async t => {
    const s = await setup(t), retry = Promise.withResolvers();
    await s.go('nodes');
    s.intercept = async method => {
      if (method !== lane) return;
      if (s.count(lane) === 1) throw { code: 'CORE_BUSY' };
      await retry.promise;
    };
    await s.tick(1000); await s.go('overview');
    assert.equal(s.count(lane), 2);
    await s.blocked();
    assert(s.client.checkingConnections);
    await act(async () => retry.resolve());
    assert(!s.client.checkingConnections);
    s.noGaps();
  });
  test(`${lane}: repeated timeouts cannot renew the wake deadline`, async t => {
    const s = await setup(t);
    await act(async () => applyMainWindowHidden(true));
    await s.tick(8000);
    s.intercept = async method => { if (method === lane) throw Error('CORE_TIMEOUT'); };
    await act(async () => applyMainWindowHidden(false));
    for (let i = 0; i < 5; i++) await s.tick(1000);
    await s.tick(999); s.noGaps(); await s.blocked();
    await s.tick(1);
    assert(lane === LIST ? s.client.connectionError : s.client.coreUnreachable);
    assert(s.count(lane) <= 9);
    await s.blocked();
  });
}

test('a missing sample neither blanks a fresh rate nor renews it; the first real zero recovers immediately', async t => {
  const s = await setup(t);
  await s.go('rules');
  const at = s.client.status.traffic.rate_sample.at;
  s.speed = null;
  await s.tick(1000); await s.tick(1000); await s.go('overview');
  s.noGaps(); assert.equal(s.client.status.traffic.rate_sample.at, at);
  for (let i = 0; i < 4; i++) await s.tick(1000);
  assert.equal(s.client.status.traffic.down_rate, null);
  assert(s.client.rateStale);
  s.speed = 0;
  await s.tick(1000);
  assert.equal(s.client.status.traffic.down_rate, 0);
  assert(!s.client.rateStale);
});

test('a new process without a measurement cannot inherit the old process rate', async t => {
  const s = await setup(t);
  s.speed = null; s.pid++; s.instance = 'b';
  await s.tick(1000);
  assert.equal(s.client.status.traffic.down_rate, null);
  assert.equal(s.client.connectionSnapshot.connection_instance, 'b');
  await s.blocked();
});

test('a valid staged reply survives a later busy response without restoring permission to close', async t => {
  const s = await setup(t), replies = [];
  s.intercept = method => { if (method === LIST) {
    const reply = Promise.withResolvers(); replies.push(reply); return reply.promise;
  }};
  for (let i = 0; i < 5; i++) await s.tick(1000);
  await s.tick(800);
  assert.equal(replies.length, 2);
  await act(async () => replies[0].resolve());
  await act(async () => replies[1].reject({ code: 'CORE_BUSY' }));
  await s.tick(200);
  s.noGaps(); await s.blocked();
  assert.equal(Date.now() - s.client.connectionSnapshot.sampled_at, 5000);
  await act(async () => replies[2].resolve());
  assert(!s.client.checkingConnections);
});

test('late status from another process cannot update the rate behind a newer failed poll', async t => {
  const s = await setup(t), first = Promise.withResolvers(), retry = Promise.withResolvers();
  s.pid = 2; s.speed = 77;
  s.intercept = method => {
    if (method !== STATUS) return;
    if (s.count(STATUS) === 1) return first.promise;
    if (s.count(STATUS) === 2) throw Error('CORE_TIMEOUT');
    return retry.promise;
  };
  for (let i = 0; i < 3; i++) await s.tick(1000);
  await act(async () => first.resolve());
  await s.tick(1000);
  assert.equal(s.client.status.runtime.pid, 1);
  assert.equal(s.client.status.traffic.down_rate, 42);
  await s.blocked();
  await act(async () => retry.resolve());
  assert.equal(s.client.status.runtime.pid, 2);
  assert.equal(s.client.status.traffic.down_rate, 77);
});

for (const lane of [STATUS, 'network_status']) {
  test(`${lane}: event refresh keeps the prior reading and locks changes until the retry`, async t => {
    const s = await setup(t), retry = Promise.withResolvers();
    await s.go('nodes');
    s.intercept = method => {
      if (method !== lane) return;
      if (s.count(lane) === 1) throw Error('CORE_TIMEOUT');
      return retry.promise;
    };
    await s.emit('network-changed'); await s.go('overview');
    assert.equal(s.count(lane), 2);
    assert(s.client.checkingNetwork && s.client.network.system_proxy.enabled && !s.client.networkStale);
    if (lane === STATUS) await s.blocked();
    await act(async () => retry.resolve());
    assert(!s.client.checkingNetwork && !s.client.coreUnreachable);
    s.noGaps();
  });
  test(`${lane}: hidden heartbeat retries a timeout without losing the last visible paint`, async t => {
    const s = await setup(t);
    s.intercept = method => { if (method === lane && s.count(lane) === 1) throw {code: 'CORE_BUSY'}; };
    await s.hidden(true);
    for (let i = 0; i < 10; i++) await s.tick(1000);
    assert.equal(s.count(lane), 2);
    assert.equal(s.count(LIST), 0);
    await s.hidden(false);
    assert(s.client.network.system_proxy.enabled && !s.client.networkStale);
    s.noGaps();
  });
}
for (const lane of [STATUS, LIST, 'network_status']) {
  test(`${lane}: repeated minimization does not conceal a continuous failure or revive obsolete data`, async t => {
    const s = await setup(t);
    s.intercept = method => { if (method === lane) throw Error('CORE_TIMEOUT'); };
    for (let i = 0; i < 5; i++) {
      for (let j = 0; j < 3; j++) await s.tick(1000);
      await s.hidden(true); await s.tick(100); await s.hidden(false);
      if (i >= 1) {
        if (lane === LIST) {
          assert(s.client.connectionError); assert.equal(s.client.status.connections.active, null);
        } else if (lane === STATUS) assert(s.client.coreUnreachable);
        else assert(s.client.networkStale && s.client.network === null);
        if (lane !== 'network_status') await s.blocked();
      }
    }
    s.intercept = () => {};
    for (let i = 0; i < 3; i++) await s.tick(1000);
    assert(!s.client.coreUnreachable && !s.client.networkStale && !s.client.connectionError);
    assert.equal(s.client.status.connections.active, 1);
  });
}

test('a failed network read-back retries the read but never repeats the write', async t => {
  const s = await setup(t);
  s.intercept = method => { if (method === 'network_status' && s.count(method) === 1) throw Error('CORE_TIMEOUT'); };
  await act(async () => { assert(await s.client.intercept('proxy', false)); });
  assert.equal(s.count('system_proxy_set'), 1);
  assert.equal(s.count('network_status'), 2);
});

for (const lane of [STATUS, 'network_status']) {
  test(`${lane}: a tray heartbeat 10 ms short of expiry survives until the foreground read`, async t => {
    const s = await setup(t), gate = Promise.withResolvers();
    await s.hidden(true);
    for (let i = 0; i < 14; i++) await s.tick(1000);
    await s.tick(990);
    assert.equal(s.count(lane), 1);
    s.intercept = key => key === lane ? gate.promise : undefined;
    await s.hidden(false); await s.tick(1010);
    assert(!s.client.coreUnreachable && !s.client.networkStale && s.client.network);
    if (lane === STATUS) await s.blocked();
    await act(async () => gate.resolve());
    s.noGaps();
  });
}

test('a second suspend without a visibility edge cannot publish an obsolete deadline first', async t => {
  const s = await setup(t);
  await s.hidden(true); await s.tick(8000); await s.hidden(false);
  for (let i = 0; i < 5; i++) await s.tick(1000);
  await s.tick(500);
  const nativeNow = Date.now;
  Date.now = () => nativeNow() + 7200000;
  try {
    await s.tick(500);
    assert(!s.client.networkStale && !s.client.coreUnreachable);
    s.noGaps();
  } finally { Date.now = nativeNow; }
});

test('an accepted native event supplies the next beat when both regular polls are delayed', async t => {
  const s = await setup(t, 1500), gate = Promise.withResolvers();
  s.intercept = method => method === STATUS && s.count(STATUS) <= 2 ? gate.promise : undefined;
  await s.go('nodes');
  for (let i = 0; i < 3; i++) await s.tick(1000);
  await s.tick(150); await s.go('overview'); await s.tick(100);
  s.speed = 84; await s.emit('network-changed'); await s.tick(750);
  assert.equal(s.client.status.traffic.down_rate, 84);
  await act(async () => gate.resolve()); await s.tick(50);
  assert.equal(s.client.status.traffic.down_rate, 84);
  s.noGaps();
});

test('an observed UDP A → B → A before publication invalidates only that interval', async t => {
  const s = await setup(t);
  assert.equal(s.client.connectionSpeeds[1], 1000);
  s.exit = 'proxy'; await s.tick(1000); await s.tick(200);
  s.exit = 'direct'; await s.go('connections'); await s.tick(100); await s.go('overview');
  await s.tick(700);
  assert(s.client.connectionSpeeds[1] == null);
  await s.tick(1000); await s.tick(1000);
  assert.equal(s.client.connectionSpeeds[1], 1000);
});

for (const lane of [STATUS, LIST, 'network_status']) {
  test(`${lane}: pre-suspend IPC delivered before all overdue timers fences the old generation`, async t => {
    const s = await setup(t), old = Promise.withResolvers(), fresh = Promise.withResolvers();
    s.intercept = method => method === lane ? (s.count(method) === 1 ? old.promise : fresh.promise) : undefined;
    await s.tick(1000);
    const nativeNow = Date.now;
    Date.now = () => nativeNow() + 7200000;
    try {
      await act(async () => old.resolve());
      assert.equal(s.count(lane), 2);
      assert(!s.client.coreUnreachable && !s.client.networkStale && s.client.network);
      s.noGaps();
      await act(async () => fresh.resolve());
      s.noGaps();
    } finally { Date.now = nativeNow; }
  });
}

test('short hide ends 10 ms before expiry; the next beat waits for slow status and list', async t => {
  const s = await setup(t), gate = Promise.withResolvers();
  await s.hidden(true);
  for (let i = 0; i < 4; i++) await s.tick(1000);
  await s.tick(990);
  s.intercept = key => key === STATUS || key === LIST ? gate.promise : undefined;
  await s.hidden(false); await s.tick(1010); await s.blocked();
  s.noGaps(); await act(async () => gate.resolve()); s.noGaps();
});

test('a late intermediate UDP path only invalidates the delta, not the newer list', async t => {
  const s = await setup(t), late = Promise.withResolvers();
  s.intercept = (method, full) => method === LIST && !full ? late.promise : undefined;
  s.exit = 'proxy'; await s.tick(1000); await s.tick(200);
  s.exit = 'direct'; await s.go('connections'); await s.tick(100);
  await act(async () => late.resolve()); await s.go('overview'); await s.tick(700);
  assert.deepEqual(s.client.connectionSnapshot.active[0].chain, ['direct']);
  assert(s.client.connectionSpeeds[1] == null);
  await s.tick(1000); await s.tick(1000);
  assert.equal(s.client.connectionSpeeds[1], 1000);
});
