import test from 'node:test';
import assert from 'node:assert/strict';
import { createNetworkChecks, networkChecks, unlockServices, type Check } from '../src/client/diagnostics.ts';
import { normalizeDesktopSettings, normalizeNetworkDiagnostic } from '../src/client/normalize.ts';
import { updatePreferences } from '../src/client/daily.ts';
import type { DesktopSettingsReply, NetworkDiagnosticReply } from '../src/client/types.ts';

const at = '2026-12-30T10:00:00Z';
const exit = (n: number) => ({ at, items: Array.from({ length: n }, (_, i) => ({
  name: `g${i}`, node: `n${i}`, chain: [`g${i}`, `n${i}`], result: 'ok', ip: '192.0.2.1', duration_ms: 1,
})) });

function setup(request: Parameters<typeof createNetworkChecks>[0]) {
  const cache: Partial<Record<Check, NetworkDiagnosticReply | null>> = {};
  const busy: (Check | null)[] = [];
  const checks = createNetworkChecks(request, (k, r) => { cache[k] = r; }, (k) => busy.push(k));
  return { checks, cache, busy };
}

test('opening checks only reads the two caches; both old five-row and new full exit batches keep their actual order', async () => {
  const calls: unknown[] = [];
  const { cache, checks, busy } = setup(async (p) => {
    calls.push(p);
    return p.kind === 'unlock' ? null : exit(5);
  });
  await Promise.all(networkChecks.map(checks.cached));
  assert.deepEqual(calls, [{ kind: 'unlock', run: false }, { kind: 'exit', run: false }]);
  assert.deepEqual(cache, { unlock: null, exit: exit(5) });
  assert.deepEqual(busy, []);
  assert.deepEqual(normalizeNetworkDiagnostic(exit(128)), exit(128));
  assert.deepEqual(normalizeNetworkDiagnostic({ at, items: null }), { at, items: [] });
  assert.deepEqual(normalizeNetworkDiagnostic({ at, items: [null, { name: 'old', node: 'n', chain: null }] }).items,
    [{ name: 'old', node: 'n', chain: [] }]);
});

test('single actions refresh only their own result; old service lists never add a row to the current four', async () => {
  const old = { at, items: [{ name: 'Claude', chain: [] }, { name: 'Gemini', result: 'challenge', chain: [null, 'n'] }] };
  const calls: unknown[] = [];
  const { checks, cache } = setup(async (p) => {
    calls.push(p);
    return p.kind === 'unlock' ? old : exit(2);
  });
  await checks.detect('exit');
  const saved = cache.exit;
  await checks.detect('unlock');
  assert.deepEqual(calls, [{ kind: 'exit', run: true }, { kind: 'unlock', run: true }]);
  assert.equal(cache.exit, saved);
  assert.deepEqual(unlockServices, ['ChatGPT', 'Gemini', 'Google', 'Netflix']);
  assert.deepEqual(cache.unlock, { at, items: [{ name: 'Gemini', result: 'challenge', chain: ['n'] }] });
  assert.equal(old.items[1].chain[0], null);
});

test('all checks run serially under one lock; a remount and duplicate click cannot compete with the running check', async () => {
  const calls: unknown[] = [];
  const first = Promise.withResolvers<unknown>();
  const { cache, checks, busy } = setup(async (p) => {
    calls.push(p);
    return p.kind === 'unlock' ? first.promise : exit(9);
  });
  const round = checks.detect();
  await checks.cached('unlock');
  await checks.detect('exit');
  assert.deepEqual(calls, [{ kind: 'unlock', run: true }]);
  first.resolve({ at, items: [{ name: 'Netflix', result: 'failed', reason: 'timeout', chain: [] }] });
  await round;
  assert.deepEqual(calls, [{ kind: 'unlock', run: true }, { kind: 'exit', run: true }]);
  assert.deepEqual(busy, ['unlock', 'exit', null]);
  assert.equal(cache.unlock?.items[0].result, 'failed');
  assert.equal(cache.exit?.items.length, 9);
});

test('a late cache cannot overwrite success, but survives a failed refresh; invalid active replies do not erase results', async () => {
  for (const fails of [false, true]) {
    const slow = Promise.withResolvers<unknown>();
    const { cache, checks, busy } = setup(async ({ run }) => !run ? slow.promise : fails ? null : exit(7));
    const read = checks.cached('exit');
    if (fails) await assert.rejects(checks.detect('exit'), /网络检测结果/);
    else await checks.detect('exit');
    slow.resolve(exit(5));
    await read;
    assert.deepEqual(cache.exit, exit(fails ? 5 : 7));
    assert.deepEqual(busy, ['exit', null]);
  }
});

test('failure in the second check preserves the first result and the saved exit; retry is admitted', async () => {
  let failure = true;
  const { cache, checks, busy } = setup(async ({ kind, run }) => {
    if (kind === 'unlock') return { at, items: [] };
    if (run && failure) throw Error('diagnostic_cache_failed');
    return exit(run ? 6 : 5);
  });
  await checks.cached('exit');
  await assert.rejects(checks.detect(), /diagnostic_cache_failed/);
  assert.deepEqual(cache.unlock, { at, items: [] });
  assert.deepEqual(cache.exit, exit(5));
  failure = false;
  await checks.detect('exit');
  assert.deepEqual(cache.exit, exit(6));
  assert.deepEqual(busy, ['unlock', 'exit', null, 'exit', null]);
});

test('changing retention only patches that preference; error read-back keeps custom connectivity URLs and the accepted retention', async () => {
  const urls = ['https://example.org/test?q=original'];
  const desktop = normalizeDesktopSettings({ preferences: { log_retention_days: 1, diagnostic_urls: urls } });
  const accepted: (DesktopSettingsReply | null)[] = [];
  await assert.rejects(updatePreferences({
    get: async () => desktop,
    set: async (patch) => { assert.deepEqual(patch, { log_retention_days: 30 }); throw Error('failed'); },
  }, { log_retention_days: 30 }, (r) => accepted.push(r)), /failed/);
  assert.equal(accepted[0]?.preferences.log_retention_days, 1);
  assert.deepEqual(accepted[0]?.preferences.diagnostic_urls, urls);
});
