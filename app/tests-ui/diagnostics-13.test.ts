import test from 'node:test';
import assert from 'node:assert/strict';
import { diagnosticEvents } from '../src/client/daily.ts';
import { readDiagnostics } from '../src/client/diagnostics.ts';
import { normalizeDiagnostics } from '../src/client/normalize.ts';

const warning = { seq: 1, event: 'runtime.observation', level: 'warn', meta: { component: 'core', instance: 9 } };

test('runtime warnings survive all/warn/search; routine observations require debug', () => {
  const reply = normalizeDiagnostics({
    history: { entries: [warning, { ...warning, seq: 2, level: 'debug' }] },
    core_events: [warning, { seq: 3, event: 'reload_ok', level: 'debug' }],
  });
  const ids = (level: string, search = '') => diagnosticEvents(reply, level, search).map(e => e.seq);
  assert.deepEqual(ids('all'), [3, 1]);
  assert.deepEqual(ids('all', '运行状态'), [1]);
  assert.deepEqual(ids('warn'), [1]);
  assert.deepEqual(ids('debug', 'runtime.observation'), [2]);
  assert.deepEqual(ids('info'), []);
});

function client() {
  let busy = false;
  const errors: unknown[] = [];
  const run: Parameters<typeof readDiagnostics>[0]['run'] = async (key, task, onError) => {
    assert.equal(key, 'diagnostics');
    if (busy) return false;
    busy = true;
    try {
      await task();
      return true;
    } catch (e) {
      if (onError) onError(e);
      else errors.push(e);
      return false;
    } finally {
      busy = false;
    }
  };
  return { doc: {}, run, errors };
}

test('events and summary reentries join one in-flight read, not the next visit or another window', async () => {
  const c = client();
  let calls = 0;
  const slow = Promise.withResolvers<unknown>();
  const load = () => { calls++; return slow.promise; };
  const events = readDiagnostics(c, load, true);
  const summary = readDiagnostics({ ...c }, load, true);
  const reopened = readDiagnostics({ ...c }, load, true);
  assert.equal(calls, 1);
  const other = await readDiagnostics(client(), async () => ({ app_version: 'other' }), true);
  assert.equal(other?.data?.app_version, 'other');
  slow.resolve({ app_version: 'first', core_events: [warning] });
  assert.equal((await summary)?.data?.app_version, 'first');
  assert.equal((await reopened)?.data?.core_events[0].level, 'warn');
  assert.strictEqual(await events, await reopened);
  const next = await readDiagnostics(c, async () => ({ app_version: 'fresh' }), true);
  assert.equal(next?.data?.app_version, 'fresh');
});

test('joined failures are inline, not cached; explicit refresh reports globally only once', async () => {
  const c = client();
  const failure = { code: 'PIPE_IO' };
  for (const automatic of [true, false]) {
    const slow = Promise.withResolvers<unknown>();
    const first = readDiagnostics(c, () => slow.promise, automatic);
    const reopened = readDiagnostics({ ...c }, () => slow.promise, true);
    slow.reject(failure);
    const result = await reopened;
    assert.strictEqual(result, await first);
    assert.equal(result?.data, null);
    assert.ok(result?.error);
    assert.deepEqual(c.errors, automatic ? [] : [failure]);
    const retry = await readDiagnostics(c, async () => ({ app_version: 'recovered' }), false);
    assert.equal(retry?.error, '');
    assert.equal(retry?.data?.app_version, 'recovered');
  }
});
