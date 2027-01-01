import test from 'node:test';
import assert from 'node:assert/strict';
import { flowLog, mergeConnectionLogs } from '../src/client/logDetails.ts';
import { normalizeConnections, normalizeConnLogs, normalizeDiagnostics } from '../src/client/normalize.ts';
import { diagnosticEvents } from '../src/client/daily.ts';
import type { ConnLogEntry } from '../src/client/types.ts';

const diagnostic = (seq: number, time: string) => ({ seq, time, event: 'failure', level: 'warn' });

test('diagnostics sort mixed RFC3339Nano precisions and offsets by instant, then descending sequence', () => {
  const reply = normalizeDiagnostics({
    host_events: [
      diagnostic(99, '2026-12-30T00:00:00Z'),
      diagnostic(24, '2026-12-30T00:00:00.12Z'),
      diagnostic(20, '2026-12-30T00:00:00.123000001Z'),
    ],
    core_events: [
      diagnostic(1, '2026-12-30T00:00:00.99Z'),
      diagnostic(2, '2026-12-29T19:00:00.123000002-05:00'),
      diagnostic(3, '2026-12-30T08:00:00.123+08:00'),
      diagnostic(25, '2026-12-30T00:00:00.120000000Z'),
      diagnostic(26, '2026-12-30T08:00:00.1+08:00'),
    ],
  });
  assert.deepEqual(diagnosticEvents(reply, 'all', '').map(e => e.seq), [1, 2, 20, 3, 25, 24, 26, 99]);
});

test('diagnostics keep legacy text and empty times without disturbing chronological order or deduplication', () => {
  const reply = normalizeDiagnostics({ core_events: [
    diagnostic(1, 't1'), diagnostic(3, ''), diagnostic(2, 't2'), diagnostic(4, 't2'),
    diagnostic(5, '2026-02-30T00:00:00Z'), diagnostic(6, '2026-01-01T00:00:00Z'),
    diagnostic(7, '2025-01-01T00:00:00Z'), diagnostic(7, '2026-01-01T00:00:00.001Z'),
  ] });
  assert.deepEqual(diagnosticEvents(reply, 'all', '').map(e => e.seq), [7, 6, 4, 2, 1, 5, 3]);
});

const at = (ms: number) => new Date(Date.UTC(2027, 0, 1) + ms).toISOString();
const fid = (id: number) => `1723426159130141123:${id}`;
const event = (seq: number, id: number, up: number, extra: Partial<ConnLogEntry> = {}): ConnLogEntry => ({
  seq, flow_id: fid(id), network: 'tcp', source: '-', target: 'example.test:443',
  rule: 'final', chain: ['direct'], outcome: 'ok', time: at(up + 1), start: at(0),
  up, down: up * 2, duration_ms: up + 1, ...extra,
});
const end = (seq: number, id: number, up: number) => event(seq, id, up, { ended: true, end: at(up + 1) });
const active = (id: number, up: number, member_ids: number[] = [id]) => ({
  ...event(1, id, up), id, member_ids, inbound: 'tun',
});
const counts = (e: ConnLogEntry) => [e.up, e.down, e.duration_ms];

test('merged closed rows retain either representative ID but must never replace a terminal log', () => {
  const batch = [event(1, 1, 3), event(2, 2, 7), end(3, 1, 100), end(4, 2, 200)];
  const rows = mergeConnectionLogs([], batch);
  assert.equal(rows.length, 1);
  assert.deepEqual(counts(rows[0]), [300, 600, 201]);
  assert.equal(rows[0].ended, true);
  for (const id of [1, 2]) {
    const closed = { ...end(4, id, 300), id, duration_ms: 302 };
    const reply = normalizeConnections({ active: null, closed: [closed] });
    assert.deepEqual(counts(flowLog(rows[0], reply)), [300, 600, 201]);
    // The visible window may start with just the terminal event, or miss it entirely.
    const [one] = mergeConnectionLogs([], [end(4, id, 100)]);
    assert.strictEqual(flowLog(one, reply), one);
    assert.strictEqual(flowLog(one, normalizeConnections({ active: [active(id, 9)] })), one);
    const [open] = mergeConnectionLogs([], [event(1, id, 7)]);
    assert.strictEqual(flowLog(open, reply), open);
  }
});

test('repeated snapshots replace counters; a terminal event settles once despite replays and late starts', () => {
  const before = mergeConnectionLogs([], [event(1, 1, 2), event(2, 1, 8), event(3, 2, 5)]);
  assert.deepEqual(counts(before[0]), [13, 26, 9]);
  const final = { ...end(4, 1, 100), outcome: 'error' as const, code: 'relay_failed', process_name: 'app' };
  const mixed = mergeConnectionLogs(before, [final, final, { ...final, seq: 5 }, event(6, 1, 50)]);
  assert.equal(mixed.length, 1);
  assert.equal(mixed[0].ended, false);
  assert.equal(mixed[0].code, 'relay_failed');
  assert.equal(mixed[0].process_name, 'app');
  assert.deepEqual(counts(mixed[0]), [105, 210, 101]);
  const reply = normalizeConnections({ active: [active(1, 17), active(2, 20)], closed: [end(4, 1, 300)] });
  assert.deepEqual(counts(flowLog(mixed[0], reply)), [120, 240, 101]);
  assert.deepEqual(counts(flowLog(before[0], reply)), [37, 74, 21]);
  assert.deepEqual(counts(mixed[0]), [105, 210, 101]);
  const done = mergeConnectionLogs(mixed, [final, end(7, 2, 200)]);
  assert.equal(done[0].ended, true);
  assert.deepEqual(counts(flowLog(done[0], reply)), [300, 600, 201]);
  assert.deepEqual(counts(mergeConnectionLogs([], [event(1, 1, 4)])[0]), [4, 8, 5]);
});

test('active aggregate replaces all and only its known members once; no foreign or already ended bytes', () => {
  const reply = normalizeConnections({ active: [active(1, 50, [1, 2])], closed: null });
  const one = mergeConnectionLogs([], [event(1, 1, 10)]);
  assert.strictEqual(flowLog(one[0], reply), one[0]);
  const both = mergeConnectionLogs(one, [event(2, 2, 20), end(3, 3, 100)]);
  assert.deepEqual(counts(flowLog(both[0], reply)), [150, 300, 101]);
  const ambiguous = normalizeConnections({ active: [active(1, 50, [1, 1])] });
  assert.strictEqual(flowLog(both[0], ambiguous), both[0]);
  const mixed = mergeConnectionLogs(both, [end(4, 2, 200)]);
  assert.deepEqual(counts(flowLog(mixed[0], reply)), [310, 620, 201]);
  const otherServer = mergeConnectionLogs(one, [event(2, 2, 20, { flow_id: '1723426159130141124:2' })]);
  assert.deepEqual(counts(flowLog(otherServer[0], reply)), [30, 60, 21]);
});

test('null, missing and legacy fields remain unknown; genuine zero and singleton live data survive', () => {
  const old = normalizeConnLogs({ entries: [null, { ...event(1, 1, 1), chain: null, up: null, down: null, duration_ms: null }] });
  const [one] = mergeConnectionLogs([], old.entries);
  assert.strictEqual(flowLog(one, null), one);
  assert.strictEqual(flowLog(one, normalizeConnections({ active: null, closed: null })), one);
  const legacy = normalizeConnections({ active: [{ ...active(1, 0), member_ids: undefined, start: 'original' }] });
  assert.deepEqual(counts(flowLog(one, legacy)), [0, 0, 1]);
  assert.equal(flowLog(one, legacy).start, 'original');
  const unknown = mergeConnectionLogs([], [
    { ...end(1, 1, 5), up: undefined, end: undefined, duration_ms: undefined }, end(2, 2, 7),
  ]);
  assert.deepEqual(counts(unknown[0]), [undefined, 24, undefined]);
  const anonymous = normalizeConnLogs({ entries: [1, 2].map(seq => ({
    ...event(seq, seq, 1), flow_id: null, chain: null, up: null, down: null, duration_ms: null,
  })) });
  assert.deepEqual(counts(mergeConnectionLogs([], anonymous.entries)[0]), [undefined, undefined, undefined]);
});

test('grouping retains LAN, process, outcome, row order and a UDP terminal for every matching target', () => {
  const lan = (id: number, process_name?: string) => event(id, id, 1, { target: `10.20.0.${id}:53`, process_name });
  const rows = mergeConnectionLogs([], [lan(1), lan(2, 'a'), lan(3, 'b'), { ...lan(4, 'a'), outcome: 'rejected' }]);
  assert.deepEqual(rows.map(x => [x.seq, x.process_name, x.outcome, x.up]), [[4, 'a', 'rejected', 1], [3, 'b', 'ok', 1], [1, 'a', 'ok', 2]]);
  assert.equal(rows[2].target, '10.20.0.0/16:53');
  const udp = { ...event(1, 1, 2), network: 'udp' };
  const targets = mergeConnectionLogs([], [udp, { ...udp, seq: 2, target: 'example.test:53' }, { ...end(3, 1, 7), network: 'udp', target: 'udp-association' }]);
  assert.deepEqual(targets.map(x => [x.seq, x.ended, x.up]), [[2, true, 7], [1, true, 7]]);
});

test('an overrun bounds provisional reads without folding evicted bytes into later terminals', () => {
  const opened = Array.from({ length: 2100 }, (_, i) => event(i + 1, i + 1, 3));
  const rows = mergeConnectionLogs([], opened);
  const live = normalizeConnections({ active: [active(1, 900), active(2100, 9)] });
  assert.equal(flowLog(rows[0], live).up, 2000 * 3 + 6);
  const finished = mergeConnectionLogs(rows, opened.map((_, i) => end(2101 + i, i + 1, 10)));
  assert.deepEqual(counts(finished[0]), [21000, 42000, 11]);
  assert.equal(finished[0].ended, true);
});

test('a sustained hot key settles 20,000 flows in 500-event polls without rescanning terminal history', t => {
  let rows: ConnLogEntry[] = [];
  const start = performance.now();
  for (let i = 0; i < 20000; i += 250) {
    const batch: ConnLogEntry[] = [];
    for (let j = i; j < i + 250; j++) batch.push(event(j * 2 + 1, j + 1, 2), end(j * 2 + 2, j + 1, 10));
    rows = mergeConnectionLogs(rows, batch);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].up, (i + 250) * 10);
  }
  const elapsed = performance.now() - start;
  t.diagnostic(`20k flows: ${elapsed.toFixed(1)} ms`);
  assert.ok(elapsed < 10000, 'terminal history must not cause quadratic copying');
  assert.deepEqual(counts(mergeConnectionLogs(rows, [end(2, 1, 10)])[0]), [200000, 400000, 11]);
});

test('terminal spans use earliest start and latest end across offsets, gaps and out-of-order closes', () => {
  const early = '2027-01-01T21:22:30.000000002+08:00';
  const late = '2027-01-01T13:24:30.000000001Z';
  const batch = [
    { ...end(1, 1, 100), start: '2027-01-01T13:24:27Z', end: late },
    { ...end(2, 2, 200), start: early, end: '2027-01-01T13:22:31Z' },
  ];
  const [row] = mergeConnectionLogs([], batch);
  assert.equal(row.start, early);
  assert.equal(row.end, late);
  assert.deepEqual(counts(row), [300, 600, 119999]);
  assert.doesNotThrow(() => JSON.stringify(row));
  const noStart = mergeConnectionLogs([], [batch[0], { ...batch[1], start: '' }]);
  assert.equal(noStart[0].duration_ms, undefined);
});

test('a partly open aggregate has no end; overlapping two-minute members still span two minutes', () => {
  const rows = mergeConnectionLogs([], [event(1, 1, 3), event(2, 2, 7), { ...end(3, 1, 50), end: at(120000) }]);
  assert.equal(rows[0].end, undefined);
  const [done] = mergeConnectionLogs(rows, [{ ...end(4, 2, 70), end: at(120000) }]);
  assert.deepEqual(counts(done), [120, 240, 120000]);
  assert.equal(done.end, at(120000));
});
