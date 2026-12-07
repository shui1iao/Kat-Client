import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeResourceRead } from '../src/client/normalize.ts';

test('resource content normalizes null, absent and malformed arrays/scalars', () => {
  for (const raw of [null, undefined, {}, [], { items: null }, { items: {} }]) {
    const r = normalizeResourceRead(raw);
    assert.deepEqual(r.items, []);
    assert.equal(r.total, null);
    assert.equal(r.updated_at, null);
    assert.equal(r.binary, false);
    assert.equal(r.truncated, false);
  }
  const r = normalizeResourceRead({ name: 'AI', format: 'yaml', behavior: 'classical', total: 2, items: [null, 'DOMAIN,claude.ai', 3], updated_at: '2026-12-07T12:00:00Z' });
  assert.equal(r.name, 'AI');
  assert.equal(r.format, 'yaml');
  assert.equal(r.behavior, 'classical');
  assert.equal(r.total, 2);
  assert.deepEqual(r.items, ['DOMAIN,claude.ai']);
  assert.equal(r.updated_at, '2026-12-07T12:00:00Z');
  for (const total of [-1, NaN, Infinity, '5', 1.5]) assert.equal(normalizeResourceRead({ total }).total, null);
});

test('binary resource has a non-null empty array and keeps loaded count', () => {
  const r = normalizeResourceRead({ name: 'MRS', format: 'mrs', binary: true, total: 12748, items: null });
  assert.equal(r.binary, true);
  assert.equal(r.total, 12748);
  assert.deepEqual(r.items, []);
  assert.deepEqual(normalizeResourceRead({ binary: true, items: ['not readable'] }).items, []);
});

test('truncated resource keeps source total and every returned searchable row', () => {
  const r = normalizeResourceRead({ total: 25000, items: ['DOMAIN,first.example'], truncated: true });
  assert.equal(r.total, 25000);
  assert.equal(r.truncated, true);
  assert.deepEqual(r.items, ['DOMAIN,first.example']);
  const full = Array.from({ length: 13000 }, (_, i) => `DOMAIN,domain${i}.example`);
  assert.equal(normalizeResourceRead({ items: full, total: 13000 }).items.length, 13000);
  assert.equal(normalizeResourceRead({ truncated: 'true', binary: 'true' }).truncated, false);
});
