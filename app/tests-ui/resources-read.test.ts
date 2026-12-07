import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeResourceRead } from '../src/client/normalize.ts';
import { ruleValueParts } from '../src/lib/ruleSetValue.ts';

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

// Check the rendered text as well as its visual roles: emphasis must be lossless.
function parts(type: string, value: string, query = '') {
  const result = ruleValueParts(type, value, query.toLowerCase());
  assert.equal(result.map(p => p.text).join(''), value);
  return result;
}

test('host emphasis preserves spelling, markers and absolute names; uncertain suffixes stay whole', () => {
  for (const value of ['example.co.uk', 'EXAMPLE.CO.UK', 'deep.example.co.uk', 'www.例子.中国']) {
    assert.deepEqual(parts('DOMAIN', value), [{ tone: 'plain', text: value }]);
  }
  for (const [value, pre, main] of [
    ['*.a.Example.COM.', '*.a.', 'Example.COM'], ['+.www.例子.org.', '+.www.', '例子.org'],
    ['.a.XN--FSQU00A.net.', '.a.', 'XN--FSQU00A.net'], ['*.EXAMPLE.CO.UK.', '*.', 'EXAMPLE.CO.UK'],
  ]) {
    assert.deepEqual(parts('DOMAIN-WILDCARD', value), [{ tone: 'dim', text: pre }, { tone: 'plain', text: main }, { tone: 'dim', text: '.' }]);
  }
  for (const type of ['DOMAIN-KEYWORD', 'DOMAIN-REGEX', 'PROCESS-NAME', 'RULE', 'JSON']) {
    assert.deepEqual(parts(type, 'www.foo.com'), [{ tone: 'plain', text: 'www.foo.com' }]);
  }
  for (const value of ['ab*cd.example.com', 'a..example.com', '   abc.net  ']) {
    assert.deepEqual(parts('DOMAIN', value), [{ tone: 'plain', text: value }]);
  }
});

test('CIDR address emphasis includes IPv6 and retains options verbatim', () => {
  for (const [type, address, suffix] of [
    ['IP-CIDR', '192.0.2.0', '/24,no-resolve'], ['IP-CIDR6', '2001:DB8::', '/48'],
    ['SRC-IP-CIDR', '::ffff:192.0.2.0', '/120,no-resolve'], ['SRC-IP', '::', '/0'],
  ]) {
    assert.deepEqual(parts(type, address + suffix), [{ tone: 'plain', text: address }, { tone: 'dim', text: suffix }]);
  }
  for (const value of ['203.0.113.0/33', '2001:DB8::/129', 'file/path', '::/23extra', '999.0.0.0/8']) {
    assert.deepEqual(parts('IP-CIDR', value), [{ tone: 'plain', text: value }]);
  }
});

test('literal highlights can cross emphasis boundaries and map Unicode expansions back to source', () => {
  for (const [type, value, query, marked] of [
    ['DOMAIN', '*.WWW.Example.COM.', 'w.ex', 'W.Ex'], ['DOMAIN', '*.WWW.Example.COM.', 'com.', 'COM.'],
    ['IP-CIDR6', '2001:DB8::/48,no-resolve', '8::/48', '8::/48'],
    ['PROCESS-NAME', '😀İApp.exe', 'APP', 'App'], ['PROCESS-NAME', '😀İApp.exe', '\u0307a', 'İA'],
    ['JSON', 'ΟΣ.😀', 'ος.😀', 'ΟΣ.😀'],
  ]) {
    assert.deepEqual(parts(type, value, query).filter(p => p.tone === 'match').map(p => p.text), [marked]);
  }
});

test('long arbitrary text and segmented hosts share a single 16-mark budget per value', () => {
  for (const [type, value] of [['DOMAIN', 'a'.repeat(21) + '.' + 'a'.repeat(30) + '.org'], ['DOMAIN', 'a.'.repeat(100000)], ['JSON', 'a'.repeat(200000)]]) {
    const result = parts(type, value, 'a');
    assert.equal(result.filter(p => p.tone === 'match').length, 16);
    assert.ok(result.length <= 35);
  }
});
