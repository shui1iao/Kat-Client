import test from 'node:test';import assert from 'node:assert/strict';
import {editRule, MATCH_FIELDS, NO_RESOLVE_FIELDS, parseRawRule, ruleSearchText, simpleMatch, supportsNoResolve, validateRuleValue} from '../src/client/rules.ts';
import {ruleType} from '../src/client/presentation.ts';
import {editDocument,parseDocument} from '../src/client/document.ts';
test('real rule fields and action/outbound, no mock TYPE',()=>{const old={domain_suffix:'old.invalid',outbound:'G',no_resolve:true};const next=editRule(old,'ip_cidr','127.0.0.0/8','direct',true);assert.deepEqual(next,{no_resolve:true,ip_cidr:'127.0.0.0/8',action:'direct'});assert.equal(simpleMatch({and:[{domain:'test.invalid'}],action:'direct'}),null);assert.throws(()=>editRule({},'PROCESS-NAME','app','direct',false));});
test('MATCH changes only routing.final, complex rules kept in order',()=>{const text=JSON.stringify({schema_version:1,client:{mode:'rule'},kernel:{routing:{rules:[{and:[{domain:'test.invalid'}],outbound:'G'},{geoip:'private',action:'direct'}],final:'G'}}});const next=editDocument(text,d=>{d.kernel.routing!.final='direct';});assert.equal(next,text.replace('"final":"G"','"final":"direct"'));assert.equal(parseDocument(next).kernel.routing!.rules!.length,2);});

test('rule search indexes displayed labels alongside raw names without rewriting values', () => {
  for (const key of MATCH_FIELDS) {
    const rule = {[key]: key === 'ip_cidr' ? '2001:db8::/32' : 'A-B_C', outbound:'Group-1'};
    const index = ruleSearchText(rule, ruleType(rule));
    assert.ok(index.includes(key));
    assert.ok(index.includes(ruleType(rule).toLowerCase()));
    assert.ok(index.includes('group-1'));
    if (key === 'ip_cidr') assert.ok(index.includes('ip-cidr6'));
    else assert.ok(index.includes('a-b_c'));
    assert.ok(!index.includes('no-resolve'));
  }
  const set = {rule_set:'ads', action:'direct', no_resolve:true};
  const index = ruleSearchText(set, ruleType(set));
  for (const term of ['rule_set ads direct no_resolve','rule-set','no-resolve']) assert.ok(index.includes(term));
  const nested = {not:{domain_suffix:'X.invalid'},action:'reject'};
  const complex = ruleSearchText(nested, ruleType(nested));
  assert.ok(complex.includes('complex') && complex.includes('domain_suffix') && complex.includes('x.invalid'));
});

test('raw rule input cannot submit a blank or placeholder; valid advanced rules remain raw', () => {
  for (const raw of ['', ' ', 'null', '[]', '{}', '{"action":"direct"}', '{"domain_suffix":"", "action":"direct"}',
      '{"domain":"a.invalid"}', '{"domain":"a.invalid","outbound":{}}', '{"and":[null],"action":"direct"}']) {
    assert.throws(() => parseRawRule(raw));
  }
  assert.throws(() => editRule({},'domain_suffix','','direct',false));
  for (const r of [{domain:'a.invalid',action:'reject'}, {and:[{network:'tcp'}, {not:{domain:'b.invalid'}}], outbound:'Proxy'}]) {
    assert.deepEqual(parseRawRule(JSON.stringify(r)), r);
  }
});

test('supportsNoResolve and editRule only allow no_resolve on supported rule types', () => {
  for (const f of ['ip_cidr', 'ip_suffix', 'ip_asn', 'geoip', 'rule_set']) {
    assert.equal(NO_RESOLVE_FIELDS.has(f), true);
    assert.equal(supportsNoResolve(f), true);
    const r = editRule({}, f, f === 'geoip' ? 'cn' : f === 'rule_set' ? 'ads' : f === 'ip_asn' ? '13335' : f === 'ip_suffix' ? '0.0.0.1/8' : '1.1.1.0/24', 'direct', true);
    assert.equal(r.no_resolve, true);
  }
  for (const f of ['domain_suffix', 'domain', 'domain_keyword', 'dst_port', 'process_name', 'src_ip_cidr', 'src_geoip', 'src_ip_asn', 'geosite']) {
    assert.equal(supportsNoResolve(f), false);
    const r = editRule({ ip_cidr: '1.1.1.0/24', no_resolve: true, action: 'direct' }, f, 'example.com', 'direct', true);
    assert.equal('no_resolve' in r, false);
  }
});

test('validateRuleValue catches malformed inputs and missing routing databases', () => {
  const emptySource: any = { schema_version: 1, client: { mode: 'rule' }, kernel: { routing: { rule_sets: [{ name: 'cn' }] } } };
  const fullSource: any = {
    schema_version: 1,
    client: { mode: 'rule' },
    kernel: {
      geoip: { path: 'geoip.dat' },
      geosite: { path: 'geosite.dat' },
      asn: { path: 'asn.mmdb' },
      rule_sets: [{ name: 'cn' }],
      routing: { rules: [] },
    },
  };
  // A Mihomo subscription carries its own rule sets and GeoIP database in the snapshot.
  const subscriptionSource: any = {
    schema_version: 1,
    client: { mode: 'rule' },
    kernel: { routing: { rules: [] } },
    subscriptions: [{ id: 's', name: 'Fly', interval: 0, updated: 0, snapshot: { rule_sets: [{ name: 'LAN' }], geoip: { path: 'country.mmdb' } } }],
  };
  assert.equal(validateRuleValue('rule_set', 'LAN', subscriptionSource), '');
  assert.equal(validateRuleValue('geoip', 'CN', subscriptionSource), '');
  assert.match(validateRuleValue('rule_set', 'Missing', subscriptionSource), /未找到该名称的规则集/);
  subscriptionSource.subscriptions[0].active = false;
  assert.match(validateRuleValue('rule_set', 'LAN', subscriptionSource), /未找到该名称的规则集/);
  assert.match(validateRuleValue('geoip', 'CN', subscriptionSource), /GeoIP 数据库/);

  assert.equal(validateRuleValue('domain_suffix', '   '), '请填写匹配内容');

  // ip_cidr / src_ip_cidr
  assert.equal(validateRuleValue('ip_cidr', '192.168.0.0/16'), '');
  assert.equal(validateRuleValue('src_ip_cidr', '2001:db8::/32'), '');
  assert.match(validateRuleValue('ip_cidr', '192.168.0.1'), /CIDR/);
  assert.match(validateRuleValue('ip_cidr', '192.168.0.1/33'), /CIDR/);
  assert.match(validateRuleValue('ip_cidr', '[2001:db8::]/32'), /CIDR/);

  // ip_suffix
  assert.equal(validateRuleValue('ip_suffix', '0.0.0.1/8'), '');
  assert.equal(validateRuleValue('ip_suffix', '::1/16'), '');
  assert.match(validateRuleValue('ip_suffix', '.1'), /ADDRESS\/BITS/);
  assert.match(validateRuleValue('ip_suffix', '0.0.0.1/0'), /ADDRESS\/BITS/);

  // ip_asn / src_ip_asn
  assert.equal(validateRuleValue('ip_asn', '13335', fullSource), '');
  assert.equal(validateRuleValue('src_ip_asn', 'AS13335', fullSource), '');
  assert.match(validateRuleValue('ip_asn', '0', fullSource), /ASN/);
  assert.match(validateRuleValue('ip_asn', 'ASabc', fullSource), /ASN/);
  assert.match(validateRuleValue('ip_asn', '13335', emptySource), /ASN 数据库/);

  // geoip / src_geoip
  assert.equal(validateRuleValue('geoip', 'private', emptySource), '');
  assert.equal(validateRuleValue('geoip', 'CN', fullSource), '');
  assert.match(validateRuleValue('geoip', 'CN', emptySource), /GeoIP 数据库/);
  assert.match(validateRuleValue('src_geoip', 'china', fullSource), /两位国家代码/);

  // geosite
  assert.equal(validateRuleValue('geosite', 'google', fullSource), '');
  assert.match(validateRuleValue('geosite', 'google', emptySource), /GeoSite 数据库/);

  // ports
  assert.equal(validateRuleValue('dst_port', '443'), '');
  assert.equal(validateRuleValue('src_port', '80,443,8000-9000'), '');
  assert.equal(validateRuleValue('in_port', '7890-7891'), '');
  assert.match(validateRuleValue('dst_port', '0'), /1–65535/);
  assert.match(validateRuleValue('dst_port', '65536'), /1–65535/);
  assert.match(validateRuleValue('dst_port', '9000-8000'), /1–65535/);
  assert.match(validateRuleValue('dst_port', '80, 443'), /1–65535/);

  // network / protocol / in_type / process_name / domain / rule_set
  assert.equal(validateRuleValue('network', 'TCP'), '');
  assert.match(validateRuleValue('network', 'icmp'), /tcp 或 udp/);
  assert.equal(validateRuleValue('protocol', 'quic'), '');
  assert.match(validateRuleValue('protocol', 'ftp'), /tls、http 或 quic/);
  assert.equal(validateRuleValue('in_type', 'socks5'), '');
  assert.match(validateRuleValue('in_type', 'vmess'), /shadowsocks/);
  assert.equal(validateRuleValue('process_name', 'chrome.exe'), '');
  assert.match(validateRuleValue('process_name', 'C:\\Program Files\\chrome.exe'), /文件名/);
  assert.match(validateRuleValue('process_name', '/usr/bin/curl'), /文件名/);
  assert.equal(validateRuleValue('domain', 'www.example.com'), '');
  assert.match(validateRuleValue('domain_suffix', 'https://example.com'), /不含协议头/);
  assert.match(validateRuleValue('domain', 'example.com/path'), /不含协议头/);
  assert.equal(validateRuleValue('rule_set', 'cn', emptySource), '');
  assert.match(validateRuleValue('rule_set', 'missing', emptySource), /规则集/);
});

test('validateRuleValue supports Clash slash/spaced port lists and rejects rule_set when none defined', () => {
  assert.equal(validateRuleValue('dst_port', '80/443'), '');
  assert.equal(validateRuleValue('dst_port', '80/443,8000-9000'), '');
  assert.match(validateRuleValue('rule_set', 'ads', { schema_version: 1, client: {} as any, kernel: {} }), /规则集/);
});
