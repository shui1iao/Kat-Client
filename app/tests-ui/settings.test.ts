import test from 'node:test';
import assert from 'node:assert/strict';
import { parseDocument, editDocument } from '../src/client/document.ts';
import { DocumentSession } from '../src/client/session.ts';
import { detachedSaveError, formDraft, formErrorText } from '../src/lib/formDraft.ts';
import { errorText } from '../src/lib/errors.ts';
import { extractCoreJSON, formatCoreJSON } from '../src/client/configProjection.ts';
import { networkDraft, networkPorts, patchNetwork, updatePreferences } from '../src/client/daily.ts';
import { probeDraft, patchProbe, displaySorted, probeTime, desktopExtras, validateBypass, durationMS } from '../src/client/settings.ts';
const text=' {"schema_version":1,"client":{"mode":"rule","http_port":17890,"probe_url":"http://127.0.0.1/probe","future":9007199254740993},"kernel":{"dns":{"server":"system","cache_entries":0},"groups":[{"name":"g","type":"smart","members":["B","A"],"fixed":"B","priority":{"A":0.8},"use":["p"],"probe":{"url":"http://127.0.0.1/background","timeout":"4s"}}],"providers":[{"name":"p","type":"http","url":"http://127.0.0.1/sub","headers":{"X-Fixture":"test-only-secret"},"timeout":"90s","via":"direct","path":"/loopback/cache","unknown":9007199254740993}]}}\n';
test('omitted manual probe defaults stay omitted; only touched target patches exact source',()=>{const v=probeDraft(parseDocument(text));assert.equal(v.probe_timeout,'');assert.equal(v.probe_round_timeout,'');assert.equal(v.probe_concurrency,'');assert.equal(editDocument(text,d=>patchProbe(d,v,new Set())),text);v.probe_timeout='100ms';const next=editDocument(text,d=>patchProbe(d,v,new Set(['probe_timeout'])));const d=parseDocument(next);assert.equal(d.client.probe_timeout,'100ms');assert.equal(d.client.probe_round_timeout,undefined);assert.equal(d.client.probe_concurrency,undefined);assert.ok(next.includes('9007199254740993'));assert.deepEqual(d.kernel,parseDocument(text).kernel);});
test('manual probe ranges, effective default round relationship and compound Duration syntax',()=>{
 for(const [timeout,round,concurrency] of [['100ms','100ms','1'],['60s','300s','4'],['+1s','1m0.5s','2']]){const d=parseDocument(text),v={...probeDraft(d),probe_timeout:timeout,probe_round_timeout:round,probe_concurrency:concurrency};patchProbe(d,v,new Set(['probe_timeout','probe_round_timeout','probe_concurrency']));assert.equal(d.client.probe_concurrency,Number(concurrency));}
 for(const [timeout,round,concurrency] of [['99ms','10s','4'],['60.001s','300s','4'],['5s','99ms','4'],['5s','301s','4'],['6s','5s','4'],['5s','10s','0'],['5s','10s','101'],['5s','10s','1.5'],['Infinity','10s','4'],['NaN','10s','4']]){const d=parseDocument(text);assert.throws(()=>patchProbe(d,{...probeDraft(d),probe_timeout:timeout,probe_round_timeout:round,probe_concurrency:concurrency},new Set(['probe_timeout','probe_round_timeout','probe_concurrency'])));}
 const d=parseDocument(text),v=probeDraft(d);v.probe_timeout='60s';assert.throws(()=>patchProbe(d,v,new Set(['probe_timeout'])),/不得小于/);assert.ok(Number.isNaN(durationMS(null)));assert.ok(Number.isNaN(durationMS(5000)));
});
test('explicit clear removes only manual optional fields and never rewrites legacy DNS or group auto probe',()=>{const raw=text.replace('"http_port":17890','"http_port":17890,"probe_timeout":"2s","probe_round_timeout":"3s","probe_concurrency":2');const d=parseDocument(raw),v=probeDraft(d);v.probe_timeout='';v.probe_round_timeout='';v.probe_concurrency='';const next=editDocument(raw,o=>patchProbe(o,v,new Set(['probe_timeout','probe_round_timeout','probe_concurrency'])));assert.deepEqual(parseDocument(next),parseDocument(text));assert.ok(next.includes(text.slice(text.indexOf('"kernel"'))));const n=networkDraft(d);n.http_port='18080';const network=editDocument(raw,o=>patchNetwork(o,n,new Set(['http_port'])));assert.equal(parseDocument(network).client.probe_timeout,'2s');assert.equal(parseDocument(network).kernel.dns.server,'system');});
test('manual invalid raw draft and failed apply remain intact',async()=>{const s=new DocumentSession({validate:async()=>({}),apply:async()=>{throw Error('native failure');}});s.load({text,path:'kat.json'});s.setDraft('{bad');await assert.rejects(s.edit(d=>patchProbe(d,probeDraft(d),new Set())),/未保存草稿/);assert.equal(s.draft,'{bad');s.cancel();const v=probeDraft(s.source!);v.probe_concurrency='2';await assert.rejects(s.edit(d=>patchProbe(d,v,new Set(['probe_concurrency']))),/native failure/);assert.equal(s.saved,text);assert.equal(s.source!.client.probe_concurrency,undefined);});
test('display sort latency is stable, failures/unknown last, weighted only in display with unchanged source/fixed',()=>{const d=parseDocument(text),before=JSON.stringify(d),list=[{name:'B',ms:80,w:1},{name:'A',ms:65,w:0.8},{name:'tie',ms:52,w:1},{name:'failed',ms:null,w:1},{name:'bad',ms:NaN,w:1}];assert.deepEqual(displaySorted(list,'config',x=>x.name,x=>x.ms),list);assert.deepEqual(displaySorted(list,'latency',x=>x.name,x=>x.ms===null?null:x.ms*x.w).map(x=>x.name),['A','tie','B','failed','bad']);assert.deepEqual(displaySorted(list,'name',x=>x.name,x=>x.ms).map(x=>x.name),['A','B','bad','failed','tie']);assert.equal(JSON.stringify(d),before);assert.equal(d.kernel.groups![0].fixed,'B');assert.deepEqual(list.map(x=>x.name),['B','A','tie','failed','bad']);});
test('probe time displays only actual valid status times, unknown never becomes now',()=>{for(const at of [undefined,null,'','invalid','0'])assert.equal(probeTime(at),'—');assert.notEqual(probeTime('2026-10-28T02:00:01Z'),'—');assert.equal(probeTime('2026-10-28T02:00:01Z'),probeTime('2026-10-28T02:00:01Z'));});
test('unrelated manual settings edit preserves opaque legacy request fields byte-for-byte',()=>{const next=editDocument(text,d=>{d.client.probe_timeout='2s';});assert.ok(next.includes(text.slice(text.indexOf('"kernel"'))));assert.equal(parseDocument(next).kernel.providers![0].timeout,'90s');});
test('removed provider editor helpers are not a client creation surface',async()=>{const m=await import('../src/client/settings.ts');for(const key of ['providerType','headersMap','validateProviderHTTP'])assert.equal(Object.hasOwn(m,key),false);});
test('legacy host missing extra prefs displays false/show/inherit/empty; bypass exact limits and empty custom',()=>{assert.deepEqual(desktopExtras({launch_at_login:false,start_hidden:false,close_action:'tray'}),{remember_window:false,tray_click:'show',proxy_bypass_mode:'inherit',proxy_bypass:''});validateBypass('');validateBypass('<local>;*.example.invalid;127.*');validateBypass('x'.repeat(32768));assert.throws(()=>validateBypass('x'.repeat(32769)));for(const v of ['x\r','x\n','x\x00','x\t'])assert.throws(()=>validateBypass(v));});
test('new preferences failure readback accepts actual values and sends exact patch only',async()=>{const actual={preferences:{launch_at_login:false,start_hidden:false,close_action:'tray' as const,remember_window:false},autostart:{enabled:false,state:'off' as const}};let accepted:any,received:any;await assert.rejects(updatePreferences({get:async()=>actual,set:async p=>{received=p;throw Error('host failure');}},{remember_window:true},r=>{accepted=r;}));assert.deepEqual(received,{remember_window:true});assert.equal(accepted.preferences.remember_window,false);});

import { normalizeDesktopSettings } from '../src/client/normalize.ts';
import { handleTrayAction } from '../src/client/tray.ts';
test('routing database cycle survives host readback including disabled', () => {
  const read = (v: unknown) => normalizeDesktopSettings({preferences:{routing_db_update_days:v}}).preferences.routing_db_update_days;
  for (const days of [0,1,3,7,14,30]) assert.equal(read(days), days);
  for (const invalid of [undefined, null, -1, 5, '0', true]) assert.equal(read(invalid), undefined);
});

test('tray keeps document edits safe without blocking independent network controls', async () => {
  const calls: string[] = [];
  const api = {
    blocked: () => false, editing: () => true,
    mode: async () => { calls.push('mode'); return true; },
    select: async () => { calls.push('select'); return true; },
    network: async () => { calls.push('network'); return true; },
    show: async () => { calls.push('show'); }, error: () => { calls.push('error'); },
  };
  await handleTrayAction({kind:'mode', mode:'direct'}, api);
  await handleTrayAction({kind:'member',group:'g', member:'a', unpin:false}, api);
  await handleTrayAction({kind:'system_proxy',enabled:false}, api);
  assert.deepEqual(calls, ['error','show','error','show','network']);
});

test('settings remount overlays dirty fields only; reverting, saving and resetting clear independent entries', async () => {
  const d = new DocumentSession({ validate: async () => ({}), apply: async text => ({ text }) });
  d.load({ text });
  const accepted = networkDraft(d.source!);
  const ports = () => formDraft<typeof accepted>(d.formDrafts, 'ports');
  const probe = formDraft<{ parallel: string }>(d.formDrafts, 'probe');
  const first = ports();
  first.set(accepted, 'ipv6', !accepted.ipv6);
  first.set(accepted, 'ipv6', accepted.ipv6);
  first.set(accepted, 'servers', [...accepted.servers]);
  assert.equal(d.hasFormDrafts, false);
  first.set(accepted, 'http_port', '8088');
  probe.set({ parallel: '' }, 'parallel', '3');
  assert.equal(d.dirty, false);
  assert.equal(d.hasFormDrafts, true);
  await d.edit(o => { o.client.socks_port = 8091; });
  const next = networkDraft(d.source!);
  assert.equal(ports().read(next).http_port, '8088');
  assert.equal(ports().read(next).socks_port, '8091');
  await ports().save(next, async (value, keys) => {
    assert.deepEqual([...keys], ['http_port']);
    await d.edit(o => patchNetwork(o, value, keys));
    return true;
  });
  assert.equal(d.source!.client.http_port, 8088);
  assert.equal(d.source!.client.socks_port, 8091);
  assert.deepEqual([...d.formDrafts.keys()], ['probe']);
  probe.reset();
  assert.equal(d.hasFormDrafts, false);
});

test('port feedback and save use the same range, syntax and current port conflicts', () => {
  const d = parseDocument(text);
  d.client.socks_port = 7891;
  const v = networkDraft(d);
  for (const raw of ['', '0', '-1', '65536', '2e3', '0x80', '1.5', '7891']) {
    const draft = { ...v, http_port: raw };
    const changed = new Set(['http_port'] as const);
    const result = networkPorts(d.client, draft, changed);
    assert.ok(result.errors.http_port);
    assert.throws(() => patchNetwork(d, draft, changed), { message: result.firstError });
    assert.equal(d.client.http_port, 17890);
  }
  const draft = { ...v, http_port: '1', socks_port: '65535', mixed_port: '0' };
  patchNetwork(d, draft, new Set(['http_port', 'socks_port', 'mixed_port']));
  assert.deepEqual([d.client.http_port, d.client.socks_port, d.client.mixed_port], [1, 65535, undefined]);
  // A different form changed SOCKS5 since the draft was read.
  assert.throws(() => patchNetwork(d, { ...v, mixed_port: '65535' }, new Set(['mixed_port'])), /SOCKS5/);
});

test('system DNS defaults cannot acknowledge edits made under custom DNS while that form was away', async () => {
  const cache = new Map<string, unknown>();
  const custom = networkDraft(parseDocument(text.replace('"server":"system"', '"servers":["1.1.1.1"],"respect_rules":true')));
  const system = networkDraft(parseDocument(text));
  const dns = () => formDraft<typeof system>(cache, 'dns');
  const first = dns();
  first.set(custom, 'servers', []);
  first.set(custom, 'respect_rules', false);
  first.set(custom, 'cache_entries', '100');
  const restored = dns();
  const inactive = ['servers', 'respect_rules'] as const;
  restored.reconcile({ ...system, cache_entries:'100' }, inactive);
  assert.deepEqual([...restored.snapshot().keys()], ['servers', 'respect_rules']);
  restored.set(system, 'dns_mode', 'custom');
  await assert.rejects(restored.save(system, async (value, changed) => {
    patchNetwork(parseDocument(text), value, changed);
    return true;
  }, inactive), /请填写 DNS 服务器/);
  assert.deepEqual([...restored.snapshot().keys()], ['servers', 'respect_rules', 'dns_mode']);
  restored.set(system, 'servers', ['9.9.9.9']);
  const d = parseDocument(text);
  await restored.save(system, async (value, changed) => {
    patchNetwork(d, value, changed);
    return true;
  }, inactive);
  assert.deepEqual(d.kernel.dns?.servers, ['9.9.9.9']);
  assert.equal(cache.size, 0);
});

test('legacy DNS migration is a configuration draft, independent of DNS settings and scoped to the editor input', async () => {
  const legacy = text.replace('"dns":{', '"dns":{"hosts":{},');
  const doc = new DocumentSession({ validate: async () => ({}), apply: async text => ({ text }) });
  doc.load({ text: legacy });
  const settings = formDraft<{ cache: string }>(doc.formDrafts, 'dns');
  settings.set({ cache: '0' }, 'cache', '88');
  const servers = ' 1.1.1.1\n8.8.8.8\n';
  const revision = doc.revision;
  doc.setDNSMigration('custom', servers);
  assert.ok(doc.revision > revision);
  assert.equal(doc.dirty, true);
  assert.equal(doc.saved, legacy);
  assert.deepEqual(doc.dnsMigration, { choice: 'custom', servers });
  doc.cancel();
  assert.equal(doc.dnsMigration, null);
  assert.equal(doc.dirty, false);
  assert.equal(settings.read({ cache: '0' }).cache, '88');
  doc.setDNSMigration('system', '');
  doc.setDraft(legacy, 'json', 'another.json');
  assert.equal(doc.dnsMigration, null);
  doc.setDNSMigration('custom', servers);
  const core = extractCoreJSON(legacy, 'json');
  const changedPort = core.replace('17890', '18900');
  doc.setCoreDraft(changedPort);
  assert.deepEqual(doc.dnsMigration, { choice: 'custom', servers });
  doc.setCoreDraft('{');
  assert.equal(doc.dnsMigration, null, 'do not expose an unverified decision');
  const logged = extractCoreJSON(editDocument(legacy, d => { d.kernel.log = { level: 'warn' }; }), 'json');
  doc.setCoreDraft(logged);
  assert.deepEqual(doc.dnsMigration, { choice: 'custom', servers });
  doc.setCoreDraft(JSON.stringify(JSON.parse(logged)));
  doc.setCoreDraft(formatCoreJSON(doc.coreDraft!));
  assert.deepEqual(doc.dnsMigration, { choice: 'custom', servers });
  doc.setCoreDraft(null);
  assert.deepEqual(doc.dnsMigration, { choice: 'custom', servers });
  doc.setCoreDraft(core.replace('"hosts": {}', '"hosts": {"a.invalid":"127.0.0.1"}'));
  assert.equal(doc.dnsMigration, null);
  doc.setCoreDraft(core);
  assert.equal(doc.dnsMigration, null, 'a replaced DNS does not resurrect its choice');
  doc.setDNSMigration('system', '');
  doc.setCoreDraft(core.replace('"client": {', '"client": {"tun_dns":{"remote":"system"},'));
  assert.equal(doc.dnsMigration, null);
  doc.cancel();
  doc.setDraft(text);
  await doc.save();
  assert.equal(doc.dirty, false);
  assert.equal(doc.dnsMigration, null);
});

test('DNS binding compares numeric tokens exactly, independently of object key ordering', () => {
  const doc = new DocumentSession({ validate: async () => ({}), apply: async text => ({ text }) });
  doc.load({ text });
  const core = '{"client":{},"kernel":{"dns":{"hosts":{},"future":9007199254740993}}}';
  doc.setCoreDraft(core);
  doc.setDNSMigration('system', '');
  doc.setCoreDraft('{"client":{},"kernel":{"dns":{"future":9007199254740993,"hosts":{}}}}');
  assert.deepEqual(doc.dnsMigration, { choice: 'system', servers: '' });
  doc.setCoreDraft(core.replace('9007199254740993', '9007199254740992'));
  assert.equal(doc.dnsMigration, null);
});

for (const code of ['CORE_MUTATION_UNCERTAIN', 'DOCUMENT_REPLY_INVALID', 'CORE_ENTRY_NOT_READY', 'EGRESS_RELOAD_LOST']) {
  test(code + ': accept ends transient wait but preserves post-commit warning', async () => {
    let accepted = text;
    const doc = new DocumentSession({ validate: async () => ({}), apply: async t => {
      accepted = t;
      if (code === 'DOCUMENT_REPLY_INVALID') return { text: '{' };
      throw { code };
    } });
    doc.load({ text });
    const receipt = await doc.edit(d => { d.client.http_port = 18900; }).then(() => assert.fail(), e => e);
    const notice = errorText(receipt);
    assert.equal(doc.uncertain, true);
    assert.match(formErrorText(notice, doc.uncertain), /重新读取|重新核对|尚未确认/);
    assert.equal(doc.reconcileAccepted({ text: accepted }), true);
    assert.equal(doc.source!.client.http_port, 18900);
    const resolved = formErrorText(notice, doc.uncertain);
    if (code === 'CORE_ENTRY_NOT_READY' || code === 'EGRESS_RELOAD_LOST') {
      assert.match(resolved, /配置已提交/);
      assert.match(resolved, new RegExp(code));
      assert.equal(detachedSaveError(receipt), resolved);
    } else assert.equal(resolved, '');
    assert.match(detachedSaveError(receipt), new RegExp(code));
    assert.doesNotMatch(resolved + detachedSaveError(receipt), /重新读取|重新核对|尚未确认/);
    assert.equal(formErrorText(errorText({code:'save_failed'}), false), errorText({code:'save_failed'}));
  });
}

test('a late receipt after remount clears only submitted fields that were not edited again', async () => {
  const cache = new Map<string, unknown>();
  const saved = { http: '7890', socks: '7891', lan: false };
  const first = formDraft<typeof saved>(cache, 'ports');
  first.set(saved, 'http', '8088');
  first.set(saved, 'lan', true);
  let release!: (ok: boolean) => void;
  const done = first.save(saved, () => new Promise(resolve => { release = resolve; }));
  const again = formDraft<typeof saved>(cache, 'ports');
  again.set(saved, 'http', '7890'); // editing back while pending is not a reset
  again.set(saved, 'socks', '8811');
  again.reconcile(saved);
  assert.equal(await again.save(saved, async () => assert.fail('duplicate save')), false);
  let updates = 0;
  const off = again.subscribe(() => updates++);
  release(true);
  assert.equal(await done, true);
  off();
  assert.equal(updates, 1);
  const actual = { http: '8088', socks: '7891', lan: true };
  assert.deepEqual(again.read(actual), { http: '7890', socks: '8811', lan: true });
  assert.deepEqual([...again.snapshot().keys()], ['http', 'socks']);
  again.reconcile({ ...actual, http: '7890', socks: '8811' });
  assert.equal(cache.size, 0);
});

test('failed preferences and thrown validation preserve local input but use fresh untouched fields on retry', async () => {
  const cache = new Map<string, unknown>();
  const saved = { mode_rule: 'Ctrl+Q', mode_global: '' };
  const keys = formDraft<typeof saved>(cache, 'hotkeys');
  keys.set(saved, 'mode_rule', 'Ctrl+S');
  assert.equal(await keys.save(saved, async () => false), false);
  const retry = formDraft<typeof saved>(cache, 'hotkeys');
  const refreshed = { ...saved, mode_global: 'Ctrl+G' };
  await assert.rejects(retry.save(refreshed, async () => { throw Error('invalid'); }), /invalid/);
  assert.equal(await retry.save(refreshed, async (value, changed) => {
    assert.deepEqual(value, { mode_rule: 'Ctrl+S', mode_global: 'Ctrl+G' });
    assert.deepEqual([...changed], ['mode_rule']);
    return true;
  }), true);
  assert.equal(cache.size, 0);
});
