import test from 'node:test';
import assert from 'node:assert/strict';
import { DocumentFieldError, editDocument, formatDocument, parseDocument, readDocument } from '../src/client/document.ts';
import { DocumentSession } from '../src/client/session.ts';
const text = '  {"schema_version":1,"client":{"mode":"rule"},"kernel":{"outbounds":[{"name":"A","type":"socks5","server":"127.0.0.1","port":1234,"extra":9007199254740993}],"providers":[{"name":"provider","type":"file","path":"/loopback"}],"routing":{"rules":[{"and":[{"domain":"test.invalid"}],"action":"direct"}]},"limits": { "connections": 12 }}}\n';
test('mode patch preserves all other text byte for byte', () => {
  assert.equal(editDocument(text, d => { d.client.mode = 'direct'; }), text.replace('"rule"','"direct"'));
});
test('array additions preserve provider, complex rule and large numeric tokens', () => {
  const out = editDocument(text, d => { d.kernel.outbounds!.push({name:'B',type:'socks5',server:'127.0.0.1',port:2345}); });
  assert.ok(out.includes('9007199254740993'));
  assert.ok(out.includes('"limits": { "connections": 12 }'));
  assert.deepEqual(parseDocument(out).kernel.providers, parseDocument(text).kernel.providers);
  assert.deepEqual(parseDocument(out).kernel.routing, parseDocument(text).kernel.routing);
});
test('invalid JSON does not call mutator', () => { let called = false; assert.throws(() => editDocument('{', () => { called = true; })); assert.equal(called,false); });
test('failed save preserves accepted state and draft; cancel restores', async () => {
  const s = new DocumentSession({ validate: async () => ({}), apply: async () => { throw new Error('apply failure'); } });
  s.load({text,path:'kat-client.json'}); const draft=text.replace('"rule"','"direct"'); s.setDraft(draft);
  await assert.rejects(s.save()); assert.equal(s.saved,text); assert.equal(s.draft,draft); assert.equal(s.source!.client.mode,'rule'); assert.equal(s.saving,false);
  await assert.rejects(s.edit(d => {d.client.mode='global';}),/未保存/);
  s.cancel(); assert.equal(s.draft,text);
});
test('illegal draft stays intact and last accepted source survives', async () => {
  let invoked=false;
  const s = new DocumentSession({validate:async()=>{invoked=true;},apply:async()=>({text,path:'kat-client.json'})});
  s.load({text,path:'kat-client.json'});s.setDraft('{');await assert.rejects(s.save());assert.equal(s.draft,'{');assert.equal(s.saved,text);assert.equal(invoked,false);
});
test('successful raw save updates source; draft typed during save is not overwritten', async () => {
  let resolve!: (r:any)=>void;
  const s=new DocumentSession({validate:async()=>({}),apply:()=>new Promise(r=>{resolve=r;})});
  s.load({text,path:'kat-client.json'});const next=text.replace('"rule"','"direct"');s.setDraft(next);
  const saving=s.save();await new Promise(r=>setTimeout(r,0));s.setDraft('{new draft');resolve({text:next,path:'kat-client.json',applied:true});await saving;
  assert.equal(s.source!.client.mode,'direct');assert.equal(s.draft,'{new draft');assert.equal(s.dirty,true);
});

test('format preserves large integer tokens and valid-JSON invalid-schema drafts reject safely',()=>{assert.ok(formatDocument(text).includes('9007199254740993'));for(const invalid of ['{"schema_version":1,"client":{"mode":"rule"},"kernel":{"groups":"bad"}}','{"schema_version":1,"client":{"mode":"rule"},"kernel":{"groups":[null]}}'])assert.throws(()=>parseDocument(invalid));});
test('named array reorder preserves exact unknown numeric tokens with their object',()=>{const src=text.replace('"port":1234,"extra":9007199254740993','"port":1234,"extra":9007199254740993').replace('}],"providers"','},{"name":"B","type":"socks5","server":"127.0.0.1","port":2345,"extra":9007199254740992}],"providers"');const next=editDocument(src,d=>{d.kernel.outbounds!.reverse();});assert.ok(next.indexOf('9007199254740992')<next.indexOf('9007199254740993'));});

test('streaming readDocument enforces 64-depth and duplicate key line numbers including escaped keys', () => {
  assert.doesNotThrow(() => readDocument('{"a":' + '['.repeat(63) + '0' + ']'.repeat(63) + '}'));
  assert.throws(() => readDocument('['.repeat(65) + '0' + ']'.repeat(65)), /配置嵌套超过 64 层/);
  assert.throws(() => readDocument('{\n  "alpha": 1,\n  "beta": 2,\n  "alpha": 3\n}'), /JSON 重复键: alpha \(line 4\)/);
  assert.throws(() => readDocument('{\n  "\\u0061": 1,\n  "a": 2\n}'), /JSON 重复键: a \(line 3\)/);
});

import { extractCoreJSON, formatCoreJSON, parseCoreJSON } from '../src/client/configProjection.ts';
import { errorText, subscriptionFailureText } from '../src/lib/errors.ts';
const reply = (text: string) => ({text,path:'client.json'});
const makeEditor = (base = text) => {
  const s = new DocumentSession({validate: async()=>{}, apply: async t=>reply(t)});
  s.load(reply(base));
  return s;
};
test('invalid projected structures remain editable and never reach validate or apply', async () => {
  let calls = 0;
  const s = new DocumentSession({validate: async () => { calls++; }, apply: async t => { calls++; return reply(t); }});
  s.load(reply(text));
  const badCount = {length: {}};
  const badNumber = {toString: {}, valueOf: false};
  const drafts: {kernel?: object; client?: object}[] = [
    ...[badCount, 'invalid', null, [null], [{name:{}}]].map(rule_sets => ({kernel:{rule_sets}})),
    {kernel:{groups:badCount}}, {kernel:{outbounds:badCount}}, {kernel:{routing:{rules:badCount}}},
    {kernel:{routing:{rules:[{or:[{and:[null]}]}]}}}, {kernel:{routing:{rules:[{outbound:{}}]}}},
    {kernel:{dns:{servers:badCount}}}, {kernel:{dns:{cache_entries:badNumber}}},
    {kernel:{log:{level:{}}}}, ...['http_port','socks_port','mixed_port'].map(key => ({client:{[key]:badNumber}})),
  ];
  for (const patch of drafts) {
    const raw = JSON.stringify({client:{mode:'rule', ...patch.client}, kernel:patch.kernel ?? {}});
    assert.throws(() => parseCoreJSON(raw), e => e instanceof DocumentFieldError && /^(kernel|client)\./.test(e.field));
    s.setCoreDraft(raw);
    await assert.rejects(s.save(), /格式无效/);
    assert.equal(s.coreDraft, raw);
    assert.equal(s.saved, text);
    s.cancel();
    assert.equal(s.coreDraft, null);
  }
  assert.equal(calls, 0);
  s.setCoreDraft(extractCoreJSON(text, 'json').replace('"rule"', '"direct"'));
  await s.save();
  assert.equal(calls, 2);
  assert.match(s.saved!, /9007199254740993/);
});
test('a projected rule set keeps ownership, metadata and unrounded tokens', async () => {
  const resource = '{"name":"ads","path":"ads.txt","format":"domain","extension":9007199254740997}';
  const src = text.replace('"kernel":{', `"subscriptions":[{"id":"one","snapshot":{"rule_sets":[${resource}]}}],"kernel":{"rule_sets":[${resource}],`);
  const s = makeEditor(src), core = extractCoreJSON(src, 'json');
  assert.equal(parseCoreJSON(core).kernel.rule_sets.length, 1);
  assert.doesNotMatch(core, /subscriptions|snapshot/);
  s.setCoreDraft(core.replace('ads.txt','local.txt'));
  await assert.rejects(s.save(), /订阅/);
  s.setCoreDraft(core.replace('"rule"', '"global"'));
  await s.save();
  assert.equal(s.saved!.match(/9007199254740997/g)?.length, 2);
  assert.equal(s.source!.subscriptions![0].snapshot.rule_sets[0].path, 'ads.txt');
});
test('legacy null subscriptions normalize at the document boundary and only there',()=>{
  const legacy=text.replace('"kernel":','"subscriptions":null,"kernel":');
  assert.equal(readDocument(legacy).subscriptions,null);
  assert.deepEqual(parseDocument(legacy).subscriptions,[]);
  for(const value of ['{}','false','[null]']) assert.throws(()=>parseDocument(legacy.replace('null',value)));
});
test('repair invalid imported core without losing hidden fields or rounding number tokens',async()=>{
  const s=makeEditor();
  const imported=text.replace('"rule"','"bad"').replace('"client":','"hidden": { "count": 9007199254740997 }, "client":');
  s.setDraft(imported,'json','chosen.json');
  const core=formatCoreJSON(extractCoreJSON(imported,'json'));
  assert.doesNotMatch(core,/hidden/);assert.match(core,/9007199254740993/);
  s.setCoreDraft(core.replace('"bad"','"direct"').replace('9007199254740993','9007199254740992'));
  await s.save();
  assert.match(s.saved!,/"hidden": \{ "count": 9007199254740997 \}/);
  assert.match(s.saved!,/9007199254740992/);assert.equal(s.source!.client.mode,'direct');
});
test('independent changes merge against the first projection; invalid typing and latest remote nodes survive multiple refreshes',async()=>{
  const base=text.replace('"client":','"subscriptions":[{"id":"one","snapshot":{"outbounds":[{"name":"A"}]}}],"client":');
  const s=makeEditor(base), core=extractCoreJSON(base,'json');
  s.setCoreDraft('{');
  const next=base.replace('127.0.0.1','192.0.2.1');
  await s.save(next,'json',true);assert.equal(s.coreDraft,'{');
  s.setCoreDraft(core.replace('"rule"','"direct"'));
  await s.save(next.replace('192.0.2.1','192.0.2.2').replace('"mode":','"http_port":8888,"mode":'),'json',true);
  await s.save();
  assert.equal(s.source!.kernel.outbounds![0].server,'192.0.2.2');
  assert.equal(s.source!.client.http_port,8888);assert.equal(s.source!.client.mode,'direct');
  s.setCoreDraft(extractCoreJSON(s.saved!,'json').replace('192.0.2.2','127.0.0.1'));
  await assert.rejects(s.save(),/订阅/);
});
test('concurrent changes to one field refuse the write and retain the exact editor text',async()=>{
  const s=makeEditor(), draft=extractCoreJSON(text,'json').replace('"rule"','"direct"');
  s.setCoreDraft(draft);
  await s.save(text.replace('"rule"','"global"'),'json',true);
  await assert.rejects(s.save(),/冲突/);assert.equal(s.coreDraft,draft);assert.equal(s.source!.client.mode,'global');
});
test('typing or undo during save is relative to the submitted projection, not the old document',async()=>{
  for (const later of [null,'{']) {
    const s=makeEditor(), before=extractCoreJSON(text,'json');
    s.setCoreDraft(before.replace('"rule"','"global"'));
    const saving=s.save();s.setCoreDraft(later);await saving;
    assert.equal(s.coreDraft,later??before);assert.equal(s.source!.client.mode,'global');
    if (later===null) { await s.save();assert.equal(s.source!.client.mode,'rule'); }
  }
});
for(const code of ['CORE_ENTRY_NOT_READY','EGRESS_RELOAD_LOST','DOCUMENT_REPLY_INVALID']) {
  test(code+' after apply locks writes until stable reread for edits and queued selections',async()=>{
    for(const select of [true,false]) {
      let accepted=text,calls=0;
      const s=new DocumentSession({validate:async()=>{},apply:async t=>{
        accepted=t;
        if (++calls>1) return reply(t);
        if (code==='DOCUMENT_REPLY_INVALID') return reply('{');
        throw {code};
      }});
      s.load(reply(text));
      const edit=(d:any)=>{d.client.mode='direct'};
      await assert.rejects(select?s.select(edit):s.edit(edit),e=>{
        assert.match(errorText(e),/配置已提交|配置提交后/);
        assert.doesNotMatch(subscriptionFailureText(e),/原配置已保留/);return true;
      });
      assert.equal(s.uncertain,true);await assert.rejects(s.save());assert.equal(calls,1);
      assert.throws(()=>s.reconcileAccepted(reply('{')));assert.equal(s.uncertain,true);
      assert.equal(s.reconcileAccepted(reply(accepted)),true);
      await s.edit(d=>{d.client.http_port=8080;});assert.equal(s.source!.client.mode,'direct');
    }
  });
}
