import test from 'node:test';
import assert from 'node:assert/strict';
import {DocumentSession} from '../src/client/session.ts';
import {selectGroupMember} from '../src/client/tray.ts';
import {pinChoice} from '../src/client/groupSelection.ts';
const raw=JSON.stringify({schema_version:1,client:{mode:'rule'},kernel:{groups:[{name:'A',type:'select',members:['direct','reject'],selected:'direct'},{name:'B',type:'select',members:['direct','reject'],selected:'direct'}]}});
const reply=(text:string)=>({text,path:'test',format:'json' as const});
test('a rapid pin toggle follows the displayed pending choice, not the previous accepted pin', () => {
  const pinB = pinChoice('b', 'a');
  assert.deepEqual(pinB, { member: 'b', unpin: false });
  assert.deepEqual(pinChoice('a', 'a', pinB), { member: 'a', unpin: false });
  const unpinB = pinChoice('b', 'a', pinB);
  assert.deepEqual(unpinB, { member: 'b', unpin: true });
  assert.deepEqual(pinChoice('b', 'b', unpinB), pinB);
});

test('a queued unpin removes only the intended pin, including after a rejected apply', async () => {
  for (const fails of [true, false]) {
    const first = Promise.withResolvers<void>();
    const writes: (string | undefined)[] = [];
    const doc = new DocumentSession({ validate: async () => {}, apply: async text => {
      writes.push(JSON.parse(text).kernel.groups[0].fixed);
      if (writes.length === 1) {
        await first.promise;
        if (fails) throw Error('apply_failed');
      }
      return reply(text);
    } });
    doc.load(reply(JSON.stringify({ schema_version: 1, client: { mode: 'rule' }, kernel: {
      groups: [{ name: 'Auto', type: 'fallback', members: ['a', 'b'], fixed: 'a' }],
    } })));
    const submit = (choice: ReturnType<typeof pinChoice>) => doc.select(d =>
      selectGroupMember(d, 'Auto', choice.member, choice.unpin, ['a', 'b']));
    const pin = pinChoice('b', 'a');
    const pending = submit(pin);
    await Promise.resolve();
    const cancel = submit(pinChoice('b', 'a', pin));
    first.resolve();
    if (fails) await assert.rejects(pending, /apply_failed/);
    else await pending;
    await cancel;
    assert.deepEqual(writes, fails ? ['b'] : ['b', undefined]);
    assert.equal(doc.source?.kernel.groups?.[0].fixed, fails ? 'a' : undefined);
    await submit(pin);
    assert.equal(doc.source?.kernel.groups?.[0].fixed, 'b');
    await submit({ member: '', unpin: true }); // native tray: explicit automatic mode
    assert.equal(doc.source?.kernel.groups?.[0].fixed, undefined);
  }
});

test('selection does not validate or enter global saving and queues against accepted source',async()=>{
 let release!:()=>void,calls=0;const blocked=new Promise<void>(r=>release=r);
 const doc=new DocumentSession({validate:async()=>{throw Error('must not validate')},apply:async text=>{calls++;if(calls===1)await blocked;return reply(text)}});doc.load(reply(raw));
 const a=doc.select(d=>selectGroupMember(d,'A','reject',false,[]));const b=doc.select(d=>selectGroupMember(d,'B','reject',false,[]));
 await Promise.resolve();assert.equal(doc.saving,false);assert.equal(calls,1);release();await Promise.all([a,b]);
 assert.equal(doc.source!.kernel.groups![0].selected,'reject');assert.equal(doc.source!.kernel.groups![1].selected,'reject');assert.equal(doc.saving,false);assert.equal(doc.dirty,false);
});
test('failed selection retains accepted source, later selection can succeed',async()=>{
 let fail=true;const doc=new DocumentSession({validate:async()=>{},apply:async text=>{if(fail)throw Error('failure');return reply(text)}});doc.load(reply(raw));
 await assert.rejects(doc.select(d=>selectGroupMember(d,'A','reject',false,[])));assert.equal(doc.source!.kernel.groups![0].selected,'direct');assert.equal(doc.saving,false);fail=false;
 await doc.select(d=>selectGroupMember(d,'B','reject',false,[]));assert.equal(doc.source!.kernel.groups![0].selected,'direct');assert.equal(doc.source!.kernel.groups![1].selected,'reject');
});
test('typing during a selection preserves the raw draft',async()=>{
 let release!:()=>void;const blocked=new Promise<void>(r=>release=r);const doc=new DocumentSession({validate:async()=>{},apply:async text=>{await blocked;return reply(text)}});doc.load(reply(raw));
 const a=doc.select(d=>selectGroupMember(d,'A','reject',false,[]));await Promise.resolve();doc.setDraft(raw+' ');release();await a;
 assert.equal(doc.draft,raw+' ');assert.equal(doc.dirty,true);assert.equal(doc.source!.kernel.groups![0].selected,'reject');
});

test('a save reports its own two documents, without a selection queued before it or a write after it',async()=>{
 let release!:()=>void,calls=0;const blocked=new Promise<void>(r=>release=r);
 const doc=new DocumentSession({validate:async()=>{},apply:async text=>{if(++calls===1)await blocked;return reply(text)}});doc.load(reply(raw));
 const pick=doc.select(d=>selectGroupMember(d,'A','reject',false,[]));
 const change=doc.edit(d=>{d.client.mode='direct';});release();await pick;const commit=await change;
 assert.equal(JSON.parse(commit!.before.text).kernel.groups[0].selected,'reject');
 assert.deepEqual(commit!.after,{text:doc.saved,format:doc.savedFormat});
 await doc.select(d=>selectGroupMember(d,'B','reject',false,[]));
 assert.notEqual(commit!.after.text,doc.saved);
 await doc.idle();
 await doc.save(commit!.before.text,commit!.before.format);
 assert.equal(doc.source!.kernel.groups![0].selected,'reject');
});
