import assert from 'node:assert/strict';
import test from 'node:test';
import {resolveGroupPath} from '../src/client/groupDisplay.ts';
import {shouldHideMember} from '../src/client/nodeFilter.ts';
import {normalizeStatus} from '../src/client/normalize.ts';
import {policyMemberProbe, probeInterruption, scopedMemberProbe} from '../src/client/policyProbe.ts';
import {traySnapshot} from '../src/client/tray.ts';

test('group criteria do not inherit the newest independent node reading', () => {
  const s = normalizeStatus({runtime:{state:'running'}, groups:[{name:'A', type:'url-test', current:'n', members:[
    {name:'n', available:false, probe_error:'PROBE_FAILED', probe_at:'2026-12-01T00:00:01Z'},
  ]}], nodes:[{name:'n', probe_ms:18, probe_at:'2026-12-01T00:00:02Z'}]});
  assert.equal(scopedMemberProbe(s,'A','n')?.probe_error, 'PROBE_FAILED');
  assert.equal(policyMemberProbe(s,'A','n')?.probe_ms, 18);
  assert.equal(shouldHideMember({name:'n',available:false}), true);
  assert.equal(shouldHideMember({name:'n',available:null,probeError:'PROBE_FAILED'}), false);
  assert.equal(shouldHideMember({name:'n',available:true,probeError:'PROBE_FAILED'}), false);
  assert.equal(shouldHideMember({name:'n',available:false,isPinned:true}), false);
  assert.equal(probeInterruption({name:'n',probe_ms:null,error_code:'PROBE_QUEUE_TIMEOUT',error_stage:'queue',at:'2026-12-01T00:00:03Z'}), '本次排队超时');
});

test('an old pin or valid leaf name cannot bridge a missing membership edge', () => {
  const groups = [{name:'A',current:'B',members:[{name:'B'}]}, {name:'B',current:'n',members:[]}];
  assert.equal(resolveGroupPath('A',groups,['n']).node, null);
  assert.equal(resolveGroupPath('A',[groups[0],{...groups[1],members:[{name:'n'}]}],['n']).node,'n');
  const s = normalizeStatus({runtime:{state:'running'},groups:[groups[0],{...groups[1],fixed:'n',members:null}],nodes:[{name:'n',probe_ms:21}]});
  assert.equal(policyMemberProbe(s,'A','B'),undefined);
  const snap = traySnapshot({schema_version:1,client:{mode:'rule'},kernel:{groups:[{name:'B',type:'smart',fixed:'n',members:['n']}] }},s,null,false,n=>n);
  assert.equal(snap.groups[0].fixed,'n');
  assert.equal(snap.groups[0].current,null);
  assert.deepEqual(snap.groups[0].members,[]);
});
