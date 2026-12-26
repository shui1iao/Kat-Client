import assert from 'node:assert/strict';
import test from 'node:test';
import {resolveGroupPath} from '../src/client/groupDisplay.ts';
import {cachedIcon, forgetIcon, hydrateIcons, rememberIcon, subscribeIcon} from '../src/client/iconCache.ts';
import {matchingMembers, PolicyIndex} from '../src/client/policyIndex.ts';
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

test('one snapshot keeps the first group, owner edge and node while the tray keeps order and duplicates', () => {
  const s = normalizeStatus({runtime: {state: 'running'}, groups: [
    {name: 'A', current: 'n', members: [{name: 'n', probe_ms: 0}, {name: 'x', probe_error: 'failed'}, {name: 'n', probe_ms: 99}]},
    {name: 'A', current: 'other', members: [{name: 'other', probe_ms: 17}]},
    {name: 'B', current: 'n', members: [{name: 'n', probe_ms: 42.6}]},
  ], nodes: [{name: 'n', probe_ms: 12, probe_at: '2026-12-01T00:00:01Z'}, {name: 'n', probe_ms: 4, probe_at: '2026-12-01T00:00:02Z'}]});
  const index = new PolicyIndex(s.groups, s.nodes);
  assert.equal(scopedMemberProbe(index, 'A', 'n'), s.groups[0].members[0]);
  assert.equal(scopedMemberProbe(index, 'A', 'other'), undefined);
  assert.equal(scopedMemberProbe(index, 'B', 'n'), s.groups[2].members[0]);
  assert.equal(policyMemberProbe(index, 'A', 'n'), s.nodes[0]);
  const doc = {schema_version: 1, client: {mode: 'rule' as const}, kernel: {groups: ['A', 'B'].map(name => ({name, type: 'select'}))}};
  const snap = traySnapshot(doc, s, null, false, n => '#' + n, index);
  assert.deepEqual(snap, traySnapshot(doc, s, null, false, n => '#' + n));
  assert.equal(snap.groups[0].current, 'n');
  assert.deepEqual(snap.groups[0].members, [
    {name: 'n', label: '#n', probe_ms: 0, probe_error: false},
    {name: 'x', label: '#x', probe_error: true},
    {name: 'n', label: '#n', probe_ms: 0, probe_error: false},
  ]);
  assert.equal(snap.groups[1].members[0].probe_ms, 43);
});

test('only confirmed edges reach a nested scoped sample, with cycles and missing children unknown', () => {
  const status = (current: string) => normalizeStatus({runtime: {state: 'running'}, groups: [
    {name: 'A', current: 'B', members: [{name: 'B', probe_ms: 900}, {name: 'gone', protocol: 'smart', probe_ms: 80}]},
    {name: 'B', current, members: [{name: 'A', probe_ms: 700}, {name: 'n', probe_ms: 34}]},
  ], nodes: [{name: 'n', probe_ms: 3, probe_at: '2026-12-01T00:00:01Z'}, {name: 'gone', probe_ms: 8}]});
  const s = status('n');
  const index = new PolicyIndex(s.groups, s.nodes);
  assert.equal(scopedMemberProbe(index, 'A', 'B')?.probe_ms, 34);
  assert.equal(policyMemberProbe(index, 'A', 'B')?.probe_ms, 3);
  assert.equal(policyMemberProbe(index, 'A', 'gone'), undefined);
  const seen = new Set(['B']);
  assert.equal(policyMemberProbe(index, 'A', 'B', seen), undefined);
  assert.deepEqual([...seen], ['B']);
  for (const current of ['A', 'missing']) {
    const next = status(current);
    const fresh = new PolicyIndex(next.groups, next.nodes);
    assert.equal(scopedMemberProbe(fresh, 'A', 'B'), undefined);
    assert.equal(policyMemberProbe(fresh, 'A', 'B'), undefined);
  }
  assert.equal(scopedMemberProbe(index, 'A', 'B')?.probe_ms, 34);
});

test('tray uses configured names only when no runtime group exists, including malformed array replies', () => {
  const doc = {schema_version: 1, client: {mode: 'rule' as const}, kernel: {groups: [{name: 'A', type: 'select', members: ['n']}]}};
  const s = normalizeStatus({runtime: {state: 'running'}, groups: [{name: 'A', current: 'n', members: [{name: 'n'}]}]});
  const empty = {...s, groups: [{...s.groups[0], members: null as any}], nodes: {} as any};
  const snap = traySnapshot(doc, empty, null, false, n => n);
  assert.equal(snap.groups[0].current, null);
  assert.deepEqual(snap.groups[0].members, []);
  const fallback = traySnapshot(doc, {...s, groups: {} as any}, null, false, n => n);
  assert.deepEqual(fallback.groups[0].members, [{name: 'n', label: 'n', probe_error: false}]);
});

test('group type, displayed type and label matches retain all rows, member matches narrow only the rows', () => {
  const group = {name: 'G', type: 'url-test'};
  const names = ['a', 'b'];
  const label = (name: string) => name === 'G' ? 'Europe' : name === 'b' ? 'Paris' : name;
  for (const q of ['url-test', 'url test', 'europe', 'g', '']) assert.equal(matchingMembers(group, names, q, label), names);
  assert.deepEqual(matchingMembers(group, names, 'paris', label), ['b']);
  assert.deepEqual(matchingMembers(group, [], 'url-test', label), []);
  assert.equal(matchingMembers(group, names, 'missing', label), null);
});

test('icon cache evicts idle entries by recency and preserves active listeners until the last unsubscribe', () => {
  const uri = 'data:image/png;base64,AAAA';
  const key = 'dom:active';
  const events: string[] = [];
  hydrateIcons({[key]: uri, 'dom:hot': uri, 'dom:cold': uri});
  const first = subscribeIcon(key, () => events.push('first'));
  const second = subscribeIcon(key, () => events.push('second'));
  try {
    for (let i = 0; i < 1021; i++) rememberIcon('dom:' + i, uri);
    assert.equal(cachedIcon('dom:hot'), uri);
    rememberIcon('dom:1021', uri);
    assert.equal(cachedIcon('dom:cold'), '');
    assert.equal(cachedIcon('dom:hot'), uri);
    assert.equal(cachedIcon(key), uri);
    const large = uri + 'A'.repeat(4 * 1024 * 1024);
    rememberIcon(key, large);
    first();
    assert.equal(cachedIcon(key), large);
    rememberIcon(key, large);
    assert.deepEqual(events, ['first', 'second']);
    second();
    assert.equal(cachedIcon(key), '');
    rememberIcon(key, uri);
    assert.equal(cachedIcon(key), uri);
  } finally {
    first(); second();
    for (const name of [key, 'dom:hot', 'dom:cold']) forgetIcon(name);
    for (let i = 0; i <= 1021; i++) forgetIcon('dom:' + i);
  }
});
