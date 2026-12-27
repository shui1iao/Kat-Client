import test from 'node:test';import assert from 'node:assert/strict';
import {flowRuleDraft,flowRuleValues,processCounts} from '../src/client/flowRule.ts';
import {handleTrayAction,selectGroupMember,traySnapshot,tunControl,tunPhase} from '../src/client/tray.ts';

test('TUN intent keeps the OFF command without claiming active takeover', () => {
  for (const [state,phase] of [['waiting_network','waiting_network'],['recovering','recovering'],['egress_bind_unsafe','error'],['prepared','starting'],['off','recovering']]) {
    const tun = {state,enabled:false,intent:true};
    assert.equal(tunPhase(tun), phase);
    assert.equal(tunControl(tun).on,true);
    const snap=traySnapshot(null,null,{system_proxy:{enabled:false,state:'off'},tun,service:{installed:true,running:true,state:'running'}},false,x=>x);
    assert.equal(snap.tun_phase,phase);
    assert.equal(snap.tun,true);
  }
  assert.equal(tunPhase({state:'on',enabled:true,intent:true}),undefined);
  assert.equal(tunPhase({state:'off',enabled:false,intent:false}),undefined);
});
import {DocumentSession} from '../src/client/session.ts';
import {subscriptionFailureText,errorText} from '../src/lib/errors.ts';
const d:any={schema_version:1,client:{mode:'rule'},kernel:{groups:[{name:'Final',type:'select',members:['a','b'],selected:'a'},{name:'Auto',type:'smart',members:['a','b'],fixed:'a'}],outbounds:[{name:'a',type:'direct'},{name:'b',type:'direct'}],routing:{rules:[],final:'Final'}}};
test('flow rule seeds PSL eTLD+1, full domain, process, IPv4/IPv6 and first actual group',()=>{const flow={target:'1.1.1.1:443',dest_ip:'1.1.1.1',dest_host:'api.example.co.uk',domain_suffix:'example.co.uk',process_name:'browser.exe',chain:['Final','Auto','a']};assert.deepEqual(flowRuleValues(flow),{domain_suffix:'example.co.uk',domain:'api.example.co.uk',process_name:'browser.exe',ip_cidr:'1.1.1.1/32'});assert.equal(flowRuleDraft(flow,d).value.outbound,'Final');assert.equal(flowRuleDraft(flow,d).value.domain_suffix,'example.co.uk');assert.equal(flowRuleDraft({target:'[2001:db8::1]:443',chain:['direct']},d).value.ip_cidr,'2001:db8::1/128');assert.equal(flowRuleValues({target:'1.1.1.1:443',chain:[]}).process_name,'');assert.deepEqual(processCounts([{process_name:'a.exe'},{},{process_name:'a.exe'},{process_name:'b.exe'}]),[['a.exe',2],['',1],['b.exe',1]]);});
test('tray member and mode actions actually go through document.apply, not runtime select',async()=>{const calls:string[]=[];const doc=new DocumentSession({validate:async()=>({valid:true}),apply:async(text,format)=>{calls.push('document.apply');return{text,format}}});doc.load({text:JSON.stringify(d),format:'json'});let shown=0;const api={blocked:()=>false,mode:(mode:any)=>doc.edit(x=>{x.client.mode=mode}).then(()=>true),select:(g:string,m:string,u:boolean)=>doc.select(x=>selectGroupMember(x,g,m,u,['a','b'])).then(()=>true),network:async()=>true,show:async()=>{shown++},error:(e:unknown)=>{throw e}};await handleTrayAction({kind:'member',group:'Final',member:'b',unpin:false},api);await handleTrayAction({kind:'member',group:'Auto',member:'',unpin:true},api);await handleTrayAction({kind:'mode',mode:'direct'},api);assert.deepEqual(calls,['document.apply','document.apply','document.apply']);assert.equal(doc.source?.kernel.groups?.[0].selected,'b');assert.equal(doc.source?.kernel.groups?.[1].fixed,undefined);assert.equal(doc.source?.client.mode,'direct');assert.equal(shown,0);await handleTrayAction({kind:'tun',enabled:true},{...api,network:async()=>false});assert.equal(shown,1);});
test('tray snapshot reflects confirmed runtime and remains guarded for drafts/busy',()=>{const snap=traySnapshot(d,{runtime:{state:'running'},mode:'global',groups:[],local:{http:{ready:true},socks:{ready:true}}} as any,{system_proxy:{enabled:true},tun:{enabled:true},service:{installed:true}} as any,true,x=>x);assert.equal(snap.mode,'global');assert.equal(snap.busy,true);assert.equal(snap.system_proxy,true);assert.equal(snap.tun,true);assert.equal(snap.groups[1].fixed,'a');});
test('quick import failure preserves full copy through centered error formatting',()=>{const text=subscriptionFailureText({code:'subscription_network',message:'下载超时'});assert.match(errorText(text),/下载超时.*原配置已保留/);const native=subscriptionFailureText({code:'subscription_native_config'});assert.match(errorText(native),/Kat原生配置请在配置页载入草稿.*原配置已保留/);});
