using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
namespace Kat.Native;

internal sealed partial class KatWindow
{
    bool trayWriting,trayAgain,lastGate;
    // The host owns its lifecycle flags and rechecks this projection *after*
    // handoff approval. A proposal's own prompt is not an editor or mutation.
    bool TrayBlocked=>writing||networking||savingDesktop||fileDialog||uncertain||DraftOpen||dialogOpen&&!proposalModal;
    void UpdateTrayGate()
    {
        if(initial||closing||lastGate==TrayBlocked)return;
        lastGate=TrayBlocked;_=Guard(SyncTray);
    }
    string lastTray="";
    async Task SyncTray()
    {
        if(initial||closing)return;
        if(trayWriting){trayAgain=true;return;}
        trayWriting=true;
        try{
            var local=Status.Get("local");var doc=Doc.Get("kernel");var client=Doc.Get("client");
            int? Port(string name)
            {
                var p=local.Get(name).Int("port");if(p is <=0 or >65535)p=client.Int(name+"_port");
                return p is >0 and <=65535?(int)p:null;
            }
            var live=Status.Rows("groups").ToLookup(x=>x.Str("name"));
            var nodes=Status.Rows("nodes").ToLookup(x=>x.Str("name"));
            var samples=new Dictionary<string,JsonNode?>();
            static bool Measured(JsonNode? r)=>r.Num("probe_ms")!=null||r.Str("probe_error").Length>0;
            static long At(JsonNode? r)=>DateTimeOffset.TryParse(r.Str("probe_at"),out var time)?time.UtcTicks:0;
            JsonNode? Probe(string name,JsonNode? entry)
            {
                // A nested group's own measurement is historical. Resolve the
                // current route, with a sentinel for missing or cyclic choices.
                if(live[name].FirstOrDefault() is JsonNode g)
                {
                    if(samples.TryGetValue(name,out var found))return found;
                    var next=g.Str("current");
                    samples[name]=null;
                    if(next==""||samples.Count>128)return null;
                    return samples[name]=Probe(next,g.Rows("members").FirstOrDefault(m=>m.Str("name")==next));
                }
                var node=nodes[name].FirstOrDefault();
                return !Measured(entry)||Measured(node)&&At(node)>At(entry)?node:entry;
            }
            object Member(string name,JsonNode? entry)
            {
                var test=Probe(name,entry);var n=test.Num("probe_ms");
                return new{name,label=UserNameFor(name),probe_ms=n is >=0 and <=uint.MaxValue?(uint?)Math.Round(n.Value,MidpointRounding.AwayFromZero):null,probe_error=test.Str("probe_error").Length>0};
            }
            // Mirror the host menu (eight select groups plus pinned automatic
            // groups); avoid serializing every expanded group on each heartbeat.
            int selects=0;
            var groups=doc.Rows("groups").Where(g=>g.Str("type")=="select"?++selects<=8:g.Str("fixed").Length>0).Select(g=>{
                var name=g.Str("name");var currentGroup=live[name].FirstOrDefault();
                var members=currentGroup.Rows("members").Select(m=>Member(m.Str("name"),m)).ToList();
                if(members.Count==0)members.AddRange(g.Strings("members").Select(x=>Member(x,null)));
                return new{name,label=UserNameFor(name),kind=g.Str("type"),@fixed=g.Get("fixed"),current=currentGroup.Get("current")??g.Get("selected"),members};
            }).ToArray();
            var snapshot=new{ready=Connected&&Running,busy=TrayBlocked,mode=Status.Str("mode",client.Str("mode")),
                system_proxy=NetworkOn(false),tun=NetworkOn(true),proxy_ready=CanToggle(false),tun_ready=CanToggle(true),
                http_port=Port("http"),socks_port=Port("socks"),mixed_port=Port("mixed"),groups};
            string hash=Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(snapshot)));
            if(lastTray==hash)return;
            await Host("tray_sync",new{listener_ready=true,snapshot});lastTray=hash;
        }finally{trayWriting=false;if(trayAgain&&!closing){trayAgain=false;_=Guard(SyncTray);}}
    }
    async Task TrayAction(JsonNode? p)
    {
        var ack=p.Str("delivery_id");if(ack.Length==0)throw new InvalidOperationException("托盘操作标识已失效，请重新选择。");
        var revision=Revision;
        // No mutation until the host confirms that this delivery has not expired.
        await Host("tray_sync",new{listener_ready=true,delivery_ack=ack});
        if(p.Str("kind")=="quit"){await CloseRequest(true);return;}
        if(Busy||DraftOpen||dialogOpen||revision!=Revision)throw new InvalidOperationException("请先保存配置或完成当前操作。");
        switch(p.Str("kind"))
        {
            case "mode":await ChangeMode(p.Str("mode"));break;
            case "system_proxy":case "tun":
                if(p.Get("enabled") is not JsonValue v||!v.TryGetValue<bool>(out var enabled))throw new InvalidOperationException("托盘操作参数无效。");
                await NetworkSet(p.Str("kind")=="tun",enabled);break;
            case "member":
                if(!Running||p.Get("unpin")?.GetValueKind() is not (JsonValueKind.True or JsonValueKind.False))throw new InvalidOperationException("请刷新策略组后重试。");
                await Edit(doc=>{
                    var name=p.Str("group");var member=p.Str("member");
                    var group=doc.Get("kernel").Rows("groups").FirstOrDefault(g=>g.Str("name")==name)??throw new InvalidOperationException("策略组已不存在。");
                    bool pin=group.Str("type") is "smart" or "url-test" or "load-balance" or "fallback";
                    if(p.Flag("unpin")&&pin&&group.Str("fixed").Length>0)group.Remove("fixed");
                    else if((pin||group.Str("type")=="select")&&!p.Flag("unpin")&&member.Length>0)
                    {
                        var members=Status.Rows("groups").FirstOrDefault(g=>g.Str("name")==name).Rows("members");
                        if(!(members.Any()?members.Any(m=>m.Str("name")==member):group.Strings("members").Contains(member)))throw new InvalidOperationException("策略组成员已变化，请重新选择。");
                        group[pin?"fixed":"selected"]=member;
                    }
                    else throw new InvalidOperationException("当前策略组不支持此操作。");
                    PoliciesPage.ValidateGraph(doc,Status.Rows("nodes").Select(n=>n.Str("name")));
                },revision);break;
            case "restart_app":await Restart();break;
            case "restart_core":await CoreAction("core_restart");break;
            default:throw new InvalidOperationException("不支持此托盘操作。");
        }
    }
    async Task HandleEvent(string name,JsonNode? payload)
    {
        bool active=payload?.GetValueKind()==JsonValueKind.True;
        switch(name)
        {
            case "native-exit":End();return;
            case "native-quit-request":await CloseRequest(true);return;
            case "native-show":await ShowWindow(true,true);return;
            case "native-hide":await ShowWindow(false,true);return;
            case "tray-action":try{await TrayAction(payload);}catch{if(!Awake)await ShowWindow(true);throw;}finally{_=Guard(SyncTray);}return;
            case "tray-menu-error":Notify(payload.Str("message",payload.Str("code","托盘操作失败，请重新打开菜单。")),true);return;
            case "software-update-changed":await CheckUpdate();return;
            case "kernel-restarting":restarting=active;epoch++;break;
            case "app-restarting":appRestarting=active;epoch++;break;
            case "app-restart-failed":appRestarting=quitting=false;Notify("重启 Kat 失败："+RecoveryDetail(payload),true);break;
            case "quit-cleanup-pending":quitting=active;break;
            case "network-recovery-required":case "kernel-restart-failed":
                quitting=restarting=false;Notify((name=="kernel-restart-failed"?"内核重启失败：":"网络恢复未完成：")+RecoveryDetail(payload),true);break;
            case "network-changed":break;
            default:return;
        }
        SyncControls();if(!initial&&!Leaving)await RefreshNow();
    }
}
