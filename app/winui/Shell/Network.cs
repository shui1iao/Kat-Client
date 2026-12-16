using System.Text.Json.Nodes;
namespace Kat.Native;

internal sealed partial class KatWindow
{
    (bool Tunnel,bool On)? pendingNetwork;
    string coreFailure="",networkFailure="";
    internal bool NetworkOn(bool tun)
    {
        var entry=Network.Get(tun?"tun":"system_proxy");
        return tun?entry.Flag("intent",entry.Flag("enabled")):entry.Flag("enabled");
    }
    internal bool NeedsCleanup=>Network.Get("tun").Flag("cleanup_pending")||Network.Get("tun").Str("state")=="cleanup_pending";
    internal bool CanEnable(bool tun)=>Connected&&Running&&Status.Get("local").Get(tun?"socks":"http").Flag("ready")&&
        (!tun||!Portable&&Network.Get("service").Flag("installed")&&!NeedsCleanup);
    internal bool CanToggle(bool tun)
    {
        if(tun&&Portable)return false;
        var entry=Network.Get(tun?"tun":"system_proxy");
        return entry!=null&&(NetworkOn(tun)||CanEnable(tun));
    }
    internal string NetworkDetail(bool tun)
    {
        var entry=Network.Get(tun?"tun":"system_proxy");
        if(pendingNetwork is { } op&&op.Tunnel==tun)return op.On?"正在开启…":"正在关闭…";
        if(entry==null)return "状态未知";
        if(tun&&Portable)return "需要签名安装版";
        string state=entry.Str("state") switch {
            "waiting_network"=>"等待网络", "recovering"=>"正在恢复", "starting"=>"正在开启", "stopping"=>"正在关闭",
            "cleanup_pending"=>"已请求关闭，清理待完成", "error"=>"异常", _=>entry.Flag("enabled")?"已开启":NetworkOn(tun)?"等待接管":"已关闭"
        };
        if(tun&&NeedsCleanup)state="清理待完成，请在设置中重试";
        if(tun&&entry.Flag("enabled")!=NetworkOn(tun))state+=$" · 意图{(NetworkOn(tun)?"开":"关")} / 实际{(entry.Flag("enabled")?"开":"关")}";
        if(entry.Str("error") is {Length:>0} code)state+=" · "+Diagnostic(code);
        if(!NetworkOn(tun)&&!CanEnable(tun)&&!(tun&&NeedsCleanup))state+=tun&&!Network.Get("service").Flag("installed")?" · 需安装网络服务":tun?" · 等待 SOCKS5 入口就绪":" · 等待 HTTP 入口就绪";
        return state;
    }
    static string Diagnostic(string code)
    {
        if(code.Length is <2 or >64||!char.IsAsciiLetterUpper(code[0])||!code.All(c=>char.IsAsciiLetterUpper(c)||char.IsAsciiDigit(c)||c=='_'))code="RECOVERY_PENDING";
        var text=code switch {
            "WAITING_NETWORK"=>"等待网络", "PROXY_CONFLICT"=>"系统代理被其他程序更改，保留外部设置",
            "NETWORK_INTENT_PENDING"=>"网络意图尚未保存，请核对实际状态", "SERVICE_NOT_READY"=>"请检查网络服务状态",
            "TUN_WAITING_AUTHORIZATION"=>"请在更新与诊断中重试确认或重新开启 TUN", "TUN_ADDRESS_CONFLICT"=>"TUN 网段与已有网卡冲突",
            "TUN_BUSY"=>"TUN 切换中", "TUN_CANCELED"=>"TUN 操作已取消", "TUN_SAME_ADMIN_REQUIRED"=>"需由同一管理员账号确认",
            "RECOVERY_PENDING"=>"恢复尚未完成，请查看诊断事件", "CORE_MUTATION_UNCERTAIN"=>"内核变更尚待核对", _=>""
        };
        return text.Length==0?code:$"{text}（{code}）";
    }
    static string RecoveryDetail(JsonNode? p)
    {
        var text=Diagnostic(p.Str("code",p.TextValue()));
        // Do not display arbitrary host reasons, addresses or raw protocol data.
        foreach(var token in new[]{p.Get("tun").Str("stage"),p.Get("tun").Str("code"),p.Get("transport").Str("branch")})
            if(token.Length is >0 and <=64&&token.All(c=>char.IsAsciiLetterOrDigit(c)||c=='_'))text+=" · "+token;
        return text;
    }
    async Task ReadNetwork(long stamp)
    {
        try
        {
            var value=await Host("network_status") as JsonObject;
            if(stamp!=epoch)return;
            if(value==null||value["tun"] is not JsonObject||value["system_proxy"] is not JsonObject||value["service"] is not JsonObject)
                throw new InvalidOperationException("宿主未返回完整网络状态。");
            Network=value;networkFailure="";
        }
        catch(Exception ex){if(stamp==epoch){Network=new();networkFailure=Explain(ex);}}
    }
    internal Task NetworkSet(bool tunnel,bool on)
    {
        if(Portable&&tunnel)throw new InvalidOperationException("使用 TUN 需要签名安装版。");
        return SystemChange(async()=>{
            // A tray projection may be several seconds old. Never invert a newer
            // switch or retry an enable while an earlier OFF awaits cleanup.
            await ReadNetwork(epoch);
            var entry=Network.Get(tunnel?"tun":"system_proxy");
            if(entry==null||uncertain||Leaving)throw new InvalidOperationException("无法确认网络状态，请刷新后重试。");
            // Even a visually redundant OFF must reach the host: it records
            // explicit intent and cancels a pending startup restore.
            if(on&&!CanEnable(tunnel))throw new InvalidOperationException(NetworkDetail(tunnel));
            pendingNetwork=(tunnel,on);SyncControls();
            await Host(tunnel?"tun_set":"system_proxy_set",new{enabled=on});
        });
    }
    internal Task CoreAction(string method)=>SystemChange(async()=>{
        if(method=="core_restart")
        {
            await Host("core_restart");
            await ReloadDoc();
        }
        else if(method is "core.start" or "core.stop" or "core.reload")await Core(method);
        else throw new InvalidOperationException("未知内核操作。");
    });
    internal async Task SystemChange(Func<Task> action)
    {
        if(Busy||DraftOpen)throw new InvalidOperationException("请先完成当前操作并保存配置。");
        networking=true;epoch++;SyncControls();
        try{await action();}
        finally
        {
            // OS state can change even on failure (including cleanup and UAC).
            if(!Leaving)await ReadNetwork(epoch);
            pendingNetwork=null;networking=false;epoch++;SyncControls();
            if(!Leaving)_=Guard(RefreshNow);
        }
    }
}
