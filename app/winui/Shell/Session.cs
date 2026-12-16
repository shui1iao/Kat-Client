using System.Text.Json.Nodes;
using System.Text.Json;
namespace Kat.Native;

internal sealed partial class KatWindow
{
#if KAT_PORTABLE
    internal bool Portable => true;
#else
    internal bool Portable => false;
#endif
    internal JsonObject Status {get;private set;}=new();
    internal JsonObject Network {get;private set;}=new();
    internal JsonObject Desktop {get;private set;}=new();
    internal JsonObject Doc {get;private set;}=new();
    internal bool Connected {get;private set;}
    internal bool Running=>Status.Get("runtime").Str("state")=="running";
    bool Leaving=>closing||quitting||appRestarting||updating||handoffAccepted;
    bool Operating=>writing||networking||restarting||choosingUpdate||savingDesktop||fileDialog||updateCommand;
    internal bool Busy=>Leaving||Operating||uncertain||AutomaticBlocked;
    bool DraftOpen=>Dirty||Page is DnsPage { HasDraft:true };
    internal bool Dirty {get;private set;}
    internal long Revision {get;private set;}
    internal string Raw {get;private set;}="";
    internal string Format {get;private set;}="json";
    internal string DocumentPath {get;private set;}="";
    bool polling,writing,networking,updating,restarting,appRestarting,quitting,uncertain,backgroundUpdating,refreshingPage,refreshAgain,deferredRefresh,choosingUpdate;
    bool savingDesktop,fileDialog,updateCommand,handoffAccepted;
    long epoch,editorEpoch,uncertainGeneration,nextSubscription=Environment.TickCount64+30000,nextDatabase=Environment.TickCount64+20000;
    readonly SemaphoreSlim edits=new(1,1),desktopEdits=new(1,1);
    // An automatic preview may return after a user starts an edit. Only the
    // automatic continuation is invalidated, never the foreground editor.
    readonly AsyncLocal<long?> automaticEditor=new();
    bool AutomaticBlocked=>automaticEditor.Value is long stamp&&(stamp!=editorEpoch||dialogOpen||DraftOpen);
    internal void SetDirty(bool dirty){if(dirty!=Dirty)editorEpoch++;Dirty=dirty;SyncControls();}
    internal async Task<JsonNode?> Host(string command,object? args=null)
    {
        if(closing)throw new OperationCanceledException();
        if(Portable && command is "network_service_install" or "network_service_uninstall" or "update_install" or "update_recover" or "update_settings")
            throw new InvalidOperationException("此操作需要签名安装版。免安装开发版不会改变系统服务或安装更新。");
        bool picker=command is "document_import" or "document_export" or "diagnostics_export";
        if(picker){if(Busy)throw new InvalidOperationException("请先完成当前操作。");fileDialog=true;SyncControls();}
        try{return await wire.Call(command,args);}
        catch(KatError e)when(e.Code=="CORE_MUTATION_UNCERTAIN")
        {uncertain=true;uncertainGeneration++;epoch++;throw;}
        finally{if(picker){fileDialog=false;SyncControls();}}
    }
    internal async Task<JsonNode?> Core(string method,object? args=null)
    {
        if(Leaving)throw new InvalidOperationException("正在退出或更新 Kat。");
        if(method=="resources.refresh")
        {
            JsonNode? result=null;
            await SystemChange(async()=>{
                var request=JsonSerializer.SerializeToNode(args);
                result=await Host("core_request",new{method,@params=request});
                if(result.Str("kind")!=request.Str("kind")||result.Str("name")!=request.Str("name")||result.Str("state")!="ok")
                {
                    uncertain=true;
                    throw new InvalidOperationException("内核未确认该资源更新，正在重新核对配置。");
                }
                if(result.Flag("source_changed")){uncertain=true;await ReloadDoc();}
            });
            return result;
        }
        return await Host("core_request",new{method,@params=args??new{}});
    }
    async Task Connect()
    {
        var hello=await Core("hello");
        if(hello.Int("protocol")!=1)throw new InvalidOperationException("当前内核协议不兼容。");
        await ReloadDoc();Connected=true;
    }
    static string DocumentFormat(JsonNode? reply)=>reply.Str("format","json") switch{"json"=>"json","yaml"=>"yaml","yml"=>"yml",_=>throw new InvalidOperationException("无法识别配置格式。")};
    async Task Accept(JsonNode? reply)
    {
        if(reply.Get("text") is not JsonValue text||!text.TryGetValue<string>(out var raw))throw new InvalidOperationException("内核没有返回完整配置。");
        var format=DocumentFormat(reply);
        if(raw!=Raw||format!=Format||Revision==0)
        {
            var parsed=await Task.Run(()=>Codec.Parse(raw,format));
            Raw=raw;Format=format;Doc=parsed;IndexNames();Revision++;epoch++;
        }
        DocumentPath=reply.Str("path",DocumentPath);
    }
    async Task ReadAccepted()
    {
        // Only a stable public read can clear an uncertain write; do not clear
        // a newer error which arrived during this read or the background parse.
        long stamp=uncertainGeneration;
        var reply=await Core("document.get");
        if(stamp!=uncertainGeneration)throw new InvalidOperationException("配置状态已变化，等待重新核对。");
        await Accept(reply);
        if(stamp==uncertainGeneration)uncertain=false;
    }
    internal async Task ReloadDoc()
    {
        await edits.WaitAsync();
        try{await ReadAccepted();}finally{edits.Release();}
    }
    internal Task Edit(Action<JsonObject> mutate,long? revision=null)=>Commit(mutate,null,null,revision);
    internal Task Apply(string text,string format,long? revision=null)=>Commit(null,text,format,revision);
    async Task Commit(Action<JsonObject>? mutate,string? source,string? type,long? expected)
    {
        long editor=editorEpoch;
        await edits.WaitAsync();
        try{
            if(Leaving||Operating||AutomaticBlocked||editor!=editorEpoch)throw new InvalidOperationException("当前操作或编辑状态已变化，未提交配置。");
            if(!Connected||Revision==0)throw new InvalidOperationException("尚未加载配置，请先连接内核。");
            if(uncertain){await ReadAccepted();throw new InvalidOperationException("上次操作结果不确定，已重新读取配置。请核对后再提交。");}
            if(expected.HasValue&&expected.Value!=Revision)throw new InvalidOperationException("配置已变化，请重新打开编辑器，避免覆盖新内容。");
            if(mutate!=null&&Dirty)throw new InvalidOperationException("请先保存或放弃配置页草稿。");
            writing=true;epoch++;SyncControls();var version=Revision;
            string format=type??Format;
            string text;
            if(mutate!=null)
            {
                var changed=(JsonObject)Doc.DeepClone();mutate(changed);
                // Patch re-parses and verifies all scalars (lexical numbers),
                // fields and comments before returning the edited source.
                text=await Task.Run(()=>Codec.Patch(Raw,Format,changed));
            }
            else {text=source??throw new InvalidOperationException("配置内容为空");await Task.Run(()=>Codec.Parse(text,format));}
            if(text==Raw&&format==Format)return;
            var accepted=await Core("document.get");
            if(accepted.Str("text")!=Raw||DocumentFormat(accepted)!=Format)
            {await Accept(accepted);throw new InvalidOperationException("内核中的配置已经变化，请重新核对后保存。");}
            var validation=await Core("document.validate",new{text,format});
            if(!validation.Flag("valid")||validation.Str("format")!=format)throw new InvalidOperationException("内核未确认配置有效或格式不匹配，未写入。");
            if(validation.Flag("advanced_dns"))throw new InvalidOperationException("此配置包含已停用的高级 DNS，请先选择系统 DNS 或自定义 DNS。");
            if(Leaving||uncertain||!Connected||restarting||AutomaticBlocked||editor!=editorEpoch||version!=Revision||mutate!=null&&Dirty)throw new InvalidOperationException("当前状态已变化，未提交配置。");
            var reply=await Core("document.apply",new{text,format});
            try{await Accept(reply);}catch{uncertain=true;throw;}
        }
        finally{writing=false;epoch++;edits.Release();SyncControls();if(!Leaving)_=Guard(RefreshNow);}
    }
    void AcceptDesktop(JsonNode? reply)
    {
        if(reply is not JsonObject value||value["preferences"] is not JsonObject pref)throw new InvalidOperationException("桌面偏好没有得到确认。");
        if(pref.Int("routing_db_update_days")!=Desktop.Get("preferences").Int("routing_db_update_days"))nextDatabase=Environment.TickCount64+20000;
        Desktop=value;
    }
    internal async Task ReadDesktop()
    {
        await desktopEdits.WaitAsync();
        try{AcceptDesktop(await Host("desktop_settings_get"));}finally{desktopEdits.Release();}
    }
    internal async Task Preferences(object patch)
    {
        if(Portable && JsonSerializer.SerializeToNode(patch) is JsonObject login && login.ContainsKey("launch_at_login"))
            throw new InvalidOperationException("开机启动只适用于签名安装版。");
        await desktopEdits.WaitAsync();
        try{
            if(Busy)throw new InvalidOperationException("请等待当前操作完成。");
            savingDesktop=true;SyncControls();
            try{AcceptDesktop(await Host("desktop_settings_set",new{patch}));}
            catch{try{AcceptDesktop(await Host("desktop_settings_get"));}catch{Desktop=new();}throw;}
            Remember();
        }finally{savingDesktop=false;desktopEdits.Release();SyncControls();}
    }
    async Task ChangeMode(string value)
    {
        if(!Modes.Any(m=>m.id==value))throw new InvalidOperationException("未知代理模式。");
        if(Busy||DraftOpen||dialogOpen)throw new InvalidOperationException("请先完成当前操作。");
        await Edit(doc=>{
            var client=doc["client"]!.AsObject();client["mode"]=value;
            var groups=doc.Get("kernel").Rows("groups").Select(g=>g.Str("name")).ToArray();
            if(value=="global"&&groups.Length>0&&!groups.Contains(client.Str("global_group")))client["global_group"]=groups[0];
        });
    }
    internal async Task Restart()
    {
        if(Portable)throw new InvalidOperationException("免安装版请先退出，再手动打开 Kat.exe。");
        if(DraftOpen||Busy||dialogOpen)throw new InvalidOperationException("请先完成操作并保存配置。");
        Remember();appRestarting=true;SyncControls();
        try{await Host("window_action",new{action="restart-app"});}
        catch{appRestarting=false;SyncControls();throw;}
    }
    async Task RefreshPage(bool force)
    {
        if(Leaving||!Awake||Page==null)return;
        if(dialogOpen){deferredRefresh|=force;return;}
        if(refreshingPage){refreshAgain|=force;return;}
        refreshingPage=true;var page=Page;
        try{await page.Refresh(force);}
        catch(Exception)when(page!=Page||Leaving){}
        finally{refreshingPage=false;if(refreshAgain&&!closing){refreshAgain=false;_=Guard(()=>RefreshPage(true));}}
    }
    internal Task RefreshNow()=>Poll(true);
    bool pollAgain;
    async Task Poll(bool force)
    {
        if(initial||Leaving)return;
        if(polling){pollAgain|=force;return;}
        polling=true;var captured=epoch;
        try
        {
            if(!Connected){await Connect();captured=epoch;}
            if(uncertain&&!writing&&!networking){await ReloadDoc();captured=epoch;force=true;}
            var snapshot=await Core("status") as JsonObject;
            if(Leaving||captured!=epoch)return;
            if(snapshot==null||snapshot.Get("runtime").Str("state").Length==0)throw new InvalidOperationException("内核返回的运行状态格式无效。");
            Status=snapshot;SampleRates();coreFailure="";
        }
        catch(Exception e)
        {
            if(captured==epoch&&!Leaving){Connected=false;Status=new();SampleRates();coreFailure=Explain(e);}
        }
        finally
        {
            try{
                if(!Leaving&&!networking&&epoch==captured)await ReadNetwork(captured);
                if(!Leaving){if(Awake)SyncControls();_=Guard(SyncTray);if(Awake)_=Guard(()=>RefreshPage(force));}
            }
            finally{polling=false;if(pollAgain&&!Leaving){pollAgain=false;_=Guard(RefreshNow);}}
        }
    }
    async Task Tick()
    {
        if(initial||closing)return;
        if(Environment.TickCount64>=nextUpdateRead)_=Guard(CheckUpdate);
        if(Leaving||polling||writing||networking)return;
        await Poll(false);
        if(!CanAuto||backgroundUpdating||polling)return;
        if(Environment.TickCount64>=nextSubscription||Environment.TickCount64>=nextDatabase)_=Guard(Background);
    }
    bool CanAuto=>Connected&&!Busy&&!DraftOpen&&!dialogOpen;
    readonly Dictionary<string,long> dbAttempts=new();
    async Task Background()
    {
        backgroundUpdating=true;automaticEditor.Value=editorEpoch;
        try
        {
            long now=Environment.TickCount64;
            if(now>=nextDatabase)
            {
                nextDatabase=now+21600000;
                long days=Desktop.Get("preferences").Int("routing_db_update_days");
                if(days is 1 or 3 or 7 or 14 or 30)
                {
                    try{
                        var list=await Core("resources.list");
                        foreach(var item in list.Rows("items"))
                        {
                            var kind=item.Str("kind");
                            if(kind is not ("asn" or "geoip")||item.Str("state")!="ok"||!DateTimeOffset.TryParse(item.Str("updated_at"),out var updated)||(DateTimeOffset.UtcNow-updated).TotalDays<days)continue;
                            if(!CanAuto||days!=Desktop.Get("preferences").Int("routing_db_update_days"))return;
                            if(dbAttempts.TryGetValue(kind,out var last)&&now-last<21600000)continue;
                            dbAttempts[kind]=now;
                            try{await Core("resources.refresh",new{kind,name=kind});}catch(KatError){/* independent cooldown per database */}
                        }
                    }catch(KatError){/* manual refresh surfaces the full error */}
                }
            }
            if(now>=nextSubscription&&CanAuto){nextSubscription=now+30000;await NodesPage.AutoUpdate(this);}
        }finally{automaticEditor.Value=null;backgroundUpdating=false;}
    }
}
