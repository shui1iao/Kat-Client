using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class ConfigPage
{
    static string FileText(JsonNode file) => file.Get("text") is JsonValue value && value.TryGetValue<string>(out var text)
        ? text : throw new InvalidOperationException("未读取到配置内容。");

    async Task Import()
    {
        if(revision<=0||!C.Connected)throw new InvalidOperationException("请先连接配置文档。");
        var stamp=version;var rev=revision;
        var file=await C.Host("document_import");
        if(!Active||file==null)return;
        var text=FileText(file);var fmt=file.Str("format","json");
        if(fmt is not ("yaml" or "yml" or "json"))throw new InvalidOperationException("不支持的配置格式。");
        var name=file.Str("filename").Split('/','\\').Last();
        if(name.Length==0)name="kat-client."+fmt;
        var mode=await Task.Run(()=>{
            try
            {
                var item=Codec.ReadObject(text,fmt);
                if(!item.ContainsKey("schema_version") && new[]{"proxies","proxy-groups","rule-providers","rules","proxy-providers"}.Any(item.ContainsKey))return Mihomo;
                // Only a valid Kat document can safely hide its metadata.
                // Keep invalid drafts editable in the full source view.
                Codec.Parse(text,fmt);
                return CoreJson;
            }
            catch(Codec.Problem){return Source;}
        });
        if(!Active)return;
        if(mode==Mihomo)
        {
            if(Dirty)throw new InvalidOperationException("请先保存或取消原文草稿，导入不会覆盖草稿。");
            await ImportClash(text,rev);return;
        }
        if(Dirty&&!await Confirm("替换未保存草稿？","仅载入文件，点击保存后才会应用。","载入草稿"))return;
        if(!Active)return;
        if(stamp!=version||rev!=C.Revision)throw new InvalidOperationException("文件对话框期间配置已变化，请重新导入。");
        await Show(text,fmt,mode,name);
    }

    async Task ImportClash(string text,long rev)
    {
        void Check()
        {
            if(!Active || C.Revision!=rev || Dirty || !C.Connected || C.Busy)
                throw new InvalidOperationException("配置已变化或正在执行其他操作，请重新预览。");
        }
        Check();
        var mode=Pick("订阅来源",["订阅链接","本地文件 / 原文"],1);
        var url=new PasswordBox{PlaceholderText="HTTPS 订阅链接"};StyleKit.Accessible(url,"订阅链接");
        var input=Input("完整 Clash YAML",text,true);input.Height=145;
        if(Normalize(input.Text)!=Normalize(text))throw new InvalidOperationException("无法完整显示文件，未导入。");
        bool picking=false;
        var error=Note("");error.Visibility=Visibility.Collapsed;
        var choose=Btn("选择文件…",async()=>{
            picking=true;input.IsReadOnly=true;error.Visibility=Visibility.Collapsed;
            try
            {
                var file=await C.Host("document_import");
                if(!Active || !input.IsLoaded || file==null)return;
                var next=FileText(file);var previous=input.Text;input.Text=next;
                if(Normalize(input.Text)!=Normalize(next)){input.Text=previous;throw new InvalidOperationException("无法完整显示文件，未替换。");}
                text=next;
            }
            catch(Exception ex){error.Text=ex.Message;error.Visibility=Visibility.Visible;}
            finally{picking=false;input.IsReadOnly=false;}
        });
        var local=Col(5,Pair(Txt("配置内容",13,true),choose),input,error);
        var name=Input("订阅名称（可选）");
        var interval=Pick("自动更新",["跟随订阅","关闭","每 1 天","每 3 天","每 7 天","每 30 天"],2);
        var schedule=Pair(Txt("自动更新",13),interval);
        var route=Pick("下载方式",["自动（推荐）","仅直连","仅代理"],0);
        var help=Note("");
        void Arrange()
        {
            var remote=mode.SelectedIndex==0;
            url.Visibility=schedule.Visibility=remote?Visibility.Visible:Visibility.Collapsed;
            local.Visibility=remote?Visibility.Collapsed:Visibility.Visible;
            help.Text=route.SelectedIndex switch {
                1=>"仅使用受控直连，不尝试代理。",2=>"仅使用 Kat 内核或受支持的第三方系统代理，不支持 PAC 或认证代理。",
                _=>"按上次成功路线、直连、Kat 内核、第三方系统代理自动尝试；总预算 60 秒。"};
        }
        mode.SelectionChanged+=(_,_)=>Arrange();route.SelectionChanged+=(_,_)=>Arrange();Arrange();
        var body=Col(9,Note("预览时可能需要下载资源。仅支持完整 Clash 配置，不会覆盖草稿。"),mode,url,local,name,schedule,Pair(Txt("下载方式",13),route),help);
        JsonNode? preview=null;
        try
        {
            if(!await Dialog("导入完整 Clash YAML",body,"预览","取消",async()=>{
                Check();
                if(picking)throw new InvalidOperationException("正在选择文件。");
                if(Encoding.UTF8.GetByteCount(name.Text)>128 || name.Text.IndexOfAny(['\r','\n','\0'])>=0)
                    throw new InvalidOperationException("订阅名称须在 128 字节以内且不能换行。");
                var remote=mode.SelectedIndex==0;var link=url.Password.Trim();
                if(remote && (!Uri.TryCreate(link,UriKind.Absolute,out var u) || u.Scheme!="https" || u.Host=="" || u.UserInfo!="" || u.Fragment!="" || link.Any(char.IsControl)))
                    throw new InvalidOperationException("请输入不含账号密码或片段的 HTTPS 订阅链接。");
                if(!remote && string.IsNullOrWhiteSpace(input.Text))throw new InvalidOperationException("请选择文件或粘贴完整 Clash 配置。");
                int[] periods=[86400,86400,86400,259200,604800,2592000];
                string[] routes=["auto","direct","proxy"];
                var args=new JsonObject {
                    [remote?"url":"text"]=remote?link:Splice(text,Normalize(text),Normalize(input.Text)),["name"]=name.Text.Trim(),
                    ["interval"]=remote?periods[interval.SelectedIndex]:86400,["follow_interval"]=remote && interval.SelectedIndex==0,
                    ["auto_update"]=remote && interval.SelectedIndex!=1,["full_only"]=true,["download_mode"]=routes[route.SelectedIndex]
                };
                preview=await C.Core("subscription.preview",args);
            })||!Active)return;
            Check();
            var counts=preview.Get("counts");var issues=preview.Strings("issues").ToArray();
            var changes=preview.Strings("changes").ToArray();
            var box=Col(9,Note($"节点 {counts.Int("nodes")} · 策略组 {counts.Int("groups")} · 规则 {counts.Int("rules")} · 规则集 {counts.Int("rule_sets")}"));
            if(issues.Length>0)box.Children.Add(Note(string.Join("\n",issues)));
            if(changes.Length>0)box.Children.Add(new ListView{ItemsSource=changes,MaxHeight=240,SelectionMode=ListViewSelectionMode.None});
            if(issues.Length!=0){await Dialog("无法导入订阅",box,"","关闭");return;}
            if(preview.Str("kind")!="full" || preview.Get("issues") is not JsonArray {Count:0} ||
                preview.Get("needs_confirmation")?.GetValueKind() is not (JsonValueKind.True or JsonValueKind.False) ||
                preview.Get("token")?.GetValueKind()!=JsonValueKind.String || preview.Str("token")=="" ||
                preview.Get("text")?.GetValueKind()!=JsonValueKind.String || preview.Str("text")=="" ||
                preview.Str("format") is not ("json" or "yaml" or "yml"))
                throw new InvalidOperationException("没有可接纳的完整候选，请使用完整 Clash 配置。");
            box.Children.Add(Note("确认后立即合入并应用此订阅。"));
            if(!await Dialog("确认订阅变化",box,"确认并应用")||!Active)return;
            Check();
            await C.Apply(preview.Str("text"),preview.Str("format"),rev);
            if(Active)await Load();
        }
        finally
        {
            if(preview.Str("token") is {Length:>0} token)
                try{await C.Core("subscription.cancel",new{token});}catch(Exception){ /* Candidate expires in the core. */ }
        }
    }
}
