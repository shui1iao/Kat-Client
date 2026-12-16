using System.Text.Json.Nodes;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace Kat.Native;

internal sealed partial class ConfigPage : KatPage
{
    const int Mihomo = 0, CoreJson = 1, Source = 2;
    static readonly string[] Levels=["debug","info","warn","error"];
    static readonly (string Label,string Path,string Preview,string? Count)[] Outline=[
        ("系统设置","client","",null), ("代理节点","kernel.outbounds","proxies","outbounds"),
        ("策略组","kernel.groups","proxy-groups","groups"), ("分流规则","kernel.routing.rules","rules","rules"),
        ("规则集","kernel.rule_sets","rule-providers","rule_sets"), ("DNS 服务","kernel.dns","dns","servers")
    ];
    readonly RichEditBox editor = new();
    readonly TextBox plain = new();
    readonly Button[] sections = new Button[Outline.Length];
    readonly Button[] views = new Button[3];
    TextBlock filename=null!,state=null!,hint=null!,diagnostic=null!,caret=null!,stale=null!;
    TextBox search=null!,line=null!;
    Button locateError=null!,convert=null!,save=null!,pretty=null!,discard=null!;
    ComboBox level=null!;
    FrameworkElement legacy=null!,tools=null!;
    int view=Mihomo, errorAt=-1;
    bool locked,syncing,fallback,extraEop,leaving,syncFailed,invalid,checking,explicitFormat;
    int logIndex=1;
    readonly Canvas gutter=new(){Width=44,IsHitTestVisible=false};
    ScrollViewer? viewport;
    bool gutterQueued;
    long revision=-1, version;
    string raw="",format="json",draftName="",content="",display="",baseCore="";
    CancellationTokenSource? pending;
    string original="",originalFormat="json";
    string? previewCore;
    Codec.Problem? previewError;
    string? CoreEdit => view==CoreJson ? (content!=baseCore?content:null) : previewCore;
    // Compare with the revision actually displayed, not a newer accepted
    // document that may arrive while an editor operation is in progress.
    bool Dirty => syncFailed || (revision>0 && (draftName.Length>0 || raw!=original || format!=originalFormat || CoreEdit!=null));
    // The historical core editor saves legacy YAML as JSON. Source editing
    // and an explicit format choice keep the exact selected extension.
    bool Migrate => revision>0 && view!=Source && !explicitFormat && format!="json" && (originalFormat!="json" || CoreEdit!=null);
    string ViewFormat => view==Mihomo ? "yaml" : view==CoreJson ? "json" : format;
    public ConfigPage(KatWindow c):base(c){}

    public override FrameworkElement Build(string? target)
    {
        filename=Txt("未连接配置文档",15,true);
        state=Txt("",13,false,true); hint=Note("");diagnostic=Note("");caret=Txt("",12,false,true);
        stale=Note("已保存的配置有变化。草稿仍保留；请先复制所需内容，再取消更改并核对新版。");
        stale.Visibility=diagnostic.Visibility=Visibility.Collapsed;
        level=Pick("日志级别",Levels,1,i=>{ if(!syncing && !locked) _=Run(()=>Operation(()=>SetLevel(Levels[i]))); });
        var file=Pair(Col(4,filename,state),Row(7,Txt("日志级别",13),level));
        var files=Split(Btn("导入配置 / Clash YAML",()=>Operation(Import),glyph:"\uE8E5"),
            Row(5,Btn("导出已保存配置",()=>Operation(Export),glyph:"\uE74E"),IconBtn("\uE8B7","打开配置目录",async()=>{await C.Host("workspace_open");})),1,0,392);
        for(int i=0;i<Outline.Length;i++)
        {
            int j=i;
            sections[i]=Btn(Outline[i].Label,()=>Locate(j));
            sections[i].HorizontalAlignment=HorizontalAlignment.Stretch;
            sections[i].Padding=new Thickness(5);
            ToolTipService.SetToolTip(sections[i],"定位到「"+Outline[i].Label+"」配置段");
            AutomationProperties.SetName(sections[i],"定位到"+Outline[i].Label);
        }
        FrameworkElement Three(int start)=>Pair(sections[start],Pair(sections[start+1],sections[start+2],1,1,4),1,2,4);
        var outline=Split(Three(0),Three(3),1,1,652);
        var fileTools=Split(file,files,1,0,840);
        var navigation=Card(Col(11,fileTools,outline),14);

        for(int i=0;i<views.Length;i++)
        {
            int j=i;
            views[i]=Btn(new[]{"Mihomo 格式","核心 JSON","配置原文"}[i],()=>Operation(()=>ChangeView(j)));
        }
        var modes=Row(4,views);
        convert=Btn("转 YAML",()=>Operation(ConvertFormat));
        pretty=Btn("格式化",()=>Operation(Pretty));
        var actions=Row(5,IconBtn("\uE8C8","复制当前视图（含节点凭据）",()=>{Copy(content);return Task.CompletedTask;}),
            pretty,convert,Btn("验证",()=>Operation(Validate)));
        save=Btn("保存",()=>Operation(Save),true,"\uE74E");
        ToolTipService.SetToolTip(save,"保存并应用配置 (Ctrl+S)");
        discard=Btn("取消更改",()=>Operation(Discard,true));
        var editActions=Row(6,discard,save);
        locateError=Btn("定位错误",()=>{Jump(errorAt);return Task.CompletedTask;});
        locateError.Visibility=Visibility.Collapsed;
        legacy=Card(Split(Note("此配置包含已停用的高级 DNS。可先导出已保存配置，再选择系统 DNS 或自定义 DNS。"),
            Btn("选择 DNS",()=>Operation(ResolveDns)),1,0,520),12);
        legacy.Visibility=Visibility.Collapsed;
        search=Input("查找文本 (Ctrl+F)");line=Input("行号");line.Width=78;
        search.KeyDown+=(sender,e)=>{if(e.Key==VirtualKey.Enter){e.Handled=true;_=Run(Find);}};
        line.KeyDown+=(sender,e)=>{if(e.Key==VirtualKey.Enter){e.Handled=true;_=Run(GoLine);}};
        var find=Pair(search,IconBtn("\uE721","查找下一处",Find),gap:4);
        var go=Row(4,line,IconBtn("\uE751","跳转行号",GoLine));
        var bar=Split(Pair(find,go),editActions,1,0,548);
        var heading=Split(modes,actions,1,0,634);
        var editorHost=CreateEditor();
        var edit=Card(Col(8,heading,Pair(hint,caret),Pair(diagnostic,locateError),stale,legacy,bar,editorHost),13);
        Button Go(string label,string page,string? key=null)=>Btn(label,()=>{C.Go(page,key);return Task.CompletedTask;});
        var links=Split(Row(5,Go("系统设置","settings","network"),Go("代理节点","nodes"),Go("策略组","policies")),
            Row(5,Go("分流规则","rules","rules"),Go("规则集","rules","resources"),Go("DNS 服务","dns","settings")),1,0,566);
        FrameworkElement visual=Card(Split(Txt("可视化配置",14,true),links,0,1,730),13);
        var root=Col(Gap,navigation,edit,visual);
        tools=root;
        Shortcut(root,VirtualKey.S,()=>Operation(Save));
        Shortcut(root,VirtualKey.F,()=>{search.Focus(FocusState.Keyboard);search.SelectAll();return Task.CompletedTask;});
        Shortcut(root,VirtualKey.G,()=>{line.Focus(FocusState.Keyboard);line.SelectAll();return Task.CompletedTask;});
        return root;
    }
    void Shortcut(UIElement root,VirtualKey key,Func<Task> fn)
    {
        var a=new KeyboardAccelerator{Key=key,Modifiers=VirtualKeyModifiers.Control};
        a.Invoked+=(sender,args)=>{args.Handled=true;if(Active&&!locked)_=Run(fn);};root.KeyboardAccelerators.Add(a);
    }
    public override async Task Refresh(bool force)
    {
        if(locked || !Active || leaving)return;
        if(revision!=C.Revision && !Dirty) await Operation(()=>Dirty?Task.CompletedTask:Load());
        else Metadata();
    }
    public override void Leave()
    {
        leaving=true; StopCheck();C.SetDirty(false);
        if(viewport!=null)viewport.ViewChanged-=ViewportChanged;
    }
    void StopCheck(){pending?.Cancel();pending?.Dispose();pending=null;}
    async Task Operation(Func<Task> action,bool discard=false)
    {
        if(!Active||leaving||locked)return;
        if(syncFailed&&!discard)throw new InvalidOperationException("编辑器内容无法完整读取。请先手动复制原文，再取消更改。");
        locked=true;
        StopCheck();
        try
        {
            tools.IsHitTestVisible=false;
            ReadOnly(true);
            // Committing an IME composition can raise TextChanging as the
            // control is locked. Flush that final text before taking a snapshot.
            if(!syncFailed && view!=Mihomo && revision>0)Edited(flush:true);
            if(!syncFailed || discard)await action();
        }
        catch(Codec.Problem ex) when (Active) { ShowError(ex.Message,ex.Offset); }
        catch(KatError ex) when (Active)
        {
            string path=ex.Error.Str("path");int pos=-1;
            if(path.Length is >0 and <240)
            {
                if(view==Mihomo)
                {
                    var match=Outline.LastOrDefault(item=>path.StartsWith(item.Path,StringComparison.Ordinal));
                    path=match.Preview??"";
                }
                try{pos=Codec.Locate(content,ViewFormat,path,true);}catch(Codec.Problem){}
            }
            ShowError(ex.Message,pos);
        }
        finally
        {
            locked=false;
            if(Active&&!leaving)
            {
                tools.IsHitTestVisible=true;
                ReadOnly(syncFailed || view==Mihomo || revision<=0);
                syncing=true;
                try{level.SelectedIndex=logIndex;}finally{syncing=false;}
                Metadata();
                if(checking && view!=Mihomo && !syncFailed)CheckLater();
            }
        }
    }
    async Task Load()
    {
        var (rev,text,fmt)=(C.Revision,C.Raw,C.Format);
        if(rev==0)SetView(Mihomo,"",null);
        else await Show(text,fmt,view);
        if(!Active||leaving)return;
        revision=rev;original=text;originalFormat=fmt;draftName="";explicitFormat=false;
    }
    void Metadata()
    {
        if(leaving)return;
        bool dirty=Dirty, migrate=Migrate;
        if(C.Dirty!=dirty)C.SetDirty(dirty);
        filename.Text=revision<=0 ? "未连接配置文档" : draftName.Length>0 ? draftName : "kat-client."+format;
        var count=display.Length==0 ? 0 : 1+display.AsSpan().Count('\n');
        state.Text=$"{(!C.Connected ? "未连接" : invalid ? "格式错误" : dirty ? "未保存" : "已保存")}  ·  {format.ToUpperInvariant()}  ·  {count:N0} 行";
        stale.Visibility=revision>0 && revision!=C.Revision && C.Dirty ? Visibility.Visible : Visibility.Collapsed;
        hint.Text=view switch { Mihomo=> (previewError!=null?"已保存配置（草稿无效）":dirty?"草稿":"当前配置")+" · Mihomo 只读视图（包含凭据）",
            CoreJson=>"核心 JSON · 保留订阅快照 · Ctrl+S 保存", _=>"配置原文 · 含订阅及凭据 · Ctrl+S 保存" };
        if(migrate)hint.Text+=" · 保存后转为 JSON";
        save.IsEnabled=!syncFailed && !invalid && C.Connected && revision>0 && revision==C.Revision && (dirty || migrate || legacy.Visibility==Visibility.Visible);
        discard.IsEnabled=dirty;
        pretty.IsEnabled=revision>0 && !syncFailed && view!=Mihomo;
        convert.IsEnabled=revision>0 && !syncFailed && previewError==null;
        convert.Content=format=="json"?"转 YAML":"转 JSON";
        for(int i=0;i<views.Length;i++)
        {
            views[i].Opacity=i==view?1:.68;
            AutomationProperties.SetHelpText(views[i],i==view?"当前视图":"切换视图");
        }
        UpdateCaret();
    }
    void Details(JsonObject? d)
    {
        var kernel=d.Get("kernel");
        for(int i=0;i<sections.Length;i++)
        {
            var item=Outline[i];var parent=item.Count switch {"servers"=>kernel.Get("dns"),"rules"=>kernel.Get("routing"),_=>kernel};
            sections[i].Content=item.Label+(item.Count==null || d==null ? "" : $"  {(parent.Get(item.Count) as JsonArray)?.Count??0}");
        }
        syncing=true;
        try { logIndex=Array.IndexOf(Levels,kernel.Get("log").Str("level","info"));level.SelectedIndex=logIndex;level.IsEnabled=d!=null && previewError==null; }
        finally { syncing=false; }
        legacy.Visibility=previewError==null && Advanced(d)?Visibility.Visible:Visibility.Collapsed;
    }
    void ClearError()
    {
        errorAt=-1;diagnostic.Visibility=locateError.Visibility=Visibility.Collapsed;
    }
    void ShowError(string message,int offset=-1)
    {
        diagnostic.Text=message;diagnostic.Visibility=Visibility.Visible;errorAt=offset;QueueGutter();
        locateError.Visibility=offset>=0 ? Visibility.Visible : Visibility.Collapsed;
    }
    async Task Show(string source,string fmt,int mode,string? imported=null)
    {
        var result=await Task.Run(()=>{
            JsonObject? d=null;Codec.Problem? error=null;
            try{d=Codec.Parse(source,fmt);}catch(Codec.Problem ex)when(mode==Source){error=ex;}
            var body=mode switch { Mihomo=>ConfigMihomo.Project(d!),CoreJson=>Codec.CoreJson(d!),_=>source };
            return (d,body,error);
        });
        if(!Active||leaving)return;
        if(imported!=null && revision!=C.Revision)throw new InvalidOperationException("载入期间配置已变化，请重新导入。");
        SetView(mode,result.body,result.d,sourceFormat:fmt);
        raw=source;
        if(imported!=null){draftName=imported;explicitFormat=false;}
        if(result.error!=null){invalid=true;ShowError(result.error.Message,result.error.Offset);}
    }
    void SetView(int mode,string body,JsonObject? d,string? basis=null,string? preview=null,Codec.Problem? issue=null,string? sourceFormat=null)
    {
        // Only publish the new draft after the native control has round-tripped
        // its text. A failed projection must not replace the user's last draft.
        var previous=display;
        display=Normalize(body);
        try{SetEditor();}
        catch(Codec.Problem){display=previous;SetEditor();throw;}
        if(sourceFormat!=null)format=sourceFormat;
        view=mode;version++;content=body;baseCore=basis??(mode==CoreJson?body:"");
        previewCore=preview;previewError=mode==Mihomo?issue:null;checking=false;invalid=issue!=null;
        ClearError();Details(d);
        if(issue!=null)ShowError("核心 JSON："+issue.Message,mode==CoreJson?issue.Offset:-1);
        if(body.Length>0)_=Run(()=>Highlight(version));
    }
    Task<string> Complete()
    {
        var text=raw;var fmt=format;var core=CoreEdit;
        return core!=null ? Task.Run(()=>Codec.MergeCore(text,fmt,core)) : Task.FromResult(raw);
    }
    async Task ChangeView(int mode)
    {
        if(mode==view || revision<=0)return;
        // A read-only preview is not a save or a format operation. Keep even
        // malformed JSON, its whitespace, and its original dirty baseline.
        if(view==CoreJson && mode==Mihomo && CoreEdit is string edited)
        {
            var accepted=C.Doc;
            var result=await Task.Run(()=>{
                JsonObject doc;Codec.Problem? error=null;
                try{doc=Codec.ParseCore(edited);}catch(Codec.Problem ex){doc=accepted;error=ex;}
                return (doc,body:ConfigMihomo.Project(doc),error);
            });
            if(Active)SetView(Mihomo,result.body,result.doc,baseCore,edited,result.error);
            return;
        }
        if(view==Mihomo && mode==CoreJson && previewCore is string draft)
        {
            var d=previewError==null ? await Task.Run(()=>Codec.ParseCore(draft)) : null;
            if(Active)SetView(CoreJson,draft,d,baseCore,null,previewError);
            return;
        }
        await Show(await Complete(),format,mode);
    }
    void CheckLater()
    {
        StopCheck();checking=true;pending=new();var ct=pending.Token;var when=version;
        var body=content;var fmt=ViewFormat;bool core=view==CoreJson;
        _=Run(async()=>{
            try
            {
                await Task.Delay(420,ct);
                var d=await Task.Run(()=>core?Codec.ParseCore(body):Codec.Parse(body,fmt),ct);
                if(!ct.IsCancellationRequested && Active && version==when){checking=false;Details(d);Metadata();}
            }
            catch(OperationCanceledException)when(ct.IsCancellationRequested){}
            catch(Codec.Problem ex)
            {
                if(!ct.IsCancellationRequested && Active && version==when){checking=false;invalid=true;Details(null);ShowError(ex.Message,ex.Offset);Metadata();}
            }
        });
    }
    async Task<(string Text,string Format)> Candidate()
    {
        if(!Migrate)return (await Complete(),format);
        var text=raw;var fmt=format;var core=CoreEdit;
        // Do not patch a complex YAML layout only to discard it. Validate
        // and apply the same JSON candidate, keeping the YAML draft intact.
        return (await Task.Run(()=>Codec.MigrateCore(text,fmt,core)),"json");
    }
    async Task Validate()
    {
        var (text,fmt)=await Candidate();
        var d=await Task.Run(()=>Codec.Parse(text,fmt));
        if(!Active)return;
        Details(d);
        var response=await C.Core("document.validate",new{text,format=fmt});
        if(!Active)return;
        if(!response.Flag("valid") || response.Str("format")!=fmt)throw new InvalidOperationException("内核未确认配置有效或格式不匹配，请重试。");
        ClearError();
        if(response.Flag("advanced_dns")||Advanced(d)) ShowError("此配置包含已停用的高级 DNS，请先选择新模式。");
        else Toast("配置已通过内核验证，未写入文件。");
    }
    async Task Save()
    {
        if(!C.Connected||revision<=0)throw new InvalidOperationException("配置未连接");
        if(revision!=C.Revision)throw new InvalidOperationException("已保存的配置有变化，请先核对草稿。");
        if(!save.IsEnabled)return;
        var rev=revision;
        if(Migrate && (!await Confirm("转为 JSON 并保存？","JSON 不保留 YAML 注释和标量样式。如要保留原格式，请取消并在「配置原文」中保存。","转为 JSON")||!Active))return;
        var (text,fmt)=await Candidate();
        var d=await Task.Run(()=>Codec.Parse(text,fmt));
        if(!Active)return;
        if(Advanced(d))
        {
            Details(d);
            if(!await ChooseDns(text,fmt,d,true) || !Active)return;
            text=raw;
        }
        if(draftName.Length>0 && !await Confirm("应用导入的配置？","这会替换已保存配置及其订阅信息。如需保留原文，请先导出。","保存并应用"))return;
        if(!Active)return;
        await C.Apply(text,fmt,rev);
        if(!Active)return;
        await Load();
        if(Active)Toast("配置已保存并应用。");
    }
    async Task Discard()
    {
        if(Dirty&&!await Confirm("取消更改？","将放弃所有未保存的配置更改，并恢复已保存配置。","放弃更改"))return;
        if(Active)await Load();
    }
    async Task Pretty()
    {
        if(view==Mihomo){Toast("只读视图无需格式化，请切换到核心 JSON 或配置原文。");return;}
        var body=content;var fmt=ViewFormat;
        string formatted=await Task.Run(()=>Codec.Format(body,fmt));
        if(!Active)return;
        if(view==CoreJson)
        {
            var d=await Task.Run(()=>Codec.ParseCore(formatted));
            if(Active)SetView(CoreJson,formatted,d,baseCore);
        }
        else await Show(formatted,fmt,Source);
    }
    async Task ConvertFormat()
    {
        string to=format=="json"?"yaml":"json";
        var message=to=="json"?"JSON 无法保留 YAML 注释及标量样式。建议先导出原文。":"将重排完整配置（包括订阅信息），保留字段和数值。";
        if(!await Confirm("转为 "+to.ToUpperInvariant()+" 草稿？",message+"保存后才生效。","转换")||!Active)return;
        var fmt=format;var core=CoreEdit;var text=raw;
        var converted=await Task.Run(()=>to=="json" ? Codec.MigrateCore(text,fmt,core) :
            Codec.Convert(core==null?text:Codec.MergeCore(text,fmt,core),fmt,to));
        if(Active){await Show(converted,to,Source);explicitFormat=true;}
    }
    async Task SetLevel(string value)
    {
        var text=await Complete();var fmt=format;
        if(!Active)return;
        var next=await Task.Run(()=>{
            var d=Codec.Parse(text,fmt);var k=d["kernel"]!.AsObject();
            if(k["log"]!=null && k["log"] is not JsonObject)throw new Codec.Problem("kernel.log 应为对象，请使用原文编辑");
            k["log"]??=new JsonObject(); k["log"]!["level"]=value;
            return Codec.Patch(text,fmt,d);
        });
        if(Active)await Show(next,fmt,view);
    }
    static bool Advanced(JsonObject? d) =>
        d.Get("kernel").Get("dns") is JsonObject dns && (dns.ContainsKey("hosts")||dns.ContainsKey("rules")||dns.ContainsKey("nameserver-policy")) ||
        d.Get("client").Get("tun_dns") is JsonObject tun && (tun.ContainsKey("remote")||tun.ContainsKey("fake_ip")||tun.ContainsKey("fake_ip_filter"));
    async Task ResolveDns()
    {
        var text=await Complete();var fmt=format;var d=await Task.Run(()=>Codec.Parse(text,fmt));
        if(Active && Advanced(d))await ChooseDns(text,fmt,d);
    }
    async Task<bool> ChooseDns(string text,string fmt,JsonObject d,bool saving=false)
    {
        var saved=d["kernel"].Get("dns");
        var entries=saved.Strings("servers").ToArray();
        if(entries.Length==0 && saved.Str("server") is {Length:>0} single)entries=[single];
        var addresses=Input("DNS 服务器（每行一个）",string.Join("\r\n",entries.Where(s=>s!="system")),true);
        addresses.Visibility=Visibility.Collapsed;addresses.MaxHeight=210;
        var mode=Pick("请选择 DNS",["系统 DNS","自定义 DNS"],-1,i=>addresses.Visibility=i==1?Visibility.Visible:Visibility.Collapsed);
        string? patched=null;
        var prompt=Col(10,Note("替换已停用的高级 DNS 字段；其余设置和原文草稿将保留。保存后生效。"),mode,addresses);
        if(!await Dialog("选择 DNS 模式",prompt,saving?"替换并保存":"替换到草稿","取消",async()=>{
            var servers=addresses.Text.Split(['\r','\n'],StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries);
            if(mode.SelectedIndex<0)throw new InvalidOperationException("请选择 DNS 模式");
            if(mode.SelectedIndex==1 && (servers.Length==0||servers.Contains("system")))throw new InvalidOperationException("请填写自定义 DNS 服务器，不能与系统 DNS 混用。");
            if(mode.SelectedIndex==1 && servers.Length>16)throw new InvalidOperationException("最多 16 个 DNS 服务器。");
            var copy=d.DeepClone().AsObject();var client=copy["client"]!;var kernel=copy["kernel"]!;
            if(client["tun_dns"] is JsonObject old)
            {
                old.Remove("remote");old.Remove("fake_ip");old.Remove("fake_ip_filter");
                if(old.Count==0)client.AsObject().Remove("tun_dns");
            }
            kernel["dns"]??=new JsonObject();var dns=kernel["dns"]!.AsObject();
            foreach(var key in new[]{"hosts","rules","nameserver-policy","server","servers"})dns.Remove(key);
            if(mode.SelectedIndex==0)dns["server"]="system";
            else {var list=new JsonArray();foreach(var s in servers)list.Add(s);dns["servers"]=list;}
            patched=await Task.Run(()=>Codec.Patch(text,fmt,copy));
        })||!Active||patched==null)return false;
        await Show(patched,fmt,view);
        return true;
    }

    // RichEdit internally uses a CR paragraph mark, and some versions expose
    // a final EOP. Check the projection before enabling editing. Never treat a
    // control's normalized text as the accepted document.
    FrameworkElement CreateEditor()
    {
        var panel=new Grid{Height=525};
        foreach (var control in new Control[]{editor,plain})
        {
            control.FontFamily=new FontFamily("Cascadia Mono, Consolas, Microsoft YaHei UI");
            control.FontSize=14;control.Padding=new Thickness(12,9,12,9);
            ScrollViewer.SetHorizontalScrollBarVisibility(control,ScrollBarVisibility.Auto);
            ScrollViewer.SetVerticalScrollBarVisibility(control,ScrollBarVisibility.Auto);
            ScrollViewer.SetHorizontalScrollMode(control,ScrollMode.Enabled);
            AutomationProperties.SetName(control,"配置原文");panel.Children.Add(control);
        }
        editor.IsSpellCheckEnabled=editor.IsTextPredictionEnabled=false;
        editor.TextWrapping=TextWrapping.NoWrap;editor.ClipboardCopyFormat=RichEditClipboardFormat.PlainText;
        plain.IsSpellCheckEnabled=plain.IsTextPredictionEnabled=false;
        plain.AcceptsReturn=true;plain.TextWrapping=TextWrapping.NoWrap;plain.Visibility=Visibility.Collapsed;
        ReadOnly(true);
        editor.TextChanging+=(_,e)=>{if(e.IsContentChanging&&!fallback)Edited();};
        plain.TextChanging+=(_,_)=>{if(fallback)Edited();};
        editor.SelectionChanged+=(_,_)=>UpdateCaret();plain.SelectionChanged+=(_,_)=>UpdateCaret();
        editor.Loaded+=(_,_)=>{
            if(viewport!=null)viewport.ViewChanged-=ViewportChanged;
            viewport=ScrollHost(editor);
            if(viewport!=null)viewport.ViewChanged+=ViewportChanged;
            QueueGutter();
        };
        return Pair(gutter,panel,0,1,5);
    }
    static ScrollViewer? ScrollHost(DependencyObject root)
    {
        if(root is ScrollViewer found)return found;
        for(int i=0;i<VisualTreeHelper.GetChildrenCount(root);i++)
            if(ScrollHost(VisualTreeHelper.GetChild(root,i)) is ScrollViewer child)return child;
        return null;
    }
    void ViewportChanged(object? sender,ScrollViewerViewChangedEventArgs args)=>QueueGutter();
    void QueueGutter()
    {
        if(gutterQueued||leaving||!editor.IsLoaded)return;
        gutterQueued=editor.DispatcherQueue.TryEnqueue(()=>{
            gutterQueued=false;
            if(leaving || !Active)return;
            try {DrawGutter();}
            catch(Exception){gutter.Visibility=Visibility.Collapsed;} // No layout coordinates during template replacement.
        });
    }
    // Realized rows only. Use native line coordinates rather than assuming a
    // fixed line height (CJK fallback, emoji, scaling and accessibility fonts).
    void DrawGutter()
    {
        if(viewport==null||fallback){gutter.Visibility=Visibility.Collapsed;return;}
        var doc=editor.TextDocument;
        const PointOptions options=PointOptions.ClientCoordinates|PointOptions.AllowOffClient;
        int first=Math.Clamp(doc.GetRangeFromPoint(new Windows.Foundation.Point(12,10),options).StartPosition,0,display.Length);
        int start=display.AsSpan(0,first).LastIndexOf('\n')+1;
        int row=display.AsSpan(0,start).Count('\n')+1;
        int cursor=Cursor, error=errorAt<0?-1:Normalize(content[..Math.Min(errorAt,content.Length)]).Length;
        int count=0;
        while(start<=display.Length && count<45)
        {
            doc.GetRange(start,start).GetRect(options,out var rect,out _);
            if(rect.Y>=editor.ActualHeight || rect.Height<=0)break;
            int end=display.IndexOf('\n',start);if(end<0)end=display.Length;
            if(rect.Y>=0 && rect.Bottom<=editor.ActualHeight)
            {
                if(count>=gutter.Children.Count)
                {
                    var item=Txt("",12,false,true);item.TextAlignment=TextAlignment.Right;item.Width=gutter.Width;
                    gutter.Children.Add(item);
                }
                var label=(TextBlock)gutter.Children[count++];
                label.Visibility=Visibility.Visible;label.Height=rect.Height;
                label.Text=(error>=start&&error<=end?"! ":"")+row;
                label.Opacity=cursor>=start && cursor<=end?1:.64;
                Canvas.SetTop(label,rect.Y);
            }
            start=end+1;row++;
        }
        for(int i=count;i<gutter.Children.Count;i++)gutter.Children[i].Visibility=Visibility.Collapsed;
        gutter.Visibility=count==0?Visibility.Collapsed:Visibility.Visible;
    }
    void ReadOnly(bool value){editor.IsReadOnly=value;plain.IsReadOnly=value;}
    static string Normalize(string s)=>s.Replace("\r\n","\n").Replace('\r','\n');
    string ReadRich()
    {
        editor.TextDocument.GetText(TextGetOptions.UseLf,out var text);
        text=Normalize(text);
        return extraEop && text.EndsWith('\n') ? text[..^1] : text;
    }
    void SetEditor()
    {
        syncing=true;
        try
        {
            ReadOnly(false);extraEop=false;
            try
            {
                editor.TextDocument.SetText(TextSetOptions.None,display.Replace('\n','\r'));
                var visible=ReadRich();extraEop=visible.Length==display.Length+1 && visible.EndsWith('\n');
                fallback=(extraEop ? visible[..^1] : visible)!=display;
                editor.TextDocument.ClearUndoRedoHistory();editor.TextDocument.Selection.SetRange(0,0);
            }
            catch(System.Runtime.InteropServices.COMException){fallback=true;}
            if(fallback)
            {
                plain.Text=display;plain.Select(0,0);
                if(Normalize(plain.Text)!=display)throw new Codec.Problem("编辑器无法无损显示当前文本，已停止编辑。请检查编码或长度。");
            }
            editor.Visibility=fallback?Visibility.Collapsed:Visibility.Visible;
            plain.Visibility=fallback?Visibility.Visible:Visibility.Collapsed;
            syncFailed=false;
        }
        catch(Exception)
        {
            syncFailed=true;
            throw new Codec.Problem("编辑器无法无损显示当前文本，已停止编辑。请检查编码或长度。");
        }
        finally {ReadOnly(true);syncing=false;}
    }
    static int RawIndex(string source,int normalized)
    {
        int p=0;
        for(; normalized>0 && p<source.Length; normalized--)
        {
            if(source[p++]=='\r' && p<source.Length && source[p]=='\n')p++;
        }
        return p;
    }
    static string Splice(string original,string oldDisplay,string current)
    {
        if(original==oldDisplay)return current;
        int a=0,b=0,m=Math.Min(oldDisplay.Length,current.Length);
        while(a<m && oldDisplay[a]==current[a])a++;
        while(a+b<m && oldDisplay[^(b+1)]==current[^(b+1)])b++;
        var insert=current[a..(current.Length-b)];
        string eol=original.Contains("\r\n")?"\r\n":original.Contains('\n')?"\n":"\r";
        return original[..RawIndex(original,a)] + insert.Replace("\n",eol) + original[RawIndex(original,oldDisplay.Length-b)..];
    }
    void Edited(bool flush=false)
    {
        if(syncing || (locked&&!flush) || view==Mihomo || !Active || leaving)return;
        try
        {
            var changed=fallback?Normalize(plain.Text):ReadRich();
            if(display==changed)return;
            content=Splice(content,display,changed);
            display=changed;version++;
            if(view==Source)raw=content;
            invalid=false;ClearError();Metadata();
            if(flush)checking=true;else CheckLater();
        }
        catch(Exception)
        {
            syncFailed=true;C.SetDirty(true);ReadOnly(true);discard.IsEnabled=true;save.IsEnabled=false;
            ShowError("无法同步原文。请复制编辑器内的文本后重新载入，避免丢失更改。");
        }
    }
    // Apply colour to a bounded set of tokens when loading a new document.
    // During typing, leave the native undo/redo history and IME composition alone.
    async Task Highlight(long stamp)
    {
        if(fallback || display.Length>1_500_000 || new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast)return;
        var text=display;var fmt=ViewFormat;
        List<Codec.ColorRange> ranges;
        try{ranges=await Task.Run(()=>Codec.ColorRanges(text,fmt,0,Math.Min(text.Length,100000)));}
        catch(Codec.Problem){return;}
        if(!Active||leaving||stamp!=version||fallback)return;
        var doc=editor.TextDocument;
        // RichEdit treats range formatting as a write. Keep this synchronous,
        // version-checked section separate from user input and restore before yielding.
        bool readOnly=editor.IsReadOnly;
        syncing=true;
        try
        {
            if(readOnly)editor.IsReadOnly=false;
            doc.BatchDisplayUpdates();
            try
            {
                foreach(var r in ranges.Take(3000))
                {
                    if(r.Start>=r.End)continue;
                    var rgb=r.Kind switch { 'k'=>Dark?0x8ED8FFu:0x00588Du, 's'=>Dark?0xFFC798u:0x9F4510u,
                        'c'=>Dark?0x99CC96u:0x267338u,'n'=>Dark?0xA5E3CFu:0x006457u,_=>Dark?0xD4BAFFu:0x7331B8u };
                    var color=Windows.UI.Color.FromArgb(255,(byte)(rgb>>16),(byte)(rgb>>8),(byte)rgb);
                    doc.GetRange(r.Start,r.End).CharacterFormat.ForegroundColor=color;
                }
                doc.ClearUndoRedoHistory();
            }
            finally {doc.ApplyDisplayUpdates();}
        }
        finally
        {
            try{if(readOnly)editor.IsReadOnly=true;}
            finally{syncing=false;}
        }
    }
    int Cursor => fallback ? Normalize(plain.Text[..Math.Min(plain.Text.Length,plain.SelectionStart)]).Length : editor.TextDocument.Selection.StartPosition;
    void UpdateCaret()
    {
        if(syncing || leaving || !Active || caret==null)return;
        int p=Math.Clamp(Cursor,0,display.Length);
        var before=display.AsSpan(0,p);
        caret.Text=$"行 {before.Count('\n')+1}  列 {p-before.LastIndexOf('\n')}";
        QueueGutter();
    }
    void Jump(int rawOffset,int length=0)
    {
        if(rawOffset<0){Toast("当前视图中没有此配置段。");return;}
        int start=Normalize(content[..Math.Min(content.Length,rawOffset)]).Length;
        if(length<=0)
        {
            start=display.AsSpan(0,start).LastIndexOf('\n')+1;
            int end=display.IndexOf('\n',start);length=(end<0?display.Length:end)-start;
        }
        int finish=Math.Min(display.Length,start+length);
        if(fallback)
        {
            int a=RawIndex(plain.Text,start);plain.Focus(FocusState.Programmatic);
            plain.Select(a,RawIndex(plain.Text,finish)-a);
        }
        else
        {
            editor.Focus(FocusState.Programmatic);
            var selection=editor.TextDocument.Selection;selection.SetRange(start,finish);selection.ScrollIntoView(PointOptions.Start);
        }
        UpdateCaret();
    }
    async Task Locate(int i)
    {
        var stamp=version;var path=view==Mihomo?Outline[i].Preview:Outline[i].Path;
        var text=content;var fmt=ViewFormat;
        var p=path.Length==0?0:await Task.Run(()=>Codec.Locate(text,fmt,path));
        if(Active && version==stamp)Jump(p);
    }
    Task Find()
    {
        if(search.Text.Length==0){search.Focus(FocusState.Keyboard);return Task.CompletedTask;}
        int start=Math.Min(display.Length,Cursor+1);
        int p=display.IndexOf(search.Text,start,StringComparison.OrdinalIgnoreCase);
        if(p<0)p=display.IndexOf(search.Text,StringComparison.OrdinalIgnoreCase);
        if(p<0)Toast("未找到匹配文本。");else Jump(RawIndex(content,p),search.Text.Length);
        return Task.CompletedTask;
    }
    Task GoLine()
    {
        if(!int.TryParse(line.Text,out int number)||number<1 || number>1+display.AsSpan().Count('\n'))throw new InvalidOperationException("行号超出范围。");
        int p=0;while(--number>0)p=display.IndexOf('\n',p)+1;
        Jump(RawIndex(content,p));return Task.CompletedTask;
    }

    async Task Export()
    {
        if(!C.Connected || revision<=0)throw new InvalidOperationException("请先连接配置文档。");
        if(!await Confirm("导出已保存配置？","导出文件包含节点凭据及订阅信息。未保存草稿不会被导出，请妥善保管文件。","导出")||!Active)return;
        var result=await C.Host("document_export");
        if(Active&&result.Flag("saved"))Toast("已导出配置。");
    }
}
