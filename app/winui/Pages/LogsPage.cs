using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using System.Text.Json.Nodes;
using static Kat.Native.ConnectionsView;

namespace Kat.Native;

internal sealed class LogsPage : KatPage
{
    readonly ConnectionsPoll poll;
    public LogsPage(KatWindow c) : base(c) { poll = new(c,this); }
    enum Kind { Connection, Kernel, Events }
    sealed class State
    {
        internal long Instance, Cursor, Dropped;
        internal int Filter;
        internal double Offset;
        internal bool Paused, Following = true;
        internal string Query = "", Error = "";
        internal string? Selected;
        internal TextBox Search = null!;
        internal FrameworkElement Filters = null!;
    }
    const int Keep = 2000;
    static readonly string[] Outcome = ["all","ok","error","rejected","idle"];
    static readonly string[] Outcomes = ["全部","成功","失败","拒绝","未传输"];
    static readonly string[] Level = ["all","info","warn","error","debug"];
    static readonly string[] Levels = ["全部","info","warn","error","debug"];
    readonly State[] states = [new(),new(),new()];
    readonly LogsConnections connections = new();
    readonly List<JsonObject> kernel = new();
    LogsEvent[] events = [];
    string[] diagnosticErrors = [];
    bool diagnosticsLoaded, diagnosticsLoading, lastConnected;
    long epoch;
    Kind kind;
    State Current => states[(int)kind];
    ConnectionsView table = null!;
    ToggleButton[] tabs = [];
    Border searchHost = null!, filterHost = null!;
    Button pause = null!;
    ContentControl clear = null!;
    StackPanel streamTools = null!, eventTools = null!;
    TextBlock stats = null!, errors = null!, history = null!;

    public override FrameworkElement Build(string? target)
    {
        kind = target switch { "kernel" => Kind.Kernel, "events" => Kind.Events, _ => Kind.Connection };
        table = new(C,Btn,Copy,() => Active,Render);
        var tabsHost = Row(4);
        tabs = new[] { "连接日志", "内核日志", "事件" }.Select((name,i) => {
            var b = ConnectionsList.Tab(name);
            b.Click += (_,_) => _ = Run(() => SwitchTab((Kind)i));
            tabsHost.Children.Add(b);
            return b;
        }).ToArray();
        searchHost = new Border(); filterHost = new Border();
        foreach (Kind tab in Enum.GetValues<Kind>())
        {
            var state = states[(int)tab];
            state.Search = Input(tab switch { Kind.Connection => "搜索连接日志", Kind.Kernel => "搜索内核日志", _ => "搜索事件 / 诊断码" });
            state.Search.TextChanged += (_,_) => _ = Run(() => {
                state.Query = state.Search.Text.Trim();
                if (kind == tab) QueryChanged();
                return Task.CompletedTask;
            });
            state.Filters = BuildFilters(tab,state);
        }
        pause = Btn("暂停",TogglePause);
        clear = new ContentControl { Content = Btn("清空",Clear), IsTabStop = false };
        streamTools = Row(6,pause,clear);
        eventTools = Row(6,Btn("刷新诊断",() => Refresh(true)),Btn("导出诊断",async () => {
            var result = await C.Host("diagnostics_export");
            if (Active && result.Flag("saved")) Toast("诊断文件已导出");
        }));
        var actions = Row(0,streamTools,eventTools);
        stats = Txt("",12,false,true); errors = Note(""); history = Note("");
        var search = ConnectionsList.Tools(Width,tabsHost,searchHost,386,0,1);
        stats.MaxWidth = 125;
        var filters = ConnectionsList.Tools(Width,filterHost,Row(8,stats,actions),420);
        var tools = Col(5,ConnectionsList.Tools(Width,search,filters,826,1,1.23),errors,history);
        Restore(); Render();
        return ConnectionsList.Frame(C,tools,table.Body);
    }
    public override void Leave() { epoch++; poll.Dispose(); table.Release(); kernel.Clear(); events = []; connections.Clear(); }
    FrameworkElement BuildFilters(Kind tab, State state)
    {
        var options = tab == Kind.Connection ? Outcomes : Levels;
        string label = tab == Kind.Connection ? "结果筛选" : tab == Kind.Kernel ? "内核日志等级" : "日志等级筛选";
        return ConnectionsList.Choices(C,label,options,index => {
            state.Filter = index;
            if (kind == tab) QueryChanged();
        });
    }
    void Restore()
    {
        for (int i = 0; i < tabs.Length; i++) tabs[i].IsChecked = i == (int)kind;
        searchHost.Child = Current.Search; filterHost.Child = Current.Filters;
        streamTools.Visibility = kind == Kind.Events ? Visibility.Collapsed : Visibility.Visible;
        eventTools.Visibility = kind == Kind.Events ? Visibility.Visible : Visibility.Collapsed;
        table.Reset(kind == Kind.Kernel,Current.Offset,Current.Selected,Current.Following);
    }
    async Task SwitchTab(Kind tab)
    {
        if (tab == kind) { tabs[(int)kind].IsChecked = true; return; }
        poll.Stop(); epoch++; Current.Offset = table.Offset; Current.Selected = table.Selected; Current.Following = table.Following;
        kind = tab; Restore(); Render(); await Refresh(true);
    }
    void QueryChanged()
    {
        table.Reset(kind == Kind.Kernel,key:table.Selected,following:table.Following); Render();
    }
    async Task TogglePause()
    {
        if (kind == Kind.Events) return;
        poll.Stop(); epoch++; Current.Paused = !Current.Paused; Render();
        if (!Current.Paused) await Refresh(true);
    }
    async Task Clear()
    {
        Kind origin = kind;
        if (origin == Kind.Events || !await Confirm("清空当前日志？","只清空当前视图，保留读取位置，不删除内核记录。","清空") || !Active || kind != origin) return;
        // Ignore late replies without rewinding the cursor, including on resume.
        epoch++;
        if (kind == Kind.Kernel) kernel.Clear(); else connections.Clear();
        table.Reset(kind == Kind.Kernel); Render();
    }
    public override async Task Refresh(bool force)
    {
        if (!Active || !ConnectionsPoll.Visible(C)) return;
        var state = Current;
        if (kind == Kind.Events)
        {
            if (force || !diagnosticsLoaded) await poll.Read(force,() => Diagnostics(state),0);
            return;
        }
        if (state.Paused || !C.Connected || C.Status.Count == 0)
        {
            poll.Stop(); if (force || !C.Connected) Render(); return;
        }
        await poll.Read(force,() => Pull(state,force));
    }
    async Task Pull(State state, bool force)
    {
        bool isKernel = kind == Kind.Kernel;
        long token = ++epoch;
        try
        {
            var pull = C.Core(isKernel ? "logs.kernel" : "logs.connections",new { instance = state.Instance, after = state.Cursor, limit = 500 });
            var snapshot = isKernel ? Task.FromResult<JsonNode?>(null) : C.Core("connections.list",new { closed_limit = 500 });
            // The supplemental flow snapshot is not the log. A transient list
            // failure must not block the cursor and lose events to ring rollover.
            JsonNode? flows = null;
            string warning = "";
            try { flows = await snapshot; }
            catch (Exception e) { warning = ReadError("连接实时流量更新",e); }
            var response = await pull as JsonObject ?? throw new InvalidOperationException("日志响应无效");
            if (!Active || epoch != token || state.Paused || !C.Connected) return;
            var batch = LogsBatch.Read(response,state.Instance,state.Cursor);
            if (batch.Reset)
            {
                if (isKernel) kernel.Clear(); else connections.Clear();
                table.Reset(isKernel);
            }
            var incoming = batch.Entries;
            if (isKernel)
            {
                kernel.AddRange(incoming.Select(x => (JsonObject)x.DeepClone()));
                if (kernel.Count > Keep) kernel.RemoveRange(0,kernel.Count - Keep);
            }
            else connections.Append(incoming,flows,Keep);
            state.Instance = batch.Instance; state.Cursor = batch.Cursor; state.Dropped = batch.Dropped;
            bool unchanged = isKernel && !batch.Reset && !force && incoming.Length == 0 && state.Error == "" && lastConnected;
            state.Error = warning;
            if (unchanged) return;
        }
        catch (Exception e)
        {
            if (!Active || epoch != token) return;
            state.Error = ReadError("日志读取",e);
        }
        Render();
    }
    async Task Diagnostics(State state)
    {
        long token = ++epoch; diagnosticsLoading = true; Render();
        try
        {
            var data = await C.Host("diagnostics_get") as JsonObject ?? throw new InvalidOperationException("无诊断数据");
            if (!Active || epoch != token) return;
            var collected = await Task.Run(() => LogsEvent.Collect(data));
            if (!Active || epoch != token) return;
            events = collected;
            diagnosticErrors = data.Strings("errors").Select(HistoryError).ToArray(); state.Error = "";
            diagnosticsLoaded = !data.Get("history").Flag("loading") && !data.Get("service_history").Flag("loading");
        }
        catch (Exception e)
        {
            if (!Active || epoch != token) return;
            state.Error = ReadError("诊断读取",e);
        }
        finally { if (Active && epoch == token) { diagnosticsLoading = false; Render(); } }
    }
    static string HistoryError(string code) => code switch {
        "LOG_COLLECTION_FAILED" => "部分精简日志未能收集（LOG_COLLECTION_FAILED）",
        "LOG_WRITE_FAILED" => "精简日志有丢弃或写入失败，网络业务未因此停止（LOG_WRITE_FAILED）",
        "DIAGNOSTIC_FIELD_REJECTED" => "诊断字段校验未通过（DIAGNOSTIC_FIELD_REJECTED）",
        "CORE_NOT_READY" => "内核尚未就绪（CORE_NOT_READY）", "CORE_TIMEOUT" => "等待内核响应超时（CORE_TIMEOUT）",
        "CORE_EXITED" => "内核已退出（CORE_EXITED）", "CORE_UNAVAILABLE" => "内核暂不可用（CORE_UNAVAILABLE）",
        "PROXY_CONFLICT" => "系统代理被其它程序更改，已保留外部设置（PROXY_CONFLICT）", _ => code };
    static string Severity(JsonObject e) => e.Str("level") switch { "error" => "error", "warn" => "warn", "debug" => "debug", _ => "info" };
    static string OutcomeLabel(string key) => Array.IndexOf(Outcome,key) is int i && i > 0 ? Outcomes[i] : "—";
    void Render()
    {
        lastConnected = C.Connected;
        table.SyncNames();
        var state = Current;
        string q = state.Query;
        bool Has(string value) => value.Contains(q,StringComparison.OrdinalIgnoreCase);
        bool MatchLevel(JsonObject x) => state.Filter == 0 || Level[state.Filter] == Severity(x);
        bool filtered = q != "" || state.Filter != 0;
        int count;
        switch (kind)
        {
            case Kind.Kernel:
            {
                var shown = kernel.Where(x => MatchLevel(x) && Has(x.Str("message"))).ToList();
                count = shown.Count;
                Line RowAt(int index)
                {
                    var x = shown[index]; string message = x.Str("message"), level = Severity(x);
                    return new(x.Str("seq"),x,message,"","","",level,"",Clock(x.Str("time"),true),level,
                        $"{Clock(x.Str("time"),true,true)}   {level}\n{message}");
                }
                table.Paint(TableMode.Kernel,count,RowAt,key => shown.FindIndex(x => x.Str("seq") == key),filtered ? "没有匹配的记录" : "暂无内核日志");
                break;
            }
            case Kind.Events:
            {
                var shown = events.Where(e => MatchLevel(e.Entry) && (state.Filter == 4 || e.Entry.Str("event") != "runtime.observation") &&
                    (Has(e.Entry.Str("event")) || Has(e.Entry.Str("group")) || Has(table.Label(e.Entry.Str("group"))) ||
                    Has(e.Entry.Str("code")) || Has(e.Evidence) || Has(e.Source))).ToList();
                count = shown.Count;
                Line RowAt(int index)
                {
                    var e = shown[index]; var x = e.Entry;
                    string level = Severity(x), full = Clock(x.Str("time"),date:true), title = Join(table.Label(x.Str("group")),x.Str("event"));
                    string context = Join(x.Str("code"),e.Evidence);
                    return new(e.Key,x,title,context,e.Source,full.Length > 10 ? full[..10] : "",level,x.Str("code"),Clock(x.Str("time")),level,
                        $"{full}   {level}   {e.Source}\n{title}\n{context}".TrimEnd());
                }
                table.Paint(TableMode.Events,count,RowAt,key => shown.FindIndex(x => x.Key == key),
                    diagnosticsLoading ? "加载中…" : filtered ? "没有匹配的记录" : "暂无诊断事件");
                break;
            }
            default:
            {
                var shown = connections.Entries.Where(x => (state.Filter == 0 || x.Data.Str("outcome") == Outcome[state.Filter]) && table.Matches(x.Data,q)).ToList();
                count = shown.Count;
                Line RowAt(int index)
                {
                    var item = shown[index]; var x = connections.Project(item);
                    string bytes = x.Num("up") != null && x.Num("down") != null ? $"↑{Display.Bytes(x.Num("up"))}  ↓{Display.Bytes(x.Num("down"))}" : "—";
                    return table.Flow(item.Key,x,OutcomeLabel(x.Str("outcome")),bytes,log:true,activeId:C.Running && C.Connected ? connections.ActiveId(item) : 0,instance:connections.Instance);
                }
                table.Paint(TableMode.Log,count,RowAt,key => shown.FindIndex(x => x.Key == key),filtered ? "没有匹配的记录" : "暂无连接日志");
                break;
            }
        }
        stats.Text = Join($"{count} 条",state.Paused ? "已暂停" : "",kind != Kind.Events && !C.Connected ? "未连接" : "",
            kind == Kind.Events && diagnosticsLoading ? "正在刷新诊断…" : "",state.Dropped > 0 ? $"内核缓冲区累计覆盖 {state.Dropped} 条" : "");
        ToolTipService.SetToolTip(stats,stats.Text);
        pause.Content = state.Paused ? "继续" : "暂停"; StyleKit.Accessible(pause,(string)pause.Content);
        clear.IsEnabled = kind == Kind.Connection ? connections.Entries.Count != 0 : kernel.Count != 0;
        errors.Text = state.Error; errors.Visibility = errors.Text != "" ? Visibility.Visible : Visibility.Collapsed;
        history.Visibility = kind == Kind.Events && diagnosticErrors.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        history.Text = "历史异常记录：" + string.Join(" · ",diagnosticErrors);
    }
}
