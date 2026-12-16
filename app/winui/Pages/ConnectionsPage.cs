using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Kat.Native.ConnectionsView;

namespace Kat.Native;

internal sealed class ConnectionsPage : KatPage
{
    readonly ConnectionsPoll poll;
    public ConnectionsPage(KatWindow c) : base(c) { poll = new(c,this); }
    enum Sort { Newest, Rate, Traffic }
    sealed record Entry(JsonObject Data, long Id, double? Rate, double Traffic, DateTimeOffset At, string Process, long[] Members)
    {
        public string Group => Process.Trim().ToLowerInvariant();
        public string Key => Id.ToString();
    }
    sealed record Snapshot(string Instance, Entry[] Active, Entry[] Closed, long At);
    sealed record Capture(string Instance, long[] Ids, int Rows);
    sealed record Bucket(string Key, string Name, Entry[] Items, double Rate, double Traffic, DateTimeOffset At);
    sealed record Result(string Key, Entry? Item, Bucket? Group, bool Open = false);
    static readonly Snapshot Empty = new("",[],[],0);
    Snapshot live = Empty;
    Snapshot? frozen;
    Capture? batch;
    bool closed, grouped, paused, closing, syncing;
    int epoch;
    long? requestedId;
    string requestedInstance = "";
    internal static string Link(long id, string instance) => $"active:{id}:{instance}";
    Sort order = Sort.Rate;
    string? process;
    readonly HashSet<string> expanded = new(), collapsed = new();
    string[] processes = [], processLabels = [];
    ConnectionsView table = null!;
    ComboBox filter = null!, sort = null!;
    TextBox search = null!;
    TextBlock stats = null!, error = null!;
    ToggleButton activeTab = null!, closedTab = null!, byProcess = null!;
    Button close = null!, pause = null!;
    ContentControl closeTools = null!;

    public override FrameworkElement Build(string? target)
    {
        closed = target == "closed";
        if (target?.Split(':',3) is ["active",var key,..] parts && long.TryParse(key,out var id) && id > 0)
        { requestedId = id; requestedInstance = parts.Length == 3 ? parts[2] : ""; }
        table = new(C,Btn,Copy,() => Active,Render);
        ToggleButton Toggle(string name, Action change)
        {
            var t = ConnectionsList.Tab(name);
            t.Click += (_,_) => _ = Run(() => { change(); return Task.CompletedTask; });
            return t;
        }
        activeTab = Toggle("活跃",() => SetTab(false)); closedTab = Toggle("已关闭",() => SetTab(true));
        search = Input("搜索连接");
        search.TextChanged += (_,_) => _ = Run(() => { ResetFilter(); return Task.CompletedTask; });
        filter = Pick("进程筛选",["全部进程"],0,i => {
            if (syncing || i > processes.Length) return;
            process = i == 0 ? null : processes[i - 1]; ResetFilter();
        });
        filter.MaxWidth = 320; filter.MinWidth = 0;
        filter.DropDownClosed += (_,_) => _ = Run(() => { Render(); return Task.CompletedTask; });
        sort = Pick("连接排序",[],0,i => {
            if (syncing) return;
            order = i == 0 ? Sort.Newest : closed || i == 2 ? Sort.Traffic : Sort.Rate;
            ResetFilter();
        });
        byProcess = Toggle("按进程", () => {
            grouped = !grouped; process = null; var key = table.Selected;
            table.Reset(key:key); collapsed.Clear();
            if (key != null)
            {
                var hit = Source().FirstOrDefault(x => x.Key == key);
                if (hit != null) { expanded.Add(hit.Group); table.Reveal(key); }
            }
            Render();
        });
        pause = Btn("暂停", async () => {
            if (!C.Running || closing) return;
            epoch++; paused = !paused; poll.Stop();
            if (paused && frozen != null) live = frozen;
            frozen = null; Render();
            if (!paused) await Refresh(true);
        });
        close = Btn("关闭全部", () => Disconnect(batch,process != null || search.Text.Trim() != "" ? "匹配的连接" : "全部活跃连接"));
        closeTools = new ContentControl { Content = close, IsTabStop = false };
        stats = Txt("",12,false,true); error = Note("");
        var tabs = Row(3,activeTab,closedTab);
        var query = ConnectionsList.Tools(Width,tabs,search,365,0,1);
        var criteria = Pair(filter,Row(6,sort,byProcess),1,0,6);
        var selectors = ConnectionsList.Tools(Width,query,criteria,690,1.15,1);
        var actions = Row(6,closeTools,pause);
        var tools = ConnectionsList.Tools(Width,selectors,actions,890);
        var controls = Col(4,tools,stats,error);
        table.Body.PointerEntered += (_,e) => _ = Run(() => {
            if (frozen == null && !closed && !paused && !closing && live.Active.Length > 0 && e.Pointer.PointerDeviceType == Microsoft.UI.Input.PointerDeviceType.Mouse)
            { frozen = live; Render(); }
            return Task.CompletedTask;
        });
        table.Body.PointerExited += (_,_) => _ = Run(() => { if (frozen != null) { frozen = null; Render(); } return Task.CompletedTask; });
        SetSort(); Render();
        return ConnectionsList.Frame(C,controls,table.Body);
    }
    public override void Leave() { epoch++; poll.Dispose(); table.Release(); frozen = null; batch = null; live = Empty; }
    Entry[] Source() => closed ? live.Closed : (frozen ?? live).Active;
    void ResetFilter()
    {
        table.Reset(key:table.Selected); requestedId = null; collapsed.Clear(); Render();
    }
    void SetTab(bool next)
    {
        if (next == closed) { Render(); return; }
        closed = next; frozen = null; requestedId = null; table.Reset(); SetSort(); Render();
    }
    void SetSort()
    {
        syncing = true;
        try
        {
            sort.ItemsSource = closed ? new[] { "按最新", "按流量" } : new[] { "按最新", "按速率", "按流量" };
            sort.SelectedIndex = closed ? order == Sort.Newest ? 0 : 1 : (int)order;
        }
        finally { syncing = false; }
    }
    void UpdateProcesses(Entry[] entries)
    {
        if (filter.IsDropDownOpen) return;
        var options = entries.GroupBy(x => x.Process).Select(g => (Name:g.Key,Count:g.Count()))
            .OrderByDescending(x => x.Count).ThenBy(x => x.Name).ToList();
        if (process != null && !options.Any(o => o.Name == process)) options.Add((process,0));
        var names = options.Select(x => x.Name).ToArray();
        var labels = options.Select(x => $"{(x.Name == "" ? "未知" : x.Name)} ({x.Count})").Prepend("全部进程").ToArray();
        syncing = true;
        try
        {
            if (!processLabels.SequenceEqual(labels) || !processes.SequenceEqual(names))
            { processes = names; processLabels = labels; filter.ItemsSource = labels; }
            int choice = process == null ? 0 : Array.IndexOf(processes,process) + 1;
            if (filter.SelectedIndex != choice) filter.SelectedIndex = choice;
        }
        finally { syncing = false; }
    }

    static long[] Members(JsonObject x)
    {
        if (x.Get("member_ids") is not JsonArray { Count: > 0 } ids) return [];
        var members = new long[ids.Count];
        for (int i = 0; i < ids.Count; i++)
        {
            if (ids[i] is not JsonValue n || n.GetValueKind() != JsonValueKind.Number || !long.TryParse(n.ToJsonString(),out var id) || id is <= 0 or > 9007199254740991) return [];
            members[i] = id;
        }
        return members.Contains(x.Int("id")) ? members : [];
    }
    static Snapshot ReadSnapshot(JsonObject data, Snapshot priorSnapshot)
    {
        long at = Stopwatch.GetTimestamp();
        string instance = data.Get("connection_instance")?.GetValueKind() == JsonValueKind.String ? data.Str("connection_instance") : "";
        double seconds = Stopwatch.GetElapsedTime(priorSnapshot.At,at).TotalSeconds;
        var previous = new Dictionary<long,Entry>();
        if (priorSnapshot.Instance == instance) foreach (var old in priorSnapshot.Active) previous[old.Id] = old;
        Entry Read(JsonObject x, bool ended)
        {
            long id = x.Int("id");
            double? rate = null;
            var down = x.Num("down");
            if (!ended && previous.TryGetValue(id,out var prior) && x.Str("start") == prior.Data.Str("start") &&
                prior.Data.Num("down") is double old && down >= old)
                rate = seconds >= .4 ? (down - old) / seconds : prior.Rate;
            return new(x,id,rate,(x.Num("up") ?? 0) + (down ?? 0),Stamp(x.Str(ended ? "end" : "start")),x.Str("process_name"),ended ? [] : Members(x));
        }
        var active = data.Rows("active").Select(x => Read(x,false)).ToArray();
        return new(instance,active,data.Rows("closed").Select(x => Read(x,true)).ToArray(),at);
    }
    static Capture? CaptureRows(Snapshot snapshot, IReadOnlyCollection<Entry> matches)
    {
        if (string.IsNullOrWhiteSpace(snapshot.Instance) || matches.Count == 0 || matches.Any(x => x.Members.Length == 0)) return null;
        return new(snapshot.Instance,matches.SelectMany(x => x.Members).Distinct().ToArray(),matches.Count);
    }
    async Task Disconnect(Capture? captured, string name)
    {
        if (!Active || captured == null || !C.Connected || !C.Running || C.Busy || closing || closed || error.Text.Length != 0) return;
        closing = true; epoch++; poll.Stop();
        try
        {
            Render();
            if (!await Confirm($"断开{name}？",$"仅断开当前快照内的 {captured.Rows} 条记录（{captured.Ids.Length} 个连接），不影响其他或新建的连接。","断开") || !Active) return;
            if (!C.Running || !C.Connected || C.Busy || captured.Instance != live.Instance) { Toast("连接状态已变化，未执行断开"); return; }
            var result = await C.Core("connections.close",new { connection_instance = captured.Instance, ids = captured.Ids });
            if (!Active) return;
            long n = result.Int("closed"); Toast(n == 0 ? "连接已结束或实例已变化" : $"已断开 {n} 个连接");
            var previous = frozen;
            await Pull(++epoch);
            if (previous != null && frozen == previous && previous.Instance == live.Instance && error.Text.Length == 0)
            {
                // A re-merged live row may already include new connections. Never
                // substitute it into the hover snapshot for a second disconnect.
                var closedIds = captured.Ids.ToHashSet();
                var kept = previous.Active.Where(x => !x.Members.Any(closedIds.Contains)).ToArray();
                frozen = kept.Length == 0 ? null : previous with { Active = kept };
            }
        }
        finally { closing = false; if (Active) { Render(); if (!paused) poll.Resume(); } }
    }
    public override async Task Refresh(bool force)
    {
        if (!Active) return;
        if (!C.Running)
        {
            poll.Stop();
            if (C.Connected && C.Status.Count > 0) requestedId = null;
            epoch++; paused = false; live = Empty; frozen = null; error.Text = ""; table.Reset(); Render(); return;
        }
        if (closing || paused) { if (force) Render(); return; }
        await poll.Read(force,() => Pull(++epoch));
    }
    async Task Pull(int token)
    {
        try
        {
            var reply = await C.Core("connections.list",new { closed_limit = 500 }) as JsonObject ?? throw new InvalidOperationException("连接列表响应无效");
            if (!Active || token != epoch || !C.Running) return;
            if (reply.Get("active") is not JsonArray || reply.Get("closed") is not JsonArray) throw new InvalidOperationException("连接快照不完整");
            var prior = live;
            var next = await Task.Run(() => ReadSnapshot(reply,prior));
            if (!Active || token != epoch || !C.Running) return;
            if (live != Empty && live.Instance != next.Instance) { frozen = null; table.Reset(); }
            live = next; error.Text = "";
        }
        catch (Exception e)
        {
            if (!Active || token != epoch) return;
            error.Text = ReadError("连接列表更新",e);
            if (live == Empty && C.Status.Get("connections") is JsonObject status)
            {
                var fallback = new JsonObject { ["active"] = status.Get("items")?.DeepClone() };
                live = ReadSnapshot(fallback,Empty);
            }
        }
        Render();
    }

    void Render()
    {
        var snapshot = frozen ?? live;
        var entries = Source(); table.SyncNames();
        activeTab.Content = $"活跃 {snapshot.Active.Length}"; closedTab.Content = $"已关闭 {live.Closed.Length}";
        activeTab.IsChecked = !closed; closedTab.IsChecked = closed;
        byProcess.IsChecked = grouped; filter.IsEnabled = !grouped;
        UpdateProcesses(entries);
        string q = search.Text.Trim();
        bool filtered = q.Length != 0 || process != null;
        var mode = closed && order == Sort.Rate ? Sort.Traffic : order;
        var sorted = entries.Where(x => (process == null || x.Process == process) && table.Matches(x.Data,q))
            .OrderByDescending(x => mode == Sort.Rate ? x.Rate ?? -1 : mode == Sort.Traffic ? x.Traffic : 0)
            .ThenByDescending(x => x.At).ThenByDescending(x => x.Id).ToArray();
        var rows = new List<Result>(sorted.Length);
        if (requestedId is long destination && live != Empty && error.Text.Length == 0)
        {
            var hit = requestedInstance.Length > 0 && requestedInstance != live.Instance ? null :
                sorted.FirstOrDefault(x => x.Id == destination || x.Members.Contains(destination));
            if (hit != null) { expanded.Add(hit.Group); table.Reveal(hit.Key); }
            else if (error.Text == "") Toast("该连接已结束或不在当前快照中");
            requestedId = null;
        }
        int buckets = 0;
        if (grouped)
        {
            var groups = sorted.GroupBy(x => x.Group).Select(g => new Bucket(g.Key,g.Key == "" ? "未知进程" : g.First().Process.Trim(),
                g.ToArray(),g.Sum(x => x.Rate ?? 0),g.Sum(x => x.Traffic),g.Max(x => x.At)))
                .OrderByDescending(g => mode == Sort.Newest ? g.At : DateTimeOffset.MinValue)
                .ThenByDescending(g => mode == Sort.Rate ? g.Rate : 0).ThenByDescending(g => g.Traffic)
                .ThenByDescending(g => g.Items.Length).ThenBy(g => g.Name);
            foreach (var g in groups)
            {
                buckets++;
                bool open = expanded.Contains(g.Key) || (q.Length > 0 && g.Items.Length <= 8 && !collapsed.Contains(g.Key));
                rows.Add(new("proc:" + g.Key,null,g,open));
                if (open) rows.AddRange(g.Items.Select(x => new Result(x.Key,x,null)));
            }
        }
        else rows.AddRange(sorted.Select(x => new Result(x.Key,x,null)));
        close.Content = !closed && filtered ? $"关闭匹配 {sorted.Length}" : "关闭全部";
        StyleKit.Accessible(close,close.Content.ToString()!);
        bool canClose = !closed && !closing && C.Connected && C.Running && !C.Busy && error.Text.Length == 0;
        batch = canClose ? CaptureRows(snapshot,sorted) : null;
        closeTools.IsEnabled = batch != null;
        pause.IsEnabled = C.Running && !closing; pause.Content = paused ? "继续" : "暂停"; StyleKit.Accessible(pause,(string)pause.Content);
        stats.Text = Join(paused ? "已暂停" : frozen != null ? "悬停已冻结" : "", grouped ? $"{buckets} 个进程" : "", $"{sorted.Length} 条连接",
            closed ? "" : "↓ " + (sorted.Any(x => x.Rate != null) ? Display.Rate(sorted.Sum(x => x.Rate ?? 0)) : "—"), "总流量 " + Display.Bytes(sorted.Sum(x => x.Traffic)));
        error.Visibility = error.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        var layout = grouped ? (closed ? TableMode.EndedGroups : TableMode.Groups) : (closed ? TableMode.Closed : TableMode.Active);
        string empty = !C.Running ? "内核未运行" : filtered ? "没有匹配的连接" : closed ? "暂无已关闭连接" : "暂无活跃连接";
        Line RowAt(int n)
        {
            var r = rows[n];
            if (r.Group is Bucket g)
            {
                var sample = g.Items.FirstOrDefault(x => x.Data.Str("process_path") != "") ?? g.Items[0];
                var capture = canClose ? CaptureRows(snapshot,g.Items) : null;
                var hosts = string.Join("、",g.Items.Select(x => Target(x.Data)).Distinct().Take(3));
                return new(r.Key,sample.Data,$"{g.Name}  ({g.Items.Length})",hosts,closed ? "最近结束" : "↓ 总速率","总流量",
                    closed ? Clock(g.At.ToString("O")) : Display.Rate(g.Rate),Display.Bytes(g.Traffic),
                    Close:capture == null ? null : () => Disconnect(capture,g.Name + " 的连接"),
                    ToggleGroup:() => {
                        if (r.Open) { expanded.Remove(g.Key); collapsed.Add(g.Key); } else { collapsed.Remove(g.Key); expanded.Add(g.Key); }
                        Render();
                    }, Expanded:r.Open);
            }
            var x = r.Item!;
            var single = canClose ? CaptureRows(snapshot,[x]) : null;
            return table.Flow(r.Key,x.Data,closed ? Clock(x.Data.Str("end")) : Display.Rate(x.Rate),Display.Bytes(x.Traffic),
                single == null ? null : () => Disconnect(single, $"到 {Target(x.Data)} 的连接"),grouped);
        }
        table.Paint(layout,rows.Count,RowAt,key => rows.FindIndex(r => r.Key == key),empty);
    }
}
