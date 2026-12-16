using Microsoft.Win32;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class NodesPage : KatPage
{
    public NodesPage(KatWindow c) : base(c) { session = Sessions.GetValue(c, _ => new Session()); }

    private readonly Session session;
    private JsonNode? Kernel => C.Doc.Get("kernel");
    private IEnumerable<JsonObject> Subs => C.Doc.Rows("subscriptions");
    private readonly Dictionary<string,string> labels = new();
    private readonly Dictionary<string,string> owners = new();
    private string Label(string name) => labels.GetValueOrDefault(name, Display.Label(name));
    private long indexed = -1;
    private ProxyVirtual<NodeRow> table = null!;
    private FrameworkElement heading = null!;
    private TextBlock empty = null!;
    private Dictionary<string, JsonObject> runtime = new();
    private HashSet<string> measuring = new();
    private bool allBusy, canEdit, rebuild;
    private TextBox search = null!;
    private ComboBox sources = null!;
    private TextBlock counter = null!;
    private Button probeAll = null!, add = null!;
    private string[] sourceList = [];
    private bool updatingSources;
    private double tableWidth;
    private bool Wide => tableWidth >= 751;
    private bool Narrow => tableWidth < 535;
    private static Visibility Shown(bool visible) => visible ? Visibility.Visible : Visibility.Collapsed;
    private static Task Done() => Task.CompletedTask;
    private static string Protocol(string type) => type.ToLowerInvariant() switch
    {
        "ss" or "shadowsocks" => "Shadowsocks", "anytls" => "AnyTLS", "trojan" => "Trojan", "socks5" => "SOCKS5",
        "http" => "HTTP", "vless" => "VLESS", "hysteria" => "Hysteria", "hysteria2" => "Hysteria2", "tuic" => "TUIC",
        "" => "—", _ => type
    };

    // UI-only options: never add these keys to the accepted document or desktop settings protocol.
    private static void Preferences(Session state, bool write)
    {
        const string path = @"HKEY_CURRENT_USER\Software\Kat\WinUI";
        const string sort = "kat.displaySort.nodes", hide = "kat.hideUnavailable";
        try
        {
            if (write)
            {
                Registry.SetValue(path, sort, state.Sort switch { 1 => "name", 2 => "latency", _ => "config" });
                Registry.SetValue(path, hide, state.Hide ? "1" : "0");
            }
            else
            {
                state.Sort = Registry.GetValue(path, sort, "") switch { "name" => 1, "latency" => 2, _ => 0 };
                state.Hide = Registry.GetValue(path, hide, "") as string == "1";
            }
        }
        catch { /* A read-only user store still allows per-window choices. */ }
    }

    public override FrameworkElement Build(string? target)
    {
        Preferences(session, false);
        BuildSubscriptions();
        search = Input("搜索节点、协议、地址或来源", target ?? "");
        sources = Pick("全部来源", new[] { "全部来源" }, 0);
        sources.MaxWidth = Width < 650 ? 125 : 180;
        sources.SelectionChanged += (_, _) => { if (!updatingSources) FilterNodes(); };
        search.TextChanged += (_, _) => FilterNodes();
        var sort = Pick("节点显示排序", new[] { "配置顺序", "名称排序", "延迟排序" }, session.Sort, i =>
        {
            if (i is < 0 or > 2) return;
            session.Sort = i;
            Preferences(session, true);
            FilterNodes();
        });
        var hide = new CheckBox { Content = "隐藏不可用", IsChecked = session.Hide, MinWidth = 0 };
        ToolTipService.SetToolTip(hide, "测速失败时隐藏，保留当前选中、固定、直连和拒绝目标");
        hide.Click += (_, _) => { session.Hide = hide.IsChecked == true; Preferences(session, true); FilterNodes(); };
        probeAll = Btn("全部测速", ProbeAll, false, "\uE945");
        add = Btn("添加节点", () => EditNode(null, null), true, "\uE710");
        counter = Txt("", 12, false, true);
        table = new ProxyVirtual<NodeRow>((row, _) => CreateRow(row));
        StyleKit.Accessible(table.View, "节点列表");
        tableWidth = Width - 30;
        table.View.SizeChanged += (_, e) =>
        {
            if (!Active || e.NewSize.Width <= 0) return;
            var before = (Wide, Narrow);
            tableWidth = e.NewSize.Width;
            if (before == (Wide, Narrow)) return;
            rebuild = true;
            _ = Run(() => { RenderNodes(); return Done(); });
        };
        var actions = Row(6, probeAll, add);
        actions.HorizontalAlignment = HorizontalAlignment.Right;
        var filter = Pair(search, sources, gap: 6);
        var order = Row(8, hide, sort);
        var toolbar = Split(filter, Split(order, actions, 1, 0, 464), 1, 1.55, 802);
        empty = Note("");
        heading = Columns(Txt("#", 12, false, true), Txt("名称", 13, false, true), Txt("协议", 13, false, true),
            Txt("节点地址", 13, false, true), Txt("来源", 13, false, true), Txt("延迟", 13, false, true), Txt("操作", 13, false, true));
        heading.Margin = new Thickness(2, 0, 12, 0);
        var header = Col(7, toolbar, Col(3, counter, heading), empty);
        var collection = Card(ProxyVirtual.Fill(header, table.View, 4), 13);
        var body = ProxyVirtual.Fill(cards.View, collection, 13);
        body.MinHeight = 434;
        return ProxyVirtual.Page(C, body, height => cards.View.MaxHeight = Math.Clamp(height * .34, 160, 308));
    }

    public override async Task Refresh(bool force)
    {
        RenderNodes();
        RenderSubscriptions();
        if (C.Connected && (!session.Loaded || force && session.ResultsRevision != C.Revision) && !session.Busy)
        {
            await Results(C, session);
            if (Active) RenderSubscriptions();
        }
    }

    private void FilterNodes()
    {
        if (table != null && Active) RenderNodes(true);
    }

    private void IndexDocument()
    {
        if (indexed == C.Revision) return;
        indexed = C.Revision;
        labels.Clear(); owners.Clear();
        foreach (var sub in Subs)
        {
            if (sub.Get("names") is JsonObject map)
                foreach (var (original, id) in map) if (id.TextValue() is { Length: > 0 } key) labels[key] = original;
            if (sub.Flag("active", true))
                foreach (var n in sub.Get("snapshot").Rows("outbounds")) owners.TryAdd(n.Str("name"), sub.Str("name"));
        }
        foreach (var n in Kernel.Rows("outbounds"))
            if (n.Str("filter_name") is { Length: > 0 } filterName) labels[n.Str("name")] = filterName;
        rebuild = true;
    }

    private sealed record NodeRow(string Name, string Title, string Type, string Address, string Source, bool Manual, JsonObject? Value, int Index);

    // A page change must not re-enable another probe of the same node.
    internal static HashSet<string> SingleProbes(KatWindow c) => Sessions.GetValue(c, _ => new Session()).Probing;
    internal static bool BatchBusy(KatWindow c) => c.Status.Get("probe_round") != null ||
        Sessions.TryGetValue(c, out var s) && (s.Admitting || s.Round != "");
    internal static void ObserveBatch(KatWindow c)
    {
        if (!Sessions.TryGetValue(c, out var s) || s.Round == "") return;
        var status = c.Status;
        if (status.Get("probe_round").Str("id") == s.Round) return;
        var result = status.Get("probe_round_result");
        if (result.Str("id") == s.Round)
        {
            if (result.Str("error") != "") c.Notify(result.Str("error"), true);
            else c.Notify($"全部测速完成 · 失败 {result.Int("failed")} 项");
        }
        else if (c.Running)
        {
            if (ReferenceEquals(status, s.AtAdmission)) return;
            // Ignore one snapshot already in flight when probe.all returned.
            if (!s.Missed) { s.AtAdmission = status; s.Missed = true; return; }
        }
        s.Round = ""; s.AtAdmission = null; s.Missed = false;
    }

    private void RenderNodes(bool top = false)
    {
        IndexDocument();
        var status = C.Status;
        var round = status.Get("probe_round");
        ObserveBatch(C);
        allBusy = BatchBusy(C);
        measuring = round.Strings("names").ToHashSet();
        var groupRounds = status.Get("probe_group_rounds") as JsonObject;
        if (groupRounds != null) foreach (var r in groupRounds) measuring.UnionWith(r.Value.Strings("names"));
        measuring.UnionWith(session.Probing);
        probeAll.IsEnabled = C.Connected && C.Running && !C.Busy && !allBusy && session.Probing.Count == 0 && !(groupRounds?.Count > 0);
        if (allBusy || session.ShowingProgress)
        {
            probeAll.Content = !allBusy ? "全部测速" : round != null ? $"测速中 {round.Int("done")}/{round.Int("total")}" : "测速中…";
            StyleKit.Accessible(probeAll, (string)probeAll.Content);
            session.ShowingProgress = allBusy;
        }
        canEdit = C.Connected && !C.Dirty && !C.Busy;
        add.IsEnabled = canEdit;
        runtime.Clear();
        foreach (var n in status.Rows("nodes")) runtime[n.Str("name")] = n;
        var keep = new HashSet<string> { "direct", "reject" };
        if (session.Hide)
        {
            foreach (var g in Kernel.Rows("groups")) { keep.Add(g.Str("selected")); keep.Add(g.Str("fixed")); }
            foreach (var g in status.Rows("groups")) { keep.Add(g.Str("current")); keep.Add(g.Str("fixed")); }
        }
        var list = new List<NodeRow>();
        var configured = new HashSet<string>();
        foreach (var n in Kernel.Rows("outbounds"))
        {
            var name = n.Str("name");
            configured.Add(name);
            var owned = owners.TryGetValue(name, out var owner);
            list.Add(new(name, Label(name), n.Str("type"), HostPort(n), owner ?? "手动", !owned, n, 0));
        }
        foreach (var (name, n) in runtime)
            if (!configured.Contains(name)) list.Add(new(name, Label(name), n.Str("type"), "", n.Str("source", "—"), false, null, 0));
        var choices = list.Select(r => r.Source).Distinct().ToArray();
        if (!sourceList.SequenceEqual(choices))
        {
            var selected = sources.SelectedIndex > 0 ? sources.SelectedItem as string : null;
            updatingSources = true;
            sourceList = choices;
            sources.ItemsSource = new[] { "全部来源" }.Concat(choices).ToArray();
            sources.SelectedIndex = selected == null ? 0 : Array.IndexOf(choices, selected) + 1;
            updatingSources = false;
        }
        var source = sources.SelectedIndex > 0 ? sources.SelectedItem as string : null;
        var needle = search.Text.Trim();
        bool Match(string s) => s.Contains(needle, StringComparison.OrdinalIgnoreCase);
        bool Include(NodeRow r)
        {
            if (session.Hide && !keep.Contains(r.Name) && r.Type is not ("direct" or "reject") && runtime.GetValueOrDefault(r.Name).Str("probe_error") != "") return false;
            if (source != null && r.Source != source) return false;
            return needle == "" || Match(r.Title) || Match(r.Name) || Match(r.Type) || Match(Protocol(r.Type)) || Match(r.Source) || Match(r.Address);
        }
        var filtered = list.Where(Include).ToList();
        IEnumerable<NodeRow> ordered = session.Sort switch
        {
            1 => filtered.OrderBy(x => x.Title, StringComparer.CurrentCulture),
            2 => filtered.OrderBy(x => runtime.GetValueOrDefault(x.Name).Num("probe_ms") is double v && v >= 0 ? v : double.PositiveInfinity),
            _ => filtered
        };
        counter.Text = $"{filtered.Count:N0} / {list.Count:N0} 个节点";
        var rows = ordered.Select((x, i) => x with { Index = i + 1 }).ToArray();
        heading.Visibility = Shown(Wide && rows.Length != 0);
        empty.Visibility = Shown(rows.Length == 0);
        empty.Text = !C.Connected ? "未连接" : list.Count > 0 ? "没有匹配的节点" : "暂无节点";
        table.Set(rows, rebuild, top);
        rebuild = false;
    }

    private void UpdateRow(NodeRow data, TextBlock time, Button probe, List<Button> edits)
    {
        var n = runtime.GetValueOrDefault(data.Name);
        var busy = measuring.Contains(data.Name) || allBusy && C.Status.Get("probe_round") == null;
        var ms = n.Num("probe_ms");
        var err = n.Str("probe_error");
        time.Text = busy ? "测速中…" : err != "" ? "失败" : ms >= 0 ? $"{Math.Floor(ms.Value + .5)} ms" : "—";
        var stamp = DateTimeOffset.TryParse(n.Str("probe_at"), out var at) ? at.ToLocalTime().ToString("MM-dd HH:mm:ss") : "—";
        var hint = err switch { "" => "", "PROBE_TARGET_TIMEOUT" => " · 超时", "PROBE_QUEUE_TIMEOUT" => " · 等待测速名额超时", "PROBE_CANCELED" => " · 已取消", _ => " · 连接失败或 HTTP 响应异常" };
        ToolTipService.SetToolTip(time, "最近测速 " + stamp + hint);
        var brush = busy || err == "" && !(ms >= 0) ? "TextFillColorSecondaryBrush" : err != "" || ms >= 1200 ? "SystemFillColorCriticalBrush" : ms >= 500 ? "SystemFillColorCautionBrush" : "SystemFillColorSuccessBrush";
        if (Application.Current.Resources.TryGetValue(brush, out var value) && value is Brush color) time.Foreground = color;
        probe.IsEnabled = C.Connected && C.Running && !C.Busy && !busy && !allBusy && data.Name is not ("direct" or "reject") && data.Type is not ("direct" or "reject");
        foreach (var edit in edits) edit.IsEnabled = canEdit;
    }

    private Grid Columns(params FrameworkElement[] fields)
    {
        var grid = new Grid { ColumnSpacing = 6, Padding = new Thickness(0, 2, 0, 2) };
        int[] widths = [36, -12, 91, -13, -8, 64, 150];
        for (int i = 0; i < fields.Length; i++)
        {
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Abs(widths[i]), widths[i] < 0 ? GridUnitType.Star : GridUnitType.Pixel) });
            fields[i].VerticalAlignment = VerticalAlignment.Center;
            Grid.SetColumn(fields[i], i); grid.Children.Add(fields[i]);
        }
        return grid;
    }

    private ProxyRow CreateRow(NodeRow row)
    {
        var time = Txt("—", 13, true);
        var probe = IconBtn("\uE945", "节点测速", () => Probe(row.Name));
        var actions = Row(2, probe);
        var edits = new List<Button>();
        void Action(Button button) { edits.Add(button); actions.Children.Add(button); }
        if (row.Value != null)
        {
            if (row.Address != "" && (row.Type.ToLowerInvariant() switch
                {
                    "ss" or "shadowsocks" => row.Value.Str("method") != "" && row.Value.Str("key",row.Value.Str("password")) != "",
                    "anytls" or "trojan" => row.Value.Str("password") != "", "socks5" => true, _ => false
                }))
                actions.Children.Add(IconBtn("\uE71B", "复制节点链接（包含凭据）", () => { Copy(Share(row.Value, row.Title)!); return Done(); }));
            if (row.Manual) Action(IconBtn("\uE70F", "编辑节点", () => EditNode(row.Value, row.Name)));
            Action(IconBtn("\uE8C8", "复制为手动节点", () => EditNode(row.Value, null)));
            if (row.Manual) Action(IconBtn("\uE74D", "删除节点", () => DeleteEntity(row.Name, false)));
        }
        foreach (var child in actions.Children.OfType<Button>()) ProxyVirtual.Small(child);
        var title = Txt(Wide ? row.Title : $"{row.Index}   {row.Title}", 13, true);
        ToolTipService.SetToolTip(title, row.Name == row.Title ? row.Title : row.Title + " · " + row.Name);
        var address = row.Address == "" ? "—" : row.Address;
        var protocol = Protocol(row.Type);
        FrameworkElement body;
        if (Wide)
        {
            var addr = Txt(address, 13, false, true); ToolTipService.SetToolTip(addr, address);
            var src = Txt(row.Source, 13, false, !row.Manual); ToolTipService.SetToolTip(src, row.Source);
            var tag = new Border { Child = Txt(protocol, 12, true), Padding = new Thickness(6, 2, 6, 2),
                CornerRadius = new CornerRadius(6), HorizontalAlignment = HorizontalAlignment.Left,
                Background = StyleKit.ColorOf(0x5384E8, Dark ? (byte)46 : (byte)24) };
            body = Columns(Txt(row.Index.ToString(), 13, false, true), title, tag, addr, src, time, actions);
        }
        else
        {
            var info = Txt($"{protocol}  ·  {address}  ·  {row.Source}", 12, false, true);
            ToolTipService.SetToolTip(info, info.Text);
            body = Narrow ? Col(3, Pair(title, time), info, actions) : Pair(Col(3, title, info), Row(12, time, actions));
        }
        return new ProxyRow(ProxyVirtual.Line(body), () => UpdateRow(row, time, probe, edits));
    }

    private async Task Probe(string name)
    {
        if (!C.Running || C.Busy || BatchBusy(C) || measuring.Contains(name) || !session.Probing.Add(name)) return;
        try
        {
            RenderNodes();
            var result = await C.Core("probe.node", new { name });
            if (Active && result.Str("error_code") != "") Toast(Label(name) + "：" + PoliciesPage.Failure(result.Str("error_code")));
            await C.RefreshNow();
        }
        finally { session.Probing.Remove(name); if (Active) RenderNodes(); }
    }

    private async Task ProbeAll()
    {
        if (!C.Running || C.Busy || BatchBusy(C) || session.Probing.Count != 0) return;
        session.Admitting = true;
        try
        {
            RenderNodes();
            session.Round = (await C.Core("probe.all")).Str("id");
            if (session.Round == "") throw new InvalidOperationException("内核未返回测速轮次");
            session.Missed = false;
            session.AtAdmission = C.Status;
            await C.RefreshNow(); // shell polling follows this host-owned round even after navigation
        }
        finally { session.Admitting = false; if (Active) RenderNodes(); }
    }
}
