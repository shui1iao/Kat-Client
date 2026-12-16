using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;

namespace Kat.Native;

internal sealed partial class RulesPage : KatPage
{
    public RulesPage(KatWindow c) : base(c) { }
    private long revision = -1;
    private bool resourcesView, syncing, connected, running, compact;
    private List<Entry> filtered = [];
    private string? setFilter;
    private readonly Dictionary<string, long> hits = [];
    private ProxyVirtual<Entry?> table = null!;
    private ProxyVirtual<JsonObject> resourceTable = null!;
    private FrameworkElement ruleHead = null!, setHead = null!;
    private TextBlock ruleCount = null!, resourceNote = null!;
    private FrameworkElement rulePanel = null!, resourcePanel = null!, ruleTools = null!, resourceTools = null!;
    private Button rulesTab = null!, setsTab = null!, add = null!, local = null!, judge = null!, clearRef = null!;
    private ComboBox types = null!;
    private TextBox query = null!;
    private readonly DispatcherTimer debounce = new() { Interval = TimeSpan.FromMilliseconds(160) };
    private bool Writable => (Active || (flowOwnerPage != null && ReferenceEquals(flowOwnerPage,C.Page))) && C.Connected && !C.Busy && !C.Dirty && !updating && revision == C.Revision;
    private static Visibility Vis(bool value) => value ? Visibility.Visible : Visibility.Collapsed;
    private static Task Done(Action action) { action(); return Task.CompletedTask; }
    private static void Bring(FrameworkElement element)
    {
        void Scroll() => element.DispatcherQueue.TryEnqueue(() =>
        {
            if (element.IsLoaded) element.StartBringIntoView();
        });
        void Loaded(object sender, RoutedEventArgs e) { element.Loaded -= Loaded; Scroll(); }
        if (element.IsLoaded) Scroll(); else element.Loaded += Loaded;
    }
    private TextBlock Cell(string value, bool bold = false, bool muted = false, string? hint = null)
    {
        var t = Txt(value, 13, bold, muted);
        ToolTipService.SetToolTip(t, hint ?? value);
        return t;
    }
    private Border Chip(string value, uint tint)
    {
        var text = Txt(value, 12, true);
        var chip = new Border { Child = text, Background = StyleKit.ColorOf(tint, Dark ? (byte)56 : (byte)30),
            Padding = new Thickness(7, 3, 7, 3), CornerRadius = new CornerRadius(7),
            HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center };
        ToolTipService.SetToolTip(chip, value);
        return chip;
    }
    private Border TypeTag(string type) => Chip(type, type.StartsWith("DOMAIN", StringComparison.Ordinal) ? 0x3B82F6u : type switch
    {
        "IP-CIDR" or "IP-CIDR6" or "GEOIP" or "IP-ASN" or "SRC-IP" => 0xCA8A35u,
        "PROCESS-NAME" => 0xDE5B5Bu, "RULE-SET" => 0x795DF6u, _ => 0x64748Bu
    });
    private Border PolicyTag(string name)
    {
        var tag = Chip(Label(name), name switch { "reject" => 0xDE5B5Bu, "direct" => 0x13AB8Au, _ => 0x5384E8u });
        ToolTipService.SetToolTip(tag, name);
        return tag;
    }
    private Grid Columns(params (double Width, FrameworkElement View)[] items)
    {
        var grid = new Grid { ColumnSpacing = 8 };
        foreach (var (width, view) in items)
        {
            Grid.SetColumn(view, grid.ColumnDefinitions.Count);
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = width == 0 ? GridLength.Auto :
                new GridLength(Math.Abs(width), width < 0 ? GridUnitType.Star : GridUnitType.Pixel) });
            grid.Children.Add(view);
        }
        return grid;
    }
    public override FrameworkElement Build(string? target)
    {
        resourcesView = target == "resources"; compact = Width < 798;
        rulesTab = Btn("规则", () => Done(() => Choose(false)));
        setsTab = Btn("规则集", () => Done(() => Choose(true)));
        var tabs = Row(4, rulesTab, setsTab);
        query = Input("搜索规则、策略或来源");
        types = Pick("规则类型筛选", ["全部类型"], 0, _ => { if (!syncing) Filter(true); });
        types.MaxWidth = 180;
        clearRef = Btn("清除引用筛选", () => Done(() => SetReference(null)));
        clearRef.Visibility = Visibility.Collapsed;
        debounce.Tick += (_, _) => { debounce.Stop(); if (Active) _ = Run(() => Done(() => Filter(true))); };
        query.TextChanging += (_, _) => { if (!syncing) { debounce.Stop(); debounce.Start(); } };
        local = Btn("本地修改", ShowOverlay);
        judge = Btn("判定", () => Done(ToggleJudge), false, "\uE1D1");
        add = Btn("新增规则", () => EditRule(null), true, "\uE710");
        ruleCount = Txt("", 13, false, true);
        var filters = Pair(query, types, 1.6, 1);
        ruleTools = Split(filters, Row(7, local, judge, add), 1, 0, 650);
        var detail = Pair(clearRef, ruleCount);
        var judgeBox = BuildJudge();
        table = new ProxyVirtual<Entry?>((entry, _) => CreateRule(entry));
        StyleKit.Accessible(table.View, "规则列表");
        ruleHead = RuleGrid(Note("#"), Note("类型"), Note("匹配内容"), Note("策略"), Note("来源"), Note("命中"), Note("操作"));
        ruleHead.Margin = new Thickness(2, 3, 12, 3);
        rulePanel = ProxyVirtual.Fill(Col(6, detail, judgeBox, ruleHead), table.View, 4);
        resourcePanel = BuildResources();
        Choose(resourcesView);
        var panels = new Grid(); panels.Children.Add(rulePanel); panels.Children.Add(resourcePanel);
        var tools = new Grid(); tools.Children.Add(ruleTools); tools.Children.Add(resourceTools);
        var root = Card(ProxyVirtual.Fill(Split(tabs, tools, 0, 1, 927), panels, 8), 13);
        root.MinHeight = 390;
        root.SizeChanged += (_, e) =>
        {
            bool narrow = e.NewSize.Width < 798;
            if (compact == narrow || !Active) return;
            compact = narrow;
            _ = Run(() => Done(() => { DrawRules(rebuild: true); DrawResources(rebuild: true); }));
        };
        return ProxyVirtual.Page(C, root);
    }
    private void Choose(bool sets)
    {
        resourcesView = sets;
        ruleTools.Visibility = rulePanel.Visibility = Vis(!sets);
        resourceTools.Visibility = resourcePanel.Visibility = Vis(sets);
        var selected = sets ? setsTab : rulesTab;
        (sets ? rulesTab : setsTab).Style = null;
        StyleKit.Accent(selected);
        if (!sets && judgePanel.Visibility == Visibility.Visible && winner >= 0) LocateWinner();
    }
    private void SetReference(string? set)
    {
        setFilter = set;
        clearRef.Content = set == null ? "清除引用筛选" : $"引用：{set}  ×";
        clearRef.Visibility = Vis(set != null);
        syncing = true; query.Text = ""; types.SelectedIndex = 0; syncing = false;
        if (judgePanel.Visibility == Visibility.Visible) ToggleJudge();
        Choose(false); Filter(true); Bring(query);
    }
    private void Filter(bool reset, bool rebuild = false)
    {
        debounce.Stop();
        string keyword = query.Text.Trim();
        string? type = types.SelectedIndex > 0 ? types.SelectedItem as string : null;
        filtered = rules.Where(r => (type == null || type == r.Type) &&
            (keyword == "" || r.Search.Contains(keyword, StringComparison.OrdinalIgnoreCase)) &&
            (setFilter == null || r.Sets.Contains(setFilter))).ToList();
        DrawRules(reset, rebuild);
    }
    private void RefreshIndex()
    {
        revision = C.Revision;
        ReadRules(); dragIndex = -1; ClearJudge();
        syncing = true;
        var choice = types.SelectedItem as string;
        string[] choices = rules.Select(x => x.Type).Distinct().Prepend("全部类型").ToArray();
        types.ItemsSource = choices; types.SelectedIndex = Math.Max(0, Array.IndexOf(choices, choice));
        syncing = false;
        local.Visibility = Vis(overlay != null);
        local.Content = $"本地修改 {overlay.Get("overlay").Rows("rules").Count()}";
        rulesTab.Content = $"规则  {rules.Count + 1:N0}";
        Filter(false, rebuild: true);
    }
    private void EnableTools()
    {
        local.IsEnabled = add.IsEnabled = Writable;
        judge.IsEnabled = C.Connected;
        judgeInput.IsEnabled = C.Connected && !judging;
        submit.IsEnabled = judgeInput.IsEnabled && !string.IsNullOrWhiteSpace(judgeInput.Text);
        UpdateResourceButtons();
    }
    public override async Task Refresh(bool force)
    {
        bool connectionChanged = C.Connected != connected || C.Running != running;
        connected = C.Connected; running = C.Running;
        bool changed = revision != C.Revision;
        if (changed) RefreshIndex();
        else if (connectionChanged) DrawRules();
        else UpdateHits();
        EnableTools();
        if (!updating && (force || changed || connectionChanged)) await ListResources();
    }
    public override void Leave()
    {
        debounce.Stop(); judgeEpoch++; resourceEpoch++; dragIndex = -1;
    }
    private void UpdateHits()
    {
        hits.Clear();
        foreach (var r in C.Status.Get("traffic").Rows("rules"))
            if (r.Get("hits") != null) hits[r.Str("name")] = r.Int("hits");
        table.Refresh();
    }
    private Grid RuleGrid(FrameworkElement number, FrameworkElement type, FrameworkElement value, FrameworkElement policy,
        FrameworkElement origin, FrameworkElement count, FrameworkElement actions) =>
        Columns((68, number), (126, type), (-1.5, value), (-.9, policy), (-.6, origin), (60, count), (156, actions));
    private void DrawRules(bool reset = false, bool rebuild = false)
    {
        ruleCount.Text = !C.Connected ? "未连接" : filtered.Count == 0 ? "没有匹配的规则" : $"共 {filtered.Count:N0} 条";
        ruleCount.Visibility = Vis(filtered.Count == 0 || filtered.Count != rules.Count);
        ruleHead.Visibility = Vis(!compact);
        // MATCH is the single trailing row, independent of the filters.
        table.Set(filtered.Cast<Entry?>().Append(null).ToArray(), rebuild, reset);
        UpdateHits();
    }
    private ProxyRow CreateRule(Entry? r)
    {
        int i = r?.Index ?? rules.Count;
        string type = r?.Type ?? "MATCH", text = r?.Value ?? "其余全部流量", origin = r?.Origin ?? "默认兜底";
        string policy = r?.Policy ?? final;
        var count = Txt("—", 13, true);
        ToolTipService.SetToolTip(count, "命中次数");
        var key = r?.Key ?? "final->" + final;
        var index = Txt($"{i + 1}", 13, false, true);
        var number = r == null ? Row(4, Icon("\uE73E", 13), index) : Row(4, Grip(i), index);
        var value = Cell(text, false, r == null, r?.Type == "COMPLEX" ? Codec.PrettyJson(r.Rule) : text);
        FrameworkElement match = r?.Rule.Flag("no_resolve") == true ? Pair(value, Chip("no-resolve", 0x64748B)) : value;
        var source = Cell(origin, r?.Owned?.Patch >= 0, true);
        var actions = new ContentControl { Content = r == null ? IconBtn("\uE70F", "编辑最终路由", EditFinal) : RuleActions(r) };
        Panel row;
        if (compact)
        {
            row = Col(5, Pair(Row(6, number, TypeTag(type)), Row(4, Note("命中"), count)),
                Pair(match, PolicyTag(policy), 1.5, 1), Pair(source, actions));
            row.Margin = new Thickness(2, 6, 2, 6);
        }
        else row = RuleGrid(number, TypeTag(type), match, PolicyTag(policy), source, count, actions);
        var anchor = ProxyVirtual.Line(row);
        if (r != null) DropTarget(anchor, i);
        var normal = anchor.BorderBrush;
        bool highlighted = false;
        return new ProxyRow(anchor, () =>
        {
            var valueText = hits.TryGetValue(key, out var n) ? n.ToString("N0") : "—";
            if (count.Text != valueText) count.Text = valueText;
            actions.IsEnabled = Writable;
            bool active = judgePanel.Visibility == Visibility.Visible && winner == i;
            if (highlighted == active) return;
            highlighted = active;
            anchor.BorderBrush = active ? StyleKit.ColorOf(0x418BFF, 210) : normal;
            anchor.BorderThickness = active ? new Thickness(3, 0, 0, 0) : new Thickness(0, 0, 0, 1);
            row.Background = active ? StyleKit.ColorOf(0x418BFF, 38) : null;
        });
    }
    private StackPanel RuleActions(Entry r)
    {
        int i = r.Index;
        var up = IconBtn("\uE74A", "上移规则", () => Move(i, i - 1)); up.IsEnabled = i > 0;
        var down = IconBtn("\uE74B", "下移规则", () => Move(i, i + 1)); down.IsEnabled = i < rules.Count - 1;
        var actions = Row(3, up, down, IconBtn("\uE8AB", "移动到指定位置", () => MoveTo(i)),
            IconBtn("\uE70F", "编辑规则", () => EditRule(r)), IconBtn("\uE74D", "删除规则", () => Delete(r)));
        foreach (var button in actions.Children.OfType<Button>()) ProxyVirtual.Small(button);
        return actions;
    }
    private int dragIndex = -1;
    private long dragRevision;
    private const string RuleFormat = "application/x-kat-rule";
    private FrameworkElement Grip(int i)
    {
        var grip = new Border { Child = Icon("\uE76F", 14), CanDrag = true, Padding = new Thickness(5, 8, 5, 8),
            Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent) };
        ToolTipService.SetToolTip(grip, "拖动排序");
        grip.DragStarting += (_, e) =>
        {
            if (!Writable) { e.Cancel = true; return; }
            dragIndex = i; dragRevision = revision;
            e.Data.RequestedOperation = DataPackageOperation.Move; e.Data.SetData(RuleFormat, i.ToString());
        };
        grip.DropCompleted += (_, _) => dragIndex = -1;
        return grip;
    }
    private void DropTarget(FrameworkElement row, int i)
    {
        row.AllowDrop = true;
        bool Accept(DragEventArgs e) => dragIndex >= 0 && dragIndex != i && dragRevision == revision && Writable && e.DataView.Contains(RuleFormat);
        row.DragOver += (_, e) =>
        {
            if (!Accept(e)) return;
            e.AcceptedOperation = DataPackageOperation.Move; e.Handled = true;
            // Continue the same drag past the realized cache. The source index
            // and revision remain independent of the grip's visual lifetime.
            var scroller = table.View;
            double y = e.GetPosition(scroller).Y;
            int step = y < 26 ? -20 : y > scroller.ActualHeight - 26 ? 20 : 0;
            if (step != 0) scroller.ChangeView(null, Math.Clamp(scroller.VerticalOffset + step, 0, scroller.ScrollableHeight), null, true);
        };
        row.Drop += (_, e) =>
        {
            if (!Accept(e)) return;
            int from = dragIndex; dragIndex = -1; e.Handled = true;
            _ = Run(() => Move(from, i));
        };
    }
    private static JsonObject Routing(JsonObject d)
    {
        var kernel = d["kernel"]!.AsObject(); kernel["routing"] ??= new JsonObject();
        return kernel["routing"]!.AsObject();
    }
    private static JsonArray MutableRules(JsonObject d)
    {
        var routing = Routing(d); routing["rules"] ??= new JsonArray(); return routing["rules"]!.AsArray();
    }
    private void CheckWrite(long expected)
    {
        if (C.Revision != expected) throw new InvalidOperationException("配置已变化，请重新打开编辑器");
        if (!Writable) throw new InvalidOperationException("请先连接内核并等待当前保存或更新完成");
    }
    private async Task Delete(Entry r)
    {
        long expected = revision; CheckWrite(expected);
        if (!await Confirm("删除规则？", $"第 {r.Index + 1} 条 · {r.Type}\n{r.Value} → {Label(r.Policy)}" +
            (r.Owned != null ? "\n将保存为订阅的本地修改，不会修改远端。" : ""), "删除")) return;
        CheckWrite(expected);
        await C.Edit(d => MutableRules(d).RemoveAt(r.Index), expected);
    }
    private async Task MoveTo(int i)
    {
        long expected = revision; CheckWrite(expected);
        var pos = Input($"位置 1–{rules.Count}", (i + 1).ToString());
        await Dialog("移动规则", Col(8, Note($"第 {i + 1} 条，按完整规则列表排序。输入位置 1–{rules.Count}。"), pos), "移动", save: () =>
        {
            CheckWrite(expected);
            if (!int.TryParse(pos.Text, out int n) || n < 1 || n > rules.Count) throw new InvalidOperationException("请输入有效位置");
            return Move(i, n - 1);
        });
    }
    private async Task Move(int from, int to)
    {
        long expected = revision; CheckWrite(expected);
        if (from == to || from < 0 || from >= rules.Count || to < 0 || to >= rules.Count) return;
        var moved = rules[from].Rule;
        await C.Edit(d =>
        {
            var list = MutableRules(d); var item = list[from]; list.RemoveAt(from); list.Insert(to, item);
        }, expected);
        RevealSaved(to, moved);
    }
    private void RevealSaved(int index, JsonObject rule)
    {
        if (!Active) return;
        if (revision != C.Revision) RefreshIndex();
        if ((uint)index >= (uint)rules.Count || !JsonNode.DeepEquals(rules[index].Rule, rule)) return;
        int slot = filtered.FindIndex(x => x.Index == index);
        if (slot >= 0) table.Reveal(slot);
        else Toast($"已保存至第 {index + 1} 条，当前筛选条件未包含此规则");
    }
}
