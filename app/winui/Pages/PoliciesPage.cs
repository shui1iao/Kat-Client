using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.Win32;

namespace Kat.Native;

internal sealed partial class PoliciesPage : KatPage
{
    public PoliciesPage(KatWindow c) : base(c) { }

    readonly HashSet<string> opened = new(), searchClosed = new(), remoteGroups = new();
    readonly Dictionary<string, GroupView> views = new();
    List<string> visible = [];
    ProxyVirtual<GroupLine> stream = null!;
    // Headers and member rows share a single vertical viewport. In particular,
    // “全部展开” does not materialize a grid (or scroller) per group.
    sealed record GroupLine(string Name, int Columns, bool Last, string? A = null, string? B = null, string? C = null, string? D = null);
    readonly Dictionary<string, int> memberCounts = new();
    int columns;
    bool rebuild, resetScroll;
    (string Name, double Offset)? toggleAnchor;
    Button expand = null!, create = null!;
    TextBlock status = null!;
    string needle = "";
    string? jump;
    int sort;
    bool hide, stale = true;
    long revision = -1;
    // Shared with NodesPage: per-user registry strings. Hide-unavailable is global; sorting is per page.
    const string UiPath = @"HKEY_CURRENT_USER\Software\Kat\WinUI";
    const string SortPreference = "kat.displaySort.members", HidePreference = "kat.hideUnavailable";
    static string ReadPref(string key)
    {
        try { return Registry.GetValue(UiPath, key, "") as string ?? ""; } catch { return ""; }
    }
    static void Remember(string key, string value)
    {
        try { Registry.SetValue(UiPath, key, value); } catch { /* read-only profiles still allow page-local choices */ }
    }
    static Visibility Vis(bool visible) => visible ? Visibility.Visible : Visibility.Collapsed;
    static void Tip(FrameworkElement view, string text)
    {
        if (ToolTipService.GetToolTip(view) as string != text) ToolTipService.SetToolTip(view, text);
    }
    static Task Do(Action action) { action(); return Task.CompletedTask; }
    static int ColumnCount(double width) => Math.Clamp((int)((width - 34) / 226), 1, 4);
    public override FrameworkElement Build(string? target)
    {
        jump = target;
        columns = ColumnCount(Width);
        sort = ReadPref(SortPreference) switch { "latency" => 1, "name" => 2, _ => 0 };
        hide = ReadPref(HidePreference) == "1";
        var search = Input("搜索策略组或成员节点");
        var unavailable = new CheckBox { Content = "隐藏不可用", IsChecked = hide, MinWidth = 0, VerticalAlignment = VerticalAlignment.Center };
        var order = Pick("成员显示排序", ["配置顺序", "延迟", "名称"], sort, i =>
        {
            sort = i; Remember(SortPreference, i == 1 ? "latency" : i == 2 ? "name" : "config"); Render();
        });
        Tip(unavailable, "测速失败时隐藏，保留当前选中、固定、直连、拒绝和策略组");
        var filters = Row(12, unavailable, order);
        expand = Btn("全部展开", () => Do(() =>
        {
            bool close = visible.All(IsOpen);
            foreach (string n in visible) SetOpen(n, !close);
            Render();
        }));
        create = Btn("新建策略组", () => Edit(null, revision), true, "\uE710");
        var actions = Row(8, expand, create);
        actions.HorizontalAlignment = HorizontalAlignment.Right;
        var strip = Split(Split(search, filters, 1, 0, 425), actions, 1, 0, 745);
        status = Txt("", 13, false, true);
        stream = new ProxyVirtual<GroupLine>(CreateLine);
        StyleKit.Accessible(stream.View, "策略组与成员");
        var body = ProxyVirtual.Fill(Col(8, Card(strip, 12), status), stream.View, 8);
        stream.View.SizeChanged += (_, e) =>
        {
            if (!Active || e.NewSize.Width <= 0 || columns == ColumnCount(e.NewSize.Width)) return;
            columns = ColumnCount(e.NewSize.Width);
            _ = Run(() => Do(Render));
        };
        search.TextChanged += (_, _) =>
        {
            needle = search.Text.Trim(); resetScroll = true; jump = null; searchClosed.Clear();
            _ = Run(() => Do(Render));
        };
        unavailable.Click += (_, _) =>
        {
            hide = unavailable.IsChecked == true; Remember(HidePreference, hide ? "1" : "0");
            _ = Run(() => Do(Render));
        };
        return ProxyVirtual.Page(C, body);
    }
    public override Task Refresh(bool force)
    {
        if (revision != C.Revision || stale || force)
        {
            bool changed = revision != C.Revision || stale;
            revision = C.Revision;
            IndexConfig(); stale = false;
            if (changed) rebuild = true;
        }
        IndexStatus();
        Render();
        return Task.CompletedTask;
    }
    public override void Leave() { views.Clear(); }
    bool Matches(string n) => n.Contains(needle, StringComparison.OrdinalIgnoreCase) || Label(n).Contains(needle, StringComparison.OrdinalIgnoreCase);
    bool IsOpen(string n) => needle == "" ? opened.Contains(n) : !searchClosed.Contains(n);
    void SetOpen(string n, bool value)
    {
        if (needle != "") { if (value) searchClosed.Remove(n); else searchClosed.Add(n); }
        else if (value) opened.Add(n); else opened.Remove(n);
    }
    void Render()
    {
        if (stale || !Active) return;
        visible = config.Keys.Where(n => needle == "" || Matches(n) || config[n].Str("type").Contains(needle, StringComparison.OrdinalIgnoreCase) || Members(config[n]).Any(Matches)).ToList();
        if (jump != null && visible.Contains(jump)) SetOpen(jump, true);
        expand.Visibility = Vis(visible.Count != 0);
        expand.Content = visible.All(IsOpen) ? "全部收起" : "全部展开";
        AutomationProperties.SetName(expand, (string)expand.Content);
        create.IsEnabled = CanEdit;
        var all = C.Status.Get("probe_round");
        status.Text = $"策略组  {visible.Count}" + (needle != "" ? $" / {config.Count}" : "") + (all != null ? $"   ·   全部测速 {all.Int("done")} / {all.Int("total")}" : !C.Running ? "   ·   内核未运行" : "");
        if (visible.Count == 0) status.Text = config.Count != 0 ? "没有匹配的策略组或节点" : C.Connected ? "暂无策略组" : "未连接";
        var lines = new List<GroupLine>();
        int reveal = -1;
        double offset = 0;
        memberCounts.Clear();
        foreach (var name in visible)
        {
            if (jump == name) reveal = lines.Count;
            else if (toggleAnchor is { } anchor && anchor.Name == name)
            {
                reveal = lines.Count;
                offset = anchor.Offset;
            }
            var g = config[name];
            var shown = IsOpen(name) ? VisibleMembers(g) : [];
            memberCounts[name] = shown.Count;
            lines.Add(new GroupLine(name, 0, shown.Count == 0));
            for (int i = 0; i < shown.Count; i += columns)
            {
                string? At(int offset) => offset < columns && i + offset < shown.Count ? shown[i + offset] : null;
                lines.Add(new GroupLine(name, columns, i + columns >= shown.Count, shown[i], At(1), At(2), At(3)));
            }
        }
        stream.Set(lines, rebuild, resetScroll);
        resetScroll = rebuild = false;
        toggleAnchor = null;
        if (reveal >= 0)
        {
            var targetName = lines[reveal].Name;
            jump = null;
            stream.Reveal(reveal, offset, x => x.Columns == 0 && x.Name == targetName);
        }
    }
    string Current(JsonObject g, JsonObject? runtime) => Site(g, runtime) && runtime.Str("most_used_member") != "" ? runtime.Str("most_used_member") : runtime.Str("current");
    List<string> VisibleMembers(JsonObject g)
    {
        var name = Name(g); var type = g.Str("type");
        var current = Current(g, groups.GetValueOrDefault(name));
        bool all = needle == "" || Matches(name) || type.Contains(needle, StringComparison.OrdinalIgnoreCase);
        var shown = Members(g).Where(m => (all || Matches(m)) &&
            (!hide || m is "direct" or "reject" || m == current || m == g.Str("fixed") || type == "select" && m == g.Str("selected") || config.ContainsKey(m) || Sample(name, m).Str("probe_error") == ""));
        if (sort == 1) shown = shown.OrderBy(m => Sample(name, m).Num("probe_ms") is double ms && ms >= 0 ? ms * Weight(g, m) : double.PositiveInfinity);
        if (sort == 2) shown = shown.OrderBy(Label, StringComparer.CurrentCulture);
        return shown.ToList();
    }
    ProxyRow CreateLine(GroupLine line, int index)
    {
        string name = line.Name;
        var g = config[name];
        if (line.Columns == 0)
        {
            var view = new GroupView(this, g);
            views[name] = view;
            view.Root.Margin = new Thickness(0, index == 0 ? 0 : 13, 10, 0);
            if (!line.Last) view.Root.CornerRadius = new CornerRadius(12, 12, 0, 0);
            return new ProxyRow(view.Root, view.Update, () => { if (views.GetValueOrDefault(name) == view) views.Remove(name); });
        }
        var row = new Grid { ColumnSpacing = 10 };
        for (int i = 0; i < line.Columns; i++) row.ColumnDefinitions.Add(new ColumnDefinition());
        var tiles = new List<Tile>(line.Columns);
        foreach (var member in new[] { line.A, line.B, line.C, line.D })
        {
            if (member == null) break;
            var tile = new Tile(this, g, member, revision);
            Grid.SetColumn(tile.View, tiles.Count); row.Children.Add(tile.View); tiles.Add(tile);
        }
        var card = Card(row, 0);
        card.Padding = new Thickness(14, 0, 14, line.Last ? 14 : 10);
        card.Margin = new Thickness(0, 0, 10, 0);
        card.CornerRadius = line.Last ? new CornerRadius(0, 0, 12, 12) : new CornerRadius(0);
        return new ProxyRow(card, () =>
        {
            var runtime = groups.GetValueOrDefault(name);
            var current = Current(g, runtime);
            foreach (var tile in tiles) tile.Update(Sample(name, tile.Member), current, runtime != null);
        });
    }
    bool CanEdit => C.Connected && !C.Dirty && !C.Busy && C.Revision == revision;

    sealed class GroupView
    {
        public readonly Border Root;
        readonly PoliciesPage p;
        readonly JsonObject g;
        readonly string name, type;
        readonly long revision;
        readonly TextBlock title, sub, latency, health, progress, extra;
        readonly StackPanel dots, content;
        readonly Button test, remove, edit, unpin, smart;
        readonly ProgressBar bar;
        readonly FontIcon arrow;
        readonly Border badge;
        bool iconPending, loaded;
        string shownRound = "";
        public GroupView(PoliciesPage p, JsonObject g)
        {
            this.p = p; this.g = g; name = Name(g); type = g.Str("type"); revision = p.revision;
            badge = p.Badge(name, type);
            title = p.Txt(p.Label(name), 14, true);
            Tip(title, p.Label(name) == name ? name : p.Label(name) + " · " + name);
            sub = p.Txt("", 12, false, true);
            var names = p.Col(2, title, sub);
            names.VerticalAlignment = VerticalAlignment.Center;
            latency = p.Txt("", 13, true);
            health = p.Txt("", 12, false, true);
            dots = p.Row(2);
            var stats = p.Col(3, p.Row(8, health, latency), dots);
            stats.VerticalAlignment = VerticalAlignment.Center;
            var label = p.Pair(badge, p.Pair(names, stats), 0, 1);
            label.VerticalAlignment = VerticalAlignment.Center;
            test = p.IconBtn("\uE945", "策略组测速", () => p.ProbeGroup(name, shownRound));
            edit = p.IconBtn("\uE70F", "编辑策略组", () => p.Edit(name, revision));
            remove = p.IconBtn("\uE74D", "删除策略组", () => p.Delete(name, revision));
            if (p.remoteGroups.Contains(name)) Tip(remove, "订阅策略组由远端管理，不能单独删除");
            unpin = p.Btn("取消固定", () => p.Select(name, g.Str("fixed"), true, revision));
            unpin.Visibility = Vis(CanPin(type) && g.Str("fixed") != "");
            Tip(unpin, "已固定到 " + p.Label(g.Str("fixed")) + "，点击取消固定");
            var actions = p.Row(2, unpin, ProxyVirtual.Small(test), ProxyVirtual.Small(edit), ProxyVirtual.Small(remove));
            actions.HorizontalAlignment = HorizontalAlignment.Right;
            progress = p.Txt("", 12, false, true);
            bar = new ProgressBar { Height = 4, Minimum = 0 };
            var meter = p.Col(3, progress, bar);
            smart = p.Btn("Smart 优选详情", () => p.SmartDetail(name));
            extra = p.Txt("", 12, false, true);
            extra.VerticalAlignment = VerticalAlignment.Center;
            content = p.Col(0, p.Pair(extra, smart));
            arrow = p.Icon("\uE70D", 13);
            arrow.VerticalAlignment = VerticalAlignment.Center;
            var toggle = p.Btn(p.Label(name), () => Do(() => Toggle(!p.IsOpen(name))));
            toggle.Content = p.Pair(label, arrow); toggle.MinHeight = 40;
            toggle.HorizontalAlignment = toggle.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            toggle.Background = StyleKit.ColorOf(0, 0); toggle.BorderThickness = new Thickness(0); toggle.Padding = new Thickness(1, 0, 3, 0);
            var head = p.Split(toggle, actions, 1, 0, 510);
            Root = p.Card(p.Col(4, head, meter, content), 10);
            Root.Padding = new Thickness(14, 9, 12, 9);
            void Toggle(bool value)
            {
                if (!p.Active || Root is not { IsLoaded: true } || p.IsOpen(name) == value || p.views.GetValueOrDefault(name) != this) return;
                var top = Root.TransformToVisual(p.stream.View).TransformPoint(default).Y - Root.Margin.Top;
                p.toggleAnchor = (name, Math.Max(0, top));
                p.SetOpen(name, value); _ = p.Run(() => Do(p.Render));
            }
        }
        async Task LoadIcon(string url)
        {
            iconPending = true;
            try
            {
                var source = await p.ImageSourceFor(url, name);
                if (source != null && p.Active && p.views.GetValueOrDefault(name) == this)
                {
                    var fallback = badge.Child;
                    var image = new Image { Source = source, Width = 30, Height = 30, Stretch = Stretch.Uniform };
                    image.ImageFailed += (_, _) => { badge.Child = fallback; loaded = false; p.IconFailed(url); };
                    badge.Child = image; loaded = true;
                }
            }
            catch { p.IconFailed(url); }
            finally { iconPending = false; }
        }
        public void Update()
        {
            if (!loaded && !iconPending && g.Str("icon") is { Length: > 0 } url && p.MayLoad(url)) _ = LoadIcon(url);
            p.groups.TryGetValue(name, out var runtime);
            var all = p.Members(g).ToList();
            bool site = Site(g, runtime);
            string current = p.Current(g, runtime);
            var sample = p.Sample(name, current);
            string route = site ? current == "" ? "无可用节点" : p.Label(current) : p.Route(name);
            sub.Text = Kind(type) + (site ? " · 按网站" : "") + " · " + route; Tip(sub, sub.Text);
            latency.Text = runtime == null ? "" : Delay(g, current, sample);
            latency.Foreground = p.Color(Tone(sample)); Tip(latency, "实测延迟" + Tooltip(sample));
            var samples = all.ToDictionary(m => m, m => p.Sample(name, m));
            int healthy = samples.Values.Count(v => Tone(v) is 1 or 2);
            health.Text = all.Count > 0 ? $"{healthy}/{all.Count}" : "";
            Tip(health, $"{healthy} / {all.Count} 个成员可用");
            int length = Math.Min(12, all.Count);
            if (dots.Children.Count != length)
            {
                dots.Children.Clear();
                for (int i = 0; i < length; i++) dots.Children.Add(new Border { Width = 6, CornerRadius = new CornerRadius(3), VerticalAlignment = VerticalAlignment.Center });
            }
            for (int i = 0; i < length; i++)
            {
                var dot = (Border)dots.Children[i]; string n = all[i];
                dot.Height = current == n || g.Str("fixed") == n ? 10 : 6;
                dot.Background = p.Color(Tone(samples[n])); Tip(dot, p.Label(n) + " · " + Delay(g, n, samples[n]));
            }
            edit.IsEnabled = unpin.IsEnabled = p.CanEdit;
            remove.IsEnabled = p.CanEdit && !p.remoteGroups.Contains(name);
            var round = p.Round(name);
            shownRound = round.Str("id");
            bool probing = shownRound != "";
            test.IsEnabled = !p.requesting.Contains(name) && (probing || !p.ProbeLocked && !p.admitted.ContainsKey(name));
            ((FontIcon)test.Content).Glyph = probing ? "\uE71A" : "\uE945";
            string action = probing ? "取消测速" : "策略组测速";
            Tip(test, action); AutomationProperties.SetName(test, action + " " + p.Label(name));
            progress.Text = probing ? $"正在测速  {round.Int("done")} / {round.Int("total")}" : p.requesting.Contains(name) || p.admitted.ContainsKey(name) ? "请求中…" : p.outcome.GetValueOrDefault(name, "");
            progress.Visibility = Vis(progress.Text.Length != 0); bar.Visibility = Vis(probing);
            bar.Maximum = Math.Max(1, round.Int("total")); bar.Value = Math.Min(bar.Maximum, round.Int("done"));
            bool open = p.IsOpen(name);
            arrow.Glyph = open ? "\uE70E" : "\uE70D";
            content.Visibility = Vis(open);
            if (!open) return;
            int count = p.memberCounts.GetValueOrDefault(name);
            smart.Visibility = Vis(type == "smart"); smart.IsEnabled = runtime != null;
            extra.Text = count == 0 ? p.hide && all.Count > 0 ? "暂无可用成员" : "暂无成员" : $"成员 {count}" + (count < all.Count ? $" / {all.Count}" : "") + (CanPin(type) ? "   ·   点击成员固定或解除" : type == "select" ? "   ·   点击切换" : "");
        }
    }
    sealed class Tile
    {
        public readonly string Member;
        public readonly Border View;
        readonly JsonObject group;
        readonly PoliciesPage p;
        readonly string name, type;
        readonly Button choice, test;
        readonly TextBlock subtitle, title;
        readonly bool pin, automatic;
        public Tile(PoliciesPage p, JsonObject group, string member, long revision)
        {
            this.p = p; this.group = group; Member = member; name = Name(group); type = group.Str("type");
            pin = group.Str("fixed") == member; automatic = CanPin(type);
            choice = p.Btn(p.Label(member), () => p.Select(name, member, pin, revision));
            title = p.Txt(p.Label(member), 14, true); subtitle = p.Txt("", 12, false, true);
            choice.Content = p.Col(1, title, subtitle);
            choice.HorizontalAlignment = choice.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            choice.Padding = new Thickness(6, 3, 6, 3); choice.BorderThickness = new Thickness(0); choice.Background = StyleKit.ColorOf(0, 0);
            test = p.Btn("成员测速 " + p.Label(member), () => p.ProbeNode(member));
            test.Padding = new Thickness(7, 4, 7, 4); test.FontSize = 12; test.MinWidth = 50; test.MaxWidth = 106;
            var tools = p.Row(4, test);
            if (type == "smart") tools.Children.Add(p.IconBtn("\uE946", "优选详情：" + p.Label(member), () => p.SmartDetail(name, member)));
            View = p.Card(p.Pair(choice, tools, 1, 0, 3), 5);
            View.MinHeight = 58;
            View.CornerRadius = new CornerRadius(8);
            View.BorderThickness = new Thickness(1);
        }
        public void Update(JsonObject? probe, string active, bool runtime)
        {
            bool manual = type == "select" ? (runtime ? active : group.Str("selected")) == Member : pin;
            bool auto = !manual && type != "select" && active == Member;
            string state = pin ? "已固定" : manual ? "已选择" : auto ? "自动选择" : "";
            var m = p.scoped.GetValueOrDefault((name, Member));
            var proto = m.Str("protocol", p.outbounds.GetValueOrDefault(Member).Str("type", p.nodes.GetValueOrDefault(Member).Str("type")));
            string description = p.config.ContainsKey(Member) ? "→ " + p.Route(Member, true) : Protocol(Member is "direct" or "reject" ? Member : proto);
            if (type == "smart" && m != null) description += " · " + Health(m);
            subtitle.Text = state == "" ? description : state + " · " + description;
            Tip(subtitle, subtitle.Text);
            title.Text = (pin ? "◆  " : manual ? "✓  " : auto ? "●  " : "") + p.Label(Member);
            string action = pin ? "取消固定" : automatic ? "固定到此成员" : type == "select" ? "选择此成员" : "";
            string tip = p.Label(Member) + (Member != p.Label(Member) ? " · " + Member : "") + (action != "" ? " · " + action : "");
            Tip(choice, tip); AutomationProperties.SetName(choice, tip + " " + state);
            choice.IsEnabled = p.CanEdit && (automatic || type == "select");
            View.BorderBrush = manual || auto ? p.Color(manual ? 4 : 1) : StyleKit.ColorOf(0x8494A8, 44);
            bool busy = p.testing.Contains(Member) || p.Single.Contains(Member);
            test.IsEnabled = !p.ProbeLocked && !busy && Member is not ("direct" or "reject");
            test.Content = busy ? "测速中…" : Delay(group, Member, probe);
            test.Foreground = p.Color(Tone(probe));
            Tip(test, Member is "direct" or "reject" ? description : "单点测速" + Tooltip(probe));
        }
    }
}
