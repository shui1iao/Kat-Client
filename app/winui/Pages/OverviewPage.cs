using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace Kat.Native;

internal sealed partial class OverviewPage : KatPage
{
    readonly ConnectionsIcons images;
    public OverviewPage(KatWindow c) : base(c) { images = new(c,() => Active && !left); }

    static readonly string[] Periods = ["今天", "7 天", "本月"];
    static readonly long[] WindowsMs = [300_000, 3_600_000, 43_200_000];
    static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
    int range, period;
    bool byPolicy, left;
    Action? detachDashboard;
    long nameRevision = -1;
    readonly Dictionary<string, string> aliases = new(), groupTypes = new(), groupIcons = new();
    Plot speed = null!, usage = null!;
    Metric download = null!, upload = null!, volume = null!;
    TextBlock proxy = null!, direct = null!, protocols = null!, cumulative = null!;
    TextBlock rankWindow = null!, rankCount = null!, activeEmpty = null!, rankEmpty = null!;
    Button showAll = null!;

    uint Blue => Dark ? 0x3CC8FFu : 0x1694E8u;
    uint Orange => Dark ? 0xFFAE3Cu : 0xE8850Au;
    uint Proxy => Dark ? 0x4F7BFFu : 0x2A4FD0u;
    uint Direct => Dark ? 0x9CC3FFu : 0x4C8BD9u;
    uint Ink => Dark ? 0xA0AFFFu : 0x18245Cu;
    uint Secondary => Dark ? 0xA7B0C7u : 0x3A4461u;
    uint Muted => Dark ? 0x6F7891u : 0x687290u;
    static Color ColorAt(uint rgb, byte alpha = 255) => Color.FromArgb(alpha, (byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);
    static SolidColorBrush Paint(uint rgb, byte alpha = 255) => new(ColorAt(rgb, alpha));
    static Visibility Show(bool visible) => visible ? Visibility.Visible : Visibility.Collapsed;
    static string Count(double? value) => value is >= 0 ? value.Value.ToString("N0", Invariant) : "—";
    string Label(string name) => name.Length == 0 ? "—" : Display.Label(aliases.GetValueOrDefault(name, name));
    string Chain(JsonNode? row) => string.Join(" → ", row.Strings("chain").Select(Label));
    static void Tip(FrameworkElement control, string text)
    {
        if (AutomationProperties.GetName(control) == text) return;
        ToolTipService.SetToolTip(control, text);
        AutomationProperties.SetName(control, text);
    }

    void ReadNames()
    {
        if (nameRevision == C.Revision) return;
        nameRevision = C.Revision;
        aliases.Clear(); groupTypes.Clear(); groupIcons.Clear();
        foreach (var sub in C.Doc.Rows("subscriptions"))
            if (sub.Get("names") is JsonObject names)
                foreach (var (name, id) in names)
                    if (id.TextValue().Length > 0) aliases[id.TextValue()] = name;
        var kernel = C.Doc.Get("kernel");
        foreach (var node in kernel.Rows("outbounds"))
            if (node.Str("filter_name").Length > 0) aliases[node.Str("name")] = node.Str("filter_name");
        foreach (var group in kernel.Rows("groups"))
        {
            groupTypes[group.Str("name")] = group.Str("type");
            groupIcons[group.Str("name")] = group.Str("icon");
        }
    }

    // A separate thumb keeps the selection independent of the system accent button style.
    FrameworkElement Segments(string name, string[] choices, Action<int> changed)
    {
        var box = Row(0);
        var buttons = new List<(Button Button, Border Thumb, TextBlock Label)>();
        var highlight = Paint(Dark ? 0x2A3149u : 0xFFFFFFu);
        var accent = Paint(Dark ? 0x93ADFFu : 0x2050D0u);
        var muted = Paint(Muted);
        void Select(int index)
        {
            for (int i = 0; i < buttons.Count; i++)
            {
                var (button, thumb, label) = buttons[i];
                thumb.Visibility = Show(i == index);
                label.Foreground = i == index ? accent : muted;
                AutomationProperties.SetItemStatus(button, i == index ? "已选择" : "未选择");
            }
        }
        foreach (var choice in choices)
        {
            int index = buttons.Count;
            var label = Txt(choice, 12.5);
            label.FontWeight = new() { Weight = 500 };
            var thumb = new Border { CornerRadius = new(5), Background = highlight,
                BorderBrush = Paint(Dark ? 0xFFFFFFu : Ink, 18), BorderThickness = new(1) };
            var b = Btn(choice, () => { Select(index); changed(index); return Task.CompletedTask; });
            b.Content = label; b.Height = 22; b.MinHeight = b.MinWidth = 0;
            b.Background = Paint(0, 0); b.CornerRadius = new(5); b.BorderThickness = new(0);
            b.Padding = new(9, 0, 9, 0);
            AutomationProperties.SetName(b, $"{name} · {choice}");
            box.Children.Add(new Grid { Children = { thumb, b } });
            buttons.Add((b, thumb, label));
        }
        Select(0);
        return new Border { Child = box, Background = Dark ? Paint(0x04060E, 97) : Paint(Ink, 15),
            Height = 26, Padding = new(2), CornerRadius = new(8), VerticalAlignment = VerticalAlignment.Center };
    }

    FrameworkElement Dot(uint color) => new Border
    {
        Width = 8, Height = 8, CornerRadius = new(4), Background = Paint(color), VerticalAlignment = VerticalAlignment.Center
    };
    sealed record Metric(FrameworkElement Body, TextBlock Value, TextBlock Unit)
    {
        public void Set(string text)
        {
            int at = text.LastIndexOf(' ');
            Value.Text = at < 0 ? text : text[..at];
            Unit.Text = at < 0 ? "" : text[(at + 1)..];
        }
    }
    Metric Number(string? label, uint? color = null, bool hero = false)
    {
        var value = Txt("—", hero ? 32 : 23.5);
        value.FontWeight = new() { Weight = (ushort)(hero ? 650 : 600) };
        value.CharacterSpacing = hero ? -35 : -20;
        if (label != null && !hero) value.Foreground = Paint(Secondary);
        var unit = Txt("", 13, false, true);
        unit.FontWeight = new() { Weight = 500 };
        unit.VerticalAlignment = VerticalAlignment.Bottom; unit.Margin = new(0, 0, 0, hero ? 5 : 3);
        FrameworkElement body = Row(4, value, unit);
        if (label != null && color is uint rgb)
            body = Col(0, Row(6, Dot(rgb), Txt(label, 12.5, false, true)), body);
        body.VerticalAlignment = VerticalAlignment.Bottom;
        return new(body, value, unit);
    }
    TextBlock EmptyLabel()
    {
        var label = Note(""); label.HorizontalAlignment = HorizontalAlignment.Center;
        label.TextAlignment = TextAlignment.Center; label.Margin = new(8);
        return label;
    }
    TextBlock Title(string title) => Txt(title, 14.5, true);
    Button Item(FrameworkElement body, Func<Task> open, double height)
    {
        var b = Btn("", open);
        b.Content = body; b.HorizontalAlignment = HorizontalAlignment.Stretch;
        b.HorizontalContentAlignment = HorizontalAlignment.Stretch;
        b.Padding = new(2, 0, 2, 0); b.BorderThickness = new(0); b.MinHeight = height;
        b.Background = Paint(0, 0); b.CornerRadius = new(8);
        return b;
    }
    // Auto header and footer, measured independently from the elastic plot or list.
    Border Tile(FrameworkElement head, FrameworkElement body, FrameworkElement? foot = null)
    {
        head.MinHeight = 46; head.Margin = new(17, 0, 12, 0);
        var grid = new Grid();
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = new(1, GridUnitType.Star) });
        grid.Children.Add(head); Grid.SetRow(body, 1); grid.Children.Add(body);
        if (foot != null)
        {
            grid.RowDefinitions.Add(new() { Height = new(30) });
            foot.Margin = new(17, 0, 17, 0);
            var panel = new Grid { Children = { foot } };
            var line = new LinearGradientBrush { StartPoint = new(0, 0), EndPoint = new(1, 0) };
            line.GradientStops.Add(new() { Offset = 0, Color = ColorAt(Ink, 0) });
            line.GradientStops.Add(new() { Offset = .5, Color = ColorAt(Ink, 35) });
            line.GradientStops.Add(new() { Offset = 1, Color = ColorAt(Ink, 0) });
            panel.Children.Add(new Border { Height = 1, Background = line, VerticalAlignment = VerticalAlignment.Top });
            Grid.SetRow(panel, 2); grid.Children.Add(panel);
        }
        var card = Card(grid, 0); card.CornerRadius = new(12);
        return card;
    }
    static ScrollViewer Scrolling(FrameworkElement content) => new()
    {
        Content = content, HorizontalScrollMode = ScrollMode.Disabled, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalContentAlignment = HorizontalAlignment.Stretch,
        VerticalContentAlignment = VerticalAlignment.Stretch, IsTabStop = false
    };
    static Grid WithChart(FrameworkElement metrics, Plot plot, bool isSpeed)
    {
        var grid = new Grid();
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = new(1, GridUnitType.Star) });
        metrics.Margin = new(17, 0, 17, 4); grid.Children.Add(metrics);
        plot.Canvas.Margin = isSpeed ? new(8, 0, 12, 8) : new(17, 0, 17, 8);
        Grid.SetRow(plot.Canvas, 1); grid.Children.Add(plot.Canvas);
        return grid;
    }

    public override FrameworkElement Build(string? target)
    {
        ReadNames();
        download = Number("下载", Blue, true); upload = Number("上传", Orange);
        speed = new Plot(this, true); usage = new Plot(this, false);
        var selector = Segments("速率窗口", ["5 分钟", "1 小时", "12 小时"], index =>
        {
            range = index; speed.Hide(); DrawSpeed();
            if (index != 0 && C.Connected) _ = Run(() => SyncHistory(coarse.Count == 0));
        });
        var rates = new Viewbox { Child = Row(32, download.Body, upload.Body), StretchDirection = StretchDirection.DownOnly,
            MaxHeight = 57, HorizontalAlignment = HorizontalAlignment.Left };
        var realtime = Tile(Pair(Title("实时速率"), selector, gap: 4), WithChart(rates, speed, true));
        var live = LiveCard(); var destination = RankCard(); var totals = UsageCard(); var diag = DiagnosticCard();
        var top = Pair(realtime, live, 14, 10, 13);
        var middle = Pair(destination, totals, 9, 15, 13);
        var dashboard = Col(13, top, middle, diag); dashboard.MaxWidth = 1120;
        // The outer scroll viewer owns page scrolling. Reflow existing elements, never replace
        // the tab selection, connection snapshots or composition scene during a resize.
        static void Band(Grid band, FrameworkElement a, FrameworkElement b, bool stack, int first, int second, bool reverse = false)
        {
            band.ColumnSpacing = stack ? 0 : 13; band.RowSpacing = stack ? 13 : 0;
            band.ColumnDefinitions[0].Width = new(first, GridUnitType.Star);
            band.ColumnDefinitions[1].Width = stack ? new(0) : new(second, GridUnitType.Star);
            if (stack && band.RowDefinitions.Count == 0)
            {
                band.RowDefinitions.Add(new() { Height = GridLength.Auto });
                band.RowDefinitions.Add(new() { Height = GridLength.Auto });
            }
            Grid.SetColumn(b, stack ? 0 : 1);
            Grid.SetRow(a, stack && reverse ? 1 : 0); Grid.SetRow(b, stack && !reverse ? 1 : 0);
            if (!stack) band.RowDefinitions.Clear();
        }
        (double Width, double Height) last = default;
        void Fit()
        {
            if (left) return;
            double w = dashboard.ActualWidth > 0 ? dashboard.ActualWidth : C.BodyWidth;
            double h = Math.Floor(C.BodyHeight);
            if (last == (w, h)) return;
            bool narrow = w <= 720;
            if (last.Width == 0 || (last.Width <= 720) != narrow || (last.Width <= 560) != (w <= 560))
            {
                Band(top, realtime, live, narrow, 14, 10);
                Band(middle, destination, totals, w <= 560, narrow ? 1 : 9, narrow ? 1 : 15, true);
            }
            last = (w, h);
            // Equal growth until the two smaller rows cap out; give the final 12px to speed.
            double extra = Math.Clamp(h - 570, 0, 192);
            double common = Math.Min(60, Math.Floor(extra / 3));
            double speedGrowth = Math.Max(extra - 120, Math.Ceiling(extra / 3));
            realtime.Height = narrow ? 224 : 204 + speedGrowth;
            live.Height = narrow ? 236 : realtime.Height;
            destination.Height = totals.Height = narrow ? 236 : 204 + extra - speedGrowth - common;
            diag.Height = narrow ? 272 : 136 + common;
            FitDiagnostics(w);
        }
        // The scroll content's own height does not change on a vertical-only window resize.
        FrameworkElement? host = null;
        void Resized(object sender, SizeChangedEventArgs args) => Fit();
        void Detach()
        {
            if (host != null) host.SizeChanged -= Resized;
            host = null;
        }
        detachDashboard = Detach;
        dashboard.Loaded += (_, _) =>
        {
            if (left) return;
            Detach();
            host = dashboard.XamlRoot?.Content as FrameworkElement;
            if (host != null) host.SizeChanged += Resized;
            Fit();
        };
        dashboard.Unloaded += (_, _) => Detach();
        dashboard.SizeChanged += (_, _) => Fit();
        Fit();
        return dashboard;
    }

    FrameworkElement UsageCard()
    {
        volume = Number(null);
        proxy = Txt("—", 12.5); direct = Txt("—", 12.5);
        var legend = Row(14, Row(6, Dot(Proxy), Txt("代理", 12.5, false, true), proxy),
                             Row(6, Dot(Direct), Txt("直连", 12.5, false, true), direct));
        legend.VerticalAlignment = VerticalAlignment.Center;
        var selector = Segments("用量区间", Periods, index => { period = index; usage.Hide(); UpdateUsage(); });
        var summary = Pair(volume.Body, legend, gap: 6);
        summary.SizeChanged += (_, e) =>
        {
            bool tight = e.NewSize.Width < 350;
            legend.Orientation = tight ? Orientation.Vertical : Orientation.Horizontal;
            legend.Spacing = tight ? 1 : 14;
        };
        return Tile(Pair(Title("流量用量"), selector, gap: 4), WithChart(summary, usage, false));
    }

    FrameworkElement LiveCard()
    {
        protocols = Txt("", 12.5, false, true); cumulative = Txt("", 12.5, false, true);
        showAll = Btn("全部", () => { C.Go("connections", "active"); return Task.CompletedTask; });
        showAll.Padding = new(8, 0, 6, 0); showAll.Height = 24; showAll.MinHeight = showAll.MinWidth = 0;
        showAll.FontSize = 12.5; showAll.BorderThickness = new(0); showAll.Background = Paint(0, 0);
        showAll.Foreground = Paint(Muted);
        var list = Col(2); list.Margin = new(8, 0, 8, 6);
        // Up to six rows in the tallest (276px) card, four in a compact one.
        for (int i = 0; i < 6; i++)
        {
            var target = Txt("", 13.5); var exit = Txt("", 13, false, true); var rate = Txt("", 13);
            exit.MaxWidth = 88; exit.TextAlignment = rate.TextAlignment = TextAlignment.Right;
            rate.Width = 76; rate.FontWeight = new() { Weight = 500 };
            var symbol = new ConnectionsIcons.Tile(images,17);
            var cells = Pair(target, exit, 3, 2, 7);
            var item = new FlowRow(target, exit, rate, symbol, Paint(Blue), Paint(Muted));
            item.Button = Item(Pair(symbol.Root, Pair(cells, rate, gap: 8), 0, 1, 9), () =>
            {
                if (item.Id > 0) C.Go("connections", ConnectionsPage.Link(item.Id,instance));
                return Task.CompletedTask;
            }, 28);
            item.Button.Padding = new(8, 0, 8, 0);
            item.Button.Visibility = Visibility.Collapsed;
            flows.Add(item); list.Children.Add(item.Button);
        }
        activeEmpty = EmptyLabel();
        var body = new Grid { Children = { list, activeEmpty } };
        body.SizeChanged += (_, e) => FitFlows(e.NewSize.Height);
        return Tile(Pair(Title("活跃连接"), showAll), body, Pair(protocols, cumulative, gap: 4));
    }

    public override async Task Refresh(bool force)
    {
        if (left || !Active) return;
        bool namesChanged = nameRevision != C.Revision;
        ReadNames();
        var traffic = C.Status.Get("traffic");
        download.Set(Display.Rate(traffic.Num("down_rate")));
        upload.Set(Display.Rate(traffic.Num("up_rate")));
        AddSample(traffic); DrawSpeed(); UpdateUsage();
        UpdateDiagnosticState(namesChanged);
        if (!C.Connected)
        {
            UpdateFlows(null); cacheLoaded = false; lastHistory = -60_000; return;
        }
        if (!ConnectionsPoll.Visible(C)) return;
        JsonNode? connections = null;
        if (C.Running)
        {
            // status.connections.items is opt-in. Read the public snapshot, never enable kernel diagnostics.
            try { connections = await C.Core("connections.list", new { closed_limit = 1 }); }
            catch (Exception) { /* Fall back to status fields, without retaining stale rows. */ }
        }
        if (left || !Active || !C.Connected) return;
        UpdateFlows(connections);
        if (force || Environment.TickCount64 - lastHistory >= 30_000) await SyncHistory(force);
        if (!left && Active && (!cacheLoaded || force)) await ReadDiagnosticCache();
    }
    public override void Leave() { left = true; generation++; detachDashboard?.Invoke(); detachDashboard = null; images.Dispose(); }
}
