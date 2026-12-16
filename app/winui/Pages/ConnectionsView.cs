using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using System.Globalization;
using System.Text.Json.Nodes;
using static Kat.Native.StyleKit;

namespace Kat.Native;

// All pages use the same row pool. Keys identify data, not visual slots; a scroll
// anchor, an open detail and a request to reveal a connection survive reordering.
internal sealed partial class ConnectionsView
{
    internal delegate Button MakeButton(string label, Func<Task> action, bool primary = false, string? glyph = null);
    internal sealed record Line(string Key, JsonObject Data, string Name, string Note, string Exit, string Path,
        string Top, string Bottom, string Time = "", string Tone = "", string? Message = null,
        Func<Task>? Close = null, Action? ToggleGroup = null, bool Expanded = false, bool Indent = false, long ActiveId = 0, string Instance = "");

    readonly KatWindow c;
    readonly MakeButton btn;
    readonly Action<string> copy;
    readonly Action redraw;
    readonly Func<bool> active;
    readonly Dictionary<string, string> labels = new();
    long revision = -1;
    internal enum TableMode { Active, Closed, Groups, EndedGroups, Log, Kernel, Events }
    readonly ConnectionsList items;
    readonly ConnectionsIcons images;
    readonly TextBlock empty;
    readonly Button latest;
    readonly Border detailHost = new(), heading = new();
    Border? openHost;
    readonly bool contrast = new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast;
    internal readonly FrameworkElement Body;
    internal ScrollViewer Scroll => items.Scroll;
    bool follow, tailMode, reveal, narrow;
    double? reset;
    string? selected;
    TableMode? layout;
    Func<int,Line> rowAt = null!;
    internal string? Selected => selected;
    internal bool Following => follow;
    internal double Offset => Scroll.VerticalOffset;

    internal ConnectionsView(KatWindow window, MakeButton button, Action<string> clipboard,
        Func<bool> isActive, Action render)
    {
        c = window; btn = button; copy = clipboard; active = isActive; redraw = render;
        narrow = c.BodyWidth < 585;
        images = new(window,isActive);
        items = new ConnectionsList("记录列表", () => new Slot(this).Row,active);
        heading.Height = 36;
        heading.BorderThickness = new Thickness(0,0,0,1);
        if (!contrast) heading.BorderBrush = ColorOf(c.Dark ? 0xffffffu : 0x405780u,30);
        empty = c.Label("",13.5,false,true); empty.Margin = new Thickness(12,32,12,32);
        empty.HorizontalAlignment = HorizontalAlignment.Center; empty.VerticalAlignment = VerticalAlignment.Top;
        latest = btn("回到最新", () => { SetFollow(true); items.Jump(Scroll.ScrollableHeight); return Task.CompletedTask; },true,"\uE74B");
        latest.HorizontalAlignment = HorizontalAlignment.Right; latest.VerticalAlignment = VerticalAlignment.Bottom;
        latest.Margin = new Thickness(0,0,20,14); latest.Visibility = Visibility.Collapsed;
        Scroll.ViewChanged += (_,_) => {
            if (tailMode) SetFollow(Scroll.ScrollableHeight - Scroll.VerticalOffset < 24);
        };
        Scroll.SizeChanged += (_,_) => {
            if (follow) Scroll.DispatcherQueue.TryEnqueue(() => { if (active() && follow) items.Jump(Scroll.ScrollableHeight); });
        };
        var viewport = new Grid(); viewport.Children.Add(Scroll); viewport.Children.Add(empty); viewport.Children.Add(latest);
        Body = ConnectionsList.Below(heading,viewport);
        Body.SizeChanged += (_,e) => {
            if (e.NewSize.Width <= 0 || narrow == (e.NewSize.Width < 585)) return;
            narrow = !narrow; layout = null;
            if (active()) _ = c.Guard(() => { redraw(); return Task.CompletedTask; });
        };
        SyncNames();
    }

    internal void Release()
    {
        items.Release(); images.Dispose(); detailHost.Child = null;
        detail = null; rowAt = null!;
    }
    internal void SyncNames()
    {
        if (revision == c.Revision) return;
        revision = c.Revision; labels.Clear();
        foreach (var s in c.Doc.Rows("subscriptions"))
            if (s.Get("names") is JsonObject map)
                foreach (var pair in map) if (pair.Value.TextValue() is { Length: > 0 } id) labels[id] = pair.Key;
        foreach (var n in c.Doc.Get("kernel").Rows("outbounds"))
            if (n.Str("filter_name") is { Length: > 0 } name) labels[n.Str("name")] = name;
    }
    internal string Label(string name) => labels.TryGetValue(name, out var label) ? label : Display.Label(name);
    internal static string ReadError(string operation, Exception error) => error is KatError e && e.Code.Length is > 0 and <= 64 && e.Code.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '_')
        ? $"{operation}失败（诊断码：{e.Code}）" : operation + "失败，请稍后重试";
    internal static string Join(params string[] values) => string.Join(" · ", values.Where(x => x.Length != 0));
    internal static string Host(JsonObject x) => x.Str("dest_host") is { Length: > 0 } host ? host : x.Str("host");
    internal static string Target(JsonObject x) => Host(x) is { Length: > 0 } h ? h : x.Str("target", "—");
    internal static DateTimeOffset Stamp(string time) => DateTimeOffset.TryParse(time, CultureInfo.InvariantCulture,
        DateTimeStyles.AssumeUniversal, out var stamp) ? stamp : DateTimeOffset.MinValue;
    internal static string Clock(string time, bool ms = false, bool date = false)
    {
        var t = Stamp(time);
        if (t == DateTimeOffset.MinValue || t.UtcDateTime.Year >= 9999) return "—";
        return t.ToOffset(TimeSpan.FromHours(8)).ToString((date ? "yyyy-MM-dd " : "") + (ms ? "HH:mm:ss.fff" : "HH:mm:ss"), CultureInfo.InvariantCulture);
    }
    internal bool Matches(JsonObject x, string q)
    {
        if (q.Length == 0) return true;
        bool Has(string s) => s.Contains(q, StringComparison.OrdinalIgnoreCase);
        return Has(x.Str("dest_host")) || Has(x.Str("host")) || Has(x.Str("target")) || Has(x.Str("dest_ip")) ||
               Has(x.Str("process_name")) || Has(x.Str("process_path")) || Has(x.Str("network")) || Has(x.Str("rule")) ||
               Has(x.Str("error_text")) || Has(x.Str("code")) || Has(x.Str("source_addr")) || Has(x.Str("source")) ||
               Has(x.Str("inbound_kind")) || x.Strings("dest_ips").Any(Has) || x.Strings("chain").Any(s => Has(s) || Has(Label(s)));
    }
    static string ShortRule(string raw)
    {
        int arrow = raw.LastIndexOf("->", StringComparison.Ordinal);
        if (arrow <= 0) return raw;
        var parts = raw[..arrow].Split(':', 2);
        string value = parts.Length > 1 ? parts[1] : "";
        string name = parts[0] switch {
            "final" => "MATCH", "process_name" => "PROC", "domain_suffix" => "SUFFIX", "domain_keyword" => "KEYWORD",
            "rule_set" => "SET", "src_ip_cidr" => "SRC-IP", "ip_cidr" when value.Contains(':') => "IP-CIDR6",
            _ => parts[0].ToUpperInvariant().Replace('_', '-') };
        return (name + " " + value).TrimEnd();
    }
    internal Line Flow(string key, JsonObject x, string top, string bottom, Func<Task>? close = null, bool indent = false, bool log = false, long activeId = 0, string instance = "")
    {
        var chain = x.Strings("chain").Select(Label).ToArray();
        var note = Join(indent ? "" : x.Str("process_name", "未知"), x.Str("network").ToUpperInvariant(), ShortRule(x.Str("rule")));
        return new(key, x, Target(x) + (x.Flag("sniffed") && Host(x).Length > 0 ? "  ·  SNI" : ""), note,
            chain.LastOrDefault() ?? "—", string.Join(" → ", chain.SkipLast(1)), top, bottom,
            log ? Clock(x.Str("time")) : "", x.Str("outcome"), Close: close, Indent: indent, ActiveId: activeId, Instance: instance);
    }

    void SetFollow(bool value)
    {
        follow = tailMode && value;
        latest.Visibility = tailMode && !follow ? Visibility.Visible : Visibility.Collapsed;
    }
    internal void Reset(bool tail = false, double offset = 0, string? key = null, bool following = true)
    {
        tailMode = tail; SetFollow(following); selected = key;
        reset = offset; reveal = false;
    }
    internal void Reveal(string key) { selected = key; reveal = true; }

    // The same tracks drive the sticky header and the data cells. In compact mode
    // fold secondary labels into the second line rather than losing the detail.
    Grid Tracks(TableMode mode, FrameworkElement time, FrameworkElement icon, FrameworkElement subject,
        FrameworkElement route, FrameworkElement numbers, FrameworkElement end)
    {
        var grid = new Grid { ColumnSpacing = 9 };
        void Add(FrameworkElement element, double width)
        {
            grid.ColumnDefinitions.Add(new() { Width = width < 0 ? new GridLength(-width,GridUnitType.Star) : new GridLength(width) });
            Grid.SetColumn(element,grid.Children.Count); grid.Children.Add(element);
        }
        if (mode == TableMode.Kernel)
        {
            if (!narrow) Add(time,98);
            Add(numbers,54); Add(subject,-1);
        }
        else
        {
            if (!narrow && mode is TableMode.Log or TableMode.Events) Add(time,58);
            if (mode != TableMode.Events) Add(icon,24);
            Add(subject,-1.6);
            if (!narrow) Add(route,-1);
            Add(numbers,mode == TableMode.Log ? (narrow ? 98 : 142) : 98);
        }
        Add(end,mode == TableMode.Groups ? 30 : 12);
        return grid;
    }
    void Header(TableMode mode)
    {
        var captions = mode switch {
            TableMode.Kernel => ("消息", "", "级别"),
            TableMode.Events => ("事件 · 诊断信息", "来源", "级别 / 代码"),
            TableMode.Log => ("目标 · 进程 · 规则", "落地节点 · 策略", "结果 / 流量"),
            TableMode.Groups => ("进程 · 连接目标概览", "", "↓ 总速率 / 总量"),
            TableMode.EndedGroups => ("进程 · 连接目标概览", "", "结束 / 总量"),
            _ => ("目标 · 进程 · 规则", "落地节点 · 策略",mode == TableMode.Closed ? "结束 / 总量" : "速率 / 总量") };
        TextBlock Text(string text) => c.Label(text,12,false,true);
        var numbers = Text(captions.Item3);
        if (mode != TableMode.Kernel) numbers.TextAlignment = TextAlignment.Right;
        var header = Tracks(mode,Text("时间"),new Border(),Text(captions.Item1),Text(captions.Item2),numbers,new Border());
        header.Margin = new Thickness(12,0,16,0); heading.Child = header;
        Accessible(Scroll,mode switch { TableMode.Kernel => "内核日志", TableMode.Events => "诊断事件", TableMode.Log => "连接日志",
            TableMode.Closed or TableMode.EndedGroups => "已关闭连接", _ => "活跃连接" });
    }
    internal void Paint(TableMode mode, int length, Func<int,Line> getRow, Func<string,int> locate, string emptyText)
    {
        if (layout != mode) { layout = mode; Header(mode); }
        empty.Text = emptyText;
        empty.Visibility = length == 0 ? Visibility.Visible : Visibility.Collapsed;
        rowAt = getRow;
        int seek = reveal && selected != null ? locate(selected) : -1;
        items.Update(length,locate,selected,seek,reset,follow);
        reset = null; reveal = false;
    }

    sealed class Slot
    {
        readonly ConnectionsView v;
        internal readonly ConnectionsList.Row Row;
        Line? current;
        readonly TextBlock name, note, exit, path, top, bottom, time;
        readonly FontIcon chevron;
        readonly Button button, stop;
        readonly Border details = new();
        readonly FrameworkElement route, target, numbers;
        readonly ConnectionsIcons.Tile site, process;
        readonly Brush ordinary;
        Grid? cells;
        TableMode? mode;
        bool compact, wasOpen;
        internal Slot(ConnectionsView view)
        {
            v = view; var c = v.c;
            name = c.Label("",13.5,true); note = c.Label("",12,false,true);
            exit = c.Label("",13.5,true); path = c.Label("",12,false,true);
            top = c.Label("",13.5,true); bottom = c.Label("",12,false,true); time = c.Label("",12,false,true);
            ordinary = top.Foreground;
            bottom.TextAlignment = TextAlignment.Right;
            site = new(v.images,22); process = new(v.images,13);
            route = Stack(0,exit,path); route.VerticalAlignment = VerticalAlignment.Center;
            target = Stack(0,name,Columns(process.Root,note,0,1,4)); target.VerticalAlignment = VerticalAlignment.Center;
            numbers = Stack(0,top,bottom); numbers.VerticalAlignment = VerticalAlignment.Center;
            chevron = new FontIcon { FontSize = 10, VerticalAlignment = VerticalAlignment.Center };
            button = new Button { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Center, Padding = new Thickness(12,0,16,0), BorderThickness = new Thickness(0),
                CornerRadius = new CornerRadius(8) };
            button.Click += (_,_) => _ = c.Guard(() => {
                if (current is not Line line || !v.active()) return Task.CompletedTask;
                if (line.ToggleGroup != null) line.ToggleGroup();
                else
                {
                    if (line.Key == v.selected) v.selected = null; else v.Reveal(line.Key);
                    if (v.tailMode) v.SetFollow(false);
                    v.redraw();
                }
                return Task.CompletedTask;
            });
            stop = v.btn("断开", () => current?.Close?.Invoke() ?? Task.CompletedTask);
            stop.Content = new FontIcon { Glyph = "\uE711", FontSize = 12 };
            stop.Padding = new Thickness(4); stop.Width = 28; stop.MinWidth = 0;
            stop.HorizontalAlignment = HorizontalAlignment.Right; stop.Margin = new Thickness(0,0,16,0);
            ToolTipService.SetToolTip(stop,"断开此进程的连接");
            var header = new Grid(); header.Children.Add(button); header.Children.Add(stop);
            var row = new Border { Child = ConnectionsList.Below(header,details), BorderThickness = new Thickness(0,0,0,1) };
            if (!v.contrast) row.BorderBrush = ColorOf(c.Dark ? 0xffffffu : 0x405780u,18);
            Row = new ConnectionsList.Row(row,Bind,() => { current = null; site.Clear(); process.Clear(); Detach(); });
        }
        void Detach()
        {
            if (v.openHost != details) return;
            details.Child = null; v.openHost = null;
        }
        void SetLayout(TableMode next)
        {
            cells?.Children.Clear();
            mode = next; compact = v.narrow;
            cells = v.Tracks(next,time,site.Root,target,route,numbers,chevron);
            button.Content = cells; button.Height = next == TableMode.Kernel && !compact ? 35 : 43;
            top.TextAlignment = next == TableMode.Kernel ? TextAlignment.Left : TextAlignment.Right;
            current = null;
        }
        string Bind(int index)
        {
            var l = v.rowAt(index);
            if (v.layout is TableMode next && (mode != next || compact != v.narrow)) SetLayout(next);
            bool open = l.ToggleGroup == null && l.Key == v.selected;
            var old = current; current = l;
            if (old == null || old.Key != l.Key || old.Name != l.Name || old.Note != l.Note || old.Time != l.Time || old.Exit != l.Exit || old.Path != l.Path)
            {
                time.Text = l.Time; name.Text = l.Name;
                note.Text = compact ? Join(l.Time,l.Note,l.Exit) : l.Note;
                note.Visibility = note.Text == "" ? Visibility.Collapsed : Visibility.Visible;
                exit.Text = l.Exit; path.Text = l.Path;
                path.Visibility = l.Path == "" ? Visibility.Collapsed : Visibility.Visible;
                ToolTipService.SetToolTip(button,Join(l.Time,l.Name,l.Data.Str("target"),l.Data.Str("process_path"),l.Data.Str("rule"),l.Path,l.Exit,l.Data.Str("code")));
            }
            if (old?.Top != l.Top) top.Text = l.Top;
            if (old?.Bottom != l.Bottom) { bottom.Text = l.Bottom; bottom.Visibility = l.Bottom == "" ? Visibility.Collapsed : Visibility.Visible; }
            if (old?.Tone != l.Tone && !v.contrast)
                top.Foreground = l.Tone switch {
                    "error" => ColorOf(v.c.Dark ? 0xff9b91u : 0xb12618u), "ok" => ColorOf(v.c.Dark ? 0x74dbacu : 0x007448u),
                    "warn" or "rejected" => ColorOf(v.c.Dark ? 0xffcf77u : 0x955700u), _ => ordinary };
            if (old?.Indent != l.Indent) button.Padding = new Thickness(l.Indent ? 30 : 12,0,16,0);
            var expanded = open || l.Expanded;
            var glyph = expanded ? "\uE70D" : "\uE76C";
            if (chevron.Glyph != glyph)
            {
                chevron.Glyph = glyph;
                if (!v.contrast) button.Background = expanded ? ColorOf(v.c.Dark ? 0x85aaffu : 0x3066dbu,36) : ColorOf(0,0);
            }
            stop.Visibility = l.ToggleGroup != null && l.Close != null ? Visibility.Visible : Visibility.Collapsed;
            chevron.Visibility = stop.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
            if (stop.Visibility == Visibility.Visible) Accessible(stop,"断开 " + l.Name);
            if (old == null || old.Key != l.Key || old.Top != l.Top || old.Bottom != l.Bottom || old.Name != l.Name || old.Note != l.Note || old.Exit != l.Exit || old.Path != l.Path || old.Expanded != l.Expanded || open != wasOpen)
                Accessible(button,Join(l.Time,l.Name,l.Note,l.Exit,l.Path,l.Top,l.Bottom,expanded ? "收起" : "展开"));
            wasOpen = open;
            site.Set(l.Data,l.ToggleGroup != null,l.Message == null);
            process.Set(l.Data,true,!l.Indent && l.ToggleGroup == null && l.Message == null);
            if (!open) Detach();
            else
            {
                if (v.openHost != details)
                {
                    if (v.openHost != null) v.openHost.Child = null;
                    details.Child = v.detailHost; v.openHost = details;
                }
                v.ShowDetail(l);
            }
            return l.Key;
        }
    }
}
