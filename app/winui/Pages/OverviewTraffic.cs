using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class OverviewPage
{
    readonly record struct Sample(long At, double Down, double Up);
    readonly List<Sample> fine = [];
    List<Sample> coarse = [];
    long lastHistory = -60_000;
    bool readingHistory;
    static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    void AddSample(JsonNode? traffic)
    {
        long now = Now;
        fine.RemoveAll(s => s.At < now - WindowsMs[2] || s.At > now + 2000);
        if (C.Running && traffic.Num("down_rate") is double d && d >= 0 && traffic.Num("up_rate") is double u && u >= 0)
        {
            // Do not replace a future-skewed or a just-hydrated core sample with
            // a simultaneous status reply, nor count it twice on forced polls.
            if (fine.Count > 0 && now - fine[^1].At < 500) return;
            fine.Add(new(now, d, u));
            if (fine.Count > 21601) fine.RemoveRange(0,fine.Count - 21601);
        }
    }
    async Task SyncHistory(bool force)
    {
        if (readingHistory || (!force && Environment.TickCount64 - lastHistory < 5000)) return;
        readingHistory = true; lastHistory = Environment.TickCount64;
        try
        {
            JsonNode? history;
            try { history = await C.Core("traffic.speed_history"); }
            catch (Exception) { return; } // Older cores: the page's own status samples remain usable.
            if (!Active || left || !C.Connected || history == null) return;
            long now = Now;
            List<Sample> Read(string key, long window) => history.Rows(key)
                .Select(x => new Sample(x.Int("at"), x.Num("down") ?? -1, x.Num("up") ?? -1))
                .Where(s => s.At >= now - window && s.At <= now + 2000 && s.Down >= 0 && s.Up >= 0)
                .OrderBy(s => s.At).ToList();
            coarse = Read("coarse", WindowsMs[2] + 60_000);
            var recent = Read("fine", 310_000);
            if (recent.Count > 0)
            {
                // Replace overlapping status samples, retaining the older fallback and the live tail only once.
                fine.RemoveAll(s => s.At >= recent[0].At - 500 && s.At <= recent[^1].At + 500);
                fine.AddRange(recent); fine.Sort((a,b) => a.At.CompareTo(b.At));
                if (fine.Count > 21601) fine.RemoveRange(0,fine.Count - 21601);
            }
            DrawSpeed();
        }
        finally { readingHistory = false; }
    }
    void DrawSpeed()
    {
        long now = Now, span = WindowsMs[range];
        bool Visible(Sample s) => s.At >= now - span && s.At <= now + 2000;
        var points = range == 0 ? new List<Sample>() : coarse.Where(Visible).ToList();
        if (points.Count == 0) points.AddRange(fine.Where(Visible));
        else
        {
            long last = points[^1].At;
            var tail = fine.Where(s => s.At > last && Visible(s)).ToArray();
            if (tail.Length > 0) points.Add(new(tail[^1].At, tail.Average(s => s.Down), tail.Average(s => s.Up)));
        }
        // Match the core clock-skew allowance without putting future samples outside the chart.
        for (int i = points.Count - 1; i >= 0 && points[i].At > now; i--) points[i] = points[i] with { At = now };
        speed.Trend(now, span, points);
    }

    sealed class FlowRow(TextBlock target, TextBlock exit, TextBlock rate, ConnectionsIcons.Tile symbol, Brush busy, Brush idle)
    {
        public Button Button = null!;
        public long Id;
        public void Clear() { Id = 0; symbol.Clear(); }
        public void Set(JsonObject row, string label, string route, double? speed, string detail)
        {
            Id = row.Int("id"); target.Text = label; exit.Text = route; rate.Text = Display.Rate(speed);
            rate.Foreground = speed > 0 ? busy : idle;
            symbol.Set(row,false,true);
            Tip(Button, $"{label} · {rate.Text}\n{detail}\n打开连接详情");
        }
    }
    readonly List<FlowRow> flows = [];
    int flowLimit = 5, flowCount;
    void FitFlows(double height)
    {
        if (height <= 0) return;
        flowLimit = Math.Clamp((int)Math.Round(height / 34, MidpointRounding.AwayFromZero), 3, flows.Count);
        double pitch = Math.Clamp(Math.Floor((height - 6 - (flowLimit - 1) * 2) / flowLimit), 28, 36);
        for (int i = 0; i < flows.Count; i++)
        {
            flows[i].Button.Height = pitch;
            flows[i].Button.Visibility = Show(i < Math.Min(flowLimit, flowCount));
        }
    }
    Dictionary<string, (double Down, double Up)> previous = new();
    long previousTime;
    string instance = "";
    static string RuleLabel(string raw)
    {
        int arrow = raw.IndexOf("->", StringComparison.Ordinal);
        if (arrow <= 0) return raw;
        var parts = raw[..arrow].Split(':', 2);
        if (!parts[0].All(c => char.IsAsciiLetterOrDigit(c) || c == '_')) return raw;
        var payload = parts.Length == 2 ? parts[1] : "";
        var label = parts[0] switch
        {
            "final" => "MATCH", "ip_cidr" when payload.Contains(':') => "IP-CIDR6", "src_ip_cidr" => "SRC-IP",
            _ => parts[0].ToUpperInvariant().Replace('_', '-')
        };
        return payload.Length > 0 && parts[0] != "final" ? label + " " + payload : label;
    }
    void UpdateFlows(JsonNode? reply)
    {
        var status = C.Status.Get("connections");
        var full = reply.Get("active") is JsonArray;
        var rows = full ? reply.Rows("active") : status.Rows("items");
        var current = new Dictionary<string, (double Down, double Up)>();
        var ranked = new List<(JsonObject Row,double? Rate,double Bytes,string Start)>();
        long now = Environment.TickCount64;
        var nextInstance = reply.Str("connection_instance");
        double seconds = (now - previousTime) / 1000d;
        int udp = 0;
        if (C.Running) foreach (var row in rows)
        {
            if (row.Str("network") == "udp") udp++;
            var id = row.Str("id"); var start = row.Str("start");
            var key = id + ":" + start;
            double? rate = null;
            var down = row.Num("down"); var up = row.Num("up");
            if (down is double d && up is double u && id.Length > 0 && start.Length > 0)
            {
                if (instance == nextInstance && seconds > 0 && previous.TryGetValue(key, out var old)
                    && d >= old.Down && u >= old.Up) rate = ((d - old.Down) + (u - old.Up)) / seconds;
                current[key] = (d, u);
            }
            ranked.Add((row, rate, down + up ?? 0, start));
        }
        instance = nextInstance; previousTime = now; previous = current;
        int n = ranked.Count;
        var top = ranked.OrderByDescending(x => x.Rate ?? 0).ThenByDescending(x => x.Bytes)
            .ThenByDescending(x => ConnectionsView.Stamp(x.Start)).Take(flows.Count).ToArray();
        flowCount = top.Length;
        for (int i = 0; i < flows.Count; i++)
        {
            var item = flows[i]; item.Button.Visibility = Show(i < Math.Min(flowLimit, flowCount));
            if (i >= top.Length) { item.Clear(); continue; }
            var row = top[i].Row;
            var target = new[] { row.Str("dest_host"), row.Str("host"), row.Str("target"), "无目标" }.First(s => s.Length > 0);
            var exit = Label(row.Strings("chain").LastOrDefault() ?? "");
            var detail = string.Join(" · ", new[] { row.Str("process_name"), row.Str("network").ToUpperInvariant(),
                RuleLabel(row.Str("rule")), Chain(row) }.Where(s => s.Length > 0));
            item.Set(row, target, exit, top[i].Rate, detail);
        }
        var count = full ? n : status.Num("active") ?? n;
        var tcpCount = full ? n - udp : status.Num("tcp") ?? (n > 0 ? n - udp : (double?)null);
        var udpCount = full ? udp : status.Num("udp") ?? (n > 0 ? udp : (double?)null);
        var total = reply.Num("total") ?? status.Num("total");
        protocols.Text = C.Running ? $"TCP  {Count(tcpCount)}   ·   UDP  {Count(udpCount)}" : "TCP  —   ·   UDP  —";
        cumulative.Text = $"累计  {Count(C.Running ? total : null)} 条";
        showAll.Content = C.Running ? "全部  ›" : "未运行";
        Tip(showAll, C.Running ? $"查看全部活跃连接 · {Count(count)} 条" : "查看全部活跃连接");
        activeEmpty.Visibility = Show(n == 0);
        activeEmpty.Text = C.Running && !full && count > 0 ? "暂时无法读取连接详情" : "暂无活跃连接\n产生新连接后，这里实时展示速率最高的连接";
    }

    readonly record struct Amount(double Down, double Up, double Proxy, double Direct)
    {
        public double Total => Down + Up;
        public double Stacked => Proxy + Direct;
        public static Amount operator +(Amount a, Amount b) => new(a.Down + b.Down, a.Up + b.Up, a.Proxy + b.Proxy, a.Direct + b.Direct);
        public static Amount Read(JsonNode? row, string prefix = "")
        {
            double Value(string key) => Math.Max(0, row.Num(prefix + key) ?? 0);
            double down = Value("down"), up = Value("up");
            double direct = Value("direct_down") + Value("direct_up");
            double proxy = Value("proxy_down") + Value("proxy_up");
            return new(down, up, Math.Max(proxy, down + up - direct), direct);
        }
    }
    readonly record struct Bar(string Label, string Title, Amount Value, bool Current, bool Elapsed);
    void UpdateUsage()
    {
        // The Go counters roll at the host's local midnight (history.go and status.go).
        var now = DateTime.Now; var today = now.Date;
        var start = period switch { 1 => today.AddDays(-6), 2 => today.AddDays(1 - today.Day), _ => today };
        static string Day(DateTime dt) => dt.ToString("yyyy-MM-dd", Invariant);
        var traffic = C.Status.Get("traffic");
        var daily = new Dictionary<string, JsonObject>();
        foreach (var day in traffic.Rows("daily")) daily[day.Str("date")] = day;
        List<JsonObject> days = []; List<Bar> bars = [];
        Amount total = default;
        for (var d = start; d <= today; d = d.AddDays(1))
        {
            var day = daily.GetValueOrDefault(Day(d));
            if (day != null) days.Add(day);
            var bytes = Amount.Read(day); total += bytes;
            if (period != 0) bars.Add(new(d == today ? "今天" : d.ToString("M/d", Invariant), Day(d), bytes, d == today, true));
        }
        if (period == 0)
        {
            if (days.Count == 0) total = Amount.Read(traffic, "today_");
            var hours = new Dictionary<int, Amount>();
            foreach (var hour in traffic.Rows("hourly")) hours[(int)hour.Int("hour", -1)] = Amount.Read(hour);
            bool empty = hours.Values.All(h => h.Total == 0);
            for (int h = 0; h < 24; h++)
            {
                if (!hours.TryGetValue(h, out var bytes) && h == now.Hour && empty) bytes = total;
                bars.Add(new($"{h}时", $"今天 {h:00}:00–{h:00}:59", bytes, h == now.Hour, h <= now.Hour));
            }
        }
        volume.Set(Display.Bytes(traffic == null ? null : total.Total));
        proxy.Text = Display.Bytes(traffic == null ? null : total.Proxy);
        direct.Text = Display.Bytes(traffic == null ? null : total.Direct);
        usage.Bars(traffic == null ? [] : bars, period);
        if (byPolicy) Policies(traffic);
        else Domains(traffic, days, daily.Count == 0);
    }

    sealed record Rank(string Key, string Name, Amount Value, uint Color, bool Folded = false);
    sealed class RankRow(TextBlock name, TextBlock percent, TextBlock amount, ConnectionsIcons.Tile icon, Grid track, Border first, Border second)
    {
        public Button Button = null!;
        public Rank? Data;
        public RowDefinition Slot = null!;
        public string Share = "";
        public void Clear() { Data = null; icon.Clear(); }
        public void Set(Rank row, double max, double total, bool policy, string glyph, uint directColor, string url)
        {
            Data = row;
            var value = row.Value;
            Share = value.Total * 100 / total < 1 ? "<1%" : $"{Math.Round(100 * value.Total / total, MidpointRounding.AwayFromZero)}%";
            if (policy) icon.Group(row.Key,url,glyph); else icon.Domain(row.Name);
            name.Text = row.Name; amount.Text = Display.Bytes(value.Total);
            percent.Text = policy ? Share : ""; percent.Visibility = Show(policy);
            double width = Math.Clamp(value.Total / max, .04, 1);
            double ratio = policy ? 1 : Math.Clamp(value.Proxy / value.Total, 0, 1);
            track.ColumnDefinitions[0].Width = new(width * ratio, GridUnitType.Star);
            track.ColumnDefinitions[1].Width = new(width * (1 - ratio), GridUnitType.Star);
            track.ColumnDefinitions[2].Width = new(1 - width, GridUnitType.Star);
            first.Background = Paint(row.Color); second.Background = Paint(directColor);
            var detail = policy ? "" : $"代理 {Display.Bytes(value.Proxy)} · 直连 {Display.Bytes(value.Direct)}\n";
            Tip(Button, $"{row.Name} · {Share}\n{detail}下载 {Display.Bytes(value.Down)} · 上传 {Display.Bytes(value.Up)}");
        }
    }
    readonly List<RankRow> ranks = [];
    Rank[] remainder = [];
    FrameworkElement RankCard()
    {
        var list = new Grid();
        for (int i = 0; i < 5; i++)
        {
            var name = Txt("", 13.5); var percent = Txt("", 11.5, false, true); var amount = Txt("", 13);
            name.FontWeight = amount.FontWeight = new() { Weight = 500 };
            amount.Foreground = Paint(Secondary); amount.MinWidth = 56; amount.TextAlignment = TextAlignment.Right;
            var icon = new ConnectionsIcons.Tile(images,17);
            var track = new Grid { Height = 3.5, CornerRadius = new(2), Background = Paint(Dark ? 0xFFFFFFu : Ink, 18) };
            for (int c = 0; c < 3; c++) track.ColumnDefinitions.Add(new());
            var first = new Border(); var second = new Border();
            track.Children.Add(first); Grid.SetColumn(second, 1); track.Children.Add(second);
            var item = new RankRow(name, percent, amount, icon, track, first, second);
            var line = Pair(name, Row(7, percent, amount), gap: 4);
            item.Slot = new RowDefinition { Height = new(0) };
            list.RowDefinitions.Add(item.Slot);
            item.Button = Item(Pair(icon.Root, Col(3, line, track), 0, 1, 10), () => OpenRank(item), 30);
            Grid.SetRow(item.Button, i);
            item.Button.Visibility = Visibility.Collapsed;
            ranks.Add(item); list.Children.Add(item.Button);
        }
        rankEmpty = EmptyLabel();
        var panel = new Grid { Children = { Scrolling(list), rankEmpty }, Margin = new(15, 0, 15, 6) };
        rankWindow = Txt("", 12, false, true); rankCount = Txt("", 12, false, true);
        var tabs = Segments("流量去向", ["域名", "策略"], i => { byPolicy = i == 1; UpdateUsage(); });
        return Tile(Pair(Title("流量去向"), tabs, gap: 4), panel, Pair(rankWindow, rankCount, gap: 4));
    }
    void Domains(JsonNode? traffic, List<JsonObject> days, bool fallback)
    {
        var map = new Dictionary<string, Amount>();
        var domains = fallback ? traffic.Rows("domains") : days.SelectMany(day => day.Rows("domains"));
        foreach (var domain in domains)
        {
            var key = domain.Str("name");
            if (key.Length > 0) map[key] = map.GetValueOrDefault(key) + Amount.Read(domain);
        }
        var count = Math.Max(map.Count, days.Select(d => d.Int("domain_count")).DefaultIfEmpty().Max());
        rankWindow.Text = fallback && map.Count > 0 ? "本次运行" : Periods[period];
        rankCount.Text = (traffic != null ? Count(count) : "—") + " 个域名";
        var entries = map.Where(x => x.Value.Total > 0).OrderByDescending(x => x.Value.Total)
            .ThenBy(x => x.Key, StringComparer.Ordinal).Take(5).Select(x => new Rank(x.Key, x.Key, x.Value, Proxy));
        UpdateRanks(entries.ToList(), map.Values.Sum(v => v.Total));
    }
    void Policies(JsonNode? traffic)
    {
        var groups = new List<Rank>();
        foreach (var group in traffic.Rows("groups"))
        {
            var key = group.Str("name");
            if (key.Length == 0 || group.Num("up") is not >= 0 || group.Num("down") is not >= 0) continue;
            var amount = Amount.Read(group);
            if (amount.Total > 0) groups.Add(new(key, Label(key), amount, 0));
        }
        var straight = Amount.Read(traffic, "direct_");
        if (straight.Total > 0 && !groups.Any(g => g.Key.Equals("direct", StringComparison.OrdinalIgnoreCase) || g.Name == "直连"))
            groups.Add(new("direct", "直连", straight, Direct));
        groups = groups.OrderByDescending(g => g.Value.Total).ThenBy(g => g.Name, StringComparer.Ordinal).ToList();
        var total = groups.Sum(g => g.Value.Total);
        remainder = groups.Count > 5 ? groups.Skip(4).ToArray() : [];
        if (remainder.Length > 0)
        {
            groups.RemoveRange(4, groups.Count - 4);
            groups.Add(new("", "其他策略", remainder.Aggregate(default(Amount), (a, g) => a + g.Value), 0x8A94A3, true));
        }
        uint[] colors = [Proxy, Blue, 0x20A4B8, 0xE06C96, 0x4E9B85];
        int palette = 0;
        for (int i = 0; i < groups.Count; i++)
        {
            var g = groups[i];
            uint color = g.Folded ? g.Color : g.Key.ToLowerInvariant() switch
            {
                "direct" or "直连" => Direct, "reject" => 0xDE5B5Bu, _ => colors[palette++]
            };
            groups[i] = g with { Color = color };
        }
        rankWindow.Text = "本次运行  " + Display.Bytes(total > 0 ? total : null);
        rankCount.Text = "累计  " + Display.Bytes(traffic.Num("total_up") + traffic.Num("total_down"));
        UpdateRanks(groups, total);
    }
    void UpdateRanks(List<Rank> entries, double total)
    {
        rankEmpty.Visibility = Show(entries.Count == 0);
        rankEmpty.Text = byPolicy ? "暂无策略流量\n有流量经过后，这里按用量展示各策略组占比" : "暂无域名流量\n有流量经过后，这里按用量列出前 5 个域名";
        var max = entries.Count == 0 ? 0 : entries.Max(g => g.Value.Total);
        for (int i = 0; i < ranks.Count; i++)
        {
            ranks[i].Slot.Height = i < entries.Count ? new(1, GridUnitType.Star) : new(0);
            ranks[i].Slot.MinHeight = i < entries.Count ? 32 : 0;
            ranks[i].Button.Visibility = Show(i < entries.Count);
            if (i >= entries.Count) { ranks[i].Clear(); continue; }
            var row = entries[i];
            string glyph = !byPolicy ? "\uE774" : row.Folded ? "\uE712" : row.Key switch
            {
                "direct" => "\uE8AB", "reject" => "\uE711", _ => groupTypes.GetValueOrDefault(row.Key) switch
                {
                    "urltest" or "url-test" => "\uEC4A", "fallback" => "\uE895", _ => "\uE8FD"
                }
            };
            ranks[i].Set(row, max, total, byPolicy, glyph, Direct,groupIcons.GetValueOrDefault(row.Key,""));
        }
    }
    async Task OpenRank(RankRow item)
    {
        if (item.Data is not Rank row) return;
        if (byPolicy && groupTypes.ContainsKey(row.Key)) { C.Go("policies", row.Key); return; }
        var value = row.Value;
        var title = Note(row.Name); title.IsTextSelectionEnabled = true;
        var detail = Col(9, title, Pair(Txt("合计"), Txt($"{Display.Bytes(value.Total)}  ·  {item.Share}", 14, true)),
            Pair(Txt("下载"), Txt(Display.Bytes(value.Down))), Pair(Txt("上传"), Txt(Display.Bytes(value.Up))));
        if (!byPolicy)
        {
            detail.Children.Add(Pair(Txt("代理"), Txt(Display.Bytes(value.Proxy))));
            detail.Children.Add(Pair(Txt("直连"), Txt(Display.Bytes(value.Direct))));
        }
        if (row.Folded)
        {
            var other = remainder;
            var list = new ListView { MaxHeight = 270, SelectionMode = ListViewSelectionMode.Single,
                ItemsSource = other.Select(g => $"{g.Name}    ↓ {Display.Bytes(g.Value.Down)}    ↑ {Display.Bytes(g.Value.Up)}").ToArray() };
            string? chosen = null;
            detail.Children.Add(list);
            if (await Dialog("其他策略", detail, "查看策略", "关闭", () =>
                {
                    chosen = list.SelectedIndex >= 0 ? other[list.SelectedIndex].Key : null;
                    if (chosen == null || !groupTypes.ContainsKey(chosen)) throw new InvalidOperationException("请选择一个已配置的策略组。");
                    return Task.CompletedTask;
                }) && Active) C.Go("policies", chosen);
            return;
        }
        await Dialog(byPolicy ? "策略流量" : "域名流量 · " + rankWindow.Text, detail, "", "关闭");
    }
}
