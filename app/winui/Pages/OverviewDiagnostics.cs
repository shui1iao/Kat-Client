using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class OverviewPage
{
    static readonly string[] Kinds = ["unlock", "connectivity", "exit"];
    static readonly string[] Services = ["ChatGPT", "Gemini", "Google", "Netflix"];
    readonly JsonNode?[] cache = new JsonNode?[3];
    int kind, detecting = -1, generation;
    bool cacheLoaded, savingUrls;
    Grid results = null!;
    bool singleColumn;
    TextBlock actionLabel = null!;
    FontIcon refreshIcon = null!;
    Button start = null!, add = null!;
    TextBlock checkedAt = null!;
    ProgressRing spinning = null!;
    string[] shownUrls = [];
    string[] Urls => C.Desktop.Get("preferences").Strings("diagnostic_urls").ToArray();
    bool HasPreferences => C.Desktop.Get("preferences") is JsonObject;

    FrameworkElement DiagnosticCard()
    {
        var tabs = Segments("网络检测", ["解锁", "连通性", "出口 IP"], i => { kind = i; UpdateDiagnosticState(true); });
        checkedAt = Txt("尚未检测", 12.5, false, true);
        spinning = new ProgressRing { Width = 14, Height = 14, IsActive = false, Visibility = Visibility.Collapsed };
        refreshIcon = Icon("\uE72C", 12); actionLabel = Txt("检测", 12.5);
        add = Btn("添加网址", AddUrl); add.Content = Row(4, Icon("\uE710", 12), Txt("添加网址", 12.5));
        add.Background = Paint(0, 0); add.BorderThickness = new(0); add.Padding = new(5, 0, 5, 0);
        start = Btn("检测", Detect); start.Content = Row(5, refreshIcon, spinning, actionLabel);
        start.Padding = new(9, 0, 9, 0);
        start.MinHeight = add.MinHeight = start.MinWidth = add.MinWidth = 0;
        add.Height = start.Height = 26;
        var tools = Row(6, add, checkedAt, start);
        tools.HorizontalAlignment = HorizontalAlignment.Right;
        var header = Split(Row(12, Title("网络检测"), tabs), tools, 1, 0, 568);
        results = new Grid(); singleColumn = C.BodyWidth <= 720;
        var body = Scrolling(results); body.Margin = new(15, 0, 15, 10);
        UpdateDiagnosticState(true);
        return Tile(new Border { Child = header, Padding = new(0, 10, 0, 10) }, body);
    }
    void FitDiagnostics(double width)
    {
        if (singleColumn == (width <= 720)) return;
        singleColumn = width <= 720;
        UpdateDiagnosticState(true);
    }
    void UpdateDiagnosticState(bool redraw)
    {
        var urls = Urls;
        var reply = cache[kind];
        bool working = detecting >= 0;
        string action = kind == 2 ? "刷新" : "检测";
        add.Visibility = Show(kind == 1);
        add.IsEnabled = HasPreferences && urls.Length < 16 && !working && !savingUrls;
        start.IsEnabled = C.Running && C.Connected && !working && !savingUrls && (kind != 1 || HasPreferences);
        actionLabel.Text = detecting == kind ? "检测中" : action;
        AutomationProperties.SetName(start, kind switch { 0 => "检测服务解锁", 1 => "检测连通性", _ => "刷新出口 IP" });
        spinning.IsActive = working; spinning.Visibility = Show(working); refreshIcon.Visibility = Show(!working);
        checkedAt.Text = DateTimeOffset.TryParse(reply.Str("at"), out var at)
            ? "上次检测 " + at.ToOffset(TimeSpan.FromHours(8)).ToString("HH:mm", Invariant) : "尚未检测";
        ToolTipService.SetToolTip(start, !C.Running ? "请先启动内核" : kind == 1 && !HasPreferences ? "无法读取桌面偏好" : "手动" + action);
        if (!redraw && shownUrls.SequenceEqual(urls)) return;
        shownUrls = urls; results.Children.Clear(); results.RowDefinitions.Clear(); results.ColumnDefinitions.Clear();
        List<FrameworkElement> rows = [];
        var items = reply.Rows("items").ToArray();
        if (kind == 0)
        {
            // The current set also filters retired services out of historical snapshots.
            foreach (var service in Services)
                rows.Add(DiagnosticRow(service, items.FirstOrDefault(i => i.Str("name") == service)));
        }
        else if (kind == 1)
        {
            foreach (var item in items)
            {
                string name = item.Str("name"), url = item.Str("url");
                if (name == "YouTube" && url == "https://www.youtube.com/") continue;
                if (name == url && url.Length > 0) continue; // add current custom targets below, including untested ones
                rows.Add(DiagnosticRow(name, item));
            }
            foreach (var url in urls)
                rows.Add(DiagnosticRow(url, items.FirstOrDefault(i => i.Str("url") == url && i.Str("name") == url), url));
        }
        else foreach (var item in items) rows.Add(DiagnosticRow(Label(item.Str("name")), item));
        if (rows.Count == 0)
        {
            var note = EmptyLabel(); note.MinHeight = 42;
            note.Text = kind == 1 ? "点击右上角「检测」查看连通性" : reply == null ? "点击右上角「刷新」查看出口 IP" : "规则未使用策略组";
            results.Children.Add(note);
            return;
        }
        // Keep the controls above the scroll viewport, even with all 16 custom targets.
        int columns = singleColumn ? 1 : 2;
        int lines = (rows.Count + columns - 1) / columns;
        results.ColumnSpacing = singleColumn ? 0 : 34;
        for (int i = 0; i < columns; i++) results.ColumnDefinitions.Add(new());
        for (int i = 0; i < lines; i++) results.RowDefinitions.Add(new() { MinHeight = 36 });
        var stroke = Paint(Ink, 19);
        if (columns == 2 && rows.Count > 1)
        {
            var divider = new Border { Width = 1, Margin = new(0, 4, 0, 4), Background = stroke,
                HorizontalAlignment = HorizontalAlignment.Center, IsHitTestVisible = false };
            Grid.SetColumnSpan(divider, 2); Grid.SetRowSpan(divider, lines); results.Children.Add(divider);
        }
        for (int i = 0; i < rows.Count; i++)
        {
            var cell = new Border { Child = rows[i], BorderBrush = stroke,
                BorderThickness = new(0, 0, 0, i + columns < rows.Count ? 1 : 0) };
            Grid.SetColumn(cell, i % columns); Grid.SetRow(cell, i / columns); results.Children.Add(cell);
        }
    }
    async Task ReadDiagnosticCache()
    {
        int epoch = generation;
        for (int i = 0; i < Kinds.Length; i++)
        {
            if (left || !Active || detecting >= 0 || generation != epoch) return;
            JsonNode? reply;
            // run:false is a strictly local cache lookup in clientcore/diagnostics_network.go.
            try { reply = await C.Core("diagnostics.network", new { kind = Kinds[i], run = false }); }
            catch (Exception) { continue; }
            if (left || !Active || generation != epoch) return;
            bool changed = !JsonNode.DeepEquals(cache[i], reply);
            cache[i] = reply;
            if (changed && kind == i) UpdateDiagnosticState(true);
        }
        cacheLoaded = true;
    }
    async Task Detect()
    {
        if (detecting >= 0 || !C.Running || !C.Connected || savingUrls || kind == 1 && !HasPreferences) return;
        int selected = kind;
        string mode = Kinds[selected];
        generation++; detecting = selected;
        try
        {
            UpdateDiagnosticState(false);
            object args = selected == 1 ? new { kind = mode, run = true, urls = Urls } : new { kind = mode, run = true };
            var reply = await C.Core("diagnostics.network", args);
            if (!Active || left) return;
            cache[selected] = reply ?? throw new InvalidOperationException("检测未返回结果。");
        }
        finally
        {
            detecting = -1;
            if (Active && !left) UpdateDiagnosticState(kind == selected);
        }
    }
    static string Verdict(string result) => result switch
    {
        "unlocked" => "已解锁", "blocked" => "未解锁", "originals" => "仅自制", "unknown" => "无法判断",
        "challenge" => "访问验证", "failed" => "检测失败", "ok" => "可达", "" => "未检测", _ => result
    };
    static string Region(JsonNode? item)
    {
        string region = item.Str("region");
        return region.Length == 2 && region.All(c => c is >= 'A' and <= 'Z') ? region : "—";
    }
    FrameworkElement DiagnosticRow(string name, JsonObject? item, string? custom = null)
    {
        int mode = kind;
        string result = item.Str("result");
        bool failed = result == "failed";
        string chain = Chain(item);
        if (chain.Length == 0) chain = Label(item.Str("node"));
        string outcome = mode switch
        {
            1 when failed => item.Str("reason", "失败"),
            1 when item.Num("duration_ms") is double ms => $"{ms:0} ms",
            2 when failed => item.Str("reason", "检测失败"),
            2 => item.Str("ip", "—"), _ => Verdict(result)
        };
        uint color = result switch
        {
            "ok" or "unlocked" => Dark ? 0x3DDC84u : 0x15843Cu,
            "originals" => Dark ? 0xFFC53Du : 0xA86E00u,
            "" => Ink, _ => Dark ? 0xFF8080u : 0xDC3A3Au
        };
        var status = Txt(outcome, 13, false, result.Length == 0);
        status.FontWeight = new() { Weight = 500 };
        if (result.Length > 0 && (mode != 2 || failed)) status.Foreground = Paint(color);
        status.MaxWidth = mode == 2 ? 142 : 98;
        if (mode == 2 && !failed)
        {
            status.Text = outcome.Replace(":", ":\u200B");
            status.TextWrapping = TextWrapping.Wrap; status.TextTrimming = TextTrimming.None;
            status.TextAlignment = TextAlignment.Right;
        }
        var summary = Row(7);
        var region = Txt(Region(item), 13, false, true); region.MinWidth = 24; region.TextAlignment = TextAlignment.Right;
        if (mode == 0) summary.Children.Add(region);
        if (mode == 0 || failed)
            summary.Children.Add(new Border { Child = status, Background = Paint(color, result.Length == 0 ? (byte)18 : (byte)28),
                Padding = new(7, 2, 7, 2), CornerRadius = new(6), MinWidth = mode == 0 ? 66 : 0 });
        else summary.Children.Add(status);
        if (mode == 2) summary.Children.Add(region);
        string glyph = mode == 2 ? "\uE774" : mode == 1 ? "\uE968" : name switch
        {
            "Netflix" => "\uE714", "Google" => "\uE721", "Gemini" => "\uE945", _ => "\uE8F2"
        };
        string route = mode == 2 && item.Str("node").Length > 0 ? "→ " + Label(item.Str("node")) : chain;
        var icon = Icon(glyph, 16);
        if (mode == 0)
            icon.Foreground = Paint(name switch { "ChatGPT" => 0x10A37Fu, "Google" => 0x4285F4u, "Netflix" => 0xE50914u, _ => 0x4C8DFFu });
        var target = Txt(name, 13.5); target.FontWeight = new() { Weight = 500 };
        var via = Txt(route, 13, false, true);
        FrameworkElement names = mode == 2 || custom != null ? Col(0, target, via)
            : Pair(target, via, mode == 0 ? 0 : 1, 1, 8);
        if (mode == 0) target.Width = 72;
        var fields = Pair(icon, Pair(names, summary, gap: 6), 0, 1, 8);
        var button = Item(fields, () => DiagnosticDetail(name, chain, item, mode), 34);
        Tip(button, string.Join("\n", new[] { name, chain, outcome, item.Str("reason") }.Where(v => v.Length != 0)));
        if (custom == null) return button;
        var remove = IconBtn("\uE711", "移除网址 " + custom, () => RemoveUrl(custom));
        return Pair(button, remove, gap: 3);
    }
    async Task DiagnosticDetail(string name, string chain, JsonObject? item, int mode)
    {
        var body = Col(10);
        void Field(string label, string text)
        {
            if (text.Length == 0 || text == "—") return;
            var value = Txt(text); value.TextWrapping = TextWrapping.Wrap;
            value.TextTrimming = TextTrimming.None; value.IsTextSelectionEnabled = true;
            body.Children.Add(Pair(Txt(label, 13, false, true), value, 0, 1, 14));
        }
        Field("目标", name); Field("结果", Verdict(item.Str("result")));
        Field("原因", item.Str("reason")); Field("策略链", chain);
        Field("规则", item.Str("rule")); Field("出口 IP", item.Str("ip")); Field("地区", Region(item));
        if (item.Str("url") != name) Field("网址", item.Str("url"));
        Field("HTTP", item.Str("http_status"));
        if (item.Num("duration_ms") is double ms) Field("耗时", $"{ms:0} ms");
        if (item != null && DateTimeOffset.TryParse(cache[mode].Str("at"), out var time)) Field("检测时间", time.ToOffset(TimeSpan.FromHours(8)).ToString("yyyy-MM-dd HH:mm:ss", Invariant));
        await Dialog(mode switch { 0 => "服务解锁", 1 => "连通性检测", _ => "出口 IP" }, body, "", "关闭");
    }
    async Task AddUrl()
    {
        if (savingUrls || detecting >= 0 || !HasPreferences) return;
        var box = Input("https://example.com/");
        var body = Col(7, Txt("HTTPS 网址"), box, Note($"仅在手动检测时访问。已添加 {Urls.Length} / 16 个网址。"));
        await Dialog("添加连通性网址", body, "添加", "取消", async () =>
        {
            string raw = box.Text.Trim();
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || uri.Host.Length == 0
                || uri.UserInfo.Length != 0 || raw.Any(c => c is '#' or '@' or '\\' || char.IsControl(c) || char.IsWhiteSpace(c))
                || Encoding.UTF8.GetByteCount(raw) > 2048 || Encoding.UTF8.GetByteCount(uri.AbsoluteUri) > 2048)
                throw new InvalidOperationException("请填写不含账号、片段或空格的 HTTPS 网址，最长 2048 字节。");
            var urls = Urls;
            if (urls.Length >= 16) throw new InvalidOperationException("最多可添加 16 个网址。");
            // Use the same ASCII hostname as the DNS query and the HTTPS client.
            var normalized = new UriBuilder(uri) { Host = uri.IdnHost }.Uri.AbsoluteUri;
            if (Encoding.UTF8.GetByteCount(normalized) > 2048) throw new InvalidOperationException("网址最长 2048 字节。");
            if (urls.Contains(normalized, StringComparer.Ordinal)) throw new InvalidOperationException("网址已存在");
            await SaveUrls([.. urls, normalized]);
        });
    }
    async Task RemoveUrl(string url)
    {
        if (detecting >= 0 || savingUrls) { Toast("请等待当前操作结束。"); return; }
        if (!await Confirm("移除网址？", url, "移除") || !Active || left) return;
        await SaveUrls(Urls.Where(x => x != url).ToArray());
    }
    async Task SaveUrls(string[] urls)
    {
        if (!HasPreferences) throw new InvalidOperationException("无法读取桌面偏好。");
        savingUrls = true;
        try { UpdateDiagnosticState(false); await C.Preferences(new { diagnostic_urls = urls }); }
        finally
        {
            savingUrls = false;
            if (Active && !left) UpdateDiagnosticState(true);
        }
    }
}
