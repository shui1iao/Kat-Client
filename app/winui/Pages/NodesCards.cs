using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class NodesPage
{
    private (long Revision, long Version, long Day, int Columns) cardStamp = (-1, -1, -1, 0);
    private sealed record SubscriptionSlot(JsonObject? Value, bool Legacy);
    private ProxyVirtual<SubscriptionSlot[]> cards = null!;
    private FrameworkElement quick = null!;
    private int cardColumns;
    private PasswordBox urlBox = null!;
    private Button importButton = null!, options = null!, updateAll = null!;
    private TextBlock quickStatus = null!;
    private void BuildSubscriptions()
    {
        static int ColumnsFor(double w) => Math.Max(1, (int)((w + 13) / 303));
        quick = QuickImport();
        cardColumns = ColumnsFor(Width);
        cards = new ProxyVirtual<SubscriptionSlot[]>(CardRow, 13);
        cards.View.SizeChanged += (_, e) =>
        {
            int next = ColumnsFor(e.NewSize.Width);
            if (!Active || e.NewSize.Width <= 0 || cardColumns == next) return;
            cardColumns = next; RenderSubscriptions();
        };
    }
    private ProxyRow CardRow(SubscriptionSlot[] row, int _)
    {
        var grid = new Grid { ColumnSpacing = 13, MinHeight = 144, Padding = new Thickness(0, 0, 8, 0) };
        var writes = new List<Button>(); var reads = new List<Button>();
        for (int i = 0; i < cardColumns; i++) grid.ColumnDefinitions.Add(new ColumnDefinition());
        for (int i = 0; i < row.Length; i++)
        {
            var slot = row[i];
            var entry = slot.Value == null ? quick : slot.Legacy ? LegacyCard(slot.Value, writes) : SubscriptionCard(slot.Value, writes, reads);
            if (entry == quick && entry.Parent is Grid old) old.Children.Remove(entry);
            Grid.SetColumn(entry, i); grid.Children.Add(entry);
        }
        return new ProxyRow(grid, () =>
        {
            bool editable = Writable(C) && !session.Busy;
            foreach (var b in writes) b.IsEnabled = editable;
            foreach (var b in reads) b.IsEnabled = C.Connected;
        }, () => grid.Children.Clear());
    }

    private static string Interval(long seconds) => seconds switch
    {
        <= 0 => "—", _ when seconds % 86400 == 0 => $"每 {seconds / 86400} 天",
        _ when seconds % 3600 == 0 => $"每 {seconds / 3600} 小时", _ => $"每 {seconds / 60d:0.##} 分钟"
    };
    private static string Stamp(long seconds, bool date = false) => seconds is > 0 and <= 253402300799
        ? DateTimeOffset.FromUnixTimeSeconds(seconds).ToLocalTime().ToString(date ? "yyyy-MM-dd" : "MM-dd HH:mm") : "—";
    private static long Count(JsonNode? sub, string key) => sub.Get("counts").Int(key, (sub.Get("snapshot").Get(key) as JsonArray)?.Count ?? 0);
    private static string Summary(JsonNode? sub) => $"{Count(sub,"outbounds")} 个节点 · {Count(sub,"groups")} 组 · {Count(sub,"rules")} 规则";

    private FrameworkElement QuickImport()
    {
        urlBox = new PasswordBox { PlaceholderText = "粘贴订阅链接", HorizontalAlignment = HorizontalAlignment.Stretch };
        StyleKit.Accessible(urlBox, "粘贴订阅链接");
        var url = Secret(urlBox, true);
        importButton = Btn("导入", () => Exclusive(Quick), true);
        urlBox.PasswordChanged += (_, _) => importButton.IsEnabled = Writable(C) && !session.Busy && !string.IsNullOrWhiteSpace(urlBox.Password);
        urlBox.KeyDown += (_, e) =>
        {
            if (e.Key != Windows.System.VirtualKey.Enter || !importButton.IsEnabled) return;
            e.Handled = true; _ = Run(() => Exclusive(Quick));
        };
        options = Btn("本地文件 / 更多选项", () => Exclusive(async () =>
        {
            if (session.Reviews.ContainsKey(NewKey)) await Review(NewKey);
            else await Import(null, urlBox.Password);
        }));
        updateAll = Btn("全部更新", () => Exclusive(UpdateAll), false, "\uE72C");
        quickStatus = Note("支持完整 Clash YAML");
        var header = Pair(Row(8, Icon("\uE710"), Txt("添加订阅", 14, true)), updateAll);
        options.FontSize = 13; options.Padding = new Thickness(6, 3, 6, 3);
        quickStatus.FontSize = 12;
        var tail = Pair(quickStatus, options, gap: 5);
        return Card(Col(10, header, Pair(url, importButton, gap: 6), tail), 13);
    }
    private async Task Quick()
    {
        var url = urlBox.Password.Trim();
        ValidateUrl(url);
        var request = new Request(NewKey, PreviewMethod, new { url, interval = 3600, auto_update = true, full_only = true, download_mode = "auto" });
        try
        {
            if (!await Process(C, session, request)) await Review(NewKey);
            else if (Active) { urlBox.Password = ""; Toast("订阅已导入"); }
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("下载") || ex.Message.Contains("网络") || ex.Message.Contains("连接") || ex.Message.Contains("超时"))
        { throw new InvalidOperationException(ex.Message + "；可在“更多选项”里更改下载方式", ex); }
    }

    private void RenderSubscriptions()
    {
        bool editable = Writable(C) && !session.Busy;
        urlBox.IsEnabled = !session.Busy;
        importButton.IsEnabled = editable && !string.IsNullOrWhiteSpace(urlBox.Password);
        updateAll.IsEnabled = editable && Subs.Any(x => x.Str("url") != "");
        options.IsEnabled = editable;
        updateAll.Visibility = Shown(Subs.Count() >= 2);
        quickStatus.Text = session.Busy ? "正在处理订阅…" : session.Reviews.ContainsKey(NewKey) ? "有待确认的导入，请打开更多选项" : "支持完整 Clash YAML";
        var stamp = (C.Revision, session.Version, Now / 86400, cardColumns);
        if (stamp != cardStamp)
        {
            cardStamp = stamp;
            var entries = Subs.Select(x => new SubscriptionSlot(x, false))
                .Concat(Kernel.Rows("providers").Select(x => new SubscriptionSlot(x, true)))
                .Append(new SubscriptionSlot(null, false));
            cards.Set(entries.Chunk(cardColumns).ToArray());
        }
        else cards.Refresh();
    }

    private FrameworkElement LegacyCard(JsonObject provider, List<Button> writes)
    {
        Button Mutate(Button b) { writes.Add(b); return b; }
        var name = provider.Str("name");
        var key = LegacyKey(name);
        var retry = Mutate(Btn(session.Reviews.ContainsKey(key) ? "确认转换" : "重试转换", () => Exclusive(async () =>
        {
            session.Migrated.Add(name);
            if (session.Reviews.ContainsKey(key) || !await Process(C, session, Migration(name), true)) await Review(key);
        })));
        var remove = Mutate(IconBtn("\uE74D", "删除待转换订阅", () => Exclusive(() => DeleteEntity(name, true))));
        return Card(Col(9, Pair(Txt(name, 14, true), Txt("待转换", 13, false, true)),
            Note("旧节点订阅 · " + session.Errors.GetValueOrDefault(key, session.Reviews.ContainsKey(key) ? "转换需要确认" : "等待转换")), Row(8, retry, remove)), 14);
    }

    private FrameworkElement SubscriptionCard(JsonObject sub, List<Button> writes, List<Button> readers)
    {
        Button Mutate(Button b) { writes.Add(b); return b; }
        string id = sub.Str("id"), name = sub.Str("name");
        var revision = C.Revision;
        bool active = sub.Flag("active", true);
        bool pending = session.Reviews.ContainsKey(id);
        var state = session.Status.Get(id);
        var issue = session.Errors.GetValueOrDefault(id);
        if (issue == null && state != null && !state.Flag("success") && !pending) issue = Failure(state);
        var invalid = sub.Get("overlay").Strings("invalid").ToArray();
        var title = Txt(name, 14, true); ToolTipService.SetToolTip(title, name);
        FrameworkElement activation = active ? Txt("使用中", 13, true) : Mutate(Btn("启用", () => Exclusive(async () =>
        {
            if (await Confirm("启用订阅？", $"将切换到「{name}」并停用当前订阅，保留本地修改。", "启用")) await Select(id, new { id }, revision);
        })));
        var read = IconBtn("\uE8A5", "查看订阅文件", () => View(sub));
        readers.Add(read);
        var refresh = Mutate(IconBtn("\uE72C", "更新订阅", () => Exclusive(() => Update(sub))));
        var edit = Mutate(IconBtn("\uE70F", "编辑订阅", () => Exclusive(() => Import(sub))));
        var remove = Mutate(IconBtn("\uE74D", "删除订阅", () => Exclusive(async () =>
        {
            if (!await Confirm("删除订阅「" + name + "」？", active ? "此订阅正在使用。确认后将变为“无订阅”，仅保留手动节点、自建策略组与规则。" : "此订阅的远端快照与本地覆盖将一并移除。", "删除")) return;
            await Select(id, new { id, delete_id = id }, revision);
        })));
        var actions = Row(2, read, refresh, edit, remove);
        foreach (var button in actions.Children.OfType<Button>()) ProxyVirtual.Small(button);
        var heading = Pair(title, activation);
        var details = Col(5);
        var interval = sub.Str("url") == "" ? "本地导入快照" : !sub.Flag("auto_update", true) ? "手动同步" : (sub.Flag("follow_interval") ? "跟随订阅 · " : "") + Interval(sub.Int("interval"));
        if (sub.Get("userinfo") is JsonObject usage)
        {
            var used = usage.Num("upload").GetValueOrDefault() + usage.Num("download").GetValueOrDefault();
            var total = usage.Num("total");
            if (total is > 0)
            {
                var percent = used / total.Value * 100;
                var bar = new ProgressBar { Value = Math.Clamp(percent, 0, 100), Maximum = 100, Minimum = 0 };
                StyleKit.Accessible(bar, "订阅流量用量");
                if (percent >= 70 && Application.Current.Resources.TryGetValue(percent > 90 ? "SystemFillColorCriticalBrush" : "SystemFillColorCautionBrush", out var c) && c is Brush b) bar.Foreground = b;
                details.Children.Add(bar);
            }
            var expire = usage.Int("expire");
            string expires = expire <= 0 ? "" : expire <= Now ? "已过期" : $"剩 {Math.Ceiling((expire-Now)/86400d)} 天";
            var expiry = Txt(expires, 12, true);
            if (expire > 0)
            {
                ToolTipService.SetToolTip(expiry, "到期 " + Stamp(expire, true));
                if (expire - Now <= 7 * 86400 && Application.Current.Resources.TryGetValue(expire <= Now ? "SystemFillColorCriticalBrush" : "SystemFillColorCautionBrush", out var color) && color is Brush brush) expiry.Foreground = brush;
            }
            details.Children.Add(Pair(Txt("已用 " + Display.Bytes(used) + (total > 0 ? " / " + Display.Bytes(total) : ""), 13), expiry));
        }
        if (sub.Get("userinfo") == null)
        {
            var schedule = Txt($"{interval} · {Route(sub.Str("last_route"))}", 12, false, true);
            ToolTipService.SetToolTip(schedule, schedule.Text);
            details.Children.Add(schedule);
        }
        var info = Txt($"更新于 {Stamp(sub.Int("updated"))}", 12, false, true);
        var hint = $"{info.Text} · {interval} · {Route(sub.Str("last_route"))}";
        if (sub.Flag("auto_update",true) && sub.Str("url") != "") hint += pending ? " · 等待确认" : " · 下次更新 " + Stamp(Due(sub, session));
        ToolTipService.SetToolTip(info, hint);
        if (pending) details.Children.Add(Mutate(Btn("需确认变化", () => Exclusive(() => Review(id)), true)));
        if (!string.IsNullOrEmpty(issue))
        {
            var failure = Btn("更新失败", async () => { await Dialog("订阅更新失败 · " + name, Note(issue), "", "关闭"); });
            details.Children.Add(Pair(Txt(issue.Split('\n')[0], 12, false, true), failure));
        }
        if (invalid.Length > 0) details.Children.Add(Mutate(Btn($"{invalid.Length} 条覆盖失效", () => Exclusive(async () =>
        {
            var list = new ListView { ItemsSource = invalid, MaxHeight = 250, SelectionMode = ListViewSelectionMode.Single };
            var note = Note("远端对象或引用已移除；这些修改已跳过，不影响订阅更新。选择一项后可永久删除该修改。");
            await Dialog("失效的本地修改", Col(10, note, list), "删除所选", "取消", async () =>
            {
                if (list.SelectedItem is not string entry) throw new InvalidOperationException("请先选择一项");
                await Select(id, new { id, remove_invalid = entry, edit_only = true }, revision);
            });
        }))));
        var counts = Pair(Row(4, Txt($"{Count(sub,"outbounds"):N0}", 19, true), Txt("个节点", 13, false, true)),
            Txt($"{Count(sub,"groups"):N0} 组 · {Count(sub,"rules"):N0} 规则", 13, false, true));
        details.Visibility = Shown(details.Children.Count != 0);
        return Card(Col(7, heading, counts, details, Pair(info, actions, gap: 4)), 13);
    }

    private async Task View(JsonObject sub)
    {
        var revision = C.Revision;
        var content = await C.Core("subscription.read", new { id = sub.Str("id") }) as JsonObject ?? throw new InvalidOperationException("无法读取订阅文件");
        if (!Active) return;
        if (C.Revision != revision || content.Str("id") != sub.Str("id")) throw new InvalidOperationException("订阅已变化，请重新打开");
        bool raw = content.Flag("has_raw");
        string text = content.Str(raw ? "raw" : "snapshot_yaml");
        var partial = content.Flag(raw ? "raw_truncated" : "snapshot_truncated");
        string banner = raw ? "原始订阅文件（只读）。当前生效的配置请在「配置」页查看。" : "旧版本未留存原始文件，当前展示已保存的解析快照；下次更新成功后将原样保留原始文件。";
        if (partial) banner += $" 文件较大，仅预览前 {Display.Bytes(Encoding.UTF8.GetByteCount(text))}" + (raw ? " / 共 " + Display.Bytes(content.Num("raw_bytes")) : "") + "。";
        string meta = (content.Flag("active") ? "使用中" : "未启用") + " · " + Summary(content) + " · 更新于 " + Stamp(content.Int("updated"));
        var copy = Btn(partial ? "复制预览" : "复制全文", () => { Copy(text); return Done(); });
        copy.IsEnabled = text.Length > 0;
        var body = Col(10, Pair(Note(meta), copy), Note(banner));
        if (text.Length == 0) body.Children.Add(Note("暂无可显示的订阅内容"));
        else body.Children.Add(Lines(text.Split('\n'), "搜索节点、域名、端口或规则…", 360));
        await Dialog("订阅文件 · " + sub.Str("name"), body, "", "关闭");
    }

    // String items only: virtualization remains active even for a multi-megabyte file.
    private FrameworkElement Lines(string[] lines, string hint, double height)
    {
        var query = Input(hint);
        var status = Txt($"{lines.Length} 行", 12, false, true);
        var indexedLines = lines.Select((line, i) => $"{i + 1}    {line.TrimEnd('\r')}").ToArray();
        var list = new ListView { ItemsSource = indexedLines, Height = height, SelectionMode = ListViewSelectionMode.Single, FontFamily = new FontFamily("Consolas") };
        ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Auto);
        ScrollViewer.SetHorizontalScrollMode(list, ScrollMode.Enabled);
        var matches = new List<int>();
        int match = 0;
        void Step(int delta)
        {
            if (matches.Count == 0)
            {
                status.Text = query.Text.Trim() == "" ? $"{lines.Length} 行" : "0 匹配";
                list.SelectedIndex = -1;
                return;
            }
            match = (match + delta + matches.Count) % matches.Count;
            int index = matches[match];
            status.Text = $"{match + 1}/{matches.Count} · 第 {index+1} 行";
            list.SelectedIndex = index;
            list.ScrollIntoView(indexedLines[index], ScrollIntoViewAlignment.Leading);
        }
        query.TextChanged += (_, _) =>
        {
            string q = query.Text.Trim();
            matches.Clear(); match = 0;
            if (q != "") for (int i = 0; i < lines.Length; i++) if (lines[i].Contains(q, StringComparison.OrdinalIgnoreCase)) matches.Add(i);
            Step(0);
        };
        query.KeyDown += (_, e) =>
        {
            if (e.Key != Windows.System.VirtualKey.Enter || matches.Count == 0) return;
            e.Handled = true;
            Step(1);
        };
        var back = IconBtn("\uE70E", "上一处", () => { Step(-1); return Done(); });
        var forward = IconBtn("\uE70D", "下一处", () => { Step(1); return Done(); });
        var copy = IconBtn("\uE8C8", "复制所选行", () => { if (list.SelectedIndex >= 0) Copy(lines[list.SelectedIndex]); return Done(); });
        return Col(4, query, Pair(status, Row(4, back, forward, copy)), list);
    }
}
