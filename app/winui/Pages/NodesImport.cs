using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class NodesPage
{
    private static void ValidateUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var url) || url.Scheme != "https" || string.IsNullOrEmpty(url.Host) ||
            url.UserInfo != "" || url.Fragment != "" || value.Any(char.IsControl))
            throw new InvalidOperationException("请输入不含账号密码或片段的 HTTPS 订阅链接");
    }

    private async Task Import(JsonObject? old, string initial = "")
    {
        var revision = C.Revision;
        var key = old.Str("id", NewKey);
        bool isLocal = old != null ? old.Str("url") == "" : initial.Trim() != "" && !initial.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        var mode = Pick("订阅来源", new[] { "订阅链接", "本地文件 / 原文" }, isLocal ? 1 : 0);
        var secret = new PasswordBox { Password = isLocal ? "" : old.Str("url", initial), PlaceholderText = "https://…" };
        StyleKit.Accessible(secret, "订阅链接");
        var remote = Field("订阅链接", Secret(secret, old.Str("url") == ""));
        var originalText = isLocal ? initial : "";
        var text = Input("粘贴完整 Clash YAML", originalText, true);
        // WinUI's multiline edit buffer uses CR. Preserve file bytes when the
        // user did not change the content, otherwise send ordinary YAML lines.
        string LocalText() => text.Text.ReplaceLineEndings("\n") == originalText.ReplaceLineEndings("\n")
            ? originalText : text.Text.ReplaceLineEndings("\n");
        text.Height = 150;
        var loadError = Note(""); loadError.Visibility = Visibility.Collapsed;
        bool picking = false;
        var open = Btn("选择文件…", async () =>
        {
            picking = true;
            try
            {
                loadError.Visibility = Visibility.Collapsed;
                var file = await C.Host("document_import");
                if (file != null && Active && text.IsLoaded)
                {
                    originalText = file.Str("text");
                    text.Text = originalText;
                    if (LocalText() != originalText)
                    {
                        text.Text = "";
                        throw new InvalidOperationException("原文未完整载入，请检查文件大小和编码");
                    }
                }
            }
            catch (Exception ex) { if (Active && loadError.IsLoaded) { loadError.Text = ex.Message; loadError.Visibility = Visibility.Visible; } }
            finally { picking = false; }
        });
        var local = Col(6, Pair(Txt("配置内容", 13, true), open), text, loadError);
        if (old.Str("url") != "") local.Children.Add(Note("本地内容将替换快照，保留原订阅链接并关闭自动更新。"));
        var name = Input("留空自动识别", old.Str("name"));
        string initialQuick = urlBox.Password;
        long previousInterval = old.Int("interval", 86400);
        var presets = new List<long> { -1, 0, 86400, 259200, 604800, 2592000 };
        if (previousInterval > 0 && !presets.Contains(previousInterval)) presets.Add(previousInterval);
        long option = !old.Flag("auto_update", true) ? 0 : old.Flag("follow_interval") ? -1 : previousInterval;
        var interval = Pick("自动更新", presets.Select(v => v == -1 ? "跟随订阅" : v == 0 ? "关闭" : Interval(v)), presets.IndexOf(option));
        var autoField = Field("自动更新", interval);
        string[] downloads = ["auto", "direct", "proxy"];
        var routeHelp = Note("");
        var route = Pick("下载方式", new[] { "自动（推荐）", "仅直连", "仅代理" }, Math.Max(0, Array.IndexOf(downloads, old.Str("download_mode", "auto"))));
        void ExplainRoute()
        {
            routeHelp.Text = route.SelectedIndex switch
            {
                1 => "只使用受控直连，不切换至代理路线。",
                2 => "仅使用 Kat 内核或受支持的第三方系统代理；不支持 PAC 或认证代理。",
                _ => "按上次成功路线、直连、Kat 内核、第三方系统代理自动尝试；总预算 60 秒。"
            };
        }
        ExplainRoute(); route.SelectionChanged += (_, _) => ExplainRoute();
        var onlySettings = new CheckBox { Content = "仅保存设置（不下载、不更新快照）", IsChecked = false };
        var previewFirst = new CheckBox { Content = "即使无需确认也预览变化", IsChecked = false };
        onlySettings.Click += (_, _) => previewFirst.IsEnabled = onlySettings.IsChecked != true;
        void Arrange()
        {
            isLocal = mode.SelectedIndex == 1;
            remote.Visibility = autoField.Visibility = Shown(!isLocal);
            local.Visibility = Shown(isLocal);
            previewFirst.IsEnabled = isLocal || onlySettings.IsChecked != true;
            onlySettings.Visibility = Shown(old != null && !isLocal);
        }
        mode.SelectionChanged += (_, _) => Arrange(); Arrange();
        var body = Col(11, mode, remote, local, Field("名称", name), autoField, Field("下载方式", route), routeHelp, onlySettings, previewFirst,
            Note("失败不会改动现有配置。" + (old.Str("last_route") == "" ? "" : " 最后成功路线：" + Route(old.Str("last_route")))));
        if (session.Reviews.ContainsKey(key)) body.Children.Add(Note("已有待确认的预览；继续后将替换这份预览。"));
        bool review = false;
        if (!await Dialog(old == null ? "导入订阅" : "编辑订阅", body, old == null ? "导入" : "保存", "取消", async () =>
        {
            Check(C, revision);
            if (picking) throw new InvalidOperationException("正在选择文件");
            var url = secret.Password.Trim();
            if (isLocal && string.IsNullOrWhiteSpace(text.Text)) throw new InvalidOperationException("请选择文件或粘贴完整 Clash 配置");
            if (!isLocal) ValidateUrl(url);
            if (Encoding.UTF8.GetByteCount(name.Text) > 128 || name.Text.IndexOfAny(['\r','\n','\0']) >= 0) throw new InvalidOperationException("名称须在 128 字节以内且不能换行");
            long selected = presets[interval.SelectedIndex];
            long seconds = selected <= 0 ? previousInterval : selected;
            if (seconds is < 60 or > 2592000) throw new InvalidOperationException("自动更新间隔须为 1 分钟至 30 天");
            var args = new JsonObject
            {
                ["interval"] = seconds, ["auto_update"] = !isLocal && selected != 0, ["follow_interval"] = selected == -1,
                ["download_mode"] = downloads[route.SelectedIndex], [isLocal ? "text" : "url"] = isLocal ? LocalText() : url
            };
            if (old != null) args["id"] = key;
            if (name.Text.Trim() != "") args["name"] = name.Text.Trim();
            if (!isLocal && old != null && onlySettings.IsChecked == true)
            {
                args["edit_only"] = true;
                if (!args.ContainsKey("name")) args["name"] = old.Str("name");
                await Select(key, args, revision);
                return;
            }
            args["full_only"] = true;
            review = !await Process(C, session, new Request(key, PreviewMethod, args), previewFirst.IsChecked == true, expected: revision);
        })) return;
        if (review) await Review(key);
        else if (Active)
        {
            if (old == null && urlBox.Password == initialQuick) urlBox.Password = "";
            Toast(old == null ? "订阅已导入" : onlySettings.IsChecked == true && !isLocal ? "订阅设置已保存" : "订阅已更新");
        }
    }

    private async Task Review(string key)
    {
        while (session.Reviews.TryGetValue(key, out var candidate))
        {
            if (!Active)
            {
                if (key == NewKey) await Discard(C, session, key);
                return;
            }
            string verb = key == NewKey ? "导入" : candidate.Request.Method == MigrateMethod ? "转换" : "更新";
            bool accepted = false;
            try
            {
                bool stale = C.Revision != candidate.Revision;
                var body = PreviewBody(candidate.Preview);
                if (stale) body.Children.Insert(0, Note("当前配置已变化，本次预览不能直接应用。重新预览后需再次确认。"));
                accepted = await Dialog("订阅变化需要确认", body, stale ? "重新预览" : "确认变化并" + verb, "取消");
            }
            finally
            {
                if (!accepted) await Discard(C, session, key);
            }
            if (!accepted) return;
            if (await Process(C, session, candidate.Request, approved: candidate))
            {
                if (Active)
                {
                    if (key == NewKey) urlBox.Password = "";
                    Toast("订阅已" + verb);
                }
                return;
            }
        }
    }

    private static string Describe(JsonNode? node) => node switch
    {
        JsonArray arr => string.Join(", ", arr.Select(Describe)),
        JsonObject obj => string.Join(" · ", obj.Select(x => x.Key + ": " + Describe(x.Value))),
        _ => node.TextValue("—")
    };
    private StackPanel PreviewBody(JsonObject p)
    {
        var counts = p.Get("counts");
        var items = p.Get("items");
        var old = Subs.FirstOrDefault(x => x.Str("id") == p.Str("id"));
        var snapshot = old.Get("snapshot");
        var differences = new List<string>();
        foreach (var (key, label) in new[] { ("nodes", "节点"), ("groups", "策略组"), ("rules", "规则"), ("rule_sets", "规则集") })
        {
            string oldKey = key == "nodes" ? "outbounds" : key;
            var before = Count(old, oldKey);
            var after = counts.Int(key);
            differences.Add($"{label}  {before} → {after}（{after-before:+0;-0;0}）");
        }
        string oldFinal = snapshot.Str("final", "—"), newFinal = items.Str("final");
        differences.Add($"MATCH  {oldFinal} → {(newFinal == "" ? "—" : newFinal)}");
        var changes = p.Strings("changes").ToArray();
        var body = Col(10, Txt(old == null ? "导入完整配置" : "更新 · " + old.Str("name"), 16, true), Card(Note(string.Join("\n", differences)), 12));
        if (changes.Length <= 8) body.Children.Add(Note(string.Join("\n", changes)));
        else body.Children.Add(Lines(changes, "搜索本次变化…", 158));
        var categories = Pick("预览内容", new[] { "节点", "策略组与成员", "规则", "规则集" }, 0);
        var details = Col(4);
        void DisplayItems()
        {
            details.Children.Clear();
            int index = categories.SelectedIndex;
            IEnumerable<string> data;
            if (index is 0 or 1)
            {
                string oldKey = index == 0 ? "outbounds" : "groups";
                string newKey = index == 0 ? "nodes" : "groups";
                var known = snapshot.Rows(oldKey).Select(x => x.Str("name")).ToHashSet();
                bool complete = Count(old, oldKey) == known.Count;
                var lines = new List<string>();
                foreach (var item in items.Rows(newKey))
                {
                    var name = item.Str("name");
                    var prefix = known.Remove(name) || !complete ? "" : "＋ ";
                    string tail = index == 0 ? "" : "   →  " + string.Join("、", item.Strings("members"));
                    lines.Add(prefix + name + "   ·   " + Protocol(item.Str("type")) + tail);
                }
                if (complete) lines.AddRange(known.Select(x => "− " + x));
                data = lines;
            }
            else if (index == 2) data = items.Rows("rules").Select((rule,i) => $"{i+1}. {Describe(rule)}");
            else data = items.Strings("rule_sets");
            var rows = data.ToArray();
            details.Children.Add(rows.Length == 0 ? Note("无条目") : Lines(rows, "搜索预览条目…", 178));
        }
        categories.SelectionChanged += (_, _) => DisplayItems();
        DisplayItems();
        body.Children.Add(categories); body.Children.Add(details);
        return body;
    }
}
