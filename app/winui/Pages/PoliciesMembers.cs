using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class PoliciesPage
{
    sealed partial class Editor
    {
        int previewVersion;
        sealed record MemberLine(string Name, bool Absent, bool Manual, bool First, bool Last, string Fixed, string Selected);
        string query = "";
        TextBlock totals = null!, feedback = null!;
        StackPanel sourceArea = null!;
        ProxyVirtual<MemberLine> members = null!;
        ProxyVirtual<string> choices = null!;
        TextBlock noMembers = null!, noChoices = null!;
        HashSet<string> checkedNames = new();
        TextBox exclude = null!;
        List<string> preview = [], runtimeMembers = [], runtimeNodes = [];
        List<string> Written => g.Strings("members").ToList();
        List<string> RuntimeMembers() => previous == null ? [] : p.groups.GetValueOrDefault(previous).Rows("members").Select(Name).ToList();
        void Tick()
        {
            if (!Live || saving || raw != null || restore) return;
            if (rev != p.C.Revision) { Error("配置已变化，请关闭后重新打开以避免覆盖配置"); return; }
            if (!runtimeNodes.SequenceEqual(p.nodes.Keys))
            {
                runtimeNodes = p.nodes.Keys.ToList(); Candidates(); Schedule();
            }
            var current = RuntimeMembers();
            if (runtimeMembers.SequenceEqual(current)) return;
            runtimeMembers = current;
            if (LegacyRuntime()) RenderMembers();
        }
        bool LegacyRuntime() => g.Str("include_group") == "" && g.Str("filter") == "" && Dynamic(g) && Legacy.All(k => JsonNode.DeepEquals(g[k], original[k]));
        List<string> DynamicNames() => (LegacyRuntime() ? runtimeMembers : preview).Except(Written).ToList();
        IEnumerable<string> WeightNames() => (g["priority"] as JsonObject)?.Select(kv => kv.Key).Union(weights.Keys) ?? weights.Keys;

        async Task<List<string>> Preview(JsonObject source)
        {
            string from = source.Str("include_group"), filter = source.Str("filter");
            var args = new JsonObject { ["filter"] = filter, ["exclude_filter"] = filter == "" && from == "" ? "" : source.Str("exclude_filter") };
            if (from != "")
            {
                args["include_group"] = from;
                if (previous != null) args["group_name"] = previous;
            }
            var r = await p.C.Core("group.filter_preview", args);
            Check(r is JsonObject, "无法获取正则预览");
            var error = r.Str("error");
            if (error == "") return r.Strings("names").Distinct().ToList();
            if (error == BadSource) throw new InvalidOperationException(error);
            string field = "包含（正则）";
            if (args.Str("exclude_filter") != "")
            {
                args["exclude_filter"] = "";
                var first = await p.C.Core("group.filter_preview", args);
                Check(first.Str("error") != BadSource, BadSource);
                if (first.Str("error") == "") field = "排除（正则）";
            }
            throw new InvalidOperationException(field + "：" + error);
        }
        void Schedule()
        {
            int version = ++previewVersion;
            exclude.IsEnabled = g.Str("include_group") != "" || g.Str("filter") != "";
            feedback.Foreground = p.Color(0);
            if (!exclude.IsEnabled)
            {
                feedback.Text = ""; feedback.Visibility = Visibility.Collapsed;
                preview.Clear(); RenderMembers(); return;
            }
            feedback.Text = "更新匹配结果…"; feedback.Visibility = Visibility.Visible;
            _ = p.Run(async () =>
            {
                await Task.Delay(210);
                if (!Live || version != previewVersion || rev != p.C.Revision) return;
                try
                {
                    var next = await Preview(g);
                    if (!Live || version != previewVersion) return;
                    preview = next; feedback.Text = ""; feedback.Visibility = Visibility.Collapsed;
                }
                catch (Exception e)
                {
                    if (!Live || version != previewVersion) return;
                    preview.Clear(); feedback.Text = e.Message; feedback.Foreground = p.Color(3);
                }
                RenderMembers();
            });
        }
        void RefreshSources()
        {
            var from = g.Str("include_group");
            var names = p.config.Keys.Where(n => n != previous && n != Name(g)).ToList();
            if (from != "" && !names.Contains(from)) names.Add(from);
            var source = p.Pick("来源策略组", names.Select(n => p.Label(n) == n ? n : p.Label(n) + " · " + n).Prepend("不指定（保留原有来源）"), names.IndexOf(from) + 1, i =>
            {
                var selected = i == 0 ? "" : names[i - 1];
                if (selected == g.Str("include_group")) return;
                Set(g, "include_group", selected);
                if (selected != "") foreach (string k in Legacy) g.Remove(k);
                sourceChanged = true; Error(); Schedule();
            });
            source.IsEnabled = Type != "relay"; sourceArea.Children.Clear(); sourceArea.Children.Add(Field("来源策略组", source));
        }
        void BuildMembers()
        {
            runtimeNodes = p.nodes.Keys.ToList(); runtimeMembers = RuntimeMembers();
            preview = g.Str("include_group") != "" || g.Str("filter") != "" ? runtimeMembers.Except(original.Strings("members")).ToList() : [];
            sourceArea = p.Col(0); RefreshSources();
            var include = Text("filter", "例如 (?i)港|HK|Hong Kong", changed: Schedule);
            exclude = Text("exclude_filter", "例如 (?i)过期|剩余|官网", changed: Schedule);
            totals = p.Txt("", 13, true); feedback = p.Note("");
            noMembers = p.Note("尚无成员，请选择来源或添加手动成员");
            noChoices = p.Note("没有匹配的成员");
            members = new ProxyVirtual<MemberLine>(MemberRow, 6);
            members.View.MaxHeight = 284;
            choices = new ProxyVirtual<string>((n, index) =>
            {
                var title = p.Label(n) == n ? n : p.Label(n) + " · " + n;
                var cb = new CheckBox { Content = p.Txt(title), HorizontalAlignment = HorizontalAlignment.Stretch, MinWidth = 0 };
                Tip(cb, title); AutomationProperties.SetName(cb, title);
                cb.Click += (_, _) => _ = p.Run(() => Do(() => Flip(n)));
                return new ProxyRow(cb, () => cb.IsChecked = checkedNames.Contains(n));
            }, 2);
            choices.View.MaxHeight = 252;
            var search = p.Input("搜索可用成员", query);
            search.TextChanged += (_, _) => { query = search.Text.Trim(); Candidates(true); };
            var add = More("添加手动成员", p.Col(6, search, noChoices, choices.View), previous == null && Written.Count == 0);
            var body = p.Col(9, sourceArea, p.Split(Field("包含（正则）", include), Field("排除（正则）", exclude), 1, 1, 370),
                totals, feedback, noMembers, members.View, add);
            Button? reset = null;
            if (Weighted(Type)) reset = p.Btn("权重设为 1", () => Do(() =>
            {
                var priority = new JsonObject();
                foreach (string n in WeightNames().Concat(Written).Concat(DynamicNames()).Distinct()) priority[n] = 1;
                g["priority"] = priority; weights.Clear(); Error(); RenderMembers(true);
            }));
            form.Children.Add(p.Section("成员与权重", body, reset));
            Candidates(); RenderMembers(); Schedule();
        }
        void Candidates(bool top = false)
        {
            var names = new[] { "direct", "reject" }.Concat(p.outbounds.Keys).Concat(p.config.Keys).Concat(runtimeNodes).Distinct()
                .Where(n => n != Name(g) && n != previous && (p.Label(n).Contains(query, StringComparison.OrdinalIgnoreCase) || n.Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();
            noChoices.Visibility = Vis(names.Count == 0);
            checkedNames = Written.ToHashSet();
            choices.Set(names, top: top);
        }
        void SetMembers(List<string> names)
        {
            var array = new JsonArray(); foreach (string n in names) array.Add(n);
            g["members"] = array;
            Error(); RenderMembers();
        }
        void Flip(string name)
        {
            var written = Written;
            if (written.Contains(name))
            {
                if (g.Str("fixed") == name)
                {
                    choices.Refresh();
                    Error("请先解除固定"); return;
                }
                written.Remove(name);
                if (g.Str("selected") == name) g.Remove("selected");
                if (!Dynamic(g)) { (g["priority"] as JsonObject)?.Remove(name); weights.Remove(name); }
            }
            else written.Add(name);
            SetMembers(written);
            if (written.Contains(name)) members.Reveal(written.Count - 1, identify: x => x.Manual && x.Name == name);
        }
        void Move(string name, int by)
        {
            var list = Written; var index = list.IndexOf(name); var to = index + by;
            if (index < 0 || to < 0 || to >= list.Count) return;
            (list[index], list[to]) = (list[to], list[index]);
            SetMembers(list); members.Reveal(to, identify: x => x.Manual && x.Name == name);
        }
        void RenderMembers(bool rebuild = false)
        {
            var written = Written; var synced = DynamicNames(); var effective = written.Concat(synced).ToList();
            var missing = Weighted(Type) ? WeightNames().Except(effective).ToList() : new List<string>();
            totals.Text = $"手动 {written.Count}  ·  动态 {synced.Count}" + (missing.Count == 0 ? "" : $"  ·  暂缺节点 {missing.Count}") + (Weighted(Type) ? "  ·  权重" : "");
            checkedNames = written.ToHashSet();
            choices.Refresh();
            var lines = effective.Concat(missing).Select((name, i) => new MemberLine(name, i >= effective.Count,
                i < written.Count, i == 0, i + 1 == written.Count, g.Str("fixed"), g.Str("selected"))).ToArray();
            noMembers.Visibility = Vis(lines.Length == 0);
            members.Set(lines, rebuild);
        }
        ProxyRow MemberRow(MemberLine line, int index)
        {
            string n = line.Name;
            bool absent = line.Absent, manual = line.Manual;
            var title = p.Txt(p.Label(n), 14, true); Tip(title, p.Label(n) + (n == p.Label(n) ? "" : " · " + n));
            string origin = absent ? "暂缺节点" : manual ? "手动" : "动态 · 自动同步";
            if (n == g.Str("fixed")) origin += " · 已固定";
            if (n == g.Str("selected")) origin += " · 已选择";
            var tools = p.Row(3); tools.HorizontalAlignment = HorizontalAlignment.Right;
            if (Weighted(Type))
            {
                var text = weights.GetValueOrDefault(n, g.Get("priority").Str(n, "1"));
                var box = p.Input("权重", text); box.Width = 72; box.MinWidth = 0;
                AutomationProperties.SetName(box, p.Label(n) + " 权重");
                // Capture before the repeater can recycle this TextBox. The draft
                // is keyed by internal name, including temporarily absent members.
                box.TextChanging += (_, _) =>
                {
                    if (!Live || !box.IsLoaded || saving || raw != null) return;
                    if (box.Text != text || weights.ContainsKey(n)) weights[n] = box.Text;
                };
                tools.Children.Add(box);
            }
            if (manual)
            {
                var up = p.IconBtn("\uE74A", "上移成员", () => Do(() => Move(n, -1)));
                var down = p.IconBtn("\uE74B", "下移成员", () => Do(() => Move(n, 1)));
                up.IsEnabled = !line.First; down.IsEnabled = !line.Last;
                tools.Children.Add(up); tools.Children.Add(down);
                tools.Children.Add(p.IconBtn("\uE711", "移除成员", () => Do(() => Flip(n))));
            }
            else if (absent) tools.Children.Add(p.IconBtn("\uE711", "移除暂缺权重", () => Do(() =>
            {
                (g["priority"] as JsonObject)?.Remove(n); weights.Remove(n); RenderMembers();
            })));
            return new ProxyRow(p.Split(p.Col(1, title, p.Txt(origin, 12, false, true)), tools, 1, 0, 308));
        }
    }
}
