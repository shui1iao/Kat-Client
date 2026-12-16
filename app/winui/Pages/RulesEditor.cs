using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class RulesPage
{
    private ComboBox Policies(string current, out Func<string> read)
    {
        var names = new[] { "direct", "reject" }.Concat(Kernel.Rows("outbounds").Concat(Kernel.Rows("groups")).Select(n => n.Str("name")))
            .Append(current).Where(x => x.Length > 0).Distinct().ToArray();
        var aliases = names.GroupBy(Label).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        var box = Pick("策略", names.Select(n => aliases.Contains(Label(n)) ? $"{Label(n)} · {n}" : Label(n)), Math.Max(0, Array.IndexOf(names, current)));
        read = () => box.SelectedIndex >= 0 ? names[box.SelectedIndex] : throw new InvalidOperationException("请选择策略");
        return box;
    }
    private async Task EditFinal()
    {
        long expected = revision; CheckWrite(expected);
        var select = Policies(final, out var read);
        await Dialog("最终路由", Col(8, Note("MATCH  ·  其余全部流量"), Txt("策略", 13, true), select), "保存", save: () =>
        {
            CheckWrite(expected);
            var name = read();
            return C.Edit(d => Routing(d)["final"] = name, expected);
        });
    }
    private async Task Subscription(long expected, string id, JsonObject patch)
    {
        CheckWrite(expected);
        if (id.Length == 0) throw new InvalidOperationException("活动订阅缺少标识");
        patch["id"] = id; patch["edit_only"] = true;
        var candidate = await C.Core("subscription.select", patch);
        string token = candidate.Str("token");
        try
        {
            CheckWrite(expected);
            NodesPage.ValidateSelection(candidate, id);
            // The core stages this exact candidate text. Reformatting it would invalidate the stage.
            await C.Apply(candidate.Str("text"), candidate.Str("format"), expected);
        }
        finally
        {
            if (token.Length != 0) try { await C.Core("subscription.cancel", new { token }); } catch { /* already consumed / expired */ }
        }
    }
    private async Task ShowOverlay()
    {
        if (overlay == null) return;
        long expected = revision; CheckWrite(expected);
        string id = overlay.Str("id");
        var patches = overlay.Get("overlay").Rows("rules").ToArray();
        var message = Note("");
        int selected = -1; bool restore = false;
        void PickAction(int index, bool revert, string verb)
        {
            selected = index; restore = revert;
            message.Text = $"即将对规则 {index + 1} 执行“{verb}”。" + (revert ? "此本地修改将被移除。" : "") + "点击确认后生效。";
            Bring(message);
        }
        message.Text = "选择下方要执行的操作，确认前不会修改配置。";
        var list = new ProxyVirtual<JsonObject>((p, i) =>
        {
            string state = p.Flag("disabled") ? "已禁用" : p.Flag("deleted") ? "已删除" : p["original"] != null ? "已修改 / 排序" : "本地新增";
            var title = Txt($"规则 {i + 1} · {state}", 13, true);
            var actions = Row(5);
            if (!p.Flag("deleted"))
            {
                string verb = p.Flag("disabled") ? "启用" : "禁用";
                actions.Children.Add(Btn(verb, () => Done(() => PickAction(i, false, verb))));
            }
            actions.Children.Add(Btn("恢复订阅原样", () => Done(() => PickAction(i, true, "恢复订阅原样"))));
            var row = Col(3, Split(title, actions, 1, 0, 400));
            if ((p["value"] ?? p["original"]) is JsonObject rule) row.Children.Add(Cell(Condition(rule) + " → " + Label(Target(rule)), false, true));
            return new ProxyRow(row);
        }, 10);
        list.View.MaxHeight = 330;
        list.Set(patches);
        await Dialog("订阅规则的本地修改", Col(10, Txt(overlay.Str("name"), 15, true), message, Txt($"共 {patches.Length:N0} 条", 13, false, true), list.View), "确认", save: () =>
        {
            if (selected < 0) throw new InvalidOperationException("请先选择一项操作");
            return Subscription(expected, id, new JsonObject { [restore ? "restore_rule" : "toggle_rule"] = selected });
        });
    }
    private string OriginalJson(Entry? item, JsonObject current)
    {
        if (item != null && item.Owned == null && C.Format == "json" && JsonNode.DeepEquals(current, item.Rule))
        {
            try
            {
                using var doc = JsonDocument.Parse(C.Raw);
                var rulesArray = doc.RootElement.GetProperty("kernel").GetProperty("routing").GetProperty("rules");
                if (item.Index < rulesArray.GetArrayLength()) return rulesArray[item.Index].GetRawText();
            }
            catch (JsonException) { /* codec may accept a leading BOM */ }
        }
        return Codec.PrettyJson(current);
    }
    private async Task EditRule(Entry? entry)
    {
        long expected = revision; CheckWrite(expected);
        var owned = entry?.Owned;
        var basis = entry == null ? new JsonObject { ["domain_suffix"] = "", ["action"] = "direct" }
            : entry.Rule.DeepClone().AsObject();
        var root = Col(12); var body = Col(10);
        var disable = new CheckBox { Content = "禁用此订阅规则" };
        var restore = new CheckBox { Content = "恢复订阅原样（保存时移除此本地修改）" };
        if (owned != null)
        {
            var note = Col(3, Note(owned.Subscription.Str("name") + " · 保存为此订阅的本地覆盖"));
            if (owned.Patch >= 0)
            {
                note.Children.Add(Chip("已本地修改", 0xCA8A35)); note.Children.Add(restore);
                restore.Checked += (_, _) => { body.Visibility = Visibility.Collapsed; disable.IsEnabled = false; };
                restore.Unchecked += (_, _) => { body.Visibility = Visibility.Visible; disable.IsEnabled = true; };
            }
            note.Children.Add(disable); root.Children.Add(Card(note, 10));
        }
        var position = Pick("位置", ["规则列表最前", "MATCH 之前"], 1);
        var raw = Input("规则 JSON", "", true); raw.Height = 256; raw.FontFamily = new FontFamily("Consolas");
        var help = Note(""); help.Visibility = Visibility.Collapsed;
        var formHost = Col(8);
        Func<JsonObject> read = null!;
        bool isRaw = SimpleMatch(basis) == null;
        if (isRaw) raw.Text = OriginalJson(entry, basis);
        string[] fields = MatchFields.Select(x => x.Key).ToArray();
        void Form()
        {
            formHost.Children.Clear();
            string field = SimpleMatch(basis) ?? throw new InvalidOperationException("复杂规则请用原文编辑");
            var input = Input("匹配内容", basis.Str(field));
            var noResolve = new CheckBox { Content = "不解析域名（no-resolve）", IsChecked = basis.Flag("no_resolve") };
            var sets = SetNames().ToArray();
            var pickSet = Pick("选择已定义的规则集", sets, Array.IndexOf(sets, input.Text), i => input.Text = sets[i]);
            var policy = Policies(Target(basis), out var target);
            void UpdateField(string next)
            {
                field = next; input.PlaceholderText = MatchFields.First(x => x.Key == field).Hint;
                noResolve.Visibility = Vis(SupportsNoResolve(field));
                if (!SupportsNoResolve(field)) noResolve.IsChecked = false;
                pickSet.Visibility = Vis(field == "rule_set" && sets.Length != 0);
                help.Visibility = Visibility.Collapsed;
            }
            var kind = Pick("匹配字段", fields.Select(x => Kind(x)), Array.IndexOf(fields, field), i => UpdateField(fields[i]));
            UpdateField(field);
            formHost.Children.Add(Split(Col(5, Txt("匹配字段", 13, true), kind), Col(5, Txt("策略", 13, true), policy), 1, 1, 410));
            formHost.Children.Add(Txt("匹配内容", 13, true));
            formHost.Children.Add(pickSet); formHost.Children.Add(input); formHost.Children.Add(noResolve);
            read = () =>
            {
                string value = input.Text.Trim(), name = target();
                var result = basis.DeepClone().AsObject();
                foreach (var f in FieldNames) if (f != field) result.Remove(f);
                result[field] = value;
                bool action = name is "direct" or "reject";
                result.Remove(action ? "outbound" : "action");
                result[action ? "action" : "outbound"] = name;
                if (noResolve.IsChecked == true && SupportsNoResolve(field)) result["no_resolve"] = true;
                else result.Remove("no_resolve");
                return result;
            };
        }
        if (!isRaw) Form();
        var mode = Txt("", 14, true);
        Button toggle = null!;
        void ShowMode()
        {
            mode.Text = isRaw ? "规则 JSON" : "可视化编辑";
            toggle.Content = isRaw ? "可视化编辑" : "原文 JSON";
            formHost.Visibility = Vis(!isRaw); raw.Visibility = Vis(isRaw); help.Visibility = Visibility.Collapsed;
        }
        toggle = Btn("切换编辑模式", () => Done(() =>
        {
            try
            {
                if (isRaw)
                {
                    var parsed = Codec.ReadObject(raw.Text, "json");
                    if (SimpleMatch(parsed) == null) throw new InvalidOperationException("复杂规则请用原文编辑");
                    basis = parsed; Form();
                }
                else
                {
                    var result = read();
                    if (raw.Text == "" || !JsonNode.DeepEquals(result, basis)) raw.Text = OriginalJson(entry, result);
                    basis = result;
                }
                isRaw = !isRaw; ShowMode();
            }
            catch (Exception ex) { help.Text = ex.Message; help.Visibility = Visibility.Visible; }
        }));
        ShowMode();
        body.Children.Add(Pair(mode, toggle));
        body.Children.Add(help); body.Children.Add(formHost); body.Children.Add(raw);
        if (entry == null) body.Children.Add(Col(5, Txt("位置", 13, true), position));
        root.Children.Add(body);
        await Dialog(entry == null ? "新增规则" : $"编辑规则  #{entry.Index + 1}", root, "保存", save: async () =>
        {
            CheckWrite(expected);
            if (owned != null && restore.IsChecked == true)
            {
                await Subscription(expected, owned.Subscription.Str("id"), new JsonObject { ["restore_rule"] = owned.Patch });
                return;
            }
            var rule = isRaw ? Codec.ReadObject(raw.Text, "json") : read();
            if (!isRaw)
            {
                string field = SimpleMatch(rule) ?? throw new InvalidOperationException("请检查匹配字段");
                Validate(field, rule.Str(field));
            }
            CheckOwnership(rule, owned != null, entry?.Index);
            if (owned != null)
            {
                await Subscription(expected, owned.Subscription.Str("id"), new JsonObject
                {
                    [owned.Remote >= 0 ? "edit_rule" : "edit_local_rule"] = owned.Remote >= 0 ? owned.Remote : owned.Patch,
                    ["rule_value"] = rule.DeepClone(), ["disable_edited"] = disable.IsChecked == true
                });
                return;
            }
            bool top = position.SelectedIndex == 0;
            int insertion = top ? 0 : rules.Count;
            await C.Edit(d =>
            {
                var list = MutableRules(d);
                if (entry == null) list.Insert(top ? 0 : list.Count, rule.DeepClone());
                else list[entry.Index] = rule.DeepClone();
            }, expected);
            if (entry == null) RevealSaved(insertion, rule);
        });
    }
}
