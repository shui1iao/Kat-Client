using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class PoliciesPage
{
    async Task Edit(string? previous, long rev)
    {
        Writable(rev);
        var original = previous != null ? config[previous] : new JsonObject { ["name"] = "", ["type"] = "select", ["members"] = new JsonArray() };
        var form = new Editor(this, previous, original, rev);
        await form.Show();
    }
    sealed partial class Editor
    {
        readonly PoliciesPage p;
        readonly string? previous;
        readonly JsonObject original;
        readonly JsonObject? owner;
        readonly long rev;
        readonly StackPanel area, form;
        readonly TextBlock message;
        readonly Button toggle;
        readonly Dictionary<string, string> weights = new();
        readonly Dictionary<string, string> invalid = new();
        JsonObject g;
        TextBox? raw;
        string? rawBaseline;
        bool restore, disposed, sourceChanged, saving;
        string Type => g.Str("type");
        bool Live => !disposed && p.Active;
        public Editor(PoliciesPage page, string? previous, JsonObject original, long revision)
        {
            p = page; this.previous = previous; this.original = original; rev = revision;
            g = Clone(original); owner = Owner(p.C.Doc, previous);
            message = p.Note(""); message.Foreground = p.Color(3); message.Visibility = Visibility.Collapsed;
            toggle = p.Btn("原文", () => Do(Toggle));
            form = p.Col(12);
            area = p.Col(9, p.Pair(p.Txt("策略组配置", 16, true), toggle), message, form);
        }
        public async Task Show()
        {
            var root = p.Col(10);
            if (owner != null && previous != null)
            {
                bool modified = owner.Get("overlay").Get("groups").Get(previous) != null;
                var text = p.Note((modified ? "已本地修改 · " : "") + "保存为此订阅的本地覆盖：" + owner.Str("name"));
                var box = p.Col(5, text);
                if (modified)
                {
                    var reset = new CheckBox { Content = "恢复订阅原样（保存后丢弃本组的本地覆盖）", MinWidth = 0 };
                    reset.Click += (_, _) => { restore = reset.IsChecked == true; area.Visibility = Vis(!restore); };
                    box.Children.Add(reset);
                }
                root.Children.Add(p.Card(box, 10));
            }
            root.Children.Add(area);
            // Shell suspends page refresh while a dialog is open, but keeps polling its snapshots.
            var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            var last = p.C.Status;
            timer.Tick += (_, _) =>
            {
                if (!Live || saving || raw != null || restore || ReferenceEquals(last, p.C.Status)) return;
                last = p.C.Status;
                _ = p.Run(() => Do(() => { p.IndexStatus(); Tick(); }));
            };
            try
            {
                RenderForm(); timer.Start();
                await p.Dialog(previous == null ? "新建策略组" : "编辑策略组", root, "保存", "取消", Save);
            }
            finally { disposed = true; previewVersion++; timer.Stop(); }
        }
        void Error(string error = "") { message.Text = error; message.Visibility = Vis(error.Length != 0); }
        static JsonObject Object(JsonObject o, string key) => (o[key] ??= new JsonObject()).AsObject();
        static void Set(JsonObject target, string key, string value)
        {
            if (value == "") target.Remove(key); else target[key] = value;
        }
        FrameworkElement Field(string label, FrameworkElement input)
        {
            AutomationProperties.SetName(input, label);
            return p.Col(4, p.Txt(label, 13, false, true), input);
        }
        TextBox Text(string key, string hint, string? section = null, Action? changed = null)
        {
            var draft = g;
            var last = (section == null ? g : g.Get(section)).Str(key);
            var box = p.Input(hint, last);
            box.TextChanged += (_, _) =>
            {
                if (!Live || saving || !box.IsLoaded || raw != null) return;
                if (!ReferenceEquals(g, draft) || box.Text == last) return;
                last = box.Text;
                var target = section == null ? g : Object(g, section);
                if (key == "name" || key == "url") target[key] = box.Text; else Set(target, key, box.Text);
                Error(); changed?.Invoke();
            };
            return box;
        }
        Expander More(string title, FrameworkElement body, bool open = false) => new()
        {
            Header = p.Txt(title, 14, true), Content = body, IsExpanded = open,
            HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch
        };
        static JsonObject ParseRaw(string text)
        {
            // JsonObject lazily materializes property maps; force enumeration to reject duplicate keys before leaving raw view.
            static void Inspect(JsonNode? node)
            {
                if (node is JsonObject o) foreach (var (_, child) in o) Inspect(child);
                if (node is JsonArray a) foreach (var child in a) Inspect(child);
            }
            try
            {
                var value = JsonNode.Parse(text) as JsonObject ?? throw new InvalidOperationException("原文不是有效的策略组配置");
                Inspect(value); CheckForm(value); return value;
            }
            catch (JsonException ex) { throw new InvalidOperationException($"策略组 JSON 第 {ex.LineNumber + 1} 行格式错误"); }
            catch (ArgumentException) { throw new InvalidOperationException("策略组 JSON 含重复字段"); }
        }
        JsonObject FormValue(bool normalize)
        {
            if (invalid.Count != 0) throw new InvalidOperationException(invalid.Values.First());
            var value = Clone(g);
            if (Weighted(Type))
                foreach (var (member, text) in weights)
                {
                    Check(double.TryParse(text, NumberStyles.Float, Inv, out var w) && w is > 0 and <= 100, p.Label(member) + " 权重须为 (0, 100]，不能为空");
                    Object(value, "priority")[member] = w;
                }
            if (normalize && value.Str("include_group") == "" && !Legacy.Any(value.ContainsKey) &&
                (sourceChanged || new[] { "include_group", "filter", "exclude_filter" }.Any(k => value.Str(k) != original.Str(k))))
            {
                if (value.Str("filter") != "") value["include_all"] = true;
                else { value.Remove("filter"); value.Remove("exclude_filter"); }
            }
            return value;
        }
        string RawText(JsonObject value)
        {
            if (rawBaseline != null && JsonNode.DeepEquals(value, JsonNode.Parse(rawBaseline))) return rawBaseline;
            if (previous != null && p.C.Revision == rev && p.C.Format == "json" && JsonNode.DeepEquals(value, original))
            {
                using var source = JsonDocument.Parse(p.C.Raw);
                foreach (var group in source.RootElement.GetProperty("kernel").GetProperty("groups").EnumerateArray())
                    if (group.GetProperty("name").GetString() == previous) return group.GetRawText();
            }
            return value.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        }
        void Toggle()
        {
            try
            {
                Error();
                if (raw == null)
                {
                    var value = FormValue(true);
                    var text = RawText(value);
                    previewVersion++;
                    raw = p.Input("策略组 JSON", text, true); raw.FontFamily = new FontFamily("Consolas"); raw.MinHeight = 290;
                    form.Children.Clear(); form.Children.Add(Field("策略组 JSON", raw)); toggle.Content = "表单";
                }
                else
                {
                    g = ParseRaw(raw.Text); rawBaseline = raw.Text; raw = null; sourceChanged = false; invalid.Clear(); weights.Clear();
                    toggle.Content = "原文"; RenderForm();
                }
                AutomationProperties.SetName(toggle, (string)toggle.Content);
            }
            catch (Exception e) { Error(e.Message); }
        }
        async Task Save()
        {
            p.Writable(rev); saving = true;
            try
            {
                if (restore && previous != null && owner != null)
                {
                    await p.Restore(owner.Str("id"), previous, rev); return;
                }
                var next = raw == null ? FormValue(true) : ParseRaw(raw.Text);
                CheckForm(next);
                Check(ValidName(Name(next)), "名称无效（1–64 字节，无空白，不含等号或保留名）");
                if (CanPin(next.Str("type")))
                {
                    var url = next.Get("probe").Str("url");
                    Check(url.Length > 0 && url == url.Trim() && Regex.IsMatch(url, "^https?://", RegexOptions.IgnoreCase) && Uri.TryCreate(url, UriKind.Absolute, out var parsed) && parsed.Host.Length != 0,
                        "请输入必填的绝对 HTTP(S) 探测URL");
                }
                void Apply(JsonObject doc) { Replace(doc, previous, next); ValidateGraph(doc, p.RuntimeNames()); }
                Apply(Clone(p.C.Doc));
                await Preview(next);
                p.Writable(rev);
                await p.C.Edit(Apply, rev);
                if (Live && previous != null && previous != Name(next) && p.opened.Remove(previous))
                {
                    p.opened.Add(Name(next)); p.Render();
                }
            }
            finally { saving = false; }
        }
        void ChangeType(string type)
        {
            if (Type == type) return;
            Check(g.Str("fixed") == "" || CanPin(type), "请先解除固定");
            var value = FormValue(false);
            value["type"] = type;
            if (type == "select") { value.Remove("probe"); value.Remove("lazy"); value.Remove("max_failed_times"); }
            else value.Remove("selected");
            if (type != "load-balance") { value.Remove("strategy"); value.Remove("sticky_ttl"); }
            if (!Weighted(type)) { value.Remove("tolerance"); value.Remove("damping"); value.Remove("priority"); }
            if (type != "smart") value.Remove("smart");
            if (CanPin(type)) value["probe"] ??= new JsonObject { ["url"] = "" };
            g = value; weights.Clear(); invalid.Clear(); Error(); RenderForm();
        }
        void RenderForm()
        {
            form.Children.Clear();
            var name = Text("name", "1–64 字节，无空白", changed: () => { Candidates(); RefreshSources(); });
            name.IsReadOnly = owner != null;
            var types = Types.Take(4).Append(Type).Distinct().ToArray();
            var kind = p.Pick("类型", types.Select(Kind), Array.IndexOf(types, Type));
            bool locked = false;
            kind.SelectionChanged += (_, _) =>
            {
                if (locked || !kind.IsLoaded || kind.SelectedIndex < 0) return;
                try { ChangeType(types[kind.SelectedIndex]); }
                catch (Exception e) { Error(e.Message); locked = true; kind.SelectedIndex = Array.IndexOf(types, Type); locked = false; }
            };
            var basic = p.Col(9, p.Split(Field("名称", name), Field("类型", kind), 1.4, 1, 350),
                More("图标与外观" + (g.Str("icon") != "" ? " · 已设置" : ""), Field("图标 URL", Text("icon", "https://…"))));
            if (previous != null)
            {
                var refs = References(p.C.Doc, previous);
                if (refs.Count > 0) basic.Children.Add(More($"引用位置（{refs.Count}）", p.Note(string.Join("\n", refs))));
            }
            form.Children.Add(p.Section("基本信息", basic));
            BuildMembers();
            if (CanPin(Type)) form.Children.Add(ProbeFields());
        }
        FrameworkElement ProbeFields()
        {
            var fields = p.Col(10, Field("探测URL（必填）", Text("url", "https://…", "probe")),
                p.Split(Field("探测间隔", Text("interval", Type == "url-test" ? "60s" : "5m", "probe")),
                    Field("探测超时", Text("timeout", "5s", "probe")), 1, 1, 340),
                Field("预期状态码", Text("expected_status", "例如 200-299/302", "probe")));
            if (Weighted(Type))
            {
                var dwell = Type == "smart" && g["damping"] == null ? "20" : "30";
                var advanced = p.Col(10,
                    p.Split(Number("切换容差（ms）", "tolerance", null, "20", 0, 5000, "ms"), Number("相对改善（%）", "relative_improvement", "damping", "10", 0, 90, "%"), 1, 1, 340),
                    p.Split(Number("确认轮数", "confirm_rounds", "damping", "2", 2, 5), Number("最短保持（s）", "min_dwell", "damping", dwell, 0, 1800, "s"), 1, 1, 340));
                if (Type == "smart")
                {
                    var scope = p.Pick("选择方式", ["按网站", "按组"], g.Get("smart").Str("scope") == "group" ? 1 : 0,
                        i => Object(g, "smart")["scope"] = i == 1 ? "group" : "site");
                    advanced.Children.Add(p.Split(Field("选择方式", scope), Number("探索率（%）", "exploration_rate", "smart", "0", 0, 5, "%"), 1, 1, 340));
                    var adaptive = p.Pick("自适应拨号", ["默认（开启）", "开启", "关闭"],
                        g.Get("smart").Get("adaptive_dial") == null ? 0 : g.Get("smart").Flag("adaptive_dial") ? 1 : 2, i =>
                        {
                            if (i == 0) (g["smart"] as JsonObject)?.Remove("adaptive_dial");
                            else Object(g, "smart")["adaptive_dial"] = i == 1;
                        });
                    advanced.Children.Add(Field("自适应拨号", adaptive));
                }
                bool custom = g["tolerance"] != null || g["damping"] is JsonObject { Count: > 0 };
                if (!custom) advanced.Children.Insert(0, p.Note("默认 20ms · 10% · 2次确认 · " + dwell + "秒保持" + (Type == "smart" ? "（自定义防抖时未填保持时间为 30 秒）" : "")));
                fields.Children.Add(More("切换与高级参数" + (custom ? " · 已自定义" : ""), advanced));
            }
            return p.Section("自动探测", fields);
        }
        static double? Millis(JsonNode? v)
        {
            if (v == null) return null;
            string text = v.TextValue();
            if (double.TryParse(text, NumberStyles.Float, Inv, out var ms)) return ms;
            var parts = Regex.Matches(text, @"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)");
            if (parts.Count == 0 || parts.Sum(part => part.Length) != text.Length) return null;
            return parts.Sum(part => double.Parse(part.Groups[1].Value, Inv) * (part.Groups[2].Value switch
            {
                "ns" => .000001, "us" or "µs" or "μs" => .001, "s" => 1000, "m" => 60000, "h" => 3600000, _ => 1d
            }));
        }
        FrameworkElement Number(string label, string key, string? section, string hint, int min, int max, string unit = "")
        {
            JsonNode? parent = section == null ? g : g.Get(section);
            double? n = unit switch { "ms" => Millis(parent.Get(key)), "s" => Millis(parent.Get(key)) / 1000, "%" => parent.Num(key) * 100, _ => parent.Num(key) };
            var draft = g;
            var last = n?.ToString("0.#########", Inv) ?? "";
            var box = p.Input(hint, last);
            box.TextChanged += (_, _) =>
            {
                if (!Live || saving || !box.IsLoaded || raw != null) return;
                if (!ReferenceEquals(g, draft) || last == box.Text) return;
                last = box.Text;
                var text = box.Text.Trim(); invalid.Remove(key); Error();
                if (text == "") { (parent as JsonObject)?.Remove(key); return; }
                if (!double.TryParse(text, NumberStyles.Float, Inv, out var value) || !double.IsFinite(value) || value < min || value > max || unit == "" && value % 1 != 0)
                {
                    invalid[key] = $"{label} 须为 {min}–{max}" + (unit == "" ? " 的整数" : ""); return;
                }
                parent = section == null ? g : Object(g, section);
                if (unit == "%") parent[key] = value / 100;
                else if (unit == "") parent[key] = (int)value;
                else parent[key] = value.ToString("0.#########", Inv) + unit;
            };
            return Field(label, box);
        }
    }
}
