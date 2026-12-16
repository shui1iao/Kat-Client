using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Kat.Native;

internal sealed partial class PoliciesPage
{
    const string BadSource = "来源策略组无效（不存在、循环引用或含有 relay 链）";
    static readonly string[] Legacy = ["use", "include_all", "include_all_proxies", "include_all_providers"];
    static readonly string[] Types = ["select", "smart", "url-test", "fallback", "load-balance", "relay"];
    static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    static bool Weighted(string type) => type is "smart" or "url-test";
    static bool CanPin(string type) => Weighted(type) || type is "fallback" or "load-balance";
    static bool Dynamic(JsonObject g) => g.Str("include_group") != "" || g.Strings("use").Any() || Legacy.Skip(1).Any(key => g.Flag(key));
    static string Kind(string type) => type switch
    {
        "select" => "Select", "smart" => "Smart", "url-test" => "URL Test", "fallback" => "Fallback",
        "load-balance" => "Load Balance", "relay" => "Relay", _ => type
    };
    static JsonObject Clone(JsonObject obj) => (JsonObject)obj.DeepClone();
    static string Name(JsonObject obj) => obj.Str("name");
    static void Check(bool test, string message)
    {
        if (!test) throw new InvalidOperationException(message);
    }
    static bool ValidName(string s) => s is not ("" or "direct" or "reject") && Encoding.UTF8.GetByteCount(s) <= 64 && !Regex.IsMatch(s, @"[\s\x00-\x1f\x7f=]");
    static bool IsText(JsonNode? x) => x is JsonValue v && v.TryGetValue<string>(out _);
    static bool IsNumber(JsonNode? x) => x is JsonValue v && v.GetValueKind() == System.Text.Json.JsonValueKind.Number && double.TryParse(v.ToJsonString(), NumberStyles.Float, Inv, out var n) && double.IsFinite(n);

    // Raw -> form is allowed before the group is complete; reject malformed shape rather than silently discarding fields.
    static void CheckForm(JsonObject g)
    {
        const string invalid = "原文不是有效的策略组配置";
        Check(IsText(g["name"]) && Types.Contains(g.Str("type")), invalid);
        foreach (var k in new[] { "members", "use" })
            Check(!g.ContainsKey(k) || g[k] is JsonArray a && a.All(IsText), $"{k} 必须是名称列表");
        foreach (var k in new[] { "fixed", "selected", "icon", "filter", "exclude_filter", "include_group" })
            Check(!g.ContainsKey(k) || IsText(g[k]), k + " 必须是字符串");
        foreach (var k in new[] { "priority", "probe", "smart", "damping" })
            Check(!g.ContainsKey(k) || g[k] is JsonObject, k + " 必须是对象");
        if (g["probe"] is JsonObject probe)
            foreach (var k in new[] { "url", "interval", "timeout", "expected_status" })
                Check(!probe.ContainsKey(k) || IsText(probe[k]), "探测参数格式无效：" + k);
        if (g["priority"] is JsonObject weights) Check(weights.All(x => IsNumber(x.Value)), "权重须为数字");
        Check(!g.ContainsKey("tolerance") || IsText(g["tolerance"]) || IsNumber(g["tolerance"]), "容差须为时长或毫秒数");
        if (g["smart"] is JsonObject smart)
        {
            Check(g.Str("type") == "smart" && smart.All(kv => kv.Key is "scope" or "exploration_rate" or "adaptive_dial") &&
                  (!smart.ContainsKey("scope") || smart.Str("scope") is "site" or "group") &&
                  (!smart.ContainsKey("exploration_rate") || IsNumber(smart["exploration_rate"]) && smart.Num("exploration_rate") is >= 0 and <= .05) &&
                  (!smart.ContainsKey("adaptive_dial") || smart["adaptive_dial"] is JsonValue av && av.TryGetValue<bool>(out _)), "Smart 参数无效");
        }
        if (g["damping"] is JsonObject damping)
        {
            var rounds = damping.Num("confirm_rounds");
            Check((!damping.ContainsKey("relative_improvement") || IsNumber(damping["relative_improvement"]) && damping.Num("relative_improvement") is >= 0 and <= .9) &&
                  (!damping.ContainsKey("confirm_rounds") || IsNumber(damping["confirm_rounds"]) && rounds is >= 2 and <= 5 && rounds % 1 == 0), "防抖参数无效");
        }
    }

    internal static List<string> References(JsonObject doc, string name, bool provider = false)
    {
        var result = new List<string>();
        void Walk(JsonNode? value, string path)
        {
            if (value is JsonObject obj)
                foreach (var (key, v) in obj)
                {
                    var p = path + "." + key;
                    // Inactive profiles retain local member deltas even if their remote
                    // snapshots are externalized. DNS detours also point at this graph.
                    if (provider ? key == "use" && obj.Strings(key).Contains(name) : key switch
                    {
                        "outbound" or "via" or "detour" or "final" or "global_group" or "selected" or "fixed" or "include_group" => v.TextValue() == name,
                        "members" or "members_add" or "members_order" => obj.Strings(key).Contains(name),
                        "priority" => v is JsonObject weights && weights.ContainsKey(name),
                        _ => false
                    }) result.Add(p);
                    if (v is JsonObject or JsonArray) Walk(v, p);
                }
            if (value is JsonArray list)
                for (int i = 0; i < list.Count; i++) Walk(list[i], path + "." + i);
        }
        Walk(doc, "document");
        return result;
    }

    // Like operations.validateGraph, include via edges in both cycle and relay-chain checks.
    internal static void ValidateGraph(JsonObject doc, IEnumerable<string> runtimeNames)
    {
        var kernel = doc.Get("kernel");
        var groups = kernel.Rows("groups").ToList();
        var nodes = kernel.Rows("outbounds").ToList();
        var names = new HashSet<string>();
        foreach (var o in nodes.Concat(groups))
        {
            Check(ValidName(Name(o)), "名称无效（1–64 字节，无空白，不含等号或保留名）");
            Check(names.Add(Name(o)), "名称重复：" + Name(o));
        }
        names.UnionWith(runtimeNames);
        names.UnionWith(["direct", "reject"]);
        var providers = kernel.Rows("providers").Select(Name).ToList();
        Check(providers.Distinct().Count() == providers.Count, "订阅名称重复");
        var byName = groups.ToDictionary(Name);
        var edges = new Dictionary<string, List<string>>();
        foreach (var node in nodes)
        {
            var via = node.Str("via");
            Check(via.Length == 0 || names.Contains(via), "节点包含失效 via 引用：" + Name(node));
            edges[Name(node)] = via == "" ? [] : [via];
        }
        foreach (var g in groups)
        {
            string from = g.Str("include_group"), type = g.Str("type"), selected = g.Str("selected"), pin = g.Str("fixed");
            bool dynamicSource = Dynamic(g);
            var members = g.Strings("members").ToList();
            var written = members.ToHashSet();
            Check(from == "" || type != "relay" && byName.ContainsKey(from), BadSource);
            Check(members.Count > 0 || dynamicSource, Name(g) + "：策略组至少需要一个成员");
            Check(members.Count == written.Count, Name(g) + "：成员重复");
            Check(members.All(names.Contains), Name(g) + "：策略组包含失效成员");
            Check(g.Strings("use").All(providers.Contains), "订阅引用无效");
            bool Allowed(string n) => written.Contains(n) || dynamicSource && names.Contains(n);
            Check(selected == "" || Allowed(selected), Name(g) + "：选择目标不在成员中");
            Check(pin == "" || CanPin(type) && Allowed(pin), Name(g) + "：固定目标不在成员中");
            if (g["priority"] is JsonObject priority)
                foreach (var (n, w) in priority)
                    Check(Weighted(type) && (written.Contains(n) || dynamicSource) && IsNumber(w) && priority.Num(n) is > 0 and <= 100, n + "：权重须为 (0, 100] 且属于成员");
            if (from != "") members.Add(from);
            edges[Name(g)] = members;
        }
        var visiting = new HashSet<string>();
        var hasRelay = new Dictionary<string, bool>();
        var stack = new Stack<(string Name, bool Leaving)>();
        foreach (string root in edges.Keys)
        {
            stack.Push((root, false));
            while (stack.TryPop(out var item))
            {
                var n = item.Name;
                if (hasRelay.ContainsKey(n) || !edges.TryGetValue(n, out var next)) continue;
                if (item.Leaving)
                {
                    hasRelay[n] = byName.GetValueOrDefault(n).Str("type") == "relay" || next.Any(m => hasRelay.GetValueOrDefault(m));
                    visiting.Remove(n);
                    continue;
                }
                if (!visiting.Add(n)) throw new InvalidOperationException(visiting.Any(x => byName.GetValueOrDefault(x).Str("include_group") != "") ? BadSource : "策略组或节点引用循环");
                stack.Push((n, true));
                foreach (string member in next) stack.Push((member, false));
            }
        }
        foreach (var g in groups) Check(!hasRelay.GetValueOrDefault(g.Str("include_group")), BadSource);
    }

    static JsonObject? Owner(JsonObject doc, string? name) => name == null ? null : doc.Rows("subscriptions").FirstOrDefault(s =>
        s.Flag("active", true) && s.Get("snapshot").Rows("groups").Any(g => Name(g) == name));
    static JsonArray GroupList(JsonObject doc)
    {
        var k = doc["kernel"] as JsonObject ?? throw new InvalidOperationException("配置未连接");
        return (k["groups"] ??= new JsonArray()) as JsonArray ?? throw new InvalidOperationException("策略组列表无效");
    }
    static JsonObject Find(JsonArray list, string name) => list.OfType<JsonObject>().FirstOrDefault(g => Name(g) == name) ?? throw new InvalidOperationException("条目已变更，请重新打开");
    static void Replace(JsonObject doc, string? previous, JsonObject next)
    {
        string name = Name(next);
        var list = GroupList(doc);
        if (previous == null) { list.Add(Clone(next)); return; }
        var old = Find(list, previous);
        if (previous != name)
        {
            Check(Owner(doc, previous) == null, "订阅策略组名称由远端管理；请复制为手动组后重命名");
            var refs = References(doc, previous).Where(p => !p.EndsWith(".include_group", StringComparison.Ordinal)).ToList();
            Check(refs.Count == 0, "仍有引用，不能重命名：" + string.Join("、", refs.Take(3)));
        }
        list[list.IndexOf(old)] = Clone(next);
        if (previous == name) return;
        // Only rewrite local group references. Subscription snapshots are immutable remote state.
        foreach (var g in list.OfType<JsonObject>()) if (g.Str("include_group") == previous) g["include_group"] = name;
        foreach (var s in doc.Rows("subscriptions"))
            if (s.Get("overlay").Get("groups") is JsonObject overlays)
                foreach (var (_, value) in overlays)
                    if (value is JsonObject patch && patch.Str("include_group") == previous) patch["include_group"] = name;
    }
    IEnumerable<string> RuntimeNames() => C.Status.Rows("nodes").Select(Name);
    void Writable(long revision)
    {
        Check(Active && C.Connected && !C.Dirty && !C.Busy, "请先连接并等待保存完成，或处理原文草稿");
        Check(C.Revision == revision, "配置已变化，请重新打开");
    }
    async Task Delete(string name, long revision)
    {
        Writable(revision);
        Check(Owner(C.Doc, name) == null, "订阅策略组由远端管理，不能单独删除；可在编辑器修改或恢复本地覆盖");
        var refs = References(C.Doc, name);
        if (refs.Count > 0)
        {
            await Dialog("不能删除策略组", Note($"仍有 {refs.Count} 处引用：\n" + string.Join("\n", refs)), "", "关闭");
            return;
        }
        if (!await Confirm($"删除策略组「{Label(name)}」？", "将从配置中移除此策略组，保存后立即生效。", "删除")) return;
        Writable(revision);
        await C.Edit(doc =>
        {
            var list = GroupList(doc);
            list.Remove(Find(list, name));
            ValidateGraph(doc, RuntimeNames());
        }, revision);
        opened.Remove(name);
    }
    async Task Select(string group, string member, bool unpin, long revision)
    {
        Writable(revision);
        await C.Edit(doc =>
        {
            var g = Find(GroupList(doc), group);
            string type = g.Str("type");
            if (unpin)
            {
                Check(CanPin(type) && g.Str("fixed") == member, "固定目标已变更，请重试");
                g.Remove("fixed");
            }
            else if (CanPin(type)) g["fixed"] = member;
            else if (type == "select") g["selected"] = member;
            else throw new InvalidOperationException("此组不支持手动选择");
            ValidateGraph(doc, RuntimeNames());
        }, revision);
    }
    async Task Restore(string id, string name, long revision)
    {
        Writable(revision);
        var p = await C.Core("subscription.select", new { id, restore_group = name, edit_only = true });
        var token = p.Str("token");
        try
        {
            var text = p.Str("text");
            var format = p.Str("format");
            NodesPage.ValidateSelection(p, id);
            Writable(revision);
            await C.Apply(text, format, revision);
        }
        finally
        {
            if (token != "") try { await C.Core("subscription.cancel", new { token }); } catch { /* token cleanup is best effort */ }
        }
    }
}
