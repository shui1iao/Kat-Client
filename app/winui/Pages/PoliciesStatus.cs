using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class PoliciesPage
{
    readonly Dictionary<string, string> labels = new();
    readonly Dictionary<string, JsonObject> config = new(), groups = new(), nodes = new(), outbounds = new();
    readonly Dictionary<(string, string), JsonObject> scoped = new();
    readonly HashSet<string> testing = new(), requesting = new();
    HashSet<string> Single => NodesPage.SingleProbes(C);
    readonly Dictionary<string, JsonObject> waiting = new();
    readonly Dictionary<string, string> admitted = new();
    readonly Dictionary<string, string> outcome = new();
    JsonNode? Round(string name) => C.Status.Get("probe_group_rounds").Get(name);
    bool ProbeLocked => !C.Running || !C.Connected || NodesPage.BatchBusy(C) || C.Busy;
    string Label(string name) => name == "" ? "—" : labels.GetValueOrDefault(name, Display.Label(name));
    static string Protocol(string type) => type.ToLowerInvariant() switch
    {
        "ss" or "shadowsocks" => "Shadowsocks", "anytls" => "AnyTLS", "vless" => "VLESS", "trojan" => "Trojan",
        "hysteria" => "Hysteria", "hysteria2" => "Hysteria2", "tuic" => "TUIC", "socks5" => "SOCKS5", "http" => "HTTP",
        "direct" => "直连", "reject" => "拒绝", "" => "—", _ => type
    };
    void IndexConfig()
    {
        labels.Clear(); config.Clear(); outbounds.Clear(); remoteGroups.Clear();
        foreach (var sub in C.Doc.Rows("subscriptions").Where(s => s.Flag("active", true)))
            remoteGroups.UnionWith(sub.Get("snapshot").Rows("groups").Select(Name));
        foreach (var s in C.Doc.Rows("subscriptions"))
            if (s["names"] is JsonObject names)
                foreach (var (original, id) in names) labels[id.TextValue()] = original;
        var kernel = C.Doc.Get("kernel");
        foreach (var n in kernel.Rows("outbounds"))
        {
            outbounds[Name(n)] = n;
            if (n.Str("filter_name") != "") labels[Name(n)] = n.Str("filter_name");
        }
        foreach (var g in kernel.Rows("groups")) config[Name(g)] = g;
    }
    void IndexStatus()
    {
        NodesPage.ObserveBatch(C);
        groups.Clear(); nodes.Clear(); scoped.Clear(); testing.Clear();
        foreach (var node in C.Status.Rows("nodes")) nodes[Name(node)] = node;
        foreach (var group in C.Status.Rows("groups"))
        {
            groups[Name(group)] = group;
            foreach (var m in group.Rows("members")) scoped[(Name(group), Name(m))] = m;
        }
        testing.UnionWith(C.Status.Get("probe_round").Strings("names"));
        if (C.Status["probe_group_rounds"] is JsonObject rounds)
            foreach (var (group, round) in rounds)
            {
                testing.UnionWith(round.Strings("names"));
                if (round.Str("id") != "" && !requesting.Contains(group)) admitted[group] = round.Str("id");
            }
        foreach (var (group, id) in admitted.ToArray())
        {
            if (Round(group).Str("id") == id || requesting.Contains(group)) continue;
            var result = C.Status.Get("probe_group_results").Get(group);
            if (result.Str("id") == id)
            {
                string error = result.Str("error");
                outcome[group] = error != "" ? error : $"测速完成 · 失败 {result.Int("failed")} 项";
                if (error != "") Toast(Label(group) + "：" + error);
            }
            // One in-flight poll may predate admission. A later missing round
            // without a result is possible after apply/start cancels the epoch.
            else if (C.Running && config.ContainsKey(group))
            {
                if (!waiting.TryGetValue(group, out var snapshot)) { waiting[group] = C.Status; continue; }
                if (ReferenceEquals(snapshot, C.Status)) continue;
            }
            waiting.Remove(group); admitted.Remove(group);
        }
        if (!C.Running) outcome.Clear();
    }
    async Task ProbeGroup(string name, string id)
    {
        if (!requesting.Add(name)) return;
        try
        {
            outcome.Remove(name); waiting.Remove(name);
            Render();
            if (id == "")
            {
                Check(!ProbeLocked && Round(name) == null, "当前无法启动测速");
                var r = await C.Core("probe.group", new { name });
                Check(r.Str("id") != "", "内核未返回测速轮次");
                admitted[name] = r.Str("id");
            }
            else await C.Core("probe.group", new { name, cancel_id = id });
        }
        finally
        {
            requesting.Remove(name);
            if (Active) await C.RefreshNow();
            if (Active) Render();
        }
    }
    async Task ProbeNode(string name)
    {
        if (ProbeLocked || testing.Contains(name) || !Single.Add(name)) return;
        try
        {
            Render();
            var result = await C.Core("probe.node", new { name });
            if (Active && result.Str("error_code") != "") Toast(Label(name) + "：" + Failure(result.Str("error_code")));
        }
        finally
        {
            Single.Remove(name);
            if (Active) await C.RefreshNow();
            if (Active) Render();
        }
    }
    static bool Site(JsonObject g, JsonObject? runtime) => g.Str("type") == "smart" && runtime.Str("selection_mode", g.Get("smart").Str("scope", "site")) == "site";
    string Route(string group, bool leafOnly = false)
    {
        var path = new List<string>();
        var seen = new HashSet<string>();
        while (C.Running && seen.Add(group))
        {
            var next = groups.GetValueOrDefault(group).Str("current");
            if (next == "") break;
            if (config.ContainsKey(next) || groups.ContainsKey(next)) { path.Add(Label(next)); group = next; continue; }
            if (!nodes.ContainsKey(next) && next is not ("direct" or "reject")) break;
            if (leafOnly) return Label(next);
            path.Add(Label(next));
            return string.Join("  ›  ", path);
        }
        return "无可用节点";
    }
    IEnumerable<string> Members(JsonObject g) => g.Strings("members").Concat(groups.GetValueOrDefault(Name(g)).Rows("members").Select(Name)).Distinct();
    static DateTimeOffset Stamp(JsonNode? p) => DateTimeOffset.TryParse(p.Str("probe_at"), out var at) ? at : default;
    static bool Measured(JsonObject? p) => p.Num("probe_ms") != null || p.Str("probe_error") != "";
    // A nested group probe can be stale immediately after a manual switch. Always resolve its live leaf.
    JsonObject? Sample(string owner, string name)
    {
        int depth = 0;
        while (groups.TryGetValue(name, out var nested))
        {
            if (++depth > groups.Count || nested.Str("current") == "") return null;
            owner = name; name = nested.Str("current");
        }
        scoped.TryGetValue((owner, name), out var local);
        nodes.TryGetValue(name, out var node);
        if (!Measured(local)) return Measured(node) ? node : null;
        return Measured(node) && Stamp(node) > Stamp(local) ? node : local;
    }
    internal static string Failure(string error) => error switch
    {
        "PROBE_TARGET_TIMEOUT" => "超时", "PROBE_QUEUE_TIMEOUT" => "等待测速名额超时", "PROBE_CANCELED" => "已取消",
        "PROBE_FAILED" => "连接失败或HTTP响应异常", "" => "", _ => "测速失败"
    };
    static string Tooltip(JsonObject? p)
    {
        var stamp = Stamp(p);
        var error = Failure(p.Str("probe_error"));
        return (error != "" ? " · " + error : "") + (stamp != default ? " · " + stamp.ToLocalTime().ToString("MM-dd HH:mm:ss") : "");
    }
    static int Tone(JsonObject? p) => p.Str("probe_error") != "" ? 3 : p.Num("probe_ms") switch { null or < 0 => 0, < 500 => 1, < 1200 => 2, _ => 3 };
    readonly Dictionary<(bool, int), SolidColorBrush> tones = new();
    SolidColorBrush Color(int tone)
    {
        if (tones.TryGetValue((Dark, tone), out var b)) return b;
        uint rgb = (Dark, tone) switch
        {
            (true, 1) => 0x60DAB3, (false, 1) => 0x08785C, (true, 2) => 0xF4BB63, (false, 2) => 0x99600A,
            (true, 3) => 0xFF858B, (false, 3) => 0xBC3444, (true, 4) => 0x91C6FF, (false, 4) => 0x1767BB,
            (true, _) => 0xA2ADB8, _ => 0x697887
        };
        return tones[(Dark, tone)] = StyleKit.ColorOf(rgb);
    }
    static double Weight(JsonObject group, string member) => Weighted(group.Str("type")) ? group.Get("priority").Num(member) ?? 1 : 1;
    static string Delay(JsonObject group, string member, JsonObject? p)
    {
        if (p.Str("probe_error") != "") return "失败";
        if (p.Num("probe_ms") is not double ms || ms < 0) return "—";
        var w = Weight(group, member);
        double value = Math.Round(ms, MidpointRounding.AwayFromZero);
        if (w == 1 || w <= 0) return $"{value} ms";
        return group.Str("type") == "smart" ? $"{value} ms × {w:G}" : $"{value} × {w:0.##} ms";
    }
    static string Health(JsonObject? m) => m.Str("health_state") switch
    {
        "healthy" => "正常", "suspect" => "可疑", "open" => "熔断", "recovering" => "恢复中", _ => "未知"
    };
    async Task SmartDetail(string name, string? focus = null)
    {
        if (!groups.TryGetValue(name, out var g)) { Toast("暂无 Smart 运行数据"); return; }
        string reason = g.Str("selection_reason") switch
        {
            "lowest_cost" => "最低成本", "insufficient_data" => "数据不足", "fixed" => "已固定", "fixed_fallback" => "固定成员不可用，临时回退", var r => r
        };
        string scope = g.Str("selection_mode") == "site" ? "按网站" : "按组";
        string candidate = Label(g.Str("candidate"));
        var summary = Col(6,
            Txt($"{scope}  ·  算法 v{g.Int("algorithm_version")}  ·  已学习 {g.Int("learned_sites")} 个网站", 15, true),
            Note($"默认：{Label(g.Str("default_member"))}\n最常使用：{Label(g.Str("most_used_member"))}\n选择原因：{reason}"),
            Note($"候选：{candidate}  ·  确认 {g.Int("confirm_progress")} / {g.Int("confirm_required")}  ·  剩余保持 {Display.Duration(g.Num("remaining_dwell_ms"))}"));
        var members = g.Rows("members").ToList();
        var body = Col(12, summary);
        if (members.Count > 0)
        {
            var detail = Col(8);
            static string Number(JsonNode? node, string key, string unit = "") => node.Num(key) is double x ? x.ToString("0.###", Inv) + unit : "—";
            static string Percent(JsonNode? node, string key) => node.Num(key) is double x ? (x * 100).ToString("0.##", Inv) + "%" : "—";
            void Show(int i)
            {
                var m = members[i]; var parts = m.Get("score_parts");
                detail.Children.Clear();
                string available = m["available"] == null ? "未探测" : m.Flag("available") ? "可用" : "不可用";
                detail.Children.Add(Txt($"{Health(m)}  ·  {available}" + (m.Flag("selected") ? "  ·  当前默认" : ""), 15, true));
                if (DateTimeOffset.TryParse(m.Str("cooldown_until"), out var until)) detail.Children.Add(Note("冷却至 " + until.ToLocalTime().ToString("MM-dd HH:mm:ss")));
                if (m["confirm_progress"] != null) detail.Children.Add(Note($"切换确认 {m.Int("confirm_progress")} / {m.Int("confirm_required")}"));
                detail.Children.Add(Note($"样本数 {m.Int("sample_count")}  ·  有效样本 {Number(m, "effective_samples")}  ·  成功率 {Percent(m, "success_rate")}\n拨号 {Number(m, "dial_ms", " ms")}  ·  实际请求占比 {Percent(parts, "real_share")}"));
                detail.Children.Add(Card(Col(6,
                    Txt("决策分值   " + Number(m, "decision_score_ms", " ms"), 15, true),
                    Note($"响应 {Number(parts, "response_ms", " ms")}  ·  失败惩罚 {Number(parts, "failure_ms", " ms")}  ·  抖动 {Number(parts, "jitter_ms", " ms")}\n探测 {Number(parts, "probe_ms", " ms")}  ·  实际 {Number(parts, "real_ms", " ms")}  ·  权重 {Number(parts, "weight")}"))));
                detail.Children.Add(Note("决策分值用于 Smart 选择，不等同于成员卡片上的实测延迟。"));
            }
            int index = Math.Max(0, members.FindIndex(m => Name(m) == (focus ?? g.Str("current"))));
            var pick = Pick("成员", members.Select(m => Label(Name(m)) + " · " + Health(m)), index, Show);
            pick.IsTextSearchEnabled = true;
            body.Children.Add(pick); body.Children.Add(detail); Show(index);
        }
        await Dialog("Smart 优选详情 · " + Label(name), body, "", "关闭");
    }
}
