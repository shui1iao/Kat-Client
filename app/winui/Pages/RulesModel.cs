using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Kat.Native;

internal sealed partial class RulesPage
{
    private static readonly (string Key, string Hint)[] MatchFields = [
        ("process_name", "例如 chrome.exe"), ("domain", "例如 www.example.com"),
        ("domain_suffix", "例如 example.com"), ("domain_keyword", "例如 google"),
        ("ip_cidr", "例如 1.1.1.0/24"), ("src_ip_cidr", "例如 192.168.1.0/24"),
        ("geoip", "例如 cn 或 private"), ("dst_port", "例如 443 或 8000-9000"),
        ("network", "tcp 或 udp"), ("rule_set", "规则集名称"),
        ("domain_regex", @"例如 ^ads?\."), ("domain_wildcard", "例如 *.example.com"),
        ("geosite", "例如 google"), ("ip_suffix", "例如 0.0.0.1/8"),
        ("ip_asn", "例如 13335"), ("src_ip_asn", "例如 4134"), ("src_geoip", "例如 cn 或 private"),
        ("src_port", "例如 53"), ("in_port", "例如 7890"), ("in_name", "例如 kat-client"),
        ("in_type", "shadowsocks / anytls / trojan / socks5"), ("protocol", "tls / http / quic")
    ];
    private static readonly HashSet<string> FieldNames = MatchFields.Select(x => x.Key).ToHashSet();
    private static bool SupportsNoResolve(string f) => f is "ip_cidr" or "ip_suffix" or "ip_asn" or "geoip" or "rule_set";
    private static string Kind(string f, string value = "") => f switch
    {
        "src_ip_cidr" => "SRC-IP", "ip_cidr" when value.Contains(':') => "IP-CIDR6",
        _ => f.ToUpperInvariant().Replace('_', '-')
    };
    private static string? SimpleMatch(JsonObject r)
    {
        if (r["and"] != null || r["or"] != null || r["not"] != null) return null;
        string? only = null;
        foreach (var (key, value) in r)
        {
            if (!FieldNames.Contains(key)) continue;
            if (only != null || value?.GetValueKind() != JsonValueKind.String) return null;
            only = key;
        }
        return only;
    }
    private static string Target(JsonObject r) => r.Str("outbound") is { Length: > 0 } name ? name : r.Str("action");
    private static IEnumerable<string> RuleSetRefs(JsonObject r)
    {
        if (r.Str("rule_set") is { Length: > 0 } name) yield return name;
        foreach (var sub in r.Rows("and").Concat(r.Rows("or")))
            foreach (var set in RuleSetRefs(sub)) yield return set;
        if (r["not"] is JsonObject neg)
            foreach (var set in RuleSetRefs(neg)) yield return set;
    }
    // route.RuleKeys is computed on validated, normalized conditions. Do not use a row index,
    // policy-level totals or partial string matches to infer hits.
    private static string Canonical(string f, string value) => f switch
    {
        "domain" or "domain_suffix" or "domain_wildcard" => value.TrimEnd('.').ToLowerInvariant(),
        "domain_keyword" or "network" or "protocol" or "process_name" => value.ToLowerInvariant(),
        "in_type" => value.ToLowerInvariant() switch { "ss" => "shadowsocks", "socks" or "socks5h" => "socks5", var x => x },
        "geosite" => value.Trim().ToLowerInvariant(),
        "geoip" or "src_geoip" => value.Equals("private", StringComparison.OrdinalIgnoreCase) ? "private" : value.ToUpperInvariant(),
        "ip_asn" or "src_ip_asn" => Regex.Replace(value.Trim(), "^(?:[Aa][Ss])?0*", ""),
        "dst_port" or "src_port" or "in_port" => string.Join(",", value.Replace('/', ',').Split(',').Select(item =>
        {
            var p = item.Split('-').Select(x => x.TrimStart('0')).ToArray();
            return p.Length == 2 && p[1] == p[0] ? p[0] : string.Join("-", p);
        })),
        _ => value
    };
    private static string Condition(JsonObject r)
    {
        if (r["and"] is JsonArray) return "and(" + string.Join(",", r.Rows("and").Select(Condition)) + ")";
        if (r["or"] is JsonArray) return "or(" + string.Join(",", r.Rows("or").Select(Condition)) + ")";
        if (r["not"] is JsonObject neg) return "not(" + Condition(neg) + ")";
        foreach (var (f, node) in r)
            if (FieldNames.Contains(f) && node.TextValue() is { Length: > 0 } value)
                return f + ":" + Canonical(f, value) + (SupportsNoResolve(f) && r.Flag("no_resolve") ? ",no_resolve" : "");
        return "unknown";
    }
    // Equality is structural (not object property order). Hash collisions, including different
    // no-op properties, never transfer ownership: the entire rule must be equal.
    private sealed class RuleComparer : IEqualityComparer<JsonObject>
    {
        public bool Equals(JsonObject? a, JsonObject? b) => JsonNode.DeepEquals(a, b);
        public int GetHashCode(JsonObject r) => HashCode.Combine(r.Count, Condition(r), Target(r));
    }
    private sealed record Owner(JsonObject Subscription, int Patch, int Remote);
    private Dictionary<JsonObject, Owner> Owners()
    {
        var eq = new RuleComparer();
        var owners = new Dictionary<JsonObject, Owner>(eq);
        foreach (var sub in ActiveSubscriptions())
        {
            // A disabled/deleted patch or the former value of a changed rule
            // must not claim a newly written manual rule with identical content.
            // Match occurrences, as effectiveSubscription does, including duplicates.
            var remote = new Dictionary<JsonObject, Queue<int>>(eq);
            int index = 0;
            foreach (var r in sub.Get("snapshot").Rows("rules"))
            {
                if (!remote.TryGetValue(r, out var queue)) remote[r] = queue = new();
                queue.Enqueue(index++);
            }
            var overlay = sub.Get("overlay");
            var invalid = overlay.Strings("invalid").ToHashSet();
            index = 0;
            foreach (var p in overlay.Rows("rules"))
            {
                int patch = index++, source = -1;
                if (invalid.Contains("rule:" + patch)) continue;
                if (p["original"] is JsonObject original &&
                    (!remote.TryGetValue(original, out var queue) || !queue.TryDequeue(out source))) continue;
                if (!p.Flag("disabled") && !p.Flag("deleted") && p["value"] is JsonObject value)
                    owners.TryAdd(value, new Owner(sub, patch, source));
            }
            foreach (var (r, queue) in remote)
                if (queue.TryPeek(out int i)) owners.TryAdd(r, new Owner(sub, -1, i));
        }
        return owners;
    }
    private sealed record Entry(int Index, JsonObject Rule, string Type, string Value, string Policy,
        string Origin, string Search, string Key, Owner? Owned, string[] Sets);
    private readonly List<Entry> rules = [];
    private readonly Dictionary<string, int> references = [];
    private readonly Dictionary<string, string> labels = [];
    private JsonObject? overlay;
    private string final = "direct";
    private JsonNode? Kernel => C.Doc.Get("kernel");
    private IEnumerable<JsonObject> ActiveSubscriptions() => C.Doc.Rows("subscriptions").Where(x => x.Flag("active", true));
    private string Label(string name) => labels.GetValueOrDefault(name, Display.Label(name));
    private void ReadLabels()
    {
        labels.Clear();
        foreach (var sub in C.Doc.Rows("subscriptions"))
            if (sub["names"] is JsonObject map)
                foreach (var pair in map) labels[pair.Value.TextValue()] = pair.Key;
        foreach (var n in Kernel.Rows("outbounds"))
            if (n.Str("filter_name") is { Length: > 0 } alias) labels[n.Str("name")] = alias;
    }
    private void ReadRules()
    {
        rules.Clear(); references.Clear(); ReadLabels();
        var routing = Kernel.Get("routing");
        final = routing.Str("final") is { Length: > 0 } name ? name : "direct";
        overlay = ActiveSubscriptions().FirstOrDefault(s => s.Get("overlay").Rows("rules").Any());
        var owners = Owners(); var seen = new Dictionary<string, int>();
        foreach (var r in routing.Rows("rules"))
        {
            string? field = SimpleMatch(r);
            string target = Target(r), value = field == null ? "复杂条件" : r.Str(field);
            string type = field == null ? "COMPLEX" : Kind(field, value);
            string key = Condition(r) + "->" + target;
            int count = seen[key] = seen.GetValueOrDefault(key) + 1;
            if (count > 1) key += "#" + count;
            var owner = owners.Count > 0 ? owners.GetValueOrDefault(r) : null;
            string origin = owner == null ? "手动" : owner.Patch >= 0 ? "本地修改" : owner.Subscription.Str("name", "订阅");
            string content = field == null ? Codec.PrettyJson(r) : field + " " + value + (r.Flag("no_resolve") ? " no_resolve" : "");
            var refs = field == "rule_set" ? new[] { value } : field == null ? RuleSetRefs(r).Distinct().ToArray() : Array.Empty<string>();
            foreach (var set in refs) references[set] = references.GetValueOrDefault(set) + 1;
            rules.Add(new Entry(rules.Count, r, type, value, target, origin,
                $"{content} {type} {target} {Label(target)} {origin}", key, owner, refs));
        }
    }
    private void CheckOwnership(JsonObject rule, bool subscription, int? edited = null)
    {
        // ownedRulePositions refuses to detach a block if a manual rule and a
        // subscription rule are identical. Avoid creating that conflict on save.
        if (rules.Any(other => other.Index != edited && subscription != (other.Owned != null) && JsonNode.DeepEquals(rule, other.Rule)))
            throw new InvalidOperationException("手动规则与订阅规则完全相同，更新时无法区分归属，请修改匹配条件或策略");
    }
    private IEnumerable<JsonObject> Scopes()
    {
        if (Kernel is JsonObject kernel) yield return kernel;
        if (Kernel.Get("routing") is JsonObject routing) yield return routing;
        foreach (var sub in ActiveSubscriptions()) if (sub["snapshot"] is JsonObject snap) yield return snap;
    }
    private IEnumerable<string> SetNames() => Scopes().SelectMany(x => x.Rows("rule_sets")).Select(x => x.Str("name")).Where(x => x != "").Distinct();
    private static bool ValidIP(string ip)
    {
        if (ip.Length is 0 or > 45 || !Regex.IsMatch(ip, @"^[a-fA-F0-9:.]+$") || !IPAddress.TryParse(ip, out _)) return false;
        return ip.Contains(':') || (ip.Split('.') is { Length: 4 } parts && parts.All(x => x.Length == 1 || !x.StartsWith('0')));
    }
    private void Validate(string field, string value)
    {
        static void Check(bool pass, string error) { if (!pass) throw new InvalidOperationException(error); }
        void Require(string key, string title) => Check(Scopes().Any(x => x[key] != null), $"使用 {title} 规则前请先在配置中设置 {title} 数据库");
        Check(value.Length > 0, "请填写匹配内容");
        switch (field)
        {
            case "ip_cidr": case "src_ip_cidr": case "ip_suffix":
                bool suffix = field == "ip_suffix";
                var pair = value.Split('/');
                Check(pair.Length == 2 && ValidIP(pair[0]) && Regex.IsMatch(pair[1], "^(0|[1-9][0-9]{0,2})$") &&
                    int.TryParse(pair[1], out int bits) && bits >= (suffix ? 1 : 0) && bits <= (pair[0].Contains(':') ? 128 : 32),
                    suffix ? "IP 后缀须为 ADDRESS/BITS（如 0.0.0.1/8）" : "IP 网段格式无效，请使用 CIDR 格式（如 192.168.0.0/16）");
                break;
            case "src_ip_asn": case "ip_asn":
                var digits = value.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? value[2..] : value;
                Check(digits.All(char.IsAsciiDigit) && uint.TryParse(digits, out var number) && number > 0, "ASN 须为数字（可选 AS 前缀，如 13335）");
                Require("asn", "ASN"); break;
            case "geoip": case "src_geoip":
                if (value.Equals("private", StringComparison.OrdinalIgnoreCase)) break;
                Check(Regex.IsMatch(value, "^[a-zA-Z]{2}$"), "GeoIP 须为两位国家代码（如 CN）或 private");
                Require("geoip", "GeoIP"); break;
            case "geosite": Require("geosite", "GeoSite"); break;
            case "dst_port": case "src_port": case "in_port":
                string[] items = value.Replace('/', ',').Split(',');
                Check(items.Length <= 64, "端口列表最多支持 64 项");
                foreach (string item in items)
                {
                    var p = item.Split('-');
                    Check(p.Length <= 2 && p.All(x => x.Length <= 5 && x.All(char.IsAsciiDigit) && ushort.TryParse(x, out ushort n) && n > 0) &&
                          int.Parse(p[0]) <= int.Parse(p[^1]), "端口须为 1–65535 的数字、范围（如 8000-9000）或逗号分隔列表");
                }
                break;
            case "network": Check(value.ToLowerInvariant() is "tcp" or "udp", "网络类型仅支持 tcp 或 udp"); break;
            case "protocol": Check(value.ToLowerInvariant() is "tls" or "http" or "quic", "应用协议仅支持 tls、http 或 quic"); break;
            case "in_type": Check(value.ToLowerInvariant() is "shadowsocks" or "anytls" or "trojan" or "socks5", "入站类型仅支持 shadowsocks、anytls、trojan 或 socks5"); break;
            case "process_name": Check(!value.Contains('/') && !value.Contains('\\'), "进程名只需填写文件名（如 chrome.exe），不能包含路径"); break;
            case "domain": case "domain_suffix": Check(!value.Contains('/') && !value.Any(char.IsWhiteSpace), "请直接填写域名（不含协议头或路径）"); break;
            case "rule_set": Check(SetNames().Contains(value), "未找到该名称的规则集，请先在规则集中定义"); break;
        }
    }
}
