using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class SettingsPage
{
    static string On(bool on) => on ? "开启" : "关闭";
    static string Address(string host, long port) => string.IsNullOrWhiteSpace(host) || port <= 0 ? "—"
        : (host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host) + ":" + port;
    static JsonArray Strings(IEnumerable<string> values)
    {
        var result = new JsonArray();
        foreach (string s in values) result.Add(s);
        return result;
    }
    static void PutText(JsonObject o, string key, string text)
    {
        var value = text.Trim();
        if (value == o.Str(key)) return;
        if (value.Length == 0) o.Remove(key); else o[key] = value;
    }
    static void PutNumber(JsonObject o, string key, string text, int max, string label, bool zeroOff = false)
    {
        text = text.Trim();
        if (text == o.Str(key) || zeroOff && o.Int(key) == 0 && text == "") return;
        if (text == "" || zeroOff && text == "0") { o.Remove(key); return; }
        Require(int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int v) && v > 0 && v <= max, $"{label}须为 1–{max}。");
        o[key] = v;
    }
    static void PutCheck(JsonObject o, string key, CheckBox box, bool fallback = false)
    {
        if (box.IsChecked == true != o.Flag(key, fallback)) o[key] = box.IsChecked == true;
    }
    static CheckBox Check(string title, bool value) => new() { Content = title, IsChecked = value };
    TextBox Field(string title, string placeholder, string value, bool multi = false)
    {
        var input = Input(placeholder, value, multi); input.Header = title;
        AutomationProperties.SetName(input, title);
        if (multi) { input.MinHeight = 120; input.MaxHeight = 240; }
        return input;
    }
    Task SaveClient(long revision, Action<JsonObject> patch) => C.Edit(doc => patch(doc["client"]!.AsObject()), revision);
    FrameworkElement Summary(string title, Func<string> value, Func<Task> edit, bool pref = false)
    {
        var action = ActionButton("编辑", edit, () => pref ? CanPrefer : CanEdit);
        AutomationProperties.SetName(action, "编辑" + title);
        var content = Live(() => (pref ? Pref : Client) == null ? "未连接" : value());
        return Section(title, content, action);
    }
    const string Gstatic = "https://www.gstatic.com/generate_204";
    const string Cloudflare = "https://cp.cloudflare.com/generate_204";
    string ProbePreset() => Client.Str("probe_url") switch
    {
        "" => "默认地址", Gstatic => "Gstatic HTTPS (204)", Cloudflare => "Cloudflare HTTPS (204)", _ => "自定义地址"
    };
    StackPanel lanPanel = null!;
    long lanRevision = -1;
    FrameworkElement NetworkPage()
    {
        lanPanel = Col(6); lanPanel.Visibility = Visibility.Collapsed;
        return Col(Gap,
            Summary("本地监听入口", () => Lines(
                $"HTTP   {Client.Int("http_port", 7890)}     ·     SOCKS5   {Client.Int("socks_port", 7891)}     ·     Mixed   {(Client.Int("mixed_port") > 0 ? Client.Str("mixed_port") : "关闭")}",
                $"IPv6 {On(Client.Flag("ipv6"))}   ·   允许局域网连接 {On(Client.Flag("allow_lan"))}"), EditPorts), lanPanel,
            Summary("TUN 排除网段", () => $"{Client.Strings("tun_exclude_cidrs").Count()} / 32 条 · IPv4 / IPv6 · 下次启用或重载时生效。" + (C.Portable ? " 使用 TUN 需正式安装。" : ""), EditExclude),
            Summary("系统代理绕过", () => (Pref.Str("proxy_bypass_mode") == "custom" ? "自定义绕过列表" : "沿用 Windows 原值，追加 *.local") + " · 下次启用系统代理生效。", EditBypass, true),
            Summary("节点测速参数", () => Lines(
                $"{ProbePreset()} · 并发 {Client.Str("probe_concurrency", "100")} · 单节点 {Client.Str("probe_timeout", "5s")} / 含前置链 {Client.Str("probe_round_timeout", "10s")}",
                $"切换节点时断开旧连接 {On(Client.Flag("close_on_switch", true))}   ·   统一延迟 {On(Client.Flag("unified_delay", true))}"), EditProbe),
            Setting("DNS 策略与上游", "设置 DNS 模式、服务器、分流与缓存。", Btn("DNS 设置", GoDns)));
    }
    Task GoDns() { C.Go("dns", "settings"); return Task.CompletedTask; }
    async Task ReadLan(bool force)
    {
        if (!force && C.Revision == lanRevision) return;
        lanRevision = C.Revision;
        lanPanel.Visibility = Visibility.Collapsed;
        if (!Client.Flag("allow_lan")) return;
        var ips = await C.Host("lan_addresses") as JsonArray;
        if (!Active || lanRevision != C.Revision || !Client.Flag("allow_lan")) return;
        var values = ips?.Select(n => n.TextValue()).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct().ToArray() ?? [];
        var entries = Col(7);
        foreach (var (key, title, def) in new[] { ("mixed_port", "Mixed", 0), ("http_port", "HTTP", 7890), ("socks_port", "SOCKS5", 7891) })
        {
            var port = Client.Int(key, def);
            if (port <= 0 || values.Length == 0) continue;
            var chooser = Pick(title + " 局域网接入地址", values.Select(ip => Address(ip, port)), 0);
            entries.Children.Add(Pair(Pair(Txt(title), chooser, 0, 1), IconBtn("\uE8C8", "复制 " + title + " 地址", () => {
                if (chooser.SelectedItem is string address) Copy(address);
                return Task.CompletedTask;
            })));
        }
        entries.Children.Add(Note(values.Length == 0 ? "未检测到可用局域网 IPv4 地址。" : "若局域网设备无法连接，请检查 Windows 防火墙入站规则。"));
        lanPanel.Children.Clear(); lanPanel.Children.Add(Section("局域网接入地址", entries));
        lanPanel.Visibility = Visibility.Visible;
    }
    async Task EditPorts()
    {
        long revision = C.Revision;
        var http = Field("HTTP 端口", "默认 7890", Client.Str("http_port"));
        var socks = Field("SOCKS5 端口", "默认 7891", Client.Str("socks_port"));
        var mixed = Field("混合端口（可选）", "留空或 0 为关闭", Client.Int("mixed_port") > 0 ? Client.Str("mixed_port") : "");
        var ipv6 = Check("允许 IPv6", Client.Flag("ipv6"));
        var lan = Check("允许局域网连接", Client.Flag("allow_lan"));
        await Dialog("本地监听入口", Col(10, Pair(http, socks, 1, 1), mixed,
            Note("端口范围 1–65535。混合端口同时支持 HTTP 和 SOCKS5。更改端口可能中断当前连接。"), ipv6, lan,
            Note("仅在可信网络中开启局域网连接。开启后，其他设备可通过本机 IP 使用代理。保存后可查看并复制接入地址。")),
            "确认保存网络参数", save: () => SaveClient(revision, client => {
                PutNumber(client, "http_port", http.Text, 65535, "HTTP 端口");
                PutNumber(client, "socks_port", socks.Text, 65535, "SOCKS5 端口");
                PutNumber(client, "mixed_port", mixed.Text, 65535, "混合端口", true);
                long h = client.Int("http_port", 7890), s = client.Int("socks_port", 7891), m = client.Int("mixed_port");
                Require(h != s && (m <= 0 || m != h && m != s), "监听端口不能重复。");
                PutCheck(client, "ipv6", ipv6); PutCheck(client, "allow_lan", lan);
            }));
    }

    static readonly string[] Reserved = ["198.18.0.0/30", "198.19.0.0/16", "fd4b:6174::/126", "fd4b:6174:6661::/112"];
    static string[] Cidrs(string text)
    {
        var cidrs = new List<string>();
        foreach (var token in Regex.Split(text, @"[,;\s]+").Where(t => t.Length > 0))
        {
            var v = token.Split('/');
            if (v.Length != 2 || v[1].Length > 3 || !int.TryParse(v[1], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix)
                || v[0].IndexOfAny(['[', ']', '%']) >= 0 || !IPAddress.TryParse(v[0], out var ip)
                || (!v[0].Contains(':') && !Regex.IsMatch(v[0], @"^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$")))
                throw new InvalidOperationException("无效的 CIDR 网段：" + token);
            int bits = ip.GetAddressBytes().Length * 8;
            Require(prefix >= 1 && prefix <= bits, $"不允许默认路由，前缀长度须为 1–{bits}：{token}");
            int length = prefix;
            if (ip.IsIPv4MappedToIPv6 && prefix >= 96) { ip = ip.MapToIPv4(); length -= 96; }
            Require(length > 0, "不能排除默认路由。");
            byte[] addr = ip.GetAddressBytes();
            foreach (var reserved in Reserved)
            {
                var split = reserved.Split('/'); var net = IPAddress.Parse(split[0]).GetAddressBytes();
                if (addr.Length != net.Length) continue;
                int n = Math.Min(length, int.Parse(split[1]));
                bool overlap = true;
                for (int i = 0; i < n; i += 8)
                    if (((addr[i / 8] ^ net[i / 8]) >> Math.Max(0, 8 - (n - i))) != 0) { overlap = false; break; }
                Require(!overlap, $"与 Kat TUN / FakeIP 保留网段 {reserved} 冲突：{token}");
            }
            var value = $"{v[0]}/{prefix}";
            if (!cidrs.Contains(value)) cidrs.Add(value);
            Require(cidrs.Count <= 32, "TUN 排除网段最多支持 32 条。");
        }
        return cidrs.ToArray();
    }
    async Task EditExclude()
    {
        long revision = C.Revision;
        var text = Field("排除 CIDR 网段", "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16", string.Join("\r", Client.Strings("tun_exclude_cidrs")), true);
        var count = Note("");
        void Validate()
        {
            try { count.Text = $"{Cidrs(text.Text).Length} / 32 条"; }
            catch (InvalidOperationException e) { count.Text = e.Message; }
        }
        Validate(); text.TextChanged += (_, _) => Validate();
        await Dialog("TUN 排除网段", Col(9, Note("每行或逗号分隔，支持 IPv4 / IPv6，不允许默认路由及 Kat 保留网段。排除的流量不经 TUN，下次启用或重载时生效。"), text, count),
            "确认保存排除网段", save: () => SaveClient(revision, client => {
                var values = Cidrs(text.Text);
                if (values.Length == 0) client.Remove("tun_exclude_cidrs"); else client["tun_exclude_cidrs"] = Strings(values);
            }));
    }
    async Task EditBypass()
    {
        var mode = Pick("绕过模式", ["沿用 Windows 原值", "自定义绕过列表"], Pref.Str("proxy_bypass_mode") == "custom" ? 1 : 0);
        var rules = Field("自定义绕过列表（分号分隔，支持 * 通配符）", "localhost;127.*;10.*;192.168.*;*.local;<local>", Pref.Str("proxy_bypass"), true);
        void Fit() => rules.Visibility = mode.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
        Fit(); mode.SelectionChanged += (_, _) => Fit();
        await Dialog("系统代理绕过", Col(10, Note("控制回环地址、局域网及指定域名是否绕过系统代理。继承模式会自动追加 *.local。下次启用系统代理生效。"), mode, rules),
            "保存绕过设置", save: () => {
                var text = rules.Text;
                Require(text.EnumerateRunes().Count() <= 32768 && !text.Any(char.IsControl), "绕过规则须不超过 32768 个字符，不能含换行等控制字符。");
                return SavePref(new { proxy_bypass_mode = mode.SelectedIndex == 1 ? "custom" : "inherit", proxy_bypass = text });
            });
    }

    static double Milliseconds(string raw, double fallback)
    {
        if (raw.Length == 0) return fallback;
        if (raw == "0") return 0;
        string text = raw.StartsWith('+') ? raw[1..] : raw;
        int total = 0; double result = 0;
        foreach (Match match in Regex.Matches(text, @"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)", RegexOptions.NonBacktracking))
        {
            if (total != match.Index || !double.TryParse(match.Groups[1].Value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value)) return double.NaN;
            result += value * (match.Groups[2].Value switch { "h" => 3600000, "m" => 60000, "s" => 1000, "ms" => 1, "ns" => .000001, _ => .001 });
            total += match.Length;
        }
        return total > 0 && total == text.Length ? result : double.NaN;
    }
    async Task EditProbe()
    {
        long revision = C.Revision;
        var close = Check("手动切换节点时断开该组的旧连接", Client.Flag("close_on_switch", true));
        var delay = Check("统一延迟", Client.Flag("unified_delay", true));
        var url = Field("手动测速 URL", Gstatic, Client.Str("probe_url"));
        var preset = Pick("测速预设", ["Gstatic HTTPS (204)", "Cloudflare HTTPS (204)", "自定义地址"], url.Text switch { Gstatic => 0, Cloudflare => 1, _ => 2 });
        preset.SelectionChanged += (_, _) => { if (preset.SelectedIndex is 0 or 1) url.Text = preset.SelectedIndex == 0 ? Gstatic : Cloudflare; };
        url.TextChanged += (_, _) => { if (url.Text != (preset.SelectedIndex == 0 ? Gstatic : Cloudflare)) preset.SelectedIndex = 2; };
        var timeout = Field("单节点超时", "5s", Client.Str("probe_timeout"));
        var round = Field("含前置链时限", "10s", Client.Str("probe_round_timeout"));
        var concurrent = Field("测速并发数（1–100）", "100", Client.Str("probe_concurrency"));
        await Dialog("节点测速参数", Col(10, close, delay, Note("统一延迟测量完整代理握手与 HTTP 往返耗时，排除复用偏差。"), preset, url,
            Pair(timeout, round, 1, 1), Note("使用 5s、800ms 等时间单位。留空恢复默认值。"), concurrent), "保存测速设置", save: () => SaveClient(revision, client => {
                double one = Milliseconds(timeout.Text.Trim(), 5000), all = Milliseconds(round.Text.Trim(), 10000);
                Require(one is >= 100 and <= 60000, "单节点超时须为 100ms–60s。");
                Require(all is >= 100 and <= 300000 && all >= one, "含前置链时限须为 100ms–300s，且不得小于单节点超时。");
                string address = url.Text.Trim();
                Require(address.Length == 0 || Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && uri.Host.Length > 0, "测速 URL 须为 HTTP(S) 地址。");
                PutCheck(client, "close_on_switch", close, true); PutCheck(client, "unified_delay", delay, true);
                PutText(client, "probe_url", address); PutText(client, "probe_timeout", timeout.Text); PutText(client, "probe_round_timeout", round.Text);
                PutNumber(client, "probe_concurrency", concurrent.Text, 100, "测速并发数");
            }));
    }
}
