using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class SettingsPage
{
    JsonNode? Sniff => Client.Get("sniff");
    const string DefaultSkip = "+.push.apple.com, Mijia Cloud, +.io.mi.com, +.cloudflare-ech.com";
    FrameworkElement SniffPage()
    {
        string Specs() => Lines(
            $"启用流量域名嗅探：{On(Sniff.Flag("enabled", true))}   ·   用嗅探域名覆盖目标地址：{On(Sniff.Flag("override_destination", true))}",
            $"TCP：{Sniff.Str("tcp_ports", "默认")}   ·   UDP：{Sniff.Str("udp_ports", "默认")}   ·   首包等待：{Sniff.Str("timeout", "默认")}",
            Sniff.Get("skip_domain") is JsonArray list ? $"自定义跳过列表：{list.Count} 项" : "默认跳过：" + DefaultSkip);
        return Col(Gap, Summary("域名嗅探", Specs, EditSniff),
            Section("支持协议", Col(7, Txt("TLS SNI    ·    HTTP Host    ·    QUIC SNI", 14, true),
                Note("从纯 IP 连接的首包握手中提取真实访问域名以匹配域名规则。超过等待上限未收到首包则按目标 IP 转发。"),
                Note("开启覆盖后，远端节点将直接收到域名并解析。局域网 IP 始终保留原地址。"))),
            Setting("DNS 策略与上游", "系统或自定义 DNS、上游服务器、分流与缓存。", Btn("DNS 设置", GoDns)));
    }
    static void CheckPorts(string ports)
    {
        if (ports is "" or "none") return;
        var items = ports.Replace('/', ',').Split(',');
        Require(ports.Length <= 1024 && items.Length <= 64, "嗅探端口列表最多 64 项、1024 字节。");
        foreach (var item in items)
        {
            var m = Regex.Match(item, @"^([0-9]{1,5})(?:-([0-9]{1,5}))?$");
            Require(m.Success, "请输入 1–65535 端口、升序范围或 none。");
            var start = int.Parse(m.Groups[1].Value);
            var end = m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : start;
            Require(start > 0 && end >= start && end <= 65535, "嗅探端口须在 1–65535 之间，范围须为升序。");
        }
    }
    static string[] SkipDomains(string text)
    {
        var items = text.Split(new[] { ',', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Require(items.Length <= 128, "跳过列表最多 128 项。");
        foreach (var item in items)
        {
            Require(!item.Any(char.IsControl) && new UTF8Encoding(false, true).GetByteCount(item) <= 253, "每项须为 1–253 字节且不含控制字符。");
            int prefix = item.StartsWith("+.") || item.StartsWith("*.") ? 2 : item.StartsWith('.') ? 1 : 0;
            Require(prefix == 0 || item[prefix..].TrimEnd('.').Trim().Length > 0, "后缀规则不能为空。");
        }
        return items;
    }
    async Task EditSniff()
    {
        long revision = C.Revision;
        var enabled = Check("启用流量域名嗅探", Sniff.Flag("enabled", true));
        var tcp = Field("TCP 嗅探端口", "80,443,8080,8443", Sniff.Str("tcp_ports"));
        var udp = Field("UDP 嗅探端口（QUIC）", "443", Sniff.Str("udp_ports"));
        var ms = Milliseconds(Sniff.Str("timeout"), 0);
        string initialWait = ms > 0 ? ms.ToString("0.######", CultureInfo.InvariantCulture) : "";
        var wait = Field("首包等待上限（1–2000 毫秒）", "300", initialWait);
        var replace = Check("用嗅探域名覆盖目标地址", Sniff.Flag("override_destination", true));
        bool custom = Sniff.Get("skip_domain") is JsonArray;
        var mode = Pick("跳过域名模式", ["默认跳过列表", "自定义跳过列表"], custom ? 1 : 0);
        var list = Field("跳过域名（每行或逗号分隔）", "可留空，自定义空列表不使用默认项", string.Join("\r", Sniff.Strings("skip_domain")), true);
        string initialList = list.Text;
        var hint = Note("默认跳过：" + DefaultSkip);
        void Update()
        {
            bool on = enabled.IsChecked == true;
            tcp.IsEnabled = udp.IsEnabled = wait.IsEnabled = replace.IsEnabled = on;
            mode.IsEnabled = list.IsEnabled = on && replace.IsChecked == true;
            list.Visibility = mode.SelectedIndex == 1 ? Visibility.Visible : Visibility.Collapsed;
            hint.Visibility = mode.SelectedIndex == 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        enabled.Click += (_, _) => Update(); replace.Click += (_, _) => Update(); mode.SelectionChanged += (_, _) => Update(); Update();
        var form = Col(10, enabled, Note("端口以逗号分隔，可写范围 8000-8100，填 none 不嗅探该协议。留空恢复默认值。"),
            tcp, udp, wait, replace, Note("覆盖时由远端解析域名。局域网 IP 始终保留原地址。"), mode, hint, list);
        await Dialog("域名嗅探", form, "保存嗅探设置", save: () => SaveClient(revision, client => {
            var sniff = client["sniff"] as JsonObject;
            if (sniff == null) client["sniff"] = sniff = new JsonObject();
            sniff["enabled"] = enabled.IsChecked == true;
            sniff["override_destination"] = replace.IsChecked == true;
            CheckPorts(tcp.Text.Trim()); CheckPorts(udp.Text.Trim());
            PutText(sniff, "tcp_ports", tcp.Text); PutText(sniff, "udp_ports", udp.Text);
            string raw = wait.Text.Trim();
            if (raw != initialWait)
            {
                Require(raw == "" || decimal.TryParse(raw, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var timeout) && timeout is >= 1 and <= 2000, "等待首包须为 1–2000 毫秒。");
                PutText(sniff, "timeout", raw.Length == 0 ? "" : raw + "ms");
            }
            // Absence means the built-in defaults; [] means an explicit empty override.
            if (mode.SelectedIndex == 0) sniff.Remove("skip_domain");
            else if (!custom || list.Text != initialList) sniff["skip_domain"] = Strings(SkipDomains(list.Text));
        }));
    }
}
