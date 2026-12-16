using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using System.Net;
using System.Text.Json.Nodes;
using static Kat.Native.StyleKit;

namespace Kat.Native;

internal sealed partial class ConnectionsView
{
    Line? detail;
    string detailSignature = "";
    TextBlock transfer = null!;
    Button? generate;
    TextBlock Full(string text, bool muted = false)
    {
        var t = c.Label(text, 13.5, false, muted);
        t.TextTrimming = TextTrimming.None; t.TextWrapping = TextWrapping.Wrap; t.IsTextSelectionEnabled = true;
        return t;
    }
    FrameworkElement Field(string label, FrameworkElement body) => Stack(3, c.Label(label, 12, false, true), body);
    Button CopyButton(string label, string value) => btn(label, () => { copy(value); return Task.CompletedTask; });
    bool CanEdit => c.Connected && !c.Dirty && !c.Busy && c.Doc.Get("kernel") is JsonObject;

    // Reuse the detail while only counters or elapsed time change. In particular,
    // never steal focus from the user during a live update or rebuild its visual tree.
    void ShowDetail(Line line)
    {
        detail = line;
        var x = line.Data;
        var chain = x.Strings("chain").ToArray();
        string last = chain.LastOrDefault() ?? "";
        var proto = last == "" ? "" : c.Status.Rows("nodes").Concat(c.Doc.Get("kernel").Rows("outbounds"))
            .FirstOrDefault(n => n.Str("name") == last).Str("type");
        var ips = x.Strings("dest_ips").ToArray();
        var dest = Join(x.Str("dest_ip") is { Length: > 0 } ip ? ip : x.Flag("remote_dns") ? "远端解析" : "",
            x.Str("target") != Target(x) ? x.Str("target") : "", x.Flag("sniffed") ? "嗅探 SNI" : "",
            ips.Length > 1 ? "候选 " + string.Join(", ", ips) : "");
        var inbound = x.Str("inbound_kind", x.Str("inbound"));
        var source = Join(inbound switch { "tun" => "TUN", "system_proxy" => "系统代理(HTTP)", "socks" => "SOCKS", "http" => "HTTP", _ => inbound },
            x.Str("source_addr", x.Str("source")), x.Str("network").ToUpperInvariant());
        var process = Join(x.Str("process_path", x.Str("process_name", "未知")), x.Int("process_pid") > 0 ? "PID " + x.Int("process_pid") : "");
        var reason = Join(x.Str("error_text"), x.Str("code"), x.Str("error_stage"));
        bool rejected = x.Str("outcome") == "rejected";
        if (reason.Length == 0) reason = rejected ? "规则拦截连接" : x.Str("outcome") == "error" ? "连接中断" : "";
        var route = Join(string.Join(" → ", chain.Select(Label)), proto is "direct" or "reject" ? "" : proto.ToUpperInvariant());
        var signature = string.Join('\n', line.Key, line.Name, line.Message, dest, source, process, x.Str("rule"), route,
            x.Str("dns_ms"), x.Str("dial_ms"), x.Str("handshake_ms"), reason, line.Tone, line.Instance, line.ActiveId.ToString(), line.Close != null ? "close" : "");
        if (detailSignature != signature)
        {
            detailSignature = signature; generate = null;
            if (line.Message != null)
            {
                var text = line.Message;
                detailHost.Child = c.Surface(Stack(9, Full(text), CopyButton("复制详情", text)), 13);
                return;
            }
            var resolution = Field("目标与解析", Full(Join(Target(x), dest.Length == 0 ? "直接目标" : dest)));
            var origin = Field("入站与来源", Full(source.Length > 0 ? source : "—"));
            var rule = Field("命中规则", Full(x.Str("rule", "—")));
            var program = Field("进程路径", Full(process));
            transfer = Full("");
            bool wide = c.BodyWidth > 700;
            var content = Stack(10,
                wide ? Columns(resolution,origin,1.2,1) : Stack(8,resolution,origin),
                wide ? Columns(program,rule,1.2,1) : Stack(8,program,rule), Field("流量与耗时",transfer));
            if (Timing(x) is { } timing) content.Children.Add(Field("建连时间线",timing));
            if (reason.Length > 0)
                content.Children.Add(Columns(Field(rejected ? "已拒绝" : "异常原因", Full(reason)), CopyButton("复制原因",reason)));
            var result = Stack(10,content);
            var group = chain.FirstOrDefault(h => c.Doc.Get("kernel").Rows("groups").Any(g => g.Str("name") == h));
            var hops = Field("出口链路", Full(route.Length > 0 ? route : "—"));
            if (group != null) result.Children.Add(Columns(hops, btn("查看策略", () => { c.Go("policies",group); return Task.CompletedTask; })));
            else result.Children.Add(hops);
            generate = btn("生成规则", () => CanEdit && active() && detail?.Key == line.Key
                ? RulesPage.AddFromFlow(c,(JsonObject)detail.Data.DeepClone()) : Task.CompletedTask, true);
            var actions = Horizontal(6,generate,CopyButton("复制目标",Target(x)));
            var buttons = Stack(6,actions);
            if (line.Close != null)
            {
                var close = btn("断开连接", () => detail?.Key == line.Key && detail.Close != null ? detail.Close() : Task.CompletedTask);
                if (c.BodyWidth > 420) actions.Children.Add(close); else buttons.Children.Add(close);
            }
            if (line.ActiveId > 0)
            {
                var locate = btn("定位连接", () => { c.Go("connections", ConnectionsPage.Link(line.ActiveId,line.Instance)); return Task.CompletedTask; });
                if (c.BodyWidth > 420) actions.Children.Add(locate); else buttons.Children.Add(locate);
            }
            result.Children.Add(buttons);
            detailHost.Child = c.Surface(result, 12);
        }
        if (line.Message != null) return;
        if (generate != null) generate.IsEnabled = CanEdit;
        string when = Clock(x.Str("start", x.Str("time")),date:true);
        if (x.Str("end") is { Length: > 0 } end) when += " → " + Clock(end,date:true);
        transfer.Text = Join("↑ " + Display.Bytes(x.Num("up")), "↓ " + Display.Bytes(x.Num("down")), when,
            x.Num("duration_ms") is double duration ? Display.Duration(duration) : "");
    }

    FrameworkElement? Timing(JsonObject x)
    {
        var parts = new[] { (Name:"DNS",Ms:x.Num("dns_ms"),Color:0x4285DBu), (Name:"建连",Ms:x.Num("dial_ms"),Color:0x219D8Du),
            (Name:"握手",Ms:x.Num("handshake_ms"),Color:0x9C73DCu) }.Where(p => p.Ms >= 0).ToArray();
        if (parts.Length == 0) return null;
        var bar = new Grid { ColumnSpacing = 3, Height = 7 };
        var legend = new List<string>();
        double total = parts.Sum(p => p.Ms!.Value);
        foreach (var p in parts)
        {
            double ms = p.Ms!.Value;
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(total == 0 ? 1 : Math.Max(.04, ms / total), GridUnitType.Star) });
            var seg = new Border { Background = ColorOf(p.Color), CornerRadius = new CornerRadius(3) };
            string caption = $"{p.Name} {ms:0} ms";
            ToolTipService.SetToolTip(seg, caption); legend.Add(caption);
            Grid.SetColumn(seg,bar.Children.Count); bar.Children.Add(seg);
        }
        return Stack(5,bar,Full(string.Join("      ",legend)));
    }

    internal static string HostPart(string endpoint)
    {
        string s = endpoint.Trim();
        if (s.StartsWith('[') && s.IndexOf(']') is int end && end > 0) return s[1..end];
        if (s.IndexOf(':') is int colon && colon > 0 && colon == s.LastIndexOf(':')) return s[..colon];
        return s;
    }
    internal static bool PlainIP(string addr) => addr.IndexOfAny(['[',']','%']) < 0 && IPAddress.TryParse(addr, out _) &&
        (addr.Contains(':') || (addr.Split('.') is { Length: 4 } octets && octets.All(s => byte.TryParse(s,out var b) && s == b.ToString())));
}
