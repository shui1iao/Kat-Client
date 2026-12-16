using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Windows.System;

namespace Kat.Native;

internal sealed partial class DnsPage
{
    private const string QueryHint = "输入域名或粘贴网站链接，按回车查看解析地址与上游耗时";
    private Button queryToggle = null!, querySubmit = null!;
    private TextBox queryInput = null!;
    private ComboBox queryType = null!;
    private Flyout queryBody = null!;
    private StackPanel queryResult = null!;
    private TextBlock queryNotice = null!;
    private long queryVersion;
    private bool querying, queryOpen;

    private void BuildQuery()
    {
        queryToggle = Btn("解析", () => { ShowQuery(!queryOpen); return Task.CompletedTask; }, false, "\uE945");
        ToolTipService.SetToolTip(queryToggle, "DNS 解析测试");
        queryInput = Input("example.com / https://...");
        AutomationProperties.SetName(queryInput, "解析测试域名或链接");
        queryType = Pick("解析记录类型", new[] { "A + AAAA", "仅 A", "仅 AAAA" }, 0);
        querySubmit = Btn("解析", Query, true);
        var close = IconBtn("\uE711", "关闭解析测试", () => { ShowQuery(false); return Task.CompletedTask; });
        queryNotice = Note(QueryHint);
        queryResult = Col(5, queryNotice);
        var form = Col(9, Pair(Txt("DNS 解析测试", 14, true), close),
            Split(queryInput, Row(7, queryType, querySubmit), 1, 0, 440), queryResult);
        var presenter = new Style(typeof(FlyoutPresenter));
        presenter.Setters.Add(new Setter(FrameworkElement.MaxWidthProperty,510d));
        presenter.Setters.Add(new Setter(Control.CornerRadiusProperty,new CornerRadius(12)));
        queryBody = new Flyout { Content = form, FlyoutPresenterStyle = presenter };
        queryBody.Opened += (_,_) => queryInput.Focus(FocusState.Programmatic);
        queryBody.Closed += (_,_) => {
            queryOpen = false;
            if (querying) InvalidateQuery();
        };
        queryInput.TextChanged += (_, _) => InvalidateQuery();
        queryType.SelectionChanged += (_, _) => InvalidateQuery();
        queryInput.KeyDown += (_, args) =>
        {
            if (args.Key == VirtualKey.Enter && querySubmit.IsEnabled)
            {
                args.Handled = true;
                _ = Run(Query);
            }
            else if (args.Key == VirtualKey.Escape)
            {
                args.Handled = true;
                ShowQuery(false);
                queryToggle.Focus(FocusState.Keyboard);
            }
        };
    }

    private void ShowQuery(bool show)
    {
        queryOpen = show;
        if (show)
        {
            ((FrameworkElement)queryBody.Content).Width = Math.Clamp(Width - 56,240,446);
            queryBody.ShowAt(queryToggle);
        }
        else
        {
            queryBody.Hide();
            if (querying) InvalidateQuery();
        }
    }

    private void InvalidateQuery()
    {
        queryVersion++;
        querying = false;
        QueryMessage(QueryHint);
        SyncQuery();
    }

    private void SyncQuery()
    {
        queryToggle.IsEnabled = C.Running;
        queryInput.IsEnabled = queryType.IsEnabled = C.Running && !querying;
        querySubmit.IsEnabled = C.Running && !querying && !string.IsNullOrWhiteSpace(queryInput.Text);
        querySubmit.Content = querying ? "解析中…" : "解析";
    }

    private void QueryMessage(string message)
    {
        if (queryResult.Children.Count > 1) queryResult.Children.RemoveAt(1);
        if (queryNotice.Text != message) queryNotice.Text = message;
    }

    private async Task Query()
    {
        if (!Alive || !C.Running || querying || !queryOpen) return;
        var version = ++queryVersion;
        try
        {
            var name = QueryName(queryInput.Text);
            var type = queryType.SelectedIndex switch { 1 => "A", 2 => "AAAA", _ => "both" };
            querying = true;
            SyncQuery();
            QueryMessage("正在通过当前 DNS 链路查询…");
            var reply = await C.Core("dns.query", new { name, type }) as JsonObject
                ?? throw new InvalidOperationException("解析结果响应无效");
            if (!Alive || version != queryVersion) return;
            if (!C.Running) { InvalidateQuery(); return; }
            if (reply.Get("addresses") is not JsonArray) throw new InvalidOperationException("解析结果响应不完整");
            var addresses = reply.Rows("addresses").Select(x => (Type: x.Str("type"), Address: x.Str("addr").Trim()))
                .Where(x => x.Address != "")
                .Select(x => (x.Type.Length > 0 ? x.Type : InferType(x.Address), x.Address)).ToArray();
            var elapsed = reply.Flag("cached") ? "缓存命中" : $"{reply.Int("duration_ms")} ms";
            var domain = reply.Str("name");
            QueryMessage($"{(domain.Length > 0 ? domain : name)} · {ServerName(reply.Str("server"))} · {elapsed}");
            var empty = reply.Str("server") == "IPv6 已关闭" ? "请开启 IPv6 后再查询 AAAA 记录" : "上游返回空记录，当前类型无可用地址";
            queryResult.Children.Add(addresses.Length == 0 ? Note(empty) : AddressList(addresses));
            if (!paused) _ = Run(() => Refresh(true));
        }
        catch (Exception ex)
        {
            if (Alive && version == queryVersion) QueryMessage(ex.Message);
        }
        finally
        {
            if (Alive && version == queryVersion)
            {
                querying = false;
                SyncQuery();
            }
        }
    }

    private static bool IsIp(string text)
    {
        if (!text.Contains(':'))
            return text.Split('.') is { Length: 4 } parts && parts.All(p => p.Length is > 0 and <= 3 &&
                (p.Length == 1 || p[0] != '0') && p.All(char.IsAsciiDigit) && byte.TryParse(p, out _));
        if (text.StartsWith('[') && text.EndsWith(']')) text = text[1..^1];
        if (text.Contains('[') || text.Contains(']')) return false;
        var zone = text.IndexOf('%');
        if (zone >= 0)
        {
            if (!Regex.IsMatch(text[(zone + 1)..], "^[A-Za-z0-9._-]+$")) return false;
            text = text[..zone];
        }
        return IPAddress.TryParse(text, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
    }

    private static bool ValidHost(string host) => host.Length is > 0 and <= 253 && host.Split('.').All(label =>
        label.Length is > 0 and <= 63 && label[0] != '-' && label[^1] != '-' && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'));

    // Only the normalized hostname is sent to the core, never credentials, ports, path or query text.
    private static string QueryName(string raw)
    {
        const string invalid = "请输入有效的域名或网站链接";
        const string ipError = "已是 IP 地址，无需 DNS 解析";
        var text = raw.Trim();
        if (text.Length == 0) throw new FormatException("请输入域名或网站链接");
        if (text.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))) throw new FormatException("输入包含空白或无效控制字符");
        if (text.Contains('\\')) throw new FormatException(invalid);
        if (IsIp(text)) throw new FormatException(ipError);
        var prefix = Regex.Match(text, @"^[a-zA-Z][a-zA-Z0-9+.-]*://");
        var relative = text.StartsWith("//", StringComparison.Ordinal);
        var wrapped = prefix.Success || relative;
        if (wrapped)
        {
            var start = relative ? 2 : prefix.Length;
            if (text.Length == start || text[start] == '/') throw new FormatException("网站链接缺少有效主机名");
        }
        else if (Regex.IsMatch(text, @"^[a-zA-Z][a-zA-Z0-9+.-]*:(?![0-9]+(?:[/?#]|$))"))
            throw new FormatException(invalid);
        var candidate = text;
        var containsUrl = wrapped || text.IndexOfAny(['/', '?', '#', ':']) >= 0;
        if (containsUrl || text.Any(c => c > 127))
        {
            var url = prefix.Success ? text : relative ? "https:" + text : "https://" + text;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed) || parsed.Host.Length == 0)
                throw new FormatException(wrapped ? "网站链接格式无效，请检查后重试" : invalid);
            if (parsed.Scheme is not ("http" or "https" or "ws" or "wss" or "ftp"))
                throw new FormatException("仅支持常见网页链接或域名");
            try { candidate = parsed.IdnHost; }
            catch (UriFormatException) { throw new FormatException(invalid); }
        }
        candidate = candidate.TrimEnd('.').ToLowerInvariant();
        if (IsIp(candidate)) throw new FormatException(containsUrl ? "链接主机" + ipError : ipError);
        if (!ValidHost(candidate)) throw new FormatException(invalid);
        return candidate;
    }
}
