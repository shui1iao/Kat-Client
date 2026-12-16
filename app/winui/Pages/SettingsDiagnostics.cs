using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class SettingsPage
{
    bool diagnosticBusy;
    StackPanel report = null!;
    FrameworkElement DiagnosticsPanel()
    {
        report = Col(8, Note("读取诊断摘要…"));
        var retention = PrefOptions("日志保留时长", "log_retention_days", ["1 天", "7 天", "30 天"], ["1", "7", "30"], "7", true);
        var refresh = ActionButton("刷新诊断", ReadDiagnostics, () => !diagnosticBusy);
        var export = Btn("导出诊断文件", async () => {
            var result = await C.Host("diagnostics_export");
            if (Active && result.Flag("saved")) Toast("诊断文件已保存。");
        }, true);
        return Section("日志保留与诊断包", Col(10,
            Setting("日志保留时长", "仅保存精简诊断，最多 16 MiB。", retention),
            Split(Row(6, refresh, export), Btn("查看诊断事件", () => { C.Go("logs", "events"); return Task.CompletedTask; }), 1, 0, 420),
            report,
            Setting("连通性检测网址", "在概览中手动检测时使用。", ActionButton("管理网址", EditDiagnosticUrls, () => CanPrefer))));
    }
    async Task ReadDiagnostics()
    {
        if (!Active || diagnosticBusy) return;
        diagnosticBusy = true; Sync();
        try
        {
            var data = await C.Host("diagnostics_get");
            if (!Active) return;
            Require(data is JsonObject, "未收到诊断摘要。");
            var core = data.Get("core"); var net = data.Get("network"); var counts = data.Get("counts");
            var version = Col(5, Txt("客户端与内核", 14, true), Note(Lines(
                $"客户端：{data.Str("app_version", "—")}   ·   平台：{data.Str("platform", "—")}",
                $"内核：{core.Str("core_version", "—")}   ·   {State(core)}",
                $"运行时长：{Display.Duration(core.Num("uptime_ms"))}",
                $"构建：{core.Str("build_commit", "—")}")));
            var status = Col(5, Txt("网络与配置", 14, true), Note(Lines(
                $"系统代理 / TUN：{State(net.Get("system_proxy"))} / {State(net.Get("tun"))}   ·   服务：{State(net.Get("service"))}",
                data.Get("local") == null ? "本地入口：未连接" : Listeners(data.Get("local")),
                "节点 / 组 / 规则 / 订阅：" + string.Join(" / ", new[] { "nodes", "groups", "rules", "providers" }.Select(k => counts.Str(k, "—"))))));
            report.Children.Clear(); report.Children.Add(Split(version, status, 1, 1, 660));
            var codes = data.Strings("errors").ToArray();
            if (codes.Length != 0) report.Children.Add(Note("历史异常记录：" + string.Join(" · ", codes)));
        }
        catch (Exception e)
        {
            if (Active) { report.Children.Clear(); report.Children.Add(Note("无法读取诊断摘要：" + e.Message)); }
        }
        finally { diagnosticBusy = false; Sync(); }
    }
    async Task EditDiagnosticUrls()
    {
        var text = Field("自定义检测网址（每行一个）", "https://", string.Join("\r", Pref.Strings("diagnostic_urls")), true);
        await Dialog("连通性检测网址", Col(8, Note("最多 16 个 HTTPS 网址，每项不超过 2048 字节。请勿包含账号、密码或片段。保存不会发起请求。"), text), "保存网址", save: () => {
            var urls = new List<string>();
            foreach (string value in text.Text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                Require(value.StartsWith("https://", StringComparison.Ordinal) && Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.Host.Length != 0
                    && value.IndexOfAny(['@', '#', '\\']) < 0 && !value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)) && Encoding.UTF8.GetByteCount(value) <= 2048,
                    $"第 {urls.Count + 1} 个网址无效，请检查格式和长度。");
                Require(!urls.Contains(value), "网址已存在。");
                urls.Add(value);
            }
            Require(urls.Count <= 16, "最多可添加 16 个检测网址。");
            return SavePref(new { diagnostic_urls = urls });
        });
    }
}
