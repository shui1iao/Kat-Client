using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Windows.System;

namespace Kat.Native;

internal sealed partial class DnsPage
{
    private const int MaxServers = 16;
    private const string RetiredWarning = "此配置包含已停用的高级 DNS，请选择系统 DNS 或自定义 DNS 后保存";
    private static readonly string[] RetiredKernel = ["hosts", "rules", "nameserver-policy"];
    private static readonly string[] RetiredTun = ["remote", "fake_ip", "fake_ip_filter"];
    private sealed record Settings(bool Custom, string[] Servers, bool Respect, string Cache, bool Advanced);
    private Settings? baseline;
    private long draftRevision;
    private bool binding, saving;
    private TextBlock summary = null!, warning = null!, validation = null!, saveError = null!;
    private FrameworkElement settingsForm = null!, customGroup = null!;
    private StackPanel serverRows = null!;
    private Button addServer = null!, saveDns = null!, cancelDns = null!;
    private ComboBox mode = null!;
    private TextBox capacityBox = null!;
    private ToggleSwitch respect = null!;
    private readonly List<TextBox> servers = [];

    private FrameworkElement BuildSettings()
    {
        summary = Note("");
        warning = Note("");
        validation = Note("");
        saveError = Note("");
        Message(saveError, "");
        mode = Pick("请选择 DNS", new[] { "系统 DNS", "自定义 DNS" }, -1, _ => Edited());
        mode.MinWidth = 144;
        AutomationProperties.SetName(mode, "DNS 模式");
        var modeRow = Setting("DNS 模式", "TUN 开启时接管普通 DNS 并返回真实 IP；仅系统代理时不接管应用 DNS", mode);
        addServer = Btn("添加 DNS", () =>
        {
            if (!saving && servers.Count < MaxServers)
            {
                RenderServers(Values().Append("").ToArray(), servers.Count);
                Edited();
            }
            return Task.CompletedTask;
        }, false, "\uE710");
        serverRows = Col(6);
        var list = Col(9, Pair(Note("最多 16 个上游，支持 IP、域名及 UDP、TCP、TLS、HTTPS 地址"), addServer), serverRows);
        respect = Switch("上游 DNS 遵循分流规则", false, _ => { Edited(); return Task.CompletedTask; });
        var respectRow = Setting("上游 DNS 遵循分流规则", "自定义 DNS 上游按路由规则走代理或直连，避免海外解析超时", respect);
        customGroup = Col(8, Txt("上游 DNS 服务器", 14, true), list, respectRow);
        capacityBox = Input("默认 256");
        capacityBox.Width = 120;
        AutomationProperties.SetName(capacityBox, "DNS 缓存条数");
        capacityBox.TextChanged += (_, _) => Edited();
        capacityBox.KeyDown += SaveOnEnter;
        var cacheRow = Setting("DNS 缓存条数", "内核解析缓存容量上限（0–4096）；0 关闭缓存，留空恢复默认", capacityBox);
        cancelDns = Btn("取消更改", async () =>
        {
            if (Changed && await Confirm("取消更改？", "将丢弃未保存的 DNS 设置并恢复已接受的配置。", "取消更改") && Alive)
                BindSettings(ReadSettings());
            if (Alive) SyncLater();
        });
        saveDns = Btn("保存 DNS", SaveSettings, true);
        var fields = Col(7, modeRow, customGroup, cacheRow, validation, saveError, Row(8, cancelDns, saveDns));
        settingsForm = Section("DNS 策略与上游", fields);
        var links = Row(7,
            Btn("域名嗅探", () => NavigateFromSettings("settings", "dns"), false, "\uE713"),
            Btn("分流规则", () => NavigateFromSettings("rules", "rules"), false, "\uE8A9"));
        return Col(Gap, warning, settingsForm, links);
    }

    private async Task NavigateFromSettings(string page, string target)
    {
        if (Alive && !saving) C.Go(page, target);
        await Task.CompletedTask;
    }

    private void SaveOnEnter(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Enter || !saveDns.IsEnabled) return;
        args.Handled = true;
        _ = Run(SaveSettings);
    }

    private Settings ReadSettings()
    {
        var dns = C.Doc.Get("kernel").Get("dns") as JsonObject;
        var tun = C.Doc.Get("client").Get("tun_dns") as JsonObject;
        var legacy = dns.Str("server");
        var entries = dns.Strings("servers").ToArray();
        if (entries.Length == 0 && legacy is not ("" or "system")) entries = [legacy];
        var custom = entries.Length > 0 && !(entries.Length == 1 && entries[0] == "system");
        var advanced = dns != null && RetiredKernel.Any(dns.ContainsKey) || tun != null && RetiredTun.Any(tun.ContainsKey);
        return new Settings(custom, entries, dns.Flag("respect_rules"), dns.Str("cache_entries"), advanced);
    }

    private void BindSettings(Settings saved)
    {
        binding = true;
        try
        {
            baseline = saved;
            draftRevision = C.Revision;
            mode.SelectedIndex = saved.Advanced ? -1 : saved.Custom ? 1 : 0;
            respect.IsOn = saved.Respect;
            capacityBox.Text = saved.Cache;
            RenderServers(saved.Servers);
            Message(saveError, "");
        }
        finally { binding = false; }
        SettingsState();
    }

    private void SyncSettings()
    {
        var available = C.Doc.Get("kernel") is JsonObject;
        settingsForm.Visibility = Visible(available);
        if (!available)
        {
            Message(summary, "未连接");
            Message(warning, "");
            return;
        }
        // A background reload must never replace controls while a draft is being edited.
        if (!saving && (baseline == null || draftRevision != C.Revision && !Changed)) BindSettings(ReadSettings());
        var saved = draftRevision == C.Revision && baseline != null ? baseline : ReadSettings();
        var modeText = saved.Custom ? $"自定义上游 ({saved.Servers.Length})" : "系统 DNS";
        var tunText = C.Network.Get("tun").Flag("enabled") ? "TUN 已接管 DNS" : "TUN 未开启";
        var ipv6Text = C.Doc.Get("client").Flag("ipv6") ? "IPv6 已开启" : "IPv6 已关闭";
        Message(summary, $"{modeText} · {tunText} · {ipv6Text}");
        SettingsState();
    }

    private string[] Values() => servers.Select(x => x.Text).ToArray();
    private bool RewriteServers => baseline != null && (
        (baseline.Advanced ? mode.SelectedIndex >= 0 : (mode.SelectedIndex == 1) != baseline.Custom) ||
        mode.SelectedIndex == 1 && !Values().SequenceEqual(baseline.Servers));
    internal bool HasDraft => Changed || saving;
    private bool Changed => baseline != null && (RewriteServers || mode.SelectedIndex == 1 && baseline.Respect != respect.IsOn || baseline.Cache != capacityBox.Text);

    private void Edited()
    {
        if (binding || baseline == null || saving) return;
        Message(saveError, "");
        SettingsState();
    }

    private void SettingsState()
    {
        if (baseline == null) return;
        var changed = Changed;
        var conflict = draftRevision != C.Revision && changed;
        Message(warning, conflict ? "配置已在别处更新。当前输入已保留，请先取消更改，再基于新配置编辑。" :
            !C.Connected ? "未连接" : C.Dirty ? "原文有未保存草稿" : mode.SelectedIndex < 0 ? RetiredWarning : "");
        customGroup.Visibility = Visible(mode.SelectedIndex == 1);
        var issue = ValidationError();
        Message(validation, issue);
        cancelDns.IsEnabled = changed && !saving;
        saveDns.Content = saving ? "保存中…" : "保存 DNS";
        saveDns.IsEnabled = !saving && !clearing && !C.Busy && !C.Dirty && C.Connected && changed && !conflict && mode.SelectedIndex >= 0 && issue == "";
        mode.IsEnabled = capacityBox.IsEnabled = serverRows.IsHitTestVisible = !saving;
        foreach (var field in servers) field.IsReadOnly = saving;
        respect.IsEnabled = !saving && C.Connected;
        addServer.IsEnabled = !saving && servers.Count < MaxServers;
    }

    private void RenderServers(string[] entries, int focus = -1)
    {
        servers.Clear();
        serverRows.Children.Clear();
        if (entries.Length == 0) serverRows.Children.Add(Note("尚未添加 DNS 服务器"));
        for (int i = 0; i < entries.Length; i++)
        {
            int index = i;
            var input = Input("例如 1.1.1.1、tls://dns.google 或 https://dns.google/dns-query", entries[i]);
            AutomationProperties.SetName(input, $"DNS 服务器 {i + 1}");
            input.TextChanged += (_, _) => Edited();
            input.KeyDown += SaveOnEnter;
            servers.Add(input);
            var up = IconBtn("\uE74A", $"上移 DNS {i + 1}", () => MoveServer(index, -1));
            var down = IconBtn("\uE74B", $"下移 DNS {i + 1}", () => MoveServer(index, 1));
            up.IsEnabled = i > 0;
            down.IsEnabled = i + 1 < entries.Length;
            var remove = IconBtn("\uE74D", $"删除 DNS {i + 1}", async () =>
            {
                if (saving || !await Confirm("删除 DNS？", $"从上游列表移除第 {index + 1} 项？保存 DNS 后生效。", "删除") || !Alive || saving) return;
                if (index >= servers.Count || servers[index] != input) return;
                var rest = Values().Where((_, n) => n != index).ToArray();
                RenderServers(rest, Math.Min(index, rest.Length - 1));
                Edited();
            });
            serverRows.Children.Add(Pair(input, Row(3, up, down, remove), gap: 5));
        }
        if (focus >= 0 && focus < servers.Count) servers[focus].Focus(FocusState.Programmatic);
    }

    private Task MoveServer(int from, int step)
    {
        var to = from + step;
        if (saving || to < 0 || to >= servers.Count) return Task.CompletedTask;
        var values = Values();
        (values[from], values[to]) = (values[to], values[from]);
        RenderServers(values, to);
        Edited();
        return Task.CompletedTask;
    }

    private string ValidationError()
    {
        var raw = capacityBox.Text.Trim();
        if (raw != "" && (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int size) || size is < 0 or > 4096))
            return "DNS 缓存须为 0–4096";
        if (mode.SelectedIndex != 1 || !RewriteServers) return "";
        var values = Values().Select(x => x.Trim()).ToArray();
        if (values.Length == 0 || values.Any(x => x == "")) return "请填写 DNS 服务器";
        if (values.Length > MaxServers) return "上游 DNS 服务器最多 16 个";
        if (values.Contains("system")) return values.Length == 1 ? "" : "系统 DNS 不能与自定义服务器混用";
        for (int i = 0; i < values.Length; i++)
            if (!ValidServer(values[i])) return $"第 {i + 1} 个 DNS 服务器格式无效。使用 IP、域名或 udp://、tcp://、tls://、https:// 地址；HTTPS 需要路径。";
        return "";
    }

    // Mirrors kernel/network_config.go parseDNS. Core document.validate is still authoritative.
    private static bool ValidServer(string value)
    {
        var host = value;
        int schemeEnd = value.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            var scheme = value[..schemeEnd].ToLowerInvariant();
            if (scheme is not ("udp" or "tcp" or "tls" or "https") || value.Contains('?') || value.Contains('#')) return false;
            host = value[(schemeEnd + 3)..];
            var slash = host.IndexOf('/');
            if ((scheme == "https") != (slash >= 0)) return false;
            if (slash >= 0) host = host[..slash];
        }
        if (host.Contains('%')) return false;
        if (IsIp(host)) return true;
        int colon = host.LastIndexOf(':');
        if (colon >= 0)
        {
            if (!int.TryParse(host[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535) return false;
            host = host[..colon];
            if (host.Contains(':') && !(host.StartsWith('[') && host.EndsWith(']'))) return false;
        }
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        return IsIp(host) || ValidHost(host.EndsWith('.') ? host[..^1] : host);
    }

    private async Task SaveSettings()
    {
        if (!Alive || baseline == null || saving || clearing || !Changed || C.Dirty || C.Busy || !C.Connected || mode.SelectedIndex < 0) return;
        if (draftRevision != C.Revision || ValidationError() != "") { SettingsState(); return; }
        var saved = baseline;
        var revision = draftRevision;
        var rewrite = RewriteServers;
        var entries = Values().Select(x => x.Trim()).ToArray();
        var system = mode.SelectedIndex == 0 || entries is ["system"];
        var cacheText = capacityBox.Text.Trim();
        if (cacheText.Length > 0) cacheText = int.Parse(cacheText,CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);
        var rules = system ? saved.Respect : respect.IsOn;
        saving = true;
        SettingsState();
        Message(saveError, "");
        try
        {
            if (rewrite || rules != saved.Respect || cacheText == "0" && saved.Cache != "0")
            {
                var changes = new List<string>();
                if (saved.Advanced) changes.Add("将移除已停用的 Hosts、DNS 规则、nameserver-policy 及旧版 TUN DNS 配置。此操作无法撤销。");
                if (rewrite) changes.Add(system ? "将切换为系统 DNS。" : $"将更新 {entries.Length} 个自定义 DNS 上游及其顺序。");
                if (rules != saved.Respect) changes.Add(rules ? "自定义上游将遵循分流规则。" : "自定义上游将不再遵循分流规则。");
                if (cacheText == "0" && saved.Cache != "0") changes.Add("将关闭 DNS 缓存。");
                if (!await Confirm("保存 DNS 设置？", string.Join("\n", changes), "保存 DNS") || !Alive || C.Busy) return;
            }
            if (!Alive) return;
            if (!C.Connected || C.Dirty || C.Busy || revision != C.Revision)
                throw new InvalidOperationException("配置或连接状态已变化，未保存 DNS。请核对后再试。");
            await C.Edit(doc =>
            {
                if (doc["kernel"] is not JsonObject kernel) throw new InvalidOperationException("配置缺少内核字段");
                if (kernel["dns"] == null) kernel["dns"] = new JsonObject();
                if (kernel["dns"] is not JsonObject dns) throw new InvalidOperationException("DNS 配置格式无效");
                if (cacheText != saved.Cache)
                {
                    if (cacheText.Length == 0) dns.Remove("cache_entries");
                    else dns["cache_entries"] = int.Parse(cacheText, CultureInfo.InvariantCulture);
                }
                if (rules != saved.Respect)
                {
                    if (rules) dns["respect_rules"] = true;
                    else dns.Remove("respect_rules");
                }
                // In particular, a cache-only edit leaves a legacy single `server` untouched.
                if (!rewrite) return;
                if (saved.Advanced)
                {
                    foreach (var key in RetiredKernel) dns.Remove(key);
                    if (doc["client"] is JsonObject client && client["tun_dns"] is JsonObject tun)
                    {
                        foreach (var key in RetiredTun) tun.Remove(key);
                        if (tun.Count == 0) client.Remove("tun_dns");
                    }
                }
                dns.Remove("server");
                dns.Remove("servers");
                if (system) dns["server"] = "system";
                else
                {
                    var array = new JsonArray();
                    foreach (string entry in entries) array.Add(entry);
                    dns["servers"] = array;
                }
            }, revision);
            if (Alive)
            {
                BindSettings(ReadSettings());
                Toast("DNS 设置已保存");
            }
        }
        catch (Exception ex)
        {
            if (Alive) Message(saveError, ex.Message);
        }
        finally
        {
            saving = false;
            if (Alive) SyncLater();
        }
    }
}
