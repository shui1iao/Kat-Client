using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class SettingsPage
{
    JsonNode? Runtime => C.Status.Get("runtime");
    JsonNode? Service => C.Network.Get("service");
    bool CanOperate => !systemBusy && !C.Busy && !C.Dirty;

    static string Listeners(JsonNode? local)
    {
        var lines = new List<string>();
        foreach (string key in new[] { "http", "socks", "mixed" })
        {
            var entry = local.Get(key);
            if (key == "mixed" && entry.Int("port") <= 0) continue;
            lines.Add($"{key.ToUpperInvariant()}   {Address(entry.Str("host"), entry.Int("port"))}   ·   {(entry.Flag("ready") ? "就绪" : "未就绪")}");
        }
        return string.Join("\n", lines);
    }
    FrameworkElement KernelPage()
    {
        string Stats() => Lines(
            $"状态：{State(Runtime)}    ·    内核版本：{Runtime.Str("core_version", "—")}    ·    PID：{Runtime.Str("pid", "—")}",
            $"运行时长：{(C.Running ? Display.Duration(Runtime.Num("uptime_ms")) : "—")}    ·    内存占用：{(C.Running ? Display.Bytes(Runtime.Num("memory_bytes")) : "—")}");
        var start = ActionButton("启动内核", () => CoreAction("core.start"), () => CanOperate && C.Connected && Runtime.Str("state") is "stopped" or "error", true);
        var stop = ActionButton("停止内核", () => CoreAction("core.stop"), () => CanOperate && C.Running);
        var reload = ActionButton("重载配置", () => CoreAction("core.reload"), () => CanOperate && C.Running);
        var restart = ActionButton("重启内核", () => CoreAction("core_restart"), () => CanOperate);
        var kernel = Section("内核运行状态", Col(12, Live(Stats), Split(Row(7, start, stop), Row(7, reload, restart), 1, 0, 460),
            Txt("本地监听入口", 14, true), Live(() => Listeners(C.Status.Get("local"))),
            Split(Col(4, Txt("配置文件路径", 14, true), Live(() => !C.Connected || C.DocumentPath.Length == 0 ? "未连接" : C.DocumentPath)),
                Btn("打开配置目录", async () => { await C.Host("workspace_open"); }), 1, 0, 460)));
        var install = ActionButton("安装服务", () => MaintainService(false), () => CanOperate && Service != null && !C.Portable);
        bindings.Add(() => install.Content = Service.Flag("installed") ? "更新服务" : "安装服务");
        var uninstall = ActionButton("卸载服务", () => MaintainService(true), () => CanOperate && Service.Flag("installed") && !C.Portable);
        var services = Col(10,
            Setting("特权服务状态", "负责切换 TUN 虚拟网卡与接管底层路由。", Live(() => State(Service))),
            Live(() => Service.Str("error"), true), NetworkControl(false), NetworkControl(true),
            Setting("服务安装维护", "使用 Kat Setup 安装或更新。卸载服务需 Windows 授权。", Row(6, install, uninstall)));
        return Col(Gap, kernel, Group("Windows 网络服务", services));
    }
    FrameworkElement NetworkControl(bool tunnel)
    {
        string name = tunnel ? "TUN 虚拟网卡" : "系统代理";
        JsonNode? Item() => C.Network.Get(tunnel ? "tun" : "system_proxy");
        bool Cleanup() => tunnel && C.NeedsCleanup;
        bool CanClose() => Item().Flag("enabled") || tunnel && Item().Flag("intent") || Cleanup();
        bool Ready() => C.CanEnable(tunnel);
        var button = ActionButton("开启", async () => {
            bool enabled = !CanClose();
            string verb = enabled ? "开启" : Cleanup() ? "重试清理" : "关闭";
            var description = tunnel ? "将更改 Windows 虚拟网卡和接管路由，可能短暂中断连接。" : "将更改 Windows 系统代理设置，影响使用系统代理的应用。";
            if (!await Confirm(verb + name, description, verb) || !Active) return;
            Require(!tunnel || !C.Portable, "使用 TUN 需要正式安装。");
            Require(enabled == !CanClose(), "网络状态已变化，请重新核对。");
            await SystemOperation(() => C.NetworkSet(tunnel, enabled));
        }, () => CanOperate && (!tunnel || !C.Portable) && Item() != null && (CanClose() || Ready()));
        bindings.Add(() => button.Content = Cleanup() ? "重试清理" : CanClose() ? "关闭" : "开启");
        return Col(4, Setting(name, tunnel ? "接管虚拟网卡和路由。" : "使用本地 HTTP 代理入口。", button), Live(() => C.NetworkDetail(tunnel)));
    }
    async Task SystemOperation(Func<Task> command)
    {
        RequireIdle(); systemBusy = true; Sync();
        try { await command(); }
        finally { systemBusy = false; Sync(); }
    }
    async Task CoreAction(string method)
    {
        var (label, detail) = method switch
        {
            "core.start" => ("启动内核", "使用当前已保存的配置启动本地代理入口。"),
            "core.stop" => ("停止内核", "将中断现有连接并停止代理入口。"),
            "core.reload" => ("重载配置", "重新应用已接受的配置，重置临时选择和测速结果。"),
            _ => ("重启内核", "将短暂中断代理连接并按已保存的网络意图恢复。")
        };
        if (!await Confirm(label, detail, label) || !Active) return;
        await SystemOperation(() => C.CoreAction(method));
    }
    async Task MaintainService(bool remove)
    {
        if (C.Portable) return;
        bool installed = Service.Flag("installed");
        string title = remove ? "卸载网络服务 · UAC" : installed ? "更新网络服务" : "安装网络服务";
        string message = remove
            ? "仅卸载 Windows 网络服务，不删除程序或用户配置。TUN 将无法使用。完整卸载请退出 Kat 后在 Windows 设置的“已安装的应用”中卸载。"
            : "请先保存配置，再运行 Kat Setup。首次安装请选择安全的专用目录；更新沿用原安装目录，保留配置和历史。新版将请求确认后正常退出，旧版首次升级请手动退出。代理连接可能短暂中断，系统变更需要 Windows 授权。";
        if (!await Confirm(title, message, remove ? "确认卸载" : "查看安装说明") || !Active) return;
        Require(installed == Service.Flag("installed") && Service != null, "网络服务状态已变化，请重新核对。");
        try { await SystemOperation(() => C.SystemChange(() => C.Host(remove ? "network_service_uninstall" : "network_service_install"))); }
        catch (KatError e) when (!remove && e.Code == "INSTALL_USE_SETUP")
        {
            // The signed Setup, not the UI process, owns service registration.
            if (Active) await Dialog("使用 Kat Setup", Note(e.Message), "", "知道了");
        }
    }

    JsonNode? databases;
    string dbError = "", dbBusy = "", dbState = "";
    long dbRevision = -1, dbEpoch;
    FrameworkElement DatabasePage()
    {
        bool Ready() => CanOperate && C.Connected && dbBusy.Length == 0;
        var cycle = PrefOptions("自动更新周期", "routing_db_update_days", ["关闭自动更新", "每天", "每 3 天", "每 7 天", "每 14 天", "每 30 天"], ["0", "1", "3", "7", "14", "30"], "7", true);
        var top = Setting("自动更新周期", "所有订阅共用，切换或删除订阅不会移除。仅自动更新已下载的数据库。", cycle);
        var body = Col(Gap, top, Live(() => dbError, true));
        foreach (var (kind, name, file, hint) in new[] {
            ("geoip", "GeoIP 国家数据库", "country.mmdb", "用于 GEOIP / SRC-GEOIP 国家地区分流规则。"),
            ("asn", "ASN 数据库", "asn.mmdb", "用于 IP-ASN / SRC-IP-ASN 运营商分流规则。") })
        {
            JsonNode? Item() => databases.Rows("items").FirstOrDefault(x => x.Str("kind") == kind);
            string Status()
            {
                if (!C.Connected) return "内核未连接";
                if (databases == null) return dbError.Length == 0 ? "正在读取…" : "读取失败";
                var row = Item();
                string state = row.Str("state", "missing") switch { "ok" => "已就绪", "missing" => "未下载", "pending" => "加载中", _ => "异常" };
                var stamp = row.Str("updated_at", "—");
                if (DateTimeOffset.TryParse(stamp, out var time)) stamp = time.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
                return Lines($"{state}   ·   大小：{Display.Bytes(row.Num("size_bytes"))}   ·   更新于：{stamp}", row.Str("code"));
            }
            var b = ActionButton("下载", () => RefreshDb(kind), Ready);
            bindings.Add(() => b.Content = dbBusy == kind || dbBusy == "all" ? "更新中…" : Item().Str("state") == "ok" ? "更新" : "下载");
            body.Children.Add(Section(name, Col(5, Txt(file, 13, true), Note(hint), Live(Status)), b));
        }
        return Col(Gap, Pair(Txt("路由数据库", 16, true), ActionButton("全部更新", () => RefreshDb("all"), Ready, true)), body);
    }
    async Task ReadDb(bool force)
    {
        if (dbBusy != "") return;
        if (!C.Connected) { databases = null; dbRevision = -1; Sync(); return; }
        if (!force && dbRevision == C.Revision && dbState == Runtime.Str("state")) return;
        dbRevision = C.Revision; dbState = Runtime.Str("state"); var epoch = ++dbEpoch;
        try
        {
            var data = await C.Core("resources.list");
            if (!Active || epoch != dbEpoch) return;
            databases = data; dbError = "";
        }
        catch (Exception e) { if (Active && epoch == dbEpoch) { databases = null; dbError = e.Message; } }
        Sync();
    }
    async Task RefreshDb(string which)
    {
        RequireIdle();
        if (dbBusy.Length > 0) return;
        dbBusy = which; dbError = ""; dbEpoch++; Sync();
        var errors = new List<string>();
        try
        {
            foreach (var kind in new[] { "geoip", "asn" })
            {
                if (which != "all" && kind != which) continue;
                if (!Active || C.Busy || !C.Connected) break;
                try { await C.Core("resources.refresh", new { kind, name = kind }); }
                catch (Exception e) { errors.Add(kind.ToUpperInvariant() + "：" + e.Message); }
            }
        }
        finally
        {
            dbBusy = "";
            if (Active)
            {
                await ReadDb(true);
                dbError = Lines(dbError, string.Join("\n", errors)); Sync();
            }
            else if (errors.Count > 0) C.Notify(string.Join("\n", errors), true);
        }
    }
}
