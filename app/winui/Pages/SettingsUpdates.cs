using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace Kat.Native;

internal sealed partial class SettingsPage
{
    JsonNode? update;
    JsonNode? Confirmation => update.Get("confirmation");
    bool updateBusy;
    long updateEpoch;
    string updateError = "";
    bool Preparing => update.Flag("preparing");
    bool UpdateReady => update != null && !Preparing && !updateBusy && !C.Busy && update.Get("proposal") == null;
    bool Recoverable => Confirmation.Flag("pending") || Preparing && update.Str("error").Length > 0;
    JsonObject? UpdateRow(string kind) => update.Rows("rows").FirstOrDefault(x => x.Str("kind") == kind);
    static string Component(string kind) => kind == "core" ? "内核" : "客户端";
    static string Phase(JsonNode? row) => row.Str("phase") switch
    {
        "checking" => "检查中…", "downloading" => "下载中…", "downloaded" => "已下载", "available" => "可用新版本",
        "current" => "已是最新版本", "unavailable" => "暂无可用更新", "error" => "更新失败", "idle" => "尚未检查", _ => "未连接"
    };
    static string LastCheck(long unix) => unix is > 0 and < 253402300799
        ? "上次检查：" + DateTimeOffset.FromUnixTimeSeconds(unix).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "尚未检查更新";
    static string UpdateLabel(JsonNode? row) => row.Str("phase") == "downloading" ? "取消下载" : row.Flag("downloaded") ? "安装更新" : "下载更新";
    static string Versions(JsonNode? row)
    {
        string current = row.Str("current", "—"), latest = row.Str("latest");
        string versions = latest.Length > 0 && latest != current ? $"{current}  →  {latest}" : current;
        return versions + (row.Num("size_bytes") is > 0 ? "   ·   " + Display.Bytes(row.Num("size_bytes")) : "");
    }
    static string UpdateMessage(JsonNode? row)
    {
        if (row.Str("phase") != "downloading") return row.Str("message") is { Length: > 0 } s ? s : Phase(row);
        double received = row.Num("received") ?? 0, total = row.Num("total") ?? 0;
        return "正在下载 " + Display.Bytes(received) + (total > 0 ? $" / {Display.Bytes(total)} · {Math.Floor(Math.Clamp(received / total, 0, 1) * 100)}%" : "");
    }
    FrameworkElement UpdatesPage()
    {
        var auto = Switch("自动检查更新", false, async on => {
            if (!C.Portable && !syncing && Active && UpdateReady && update.Flag("auto_check") != on)
                await UpdateCommand("update_settings", new { autoCheck = on });
        }, Sync);
        var check = ActionButton("检查更新", () => UpdateCommand("update_check"), () => UpdateReady && !update.Flag("checking"), true);
        var dismiss = ActionButton("忽略本次提示", () => UpdateCommand("update_dismiss"), () => UpdateReady);
        var recover = ActionButton("重试确认", RecoverUpdate, () => Recoverable && !C.Portable && !updateBusy && !C.Dirty && !Confirmation.Flag("running"));
        bindings.Add(() => {
            if (!updateBusy) auto.IsOn = !C.Portable && update.Flag("auto_check");
            auto.IsEnabled = !C.Portable && UpdateReady;
            check.Content = update.Flag("checking") ? "检查中…" : "检查更新";
            dismiss.Visibility = update.Flag("notice") ? Visibility.Visible : Visibility.Collapsed;
            recover.Visibility = Recoverable ? Visibility.Visible : Visibility.Collapsed;
            recover.Content = Confirmation.Flag("running") ? "等待确认…" : Preparing ? "重试恢复" : "重试确认";
        });
        string Attention()
        {
            var proposal = update.Get("proposal");
            string request = proposal.Str("kind") switch
            {
                "rollback" => "请求恢复上次客户端版本", "rollback-core" => "请求恢复上次内核版本",
                "client" => "请求更新客户端", "core" => "请求更新内核", "uninstall" => "请求卸载 Kat", _ => ""
            };
            return Lines(updateError, update.Str("error"),
                Confirmation.Flag("pending") ? Confirmation.Str("message", "需要管理员确认才能完成更新。") : "",
                request == "" ? "" : $"{request} {proposal.Str("version")}，请在 Kat 的确认窗口核对。",
                Preparing ? "正在保存状态并退出内核，请勿强制关闭 Kat。" : "");
        }
        var updates = Section("软件更新", Col(12,
            Setting("自动检查更新", C.Portable ? "免安装版不自动检查软件更新，不改动安装版的更新偏好。" : "仅检查版本与更新日志，不自动下载或静默安装。", auto),
            Pair(Live(() => update == null ? "" : LastCheck(update.Int("last_check"))), dismiss),
            Live(Attention, true), recover, ComponentView("client"), ComponentView("core"),
            Note("安装时会核验更新包并请求 Windows 授权。若安装后健康检查失败，宿主将请求恢复上次版本；待确认或恢复异常时可在此重试。")), check);
        return Col(Gap, updates, DiagnosticsPanel());
    }
    bool CanAct(JsonNode? row)
    {
        if (row.Str("offer").Length == 0 || updateBusy || update == null) return false;
        if (row.Str("phase") == "downloading") return true;
        if (!UpdateReady || update.Flag("checking") || row.Str("phase") == "checking" || row.Str("latest").Length == 0 || row.Str("latest") == row.Str("current")) return false;
        return !row.Flag("downloaded") || !C.Portable && CanOperate && !Confirmation.Flag("pending") && !Confirmation.Flag("running");
    }
    FrameworkElement ComponentView(string kind)
    {
        var title = Component(kind);
        var progress = new ProgressBar { Maximum = 100, Visibility = Visibility.Collapsed };
        AutomationProperties.SetName(progress, title + "更新下载进度");
        var notes = Btn("版本说明", () => ReleaseNotes(kind));
        var action = Btn("下载更新", () => OfferAction(kind), true);
        bindings.Add(() => {
            var row = UpdateRow(kind); bool downloading = row.Str("phase") == "downloading";
            var total = row.Num("total") ?? 0;
            progress.Visibility = downloading ? Visibility.Visible : Visibility.Collapsed;
            progress.IsIndeterminate = downloading && total <= 0;
            progress.Value = total > 0 ? Math.Clamp((row.Num("received") ?? 0) * 100 / total, 0, 100) : 0;
            notes.Visibility = row.Str("notes").Length > 0 || row.Str("offer").Length > 0 ? Visibility.Visible : Visibility.Collapsed;
            notes.Content = row.Str("offer").Length > 0 ? "更新说明" : "版本说明";
            action.Content = UpdateLabel(row); action.IsEnabled = CanAct(row);
            AutomationProperties.SetName(action, title + " · " + UpdateLabel(row));
        });
        var info = Col(4, Txt(title, 15, true), Live(() => Versions(UpdateRow(kind))), Live(() => UpdateMessage(UpdateRow(kind))));
        return Col(6, Split(info, Row(6, notes, action), 1, 0, 525), progress);
    }
    async Task ReadUpdate()
    {
        var request = ++updateEpoch;
        try
        {
            var view = await C.Host("update_state");
            if (!Active || request != updateEpoch) return;
            update = view as JsonObject; updateError = update == null ? "未能读取更新状态。" : "";
        }
        catch (Exception e)
        {
            if (!Active || request != updateEpoch) return;
            update = null; updateError = e.Message;
        }
        Sync();
    }
    async Task UpdateCommand(string command, object? args = null)
    {
        Require(Active && !updateBusy, "正在处理上一个更新操作，请稍后重试。");
        Require(!C.Portable || command is not ("update_install" or "update_recover"), "安装或恢复更新需要正式安装 Kat。");
        updateBusy = true; updateEpoch++; Sync();
        try { await C.UpdateOperation(command, args); }
        finally
        {
            updateBusy = false;
            if (Active) await ReadUpdate();
        }
    }
    static string NotesText(JsonNode? row)
    {
        string raw = row.Str("notes").Trim();
        if (raw.Length == 0) return "该版本未附带详细更新日志。";
        // Native plain text only. Release notes are not trusted markup or commands.
        return Regex.Replace(Regex.Replace(raw, @"(?m)^#{1,3} +", ""), @"(?m)^[-*] +", "• ");
    }
    async Task ReleaseNotes(string kind)
    {
        var row = UpdateRow(kind);
        if (row == null) return;
        var info = Col(10, Txt(Versions(row), 16, true), Note(UpdateMessage(row)), Note(NotesText(row)));
        string ok = CanAct(row) ? UpdateLabel(row) : "";
        if (row.Flag("downloaded") && C.Portable) info.Children.Add(Note("安装更新需要正式安装 Kat。"));
        if (await Dialog("Kat " + Component(kind) + " · 版本说明", info, ok, "关闭") && Active && ok.Length > 0)
        {
            Require(UpdateRow(kind).Str("offer") == row.Str("offer") && UpdateLabel(UpdateRow(kind)) == ok, "更新状态已变化，请重新查看。");
            await OfferAction(kind);
        }
    }
    async Task OfferAction(string kind)
    {
        var row = UpdateRow(kind);
        Require(CanAct(row), "更新状态已变化，请刷新后再试。");
        var offer = row.Str("offer");
        if (row.Str("phase") == "downloading") { await UpdateCommand("update_cancel", new { offer }); return; }
        if (!row.Flag("downloaded")) { await UpdateCommand("update_download", new { offer }); return; }
        RequireIdle();
        var body = Col(10, Txt(Versions(row), 16, true), Note("将启动已校验的安装程序。更新期间代理连接会短暂中断，完成后恢复。请保存工作，并在后续窗口核对安装授权。"), Note(NotesText(row)));
        if (!await Dialog("更新" + Component(kind), body, "确认安装并重启") || !Active) return;
        await ReadUpdate();
        RequireIdle();
        var now = UpdateRow(kind);
        Require(CanAct(now) && now.Flag("downloaded") && now.Str("offer") == offer && now.Str("latest") == row.Str("latest") && now.Str("current") == row.Str("current"), "版本或更新状态已变化，请重新核对。");
        await UpdateCommand("update_install", new { offer });
        if (Active) Toast("已发起安装，请按安装程序的提示继续。");
    }
    async Task RecoverUpdate()
    {
        bool restoring = Preparing;
        string title = restoring ? "重试恢复" : "重试确认";
        string message = restoring ? "请求宿主从受阻的更新退出流程中恢复内核和网络状态。" : "重试安装健康检查或 TUN 恢复，可能需要 Windows 授权。健康检查失败时由宿主发起受保护的回滚。";
        if (C.Portable || !await Confirm(title, message, title) || !Active) return;
        await ReadUpdate();
        Require(Active && Recoverable && restoring == Preparing && !Confirmation.Flag("running") && !C.Dirty && (!C.Busy || restoring), "恢复状态已变化，请查看当前提示。");
        // No arbitrary downgrade, proposal nonce handling or approval here.
        await UpdateCommand("update_recover");
    }
}
