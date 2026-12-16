using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Automation;
using Windows.System;
using Windows.UI.Core;

namespace Kat.Native;

internal sealed partial class SettingsPage : KatPage
{
    public SettingsPage(KatWindow c) : base(c) { }

    static readonly (string Id, string Title)[] Sections = [
        ("general", "常规"), ("network", "网络与测速"), ("dns", "域名嗅探"),
        ("databases", "路由数据库"), ("kernel", "内核与服务"), ("updates", "更新与诊断")
    ];
    readonly List<Action> bindings = new();
    string section = "general";
    JsonObject desktop = new();
    JsonObject? shellDesktop;
    JsonNode? Pref => desktop.Get("preferences");
    JsonNode? Client => C.Doc.Get("client");
    bool syncing, savingPref, systemBusy;
    bool CanEdit => C.Connected && Client is JsonObject && !C.Dirty && !C.Busy;
    bool CanPrefer => Pref is JsonObject && !savingPref && !C.Busy;

    public override FrameworkElement Build(string? target)
    {
        section = Sections.FirstOrDefault(s => s.Id == target).Id ?? "general";
        desktop = shellDesktop = C.Desktop;
        var nav = new Grid { ColumnSpacing = 6, RowSpacing = 5 };
        foreach (var item in Sections)
        {
            var b = Btn(item.Title, () => { if (item.Id != section) C.Go("settings", item.Id); return Task.CompletedTask; });
            if (item.Id == section) C.MarkSelection(b);
            b.HorizontalAlignment = HorizontalAlignment.Stretch;
            b.Padding = new Thickness(4, 6, 4, 6);
            if (item.Id == section) AutomationProperties.SetName(b, item.Title + "（当前分区）");
            nav.Children.Add(b);
        }
        void Fit(double width)
        {
            int cols = width < 365 ? 2 : width < 690 ? 3 : 6;
            if (nav.ColumnDefinitions.Count == cols) return;
            nav.ColumnDefinitions.Clear(); nav.RowDefinitions.Clear();
            for (int i = 0; i < cols; i++) nav.ColumnDefinitions.Add(new ColumnDefinition());
            for (int i = 0; i < nav.Children.Count; i++)
            {
                if (i % cols == 0) nav.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var item = (FrameworkElement)nav.Children[i];
                Grid.SetRow(item, i / cols); Grid.SetColumn(item, i % cols);
            }
        }
        Fit(Width); nav.SizeChanged += (_, e) => Fit(e.NewSize.Width);
        var panel = Col(Gap, nav);
        if (C.Portable && section is "general" or "kernel" or "updates")
            panel.Children.Add(Card(Note("免安装开发版 · 安装、更新或卸载网络服务，使用 TUN，注册开机自启，安装或恢复更新，以及重启整个 Kat，均需使用 Kat Setup 正式安装。可单独重启内核。"), 12));
        panel.Children.Add(section switch
        {
            "network" => NetworkPage(), "dns" => SniffPage(), "databases" => DatabasePage(),
            "kernel" => KernelPage(), "updates" => UpdatesPage(), _ => GeneralPage()
        });
        Sync();
        return panel;
    }

    void Sync()
    {
        if (!Active || syncing) return;
        syncing = true;
        try { foreach (var update in bindings) update(); }
        finally { syncing = false; }
    }

    public override async Task Refresh(bool force)
    {
        if (!Active) return;
        if (shellDesktop != C.Desktop) desktop = shellDesktop = C.Desktop;
        Sync();
        if (force && !savingPref)
        {
            // Autostart may have changed in Windows while Kat stayed open.
            await C.Guard(C.ReadDesktop);
            if (!Active) return;
            desktop = shellDesktop = C.Desktop;
            Sync();
        }
        if (!Active) return;
        switch (section)
        {
            case "network": await ReadLan(force); break;
            case "databases": await ReadDb(force); break;
            case "updates":
                await ReadUpdate();
                if (Active && force) await ReadDiagnostics();
                break;
        }
    }

    TextBlock Live(Func<string> value, bool hideEmpty = false)
    {
        var text = Note("");
        bindings.Add(() => {
            string s = value();
            if (text.Text != s) text.Text = s;
            if (hideEmpty) text.Visibility = s.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        });
        return text;
    }
    Button ActionButton(string title, Func<Task> action, Func<bool> enabled, bool primary = false)
    {
        var b = Btn(title, action, primary);
        bindings.Add(() => b.IsEnabled = enabled());
        return b;
    }
    FrameworkElement Group(string title, FrameworkElement body, bool collapse = false)
    {
        return Section(title, body);
    }
    static string State(JsonNode? n) => n.Str("state") switch
    {
        "on" or "enabled" => "开启", "off" => "关闭", "cleanup_pending" => "关闭，清理待完成",
        "waiting_network" => "等待网络", "recovering" => "正在恢复", "stopping" => "关闭中",
        "absent" or "uninstalled" => "未安装", "installing" => "安装中", "uninstalling" => "卸载中",
        "stopped" => "已停止", "starting" => "启动中", "running" => "运行中", "error" => "错误",
        "installed" => "已安装", "unsupported" => "不支持", "foreign" => "启动项冲突",
        "disabled" => "已禁用", "" => "未连接", var s => s
    };
    static string Lines(params string[] values) => string.Join("\n", values.Where(s => !string.IsNullOrWhiteSpace(s)));
    static void Require(bool valid, string message)
    {
        if (!valid) throw new InvalidOperationException(message);
    }
    void RequireIdle() => Require(Active && !C.Busy && !C.Dirty && !systemBusy, "请先完成当前操作，保存或取消草稿后重试。");

    async Task SavePref(object patch)
    {
        Require(CanPrefer && Active, "桌面偏好未就绪或正在保存，请稍后重试。");
        savingPref = true; Sync();
        try { await C.Preferences(patch); }
        finally
        {
            savingPref = false;
            desktop = shellDesktop = C.Desktop;
            Sync();
        }
    }
    FrameworkElement PrefToggle(string label, string hint, string key)
    {
        bool locked = C.Portable && key == "launch_at_login";
        var toggle = Switch(label, Pref.Flag(key), async on => {
            if (syncing || locked || !Active) return;
            await SavePref(new JsonObject { [key] = on });
        }, Sync);
        bindings.Add(() => {
            if (!savingPref) toggle.IsOn = Pref.Flag(key);
            toggle.IsEnabled = !locked && CanPrefer;
        });
        return Setting(label, hint, toggle);
    }
    ComboBox PrefOptions(string label, string key, string[] choices, string[] values, string fallback, bool number = false)
    {
        int Index() => Array.IndexOf(values, Pref.Str(key, fallback));
        var box = Pick(label, choices, Index());
        box.SelectionChanged += (_, _) => {
            int n = box.SelectedIndex;
            if (syncing || !Active || n < 0 || n == Index()) return;
            _ = Run(async () => {
                var patch = new JsonObject();
                if (number) patch[key] = int.Parse(values[n]); else patch[key] = values[n];
                try { await SavePref(patch); } finally { Sync(); }
            });
        };
        bindings.Add(() => {
            if (!savingPref) box.SelectedIndex = Index();
            box.IsEnabled = CanPrefer;
        });
        return box;
    }

    FrameworkElement GeneralPage()
    {
        string Startup()
        {
            var a = desktop.Get("autostart");
            if(C.Portable && a.Str("error")=="AUTOSTART_PATH") return "免安装版不注册 Windows 启动项。";
            return a == null ? "未连接桌面宿主" : Lines($"Windows 启动项：{State(a)} · {(a.Flag("enabled") ? "已注册" : "未注册")}", a.Str("error"));
        }
        var general = Col(6,
            Setting("界面主题", "选择浅色、深色，或跟随 Windows 系统。", C.Appearance()),
            PrefToggle("登录时启动", "在 Windows 登录后自动启动 Kat。", "launch_at_login"), Live(Startup),
            PrefToggle("静默启动", "开机登录时驻留托盘，手动打开仍显示主窗口。", "start_hidden"),
            Setting("关闭窗口行为", "点击右上角关闭按钮时的默认动作。", PrefOptions("关窗行为", "close_action", ["最小化到托盘", "恢复网络并退出"], ["tray", "quit"], "tray")),
            PrefToggle("记忆窗口位置与尺寸", "下次打开时恢复上次关闭时的位置和宽高。", "remember_window"),
            Setting("托盘图标左键点击", "单击通知区域 Kat 图标的响应方式。", PrefOptions("托盘左击", "tray_click", ["显示窗口", "显示 / 隐藏"], ["show", "toggle"], "show")),
            Setting("应用生命周期", "退出时会清理系统代理与 TUN 接管路由。", Row(6,
                ActionButton("重启 Kat", () => WindowAction(true), () => !C.Portable && !C.Busy && !systemBusy),
                ActionButton("退出 Kat", () => WindowAction(false), () => !systemBusy))));
        var keys = Col(6, Note("Ctrl / Alt / Shift / Win + 字母、数字或 F1–F12"));
        foreach (var (key, label) in KeyActions)
            keys.Children.Add(Pair(Txt(label), Live(() => Lines(Pref.Get("hotkeys").Str(key) is { Length: > 0 } v ? v : "未设置", desktop.Get("hotkey_errors").Str(key))), 1, 1));
        keys.Children.Add(ActionButton("编辑快捷键", EditHotkeys, () => CanPrefer));
        return Col(Gap, Group("外观与启动", general), Group("全局快捷键", keys, true));
    }

    async Task WindowAction(bool restart)
    {
        if (restart && C.Portable) return;
        var title = restart ? "重启 Kat" : "退出 Kat";
        if (!await Confirm(title, restart ? "将退出当前应用并重新启动，代理连接会短暂中断。" : "确认恢复网络并退出 Kat？", title) || !Active) return;
        RequireIdle();
        if (restart) await C.Restart(); else await C.CloseRequest(true);
    }

    static readonly (string Key, string Label)[] KeyActions = [
        ("toggle_window", "显示 / 隐藏主窗口"), ("mode_rule", "规则模式"), ("mode_global", "全局模式"),
        ("mode_direct", "直连模式"), ("toggle_system_proxy", "开关系统代理"), ("toggle_tun", "开关 TUN")
    ];
    static string NormalizeKey(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        var parts = text.Trim().ToUpperInvariant().Split('+', StringSplitOptions.TrimEntries);
        var mods = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in parts.SkipLast(1))
        {
            var m = name switch { "CONTROL" => "CTRL", "META" or "SUPER" => "WIN", _ => name };
            Require((m is "CTRL" or "ALT" or "SHIFT" or "WIN") && mods.Add(m), "快捷键修饰键重复或无效。");
        }
        Require(mods.Count > 0 && Regex.IsMatch(parts[^1], @"^(?:[A-Z0-9]|F(?:[1-9]|1[0-2]))$"), "请使用 Ctrl / Alt / Shift / Win + A-Z、0-9 或 F1-F12。");
        return string.Join("+", new[] { "Ctrl", "Alt", "Shift", "Win" }.Where(mods.Contains).Append(parts[^1]));
    }
    static string Capture(VirtualKey key)
    {
        static bool Down(VirtualKey mod) => (InputKeyboardSource.GetKeyStateForCurrentThread(mod) & CoreVirtualKeyStates.Down) != 0;
        int k = (int)key;
        string main = k switch { >= 48 and <= 57 or >= 65 and <= 90 => ((char)k).ToString(), >= 112 and <= 123 => "F" + (k - 111), _ => "" };
        if (main == "") return "";
        var mods = new List<string>();
        if (Down(VirtualKey.Control)) mods.Add("Ctrl");
        if (Down(VirtualKey.Menu)) mods.Add("Alt");
        if (Down(VirtualKey.Shift)) mods.Add("Shift");
        if (Down(VirtualKey.LeftWindows) || Down(VirtualKey.RightWindows)) mods.Add("Win");
        return mods.Count == 0 ? "" : string.Join("+", mods.Append(main));
    }
    async Task EditHotkeys()
    {
        var accepted = Pref.Get("hotkeys");
        var controls = new Dictionary<string, TextBox>();
        var fields = Col(10, Note("聚焦后按组合键录入，如 Ctrl+Alt+K。按 Backspace 或 Delete 清除，保存后注销。已被系统或其他应用占用的组合可能无法录入。"));
        foreach (var (key, label) in KeyActions)
        {
            var input = Input("点击录入", accepted.Str(key));
            input.IsReadOnly = true;
            AutomationProperties.SetName(input, label);
            input.PreviewKeyDown += (_, e) => {
                try
                {
                    if (e.Key is VirtualKey.Tab or VirtualKey.Escape) return;
                    e.Handled = true;
                    if (e.Key is VirtualKey.Delete or VirtualKey.Back) { input.Text = ""; return; }
                    var spec = Capture(e.Key);
                    if (spec.Length == 0) return;
                    input.Text = spec; input.SelectAll();
                }
                catch (Exception ex) { C.Notify(ex.Message, true); }
            };
            controls[key] = input;
            var del = IconBtn("\uE711", "清除" + label, () => { input.Text = ""; return Task.CompletedTask; });
            fields.Children.Add(Col(4, Txt(label, 14, true), Pair(input, del)));
            if (desktop.Get("hotkey_errors").Str(key) is { Length: > 0 } error) fields.Children.Add(Note(error));
        }
        var warning = Note("");
        fields.Children.Add(warning);
        void Validate()
        {
            var seen = new Dictionary<string, string>();
            var errors = new List<string>();
            foreach (var (key, label) in KeyActions)
            {
                try
                {
                    var spec = NormalizeKey(controls[key].Text);
                    if (spec.Length > 0 && !seen.TryAdd(spec, label)) errors.Add($"{label} 与 {seen[spec]} 快捷键冲突：{spec}");
                }
                catch (InvalidOperationException e) { errors.Add(label + "：" + e.Message); }
            }
            warning.Text = string.Join("\n", errors);
            warning.Visibility = errors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        foreach (var input in controls.Values) input.TextChanged += (_, _) => Validate();
        Validate();
        if (await Dialog("全局快捷键", fields, "保存快捷键", save: async () => {
            var hotkeys = accepted?.DeepClone() as JsonObject ?? new();
            var seen = new Dictionary<string, string>();
            foreach (var (key, label) in KeyActions)
            {
                string value = NormalizeKey(controls[key].Text);
                if (value.Length > 0 && !seen.TryAdd(value, label)) throw new InvalidOperationException($"{label} 与 {seen[value]} 快捷键冲突：{value}");
                hotkeys[key] = value;
            }
            await SavePref(new { hotkeys });
        }) && Active && desktop.Get("hotkey_errors") is JsonObject errors && errors.Count > 0)
            C.Notify(Lines("部分快捷键未能注册：", string.Join("\n", KeyActions.Where(a => errors.ContainsKey(a.Key)).Select(a => a.Label + "：" + errors.Str(a.Key)))), true);
    }
}
