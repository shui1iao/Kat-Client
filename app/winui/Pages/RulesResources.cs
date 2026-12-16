using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class RulesPage
{
    private int resourceEpoch;
    private bool loading, updating, reading;
    private JsonObject[] sets = [];
    // A deferred shell poll after the modal closes must not clear failures
    // from this batch. Only a new batch replaces its report.
    private readonly List<string> errors = [];
    private string listError = "";
    private TextBlock resourceError = null!, resourceCount = null!;
    private Button updateAll = null!;
    private TextBox resourceQuery = null!;
    private bool CanUseResources => Writable && C.Running && !loading && !reading;
    private static string When(string value) => DateTimeOffset.TryParse(value, out var dt) ? dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "—";
    private static string CountOf(JsonNode? node, string key)
    {
        long n = node.Int(key, -1); return n >= 0 ? n.ToString("N0") : "—";
    }
    private static string ResourceProblem(Exception e, bool read = false) => (e as KatError)?.Code switch
    {
        "unsupported" => read ? "规则集不存在或已移除" : "此资源没有可重新读取的文件或可靠更新来源",
        "core_not_running" => read ? "内核未运行" : "内核未运行，请重启内核",
        "resource_read_failed" => "规则集尚未加载成功，暂无可查看的本地内容",
        "resource_source_changed" => "资源来源或配置已变化，原数据已保留，请重新载入后再更新",
        "CORE_MUTATION_UNCERTAIN" => "更新结果不确定，请重新载入以核对资源和配置",
        _ => e.Message
    };
    private static string StateReason(string code) => code switch
    {
        "core_not_running" => "内核未运行", "unsupported" => "无可靠更新来源", "resource_source_changed" => "来源已变化，请重新载入",
        "invalid_format" => "格式无效", "" => "", _ => "错误码 " + new string(Regex.Replace(code, @"[^A-Za-z0-9_.:-]", "").Take(48).ToArray())
    };
    private FrameworkElement BuildResources()
    {
        resourceCount = Note("加载中…"); resourceError = Note("");
        resourceQuery = Input("搜索规则集名称");
        resourceQuery.TextChanged += (_, _) => { _ = Run(() => Done(() => DrawResources(reset: true))); };
        updateAll = Btn("更新全部资源", () => RefreshResources(sets), true, "\uE72C");
        resourceTools = Split(resourceQuery, Row(8, resourceCount, updateAll), 1, 0, 520);
        resourceNote = Note("");
        resourceTable = new ProxyVirtual<JsonObject>((item, _) => CreateResource(item));
        StyleKit.Accessible(resourceTable.View, "规则集列表");
        setHead = ResourceGrid(Note("类型"), Note("名称"), Note("状态"), Note("条目数"), Note("缓存大小"), Note("更新时间"), Note("操作"));
        setHead.Margin = new Thickness(2, 3, 12, 3);
        var errorBox = new ScrollViewer { Content = resourceError, MaxHeight = 76 };
        return ProxyVirtual.Fill(Col(6, errorBox, resourceNote, setHead), resourceTable.View, 4);
    }
    private void UpdateResourceButtons()
    {
        bool enabled = CanUseResources;
        updateAll.IsEnabled = enabled && sets.Length > 0;
        resourceTable.Refresh();
    }
    private async Task ListResources()
    {
        int request = ++resourceEpoch;
        listError = "";
        if (!C.Connected) { sets = []; loading = false; DrawResources(); return; }
        loading = true; UpdateResourceButtons();
        try
        {
            var reply = await C.Core("resources.list");
            if (!Active || request != resourceEpoch) return;
            if (reply.Get("items") is not JsonArray items || items.Any(x => x is not JsonObject || x.Str("name") == "" || x.Str("kind") == ""))
                throw new InvalidOperationException("资源列表响应不完整，请刷新重试");
            sets = reply.Rows("items").Where(x => x.Str("kind") == "rule_set").ToArray();
        }
        catch (Exception ex)
        {
            if (Active && request == resourceEpoch) { listError = ResourceProblem(ex); sets = []; }
        }
        finally
        {
            if (Active && request == resourceEpoch) { loading = false; DrawResources(); }
        }
    }
    private async Task RefreshResources(JsonObject[] selected)
    {
        if (!CanUseResources || selected.Length == 0) return;
        var snapshot = selected.Select(r => r.Str("name")).ToArray();
        long expected = revision;
        var status = Note(snapshot.Length == 1 ? $"将重新读取或下载规则集“{snapshot[0]}”。" : $"将依次重新读取或下载全部 {snapshot.Length} 个规则集，单项失败不会中止其余更新。");
        var progress = new ProgressBar { Maximum = snapshot.Length, Visibility = Visibility.Collapsed };
        bool accepted = await Dialog("更新规则集？", Col(10, status, progress), "更新", save: async () =>
        {
            CheckWrite(expected);
            if (!CanUseResources) throw new InvalidOperationException("内核未运行或正在更新，请稍后重试");
            updating = true; errors.Clear(); UpdateResourceButtons(); progress.Visibility = Visibility.Visible;
            try
            {
                // One click owns one immutable snapshot. The modal prevents another edit or
                // navigation from racing the post-download document reconciliation.
                foreach (string name in snapshot)
                {
                    if (Active) status.Text = $"更新中…  {progress.Value + 1} / {snapshot.Length}  ·  {name}";
                    try
                    {
                        var result = await C.Core("resources.refresh", new { kind = "rule_set", name });
                        if (result.Str("kind") != "rule_set" || result.Str("name") != name || result.Str("state") != "ok")
                            throw new InvalidOperationException("内核未确认该规则集更新，请核对本机状态");
                    }
                    catch (Exception e) { errors.Add($"规则集 · {name}：{ResourceProblem(e)}"); }
                    if (Active) progress.Value++;
                }
                if (Active) status.Text = "正在核对本机内容与配置…";
                try { await C.ReloadDoc(); }
                catch (Exception e) { errors.Add("未能重新载入配置：" + ResourceProblem(e)); }
                if (!Active) return;
                if (revision != C.Revision) RefreshIndex();
                await ListResources();
            }
            finally
            {
                updating = false;
                if (Active) EnableTools();
            }
        });
        if (accepted && Active && errors.Count == 0 && listError == "") Toast($"已更新 {snapshot.Length} 个规则集");
    }
    private Grid ResourceGrid(FrameworkElement kind, FrameworkElement name, FrameworkElement state, FrameworkElement entries,
        FrameworkElement size, FrameworkElement time, FrameworkElement actions) =>
        Columns((64, kind), (-1.75, name), (78, state), (-.8, entries), (-.9, size), (139, time), (165, actions));
    private void DrawResources(bool reset = false, bool rebuild = false)
    {
        setsTab.Content = $"规则集  {sets.Length:N0}";
        resourceCount.Text = loading ? "加载中…" : C.Connected ? $"{sets.Length:N0} 项" : "未连接";
        resourceError.Text = string.Join("\n", errors.Append(listError).Where(s => s != ""));
        resourceError.Visibility = Vis(resourceError.Text.Length > 0);
        resourceError.IsTextSelectionEnabled = true;
        var nameFilter = resourceQuery.Text.Trim();
        var visible = nameFilter == "" ? sets : sets.Where(x => x.Str("name").Contains(nameFilter, StringComparison.OrdinalIgnoreCase)).ToArray();
        resourceNote.Text = C.Connected && !C.Running ? "内核未运行，启动后可查看或更新本机规则集。" :
            visible.Length == 0 && listError == "" ? !C.Connected ? "未连接" : loading ? "加载中…" : nameFilter == "" ? "没有外部规则资源" : "没有匹配的规则集" : "";
        resourceNote.Visibility = Vis(resourceNote.Text != "");
        setHead.Visibility = Vis(visible.Length > 0 && !compact);
        resourceTable.Set(visible, rebuild, reset);
        UpdateResourceButtons();
    }
    private ProxyRow CreateResource(JsonObject item)
    {
        string name = item.Str("name"), code = StateReason(item.Str("code"));
        string count = CountOf(item, "entries"), size = Display.Bytes(item.Num("size_bytes")), time = When(item.Str("updated_at"));
        var (state, color) = item.Str("state") switch
        {
            "ok" => ("已就绪", 0x1FAA87u), "pending" => ("更新中", 0xCA8A35u),
            "missing" => ("未下载", 0xCA8A35u), _ => ("异常", 0xD75656u)
        };
        var tag = Chip(state, color);
        if (code != "") ToolTipService.SetToolTip(tag, code);
        var label = Col(3, Cell(name, true));
        if (code != "" && item.Str("state") is "error" or "missing") label.Children.Add(Cell(code, false, true));
        var view = IconBtn("\uE890", "查看 " + name, () => ReadSet(name));
        var refresh = IconBtn("\uE72C", "更新 " + name, () => RefreshResources([item]));
        ProxyVirtual.Small(view); ProxyVirtual.Small(refresh);
        int used = references.GetValueOrDefault(name);
        var refs = Btn($"引用 {used}", () => Done(() => SetReference(name))); refs.IsEnabled = used > 0;
        var actions = Row(4, refs, view, refresh);
        FrameworkElement row;
        if (compact)
        {
            row = Col(7, Pair(label, tag), Note($"规则集  ·  {count} 条  ·  {size}  ·  {time}"), actions);
        }
        else row = ResourceGrid(Chip("规则集", 0x795DF6), label, tag, Cell(count), Cell(size), Cell(time, false, true, item.Str("updated_at", "—")), actions);
        return new ProxyRow(ProxyVirtual.Line(row), () => view.IsEnabled = refresh.IsEnabled = CanUseResources);
    }
    private async Task ReadSet(string name)
    {
        if (!CanUseResources) return;
        reading = true; UpdateResourceButtons();
        long expected = revision;
        try
        {
            var reply = await C.Core("resources.read", new { kind = "rule_set", name }) as JsonObject;
            if (!Active || !resourcesView || !C.Connected || !C.Running) return;
            if (expected != C.Revision || reply == null || reply.Str("name") != name) throw new InvalidOperationException("规则集已变化，请重新打开");
            await Dialog(name, Reader(reply), "", "关闭");
        }
        catch (Exception e) { if (Active && resourcesView) await Dialog(name, Note(ResourceProblem(e, true)), "", "关闭"); }
        finally { reading = false; if (Active) UpdateResourceButtons(); }
    }
}
