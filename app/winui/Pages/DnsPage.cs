using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class DnsPage : KatPage
{
    private readonly ConnectionsPoll poll;
    public DnsPage(KatWindow c) : base(c) { poll = new(c,this); }

    private enum Tab { Recent, Cache, Settings }
    private Tab tab;
    private ToggleButton[] tabs = [];
    private FrameworkElement[] panels = [], tools = [];
    private Button pause = null!, clearRecent = null!, refreshCache = null!, clearCache = null!, clearSettingsCache = null!;
    private readonly List<Entry> recent = [];
    private IReadOnlyList<Entry> cache = [];
    private long? capacity;
    private RecordList logList = null!, cacheList = null!;
    private long cursor, instance, logVersion, cacheVersion;
    private bool paused, clearing, left;
    private bool Alive => !left && Active;
    private static Visibility Visible(bool show) => show ? Visibility.Visible : Visibility.Collapsed;
    private static void Message(TextBlock block, string text)
    {
        if (block.Text != text) block.Text = text;
        block.Visibility = Visible(text.Length != 0);
    }

    public override FrameworkElement Build(string? target)
    {
        tab = target switch { "settings" => Tab.Settings, "cache" => Tab.Cache, _ => Tab.Recent };
        var bar = Row(3);
        tabs = new[] { "最近解析", "解析缓存", "DNS 设置" }.Select((label, i) =>
        {
            var button = ConnectionsList.Tab(label);
            AutomationProperties.SetName(button, label);
            button.Click += (_, _) => _ = Run(async () =>
            {
                var changed = tab != (Tab)i;
                if (changed)
                {
                    poll.Stop(); logVersion++; cacheVersion++;
                    if (tab == Tab.Recent) ShowQuery(false);
                    tab = (Tab)i;
                }
                ShowTab();
                if (changed) await Refresh(true);
            });
            bar.Children.Add(button);
            return button;
        }).ToArray();

        logList = new RecordList(this, false);
        cacheList = new RecordList(this, true);
        BuildQuery();
        pause = Btn("暂停", TogglePause);
        clearRecent = IconBtn("\uE74D", "清空最近解析", ClearLog);
        refreshCache = Btn("刷新", () => Refresh(true), false, "\uE72C");
        clearCache = Btn("清除缓存", ClearCache, false, "\uE74D");
        clearSettingsCache = Btn("清除缓存", ClearCache, false, "\uE74D");
        var settings = new ScrollViewer { Content = BuildSettings(), Padding = new Thickness(12,0,12,12),
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        panels = [logList.View,cacheList.View,settings];
        tools = [
            ConnectionsList.Tools(Width,logList.Filter,Row(6,logList.Count,queryToggle,pause,clearRecent),530),
            ConnectionsList.Tools(Width,cacheList.Filter,Row(6,cacheList.Count,refreshCache,clearCache),500),
            Pair(summary,clearSettingsCache)
        ];
        var actions = new Grid(); var content = new Grid();
        foreach (var item in tools) actions.Children.Add(item);
        foreach (var panel in panels) content.Children.Add(panel);
        ShowTab();
        Sync();
        return ConnectionsList.Frame(C,ConnectionsList.Tools(Width,bar,actions,816,0,1),content);
    }

    private void ShowTab()
    {
        for (var i = 0; i < tabs.Length; i++)
        {
            tabs[i].IsChecked = i == (int)tab;
            tools[i].Visibility = panels[i].Visibility = Visible(i == (int)tab);
        }
    }

    private void Sync()
    {
        if (!C.Running)
        {
            cacheVersion++;
            cache = []; capacity = null;
            cacheList.Error = "";
            if (querying) InvalidateQuery();
        }
        SyncQuery();
        pause.Content = paused ? "继续" : "暂停";
        StyleKit.Accessible(pause,(string)pause.Content);
        clearRecent.IsEnabled = recent.Count != 0;
        refreshCache.IsEnabled = C.Running && !clearing;
        clearCache.IsEnabled = clearSettingsCache.IsEnabled = C.Running && !C.Busy && !clearing && !saving;
        if (tab == Tab.Settings) SyncSettings();
        if (tab == Tab.Cache) cacheList.UpdateState();
        if (tab == Tab.Recent) logList.UpdateState();
    }

    // Rebind after the action and any pending document revision notifications.
    private void SyncLater() => pause.DispatcherQueue.TryEnqueue(() =>
    {
        if (Alive) _ = Run(() => { Sync(); return Task.CompletedTask; });
    });

    public override async Task Refresh(bool force)
    {
        if (!Alive) return;
        Sync();
        if (tab == Tab.Recent && !paused && C.Connected && C.Status.Count > 0) await poll.Read(force,PullLog);
        else if (tab == Tab.Cache && C.Running && !clearing) await poll.Read(force,LoadCache,1500);
        else poll.Stop();
    }

    public override void Leave()
    {
        left = true;
        poll.Dispose(); logVersion++; cacheVersion++; queryVersion++;
        if (queryOpen) queryBody.Hide();
        logList.Release(); cacheList.Release(); recent.Clear(); cache = [];
    }

    private async Task PullLog()
    {
        if (!Alive || tab != Tab.Recent || paused || C.Status.Count == 0) return;
        var version = ++logVersion;
        try
        {
            var reply = await C.Core("logs.dns", new { instance, after = cursor, limit = 500 }) as JsonObject
                ?? throw new InvalidOperationException("DNS 日志响应无效");
            if (!Alive || version != logVersion) return;
            if (!C.Connected || C.Status.Count == 0) return;
            var batch = LogsBatch.Read(reply,instance,cursor);
            var incoming = batch.Entries.Select(x => Entry.Read(x,false)).Reverse().ToList();
            if (batch.Reset) recent.Clear();
            if (incoming.Count > 0)
            {
                recent.InsertRange(0, incoming);
                if (recent.Count > 2000) recent.RemoveRange(2000, recent.Count - 2000);
            }
            cursor = batch.Cursor; instance = batch.Instance;
            logList.Dropped = batch.Dropped;
            logList.Error = "";
            if (batch.Reset || incoming.Count != 0) logList.Render(batch.Reset);
            clearRecent.IsEnabled = recent.Count != 0;
        }
        catch (Exception ex)
        {
            if (Alive && version == logVersion) logList.Error = ex.Message;
        }
    }

    private async Task TogglePause()
    {
        poll.Stop(); paused = !paused;
        logVersion++;
        Sync();
        if (!paused) await Refresh(true);
    }

    private async Task ClearLog()
    {
        if (recent.Count == 0 || !await Confirm("清空最近解析？", "只清空本页已显示的记录，不清除内核缓存。", "清空") || !Alive) return;
        logVersion++;
        recent.Clear(); // Keep the cursor. A local clear must not replay old records.
        logList.Render(true);
        SyncLater();
    }

    private async Task LoadCache()
    {
        if (!Alive || tab != Tab.Cache || !C.Running || clearing) return;
        var version = ++cacheVersion;
        try
        {
            var reply = await C.Core("dns.cache.list") as JsonObject
                ?? throw new InvalidOperationException("DNS 缓存响应无效");
            if (!Alive || version != cacheVersion || !C.Running) return;
            if (reply.Get("entries") is not JsonArray || reply.Int("capacity",-1) < 0)
                throw new InvalidOperationException("DNS 缓存响应不完整");
            // Do not parse thousands of entries on the input thread. Keep the kernel's TTL ordering.
            var entries = await Task.Run(() => reply.Rows("entries").Select(x => Entry.Read(x, true)).ToArray());
            if (!Alive || version != cacheVersion || !C.Running) return;
            cache = entries;
            capacity = reply.Int("capacity");
            cacheList.Error = "";
            cacheList.Render();
        }
        catch (Exception ex)
        {
            if (Alive && version == cacheVersion) cacheList.Error = ex.Message;
        }
    }

    private async Task ClearCache()
    {
        if (!Alive || !C.Running || C.Busy || clearing || saving) return;
        var revision = C.Revision;
        if (!await Confirm("清除 DNS 缓存？", "将清除内核中的全部 DNS 缓存，包括筛选结果以外的条目。后续请求将重新解析。", "清除缓存")) return;
        if (!Alive || !C.Running || C.Busy || clearing || saving || C.Revision != revision) return;
        poll.Stop(); cacheVersion++;
        clearing = true;
        Sync();
        try
        {
            var reply = await C.Core("dns.cache.clear");
            if (!Alive) return;
            cache = [];
            cacheList.Error = "";
            cacheList.Render(true);
            Toast(reply.Num("cleared") != null ? $"已清除 {reply.Int("cleared")} 条" : "DNS 缓存已清除");
        }
        finally
        {
            clearing = false;
            if (Alive)
            {
                SyncLater();
                if (tab == Tab.Cache) _ = Run(() => Refresh(true));
            }
        }
    }
}
