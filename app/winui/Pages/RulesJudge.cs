using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Windows.System;

namespace Kat.Native;

internal sealed partial class RulesPage
{
    private int judgeEpoch, winner = -1;
    private bool judging;
    private TextBox judgeInput = null!;
    private Button submit = null!;
    private StackPanel judgeResult = null!;
    private FrameworkElement judgePanel = null!;
    private FrameworkElement BuildJudge()
    {
        judgeInput = Input("example.com / 1.1.1.1 / https://...");
        AutomationProperties.SetName(judgeInput, "规则判定输入");
        judgeInput.KeyDown += (_, e) =>
        {
            if (e.Key == VirtualKey.Enter) { e.Handled = true; _ = Run(Preview); }
            else if (e.Key == VirtualKey.Escape) { e.Handled = true; _ = Run(() => Done(ToggleJudge)); }
        };
        judgeInput.TextChanged += (_, _) =>
        {
            if (judging) return;
            bool highlighted = winner >= 0;
            ClearJudge();
            if (highlighted) DrawRules();
        };
        submit = Btn("判定", Preview, true);
        judgeResult = Col(6);
        AutomationProperties.SetLiveSetting(judgeResult, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        var content = Card(Col(9,
            Pair(Txt("规则判定   ·   域名、IP、网址", 14, true), IconBtn("\uE711", "关闭规则判定", () => Done(ToggleJudge))),
            Pair(judgeInput, submit), judgeResult), 12);
        judgePanel = new ScrollViewer { MaxHeight = 176, Content = content, HorizontalScrollMode = ScrollMode.Disabled,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        judgePanel.Visibility = Visibility.Collapsed;
        return judgePanel;
    }
    private void ToggleJudge()
    {
        bool open = judgePanel.Visibility != Visibility.Visible;
        judgePanel.Visibility = Vis(open);
        if (open) judgeInput.Focus(FocusState.Programmatic);
        else judge.Focus(FocusState.Programmatic);
        if (winner >= 0)
        {
            if (open) LocateWinner(); else DrawRules();
        }
    }
    private void ClearJudge()
    {
        judgeEpoch++; winner = -1; judging = false;
        submit.Content = "判定"; submit.IsEnabled = C.Connected && !string.IsNullOrWhiteSpace(judgeInput.Text);
        judgeInput.IsEnabled = C.Connected;
        judgeResult.Children.Clear();
        judgeResult.Children.Add(Note("输入域名、IP 或网站链接，按回车查看首条命中规则与出口链路"));
    }
    private void LocateWinner()
    {
        if (resourcesView || winner < 0 || winner > rules.Count) return;
        if (debounce.IsEnabled) Filter(false);
        int position = winner == rules.Count ? filtered.Count : filtered.FindIndex(x => x.Index == winner);
        if (position < 0)
        {
            syncing = true; types.SelectedIndex = 0; query.Text = ""; syncing = false;
            clearRef.Visibility = Visibility.Collapsed; setFilter = null; filtered = rules.ToList();
            position = winner;
        }
        DrawRules();
        var matched = winner;
        table.Reveal(position, identify: entry => !resourcesView && judgePanel.Visibility == Visibility.Visible && matched == winner && (entry?.Index ?? rules.Count) == matched);
    }
    private async Task Preview()
    {
        string target = judgeInput.Text.Trim();
        if (judging || !C.Connected || target.Length == 0) return;
        int epoch = ++judgeEpoch;
        bool Current() => Active && epoch == judgeEpoch;
        judging = true; submit.Content = "判定中…"; judgeInput.IsEnabled = submit.IsEnabled = false;
        if (winner >= 0) { winner = -1; DrawRules(); }
        judgeResult.Children.Clear(); judgeResult.Children.Add(Note("正在判定匹配规则与出口链路…"));
        try
        {
            var reply = await C.Core("routing.previewTarget", new { target });
            if (!Current()) return;
            if (revision != C.Revision) throw new InvalidOperationException("配置已变化，请重新判定");
            var t = reply.Get("target"); var m = reply.Get("matched");
            bool fallback = m.Str("source") == "final";
            long n = m.Int("index");
            if (reply.Str("scope") != "target-only" || !fallback && (m.Str("source") != "rule" || n < 1 || n > rules.Count))
                throw new InvalidOperationException("未收到有效的判定结果");
            winner = fallback ? rules.Count : (int)n - 1;
            var chain = reply.Strings("chain").DefaultIfEmpty(m.Str("policy")).Select(Label);
            var host = t.Str("host");
            var payload = fallback ? "其余全部流量" : m.Str("payload") is { Length: > 0 } content ? content : host;
            judgeResult.Children.Clear();
            judgeResult.Children.Add(Split(Txt(fallback ? "未命中前置规则 · 最终路由" : $"命中第 #{n} 条", 15, true),
                Row(8, TypeTag(fallback ? "MATCH" : m.Str("type")), Btn("定位到行", () => Done(LocateWinner))), 1, 0, 450));
            judgeResult.Children.Add(Note("匹配   " + payload));
            if (host != "" && !target.Equals(host, StringComparison.OrdinalIgnoreCase)) judgeResult.Children.Add(Note("提取目标   " + host));
            var label = Txt("出口   " + string.Join("  →  ", chain), 14, true);
            label.TextWrapping = TextWrapping.Wrap; label.IsTextSelectionEnabled = true; judgeResult.Children.Add(label);
            if (reply.Flag("resolved") && t.Strings("addresses").Any()) judgeResult.Children.Add(Note("DNS 解析   " + string.Join(" · ", t.Strings("addresses"))));
            if (judgePanel.Visibility == Visibility.Visible) LocateWinner();
        }
        catch (Exception ex)
        {
            if (!Current()) return;
            judgeResult.Children.Clear(); judgeResult.Children.Add(Note(ex.Message));
        }
        finally
        {
            if (Current()) { judging = false; submit.Content = "判定"; judgeInput.IsEnabled = submit.IsEnabled = C.Connected; }
        }
    }
}
