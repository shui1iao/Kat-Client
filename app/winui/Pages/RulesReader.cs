using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.UI.Text;
using InlineText = Microsoft.UI.Xaml.Documents.Run;

namespace Kat.Native;

internal sealed partial class RulesPage
{
    private static (string Type, string Value) SplitEntry(string line, string format, string behavior)
    {
        if (format == "sing-box-json") return ("JSON", line);
        if (behavior == "") behavior = format;
        if (behavior == "ipcidr") return (line.Contains(':') ? "IP-CIDR6" : "IP-CIDR", line);
        if (behavior is "domain" or "surge-domain-set")
        {
            if (line.StartsWith('.') && format is "yaml" or "mihomo-text") return ("SUBDOMAIN", line);
            if (line.StartsWith('.') || line.StartsWith("+.", StringComparison.Ordinal)) return ("DOMAIN-SUFFIX", line);
            return (line.Contains('*') ? "DOMAIN-WILDCARD" : "DOMAIN", line);
        }
        int comma = line.IndexOf(',');
        if (comma > 0 && line[..comma].Trim() is { } type && Regex.IsMatch(type, "^[a-zA-Z][a-zA-Z0-9-]*$"))
            return (type.ToUpperInvariant(), line[(comma + 1)..]);
        return ("RULE", line);
    }
    private static (int From, int To) Emphasis(string type, string value)
    {
        if (type is "IP-CIDR" or "IP-CIDR6" or "SRC-IP-CIDR" or "SRC-IP")
        {
            var m = Regex.Match(value, @"^([0-9a-fA-F:.]{1,45})/([0-9]{1,3})(?=,|$)");
            if (m.Success && ValidIP(m.Groups[1].Value) && int.Parse(m.Groups[2].Value) <= (m.Groups[1].Value.Contains(':') ? 128 : 32))
                return (0, m.Groups[1].Length);
        }
        if (type is not ("DOMAIN" or "DOMAIN-SUFFIX" or "DOMAIN-WILDCARD" or "SUBDOMAIN") || value.Length > 256) return (0, value.Length);
        int lead = Regex.Match(value, @"^(?:[+*]\.|\.)").Length;
        int end = value.EndsWith('.') ? value.Length - 1 : value.Length;
        if (lead >= end) return (0, value.Length);
        var labels = value[lead..end].Split('.');
        if (labels.Any(l => !Regex.IsMatch(l, @"^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?$"))) return (0, value.Length);
        return labels.Length < 3 || !Regex.IsMatch(labels[^1], "^[a-zA-Z]{3,}$") ? (lead, end) : (end - labels[^1].Length - 1 - labels[^2].Length, end);
    }
    private TextBlock EntryValue(string type, string value, string keyword)
    {
        var text = Txt("", 13); text.IsTextSelectionEnabled = true;
        ToolTipService.SetToolTip(text, value);
        var (main, end) = Emphasis(type, value);
        void Add(int a, int b, int style)
        {
            if (a >= b) return;
            var part = new InlineText { Text = value[a..b] };
            if (style == 1) part.Foreground = StyleKit.ColorOf(Dark ? 0xA4B0C6u : 0x65728Au);
            if (style == 2)
            {
                part.Foreground = StyleKit.ColorOf(Dark ? 0xFFD685u : 0x924000u);
                part.FontWeight = new FontWeight { Weight = 700 };
            }
            text.Inlines.Add(part);
        }
        void Plain(int a, int b)
        {
            Add(a, Math.Min(b, main), 1); Add(Math.Max(a, main), Math.Min(b, end), 0); Add(Math.Max(end, a), b, 1);
        }
        int from = 0;
        if (keyword.Length > 0)
        {
            for (int n = 0; n < 16; n++)
            {
                int found = value.IndexOf(keyword, from, StringComparison.OrdinalIgnoreCase);
                if (found < 0) break;
                Plain(from, found); Add(found, found + keyword.Length, 2); from = found + keyword.Length;
            }
        }
        Plain(from, value.Length);
        return text;
    }
    private sealed record SourceLine(string Type, string Value, string Original);
    private FrameworkElement Reader(JsonObject reply)
    {
        const int top = 4;
        bool binary = reply.Flag("binary");
        string format = reply.Str("format"), behavior = reply.Str("behavior"), total = CountOf(reply, "total");
        var meta = new[] { format.ToUpperInvariant(), behavior, "本机加载 " + When(reply.Str("updated_at")) };
        var body = Col(9, Txt(total + (binary ? " 条索引条目" : " 条源条目"), 18, true), Note(string.Join(" · ", meta.Where(s => s.Length > 0))));
        if (binary)
        {
            body.Children.Add(Note($"二进制格式规则集，无法逐条查看，共 {total} 条索引条目"));
            return body;
        }
        // Keep the source expressions (including leading dots and options), group only once.
        var groups = reply.Strings("items").Select(line =>
        {
            var (type, value) = SplitEntry(line, format, behavior);
            return new SourceLine(type, value, line);
        }).GroupBy(x => x.Type).OrderByDescending(g => g.Count()).ToArray();
        int loaded = groups.Sum(g => g.Count());
        if (reply.Flag("truncated")) body.Children.Add(Note($"内容已截断：本机共 {total} 条源条目，仅载入前 {loaded:N0} 条供搜索。"));
        var search = Input("搜索规则条目");
        var summary = Note("");
        var bar = new Grid { Height = 6, CornerRadius = new CornerRadius(3) };
        var slices = new List<Border>();
        uint[] colors = [0x4485E6, 0x10A88C, 0xDF9F44, 0x9364EA, 0x798699];
        var options = new List<string> { $"全部  ·  {loaded:N0}" };
        for (int i = 0; i < Math.Min(top + 1, groups.Length); i++)
        {
            string key = i < top ? groups[i].Key : "其它";
            int count = i < top ? groups[i].Count() : groups.Skip(top).Sum(g => g.Count());
            double pct = 100d * count / loaded;
            string share = pct < 1 ? "<1%" : pct > 99 && pct < 100 ? ">99%" : $"{Math.Round(pct, MidpointRounding.AwayFromZero)}%";
            string caption = $"{key}  ·  {count:N0}  ·  {share}";
            options.Add(caption);
            var slice = new Border { Background = StyleKit.ColorOf(colors[i]) };
            ToolTipService.SetToolTip(slice, caption); slices.Add(slice);
            bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(count, GridUnitType.Star) });
            Grid.SetColumn(slice, i); bar.Children.Add(slice);
        }
        int kind = 0;
        var matches = new List<SourceLine>();
        var totals = new Dictionary<string, int>();
        var shades = groups.Select((g, i) => (g.Key, Color: colors[Math.Min(i, top)])).ToDictionary(x => x.Key, x => x.Color);
        string needle = "";
        var output = new ProxyVirtual<SourceLine>((line, index) =>
        {
            var text = EntryValue(line.Type, line.Value, needle);
            if (index > 0 && matches[index - 1].Type == line.Type) return new ProxyRow(text);
            return new ProxyRow(Col(6, Chip($"{line.Type}  ·  {totals[line.Type]:N0}", shades[line.Type]), text));
        }, 7);
        output.View.MaxHeight = 350;
        void Search()
        {
            matches.Clear(); totals.Clear(); needle = search.Text.Trim();
            for (int i = 0; i < slices.Count; i++) slices[i].Opacity = kind == 0 || kind == i + 1 ? 1 : .24;
            for (int i = 0; i < groups.Length; i++)
            {
                if (kind != 0 && kind != Math.Min(i, top) + 1) continue;
                var group = groups[i];
                int before = matches.Count;
                foreach (var line in group)
                    if (needle.Length == 0 || line.Original.Contains(needle, StringComparison.OrdinalIgnoreCase)) matches.Add(line);
                totals[group.Key] = matches.Count - before;
            }
            summary.Text = matches.Count > 0 ? $"共 {matches.Count:N0} 条" : loaded == 0 ? "没有可查看的条目" : "没有匹配的条目";
            output.Set(matches.ToArray(), rebuild: true, top: true);
        }
        search.TextChanged += (_, _) => _ = Run(() => Done(Search));
        if (groups.Length > 1)
        {
            var choice = Pick("按规则类型筛选（占比按已载入源条目计算）", options, 0, n => { kind = n; Search(); });
            body.Children.Add(bar); body.Children.Add(Split(search, choice, 1, 1.15, 435));
        }
        else body.Children.Add(search);
        body.Children.Add(summary); body.Children.Add(output.View); Search();
        return body;
    }
}
