using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class DnsPage
{
    private static string ServerName(string server)
    {
        if (server == "") return "—";
        if (server == "system") return "系统 DNS";
        if (server == "hosts") return "本地 Hosts";
        if (!server.StartsWith("HTTPS ", StringComparison.Ordinal)) return server;
        return Uri.TryCreate(server[6..], UriKind.Absolute, out var uri) ? "DoH · " + uri.Authority : server[6..];
    }

    private static string Ttl(long seconds)
    {
        if (seconds < 60) return $"{Math.Max(0, seconds)}s";
        return $"{seconds / 60}m" + (seconds % 60 == 0 ? "" : $" {seconds % 60}s");
    }

    private sealed record Entry(long Seq, string Clock, string Name, string Source, string Type, string[] Addresses,
        string RawServer, string Server, bool Cached, string Outcome, string Timing, bool IsCache)
    {
        internal string Key { get; } = IsCache ? string.Join('\0',Name,Type,RawServer) : Seq.ToString(CultureInfo.InvariantCulture);
        internal string State => Outcome switch
        {
            "ok" => Cached ? "命中" : "成功", "nxdomain" => "不存在", "nodata" => "空记录", _ => "失败"
        };
        internal string Empty => IsCache ? $"{Type} 缓存已就绪" : Outcome switch
        {
            "ok" => $"{Type} 记录已应答", "nxdomain" => "域名不存在 (NXDOMAIN)",
            "nodata" => "无该类型记录", _ => "解析未返回地址"
        };
        internal static Entry Read(JsonObject item, bool cache)
        {
            var source = cache ? "" : item.Str("source") switch
            {
                "tun" => "TUN", "kernel" or "" => "路由", "test" => "测试", var s => s
            };
            var clock = cache ? "—" : ConnectionsView.Clock(item.Str("time"));
            var server = item.Str("server");
            var cached = item.Flag("cached");
            var timing = cache ? Ttl(item.Int("ttl_sec")) : cached ? "缓存 0 ms" : $"{item.Int("duration_ms")} ms";
            return new(item.Int("seq"), clock, item.Str("name") is { Length: > 0 } name ? name : "—", source,
                item.Str("qtype") is { Length: > 0 } type ? type : "A",
                item.Strings("addresses").Where(x => !string.IsNullOrWhiteSpace(x)).ToArray(),
                server, ServerName(server), cached, item.Str("outcome"), timing, cache);
        }
        internal bool Matches(string needle, int filter)
        {
            if (filter == 1 && !Cached || filter == 2 && (Cached || Outcome != "ok") || filter == 3 && Outcome == "ok") return false;
            if (needle.Length == 0) return true;
            bool Hit(string value) => value.Contains(needle, StringComparison.OrdinalIgnoreCase);
            return Hit(Name) || Hit(Type) || Hit(Source) || Hit(RawServer) || Hit(Server) || Addresses.Any(Hit);
        }
    }

    private sealed class RecordList
    {
        private readonly DnsPage owner;
        private readonly bool isCache, contrast = new Windows.UI.ViewManagement.AccessibilitySettings().HighContrast;
        private readonly TextBox search;
        private readonly TextBlock empty, error;
        private readonly Border heading;
        private readonly ConnectionsList items;
        private int filter;
        private bool compact;
        private IReadOnlyList<Entry> filtered = [];
        internal FrameworkElement View { get; }
        internal FrameworkElement Filter { get; }
        internal TextBlock Count { get; }
        internal string Error { set => Message(error,value); }
        internal long Dropped;
        internal void Release() { items.Release(); filtered = []; }

        internal RecordList(DnsPage parent, bool cacheMode)
        {
            owner = parent; isCache = cacheMode;
            search = owner.Input(isCache ? "搜索缓存域名、类型、地址或上游" : "搜索最近解析");
            if (isCache) Filter = search;
            else
            {
                var pick = ConnectionsList.Choices(owner.C,"解析筛选",["全部","缓存","上游","失败"],i => { filter = i; Render(true); });
                Filter = owner.Pair(search,pick,1,1.35,6);
            }
            Count = owner.Txt("",12,false,true); Count.MaxWidth = isCache ? 152 : 94;
            empty = owner.Note(""); empty.Margin = new Thickness(12,24,12,16);
            empty.VerticalAlignment = VerticalAlignment.Top; empty.HorizontalAlignment = HorizontalAlignment.Center;
            error = owner.Note(""); error.Margin = new Thickness(12,0,12,4); Error = "";
            items = new ConnectionsList(isCache ? "DNS 解析缓存" : "最近 DNS 解析",MakeRow,() => owner.Alive);
            heading = new Border { Height = 36, Padding = new Thickness(12,0,16,0), BorderThickness = new Thickness(0,0,0,1) };
            if (!contrast) heading.BorderBrush = StyleKit.ColorOf(owner.Dark ? 0xffffffu : 0x405780u,30);
            int min = isCache ? 610 : 744;
            compact = owner.Width < min;
            Header();
            var content = new Grid(); content.Children.Add(items.Scroll); content.Children.Add(empty);
            View = ConnectionsList.Below(owner.Col(0,error,heading),content);
            search.TextChanged += (_,_) => Render(true);
            View.SizeChanged += (_,e) => {
                if (!owner.Alive || e.NewSize.Width <= 0 || compact == (e.NewSize.Width < min)) return;
                compact = !compact; Header(); Render();
            };
        }
        private (bool, bool, long?, int)? lastState;
        private (bool, bool, long?, int) State => (owner.C.Running, !isCache && owner.paused,
            isCache ? owner.capacity : null, isCache ? owner.cache.Count : owner.recent.Count);
        internal void UpdateState()
        {
            if (lastState != State) Render();
        }
        internal void Render(bool reset = false)
        {
            lastState = State;
            IReadOnlyList<Entry> all = isCache ? owner.cache : owner.recent;
            var term = search.Text.Trim();
            filtered = filter == 0 && term.Length == 0 ? all : all.Where(x => x.Matches(term,filter)).ToArray();
            Count.Text = isCache ? (filtered.Count != all.Count ? $"匹配 {filtered.Count} · " : "") +
                (owner.capacity is long cap ? $"{all.Count} / {cap} 条" : "0 条") :
                $"{filtered.Count} 条" + (owner.paused ? " · 已暂停" : "");
            ToolTipService.SetToolTip(Count,Count.Text + (Dropped > 0 ? $" · 内核缓冲区累计覆盖 {Dropped} 条" : ""));
            Message(empty, filtered.Count > 0 ? "" : all.Count > 0 ? (isCache ? "无匹配的缓存记录" : "无匹配的 DNS 解析记录") :
                !owner.C.Running ? "内核未运行" : !isCache ? (owner.paused ? "已暂停接收新的 DNS 解析记录" : "等待新的 DNS 解析请求…") :
                owner.capacity == 0 ? "DNS 缓存已关闭（容量设为 0），可在「DNS 设置」中调整缓存条数" :
                owner.capacity == null ? "等待获取 DNS 缓存…" : "当前暂无存储的 DNS 缓存条目");
            int Locate(string key)
            {
                for (int i = 0; i < filtered.Count; i++) if (filtered[i].Key == key) return i;
                return -1;
            }
            items.Update(filtered.Count,Locate,reset:reset ? 0 : null);
        }
        private void Header()
        {
            string[] labels = compact ? [isCache ? "缓存域名 / 类型" : "查询域名 / 类型", "解析结果",isCache ? "剩余 TTL" : "耗时 / 状态"] :
                isCache ? ["缓存域名", "类型", "缓存地址", "来源上游", "剩余 TTL"] :
                ["时间", "查询域名", "类型", "解析结果", "上游 / 来源", "耗时", "状态"];
            var cells = labels.Select(s => owner.Txt(s,12,false,true)).ToArray();
            cells[^1].TextAlignment = TextAlignment.Right;
            if (!compact && !isCache) cells[^2].TextAlignment = TextAlignment.Right;
            heading.Child = Columns(cells);
        }
        private Grid Columns(params FrameworkElement[] cells)
        {
            double[] widths = compact ? [-1.2,-1,78] : isCache ? [-1.55,58,-1.35,-1,86] : [62,-1.4,52,-1.3,-.85,72,54];
            var grid = new Grid { ColumnSpacing = 8 };
            for (var i = 0; i < widths.Length; i++)
            {
                var size = widths[i];
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = size < 0 ? new GridLength(-size,GridUnitType.Star) : new GridLength(size) });
                Grid.SetColumn(cells[i],i); grid.Children.Add(cells[i]);
            }
            return grid;
        }
        private Button Cell(FrameworkElement label, Func<Task> click)
        {
            var button = owner.Btn("",click);
            if (Application.Current.Resources.TryGetValue("SubtleButtonStyle",out var style) && style is Style subtle) button.Style = subtle;
            button.HorizontalAlignment = HorizontalAlignment.Stretch;
            button.HorizontalContentAlignment = HorizontalAlignment.Stretch;
            button.MinWidth = 0; button.MinHeight = 28;
            button.Padding = new Thickness(1,0,1,0); button.Content = label;
            return button;
        }
        private ConnectionsList.Row MakeRow()
        {
            Entry? current = null;
            Task Details() => current == null ? Task.CompletedTask : owner.EntryDetails(current);
            var name = owner.Txt("",13.5,true);
            var meta = owner.Txt("",12,false,true);
            var domain = Cell(owner.Col(0,name,meta),Details);
            var type = owner.Txt("",12,true,true);
            var clock = owner.Txt("",12,false,true);
            var server = owner.Txt("",13,false,true);
            var timing = owner.Txt("",12,false,true);
            var state = owner.Txt("",12,true);
            timing.TextAlignment = state.TextAlignment = TextAlignment.Right;
            var ip = owner.Txt("",13.5);
            var first = Cell(ip,() => {
                if (current?.Addresses.FirstOrDefault() is string value) owner.Copy(value);
                return Task.CompletedTask;
            });
            var extra = owner.Txt("",12,true);
            var more = Cell(extra,Details);
            var result = owner.Pair(first,more,gap:2);
            var row = new Border { Padding = new Thickness(12,0,16,0), BorderThickness = new Thickness(0,0,0,1) };
            if (!contrast) row.BorderBrush = StyleKit.ColorOf(owner.Dark ? 0xffffffu : 0x405780u,18);
            Grid? cells = null;
            StackPanel? end = null;
            bool narrow = false;
            string Bind(int index)
            {
                var item = filtered[index];
                if (cells == null || narrow != compact)
                {
                    cells?.Children.Clear(); end?.Children.Clear();
                    narrow = compact; current = null;
                    row.Height = narrow ? 44 : 40;
                    meta.Visibility = Visible(narrow);
                    if (narrow)
                    {
                        end = owner.Col(0,timing,state); end.VerticalAlignment = VerticalAlignment.Center;
                        state.Visibility = Visible(!isCache);
                        cells = Columns(domain,result,end);
                    }
                    else cells = isCache ? Columns(domain,type,result,server,timing) : Columns(clock,domain,type,result,server,timing,state);
                    row.Child = cells;
                }
                var previous = current; current = item;
                if (ReferenceEquals(previous,item)) return item.Key;
                if (timing.Text != item.Timing) timing.Text = item.Timing;
                if (isCache && previous != null && previous.Key == item.Key && item.Addresses.SequenceEqual(previous.Addresses)) return item.Key;
                name.Text = item.Name; type.Text = item.Type; clock.Text = item.Clock; state.Text = item.State;
                server.Text = ConnectionsView.Join(item.Server,item.Source);
                meta.Text = ConnectionsView.Join(item.Type,isCache ? "" : item.Clock,item.Source,item.Server);
                if (!contrast && !isCache) state.Foreground = item.Outcome == "ok" ?
                    StyleKit.ColorOf(owner.Dark ? 0x74dbacu : 0x007448u) : StyleKit.ColorOf(owner.Dark ? 0xff9b91u : 0xb12618u);
                var addresses = item.Addresses;
                ip.Text = addresses.FirstOrDefault() ?? item.Empty;
                extra.Text = $"+{addresses.Length - 1}";
                first.IsEnabled = addresses.Length > 0; more.Visibility = Visible(addresses.Length > 1);
                AutomationProperties.SetName(domain,$"查看 {item.Name} 解析详情");
                AutomationProperties.SetName(first,addresses.Length == 0 ? item.Empty : "复制 " + ip.Text);
                AutomationProperties.SetName(more,$"查看全部 {addresses.Length} 条地址");
                ToolTipService.SetToolTip(domain,ConnectionsView.Join(item.Name,meta.Text));
                ToolTipService.SetToolTip(first,addresses.Length == 0 ? item.Empty : "点击复制 " + ip.Text);
                ToolTipService.SetToolTip(server,item.RawServer.Length > 0 ? item.RawServer : item.Server);
                return item.Key;
            }
            return new ConnectionsList.Row(row,Bind,() => current = null);
        }
    }

    private Task EntryDetails(Entry item)
    {
        var info = item.IsCache ? $"{item.Type} · 剩余 TTL {item.Timing}" :
            $"{item.Clock} · {item.Source} · {item.Type} · {item.State} · {item.Timing}";
        var body = Col(10, Pair(Note(item.Name), IconBtn("\uE8C8", "复制域名", () => { Copy(item.Name); return Task.CompletedTask; })),
            Note(info), Note("上游：" + (item.RawServer.Length == 0 || item.RawServer is "hosts" or "system" ? item.Server : item.RawServer)));
        body.Children.Add(item.Addresses.Length == 0 ? Note(item.Empty) :
            AddressList(item.Addresses.Select(ip => (InferType(ip, item.Type), ip)).ToArray()));
        return Dialog(item.IsCache ? "缓存详情" : "解析详情", body, "", "关闭");
    }

    private static string InferType(string ip, string fallback = "A") => ip.Contains(':') ? "AAAA" :
        ip.Count(c => c == '.') == 3 && ip.All(c => char.IsAsciiDigit(c) || c == '.') ? "A" : fallback;

    private FrameworkElement AddressList((string Type, string Address)[] values)
    {
        var labels = values.Select(x => $"{x.Type}     {x.Address}").ToArray();
        var list = new ListView
        {
            SelectionMode = ListViewSelectionMode.None, IsItemClickEnabled = true, MaxHeight = 240,
            ItemsSource = labels
        };
        AutomationProperties.SetName(list, "全部解析地址，点击复制");
        list.ItemClick += (_, e) =>
        {
            var index = e.ClickedItem is string line ? Array.IndexOf(labels, line) : -1;
            if (index >= 0) Copy(values[index].Address);
        };
        var copy = Btn("复制全部", () => { Copy(string.Join('\n', values.Select(x => x.Address))); return Task.CompletedTask; }, false, "\uE8C8");
        return Col(5, Pair(Note($"{values.Length} 条地址 · 点击单条复制"), copy), list);
    }
}
