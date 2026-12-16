using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using static Kat.Native.StyleKit;

namespace Kat.Native;

// A stable index source lets live snapshots update counters, sorting and TTLs without
// resetting the native StackLayout or creating controls for off-screen records.
internal sealed partial class ConnectionsList
{
    // ItemsRepeater rejects a null ItemTemplate, even during teardown. Keep
    // the template installed and break the native -> managed owner edge here.
    sealed partial class RowFactory(ConnectionsList owner) : IElementFactory
    {
        private ConnectionsList? live = owner;
        public UIElement GetElement(ElementFactoryGetArgs args) => live?.GetElement(args) ?? new Border();
        public void RecycleElement(ElementFactoryRecycleArgs args) => live?.RecycleElement(args);
        public void Detach() => live = null;
    }
    readonly RowFactory factory;
    internal sealed class Row(FrameworkElement root, Func<int,string> bind, Action? clear = null)
    {
        internal readonly FrameworkElement Root = root;
        internal int Index;
        internal string Key = "";
        internal void Bind(int index) { Index = index; Key = bind(index); }
        internal void Clear() { Key = ""; clear?.Invoke(); }
    }
    readonly Func<Row> create;
    readonly Func<bool> active;
    readonly Dictionary<UIElement,Row> realized = new();
    readonly Stack<Row> recycled = new();
    readonly ItemsRepeater list;
    ObservableCollection<object> indices = new();
    int version;
    bool released;
    double? pendingOffset;
    string? pendingReveal;
    Action? onLoad;
    internal readonly ScrollViewer Scroll;
    internal ConnectionsList(string label, Func<Row> makeRow, Func<bool> isActive)
    {
        create = makeRow; active = isActive; factory = new RowFactory(this);
        list = new ItemsRepeater { Layout = new StackLayout(), VerticalCacheLength = 1,
            ItemTemplate = factory, ItemsSource = indices, ItemTransitionProvider = null };
        Scroll = new ScrollViewer { Content = list, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            HorizontalScrollMode = ScrollMode.Disabled, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Top };
        Accessible(Scroll,label);
        Scroll.Loaded += (_,_) => {
            var restore = onLoad; onLoad = null;
            if (restore != null) Scroll.DispatcherQueue.TryEnqueue(() => restore());
        };
    }
    public UIElement GetElement(ElementFactoryGetArgs args)
    {
        var row = recycled.TryPop(out var spare) ? spare : create();
        realized.Add(row.Root,row);
        row.Bind((int)args.Data);
        return row.Root;
    }
    public void RecycleElement(ElementFactoryRecycleArgs args)
    {
        if (!realized.Remove(args.Element,out var row)) return;
        row.Clear(); if (!released) recycled.Push(row);
    }

    internal void Release()
    {
        if (released) return;
        released = true; version++; onLoad = null;
        list.ItemsSource = null;
        factory.Detach();
        Scroll.Content = null;
        foreach (var row in realized.Values) row.Clear();
        realized.Clear(); recycled.Clear();
    }

    // Capture actual viewport coordinates, not an estimated row height: a selected
    // record can contain a variable-height detail and the stream may trim either end.
    internal void Update(int count, Func<string,int> locate, string? selected = null,
        int reveal = -1, double? reset = null, bool follow = false)
    {
        if (released) return;
        // An immediate second render (e.g. starting a diagnostics refresh) must not
        // discard a tab restore or a deep link before layout has run.
        int token = ++version, anchor = -1;
        onLoad = null;
        if (reset != null || follow || count == 0) { pendingReveal = null; pendingOffset = reset; }
        if (reveal >= 0) pendingReveal = selected;
        else if (pendingReveal != null && pendingReveal == selected) reveal = locate(pendingReveal);
        reset = pendingOffset;
        double y = 0;
        bool show = reveal >= 0;
        if (!show && !follow && reset == null && Scroll.IsLoaded)
        {
            foreach (var row in realized.Values)
            {
                if (!row.Root.IsLoaded || row.Root.ActualHeight <= 0) continue;
                double top = row.Root.TransformToVisual(Scroll).TransformPoint(default).Y;
                if (top >= Scroll.ViewportHeight || top + row.Root.ActualHeight <= 0) continue;
                bool chosen = row.Key == selected;
                if (!chosen && (Scroll.VerticalOffset < 1 || anchor >= 0 && top >= y)) continue;
                int next = locate(row.Key);
                if (next < 0) continue;
                y = top; anchor = next;
                if (chosen) break;
            }
        }
        // Avoid thousands of collection/layout notifications on initial loads,
        // mass expires, tab switches and incremental search over a full cache.
        if (count == 0) { if (indices.Count != 0) indices.Clear(); }
        else if (indices.Count == 0 || Math.Abs(count - indices.Count) > 96)
            list.ItemsSource = indices = new ObservableCollection<object>(Enumerable.Range(0,count).Cast<object>());
        else
        {
            while (indices.Count > count) indices.RemoveAt(indices.Count - 1);
            while (indices.Count < count) indices.Add(indices.Count);
        }
        foreach (var row in realized.Values.ToArray()) if (row.Index < count) row.Bind(row.Index);
        if (count == 0 || (!show && !follow && reset == null && anchor < 0)) return;
        double before = Scroll.VerticalOffset;
        void Restore()
        {
            if (version != token || !active() || !Scroll.IsLoaded) return;
            if (!show && !follow && reset == null && Math.Abs(Scroll.VerticalOffset - before) > 1) return;
            Scroll.UpdateLayout();
            if (version != token) return;
            pendingOffset = null; pendingReveal = null;
            if (!show && (follow || reset != null))
            {
                Jump(follow ? Scroll.ScrollableHeight : reset!.Value);
                return;
            }
            int index = show ? reveal : anchor;
            if (list.TryGetElement(index) is FrameworkElement row && row.ActualHeight > 0)
            {
                var top = row.TransformToVisual(Scroll).TransformPoint(default).Y;
                if (show && top >= 0 && top + row.ActualHeight <= Scroll.ViewportHeight) return;
                Jump(Scroll.VerticalOffset + top - y);
            }
            else
            {
                // Realize only the requested anchor (e.g. a deep link from Logs).
                var target = list.GetOrCreateElement(index);
                list.UpdateLayout();
                if (version == token && list.GetElementIndex(target) == index)
                    target.StartBringIntoView(new BringIntoViewOptions {
                        AnimationDesired = false, VerticalAlignmentRatio = 0, VerticalOffset = y });
            }
        }
        if (Scroll.IsLoaded) Scroll.DispatcherQueue.TryEnqueue(Restore);
        else onLoad = Restore;
    }
    internal void Jump(double offset)
    {
        var value = Math.Clamp(offset,0,Scroll.ScrollableHeight);
        if (Math.Abs(value - Scroll.VerticalOffset) > .5) Scroll.ChangeView(null,value,null,true);
    }

    // Keep a finite viewport even when the shell itself hosts the page in a ScrollViewer.
    internal static Grid Below(FrameworkElement tools, FrameworkElement content)
    {
        var grid = new Grid();
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = new GridLength(1,GridUnitType.Star) });
        grid.Children.Add(tools); Grid.SetRow(content,1); grid.Children.Add(content);
        return grid;
    }
    internal static Border Frame(KatWindow c, FrameworkElement tools, FrameworkElement content)
    {
        tools.Margin = new Thickness(12,8,12,8);
        var frame = c.Surface(Below(tools,content),0);
        frame.CornerRadius = new CornerRadius(12);
        void Resize() => frame.Height = Math.Max(tools.ActualHeight + 156,c.BodyHeight);
        tools.SizeChanged += (_,_) => Resize();
        void Changed(object sender, WindowSizeChangedEventArgs args) => frame.DispatcherQueue.TryEnqueue(Resize);
        frame.Loaded += (_,_) => { Resize(); c.SizeChanged -= Changed; c.SizeChanged += Changed; };
        frame.Unloaded += (_,_) => c.SizeChanged -= Changed;
        Resize();
        return frame;
    }
    internal static Grid Tools(double width, FrameworkElement left, FrameworkElement right, double threshold,
        double first = 1, double last = 0)
    {
        var grid = Columns(left,right,first,last,7);
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        bool? stacked = null;
        void Fit(double w)
        {
            if (w <= 0 || stacked == (w < threshold)) return;
            bool wrap = w < threshold; stacked = wrap;
            GridLength Col(double size) => size == 0 ? GridLength.Auto : new GridLength(size,GridUnitType.Star);
            grid.ColumnDefinitions[0].Width = Col(wrap ? 1 : first);
            grid.ColumnDefinitions[1].Width = wrap ? new GridLength(0) : Col(last);
            grid.ColumnSpacing = wrap ? 0 : 7; grid.RowSpacing = wrap ? 6 : 0;
            Grid.SetColumn(right,wrap ? 0 : 1); Grid.SetRow(right,wrap ? 1 : 0);
        }
        Fit(width); grid.SizeChanged += (_,e) => Fit(e.NewSize.Width);
        return grid;
    }
    internal static ToggleButton Tab(string label) => new() { Content = label, FontSize = 13,
        CornerRadius = new CornerRadius(8), MinHeight = 30, Padding = new Thickness(9,4,9,5) };
    internal static Grid Choices(KatWindow c, string label, string[] options, Action<int> choose)
    {
        var row = Horizontal(3);
        var buttons = options.Select(Tab).ToArray();
        var combo = new ComboBox { ItemsSource = options, SelectedIndex = 0, FontSize = 13,
            CornerRadius = new CornerRadius(8), HorizontalAlignment = HorizontalAlignment.Stretch };
        Accessible(combo,label); Accessible(row,label);
        int selected = 0;
        void Set(int index)
        {
            if (index < 0) return;
            bool change = selected != index; selected = index;
            for (int i = 0; i < buttons.Length; i++) buttons[i].IsChecked = i == index;
            if (combo.SelectedIndex != index) combo.SelectedIndex = index;
            if (change) _ = c.Guard(() => { choose(index); return Task.CompletedTask; });
        }
        for (int i = 0; i < buttons.Length; i++)
        {
            int index = i;
            buttons[i].Click += (_,_) => Set(index); row.Children.Add(buttons[i]);
        }
        Set(0); combo.SelectionChanged += (_,_) => Set(combo.SelectedIndex);
        var host = new Grid(); host.Children.Add(combo); host.Children.Add(row);
        void Fit(double width)
        {
            bool narrow = width < options.Length * 62;
            combo.Visibility = narrow ? Visibility.Visible : Visibility.Collapsed;
            row.Visibility = narrow ? Visibility.Collapsed : Visibility.Visible;
        }
        Fit(0); host.SizeChanged += (_,e) => Fit(e.NewSize.Width);
        return host;
    }
}
