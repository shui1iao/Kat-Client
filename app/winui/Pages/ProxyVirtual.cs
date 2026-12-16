using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

// Only realized indices own controls. The shell can be recycled; commands and
// edit drafts belong to the row, never to a possibly reused visual index.
internal sealed record ProxyRow(FrameworkElement View, Action? Refresh = null, Action? Clear = null);

internal sealed partial class ProxyFactory : IElementFactory
{
    readonly Stack<Border> free = new();
    public UIElement GetElement(ElementFactoryGetArgs args) => free.TryPop(out var host) ? host : new Border();
    public void RecycleElement(ElementFactoryRecycleArgs args)
    {
        var host = (Border)args.Element;
        host.Child = null;
        free.Push(host);
    }
}

internal sealed class ProxyVirtual<T>
{
    readonly ItemsRepeater list;
    readonly Func<T, int, ProxyRow> create;
    readonly Dictionary<Border, (int Index, ProxyRow Row)> live = new();
    IReadOnlyList<T> items = [];
    int revealTicket;
    public ScrollViewer View { get; }

    public ProxyVirtual(Func<T, int, ProxyRow> create, double spacing = 0)
    {
        this.create = create;
        list = new ItemsRepeater
        {
            ItemTemplate = new ProxyFactory(), Layout = new StackLayout { Spacing = spacing },
            VerticalCacheLength = 1, HorizontalCacheLength = 0, ItemTransitionProvider = null
        };
        list.ElementPrepared += (_, e) => Bind((Border)e.Element, e.Index);
        list.ElementClearing += (_, e) => Clear((Border)e.Element);
        View = new ScrollViewer
        {
            Content = list, HorizontalScrollMode = ScrollMode.Disabled,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Top
        };
    }
    void Clear(Border host)
    {
        if (live.Remove(host, out var prior)) prior.Row.Clear?.Invoke();
        host.Child = null;
    }
    void Bind(Border host, int index)
    {
        Clear(host);
        if ((uint)index >= (uint)items.Count) return;
        var row = create(items[index], index);
        live.Add(host, (index, row));
        host.Child = row.View;
        row.Refresh?.Invoke();
    }
    // The repeater owns stable positional slots, not the domain objects. A status
    // tick or same-length re-sort must not reset scrolling or recycle every row.
    public void Set(IReadOnlyList<T> next, bool rebuild = false, bool top = false)
    {
        var previous = items;
        items = next;
        if (previous.Count != next.Count)
        {
            foreach (var host in live.Keys.ToArray()) Clear(host);
            list.ItemsSource = Enumerable.Range(0, next.Count).Cast<object>().ToList();
        }
        else
        {
            foreach (var (host, (index, row)) in live.ToArray())
            {
                if (rebuild || !EqualityComparer<T>.Default.Equals(previous[index], next[index])) Bind(host, index);
                else row.Refresh?.Invoke();
            }
        }
        if (top)
        {
            revealTicket++;
            if (View.VerticalOffset > 0) View.ChangeView(null, 0, null, true);
        }
    }
    public void Refresh()
    {
        foreach (var (_, row) in live.Values) row.Refresh?.Invoke();
    }
    public void Reveal(int index, double offset = 0, Func<T, bool>? identify = null)
    {
        if ((uint)index >= (uint)items.Count) return;
        int ticket = ++revealTicket;
        var requested = items[index];
        // Width changes, sorting and live member previews can shift the slot
        // between Loaded and layout. Re-find the row, never reveal its replacement.
        bool Matches(int slot) => (uint)slot < (uint)items.Count &&
            (identify?.Invoke(items[slot]) ?? EqualityComparer<T>.Default.Equals(requested, items[slot]));
        void Show()
        {
            if (!list.IsLoaded || ticket != revealTicket) return;
            list.UpdateLayout();
            if (ticket != revealTicket || !list.IsLoaded) return;
            if (!Matches(index))
            {
                index = 0;
                while (index < items.Count && !Matches(index)) index++;
                if (index == items.Count) return;
            }
            // Realize a single distant layout anchor, not every intervening row.
            var target = list.GetOrCreateElement(index);
            list.UpdateLayout();
            if (ticket == revealTicket && list.IsLoaded && Matches(index) && list.GetElementIndex(target) == index)
                target.StartBringIntoView(new BringIntoViewOptions { VerticalAlignmentRatio = 0, VerticalOffset = offset, AnimationDesired = false });
        }
        void Loaded(object sender, RoutedEventArgs args) { list.Loaded -= Loaded; list.DispatcherQueue.TryEnqueue(Show); }
        if (list.IsLoaded) list.DispatcherQueue.TryEnqueue(Show); else list.Loaded += Loaded;
    }
}

internal static class ProxyVirtual
{
    // The outer shell is itself a ScrollViewer. Give each page a finite client
    // height, then let the star row (not a StackPanel) constrain its viewport.
    public static Grid Fill(FrameworkElement top, FrameworkElement body, double gap = 0)
    {
        var grid = new Grid { RowSpacing = gap };
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        grid.Children.Add(top); Grid.SetRow(body, 1); grid.Children.Add(body);
        return grid;
    }
    public static FrameworkElement Page(KatWindow c, FrameworkElement body, Action<double>? fit = null)
    {
        ScrollViewer? shell = null;
        void Resize(object? sender = null, SizeChangedEventArgs? args = null)
        {
            body.Height = shell?.ActualHeight > 18 ? Math.Min(c.BodyHeight, shell.ActualHeight - 18) : c.BodyHeight;
            fit?.Invoke(body.Height);
        }
        body.Loaded += (_, _) =>
        {
            for (DependencyObject? node = body; node != null; node = VisualTreeHelper.GetParent(node))
                if (node is ScrollViewer scroller) { shell = scroller; shell.SizeChanged += Resize; break; }
            Resize();
        };
        body.Unloaded += (_, _) => { if (shell != null) shell.SizeChanged -= Resize; shell = null; };
        Resize();
        return body;
    }
    public static Border Line(FrameworkElement content)
    {
        var line = new Border { Child = content, MinHeight = 40, Background = StyleKit.ColorOf(0, 0),
            BorderThickness = new Thickness(0, 0, 0, 1), BorderBrush = StyleKit.ColorOf(0x8494A8, 31),
            Padding = new Thickness(2, 2, 12, 2) };
        line.PointerEntered += (_, _) => line.Background = StyleKit.ColorOf(0x8494A8, 20);
        line.PointerExited += (_, _) => line.Background = StyleKit.ColorOf(0, 0);
        return line;
    }
    public static Button Small(Button b)
    {
        b.CornerRadius = new CornerRadius(8); b.Padding = new Thickness(5);
        b.MinWidth = b.MinHeight = 28;
        if (b.Content is FontIcon icon) icon.FontSize = 14;
        return b;
    }
}
