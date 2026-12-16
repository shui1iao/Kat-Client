using Microsoft.UI.Composition;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.System;

namespace Kat.Native;

internal sealed partial class OverviewPage
{
    // XAML retains the accessible focus target, axes and tooltip. Each chart has one
    // composition layer below the tooltip; refreshes reuse its brushes, clips and sprites.
    sealed class Plot
    {
        readonly OverviewPage page;
        readonly bool rate;
        public readonly Canvas Canvas;
        readonly Border layer;
        readonly ContainerVisual scene;
        readonly CompositionBrush a, b, elapsed, future;
        readonly List<Column> columns = [];
        readonly List<TextBlock> yLabels = [], xLabels = [];
        readonly List<Line> rules = [];
        readonly TextBlock empty, caption, first, second, more;
        readonly StackPanel readout;
        readonly Line cursor;
        readonly Border card;
        double Left => rate ? 64 : 2;
        double Top => rate ? 8 : 15;
        double Bottom => Canvas.ActualHeight - (rate ? 20 : 17);
        double Half => (Bottom - Top) / 2;
        double width, pitch;
        long now, span;
        List<Sample> samples = [];
        List<Bar> bars = [];
        int period, index = -1, length;
        Slot[] slots = [];
        struct Slot { public double Down, Up; public int Count; }

        sealed class Column
        {
            public readonly SpriteVisual Sprite;
            public readonly SpriteVisual? Direct;
            readonly CompositionRoundedRectangleGeometry clip;
            public Column(ContainerVisual scene, CompositionBrush brush, CompositionBrush? direct)
            {
                var compositor = scene.Compositor;
                Sprite = compositor.CreateSpriteVisual(); Sprite.Brush = brush;
                clip = compositor.CreateRoundedRectangleGeometry();
                Sprite.Clip = compositor.CreateGeometricClip(clip);
                scene.Children.InsertAtTop(Sprite);
                if (direct != null)
                {
                    Direct = compositor.CreateSpriteVisual(); Direct.Brush = direct;
                    Sprite.Children.InsertAtTop(Direct);
                }
            }
            // For speed, extend the rounded clip beyond the inner edge of the sprite.
            // This rounds only its outer tip and leaves the edge at the midline square.
            public void Place(double center, double y, double width, double height, double radius, int direction = 0)
            {
                Sprite.IsVisible = true;
                Sprite.Offset = new((float)(center - width / 2), (float)y, 0);
                Sprite.Size = new((float)width, (float)height);
                clip.Offset = new(0, direction > 0 ? -(float)radius : 0);
                clip.Size = new((float)width, (float)(height + (direction == 0 ? 0 : radius)));
                clip.CornerRadius = new((float)radius);
            }
        }

        public Plot(OverviewPage owner, bool isRate)
        {
            page = owner; rate = isRate;
            Canvas = new Canvas { IsTabStop = true, UseSystemFocusVisuals = true, Background = Paint(0, 0) };
            AutomationProperties.SetName(Canvas, (rate ? "实时速率柱状图，上方下载、下方上传" : "代理与直连堆叠用量") + "，使用左右方向键查看明细");
            for (int i = 0; i < (rate ? 5 : 3); i++)
            {
                var label = owner.Txt("", 11.5, false, true); label.TextAlignment = TextAlignment.Right;
                bool zero = i == (rate ? 2 : 0);
                var rule = new Line { Stroke = Paint(owner.Ink, zero ? (byte)31 : (byte)19), StrokeThickness = 1 };
                if (!zero) rule.StrokeDashArray = new() { 2, 4 };
                yLabels.Add(label); rules.Add(rule); Canvas.Children.Add(rule); Canvas.Children.Add(label);
            }
            for (int i = 0; i < (rate ? 3 : 7); i++)
            {
                var label = owner.Txt("", 11.5, false, true); xLabels.Add(label); Canvas.Children.Add(label);
            }
            layer = new Border { IsHitTestVisible = false }; Canvas.Children.Add(layer);
            var compositor = ElementCompositionPreview.GetElementVisual(layer).Compositor;
            scene = compositor.CreateContainerVisual();
            ElementCompositionPreview.SetElementChildVisual(layer, scene);
            CompositionBrush Gradient(uint color, bool down)
            {
                var gradient = compositor.CreateLinearGradientBrush();
                gradient.MappingMode = CompositionMappingMode.Relative;
                gradient.StartPoint = new(0, down ? 0 : 1); gradient.EndPoint = new(0, down ? 1 : 0);
                gradient.ColorStops.Add(compositor.CreateColorGradientStop(0, ColorAt(color)));
                gradient.ColorStops.Add(compositor.CreateColorGradientStop(1, ColorAt(color, 71)));
                return gradient;
            }
            a = rate ? Gradient(owner.Blue, true) : compositor.CreateColorBrush(ColorAt(owner.Proxy));
            b = rate ? Gradient(owner.Orange, false) : compositor.CreateColorBrush(ColorAt(owner.Direct));
            elapsed = rate ? a : compositor.CreateColorBrush(ColorAt(owner.Proxy, 82));
            future = rate ? b : compositor.CreateColorBrush(ColorAt(owner.Ink, 14));
            empty = owner.Txt("无数据", 13, false, true); empty.TextAlignment = TextAlignment.Center; Canvas.Children.Add(empty);
            cursor = new Line { Stroke = Paint(owner.Ink, 64), StrokeThickness = 1, StrokeDashArray = new() { 3, 3 } };
            caption = owner.Txt("", 12, true); first = owner.Txt("", 12); second = owner.Txt("", 12);
            more = owner.Txt("", 12, false, true);
            var values = owner.Row(12, owner.Row(5, owner.Dot(rate ? owner.Blue : owner.Proxy), first),
                owner.Row(5, owner.Dot(rate ? owner.Orange : owner.Direct), second));
            readout = owner.Col(4, caption, values);
            if (!rate) readout.Children.Add(more);
            card = new Border { Child = readout, Background = Paint(owner.Dark ? 0x171C2Au : 0xFFFFFFu, 249),
                Padding = new(10, 5, 10, 5), CornerRadius = new(8), BorderBrush = Paint(owner.Ink, 32),
                BorderThickness = new(1), IsHitTestVisible = false };
            cursor.Visibility = card.Visibility = Visibility.Collapsed;
            Canvas.Children.Add(cursor); Canvas.Children.Add(card);
            Canvas.SizeChanged += (_, _) => { if (owner.Active && !owner.left) _ = owner.Run(() => { Draw(); return Task.CompletedTask; }); };
            Canvas.PointerMoved += (_, e) => PointAt(e.GetCurrentPoint(Canvas).Position);
            Canvas.PointerPressed += (_, e) => { Canvas.Focus(FocusState.Pointer); PointAt(e.GetCurrentPoint(Canvas).Position); };
            Canvas.PointerExited += (_, _) => Hide();
            Canvas.LostFocus += (_, _) => Hide();
            Canvas.KeyDown += (_, e) =>
            {
                if (length == 0) return;
                int next = e.Key switch
                {
                    VirtualKey.Left => index < 0 ? length - 1 : Math.Max(0, index - 1),
                    VirtualKey.Right => Math.Min(length - 1, index + 1),
                    VirtualKey.Home => 0, VirtualKey.End => length - 1, VirtualKey.Escape => -1, _ => -2
                };
                if (next == -2) return;
                e.Handled = true;
                if (next < 0) Hide(); else Inspect(next);
            };
        }
        void PointAt(Point p)
        {
            if (length == 0 || p.X < Left || p.X > Left + width || p.Y < Top || p.Y > Bottom) { Hide(); return; }
            int next = Math.Min(length - 1, (int)((p.X - Left) / pitch));
            if (next != index) Inspect(next);
        }
        void Emphasis(int next, bool redraw = false)
        {
            void Apply(int i)
            {
                if (i < 0 || i >= length) return;
                float opacity = rate ? .48f + .52f * i / Math.Max(1, length - 1) : 1;
                if (next >= 0) opacity = i == next ? 1 : opacity * (rate ? .42f : .56f);
                if (rate) columns[2 * i + 1].Sprite.Opacity = opacity;
                columns[rate ? 2 * i : i].Sprite.Opacity = opacity;
            }
            if (redraw || index < 0 || next < 0) for (int i = 0; i < length; i++) Apply(i);
            else { Apply(index); Apply(next); }
            index = next;
        }
        public void Hide()
        {
            if (index < 0) return;
            Emphasis(-1);
            AutomationProperties.SetHelpText(Canvas, "");
            cursor.Visibility = card.Visibility = Visibility.Collapsed;
        }
        public void Trend(long time, long window, List<Sample> points)
        {
            now = time; span = window; samples = points; Draw();
        }
        public void Bars(List<Bar> values, int mode)
        {
            bars = values; period = mode; Draw();
        }
        static void Place(FrameworkElement element, double x, double y)
        {
            Canvas.SetLeft(element, x); Canvas.SetTop(element, y);
        }
        void Draw()
        {
            double peak = rate ? 0 : bars.Select(x => x.Value.Stacked).DefaultIfEmpty().Max();
            width = Canvas.ActualWidth - Left - (peak > 0 ? 42 : 2);
            bool drawable = width >= 3 && Half > 2;
            bool data = drawable && (rate ? samples.Count != 0 && span > 0 : bars.Count > 0);
            empty.Visibility = Show(drawable && !data);
            empty.Width = Canvas.ActualWidth; Place(empty, 0, (Canvas.ActualHeight - 18) / 2);
            layer.Visibility = Show(data);
            foreach (var rule in rules) rule.Visibility = Visibility.Collapsed;
            foreach (var label in yLabels) label.Visibility = Visibility.Collapsed;
            foreach (var label in xLabels) label.Visibility = Visibility.Collapsed;
            if (!data) { length = 0; Hide(); return; }
            layer.Width = Canvas.ActualWidth; layer.Height = Canvas.ActualHeight;
            scene.Size = new((float)layer.Width, (float)layer.Height);
            if (rate) Bucket();
            length = rate ? slots.Length : bars.Count;
            pitch = width / length;
            int count = rate ? length * 2 : length;
            while (columns.Count < count)
                columns.Add(new(scene, rate && columns.Count % 2 == 1 ? b : a, rate ? null : b));
            for (int i = count; i < columns.Count; i++) columns[i].Sprite.IsVisible = false;
            if (rate) PaintSpeed(); else PaintUsage(peak);
            if (index >= length) Hide();
            Emphasis(index, true);
            if (index >= 0) Inspect(index);
        }
        static string Clock(double ms, bool seconds) => DateTimeOffset.FromUnixTimeMilliseconds((long)ms)
            .ToLocalTime().ToString(seconds ? "HH:mm:ss" : "HH:mm", Invariant);
        void Bucket()
        {
            // Fixed elapsed-time bins, not sample indices. Right endpoint belongs to the last bin.
            bool shortRange = span == WindowsMs[0];
            int count = Math.Max(1, Math.Min((int)(width / (shortRange ? 6 : 4)), (int)(span / (shortRange ? 2500 : 30000))));
            if (slots.Length != count) slots = new Slot[count]; else Array.Clear(slots);
            double slotMs = (double)span / count;
            foreach (var sample in samples)
            {
                if (sample.At < now - span || sample.At > now || sample.Down < 0 || sample.Up < 0 ||
                    !double.IsFinite(sample.Down) || !double.IsFinite(sample.Up)) continue;
                int i = Math.Min(count - 1, (int)((sample.At - (now - span)) / slotMs));
                slots[i].Count++; slots[i].Down += sample.Down; slots[i].Up += sample.Up;
            }
            for (int i = 0; i < count; i++) if (slots[i].Count > 0)
            {
                slots[i].Down /= slots[i].Count; slots[i].Up /= slots[i].Count;
            }
        }
        static readonly string[] Units = ["B", "KB", "MB", "GB", "TB"];
        static (double Unit, string Suffix) Scale(double peak)
        {
            int i = 0; double unit = 1;
            while (i < Units.Length - 1 && peak >= unit * 1024) { unit *= 1024; i++; }
            return (unit, Units[i]);
        }
        static string AxisLabel(double value) => double.Parse(value.ToString("G3", Invariant), Invariant).ToString(Invariant);
        static (double Max, string Label) SpeedAxis(double peak)
        {
            var (unit, suffix) = Scale(peak);
            double scaled = peak / unit, ceiling = scaled * 1.08, top = 1;
            if (peak > 0)
            {
                double quantum = Math.Max(double.Epsilon, Math.Pow(10, Math.Floor(Math.Log10(ceiling)) - 1));
                double rounded = Math.Ceiling(ceiling / quantum) * quantum;
                top = Math.Max(scaled, double.Parse(rounded.ToString("G12", Invariant), Invariant));
            }
            return (top * unit, $"{AxisLabel(top)} {suffix}/s");
        }
        void Rule(int i, double y)
        {
            var line = rules[i]; line.Visibility = Visibility.Visible;
            line.X1 = Left; line.X2 = Canvas.ActualWidth - 2; line.Y1 = line.Y2 = Math.Floor(y) + .5;
        }
        void Tick(int i, double x, string text, bool current = false)
        {
            var label = xLabels[i]; label.Text = text; label.Visibility = Visibility.Visible;
            label.Width = Math.Min(rate ? 58 : 40, width); label.TextAlignment = TextAlignment.Center;
            label.FontWeight = new() { Weight = (ushort)(current ? 500 : 400) };
            label.Opacity = current ? 1 : .9;
            if (x - label.Width / 2 < 0 || rate && x <= Left) { label.TextAlignment = TextAlignment.Left; x = Left + label.Width / 2; }
            if (x + label.Width / 2 > Canvas.ActualWidth) { label.TextAlignment = TextAlignment.Right; x = Left + width - label.Width / 2; }
            Place(label, x - label.Width / 2, Bottom + (rate ? 3 : 1));
        }
        double X(int i) => Left + (i + .5) * pitch;
        void PaintSpeed()
        {
            var down = SpeedAxis(slots.Max(s => s.Down)); var up = SpeedAxis(slots.Max(s => s.Up));
            double baseline = Top + Half;
            for (int i = 0; i < 5; i++) Rule(i, Top + i * Half / 2);
            void EndLabel(int i, string text, uint color, double y)
            {
                var label = yLabels[i]; label.Width = Left - 4; label.Text = text;
                label.Foreground = Paint(color); label.Visibility = Visibility.Visible; Place(label, 0, y);
            }
            EndLabel(0, down.Label, page.Blue, Top - 4);
            EndLabel(4, up.Label, page.Orange, Bottom - 14);
            for (int i = 0; i < 3; i++)
                Tick(i, Left + i * width / 2, Clock(now - span + i * span / 2d, span == WindowsMs[0]));
            double bw = Math.Min(pitch, Math.Min(5, Math.Max(2, pitch * (span == WindowsMs[0] ? .52 : .7))));
            void BarAt(int i, double value, double max, int direction)
            {
                var column = columns[2 * i + (direction > 0 ? 1 : 0)];
                if (value <= 0) { column.Sprite.IsVisible = false; return; }
                double h = Math.Min(Half - 2, Math.Max(1, value / max * (Half - 2)));
                column.Place(X(i), direction < 0 ? baseline - 2 - h : baseline + 2, bw, h, Math.Min(bw, h) / 2, direction);
            }
            for (int i = 0; i < length; i++)
            {
                BarAt(i, slots[i].Down, down.Max, -1);
                BarAt(i, slots[i].Up, up.Max, 1);
            }
        }
        double ByteAxis(double peak)
        {
            var (unit, suffix) = Scale(peak);
            double ceiling = peak > 0 ? peak / unit * 1.08 : 1;
            double power = Math.Pow(10, Math.Floor(Math.Log10(ceiling / 4)));
            double factor = ceiling / (4 * power);
            double step = power * (factor <= 1 ? 1 : factor <= 2 ? 2 : factor <= 2.5 ? 2.5 : factor <= 5 ? 5 : 10);
            if (unit == 1) step = Math.Max(1, step);
            int ticks = Math.Max(1, (int)Math.Ceiling(ceiling / step));
            for (int i = 0; i <= Math.Min(ticks, 2); i++)
            {
                int t = i == 2 ? ticks : i == 1 && ticks > 2 ? ticks / 2 : i;
                double y = Bottom - (Bottom - Top) * t / ticks;
                Rule(i, y);
                if (t == 0 || peak == 0) continue;
                var label = yLabels[i]; label.Visibility = Visibility.Visible;
                label.Text = $"{AxisLabel(t * step)} {suffix}"; label.Width = 44;
                Place(label, Canvas.ActualWidth - 46, y - 16);
            }
            return Math.Max(1, ticks * step * unit);
        }
        bool UsageTick(int i)
        {
            if (period == 0) return i % 6 == 0;
            if (i == 0 || i == length - 1) return true;
            if (length <= 7) return pitch >= 34 || i % 2 == 0;
            int step = Math.Max(2, (int)Math.Ceiling(length / 5d));
            return i % step == 0 && length - i - 1 >= Math.Floor(step * .6);
        }
        void PaintUsage(double peak)
        {
            double max = ByteAxis(peak);
            double bw = Math.Min(pitch, period == 1 ? Math.Clamp(pitch * .56, 12, 28) : Math.Clamp(pitch * .68, 6, period == 0 ? 11 : 13));
            int labels = 0;
            for (int i = 0; i < length; i++)
            {
                var bar = bars[i]; var value = bar.Value;
                var col = columns[i]; double total = value.Stacked;
                double h = total > 0 ? Math.Min(Bottom - Top, Math.Max(4, total / max * (Bottom - Top))) : 2;
                col.Place(X(i), Bottom - h, bw, h, Math.Min(period == 1 ? 3.5 : 2, h / 2));
                col.Sprite.Brush = total > 0 ? a : bar.Elapsed ? elapsed : future;
                var direct = col.Direct!; direct.IsVisible = value.Direct > 0;
                if (value.Direct > 0)
                {
                    double part = h * value.Direct / total;
                    direct.Offset = new(0, (float)(h - part), 0); direct.Size = new((float)bw, (float)part);
                }
                if (UsageTick(i)) Tick(labels++, X(i), bar.Label, bar.Current);
            }
        }
        void Inspect(int i)
        {
            if (i != index) Emphasis(i);
            double x = X(i);
            cursor.Visibility = Show(rate); card.Visibility = Visibility.Visible;
            cursor.X1 = cursor.X2 = x; cursor.Y1 = Top; cursor.Y2 = Bottom;
            bool inline = rate && Canvas.ActualWidth >= 400;
            readout.Orientation = inline ? Orientation.Horizontal : Orientation.Vertical;
            readout.Spacing = inline ? 10 : 4;
            if (rate)
            {
                var slot = slots[i]; bool has = slot.Count > 0;
                double duration = (double)span / length;
                var from = now - span + i * duration;
                caption.Text = Clock(from, duration < 60000) + "–" + Clock(from + duration, duration < 60000)
                    + (has && (slot.Count > 1 || duration >= 30000) ? "  平均" : "");
                first.Text = "↓ " + Display.Rate(has ? slot.Down : null);
                second.Text = "↑ " + Display.Rate(has ? slot.Up : null);
            }
            else
            {
                var bar = bars[i]; var value = bar.Value;
                caption.Text = bar.Title + "  ·  " + Display.Bytes(value.Stacked);
                first.Text = "代理  " + Display.Bytes(value.Proxy); second.Text = "直连  " + Display.Bytes(value.Direct);
                more.Text = $"↓ {Display.Bytes(value.Down)}    ↑ {Display.Bytes(value.Up)}";
            }
            AutomationProperties.SetHelpText(Canvas, $"{caption.Text} · {first.Text} · {second.Text} {more.Text}");
            card.MaxWidth = Canvas.ActualWidth;
            card.Measure(new(Canvas.ActualWidth, double.PositiveInfinity));
            double boxWidth = card.DesiredSize.Width;
            double left = rate ? x - boxWidth / 2 : x + boxWidth + 10 <= Canvas.ActualWidth ? x + 10 : x - boxWidth - 10;
            Place(card, Math.Clamp(left, 0, Math.Max(0, Canvas.ActualWidth - boxWidth)), 2);
        }
    }
}
