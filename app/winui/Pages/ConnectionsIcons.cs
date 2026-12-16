using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using System.Text.Json.Nodes;
using Windows.Storage.Streams;
using static Kat.Native.ConnectionsView;

namespace Kat.Native;

internal sealed class ConnectionsIcons(KatWindow c, Func<bool> active) : IDisposable
{
    // Resolve observed entities through the same core as the original app. Never
    // interpret a target, process path or response as a URL or filesystem path.
    readonly Dictionary<string, Task<ImageSource?>> icons = new();
    readonly SemaphoreSlim iconSlots = new(4);
    readonly Dictionary<string,CancellationTokenSource> waiting = new();
    Task<JsonNode?>? cached;
    readonly CancellationTokenSource leaving = new();
    readonly Dictionary<string,int> visible = new();
    bool Wanted(string key) => !leaving.IsCancellationRequested && active() && visible.ContainsKey(key);
    public void Dispose()
    {
        leaving.Cancel(); waiting.Clear(); icons.Clear(); visible.Clear(); cached = null;
    }
    internal sealed class Tile
    {
        readonly ConnectionsIcons view;
        readonly Image image;
        readonly FontIcon fallback;
        string key = "";
        internal readonly Grid Root;
        internal Tile(ConnectionsIcons owner, int size)
        {
            view = owner;
            Root = new Grid { Width = size, Height = size, VerticalAlignment = VerticalAlignment.Center };
            image = new Image { Stretch = Stretch.Uniform };
            fallback = new FontIcon { FontSize = size - 2, Opacity = .75 };
            Root.Children.Add(fallback); Root.Children.Add(image);
        }
        internal void Clear()
        {
            if (key.Length != 0 && view.visible.TryGetValue(key,out int n))
            {
                if (n <= 1)
                {
                    view.visible.Remove(key);
                    if (view.waiting.Remove(key,out var queued)) { view.icons.Remove(key); queued.Cancel(); }
                }
                else view.visible[key] = n - 1;
            }
            key = ""; image.Source = null; fallback.Visibility = Visibility.Visible;
        }
        internal void Set(JsonObject x, bool proc, bool show)
        {
            Root.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            if (!show) { if (key.Length > 0) Clear(); return; }
            string domain = HostPart(Target(x)).TrimEnd('.').ToLowerInvariant();
            if (domain is "dns" or "localhost" or "—" or "-") domain = "";
            string ip = x.Str("dest_ip"), rule = x.Str("rule"), path = x.Str("process_path"), name = x.Str("process_name");
            if (proc) Bind(path != "" ? "proc:path:" + path.ToLowerInvariant() : "proc:name:" + name.ToLowerInvariant(),
                "\uE7F4", path == "" && name == "" ? null : new { process_path = path, process_name = name });
            else Domain(domain,ip,rule);
        }
        internal void Domain(string domain, string ip = "", string rule = "", string glyph = "\uE774")
        {
            domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
            string cacheKey = "dom:" + domain;
            bool contextual = domain.Length == 0 || PlainIP(domain) || SharedDomains.Any(d => domain == d || domain.EndsWith("." + d,StringComparison.Ordinal));
            var next = contextual ? cacheKey + "|ip:" + ip + "|r:" + rule : cacheKey;
            Bind(next,glyph,domain == "" && ip == "" && rule == "" ? null : new { domain, ip, rule });
        }
        internal void Group(string name, string url, string glyph) => Bind(url,glyph,url.Length == 0 ? null : new { url, group = name });
        void Bind(string next, string glyph, object? args)
        {
            fallback.Glyph = glyph;
            if (next == key) return;
            Clear();
            if (args == null || view.leaving.IsCancellationRequested) return;
            key = next;
            view.visible[key] = view.visible.GetValueOrDefault(key) + 1;
            _ = SetAsync(next,args);
        }
        async Task SetAsync(string expected, object args)
        {
            try
            {
                if (!view.icons.TryGetValue(expected,out var task))
                {
                    if (view.icons.Count >= 256) view.icons.Remove(view.icons.Keys.First());
                    task = view.icons[expected] = view.LoadIcon(expected,args);
                }
                var source = await task;
                if (source == null && view.icons.TryGetValue(expected,out var old) && old == task) view.icons.Remove(expected);
                if (key != expected || source == null || !view.Wanted(expected)) return;
                image.Source = source; fallback.Visibility = Visibility.Collapsed;
            }
            catch { /* Keep the native glyph. Icon failures never break polling. */ }
        }
    }
    static readonly string[] SharedDomains = ["akamaiedge.net","akamaized.net","akadns.net","edgekey.net","edgesuite.net","akamaitechnologies.com",
        "cloudfront.net","fastly.net","fastlylb.net","chinacache.net","kunluncan.com","alikunlun.com","cdngslb.com","qcloudcdn.com","dnsv1.com"];
    async Task<ImageSource?> LoadIcon(string key, object args)
    {
        using var queue = CancellationTokenSource.CreateLinkedTokenSource(leaving.Token);
        waiting[key] = queue;
        try { await iconSlots.WaitAsync(queue.Token); }
        catch (OperationCanceledException) { return null; }
        finally { if (waiting.GetValueOrDefault(key) == queue) waiting.Remove(key); }
        try
        {
            if (queue.IsCancellationRequested || !Wanted(key)) return null;
            string uri = key.StartsWith("data:",StringComparison.Ordinal) ? key : "";
            try { if (uri == "") uri = (await (cached ??= c.Core("icon.cached"))).Str(key); }
            catch { /* cold cache */ }
            if (queue.IsCancellationRequested || !Wanted(key)) return null;
            if (uri == "") uri = (await c.Core("icon.get",args)).Str("data_uri");
            if (!Wanted(key) || uri.Length > 2 * 1024 * 1024 || uri.IndexOf(',') is not (> 0 and < 64)) return null;
            int comma = uri.IndexOf(',');
            if (uri[..comma] is not ("data:image/png;base64" or "data:image/jpeg;base64" or "data:image/webp;base64" or "data:image/gif;base64" or
                "data:image/x-icon;base64" or "data:image/vnd.microsoft.icon;base64" or "data:image/svg+xml;base64")) return null;
            using var stream = new InMemoryRandomAccessStream();
            using (var writer = new DataWriter(stream))
            {
                writer.WriteBytes(Convert.FromBase64String(uri[(comma + 1)..])); await writer.StoreAsync(); writer.DetachStream();
            }
            stream.Seek(0);
            if (uri.StartsWith("data:image/svg+xml;", StringComparison.Ordinal))
            {
                var svg = new SvgImageSource { RasterizePixelWidth = 44, RasterizePixelHeight = 44 };
                return await svg.SetSourceAsync(stream) == SvgImageSourceLoadStatus.Success ? svg : null;
            }
            var bitmap = new BitmapImage { DecodePixelWidth = 44 }; await bitmap.SetSourceAsync(stream); return bitmap;
        }
        catch { return null; }
        finally { iconSlots.Release(); }
    }
}
