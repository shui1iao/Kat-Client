using System.Text.RegularExpressions;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Storage.Streams;

namespace Kat.Native;

internal sealed partial class PoliciesPage
{
    static readonly (string Match, string Glyph, uint Color)[] Semantic =
    [
        (@"chatgpt|openai|claude|copilot|(?<![a-z])ai(?![a-z])|人工智能", "\uE734", 0x10A37F),
        (@"gemini|google|谷歌", "\uE721", 0x4C8DFF), (@"telegram|(?<![a-z])tg(?![a-z])|电报", "\uE724", 0x2AABEE),
        (@"netflix|disney|youtube|tiktok|emby|bahamut|bilibili|spotify|media|stream|流媒体|影视|视频|音乐", "\uE768", 0xE5484D),
        (@"game|steam|xbox|playstation|nintendo|epic|游戏", "\uE7FC", 0x8B5CF6), (@"github|gitlab|docker|dev|code|开发", "\uE943", 0x6E7681),
        (@"apple|icloud|苹果", "\uE7F4", 0x8E8E93), (@"reject|adblock|ads|广告|拦截|屏蔽", "\uEA18", 0xE34849),
        (@"direct|直连|国内", "\uE774", 0x10A981), (@"final|match|漏网|兜底|其他|其余", "\uE81D", 0xDC8030)
    ];
    static readonly (string Match, string Code)[] Regions =
    [
        (@"香港|hong\s*kong", "HK"), ("台湾|台灣|taiwan", "TW"), ("日本|japan|tokyo|osaka", "JP"), ("新加坡|狮城|singapore", "SG"),
        (@"美国|美國|united\s*states|america", "US"), ("韩国|韓國|korea", "KR"), (@"英国|英國|britain|london|\buk\b", "GB"),
        ("德国|德國|germany", "DE"), ("法国|法國|france", "FR"), ("加拿大|canada", "CA"), ("澳大利亚|澳洲|australia", "AU"),
        ("俄罗斯|俄国|russia", "RU"), ("印度|india", "IN"), ("土耳其|turkey", "TR"), ("阿根廷|argentina", "AR"), ("荷兰|netherlands", "NL")
    ];
    Border Badge(string name, string type)
    {
        var badge = new Border { Width = 32, Height = 32, CornerRadius = new CornerRadius(10), VerticalAlignment = VerticalAlignment.Center };
        bool Match(string pattern) => Regex.IsMatch(name, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        Border Symbol(string glyph, uint color)
        {
            badge.Background = StyleKit.ColorOf(color, 32);
            var icon = Icon(glyph, 19); icon.Foreground = StyleKit.ColorOf(color); badge.Child = icon;
            return badge;
        }
        foreach (var item in Semantic) if (Match(item.Match)) return Symbol(item.Glyph, item.Color);
        foreach (var region in Regions)
            if (Match(region.Match + "|(?<![a-z0-9])" + region.Code + "(?![a-z0-9])"))
            {
                var code = Txt(region.Code, 13, true);
                code.HorizontalAlignment = HorizontalAlignment.Center; code.VerticalAlignment = VerticalAlignment.Center; code.Foreground = Color(4);
                badge.Background = StyleKit.ColorOf(0x4C8DFF, 32); badge.Child = code; return badge;
            }
        if (Weighted(type) || Match("smart|智能|自动|auto|url-?test|测速|最优")) return Symbol("\uE945", 0xD9950B);
        if (type == "fallback" || Match("fallback|故障|备用")) return Symbol("\uE8AB", 0x18A1BA);
        if (Match("主选择|节点选择|代理|proxy|select|global|全局")) return Symbol("\uE774", 0x4C8DFF);
        return Symbol("\uE8FD", 0xA371F7);
    }

    // Never bind a network URL to a XAML Image: only use bytes returned by the core or an inline image.
    static readonly Dictionary<string, ImageSource> images = new();
    readonly Dictionary<string, Task<ImageSource?>> pendingIcons = new();
    readonly Dictionary<string, (DateTime At, bool Running)> failed = new();
    bool MayLoad(string url) => !failed.TryGetValue(url, out var f) || (!f.Running && C.Running) || DateTime.UtcNow - f.At > TimeSpan.FromMinutes(1);
    void IconFailed(string url) { failed[url] = (DateTime.UtcNow, C.Running); images.Remove(url); }
    async Task<ImageSource?> ImageSourceFor(string url, string group)
    {
        if (images.TryGetValue(url, out var cached)) return cached;
        if (pendingIcons.TryGetValue(url, out var pending)) return await pending;
        try
        {
            var task = pendingIcons[url] = Decode();
            return await task;
        }
        finally { pendingIcons.Remove(url); }
        async Task<ImageSource?> Decode()
        {
            var data = url.StartsWith("data:", StringComparison.Ordinal) ? url : (await C.Core("icon.get", new { url, group })).Str("data_uri");
            if (!Active) return null;
            Check(Regex.IsMatch(data, @"^data:image/(png|jpeg|webp|gif|x-icon|vnd\.microsoft\.icon|svg\+xml);base64,"), "图标不可用");
            var bytes = Convert.FromBase64String(data[(data.IndexOf(',') + 1)..]);
            using var stream = new InMemoryRandomAccessStream();
            using (var writer = new DataWriter(stream))
            {
                writer.WriteBytes(bytes); await writer.StoreAsync(); writer.DetachStream();
            }
            stream.Seek(0);
            ImageSource image;
            if (data.StartsWith("data:image/svg+xml;", StringComparison.Ordinal))
            {
                var svg = new SvgImageSource { RasterizePixelHeight = 64, RasterizePixelWidth = 64 };
                Check(await svg.SetSourceAsync(stream) == SvgImageSourceLoadStatus.Success, "图标不可用"); image = svg;
            }
            else
            {
                var bitmap = new BitmapImage { DecodePixelWidth = 64 }; await bitmap.SetSourceAsync(stream); image = bitmap;
            }
            failed.Remove(url);
            if (images.Count >= 128) images.Remove(images.Keys.First());
            return images[url] = image;
        }
    }
}
