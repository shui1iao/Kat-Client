using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Shapes;
namespace Kat.Native;
internal sealed partial class KatWindow
{
    // Kat's own v0.2.59 vectors. Only constant XAML is loaded here.
    FrameworkElement NavIcon(string key,string fallback)
    {
        var (tint,drawing)=key switch {
            "overview" => (Dark?0x0A84FFu:0x007AFFu,"""<Rectangle Canvas.Left="3.5" Canvas.Top="3.5" Width="7" Height="9" RadiusX="1.6" RadiusY="1.6" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Rectangle Canvas.Left="13.5" Canvas.Top="3.5" Width="7" Height="5" RadiusX="1.6" RadiusY="1.6" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Rectangle Canvas.Left="13.5" Canvas.Top="11.5" Width="7" Height="9" RadiusX="1.6" RadiusY="1.6" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Rectangle Canvas.Left="3.5" Canvas.Top="15.5" Width="7" Height="5" RadiusX="1.6" RadiusY="1.6" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "connections" => (Dark?0x32D74Bu:0x28B865u,"""<Path Data="M4 8h14M14 4l4 4-4 4" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M20 16H6M10 12l-4 4 4 4" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "dns" => (Dark?0x64D2FFu:0x32ADE6u,"""<Ellipse Canvas.Left="4" Canvas.Top="4" Width="14" Height="14" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M4 11h14M11 4c2 2.1 3 4.4 3 7s-1 4.9-3 7c-2-2.1-3-4.4-3-7s1-4.9 3-7z" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M16.2 16.2L20 20" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "logs" => (Dark?0xFF9F0Au:0xFF9500u,"""<Rectangle Canvas.Left="4.5" Canvas.Top="3.5" Width="15" Height="17" RadiusX="2" RadiusY="2" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M8 8h8M8 12h8M8 16h5" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "policies" => (Dark?0xBF5AF2u:0xAF52DEu,"""<Ellipse Canvas.Left="3.6" Canvas.Top="3.6" Width="4.8" Height="4.8" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Ellipse Canvas.Left="3.6" Canvas.Top="15.6" Width="4.8" Height="4.8" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Ellipse Canvas.Left="15.6" Canvas.Top="9.6" Width="4.8" Height="4.8" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M6 8.4v7.2M8.2 7.1l7.6 3.8M8.2 16.9l7.6-3.8" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "nodes" => (Dark?0x5AC8FAu:0x00B4D8u,"""<Ellipse Canvas.Left="3.5" Canvas.Top="3.5" Width="17" Height="17" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M3.5 12h17M12 3.5c2.4 2.6 3.5 5.4 3.5 8.5s-1.1 5.9-3.5 8.5c-2.4-2.6-3.5-5.4-3.5-8.5s1.1-5.9 3.5-8.5z" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "rules" => (Dark?0xFF7A45u:0xFF6B35u,"""<Path Data="M10 6h10M10 12h10M10 18h10" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M4.5 6h1.5M4.5 12h1.5M4.5 18h1.5" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "config" => (Dark?0x7D7AFFu:0x5856D6u,"""<Path Data="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M14 3.5v5h5" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Path Data="M10 12.5l-2 2 2 2M14 12.5l2 2-2 2" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            "settings" => (Dark?0x98989Du:0x8E8E93u,"""<Path Data="M4 7h9M17 7h3M4 17h3M11 17h9" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Ellipse Canvas.Left="13" Canvas.Top="5" Width="4" Height="4" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" /><Ellipse Canvas.Left="7" Canvas.Top="15" Width="4" Height="4" StrokeThickness="1.8" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" />"""),
            _=>(0u,"")};
        if(!highContrast&&drawing.Length>0)try
        {
            var source="<Canvas xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' Width='24' Height='24'>"+drawing+"</Canvas>";
            var canvas=(Canvas)XamlReader.Load(source);
            var brush=StyleKit.ColorOf(tint);
            foreach(Shape s in canvas.Children)s.Stroke=brush;
            return new Viewbox{Width=19,Height=19,Child=canvas};
        }catch(System.Runtime.InteropServices.COMException){}
        return new FontIcon{Glyph=fallback,FontSize=17};
    }
}
