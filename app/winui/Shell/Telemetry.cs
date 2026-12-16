using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using static Kat.Native.StyleKit;
namespace Kat.Native;
internal sealed partial class KatWindow
{
    readonly Dictionary<string,string> displayNames=new(StringComparer.Ordinal);
    void IndexNames()
    {
        displayNames.Clear();
        foreach(var sub in Doc.Rows("subscriptions"))
        {
            if(sub.Get("names") is not JsonObject map)continue;
            foreach(var (name,id) in map)
                if(id.TextValue().Length>0 && name.Length>0 && System.Text.Encoding.UTF8.GetByteCount(name)<=1024)displayNames[id.TextValue()]=name;
        }
        foreach(var node in Doc.Get("kernel").Rows("outbounds"))
        {
            var label=node.Str("filter_name");
            if(label.Length>0&&System.Text.Encoding.UTF8.GetByteCount(label)<=1024)displayNames[node.Str("name")]=label;
        }
    }
    string UserNameFor(string id)=>displayNames.GetValueOrDefault(id,Display.Label(id));
    readonly Queue<(long at,double down,double up)> samples=new();
    Canvas? spark;
    Ellipse? health;
    long lastPid,memoryAt,memoryBytes=-1;
    void SampleRates()
    {
        var at=Environment.TickCount64;
        var rt=Status.Get("runtime");long pid=rt.Int("pid");
        if(!Running||pid!=lastPid){samples.Clear();memoryBytes=-1;lastPid=pid;}
        if(!Running)return;
        // Forced status reads for probes/edits must not accelerate the memory
        // counter. A missing reading or changed process resets it immediately.
        long bytes=rt.Int("memory_bytes",-1);
        if(bytes<0||memoryBytes<0||at-memoryAt>=1800){memoryBytes=bytes;memoryAt=at;}
        else if(memoryBytes!=bytes)rt!["memory_bytes"]=memoryBytes;
        var traffic=Status.Get("traffic");
        if(traffic.Num("down_rate") is not double down||traffic.Num("up_rate") is not double up)return;
        if(samples.Count>0 && at-samples.Last().at<1300)return;
        if(samples.Count>0&&at-samples.Last().at>6800)samples.Clear();
        samples.Enqueue((at,down,up));while(samples.Count>36)samples.Dequeue();
    }
    FrameworkElement Footer()
    {
        if(rail){spark=null;health=null;return powerButton;}
        health=new Ellipse{Width=7,Height=7,VerticalAlignment=VerticalAlignment.Center};
        var line=Columns(Horizontal(7,health,runtimeLabel),powerButton);
        spark=new Canvas {Height=29,HorizontalAlignment=HorizontalAlignment.Stretch,IsHitTestVisible=false};
        spark.SizeChanged+=(_,_)=>DrawSpark();
        var footer=Stack(3,line,spark,rateLabel,runtimeStats);footer.Margin=new Thickness(9,0,6,0);
        return footer;
    }
    void DrawSpark()
    {
        if(!Awake)return;
        if(health!=null)health.Fill=highContrast?null:ColorOf(!Running?0x8993A6u:Dark?0x50D58Bu:0x11814Au);
        if(spark==null||spark.ActualWidth<4)return;
        spark.Children.Clear();if(samples.Count<2||!Running||highContrast)return;
        var max=Math.Max(65536,samples.Max(p=>Math.Max(p.down,p.up)));
        var w=spark.ActualWidth;var h=spark.Height-2;
        void Plot(bool download,uint color)
        {
            var curve=new Polyline{Points=new PointCollection(),Stroke=ColorOf(color),StrokeThickness=1.6,StrokeLineJoin=PenLineJoin.Round};
            var fill=new Polygon{Points=new PointCollection(),Fill=ColorOf(color,22)};
            int i=36-samples.Count;
            fill.Points.Add(new Point(w*i/35d,h));
            foreach(var s in samples)
            {
                var p=new Point(w*i++/35d,h-Math.Clamp((download?s.down:s.up)/max,0,1)*(h-1));
                curve.Points.Add(p);fill.Points.Add(p);
            }
            fill.Points.Add(new Point(w,h));spark.Children.Add(fill);spark.Children.Add(curve);
        }
        Plot(true,Dark?0x3CC8FFu:0x0876C1u);Plot(false,Dark?0xFFAE3Cu:0xB75B00u);
    }
}
