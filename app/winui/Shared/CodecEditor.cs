using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kat.Native;

internal static partial class Codec
{
    internal static string CoreJson(JsonObject doc) => PrettyJson(new JsonObject {
        ["client"] = doc["client"]?.DeepClone(), ["kernel"] = doc["kernel"]?.DeepClone()
    });

    internal static JsonObject ParseCore(string text)
    {
        var source = Read(text,"json",false);
        var core = source.Doc;
        foreach (var (key,_) in core)
            if (key is not ("client" or "kernel"))
                throw source.Fail("核心 JSON 仅编辑 client 和 kernel；其他字段请在原文中编辑",source.Find([key],true));
        core.Add("schema_version",1);
        source.Validate();
        return core;
    }

    static JsonObject WithCore(string text,string format,string? core)
    {
        var complete=Parse(text,format);
        if(core==null)return complete;
        var edited=ParseCore(core);
        complete["client"]=edited["client"]!.DeepClone();
        complete["kernel"]=edited["kernel"]!.DeepClone();
        return complete;
    }
    internal static string MergeCore(string text,string format,string core) =>
        Patch(text,format,WithCore(text,format,core));

    // Only on explicit conversion or the legacy core editor Save path. Keep
    // hidden snapshots/overlays and compare numeric lexemes after conversion.
    internal static string MigrateCore(string text,string format,string? core)
    {
        var complete=WithCore(text,format,core);
        var result=PrettyJson(complete);
        if(!Equal(complete,Parse(result,"json")))throw Unsafe();
        return result;
    }

    internal readonly record struct ColorRange(int Start,int End,char Kind);
    internal static List<ColorRange> ColorRanges(string text,string format,int from,int to)
    {
        var source=Read(text,format,false);
        var ranges=new List<ColorRange>();
        void Visit(Term t)
        {
            if(t.KeyStart>to || t.End<from) return;
            if(t.Key!=null) ranges.Add(new(t.KeyStart,t.KeyEnd,'k'));
            if(t.Items!=null) foreach(var c in t.Items) Visit(c);
            else ranges.Add(new(t.Start,t.End,t.Value?.GetValueKind() switch {
                JsonValueKind.String=>'s', JsonValueKind.Number=>'n', _=>'b'
            }));
        }
        Visit(source.Root);
        foreach (var c in source.Comments) if(c.Start<=to && c.End>=from) ranges.Add(new(c.Start,c.End,'c'));
        return ranges;
    }
}
