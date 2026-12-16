using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kat.Native;

// Offsets are in UTF-16, including for UTF-8 JSON token positions. The value tree
// is for editing; slices of the original text are the authority for spelling.
internal static partial class Codec
{
    internal sealed class Problem(string message, int offset = -1) : Exception(message)
    {
        internal int Offset { get; } = offset;
    }

    private sealed class Term(int start, JsonNode? value)
    {
        internal readonly int Start = start;
        internal int End, KeyStart = start, KeyEnd = start;
        internal string? Key;
        internal readonly JsonNode? Value = value;
        internal List<Term>? Items;
        internal bool Block;
        internal Term? Child(string name) => Items?.FirstOrDefault(t => t.Key == name);
    }

    private sealed partial class Source(string text, bool yaml)
    {
        internal Term Root = null!;
        internal readonly List<(int Start, int End)> Comments = [];
        internal JsonObject Doc => Root.Value as JsonObject ?? throw Fail("配置根须为对象", Root.Start);
        internal readonly string Eol = text.Contains("\r\n") ? "\r\n" : text.Contains('\r') && !text.Contains('\n') ? "\r" : "\n";
        static bool Newline(char ch) => ch is '\r' or '\n';
        internal Problem Fail(string message, int offset)
        {
            offset = Math.Clamp(offset, 0, text.Length);
            var before = text.AsSpan(0, offset);
            var row = before.Count(Eol[^1]) + 1;
            return new Problem($"第 {row} 行，第 {offset - before.LastIndexOfAny('\r','\n')} 列：{message}", offset);
        }

        internal int Find(IEnumerable<string> path, bool nearest)
        {
            var t = Root;
            foreach (var key in path)
            {
                var next = t.Value is JsonArray && int.TryParse(key, out var i) ? t.Items?.ElementAtOrDefault(i) : t.Child(key);
                if (next == null) return nearest ? t.KeyStart : -1;
                t = next;
            }
            return t.KeyStart;
        }

        internal void Validate()
        {
            var d = Doc;
            void Check(bool valid, string path, string? message = null)
            {
                if (!valid) throw Fail(message ?? path + " 格式无效", Find(path.Split('.'), true));
            }
            static bool Str(JsonNode? n) => n?.GetValueKind() == JsonValueKind.String;
            static bool ListOf(JsonObject o, string key, Func<JsonNode?,bool> test) =>
                !o.TryGetPropertyValue(key, out var n) || (n is JsonArray list && list.All(test));
            Check(d["schema_version"]?.ToJsonString() == "1", "schema_version", "需要 schema_version: 1");
            Check(d["client"] is JsonObject, "client", "需要 client（系统设置）对象");
            Check(d["kernel"] is JsonObject, "kernel", "需要 kernel（节点、策略组与规则）对象");
            var cl = d["client"]!.AsObject(); var kn = d["kernel"]!.AsObject();
            Check(Str(cl["mode"]) && cl["mode"]!.GetValue<string>() is "rule" or "global" or "direct", "client.mode", "client.mode 须为 rule、global 或 direct");
            Check(ListOf(d,"subscriptions", n => n is JsonObject), "subscriptions");
            if (cl.TryGetPropertyValue("sniff", out var sniff))
                Check(sniff is JsonObject s && ListOf(s,"skip_domain",Str), "client.sniff");
            foreach (var key in new[]{ "outbounds", "groups", "providers" })
            {
                if (!kn.TryGetPropertyValue(key,out var entries)) continue;
                Check(entries is JsonArray, "kernel." + key);
                int i = 0;
                foreach (var item in entries!.AsArray())
                {
                    var path = $"kernel.{key}.{i++}";
                    Check(item is JsonObject && Str(item["name"]) && Str(item["type"]), path, "kernel." + key + " 项需要 name、type 字符串");
                    if (key == "groups") foreach (var k in new[]{"members","use"}) Check(ListOf(item!.AsObject(),k,Str),path+"."+k);
                }
            }
            // Rule providers live directly on kernel, not just under routing.
            if (kn["rule_sets"] != null)
                Check(ListOf(kn,"rule_sets", n => n is JsonObject && Str(n["name"])), "kernel.rule_sets");
            if (kn.TryGetPropertyValue("dns", out var dns))
                Check(dns is JsonObject obj && ListOf(obj,"servers",Str) && ListOf(obj,"rules", _ => true), "kernel.dns");
            if (kn.TryGetPropertyValue("routing", out var routing))
                Check(routing is JsonObject r && ListOf(r,"rules", n => n is JsonObject) && ListOf(r,"rule_sets", _ => true), "kernel.routing");
        }

        private int byteOffset, charOffset;
        private int Position(byte[] bytes, long position)
        {
            int p = (int)position;
            charOffset += Encoding.UTF8.GetCharCount(bytes,byteOffset,p-byteOffset);
            byteOffset = p;
            return charOffset;
        }
        internal void ReadJson()
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { MaxDepth = 64 });
            try
            {
                if (!reader.Read()) throw Fail("JSON 文档为空",0);
                Root = ReadValue(ref reader,bytes);
                if (reader.Read()) throw Fail("JSON 仅支持单个文档", Root.End);
            }
            catch (JsonException e)
            {
                var line = e.LineNumber ?? 0;
                int p = 0;
                while (line-- > 0 && Array.IndexOf(bytes,(byte)'\n',p) is int nl && nl >= 0) p = nl + 1;
                int pos = Encoding.UTF8.GetCharCount(bytes,0,Math.Min(bytes.Length, p + (int)(e.BytePositionInLine ?? 0)));
                throw Fail(reader.CurrentDepth >= 64 ? "配置嵌套超过 64 层" : "JSON 语法错误，请检查引号、逗号和括号",pos);
            }
            catch (InvalidOperationException) { throw Fail("JSON 字符串或编码无效",charOffset); }
        }
        private Term ReadValue(ref Utf8JsonReader r, byte[] bytes)
        {
            var start = Position(bytes,r.TokenStartIndex);
            Term t;
            if (r.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                bool map = r.TokenType == JsonTokenType.StartObject;
                t = new Term(start, map ? new JsonObject() : new JsonArray()) { Items = [] };
                while (r.Read() && r.TokenType is not (JsonTokenType.EndObject or JsonTokenType.EndArray))
                {
                    string? name = null;
                    int key = Position(bytes,r.TokenStartIndex), end = key;
                    if (map)
                    {
                        name = r.GetString()!;
                        end = key + Encoding.UTF8.GetCharCount(r.ValueSpan) + 2;
                        if (t.Value!.AsObject().ContainsKey(name)) throw Fail("JSON 重复键",key);
                        if (!r.Read()) throw Fail("JSON 缺少值",end);
                    }
                    var child = ReadValue(ref r,bytes);
                    child.Key = name; child.KeyStart = key; child.KeyEnd = end;
                    t.Items.Add(child);
                    if (map) t.Value!.AsObject().Add(name!,child.Value);
                    else t.Value!.AsArray().Add(child.Value);
                }
            }
            else t = new Term(start, r.TokenType switch {
                JsonTokenType.Null => null,
                JsonTokenType.True => JsonValue.Create(true), JsonTokenType.False => JsonValue.Create(false),
                JsonTokenType.String => JsonValue.Create(r.GetString()),
                JsonTokenType.Number => JsonNode.Parse(r.ValueSpan),
                _ => throw Fail("JSON 值无效",start)
            });
            t.End = Position(bytes,r.BytesConsumed);
            return t;
        }
        internal string[] CommentText() => Comments.Select(c => text[c.Start..c.End]).Order(StringComparer.Ordinal).ToArray();
    }

    static readonly UTF8Encoding Utf8 = new(false,true);
    static readonly JsonSerializerOptions Literal = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    static readonly JsonSerializerOptions Pretty = new(Literal) { WriteIndented = true };
    static bool IsYaml(string format) => format switch { "json" => false, "yaml" or "yml" => true, _ => throw new Problem("不支持的配置格式") };
    static void Budget(string text)
    {
        try
        {
            if (Utf8.GetByteCount(text) > 8*1024*1024 || JsonSerializer.SerializeToUtf8Bytes(text,Literal).Length > 16*1024*1024-4096)
                throw new Problem("配置超过 8 MiB 或 IPC 帧预算");
        }
        catch (EncoderFallbackException) { throw new Problem("需要有效的 UTF-8 文本"); }
    }
    static Source Read(string text,string format,bool kat = true)
    {
        Budget(text);
        var yaml = IsYaml(format);
        var source = new Source(text,yaml);
        if (yaml) source.ReadYaml(); else source.ReadJson();
        if (kat) source.Validate();
        return source;
    }

    public static JsonObject Parse(string text,string format) => Read(text,format).Doc;
    internal static JsonObject ReadObject(string text,string format) => Read(text,format,false).Doc;
    internal static int Locate(string text,string format,string path,bool nearest=false) =>
        Read(text,format,false).Find(path.Replace("[",".").Replace("]","").Split('.',StringSplitOptions.RemoveEmptyEntries),nearest);
    internal static string PrettyJson(JsonNode value) => value.ToJsonString(Pretty) + "\n";
    public static string Convert(string text,string from,string to)
    {
        var original = Parse(text,from);
        if (IsYaml(from) == IsYaml(to)) return text;
        var result = IsYaml(to) ? ToYaml(original) : PrettyJson(original);
        if (!Equal(original, Parse(result,to))) throw new Problem("无法无损转换此配置，请保留原格式");
        return result;
    }
    public static string Format(string text,string format)
    {
        var source = Read(text,format,false);
        var result = source.Reformat();
        Verify(result,format,source,source.Doc,false);
        return result;
    }
    public static string Patch(string text,string format,JsonObject changed)
    {
        var source = Read(text,format);
        if (Equal(source.Doc,changed)) return text;
        string result;
        try { result = source.Rewrite(changed); }
        catch (ArgumentException) { throw Unsafe(); }
        Verify(result,format,source,changed,true);
        return result;
    }
    static Problem Unsafe() => new("此布局无法无损修改，请使用原文编辑；未覆盖原配置");
    static void Verify(string result,string format,Source before,JsonObject expected,bool kat)
    {
        Source after;
        try { after = Read(result,format,false); }
        catch (Problem) { throw Unsafe(); }
        if (!Equal(expected,after.Doc) || !before.CommentText().SequenceEqual(after.CommentText())) throw Unsafe();
        if (kat) after.Validate();
    }

    // Number comparison is lexical, not double, decimal, or JsonNode.DeepEquals.
    static bool Equal(JsonNode? a,JsonNode? b)
    {
        if (a == b) return true;
        if (a == null || b == null) return false;
        if (a is JsonObject x && b is JsonObject y)
            return x.Count == y.Count && x.All(k => y.TryGetPropertyValue(k.Key,out var v) && Equal(k.Value,v));
        if (a is JsonArray left && b is JsonArray right)
            return left.Count == right.Count && left.Zip(right).All(p => Equal(p.First,p.Second));
        if (a is not JsonValue || b is not JsonValue) return false;
        return a.ToJsonString(Literal) == b.ToJsonString(Literal);
    }
}
