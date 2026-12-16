using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Kat.Native;

internal static partial class Codec
{
    private sealed partial class Source
    {
        private Parser parser = null!;
        private ParsingEvent current = null!;
        private int budget = 262144;
        private int At => (int)current.Start.Index;
        private void Advance()
        {
            while (parser.MoveNext())
            {
                current = parser.Current!;
                if (current is not Comment) return;
                Comments.Add((At,(int)current.End.Index));
            }
            throw Fail("YAML 文档不完整", text.Length);
        }
        internal void ReadYaml()
        {
            try
            {
                // The scanner can skip control characters inside comments;
                // yaml.v3 rejects them anywhere in an unescaped input stream.
                for(int i=0;i<text.Length;i++)
                    if((char.IsControl(text[i]) && text[i] is not ('\t' or '\r' or '\n' or '\u0085')) || text[i] is '\uFFFE' or '\uFFFF')
                        throw Fail("YAML 包含无效控制字符",i);
                parser = new Parser(new Scanner(new StringReader(text), skipComments:false));
                Advance(); // StreamStart
                Advance();
                if (current is not DocumentStart) throw Fail("YAML 需要一个 mapping 文档",At);
                Advance();
                Root = Node(0);
                if (current is not DocumentEnd) throw Fail("YAML 文档结构无效",At);
                Advance();
                if (current is not StreamEnd) throw Fail("YAML 仅支持单个文档",At);
                _ = Doc;
            }
            catch (YamlException e) { throw Fail("YAML 语法错误，请检查缩进、引号和分隔符", (int)e.Start.Index); }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or FormatException or OverflowException)
            { throw Fail("YAML 标量或布局无效",current == null ? 0 : At); }
        }
        private Term Node(int depth)
        {
            if (--budget < 0) throw Fail("YAML 节点超过 262144 项预算",At);
            if (depth > 64) throw Fail("配置嵌套超过 64 层",At);
            if (current is not NodeEvent ev || !ev.Anchor.IsEmpty) throw Fail("YAML 不支持锚点或别名",At);
            var tag = ev.Tag.IsEmpty ? "" : ev.Tag.Value;
            if (tag.StartsWith("tag:yaml.org,2002:",StringComparison.Ordinal)) tag = tag[18..];
            else if (tag != "") throw Fail("YAML 不支持自定义标签",At);
            var pos = At;
            if (ev is Scalar s)
            {
                var leaf = new Term(pos,Resolve(s,tag)) { End = (int)s.End.Index };
                Advance();
                return leaf;
            }
            bool map = ev is MappingStart;
            if ((!map && ev is not SequenceStart) || (tag != "" && tag != (map ? "map" : "seq")))
                throw Fail("YAML 不支持此构造或标签",pos);
            bool block = ev is MappingStart { Style: MappingStyle.Block } or SequenceStart { Style: SequenceStyle.Block };
            var t = new Term(pos,map ? new JsonObject() : new JsonArray()) { Block=block, Items=[] };
            Advance();
            int prev = pos;
            while (current is not MappingEnd and not SequenceEnd)
            {
                int keyStart=At, keyEnd=At;
                string? name=null;
                if (map)
                {
                    if (current is not Scalar) throw Fail("YAML 键必须是字符串",At);
                    var key = Node(depth+1);
                    if (key.Value?.GetValueKind() != JsonValueKind.String) throw Fail("YAML 键必须是字符串",keyStart);
                    keyEnd = key.End;
                    name = key.Value.GetValue<string>();
                    if (name == "<<") throw Fail("YAML 不支持合并键",keyStart);
                    if (t.Value!.AsObject().ContainsKey(name)) throw Fail("YAML 重复键",keyStart);
                }
                else if (block)
                {
                    // A block entry may have its own comment-only line before its value.
                    int p = prev;
                    while (p < At)
                    {
                        if (text[p] == '#') p = LineEnd(p);
                        else if (text[p] == '-') break;
                        else p++;
                    }
                    keyStart = p;
                }
                var child = Node(depth+1);
                child.Key = name; child.KeyStart = keyStart; child.KeyEnd = keyEnd;
                t.Items.Add(child);
                if (map) t.Value!.AsObject().Add(name!,child.Value);
                else t.Value!.AsArray().Add(child.Value);
                prev = child.End;
            }
            if (block) t.End = prev > 0 && Newline(text[prev-1]) ? prev : LineEnd(prev);
            else t.End = Math.Max((int)current.End.Index,At+1);
            if (t.End > text.Length || t.End < pos) throw Fail("无法定位 YAML 结构",pos);
            Advance();
            return t;
        }
        int LineEnd(int p)
        {
            int i=text.AsSpan(p).IndexOfAny('\r','\n');
            return i < 0 ? text.Length : p+i;
        }
        int Column(int p) => p - 1 - text.AsSpan(0,p).LastIndexOfAny('\r','\n');
        JsonNode? Resolve(Scalar s,string tag)
        {
            string raw = s.Value;
            Utf8.GetByteCount(raw);
            if (tag == "str" || (tag == "" && s.Style != ScalarStyle.Plain)) return JsonValue.Create(raw);
            if (tag is not ("" or "bool" or "int" or "float" or "null")) throw Fail("YAML 不支持此标量标签",At);
            if (tag == "null" && raw.Equals("null",StringComparison.OrdinalIgnoreCase)) return null;
            if (tag == "bool" && (raw.Equals("true",StringComparison.OrdinalIgnoreCase) || raw.Equals("false",StringComparison.OrdinalIgnoreCase)))
                return JsonValue.Create(raw[0] is 't' or 'T');
            if (tag is "" or "null" && raw is "" or "~" or "null" or "Null" or "NULL") return null;
            if (tag is "" or "bool" && raw is "true" or "True" or "TRUE" or "false" or "False" or "FALSE")
                return JsonValue.Create(raw[0] is 't' or 'T');
            if (tag is "" or "int" or "float")
            {
                if (NonFinite.IsMatch(raw)) throw Fail("YAML 需要有限 JSON 数值",At);
                if (IsTimestamp(raw)) throw Fail("YAML 时间戳请加引号",At);
                var number = Number(raw,tag);
                if (number != null) return JsonNode.Parse(number);
            }
            if (tag != "") throw Fail("YAML 标签和值不匹配",At);
            return JsonValue.Create(raw);
        }
        // Match clientcore/formats.go: normalize only the spelling required by JSON;
        // never route through a floating point value, even for exponents.
        string? Number(string raw,string tag)
        {
            if (raw.Length == 0 || !"0123456789+-._".Contains(raw[0])) return null;
            var src = raw.Replace("_","");
            var sign = src.StartsWith('-') ? "-" : "";
            var body = src.StartsWith('-') || src.StartsWith('+') ? src[1..] : src;
            if (tag != "float" && body.Length > 1 && body[0] == '0')
            {
                int radix = body[1] switch { 'x' or 'X' => 16, 'o' or 'O' => 8, 'b' or 'B' => 2, _ => 0 };
                bool legacy = radix == 0 && body.AsSpan(1).IndexOfAnyExceptInRange('0','7') < 0;
                if (legacy) radix=8;
                if (radix == 0 && tag == "int") return null; // !!int 08 isn't an integer in yaml.v3.
                if (radix != 0)
                {
                    var digits = body.AsSpan(legacy ? 1 : 2);
                    if (digits.Length == 0) return null;
                    if (digits.Length > 65536) throw Fail("YAML 非十进制数过长，无法安全转换",At);
                    BigInteger value = 0;
                    foreach (var ch in digits)
                    {
                        int d = "0123456789abcdef".IndexOf(char.ToLowerInvariant(ch));
                        if (d < 0 || d >= radix) return null;
                        value = value * radix + d;
                    }
                    if(tag=="")
                    {
                        // yaml.v3 resolves legacy octal outside its integer range
                        // as decimal if finite. Only the *kind* depends on that
                        // range; retain all decimal digits from the source.
                        BigInteger limit=sign=="-" ? BigInteger.One<<63 : src.StartsWith('+') ? long.MaxValue : ulong.MaxValue;
                        if(value>limit)
                        {
                            if(legacy && double.TryParse(body,NumberStyles.None,CultureInfo.InvariantCulture,out var magnitude) && double.IsFinite(magnitude))
                                return sign+body.TrimStart('0');
                            // formats.go recovers overflowing 0x/0o/0b, but
                            // not upper-case prefixes resolved as plain text.
                            if(body[1] is 'X' or 'O' or 'B')return null;
                        }
                    }
                    return (sign == "-" ? -value : value).ToString(CultureInfo.InvariantCulture);
                }
            }
            if (!DecimalToken.IsMatch(body)) return null;
            int exponent = body.AsSpan().IndexOfAny('e','E');
            string suffix = exponent >= 0 ? body[exponent..] : "";
            if (exponent >= 0) body = body[..exponent];
            int dot = body.IndexOf('.');
            if (tag == "int" && (dot >= 0 || exponent >= 0)) return null;
            string whole = (dot < 0 ? body : body[..dot]).TrimStart('0');
            if (whole.Length == 0 && dot < 0 && exponent < 0 && tag != "float") return "0";
            return sign + (whole == "" ? "0" : whole) + (dot < 0 ? "" : dot == body.Length-1 ? ".0" : body[dot..]) + suffix;
        }
    }
    static readonly Regex DecimalToken = new(@"\A(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z",RegexOptions.NonBacktracking);
    static readonly Regex NonFinite = new(@"\A[+-]?\.(?:inf|nan)\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
    static readonly Regex Timestamp = new(@"\A([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})(?:[Tt ](?:[01]?[0-9]|2[0-3]):[0-5]?[0-9]:[0-5]?[0-9](?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?\z");
    static bool IsTimestamp(string raw)
    {
        // Don't mistake names with a date-like prefix for a YAML timestamp.
        var m=Timestamp.Match(raw);
        if(!m.Success)return false;
        int Field(int i)=>int.Parse(m.Groups[i].Value,CultureInfo.InvariantCulture);
        return Field(2) is >=1 and <=12 && Field(3)>0 && Field(3)<=DateTime.DaysInMonth(Math.Max(1,Field(1)),Field(2));
    }
    static readonly Regex Plain = new(@"\A[A-Za-z][A-Za-z0-9_./@+-]*\z");
    static string Quote(string s)
    {
        // YAML decoders need an actual Unicode scalar, not JSON's pair of
        // independent \u surrogate escapes (common in flag / node names).
        Utf8.GetByteCount(s);
        var b=new StringBuilder(s.Length+2).Append('"');
        foreach (var c in s)
        {
            if(c is '"' or '\\') b.Append('\\').Append(c);
            else if(char.IsControl(c) || c is '\u2028' or '\u2029' or '\uFEFF' or '\uFFFE' or '\uFFFF')
                b.Append("\\u").Append(((int)c).ToString("X4",CultureInfo.InvariantCulture));
            else b.Append(c);
        }
        return b.Append('"').ToString();
    }
    static string Word(string s) => Plain.IsMatch(s) && !s.Equals("null",StringComparison.OrdinalIgnoreCase) && !bool.TryParse(s,out _) ? s : Quote(s);
    internal static string ToYaml(JsonObject doc)
    {
        var output = new StringBuilder();
        void Write(JsonNode? n,int depth)
        {
            if (depth > 64) throw new Problem("配置嵌套超过 64 层");
            if (n is JsonObject { Count: > 0 } || n is JsonArray { Count: > 0 })
            {
                bool compact = n is JsonObject && depth > 0 && output[^1] == '-';
                if (depth != 0 && !compact) output.Append('\n');
                string pad = new(' ',depth*2);
                if (n is JsonObject map)
                    foreach (var (k,v) in map) { output.Append(compact ? " " : pad).Append(Word(k)).Append(':'); compact=false; Write(v,depth+1); }
                else foreach (var item in n.AsArray()) { output.Append(pad).Append('-'); Write(item,depth+1); }
            }
            else
            {
                if (depth != 0) output.Append(' ');
                output.Append(n?.GetValueKind() == JsonValueKind.String ? Word(n.GetValue<string>()) : n?.ToJsonString(Literal) ?? "null").Append('\n');
            }
        }
        Write(doc,0);
        return output.ToString();
    }
}
