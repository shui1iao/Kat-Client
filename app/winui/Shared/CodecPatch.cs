using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kat.Native;

internal static partial class Codec
{
    private sealed partial class Source
    {
        internal string Rewrite(JsonObject changed) => text[..Root.Start] + Render(Root,changed) + text[Root.End..];
        private readonly record struct Entry(Term? Original,string? Name,JsonNode? Value);

        // Reserve matching entities for the entire destination first, so an
        // insertion cannot borrow a later item's token range or its comments.
        private static List<Entry> PairItems(Term old,JsonNode updated)
        {
            var items = old.Items!;
            List<Entry> entries = new(items.Count);
            if (updated is JsonObject map)
            {
                foreach (var t in items)
                    if (map.TryGetPropertyValue(t.Key!,out var v)) entries.Add(new(t,t.Key,v));
                foreach (var (k,v) in map)
                    if (!old.Value!.AsObject().ContainsKey(k)) entries.Add(new(null,k,v));
                return entries;
            }
            var next = updated.AsArray();
            static string Id(JsonNode? n) => n is JsonObject o && o["name"]?.GetValueKind() == JsonValueKind.String
                ? "n:" + o["name"]!.GetValue<string>() : "v:" + (n?.ToJsonString(Literal) ?? "null");
            var lookup = new Dictionary<string,Queue<Term>>(StringComparer.Ordinal);
            foreach (var t in items)
            {
                var key = Id(t.Value);
                if (!lookup.TryGetValue(key,out var q)) lookup[key] = q = new();
                q.Enqueue(t);
            }
            var used = new HashSet<Term>();
            foreach (var v in next)
            {
                Term? t = null;
                if (lookup.TryGetValue(Id(v),out var q) && q.TryDequeue(out t)) used.Add(t);
                entries.Add(new(t,null,v));
            }
            if (items.Count == entries.Count) for (int i=0; i<items.Count; i++)
                if (entries[i].Original == null && used.Add(items[i])) entries[i] = entries[i] with { Original=items[i] };
            return entries;
        }

        private string Render(Term t,JsonNode? value)
        {
            if (Equal(t.Value,value)) return text[t.Start..t.End];
            if ((t.Value is JsonObject && value is JsonObject) || (t.Value is JsonArray && value is JsonArray))
            {
                var items = t.Items!;
                var entries = PairItems(t,value!);
                if (entries.Count != items.Count || entries.Where((e,i) => e.Original != items[i]).Any())
                    return t.Block ? Block(t,entries) : Flow(t,entries);
                // No structural edits: only replace value spans; preserve every
                // separator, key, whitespace run, trailing comma and comment.
                var result = new StringBuilder();
                int cursor = t.Start;
                foreach (var e in entries)
                {
                    var child = e.Original!;
                    if (Equal(child.Value,e.Value)) continue;
                    result.Append(text,cursor,child.Start-cursor).Append(Render(child,e.Value));
                    cursor = child.End;
                }
                return result.Append(text,cursor,t.End-cursor).ToString();
            }
            string fresh = Fresh(value);
            if (!yaml) return fresh;
            if (t.End == t.Start) return " " + fresh; // implicit null after ':' or '-'
            if (value?.GetValueKind() == JsonValueKind.String)
            {
                var str = value.GetValue<string>();
                if (text[t.Start] == '"') fresh = Quote(str);
                else if (text[t.Start] == '\'' && !str.Any(c=>char.IsControl(c) || c is '\u2028' or '\u2029' or '\uFEFF')) fresh = "'" + str.Replace("'","''") + "'";
            }
            var comments = Within(t.Start,t.End);
            if (comments.Count > 0) fresh += " " + string.Join(Eol + new string(' ',Column(t.Start)),comments);
            if (Newline(text[t.End-1])) fresh += Eol;
            return fresh;
        }
        private string Fresh(JsonNode? value)
        {
            if(yaml)
            {
                if(value is JsonObject o) return "{"+string.Join(", ",o.Select(k=>Word(k.Key)+": "+Fresh(k.Value)))+"}";
                if(value is JsonArray a) return "["+string.Join(", ",a.Select(Fresh))+"]";
                if(value?.GetValueKind()==JsonValueKind.String) return Word(value.GetValue<string>());
            }
            return value?.ToJsonString(Literal) ?? "null";
        }
        private string Piece(Entry e,bool block)
        {
            if (e.Original is Term t) return text[t.KeyStart..t.Start] + Render(t,e.Value);
            var prefix = e.Name == null ? (block ? "- " : "") : (yaml ? Word(e.Name) : Quote(e.Name)) + ": ";
            return prefix + Fresh(e.Value);
        }
        private List<string> Within(int start,int end)
        {
            List<string> result = [];
            int lo = 0, hi=Comments.Count;
            while(lo < hi)
            {
                int mid = (lo+hi)/2;
                if (Comments[mid].Start < start) lo=mid+1; else hi=mid;
            }
            for (int i=lo;i<Comments.Count && Comments[i].End<=end;i++) result.Add(text[Comments[i].Start..Comments[i].End]);
            return result;
        }
        private string Block(Term t,List<Entry> entries)
        {
            var items=t.Items!;
            if (t.Start != items[0].KeyStart) throw Unsafe();
            var pad = new string(' ',Column(t.Start));
            var tails = new Dictionary<Term,string>();
            var leads = new Dictionary<Term,string>();
            var keep = entries.Where(e => e.Original != null).Select(e => e.Original!).ToHashSet();
            var lost = new List<string>();
            for (int i=0;i<items.Count;i++)
            {
                var child=items[i];
                int end=i+1 < items.Count ? items[i+1].KeyStart : t.End;
                // Inline comments move with this item. Comment-only lines in
                // the gap introduce the next item and should move with it.
                int lineEnd=child.End>child.Start && Newline(text[child.End-1]) ? child.End : Math.Min(end,LineEnd(child.End));
                if (!keep.Contains(child)) lost.AddRange(Within(child.KeyStart,lineEnd));
                tails.Add(child,text[child.End..lineEnd]);
                if(i+1==items.Count)continue;
                var tail=text[lineEnd..end];
                if(tail.StartsWith("\r\n",StringComparison.Ordinal))tail=tail[2..];
                else if(tail.Length>0 && Newline(tail[0]))tail=tail[1..];
                if (i+1<items.Count && tail.EndsWith(pad,StringComparison.Ordinal)) tail=tail[..(tail.Length-pad.Length)];
                if (tail.EndsWith("\r\n",StringComparison.Ordinal)) tail=tail[..^2];
                else if (tail.Length>0 && Newline(tail[^1])) tail=tail[..^1];
                if (tail.Length>0)
                {
                    if (!keep.Contains(items[i+1])) lost.AddRange(Within(lineEnd,end));
                    else leads[items[i+1]]=(tail.StartsWith(pad,StringComparison.Ordinal)?tail[pad.Length..]:tail)+Eol+pad;
                }
            }
            var result=new StringBuilder();
            foreach (var comment in lost) result.Append(comment).Append(Eol).Append(pad);
            if (entries.Count == 0) result.Append(t.Value is JsonObject ? "{}" : "[]");
            for (int i=0;i<entries.Count;i++)
            {
                if (i>0)
                {
                    if (!Newline(result[^1])) result.Append(Eol);
                    result.Append(pad);
                }
                var e=entries[i];
                if (e.Original != null && leads.TryGetValue(e.Original,out var lead)) result.Append(lead);
                result.Append(Piece(e,true));
                if (e.Original != null) result.Append(tails[e.Original]);
            }
            if (Newline(text[t.End-1]) && !Newline(result[^1])) result.Append(Eol);
            return result.ToString();
        }
        private string Flow(Term t,List<Entry> entries)
        {
            bool map=t.Value is JsonObject;
            if (text[t.Start] != (map ? '{' : '[') || text[t.End-1] != (map ? '}' : ']')) throw Unsafe();
            var items=t.Items!;
            bool multi=text.AsSpan(t.Start,t.End-t.Start).IndexOfAny('\r','\n')>=0;
            var head=items.Count==0 ? "" : text[(t.Start+1)..items[0].KeyStart];
            var tail=items.Count==0 ? text[(t.Start+1)..(t.End-1)] : text[items[^1].End..(t.End-1)];
            if (entries.Count == 0 && tail.TrimStart().StartsWith(',')) tail=tail.Remove(tail.IndexOf(','),1);
            var result = new StringBuilder().Append(text[t.Start]).Append(head);
            // Gaps after the last reused separator and removed values can both
            // contain comments. Keep them inside the flow container, on lines
            // of their own, rather than dropping them with the deleted item.
            if (yaml && Comments.Count>0)
            {
                var keep=entries.Select(e=>e.Original).ToHashSet();
                var pad=new string(' ',items.Count>0 ? Math.Min(128,Column(items[0].KeyStart)) : 2);
                for(int i=0;i<items.Count;i++)
                {
                    var child=items[i];
                    if(i>0 && i>=entries.Count)
                        foreach(var comment in Within(items[i-1].End,child.KeyStart))result.Append(comment).Append(Eol).Append(pad);
                    if(!keep.Contains(child))
                        foreach(var comment in Within(child.KeyStart,child.End))result.Append(comment).Append(Eol).Append(pad);
                }
            }
            for (int i=0;i<entries.Count;i++)
            {
                if (i>0)
                {
                    if (i<items.Count) result.Append(text[items[i-1].End..items[i].KeyStart]);
                    else result.Append(multi ? ","+Eol+new string(' ',items.Count>0 ? Column(items[0].KeyStart) : 2) : ", ");
                }
                result.Append(Piece(entries[i],false));
            }
            return result.Append(tail).Append(text[t.End-1]).ToString();
        }

        // Explicit formatting: JSON gets two-space indentation without touching
        // token spelling. YAML keeps comments, number forms and block scalars;
        // normalize only unambiguous whitespace between concrete tokens.
        internal string Reformat()
        {
            var output = new StringBuilder();
            var eol = Eol;
            void Write(Term t,int depth)
            {
                if (t.Items == null) { output.Append(text,t.Start,t.End-t.Start); return; }
                var items=t.Items;
                var cursor=t.Start;
                if (!yaml) output.Append(text[cursor++]);
                for (int i=0;i<items.Count;i++)
                {
                    var c=items[i];
                    if (!yaml)
                    {
                        if (i>0) output.Append(',');
                        output.Append(eol).Append(' ',2*(depth+1));
                    }
                    else
                    {
                        var sep=text[cursor..c.KeyStart];
                        if (!t.Block && sep.Trim() == "," && !sep.Any(Newline)) sep=", ";
                        output.Append(sep);
                    }
                    if (c.Key != null)
                    {
                        output.Append(text,c.KeyStart,c.KeyEnd-c.KeyStart);
                        string colon=text[c.KeyEnd..c.Start];
                        output.Append(!yaml || (colon.Trim()==":" && !colon.Any(Newline) && c.End>c.Start) ? ": " : colon);
                    }
                    else if (yaml && t.Block)
                    {
                        string dash=text[c.KeyStart..c.Start];
                        output.Append(dash.Trim()=="-" && !dash.Any(Newline) && c.End>c.Start ? "- " : dash);
                    }
                    Write(c,depth+1); cursor=c.End;
                }
                if (yaml) output.Append(text,cursor,t.End-cursor);
                else
                {
                    if (items.Count>0) output.Append(eol).Append(' ',depth*2);
                    output.Append(text[t.End-1]);
                }
            }
            if (yaml) output.Append(text,0,Root.Start);
            Write(Root,0);
            if (yaml) output.Append(text,Root.End,text.Length-Root.End);
            // A final newline is data in an unterminated YAML block scalar.
            if (!yaml && (output.Length == 0 || !Newline(output[^1]))) output.Append(eol);
            return output.ToString();
        }
    }
}
