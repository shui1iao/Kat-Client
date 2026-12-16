using System.Text.Json.Nodes;

namespace Kat.Native;

// The three public ring methods use the same envelope and safe-integer cursor.
// A malformed reply must not clear the displayed history or advance past a hole.
internal readonly record struct LogsBatch(long Instance,long Cursor,long Dropped,bool Reset,JsonObject[] Entries)
{
    internal static LogsBatch Read(JsonObject reply,long instance,long cursor)
    {
        const long max = 9007199254740991;
        var next = reply.Int("next_seq",-1);
        var id = reply.Int("instance",-1);
        var dropped = reply.Int("dropped");
        if (id is < 0 or > max || next is < 0 or > max || dropped < 0 || reply.Get("entries") is not JsonArray records)
            throw new InvalidDataException("日志响应无效");
        bool reset = id != instance || next < cursor;
        long last = reset ? 0 : cursor;
        var entries = new List<JsonObject>(records.Count);
        foreach (var record in records)
        {
            if (record is not JsonObject row || row.Int("seq") is not (> 0 and <= max))
                throw new InvalidDataException("日志序号无效");
            long seq = row.Int("seq");
            if (seq <= last) continue;
            if (seq > next || seq > last + 1 && seq > dropped + 1) throw new InvalidDataException("日志序号不连续");
            entries.Add(row); last = seq;
        }
        if (last != next) throw new InvalidDataException("日志响应不完整");
        return new(id,next,dropped,reset,entries.ToArray());
    }
}
