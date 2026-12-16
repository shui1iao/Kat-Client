using System.Net;
using System.Text.Json.Nodes;
using static Kat.Native.ConnectionsView;

namespace Kat.Native;

// The log stream contains both open and end observations. A displayed entry
// keeps the first seq as its identity, even when a later open moves it to the top.
internal sealed class LogsConnections
{
    internal sealed class Item
    {
        readonly Dictionary<string,(long Up,long Down,long Duration,bool Ended)> members = new();
        long up, down, duration;
        int retired;
        internal readonly JsonObject Data;
        internal readonly string Key;
        internal string Group { get; private set; }
        internal Item(JsonObject source, string group)
        {
            Data = (JsonObject)source.DeepClone(); Key = source.Int("seq").ToString(); Group = group;
            Account(source);
        }
        internal IEnumerable<string> Ids => members.Keys;
        internal long ActiveId(Dictionary<string,JsonObject> lookup)
        {
            foreach (var (id,entry) in members)
                if (!entry.Ended && lookup.TryGetValue(id,out var current) && current.Get("end") == null) return current.Int("id");
            return 0;
        }
        int Count => retired + members.Count;
        void Account(JsonObject e)
        {
            string id = e.Str("flow_id");
            if (id.Length == 0) return;
            members.TryGetValue(id,out var old);
            var current = (Up:e.Int("up"),Down:e.Int("down"),Duration:e.Int("duration_ms"),Ended:e.Flag("ended"));
            up += current.Up - old.Up; down += current.Down - old.Down;
            duration += current.Duration - old.Duration;
            members[id] = current;
        }
        static IEnumerable<string> Addresses(JsonObject x) => x.Get("dest_ips") is JsonArray ? x.Strings("dest_ips") :
            x.Str("dest_ip") is { Length: > 0 } ip ? new[] { ip } : Array.Empty<string>();
        internal void Merge(JsonObject e, bool ending)
        {
            var x = Data;
            Account(e);
            foreach (var k in new[] { "process_name", "process_path", "source_addr", "inbound_kind" })
                if ((ending || x.Str(k) == "") && e.Str(k) != "") x[k] = e.Str(k);
            if (ending)
            {
                if (e.Str("dest_ip") != "") x["dest_ip"] = e.Str("dest_ip");
                if (e.Strings("dest_ips").Any()) x["dest_ips"] = e.Get("dest_ips")!.DeepClone();
                foreach (var k in new[] { "process_pid", "process_status", "domain_suffix", "dns_ms", "dial_ms", "handshake_ms" })
                    if (e.Get(k) != null && (Count == 1 || x.Get(k) == null)) x[k] = e.Get(k)!.DeepClone();
                if (x.Str("outcome") == "ok" && e.Str("outcome") != "ok")
                {
                    foreach (var k in new[] { "outcome", "code", "error_text", "error_stage" }) x[k] = e.Get(k)?.DeepClone();
                    Group = Base(x);
                }
                x["ended"] = true;
                if (Count == 1)
                {
                    foreach (var k in new[] { "up", "down", "start", "end", "duration_ms" }) x[k] = e.Get(k)?.DeepClone();
                    return;
                }
            }
            else
            {
                var ips = new JsonArray();
                foreach (var address in Addresses(x).Concat(Addresses(e)).Distinct().Take(16)) ips.Add(address);
                if (ips.Count != 0) x["dest_ips"] = ips;
                var sub = Host(x) == "" && Host(e) == "" && x.Str("target") != e.Str("target") ? Lan(e.Str("target")) : "";
                if (sub != "") { x["target"] = sub; x["dest_ip"] = sub.Split(':')[0]; }
                else if (x.Str("dest_ip") == "" && e.Str("dest_ip") != "") x["dest_ip"] = e.Str("dest_ip");
                foreach (var k in new[] { "time", "flow_id" }) if (e.Str(k) != "") x[k] = e.Str(k);
                x["ended"] = x.Flag("ended") && e.Flag("ended");
            }
            if (x.Get("up") != null || e.Get("up") != null) x["up"] = up;
            if (x.Get("down") != null || e.Get("down") != null) x["down"] = down;
            if (e.Get("end") != null) x["end"] = e.Str("end");
            x["duration_ms"] = duration;
        }
        // Fold expired completed members into the totals so a hot destination
        // cannot retain every closed flow ID for the lifetime of the page.
        internal void Retire(Dictionary<string,JsonObject> lookup, int limit)
        {
            if (members.Count < 2) return;
            foreach (var (id,bytes) in members)
            {
                // An end can be lost to ring overwrite while paused. Bound the
                // unmatched backlog too, without subtracting its recorded bytes.
                if ((bytes.Ended || members.Count > limit) && !lookup.ContainsKey(id))
                { members.Remove(id); retired++; }
            }
        }
        internal JsonObject Project(Dictionary<string,JsonObject> lookup)
        {
            if (Data.Str("flow_id") is not { Length: > 0 } id) return Data;
            if (Count > 1)
            {
                long u = up, d = down;
                bool live = false;
                foreach (var (key,previous) in members)
                {
                    if (previous.Ended || !lookup.TryGetValue(key,out var member) || member.Get("end") != null) continue;
                    live = true;
                    u += member.Int("up") - previous.Up; d += member.Int("down") - previous.Down;
                }
                if (!live) return Data;
                var result = (JsonObject)Data.DeepClone(); result["up"] = u; result["down"] = d;
                result.Remove("end"); result.Remove("ended");
                return result;
            }
            if (Data.Flag("ended") || !lookup.TryGetValue(id,out var flow)) return Data;
            var merged = (JsonObject)Data.DeepClone();
            foreach (var k in new[] { "up", "down", "start", "end", "duration_ms" }) merged[k] = flow.Get(k)?.DeepClone();
            return merged;
        }
    }
    internal readonly List<Item> Entries = new();
    readonly Dictionary<string,JsonObject> lookup = new();
    internal string Instance { get; private set; } = "";
    internal void Clear() { Entries.Clear(); lookup.Clear(); Instance = ""; }
    internal JsonObject Project(Item x) => x.Project(lookup);
    internal long ActiveId(Item x) => Instance.Length == 0 ? 0 : x.ActiveId(lookup);
    internal void Append(JsonObject[] entries, JsonNode? flows, int keep)
    {
        lookup.Clear();
        Instance = flows.Str("connection_instance");
        // Use closed rows to bridge the gap before a single flow's end log.
        // Never sum these pre-aggregated counters into a multi-flow log, nor
        // supersede an exact end observation with another merged snapshot.
        foreach (var f in flows.Rows("active").Concat(flows.Rows("closed")))
            if (f.Str("flow_id") is { Length: > 0 } id) lookup.TryAdd(id,f);
        if (entries.Length == 0) return;
        var byFlow = new Dictionary<string,List<Item>>();
        void Index(string id, Item entry)
        {
            if (id.Length == 0) return;
            if (!byFlow.TryGetValue(id,out var values)) byFlow[id] = values = [];
            if (!values.Contains(entry)) values.Add(entry);
        }
        foreach (var entry in Entries) foreach (var id in entry.Ids) Index(id,entry);
        foreach (var e in entries)
        {
            if (e.Flag("ended") && byFlow.TryGetValue(e.Str("flow_id"),out var matches))
            {
                foreach (var x in matches) x.Merge(e,true);
                continue;
            }
            string group = Base(e), process = e.Str("process_name");
            int i = group.Length == 0 ? -1 : Entries.FindIndex(x => x.Group == group &&
                (process.Length == 0 || x.Data.Str("process_name") == "" || x.Data.Str("process_name") == process));
            if (i < 0) Entries.Insert(0,new Item(e,group));
            else
            {
                var current = Entries[i]; current.Merge(e,false);
                if (i > 0) { Entries.RemoveAt(i); Entries.Insert(0,current); }
            }
            Index(e.Str("flow_id"),Entries[0]);
        }
        if (Entries.Count > keep) Entries.RemoveRange(keep,Entries.Count - keep);
        foreach (var entry in Entries) entry.Retire(lookup,keep);
    }
    static string Lan(string target)
    {
        if (target.Contains("/16:")) return target;
        int colon = target.IndexOf(':');
        if (colon <= 0 || colon == target.Length - 1 || !IPAddress.TryParse(target[..colon],out var address) ||
            address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || address.ToString() != target[..colon]) return "";
        var bytes = address.GetAddressBytes(); int a = bytes[0], b = bytes[1];
        return a == 10 || a == 172 && b is >= 16 and <= 31 || a == 192 && b == 168 || a == 100 && b is >= 64 and <= 127 || a == 169 && b == 254
            ? $"{a}.{b}.0.0/16:{target[(colon+1)..]}" : "";
    }
    static string Base(JsonObject x)
    {
        string target = x.Str("target"), host = Host(x);
        if (target == "") return "";
        if (host == "" && Lan(target) is { Length: > 0 } sub) target = sub;
        return string.Join('\0', x.Str("network"), host.Length == 0 ? target : host, target, x.Str("rule"), string.Join(">",x.Strings("chain")), x.Str("outcome"));
    }
}

internal sealed record LogsEvent(string Key, JsonObject Entry, string Source, string Evidence)
{
    internal static LogsEvent[] Collect(JsonObject d)
    {
        var seen = new HashSet<string>();
        var result = new List<LogsEvent>();
        var sources = new[] { (Rows:d.Rows("core_events").TakeLast(500),Name:"内核"), (Rows:d.Rows("host_events").TakeLast(500),Name:"宿主"),
            (Rows:d.Get("service_history").Rows("entries"),Name:"服务"), (Rows:d.Get("history").Rows("entries"),Name:"历史") };
        foreach (var (rows,fallback) in sources)
            foreach (var e in rows.Reverse())
            {
                var meta = e.Get("meta");
                string component = meta.Str("component",fallback);
                string source = component switch { "gui" => "宿主", "core" => "内核", "service" => "服务", "bridge" => "桥", _ => fallback };
                string key = string.Join(':',component,meta.Str("instance","0"),e.Str("seq","0"),e.Str("event"));
                if (seen.Add(key)) result.Add(new(key,e,source,Describe(e)));
            }
        return result.OrderByDescending(x => Stamp(x.Entry.Str("time"))).ThenByDescending(x => x.Entry.Int("seq")).ToArray();
    }
    static string Fields(JsonObject obj) => string.Join(" ",obj.Select(kv => kv.Value switch {
        JsonObject child => kv.Key + " (" + Fields(child) + ")", JsonArray a => kv.Key + "=" + string.Join(",",a.Select(v => v.TextValue())),
        _ => kv.Key + "=" + kv.Value.TextValue() }));
    static string Describe(JsonObject e)
    {
        var parts = new List<string>();
        if (e.Get("process") is JsonObject p)
        {
            string os = p.ContainsKey("os_error") ? " os_error=" + p.Str("os_error","unknown") : "";
            string code = p.Get("code") == null ? "unknown" : $"{p.Int("code")} (0x{p.Int("code"):x8})";
            parts.Add(p.Str("kind") switch {
                "transport" => "transport" + os, "terminate_requested" => "termination_requested (request only)",
                "terminate_result" => "terminate_result=" + (p.Flag("ok") ? "ok" : "error") + os,
                "exit" => $"native_exit={code} wait_failed={p.Flag("wait_failed")} termination_requested={p.Flag("termination_requested")}{os}", _ => "" });
        }
        if (e.Get("runtime") is JsonObject runtime) parts.Add(Fields(runtime));
        if (e.Get("tun") is JsonObject tun && tun.Get("detail") is JsonObject d)
        {
            parts.Add($"gui_operation={tun.Str("attempt")} phase={tun.Str("phase")} stage={d.Str("stage")} native={d.Str("native","unknown")} change={string.Join(",",d.Strings("changes"))}");
            foreach (var k in new[] { "code", "recorded", "api", "win32" }) if (d.Get(k) != null) parts.Add(k + "=" + d.Str(k));
            if (d.Get("removal") is JsonObject removal) parts.Add("removal " + Fields(removal));
        }
        foreach (var k in new[] { "reason", "rule", "cause", "win32" }) if (e.Get(k) != null) parts.Add(k + "=" + e.Str(k));
        if (e.Get("meta") is JsonObject m)
        {
            parts.Add($"operation={m.Str("operation")} id={m.Str("operation_id")} phase={m.Str("phase")} generation={m.Str("generation")} revision={m.Str("revision")} result={m.Str("outcome")} domain={m.Str("domain")} elapsed={m.Str("elapsed_ms")}ms");
            if (m.Get("primary_id") != null) parts.Add("primary=" + m.Str("primary_id"));
            parts.Add($"dropped={m.Int("dropped")} suppressed={m.Int("suppressed")}");
        }
        return Join(parts.ToArray());
    }
}
