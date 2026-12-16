using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Kat.Native;

// Display projection only. Never feed this back to the Kat document writer.
internal static class ConfigMihomo
{
    static readonly string[] Conditions = ["domain","domain_suffix","domain_keyword","domain_regex","domain_wildcard",
        "ip_cidr","src_ip_cidr","ip_suffix","ip_asn","src_ip_asn","geoip","src_geoip","geosite","dst_port","src_port",
        "in_port","in_name","in_type","network","protocol","process_name","rule_set"];
    static string Target(string name) => name.Trim() switch { "direct" or "" => "DIRECT", "reject" => "REJECT", var n=>n };
    static void Assign(JsonObject o,string key,JsonNode? value)
    {
        if (value != null) o[key]=value.DeepClone();
    }
    static void Optional(JsonObject o,string key,JsonNode? value)
    {
        if(value is JsonValue v && v.TryGetValue<string>(out var s) && s.Length==0)return;
        Assign(o,key,value);
    }
    static void Seconds(JsonObject o,string value)
    {
        double total=0;
        if (!double.TryParse(value,NumberStyles.Float,CultureInfo.InvariantCulture,out total))
            foreach (Match m in Regex.Matches(value.ToLowerInvariant(),@"([0-9]+)(ms|s|m|h)",RegexOptions.NonBacktracking))
                if (double.TryParse(m.Groups[1].Value,NumberStyles.None,CultureInfo.InvariantCulture,out var n))
                    total += n * (m.Groups[2].Value switch { "ms"=>.001, "m"=>60, "h"=>3600, _=>1 });
        if (total>=.5 && total<long.MaxValue) o["interval"]=(long)Math.Round(total,MidpointRounding.AwayFromZero);
    }
    static JsonObject Proxy(JsonObject p)
    {
        var type=p.Str("type").ToLowerInvariant();
        var o=new JsonObject { ["name"]=p.Str("name"), ["type"]=type=="shadowsocks"?"ss":type };
        Assign(o,"server",p["server"]);Assign(o,"port",p["port"]);
        var tls=p["tls"];
        switch(type)
        {
            case "ss": case "shadowsocks":
                Optional(o,"cipher",p["method"]);Assign(o,"password",p["key"]??p["password"]);
                Optional(o,"plugin",p["plugin"]);if(p["plugin_opts"] is JsonObject or JsonArray)Assign(o,"plugin-opts",p["plugin_opts"]);break;
            case "trojan": case "anytls":
                Assign(o,"password",p["password"]);Optional(o,"sni",tls.Get("server_name")??p["sni"]);
                if (tls.Flag("insecure",p.Flag("skip_cert_verify"))) o["skip-cert-verify"]=true;
                if (tls.Get("alpn") is JsonArray { Count:>0 } alpn) Assign(o,"alpn",alpn);
                Optional(o,"client-fingerprint",tls.Get("utls").Get("fingerprint")??tls.Get("fingerprint")??p["client_fingerprint"]);break;
            case "socks5": case "http":
                Optional(o,"username",p["username"]);Optional(o,"password",p["password"]);
                if (tls.Flag("enabled"))
                {
                    o["tls"]=true; Optional(o,"sni",tls.Get("server_name"));
                    if(tls.Flag("insecure")) o["skip-cert-verify"]=true;
                }
                break;
            default:
                foreach (var (key,value) in p)
                    if(key is not ("name" or "type" or "server" or "port" or "filter_name" or "via" or "udp" or "tfo" or "fast_open")) o[key]=value?.DeepClone();
                break;
        }
        if(p.ContainsKey("udp")) o["udp"]=p.Flag("udp");
        if(p.Flag("tfo")||p.Flag("fast_open")) o["tfo"]=true;
        if(p.Str("via")!="") Assign(o,"dialer-proxy",p["via"]);
        return o;
    }
    static JsonObject Group(JsonObject g)
    {
        var o=new JsonObject { ["name"]=g.Str("name"),["type"]=g.Str("type") };
        var members=new JsonArray();
        foreach (var name in g.Strings("members")) members.Add(Target(name));
        if(members.Count>0)o["proxies"]=members;
        if(g.Flag("include_all"))o["include-all"]=true;
        foreach (var key in new[]{"include_group","filter","exclude_filter"}) Optional(o,key.Replace('_','-'),g[key]);
        if(g["use"] is JsonArray {Count:>0} use) Assign(o,"use",use);
        Optional(o,"url",g["probe"].Get("url")); Seconds(o,g["probe"].Str("interval"));
        if(int.TryParse(Regex.Match(g.Str("tolerance"),@"^\d+").Value,out int ms)&&ms>0)o["tolerance"]=ms;
        return o;
    }
    static string? Condition(JsonObject r)
    {
        foreach(var logic in new[]{"and","or"})
        {
            if (r[logic] is not JsonArray {Count:>0}) continue;
            string inner=string.Join(',',r.Rows(logic).Select(Condition).Where(c=>c!=null));
            return inner.Length>0?$"{logic.ToUpperInvariant()},({inner})":null;
        }
        if (r["not"] is JsonObject negated && Condition(negated) is string nested) return $"NOT,({nested})";
        foreach(var key in Conditions)
            if(r[key] is JsonValue v && v.TryGetValue<string>(out var value) && value.Trim() is { Length:>0 } s)return key.Replace('_','-').ToUpperInvariant()+","+s;
        return null;
    }
    static string Rule(JsonObject r)
    {
        var condition=Condition(r);
        if(condition==null)return "# 未识别规则: "+r.ToJsonString();
        bool logic=condition.StartsWith("AND,")||condition.StartsWith("OR,")||condition.StartsWith("NOT,");
        if(condition.StartsWith("IP-CIDR,")&&condition.Contains(':'))condition="IP-CIDR6,"+condition[8..];
        return condition+","+Target(r.Str("outbound",r.Str("action")))+(!logic&&r.Flag("no_resolve")?",no-resolve":"");
    }
    internal static string Project(JsonObject doc)
    {
        var cl=doc["client"]; var kn=doc["kernel"];var o=new JsonObject();
        foreach(var key in new[]{"http_port","socks_port","mixed_port"})
            if(cl.Num(key)>0)Assign(o,key=="http_port"?"port":key.Replace('_','-'),cl.Get(key));
        o["allow-lan"]=cl.Flag("allow_lan");o["mode"]=cl.Str("mode","rule");
        o["log-level"]=kn.Get("log").Str("level","info");o["ipv6"]=cl.Flag("ipv6");
        var dns=kn.Get("dns");var servers=new JsonArray();
        if(dns.Get("servers") is JsonArray entries)foreach(var item in entries)
        {
            var s=item is JsonObject ? item.Str("address") : item.TextValue();
            if(s.Trim().Length>0)servers.Add(s.Trim());
        }
        if(servers.Count>0 || dns.Flag("respect_rules"))
        {
            var projected=new JsonObject{{"enable",true}};
            if(dns.Flag("respect_rules"))projected["respect-rules"]=true;
            if(servers.Count>0)projected["nameserver"]=servers;
            o["dns"]=projected;
        }
        var proxies=new JsonArray();foreach(var p in kn.Rows("outbounds"))proxies.Add(Proxy(p));o["proxies"]=proxies;
        var groups=new JsonArray();foreach(var g in kn.Rows("groups"))groups.Add(Group(g));o["proxy-groups"]=groups;
        var providers=new JsonObject();
        foreach(var r in kn.Rows("rule_sets"))
        {
            if(r.Str("name")=="")continue;
            var entry=new JsonObject { ["type"]=r.Str("url")!=""?"http":"file", ["behavior"]=r.Str("behavior","classical"), ["format"]=r.Str("format","yaml") };
            Optional(entry,"url",r["url"]);Seconds(entry,r.Str("interval"));providers[r.Str("name")]=entry;
        }
        if(providers.Count>0)o["rule-providers"]=providers;
        var routing=kn.Get("routing");var rules=new JsonArray();
        foreach(var r in routing.Rows("rules"))rules.Add(Rule(r));
        var final = cl.Str("mode") switch {
            "direct"=>"DIRECT", "global" when cl.Str("global_group")!=""=>Target(cl.Str("global_group")), _=>Target(routing.Str("final"))
        };
        rules.Add("MATCH,"+final);o["rules"]=rules;
        return Codec.ToYaml(o);
    }
}
