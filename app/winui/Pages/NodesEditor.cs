using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace Kat.Native;

internal sealed partial class NodesPage
{
    private static readonly string[] Protocols = ["anytls", "shadowsocks", "trojan", "socks5"];
    private static readonly string[] Methods = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"];

    private static string HostPort(JsonObject n)
    {
        string host = n.Str("server").Trim();
        var port = n.Int("port");
        if (host == "" || port is < 1 or > 65535) return "";
        int sep = host.LastIndexOf(':');
        if (sep > 0 && (host.IndexOf(':') == sep || host[sep - 1] == ']') && int.TryParse(host[(sep+1)..], out var p) && p is >= 1 and <= 65535) host = host[..sep];
        host = host.Trim('[', ']').Trim();
        if (host.Length == 0 || host.Contains('[') || host.Contains(']')) return "";
        return host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
    }

    private static string? Share(JsonObject n, string display)
    {
        static string Esc(string value) => Uri.EscapeDataString(value);
        var hp = HostPort(n);
        if (hp == "") return null;
        var tag = display.Trim().Length == 0 ? "" : "#" + Esc(display.Trim());
        var type = n.Str("type").ToLowerInvariant();
        string password = n.Str("password");
        if (type is "ss" or "shadowsocks")
        {
            var method = n.Str("method").Trim();
            var secret = n.Str("key", password);
            if (method == "" || secret == "") return null;
            var auth = method.StartsWith("2022-", StringComparison.Ordinal) ? Esc(method) + ":" + Esc(secret)
                : Convert.ToBase64String(Encoding.UTF8.GetBytes(method + ":" + secret)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return $"ss://{auth}@{hp}{tag}";
        }
        if (type == "socks5")
        {
            string user = n.Str("username");
            var auth = user == "" && password == "" ? "" : $"{Esc(user)}:{Esc(password)}@";
            return $"socks5://{auth}{hp}{tag}";
        }
        if (type is not ("anytls" or "trojan") || password == "") return null;
        var tls = n.Get("tls");
        var query = new List<string>();
        void Param(string key, string value) { if (value.Length > 0) query.Add(key + "=" + Esc(value).Replace("%20", "+")); }
        Param("sni", tls.Str("server_name").Trim());
        if (tls.Flag("insecure")) Param(type == "trojan" ? "allowInsecure" : "insecure", "1");
        Param("alpn", string.Join(",", tls.Strings("alpn").Where(x => !string.IsNullOrWhiteSpace(x))));
        string fp = tls.Str("fingerprint").Trim();
        Param("fp", fp == "" ? tls.Get("utls").Str("fingerprint").Trim() : fp);
        string suffix = query.Count == 0 ? "" : "?" + string.Join("&", query);
        return $"{type}://{Esc(password)}@{hp}{suffix}{tag}";
    }

    private string CopyName(string original)
    {
        var used = Kernel.Rows("outbounds").Concat(Kernel.Rows("groups")).Concat(C.Status.Rows("nodes")).Select(x => x.Str("name")).ToHashSet();
        for (int i = 1; ; i++)
        {
            string suffix = i == 1 ? "-copy" : "-copy-" + i;
            int budget = 64 - suffix.Length;
            var prefix = new StringBuilder();
            foreach (var rune in original.EnumerateRunes())
            {
                if ((budget -= rune.Utf8SequenceLength) < 0) break;
                prefix.Append(rune.ToString());
            }
            string name = prefix + suffix;
            if (!used.Contains(name)) return name;
        }
    }

    private StackPanel Field(string label, FrameworkElement control)
    {
        StyleKit.Accessible(control, label);
        return Col(4, Txt(label, 13, true), control);
    }
    private FrameworkElement Secret(PasswordBox box, bool visible = false)
    {
        box.PasswordRevealMode = visible ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
        return Pair(box, Row(2,
            IconBtn("\uE890", "显示 / 隐藏", () =>
            {
                box.PasswordRevealMode = box.PasswordRevealMode == PasswordRevealMode.Hidden ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
                return Done();
            }),
            IconBtn("\uE8C8", "复制", () => { if (box.Password != "") Copy(box.Password); return Done(); })), gap: 4);
    }

    private async Task EditNode(JsonObject? source, string? previousName)
    {
        if (indexed != C.Revision) throw new InvalidOperationException("条目已变化，请重新打开");
        var revision = C.Revision;
        var n = source?.DeepClone() as JsonObject ?? new JsonObject { ["name"] = "", ["type"] = "anytls", ["server"] = "", ["port"] = 0 };
        if (source != null && previousName == null) n["name"] = CopyName(n.Str("name"));
        var body = Col(12);
        var form = Col(10);
        var raw = Input("节点 JSON", "", true);
        raw.MinHeight = 290; raw.MaxHeight = 430; raw.Visibility = Visibility.Collapsed;
        var error = Note(""); error.Visibility = Visibility.Collapsed;
        bool rawMode = false;
        string? rawBaseline = null;
        string RawText()
        {
            if (rawBaseline != null && JsonNode.DeepEquals(n, Codec.ReadObject(rawBaseline, "json"))) return rawBaseline;
            if (previousName != null && C.Revision == revision && C.Format == "json" && JsonNode.DeepEquals(n, source))
            {
                using var doc = JsonDocument.Parse(C.Raw);
                foreach (var item in doc.RootElement.GetProperty("kernel").GetProperty("outbounds").EnumerateArray())
                    if (item.GetProperty("name").GetString() == previousName) return item.GetRawText();
            }
            return Codec.PrettyJson(n);
        }
        var types = Protocols.Append(n.Str("type")).Distinct().ToArray();
        var targets = new[] { "direct", "reject" }.Concat(Kernel.Rows("outbounds").Concat(Kernel.Rows("groups")).Select(x => x.Str("name"))).Distinct().ToArray();
        static void Set(JsonObject obj, string key, string value)
        {
            if (value == "") obj.Remove(key); else obj[key] = value;
        }
        JsonObject ParseRaw()
        {
            var value = Codec.ReadObject(raw.Text, "json");
            static bool Strings(JsonObject v, params string[] keys) => keys.All(k => !v.ContainsKey(k) || v[k]?.GetValueKind() == JsonValueKind.String);
            static bool Bool(JsonObject v, string k) => !v.ContainsKey(k) || v[k]?.GetValueKind() is JsonValueKind.True or JsonValueKind.False;
            if (!new[] { "name", "type", "server" }.All(k => value[k]?.GetValueKind() == JsonValueKind.String) ||
                value["port"]?.GetValueKind() != JsonValueKind.Number || !int.TryParse(value["port"]?.ToString(), out _) ||
                !Strings(value,"username","method","key","password","via") || !Bool(value,"udp") ||
                value.ContainsKey("tls") && (value["tls"] is not JsonObject tls || !Strings(tls,"server_name","ca","pin_sha256") || !Bool(tls,"insecure")))
                throw new InvalidOperationException("原文不是有效的节点配置");
            if (!types.Contains(value.Str("type")) || previousName != null && value.Str("type") != source.Str("type")) throw new InvalidOperationException("节点类型无效或不可更改");
            return value;
        }
        void BuildForm()
        {
            form.Children.Clear();
            TextBox Edit(string key, string placeholder, JsonObject? target = null)
            {
                var original = target ?? n;
                var input = Input(placeholder, original.Str(key));
                input.TextChanging += (_, _) => { if (form.Visibility == Visibility.Visible && input.Text != original.Str(key)) Set(original, key, input.Text); };
                return input;
            }
            var type = n.Str("type");
            var name = Edit("name", "例如 hk-01");
            var typeBox = Pick("", types.Select(Protocol), Array.IndexOf(types, type));
            typeBox.IsEnabled = previousName == null;
            var port = Input("1–65535", n.Int("port") == 0 ? "" : n.Int("port").ToString());
            port.TextChanging += (_, _) => n["port"] = int.TryParse(port.Text, out var p) ? p : 0;
            form.Children.Add(Pair(Field("名称", name), Field("类型", typeBox), 3, 2));
            form.Children.Add(Pair(Field("服务器", Edit("server", "域名或 IP")), Field("端口", port), 3, 2));
            var specific = Col(10);
            form.Children.Add(specific);
            var via = n.Str("via");
            var choices = new[] { "" }.Concat(targets.Where(x => x != n.Str("name"))).Append(via).Distinct().ToArray();
            var viaBox = Pick("", choices.Select(x => x == "" ? "默认" : Label(x)), Array.IndexOf(choices, via), i => { if (i >= 0 && i < choices.Length) Set(n, "via", choices[i]); });
            var udp = Pick("", new[] { "默认", "启用", "禁用" }, n.Get("udp") == null ? 0 : n.Flag("udp") ? 1 : 2, i =>
            {
                if (i == 0) n.Remove("udp"); else if (i > 0) n["udp"] = i == 1;
            });
            form.Children.Add(Pair(Field("前置出站", viaBox), Field("UDP", udp), 3, 2));
            var security = Col(10); form.Children.Add(security);
            void Specific()
            {
                specific.Children.Clear(); security.Children.Clear();
                if (type == "socks5") specific.Children.Add(Field("用户名", Edit("username", "可选")));
                var credential = Col(0);
                void SetCredential()
                {
                    credential.Children.Clear();
                    var key = type == "shadowsocks" && n.Str("method").StartsWith("2022-", StringComparison.Ordinal) ? "key" : "password";
                    var secret = new PasswordBox { Password = n.Str(key), PlaceholderText = type == "socks5" ? "可选" : "必填" };
                    StyleKit.Accessible(secret, key == "key" ? "密钥" : "密码");
                    secret.PasswordChanged += (_, _) => { if (credential.Children.Count > 0 && secret.Password != n.Str(key)) Set(n, key, secret.Password); };
                    credential.Children.Add(Field(key == "key" ? "密钥" : "密码", Secret(secret)));
                }
                if (type == "shadowsocks")
                {
                    var methods = new[] { "" }.Concat(Methods).Append(n.Str("method")).Distinct().ToArray();
                    var method = Pick("", methods.Select(m => m == "" ? "未选择" : m), Array.IndexOf(methods, n.Str("method")), i =>
                    {
                        if (i < 0 || i >= methods.Length || methods[i] == n.Str("method")) return;
                        Set(n, "method", methods[i]); n.Remove("key"); n.Remove("password"); SetCredential();
                    });
                    specific.Children.Add(Field("加密方式", method));
                }
                SetCredential(); specific.Children.Add(credential);
                if (type is "trojan" or "anytls")
                {
                    var tls = n["tls"] as JsonObject ?? new JsonObject();
                    void Attach() { if (tls.Parent == null && tls.Count != 0) n["tls"] = tls; }
                    StackPanel TlsField(string label, string key, string hint)
                    {
                        var box = Edit(key, hint, tls);
                        box.TextChanging += (_, _) => Attach();
                        return Field(label, box);
                    }
                    var verify = Pick("", new[] { "验证证书", "不验证（不安全）" }, tls.Flag("insecure") ? 1 : 0, i =>
                    {
                        if (i == 1) tls["insecure"] = true; else if (i == 0) tls.Remove("insecure"); Attach();
                    });
                    security.Children.Add(TlsField("TLS 服务器名", "server_name", "留空则使用服务器地址"));
                    security.Children.Add(TlsField("证书 CA 路径", "ca", "可选"));
                    security.Children.Add(TlsField("证书 SHA256", "pin_sha256", "可选"));
                    security.Children.Add(Field("TLS 验证", verify));
                }
            }
            Specific();
            typeBox.SelectionChanged += (_, _) =>
            {
                if (typeBox.SelectedIndex < 0 || type == types[typeBox.SelectedIndex]) return;
                type = types[typeBox.SelectedIndex]; n["type"] = type;
                foreach (var key in new[] { "username", "method", "password", "key" }) n.Remove(key);
                if (type is not ("anytls" or "trojan")) n.Remove("tls");
                Specific();
            };
        }
        BuildForm();
        Button? toggle = null;
        toggle = Btn("编辑节点 JSON", () =>
        {
            try
            {
                if (!rawMode) raw.Text = RawText();
                else { n = ParseRaw(); rawBaseline = raw.Text; BuildForm(); }
                rawMode = !rawMode;
                raw.Visibility = Shown(rawMode); form.Visibility = Shown(!rawMode);
                toggle!.Content = rawMode ? "返回表单" : "编辑节点 JSON";
                error.Visibility = Visibility.Collapsed;
            }
            catch (Exception e) { error.Text = e.Message; error.Visibility = Visibility.Visible; }
            return Done();
        });
        body.Children.Add(toggle); body.Children.Add(error); body.Children.Add(form); body.Children.Add(raw);
        await Dialog(previousName != null ? "编辑节点" : "添加节点", body, "保存", "取消", async () =>
        {
            Check(C, revision);
            var value = rawMode ? ParseRaw() : n;
            ValidateNode(value);
            await C.Edit(d =>
            {
                if (d["kernel"] is not JsonObject kernel) throw new InvalidOperationException("未连接有效配置");
                var nodes = kernel["outbounds"] as JsonArray;
                if (nodes == null) kernel["outbounds"] = nodes = new JsonArray();
                if (previousName != null)
                {
                    if (previousName != value.Str("name")) EnsureUnreferenced(d, previousName, false);
                    var old = nodes.OfType<JsonObject>().FirstOrDefault(x => x.Str("name") == previousName) ?? throw new InvalidOperationException("条目已变更，请重新打开");
                    nodes[nodes.IndexOf(old)] = value.DeepClone();
                }
                else nodes.Add(value.DeepClone());
                ValidateGraph(d);
            }, revision);
        });
    }

    private static bool ValidName(string name) => name.Length != 0 && name is not ("direct" or "reject") && Encoding.UTF8.GetByteCount(name) <= 64 && !name.Any(c => char.IsWhiteSpace(c) || c < 32 || c == 127 || c == '=');

    private static void ValidateNode(JsonObject value)
    {
        var errors = new List<string>();
        if (!ValidName(value.Str("name"))) errors.Add("名称无效（1–64 字节，无空白，不能使用 direct / reject）");
        var server = value.Str("server");
        if (server.Length == 0 || server.Contains("://") || server.Any(char.IsWhiteSpace)) errors.Add("填写服务器，不得包含协议前缀或空格");
        if (value.Int("port") is < 1 or > 65535) errors.Add("端口须为 1–65535");
        var type = value.Str("type");
        var method = value.Str("method");
        if (type == "shadowsocks" && method == "") errors.Add("请选择加密方式");
        else if (type == "shadowsocks" && method.StartsWith("2022-", StringComparison.Ordinal))
        {
            if (string.IsNullOrWhiteSpace(value.Str("key"))) errors.Add("请填写密钥");
        }
        else if (type is ("anytls" or "trojan" or "shadowsocks") && string.IsNullOrWhiteSpace(value.Str("password"))) errors.Add("请填写密码");
        if (errors.Count > 0) throw new InvalidOperationException(string.Join("；", errors));
    }

    private async Task DeleteEntity(string name, bool provider)
    {
        var revision = C.Revision;
        if (indexed != revision) throw new InvalidOperationException("条目已变化，请重新打开");
        EnsureUnreferenced(C.Doc, name, provider);
        if (!await Confirm(provider ? "删除待转换订阅？" : "删除节点？", provider ? name : Label(name), "删除")) return;
        await C.Edit(d =>
        {
            EnsureUnreferenced(d, name, provider);
            var items = d.Get("kernel").Get(provider ? "providers" : "outbounds") as JsonArray;
            var old = items?.OfType<JsonObject>().FirstOrDefault(x => x.Str("name") == name) ?? throw new InvalidOperationException("条目不存在");
            items!.Remove(old);
            ValidateGraph(d);
        }, revision);
        if (provider) await Discard(C, session, LegacyKey(name));
    }

    private static void EnsureUnreferenced(JsonObject doc, string name, bool provider)
    {
        var refs = PoliciesPage.References(doc, name, provider);
        if (refs.Count > 0) throw new InvalidOperationException($"仍有 {refs.Count} 处引用：{string.Join("、", refs.Take(3))}");
    }

    private void ValidateGraph(JsonObject doc) => PoliciesPage.ValidateGraph(doc, C.Status.Rows("nodes").Select(x => x.Str("name")));
}
