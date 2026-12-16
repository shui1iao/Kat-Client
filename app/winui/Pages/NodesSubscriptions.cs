using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kat.Native;

internal sealed partial class NodesPage
{
    private const string PreviewMethod = "subscription.preview";
    private const string MigrateMethod = "subscription.migrate";
    private const string SelectMethod = "subscription.select";
    private const string NewKey = "new";
    private static string LegacyKey(string name) => "provider:" + name;
    private sealed record Request(string Key, string Method, object Args);
    private sealed record Candidate(Request Request, JsonObject Preview, long Revision);
    private sealed class Session
    {
        public bool Busy, Loaded, Hide, Admitting, ShowingProgress, Missed;
        public JsonObject? AtAdmission;
        public string Round = "";
        public int Sort;
        public long Version, NextTick, ResultsRevision = -1;
        public JsonObject Status = new();
        public readonly HashSet<string> Probing = new(), Migrated = new();
        public readonly Dictionary<string,long> Attempts = new();
        public readonly Dictionary<string,Candidate> Reviews = new();
        public readonly Dictionary<string,string> Errors = new();
    }
    // Page lifetimes are shorter than downloads, manual probe rounds and outstanding reviews.
    private static readonly ConditionalWeakTable<KatWindow, Session> Sessions = new();
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    private static bool Writable(KatWindow c) => c.Connected && !c.Dirty && !c.Busy && c.Doc.Get("kernel") != null;
    private static void Check(KatWindow c, long? revision = null)
    {
        if (!Writable(c)) throw new InvalidOperationException("请先连接并完成当前保存，或保存 / 取消原文草稿");
        if (revision != null && revision != c.Revision) throw new InvalidOperationException("配置已变化，请重新预览；未接纳任何更改");
    }
    private static async Task Results(KatWindow c, Session s)
    {
        try
        {
            var revision = c.Revision;
            var data = await c.Core("subscription.status") as JsonObject ?? new JsonObject();
            if (revision != c.Revision) return;
            s.ResultsRevision = revision;
            if (!JsonNode.DeepEquals(s.Status, data)) { s.Status = data; s.Version++; }
        }
        catch { /* Older cores may not retain attempts. Use the local finish time then. */ }
        s.Loaded = true;
    }
    private static Request UpdateRequest(JsonObject sub)
    {
        string id = sub.Str("id");
        return new(id, PreviewMethod, new { id, download_mode = sub.Str("download_mode", "auto"), full_only = true });
    }
    private static Request Migration(string name) => new(LegacyKey(name), MigrateMethod, new { name });
    private static async Task Cancel(KatWindow c, JsonObject? p)
    {
        if (p.Str("token") is not { Length: > 0 } token) return;
        try { await c.Core("subscription.cancel", new { token }); }
        catch { /* Best effort after commit, expiration or loss of the host. */ }
    }
    private static async Task Discard(KatWindow c, Session s, string key)
    {
        if (s.Reviews.Remove(key, out var candidate))
        {
            s.Version++;
            await Cancel(c, candidate.Preview);
        }
    }
    private static void ValidatePreview(JsonObject p)
    {
        if (p.Str("kind") == "native") throw new InvalidOperationException("Kat 原生配置请在配置页载入草稿，现有配置未更改");
        if (p.Str("kind") != "full") throw new InvalidOperationException("请提供完整 Clash 订阅配置，不支持仅节点导入");
        if (p.Strings("issues").Any()) throw new InvalidOperationException(string.Join("\n", p.Strings("issues")));
        if (p.Get("issues") is not JsonArray { Count: 0 } || p.Get("needs_confirmation")?.GetValueKind() is not (JsonValueKind.True or JsonValueKind.False) ||
            p.Str("token") == "" || p.Str("text") == "" || p.Str("format") is not ("json" or "yaml" or "yml"))
            throw new InvalidOperationException("没有可接纳的完整候选");
    }

    internal static void ValidateSelection(JsonNode? reply, string id)
    {
        if (reply is not JsonObject p || id == "" || p.Str("id") != id)
            throw new InvalidOperationException("订阅候选与所选订阅不一致");
        ValidatePreview(p);
        if (p.Flag("needs_confirmation")) throw new InvalidOperationException("订阅设置已变化，请重新打开");
    }

    // Keep the staged text byte-for-byte. The core matches document.validate/apply to that text;
    // the opaque token is used only to release a stage, never as authority to edit a later revision.
    private static async Task<bool> Process(KatWindow c, Session s, Request request, bool forceReview = false, Candidate? approved = null, long? expected = null, bool migrateAutomatically = false)
    {
        var key = request.Key;
        try
        {
            Check(c, expected);
            if (approved == null) await Discard(c, s, key);
            else if (!s.Reviews.TryGetValue(key, out var saved) || !ReferenceEquals(saved, approved)) throw new InvalidOperationException("预览已失效，请重新预览");
            else s.Reviews.Remove(key);
            for (int attempt = 0; attempt < 2; attempt++)
            {
                JsonObject? p = approved?.Preview;
                try
                {
                    Check(c, expected);
                    long revision = c.Revision;
                    if (approved != null && approved.Revision != revision)
                    {
                        await Cancel(c, p);
                        p = null; approved = null; forceReview = true;
                        Check(c, revision);
                    }
                    p ??= await c.Core(request.Method, request.Args) as JsonObject ?? throw new InvalidOperationException("订阅预览响应无效");
                    if (revision != c.Revision && attempt == 0 && expected == null)
                    {
                        forceReview |= approved != null;
                        approved = null;
                        continue;
                    }
                    Check(c, revision);
                    if (request.Method == SelectMethod) ValidateSelection(p, key);
                    else
                    {
                        ValidatePreview(p);
                        if (p.Str("id") == "" || request.Method != MigrateMethod && key != NewKey && p.Str("id") != key)
                            throw new InvalidOperationException("订阅候选与所选订阅不一致");
                    }
                    if (approved == null && (forceReview || p.Flag("needs_confirmation") && !(migrateAutomatically && request.Method == MigrateMethod)))
                    {
                        s.Reviews[key] = new(request, p, revision);
                        p = null; // ownership passes to review, including deferred batch and automatic updates
                        s.Errors.Remove(key);
                        return false;
                    }
                    await c.Apply(p.Str("text"), p.Str("format"), revision);
                    s.Errors.Remove(key);
                    if (p.Str("id") is { Length: > 0 } actualId && actualId != key)
                    {
                        s.Errors.Remove(actualId);
                        await Discard(c, s, actualId);
                    }
                    return true;
                }
                catch (KatError e) when (attempt == 0 && request.Method != SelectMethod && e.Code is ("subscription_stale" or "candidate_expired"))
                {
                    forceReview |= approved != null;
                    approved = null;
                }
                finally { await Cancel(c, p); }
            }
            throw new InvalidOperationException("配置再次变化，请重新更新订阅");
        }
        catch (Exception ex)
        {
            var message = ex is KatError err ? Failure(err.Error) : ex.Message;
            s.Errors[key] = message;
            throw new InvalidOperationException(message, ex);
        }
        finally
        {
            if (request.Method != SelectMethod)
            {
                s.Attempts[key] = Now;
                await Results(c, s);
            }
            s.Version++;
        }
    }

    private static long Due(JsonObject sub, Session s)
    {
        var id = sub.Str("id");
        var status = s.Status.Get(id);
        long interval = sub.Int("interval");
        long due = status.Int("next_due", sub.Int("updated") + interval);
        // A review canceled locally or an unavailable status API still needs a
        // retry delay. Do not let a stale attempt block every later subscription.
        if (s.Attempts.TryGetValue(id, out var finished) && (status.Get("next_due") == null ||
            status.Int("finished") < finished && due <= finished)) return finished + Math.Min(interval, 1800);
        return due;
    }

    // Invoked by the shell, on its UI thread. No timers or page-specific background pollers.
    internal static async Task AutoUpdate(KatWindow c)
    {
        var s = Sessions.GetValue(c, _ => new Session());
        if (!Writable(c) || s.Busy || Now < s.NextTick) return;
        s.Busy = true;
        s.NextTick = Now + 30;
        try
        {
            if (!s.Loaded || s.ResultsRevision != c.Revision) await Results(c, s);
            if (!Writable(c)) return;
            var providers = c.Doc.Get("kernel").Rows("providers").Select(p => p.Str("name")).ToHashSet();
            s.Migrated.IntersectWith(providers);
            if (s.Reviews.Count > 0)
            {
                var present = c.Doc.Rows("subscriptions").Select(x => x.Str("id")).ToHashSet();
                present.UnionWith(c.Doc.Get("kernel").Rows("providers").Select(x => LegacyKey(x.Str("name"))));
                foreach (var key in s.Reviews.Keys.Where(k => k != NewKey && !present.Contains(k)).ToArray()) await Discard(c, s, key);
            }
            foreach (var provider in c.Doc.Get("kernel").Rows("providers").ToArray())
            {
                if (!Writable(c)) return;
                var name = provider.Str("name");
                if (name == "" || s.Reviews.ContainsKey(LegacyKey(name)) || !s.Migrated.Add(name)) continue;
                // v0.2.59 migrates valid legacy providers automatically; the full
                // preview reports needs_confirmation even for this conversion.
                try { await Process(c, s, Migration(name), expected: c.Revision, migrateAutomatically: true); }
                catch { /* The legacy card keeps the failure and a manual retry. */ }
            }
            if (!Writable(c)) return;
            foreach (var sub in c.Doc.Rows("subscriptions"))
            {
                var id = sub.Str("id");
                if (id == "" || sub.Str("url") == "" || !sub.Flag("auto_update", true) || s.Reviews.ContainsKey(id)) continue;
                long interval = sub.Int("interval");
                if (interval is < 60 or > 2592000) continue;
                if (Now < Due(sub, s)) continue;
                try { await Process(c, s, UpdateRequest(sub)); }
                catch { /* Surface on the card, never open a modal from a background task. */ }
                break;
            }
        }
        finally { s.Busy = false; }
    }

    private async Task Exclusive(Func<Task> action)
    {
        if (session.Busy) throw new InvalidOperationException("请等待当前订阅操作完成");
        Check(C);
        session.Busy = true;
        try { RenderSubscriptions(); await action(); }
        finally { session.Busy = false; if (Active) RenderSubscriptions(); }
    }

    private async Task Select(string id, object patch, long revision)
    {
        await Process(C, session, new Request(id, SelectMethod, patch), expected: revision);
    }
    private async Task Update(JsonObject sub)
    {
        string key = sub.Str("id");
        if (session.Reviews.ContainsKey(key)) { await Review(key); return; }
        if (sub.Str("url") == "") { await Import(sub); return; }
        if (!await Process(C, session, UpdateRequest(sub))) await Review(key);
        else if (Active) Toast("订阅已更新");
    }
    private async Task UpdateAll()
    {
        int success = 0, failed = 0, pending = 0;
        foreach (string key in Subs.Where(x => x.Str("url") != "").Select(x => x.Str("id")).ToArray())
        {
            if (!Writable(C)) break;
            if (session.Reviews.ContainsKey(key)) { pending++; continue; }
            var sub = Subs.FirstOrDefault(x => x.Str("id") == key);
            if (sub == null || sub.Str("url") == "") continue;
            try
            {
                if (await Process(C, session, UpdateRequest(sub))) success++; else pending++;
            }
            catch { failed++; }
            if (Active) RenderSubscriptions();
        }
        if (Active) Toast($"订阅更新：成功 {success} · 待确认 {pending} · 失败 {failed}");
    }

    private static string Route(string route) => route switch
    {
        "direct" => "直连下载", "kernel_rules" or "kernel" => "经 Kat 内核下载", "windows_static_http" or "system_proxy" => "经第三方系统代理下载",
        "last_success" => "上次成功路线", _ => "尚无成功路线"
    };
    private static string Failure(JsonNode? error)
    {
        static string Detail(JsonNode? d)
        {
            if (d.Int("http_status") is >= 100 and <= 599) return $"服务器返回 HTTP {d.Int("http_status")}";
            return d.Str("category") switch
            {
                "dns_failed" => "DNS 解析失败", "connect_failed" => "网络连接失败", "timeout" => "连接超时", "tls_handshake" => "TLS 握手失败",
                "tls_certificate" => "TLS 证书验证失败", "redirect_refused" => "跳转被拒绝", "invalid_format" => "内容格式不支持",
                "egress_unavailable" => "下载路线不可用", "self_loop" => "系统代理指向 Kat 自身，已跳过", "proxy_unsupported" => "不支持此代理", "canceled" => "已取消", _ => ""
            };
        }
        var d = error.Get("detail");
        var message = Detail(d);
        if (message == "") message = error.Str("reason", error.Str("code")) switch
        {
            "network_dns" => "DNS 解析失败", "network_connect" => "网络连接失败", "tls" => "TLS 验证失败", "http_status" => "HTTP 请求失败",
            "redirect_denied" => "重定向被安全策略拒绝", "format_unsupported" or "subscription_format_unsupported" => "请提供完整 Clash 配置，不支持仅节点导入",
            "ownership_conflict" or "subscription_conflict" => "订阅与本地对象归属、引用或终局冲突", "candidate_expired" or "subscription_stale" => "候选已失效，请重新预览",
            "apply_failed" => "应用失败", "invalid_document" => "配置参数校验未通过", "invalid_kernel" => "内核配置校验未通过", "document_too_large" => "配置内容超过大小限制",
            "canceled" => "更新已取消", "storage" => "本地保存失败", "legacy_migration_options" => "现有请求设置无法安全转换", "legacy_migration_fetch" => "无法读取旧订阅文件",
            "legacy_smart_subscription_unsupported" => "含 Smart 的旧版订阅暂不支持直接升级", "subscription_native_config" => "Kat 原生配置请在配置页载入草稿",
            "subscription_fetch_failed" => "下载失败；请检查网络或更改下载方式", "subscription_resource_failed" => "订阅所需规则集或国家 / ASN 数据库不可用",
            _ => error.Str("message", "完整订阅处理未完成")
        };
        var lines = new List<string> { message };
        static string Safe(JsonNode? n, string key) => n.Str(key) is { Length: > 0 and <= 64 } value && value.All(c => c is '_' or '.' || char.IsAsciiLetterOrDigit(c)) ? value : "";
        var codes = new[] { Safe(error, "code"), Safe(error, "reason"), Safe(error,"section"), Safe(d,"resource"), Safe(d,"stage"), Safe(d,"category") }.Where(v => v != "").ToArray();
        if (codes.Length != 0) lines.Add("订阅安全诊断：" + string.Join(" · ", codes));
        var attempts = d.Rows("attempts").Take(4).ToList();
        if (attempts.Count == 0 && d is JsonObject detail) attempts.Add(detail);
        foreach (var a in attempts)
            if (a.Str("route") != "") lines.Add(Route(a.Str("route")) + " · " + (Detail(a) == "" ? Safe(a, "stage") : Detail(a)));
        return string.Join("\n", lines);
    }
}
