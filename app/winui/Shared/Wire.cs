using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;
namespace Kat.Native;

internal static class Fields
{
    public static JsonNode? Get(this JsonNode? n,string key)=>n is JsonObject o?o[key]:null;
    public static string TextValue(this JsonNode? n,string fallback="")=>n is JsonValue v?v.ToString():fallback;
    public static string Str(this JsonNode? n,string key,string fallback="")=>n.Get(key).TextValue(fallback);
    public static bool Flag(this JsonNode? n,string key,bool fallback=false)=>n.Get(key) is JsonValue v && v.TryGetValue<bool>(out var b)?b:fallback;
    public static double? Num(this JsonNode? n,string key)=>n.Get(key) is JsonValue v && double.TryParse(v.ToJsonString(),System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out var d)&&double.IsFinite(d)?d:null;
    public static long Int(this JsonNode? n,string key,long fallback=0)=>n.Get(key) is JsonValue v&&long.TryParse(v.ToJsonString(),out var i)?i:fallback;
    public static IEnumerable<JsonObject> Rows(this JsonNode? n,string key)=>n.Get(key) is JsonArray a?a.OfType<JsonObject>():Enumerable.Empty<JsonObject>();
    public static IEnumerable<string> Strings(this JsonNode? n,string key)=>n.Get(key) is JsonArray a?a.OfType<JsonValue>().Where(x=>x.GetValueKind()==JsonValueKind.String).Select(x=>x.ToString()):Enumerable.Empty<string>();
}
internal static class Display
{
    public static string Bytes(double? n)
    {
        if(n is not double b || !double.IsFinite(b) || b<0)return "—";
        string[] units=["B","KB","MB","GB","TB","PB"]; int k=0;
        while(b>=1024 && k<units.Length-1){k++;b/=1024;}
        return b.ToString(k==0 || b>=100 ? "0" : b>=10 ? "0.#" : "0.##")+" "+units[k];
    }
    public static string Rate(double? n)=>Bytes(n) is string s && s!="—" ? s+"/s":"—";
    public static string Duration(double? ms)=>ms is double m && m>=0 && double.IsFinite(m) ? $"{Math.Floor(m/3600000):0}:{(int)(m/60000%60):00}:{(int)(m/1000%60):00}":"—";
    public static string Label(string name)=>name switch {"direct"=>"直连","reject"=>"拒绝",_=>name};
}
internal sealed class KatError(JsonObject error):Exception(error.Str("message",error.Str("code","操作未完成")))
{
    public string Code=>Error.Str("code");
    public JsonObject Error {get;}=error;
}
internal sealed class Wire:IDisposable
{
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle,out uint pid);
    readonly ConcurrentDictionary<long,TaskCompletionSource<JsonNode?>> replies=new();
    // Leave room for the 3 s tray delivery ACK, visibility, cancellation and handoff
    // even when page reads are queued. The host has 16 normal slots.
    readonly SemaphoreSlim write=new(1,1), slots=new(12,12), control=new(4,4);
    readonly CancellationTokenSource ending=new();
    internal event Action<string,JsonNode?>? Event;
    internal event Action? Lost;
    NamedPipeClientStream? pipe;
    long last;
    const int MaxFrame=32*1024*1024;
    static IOException Closed()=>new("与 Kat 宿主的连接已断开，请从 Kat.exe 重新启动。");
    internal async Task Open()
    {
        var a=Environment.GetCommandLineArgs();
        if(a.Length!=5||a[1]!="--pipe"||a[3]!="--host"||!uint.TryParse(a[4],out uint pid)||pid==0||a[2].Length!=36||!a[2].StartsWith("Kat-",StringComparison.Ordinal)||a[2][4..].Any(c=>!char.IsAsciiHexDigitLower(c)))
            throw new IOException("请从根目录的 Kat.exe 启动客户端。");
        var stream=new NamedPipeClientStream(".",a[2],PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification);
        try
        {
            await stream.ConnectAsync(15000,ending.Token);
            if(!GetNamedPipeServerProcessId(stream.SafePipeHandle,out uint server)||server!=pid)throw new IOException("无法核对 Kat 宿主进程。");
            pipe=stream;
            _=Task.Run(()=>Read(stream));
        }
        catch {stream.Dispose();throw;}
    }
    async Task Read(NamedPipeClientStream stream)
    {
        try
        {
            byte[] buf=new byte[65536]; using var pending=new MemoryStream();
            while(!ending.IsCancellationRequested)
            {
                int n=await stream.ReadAsync(buf.AsMemory(),ending.Token);
                if(n==0)break;
                for(int start=0;start<n;)
                {
                    int end=Array.IndexOf(buf,(byte)10,start,n-start);
                    int take=(end<0?n:end)-start;
                    if(pending.Length+take>MaxFrame)throw Closed();
                    pending.Write(buf,start,take);
                    if(end<0)break;
                    var frame=JsonNode.Parse(pending.GetBuffer().AsSpan(0,(int)pending.Length),documentOptions:new(){MaxDepth=80}) as JsonObject ?? throw Closed();
                    pending.SetLength(0);start=end+1;
                    // Do not pin the largest import/export buffer for the entire tray lifetime.
                    if(pending.Capacity>1024*1024)pending.Capacity=buf.Length;
                    if(frame["event"] is JsonValue ev){Event?.Invoke(ev.GetValue<string>(),frame["payload"]);continue;}
                    if(!replies.TryRemove(frame.Int("id"),out var t))continue;
                    if(frame.Flag("ok"))t.TrySetResult(frame["data"]);
                    else t.TrySetException(new KatError(frame["error"] as JsonObject ?? new()));
                }
            }
        }
        catch(Exception) { /* fail all waiters, never log private payloads */ }
        finally {bool notify=!ending.IsCancellationRequested; Dispose(); if(notify)Lost?.Invoke();}
    }
    internal async Task<JsonNode?> Call(string command,object? args)
    {
        var p=pipe??throw Closed();
        long id=Interlocked.Increment(ref last);
        var permit=command is "tray_sync" or "native_visibility" or "window_action" or "update_cancel" or "update_handoff_reply" ? control : slots;
        await permit.WaitAsync(ending.Token).ConfigureAwait(false);
        try
        {
            var bytes=JsonSerializer.SerializeToUtf8Bytes(new{id,command,args=args??new{}},JsonOpts);
            if(bytes.Length>=MaxFrame)throw new InvalidOperationException("请求过大，未发送。");
            var result=new TaskCompletionSource<JsonNode?>(TaskCreationOptions.RunContinuationsAsynchronously);
            replies[id]=result;
            await write.WaitAsync(ending.Token).ConfigureAwait(false);
            try
            {
                using var cancel=CancellationTokenSource.CreateLinkedTokenSource(ending.Token);
                cancel.CancelAfter(TimeSpan.FromSeconds(25));
                await p.WriteAsync(bytes.AsMemory(),cancel.Token).ConfigureAwait(false);
                await p.WriteAsync(new byte[]{10}.AsMemory(),cancel.Token).ConfigureAwait(false);
            }
            catch { p.Dispose(); throw Closed(); }
            finally{write.Release();}
            try{return await result.Task.WaitAsync(TimeSpan.FromSeconds(360),ending.Token).ConfigureAwait(false);}
            catch(TimeoutException){throw new KatError(new(){{"code","CORE_MUTATION_UNCERTAIN"},{"message","宿主未在时限内确认操作。请先核对当前状态，不会自动重试。"}});}
        }
        finally {replies.TryRemove(id,out _);permit.Release();}
    }
    static readonly JsonSerializerOptions JsonOpts=new(){Encoder=System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,MaxDepth=80};
    public void Dispose()
    {
        if(!ending.IsCancellationRequested)ending.Cancel();
        Interlocked.Exchange(ref pipe,null)?.Dispose();
        foreach(var t in replies.Values)t.TrySetException(Closed());
    }
}
