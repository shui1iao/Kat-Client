using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Windowing;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Xaml.Automation;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Windows.Graphics;
using Windows.UI.Text;
using Windows.UI.ViewManagement;
using static Kat.Native.StyleKit;
namespace Kat.Native;

internal sealed partial class KatWindow : Window
{
    internal KatPage? Page {get;private set;}
    internal bool Dark=>root.ActualTheme==ElementTheme.Dark;
    double ClientWidth=>root.ActualWidth>0 ? root.ActualWidth : AppWindow.Size.Width*96d/Math.Max(96u,GetDpiForWindow(hwnd));
    internal double BodyHeight=>Math.Max(240,(root.ActualHeight>0 ? root.ActualHeight : AppWindow.Size.Height*96d/Math.Max(96u,GetDpiForWindow(hwnd)))-70);
    internal double BodyWidth=>Math.Max(320,Math.Min(Capped ? 1120 : 8192,ClientWidth-(rail?62:206)-36));
    bool Capped=>current is "overview" or "policies" or "nodes" or "settings";
    readonly Grid root=new();
    readonly ScrollViewer scroll=new(){HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled,HorizontalScrollMode=ScrollMode.Disabled};
    readonly InfoBar info=new(){IsClosable=true,Margin=new Thickness(0,0,0,12)};
    readonly InfoBar healthNotice=new(){IsClosable=false,Severity=InfoBarSeverity.Warning,Margin=new Thickness(0,0,0,10)};
    readonly InfoBar updateNotice=new(){IsClosable=false,Severity=InfoBarSeverity.Informational,Margin=new Thickness(0,0,0,10)};
    readonly InfoBar transition=new(){IsClosable=false,Severity=InfoBarSeverity.Informational,Margin=new Thickness(0,0,0,10)};
    readonly long graceUntil=Environment.TickCount64+3500;
    bool Awake=>visible&&AppWindow.Presenter is not OverlappedPresenter {State:OverlappedPresenterState.Minimized};
    bool awakeBefore,maximizeOnShow;
    readonly DispatcherTimer timer=new(){Interval=TimeSpan.FromSeconds(2)},noticeTimer=new(){Interval=TimeSpan.FromSeconds(4)},placementTimer=new(){Interval=TimeSpan.FromMilliseconds(480)};
    readonly Wire wire=new();
    readonly Queue<(string Key,JsonNode? Arg)> startupQueue=new();
    readonly string store=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"app.kat.client","winui-preferences.json");
    sealed class Choices
    {
        public bool Rail {get;set;}
        public int Theme {get;set;}
        public int X {get;set;} public int Y {get;set;} public int W {get;set;} public int H {get;set;}
        public bool Maximized {get;set;}
    }
    Choices prefs=new();
    string current="overview";
    string? route;
    bool rail,compact,closing,visible,initial=true,closingRequest,dialogOpen,focused=true,guardNavigation,highContrast;
    int viewVersion;
    Border? sidebar;Grid? main;
    IntPtr hwnd;
    ContentDialog? modal;
    TextBlock title=null!;
    [DllImport("user32.dll")]static extern uint GetDpiForWindow(IntPtr window);
    [DllImport("user32.dll")]static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll",EntryPoint="MessageBoxW",CharSet=CharSet.Unicode)]static extern int Alert(IntPtr hwnd,string text,string caption,uint flags);
    public KatWindow()
    {
        Title="Kat";Content=root;
        if(AppWindowTitleBar.IsCustomizationSupported())
        {
            ExtendsContentIntoTitleBar=true;
            AppWindow.TitleBar.PreferredHeightOption=TitleBarHeightOption.Tall;
            AppWindow.TitleBar.ButtonBackgroundColor=Microsoft.UI.Colors.Transparent;
            AppWindow.TitleBar.ButtonInactiveBackgroundColor=Microsoft.UI.Colors.Transparent;
        }
        hwnd=WinRT.Interop.WindowNative.GetWindowHandle(this);
        try{AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory,"Kat.ico"));}catch{}
        try{if(File.Exists(store))prefs=JsonSerializer.Deserialize<Choices>(File.ReadAllText(store))??new();}catch{}
        root.RequestedTheme=(ElementTheme)Math.Clamp(prefs.Theme,0,2);
        root.ActualThemeChanged+=(_,_)=>{if(!initial&&!closing)ApplyStyle();};
        root.SizeChanged+=(_,e)=>{
            if(initial||closing||e.NewSize.Width<=0)return;
            bool narrow=e.NewSize.Width<900;
            if(narrow!=compact){compact=narrow;BuildSidebar();}
            AlignHeading();
        };
        root.ColumnDefinitions.Add(new(){Width=GridLength.Auto});root.ColumnDefinitions.Add(new(){Width=new GridLength(1,GridUnitType.Star)});
        Activated+=(_,e)=>{if(closing)return;focused=e.WindowActivationState!=WindowActivationState.Deactivated;Tint();if(!initial)UpdateAwake();};
        AppWindow.Closing+=(sender,e)=>{if(!closing){e.Cancel=true;_=Guard(()=>CloseRequest(false));}};
        AppWindow.Changed+=(_,e)=>{
            if(initial||closing||!visible)return;
            if(e.DidPositionChange||e.DidSizeChange||e.DidPresenterChange){placementTimer.Stop();placementTimer.Start();}
            UpdateAwake();
        };
        placementTimer.Tick+=(_,_)=>{placementTimer.Stop();Remember();};
        noticeTimer.Tick+=(_,_)=>{noticeTimer.Stop();info.IsOpen=false;};
        timer.Tick+=async (_,_)=>await Guard(Tick);
        Closed+=(_,_)=>{closing=true;timer.Stop();placementTimer.Stop();noticeTimer.Stop();wire.Dispose();};
        var uiQueue=DispatcherQueue;
        wire.Event+=(key,arg)=>uiQueue.TryEnqueue(()=>{if(!closing){if(initial)startupQueue.Enqueue((key,arg));else _=Guard(()=>HandleEvent(key,arg));}});
        wire.Lost+=()=>uiQueue.TryEnqueue(()=>{if(!closing)End();});
    }
    internal async void Start()
    {
        try
        {
            await wire.Open();
            var result=await Host("native_ready",new{hwnd=hwnd.ToInt64()});
            visible=result.Flag("visible",true);
            try{await ReadDesktop();}catch(Exception e){Notify(e.Message,true);}
            if(closing)return;
            Restore();SetMaterial();BuildMain();BuildSidebar();
            if(visible)Activate();
            initial=false;
            // Register before any slow core work. In particular a startup show,
            // quit or hotkey cannot wait behind a document read or modal dialog.
            _=Guard(SyncTray);
            _=Guard(()=>Host("window_action",new{action=Dark?"backdrop-dark":"backdrop-light"}));
            while(!closing&&startupQueue.TryDequeue(out var early))
            {
                var eventItem=early;_=Guard(()=>HandleEvent(eventItem.Key,eventItem.Arg));
            }
            if(closing)return;
            UpdateAwake(false);
            // This first visibility frame commits WinUI initialization. Host
            // startup/restoration waits for it, including silent login launches.
            await Host("native_visibility",new{visible});
            if(!closing){timer.Start();_=Guard(Tick);}
        }
        catch(Exception ex)
        {
            if(!closing)Alert(hwnd,"Kat 无法启动。\n"+ex.Message,"Kat",0x30);
            End();
        }
    }
    void End()
    {
        if(closing)return;
        closing=true;timer.Stop();Remember();wire.Dispose();
        try{modal?.Hide();Page?.Leave();}catch{}
        Close();
    }
    void Restore()
    {
        try
        {
            double scale=GetDpiForWindow(hwnd)/96.0;
            bool has=Desktop.Get("preferences").Flag("remember_window")&&prefs.W>=600&&prefs.H>=400;
            var area=has ? DisplayArea.GetFromPoint(new PointInt32(prefs.X+prefs.W/2,prefs.Y+prefs.H/2),DisplayAreaFallback.Primary).WorkArea : DisplayArea.GetFromWindowId(AppWindow.Id,DisplayAreaFallback.Primary).WorkArea;
            int w=Math.Min(has?prefs.W:(int)(1160*scale),area.Width),h=Math.Min(has?prefs.H:(int)(844*scale),area.Height);
            int x=has?Math.Clamp(prefs.X,area.X,area.X+area.Width-w):area.X+(area.Width-w)/2;
            int y=has?Math.Clamp(prefs.Y,area.Y,area.Y+area.Height-h):area.Y+(area.Height-h)/2;
            AppWindow.MoveAndResize(new RectInt32(x,y,w,h));compact=w/scale<900;
            if(has&&prefs.Maximized&&AppWindow.Presenter is OverlappedPresenter p)
            {if(visible)p.Maximize();else maximizeOnShow=true;}
        }catch{}
    }
    void Remember()
    {
        if(initial||Desktop.Get("preferences")==null)return;
        if(Desktop.Get("preferences").Flag("remember_window")&&AppWindow.Presenter is OverlappedPresenter p)
        {
            if(p.State==OverlappedPresenterState.Restored && visible)
            {prefs.W=AppWindow.Size.Width;prefs.H=AppWindow.Size.Height;prefs.X=AppWindow.Position.X;prefs.Y=AppWindow.Position.Y;prefs.Maximized=false;}
            else if(p.State==OverlappedPresenterState.Maximized)prefs.Maximized=true;
        }
        else{prefs.W=prefs.H=prefs.X=prefs.Y=0;prefs.Maximized=false;}
        Persist();
    }
    void Persist()
    {
        try{Directory.CreateDirectory(Path.GetDirectoryName(store)!);string tmp=store+"."+Guid.NewGuid().ToString("N");File.WriteAllText(tmp,JsonSerializer.Serialize(prefs));File.Move(tmp,store,true);}
        catch{Notify("无法保存窗口外观偏好。",true);}
    }
    void UpdateAwake(bool refresh=true)
    {
        bool awake=Awake;
        if(timer.Interval.TotalSeconds!=(awake?2:10))timer.Interval=TimeSpan.FromSeconds(awake?2:10);
        if(awake==awakeBefore)return;
        awakeBefore=awake;
        if(!awake){samples.Clear();spark?.Children.Clear();return;}
        if(Page==null)Navigate(current,route);
        SyncControls();
        if(refresh)_=Guard(RefreshNow);
    }
    async Task ShowWindow(bool show,bool fromHost=false)
    {
        if(closing)return;
        bool keepOpen=!show&&(choosingUpdate||Leaving||fileDialog);
        if(keepOpen)show=true;
        bool wasAwake=Awake;
        if(show)
        {
            if(!AppWindow.IsVisible)AppWindow.Show();
            if(AppWindow.Presenter is OverlappedPresenter p)
            {
                if(maximizeOnShow){maximizeOnShow=false;p.Maximize();}
                else if(p.State==OverlappedPresenterState.Minimized)p.Restore();
            }
            Activate();SetForegroundWindow(hwnd);visible=true;
        }
        else {Remember();visible=false;AppWindow.Hide();}
        UpdateAwake(false);
        // The host already records its own show/hide requests. Echoing a stale
        // event can overwrite the next toggle (or lose a second-instance wake).
        if(!fromHost||keepOpen)await Host("native_visibility",new{visible});
        if(show&&!Leaving&&(!wasAwake||!polling))_=Guard(RefreshNow);
    }
    internal async Task CloseRequest(bool quit)
    {
        if(closingRequest||closing||initial)return;
        closingRequest=true;
        try
        {
            bool exit=quit||Desktop.Get("preferences").Str("close_action")=="quit";
            if((dialogOpen||DraftOpen||Busy)&&!Awake)await ShowWindow(true);
            if(dialogOpen||fileDialog||Leaving){Notify("请先完成当前操作。",true);return;}
            if(exit&&Operating){Notify("请等待当前操作结束再退出。",true);return;}
            if(exit&&DraftOpen&&!await Ask("退出 Kat？","配置中有未保存的内容，退出会放弃这些更改。","放弃并退出"))return;
            if(Leaving||exit&&Operating)return;
            Remember();
            if(exit){quitting=true;SyncControls();}
            try{await Host("window_action",new{action=exit?"quit":"close-to-tray"});}
            catch{quitting=false;SyncControls();throw;}
        }
        finally{closingRequest=false;}
    }
    internal void Notify(string message,bool error=false)
    {
        if(closing||string.IsNullOrWhiteSpace(message))return;
        noticeTimer.Stop();info.Severity=error?InfoBarSeverity.Error:InfoBarSeverity.Success;info.Message=message;info.IsOpen=true;
        if(!error)noticeTimer.Start();
    }
    internal async Task Guard(Func<Task> action)
    {
        if(closing)return;
        try{await action();}catch(OperationCanceledException)when(closing){}catch(Exception ex){Notify(Explain(ex),true);}
    }
    static string Explain(Exception e)=>e is KatError k && k.Code.Length>0?$"{k.Message}（{(k.Error.Get("tun")!=null||k.Error.Get("transport")!=null?RecoveryDetail(k.Error):k.Code)}）":e.Message;
    internal void OnClick(Button b,Func<Task> handler)
    {
        bool working=false;
        b.Click+=async (_,_)=>{
            if(working||!b.IsEnabled)return;
            working=true;
            // Never overwrite the page's own IsEnabled (paging edges, save conditions).
            double opacity=b.Opacity;bool hit=b.IsHitTestVisible;
            try{var operation=Guard(handler);if(!operation.IsCompleted){b.IsHitTestVisible=false;b.Opacity=.64;}await operation;}
            finally{working=false;if(!closing){b.IsHitTestVisible=hit;b.Opacity=opacity;}}
        };
    }
    internal Task<bool> Ask(string title,string message,string ok="确认")
    {
        var text=Label(message);text.TextWrapping=TextWrapping.Wrap;text.TextTrimming=TextTrimming.None;
        return ShowDialog(title,text,ok,"取消",null);
    }
    internal async Task<bool> ShowDialog(string caption,FrameworkElement body,string ok,string cancel,Func<Task>? save)
    {
        if(dialogOpen||closing||fileDialog||quitting||appRestarting||handoffAccepted||root.XamlRoot==null)return false;
        var error=Label("",13);error.TextWrapping=TextWrapping.Wrap;error.Visibility=Visibility.Collapsed;
        if(!highContrast)error.Foreground=ColorOf(Dark?0xFF9D98u:0xAC2417u);
        var scroller=new ScrollViewer{Content=body,MaxHeight=Math.Max(165,root.ActualHeight-236),HorizontalScrollMode=ScrollMode.Disabled,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
        var content=Stack(10,scroller,error);content.MinWidth=Math.Min(440,Math.Max(128,root.ActualWidth-128));
        var dialog=new ContentDialog {XamlRoot=root.XamlRoot,RequestedTheme=root.ActualTheme,Title=caption,Content=content,
          PrimaryButtonText=ok,CloseButtonText=cancel,DefaultButton=ContentDialogButton.None};
        dialog.Resources["ContentDialogMaxWidth"]=Math.Min(720d,Math.Max(288d,root.ActualWidth-56));
        if(!highContrast)
        {
            var glass=Glass(false);
            dialog.Resources["ContentDialogBackground"]=glass;
            dialog.Resources["ContentDialogSmokeFill"]=ColorOf(0x050913,Dark?(byte)104:(byte)68);
            dialog.Resources["ContentDialogBorderWidth"]=new Thickness(0);
            dialog.Resources["ContentDialogCornerRadius"]=new CornerRadius(12);
            dialog.Resources["ContentDialogButtonAreaBackground"]=ColorOf(0,0);
            dialog.Background=glass;dialog.CornerRadius=new CornerRadius(12);
        }
        bool saving=false;
        dialog.Closing+=(_,args)=>{if(saving&&!closing)args.Cancel=true;};
        dialog.PrimaryButtonClick+=async (_,args)=>{
            if(save==null)return;
            var wait=args.GetDeferral();saving=true;dialog.IsPrimaryButtonEnabled=false;scroller.IsEnabled=false;
            try{await save();}
            catch(Exception ex){args.Cancel=true;error.Text=Explain(ex);error.Visibility=Visibility.Visible;}
            finally{saving=false;dialog.IsPrimaryButtonEnabled=true;scroller.IsEnabled=true;wait.Complete();}
        };
        editorEpoch++;dialogOpen=true;modal=dialog;UpdateTrayGate();
        try{return await dialog.ShowAsync()==ContentDialogResult.Primary;}
        finally{dialogOpen=false;modal=null;scroller.Content=null;UpdateTrayGate();if(!closing&&deferredRefresh){deferredRefresh=false;_=Guard(RefreshNow);}}
    }
}
