using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Composition.SystemBackdrops;
using Windows.UI.Text;
using Windows.UI.ViewManagement;
using System.Text.Json.Nodes;
using static Kat.Native.StyleKit;
namespace Kat.Native;

internal sealed partial class KatWindow
{
    static readonly (string key,string name,string glyph,string? section)[] Destinations=[
        ("overview","概览","\uE80F","监控"),("connections","连接","\uE968",null),("dns","DNS","\uE774",null),("logs","日志","\uE9D5",null),
        ("policies","策略组","\uE8FD","代理"),("nodes","节点与订阅","\uE839",null),("rules","规则","\uE8F1",null),
        ("config","配置","\uE943","系统"),("settings","设置","\uE713",null)];
    static readonly (string id,string label)[] Modes=[("rule","规则"),("global","全局"),("direct","直连")];
    readonly Dictionary<string,Button> nav=new();
    readonly Dictionary<string,ToggleButton> modeButtons=new();
    TextBlock runtimeLabel=null!,runtimeStats=null!,rateLabel=null!,connectionsBadge=null!,configBadge=null!,settingsBadge=null!;
    ToggleSwitch proxyToggle=null!,tunToggle=null!;
    Button groupButton=null!,powerButton=null!;
    Border? workspace;
    readonly StackPanel notices=Stack(0);
    Button refreshButton=null!;
    TextBlock? globalCaption,proxyState,tunState;
    bool syncing,updateAvailable;
    internal TextBlock Label(string text,double size=14,bool bold=false,bool muted=false)
    {
        var t=new TextBlock{Text=text,FontSize=size,VerticalAlignment=VerticalAlignment.Center,TextTrimming=TextTrimming.CharacterEllipsis,
            FontWeight=new FontWeight{Weight=(ushort)(bold?600:400)}};
        if(!highContrast&&muted)t.Foreground=ColorOf(Dark?0xB0BAD0u:0x49546Du);
        return t;
    }
    void ApplyStyle()
    {
        SetMaterial();
        if(!DraftOpen&&!dialogOpen&&!Busy){BuildMain();BuildSidebar();if(Page!=null)Navigate(current,route);}
        if(!initial)_=Guard(()=>Host("window_action",new{action=Dark?"backdrop-dark":"backdrop-light"}));
    }
    internal FrameworkElement Appearance()
    {
        var theme=new ComboBox{ItemsSource=new[]{"跟随系统","浅色","深色"},SelectedIndex=Math.Clamp(prefs.Theme,0,2)};
        Accessible(theme,"主题");theme.CornerRadius=new CornerRadius(8);
        theme.SelectionChanged+=(_,_)=>{if(theme.SelectedIndex<0||initial||theme.SelectedIndex==prefs.Theme)return;
            if(Busy||DraftOpen||dialogOpen){theme.SelectedIndex=prefs.Theme;Notify("请先完成当前编辑，再切换主题。",true);return;}
            prefs.Theme=theme.SelectedIndex;Persist();root.RequestedTheme=(ElementTheme)prefs.Theme;};
        return theme;
    }
    Button ActionButton(string tip,string glyph,Func<Task> action,bool text=false)
    {
        var icon=new FontIcon{Glyph=glyph,FontSize=16};
        var b=new Button{Content=text?(object)Horizontal(8,icon,Label(tip,13)):icon,Padding=new Thickness(8),MinHeight=32,MinWidth=32,
            VerticalAlignment=VerticalAlignment.Center,CornerRadius=new CornerRadius(8)};
        Accessible(b,tip);ToolTipService.SetToolTip(b,tip);OnClick(b,action);return b;
    }
    void BuildMain()
    {
        if(main!=null){root.Children.Remove(main);main.Children.Clear();}
        main=new Grid {Margin=new Thickness(14,0,22,0)};
        main.RowDefinitions.Add(new(){Height=new GridLength(52)});main.RowDefinitions.Add(new(){Height=GridLength.Auto});main.RowDefinitions.Add(new(){Height=new GridLength(1,GridUnitType.Star)});
        title=Label("",20,true);title.FontWeight=new FontWeight{Weight=700};
        var drag=new Grid{Background=ColorOf(0,0),HorizontalAlignment=HorizontalAlignment.Stretch,VerticalAlignment=VerticalAlignment.Stretch};
        drag.Children.Add(title);
        var refresh=refreshButton=ActionButton("刷新","\uE72C",RefreshNow);
        refresh.Background=ColorOf(0,0);refresh.BorderThickness=new Thickness(0);
        var header=Columns(drag,refresh);
        if(ExtendsContentIntoTitleBar)header.Margin=new Thickness(0,0,Math.Max(126,AppWindow.TitleBar.RightInset*96d/Math.Max(96u,GetDpiForWindow(hwnd))-18),0);
        if(notices.Children.Count==0)
        {
            healthNotice.ActionButton=ActionButton("重新连接","\uE72C",RefreshNow,true);
            updateNotice.ActionButton=ActionButton("查看更新","\uE896",()=>{Go("settings","updates");return Task.CompletedTask;},true);
            transition.ActionButton=ActionButton("重试恢复","\uE72C",RecoverShutdown,true);
            notices.Children.Add(transition);notices.Children.Add(healthNotice);notices.Children.Add(updateNotice);notices.Children.Add(info);
        }
        main.Children.Add(header);Grid.SetRow(notices,1);main.Children.Add(notices);
        Grid.SetRow(scroll,2);main.Children.Add(scroll);Grid.SetColumn(main,1);root.Children.Add(main);
        if(ExtendsContentIntoTitleBar)SetTitleBar(drag);
    }
    void BuildSidebar()
    {
        rail=compact||prefs.Rail;
        if(sidebar!=null)root.Children.Remove(sidebar);
        nav.Clear();modeButtons.Clear();
        var list=Stack(2);
        var logo=new Image{Source=new BitmapImage(new Uri(Path.Combine(AppContext.BaseDirectory,"Kat.png"))),Width=25,Height=25};
        var collapse=ActionButton(rail?"展开侧栏":"收起侧栏","\uE700",()=>{if(!compact&&!Leaving){prefs.Rail=!prefs.Rail;Persist();BuildSidebar();}return Task.CompletedTask;});
        collapse.Background=ColorOf(0,0);collapse.BorderThickness=new Thickness(0);
        if(rail&&!compact){collapse.Content=logo;collapse.Padding=new Thickness(4);}
        FrameworkElement brand=rail?(compact?(FrameworkElement)logo:collapse):Columns(Horizontal(10,logo,Label("Kat",17,true)),collapse);
        var top=new Grid{Height=52,Margin=new Thickness(rail?0:8,0,rail?0:2,4)};top.Children.Add(brand);
        var modes=Horizontal(2);
        foreach(var (id,name) in Modes)
        {
            var toggle=new ToggleButton{Content=rail?name[0].ToString():name,Width=rail?34:58,MinWidth=0,MinHeight=0,Height=rail?29:27,FontSize=13,BorderThickness=new Thickness(0),Padding=new Thickness(2,2,2,3),CornerRadius=new CornerRadius(6)};
            Accessible(toggle,name+"模式");ToolTipService.SetToolTip(toggle,name+"模式");
            toggle.Click+=async (_,_)=>{SyncControls();await Guard(()=>ChangeMode(id));};modeButtons[id]=toggle;modes.Children.Add(toggle);
        }
        if(rail)modes.Orientation=Orientation.Vertical;
        modes.HorizontalAlignment=HorizontalAlignment.Center;
        var segment=new Border{Child=modes,Padding=new Thickness(2),CornerRadius=new CornerRadius(8)};
        if(!highContrast)segment.Background=Dark?ColorOf(0xFFFFFF,18):ColorOf(0x142657,16);
        groupButton=ActionButton("全局策略组","\uE8FD",PickGlobal);
        groupButton.HorizontalAlignment=HorizontalAlignment.Stretch;groupButton.Visibility=Visibility.Collapsed;
        if(!rail){globalCaption=Label("",13);groupButton.HorizontalContentAlignment=HorizontalAlignment.Stretch;groupButton.Content=Columns(globalCaption,new FontIcon{Glyph="\uE70D",FontSize=11});}else globalCaption=null;
        FrameworkElement NetworkControl(string name,bool tunnel)
        {
            var sw=new ToggleSwitch{OnContent="",OffContent="",MinWidth=0,Width=48,MinHeight=0,VerticalAlignment=VerticalAlignment.Center};
            Accessible(sw,name);sw.Toggled+=async (_,_)=>{if(syncing||!sw.IsEnabled||!sw.IsLoaded)return;bool on=sw.IsOn;await Guard(()=>NetworkSet(tunnel,on));SyncControls();};
            if(tunnel)tunToggle=sw;else proxyToggle=sw;
            var slot=new Viewbox{Width=rail?36:38,Height=24,Child=sw,Stretch=Stretch.Uniform};
            var state=Label("",11.5,true,true);if(tunnel)tunState=state;else proxyState=state;
            if(rail){state.HorizontalAlignment=HorizontalAlignment.Center;return Stack(1,state,slot);}
            var row=Columns(Horizontal(7,new FontIcon{Glyph=tunnel?"\uEA18":"\uE774",FontSize=15},Label(name,13.5),state),slot);
            row.Margin=new Thickness(11,0,9,0);return row;
        }
        var controls=Stack(6,segment,groupButton,NetworkControl("系统代理",false),NetworkControl("TUN 模式",true));
        controls.Margin=new Thickness(0,2,0,8);
        foreach(var (key,name,glyph,section) in Destinations)
        {
            if(section!=null&&!rail){var cap=Label(section,11.5,true,true);cap.Margin=new Thickness(11,key=="overview"?2:10,0,3);list.Children.Add(cap);}
            var badge=Label("",11.5,true,true);
            if(key=="connections")connectionsBadge=badge;if(key=="config")configBadge=badge;if(key=="settings")settingsBadge=badge;
            var icon=NavIcon(key,glyph);
            FrameworkElement item=rail?icon:Columns(Horizontal(10,icon,Label(name,14)),badge,1,0,3);
            var btn=new Button{Content=item,MinHeight=0,MinWidth=0,Height=35,CornerRadius=new CornerRadius(8),BorderThickness=new Thickness(0),
                HorizontalAlignment=HorizontalAlignment.Stretch,HorizontalContentAlignment=rail?HorizontalAlignment.Center:HorizontalAlignment.Stretch,Padding=new Thickness(rail?4:11,0,rail?4:11,0)};
            Accessible(btn,name);AutomationProperties.SetAutomationId(btn,"nav-"+key);if(rail)ToolTipService.SetToolTip(btn,name);
            btn.Click+=(_,_)=>Go(key);nav[key]=btn;list.Children.Add(btn);
        }
        runtimeLabel=Label("正在连接…",12.5,true);runtimeStats=Label("",11.5,false,true);rateLabel=Label("",11.5);
        powerButton=ActionButton("内核操作","\uE7E8",PowerMenu);
        powerButton.Background=ColorOf(0,0);powerButton.BorderThickness=new Thickness(0);
        FrameworkElement foot=Footer();
        var body=Stack(0,top,controls,list);
        var grid=new Grid{RowSpacing=6};grid.RowDefinitions.Add(new(){Height=new GridLength(1,GridUnitType.Star)});grid.RowDefinitions.Add(new(){Height=GridLength.Auto});
        var navScroll=new ScrollViewer{Content=body,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};grid.Children.Add(navScroll);Grid.SetRow(foot,1);grid.Children.Add(foot);
        sidebar=new Border{Child=grid,Width=rail?62:206,Padding=new Thickness(12,0,8,12)};
        root.Children.Add(sidebar);AlignHeading();SyncControls();
    }
    string CurrentGroup()
    {
        var groups=Doc.Get("kernel").Rows("groups");
        var name=Doc.Get("client").Str("global_group");return name.Length>0?name:groups.FirstOrDefault().Str("name");
    }
    string ResolvedNode(string group)
    {
        if(!Running)return "";
        var seen=new HashSet<string>();
        while(group.Length>0&&seen.Add(group))
        {
            var hit=Status.Rows("groups").FirstOrDefault(x=>x.Str("name")==group);
            if(hit==null)return group is "direct" or "reject" || Status.Rows("nodes").Any(x=>x.Str("name")==group)?UserNameFor(group):"";
            group=hit.Str("current");
        }
        return "";
    }
    Task PickGlobal()
    {
        var menu=new MenuFlyout();var currentGroup=CurrentGroup();var version=Revision;
        foreach(var g in Doc.Get("kernel").Rows("groups"))
        {
            var name=g.Str("name");var exit=ResolvedNode(name);
            var option=new MenuFlyoutItem{Text=UserNameFor(name)+(exit.Length>0?"   ·   "+exit:"")};
            if(currentGroup==name)option.Icon=new FontIcon{Glyph="\uE73E"};
            option.Click+=async (_,_)=>await Guard(()=>Edit(d=>d["client"]!["global_group"]=name,version));
            menu.Items.Add(option);
        }
        if(menu.Items.Count>0)menu.Items.Add(new MenuFlyoutSeparator());
        var open=new MenuFlyoutItem{Text="打开策略组",Icon=new FontIcon{Glyph="\uE8FD"}};
        open.Click+=(_,_)=>Go("policies",currentGroup);menu.Items.Add(open);menu.ShowAt(groupButton);return Task.CompletedTask;
    }
    async Task PowerMenu()
    {
        var menu=new MenuFlyout();
        void Add(string text,string glyph,Func<Task> handler)
        {
            var item=new MenuFlyoutItem{Text=text,Icon=new FontIcon{Glyph=glyph}};item.Click+=async (_,_)=>await Guard(handler);menu.Items.Add(item);
        }
        bool stop=Running;
        if(!Busy&&!DraftOpen)
        {
            if(Connected)Add(stop?"停止内核":"启动内核","\uE7E8",()=>CoreAction(stop?"core.stop":"core.start"));
            Add("重启内核","\uE72C",()=>CoreAction("core_restart"));
            if(!Portable)Add("重启 Kat","\uE777",Restart);
        }
        Add("退出 Kat","\uE8BB",()=>CloseRequest(true));menu.ShowAt(powerButton);await Task.CompletedTask;
    }
    void SyncControls()
    {
        if(nav.Count==0||closing)return;
        UpdateTrayGate();
        if(!Awake)return;
        syncing=true;
        try{
            bool locked=Leaving||choosingUpdate;
            scroll.IsEnabled=refreshButton.IsEnabled=!locked;
            if(sidebar?.Child is Grid panel)panel.IsHitTestVisible=!locked;
            foreach(var button in nav.Values)button.IsEnabled=!locked;
            powerButton.IsEnabled=!locked;
            transition.Message=quitting?"正在恢复网络设置，完成后将退出 Kat。":appRestarting?"正在恢复网络并重启 Kat…":updateFailure.Length>0?updateFailure:"正在准备更新并保存状态，请勿强制关闭 Kat。";
            transition.IsOpen=Leaving;
            transition.ActionButton.Visibility=updating&&!Portable&&updateFailure.Length>0?Visibility.Visible:Visibility.Collapsed;
            healthNotice.IsOpen=!locked&&!restarting&&Environment.TickCount64>=graceUntil&&(coreFailure.Length>0||networkFailure.Length>0||uncertain);
            healthNotice.Message=uncertain?Diagnostic("CORE_MUTATION_UNCERTAIN"):coreFailure.Length>0?"无法连接 Kat 内核："+coreFailure:"无法读取网络状态："+networkFailure;
            var mode=Status.Str("mode",Doc.Get("client").Str("mode"));
            foreach(var (k,b) in modeButtons){b.IsChecked=mode==k;
                if(!highContrast){var fill=mode==k?ColorOf(Dark?0x2A3149u:0xFFFFFFu):ColorOf(0,0);
                    var ink=ColorOf(mode==k?(Dark?0x93ADFFu:0x2050D0u):(Dark?0xA7B0C7u:0x3A4461u));
                    b.Resources["ToggleButtonBackgroundChecked"]=fill;b.Resources["ToggleButtonForegroundChecked"]=ink;
                    b.Background=fill;b.Foreground=ink;}
                b.IsEnabled=Connected&&!Busy&&!DraftOpen;}
            var group=CurrentGroup();
            groupButton.IsEnabled=Connected&&!Busy&&!DraftOpen;
            groupButton.Visibility=mode=="global"?Visibility.Visible:Visibility.Collapsed;
            if(mode=="global")
            {
                var exit=ResolvedNode(group);var caption=group.Length==0?"选择全局策略组":UserNameFor(group)+(exit.Length>0?" · "+exit:"");
                if(globalCaption!=null)globalCaption.Text=caption;
                ToolTipService.SetToolTip(groupButton,caption);
            }
            void Update(ToggleSwitch sw,bool tun)
            {
                var entry=Network.Get(tun?"tun":"system_proxy");var name=tun?"TUN 模式":"系统代理";
                sw.IsOn=pendingNetwork is { } op&&op.Tunnel==tun?op.On:NetworkOn(tun);
                sw.IsEnabled=!Busy&&!DraftOpen&&CanToggle(tun);
                string detail=NetworkDetail(tun);
                var state=(tun?tunState:proxyState)!;
                bool warn=entry.Str("error").Length>0||tun&&NeedsCleanup;
                bool moving=pendingNetwork?.Tunnel==tun||entry.Str("state") is "starting" or "waiting_network" or "recovering" or "stopping";
                state.Text=(rail?tun?"TUN":"代理":"")+(warn?" !":moving?" …":"");
                if(!highContrast)state.Foreground=ColorOf(warn?(Dark?0xFF9D98u:0xAC2417u):(Dark?0xB0BAD0u:0x49546Du));
                ToolTipService.SetToolTip(state,detail);ToolTipService.SetToolTip(sw,name+" · "+detail);AutomationProperties.SetItemStatus(sw,detail);
            }
            Update(proxyToggle,false);Update(tunToggle,true);
            DrawSpark();
            var rt=Status.Get("runtime");var t=Status.Get("traffic");
            runtimeLabel.Text=restarting?"重启中…":Running?"内核运行中":rt.Str("state") switch{"starting"=>"正在启动","stopped"=>"已停止","error"=>"内核错误",_=>coreFailure.Length>0?"无法连接内核":"正在连接…"};
            runtimeStats.Text=Running?Display.Duration(rt.Num("uptime_ms"))+"    ·    "+Display.Bytes(rt.Num("memory_bytes")):"—    ·    —";
            rateLabel.Text=Running?"↓ "+Display.Rate(t.Num("down_rate"))+"    ↑ "+Display.Rate(t.Num("up_rate")):"↓ —    ↑ —";
            ToolTipService.SetToolTip(powerButton,runtimeLabel.Text+"   "+runtimeStats.Text+"\n"+rateLabel.Text);
            string count=Status.Get("connections").Str("active");
            if(count==""&&Status.Get("connections").Get("items") is JsonArray items)count=items.Count.ToString();
            connectionsBadge.Text=Running?count:"";configBadge.Text=Dirty?"●":"";settingsBadge.Text=updateAvailable?"新版本":"";
            AutomationProperties.SetItemStatus(nav["connections"],connectionsBadge.Text);
            AutomationProperties.SetItemStatus(nav["config"],Dirty?"未保存":"");
            AutomationProperties.SetItemStatus(nav["settings"],settingsBadge.Text);
            foreach(var (key,b) in nav)
            {
                if(highContrast)continue;
                if(key==current)MarkSelection(b);
                else{b.Background=ColorOf(0,0);b.Foreground=ColorOf(Dark?0xA7B0C7u:0x3A4461u);}
            }
        }finally{syncing=false;}
    }
    internal void Go(string page,string? target=null)=>_=Guard(async()=>{
        if(guardNavigation||dialogOpen||Leaving||choosingUpdate||fileDialog||initial)return;
        if(writing){Notify("配置正在保存，请稍候。");return;}
        guardNavigation=true;
        try{
            if(DraftOpen&&!await Ask("放弃未保存的更改？","离开页面将放弃当前草稿。","放弃并离开"))return;
            if(!Leaving&&!choosingUpdate&&!writing)Navigate(page,target);
        }finally{guardNavigation=false;}
    });
    void Navigate(string page,string? target)
    {
        Page?.Leave();Dirty=false;current=page;route=target;viewVersion++;editorEpoch++;
        Page=page switch {"overview"=>new OverviewPage(this),"connections"=>new ConnectionsPage(this),"dns"=>new DnsPage(this),
            "logs"=>new LogsPage(this),"policies"=>new PoliciesPage(this),"nodes"=>new NodesPage(this),"rules"=>new RulesPage(this),
            "config"=>new ConfigPage(this),"settings"=>new SettingsPage(this),_=>throw new InvalidOperationException("未知页面")};
        AlignHeading();title.Text=Destinations.First(x=>x.key==page).name;Title="Kat  ·  "+title.Text+(Portable?"  ·  免安装开发版":"");
        FrameworkElement body;
        try{body=Page.Build(target);}
        catch(Exception e)
        {
            // Never leave the previous document's controls under another title.
            var broken=Page;Page=null;
            try{broken.Leave();}catch{}
            Notify(Explain(e),true);
            body=Stack(12,Label("页面未能载入"),ActionButton("返回概览","\uE80F",()=>{Go("overview");return Task.CompletedTask;},true));
        }
        workspace=new Border{Child=body,Padding=new Thickness(0,0,0,18),HorizontalAlignment=HorizontalAlignment.Stretch,
          MaxWidth=Capped?1120:double.PositiveInfinity};
        if(new UISettings().AnimationsEnabled)workspace.Transitions=new Microsoft.UI.Xaml.Media.Animation.TransitionCollection{new Microsoft.UI.Xaml.Media.Animation.EntranceThemeTransition{FromHorizontalOffset=0,FromVerticalOffset=5}};
        scroll.Content=workspace;scroll.ChangeView(null,0,null,true);SyncControls();_=Guard(()=>RefreshPage(true));
    }
}
