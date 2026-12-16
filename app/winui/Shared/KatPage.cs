using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI;
using Windows.UI.Text;
namespace Kat.Native;

internal static class StyleKit
{
    internal static SolidColorBrush ColorOf(uint rgb,byte a=255)=>new(Color.FromArgb(a,(byte)(rgb>>16),(byte)(rgb>>8),(byte)rgb));
    internal static Grid Columns(FrameworkElement left,FrameworkElement right,double a=1,double b=0,double gap=10)
    {
        var grid=new Grid {ColumnSpacing=gap};
        grid.ColumnDefinitions.Add(new(){Width=a==0 ? GridLength.Auto:new(a,GridUnitType.Star)});
        grid.ColumnDefinitions.Add(new(){Width=b==0 ? GridLength.Auto:new(b,GridUnitType.Star)});
        grid.Children.Add(left);Grid.SetColumn(right,1);grid.Children.Add(right);return grid;
    }
    internal static StackPanel Stack(double gap,params UIElement[] items)
    {
        var box=new StackPanel{Spacing=gap};foreach(var view in items)box.Children.Add(view);return box;
    }
    internal static StackPanel Horizontal(double gap,params UIElement[] items)
    {
        var box=Stack(gap,items);box.Orientation=Orientation.Horizontal;return box;
    }
    internal static void Accessible(DependencyObject element,string label)
    {
        if(!string.IsNullOrWhiteSpace(label))AutomationProperties.SetName(element,label);
    }
    internal static void Accent(Button button)
    {
        if(Application.Current.Resources.TryGetValue("AccentButtonStyle",out var style) && style is Style s)button.Style=s;
    }
}
internal abstract class KatPage(KatWindow c)
{
    protected KatWindow C {get;}=c;
    protected bool Active=>ReferenceEquals(this,C.Page);
    protected bool Dark=>C.Dark;
    protected double Width=>C.BodyWidth;
    protected double Gap=>13;
    public abstract FrameworkElement Build(string? target);
    public virtual Task Refresh(bool force)=>Task.CompletedTask;
    public virtual void Leave(){}
    protected TextBlock Txt(string text,double size=14,bool bold=false,bool muted=false)=>C.Label(text,size,bold,muted);
    protected TextBlock Note(string text)
    {
        var note=Txt(text,13,false,true);note.TextWrapping=TextWrapping.Wrap;note.TextTrimming=TextTrimming.None;return note;
    }
    protected StackPanel Col(double gap,params UIElement[] children)=>StyleKit.Stack(gap,children);
    protected StackPanel Row(double gap,params UIElement[] children)=>StyleKit.Horizontal(gap,children);
    protected Grid Pair(FrameworkElement left,FrameworkElement right,double a=1,double b=0,double gap=10)=>StyleKit.Columns(left,right,a,b,gap);
    protected FrameworkElement Split(FrameworkElement left,FrameworkElement right,double a=1,double b=1,double min=720)
    {
        var grid=Pair(left,right,a,b,Gap);grid.RowSpacing=Gap;
        grid.RowDefinitions.Add(new(){Height=GridLength.Auto});grid.RowDefinitions.Add(new(){Height=GridLength.Auto});
        bool? compact=null;
        void Fit(double w)
        {
            if(compact==(w<min))return;compact=w<min;
            grid.ColumnDefinitions[0].Width=compact!=true&&a==0 ? GridLength.Auto : new(compact==true?1:a,GridUnitType.Star);
            grid.ColumnDefinitions[1].Width=compact==true?new GridLength(0):b==0?GridLength.Auto:new GridLength(b,GridUnitType.Star);
            grid.ColumnSpacing=compact==true?0:Gap;grid.RowSpacing=compact==true?Gap:0;
            Grid.SetColumn(right,compact==true?0:1);Grid.SetRow(right,compact==true?1:0);
        }
        Fit(Width);grid.SizeChanged+=(_,e)=>Fit(e.NewSize.Width);return grid;
    }
    protected Border Card(UIElement body,double pad=16)=>C.Surface(body,pad);
    protected FrameworkElement Section(string title,UIElement body,FrameworkElement? action=null)
    {
        var heading=Txt(title,15,true);
        FrameworkElement header=action==null?heading:Pair(heading,action);
        return Card(Col(13,header,body),16);
    }
    protected FrameworkElement Setting(string title,string hint,FrameworkElement control)
    {
        var label=Txt(title,14,true);label.TextWrapping=TextWrapping.Wrap;
        var names=Col(3,label);if(!string.IsNullOrEmpty(hint))names.Children.Add(Note(hint));
        if(string.IsNullOrEmpty(AutomationProperties.GetName(control)))StyleKit.Accessible(control,title);
        control.VerticalAlignment=VerticalAlignment.Center;
        FrameworkElement inner=Width<520?Col(8,names,control):Pair(names,control,1,0,18);
        inner.Margin=new Thickness(0,7,0,7);return inner;
    }
    protected Button Btn(string label,Func<Task> action,bool primary=false,string? glyph=null)
    {
        var b=new Button {Content=glyph==null?(object)label:Row(7,Icon(glyph,15),Txt(label)),VerticalAlignment=VerticalAlignment.Center,
            MinHeight=32,FontSize=13.5,Padding=new Thickness(12,5,12,6),CornerRadius=new CornerRadius(8)};
        if(primary)StyleKit.Accent(b);
        StyleKit.Accessible(b,label);C.OnClick(b,action);return b;
    }
    protected Button IconBtn(string glyph,string tip,Func<Task> action)
    {
        var b=Btn(tip,action);b.Content=Icon(glyph);b.MinWidth=32;b.Padding=new Thickness(7);ToolTipService.SetToolTip(b,tip);return b;
    }
    protected FontIcon Icon(string glyph,double size=16)=>new(){Glyph=glyph,FontSize=size};
    protected TextBox Input(string placeholder,string value="",bool multi=false)
    {
        var b=new TextBox {PlaceholderText=placeholder,AcceptsReturn=multi,TextWrapping=multi?TextWrapping.Wrap:TextWrapping.NoWrap,
            CornerRadius=new CornerRadius(8),MinHeight=multi?96:34,Text=value??"",HorizontalAlignment=HorizontalAlignment.Stretch,IsSpellCheckEnabled=false,IsTextPredictionEnabled=false};
        StyleKit.Accessible(b,placeholder);return b;
    }
    protected ComboBox Pick(string label,IEnumerable<string> choices,int index,Action<int>? changed=null)
    {
        var values=choices.ToArray();var box=new ComboBox {ItemsSource=values,SelectedIndex=index>=0&&index<values.Length?index:-1,
          CornerRadius=new CornerRadius(8),PlaceholderText=label,MinWidth=92,MaxWidth=460,HorizontalAlignment=HorizontalAlignment.Stretch,VerticalAlignment=VerticalAlignment.Center};
        StyleKit.Accessible(box,label);
        if(changed!=null)box.SelectionChanged+=(_,_)=>{if(box.SelectedIndex>=0)try{changed(box.SelectedIndex);}catch(Exception e){C.Notify(e.Message,true);}};
        return box;
    }
    protected ToggleSwitch Switch(string label,bool on,Func<bool,Task> change)=>Switch(label,on,change,null);
    protected ToggleSwitch Switch(string label,bool on,Func<bool,Task> change,Action? reconcile)
    {
        var sw=new ToggleSwitch {IsOn=on,MinWidth=0,OnContent="",OffContent="",VerticalAlignment=VerticalAlignment.Center};
        StyleKit.Accessible(sw,label);bool changing=false;
        sw.Toggled+=async (_,_)=>{
            if(changing||!sw.IsLoaded||!sw.IsEnabled)return;
            bool v=sw.IsOn;changing=true;sw.IsEnabled=false;
            try{await change(v);}catch(Exception e){if(reconcile==null)sw.IsOn=!v;C.Notify(e.Message,true);}
            finally
            {
                // A failed preference write may still have committed. Preserve
                // the host readback and any lock changed while awaiting it.
                if(reconcile==null)sw.IsEnabled=true;
                else if(Active)reconcile();
                changing=false;
            }
        };return sw;
    }
    protected Task<bool> Dialog(string title,FrameworkElement body,string ok="确定",string cancel="取消",Func<Task>? save=null)=>C.ShowDialog(title,body,ok,cancel,save);
    protected Task<bool> Confirm(string title,string message,string ok="确认")=>C.Ask(title,message,ok);
    protected Task Run(Func<Task> action)=>C.Guard(action);
    protected void Toast(string message)=>C.Notify(message);
    protected void Copy(string text)
    {
        try{var data=new DataPackage();data.SetText(text);Clipboard.SetContent(data);Toast("已复制");}catch{C.Notify("剪贴板正忙，请稍后再试。",true);}
    }
}
