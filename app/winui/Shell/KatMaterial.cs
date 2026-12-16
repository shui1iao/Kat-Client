using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Composition.SystemBackdrops;
using Windows.UI.ViewManagement;
using static Kat.Native.StyleKit;
namespace Kat.Native;
internal sealed partial class KatWindow
{
    bool material;
    SolidColorBrush cardFill=new();
    internal Border Surface(UIElement body,double pad)
    {
        var card=new Border{Child=body,Padding=new Thickness(pad),CornerRadius=new CornerRadius(12)};
        if(highContrast)return card;
        card.Background=cardFill;
        return card;
    }
    Brush Glass(bool menu)
    {
        var fallback=ColorOf(Dark?0x141B2Cu:0xFFFFFFu).Color;
        if(!material || !new UISettings().AdvancedEffectsEnabled)return new SolidColorBrush(fallback);
        return new AcrylicBrush {TintColor=fallback,TintOpacity=menu?(Dark?.90:.80):(Dark?.78:.72),FallbackColor=fallback};
    }
    void Tint()
    {
        if(highContrast){root.Background=new SolidColorBrush(new UISettings().GetColorValue(UIColorType.Background));return;}
        byte alpha=!material?(byte)255:!focused?(byte)235:Dark?(byte)199:(byte)204;
        root.Background=ColorOf(Dark?0x0C0F18u:0xECEFF6u,alpha);
        cardFill.Color=ColorOf(Dark?0x151A27u:0xFFFFFFu,!focused?(byte)219:Dark?(byte)199:(byte)184).Color;
    }
    void SetMaterial()
    {
        highContrast=new AccessibilitySettings().HighContrast;
        material=false;
        try{
            if(!highContrast&&DesktopAcrylicController.IsSupported()&&new UISettings().AdvancedEffectsEnabled){if(SystemBackdrop is not DesktopAcrylicBackdrop)SystemBackdrop=new DesktopAcrylicBackdrop();material=true;}
            else SystemBackdrop=null;
        }catch{material=false;}
        Tint();
        if(ExtendsContentIntoTitleBar)AppWindow.TitleBar.ButtonForegroundColor=highContrast?null:ColorOf(Dark?0xEEF1FAu:0x0D1326u).Color;
        string[] popKeys=["ComboBoxDropDownBackground","MenuFlyoutPresenterBackground","FlyoutPresenterBackground"];
        foreach(var k in popKeys){if(highContrast)root.Resources.Remove(k);else root.Resources[k]=Glass(true);}
    }
    internal void MarkSelection(Control b)
    {
        if(highContrast)return;
        b.Background=Dark?ColorOf(0x4F7CFF,66):ColorOf(0x2D62F0,41);
        b.Foreground=ColorOf(Dark?0x93ADFFu:0x2050D0u);
        b.BorderThickness=new Thickness(0);
    }
    void AlignHeading()
    {
        if(title==null)return;
        double left=Capped?Math.Max(0,(ClientWidth-(rail?62:206)-36-1120)/2):0;
        title.Margin=new Thickness(left,0,0,0);
    }
}
