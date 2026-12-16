using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.XamlTypeInfo;

namespace Kat.Native;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(_ =>
        {
            SynchronizationContext.SetSynchronizationContext(
                new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
            new App();
        });
    }
}

internal sealed class App : Application, IXamlMetadataProvider
{
    private KatWindow? window;

    // Without App.xaml there is no generated provider for WinUI's built-in templates.
    private IXamlMetadataProvider? controls;
    private IXamlMetadataProvider Controls => controls ??= new XamlControlsXamlMetaDataProvider();
    IXamlType IXamlMetadataProvider.GetXamlType(Type type) => Controls.GetXamlType(type);
    IXamlType IXamlMetadataProvider.GetXamlType(string name) => Controls.GetXamlType(name);
    XmlnsDefinition[] IXamlMetadataProvider.GetXmlnsDefinitions() => Controls.GetXmlnsDefinitions();

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // For a code-only Application, the desktop core's resource owner is not
        // available in the constructor. Attach controls before creating any window.
        Resources.MergedDictionaries.Add(new XamlControlsResources());
        Resources["ControlCornerRadius"]=new CornerRadius(8);
        Resources["OverlayCornerRadius"]=new CornerRadius(10);
        Resources["ComboBoxDropDownCornerRadius"]=new CornerRadius(10);
        Resources["ContentDialogCornerRadius"]=new CornerRadius(12);
        window = new KatWindow();
        window.Start();
    }
}
