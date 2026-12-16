using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;

namespace Kat.Native;

// The shell updates status every 2s. Streams instead wait 1s (cache 1.5s)
// *after* the last reply. Coalesce shell, tab and manual wakes, never queue ticks.
internal sealed class ConnectionsPoll : IDisposable
{
    readonly KatWindow window;
    readonly KatPage page;
    readonly DispatcherTimer timer = new();
    bool disposed, reading, again;
    int interval;
    internal ConnectionsPoll(KatWindow window, KatPage page)
    {
        this.window = window; this.page = page;
        timer.Tick += Tick;
    }
    internal static bool Visible(KatWindow window) => window.AppWindow.IsVisible &&
        window.AppWindow.Presenter is not OverlappedPresenter { State: OverlappedPresenterState.Minimized };
    bool Active => !disposed && ReferenceEquals(window.Page,page) && Visible(window);
    void Tick(object? sender, object e)
    {
        timer.Stop();
        if (Active) _ = window.Guard(() => page.Refresh(false));
    }
    internal async Task Read(bool force, Func<Task> pull, int milliseconds = 1000)
    {
        if (!Active) return;
        if (reading) { again |= force; return; }
        if (!force && timer.IsEnabled) return;
        timer.Stop(); reading = true; interval = milliseconds;
        try { await pull(); }
        finally
        {
            reading = false;
            if (Active)
            {
                if (again) { again = false; _ = window.Guard(() => page.Refresh(true)); }
                else if (interval > 0) Resume(interval);
            }
        }
    }
    internal void Resume(int ms = 1000)
    {
        if (!Active) return;
        timer.Interval = TimeSpan.FromMilliseconds(ms); timer.Start();
    }
    internal void Stop() { interval = 0; again = false; timer.Stop(); }
    public void Dispose() { disposed = true; Stop(); timer.Tick -= Tick; }
}
