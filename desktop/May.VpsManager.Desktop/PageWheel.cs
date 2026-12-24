using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.UI.ViewManagement;

namespace May.VpsManager.Desktop;

// Handle discrete wheel notches on the page before ScrollViewer starts its own inertia.
// Leave precision gestures, keyboard input and nested controls on their native paths.
internal sealed class PageWheel
{
    private const uint GetWheelScrollLines = 0x0068;

    [DllImport("user32.dll")]
    private static extern bool SystemParametersInfoW(uint action, uint parameter, out uint value, uint flags);

    private readonly ScrollViewer view;
    private readonly UISettings preferences = new();
    private long started;
    private double origin, target;
    private bool moving;

    public PageWheel(ScrollViewer view)
    {
        this.view = view;
        ((UIElement)view.Content).PointerWheelChanged += Wheel;
        view.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, _) => Stop()), true);
        view.PreviewKeyDown += (_, _) => Stop();
        view.Unloaded += (_, _) => Stop();
    }

    private void Wheel(object sender, PointerRoutedEventArgs args)
    {
        var point = args.GetCurrentPoint(view);
        var delta = point.Properties.MouseWheelDelta;
        if (args.KeyModifiers != 0 || args.Pointer.PointerDeviceType != PointerDeviceType.Mouse ||
            point.Properties.IsHorizontalMouseWheel || delta == 0 || delta % 120 != 0 ||
            !SystemParametersInfoW(GetWheelScrollLines, 0, out var lines, 0))
        {
            Stop();
            return;
        }
        args.Handled = Scroll(delta / 120, lines, preferences.AnimationsEnabled);
    }

    internal bool Scroll(int notches, uint lines, bool animate)
    {
        if (lines == 0) { Stop(); return true; }
        var height = view.ViewportHeight;
        var step = Math.Min(height, lines * 24d);
        if (step <= 0 || view.ScrollableHeight <= 0) { Stop(); return false; }

        var current = view.VerticalOffset;
        // Reversing must cancel the remaining distance. Never queue separate animations.
        var from = moving && Math.Sign(target - current) == -Math.Sign(notches) ? target : current;
        target = Math.Clamp(from - notches * step, 0, view.ScrollableHeight);
        if (target == current) { Stop(); return false; }
        if (!animate)
        {
            Stop();
            return view.ChangeView(null, target, null, true);
        }

        origin = current + (target - current) * .18;
        started = Stopwatch.GetTimestamp();
        if (!moving) { moving = true; CompositionTarget.Rendering += Render; }
        view.ChangeView(null, origin, null, true);
        return true;
    }

    private void Render(object? sender, object args)
    {
        var t = Math.Min(1, Stopwatch.GetElapsedTime(started).TotalMilliseconds / 80);
        var remaining = 1 - t;
        var offset = target + (origin - target) * remaining * remaining;
        view.ChangeView(null, Math.Min(offset, view.ScrollableHeight), null, true);
        if (t >= 1) Stop();
    }

    public void Stop()
    {
        if (!moving) return;
        moving = false;
        CompositionTarget.Rendering -= Render;
    }
}
