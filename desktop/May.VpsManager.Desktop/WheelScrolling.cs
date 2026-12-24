using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.UI.ViewManagement;

namespace May.VpsManager.Desktop;

// Keep the low-latency viewport and advance a single motion on render frames.
// Never queue native animated ScrollTo requests behind earlier wheel input.
internal sealed class WheelScrolling
{
    private const uint GetWheelScrollLines = 0x0068;
    private const double LineHeight = 40;
    private readonly ScrollViewer view;
    private readonly UISettings system = new();
    private double? pending;
    private double origin, target, duration;
    private const double LeadMilliseconds = 4;
    private long previousFrame;
    private double elapsed;
    private bool moving;
    private bool firstFrame;

    [DllImport("user32.dll")]
    private static extern bool SystemParametersInfoW(uint action, uint parameter, out uint value, uint flags);

    internal WheelScrolling(ScrollViewer view)
    {
        this.view = view;
        ((UIElement)view.Content).PointerWheelChanged += Wheel;
        view.ViewChanged += (_, _) => pending = null;
        view.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, _) => Reset()), true);
        view.PreviewKeyDown += (_, _) => Reset();
        view.Unloaded += (_, _) => Reset();
    }

    private void Wheel(object sender, PointerRoutedEventArgs args)
    {
        if (args.KeyModifiers != 0 || args.Pointer.PointerDeviceType != PointerDeviceType.Mouse) return;
        var point = args.GetCurrentPoint(view).Properties;
        if (point.IsHorizontalMouseWheel || point.MouseWheelDelta == 0) return;
        if (!SystemParametersInfoW(GetWheelScrollLines, 0, out var lines, 0)) lines = 3;
        args.Handled = Move(point.MouseWheelDelta, lines, system.AnimationsEnabled);
    }

    internal bool Move(int delta, uint lines, bool animations)
    {
        if (delta == 0 || view.ScrollableHeight <= 0 || view.ViewportHeight <= 0) return false;
        if (lines == 0) { Reset(); return true; }

        var visible = view.VerticalOffset;
        var step = Math.Min(view.ViewportHeight, lines * LineHeight);
        var animate = animations && delta % 120 == 0;
        // Opposite inputs before the first layout cancel. Once motion is visible,
        // a reversal must start at the actual position, not at the old target.
        var queued = moving && firstFrame && pending.HasValue && visible == origin;
        var reverse = moving && !queued && Math.Sign(target - visible) == Math.Sign(delta);
        var from = !moving ? pending ?? visible : reverse || !animate ? visible : target;
        var next = Math.Clamp(from - delta / 120d * step, 0, view.ScrollableHeight);
        if (animate && moving && next == target) return true;

        // Precision wheels already supply small movements. Honor the Windows
        // animation preference and retain sub-notch deltas within the same frame.
        if (!animate || next == visible)
        {
            Reset();
            SetOffset(next);
            return true;
        }

        origin = visible;
        target = next;
        duration = reverse ? 68 : 94;
        previousFrame = Stopwatch.GetTimestamp();
        elapsed = LeadMilliseconds;
        firstFrame = true;
        if (!moving)
        {
            moving = true;
            CompositionTarget.Rendering += Render;
        }
        // Deliver a small first step immediately, even before the first render callback.
        SetOffset(origin + (target - origin) * Ease(elapsed / duration));
        return true;
    }

    private void Render(object? sender, object args)
    {
        var now = Stopwatch.GetTimestamp();
        var interval = Stopwatch.GetElapsedTime(previousFrame, now).TotalMilliseconds;
        previousFrame = now;
        // A long first layout must not consume most of the easing curve in
        // one jump. Once motion is established, advance at normal wall time.
        elapsed += elapsed < 24 ? Math.Min(interval, 16) : interval;
        firstFrame = false;
        var t = Math.Min(1, elapsed / duration);
        SetOffset(origin + (target - origin) * Ease(t));
        if (t >= 1) Stop();
    }

    private void SetOffset(double value)
    {
        pending = Math.Clamp(value, 0, view.ScrollableHeight);
        view.ChangeView(null, pending.Value, null, disableAnimation: true);
    }

    // Same cubic Bezier as 1.0.4. Solve x(u) for elapsed time, then evaluate y(u).
    private static double Ease(double time)
    {
        if (time >= 1) return 1;
        static double Cubic(double u, double a, double b) =>
            u * (3 * (1 - u) * ((1 - u) * a + u * b) + u * u);
        double lo = 0, hi = 1;
        for (var i = 0; i < 14; ++i)
        {
            var mid = (lo + hi) / 2;
            if (Cubic(mid, .18, .42) < time) lo = mid; else hi = mid;
        }
        return Cubic((lo + hi) / 2, .60, 1);
    }

    private void Stop()
    {
        if (!moving) return;
        CompositionTarget.Rendering -= Render;
        moving = false;
    }

    internal void Reset()
    {
        Stop();
        pending = null;
    }
}
