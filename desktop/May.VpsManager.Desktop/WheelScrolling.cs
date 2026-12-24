using System.Runtime.InteropServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;

namespace May.VpsManager.Desktop;

// Apply wheel deltas directly. ChangeView updates VerticalOffset at layout time,
// so several events in the same frame must share the last requested offset.
internal sealed class WheelScrolling
{
    private const uint GetWheelScrollLines = 0x0068;
    private const double LineHeight = 36;
    private readonly ScrollViewer view;
    private double? pending;

    [DllImport("user32.dll")]
    private static extern bool SystemParametersInfoW(uint action, uint parameter, out uint value, uint flags);

    internal WheelScrolling(ScrollViewer view)
    {
        this.view = view;
        ((UIElement)view.Content).PointerWheelChanged += Wheel;
        view.ViewChanged += (_, _) => pending = null;
        view.Unloaded += (_, _) => pending = null;
    }

    private void Wheel(object sender, PointerRoutedEventArgs args)
    {
        if (args.KeyModifiers != 0 || args.Pointer.PointerDeviceType != PointerDeviceType.Mouse) return;
        var point = args.GetCurrentPoint(view).Properties;
        if (point.IsHorizontalMouseWheel || point.MouseWheelDelta == 0) return;
        if (!SystemParametersInfoW(GetWheelScrollLines, 0, out var lines, 0)) lines = 3;
        args.Handled = Move(point.MouseWheelDelta, lines);
    }

    internal bool Move(int delta, uint lines)
    {
        if (delta == 0 || view.ScrollableHeight <= 0 || view.ViewportHeight <= 0) return false;
        if (lines == 0) return true;
        var step = Math.Min(view.ViewportHeight, lines * LineHeight);
        var offset = pending ?? view.VerticalOffset;
        var next = Math.Clamp(offset - delta / 120d * step, 0, view.ScrollableHeight);
        if (next != offset)
        {
            pending = next;
            view.ChangeView(null, next, null, disableAnimation: true);
        }
        return true;
    }

    internal void Reset() => pending = null;
}
