using System.Numerics;
using System.Runtime.InteropServices;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.UI.ViewManagement;

namespace May.VpsManager.Desktop;

// Keep the native ScrollPresenter in charge of offsets, clipping and hit testing.
// A wheel notch only supplies a new destination; the compositor interpolates it.
internal sealed class WheelScrolling
{
    private const uint GetWheelScrollLines = 0x0068;
    [DllImport("user32.dll")]
    private static extern bool SystemParametersInfoW(uint action, uint parameter, out uint value, uint flags);

    private readonly ScrollView view;
    private readonly UISettings system = new();
    private int duration;
    private double lineHeight;
    private int operation = -1;
    private double target;
    private int direction;

    internal WheelScrolling(ScrollView view)
    {
        this.view = view;
        // Catch wheel input inside the content before ScrollPresenter and also
        // over the surrounding margin. A handled event does not bubble twice.
        ((UIElement)view.Content).PointerWheelChanged += Wheel;
        view.PointerWheelChanged += Wheel;
        view.ScrollAnimationStarting += Animate;
        view.ScrollCompleted += (_, args) =>
        {
            if (args.CorrelationId == operation) operation = -1;
        };
        view.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, _) => Stop()), true);
        view.PreviewKeyDown += (_, _) => Stop();
        view.Unloaded += (_, _) => operation = -1;
    }

    internal void Configure(string mode, string distance)
    {
        Stop();
        duration = mode switch { "Direct" => 0, "Quick" => 62, _ => 100 };
        lineHeight = distance switch { "Short" => 28, "Long" => 54, _ => 40 };
        view.IgnoredInputKinds = mode == "System" ? ScrollingInputKinds.None : ScrollingInputKinds.MouseWheel;
    }

    private void Wheel(object sender, PointerRoutedEventArgs args)
    {
        if (view.IgnoredInputKinds == ScrollingInputKinds.None || args.KeyModifiers != 0 ||
            args.Pointer.PointerDeviceType != PointerDeviceType.Mouse) return;
        var point = args.GetCurrentPoint(view).Properties;
        if (point.IsHorizontalMouseWheel || point.MouseWheelDelta == 0) return;
        if (!SystemParametersInfoW(GetWheelScrollLines, 0, out var lines, 0)) lines = 3;
        args.Handled = Move(point.MouseWheelDelta, lines, system.AnimationsEnabled);
    }

    internal bool Move(int delta, uint lines, bool animations)
    {
        if (delta == 0 || view.ScrollableHeight <= 0 || view.ViewportHeight <= 0) return false;
        if (lines == 0) { Stop(); return true; }

        var sign = -Math.Sign(delta);
        var current = view.VerticalOffset;
        // Accumulate only in the same direction. Reverse from the visible position,
        // even when the previous operation has not delivered its first frame yet.
        var start = operation >= 0 && sign == direction ? target : current;
        var step = Math.Min(view.ViewportHeight, lines * lineHeight);
        var next = Math.Clamp(start - delta / 120d * step, 0, view.ScrollableHeight);
        if (operation >= 0 && sign == direction && target == next) return true;
        if (next == current) { Stop(); return true; }

        target = next;
        direction = sign;
        var animate = duration > 0 && animations && delta % 120 == 0;
        operation = view.ScrollTo(0, next, new ScrollingScrollOptions(
            animate ? ScrollingAnimationMode.Enabled : ScrollingAnimationMode.Disabled,
            ScrollingSnapPointsMode.Ignore));
        return true;
    }

    private void Animate(ScrollView sender, ScrollingScrollAnimationStartingEventArgs args)
    {
        if (operation < 0 || args.CorrelationId != operation || duration == 0) return;
        var compositor = args.Animation.Compositor;
        var curve = compositor.CreateCubicBezierEasingFunction(new Vector2(.18f, .60f), new Vector2(.42f, 1));
        var animation = compositor.CreateVector3KeyFrameAnimation();
        animation.InsertKeyFrame(1, new Vector3(args.EndPosition, 0), curve);
        animation.Duration = TimeSpan.FromMilliseconds(duration);
        args.Animation = animation;
    }

    internal void Stop()
    {
        if (operation < 0) return;
        operation = -1;
        view.ScrollTo(0, view.VerticalOffset, new ScrollingScrollOptions(
            ScrollingAnimationMode.Disabled, ScrollingSnapPointsMode.Ignore));
    }
}
