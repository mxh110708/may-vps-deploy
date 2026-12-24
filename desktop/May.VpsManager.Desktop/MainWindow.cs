using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Automation;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;
using May.VpsManager.Windows;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow : Window, IUserInteraction
{
    private readonly AppPaths paths;
    private readonly ArchiveStore store;
    private readonly TaskCoordinator coordinator;
    private readonly WorkflowEngine engine;
    private readonly ClientWorkbench workbench;
    private readonly ClientRouteDiagnostics clientDiagnostics;
    private readonly Dictionary<string, Button> navigation = new();
    private readonly Grid shell = new();
    private readonly WheelScrolling wheel;
    private readonly ScrollViewer mainScroll = new()
    {
        Background = new SolidColorBrush(Colors.Transparent),
        HorizontalScrollMode = ScrollMode.Disabled,
        HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        IsScrollInertiaEnabled = false
    };

    private void ScrollPageTo(double offset)
    {
        wheel.Reset();
        mainScroll.ChangeView(null, Math.Clamp(offset, 0, mainScroll.ScrollableHeight), null, disableAnimation: true);
    }

    private readonly Dictionary<Button, UIElement> disclosures = new();
    private readonly StackPanel page = new() { Spacing = 20, MaxWidth = 1120, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly UserControl pageHost = new();
    private readonly UserControl pageAction = new();
    private readonly TextBlock heading = new() { FontSize = 27, FontWeight = Microsoft.UI.Text.FontWeights.SemiBold };
    private readonly TextBlock caption = new() { FontSize = 13, Foreground = Brush(Paint.Muted), TextWrapping = TextWrapping.Wrap };
    private readonly InlineNotice notice = new();
    private readonly TextBlock taskText = new() { Text = "就绪", FontSize = 13, Foreground = Brush(Paint.Muted), TextWrapping = TextWrapping.Wrap };
    private readonly TransferProgressBar taskProgress = new() { Name = "TaskProgress", Height = 4, IsIndeterminate = false, Foreground = Brush(Paint.Accent), Background = Brush(Paint.Button), Visibility = Visibility.Collapsed };
    private readonly Button cancel = new() { Content = "取消任务", Visibility = Visibility.Collapsed };
    private readonly SemaphoreSlim dialogs = new(1);
    private readonly JsonObject settings;
    private readonly JsonObject deploymentForm = new() { ["Provider"] = "", ["Instance"] = "", ["NodeName"] = "", ["SshPort"] = 22, ["Role"] = "RealityEntry" };
    private JsonObject? scheme;
    private string? selectedInstance;
    private CancellationTokenSource? taskCancellation;
    private bool closing;
    private bool updateTask;
    private string currentPage = "overview";
    private readonly string[] launchArguments;

    public MainWindow(AppPaths paths, string[] arguments, BackgroundTestSession? session = null)
    {
        this.paths = paths; launchArguments = arguments; testSession = session; store = new(paths, new WindowsSecretProtector());
        var assets = new ValidationAssets(paths, "windows-amd64"); var tools = new ExternalToolRunner();
        IRemoteSessionFactory remote = new SshSessionFactory(store); if (session != null) remote = session.Restrict(remote);
        coordinator = new(store, engine = new WorkflowEngine(store, remote, new ManagedKeys(new WindowsManagedKeyAccess()), this, new ProtocolValidation(assets, tools, store), new NetworkMeasurement(assets, tools), new TcpForwardValidation(store, new ClientRouteDiagnostics(assets, tools)), new UdpForwardValidation(store, assets, tools), new MonitorReadClient(), new TcpChainValidation(new ClientRouteDiagnostics(assets, tools)), new InboundValidation(store, new ClientRouteDiagnostics(assets, tools))));
        workbench = new(store, tools, assets, paths.Resolve("runtime/python/python.exe"));
        clientDiagnostics = new(assets, tools);
        routeSegmentProbe = new RouteSegmentProbe(store, remote, this);
        var preference = paths.Resolve("private/desktop-settings.json"); settings = File.Exists(preference) ? ArchiveStore.ReadJson(preference) : new JsonObject { ["AutoCheckUpdates"] = false, ["UpdateProxy"] = "http://127.0.0.1:2080" };
        var startup = Task.Run(ReadStartup);
        fonts = new(paths);
        DesktopTypography.Load(settings); DesktopTypography.Mark(heading, TypeRole.Title, 27); DesktopTypography.Mark(caption, TypeRole.Note, 13); DesktopTypography.Mark(taskText, TypeRole.Note, 13);
        try { SetFont(settings.Text("FontId", "Route")); }
        catch (OperationException) { SetFont("Route"); fontFallback = true; }
        Title = "May VPS Manager"; ExtendsContentIntoTitleBar = true;
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "assets", "gui", "app.ico"));
        AppWindow.TitleBar.ButtonForegroundColor = ColorHelper.FromArgb(255, 230, 233, 238); AppWindow.TitleBar.ButtonBackgroundColor = ColorHelper.FromArgb(0, 0, 0, 0); AppWindow.TitleBar.ButtonInactiveBackgroundColor = ColorHelper.FromArgb(0, 0, 0, 0);
        Application.Current.Resources["ContentDialogMaxWidth"] = 760d; Application.Current.Resources["ContentDialogMinWidth"] = 400d; Application.Current.Resources["ContentDialogCornerRadius"] = new CornerRadius(12);
        Application.Current.Resources["ContentControlThemeFontFamily"] = InterfaceFont;
        var root = new UserControl { FontFamily = InterfaceFont, FontSize = 14, RequestedTheme = ElementTheme.Dark, Background = Brush(Paint.Canvas), Content = shell }; Content = root;
        shell.Background = Brush(Paint.Canvas); shell.RowDefinitions.Add(new() { Height = new GridLength(40) }); shell.RowDefinitions.Add(new() { Height = new GridLength(1, GridUnitType.Star) }); shell.RowDefinitions.Add(new() { Height = GridLength.Auto });
        var title = new Grid { Background = Brush(Paint.Title), Margin = new Thickness(20, 0, 145, 0) }; title.Children.Add(new TextBlock { Text = "May VPS Manager", VerticalAlignment = VerticalAlignment.Center, FontSize = 13, Foreground = Brush(Paint.Muted) }); shell.Children.Add(title); SetTitleBar(title);
        var body = new Grid(); body.ColumnDefinitions.Add(new() { Width = new GridLength(220) }); body.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) });
        var sidebar = BuildNavigation();
        body.Children.Add(new Border { Background = Brush(Paint.Sidebar), BorderBrush = Brush(Paint.SidebarBorder), BorderThickness = new Thickness(0, 0, 1, 0), Child = new ScrollViewer { Content = sidebar, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, VerticalScrollBarVisibility = ScrollBarVisibility.Auto } });
        pageHost.Content = page;
        mainScroll.Content = new StackPanel { Background = mainScroll.Background, Spacing = 22, Padding = new Thickness(36, 24, 36, 28), Children = { new StackPanel { Spacing = 7, Children = { heading, caption } }, notice, pageHost } };
        wheel = new WheelScrolling(mainScroll);
        Grid.SetColumn(mainScroll, 1); body.Children.Add(mainScroll);
        Grid.SetRow(body, 1); shell.Children.Add(body);
        var taskBar = new Grid { Padding = new Thickness(20, 9, 20, 9), Background = Brush(Paint.Footer), ColumnSpacing = 16 };
        taskBar.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) }); taskBar.ColumnDefinitions.Add(new() { Width = GridLength.Auto }); taskBar.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        taskBar.Children.Add(new StackPanel { Spacing = 6, VerticalAlignment = VerticalAlignment.Center, Children = { taskText, taskProgress } }); Grid.SetColumn(pageAction, 1); taskBar.Children.Add(pageAction); Grid.SetColumn(cancel, 2); taskBar.Children.Add(cancel);
        DesktopTypography.Mark(cancel, TypeRole.Body, 13); cancel.Padding = new Thickness(16, 8, 16, 8); cancel.CornerRadius = new CornerRadius(6); cancel.Background = Brush(Paint.Button); cancel.BorderBrush = Brush(Paint.ButtonBorder);
        cancel.Click += (_, _) => { taskCancellation?.Cancel(); taskText.Text = updateTask ? "正在取消应用更新…" : "正在等待安全边界；远端步骤完成后再处理取消。"; cancel.IsEnabled = false; };
        Grid.SetRow(taskBar, 2); shell.Children.Add(taskBar);
        AppWindow.Closing += async (_, e) =>
        {
            SaveWindowPlacementForClose();
            if (!closing && !exitFromTray && settings.Text("CloseBehavior", "Exit") == "Tray") { e.Cancel = true; MinimizeToTray(); return; }
            exitFromTray = false;
            if (taskCancellation != null) { e.Cancel = true; closing = true; taskCancellation.Cancel(); taskText.Text = "正在安全结束任务，完成后关闭窗口。"; }
            else if (!closing && SchemeChanged)
            {
                e.Cancel = true;
                try { if (await ExitScheme(false)) { closing = true; Close(); } }
                catch (Exception error) { Show(error is OperationException safe ? safe.Message : "方案未能保存，窗口保持打开。", InfoBarSeverity.Error); }
            }
        };
        Closed += (_, _) => { EndNavigation(); CancelNodeReorder(); StopNetworkScheduler(); StopMonitoring(); StopSourceSync(); trayIcon?.Dispose(); trayIcon = null; };
        SetAppearance(settings.Text("Appearance", "Dark"));
        ApplyFont(root);
        InitializeMonitoring();
        InitializeSourceSync();
        InitializeWindowPlacement();
        // Build the overview in the initial layout when the background read
        // has finished. Never wait for slow disks before showing the window.
        if (startup.IsCompletedSuccessfully) Navigate("overview", startup.Result.Overview);
        root.Loaded += Loaded;
        async void Loaded(object sender, RoutedEventArgs args)
        {
            root.Loaded -= Loaded;
            Program.Trace(arguments, "Root Loaded");
            try
            {
                var initial = await startup;
                if (closing || !root.IsLoaded) return;
                StartNetworkScheduler(initial.Scheduled, initial.Warning);
                if (navigationRevision == 0) Navigate("overview", initial.Overview);
            }
            catch (Exception)
            {
                if (closing || !root.IsLoaded) return;
                if (navigationRevision == 0) SelectPage("overview");
                Show("启动时未能读取部分归档，请核对私人数据目录和晚高峰计划。", InfoBarSeverity.Warning);
            }
            if (fontFallback) Show("所选字体暂时不可用，已使用内置原版字体。可在设置中重新选择或导入。", InfoBarSeverity.Warning);
            if (testSession != null) { StartTestSession(); return; }
            if (arguments.Contains("--verify-installed-update")) { await InstalledUpdateSmoke(); return; }
            if (arguments.Contains("--ui-smoke") || arguments.Contains("--verify-runtime")) { await UiSmoke(); return; }
            if (settings.Flag("AutoCheckUpdates")) await CheckUpdates(true);
        }
    }
    private static SolidColorBrush Brush(Paint role) => DesktopTheme.Brush(role);
    private static TextBlock Text(string value, int size = 14, bool muted = false) => DesktopTypography.Mark(new TextBlock { Text = value, FontFamily = InterfaceFont, TextWrapping = TextWrapping.Wrap, Foreground = Brush(muted ? Paint.Muted : Paint.Text) }, size >= 30 ? TypeRole.Metric : size >= 16 ? TypeRole.Title : muted ? TypeRole.Note : TypeRole.Body, size);
    private static StackPanel Column(params UIElement[] children) { var panel = new StackPanel { Spacing = 14 }; foreach (var child in children) panel.Children.Add(child); return panel; }
    private static Border Card(UIElement content) => new() { Background = Brush(Paint.Surface), BorderBrush = Brush(Paint.Border), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(22), Child = content };
    private Button Action(string title, Func<Task> handler, bool accent = false, bool allowDuringTask = false)
    {
        var button = new Button { Content = title, FontFamily = InterfaceFont, MinHeight = 36, FontSize = 13, Padding = new Thickness(16, 8, 16, 8), CornerRadius = new CornerRadius(6), BorderThickness = new Thickness(1), BorderBrush = Brush(accent ? Paint.Accent : Paint.ButtonBorder), Background = Brush(accent ? Paint.Accent : Paint.Button), Foreground = Brush(accent ? Paint.AccentText : Paint.Text) }; AutomationProperties.SetName(button, title);
        DesktopTypography.Mark(button, TypeRole.Body, 13);
        button.Click += async (_, _) => { try { if (loadingPage != null) return; if (taskCancellation != null && !allowDuringTask) throw new OperationException("已有任务运行，请等待结束。"); await handler(); } catch (OperationCanceledException) { Show("已取消。"); } catch (Exception error) { var safe = SafeFailures.Describe(error); Show(safe.Message + (safe.NextAction == null ? "" : "\n" + safe.NextAction), InfoBarSeverity.Error); } }; return button;
    }
    private static StackPanel Row(params UIElement[] children) { var panel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, VerticalAlignment = VerticalAlignment.Center }; foreach (var child in children) panel.Children.Add(child); return panel; }
    private static Grid Fields(params FrameworkElement[] children)
    {
        var grid = new Grid { ColumnSpacing = 20, RowSpacing = 16 }; grid.ColumnDefinitions.Add(new()); grid.ColumnDefinitions.Add(new());
        foreach (var child in children) grid.Children.Add(child);
        var columns = 0;
        void Arrange(int count) { if (columns == count) return; columns = count; grid.RowDefinitions.Clear(); grid.ColumnDefinitions[1].Width = count == 2 ? new GridLength(1, GridUnitType.Star) : new GridLength(0); for (var i = 0; i < children.Length; i++) { if (i % count == 0) grid.RowDefinitions.Add(new() { Height = GridLength.Auto }); Grid.SetColumn(children[i], i % count); Grid.SetRow(children[i], i / count); } }
        Arrange(2); grid.SizeChanged += (_, _) => Arrange(grid.ActualWidth < 560 ? 1 : 2); return grid;
    }
    private CheckBox Flag(string label, JsonObject model, string key)
    {
        var box = DesktopTypography.Mark(new CheckBox { Content = label, FontFamily = InterfaceFont, IsChecked = model.Flag(key) }, TypeRole.Body, 14); box.Checked += (_, _) => model[key] = true; box.Unchecked += (_, _) => model[key] = false; return box;
    }
    private UIElement Details(string label, UIElement content, bool expanded = false)
    {
        content.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        var arrow = new TextBlock { Text = expanded ? "\uE70E" : "\uE70D", FontFamily = new FontFamily("Segoe Fluent Icons"), FontSize = 11, Foreground = Brush(Paint.Icon), VerticalAlignment = VerticalAlignment.Center };
        var button = Action(label, () => { var open = content.Visibility != Visibility.Visible; content.Visibility = open ? Visibility.Visible : Visibility.Collapsed; arrow.Text = open ? "\uE70E" : "\uE70D"; return Task.CompletedTask; }, allowDuringTask: true);
        var header = new Grid { ColumnSpacing = 16 }; header.ColumnDefinitions.Add(new()); header.ColumnDefinitions.Add(new() { Width = GridLength.Auto }); header.Children.Add(Text(label, 13)); Grid.SetColumn(arrow, 1); header.Children.Add(arrow);
        button.Content = header; button.HorizontalAlignment = HorizontalAlignment.Stretch; button.HorizontalContentAlignment = HorizontalAlignment.Stretch; button.Padding = new Thickness(16, 12, 16, 12); button.Background = Brush(Paint.Surface);
        if (launchArguments.Contains("--review-screenshots")) disclosures[button] = content; return new StackPanel { Spacing = 14, Children = { button, content } };
    }
    private void Show(string message, InfoBarSeverity severity = InfoBarSeverity.Informational) { notice.Message = message; notice.Severity = severity; notice.IsOpen = true; }
    private static string RoleLabel(string role) => role switch { "RealityEntry" => "Reality 入口", "AnyTlsEntry" => "AnyTLS / ECH 入口", "ShadowsocksLanding" => "Shadowsocks 落地", _ => "监控或基础维护" };
    private TextBox Field(string label, JsonObject model, string key, string defaultValue = "", bool numeric = false)
    {
        var box = new TextBox { Header = label, FontFamily = InterfaceFont, Text = model.Text(key, defaultValue), HorizontalAlignment = HorizontalAlignment.Stretch, MinWidth = 180, FontSize = 13, MinHeight = 38, Padding = new Thickness(12, 9, 12, 9), CornerRadius = new CornerRadius(6), BorderThickness = new Thickness(1), BorderBrush = Brush(Paint.InputBorder), Background = Brush(Paint.Input), Foreground = Brush(Paint.Text) }; AutomationProperties.SetName(box, label);
        DesktopTypography.Mark(box, TypeRole.Body, 14);
        box.TextChanged += (_, _) => { model[key] = numeric && int.TryParse(box.Text, out var number) ? JsonValue.Create(number) : JsonValue.Create(box.Text.Trim()); }; return box;
    }
    private UIElement FileField(string label, JsonObject model, string key, bool save = false)
    {
        var grid = new Grid { ColumnSpacing = 10 }; grid.ColumnDefinitions.Add(new() { Width = new GridLength(1, GridUnitType.Star) }); grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto }); var field = Field(label, model, key); grid.Children.Add(field);
        var browse = Action("浏览", async () => { var result = await PickFile(save, key.Contains("Clash") ? ".yaml" : ".json"); if (result != null) field.Text = result; }); browse.VerticalAlignment = VerticalAlignment.Bottom; Grid.SetColumn(browse, 1); grid.Children.Add(browse); return grid;
    }
    private async Task<string?> PickFile(bool save, string extension)
    {
        if (backgroundTest) throw new OperationException("后台测试不打开系统选择器；请通过表单填入测试工作区中的路径。");
        var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
        if (save)
        {
            // Selecting a destination must not create an empty file before review.
            return WindowsSavePathPicker.Select(handle, extension);
        }
        var picker = new global::Windows.Storage.Pickers.FileOpenPicker(); picker.FileTypeFilter.Add("*"); WinRT.Interop.InitializeWithWindow.Initialize(picker, handle); return (await picker.PickSingleFileAsync())?.Path;
    }
    private async Task<bool> Submit(OperationRequest request)
    {
        if (taskCancellation != null) throw new OperationException("已有任务运行，请等待结束。");
        var prepared = await ResolveExistingDraft(request); if (prepared == null) return false; request = prepared;
        var review = coordinator.Review(request);
        if (!await ReviewOperation(review)) return false;
        activeOperation = request;
        if (OperationSteps.HasDeploymentProgress(request.Kind)) ShowExecution(request);
        var completed = false;
        try { await RunBackground("准备任务", async token => { var progress = new Progress<TaskProgress>(ExecutionProgress); var record = await Task.Run(() => coordinator.ExecuteAsync(review, request, progress, token)); completed = record.Outcome is TaskOutcome.Completed or TaskOutcome.CompletedWithWarnings; taskText.Text = OutcomeLabel(record.Outcome) + " · " + StageLabel(record.Stage); if (ShowingExecution) FinishExecution(record); Show(TaskMessage(record), record.Outcome is TaskOutcome.Failed or TaskOutcome.NeedsRecovery ? InfoBarSeverity.Error : record.Outcome == TaskOutcome.Completed ? InfoBarSeverity.Success : InfoBarSeverity.Warning); }); }
        catch (Exception error)
        {
            if (ShowingExecution && executionResult == null)
            {
                var safe = error is OperationCanceledException ? null : SafeFailures.Describe(error);
                FinishExecution(new TaskRecord("ui-" + Guid.NewGuid().ToString("N"), request.Kind, executionStarted, DateTimeOffset.UtcNow,
                    error is OperationCanceledException ? TaskOutcome.Cancelled : TaskOutcome.Failed, "preflight", safe?.Message, safe?.Code, safe?.NextAction, request.InstanceRelativePath));
            }
            throw;
        }
        finally { activeOperation = null; RefreshTaskResultPage(); }
        return completed;
    }
    private void RefreshTaskResultPage()
    {
        if (ShowingExecution) return;
        if (currentPage is not ("instances" or "records" or "overview" or "network" or "resources")) return;
        var shown = notice.IsOpen; var message = notice.Message; var severity = notice.Severity;
        SelectPage(currentPage); if (shown) Show(message, severity);
    }
    private async Task RunBackground(string label, Func<CancellationToken, Task> action)
    {
        if (taskCancellation != null) throw new OperationException("已有任务运行，请等待结束。");
        taskCancellation = new(); cancel.Visibility = Visibility.Visible; cancel.IsEnabled = true; taskProgress.Value = 0; taskProgress.IsIndeterminate = true; taskProgress.Visibility = Visibility.Visible; taskText.Text = label; pageHost.IsEnabled = ShowingExecution && executionResult == null; pageAction.IsEnabled = false; foreach (var button in navigation.Values) button.IsEnabled = false;
        try { await action(taskCancellation.Token); if (taskText.Text == label) taskText.Text = "已完成"; }
        catch (OperationCanceledException) { taskText.Text = "已取消"; throw; }
        catch { taskText.Text = "任务未完成"; throw; }
        finally { taskCancellation.Dispose(); taskCancellation = null; pageHost.IsEnabled = true; pageAction.IsEnabled = true; foreach (var button in navigation.Values) button.IsEnabled = true; cancel.Visibility = Visibility.Collapsed; taskProgress.Visibility = Visibility.Collapsed; if (closing) { SaveDraft(); Close(); } }
    }
    private static string OutcomeLabel(TaskOutcome outcome) => outcome switch { TaskOutcome.Completed => "已完成", TaskOutcome.CompletedWithWarnings => "已完成，含提示", TaskOutcome.Cancelled => "已取消", TaskOutcome.NeedsRecovery => "待恢复", TaskOutcome.Failed => "失败", _ => "上次任务未确认结束" };
    private void SaveDraft() => SaveScheme();
    public Task<bool> ConfirmHostAsync(HostIdentity identity, CancellationToken cancellationToken) => activeOperation?.Options.Flag("Scheduled") == true ? Task.FromResult(false) : ConfirmHostIdentity(identity, cancellationToken);
    public async Task<bool> ConfirmAsync(UserDecision decision, CancellationToken cancellationToken) => await OnUi(async () =>
    {
        if (activeOperation?.Options.Flag("Scheduled") == true) return false;
        var phrase = new TextBox { Header = decision.RequiredPhrase == null ? "" : "输入 " + decision.RequiredPhrase + " 确认", Visibility = decision.RequiredPhrase == null ? Visibility.Collapsed : Visibility.Visible }; var dialog = OperationDialog(decision.Title, Column(Text(decision.Description), phrase), "确认");
        if (decision.RequiredPhrase != null) { dialog.IsPrimaryButtonEnabled = false; phrase.TextChanged += (_, _) => dialog.IsPrimaryButtonEnabled = phrase.Text == decision.RequiredPhrase; } using var registration = cancellationToken.Register(() => DispatcherQueue.TryEnqueue(dialog.Hide)); return await ShowDialog(dialog) == ContentDialogResult.Primary;
    }, cancellationToken);
    public async Task<string?> SecretAsync(string title, CancellationToken cancellationToken) => await OnUi(async () =>
    {
        if (activeOperation?.Options.Flag("Scheduled") == true) return null;
        var box = SecretField(title); var dialog = OperationDialog("输入凭据", box, "继续"); using var registration = cancellationToken.Register(() => DispatcherQueue.TryEnqueue(dialog.Hide)); var result = await ShowDialog(dialog); var value = result == ContentDialogResult.Primary ? box.Password : null; box.Password = ""; return value;
    }, cancellationToken);
    private async Task<T> OnUi<T>(Func<Task<T>> action, CancellationToken cancellationToken)
    {
        await dialogs.WaitAsync(cancellationToken); try { var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously); if (!DispatcherQueue.TryEnqueue(async () => { try { completion.SetResult(await action()); } catch (Exception error) { completion.TrySetException(error); } })) throw new OperationCanceledException(); return await completion.Task; } finally { dialogs.Release(); }
    }
}
