using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private sealed record PageDefinition(string Title, string Caption, Action Render, Func<Action>? Load, SymbolIcon Icon, TextBlock Label);
    private readonly Dictionary<string, PageDefinition> pages = new();

    // Only the two local forms can be reused. Archive, operation and monitoring pages
    // always reread their data. Explicit refreshes of the same page also rebuild.
    private sealed record LocalForm(string State, UIElement[] Children, UIElement? Action);
    private readonly Dictionary<string, LocalForm> localForms = new();

    private string? FormState(string id)
    {
        if (launchArguments.Contains("--review-screenshots")) return null;
        return id switch
        {
            "deploy" => settings.ToJsonString() + deploymentForm.ToJsonString(),
            "settings" when !Directory.Exists(Path.Combine(paths.Private, "fonts")) => settings.ToJsonString() + paths.Private,
            _ => null
        };
    }

    private void RenderPage(string id, Action render, bool changedPage)
    {
        if (id is not ("settings" or "deploy")) { render(); return; }
        if (localForms.Remove(id, out var form) && changedPage && form.State == FormState(id))
        {
            foreach (var child in form.Children) page.Children.Add(child);
            pageAction.Content = form.Action;
            localForms[id] = form;
            return;
        }

        render();
        if (FormState(id) is { } state)
            localForms[id] = new(state, page.Children.ToArray(), pageAction.Content);
    }

    private StackPanel BuildNavigation()
    {
        var sidebar = new StackPanel { Padding = new Thickness(14, 18, 14, 16), Spacing = 0 };
        sidebar.Children.Add(new TextBlock
        {
            Text = "May Manager", FontSize = 26, Margin = new Thickness(12, 0, 0, 14),
            Foreground = Brush(Paint.SidebarText), FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            FontFamily = new FontFamily("ms-appx:///Fonts/SourceSerif4-600.ttf#Source Serif 4")
        });

        void Group(string title)
        {
            var header = Text(title, 12, true);
            header.Margin = new Thickness(14, 15, 0, 4);
            header.Foreground = Brush(Paint.SidebarMuted);
            sidebar.Children.Add(header);
        }

        void Add(string id, string title, Symbol icon, string captionText, Action? render = null, Func<Action>? load = null)
        {
            var label = Text(title);
            label.Foreground = Brush(Paint.SidebarText);
            var glyph = new SymbolIcon(icon) { Width = 18, Height = 18, Foreground = Brush(Paint.SidebarIcon) };
            pages.Add(id, new(title, captionText, render ?? (() => load!()()), load, glyph, label));
            var button = new Button
            {
                Template = (ControlTemplate)Application.Current.Resources["SidebarButtonTemplate"],
                UseSystemFocusVisuals = true,
                Content = Row(glyph, label),
                HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left,
                Padding = new Thickness(14, 9, 14, 9), Background = Brush(Paint.Sidebar),
                BorderThickness = new Thickness(0), CornerRadius = new CornerRadius(7)
            };
            AutomationProperties.SetName(button, title);
            button.Click += async (_, _) => await RequestPage(id);
            navigation.Add(id, button);
            sidebar.Children.Add(button);
        }

        Add("overview", "概述", Symbol.Home, "查看本地归档，继续工作或开始新任务。", load: LoadOverview);
        Group("服务器");
        Add("instances", "实例", Symbol.World, "选择已归档的实例，核对状态、维护组件或恢复任务。", load: LoadInstances);
        Add("deploy", "部署", Symbol.Add, "新机部署、接入已有 VPS 或为受管实例追加组件。执行前会先显示计划。", Deployment);
        Add("resources", "运维资源", Symbol.Library, "查看证书到期时间和资源引用，确认改动会影响哪些实例与方案。", load: LoadResources);
        Group("配置与线路");
        Add("clients", "配置设计", Symbol.Link, "在本地生成和校验配置，审阅差异后再导出文件。", Clients);
        Add("access", "使用者与授权", Symbol.People, "管理独立身份、离线交付与专用监听用量。", AccessPage);
        Add("diagnostics", "线路诊断", Symbol.Find, "检查指定线路的连接、协议和出口，比较同等条件下的历史结果。", DiagnosticsPage);
        Group("运行维护");
        Add("monitoring", "监测", Symbol.View, "读取 May Monitor 授权节点的最近状态。", MonitoringPage);
        Add("network", "网络调优", Symbol.Globe, "对受管实例进行测量，审阅建议后再决定是否调整参数。", load: LoadNetwork);
        Add("records", "任务记录", Symbol.Clock, "查看任务结果、失败阶段和待恢复的配置导出。", load: LoadRecords);
        Group("应用");
        Add("settings", "设置", Symbol.Setting, "应用更新、外观设置与私人数据。", Settings);
        return sidebar;
    }

    private int navigationRevision;
    private string? loadingPage;
    private string? highlightedPage;

    private void HighlightPage(string id)
    {
        if (id == highlightedPage) return;
        void Highlight(string key, bool active)
        {
            navigation[key].Background = Brush(active ? Paint.SidebarSelected : Paint.Sidebar);
            var item = pages[key];
            item.Icon.Foreground = Brush(active ? Paint.SidebarSelectedIcon : Paint.SidebarIcon);
            item.Label.Foreground = Brush(active ? Paint.SidebarSelectedText : Paint.SidebarText);
        }

        if (highlightedPage != null) Highlight(highlightedPage, false);
        Highlight(id, true);
        highlightedPage = id;
    }

    private void EndNavigation()
    {
        navigationRevision++;
        if (loadingPage == null) return;
        loadingPage = null;
        mainScroll.IsHitTestVisible = pageAction.IsHitTestVisible = true;
    }

    // User navigation paints selection immediately. Only the latest request may
    // replace the page. Programmatic refreshes invalidate outstanding reads too.
    private async Task RequestPage(string id)
    {
        if (taskCancellation != null || closing || id == loadingPage) return;
        EndNavigation();
        HighlightPage(id);
        if (id == currentPage && !ShowingExecution && !notice.IsOpen && page.Children.Count != 0) return;
        if (pages[id].Load is not { } load)
        {
            Navigate(id);
            return;
        }

        var revision = navigationRevision;
        loadingPage = id;
        mainScroll.IsHitTestVisible = pageAction.IsHitTestVisible = false;
        Action render;
        try { render = await Task.Run(load); }
        catch (Exception error)
        {
            if (revision != navigationRevision) return;
            EndNavigation();
            HighlightPage(currentPage);
            Show(error is OperationException safe ? safe.Message : "本地记录暂时无法读取，请核对数据目录。", InfoBarSeverity.Error);
            return;
        }
        if (revision != navigationRevision) return;
        if (taskCancellation != null || activeTestDialog != null || closing)
        {
            EndNavigation();
            HighlightPage(currentPage);
            return;
        }
        Navigate(id, render);
    }

    private void SelectPage(string id)
    {
        if (taskCancellation == null) Navigate(id);
    }

    private void Navigate(string id, Action? prepared = null)
    {
        EndNavigation();
        HighlightPage(id);
        var destination = pages[id];
        var changedPage = currentPage != id;
        if (localForms.TryGetValue(currentPage, out var leaving) && leaving.State != FormState(currentPage))
            localForms.Remove(currentPage);
        wheel.Stop();
        CancelNodeReorder();
        nodeDropRows.Clear();
        StopMonitoring();
        ClearExecution();
        if (changedPage) historyPage = 0;
        currentPage = id;
        page.Children.Clear();
        disclosures.Clear();
        pageAction.Content = null;
        notice.IsOpen = false;
        heading.Text = destination.Title;
        caption.Text = destination.Caption;

        try { RenderPage(id, prepared ?? destination.Render, changedPage); }
        catch (Exception error)
        {
            Show(error is OperationException safe ? safe.Message : "本地记录暂时无法读取，请核对数据目录。", InfoBarSeverity.Error);
        }
        // Rebuilding the same page (including node reorder) must preserve its position.
        if (changedPage && (mainScroll.VerticalOffset != 0 || mainScroll.State != ScrollingInteractionState.Idle)) ScrollPageTo(0);
    }
}
