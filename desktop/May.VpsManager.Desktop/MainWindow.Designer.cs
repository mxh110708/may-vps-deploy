#nullable enable
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Automation;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private int designerStep;
    private ClientDraftState schemeBaseline;
    private bool SchemeChanged => schemeBaseline.Changed(scheme);
    private void RememberScheme() => schemeBaseline = scheme == null ? default : ClientDraftState.Saved(scheme);

    private void SaveScheme()
    {
        if (scheme == null) return;
        workbench.Save(scheme);
        RememberScheme();
    }

    private void LoadSavedScheme(JsonObject saved)
    {
        scheme = ClientDraftState.Open(saved);
        RememberScheme();
    }

    private void OpenScheme(JsonObject saved, bool editNodes = false)
    {
        LoadSavedScheme(saved);
        designerStep = editNodes && HasOutput(saved) ? 1 : 0;
        Navigate("clients");
    }
    private async Task CreateScheme()
    {
        var draft = ClientSchemes.New(paths);
        var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, Title = "创建配置方案", PrimaryButtonText = "开始设计", CloseButtonText = "取消" };
        dialog.Content = Column(Field("方案名称", draft, "Name"), Text("生成目标", 16), OutputSelection(draft, () => dialog.IsPrimaryButtonEnabled = HasOutput(draft)), Text("可同时选择两个目标。创建后先编辑草稿，保存或生成时才写入本地方案。", 14, true));
        if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
        if (!HasOutput(draft)) throw new OperationException("请至少选择一个生成目标。");
        if (draft.Text("Name").Length is < 1 or > 100 || draft.Text("Name").Any(char.IsControl)) throw new OperationException("方案名称应为 1–100 个可打印字符。");
        scheme = draft; schemeBaseline = default; designerStep = 1; Navigate("clients");
    }
    private async Task<bool> ExitScheme(bool navigate = true)
    {
        if (SchemeChanged)
        {
            var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, Title = "保存方案修改？", Content = Text("此方案还有未保存的修改。"), PrimaryButtonText = "保存并退出", SecondaryButtonText = "放弃修改", CloseButtonText = "继续编辑" };
            var result = await ShowDialog(dialog); if (result == ContentDialogResult.None) return false; if (result == ContentDialogResult.Primary) SaveScheme();
        }
        draftDiagnostic = null;
        scheme = null; schemeBaseline = default; designerStep = 0; if (navigate) Navigate("clients"); return true;
    }
    private async Task DeleteScheme(JsonObject saved)
    {
        if (!await ConfirmAsync(new("删除配置方案", "删除“" + saved.Text("Name") + "”及其本地候选文件。已导出的配置文件和导出恢复记录保留。"), CancellationToken.None)) return;
        workbench.Delete(saved); Navigate("clients"); Show("方案已删除。", InfoBarSeverity.Success);
    }
    private void DirtyScheme() { ClientDraftState.Invalidate(scheme!); Navigate("clients"); }
    private void GoToDesignerStep(int step)
    {
        designerStep = step;
        Navigate("clients");
        mainScroll?.ChangeView(null, 0, null, true);
    }

    private JsonObject[] BrowseSavedSchemes(out bool incomplete)
    {
        var result = workbench.BrowseSchemes();
        incomplete = result.Issues.Length != 0;
        if (incomplete)
        {
            page.Children.Add(Card(Column(
                Text($"有 {result.Issues.Length} 份方案无法读取", 16),
                Text("其余方案仍可查看。请先核对以下归档。依赖完整清单的操作和方案删除已暂停。", 13, true),
                Details("查看归档与原因", Column(result.Issues.Select(issue =>
                    (UIElement)Text(issue.Archive + " · " + issue.Reason, 13, true)).ToArray())))));
        }
        return result.Schemes;
    }

    private void Clients()
    {
        if (scheme == null)
        {
            var saved = BrowseSavedSchemes(out var incomplete);
            var create = Action("创建方案", CreateScheme, true);
            var library = Action("客户端模板库", ClientTemplateLibrary);
            if (saved.Length == 0)
            {
                page.Children.Add(Card(Column(
                    SectionHeading(incomplete ? "创建其他配置" : "创建第一份配置", Symbol.Link, "无需部署服务器。可以分别生成 sing-box 和 Clash 文件，也可以同时生成两份。"),
                    Text("1. 添加一个入口。需要双跳时，再添加落地并指定入口组。"),
                    Text("2. 在“连接与分组”检查节点顺序和默认出口。"),
                    Text("3. 生成并校验后审阅文件差异。首次试用请选择新的输出文件。"),
                    Text("生成和校验会保存本地方案。导出不会自动导入客户端或切换代理。", 13, true),
                    create)));
                page.Children.Add(SettingsGroup(SettingRow("自定义基础配置", "需要调整 DNS、规则或布局时，再选择模板修订。",
                    Symbol.Library, library)));
            }
            else
            {
                page.Children.Add(Trailing(SectionHeading("连接配置设计", Symbol.Link),
                    Row(library, create)));
                page.Children.Add(GroupLabel("已保存的方案"));
                page.Children.Add(SettingsGroup(saved.Select(s =>
                {
                    var delete = Action("删除", () => DeleteScheme(s));
                    delete.IsEnabled = !incomplete;
                    return (UIElement)SettingRow(s.Text("Name"), ClientSchemes.OutputLabel(s) + " · " + s["Nodes"]!.AsArray().Count + " 个节点",
                        Symbol.Link, Row(Action("打开", () => { OpenScheme(s); return Task.CompletedTask; }), delete));
                }).ToArray()));
            }
            return;
        }
        var name = Field("方案名称", scheme, "Name"); name.MaxWidth = 450; name.HorizontalAlignment = HorizontalAlignment.Left;
        var status = Text("", 14, true);
        var editing = scheme;
        void UpdateStatus() => status.Text = ClientSchemes.OutputLabel(editing) +
            (SchemeChanged ? " · 有未保存的修改" : " · 已保存");
        UpdateStatus();
        name.TextChanged += (_, _) => UpdateStatus();
        page.Children.Add(Trailing(Column(name, status), Row(
            Action("保存方案", () => { SaveScheme(); UpdateStatus(); Show("方案已保存。", InfoBarSeverity.Success); return Task.CompletedTask; }),
            Action("退出编辑", async () => { await ExitScheme(); }))));
        var steps = new Grid { ColumnSpacing = 8, RowSpacing = 8 };
        foreach (var _ in Enumerable.Range(0, 4)) steps.ColumnDefinitions.Add(new());
        foreach (var (label, index) in new[] { "目标", "节点", "连接与分组", "生成与导出" }.Select((label, index) => (label, index)))
        {
            var button = Action((index + 1) + " · " + label, () => { if (designerStep != index) GoToDesignerStep(index); return Task.CompletedTask; });
            button.Content = Text((index + 1) + " · " + label); button.Tag = "DesignerStep." + index; button.HorizontalAlignment = HorizontalAlignment.Stretch; button.Padding = new Thickness(8, 12, 8, 12);
            button.IsEnabled = index == 0 || HasOutput(scheme);
            if (designerStep == index) { button.Background = Brush(Paint.Info); button.BorderBrush = Brush(Paint.Accent); button.Foreground = Brush(Paint.Text); }
            Grid.SetColumn(button, index); steps.Children.Add(button);
        }
        page.Children.Add(steps);
        switch (designerStep) { case 0: DesignerTargets(); break; case 1: DesignerNodes(); break; case 2: DesignerConnections(); break; default: DesignerExport(UpdateStatus); break; }
        if (designerStep < 3)
        {
            var next = Action("下一步：" + new[] { "添加节点", "连接与分组", "生成与导出" }[designerStep],
                () => { GoToDesignerStep(designerStep + 1); return Task.CompletedTask; }, true);
            next.IsEnabled = HasOutput(scheme) && (designerStep == 0 || scheme["Nodes"]!.AsArray().Count > 0);
            pageAction.Content = next;
        }
    }
    private static bool HasOutput(JsonObject model) => ClientDraftState.HasOutput(model);
    private static Grid OutputSelection(JsonObject model, System.Action? changed = null)
    {
        var grid = new Grid { ColumnSpacing = 12, RowSpacing = 12 };
        grid.ColumnDefinitions.Add(new()); grid.ColumnDefinitions.Add(new());
        var options = new List<ToggleButton>();
        foreach (var (value, label, description) in new[] { ("SingBox", "sing-box", "JSON 配置"), ("Clash", "Clash", "Mihomo / Clash YAML") })
        {
            var selected = model.Text("OutputClients", "Both") is "Both" || model.Text("OutputClients") == value;
            var mark = new SymbolIcon(Symbol.Accept) { Width = 16, Height = 16, Foreground = Brush(Paint.Accent), Visibility = selected ? Visibility.Visible : Visibility.Collapsed };
            var status = Text(selected ? "已选择" : "点击选择", 14, true);
            var header = new Grid { ColumnSpacing = 12 }; header.ColumnDefinitions.Add(new()); header.ColumnDefinitions.Add(new() { Width = GridLength.Auto }); header.Children.Add(Text(label, 18)); Grid.SetColumn(mark, 1); header.Children.Add(mark);
            var option = new ToggleButton { Tag = "OutputClients." + value, IsChecked = selected, Content = Column(header, Text(description, 14, true), status), HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(18), MinHeight = 116, CornerRadius = new CornerRadius(10), BorderThickness = new Thickness(1), Foreground = Brush(Paint.Text), FontFamily = InterfaceFont };
            foreach (var state in new[] { "", "PointerOver", "Pressed" }) { option.Resources["ToggleButtonBackgroundChecked" + state] = Brush(Paint.Info); option.Resources["ToggleButtonForegroundChecked" + state] = Brush(Paint.Text); option.Resources["ToggleButtonBorderBrushChecked" + state] = Brush(Paint.Accent); }
            AutomationProperties.SetName(option, label + " 生成目标");
            void PaintSelection() { var on = option.IsChecked == true; option.Background = Brush(on ? Paint.Info : Paint.Surface); option.BorderBrush = Brush(on ? Paint.Accent : Paint.Border); status.Text = on ? "已选择" : "点击选择"; mark.Visibility = on ? Visibility.Visible : Visibility.Collapsed; }
            PaintSelection(); options.Add(option); Grid.SetColumn(option, options.Count - 1); grid.Children.Add(option);
            void ChangeSelection(object sender, RoutedEventArgs args)
            {
                model["OutputClients"] = options.All(b => b.IsChecked == true) ? "Both" : options[0].IsChecked == true ? "SingBox" : options[1].IsChecked == true ? "Clash" : "None";
                PaintSelection(); changed?.Invoke();
            }
            option.Checked += ChangeSelection; option.Unchecked += ChangeSelection;
        }
        return grid;
    }
    private void DesignerTargets()
    {
        var selected = scheme!;
        page.Children.Add(SectionHeading("生成哪些配置", Symbol.Document, "可单独生成一种格式，也可以同时选择两种格式。")); page.Children.Add(OutputSelection(selected, DirtyScheme));
        if (!HasOutput(selected)) page.Children.Add(Text("请至少选择一个客户端。", 14, true));
        var read = Action("读取现有配置", ReadClientSources); read.IsEnabled = HasOutput(selected);
        page.Children.Add(Card(Column(SectionHeading("基础配置", Symbol.Library, selected.Text("SourceMode") == "ExistingAuthority" ? "沿用读取来源中的规则、DNS 及未编辑的高级配置。" : "使用内置基础模板，自动生成节点和业务分组。"), Row(read, Action("恢复内置模板", () => { var template = ClientSchemes.New(paths); selected["Clash"] = template["Clash"]!.DeepClone(); selected["SingBox"] = template["SingBox"]!.DeepClone(); selected["SourceMode"] = "GenericTemplate"; selected.Remove("SourceFingerprints"); selected.Remove("TemplateReference"); DirtyScheme(); return Task.CompletedTask; })), Text("sing-box 配置可用于兼容的下游客户端，包括 May Route。", 14, true))));
        var templates = Action("客户端模板库", ClientTemplateLibrary); templates.Tag = "ClientTemplates.Open";
        page.Children.Add(Card(Column(Text("版本化客户端模板", 17), Text(selected["TemplateReference"] == null ? "保存当前方案后，可审阅并应用模板版本；模板不包含固定节点或订阅。" : "已固定模板修订 " + selected.Number("TemplateReference.Revision") + "；更新和恢复均需审阅。", 14, true), templates)));
    }
    private void DesignerNodes()
    {
        var nodes = scheme!["Nodes"]!.AsArray();
        page.Children.Add(SectionHeading("添加连接节点", Symbol.Link, nodes.Count == 0
            ? "先添加入口。没有受管实例时，可手动添加或导入分享链接。需要双跳时，再添加落地并选择入口组。"
            : "拖动左侧手柄调整顺序，也可使用上下按钮。保存方案和导出的配置沿用此顺序。"));
        NodeSourceActions();
        if (nodes.Count == 0) { DesignerClientSources(); DesignerNodeGroups(); return; }
        var batch = Action("批量管理节点", BatchClientNodes);
        batch.Tag = "ClientBatch.Open";
        var save = Action("保存节点组", SaveClientNodeGroup);
        save.Tag = "ClientGroups.Save";
        page.Children.Add(Trailing(Text($"方案节点 · {nodes.Count}", 16), Row(batch, save)));
        var rows = new List<UIElement>();
        CancelNodeReorder(); nodeDropRows.Clear(); nodeDragSession = Guid.NewGuid().ToString("N");
        for (var i = 0; i < nodes.Count; i++)
        {
            var index = i; var node = nodes[i]!;
            var up = Action("↑", () => { if (index > 0 && ClientSchemes.MoveNode(scheme!, index, index - 1)) RefreshNodeOrder(); return Task.CompletedTask; }); AutomationProperties.SetName(up, "上移节点"); up.IsEnabled = i > 0;
            var down = Action("↓", () => { if (index < nodes.Count - 1 && ClientSchemes.MoveNode(scheme!, index, index + 2)) RefreshNodeOrder(); return Task.CompletedTask; }); AutomationProperties.SetName(down, "下移节点"); down.IsEnabled = i < nodes.Count - 1;
            var actions = Row(up, down, Action("编辑", () => EditNode(index)), Action("移除", () => RemoveClientNode(index)));
            if (node.Text("Source.Kind") == "Subscription") actions.Children.Add(Action("转为手动", () => DetachClientSourceNode(node.AsObject())));
            rows.Add(ReorderableNodeRow(scheme!, nodes, index, actions));
        }
        page.Children.Add(SettingsGroup(rows.ToArray()));
        DesignerClientSources();
        DesignerNodeGroups();
    }

    private void NodeSourceActions()
    {
        Button Tagged(string label, string tag, Func<Task> run)
        {
            var button = Action(label, run);
            button.Tag = tag;
            return button;
        }

        var resources = SettingsGroup(
            SettingRow("实例与组件", "使用已部署的入口或落地。", Symbol.World, Action("添加受管节点", AddManagedNodes)),
            SettingRow("独立入站", "从已验收的入站中选择用户。", Symbol.Library, Tagged("添加独立入站节点", "ClientInbounds.Add", AddInboundClientNodes)),
            SettingRow("转发与线路", "使用已有转发或跨实例线路。", Symbol.Link, Tagged("添加转发节点", "ClientForwarded.Add", AddForwardedClientNodes)),
            SettingRow("节点组", "连同入口依赖一起复用。", Symbol.List, Tagged("复用节点组", "ClientGroups.Reuse", ReuseClientNodeGroup)));
        var external = SettingsGroup(
            SettingRow("现有配置", "沿用文件中的规则和 DNS，保留方案中的同名节点。", Symbol.Document, Action("读取现有配置", ReadClientSources)),
            SettingRow("分享链接", "预览并选择要添加的节点。", Symbol.Link, Tagged("导入分享链接", "ClientLinks.Import", ImportClientLinks)),
            SettingRow("订阅", "获取节点并预览差异，默认手动刷新。", Symbol.Sync, Tagged("添加订阅来源", "ClientSources.Add", AddClientSubscription)));
        resources.Visibility = external.Visibility = Visibility.Collapsed;
        Task Toggle(FrameworkElement target, FrameworkElement other)
        {
            other.Visibility = Visibility.Collapsed;
            target.Visibility = target.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
            return Task.CompletedTask;
        }
        page.Children.Add(Row(Action("已有资源 ▾", () => Toggle(resources, external)),
            Action("文件或链接 ▾", () => Toggle(external, resources)), Action("手动添加", () => EditNode(null))));
        page.Children.Add(resources);
        page.Children.Add(external);
    }

    private void DesignerConnections()
    {
        var nodes = scheme!["Nodes"]!.AsArray(); var regions = scheme["Layout"]!.Strings("region_groups").Where(r => nodes.Any(n => n!.Text("kind") == "entry" && n.Text("region_group") == r)).ToArray();
        page.Children.Add(SectionHeading("连接关系", Symbol.Link, "以下为方案中的候选路径；客户端决定实际选择。连接地址族与网站出口地址族分别标注。"));
        if (scheme.Flag("OutputRules.Enabled")) page.Children.Add(Text("此处展示源节点关系；导出时另应用筛选、命名和排序，最终节点及顺序请查看生成预览。", 14, true));
        if (nodes.Count == 0)
        {
            page.Children.Add(Card(Column(Text("先添加入口节点", 18),
                Action("返回节点", () => { GoToDesignerStep(1); return Task.CompletedTask; }, true))));
            return;
        }
        var unresolved = ClientTopology.Unassigned(scheme);
        if (unresolved.Count != 0)
            page.Children.Add(Text("需要确认入口组：" + string.Join("、", unresolved) +
                "。请先为入口选择地区，再为落地指定入口组。", 14));
        var connections = new List<UIElement>();
        foreach (var node in nodes.OfType<JsonObject>())
        {
            var key = node.Text("kind") == "landing" ? "transit_group" : "region_group";
            var choices = node.Text("kind") == "landing" ? regions : scheme["Layout"]!.Strings("region_groups");
            if (choices.Length == 0) continue;
            var choice = Choice("", node, key, choices.Select(r => (r, r)), preserveMissing: true); choice.MinWidth = 180; choice.Tag = "NodeGroup." + node.Text("name");
            choice.SelectionChanged += (_, _) => DirtyScheme(); connections.Add(SettingRow(node.Text("name"), node.Text("kind") == "landing" ? "选择连接的入口组" : "选择归属的入口地区", Symbol.Link, choice));
        }
        if (connections.Count != 0)
        {
            var editor = SettingsGroup(connections.ToArray());
            page.Children.Add(unresolved.Count == 0 ? Details("调整连接", editor) : editor);
        }
        page.Children.Add(SettingsGroup(SettingRow("业务分组", "选择各业务的默认出口", Symbol.List, Action("设置", EditBusinessGroups)), SettingRow("默认出口顺序", "选择优先使用的地区组或落地", Symbol.Sort, Action("调整", EditExitOrder))));
        if (regions.Length > 0) DesignerTopology();
    }
}
