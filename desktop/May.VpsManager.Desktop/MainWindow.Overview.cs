using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private Button PageLink(string label, string id, bool accent = false) =>
        Action(label, () => RequestPage(id), accent);

    private Button DeploymentChoice(bool existing, bool accent = false) =>
        Action(existing ? "接入已有 VPS" : "部署新 VPS", () =>
        {
            if (currentPage == "deploy" && deploymentForm.Flag("Existing") == existing) return Task.CompletedTask;
            deploymentForm["Existing"] = existing;
            SelectPage("deploy");
            return Task.CompletedTask;
        }, accent);

    private Border DeploymentChoices() => SettingsGroup(
        SettingRow("新购或重装的服务器", "适用于空白的 Debian 服务器。先填写连接信息，再审阅安装计划。",
            Symbol.Add, DeploymentChoice(false)),
        SettingRow("已有业务的服务器", "核对现有服务和 SSH 身份，保留原配置。已受管的服务器请从实例页维护。",
            Symbol.Library, DeploymentChoice(true)));

    private Button SchemeShortcut(int? archives)
    {
        if (scheme != null) return PageLink("继续编辑", "clients", true);
        if (archives == 0) return Action("创建方案", CreateScheme, true);
        return PageLink("打开配置设计", "clients");
    }

    private static Border ArchiveCard(string title, Symbol icon, int? count, string detail, Button action)
    {
        var number = Text(count?.ToString() ?? "—", 32);
        number.HorizontalAlignment = HorizontalAlignment.Right;
        var header = new Grid { ColumnSpacing = 12 };
        header.ColumnDefinitions.Add(new());
        header.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        var label = SectionHeading(title, icon);
        label.VerticalAlignment = VerticalAlignment.Center;
        header.Children.Add(label);
        Grid.SetColumn(number, 1);
        header.Children.Add(number);
        var content = new Grid { RowSpacing = 12 };
        content.RowDefinitions.Add(new() { Height = GridLength.Auto });
        content.RowDefinitions.Add(new());
        content.RowDefinitions.Add(new() { Height = GridLength.Auto });
        content.Children.Add(header);
        var explanation = Text(detail, 13, true);
        Grid.SetRow(explanation, 1);
        content.Children.Add(explanation);
        Grid.SetRow(action, 2);
        content.Children.Add(action);
        return Card(content);
    }

    private Action LoadOverview() => LoadOverview(null);

    private Action LoadOverview(List<string>? startupInstances)
    {
        // A busy history or inaccessible archive should not hide unrelated starting points.
        int? instances = null, archives = null;
        JsonObject? last = null;
        var unavailable = new List<string>();
        void ReadSection(string name, System.Action read)
        {
            try { read(); }
            catch (Exception error) when (error is OperationException or IOException or UnauthorizedAccessException
                                          or System.Text.Json.JsonException or InvalidOperationException)
            {
                unavailable.Add(name);
            }
        }
        ReadSection("实例归档", () =>
        {
            var incomplete = false;
            var count = 0;
            foreach (var instance in store.ScanInstances(_ => incomplete = true))
            {
                startupInstances?.Add(instance.RelativePath);
                count++;
            }
            instances = count;
            if (incomplete) unavailable.Add("部分实例计划（在实例页查看原因）");
        });
        ReadSection("方案归档", () => archives = workbench.CountArchives());
        ReadSection("任务记录", () => last = new TaskHistory(store).Read().LastOrDefault());

        string? accessNotice = null;
        ReadSection("使用者授权", () =>
        {
            var book = new LocalAccess(store).Read();
            var notices = book.Grants.Count(g => g.State != "Revoked" &&
                UsageLedger.Status(g, DateTimeOffset.UtcNow) is not ("有效" or "服务器限制" or "仅提醒"));
            if (book.Busy || notices > 0)
                accessNotice = (book.Busy ? "有未确认变更。 " : "") + notices + " 项需核对期限、暂停状态或采样。";
        });
        return () => Overview(instances, archives, last, accessNotice, unavailable);
    }

    private void Overview(int? instances, int? archives, JsonObject? last, string? accessNotice, List<string> unavailable)
    {
        var firstVisit = instances == 0 && archives == 0 && scheme == null && last == null && unavailable.Count == 0;
        if (firstVisit) caption.Text = "可以先在本地试做一份配置，也可以从下方选择服务器部署方式。";

        var attention = last != null && RequiresReview(last);
        if (attention) page.Children.Add(RecentTask(last!));
        if (accessNotice != null)
            page.Children.Add(SettingsGroup(SettingRow("使用者与授权", accessNotice, Symbol.People, PageLink("查看待办", "access"))));

        var clientDetail = scheme != null
            ? (SchemeChanged ? "有未保存的修改，返回后可继续编辑。" : "返回当前方案，继续设计或导出。")
            : archives switch
            {
                null => "暂时无法读取方案目录，请核对私人数据位置。",
                0 => "无需连接 VPS。添加入口和可选落地，生成 sing-box 或 Clash 配置。",
                _ => "查看已保存的方案，调整节点、连接和导出目标。"
            };
        var client = ArchiveCard("配置方案", Symbol.Link, archives, clientDetail, SchemeShortcut(archives));
        var server = ArchiveCard("实例归档", Symbol.World, instances, instances switch
        {
            null => "暂时无法读取实例目录，请核对私人数据位置。",
            0 => "部署或接入后，可在这里维护组件、核对状态和恢复任务。",
            _ => "选择实例继续草稿、检查状态或维护已部署的组件。"
        }, PageLink("查看实例", "instances"));
        page.Children.Add(Fields(client, server));

        if (archives > 0 || instances > 0)
        {
            var actions = new List<UIElement>();
            if (archives > 0)
                actions.Add(SettingRow("检查一条线路", "选择已保存的入口和可选落地，定位连接失败的阶段。",
                    Symbol.Find, PageLink("线路诊断", "diagnostics")));
            if (instances > 0)
                actions.Add(SettingRow("变更前检查", "查看资源使用者和证书到期时间。",
                    Symbol.Library, PageLink("运维资源", "resources")));
            actions.Add(SettingRow("持续监测", "读取 May Monitor 的最近指标。", Symbol.View, PageLink("查看监测", "monitoring")));
            page.Children.Add(SettingsGroup(actions.ToArray()));
        }

        page.Children.Add(GroupLabel("添加服务器"));
        page.Children.Add(DeploymentChoices());
        if (last != null && !attention) page.Children.Add(RecentTask(last));
        if (unavailable.Count > 0)
            Show("暂时无法读取" + string.Join("、", unavailable) + "。请核对私人数据目录或稍后重试。", InfoBarSeverity.Warning);
    }

    private static bool RequiresReview(JsonObject record) =>
        (TaskOutcome)record.Number("Outcome") is TaskOutcome.Running or TaskOutcome.NeedsRecovery;

    private Border RecentTask(JsonObject record)
    {
        var outcome = (TaskOutcome)record.Number("Outcome");
        var title = "最近任务 · " + KindLabel((OperationKind)record.Number("Kind")) + " · " + OutcomeLabel(outcome);
        var detail = LocalTime(record.Text("StartedAt"));
        if (record.Text("Stage") != "") detail += " · " + StageLabel(record.Text("Stage"));
        if (RequiresReview(record))
            detail += "。先核对实例和任务记录，避免重复执行。";
        return SettingsGroup(SettingRow(title, detail, Symbol.Clock, PageLink("查看记录", "records")));
    }
}
