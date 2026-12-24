using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private Action LoadInstances()
    {
        var issues = new List<string>();
        var instances = store.ScanInstances(issues.Add).ToArray();
        return () => Instances(instances, issues);
    }

    private void Instances((string RelativePath, JsonObject Plan)[] instances, List<string> issues)
    {
        if (issues.Count != 0)
            page.Children.Add(Card(Column(Text($"有 {issues.Count} 份实例计划无法读取", 16),
                Details("查看归档与原因", Column(issues.Select(issue => (UIElement)Text(issue, 13, true)).ToArray())))));
        if (instances.Length == 0)
        {
            page.Children.Add(SectionHeading(issues.Count == 0 ? "还没有实例归档" : "暂时没有可读的实例计划", Symbol.World, "根据服务器当前状态选择下一步。"));
            page.Children.Add(DeploymentChoices());
            return;
        }
        var selection = new JsonObject(); var picker = Choice("选择实例", selection, "Instance", instances.Select(instance => (instance.RelativePath, instance.Plan.Text("Provider") + " / " + instance.Plan.Text("Instance"))));
        var details = new StackPanel { Spacing = 20 }; page.Children.Add(picker); page.Children.Add(details);
        picker.SelectionChanged += (_, _) =>
        {
            if (picker.SelectedItem is not ComboBoxItem item) return;
            selectedInstance = (string)item.Tag; details.Children.Clear(); var plan = instances.First(x => x.RelativePath == selectedInstance).Plan;
            var relative = selectedInstance;
            InstanceStatus status;
            try { status = InstanceLifecycle.Read(store, relative, plan); }
            catch (Exception error) when (error is OperationException or IOException or UnauthorizedAccessException
                                           or System.Text.Json.JsonException or InvalidOperationException)
            {
                details.Children.Add(Card(Text(relative + " 的部署状态或待恢复记录无法读取。请核对归档后再维护。")));
                return;
            }
            details.Children.Add(Card(Column(SectionHeading(plan.Text("NodeName"), Symbol.World, string.Join(" + ", DeploymentPlans.Purposes(plan).Select(RoleLabel))), Text(plan.Text("Server.IPv4") + (plan.Text("Server.IPv6") == "" ? "" : " / " + plan.Text("Server.IPv6")), 14, true), Text(status.Label, 14, true))));
            var links = Action("查看关联资源", () => { OpenInstanceResources(relative); return Task.CompletedTask; });
            var settingsButton = Action("资源设置", () => EditResourceSettings(relative, plan));
            settingsButton.IsEnabled = !status.NeedsRecovery;
            details.Children.Add(Fields(links, settingsButton));
            IReadOnlyList<(string Kind, string Id, string Name)> pendingLinks;
            try { pendingLinks = InstanceLifecycle.PendingLinks(store, relative); }
            catch (Exception e) when (e is OperationException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidOperationException)
            {
                details.Children.Add(Card(Text("线路或隧道归档无法核对。请先检查运维资源中的归档提示，暂不开放实例变更。")));
                return;
            }
            var needsRecovery = status.NeedsRecovery || pendingLinks.Count != 0;
            if (!status.Managed || needsRecovery)
            {
                var followup = Column(Text(needsRecovery ? "先核对未完成事务" : "继续未完成草稿", 18));
                if (status.LastError != "") followup.Children.Add(Text(status.LastError));
                if (needsRecovery)
                {
                    followup.Children.Add(Text("先核对实际状态。确认丢失时不要重放原任务，恢复前请审阅涉及的实例与组件。", 14, true));
                    var address = InstanceState(relative)["AddressChangeTransaction"] as JsonObject;
                    if (address != null)
                        followup.Children.Add(Action("恢复换址", () => Submit(new(OperationKind.InstanceAddress, address.Text("OwnerInstance"),
                            new JsonObject { ["Action"] = "Recover", ["Id"] = address.Text("Id") })), true));
                    else if (pendingLinks.Count > 0)
                    {
                        foreach (var link in pendingLinks)
                        {
                            var action = link.Kind == "Chain"
                                ? Action("核对线路恢复", () => TcpChainSheet(relative, plan, link.Id))
                                : Action("恢复两端隧道", () => WireGuardSheet(relative, plan, link.Id));
                            followup.Children.Add(Trailing(Text(link.Name), action));
                        }
                    }
                    else followup.Children.Add(Action("核对恢复状态", () => Submit(new(OperationKind.Recover, relative, new())), true));
                }
                else if (status.CanContinue)
                {
                    followup.Children.Add(Text(status.NextAction == "" ? "继续使用已保存的计划。请核对实例与上次任务。" : status.NextAction, 14, true));
                    followup.Children.Add(Action(status.ContinueKind == OperationKind.ResumeImport ? "继续接入" : "继续部署",
                        () => Submit(new(status.ContinueKind, relative, new())), true));
                }
                else followup.Children.Add(Text("此归档没有可继续的部署计划，请先核对归档和服务器现状。", 14, true));
                details.Children.Add(Card(followup));
            }
            if (status.Managed && !needsRecovery)
                AddInstanceMaintenance(details, relative, plan, InstanceState(relative));
            else if (status.Managed)
                details.Children.Add(ReplacementRow(relative));
            var delete = Action("删除实例", () => DeleteInstance(relative)); delete.IsEnabled = !needsRecovery;
            details.Children.Add(SettingsGroup(SettingRow("删除本地实例", needsRecovery ? "先处理未确认事务，之后可删除本地归档" : "删除此实例的全部本地受管文件；审阅后执行", Symbol.Delete, delete)));
        };
        var selectionIndex = Math.Max(0, Array.FindIndex(instances, x => x.RelativePath == selectedInstance)); if (picker.SelectedIndex == selectionIndex) picker.SelectedIndex = -1; picker.SelectedIndex = selectionIndex;
    }

    private Grid ReplacementRow(string relative)
    {
        var preview = Action("预览换机影响", () => ReplacementSheet(relative));
        preview.Tag = "Replacement.Open";
        return SettingRow("用另一台 VPS 替换此实例", "只读核对客户端、下一跳、线路和白名单，不切换流量或退役原机。",
            Symbol.World, preview);
    }

    private void AddInstanceMaintenance(StackPanel details, string relative, JsonObject plan, JsonObject state)
    {
        var usage = InstanceFeatureUsage.Read(plan, state);
        details.Children.Add(GroupLabel("日常维护"));
        details.Children.Add(SettingsGroup(
            SettingRow("健康检查", "读取服务、监听与管理入口的当前状态", Symbol.Sync, Action("检查", () => Submit(new(OperationKind.HealthAudit, relative, new())))),
            SettingRow("证书与运维资源", "核对证书到期、共享使用者和变更影响", Symbol.Library, Action("查看资源", () =>
            {
                resourceFilter["Instance"] = relative;
                resourceFilter["Kind"] = "";
                resourceFilter["Query"] = "";
                resourceFilter["Attention"] = false;
                resourcePage = 0;
                SelectPage("resources");
                return Task.CompletedTask;
            })),
            SettingRow("代理协议", "启用、停用、切换或卸载已安装的协议", Symbol.Setting, Action("协议管理", () => OperationSheet(OperationKind.ProtocolState, plan))),
            SettingRow("追加代理协议", "安装尚未安装的协议，保留已有服务", Symbol.Add, Action("添加协议", () => ChooseInstallation(plan))),
            SettingRow("代理核心", "审阅要升级的 Xray 或 sing-box 组件与版本", Symbol.Download, Action("升级核心", () => OperationSheet(OperationKind.Upgrade, plan))),
            SettingRow("协议凭据", "轮换正在运行的协议凭据", Symbol.Permissions, Action("凭据轮换", () => OperationSheet(OperationKind.RotateCredentials, plan)))));

        AddHealthSummary(details, state);
        AddAdvancedServices(details, relative, plan, usage);
        var controls = MonitoringControls(plan, state);
        if (usage.HasMonitoring)
        {
            details.Children.Add(GroupLabel("监控与访问"));
            details.Children.Add(controls);
        }
        else details.Children.Add(Details("安装监控与访问组件", controls));

        details.Children.Add(Details("换机与地址变更", SettingsGroup(
            ReplacementRow(relative),
            SettingRow("同一台 VPS 更换地址", "仅适用于原 SSH 主机身份不变的实例。重装或换机请独立接入。",
                Symbol.World, Action("修改地址", () => InstanceAddressSheet(relative, plan))))));
        details.Children.Add(Details("恢复与后续操作", SettingsGroup(
            SettingRow("未完成任务", "核对事务状态，再选择恢复操作", Symbol.Sync, Action("核对", () => Submit(new(OperationKind.Recover, relative, new())))),
            SettingRow("协议备份", "从明确选择的协议备份恢复", Symbol.Library, Action("从备份恢复", () => OperationSheet(OperationKind.Restore, plan))),
            SettingRow("实例退役", "停用或移除受管协议与 Agent", Symbol.Delete, Action("审阅退役", () => OperationSheet(OperationKind.Decommission, plan))))));
    }

    private void AddAdvancedServices(StackPanel details, string relative, JsonObject plan, InstanceFeatureUsage usage)
    {
        var configured = new List<UIElement>();
        var unused = new List<UIElement>();
        void Add(bool visible, string label, string note, Symbol icon, FrameworkElement button) =>
            (visible ? configured : unused).Add(SettingRow(label, note, icon, button));

        Add(usage.HasInboundResources, "通用多入站", $"已归档 {usage.Inbounds} 个入站，管理监听、用户、证书和出站",
            Symbol.AllApps, Action("管理入站", () => InboundsSheet(relative, plan)));
        Add(usage.ManagedCertificateCount > 0, "托管证书", $"已托管 {usage.ManagedCertificateCount} 张，管理申请、续期和部署",
            Symbol.Permissions, Action("证书自动化", () => CertificatesSheet(relative, plan)));
        foreach (var role in ServerOutboundRouting.Roles.Where(r => ComponentInstallations.ProtocolInstalled(plan, r)))
        {
            var route = plan.At("ServerOutbound." + role) as JsonObject;
            var description = route == null ? "指定服务器下一跳，执行前审阅并备份" :
                route.Text("Name") + " · " + route.Text("EgressFamily") + "\n" + ServerOutboundRouting.SourcesSummary(store, route);
            Add(route != null, ServerOutboundRouting.Label(role) + " · 固定下一跳", description, Symbol.Forward,
                Row(Action("配置出站", () => ServerOutboundSheet(relative, plan, role)), Action("分类规则库", ServerRuleSetLibrary)));
        }
        Add(usage.TcpRules > 0, "独立 TCP 端口转发", ForwardSummary(plan["TcpForwarding"] as JsonObject, usage.TcpRules),
            Symbol.Forward, Action("管理转发", () => TcpForwardSheet(relative, plan)));
        Add(usage.UdpRules > 0, "独立 UDP 端口转发", ForwardSummary(plan["UdpForwarding"] as JsonObject, usage.UdpRules),
            Symbol.Forward, Action("管理 UDP 转发", () => UdpForwardSheet(relative, plan)));
        var relay = NetworkExtras.Record(store, relative, "nft");
        var relayCount = (relay.At("Live.Config.Rules") as JsonArray)?.Count ?? 0;
        Add(relayCount > 0 || relay.Flag("Pending"), "nftables 高性能转发",
            relay.Flag("Pending") ? "上次变更待核对" : $"已记录 {relayCount} 条规则 · 固定 IPv4 目标，支持 TCP 和 UDP",
            Symbol.Forward, Action("管理内核转发", () => ExtraSheet("nft", relative)));
        Add(usage.Tunnels > 0, "WireGuard 实例间隧道", $"已配置 {usage.Tunnels} 条，管理双端通道和恢复",
            Symbol.Link, Action("管理隧道", () => WireGuardSheet(relative, plan)));
        Add(usage.Chains > 0, "跨实例线路编排", $"已关联 {usage.Chains} 条，管理前置、中转和落地",
            Symbol.Link, Action("管理线路", () => TcpChainSheet(relative, plan)));

        if (configured.Count > 0)
        {
            details.Children.Add(GroupLabel("已配置的服务与线路"));
            details.Children.Add(SettingsGroup(configured.ToArray()));
        }
        if (unused.Count > 0)
            details.Children.Add(Details($"更多服务与线路（{unused.Count}）", SettingsGroup(unused.ToArray())));
    }

    private static string ForwardSummary(JsonObject? config, int count) => count == 0
        ? "按需配置监听、来源白名单和转发目标"
        : $"已保存 {count} 条，已启用 {TcpForwarding.Rules(config).Count(r => r.Flag("Enabled"))} 条。运行状态需另行核对。";

    private void AddHealthSummary(StackPanel details, JsonObject state)
    {
        var health = state["HealthReport"] as JsonObject;
        if (health?["Checks"] is JsonArray checks)
        {
            var report = Column(Text(health.Text("Status") == "Passed" ? "最近健康检查 · 核对通过" : "最近健康检查 · 有待处理项", 18));
            foreach (var check in checks.Where(c => health.Text("Status") == "Passed" || c!.Text("Status") != "Passed")) report.Children.Add(Trailing(Text(check!.Text("Name") + " · " + check.Text("Message"), 13, true), Text(check.Text("Status") == "Passed" ? "通过" : "需核对", 13)));
            if (health.Text("Status") == "Passed") details.Children.Add(Details("健康检查结果", Card(report)));
            else
            {
                var passed = checks.Where(c => c!.Text("Status") == "Passed").ToArray();
                if (passed.Length > 0) report.Children.Add(Details("已通过的检查", Column(passed.Select(c => (UIElement)Text(c!.Text("Name") + " · 核对通过", 13, true)).ToArray())));
                details.Children.Insert(1, Card(report));
            }
        }
    }
}
