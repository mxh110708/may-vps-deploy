using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private SelectionComboBox Choice(string label, JsonObject model, string key, IEnumerable<(string Value, string Label)> choices, bool preserveMissing = false)
    {
        var box = new SelectionComboBox { FontFamily = InterfaceFont };
        box.Header = label; box.HorizontalAlignment = HorizontalAlignment.Stretch; box.MinHeight = 38; box.FontSize = 13;
        box.CornerRadius = new CornerRadius(6); box.BorderThickness = new Thickness(1); box.BorderBrush = Brush(Paint.InputBorder); box.Background = Brush(Paint.Input); box.Foreground = Brush(Paint.Text);
        DesktopTypography.Mark(box, TypeRole.Body, 14);
        foreach (var (value, title) in choices) box.Items.Add(new ComboBoxItem { Content = title, Tag = value, FontFamily = InterfaceFont, FontSize = box.FontSize });
        var selectedIndex = box.Items.Cast<ComboBoxItem>().ToList().FindIndex(i => (string)i.Tag == model.Text(key));
        box.SelectedIndex = preserveMissing ? selectedIndex : Math.Max(0, selectedIndex);
        if (preserveMissing && selectedIndex < 0) box.PlaceholderText = "请选择有效的入口组";
        if (box.SelectedItem is ComboBoxItem first) model[key] = (string)first.Tag;
        box.SelectionChanged += (_, _) => { if (box.SelectedItem is ComboBoxItem item) model[key] = (string)item.Tag; }; return box;
    }
    private async Task OperationSheet(OperationKind kind, JsonObject plan, string initialProtocol = "")
    {
        if (kind == OperationKind.Upgrade) { await UpgradeCore(plan); return; }
        if (kind == OperationKind.TuneNetwork) { SelectPage("network"); return; }
        if (kind == OperationKind.Komari) throw new OperationException("请从实例页选择具体的监控或访问组件。");
        var options = new JsonObject { ["Scope"] = kind == OperationKind.TuneNetwork ? "Network" : kind == OperationKind.Decommission ? "ManagedInstance" : "Protocol" };
        if (initialProtocol != "")
        {
            if (kind is not (OperationKind.ProtocolState or OperationKind.RotateCredentials) || !DeploymentPlans.Roles[..3].Contains(initialProtocol) || !ComponentInstallations.ProtocolInstalled(plan, initialProtocol)) throw new OperationException("协议维护目标已变化，请重新选择。");
            options["Protocol"] = initialProtocol;
        }
        var panel = Column(Text("选择本次操作范围，再审阅执行。", 14, true));
        if (kind is OperationKind.ProtocolState or OperationKind.RotateCredentials) panel.Children.Add(Choice("协议", options, "Protocol", DeploymentPlans.Roles[..3].Where(role => plan.Flag("ProtocolInventory." + role + ".Installed", plan.Text("Role") == role)).Select(role => (role, RoleLabel(role)))));
        if (kind == OperationKind.ProtocolState) panel.Children.Add(Choice("操作", options, "Action", [("Switch", "切换到此入口"), ("Enable", "启用"), ("Disable", "停用备用"), ("Uninstall", "卸载此协议")]));
        if (kind == OperationKind.Restore)
        {
            var directory = SafePath.Resolve(paths.Instance(selectedInstance!), "maintenance-backups");
            var backups = Directory.Exists(directory) ? Directory.EnumerateFiles(directory, "restore-metadata.json", SearchOption.AllDirectories).Select(ArchiveStore.ReadJson).Where(b => ProtocolRestores.Compatible(b, plan)).ToArray() : [];
            if (backups.Length == 0) throw new OperationException("没有兼容当前管理入口的协议专用恢复点。网络、主控和追加安装备份请从各自的恢复入口处理。");
            panel.Children.Add(Choice("恢复点", options, "Backup", backups.Select(b => (b.Text("RemoteBackup"), b.Text("CreatedAt")))));
            panel.Children.Add(Choice("恢复范围", options, "RestoreMode", [("ConfigOnly", "仅恢复协议配置"), ("Full", "恢复协议程序、文件与服务")])); panel.Children.Add(Text("仅限协议范围；SSH、网络、防火墙和监控保持当前配置。", 13, true));
        }
        if (kind == OperationKind.Decommission) { panel.Children.Add(Choice("退役级别", options, "Action", [("Disable", "停用受管协议与 Agent"), ("RemoveManaged", "卸载受管协议与 Agent")])); panel.Children.Add(Text("保留 SSH 和基础系统；主控与 Tunnel 不包含在此范围。", 13, true)); }
        var dialog = OperationDialog(kind switch { OperationKind.ProtocolState => "协议管理", OperationKind.RotateCredentials => "凭据轮换", OperationKind.TuneNetwork => "网络参数", OperationKind.Restore => "从备份恢复", _ => "实例退役" }, panel, "审阅");
        if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
        await Submit(new(kind, selectedInstance!, options));
    }
    private async Task AddManagedNodes()
    {
        var all = new List<(ClientProfiles.NodePair Node, JsonObject Plan, string Relative)>();
        foreach (var instance in store.ListInstances())
        {
            var status = InstanceLifecycle.Read(store, instance.RelativePath, instance.Plan); if (!status.Managed || status.NeedsRecovery) continue;
            var secretFile = SafePath.Resolve(paths.Instance(instance.RelativePath), InstanceFiles.Secrets); if (!File.Exists(secretFile)) continue;
            var secrets = store.ReadSecret(secretFile); all.AddRange(ClientProfiles.Nodes(instance.Plan, secrets).Select(n => (n, instance.Plan, instance.RelativePath))); secrets.Clear();
        }
        var candidates = all.DistinctBy(i => i.Node.Name).ToArray();
        var picker = new ManagedNodePicker(candidates.Select(i => i.Node), scheme!["Nodes"]!.AsArray().Select(n => n!.Text("name")).ToHashSet(StringComparer.Ordinal));
        var dialog = OperationDialog("选择节点", picker.Content, "添加 / 更新");
        dialog.IsPrimaryButtonEnabled = picker.Selected.Count != 0;
        picker.SelectionChanged += () => dialog.IsPrimaryButtonEnabled = picker.Selected.Count != 0;
        if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
        foreach (var item in candidates.Where(s => picker.Selected.Contains(s.Node.Name)))
        {
            var nodes = scheme!["Nodes"]!.AsArray();
            var index = nodes.ToList().FindIndex(n => n != null && (n.Text("name") == item.Node.Name || n["ManagedOrigin"] is JsonObject origin && origin.Text("Instance") == item.Relative && origin.Text("Role") == item.Node.Role && origin.Text("Family") == item.Node.Family && origin.Text("EgressFamily") == item.Node.EgressFamily && origin.Flag("Backup") == item.Node.IsBackup));
            var previous = index < 0 ? null : nodes[index];
            var node = new JsonObject { ["name"] = item.Node.Name, ["kind"] = item.Node.Role == "ShadowsocksLanding" ? "landing" : "entry", ["region_group"] = previous?.Text("region_group", "US-West-LA Entry") ?? "US-West-LA Entry", ["transit_group"] = previous?.Text("transit_group", item.Plan.Text("Shadowsocks.ClientTransitTag", "US-West-LA Entry")) ?? item.Plan.Text("Shadowsocks.ClientTransitTag", "US-West-LA Entry"), ["clash"] = item.Node.Clash.DeepClone(), ["sing_box"] = item.Node.SingBox.DeepClone(), ["ManagedOrigin"] = ManagedNodeSources.Origin(item.Relative, item.Node) };
            if (previous?["AuthorityName"] != null) node["AuthorityName"] = previous["AuthorityName"]!.DeepClone();
            node["Id"] = previous?.Text("Id", Guid.NewGuid().ToString("N")) ?? Guid.NewGuid().ToString("N");
            node["Egress"] = new JsonObject { ["Family"] = item.Node.EgressFamily, ["ExpectedAddress"] = ServerOutboundRouting.EgressAddress(item.Plan, item.Node.Role, item.Node.EgressFamily == "IPv6" ? item.Plan.Text("Shadowsocks.SecondaryIpv6Address") : item.Plan.Text("Server.IPv4")) };
            if (ServerOutboundRouting.Roles.Contains(item.Node.Role) && item.Plan.At("ServerOutbound." + item.Node.Role) is JsonObject route) node["ServerRoute"] = new JsonObject { ["Name"] = route.Text("Name"), ["Endpoint"] = route.Text("Endpoint"), ["DestinationRules"] = route["DestinationRules"]?.DeepClone(), ["AdditionalHopCount"] = (route["AdditionalHops"] as JsonArray)?.Count ?? 0 };
            if (index < 0) nodes.Add(node); else nodes[index] = node;
        }
        DirtyScheme();
    }
    private async Task ReadClientSources()
    {
        var selected = scheme ?? throw new OperationException("请先选择方案。"); var sources = new JsonObject { ["Clash"] = "", ["SingBox"] = "" }; var panel = new StackPanel { Spacing = 14 };
        foreach (var format in ClientSchemes.Formats(selected)) panel.Children.Add(FileField(format == "Clash" ? "Clash 来源文件" : "sing-box 来源文件", sources, format));
        panel.Children.Add(Text("读取节点，并沿用来源的规则、DNS 与高级设置。来源文件只读，导出位置在最后一步选择。", 14, true));
        var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, RequestedTheme = ElementTheme.Dark, Title = "读取现有配置", Content = panel, PrimaryButtonText = "读取", CloseButtonText = "取消" };
        if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
        var fingerprints = new JsonObject(); foreach (var format in ClientSchemes.Formats(selected)) { if (!File.Exists(sources.Text(format))) throw new OperationException("请选择存在的来源文件。"); fingerprints[format] = ClientSchemes.SourceFingerprint(sources.Text(format)); }
        JsonArray nodes = new();
        await RunBackground("读取来源配置", async token =>
            nodes = await workbench.ReadSourcesAsync(sources.Text("Clash"), sources.Text("SingBox"), token,
                selected["Layout"]!.Strings("region_groups")));
        var draft = ClientDraftState.WithSources(selected, sources, fingerprints, nodes);
        var added = draft["Nodes"]!.AsArray().Count - selected["Nodes"]!.AsArray().Count;
        var unresolved = ClientTopology.Unassigned(draft).Count;
        scheme = draft;
        GoToDesignerStep(unresolved > 0 ? 2 : 1);
        var summary = $"已添加 {added} 个节点，保留 {nodes.Count - added} 个同名节点的原设置。";
        if (unresolved > 0) summary += $"有 {unresolved} 个节点的入口组无法确认，请手动分配。";
        Show(summary, unresolved > 0 ? InfoBarSeverity.Warning : InfoBarSeverity.Success);
    }
    private async Task EditNode(int? index)
    {
        var activeScheme = scheme ?? throw new OperationException("请先选择方案。");
        var existing = index.HasValue ? activeScheme["Nodes"]!.AsArray()[index.Value]!.AsObject() : null;
        if (existing?["ForwardedOrigin"] != null || existing?["TcpChainOrigin"] != null || existing?["InboundOrigin"] != null || existing != null && VlessXhttp.IsNode(existing)) { await EditForwardedClientNode(existing); return; }
        if(existing!=null&&ClientSimpleLinks.IsNode(existing)){await EditClientStreamNode(existing);return;}
        if (existing != null && (existing["sing_box"] is JsonObject native && ClientStreamTransports.IsNative(native) || existing["clash"] is JsonObject paired && ClientStreamTransports.IsClash(paired))) { await EditClientStreamNode(existing); return; }
        string Read(string primary, string fallback, string defaultValue = "") => existing == null ? defaultValue : existing.Text(primary, existing.Text(fallback, defaultValue));
        var echLines = existing?.At("sing_box.tls.ech.config") as JsonArray;
        var model = new JsonObject { ["Name"] = existing?.Text("name") ?? "", ["Role"] = Read("clash.type", "sing_box.type") switch { "ss" or "shadowsocks" => "ShadowsocksLanding", "anytls" => "AnyTlsEntry", _ => "RealityEntry" }, ["Address"] = Read("clash.server", "sing_box.server"), ["Port"] = existing?.Number("clash.port", existing.Number("sing_box.server_port", 443)) ?? 443, ["Region"] = existing?.Text("region_group", "US-West-LA Entry") ?? "US-West-LA Entry", ["Transit"] = existing?.Text("transit_group", "US-West-LA Entry") ?? "US-West-LA Entry", ["Sni"] = Read("clash.servername", "clash.sni", Read("sing_box.tls.server_name", "sing_box.tls.server_name")), ["Uuid"] = Read("clash.uuid", "sing_box.uuid"), ["PublicKey"] = Read("clash.reality-opts.public-key", "sing_box.tls.reality.public_key"), ["ShortId"] = Read("clash.reality-opts.short-id", "sing_box.tls.reality.short_id"), ["Ech"] = existing?.Text("clash.ech-opts.config", echLines == null ? "" : string.Join("", echLines.Select(l => l!.ToString()).Where(l => !l.StartsWith("-----")))) ?? "", ["Method"] = Read("clash.cipher", "sing_box.method", "2022-blake3-aes-128-gcm") };
        var password = SecretField("密码 / SS2022 组合密钥", Read("clash.password", "sing_box.password"));
        model["Kind"] = existing?.Text("kind") ?? (model.Text("Role") == "ShadowsocksLanding" ? "landing" : "entry");
        model["EgressFamily"] = existing == null ? "Unknown" : ClientTopology.EgressFamily(existing);
        model["ExpectedAddress"] = existing?.Text("Egress.ExpectedAddress") ?? "";
        var uuid = SecretField("UUID", model.Text("Uuid"));
        var role = Choice("协议", model, "Role", DeploymentPlans.Roles[..3].Select(value => (value, RoleLabel(value)))); if (existing != null) role.IsEnabled = false;
        var kind = Choice("节点用途", model, "Kind", [("entry", "入口"), ("landing", "经入口连接的落地")]);
        var specifics = new StackPanel { Spacing = 16 }; var panel = Column(Fields(Field("节点名称", model, "Name"), role, Field("服务器地址", model, "Address"), Field("端口", model, "Port", numeric: true)), kind, specifics,
            Fields(Choice("网站出口地址族（不确定时保持未知）", model, "EgressFamily", [("Unknown", "未知 · 诊断时观测"), ("IPv4", "IPv4"), ("IPv6", "IPv6")]), Field("预期网站出口 IP（可选，用于诊断核验）", model, "ExpectedAddress"))); panel.MinWidth = 380;
        void Refresh()
        {
            specifics.Children.Clear();
            var isLanding = model.Text("Kind") == "landing";
            specifics.Children.Add(Choice(isLanding ? "连接的入口组" : "入口地区", model, isLanding ? "Transit" : "Region", activeScheme["Layout"]!.Strings("region_groups").Select(r => (r, r))));
            if (model.Text("Role") == "ShadowsocksLanding") { specifics.Children.Add(Field("Shadowsocks 方法", model, "Method")); specifics.Children.Add(password); }
            else { specifics.Children.Add(Field("SNI", model, "Sni")); if (model.Text("Role") == "RealityEntry") { specifics.Children.Add(uuid); specifics.Children.Add(Fields(Field("Reality 公钥", model, "PublicKey"), Field("short-id", model, "ShortId"))); } else { specifics.Children.Add(password); specifics.Children.Add(Field("ECH 客户端配置（未使用时留空）", model, "Ech")); } }
        }
        var explicitKind = false; var selectingKind = false;
        kind.SelectionChanged += (_, _) => { if (!selectingKind) explicitKind = true; Refresh(); };
        role.SelectionChanged += (_, _) =>
        {
            if (existing == null && !explicitKind)
            {
                var suggested = model.Text("Role") == "ShadowsocksLanding" ? "landing" : "entry";
                selectingKind = true;
                try { kind.SelectedItem = kind.Items.Cast<ComboBoxItem>().Single(item => item.Tag as string == suggested); }
                finally { selectingKind = false; }
            }
            Refresh();
        }; Refresh();
        var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, RequestedTheme = ElementTheme.Dark, Title = existing == null ? "添加节点" : "编辑节点", Content = new ScrollViewer { Content = panel, MaxHeight = 500 }, PrimaryButtonText = "保存", CloseButtonText = "取消" };
        if (await ShowDialog(dialog) != ContentDialogResult.Primary) { password.Password = ""; uuid.Password = ""; return; }
        model["Uuid"] = uuid.Password.Trim(); uuid.Password = "";
        if (model.Text("Name").Length is < 1 or > 120 || model.Text("Name").Any(char.IsControl) || model.Text("Address") == "" || model.Number("Port") is < 1 or > 65535) { password.Password = ""; throw new OperationException("请填写有效的名称、服务器地址和 1–65535 的端口。"); }
        if (activeScheme["Nodes"]!.AsArray().Where((_, i) => i != index).Any(n => n!.Text("name") == model.Text("Name"))) { password.Password = ""; throw new OperationException("节点名称已存在。"); }
        var fakePlan = new JsonObject { ["NodeName"] = model.Text("Name"), ["Role"] = model.Text("Role"), ["Server"] = new JsonObject { ["IPv4"] = model.Text("Address"), ["IPv6"] = "" }, ["Ports"] = new JsonObject { ["XrayPrimary"] = model.Number("Port"), ["AnyTlsPrimary"] = model.Number("Port"), ["LandingShadowsocks"] = model.Number("Port") }, ["Reality"] = new JsonObject { ["ServerName"] = model.Text("Sni") }, ["AnyTls"] = new JsonObject { ["ServerName"] = model.Text("Sni") }, ["Shadowsocks"] = new JsonObject { ["Method"] = model.Text("Method") } };
        var fakeSecrets = new JsonObject { ["Xray"] = new JsonObject { ["Uuid"] = model.Text("Uuid"), ["RealityClientKey"] = model.Text("PublicKey"), ["ShortId"] = model.Text("ShortId") }, ["AnyTls"] = new JsonObject { ["Password"] = password.Password, ["EchClientConfigPem"] = "-----BEGIN ECH CONFIGS-----\n" + model.Text("Ech") + "\n-----END ECH CONFIGS-----\n" }, ["Shadowsocks"] = new JsonObject { ["ServerKey"] = password.Password.Split(':')[0], ["PrimaryUserKey"] = password.Password.Contains(':') ? password.Password[(password.Password.IndexOf(':') + 1)..] : "" } };
        var pair = ClientProfiles.Nodes(fakePlan, fakeSecrets).First();
        if (model.Text("Role") == "AnyTlsEntry" && model.Text("Ech") == "") { pair.Clash.Remove("ech-opts"); pair.SingBox["tls"]!.AsObject().Remove("ech"); }
        pair.Clash["name"] = model.Text("Name"); pair.SingBox["tag"] = model.Text("Name");
        if (model.Text("Role") == "ShadowsocksLanding") { pair.Clash["password"] = password.Password; pair.SingBox["password"] = password.Password; }
        // Preserve legitimate advanced node settings when editing the fields exposed by this form.
        var clash = existing?["clash"]?.DeepClone().AsObject() ?? pair.Clash.DeepClone().AsObject(); var sing = existing?["sing_box"]?.DeepClone().AsObject() ?? pair.SingBox.DeepClone().AsObject();
        if (existing != null)
        {
            foreach (var field in new[] { "name", "server", "port", "uuid", "servername", "sni", "password", "cipher", "reality-opts.public-key", "reality-opts.short-id", "ech-opts.config" }) if (pair.Clash.At(field) is JsonNode value) clash.Put(field, value.DeepClone());
            foreach (var field in new[] { "tag", "server", "server_port", "uuid", "password", "method", "tls.server_name", "tls.reality.public_key", "tls.reality.short_id", "tls.ech.config" }) if (pair.SingBox.At(field) is JsonNode value) sing.Put(field, value.DeepClone());
            if (model.Text("Role") == "AnyTlsEntry" && model.Text("Ech") == "") { clash.Remove("ech-opts"); sing["tls"]!.AsObject().Remove("ech"); }
            if (existing.Text("kind") == "landing" && model.Text("Kind") == "entry")
            {
                if (clash.Text("dialer-proxy") == existing.Text("transit_group")) clash.Remove("dialer-proxy");
                if (sing.Text("detour") == existing.Text("transit_group")) sing.Remove("detour");
            }
        }
        var node = new JsonObject { ["Id"] = existing?.Text("Id", Guid.NewGuid().ToString("N")) ?? Guid.NewGuid().ToString("N"), ["name"] = model.Text("Name"), ["kind"] = model.Text("Kind"), ["region_group"] = model.Text("Region"), ["transit_group"] = model.Text("Transit"), ["clash"] = clash, ["sing_box"] = sing,
            ["Egress"] = new JsonObject { ["Family"] = model.Text("EgressFamily"), ["ExpectedAddress"] = model.Text("ExpectedAddress").Trim() } };
        if (existing?["AuthorityName"] != null) node["AuthorityName"] = existing["AuthorityName"]!.DeepClone();
        if (existing?["Source"] != null) { node["Source"] = existing["Source"]!.DeepClone(); node["Source"]!["Modified"] = ClientNodeImport.ConnectionFingerprint(node) != node.Text("Source.Fingerprint"); }
        if (existing?["ManagedOrigin"] is JsonObject origin && ClientNodeImport.ConnectionFingerprint(existing) == ClientNodeImport.ConnectionFingerprint(node)) node["ManagedOrigin"] = origin.DeepClone();
        if (existing != null && existing.Text("name") != node.Text("name")) ClientSchemes.RenameNodeReferences(activeScheme, existing.Text("name"), node.Text("name"));
        if (index.HasValue) activeScheme["Nodes"]!.AsArray()[index.Value] = node; else activeScheme["Nodes"]!.AsArray().Add(node); password.Password = ""; fakeSecrets.Clear(); DirtyScheme();
    }
    private async Task EditBusinessGroups()
    {
        var definitions = scheme!["Layout"]!["business_groups"]!.DeepClone().AsArray(); var panel = new StackPanel { Spacing = 14 }; var choices = new[] { scheme.Text("Layout.default_exit_group"), scheme.Text("Layout.direct_group") }.Concat(scheme["Layout"]!.Strings("region_groups")).Concat(scheme["Nodes"]!.AsArray().Where(n => n!.Text("kind") == "landing").Select(n => n!.Text("name"))).ToArray();
        foreach (var definition in definitions.OfType<JsonObject>()) panel.Children.Add(Choice(definition.Text("name"), definition, "default", choices.Select(c => (c, c))));
        var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, RequestedTheme = ElementTheme.Dark, Title = "业务默认出口", Content = new ScrollViewer { Content = panel, MaxHeight = 480 }, PrimaryButtonText = "保存", CloseButtonText = "取消" };
        if (await ShowDialog(dialog) == ContentDialogResult.Primary) { scheme["Layout"]!["business_groups"] = definitions; DirtyScheme(); }
    }
    private async Task EditExitOrder()
    {
        var members = scheme!["Layout"]!.Strings("default_exit_members").ToList(); var panel = new StackPanel { Spacing = 8 }; var list = new ListView { SelectionMode = ListViewSelectionMode.Single, ItemsSource = members.ToArray() }; panel.Children.Add(list);
        panel.Children.Add(Row(Action("上移", () => { var index = list.SelectedIndex; if (index > 0) { (members[index - 1], members[index]) = (members[index], members[index - 1]); list.ItemsSource = members.ToArray(); list.SelectedIndex = index - 1; } return Task.CompletedTask; }), Action("下移", () => { var index = list.SelectedIndex; if (index >= 0 && index < members.Count - 1) { (members[index + 1], members[index]) = (members[index], members[index + 1]); list.ItemsSource = members.ToArray(); list.SelectedIndex = index + 1; } return Task.CompletedTask; })));
        var dialog = new ContentDialog { XamlRoot = shell.XamlRoot, RequestedTheme = ElementTheme.Dark, Title = "默认出口顺序", Content = panel, PrimaryButtonText = "保存", CloseButtonText = "取消" };
        if (await ShowDialog(dialog) == ContentDialogResult.Primary) { scheme["Layout"]!["default_exit_members"] = new JsonArray(members.Select(m => (JsonNode?)JsonValue.Create(m)).ToArray()); DirtyScheme(); }
    }
    private async Task PublishClients()
    {
        var selected = scheme ?? throw new OperationException("请先选择方案。"); ClientPublishReview? review = null;
        await RunBackground("读取配置差异", async token => review = await workbench.PreviewPublishAsync(selected, selected.Text("Targets.Clash"), selected.Text("Targets.SingBox"), token));
        if (review == null || !await ConfirmAsync(new("审阅配置导出差异", ClientPublishReviewText(review)), CancellationToken.None)) return;
        await RunBackground("导出配置文件", token => { token.ThrowIfCancellationRequested(); workbench.PublishReviewed(selected, review); workbench.Save(selected); RememberScheme(); Show("所选配置已导出，方案与导出位置已保存，恢复副本与事务记录已保留。", InfoBarSeverity.Success); return Task.CompletedTask; });
    }
    private void ApplyWheelSettings() =>
        wheel.Configure(settings.Text("WheelMode", "Smooth"), settings.Text("WheelDistance", "Normal"));

    private UIElement WheelSettings()
    {
        var model = new JsonObject
        {
            ["WheelMode"] = settings.Text("WheelMode", "Smooth"),
            ["WheelDistance"] = settings.Text("WheelDistance", "Normal")
        };
        SelectionComboBox Option(string key, string label, (string, string)[] options)
        {
            var box = Choice("", model, key, options);
            box.Tag = key;
            box.MinWidth = 150;
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(box, label);
            return box;
        }

        var mode = Option("WheelMode", "滚动方式", [("Smooth", "平滑"), ("Quick", "快速"), ("Direct", "即时"), ("System", "系统默认")]);
        var distance = Option("WheelDistance", "每格距离", [("Normal", "标准"), ("Short", "较短"), ("Long", "较长")]);
        distance.IsEnabled = model.Text("WheelMode") != "System";
        var reverting = false;
        void Save(object sender, SelectionChangedEventArgs args)
        {
            if (reverting) return;
            var box = (SelectionComboBox)sender;
            var key = (string)box.Tag;
            var previous = settings.Text(key, key == "WheelMode" ? "Smooth" : "Normal");
            settings[key] = model.Text(key);
            try { SaveSettings(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationException)
            {
                settings[key] = previous;
                reverting = true;
                try { box.SelectedItem = box.Items.OfType<ComboBoxItem>().FirstOrDefault(i => (string)i.Tag == previous) ?? box.Items[0]; }
                finally { reverting = false; }
                Show("滚轮设置无法保存，请检查私人归档目录。", InfoBarSeverity.Warning);
                return;
            }
            ApplyWheelSettings();
            distance.IsEnabled = model.Text("WheelMode") != "System";
        }
        mode.SelectionChanged += Save;
        distance.SelectionChanged += Save;
        return SettingsGroup(
            SettingRow("滚动方式", "仅调整主页面的鼠标滚轮。即时模式关闭滑行动画。", Symbol.Switch, mode),
            SettingRow("每格距离", "结合 Windows 的滚动行数调整。可在此页直接试滚。", Symbol.Up, distance));
    }

    private void Settings()
    {
        page.Children.Add(GroupLabel("外观"));
        var appearance = Choice("", settings, "Appearance", [("Dark", "深色"), ("Light", "浅色")]); appearance.MinWidth = 150; appearance.Tag = "Appearance"; Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(appearance, "颜色模式");
        appearance.SelectionChanged += (_, _) => SetAppearance(settings.Text("Appearance"), true);
        page.Children.Add(SettingsGroup(SettingRow("颜色模式", "切换深色与浅色界面", Symbol.Setting, appearance), FontSetting()));
        page.Children.Add(GroupLabel("文字大小")); page.Children.Add(TypographySettings());
        page.Children.Add(GroupLabel("鼠标滚轮")); page.Children.Add(WheelSettings());
        page.Children.Add(GroupLabel("窗口启动")); page.Children.Add(WindowPlacementSetting());
        page.Children.Add(GroupLabel("关闭设置")); page.Children.Add(CloseBehaviorSetting());
        var check = new ToggleSwitch { Tag = "AutoCheckUpdates", IsOn = settings.Flag("AutoCheckUpdates"), OnContent = "", OffContent = "", MinWidth = 0, Width = 48 }; check.Toggled += (_, _) => { settings["AutoCheckUpdates"] = check.IsOn; SaveSettings(); };
        page.Children.Add(GroupLabel("更新"));
        page.Children.Add(SettingsGroup(
            SettingRow("自动检查更新", "在启动应用时检查正式版本", Symbol.Sync, check),
            SettingRow("检查更新", "安装新版后自动重新打开应用", Symbol.Download, Action("检查更新", () => CheckUpdates(false)))));
        var proxy = Field("代理地址（可留空）", settings, "UpdateProxy"); proxy.LostFocus += (_, _) => SaveSettings();
        page.Children.Add(Details("更新连接", Card(Column(proxy, Text("此地址仅供应用下载更新使用。", 12, true)))));
        page.Children.Add(GroupLabel("数据与配置"));
        page.Children.Add(SettingsGroup(
            PrivateDirectorySetting(),
            SettingRow("卸载数据处理", "卸载时可选择保留归档和本地配置，或彻底删除应用数据", Symbol.Delete, Text("卸载时选择", 12, true))));
        var version = ArchiveStore.ReadJson(paths.Resolve("config/application.json")).Text("version");
        page.Children.Add(GroupLabel("关于"));
        var appIcon = new Image { Name = "AboutApplicationIcon", Width = 32, Height = 32, Source = new Microsoft.UI.Xaml.Media.Imaging.SvgImageSource(new Uri("ms-appx:///assets/gui/app.svg")) };
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(appIcon, "May VPS Manager 应用图标");
        page.Children.Add(SettingsGroup(SettingRow("May VPS Manager", "Windows 桌面应用", appIcon, Text("v" + version, 13, true))));
    }
    private void SaveSettings() => ArchiveStore.WriteJson(paths.Resolve("private/desktop-settings.json"), settings);
}
