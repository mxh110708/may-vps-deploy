using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private int SuggestPort(string instance, JsonObject plan, string component, JsonObject draft, JsonObject item) =>
        new InstancePorts(InstancePreferences.Read(store, instance)).Allocate(plan, InstanceState(instance), component, draft, item);

    private async Task EditResourceSettings(string instance, JsonObject plan)
    {
        var settings = InstancePreferences.Read(store, instance);
        var before = ArchiveStore.Fingerprint(settings);
        var stamp = ArchiveStore.Fingerprint(plan);
        var body = Column(Fields(Field("分组", settings, "Group"), Field("标签（逗号分隔）", settings, "Tags")),
            Field("可用端口（留空不限制）", settings, "Allowed"),
            Field("保留端口（优先排除）", settings, "Reserved"),
            Text("填写单个端口或区间，例如 443,22000-22100。应用于新建、换端口和重新启用的独立入站及转发。既有监听不重排。", 13, true),
            Text("自动选端口参考本地归档和最近一次健康检查。远端实际占用在执行时复核。", 13, true));
        var mappings = new List<(JsonObject Inbound, string Family, string Address, TextBox Field)>();
        foreach (var inbound in InstancePorts.Members(plan["InboundModel"] as JsonObject, "InboundModel"))
        {
            if (inbound.Text("Options.HopPorts") != "") continue;
            foreach (var (family, address) in ResourceEndpoints.Addresses(plan, inbound))
            {
                var value = settings["Mappings"]?[inbound.Text("Id") + "-" + family];
                var box = new TextBox { Header = inbound.Text("Name") + " · " + family + " · " + address,
                    PlaceholderText = "留空使用原地址和端口", Text = value.Text("Endpoint") };
                mappings.Add((inbound, family, address, box));
            }
        }
        var clear = new CheckBox { Content = "清除所有映射，包括旧地址的残留项" };
        if (mappings.Count > 0 || settings["Mappings"] != null)
        {
            var editor = Column(Text("只填写自己控制的外部入口 IP:端口，IPv6 请用 [地址]:端口。核心检查将使用该地址进行真实协议认证。保存不会改监听或 DNS，先复查入站再交付。跳跃端口不支持单端点映射。", 13, true), clear);
            foreach (var mapping in mappings) editor.Children.Add(mapping.Field);
            body.Children.Add(Details("独立入站的外部映射", editor));
        }
        var error = Text("", 13, true); body.Children.Add(error);
        var dialog = OperationDialog("实例资源设置 · " + plan.Text("Instance"), DialogScroll(body), "保存本地设置");
        dialog.PrimaryButtonClick += (_, args) =>
        {
            try
            {
                var updated = settings.DeepClone().AsObject();
                if (clear.IsChecked == true) updated.Remove("Mappings");
                else foreach (var (inbound, family, address, box) in mappings)
                {
                    var existing = settings["Mappings"]?[inbound.Text("Id") + "-" + family];
                    if (box.Text.Trim() == existing.Text("Endpoint")) continue;
                    ResourceEndpoints.Map(updated, inbound, family, address, box.Text);
                }
                InstancePreferences.Save(store, instance, updated, before, stamp);
            }
            catch (Exception ex) { args.Cancel = true; error.Text = SafeFailures.Describe(ex).Message; }
        };
        if (await ShowDialog(dialog) == ContentDialogResult.Primary) SelectPage(currentPage);
    }

    private void OpenInstanceResources(string relative)
    {
        resourceFilter.Clear();
        resourceFilter["Instance"] = relative;
        resourcePage = 0;
        SelectPage("resources");
    }

    private static string BatchStatus(JsonObject report)
    {
        var lines = (report["Rows"] as JsonArray ?? []).OfType<JsonObject>().Select(row =>
            row.Text("Instance") + " · " + row.Text("Component") + " · " + row.Text("Status") +
            (row.Text("Reason") == "" ? "" : "\n" + row.Text("Reason")) + "\n" + string.Join("、", row.Strings("Ids")) +
            (row.Text("Task") == "" ? "" : "\n任务 " + row.Text("Task")));
        return string.Join("\n\n", lines);
    }

    private async Task RunResourceBatch(IEnumerable<BatchSelection> selection, string action)
    {
        var runner = new ResourceBatch(store, coordinator);
        var plan = runner.Prepare(selection, action);
        try
        {
            var label = action switch { "Enable" => "启用", "Disable" => "停用", _ => "复查" };
            var body = Column(Text("按主机和组件依次执行。组件检查覆盖完整配置。首次异常即停止，已成功项不会自动撤销。未确认时先核对原任务。", 14, true));
            foreach (var step in plan.Steps)
            {
                body.Children.Add(Text(step.Instance + " · " + step.Component, 16));
                body.Children.Add(Text(string.Join("\n", step.Names.Zip(step.Ids, (name, id) => name + " · " + id))));
                body.Children.Add(Text(step.Review.Summary, 13, true));
            }
            var dialog = OperationDialog("审阅批量" + label, DialogScroll(body), "确认" + label);
            if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
            JsonObject? result = null;
            await RunBackground("批量" + label, async token =>
            {
                var progress = new Progress<TaskProgress>(ExecutionProgress);
                result = await Task.Run(() => runner.ExecuteAsync(plan, progress, token));
            });
            if (closing || result == null) return;
            SelectPage("resources");
            var done = OperationDialog("批量操作结果", DialogScroll(Text(BatchStatus(result))), "");
            done.PrimaryButtonText = "";
            await ShowDialog(done);
        }
        finally { ResourceBatch.Clear(plan); }
    }
}
