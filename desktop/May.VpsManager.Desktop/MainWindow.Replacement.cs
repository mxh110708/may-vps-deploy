using System.Text.Json.Nodes;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private async Task ReplacementSheet(string source)
    {
        var other = store.ListInstances().Where(i => i.RelativePath != source)
            .Select(i => (i.RelativePath, InstanceReplacement.Label(i.RelativePath))).ToArray();
        var selection = new JsonObject();
        var target = Choice("接替实例", selection, "Target", other, preserveMissing: true);
        target.Tag = "Replacement.Target";
        target.PlaceholderText = other.Length == 0 ? "暂无其他实例，请先部署或接入新机" : "请选择另一台已归档的 VPS";
        var content = Column(Text("原实例 · " + InstanceReplacement.Label(source), 17), target,
            Text("新机使用独立的实例身份和 SSH 信任。预览只读取本地归档，不连接服务器，不修改方案、白名单或默认出口。", 14, true),
            Text("如果只是调整客户端默认出口，请到“配置设计 → 连接与分组”修改方案。远端写入为 0，无需换机。", 14, true));
        if (SchemeChanged) content.Children.Add(Text("当前有未保存的方案。预览只包含已保存的内容。"));
        var choose = OperationDialog("预览换机影响", DialogScroll(content), "查看影响");
        choose.IsPrimaryButtonEnabled = false;
        target.SelectionChanged += (_, _) => choose.IsPrimaryButtonEnabled = selection.Text("Target") != "";
        while (await ShowDialog(choose) == ContentDialogResult.Primary)
        {
            var destination = selection.Text("Target");
            ReplacementReview? review = null;
            await RunBackground("读取本地依赖", async token =>
            {
                review = await Task.Run(() => InstanceReplacement.Preview(store, source, destination), token);
                token.ThrowIfCancellationRequested();
            });
            var result = OperationDialog("换机影响 · 只读", DialogScroll(ReplacementContent(review!)), "");
            result.SecondaryButtonText = "重新选择";
            result.CloseButtonText = "完成";
            if (await ShowDialog(result) != ContentDialogResult.Secondary) return;
        }
    }

    private StackPanel ReplacementContent(ReplacementReview review)
    {
        var content = Column(Text(review.Source + " → " + review.Target, 18),
            Text("本次预览 · 本地写入 0 · 远端写入 0", 14, true));
        if (review.Blockers.Count != 0)
        {
            content.Children.Add(Text("先处理未确认事务或不完整归档", 17));
            foreach (var reason in review.Blockers) content.Children.Add(Text("• " + reason));
        }
        if (review.Checks.Count != 0)
        {
            content.Children.Add(Text("需要人工核对", 17));
            foreach (var check in review.Checks) content.Children.Add(Text("• " + check));
        }
        foreach (var group in review.Impacts.GroupBy(i => i.Category))
        {
            var items = new StackPanel { Spacing = 12 };
            foreach (var item in group)
                items.Children.Add(SectionHeading(item.Name, Symbol.Link, item.Owner + " · " + item.Reason));
            content.Children.Add(Details(group.Key + " · " + group.Count() + " 项", items));
        }
        content.Children.Add(Text("切换与恢复顺序", 17));
        content.Children.Add(Text("1. 核对新机身份、服务、入口白名单和实际出口。保留原机与可恢复的旧配置。"));
        content.Children.Add(Text("2. 分别审阅受影响的服务器设置与客户端方案。先在副本中验证新路径，再切换默认出口，并复测共用线路。"));
        content.Children.Add(Text("3. 失败时先核对事务状态，只恢复已变更的组件或客户端文件。原机退役需另行审阅。"));
        content.Children.Add(Text("仅覆盖本地已归档关系。地址命中不证明归属。未检查外部文件内容、DNS、服务商防火墙或正在运行的客户端。", 13, true));
        return content;
    }
}
