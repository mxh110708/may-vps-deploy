using System.Text.Json.Nodes;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private JsonObject? draftDiagnostic;

    private void ChoosePath(JsonObject selected, DiagnosticPathSelection path, bool inEditor)
    {
        var entry = Choice("具体入口", diagnosticSelection, "Entry",
            path.Entries.Select(n => (n.Key, n.Region + " / " + n.Name)), preserveMissing: true);
        entry.Tag = "Diagnostics.Entry";
        entry.PlaceholderText = "请选择具体入口";
        var landing = Choice("客户端落地", diagnosticSelection, "Landing",
            new[] { ("", "仅使用入口") }.Concat(path.Landings.Select(n => (n.Key, n.Name))), preserveMissing: true);
        landing.Tag = "Diagnostics.Landing";
        landing.PlaceholderText = "请重新选择出口";
        landing.IsEnabled = path.Entry != null;
        void Changed()
        {
            diagnosticSelection.Remove("History");
            Navigate(inEditor ? "clients" : "diagnostics");
        }
        entry.SelectionChanged += (_, _) => Changed();
        landing.SelectionChanged += (_, _) => Changed();

        var controls = Column(SectionHeading("本次检查路径", Symbol.Link,
            "仅用于诊断，不改变默认出口或正在使用的客户端。"), Fields(entry, landing), Text(path.Description, 15));
        if (inEditor)
        {
            var quick = Action("轻量链路诊断", () => DiagnoseClientRoute(selected, path), true);
            quick.Tag = "ClientDiagnostics.Start";
            quick.IsEnabled = path.Issue == null;
            var workspace = Action("打开线路诊断工作台", () =>
            {
                if (SchemeChanged) throw new OperationException("请先保存方案，再检查已保存的线路。");
                SelectPage("diagnostics");
                return Task.CompletedTask;
            });
            workspace.Tag = "Diagnostics.Open";
            controls.Children.Add(Text("轻量检查只显示本次结果。保存方案后，可用工作台检查分段、核对出口和查看历史。", 13, true));
            controls.Children.Add(Row(quick, workspace));
        }
        else
        {
            controls.Children.Add(Flag("检查受管远端分段（需要 SSH 管理密钥）", diagnosticSelection, "Segments"));
            controls.Children.Add(Flag("读取已配置的 May Monitor 旁证", diagnosticSelection, "Monitor"));
            var run = Action("审阅并诊断", () => ReviewRouteDiagnostic(selected, path.Entry!.Name, path.Landing?.Name), true);
            run.Tag = "Diagnostics.Start";
            run.IsEnabled = path.Issue == null;
            controls.Children.Add(run);
        }
        page.Children.Add(Card(controls));
    }
}
