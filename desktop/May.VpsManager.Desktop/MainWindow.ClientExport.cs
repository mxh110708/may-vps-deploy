using System.Text.Json.Nodes;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private async Task GenerateOrValidate(JsonObject selected, bool validate)
    {
        try
        {
            if (validate)
                await RunBackground("正在校验配置", token => workbench.ValidateAsync(selected, token));
            else
                await RunBackground("正在生成配置", token => workbench.BuildAsync(selected, token));
            RememberScheme();
        }
        finally { Navigate("clients"); }
        Show(validate ? "所选客户端的核心校验通过。" : "配置已生成，方案已保存。", InfoBarSeverity.Success);
    }

    private void DesignerExport(System.Action refreshStatus)
    {
        var selected = scheme!;
        if (!HasOutput(selected)) { page.Children.Add(Text("请先在目标页选择客户端。")); return; }
        var output = ClientOutputRules.Preview(selected);
        var included = output.Rows.Count(r => r.Included);
        var unresolved = ClientTopology.Unassigned(output.Scheme);
        var generated = selected["Candidate"] != null;
        var state = selected.Text("Candidate.ValidationStatus") switch
        {
            "Passed" => "已通过核心校验",
            "Failed" => "校验未通过",
            _ => generated ? "待校验" : "尚未生成"
        };
        var rules = Action("筛选与命名", EditClientOutputRules);
        rules.Tag = "ClientOutput.Rules";
        var preview = Action("预览与能力报告", PreviewClientOutput);
        preview.Tag = "ClientOutput.Preview";
        var summary = $"{ClientSchemes.OutputLabel(selected)} · 已选 {included} / {output.Rows.Count} 个节点";
        page.Children.Add(Card(Trailing(SectionHeading("完整配置", Symbol.Document, summary), Row(rules, preview))));
        foreach (var issue in output.Issues.Where(i => i.Severity == "Error")) page.Children.Add(Text(issue.Message));
        if (output.Rows.Count == 0)
            page.Children.Add(Action("返回添加节点", () => { GoToDesignerStep(1); return Task.CompletedTask; }));
        else if (unresolved.Count != 0)
            page.Children.Add(Trailing(Text("尚未连接：" + string.Join("、", unresolved)),
                Action("检查连接与分组", () => { GoToDesignerStep(2); return Task.CompletedTask; })));

        var generate = Action("生成配置", () => GenerateOrValidate(selected, false), !generated);
        generate.IsEnabled = included > 0 && output.Ready && unresolved.Count == 0;
        var validate = Action("校验配置", () => GenerateOrValidate(selected, true),
            generated && selected.Text("Candidate.ValidationStatus") != "Passed");
        validate.IsEnabled = generated;
        page.Children.Add(Trailing(SectionHeading(state, Symbol.Document, "生成和校验会保存本地方案，校验不测试实际连通性。"),
            Row(generate, validate)));

        var hint = Text("", 14);
        hint.Tag = "ExportPrerequisiteHint";
        var export = Action("审阅并导出", async () => { await PublishClients(); refreshStatus(); }, true);
        void RefreshExport()
        {
            var status = ClientDraftState.Export(selected);
            hint.Text = status.Hint;
            export.IsEnabled = status.CanReview;
        }
        var fields = Column(Text("导出位置", 17));
        foreach (var format in ClientSchemes.Formats(selected))
        {
            var field = (Grid)FileField(format == "Clash" ? "Clash YAML 文件" : "sing-box JSON 文件",
                selected["Targets"]!.AsObject(), format, true);
            ((TextBox)field.Children[0]).TextChanged += (_, _) => { RefreshExport(); refreshStatus(); };
            fields.Children.Add(field);
        }
        RefreshExport();
        fields.Children.Add(hint);
        fields.Children.Add(Text("替换已有文件前会保留恢复副本。导出后请自行导入客户端。", 13, true));
        page.Children.Add(Card(fields));
        pageAction.Content = export;

        var share = Action("分享节点链接", () => ShareClientLinks(selected));
        share.Tag = "ClientShare.Open";
        var fragments = Action("导出原生节点片段", () => ExportClientFragments(selected));
        fragments.Tag = "ClientFragment.Open";
        page.Children.Add(Details("其他导出方式", Column(
            Text("分享链接和节点片段只包含受支持的节点信息。需要完整分组和规则时，请使用上方的完整配置。", 13, true),
            Row(share, fragments))));
    }
}
