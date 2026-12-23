using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private readonly JsonObject diagnosticSelection = new() { ["Scheme"] = "", ["Entry"] = "", ["Landing"] = "", ["Segments"] = true, ["Monitor"] = true };
    private readonly IRouteSegmentProbe routeSegmentProbe;
    private Func<RouteDiagnosticPlan, CancellationToken, Task<JsonObject>>? diagnosticTestRun;
    private RouteDiagnosticHistory DiagnosticHistory => new(store);

    private void DiagnosticsPage()
    {
        page.Children.Add(Card(Column(Text("线路诊断工作台", 20), Text("选择具体路径进行一次有限检查。分段连接、协议与出口分别展示；历史不代表当前客户端选择或实时健康。没有周期探测。", 14, true))));
        var schemes = BrowseSavedSchemes(out _);
        if (schemes.Length == 0)
        {
            page.Children.Add(SettingsGroup(SettingRow("先准备诊断方案", "在配置设计中添加入口并保存，再回来选择要检查的线路。",
                Symbol.Link, SchemeShortcut(0))));
            return;
        }
        var selected = schemes.SingleOrDefault(s => s.Text("Id") == diagnosticSelection.Text("Scheme"));
        if (selected == null && diagnosticSelection.Text("Scheme") == "")
        {
            selected = schemes[0];
            DiagnosticPathSelection.SelectScheme(diagnosticSelection, selected.Text("Id"));
        }
        var pick = new JsonObject { ["Scheme"] = diagnosticSelection.Text("Scheme") };
        var picker = Choice("诊断方案（已保存）", pick, "Scheme",
            schemes.Select(s => (s.Text("Id"), s.Text("Name"))), preserveMissing: true);
        picker.Tag = "Diagnostics.Scheme";
        picker.PlaceholderText = "请选择已保存的方案";
        picker.SelectionChanged += (_, _) =>
        {
            DiagnosticPathSelection.SelectScheme(diagnosticSelection, pick.Text("Scheme"));
            Navigate("diagnostics");
        };
        page.Children.Add(picker);
        if (selected == null)
        {
            page.Children.Add(Text("当前方案尚未保存或已移除，请选择已保存的方案。"));
            return;
        }
        var path = DiagnosticPathSelection.Bind(selected, diagnosticSelection);
        if (path.Entries.Count == 0)
        {
            var edit = scheme == null
                ? Action("编辑此方案", () => { OpenScheme(selected, editNodes: true); return Task.CompletedTask; })
                : SchemeShortcut(schemes.Length);
            var hint = scheme != null && scheme.Text("Id") != selected.Text("Id")
                ? "正在编辑另一份方案。请先保存或退出当前编辑，再为所选方案添加入口。"
                : "请在节点步骤添加入口并保存，再返回线路诊断。";
            page.Children.Add(SettingsGroup(SettingRow("此方案尚无入口节点", hint, Symbol.Link, edit)));
            return;
        }
        ChoosePath(selected, path, false);
        var all = DiagnosticHistory.Read(selected.Text("Id"));
        IReadOnlyList<JsonObject> reports = all.Where(path.Includes).ToArray();
        var history = Column(Text($"所选路径 · {reports.Count} 次记录", 18),
            Text("仅比较配置、网络、目标和核心版本相同的记录。阶段耗时包含握手与网站响应，不能当作纯 RTT。", 13, true));
        if (reports.Count > 0)
        {
            if (!reports.Any(r => r.Text("Id") == diagnosticSelection.Text("History"))) diagnosticSelection["History"] = reports[^1].Text("Id");
            var condition = Choice("统计条件（按历史记录选择）", diagnosticSelection, "History", reports.Reverse().Select(r => (r.Text("Id"), LocalTime(r.Text("At")) + " · " + r.Text("Path")))); condition.Tag = "Diagnostics.History";
            condition.SelectionChanged += (_, _) => Navigate("diagnostics"); history.Children.Add(condition);
            var latest = reports.Single(r => r.Text("Id") == diagnosticSelection.Text("History")); var quality = RouteDiagnostics.Quality(reports, latest);
            history.Children.Add(Text($"同条件完成样本 {quality.Number("Samples")} 次 · 业务路径通过 {quality.Number("Passed")} 次", 14));
            foreach (var item in quality["Stages"]!.AsArray().OfType<JsonObject>()) history.Children.Add(Text(item.Text("Label", RouteDiagnostics.StageLabel(item.Text("Id"))) + " · n=" + item.Number("Samples") + " · 中位数 " + item.Text("Median") + " ms · P95 " + item.Long("P95") + " ms · 峰值 " + item.Long("Peak") + " ms", 13, true));
        }
        if (all.Count > 0)
        {
            var clear = Action("清空此方案诊断历史", () => ClearDiagnosticHistory(selected.Text("Id"))); clear.Tag = "Diagnostics.Clear"; history.Children.Add(clear);
        }
        page.Children.Add(Card(history));
        foreach (var report in reports.Reverse().Take(12)) page.Children.Add(DiagnosticReportCard(selected, report));
        if (reports.Count > 12) page.Children.Add(Details("更早的诊断记录", Column(reports.Reverse().Skip(12).Select(r => DiagnosticReportCard(selected, r)).ToArray())));
        if (all.Count > reports.Count)
            page.Children.Add(Details($"方案内其他路径的记录（{all.Count - reports.Count}）",
                Column(all.Reverse().Where(r => !path.Includes(r)).Select(r => DiagnosticReportCard(selected, r)).ToArray())));
        if (selected["Diagnostics"] is JsonArray legacy && legacy.Count > 0)
            page.Children.Add(Details("旧轻量诊断记录（不混入质量统计）", Column(legacy.OfType<JsonObject>().Reverse().Select(r => ClientDiagnosticCard(selected, r)).ToArray())));
    }

    private async Task ReviewRouteDiagnostic(JsonObject selected, string entry, string? landing)
    {
        var plan = RouteDiagnostics.Plan(store, selected, entry, landing);
        try
        {
            var probeSegments = diagnosticSelection.Flag("Segments");
            var readMonitor = diagnosticSelection.Flag("Monitor");
            var panel = Column(Text(plan.Route.Label, 18), Text("本次主动短连接，整项最长150秒。不会修改 VPS、系统代理或 TUN；取消后保留已完成阶段。远端检查仅连接或路由，不是纯 RTT。", 14, true));
            panel.Children.Add(Text("受管分段：" + (probeSegments ? "按下方范围检查" : "跳过") +
                " · May Monitor：" + (readMonitor ? "读取已绑定的旁证" : "跳过"), 14));
            if (probeSegments) foreach (var segment in plan.Segments) panel.Children.Add(Text(segment.Label + "\n" + segment.Instance + " → " + segment.Address + ":" + segment.Port + " / " + segment.Transport, 13));
            if (plan.Segments.Count == 0) panel.Children.Add(Text("此路径没有可独立探测的受管转发段；仅执行本机和整条业务路径检查。", 13, true));
            panel.Children.Add(Text("将请求 ipify HTTPS 出口检查；适用路径另检查有限 UDP DNS。May Monitor 若启用，仅使用已配置的专用只读接口。", 13, true));
            var dialog = OperationDialog("审阅线路诊断", panel, "开始诊断");
            if (await ShowDialog(dialog) != ContentDialogResult.Primary) return;
            var saved = workbench.LoadScheme(plan.SchemeId);
            try
            {
                if (!RouteDiagnostics.Current(store, saved, plan))
                    throw new OperationException("审阅后方案或来源已变化，请重新打开诊断页核对路径。");
            }
            finally { saved.Clear(); }
            await ExecuteRouteDiagnostic(plan, probeSegments, readMonitor);
        }
        finally { plan.Clear(); }
    }

    private async Task ExecuteRouteDiagnostic(RouteDiagnosticPlan plan, bool probeSegments, bool readMonitor)
    {
        if (testSession != null && diagnosticTestRun == null) throw new OperationException("隔离界面测试不执行公网诊断。");
        JsonObject? report = null;
        await RunBackground("线路诊断", async token =>
        {
            if (diagnosticTestRun != null && testSession != null) report = await diagnosticTestRun(plan, token);
            else
            {
                using var monitor = new MonitorReadClient();
                var runner = new RouteDiagnosticWorkbench(store, clientDiagnostics, routeSegmentProbe, monitor);
                report = await runner.RunAsync(plan, probeSegments, readMonitor, new Progress<string>(s => taskText.Text = s), token);
            }
            var current = false;
            try
            {
                var saved = workbench.LoadScheme(plan.SchemeId);
                try { current = RouteDiagnostics.Current(store, saved, report!); }
                finally { saved.Clear(); }
            }
            catch (Exception e) when (e is OperationException or System.IO.IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { }
            if (!current && report!.Text("Status") != "SourceChanged")
            {
                report["Status"] = "SourceChanged";
                report["FailureStage"] = "Source";
            }
            DiagnosticHistory.Append(plan.SchemeId, report!);
        });
        if (report == null) return;
        diagnosticSelection["History"] = report.Text("Id");
        Navigate("diagnostics");
        var message = RouteDiagnostics.StatusLabel(report.Text("Status"));
        if (report.Text("FailureStage") != "") message += " · " + RouteDiagnostics.StageLabel(report.Text("FailureStage"));
        Show(message, report.Text("Status") == "Reachable" ? InfoBarSeverity.Success : InfoBarSeverity.Warning);
    }

    private static void AddExitObservations(StackPanel card, JsonObject report)
    {
        var entry = RouteDiagnostics.ExitLabel(report, "EntryEgress");
        card.Children.Add(Text("入口出口 · " + entry, 14));
        if (report.Text("LandingId") != "" || report.Text("LandingName") != "" || report["ChainEgress"] != null)
            card.Children.Add(Text("落地出口 · " + RouteDiagnostics.ExitLabel(report, "ChainEgress"), 14));
    }

    private UIElement DiagnosticReportCard(JsonObject selected, JsonObject report)
    {
        var current = RouteDiagnostics.Current(store, selected, report);
        var card = Column(Text(RouteDiagnostics.StatusLabel(report.Text("Status")) + (current ? " · 历史记录" : " · 配置或来源已变化，需重测"), 18), Text(report.Text("Path"), 15), Text(LocalTime(report.Text("At")) + " · " + report.Text("Protocol"), 13, true), Text(report.Text("Scope"), 13, true));
        card.Tag = "Diagnostics.Report." + report.Text("Id");
        var failure = report.Text("FailureStage");
        if (failure != "")
            card.Children.Add(Text("中断／失败阶段：" + RouteDiagnostics.StageLabel(failure), 14));
        AddExitObservations(card, report);
        if (report.Text("Status") == "SourceChanged") card.Children.Add(Text(RouteDiagnostics.FailureHint(failure), 14));
        card.Children.Add(Text("协议鉴权与 HTTPS 请求合并检查。仅 TCP 连接成功或 UDP 路由可选，不能证明业务回程。", 13, true));
        foreach (var key in new[] { "Segments", "Stages" })
            foreach (var row in (report[key] as JsonArray ?? []).OfType<JsonObject>())
            {
                var kind = row.Text("Kind") switch { "Measured" => "实测", "RouteOnly" => "仅路由", _ => "未测量" };
                card.Children.Add(Text(row.Text("Label") + " · " + kind + (row.Text("Kind") == "NotMeasured" ? "" : " · " + RouteDiagnostics.EvidenceStatus(row.Text("Status"))) + (row["Milliseconds"] == null ? "" : " · " + row.Long("Milliseconds") + " ms") + (row.Text("Detail") == "" ? "" : "\n" + row.Text("Detail")), 14, row.Text("Kind") != "Measured"));
            }
        foreach (var node in (report["Monitor"] as JsonArray ?? []).OfType<JsonObject>())
            card.Children.Add(Text("May Monitor 旁证 · " + string.Join(" / ", node.Text("Instance").Split('/').Take(2)) + "\n" + node.Text("Status") + " · 上报 " + (node.Text("ReportAt") == "" ? "无" : LocalTime(node.Text("ReportAt"))) + (node["CpuPercent"] == null ? "" : "\n最近快照 CPU " + node.Text("CpuPercent") + "% · 内存 " + MonitorBytes(node.Long("MemoryUsed"))) + "\n节点在线／负载不等于此线路质量或故障原因。", 13, true));
        if (current)
        {
            var reuse = Action("选用此路径复测", () =>
            {
                diagnosticSelection["Entry"] = report.Text("EntryId");
                diagnosticSelection["Landing"] = report.Text("LandingId");
                diagnosticSelection["History"] = report.Text("Id");
                Navigate("diagnostics");
                mainScroll?.ChangeView(null, 0, null, true);
                Show("已选中历史路径，请核对本次检查范围并审阅。");
                return Task.CompletedTask;
            });
            reuse.Content = Text("选用此路径复测", 13);
            reuse.Tag = "Diagnostics.Reuse." + report.Text("Id");
            card.Children.Add(reuse);
        }
        return Card(card);
    }

    private async Task ClearDiagnosticHistory(string id)
    {
        var fingerprint = DiagnosticHistory.Fingerprint(id);
        if (await ShowDialog(OperationDialog("清空诊断历史", Text("仅清除此方案的本机诊断记录，保留方案、导出、实例及 May Monitor 数据。"), "清空历史")) != ContentDialogResult.Primary) return;
        DiagnosticHistory.Clear(id, fingerprint); Navigate("diagnostics");
    }
}
