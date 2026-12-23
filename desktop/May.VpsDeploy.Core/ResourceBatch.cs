using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

public sealed record BatchSelection(string Instance, string Kind, string Id);
public sealed record BatchStep(string Instance, string Component, string[] Ids, string[] Names, string Identity, ReviewedOperation Review);
public sealed record BatchPlan(string Action, IReadOnlyList<BatchStep> Steps);

// Each step is one existing component transaction. There is no cross-host replay or blanket rollback.
public sealed class ResourceBatch(ArchiveStore store, TaskCoordinator coordinator)
{
    public static string Journal(AppPaths paths) => paths.Resolve("private/resource-batch.dotnet.private.json");

    public static bool Selectable(OperationsResource item) => item.Kind is ("Inbound" or "TcpForward" or "UdpForward")
        && item.Maintenance != "Instance" && item.Target != "";

    public BatchPlan Prepare(IEnumerable<BatchSelection> requested, string action)
    {
        if (action is not ("Enable" or "Disable" or "Check")) throw new OperationException("无效的批量操作。");
        var selected = requested.ToArray();
        if (selected.Length is 0 or > 128 || selected.Distinct().Count() != selected.Length)
            throw new OperationException("请选择 1–128 个互不重复的独立资源。");
        var snapshot = OperationsResources.Load(store, DateTimeOffset.UtcNow);
        if (snapshot.Issues.Count != 0 && action != "Check") throw new OperationException("依赖清单不完整，暂停批量变更。请先核对归档提示。");
        var steps = new List<BatchStep>();
        try
        {
            foreach (var group in selected.GroupBy(s => (s.Instance, s.Kind)).OrderBy(g => g.Key.Instance, StringComparer.Ordinal)
                         .ThenBy(g => g.Key.Kind, StringComparer.Ordinal))
            {
                var (relative, kind) = group.Key;
                var component = kind switch
                {
                    "Inbound" => "InboundModel", "TcpForward" => "TcpForwarding", "UdpForward" => "UdpForwarding",
                    _ => throw new OperationException("仅支持独立入站和独立转发。")
                };
                var ids = group.Select(s => InboundCatalog.Id(s.Id)).Order(StringComparer.Ordinal).ToArray();
                var keys = ids.Select(id => OperationsResources.Key(relative, kind, id)).ToArray();
                if (keys.Any(key => !snapshot.Items.Any(item => item.Key == key && Selectable(item))))
                    throw new OperationException("所选对象已移除、未纳管或有待恢复事务。");
                var consumers = keys.SelectMany(k => snapshot.Consumers(k)).DistinctBy(i => i.Key).OrderBy(i => i.Key, StringComparer.Ordinal).ToArray();
                if (consumers.Any(i => i.Kind == "Chain") && action != "Check")
                    throw new OperationException("跨实例线路必须从编排入口维护，不能拆开启停。");
                var step = Build(relative, component, ids, action, consumers);
                steps.Add(step);
            }
            return new(action, steps);
        }
        catch { Clear(new(action, steps)); throw; }
    }

    private BatchStep Build(string relative, string component, string[] ids, string action, OperationsResource[] consumers)
    {
        var dir = store.Paths.Instance(relative);
        var plan = TcpChains.Plan(store, relative);
        var state = ArchiveStore.ReadJson(SafePath.Resolve(dir, "deployment-state.json"));
        var config = plan[component]?.DeepClone().AsObject() ?? throw new OperationException("组件已移除。");
        var members = InstancePorts.Members(config, component).ToArray();
        if (members.Any(i => i.Text("Validation.Type") == "TcpChain"))
            throw new OperationException("组件包含跨实例编排，不能作为独立转发批量提交。");
        var check = action == "Check";
        var names = new List<string>();
        foreach (var id in ids)
        {
            var item = members.SingleOrDefault(x => x.Text("Id") == id) ?? throw new OperationException("资源身份已改变。");
            names.Add(item.Text("Name"));
            if (!check) item["Enabled"] = action == "Enable";
        }
        // An already matching set needs only verification, never a service restart.
        check |= JsonNode.DeepEquals(config, plan[component]);
        var op = check ? "Check" : "Apply";
        OperationRequest request;
        if (component == "InboundModel")
        {
            var secrets = store.ReadSecret(SafePath.Resolve(dir, "secrets.dotnet.private.json"));
            try
            {
                var credentials = secrets["Inbounds"] as JsonObject ?? throw new OperationException("缺少已应用入站凭据。");
                request = new(OperationKind.Inbounds, relative, InboundCatalog.Options(state, op, config, credentials));
            }
            finally { secrets.Clear(); }
            var preview = InboundCatalog.Prepare(store, request);
            preview.Credentials.Clear();
            preview.Payload.Clear();
            if (!check && (preview.Affected.Except(ids).Any() || !JsonNode.DeepEquals(preview.Model, config)))
                throw new OperationException("还有未选入站或其他配置需要修复，请先单独核对。");
        }
        else request = component == "TcpForwarding"
            ? new(OperationKind.TcpForward, relative, TcpForwarding.Options(state, op, config))
            : new(OperationKind.UdpForward, relative, UdpForwarding.Options(state, op, config));
        if (!check && component != "InboundModel" &&
            !JsonNode.DeepEquals(component == "TcpForwarding" ? TcpForwarding.Normalize(config) : UdpForwarding.Normalize(config), config))
            throw new OperationException("转发配置需要先单独修订，未提交批量变更。");
        var review = coordinator.Review(request);
        request.Options["Credentials"]?.AsObject().Clear();
        var host = plan.DeepClone().AsObject();
        foreach (var group in new[] { "InboundModel", "TcpForwarding", "UdpForwarding" })
            foreach (var member in InstancePorts.Members(host[group] as JsonObject, group))
                member.Remove("Enabled");
        var identity = ArchiveStore.Fingerprint(new JsonObject
        {
            ["Host"] = host, ["Component"] = plan[component]?.DeepClone(),
            ["Settings"] = InstancePreferences.Read(store, relative), ["Request"] = review.Fingerprint,
            ["Inputs"] = coordinator.BatchInputs(review.Request),
            ["Dependencies"] = new JsonArray(consumers.Select(i => (JsonNode?)JsonValue.Create(i.Key)).ToArray())
        });
        var impact = string.Join("、", consumers.Select(i => i.Name));
        return new(relative, component, ids, names.ToArray(), identity, review with
            { Summary = (check && action != "Check" ? "状态已匹配，只执行组件复查。\n" : "") +
                (!check && component != "InboundModel" ? "同组件转发服务会重新加载，其他规则的连接也可能短暂中断。\n" : "") +
                review.Summary + "\n引用影响：" + (impact == "" ? "无已登记使用者" : impact) });
    }

    public static void Clear(BatchPlan plan)
    {
        foreach (var step in plan.Steps) step.Review.Request.Options["Credentials"]?.AsObject().Clear();
    }

    public async Task<JsonObject> ExecuteAsync(BatchPlan batch, IProgress<TaskProgress> progress, CancellationToken token)
    {
        var path = Journal(store.Paths);
        Directory.CreateDirectory(store.Paths.Private);
        SafePath.CheckLinks(path + ".lock");
        using var guard = new FileStream(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        var rows = new JsonArray(batch.Steps.Select(s => (JsonNode?)new JsonObject
        {
            ["Instance"] = s.Instance, ["Component"] = s.Component, ["Status"] = "未执行",
            ["Ids"] = new JsonArray(s.Ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray())
        }).ToArray());
        var report = new JsonObject { ["Action"] = batch.Action, ["Started"] = DateTimeOffset.UtcNow, ["Rows"] = rows };
        var history = store.Paths.Resolve("private/resource-batches/" + Guid.NewGuid().ToString("N") + ".dotnet.private.json");
        void Save()
        {
            store.WriteSecret(history, report);
            store.WriteSecret(path, report);
        }
        var completedHosts = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < batch.Steps.Count; i++)
        {
            if (token.IsCancellationRequested) break;
            var step = batch.Steps[i]; var row = rows[i]!.AsObject();
            BatchPlan? refreshed = null;
            try
            {
                var kind = step.Review.Request.Kind == OperationKind.Inbounds ? "Inbound" :
                    step.Review.Request.Kind == OperationKind.TcpForward ? "TcpForward" : "UdpForward";
                refreshed = Prepare(step.Ids.Select(id => new BatchSelection(step.Instance, kind, id)), batch.Action);
                var current = refreshed.Steps.Single();
                // A previous step on this host updates its state and task history.
                if (current.Identity != step.Identity || current.Review.Summary != step.Review.Summary ||
                    !completedHosts.Contains(step.Instance) && current.Review.PlanFingerprint != step.Review.PlanFingerprint)
                    throw new OperationException("批次审阅后资源或引用发生变化，请重新审阅。");
                row["Status"] = "待核对"; Save();
                var record = await coordinator.ExecuteAsync(current.Review, current.Review.Request, progress, token);
                row["Task"] = record.Id;
                row["Status"] = record.Outcome switch
                {
                    TaskOutcome.Completed => "已完成", TaskOutcome.CompletedWithWarnings => "已完成，需复核",
                    TaskOutcome.Failed => "失败", TaskOutcome.Cancelled => "取消，需复核", _ => "待核对"
                };
                Save();
                if (record.Outcome != TaskOutcome.Completed) break;
                completedHosts.Add(step.Instance);
            }
            catch (Exception e) when (e is OperationException or IOException or UnauthorizedAccessException or OperationCanceledException)
            {
                if (row.Text("Status") == "未执行") row["Status"] = "复检未通过";
                row["Reason"] = e is OperationException op ? op.Message : "任务中断，请核对记录。";
                Save(); break;
            }
            finally { if (refreshed != null) Clear(refreshed); }
        }
        Save();
        return report;
    }
}
