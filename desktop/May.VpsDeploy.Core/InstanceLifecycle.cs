using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

public sealed record InstanceStatus(string Label, bool Managed, bool CanContinue, bool NeedsRecovery, OperationKind ContinueKind, string LastError, string NextAction);

public static class InstanceLifecycle
{
    public static bool HasPending(JsonObject state, JsonObject? pending) =>
        pending != null && pending.Text("Phase") is not ("Committed" or "RolledBack") ||
        state.Text("DeploymentTransaction.Status") is "Arming" or "Armed" or "LocalPrepared" ||
        state.At("MaintenanceTransaction") != null && !state.Flag("MaintenanceTransaction.Committed") ||
        state.Flag("Migration.RollbackArmed") && !state.Flag("Migration.Committed") || BbrKernels.Pending(state) || state["WireGuardTunnelTransaction"] != null || InstanceAddressChanges.Pending(state);

    // Include operations owned by another host, even if this instance has no local journal.
    // Use at independent operation boundaries. Recovery itself must still be able to read each participant.
    public static IReadOnlyList<(string Kind, string Id, string Name)> PendingLinks(ArchiveStore store, string relative)
    {
        var links = new List<(string, string, string)>();
        foreach (var record in TcpChains.List(store).Where(TcpChains.Pending))
        {
            var config = record["Configuration"]!.AsObject();
            if (TcpChains.Instances(config).Contains(relative, StringComparer.Ordinal))
                links.Add(("Chain", config.Text("Id"), config.Text("Name")));
        }
        foreach (var record in WireGuardTunnels.List(store).Where(WireGuardTunnels.Pending))
        {
            var config = record["Configuration"]!.AsObject();
            if (WireGuardTunnels.Instances(config).Contains(relative, StringComparer.Ordinal))
                links.Add(("WireGuard", config.Text("Id"), config.Text("Name")));
        }
        return links;
    }

    // Side operations do not own recovery of a chain, tunnel or address change.
    internal static void RequireIndependent(ArchiveStore store, string host, JsonObject plan)
    {
        var status = Read(store, host, plan);
        if (!status.Managed || plan.Flag("DesktopImport.OfflineOnly") || status.NeedsRecovery ||
            PendingLinks(store, host).Count != 0)
            throw new OperationException("该操作需要已接入的实例。请先核对实例、线路和隧道的未完成事务。");
    }

    internal static void RequirePortable(ArchiveStore store)
    {
        if (new LocalAccess(store).Read().Busy || TcpChains.List(store).Any(TcpChains.Pending) ||
            WireGuardTunnels.List(store).Any(WireGuardTunnels.Pending))
            throw new OperationException("存在待核对的授权、线路或隧道，请先恢复再迁移目录。");
        foreach (var (host, plan) in store.RequireCompleteInstances())
        {
            if (Read(store, host, plan).NeedsRecovery || NetworkExtras.Inventory(store, host, plan).Any(s => s.Pending))
                throw new OperationException($"{host} 存在未确认的实例事务或网络扩展。");
            var meters = SafePath.Resolve(store.Paths.Instance(host), "rule-usage");
            if (!Directory.Exists(meters)) continue;
            SafePath.CheckTree(meters);
            if (Directory.EnumerateFiles(meters, "*.dotnet.private.json").Any(f => store.ReadSecret(f).Flag("Pending")))
                throw new OperationException($"{host} 有待核对的转发计量，请先读取实况。");
        }
    }

    public static InstanceStatus Read(ArchiveStore store, string relative, JsonObject plan)
    {
        var directory = store.Paths.Instance(relative);
        var stateFile = SafePath.Resolve(directory, "deployment-state.json");
        var state = File.Exists(stateFile) ? ArchiveStore.ReadJson(stateFile) : new JsonObject();
        var pendingFile = SafePath.Resolve(directory, "operation-pending.dotnet.json");
        var pending = File.Exists(pendingFile) ? ArchiveStore.ReadJson(pendingFile) : null;
        return Describe(plan, state, pending);
    }
    public static InstanceStatus Describe(JsonObject plan, JsonObject state, JsonObject? pending = null)
    {
        var recovery = HasPending(state, pending);
        var imported = plan.Text("Import.Status") == "Completed" || plan.Flag("DesktopImport.OfflineOnly");
        var completed = state.Text("Modules.deployment-commit.Status") == "Success" || state.Text("DeploymentTransaction.Status") == "Committed";
        var managed = imported || completed || state.Text("Engine") != "dotnet-v1" && state["Audit"] != null;
        var importDraft = plan.Text("Import.Status") == "Pending";
        var native = state.Text("Engine") == "dotnet-v1";
        var task = state["LastDeploymentTask"] ?? state["LastTask"];
        var outcome = task.Text("Outcome");
        var label = recovery ? "待恢复 · 存在未确认事务" : managed ? imported ? "已接入归档 · 运行状态需通过健康检查确认" : "已完成部署 · 运行状态需通过健康检查确认" :
            importDraft ? "接入草稿 · 尚未完成接入" : outcome == "Cancelled" ? "部署已取消 · 可继续草稿" : outcome == "Failed" ? "部署失败 · 可继续草稿" : "部署草稿 · 尚未完成部署";
        return new(label, managed, !managed && !recovery && (native || importDraft), recovery,
            importDraft ? OperationKind.ResumeImport : OperationKind.Resume,
            task.Text("SafeError"), task.Text("NextAction"));
    }
}
