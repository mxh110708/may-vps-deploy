using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

public sealed partial class WorkflowEngine
{
    // The caller holds the instance lock. Context disposal clears the credential object.
    private Context PinnedContext(string host, JsonObject plan, JsonObject state, CancellationToken token)
    {
        var pin = InstanceAddressChanges.Pin(store, plan.Text("Server.IPv4"));
        var directory = store.Paths.Instance(host);
        var secret = store.ReadSecret(SafePath.Resolve(directory, "secrets.dotnet.private.json"));
        try
        {
            return new Context(this, new(OperationKind.HealthAudit, host, new()), InboundCatalog.NewId(),
                directory, plan, state, secret, new InlineProgress<TaskProgress>(_ => { }), token) { HostPin = pin };
        }
        catch { secret.Clear(); throw; }
    }

    private static async Task<JsonObject> VerifiedInboundState(Context c)
    {
        var proof = await c.Run("inbound-read.sh", timeout: 90, marker: "INBOUND_READ");
        var current = JsonNode.Parse(RemoteAssets.Marker(proof.Output, "INBOUND_STATE"))!.AsObject();
        var hash = c.State.Text("Inbounds.RemoteHash");
        if (hash is "" or "Absent" || current.Text("Hash") != hash ||
            !JsonNode.DeepEquals(current.At("Registry.Model"), c.Plan["InboundModel"]))
            throw new OperationException("远端入站和本地归档不一致，请先复查入站。");
        return current;
    }

    internal async Task CheckRecoveryHost(string host, JsonObject plan, JsonObject state, CancellationToken token)
    {
        InstanceLifecycle.RequireIndependent(store, host, plan);
        await using var c = PinnedContext(host, plan, state, token);
        await VerifiedInboundState(c);
    }

    async Task<JsonObject> IBudgetChannel.BudgetAsync(Grant grant, JsonObject request, CancellationToken token)
    {
        var host = grant.Instance;
        using var instanceLock = store.LockInstance(host);
        var plan = TcpChains.Plan(store, host);
        InstanceLifecycle.RequireIndependent(store, host, plan);
        var dir = store.Paths.Instance(host);
        var state = ArchiveStore.ReadJson(SafePath.Resolve(dir, "deployment-state.json"));
        var item = InboundCatalog.Items(plan["InboundModel"]!.AsObject(), "Inbounds").Single(i => i.Text("Id") == grant.Inbound);
        if (!item.Strings("UserIds").SequenceEqual([grant.User]) || item.Number("Listener.Port") != grant.Port ||
            grant.Port < 1024 || item.Text("Protocol") != grant.Protocol || grant.Protocol is not ("AnyTLS" or "Reality"))
            throw new OperationException("该端口未通过专用身份校验。");
        await using var c = PinnedContext(host, plan, state, token);
        var current = await VerifiedInboundState(c);
        if (current.Flag("Runtime." + grant.Inbound + ".Active") != item.Flag("Enabled") ||
            current.Flag("Runtime." + grant.Inbound + ".Enabled") != item.Flag("Enabled"))
            throw new OperationException("远端监听和本地记录不一致。");
        var result = await c.Run("access-budget.sh", new() { ["BUDGET"] = request.ToJsonString() },
            request.Text("Action") != "read", 60, "BUDGET_OK");
        return JsonNode.Parse(RemoteAssets.Marker(result.Output, "BUDGET_RESULT"))!.AsObject();
    }
}
