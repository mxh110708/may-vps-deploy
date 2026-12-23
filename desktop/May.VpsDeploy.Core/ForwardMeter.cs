using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

// A temporary, counter-only nft table. Totals belong to a rule, never a person.
public sealed partial class WorkflowEngine
{
    public static string MeterFile(ArchiveStore store, OperationsResource resource)
    {
        var kind = resource.Kind is "TcpForward" or "UdpForward" ? resource.Kind : throw new OperationException("请选择独立转发。");
        return SafePath.Resolve(store.Paths.Instance(resource.Instance),
            "rule-usage/" + kind + "-" + InboundCatalog.Id(resource.Target) + ".dotnet.private.json");
    }

    private static async Task VerifyForwardState(Context c, string section)
    {
        var hash = c.State.Text(section + ".RemoteHash");
        if (hash is "" or "Absent" || c.State.Text(section + ".ConfigurationFingerprint") != ArchiveStore.Fingerprint(c.Plan[section]!))
            throw new OperationException("转发配置尚未核对。");
        var protocol = section == "TcpForwarding" ? "tcp" : "udp";
        var prefix = protocol.ToUpperInvariant() + "_FORWARD";
        var proof = await c.Run(protocol + "-forward-read.sh", new() { ["ARCHIVED_HASH"] = hash }, marker: prefix + "_READ");
        if (JsonNode.Parse(RemoteAssets.Marker(proof.Output, prefix + "_STATE")).Text("Hash") != hash)
            throw new OperationException("服务器转发状态与归档不一致。");
    }

    public async Task MeasureRule(OperationsResource resource, string action, string expected, CancellationToken token)
    {
        if (action is not ("start" or "read" or "reset" or "stop")) throw new OperationException("请选择计量操作。");
        var file = MeterFile(store, resource);
        var host = resource.Instance;
        using var held = store.LockInstance(host);
        var plan = TcpChains.Plan(store, host);
        InstanceLifecycle.RequireIndependent(store, host, plan);
        var tcp = resource.Kind == "TcpForward";
        var section = resource.Kind + "ing";
        var dir = store.Paths.Instance(host);
        var state = ArchiveStore.ReadJson(SafePath.Resolve(dir, "deployment-state.json"));
        var rule = InboundCatalog.Items(plan[section]!.AsObject(), "Rules").Single(r => r.Text("Id") == resource.Target);
        if (ClientSchemes.SourceFingerprint(file) != expected || rule.Text("ListenFamily") == "DualStack" ||
            rule.Text("Validation.Type") == "TcpChain" || !rule.Flag("Enabled") && action == "start")
            throw new OperationException("仅支持已核验的单地址族独立转发。请刷新后再试。");
        var record = File.Exists(file) ? store.ReadSecret(file) : new JsonObject { ["History"] = new JsonArray() };
        if (action != "read" && record.Flag("Pending")) throw new OperationException("上次变更未确认，请先读回。");
        var stamp = ArchiveStore.Fingerprint(rule);
        if (record.Flag("On") && record.Text("Stamp") != stamp) throw new OperationException("计量点归属改变，停止入账。");
        await using var c = PinnedContext(host, plan, state, token);
        var protocol = tcp ? "tcp" : "udp";
        await VerifyForwardState(c, section);
        var request = new JsonObject { ["Id"] = resource.Target, ["Stamp"] = stamp, ["Port"] = rule.Number("ListenPort"),
            ["Family"] = rule.Text("ListenFamily"), ["Protocol"] = protocol, ["Action"] = action == "reset" ? "read" : action };
        var write = action is "start" or "stop";
        if (write)
        {
            record["Pending"] = true;
            record["Stamp"] = stamp;
            store.WriteSecret(file, record);
        }
        var reply = await c.Run("forward-meter.sh", new() { ["METER"] = request.ToJsonString() }, write, 45, "METER_OK");
        var result = JsonNode.Parse(RemoteAssets.Marker(reply.Output, "METER_RESULT"))!.AsObject();
        RecordRule(record, result, action);
        record["Stamp"] = stamp;
        store.WriteSecret(file, record);
    }

    public static void RecordRule(JsonObject record, JsonObject sample, string action)
    {
        var up = sample.Long("Up", -1);
        var down = sample.Long("Down", -1);
        var gap = !record.Flag("On") || sample.Text("Boot") != record.Text("Boot") ||
            up < record.Long("Up") || down < record.Long("Down") || action == "start";
        if (action == "reset" && (gap || !sample.Flag("Present"))) throw new OperationException("采样不连续，先读取新的基线。");
        var row = new JsonObject { ["At"] = DateTimeOffset.UtcNow, ["Action"] = action, ["Gap"] = gap,
            ["Up"] = gap ? null : up - record.Long("Up"), ["Down"] = gap ? null : down - record.Long("Down") };
        foreach (var (key, value) in new[] { ("Up", up), ("Down", down) })
        {
            record["Total" + key] = action == "reset" ? 0L : checked(record.Long("Total" + key) + row.Long(key));
            record[key] = value;
        }
        record["Boot"] = sample.Text("Boot");
        record["History"]!.AsArray().Add(row);
        record["On"] = sample.Flag("Present");
        record["Pending"] = false;
    }
}
