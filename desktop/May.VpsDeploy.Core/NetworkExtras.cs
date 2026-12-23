using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace May.VpsDeploy.Core;

public static partial class NetworkExtras
{
    internal static string PathFor(ArchiveStore store, string host, string kind)
    {
        if (!Services.Any(s => s.Kind == kind)) throw new OperationException("网络扩展类别无效。");
        return SafePath.Resolve(store.Paths.Instance(host), "extras/" + kind + ".dotnet.private.json");
    }

    public static JsonObject Record(ArchiveStore store, string host, string kind)
    {
        var file = PathFor(store, host, kind);
        return File.Exists(file) ? store.ReadSecret(file) : new();
    }

    // A lost acknowledgement may mean that a first installation is already live.
    // Do not silently export the previous port while either side is unresolved.
    public static bool UsesSni(JsonObject record, int port, string domain) =>
        new[] { record.At("Live.Config.Routes"), record.Flag("Pending") ? record.At("Request.Config.Routes") : null }
            .OfType<JsonArray>().Any(routes => routes.Any(r => r.Number("Target") == port && r.Text("Domain") == domain));

    internal static void GuardResources(ArchiveStore store, OperationRequest request)
    {
        if (request.Kind is not (OperationKind.Inbounds or OperationKind.TcpForward or OperationKind.UdpForward) ||
            request.Options.Text("Action") == "Check") return;
        var host = request.InstanceRelativePath;
        var inbound = request.Kind == OperationKind.Inbounds;
        var section = inbound ? "InboundModel" : request.Kind == OperationKind.TcpForward ? "TcpForwarding" : "UdpForwarding";
        var next = request.Options[inbound ? "Model" : "Configuration"] as JsonObject;
        foreach (var (kind, _) in Services)
        {
            var record = Record(store, host, kind);
            if (record.Flag("Pending")) throw new OperationException("有未核对的高级网络扩展。");
            if (record.Text("Live.Hash", "Absent") == "Absent") continue;
            var config = record.At("Live.Config")!;
            var prior = TcpChains.Plan(store, host)[section] as JsonObject;
            var old = InstancePorts.Members(prior, section).ToArray();
            var items = InstancePorts.Members(next, section).ToArray();
            if (kind == "nft")
            {
                if (config["Rules"]!.AsArray().Any(rule => items.Any(i => InstancePorts.Bindings(i, section).Any(s =>
                    s.Port == rule.Number("Port") && s.Network.ToLowerInvariant() == rule.Text("Protocol")))))
                    throw new OperationException("该端口已有 nftables 转发，须先移除后再分配。");
                continue;
            }
            if (kind != "shape" && items.Any(i => InstancePorts.Bindings(i, section).Any(s =>
                s.Port == config.Number("Port") && s.Network == (kind == "wire" ? "Udp" : "Tcp"))))
                throw new OperationException("已被高级网络扩展占用，请先更换端口。");
            if (kind == "sni" && inbound)
            {
                foreach (var route in (config["Routes"] as JsonArray ?? []))
                {
                    var id = old.SingleOrDefault(i => i.Text("Protocol") == "AnyTLS" &&
                        i.Number("Listener.Port") == route.Number("Target") && i.Text("Options.ServerName") == route.Text("Domain")).Text("Id");
                    if (id == "" || !items.Any(i => i.Text("Id") == id && i.Flag("Enabled") && i.Text("Protocol") == "AnyTLS" &&
                        !i.Flag("Options.EchEnabled") && i.Text("Options.ServerName") == route.Text("Domain") &&
                        i.Number("Listener.Port") == route.Number("Target") && i.Text("Listener.Address") == "0.0.0.0"))
                        throw new OperationException("此监听已用于 SNI 复用。更换身份、地址或停用前请先解除复用。");
                }
            }
            if (kind == "shape")
            {
                foreach (var rule in config["Rules"]!.AsArray())
                {
                    string[] Owners(IEnumerable<JsonObject> set) => set.Where(i => InstancePorts.Bindings(i, section).Any(s =>
                        s.Port == rule.Number("Port") && s.Network.ToLowerInvariant() == rule.Text("Protocol"))).Select(i => i.Text("Id")).Order().ToArray();
                    if (!Owners(old).SequenceEqual(Owners(items))) throw new OperationException("该端口有限速规则，先移除限速再变更其归属。");
                }
            }
        }
    }

    public static void RequireRemoved(ArchiveStore store, string host)
    {
        foreach (var (kind, _) in Services)
        {
            var record = Record(store, host, kind);
            if (record.Flag("Pending") || record.Text("Live.Hash", "Absent") != "Absent")
                throw new OperationException($"请先核对并移除{Label(kind)}，避免遗留服务或改变授权端点。");
        }
    }

    public static string Stamp(ArchiveStore store, string host, string kind) => ArchiveStore.Fingerprint(new JsonObject
    {
        ["Archive"] = ArchiveStore.Fingerprint(TcpChains.Plan(store, host)),
        ["State"] = ClientSchemes.SourceFingerprint(SafePath.Resolve(store.Paths.Instance(host), "deployment-state.json")),
        ["Credentials"] = ClientSchemes.SourceFingerprint(SafePath.Resolve(store.Paths.Instance(host), "secrets.dotnet.private.json")),
        ["Local"] = ClientSchemes.SourceFingerprint(PathFor(store, host, kind)),
        ["Preferences"] = InstancePreferences.Read(store, host),
        ["Programs"] = RemoteAssets.ProgramFingerprint(store.Paths),
        ["Book"] = new LocalAccess(store).Read().Version
    });

    internal static (string Section, string Id) ShapeOwner(JsonObject plan, string protocol, int port)
    {
        var owners = (from section in new[] { "InboundModel", "TcpForwarding", "UdpForwarding" }
                      from item in InstancePorts.Members(plan[section] as JsonObject, section)
                      where item.Flag("Enabled") && InstancePorts.Bindings(item, section).Any(b =>
                          b.Network.ToLowerInvariant() == protocol && b.Port == port)
                      select (section, item.Text("Id"))).Take(2).ToArray();
        return owners.Length == 1 ? owners[0] : throw new OperationException("该端口没有唯一的受管监听。端口限速会同时影响所有地址族，请检查监听归属。");
    }

    public static JsonObject Prepare(ArchiveStore store, string host, string kind, JsonObject data, string publicKey)
    {
        var plan = TcpChains.Plan(store, host);
        var state = ArchiveStore.ReadJson(SafePath.Resolve(store.Paths.Instance(host), "deployment-state.json"));
        var book = new LocalAccess(store).Read();
        if (book.Busy) throw new OperationException("请先核对授权状态。");
        var rows = data.Text("Rows").Split(['\n', '\r'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var rules = new JsonArray();
        if (kind == "nft")
        {
            if (plan.Text("Firewall.Mode") == "PreserveExisting" || rows.Length is < 1 or > 64)
                throw new OperationException("需要 Deploy 托管的 nftables 防火墙和 1–64 条转发规则。");
            static bool Address(string value) => System.Net.IPAddress.TryParse(value, out var ip) &&
                ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.ToString() == value &&
                ip.GetAddressBytes()[0] is > 0 and < 224 and not 127 && !value.StartsWith("169.254.", StringComparison.Ordinal);
            var local = plan.Text("Server.IPv4");
            if (!Address(local)) throw new OperationException("转发需要实例的本机 IPv4。");
            var policy = new InstancePorts(InstancePreferences.Read(store, host));
            var seen = new HashSet<(string, int)>();
            foreach (var extra in new[] { "wire", "sni" })
            {
                var existing = Record(store, host, extra);
                if (existing.Flag("Pending")) throw new OperationException("请先核对现有网络扩展。");
                seen.Add((extra == "wire" ? "udp" : "tcp", existing.Number("Live.Config.Port")));
            }
            foreach (var row in rows)
            {
                var parts = row.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length != 5 || parts[0] is not ("tcp" or "udp") ||
                    !int.TryParse(parts[1], out var port) || port is < 1 or > 65535 ||
                    !Address(parts[2]) || parts[2] == local ||
                    !int.TryParse(parts[3], out var dest) || dest is < 1 or > 65535 ||
                    !System.Net.IPNetwork.TryParse(parts[4], out var source) ||
                    source.BaseAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || source.ToString() != parts[4])
                    throw new OperationException("每行填写 tcp/udp、本机端口、目标 IPv4、目标端口和来源 IPv4 网段。端口范围 1–65535。");
                if (!seen.Add((parts[0], port)) || !policy.Available(plan, state, new(parts[0] == "tcp" ? "Tcp" : "Udp", "*", port)))
                    throw new OperationException("转发端口已占用、重复或不符合本机端口策略。");
                rules.Add(new JsonObject { ["Protocol"] = parts[0], ["Port"] = port, ["Target"] = parts[2],
                    ["Destination"] = dest, ["Source"] = parts[4] });
            }
            return new() { ["Address"] = local, ["Rules"] = rules };
        }
        if (kind == "shape")
        {
            var total = data.Number("Total");
            if (data.Number("Ingress", -1) is < 0 or > 100000 && data.ContainsKey("Ingress"))
                throw new OperationException("接收限额须为 0–100000 Mbps。");
            if (total is < 1 or > 100000 || !Regex.IsMatch(data.Text("Device"), @"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$") || rows.Length > 64)
                throw new OperationException("请填写有效网卡和 1–100000 Mbps 上限。");
            var used = new HashSet<(string, int)>();
            foreach (var row in rows)
            {
                var parts = row.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length != 3 || !int.TryParse(parts[2], out var rate) || rate < 1 || rate > total)
                    throw new OperationException("每行填写 tcp/udp 端口 Mbps，或 user 专用授权ID Mbps。");
                var protocol = parts[0];
                int port;
                if (protocol == "user")
                {
                    var g = book.Find(parts[1]);
                    if (g.Instance != host || !g.Exclusive || g.State != "Active" || g.Verified == null)
                        throw new OperationException("按人限速要求本机有效的独占授权。");
                    var listener = InstancePorts.Members(plan["InboundModel"] as JsonObject, "InboundModel")
                        .SingleOrDefault(i => i.Text("Id") == g.Inbound);
                    if (listener == null || !listener.Flag("Enabled") || listener.Text("Protocol") != g.Protocol ||
                        listener.Number("Listener.Port") != g.Port || !listener.Strings("UserIds").SequenceEqual([g.User]))
                        throw new OperationException("专用监听归属已变化，请先重新核对授权。");
                    protocol = "tcp";
                    port = g.Port;
                }
                else if (!int.TryParse(parts[1], out port)) throw new OperationException("端口无效。");
                if (protocol is not ("tcp" or "udp") || !used.Add((protocol, port)))
                    throw new OperationException("请输入有效协议，同一端口不能重复限速。");
                _ = ShapeOwner(plan, protocol, port);
                rules.Add(new JsonObject { ["Protocol"] = protocol, ["Port"] = port, ["Mbps"] = rate });
            }
            return new() { ["Device"] = data.Text("Device"), ["Total"] = total, ["Ingress"] = data.Number("Ingress"), ["Rules"] = rules };
        }
        var listen = data.Number("Port");
        var nft = Record(store, host, "nft");
        if (nft.Flag("Pending") || (nft.At("Live.Config.Rules") as JsonArray ?? []).Any(r =>
            r.Number("Port") == listen && r.Text("Protocol") == (kind == "wire" ? "udp" : "tcp")))
            throw new OperationException("请先核对 nftables 转发端口。");
        if (!new InstancePorts(InstancePreferences.Read(store, host)).Available(plan, state, new(kind == "sni" ? "Tcp" : "Udp", "*", listen)))
            throw new OperationException("端口冲突或超出允许范围。");
        if (kind == "wire")
            return new() { ["Port"] = listen, ["PublicKey"] = publicKey, ["Network"] = data.Text("Network") };
        if (kind != "sni" || rows.Length is < 1 or > 32) throw new OperationException("请填写 1–32 行精确域名及目标端口。");
        foreach (var row in rows)
        {
            var parts = row.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 || !int.TryParse(parts[1], out var port)) throw new OperationException("每行填写域名和本机 AnyTLS 端口。");
            var name = parts[0].ToLowerInvariant();
            DeploymentPlans.Domain(name);
            var entry = InstancePorts.Members(plan["InboundModel"] as JsonObject, "InboundModel").SingleOrDefault(i =>
                i.Flag("Enabled") && i.Text("Protocol") == "AnyTLS" && i.Text("Listener.Address") == "0.0.0.0" && !i.Flag("Options.EchEnabled") &&
                i.Text("Options.ServerName") == name && i.Number("Listener.Port") == port);
            if (entry == null || rules.Any(r => r.Text("Domain") == name) || book.Grants.Any(g =>
                g.Instance == host && g.Inbound == entry.Text("Id") && g.State != "Revoked"))
                throw new OperationException("仅接受名称一致的已启用自用 AnyTLS 监听。禁止 ECH、域名重复和已有个人授权。");
            if (InstancePreferences.Read(store, host).At("Mappings." + entry.Text("Id") + "-IPv4") != null)
                throw new OperationException("已有独立的外部端点映射，不能叠加 SNI 复用。");
            rules.Add(new JsonObject { ["Domain"] = name, ["Target"] = port });
        }
        return new() { ["Port"] = listen, ["Routes"] = rules };
    }
}

public sealed partial class WorkflowEngine
{
    public async Task<JsonObject> NetworkExtra(string host, string kind, string action, string stamp, string? reviewedConfig, JsonObject data,
        JsonObject? keys, CancellationToken token)
    {
        using var held = store.LockInstance(host);
        var plan = TcpChains.Plan(store, host);
        InstanceLifecycle.RequireIndependent(store, host, plan);
        if (NetworkExtras.Stamp(store, host, kind) != stamp ||
            action is not ("inspect" or "apply" or "remove")) throw new OperationException("实例不可用或审阅已过期。");
        var book = NetworkExtras.Record(store, host, kind);
        var path = NetworkExtras.PathFor(store, host, kind);
        var expected = book.Text("Live.Hash", "Absent");
        if (action != "inspect" && (book.Flag("Pending") || action == "apply" != (expected == "Absent")))
            throw new OperationException("请先读取远端状态。更换配置须明确移除旧版本。");
        var request = new JsonObject { ["Kind"] = kind, ["Action"] = action, ["Expected"] = expected };
        if (action == "apply")
        {
            request["Config"] = NetworkExtras.Prepare(store, host, kind, data, keys.Text("Public"));
            if (ArchiveStore.Fingerprint(request["Config"]!) != reviewedConfig)
                throw new OperationException("网络扩展配置在审阅后发生变化，请重新确认。");
            if (kind == "wire") book["Client"] = keys!.DeepClone();
        }
        var dir = store.Paths.Instance(host);
        var state = ArchiveStore.ReadJson(SafePath.Resolve(dir, "deployment-state.json"));
        await using var c = PinnedContext(host, plan, state, token);
        try
        {
            var audit = await c.Run("audit.sh");
            Supported(new JsonObject { ["OsId"] = RemoteAssets.Marker(audit.Output, "OS_ID"),
                ["OsVersion"] = RemoteAssets.Marker(audit.Output, "OS_VERSION"), ["Architecture"] = RemoteAssets.Marker(audit.Output, "ARCH") });
            if (action == "apply" && kind == "sni")
            {
                var current = await VerifiedInboundState(c);
                foreach (var route in request.At("Config.Routes")!.AsArray())
                {
                    var entry = InstancePorts.Members(plan["InboundModel"] as JsonObject, "InboundModel")
                        .Single(i => i.Text("Protocol") == "AnyTLS" && i.Number("Listener.Port") == route.Number("Target") &&
                            i.Text("Options.ServerName") == route.Text("Domain"));
                    if (!current.Flag("Runtime." + entry.Text("Id") + ".Active"))
                        throw new OperationException("后端监听未运行，不能复用。");
                }
            }
            if (action == "apply" && kind == "shape")
            {
                var owners = request.At("Config.Rules")!.AsArray()
                    .Select(r => NetworkExtras.ShapeOwner(plan, r.Text("Protocol"), r.Number("Port")));
                foreach (var group in owners.GroupBy(o => o.Section))
                {
                    if (group.Key != "InboundModel") { await VerifyForwardState(c, group.Key); continue; }
                    var current = await VerifiedInboundState(c);
                    if (group.Any(o => !current.Flag("Runtime." + o.Id + ".Active") || !current.Flag("Runtime." + o.Id + ".Enabled")))
                        throw new OperationException("限速监听未启用或未运行，请先检查入站。");
                }
            }
            if (action != "inspect")
            {
                book["Pending"] = true;
                book["Request"] = request.DeepClone();
                store.WriteSecret(path, book);
            }
            var args = kind == "nft" ? FirewallParameters(plan, true) : new Dictionary<string, string>();
            if (kind == "nft")
            {
                args["NFT_RELAY"] = "true";
                args["NFT_WRITE"] = Bool(action != "inspect");
            }
            args["EXTRA"] = request.ToJsonString();
            var reply = await c.Run("network-extras.sh", args,
                action != "inspect", 100, "EXTRA_OK");
            var live = JsonNode.Parse(RemoteAssets.Marker(reply.Output, "EXTRA_STATE"))!.AsObject();
            if (live.Text("Hash") != "Absent")
            {
                if (!Regex.IsMatch(live.Text("Hash"), "^[a-f0-9]{64}$") ||
                    !(JsonNode.DeepEquals(live["Config"], book.At("Request.Config")) ||
                      live.Text("Hash") == expected && JsonNode.DeepEquals(live["Config"], book.At("Live.Config"))))
                    throw new OperationException("远端版本不属于本次审阅，未接管。");
            }
            else book.Remove("Client");
            book["Live"] = live.DeepClone();
            book["Pending"] = false;
            book.Remove("Request");
            store.WriteSecret(path, book);
            return live;
        }
        finally { book.Clear(); }
    }
}
