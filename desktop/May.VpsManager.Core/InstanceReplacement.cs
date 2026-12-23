using System.Net;
using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public sealed record ReplacementImpact(string Category, string Owner, string Name, string Reason);
public sealed record ReplacementReview(string Source, string Target, IReadOnlyList<ReplacementImpact> Impacts,
    IReadOnlyList<string> Blockers, IReadOnlyList<string> Checks);

// A local inventory only. No request, credentials, replacement map or executable plan leaves this boundary.
public static class InstanceReplacement
{
    internal static HashSet<IPAddress> Addresses(JsonObject plan)
    {
        var result = new HashSet<IPAddress>();
        foreach (var field in new[] { "Server.IPv4", "Server.IPv6", "Shadowsocks.SecondaryIpv6Address" })
            if (IPAddress.TryParse(plan.Text(field), out var ip)) result.Add(ip);
        return result;
    }

    private static bool Matches(string text, HashSet<IPAddress> addresses) =>
        IPAddress.TryParse(text, out var ip) ? addresses.Contains(ip) :
        IPEndPoint.TryParse(text, out var endpoint) && addresses.Contains(endpoint.Address);

    internal static void MarkClientReferences(JsonObject metadata, JsonObject document, HashSet<IPAddress> addresses)
    {
        var nodes = document["Nodes"]!.AsArray();
        var projected = metadata["Nodes"]!.AsArray();
        for (var i = 0; i < nodes.Count; i++)
            if (new[] { "sing_box.server", "clash.server", "Egress.ExpectedAddress" }.Any(k => Matches(nodes[i].Text(k), addresses)))
                projected[i]!["AddressMatch"] = true;
        foreach (var format in new[] { "Clash", "SingBox" })
            if (document.Text("Targets." + format) != "") metadata[format] = true;
    }

    public static ReplacementReview Preview(ArchiveStore store, string source, string target)
    {
        if (string.IsNullOrWhiteSpace(source) || string.IsNullOrWhiteSpace(target) ||
            string.Equals(source, target, StringComparison.OrdinalIgnoreCase))
            throw new OperationException("请选择两个不同的实例。同机更换地址请使用修改地址。");

        var snapshot = OperationsResources.ReadSnapshot(store, DateTimeOffset.UtcNow, source);
        var instances = snapshot.Instances.ToDictionary(i => i.RelativePath, StringComparer.Ordinal);
        if (!instances.TryGetValue(source, out var old) || !instances.TryGetValue(target, out var next))
            throw new OperationException("原实例或接替实例已不存在，请刷新实例列表。");
        var addresses = Addresses(old.Plan);
        var newAddresses = Addresses(next.Plan);
        var blockers = new HashSet<string>(snapshot.Overview.Issues, StringComparer.Ordinal);
        var checks = new HashSet<string>(StringComparer.Ordinal);
        var rows = new HashSet<ReplacementImpact>();
        var book = new LocalAccess(store).Read();
        if (book.Busy) blockers.Add("有未核实的授权或配额变更。");
        foreach (var grant in book.Grants.Where(g => g.Instance == source || g.Instance == target))
        {
            var delivered = book.Deliveries.Any(r => r.Grants.Zip(r.Revisions).Contains((grant.Id, grant.Revision)));
            rows.Add(new("使用者授权", Label(grant.Instance), book.People.Single(p => p.Id == grant.Owner).Alias + " · " + grant.Id,
                grant.Protocol + " · " + grant.Endpoint + " · " + grant.State + " · " +
                (grant.Policy == null ? "未计量" : "独占端口，已用 " + grant.Meter?.Used + " B") +
                (delivered ? " · 已生成，外部副本未知" : " · 当前修订尚未交付")));
            if (grant.State != "Revoked") checks.Add("新机生成独立身份。冻结旧授权并核对两端用量后再转额，退回也须重新审阅。");
        }
        var involved = new HashSet<string>(StringComparer.Ordinal) { source, target };
        var seeds = new Dictionary<string, string>(StringComparer.Ordinal);
        var owners = new HashSet<(string Kind, string Id)>();
        var items = snapshot.Overview.Items;
        var index = items.ToDictionary(i => i.Key, StringComparer.Ordinal);

        if (addresses.Count == 0 || newAddresses.Count == 0) blockers.Add("实例缺少可识别的地址，请先核对归档。");
        if (addresses.Overlaps(newAddresses)) blockers.Add("两台实例有相同地址，不能仅凭地址确定归属。");
        if (instances.Values.Any(i => i != old && i != next &&
            (Addresses(i.Plan).Overlaps(addresses) || Addresses(i.Plan).Overlaps(newAddresses))))
            blockers.Add("另有实例使用原机或接替实例地址，请核对所有权。");
        if (addresses.Any(ip => !newAddresses.Any(n => n.AddressFamily == ip.AddressFamily)))
            checks.Add("接替实例缺少原机使用的地址族，请核对双栈入口、落地和预期出口。");
        var pins = new HashSet<string>(StringComparer.Ordinal);
        foreach (var host in new[] { old, next })
        {
            if (host.Plan.Flag("DesktopImport.OfflineOnly")) blockers.Add(host.RelativePath + " 仅有离线归档，需独立接入并验证。");
            try
            {
                if (!pins.Add(InstanceAddressChanges.Pin(store, host.Plan.Text("Server.IPv4"))))
                    checks.Add("两份归档的 SSH 主机指纹相同，请独立核对两台机器的身份。");
            }
            catch (Exception e) when (e is OperationException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidOperationException)
            { checks.Add(Label(host.RelativePath) + " 未找到管理地址的有效主机指纹，请独立核对 SSH 身份。"); }
        }
        foreach (var item in items.Where(i => i.Instance == source && i.Kind != "Recovery"))
            seeds[item.Key] = item.Kind is "ClientNode" or "ClientGroup" ? "直接引用原实例" : "原实例上的资源";
        CompareServices(old, next, items, checks);

        void Links(IEnumerable<JsonObject> records, bool chain)
        {
            foreach (var record in records)
            {
                if (record.Text("Phase") is "Removed" or "RolledBack") continue;
                var config = record["Configuration"]!.AsObject();
                var participants = chain ? TcpChains.Instances(config) : WireGuardTunnels.Instances(config);
                var key = chain ? OperationsResources.ChainKey(config.Text("Id")) : OperationsResources.TunnelKey(config.Text("Id"));
                if (chain) CheckList(config, "FrontSources", config.Text("FrontInstance"), config.Text("Name"));
                if (!participants.Contains(source)) continue;
                involved.UnionWith(participants);
                seeds[key] = "直接参与 · " + string.Join(chain ? " → " : " ↔ ", participants.Select(Label));
                if (participants.Contains(target)) checks.Add(config.Text("Name") + " 已包含接替实例，不能直接互换角色。");
            }
        }
        Links(snapshot.Chains, true);
        Links(snapshot.Tunnels, false);

        void CheckList(JsonNode obj, string field, string owner, string name)
        {
            var entries = obj.Strings(field);
            bool Covers(string entry, IPAddress ip) => IPAddress.TryParse(entry, out var literal) ? literal.Equals(ip) :
                IPNetwork.TryParse(entry, out var net) && ip.AddressFamily == net.BaseAddress.AddressFamily && net.Contains(ip);
            if (!entries.Any(v => addresses.Any(ip => Covers(v, ip)))) return;
            var covered = newAddresses.Count(ip => entries.Any(v => Covers(v, ip)));
            rows.Add(new("来源白名单", Label(owner), name,
                $"{ListLabel(field)}覆盖原地址，新机地址覆盖 {covered}/{newAddresses.Count}。请核对实际来源，网段覆盖不能证明实例归属。"));
            involved.Add(owner);
        }

        foreach (var host in snapshot.Instances)
        {
            var plan = host.Plan;
            var owner = host.RelativePath;
            foreach (var service in host.Extensions)
            {
                var targetHit = service.Targets.Any(ip => Matches(ip, addresses));
                var sourceHit = service.Sources.Any(cidr => addresses.Any(ip => System.Net.IPNetwork.Parse(cidr).Contains(ip)));
                if (owner != source && owner != target && !targetHit && !sourceHit) continue;
                if (service.Pending) blockers.Add($"{Label(owner)} 的{service.Name}有未确认操作。");
                if (targetHit || sourceHit)
                {
                    seeds.TryAdd(OperationsResources.Key(owner, "NetworkExtra", service.Kind),
                        targetHit ? "内核转发目标指向原机" : "来源网段覆盖原机，需确认归属");
                    if (sourceHit) checks.Add($"{Label(owner)} 的 nftables 来源网段需要核对新机是否仍在允许范围内。");
                }
                if (owner == source) checks.Add($"迁移前核对{service.Name}，独立扩展不会自动复制到新机。");
            }
            foreach (var field in new[] { "Shadowsocks.TrustedEntryIPv4s", "Shadowsocks.TrustedEntryIPv6s" })
            {
                if (owner != source) CheckList(plan, field, owner, "固定落地");
                else if (plan.Strings(field).Length > 0)
                {
                    var missing = plan.Strings(field).Except(next.Plan.Strings(field), StringComparer.OrdinalIgnoreCase).Count();
                    rows.Add(new("来源白名单", Label(owner), "落地可信入口", ListLabel(field) + $" 原有 {plan.Strings(field).Length} 项，新机缺少 {missing} 项。"));
                }
            }
            foreach (var role in ServerOutboundRouting.Roles)
            {
                if (plan.At("ServerOutbound." + role) is not JsonObject route) continue;
                var hops = new[] { route }.Concat((route["AdditionalHops"] as JsonArray ?? []).OfType<JsonObject>());
                if (hops.Any(h => Matches(h.Text("Endpoint"), addresses) || Matches(h.Text("ExpectedAddress"), addresses)))
                    seeds.TryAdd(OperationsResources.Key(owner, "ServerRoute", role), "下一跳或预期出口地址命中，需确认");
            }
            foreach (var outbound in InboundCatalog.Items(plan["InboundModel"] as JsonObject ?? InboundCatalog.Empty(), "Outbounds"))
                if (Matches(outbound.Text("ExpectedAddress"), addresses))
                    seeds.TryAdd(OperationsResources.Key(owner, "Outbound", outbound.Text("Id")), "独立出站预期地址命中，需确认");
            foreach (var (kind, fieldName) in new[] { ("TcpForward", "TcpForwarding.Rules"), ("UdpForward", "UdpForwarding.Rules") })
                foreach (var rule in (plan.At(fieldName) as JsonArray ?? []).OfType<JsonObject>())
                {
                    var key = OperationsResources.Key(owner, kind, rule.Text("Id"));
                    if (ForwardTargetGroups.Targets(rule).Any(t => Matches(t.Address, addresses)))
                        seeds.TryAdd(key, "转发目标地址命中（含备用与多目标），需确认");
                    var health = rule.At("TargetGroup.Health");
                    if (Matches(health.Text("PrimaryExit"), addresses) || Matches(health.Text("BackupExit"), addresses)
                        || health?["ExpectedExits"] is JsonObject exits && exits.Any(x => Matches(x.Value?.ToString() ?? "", addresses)))
                        seeds.TryAdd(key, "健康检查的预期出口命中，需确认");
                    foreach (var field in new[] { "AllowedSources", "ProxyReceive.TrustedSources", "ProxyReceive.ClientSources" })
                        CheckList(rule, field, owner, rule.Text("Name"));
                }
        }

        foreach (var client in snapshot.Clients)
            foreach (var node in client["Nodes"]!.AsArray().OfType<JsonObject>().Where(n => n.Flag("AddressMatch")))
            {
                var key = client.Text("Category") == "Scheme" ? OperationsResources.NodeKey(client.Text("Id"), node.Text("Id"))
                    : "group:" + client.Text("Id") + "#node:" + node.Text("Id");
                seeds.TryAdd(key, "节点或预期出口地址命中，需确认归属");
            }

        // Walk only from a dependency to its users. A shared consumer does not make
        // every unrelated supplier of that consumer part of this replacement.
        var consumers = items.SelectMany(i => i.References.Select(r => (Key: r, Item: i))).ToLookup(x => x.Key, x => x.Item);
        var queue = new Queue<string>(seeds.Keys);
        while (queue.TryDequeue(out var key))
        {
            if (!index.TryGetValue(key, out var item)) { blockers.Add("引用的资源未能读取，请先核对归档。"); continue; }
            foreach (var consumer in consumers[key])
                if (seeds.TryAdd(consumer.Key, "间接引用 · 经 " + item.Name)) queue.Enqueue(consumer.Key);
            if (item.Instance != "") involved.Add(item.Instance);
            if (item.Kind is "ClientNode" or "ClientGroup")
                owners.Add((item.Kind == "ClientNode" ? "Scheme" : "Group", item.Target));
            var label = OperationsResources.KindLabel(item.Kind);
            var category = item.Kind switch
            {
                "ClientNode" or "ClientGroup" => "客户端与节点组",
                "ServerRoute" or "Outbound" => "服务器下一跳",
                "Chain" or "WireGuard" or "TcpForward" or "UdpForward" or "NetworkExtra" => "线路与转发",
                _ => "组件与服务"
            };
            rows.Add(new(category, Label(item.Instance), label + " · " + item.Name,
                seeds[key] + " · " + OperationsResources.StatusLabel(item.Status)));
        }
        foreach (var host in involved)
        {
            if (!instances.TryGetValue(host, out var instance)) blockers.Add(Label(host) + " 缺少参与实例归档。");
            else if (!instance.CanMaintain) blockers.Add(Label(host) + " 存在草稿、未确认事务或不可读状态，请先核对实例和线路恢复入口。");
        }
        foreach (var client in snapshot.Clients.Where(s => owners.Contains((s.Text("Category"), s.Text("Id")))))
        {
            try { ClientSourceBarrier.RequireAvailable(store, client.Text("Category"), client.Text("Id")); }
            catch (OperationException) { blockers.Add(client.Text("Name") + " 存在未完成的来源或模板事务，请先恢复。"); }
            foreach (var format in new[] { "Clash", "SingBox" }.Where(format => client.Flag(format)))
                rows.Add(new("外部文件", "客户端", client.Text("Name") + " · " + format, "曾设置导出位置，未读取外部文件。请单独审阅、导出并核对客户端。"));
        }
        foreach (var file in new CandidatePublisher(store.Paths).Pending())
            if (owners.Contains(("Scheme", ArchiveStore.ReadJson(file).Text("SchemeId"))))
                blockers.Add("关联方案存在未完成的导出，请先到任务记录核对。");

        return new(Label(source), Label(target), rows.OrderBy(r => r.Category).ThenBy(r => r.Owner).ThenBy(r => r.Name).ToArray(),
            blockers.Order().ToArray(), checks.Order().ToArray());
    }

    private static string ListLabel(string field) => field switch
    {
        "FrontSources" => "前置允许来源",
        "Shadowsocks.TrustedEntryIPv4s" => "IPv4 可信入口",
        "Shadowsocks.TrustedEntryIPv6s" => "IPv6 可信入口",
        "ProxyReceive.TrustedSources" => "可信中转",
        "ProxyReceive.ClientSources" => "客户端来源",
        _ => "转发允许来源"
    };

    private static void CompareServices(ResourceInstance old, ResourceInstance next,
        IReadOnlyList<OperationsResource> resources, HashSet<string> checks)
    {
        static string Protocol(ResourceInstance host, OperationsResource item)
        {
            if (item.Kind == "Inbound")
                return InboundCatalog.Items(host.Plan["InboundModel"]!.AsObject(), "Inbounds")
                    .Single(n => n.Text("Id") == item.Target).Text("Protocol");
            return item.Target switch
            {
                "RealityEntry" => "Reality", "AnyTlsEntry" => "AnyTLS", "ShadowsocksLanding" => "Shadowsocks2022",
                _ => item.Target
            };
        }
        var services = resources.Where(i => i.Kind is "Protocol" or "Inbound").ToArray();
        var available = services.Where(i => i.Instance == next.RelativePath && i.Status == "Recorded")
            .Select(i => Protocol(next, i)).ToHashSet(StringComparer.Ordinal);
        foreach (var item in services.Where(i => i.Instance == old.RelativePath && i.Status != "Disabled"))
        {
            var type = Protocol(old, item);
            var note = available.Contains(type) ? "新机有同类归档，仍需核对监听、认证、证书和出站。" : "新机未发现已启用的同类归档。";
            checks.Add($"{OperationsResources.KindLabel(item.Kind)} · {item.Name}（{InboundCatalog.Label(type)}） · {note}");
        }
    }

    public static string Label(string relative)
    {
        const string suffix = "/May-VPS-Manager";
        if (relative == "") return "本地方案";
        return relative.EndsWith(suffix, StringComparison.Ordinal) ? relative[..^suffix.Length] : relative;
    }
}
