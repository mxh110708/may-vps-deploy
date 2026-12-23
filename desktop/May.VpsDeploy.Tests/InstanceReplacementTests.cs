using System.Text.Json.Nodes;
using May.VpsDeploy.Core;

internal sealed partial class BoundaryTests
{
    private void ReplacementExperience()
    {
        using var f = new Fixture(repository);
        var old = Address39Plan(f, "Original", "192.0.2.10");
        var next = Address39Plan(f, "New", "192.0.2.11");
        var relay = Address39Plan(f, "Relay", "192.0.2.21");
        var front = Address39Plan(f, "Front", "192.0.2.22");
        var unrelated = Address39Plan(f, "Unrelated", "192.0.2.31");
        var source = f.Relative(old); var target = f.Relative(next);
        void Save(JsonObject plan) => ArchiveStore.WriteJson(SafePath.Resolve(f.Paths.Instance(f.Relative(plan)), "deployment-plan.json"), plan);
        ReplacementReview Preview() => InstanceReplacement.Preview(f.Store, source, target);
        Refuses(() => InstanceReplacement.Preview(f.Store, source, source), "same-host address change accepted as replacement");
        Refuses(() => InstanceReplacement.Preview(f.Store, source, "unknown"), "missing target accepted");
        var empty = Preview();
        Check(empty.Blockers.Count == 0 && !empty.Impacts.Any(r => r.Category is "服务器下一跳" or "线路与转发" or "客户端与节点组"),
            "unused optional components appeared for a standalone instance");

        var path = SafePath.Resolve(f.Paths.Instance(f.Relative(relay)), "extras/nft.dotnet.private.json");
        var rule = new JsonObject { ["Target"] = old.Text("Server.IPv4"), ["Source"] = "198.51.100.4/32",
            ["Protocol"] = "tcp", ["Port"] = 18443, ["Destination"] = 443 };
        var config = new JsonObject { ["Address"] = relay.Text("Server.IPv4"), ["Rules"] = new JsonArray(rule) };
        var extension = new JsonObject { ["Pending"] = true, ["Request"] = new JsonObject { ["Config"] = config } };
        var deletion = new InstanceDeletion(f.Store);
        var reviewed = deletion.Review(source);
        f.Store.WriteSecret(path, extension);
        var pendingRelay = Preview();
        Check(pendingRelay.Blockers.Any(x => x.Contains("nftables")) && pendingRelay.Impacts.Any(x => x.Name.Contains("nftables")), "pending relay omitted");
        Refuses(() => deletion.Delete(reviewed), "late dependency bypassed deletion review");
        Refuses(() => new PrivateDirectory(f.Store).Review(f.Root + "-migration"), "pending extension copied");
        extension["Pending"] = false;
        extension["Live"] = new JsonObject { ["Config"] = config.DeepClone(), ["Hash"] = new string('a', 64) };
        extension.Remove("Request");
        f.Store.WriteSecret(path, extension);
        Refuses(() => LocalAccess.GuardRemoval(f.Store, source), "active relay destination removed");
        Check(Preview().Impacts.Any(x => x.Name.Contains("nftables")), "relay missing from replacement list");
        extension.Put("Live.Config", new JsonObject { ["Rules"] = new JsonArray(new JsonObject {
            ["Target"] = "192.0.2.200", ["Source"] = old.Text("Server.IPv4") + "/32" }) });
        f.Store.WriteSecret(path, extension);
        Refuses(() => LocalAccess.GuardRemoval(f.Store, source), "exact relay source removed");
        f.Store.WriteSecret(path, new JsonObject { ["Live"] = new JsonObject { ["Hash"] = "Absent" } });
        Check(!Preview().Impacts.Any(x => x.Name.Contains("nftables")), "removed relay still blocks replacement");
        var scheme = ClientSchemes.New(f.Paths);
        scheme["Name"] = "Office";
        var nodeId = InboundCatalog.NewId();
        var groupId = InboundCatalog.NewId();
        var member = InboundCatalog.NewId();
        var group = new JsonObject
        {
            ["Name"] = "Shared", ["Id"] = groupId,
            ["Nodes"] = new JsonArray(new JsonObject
            {
                ["Id"] = member, ["name"] = "Primary",
                ["ManagedOrigin"] = new JsonObject { ["Instance"] = source, ["Role"] = "RealityEntry" }
            })
        };
        f.Store.WriteSecret(f.Paths.Resolve("private/client-node-groups/" + groupId + ".dotnet.private.json"), group);
        scheme["Nodes"] = new JsonArray(
            new JsonObject { ["Id"] = nodeId, ["name"] = "Selected", ["GroupOrigin"] = new JsonObject { ["Id"] = groupId, ["MemberId"] = member } },
            new JsonObject { ["Id"] = InboundCatalog.NewId(), ["name"] = "Manual",
                ["sing_box"] = new JsonObject { ["server"] = old.Text("Server.IPv4"), ["password"] = "synthetic-only" } });
        scheme["Targets"]!["SingBox"] = "synthetic-only.json";
        f.Store.WriteSecret(ServerOutboundRouting.SchemeFile(f.Paths, scheme.Text("Id")), scheme);
        var reference = new JsonObject { ["SchemeId"] = scheme.Text("Id"), ["NodeId"] = nodeId };
        front.Put("ServerOutbound.RealityEntry", new JsonObject { ["Name"] = "Main", ["AdditionalHops"] = new JsonArray(reference.DeepClone()) });
        relay.Put("Shadowsocks.TrustedEntryIPv4s", new JsonArray("192.0.2.10"));
        relay.Put("Shadowsocks.TrustedEntryIPv6s", new JsonArray("2001:db8::10"));
        old.Put("Server.IPv6", JsonValue.Create("2001:db8::10"));
        old.Put("Shadowsocks.TrustedEntryIPv4s", new JsonArray("192.0.2.21"));
        var tcp = new JsonObject
        {
            ["Id"] = InboundCatalog.NewId(), ["Name"] = "Standby", ["Enabled"] = false,
            ["TargetAddress"] = "192.0.2.99", ["TargetGroup"] = new JsonObject { ["BackupAddress"] = "192.0.2.10" },
            ["AllowedSources"] = new JsonArray("192.0.2.0/24")
        };
        var udp = new JsonObject
        {
            ["Id"] = InboundCatalog.NewId(), ["Name"] = "Pool", ["Enabled"] = true, ["TargetAddress"] = "192.0.2.99",
            ["TargetGroup"] = new JsonObject { ["Version"] = 2, ["AdditionalTargets"] = new JsonArray(new JsonObject { ["Address"] = "2001:db8::10" }) }
        };
        relay.Put("TcpForwarding.Rules", new JsonArray(tcp));
        relay.Put("UdpForwarding.Rules", new JsonArray(udp));
        Save(old); Save(front); Save(relay);

        var model = InboundCatalog.Empty();
        var outbound = InboundCatalog.AddDirect(model, "Regional route");
        outbound["Kind"] = "Proxy"; outbound["Source"] = reference.DeepClone();
        relay["InboundModel"] = model;
        Save(relay);
        var first = Preview();
        Check(first.Blockers.Count == 0, "ordinary resource graph unexpectedly blocked");
        Check(first.Impacts.Any(r => r.Name.Contains("Office / Selected") && r.Reason.Contains("间接")), "reusable group consumers missed");
        Check(first.Impacts.Any(r => r.Category == "客户端与节点组" && r.Name.Contains("Manual") && r.Reason.Contains("地址命中")), "manual node missed");
        Check(first.Impacts.Count(r => r.Category == "服务器下一跳") == 2, "additional or independent next hop missed");
        Check(first.Impacts.Any(r => r.Name.Contains("Standby") && r.Reason.Contains("停用")) && first.Impacts.Any(r => r.Name.Contains("Pool")),
            "disabled backup or balanced IPv6 target missing");
        Check(first.Impacts.Any(r => r.Category == "外部文件") && first.Impacts.Count(r => r.Category == "来源白名单") == 4,
            "exports, trusted sources or CIDR matches missing");
        Check(!first.Impacts.Any(r => r.Owner == InstanceReplacement.Label(f.Relative(unrelated))), "unrelated instance implicated");
        var text = System.Text.Json.JsonSerializer.Serialize(first);
        Check(!text.Contains("synthetic-only") && !text.Contains("192.0.2.") && !text.Contains("2001:db8"), "preview exposed private configuration");

        Check(first.Checks.Any(s => s.Contains("缺少原机使用的地址族")), "missing IPv6 on replacement was not reported");
        var independent = InboundCatalog.Empty();
        InboundCatalog.AddInbound(independent, InboundCatalog.EmptyCredentials(), "Shadowsocks2022");
        old["InboundModel"] = independent;
        Save(old);
        Check(Preview().Checks.Any(s => s.Contains("独立入站") && s.Contains("未发现")), "missing independent protocol not reported");
        next.Put("ProtocolInventory.ShadowsocksLanding.Installed", JsonValue.Create(true));
        next.Put("ProtocolInventory.ShadowsocksLanding.Enabled", JsonValue.Create(true));
        Save(next);
        Check(Preview().Checks.Any(s => s.Contains("独立入站") && s.Contains("同类归档")),
            "equivalent protocol in fixed and independent roles did not use the same comparison");
        var journal = f.Paths.Resolve("private/client-publish/" + InboundCatalog.NewId() + "/transaction.json");
        ArchiveStore.WriteJson(journal, new JsonObject { ["Phase"] = "Preparing", ["SchemeId"] = scheme.Text("Id") });
        Check(Preview().Blockers.Any(s => s.Contains("导出")), "affected export journal missed");
        ArchiveStore.WriteJson(journal, new JsonObject { ["Phase"] = "RolledBack", ["SchemeId"] = scheme.Text("Id") });

        var syncId = InboundCatalog.NewId();
        var syncFile = f.Paths.Resolve("private/client-source-sync/transactions/" + syncId + ".dotnet.private.json");
        var sync = new JsonObject
        {
            ["Id"] = syncId, ["Schema"] = 1, ["Phase"] = "NeedsRecovery",
            ["Items"] = new JsonArray(new JsonObject
            {
                ["Id"] = groupId, ["Kind"] = "Group", ["Before"] = group.DeepClone(), ["After"] = group.DeepClone()
            })
        };
        f.Store.WriteSecret(syncFile, sync);
        Check(Preview().Blockers.Any(s => s.Contains("Shared") && s.Contains("来源")), "group source recovery was overlooked");
        sync["Phase"] = "Completed";
        f.Store.WriteSecret(syncFile, sync);
        Check(Preview().Blockers.Count == 0, "completed local transactions blocked review");

        var chain = TcpChains.New(f.Relative(front));
        chain["Name"] = "ThreeHosts"; chain["RelayInstance"] = f.Relative(relay); chain["LandingInstance"] = source;
        chain["Landing"] = reference.DeepClone();
        var tunnel = WireGuardTunnels.New(f.Relative(relay)); tunnel["SecondInstance"] = source; tunnel["Name"] = "Underlay";
        void Record(string file, JsonObject config, string phase) => ArchiveStore.WriteJson(file, new JsonObject
            { ["Version"] = 1, ["Phase"] = phase, ["Configuration"] = config.DeepClone() });
        var chainFile = TcpChains.FileName(f.Paths, chain.Text("Id"));
        var tunnelFile = WireGuardTunnels.FileName(f.Paths, tunnel.Text("Id"));
        Record(chainFile, chain, "Applying"); Record(tunnelFile, tunnel, "Active");
        var links = InstanceLifecycle.PendingLinks(f.Store, source);
        Check(links.Single().Id == chain.Text("Id") && InstanceLifecycle.PendingLinks(f.Store, target).Count == 0, "pending chain not scoped to participants");
        Refuses(() => new PrivateDirectory(f.Store).Review(f.Root + "-pending-links"), "pending cross-host link moved");
        var linked = Preview();
        Check(linked.Blockers.Any(s => s.Contains("Original")) && linked.Impacts.Any(r => r.Name.Contains("ThreeHosts")) &&
            linked.Impacts.Any(r => r.Name.Contains("Underlay")), "indirect chain participant or second tunnel endpoint missing");
        Record(chainFile, chain, "RolledBack"); Record(tunnelFile, tunnel, "Recovering");
        Check(InstanceLifecycle.PendingLinks(f.Store, source).Single().Kind == "WireGuard", "wrong recovery entry after chain rollback");
        Record(tunnelFile, tunnel, "Removed");
        Check(Preview().Blockers.Count == 0 && InstanceLifecycle.PendingLinks(f.Store, source).Count == 0, "finished transactions still blocking");

        var pending = SafePath.Resolve(f.Paths.Instance(target), "operation-pending.dotnet.json");
        ArchiveStore.WriteJson(pending, new JsonObject { ["Phase"] = "AwaitingConfirmation" });
        Check(Preview().Blockers.Any(s => s.Contains("New")), "unconfirmed target accepted");
        ArchiveStore.WriteJson(pending, new JsonObject { ["Phase"] = "Committed" });
        ArchiveStore.AtomicWrite(SafePath.Resolve(f.Paths.Instance(f.Relative(unrelated)), "deployment-plan.json"), "broken"u8.ToArray());
        var warnings = new List<string>();
        var visible = f.Store.ScanInstances(warnings.Add).ToArray();
        Check(warnings.Single().Contains(f.Relative(unrelated)) && visible.Any(i => i.RelativePath == source),
            "bad instance plan hid healthy instances or was omitted without explanation");
        var options = InstanceAddressChanges.Options(old);
        options["IPv4"] = "192.0.2.42";
        try
        {
            InstanceAddressChanges.Prepare(f.Store, new(OperationKind.InstanceAddress, source, options));
            throw new Exception("incomplete instance set allowed a reference-dependent change");
        }
        catch (OperationException ex) { Check(ex.Message.Contains(f.Relative(unrelated)), "missing dependency not identified"); }
        var broken = ServerOutboundRouting.SchemeFile(f.Paths, InboundCatalog.NewId());
        ArchiveStore.AtomicWrite(broken, "bad"u8.ToArray());
        var original = Directory.GetFiles(f.Paths.Private, "*", SearchOption.AllDirectories)
            .ToDictionary(path => path, path => (ArchiveStore.Digest(File.ReadAllBytes(path)), File.GetLastWriteTimeUtc(path)));
        var partial = Preview();
        Check(partial.Blockers.Count >= 2 && partial.Impacts.Count > 0, "unreadable records treated as no dependencies");
        Check(original.Count == Directory.GetFiles(f.Paths.Private, "*", SearchOption.AllDirectories).Length &&
            original.All(p => p.Value == (ArchiveStore.Digest(File.ReadAllBytes(p.Key)), File.GetLastWriteTimeUtc(p.Key))),
            "preview rewrote or created local files");
    }
}
