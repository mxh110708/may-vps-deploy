using System.Text.Json.Nodes;
using May.VpsDeploy.Core;

internal sealed partial class BoundaryTests
{
    private async Task ResourceManagementExperience()
    {
        using var f = new Fixture(repository);
        var arm = new JsonObject { ["OsId"] = "debian", ["OsVersion"] = "13", ["Architecture"] = "aarch64" };
        var armState = new JsonObject { ["Audit"] = arm };
        Check(TargetPlatform.Require(arm) == "arm64", "Debian ARM64");
        var pinned = InboundRendering.Core(f.Paths, armState);
        Check(pinned.Text("Artifact").Contains("linux-arm64") && pinned.Text("Reality.Artifact") == "Xray-linux-arm64-v8a.zip", "cross-architecture assets");
        Refuses(() => TargetPlatform.Guard(armState, new(OperationKind.BbrKernel, "", new())), "amd64 kernel on ARM64");
        arm["OsId"] = "ubuntu"; arm["OsVersion"] = "24.04";
        Refuses(() => TargetPlatform.Require(arm), "unverified Ubuntu arch");
        arm["Architecture"] = "x86_64";
        Check(TargetPlatform.Require(arm) == "amd64", "Ubuntu LTS");
        using (var target = new Fixture(repository))
        {
            var server = target.Plan("LabExtensions");
            server.Put("Import.Status", JsonValue.Create("Completed"));
            var host = target.Relative(server);
            var catalog = InboundCatalog.Empty();
            var listener = InboundCatalog.AddInbound(catalog, InboundCatalog.EmptyCredentials(), "AnyTLS", 32443);
            listener["Options"]!["ServerName"] = "one.example.com";
            listener["Enabled"] = true;
            server["InboundModel"] = catalog;
            target.SaveInstance(server);
            var routes = new JsonObject { ["Port"] = 31443, ["Rows"] = "one.example.com 32443" };
            JsonObject Prepare(string kind, JsonObject data) => NetworkExtras.Prepare(target.Store, host, kind, data, "");
            var relay = new JsonObject { ["Rows"] = "tcp 31443 192.0.2.17 11443 198.51.100.0/24\nudp 31443 192.0.2.17 11443 198.51.100.7/32" };
            var kernelRules = Prepare("nft", relay);
            var livePayload = new RemoteAssets(target.Paths).Payload("network-extras.sh", new Dictionary<string, string>
                { ["NFT_RELAY"] = "true", ["NFT_WRITE"] = "true", ["EXTRA"] = kernelRules.ToJsonString() });
            Check(livePayload.Contains("def relay_action():") && livePayload.Contains("mxh_firewall relay") &&
                livePayload.Contains("export VPS_PARAM_NFT_WRITE="), "managed firewall payload");
            Check(Prepare("nft", new JsonObject { ["Rows"] = "tcp 31443 192.0.2.17 443 0.0.0.0/0" })["Rules"]![0].Number("Destination") == 443, "HTTPS relay target");
            Check(kernelRules["Rules"]!.AsArray().Count == 2 && kernelRules.Text("Address") == server.Text("Server.IPv4"), "dual transport relay");
            foreach (var bad in new[] { "", "tcp 32443 192.0.2.17 8443 0.0.0.0/0", "tcp 31443 127.0.0.1 9443 0.0.0.0/0",
                "udp 31111 192.0.2.17 9443 192.0.2.2/24", "tcp 31111 example.org 8443 0.0.0.0/0",
                "tcp 31443 192.0.2.17 11443 0.0.0.0/0\ntcp 31443 192.0.2.18 11443 0.0.0.0/0" })
                Refuses(() => Prepare("nft", new JsonObject { ["Rows"] = bad }), "unsafe or conflicting relay");
            var shared = Prepare("sni", routes);
            Check(shared["Routes"]![0].Number("Target") == 32443, "backend identity");
            var uncertain = new JsonObject { ["Pending"] = true, ["Request"] = new JsonObject { ["Config"] = shared } };
            Check(NetworkExtras.UsesSni(uncertain, 32443, "one.example.com") &&
                !NetworkExtras.UsesSni(uncertain, 32443, "other.example.com"), "unconfirmed SNI scope");
            routes["Rows"] = "one.example.com 32443\none.example.com 32443";
            Refuses(() => Prepare("sni", routes), "duplicate SNI");
            routes["Rows"] = "other.example.com 32443";
            Refuses(() => Prepare("sni", routes), "unauthorized SNI");
            var rate = new JsonObject { ["Device"] = "eth0", ["Total"] = 100, ["Rows"] = "tcp 32443 25" };
            Check(Prepare("shape", rate)["Rules"]![0].Number("Mbps") == 25, "per-listener class");
            var alias = listener.DeepClone().AsObject();
            alias["Id"] = InboundCatalog.NewId();
            alias.Put("Listener.Address", JsonValue.Create("::1"));
            catalog["Inbounds"]!.AsArray().Add(alias);
            target.SaveInstance(server);
            Refuses(() => Prepare("shape", rate), "ambiguous shaping owner");
            catalog["Inbounds"]!.AsArray().Remove(alias);
            target.SaveInstance(server);
            rate["Rows"] = "tcp 32443 101";
            Refuses(() => Prepare("shape", rate), "overbooking");
            rate["Rows"] = "tcp 22 2";
            Refuses(() => Prepare("shape", rate), "arbitrary port");
            target.Store.WriteSecret(SafePath.Resolve(target.Paths.Instance(host), "extras/nft.dotnet.private.json"),
                new JsonObject { ["Live"] = new JsonObject { ["Hash"] = "owned", ["Config"] = kernelRules } });
            routes["Rows"] = "one.example.com 32443";
            Refuses(() => Prepare("sni", routes), "conflict with kernel relay");
            var keys = May.VpsDeploy.Infrastructure.WireClient.Generate();
            var archive = new JsonObject { ["Client"] = keys, ["Live"] = new JsonObject
            {
                ["Active"] = true, ["Hash"] = "proof", ["Server"] = May.VpsDeploy.Infrastructure.WireClient.Generate().Text("Public"),
                ["Config"] = new JsonObject { ["PublicKey"] = keys.Text("Public"), ["Network"] = "10.77.23.0/30", ["Port"] = 31831 }
            }};
            target.Store.WriteSecret(SafePath.Resolve(target.Paths.Instance(host), "extras/wire.dotnet.private.json"), archive);
            var dest = target.Paths.Resolve("client.conf");
            May.VpsDeploy.Infrastructure.WireClient.Save(target.Store, host, dest, "proof");
            var profile = File.ReadAllText(dest);
            Check(profile.Contains("AllowedIPs = 10.77.23.1/32") && profile.Contains("10.77.23.2/32") &&
                !profile.Contains("0.0.0.0/0") && profile.Contains(keys.Text("Private")), "wireguard client route");
            Refuses(() => May.VpsDeploy.Infrastructure.WireClient.Save(target.Store, host, dest, "stale"), "stale wire export");
            Refuses(() => NetworkExtras.RequireRemoved(target.Store, host), "untracked retirement");
        }
        var plan = f.Plan("PortPolicy"); plan.Put("Import.Status", JsonValue.Create("Completed"));
        plan.Put("Ports.SshRescue", JsonValue.Create(24001));
        plan["MayMonitorServer"] = new JsonObject { ["Port"] = 24002 };
        plan["WireGuardTunnel"] = new JsonObject { ["ListenPort"] = 24003 };
        var model = InboundCatalog.Empty();
        var draft = InboundCatalog.AddInbound(model, InboundCatalog.EmptyCredentials(), "Shadowsocks2022");
        var saved = new JsonObject { ["Allowed"] = "24000-24006, 25000", ["Reserved"] = "24000,25000" };
        var policy = new InstancePorts(saved);
        var state = new JsonObject();
        state.Put("ResourceObservation.SocketBindings", new JsonArray(new JsonObject
            { ["Network"] = "Tcp", ["Address"] = "192.0.2.55", ["Port"] = 24004 }));
        var port = policy.Allocate(plan, state, "InboundModel", InboundCatalog.Empty(), draft);
        Check(port == 24005, "automatic allocation ignored management, WireGuard or remote sockets");
        draft["Listener"]!["Port"] = port;
        Check(policy.Allocate(plan, state, "InboundModel", model, draft) == 24006, "duplicate local draft listener");
        saved["Reserved"] = "24000,24006,25000";
        Refuses(() => new InstancePorts(saved).Allocate(plan, state, "InboundModel", model, draft), "exhausted allocation succeeded");
        foreach (var bad in new[] { "0", "1-65536", "3-1", "-2", "1,,3", "1-2-3" })
            Refuses(() => _ = new InstancePorts(new JsonObject { ["Allowed"] = bad }), "bad interval " + bad);
        var socket = new InstancePorts.SocketKey("Tcp", "192.0.2.1", port);
        Check(socket.Overlaps(socket with { Address = "::" }) && socket.Overlaps(socket with { Address = "0.0.0.0" }) &&
            !socket.Overlaps(socket with { Network = "Udp" }) && !socket.Overlaps(socket with { Address = "192.0.2.2" }) &&
            !socket.Overlaps(socket with { Address = "v6-only" }), "wildcard or transport collision");
        plan["InboundModel"] = model.DeepClone();
        var deny = new InstancePorts(new JsonObject { ["Reserved"] = port.ToString() });
        deny.CheckPolicy(plan, "InboundModel", model);
        draft["Listener"]!["Port"] = 25000;
        Refuses(() => policy.CheckPolicy(plan, "InboundModel", model), "manual reservation ignored");
        draft["Listener"]!["Port"] = port;
        plan["InboundModel"]!["Inbounds"]![0]!["Enabled"] = false;
        Refuses(() => deny.CheckPolicy(plan, "InboundModel", model), "re-enable reused prohibited listener");
        var hops = new JsonObject { ["Protocol"] = "Hysteria2", ["Options"] = new JsonObject { ["HopPorts"] = "31000-31002" },
            ["Listener"] = new JsonObject { ["Address"] = "::", ["Port"] = 31001 } };
        Check(InstancePorts.Bindings(hops, "InboundModel").Count(s => s.Network == "Udp") == 3, "missing hop port");
        var settings = new JsonObject();
        ResourceEndpoints.Map(settings, draft, "IPv4", "192.0.2.1", "198.51.100.2:8443");
        Check(ResourceEndpoints.Resolve(settings, draft, "IPv4", "192.0.2.1").Port == 8443 &&
            draft.Number("Listener.Port") == port, "external map changed listener");
        Refuses(() => ResourceEndpoints.Resolve(settings, draft, "IPv4", "192.0.2.9"), "address change reused mapping");
        Refuses(() => ResourceEndpoints.Map(settings, draft, "IPv4", "192.0.2.1", "[2001:db8::1]:8443"), "mixed address family");
        ResourceEndpoints.Map(settings, draft, "IPv6", "2001:db8::1", "[2001:db8::5]:9443");
        Check(ResourceEndpoints.Resolve(settings, draft, "IPv6", "2001:db8::1").Port == 9443, "v6 endpoint lost");

        using (var isolated = new Fixture(repository))
        {
            var host = isolated.Plan("ManagedPorts");
            host.Put("Import.Status", JsonValue.Create("Completed"));
            isolated.SaveInstance(host);
            var relative = isolated.Relative(host);
            var directory = isolated.Paths.Instance(relative);
            var stateFile = SafePath.Resolve(directory, "deployment-state.json");
            var secretFile = SafePath.Resolve(directory, "secrets.dotnet.private.json");
            var (catalog, credentials) = InboundModel();
            var inbound = catalog["Inbounds"]![0]!.AsObject();
            var status = ArchiveStore.ReadJson(stateFile);
            var preview = InboundCatalog.Prepare(isolated.Store, new(OperationKind.Inbounds, relative, InboundCatalog.Options(status, "Apply", catalog, credentials)));
            host["InboundModel"] = catalog.DeepClone();
            ArchiveStore.WriteJson(SafePath.Resolve(directory, "deployment-plan.json"), host);
            var secrets = isolated.Store.ReadSecret(secretFile);
            secrets["Inbounds"] = credentials.DeepClone();
            isolated.Store.WriteSecret(secretFile, secrets);
            status["Inbounds"] = new JsonObject { ["RemoteHash"] = new string('e', 64), ["ModelFingerprint"] = ArchiveStore.Fingerprint(catalog),
                ["Core"] = preview.Payload["Core"]!.DeepClone(), ["Bindings"] = preview.Payload["Bindings"]!.DeepClone() };
            ArchiveStore.WriteJson(stateFile, status);
            var original = InboundRendering.Nodes(isolated.Store, relative, host, catalog, credentials).First();
            var profile = InstancePreferences.Read(isolated.Store, relative);
            var hash = ArchiveStore.Fingerprint(profile);
            ResourceEndpoints.Map(profile, inbound, "IPv4", host.Text("Server.IPv4"), "198.51.100.21:8443");
            InstancePreferences.Save(isolated.Store, relative, profile, hash, ArchiveStore.Fingerprint(TcpChains.Plan(isolated.Store, relative)));
            var mapped = InboundRendering.Nodes(isolated.Store, relative, host, catalog, credentials).First();
            Check(mapped.Number("clash.port") == 8443 && mapped.Number("sing_box.server_port") == 8443 &&
                mapped.Text("sing_box.server") == mapped.Text("clash.server") &&
                mapped.Text("InboundOrigin.ConnectionFingerprint") != original.Text("InboundOrigin.ConnectionFingerprint"),
                "endpoint mapping did not invalidate previously confirmed origin");
            var runner = new ResourceBatch(isolated.Store, new TaskCoordinator(isolated.Store, new FakeWorkflow(_ => Task.FromResult(TaskOutcome.Completed))));
            var reviewedInbound = runner.Prepare([new(relative, "Inbound", inbound.Text("Id"))], "Disable");
            var update = reviewedInbound.Steps.Single().Review.Request.Options["Model"]!["Inbounds"]!.AsArray();
            Check(!update[0].Flag("Enabled") && update[1].Flag("Enabled"), "unselected shared-auth sibling was disabled");
            ResourceBatch.Clear(reviewedInbound);

            host["TcpForwarding"] = TcpForwarding.Normalize(ForwardConfig());
            status.Put("TcpForwarding.RemoteHash", JsonValue.Create(new string('a', 64)));
            var hostFile = SafePath.Resolve(directory, "deployment-plan.json");
            ArchiveStore.WriteJson(hostFile, host);
            ArchiveStore.WriteJson(stateFile, status);
            var mixedCalls = 0;
            var mixed = new ResourceBatch(isolated.Store, new TaskCoordinator(isolated.Store, new FakeWorkflow(_ =>
            {
                if (++mixedCalls == 1)
                {
                    host["InboundModel"]!["Inbounds"]![0]!["Enabled"] = false;
                    ArchiveStore.WriteJson(hostFile, host);
                    status.Put("Inbounds.RemoteHash", JsonValue.Create(new string('b', 64)));
                    ArchiveStore.WriteJson(stateFile, status);
                }
                return Task.FromResult(TaskOutcome.Completed);
            })));
            var mixedReview = mixed.Prepare([new(relative, "Inbound", inbound.Text("Id")),
                new(relative, "TcpForward", host["TcpForwarding"]!["Rules"]![0]!.Text("Id"))], "Disable");
            var mixedResult = await mixed.ExecuteAsync(mixedReview, new InlineProgress<TaskProgress>(_ => { }), default);
            Check(mixedCalls == 2 && mixedResult["Rows"]!.AsArray().All(r => r.Text("Status") == "已完成"),
                "same-host second component rejected a reviewed earlier toggle");
            ResourceBatch.Clear(mixedReview);
        }

        var selections = new List<BatchSelection>();
        foreach (var name in new[] { "BatchA", "BatchB", "BatchC" })
        {
            var host = f.Plan(name); host.Put("Import.Status", JsonValue.Create("Completed"));
            var relative = f.Relative(host);
            var forwards = ForwardConfig();
            foreach (var n in new[] { 55002, 55003 })
            {
                var rule = ForwardConfig(n)["Rules"]![0]!.DeepClone();
                rule["Name"] = "Rule" + n;
                forwards["Rules"]!.AsArray().Add(rule);
            }
            host["TcpForwarding"] = TcpForwarding.Normalize(forwards);
            f.SaveInstance(host);
            var path = SafePath.Resolve(f.Paths.Instance(relative), "deployment-state.json");
            var current = ArchiveStore.ReadJson(path);
            current.Put("TcpForwarding.RemoteHash", JsonValue.Create(new string('a', 64)));
            ArchiveStore.WriteJson(path, current);
            selections.AddRange(TcpForwarding.Rules(forwards).Take(2).Select(rule => new BatchSelection(relative, "TcpForward", rule.Text("Id"))));
        }
        int calls = 0;
        var batch = new ResourceBatch(f.Store, new TaskCoordinator(f.Store, new FakeWorkflow(_ =>
        {
            if (++calls == 2) throw new OperationException("synthetic lost acknowledgement", true);
            return Task.FromResult(TaskOutcome.Completed);
        })));
        var unchangedBatch = batch.Prepare(selections, "Enable");
        Check(unchangedBatch.Steps.All(s => s.Review.Request.Options.Text("Action") == "Check"), "unchanged rules unnecessarily reapplied");
        ResourceBatch.Clear(unchangedBatch);
        var reviewed = batch.Prepare(selections, "Disable");
        Check(reviewed.Steps.Count == 3 && reviewed.Steps.All(s => s.Ids.Length == 2 &&
            TcpForwarding.Rules(s.Review.Request.Options["Configuration"]!.AsObject()).Single(r => r.Flag("Enabled")).Number("ListenPort") == 55003),
            "batch did not group by host or changed unselected IDs");
        Check(!File.Exists(ResourceBatch.Journal(f.Paths)) && calls == 0, "preview wrote journal or called workflow");
        var progress = new InlineProgress<TaskProgress>(_ => { });
        var result = await batch.ExecuteAsync(reviewed, progress, default);
        Check(calls == 2 && result["Rows"]!.AsArray().Select(r => r.Text("Status")).SequenceEqual(["已完成", "待核对", "未执行"]),
            "uncertain execution retried or continued to another host");
        Check(JsonNode.DeepEquals(result, f.Store.ReadSecret(ResourceBatch.Journal(f.Paths))), "journal missing after uncertain result");
        Refuses(() => batch.Prepare([selections[0], selections[0]], "Disable"), "duplicate selection");
        Refuses(() => batch.Prepare([selections[0] with { Id = InboundCatalog.NewId() }], "Enable"), "unknown resource");
        var failures = 0;
        var failedBatch = new ResourceBatch(f.Store, new TaskCoordinator(f.Store, new FakeWorkflow(_ =>
        {
            failures++;
            return Task.FromResult(TaskOutcome.Failed);
        })));
        var failed = await failedBatch.ExecuteAsync(reviewed, progress, default);
        Check(failures == 1 && failed["Rows"]!.AsArray().Select(r => r.Text("Status")).SequenceEqual(["失败", "未执行", "未执行"]),
            "batch continued after ordinary failure");
        var first = selections[0].Instance;
        var prefs = InstancePreferences.Read(f.Store, first);
        var before = ArchiveStore.Fingerprint(prefs);
        prefs["Group"] = "Lab"; prefs["Tags"] = "synthetic,isolated"; prefs["Allowed"] = "55001-55003";
        var stamp = ArchiveStore.Fingerprint(TcpChains.Plan(f.Store, first));
        InstancePreferences.Save(f.Store, first, prefs, before, stamp);
        Refuses(() => InstancePreferences.Save(f.Store, first, prefs, before, stamp), "stale profile overwrite");
        var stale = await batch.ExecuteAsync(reviewed, progress, default);
        Check(calls == 2 && stale["Rows"]![0]!.Text("Status") == "复检未通过", "review accepted changed policy");
        ResourceBatch.Clear(reviewed);
    }
}
