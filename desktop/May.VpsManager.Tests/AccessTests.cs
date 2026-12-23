using System.Text.Json.Nodes;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

internal sealed partial class BoundaryTests
{
    private sealed class SampleChannel : IBudgetChannel
    {
        public int Mutations;
        public bool Lose;
        public JsonObject Result = new() { ["Revision"] = 0 };
        public Task<JsonObject> BudgetAsync(Grant grant, JsonObject request, CancellationToken token)
        {
            if (request.Text("Action") != "read")
            {
                Mutations++;
                var remove = request.Text("Action") == "remove";
                Result = new JsonObject { ["Grant"] = grant.Id, ["Inbound"] = grant.Inbound, ["Port"] = grant.Port,
                    ["Revision"] = remove ? 0 : request.Number("Expected") + 1, ["Boot"] = "synthetic",
                    ["Unix"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["Seq"] = Mutations,
                    ["Up"] = 200, ["Down"] = 301, ["Used"] = 501, ["Period"] = "total",
                    ["Reason"] = remove ? "removed" : "open", ["Policy"] = remove ? Result["Policy"]!.DeepClone() : request["Policy"]!.DeepClone() };
                if (Lose) throw new OperationException("Synthetic loss", true);
            }
            return Task.FromResult(Result);
        }
    }

    private async Task AccessExperience()
    {
        var counters = new JsonObject { ["History"] = new JsonArray() };
        JsonObject Reading(string boot, long value) => new() { ["Boot"] = boot, ["Present"] = true, ["Up"] = value, ["Down"] = value * 2 };
        WorkflowEngine.RecordRule(counters, Reading("test", 0), "start");
        WorkflowEngine.RecordRule(counters, Reading("test", 42), "read");
        WorkflowEngine.RecordRule(counters, Reading("test", 42), "read");
        Check(counters.Long("TotalUp") == 42 && counters.Long("TotalDown") == 84, "rule direction or duplicate");
        WorkflowEngine.RecordRule(counters, Reading("test", 44), "reset");
        WorkflowEngine.RecordRule(counters, Reading("new", 91), "read");
        Check(counters.Long("TotalDown") == 0 && counters["History"]![4].Flag("Gap"), "rule gap charged");
        var clock = DateTimeOffset.Parse("2024-02-29T07:59:59Z");
        var policy = new Budget(100, 31, "America/Los_Angeles", false, null);
        Check(policy.Cycle(clock) == "2024-01" && policy.Cycle(clock.AddSeconds(1)) == "2024-02" &&
            policy.Cycle(clock.AddMonths(4)) == "2024-05", "local short-month billing");
        var ledger = new AccessBook();
        var probe = new Grant("a", "owner", "host", "in", "user", "AnyTLS", 8888, true, "Active", 1, null, clock, "IPv4", "", "", policy);
        var sample = new MeterReading(1, "boot", 1, 40, 51, 91, "2024-02", clock, "open", false);
        probe = UsageLedger.Record(ledger, probe, sample, false);
        Check(UsageLedger.Status(probe, clock).Contains("接近额度"), "90% warning missing");
        UsageLedger.Record(ledger, probe, sample, false);
        Refuses(() => UsageLedger.Record(ledger, probe, sample with { Up = 42 }, false), "duplicate sequence conflict");
        probe = UsageLedger.Record(ledger, probe, sample with { Seq = 3, Boot = "new", Up = 90, Used = 0 }, true);
        UsageLedger.Record(ledger, probe, sample, false);
        Check(ledger.Ledger.Count == 2 && ledger.Ledger.Last().Up == 50 && ledger.Ledger.Last().Quality.Contains("重启"), "boot gap/dedup");
        UsageLedger.Record(ledger, probe, sample with { Seq = 4 }, false);
        Check(ledger.Ledger.Last().Up == null, "counter regression counted");

        foreach (var protocol in OperatingSystem.IsWindows() ? new[] { "AnyTLS", "Reality" } : ["AnyTLS"])
        {
            using var f = new Fixture(repository);
            var plan = f.Plan("Access-" + protocol);
            plan.Put("Import.Status", JsonValue.Create("Completed"));
            plan.Put("Firewall.Mode", JsonValue.Create("PreserveExisting"));
            f.SaveInstance(plan);
            var model = InboundCatalog.Empty();
            var secrets = InboundCatalog.EmptyCredentials();
            var item = InboundCatalog.AddInbound(model, secrets, protocol);
            item["Enabled"] = true;
            item["Options"]!["ServerName"] = "www.example.com";
            var assets = new ValidationAssets(new AppPaths(repository), "windows-amd64");
            var tools = new ExternalToolRunner();
            if (protocol == "Reality")
            {
                var keys = await InboundKeyGeneration.RealityAsync(assets, tools, default);
                secrets["Inbounds"]![item.Text("Id")]!["RealityPrivateKey"] = keys.Text("PrivateKey");
                item["Options"]!["PublicKey"] = keys.Text("PublicKey");
                item["Options"]!["HandshakeServer"] = "www.example.com";
            }
            else
            {
                var cert = InboundCertificate("www.example.com");
                item["CertificateId"] = InboundCatalog.ImportCertificate(model, secrets, "test", cert.Certificate, cert.Key).Text("Id");
            }
            var remote = new InboundTestRemote();
            remote.Inner.SeedProtocols(plan);
            var engine = new WorkflowEngine(f.Store, remote, new FakeKeys(), new FakeUser(),
                new FakeValidation(), inboundValidation: new InboundTestValidation(f.Store));
            var tasks = new TaskCoordinator(f.Store, engine);
            var host = f.Relative(plan);
            var progress = new InlineProgress<TaskProgress>(_ => { });
            var first = new OperationRequest(OperationKind.Inbounds, host, InboundCatalog.Options(new(), "Apply", model, secrets));
            var start = await tasks.ExecuteAsync(tasks.Review(first), first, progress, default);
            Check(start.Outcome == TaskOutcome.Completed, "initial access setup " + start.SafeError);
            var access = new LocalAccess(f.Store);
            var a = new Recipient(InboundCatalog.NewId(), "甲");
            var b = new Recipient(InboundCatalog.NewId(), "乙");
            access.Edit(0, a);
            access.Edit(1, b);
            Refuses(() => access.Edit(1, a), "stale owner edit");
            GrantReview Review(string action, Recipient owner, string? grant = null) =>
                access.Preview(tasks, access.Read().Version, owner.Id, host, item.Text("Id"), action, grant);
            async Task<Grant> Apply(string action, Recipient owner, string? grant = null)
            {
                using var review = Review(action, owner, grant);
                var result = await access.Apply(tasks, review, progress, default);
                Check(result.Outcome == TaskOutcome.Completed, action + " failed " + result.SafeError);
                return access.Read().Find(review.Change.Target.Id);
            }
            using (var cancelled = Review("Add", a)) Check(access.Read().Grants.Count == 0 && remote.ApplyCalls == 1, "preview wrote changes");
            using (var staleProgram = Review("Add", a))
            {
                var runtime = f.Paths.Resolve("assets/remote/maintenance-mutation-guard.sh");
                var original = File.ReadAllBytes(runtime);
                try
                {
                    File.AppendAllText(runtime, "\n# newer runtime");
                    await RefusesAsync(() => access.Apply(tasks, staleProgram, progress, default), "stale capability granted");
                    Check(!access.Read().Busy && remote.ApplyCalls == 1, "rejected grant left a phantom operation");
                }
                finally { File.WriteAllBytes(runtime, original); }
            }
            var alpha = await Apply("Add", a);
            var beta = await Apply("Add", b);
            Refuses(() => Review("Exclusive", b), "took over shared listener");
            Refuses(() => Review("Revoke", b, alpha.Id), "wrong owner");
            Refuses(() => access.Edit(access.Read().Version, a with { Archived = true }), "removed active person");
            Refuses(() => tasks.Review(first), "unmanaged catalogue overwrite");
            var client = new ClientWorkbench(f.Store, tools, assets, "unused");
            var key = protocol == "Reality" ? "uuid" : "password";
            string Secret(string user) => InboundSources.Create(f.Store, host, item.Text("Id"), user, "IPv4").Text("sing_box." + key);
            var own = Secret(item.Strings("UserIds")[0]);
            var old = Secret(alpha.User);
            var second = Secret(beta.User);
            Check(own != old && old != second && own != second, "credential reused");
            var file = f.Paths.Resolve("output.json");
            Refuses(() => access.PreviewDelivery(a.Id, [beta.Id], "SingBox", file), "wrong recipient");
            Refuses(() => access.PreviewDelivery(a.Id, [], "SingBox", file), "empty selection");
            async Task CheckCore(byte[] bytes, bool clash, CancellationToken token)
            {
                if (OperatingSystem.IsWindows()) await client.CheckPersonal(bytes, clash, token);
            }
            foreach (var g in new[] { alpha, beta })
            foreach (var format in new[] { "SingBox", "Clash", "SingFragment", "ClashFragment", "Links" })
            {
                var path = f.Paths.Resolve(g.Id + format + (format == "Links" ? ".txt" : format.Contains("Clash") ? ".yaml" : ".json"));
                if (protocol == "AnyTLS" && format == "Links")
                {
                    Refuses(() => access.PreviewDelivery(g.Owner, [g.Id], format, path), "link downgraded minimum TLS");
                    continue;
                }
                var delivery = access.PreviewDelivery(g.Owner, [g.Id], format, path);
                await access.Deliver(delivery, CheckCore, default);
                var raw = File.ReadAllText(path);
                var decoded = format == "Links" ? Uri.UnescapeDataString(raw) : JsonNode.Parse(raw)!.ToJsonString();
                var allowed = g == alpha ? old : second;
                Check(!decoded.Contains(own) && !decoded.Contains(g == alpha ? second : old) &&
                    (format == "Links" ? decoded.Contains(allowed) : JsonNode.Parse(raw)![format.Contains("Clash") ? "proxies" : "outbounds"]!.AsArray().Count(n => n.Text(key) == allowed) == 1),
                    "delivery did not isolate " + format);
                Refuses(() => access.PreviewDelivery(g.Owner, [g.Id], format, path), "overwrote personal file");
            }
            var backup = access.Backup(f.Paths.Resolve("access.maybackup"));
            Check(backup.Instances == 1 && backup.Recipients == 2 && !backup.Pending, "incomplete recovery manifest");
            ArchiveStore.WriteJson(f.Paths.Resolve("private/ssh-hosts.dotnet.json"), new JsonObject
            {
                [ArchiveStore.Digest(System.Text.Encoding.UTF8.GetBytes(plan.Text("Server.IPv4")))] = "SHA256:" + new string('a', 43)
            });
            var bookFile = f.Paths.Resolve("private/access/book.dotnet.private.json");
            var savedDirectory = File.ReadAllBytes(bookFile);
            File.Delete(bookFile);
            Refuses(() => access.Read(), "missing directory interpreted as self use");
            await access.RestoreDirectory(backup, engine, default);
            Check(access.Read().Find(alpha.Id).User == alpha.User, "missing directory restore");
            var currentDirectory = File.ReadAllBytes(bookFile);
            File.WriteAllBytes(bookFile, savedDirectory);
            Refuses(() => access.Read(), "stale revision was readable");
            File.WriteAllBytes(bookFile, currentDirectory);
            await RefusesAsync(() => access.RestoreMissingKey(backup, alpha.Id, access.Read().Version, engine, default), "overwriting existing key");
            var pathToSecret = SafePath.Resolve(f.Paths.Instance(host), "secrets.dotnet.private.json");
            var damaged = f.Store.ReadSecret(pathToSecret);
            damaged["Inbounds"]!["Users"]!.AsObject().Remove(alpha.User);
            f.Store.WriteSecret(pathToSecret, damaged);
            remote.Failure = "drift";
            await RefusesAsync(() => access.RestoreMissingKey(backup, alpha.Id, access.Read().Version, engine, default), "restore crossed remote drift");
            remote.Failure = "";
            await access.RestoreMissingKey(backup, alpha.Id, access.Read().Version, engine, default);
            Check(Secret(alpha.User) == old && Secret(beta.User) == second && Secret(item.Strings("UserIds")[0]) == own, "scope of key recovery");
            access.Edit(access.Read().Version, a with { Alias = "甲改名" });
            await access.RestorePerson(backup, a.Id, access.Read().Version, tasks, progress, default);
            Check(access.Read().Person(a.Id).Alias == a.Alias && Secret(beta.User) == second, "selected recovery");
            var stale = access.PreviewDelivery(a.Id, [alpha.Id], "SingBox", file);
            var rotated = await Apply("Rotate", a, alpha.Id);
            Check(Secret(rotated.User) != old, "rotation reused secret");
            Refuses(() => Secret(alpha.User), "old credential still available");
            await RefusesAsync(() => access.Deliver(stale, CheckCore, default), "stale delivery");
            Check(!File.Exists(file), "stale file created");
            await Apply("Pause", a, alpha.Id);
            access.Renew(access.Read().Version, [alpha.Id, beta.Id], DateTimeOffset.UtcNow.AddMonths(1));
            Refuses(() => access.PreviewDelivery(a.Id, [alpha.Id], "SingBox", file), "renewal unpaused");
            await Apply("Resume", a, alpha.Id);
            await Apply("Revoke", a, alpha.Id);
            await RefusesAsync(() => access.RestorePerson(backup, a.Id, access.Read().Version, tasks, progress, default), "old snapshot revived grant");
            Refuses(() => Review("Resume", a, alpha.Id), "revoked identity resurrected");
            Check(Secret(beta.User) == second && Secret(item.Strings("UserIds")[0]) == own, "control credential changed");
            var book = System.Text.Json.JsonSerializer.Serialize(access.Read());
            Check(!book.Contains(old) && !book.Contains(own) && !book.Contains(second), "secret copied to directory");
            remote.Failure = "commit-ack";
            using var review = Review("Pause", b, beta.Id);
            var lost = await access.Apply(tasks, review, progress, default);
            var calls = remote.ApplyCalls;
            Check(access.Read().Busy && lost.Outcome != TaskOutcome.Completed, "lost ack was promoted");
            Refuses(() => Review("Pause", b, beta.Id), "blind replay");
            remote.Failure = "";
            var reconciled = await access.Reconcile(tasks, access.Read().Version, progress, default);
            Check(reconciled.Outcome == TaskOutcome.Completed && !access.Read().Busy && remote.ApplyCalls == calls, "reconciliation mutated");
            await Apply("Revoke", b, beta.Id);
            var dedicated = await Apply("Exclusive", b);
            Check(dedicated.Exclusive && Secret(dedicated.User) != own, "dedicated user copied original");
            await Apply("Pause", b, dedicated.Id);
            await Apply("Resume", b, dedicated.Id);
            if (protocol == "AnyTLS")
            {
                var sampler = new SampleChannel { Lose = true };
                Task Sync(string action, Budget? next = null) =>
                    access.Sync(sampler, access.Read().Version, dedicated.Id, action, next, false, default);
                var limit = new Budget(1000, 0, "UTC", true, null);
                await RefusesAsync(() => Sync("apply", limit), "unconfirmed application promoted");
                await RefusesAsync(() => Sync("apply", limit), "budget replay");
                Check(access.Read().Busy && sampler.Mutations == 1, "missing pending marker");
                sampler.Lose = false;
                await Sync("read");
                var version = access.Read().Version;
                await Sync("apply", limit);
                Check(access.Read().Version == version && !access.Read().Busy && sampler.Mutations == 1 &&
                    access.Read().Find(dedicated.Id).Meter?.Used == 501, "read repeated a mutation or double counted");
                access.Adjust(version, dedicated.Id, -10, 20, "synthetic");
                Check(access.Read().Ledger.Count == 2 && access.Read().Find(dedicated.Id).Meter?.Used == 501,
                    "local correction changed enforcement");
                await RefusesAsync(() => Sync("remove"), "unlocked before pausing");
                await Apply("Pause", b, dedicated.Id);
                var other = f.Plan("Replacement");
                other.Put("Import.Status", JsonValue.Create("Completed"));
                other.Put("Firewall.Mode", JsonValue.Create("PreserveExisting"));
                other.Put("Server.IPv4", JsonValue.Create("192.0.2.55"));
                f.SaveInstance(other);
                var otherHost = f.Relative(other);
                var nextRemote = new InboundTestRemote();
                nextRemote.Inner.SeedProtocols(other);
                var nextTasks = new TaskCoordinator(f.Store, new WorkflowEngine(f.Store, nextRemote, new FakeKeys(), new FakeUser(),
                    new FakeValidation(), inboundValidation: new InboundTestValidation(f.Store)));
                var firstTarget = first with { InstanceRelativePath = otherHost };
                Check((await nextTasks.ExecuteAsync(nextTasks.Review(firstTarget), firstTarget, progress, default)).Outcome == TaskOutcome.Completed, "prepare replacement");
                string PinKey(JsonObject machine) => ArchiveStore.Digest(System.Text.Encoding.UTF8.GetBytes(machine.Text("Server.IPv4")));
                ArchiveStore.WriteJson(f.Paths.Resolve("private/ssh-hosts.dotnet.json"), new JsonObject
                {
                    [PinKey(plan)] = "SHA256:" + new string('a', 43), [PinKey(other)] = "SHA256:" + new string('b', 43)
                });
                GrantReview Move() => access.Preview(nextTasks, access.Read().Version, b.Id, otherHost, item.Text("Id"), "Exclusive", replaces: dedicated.Id);
                Refuses(() => Move(), "stale final meter allowed transfer");
                sampler.Result["Unix"] = DateTimeOffset.UtcNow.AddSeconds(1).ToUnixTimeSeconds();
                sampler.Result["Seq"] = 2;
                sampler.Mutations = 2;
                await Sync("read");
                using var move = Move();
                Check(move.Change.Target.Carry?.Limit == 499 && move.Change.Target.User != dedicated.User, "transfer credit or identity incorrect");
                Check((await access.Apply(nextTasks, move, progress, default)).Outcome == TaskOutcome.Completed, "transfer failed");
                var target = move.Change.Target;
                Refuses(() => Review("Resume", b, dedicated.Id), "old machine resumed during transfer");
                Refuses(() => access.PreviewDelivery(b.Id, [target.Id], "SingBox", file), "unmetered transfer released");
                var nextSampler = new SampleChannel();
                Task NextSync(string action, Budget? next = null) => access.Sync(nextSampler, access.Read().Version, target.Id, action, next, false, default);
                await RefusesAsync(() => NextSync("apply", limit), "double quota");
                await NextSync("apply", target.Carry);
                Check(access.Read().Find(target.Id).Policy?.Limit == 499, "remaining amount not retained");
                async Task NextChange(string action)
                {
                    using var change = access.Preview(nextTasks, access.Read().Version, b.Id, otherHost, target.Inbound, action, target.Id);
                    Check((await access.Apply(nextTasks, change, progress, default)).Outcome == TaskOutcome.Completed, "retirement failed");
                }
                await NextChange("Pause");
                await NextSync("remove");
                await NextChange("Revoke");
                await Sync("remove");
                Refuses(() => Review("Resume", b, dedicated.Id), "unmetered resurrection");
            }
            await Apply("Revoke", b, dedicated.Id);
            Check(access.Read().Grants.All(g => g.State == "Revoked"), "exclusive revoke");
            access.Edit(access.Read().Version, b with { Archived = true });
        }
    }
}
