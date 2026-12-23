using System.Text.Json;
using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

public sealed record Recipient(string Id, string Alias, string Group = "", string Tags = "", string Notes = "", bool Archived = false);
public sealed record Grant(string Id, string Owner, string Instance, string Inbound, string User, string Protocol,
    int Port, bool Exclusive, string State, int Revision, DateTimeOffset? Until, DateTimeOffset? Verified,
    string Family, string Endpoint, string Identity, Budget? Policy = null, MeterReading? Meter = null, string? Replaces = null, Budget? Carry = null, bool Frozen = false);
public sealed record PendingGrant(Grant Target, string Before, string After, string Action);
public sealed record AccessBook
{
    public int Schema { get; init; } = 1;
    public long Version { get; set; }
    public List<Recipient> People { get; init; } = [];
    public List<Grant> Grants { get; init; } = [];
    public List<DeliveryReceipt> Deliveries { get; init; } = [];
    public List<UsageEntry> Ledger { get; init; } = [];
    public List<string> Retired { get; init; } = [];
    public PendingGrant? Pending { get; set; }
    public PendingBudget? BudgetChange { get; set; }
    public Grant Find(string id) => Grants.SingleOrDefault(x => x.Id == id) ?? throw new OperationException("授权不存在。");
    public Recipient Person(string id) => People.SingleOrDefault(x => x.Id == id && !x.Archived) ?? throw new OperationException("使用者已归档或不存在。");
    public bool Busy => Pending != null || BudgetChange != null;
    public void Replace(Grant grant)
    {
        Grants.RemoveAll(g => g.Id == grant.Id);
        Grants.Add(grant);
    }
}

public sealed record GrantReview(long Version, PendingGrant Change, ReviewedOperation Operation, string Seal) : IDisposable
{
    public void Dispose() => Operation.Request.Options["Credentials"]?.AsObject().Clear();
}

// Only the catalogue holds authenticators. The book references immutable resource IDs.
public sealed partial class LocalAccess(ArchiveStore store)
{
    private static readonly AsyncLocal<string?> Approval = new();
    private string FileName => store.Paths.Resolve("private/access/book.dotnet.private.json");
    private string RevisionFile => store.Paths.Resolve("private/access/revision.dotnet.private.json");
    public bool DirectoryMissing => !File.Exists(FileName) && File.Exists(RevisionFile);
    private FileStream Enter()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FileName)!);
        try { return new(store.Paths.Resolve("private/access/book.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { throw new OperationException("使用者档案正在处理另一项操作。"); }
    }
    private static JsonObject Json<T>(T item) => JsonSerializer.SerializeToNode(item)!.AsObject();
    private static string Hash<T>(T item) => ArchiveStore.Fingerprint(Json(item));
    public AccessBook Read()
    {
        if (DirectoryMissing) throw new OperationException("使用者档案缺失，请从使用者页核对最新备份。");
        if (!File.Exists(FileName)) return new();
        var raw = store.ReadSecret(FileName);
        if (raw.Number("Schema") != 1 || raw["People"] is not JsonArray || raw["Grants"] is not JsonArray)
            throw new OperationException("使用者档案版本或结构不支持。");
        if (File.Exists(RevisionFile))
        {
            var witness = store.ReadSecret(RevisionFile);
            var digest = ArchiveStore.Fingerprint(raw);
            if (digest != witness.Text("Current") && digest != witness.Text("Preparing"))
                throw new OperationException("授权目录与修订记录不符，禁止使用旧快照。");
        }
        var book = raw.Deserialize<AccessBook>()!;
        if (book.Grants.GroupBy(g => g.User).Any(g => g.Count() != 1) ||
            book.Grants.Any(g => !book.People.Any(p => p.Id == g.Owner) || g.State is not ("Active" or "Paused" or "Revoked")))
            throw new OperationException("授权引用异常，停止变更。");
        return book;
    }
    private AccessBook Current(long version, bool reconcile = false)
    {
        var book = Read();
        if (book.Version != version || book.Busy && !reconcile) throw new OperationException("档案已变化或操作未确认，请刷新并先核对原任务。");
        return book;
    }
    private void Save(AccessBook book)
    {
        book.Version = checked(book.Version + 1);
        var content = Json(book);
        var digest = ArchiveStore.Fingerprint(content);
        var previous = File.Exists(FileName) ? ArchiveStore.Fingerprint(store.ReadSecret(FileName)) : "";
        // Either side of an interrupted local write is readable; only a sealed revision can replace a missing book.
        store.WriteSecret(RevisionFile, new JsonObject { ["Current"] = previous, ["Preparing"] = digest });
        store.WriteSecret(FileName, content);
        store.WriteSecret(RevisionFile, new JsonObject { ["Current"] = digest });
    }

    public void Edit(long version, Recipient person)
    {
        using var guard = Enter();
        var book = Current(version);
        _ = InboundCatalog.Id(person.Id);
        if (string.IsNullOrWhiteSpace(person.Alias) || person.Alias.Length > 48 ||
            new[] { person.Alias, person.Group, person.Tags, person.Notes }.Any(s => s.Length > 256 || s.Any(char.IsControl)) ||
            book.People.Any(p => p.Id != person.Id && p.Alias.Trim().Equals(person.Alias.Trim(), StringComparison.OrdinalIgnoreCase)))
            throw new OperationException("别名须唯一且不超过 48 字，其他字段最多 256 个可打印字符。");
        if (person.Archived && book.Grants.Any(g => g.Owner == person.Id && g.State != "Revoked"))
            throw new OperationException("请先撤销仍在使用或暂停的授权。");
        book.People.RemoveAll(p => p.Id == person.Id);
        book.People.Add(person);
        Save(book);
    }

    public void Renew(long version, string[] ids, DateTimeOffset? until)
    {
        using var guard = Enter();
        var book = Current(version);
        if (ids.Length == 0 || ids.Distinct().Count() != ids.Length || until <= DateTimeOffset.UtcNow)
            throw new OperationException("请选择授权和有效的未来期限。");
        foreach (var id in ids)
        {
            var g = book.Find(id);
            if (g.State == "Revoked" || g.Policy != null || g.Carry != null)
                throw new OperationException("撤销为终态，服务器强制期限必须单独审阅和应用。");
            book.Replace(g with { Until = until, Revision = g.Revision + 1 });
        }
        Save(book);
    }

    public static void GuardRemoval(ArchiveStore store, string instance)
    {
        var b = new LocalAccess(store).Read();
        NetworkExtras.RequireRemoved(store, instance);
        if (File.Exists(SafePath.Resolve(store.Paths.Instance(instance), "deployment-plan.json")))
            NetworkExtras.GuardReferences(store, instance, TcpChains.Plan(store, instance));
        GuardMeters(store, instance, "TcpForward", null);
        GuardMeters(store, instance, "UdpForward", null);
        if (b.Grants.Any(g => g.Instance == instance && g.State != "Revoked") || b.Pending?.Target.Instance == instance)
            throw new OperationException("实例仍有使用者授权或待核对操作，先核对用量、解除限制并撤销。");
    }

    private static void GuardMeters(ArchiveStore store, string host, string kind, JsonObject? next)
    {
        var dir = SafePath.Resolve(store.Paths.Instance(host), "rule-usage");
        if (!Directory.Exists(dir)) return;
        SafePath.CheckTree(dir);
        foreach (var file in Directory.EnumerateFiles(dir, kind + "-*.dotnet.private.json"))
        {
            var record = store.ReadSecret(file);
            if (!record.Flag("Pending") && !record.Flag("On")) continue;
            var id = Path.GetFileName(file).Split('.')[0].Split('-')[1];
            if (next == null || !InboundCatalog.Items(next, "Rules").Any(r => r.Text("Id") == id && ArchiveStore.Fingerprint(r) == record.Text("Stamp")))
                throw new OperationException("独立转发正在计量，请先从运维资源核对并停止对应计量。");
        }
    }

    internal static void Guard(ArchiveStore store, OperationRequest request)
    {
        NetworkExtras.GuardResources(store, request);
        if (request.Kind == OperationKind.Decommission ||
            request.Kind == OperationKind.InstanceAddress && request.Options.Text("Action") == "Apply")
            GuardRemoval(store, request.InstanceRelativePath);
        if (request.Kind is OperationKind.TcpForward or OperationKind.UdpForward && request.Options.Text("Action") != "Check")
        {
            var tcp = request.Kind == OperationKind.TcpForward;
            GuardMeters(store, request.InstanceRelativePath, tcp ? "TcpForward" : "UdpForward", request.Options["Configuration"] as JsonObject);
        }
        if (request.Kind != OperationKind.Inbounds || request.Options.Text("Action") != "Apply" ||
            Approval.Value == TaskCoordinator.Fingerprint(request)) return;
        var b = new LocalAccess(store).Read();
        var host = request.InstanceRelativePath;
        if (b.Pending?.Target.Instance == host || b.BudgetChange != null && b.Find(b.BudgetChange.Id).Instance == host)
            throw new OperationException("此机有未核对的授权变更。");
        var candidate = request.Options["Model"]!.AsObject();
        var keys = request.Options["Credentials"]!.AsObject();
        var users = InboundCatalog.Items(candidate, "Users").Select(u => u.Text("Id")).ToHashSet();
        if (users.Overlaps(b.Retired) || b.Grants.Any(g => (g.Instance != host || g.State == "Revoked") && users.Contains(g.User)))
            throw new OperationException("不能复用已登记或撤销的身份。");
        var active = b.Grants.Where(g => g.Instance == host && g.State != "Revoked").ToArray();
        if (active.Length == 0) return;
        var original = TcpChains.Plan(store, host)["InboundModel"]!.AsObject();
        foreach (var g in active)
        {
            var current = Listener(candidate, g.Inbound);
            var before = Listener(original, g.Inbound);
            if (!users.Contains(g.User) || Identity(keys, g.User) != g.Identity || !JsonNode.DeepEquals(current, before) ||
                InboundCatalog.Items(candidate, "Inbounds").Any(i => i != current && i.Strings("UserIds").Contains(g.User)) ||
                !JsonNode.DeepEquals(InboundCatalog.Items(original, "Outbounds").First(o => o.Text("Id") == before.Text("OutboundId")),
                    InboundCatalog.Items(candidate, "Outbounds").SingleOrDefault(o => o.Text("Id") == current.Text("OutboundId"))))
                throw new OperationException("不能从通用编辑器覆盖已授权的身份、监听或出口。请先在使用者页处理授权。");
        }
    }

    internal static bool Reserved(ArchiveStore store, string user)
    {
        var b = new LocalAccess(store).Read();
        return b.Pending?.Target.User == user || b.Retired.Contains(user) || b.Grants.Any(g => g.User == user);
    }

    private JsonObject State(string host) => ArchiveStore.ReadJson(SafePath.Resolve(store.Paths.Instance(host), "deployment-state.json"));
    private static JsonObject Listener(JsonObject model, string id) =>
        InboundCatalog.Items(model, "Inbounds").SingleOrDefault(i => i.Text("Id") == id && i.Text("Protocol") is "Reality" or "AnyTLS")
        ?? throw new OperationException("请选择已管理的 Reality 或 AnyTLS 独立入站。");
    private static string Endpoint(JsonObject node) => node.Text("sing_box.server") + ":" + node.Number("sing_box.server_port");
    private static string Identity(JsonObject secret, string user) => ArchiveStore.Fingerprint(secret["Users"]![user]!);

    public GrantReview Preview(TaskCoordinator tasks, long version, string owner, string host, string inbound,
        string action, string? grantId = null, string family = "IPv4", DateTimeOffset? until = null, string? replaces = null)
    {
        var b = Current(version);
        _ = b.Person(owner);
        var old = grantId == null ? null : b.Find(grantId);
        if (old == null ? action is not ("Add" or "Exclusive") : old.Owner != owner || old.Instance != host ||
            old.Inbound != inbound || old.State == "Revoked" || action switch
            {
                "Pause" or "Rotate" => old.State != "Active",
                "Resume" => old.State != "Paused" || old.Until <= DateTimeOffset.UtcNow,
                "Revoke" => old.Policy != null,
                _ => true
            }) throw new OperationException("授权状态或操作无效。撤销前请先移除服务器计量策略。");
        if (old == null && until <= DateTimeOffset.UtcNow) throw new OperationException("授权期限已过。");
        Budget? carry = null;
        if (replaces != null)
        {
            var source = b.Find(replaces);
            if (action != "Exclusive" || source.Owner != owner || source.Instance == host || !source.Exclusive ||
                source.State != "Paused" || source.Policy is not { Enforce: true, Day: 0 } basis || source.Meter is not { } meter ||
                source.Verified == null || meter.At < source.Verified || meter.Gap || meter.Reason != "open" ||
                DateTimeOffset.UtcNow - meter.At > TimeSpan.FromMinutes(5) || b.Grants.Any(x => x.Replaces == source.Id) ||
                InstanceAddressChanges.Pin(store, TcpChains.Plan(store, host).Text("Server.IPv4")) ==
                InstanceAddressChanges.Pin(store, TcpChains.Plan(store, source.Instance).Text("Server.IPv4")))
                throw new OperationException("仅支持不同受信主机间一次性转移固定额度。先暂停旧机并读取停用后的最新计量。");
            if (basis.Limit <= meter.Used) throw new OperationException("没有可转额度。");
            carry = basis with { Limit = basis.Limit - meter.Used };
            until = basis.Until;
        }
        if (old != null && action == "Resume" && (old.Frozen || b.Grants.Any(x => x.Replaces == old.Id)))
            throw new OperationException("已转出或已拆除计量，禁止恢复原身份。");
        var plan = TcpChains.Plan(store, host);
        var model = plan["InboundModel"]?.DeepClone().AsObject() ?? throw new OperationException("实例没有独立入站。");
        var item = Listener(model, inbound);
        var ids = item["UserIds"]!.AsArray();
        if (old == null)
        {
            var shared = NetworkExtras.Record(store, host, "sni");
            if (shared.Flag("Pending") || (shared.At("Live.Config.Routes") as JsonArray ?? []).Any(r => r.Number("Target") == item.Number("Listener.Port")))
                throw new OperationException("该监听正用于 SNI 复用。请先移除映射，不能同时承担个人授权。");
        }
        var exclusive = old?.Exclusive ?? action == "Exclusive";
        if (old == null && exclusive && item.Number("Listener.Port") < 1024)
            throw new OperationException("计量仅支持大于等于 1024 的独占 TCP 端口。");
        var owners = b.Grants.Where(g => g.Instance == host && g.Inbound == inbound && g.State != "Revoked").ToArray();
        if (old == null && (!item.Flag("Enabled") || owners.Any(g => g.Exclusive) || exclusive && (ids.Count != 1 || owners.Length != 0)))
            throw new OperationException("不能分配已停用或已独占的监听。转为专用要求仅有一个未分配的身份。");
        var archives = OperationsResources.ReadSnapshot(store, DateTimeOffset.UtcNow);
        var snapshot = archives.Overview;
        if (snapshot.Issues.Count != 0) throw new OperationException("依赖清单不完整，不能分配。");
        var previous = old?.User ?? (exclusive ? ids[0]!.ToString() : "");
        if (old == null && snapshot.Consumers(OperationsResources.Key(host, "Inbound", inbound))
            .Any(x => x.Kind is "Chain" or "TcpForward" or "UdpForward"))
            throw new OperationException("仅支持直达授权，不能绑定无法证明无旁路的转发监听。");
        if (previous != "" && (InboundCatalog.Items(model, "Inbounds").Any(i => i != item && i.Strings("UserIds").Contains(previous)) ||
            archives.Clients.Any(s => InboundCatalog.Items(s, "Nodes").Any(n => n.Text("InboundOrigin.UserId") == previous)) ||
            snapshot.Consumers(OperationsResources.Key(host, "Inbound", inbound)).Any(x => x.Kind is "Chain" or "TcpForward" or "UdpForward")))
            throw new OperationException("此身份或监听仍被共享资源或方案引用，先核对依赖。");
        var secrets = store.ReadSecret(SafePath.Resolve(store.Paths.Instance(host), "secrets.dotnet.private.json"));
        try
        {
            var credentials = secrets["Inbounds"]!.AsObject();
            if (old == null && exclusive && (item.Text("Options.Transport.Type") != "" ||
                owners.Length > 0 || InboundCatalog.Items(model, "Inbounds").Any(i => i != item && i.Number("Listener.Port") == item.Number("Listener.Port"))))
                throw new OperationException("专用监听要求单一的身份和独立端口。");
            var id = old?.Id ?? InboundCatalog.NewId();
            var user = previous;
            if (old != null && (old.Identity != Identity(credentials, user) || old.Port != item.Number("Listener.Port") ||
                old.Protocol != item.Text("Protocol") || item.Strings("UserIds").Contains(user) != (exclusive || old.State == "Active")))
                throw new OperationException("授权与归档不一致。");
            if (action is "Exclusive" or "Revoke" or "Rotate" || action == "Pause" && !exclusive)
            {
                var index = Array.IndexOf(item.Strings("UserIds"), user);
                if (index >= 0) ids.RemoveAt(index);
                if (action != "Pause") InboundCatalog.RemoveEntity(model, credentials, "Users", user);
            }
            if (action is "Add" or "Exclusive" or "Rotate" || action == "Revoke" && exclusive)
                user = InboundCatalog.AddUser(model, credentials, (action == "Revoke" ? "未分配 " : "独立授权 ") + id[..10], InboundCatalog.UserKind(item)).Text("Id");
            if (action is "Add" or "Exclusive" or "Rotate" || action == "Resume" && !exclusive || action == "Revoke" && exclusive)
                ids.Add(user);
            if (exclusive) item["Enabled"] = action is not ("Pause" or "Revoke");
            if (ids.Count == 0) throw new OperationException("不能移除最后一个共享身份，请先核对自用身份。");
            var state = action switch { "Pause" => "Paused", "Revoke" => "Revoked", _ => "Active" };
            var endpoint = old?.Endpoint ?? "";
            family = old?.Family ?? family;
            if (state == "Active")
            {
                var node = InboundRendering.Nodes(store, host, plan, model, credentials).SingleOrDefault(n =>
                    n.Text("InboundOrigin.InboundId") == inbound && n.Text("InboundOrigin.UserId") == user && n.Text("InboundOrigin.Family") == family)
                    ?? throw new OperationException("当前入站没有所选地址族。");
                if (old != null && endpoint != Endpoint(node)) throw new OperationException("端点发生变化，请重新核对授权范围。");
                endpoint = Endpoint(node);
            }
            var target = old ?? new Grant(id, owner, host, inbound, user, item.Text("Protocol"), item.Number("Listener.Port"),
                exclusive, state, 0, until, null, family, endpoint, "", Replaces: replaces, Carry: carry);
            target = target with { State = state, Revision = target.Revision + 1,
                User = state == "Revoked" ? previous : user, Identity = state == "Revoked" ? "" : Identity(credentials, user) };
            var options = InboundCatalog.Options(State(host), "Apply", model, credentials);
            var request = new OperationRequest(OperationKind.Inbounds, host, options);
            var change = new PendingGrant(target, ArchiveStore.Fingerprint(plan["InboundModel"]!), ArchiveStore.Fingerprint(model), action);
            Approval.Value = TaskCoordinator.Fingerprint(request);
            try { return new(version, change, tasks.Review(request), Hash(change)); }
            finally { Approval.Value = null; options["Credentials"]!.AsObject().Clear(); }
        }
        finally { secrets.Clear(); }
    }

    public async Task<TaskRecord> Apply(TaskCoordinator tasks, GrantReview review, IProgress<TaskProgress> progress, CancellationToken token)
    {
        using var guard = Enter();
        var b = Current(review.Version);
        var request = review.Operation.Request;
        if (review.Seal != Hash(review.Change) || TaskCoordinator.Fingerprint(request) != review.Operation.Fingerprint ||
            review.Change.After != ArchiveStore.Fingerprint(request.Options["Model"]!)) throw new OperationException("授权预览已变化。");
        token.ThrowIfCancellationRequested();
        Approval.Value = review.Operation.Fingerprint;
        try
        {
            // A stale preview or busy participant must not leave a phantom pending grant.
            var result = await tasks.ExecuteReviewed(review.Operation, request, progress, token, () =>
            {
                b.Pending = review.Change;
                Save(b);
            });
            if (result.Outcome == TaskOutcome.Completed) Confirm(b, false);
            return result;
        }
        finally { Approval.Value = null; }
    }

    // Resolve the old/new side only after a successful read-only SSH/check workflow.
    public async Task<TaskRecord> Reconcile(TaskCoordinator tasks, long version, IProgress<TaskProgress> progress, CancellationToken token)
    {
        using var guard = Enter();
        var b = Current(version, true);
        var host = b.Pending?.Target.Instance ?? throw new OperationException("没有待核对的身份变更。");
        var secrets = store.ReadSecret(SafePath.Resolve(store.Paths.Instance(host), "secrets.dotnet.private.json"));
        var request = new OperationRequest(OperationKind.Inbounds, host, InboundCatalog.Options(State(host), "Check",
            TcpChains.Plan(store, host)["InboundModel"]!.AsObject(), secrets["Inbounds"]!.AsObject()));
        secrets.Clear();
        var check = tasks.Review(request);
        try
        {
            var result = await tasks.ExecuteAsync(check, request, progress, token);
            if (result.Outcome == TaskOutcome.Completed) Confirm(b, true);
            return result;
        }
        finally { check.Request.Options.Clear(); request.Options.Clear(); }
    }

    private void Confirm(AccessBook b, bool allowBefore)
    {
        var change = b.Pending!;
        var grant = change.Target;
        var model = TcpChains.Plan(store, grant.Instance)["InboundModel"]!.AsObject();
        var stamp = ArchiveStore.Fingerprint(model);
        var state = State(grant.Instance);
        if (state.Text("Inbounds.LastCheck") != "Passed" || state.Text("Inbounds.ModelFingerprint") != stamp ||
            stamp != change.After && (!allowBefore || stamp != change.Before))
            throw new OperationException("变更结果未确认，保留待核对状态。");
        if (stamp == change.After)
        {
            if (grant.State == "Active") _ = InboundSources.Create(store, grant.Instance, grant.Inbound, grant.User, grant.Family);
            var previous = b.Grants.SingleOrDefault(x => x.Id == grant.Id);
            if (previous != null && (grant.State == "Revoked" || previous.User != grant.User)) b.Retired.Add(previous.User);
            b.Replace(grant with { Verified = DateTimeOffset.UtcNow });
        }
        b.Pending = null;
        Save(b);
    }
}
