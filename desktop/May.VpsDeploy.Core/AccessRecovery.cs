using System.Text.Json;
using System.Text.Json.Nodes;

namespace May.VpsDeploy.Core;

public sealed record BackupReview(string File, string Digest, long Version, int Recipients, int Instances, bool Pending);

public sealed partial class LocalAccess
{
    public BackupReview Backup(string path)
    {
        using var guard = Enter();
        ClientSchemes.ValidatePublishPath(store.Paths, path);
        if (!path.EndsWith(".maybackup", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"\\") || File.Exists(path) ||
            !Directory.Exists(Path.GetDirectoryName(path))) throw new OperationException("请选择新的本地 .maybackup 文件。");
        var b = Read();
        var instances = new JsonObject();
        var scope = b.Grants.Where(g => g.State != "Revoked").Select(g => g.Instance).ToList();
        if (b.Pending != null) scope.Add(b.Pending.Target.Instance);
        foreach (var host in scope.Distinct())
        {
            using var held = store.LockInstanceGuard(host);
            var root = store.Paths.Instance(host);
            var secrets = SafePath.Resolve(root, "secrets.dotnet.private.json");
            var opened = store.ReadSecret(secrets);
            opened.Clear();
            var pending = SafePath.Resolve(root, "operation-pending.dotnet.json");
            instances[host] = new JsonObject
            {
                ["Secrets"] = ArchiveStore.ReadJson(secrets), ["Plan"] = TcpChains.Plan(store, host),
                ["State"] = State(host), ["Transaction"] = File.Exists(pending) ? ArchiveStore.ReadJson(pending) : null
            };
        }
        var payload = new JsonObject { ["Schema"] = 1, ["At"] = DateTimeOffset.UtcNow, ["Book"] = Json(b), ["Hosts"] = instances };
        payload = JsonNode.Parse(payload.ToJsonString())!.AsObject();
        var tmp = path + ".new-" + InboundCatalog.NewId();
        try
        {
            store.WriteSecret(tmp, new JsonObject { ["Payload"] = payload, ["Digest"] = ArchiveStore.Fingerprint(payload) });
            var result = Inspect(tmp);
            File.Move(tmp, path, false);
            return result with { File = path };
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    private JsonObject OpenBackup(string file)
    {
        SafePath.CheckLinks(file);
        var root = store.ReadSecret(file);
        var payload = root["Payload"] as JsonObject;
        if (payload == null || payload.Number("Schema") != 1 || payload["Hosts"] is not JsonObject ||
            payload.Number("Book.Schema") != 1 || ArchiveStore.Fingerprint(payload) != root.Text("Digest"))
            throw new OperationException("备份版本或摘要不符，停止恢复。");
        foreach (var pair in payload["Hosts"]!.AsObject())
        {
            var clear = store.OpenSecret(pair.Value!["Secrets"]!.AsObject());
            clear.Clear();
        }
        return payload;
    }

    public BackupReview Inspect(string file)
    {
        var payload = OpenBackup(file);
        var book = payload["Book"]!.Deserialize<AccessBook>()!;
        return new(file, ArchiveStore.Fingerprint(payload), book.Version, book.People.Count, payload["Hosts"]!.AsObject().Count, book.Busy);
    }

    public async Task RestoreDirectory(BackupReview review, WorkflowEngine engine, CancellationToken token)
    {
        using var guard = Enter();
        if (!DirectoryMissing) throw new OperationException("仅在目录缺失且修订记录完整时允许恢复。");
        var witness = store.ReadSecret(RevisionFile);
        var payload = OpenBackup(review.File);
        var book = payload["Book"]!.Deserialize<AccessBook>()!;
        if (witness.ContainsKey("Preparing") || witness.Text("Current") != Hash(book) ||
            review.Digest != ArchiveStore.Fingerprint(payload) || book.Busy)
            throw new OperationException("必须使用最后一次已确认的备份。不能还原旧授权、旧额度或未结事务。");
        foreach (var group in book.Grants.Where(g => g.State != "Revoked").GroupBy(g => g.Instance).ToArray())
        {
            var host = group.Key;
            using (store.LockInstanceGuard(host))
            {
                var plan = TcpChains.Plan(store, host);
                var state = State(host);
                if (InstanceLifecycle.Read(store, host, plan).NeedsRecovery ||
                    payload["Hosts"]![host].Text("State.Inbounds.RemoteHash") != state.Text("Inbounds.RemoteHash"))
                    throw new OperationException("实例版本已变化，请保留现状并独立核对。");
                var secrets = store.ReadSecret(SafePath.Resolve(store.Paths.Instance(host), "secrets.dotnet.private.json"));
                try
                {
                    if (group.Any(g => Identity(secrets["Inbounds"]!.AsObject(), g.User) != g.Identity))
                        throw new OperationException("凭据与授权快照不匹配。");
                }
                finally { secrets.Clear(); }
                await engine.CheckRecoveryHost(host, plan, state, token);
            }
            foreach (var g in group.Where(g => g.Policy != null))
            {
                var result = await ((IBudgetChannel)engine).BudgetAsync(g, new JsonObject
                {
                    ["Action"] = "read", ["Inbound"] = g.Inbound, ["Grant"] = g.Id
                }, token);
                if (g.Meter == null || result.Number("Revision") != g.Meter.Revision || result.Long("Seq") < g.Meter.Seq ||
                    result.Long("Up") < g.Meter.Up || result.Long("Down") < g.Meter.Down)
                    throw new OperationException("远端计量状态与备份不符。");
                // Do not make an old 'open' receipt usable. Require another read before delivery.
                book.Replace(g with { Meter = g.Meter with { Reason = "待重新采集" } });
            }
        }
        token.ThrowIfCancellationRequested();
        if (!DirectoryMissing) throw new OperationException("目录已经由其他操作恢复。");
        Save(book);
    }

    // One missing credential, pinned to the still-active remote catalogue. Never overwrite another key.
    public async Task RestoreMissingKey(BackupReview review, string id, long version, WorkflowEngine engine, CancellationToken token)
    {
        using var guard = Enter();
        var b = Current(version);
        var g = b.Find(id);
        var payload = OpenBackup(review.File);
        var prior = payload["Book"]!.Deserialize<AccessBook>()!;
        var saved = prior.Find(id);
        if (g.State == "Revoked" || prior.Busy || review.Digest != ArchiveStore.Fingerprint(payload) ||
            saved.User != g.User || saved.Owner != g.Owner || saved.Identity != g.Identity ||
            saved.Instance != g.Instance || saved.Inbound != g.Inbound || saved.Revision != g.Revision ||
            saved.State != g.State || saved.Meter?.Seq > g.Meter?.Seq)
            throw new OperationException("授权版本不符或已经撤销。");
        using var held = store.LockInstance(g.Instance);
        var snapshot = payload["Hosts"]![g.Instance]!;
        var state = State(g.Instance);
        var hash = state.Text("Inbounds.RemoteHash");
        var plan = TcpChains.Plan(store, g.Instance);
        if (hash is "" or "Absent" || hash != snapshot.Text("State.Inbounds.RemoteHash") ||
            !JsonNode.DeepEquals(plan["InboundModel"], snapshot.At("Plan.InboundModel")) ||
            InstanceLifecycle.Read(store, g.Instance, plan).NeedsRecovery)
            throw new OperationException("实例有未结事务或入站已改变。");
        var file = SafePath.Resolve(store.Paths.Instance(g.Instance), "secrets.dotnet.private.json");
        var before = ClientSchemes.SourceFingerprint(file);
        var current = store.ReadSecret(file);
        var archive = store.OpenSecret(snapshot["Secrets"]!.AsObject());
        try
        {
            var users = current.At("Inbounds.Users")?.AsObject() ?? throw new OperationException("当前实例缺少凭据容器。");
            if (users.ContainsKey(g.User) || Identity(archive["Inbounds"]!.AsObject(), g.User) != g.Identity)
                throw new OperationException("仅允许找回缺失且版本匹配的单份凭据，不能覆盖已有内容。");
            users[g.User] = archive.At("Inbounds.Users." + g.User)!.DeepClone();
            _ = InboundCatalog.Normalize(plan["InboundModel"]!.AsObject(), current["Inbounds"]!.AsObject());
            await engine.CheckRecoveryHost(g.Instance, plan, state, token);
            token.ThrowIfCancellationRequested();
            if (ClientSchemes.SourceFingerprint(file) != before) throw new OperationException("本地凭据已变化。");
            store.WriteSecret(file, current);
        }
        finally { current.Clear(); archive.Clear(); }
    }

    // Restore selected directory metadata only. Never replace live keys, counters, revisions or revocations.
    public async Task RestorePerson(BackupReview review, string owner, long version, TaskCoordinator tasks,
        IProgress<TaskProgress> progress, CancellationToken token)
    {
        using var guard = Enter();
        var b = Current(version);
        var payload = OpenBackup(review.File);
        var saved = payload["Book"]!.Deserialize<AccessBook>()!;
        if (saved.Busy || review.Digest != ArchiveStore.Fingerprint(payload)) throw new OperationException("备份改变或包含未结事务。");
        var person = saved.Person(owner);
        _ = b.Person(owner);
        if (b.People.Any(p => p.Id != person.Id && p.Alias.Equals(person.Alias, StringComparison.OrdinalIgnoreCase)))
            throw new OperationException("恢复别名与现有使用者冲突。");
        foreach (var g in saved.Grants.Where(g => g.Owner == owner))
        {
            var live = b.Find(g.Id);
            if (live.Revision != g.Revision || live.State != g.State || live.Identity != g.Identity ||
                live.User != g.User || live.Owner != owner || live.Instance != g.Instance ||
                (live.Meter?.Seq ?? 0) < (g.Meter?.Seq ?? 0))
                throw new OperationException("已有更新的授权或撤销，不能从旧快照恢复。");
        }
        foreach (var host in b.Grants.Where(g => g.Owner == owner && g.State != "Revoked").Select(g => g.Instance).Distinct())
        {
            var state = State(host);
            var snapshot = payload["Hosts"]![host];
            if (snapshot.Text("State.Inbounds.RemoteHash") != state.Text("Inbounds.RemoteHash"))
                throw new OperationException("受管入站版本已变化。");
            var credentials = store.ReadSecret(SafePath.Resolve(store.Paths.Instance(host), "secrets.dotnet.private.json"));
            var request = new OperationRequest(OperationKind.Inbounds, host, InboundCatalog.Options(state, "Check",
                TcpChains.Plan(store, host)["InboundModel"]!.AsObject(), credentials["Inbounds"]!.AsObject()));
            credentials.Clear();
            var check = tasks.Review(request);
            try
            {
                var result = await tasks.ExecuteAsync(check, request, progress, token);
                if (result.Outcome != TaskOutcome.Completed) throw new OperationException("远端核对未通过，未恢复使用者。");
            }
            finally { request.Options.Clear(); check.Request.Options.Clear(); }
        }
        token.ThrowIfCancellationRequested();
        b.People[b.People.FindIndex(p => p.Id == owner)] = person;
        Save(b);
    }
}
