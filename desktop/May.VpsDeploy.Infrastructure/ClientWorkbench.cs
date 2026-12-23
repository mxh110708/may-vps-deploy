using System.Text.Json.Nodes;
using May.VpsDeploy.Core;

namespace May.VpsDeploy.Infrastructure;

public sealed partial class ClientWorkbench(ArchiveStore store, IExternalToolRunner tools, IValidationAssets assets, string python)
{
    private string SchemeFile(JsonObject scheme)
    {
        var id = scheme.Text("Id"); if (!System.Text.RegularExpressions.Regex.IsMatch(id, "^[a-f0-9]{32}$")) throw new OperationException("方案标识无效。");
        return store.Paths.Resolve("private/client-schemes/" + id + ".dotnet.private.json");
    }
    public void Save(JsonObject scheme)
    {
        var file = SchemeFile(scheme);
        using var held = ClientSourceSync.LockFile(file);
        ClientTemplates.GuardPending(store, "Scheme", scheme.Text("Id"));
        new ClientSourceSync(store).GuardPending("Scheme", scheme.Text("Id"));
        ClientSchemes.UpgradeLayout(scheme);
        store.WriteSecret(file, scheme);
    }
    public void Delete(JsonObject scheme)
    {
        var file = SchemeFile(scheme);
        ClientTemplates.GuardPending(store,"Scheme",scheme.Text("Id"));
        using var held=ClientSourceSync.LockFile(file);new ClientSourceSync(store).GuardPending("Scheme",scheme.Text("Id"));
        // Recheck after confirmation, since the directory may have changed while the dialog was open.
        if (catalog.Browse().Issues.Length > 0)
            throw new OperationException("存在无法读取的方案，已暂停删除。请先核对方案归档。");
        if (new CandidatePublisher(store.Paths).Pending().Any(p => ArchiveStore.ReadJson(p).Text("SchemeId") == scheme.Text("Id"))) throw new OperationException("此方案有未完成的导出事务，请先恢复。");
        var root = store.Paths.Resolve("private/client-candidates");
        if (Directory.Exists(root))
        {
            SafePath.CheckTree(root);
            foreach (var directory in Directory.EnumerateDirectories(root))
            {
                var owner = SafePath.Resolve(directory, "candidate-owner.json");
                if (File.Exists(owner) && ArchiveStore.ReadJson(owner).Text("SchemeId") == scheme.Text("Id")) Directory.Delete(directory, true);
            }
        }
        SafePath.CheckLinks(file); File.Delete(file);
        // Completed export journals and their rollback copies belong to history, not to the editor.
    }
    private readonly ClientSchemeCatalog catalog = new(store.Paths, store.ReadSecret);

    public SchemeBrowseResult BrowseSchemes() => catalog.Browse();
    public int CountArchives() => catalog.CountArchives();
    public IEnumerable<JsonObject> List() => catalog.List();
    public JsonObject LoadScheme(string id) => catalog.LoadScheme(id);

    public async Task<JsonArray> ReadSourcesAsync(string clash, string sing, CancellationToken cancellationToken, IEnumerable<string>? regions = null)
    {
        var args = new List<string> { store.Paths.Resolve("scripts/inspect_client_sources.py") };
        foreach (var (format, file) in new[] { ("--clash", clash), ("--sing-box", sing) }.Where(p => p.Item2 != "")) { SafePath.CheckLinks(file); args.AddRange([format, file]); }
        if (args.Count == 1) throw new OperationException("请选择所需客户端的来源文件。");
        foreach (var region in regions ?? []) args.Add("--region-group=" + region);
        var result = await tools.RunAsync(python, args, null, TimeSpan.FromSeconds(30), cancellationToken);
        result.RequireSuccess("来源配置无法提取受支持节点。"); var nodes=JsonNode.Parse(result.Output)!.AsArray();foreach(var n in nodes.OfType<JsonObject>())VlessXhttp.CompletePair(n);return nodes;
    }
    public async Task<JsonObject> BuildAsync(JsonObject scheme, CancellationToken cancellationToken)
    {
        new ClientTemplateStore(store,tools,assets,python).Verify(scheme);
        new ClientSourceSync(store).GuardPending("Scheme",scheme.Text("Id"));
        new ClientNodeGroupStore(store).Verify(scheme);
        ClientSchemes.UpgradeLayout(scheme);
        MigrateManagedSources(scheme);
        if (scheme.Text("SourceMode") == "ExistingAuthority" && scheme["AuthorityNodes"] == null)
        {
            var original = await ReadSourcesAsync(ClientSchemes.Formats(scheme).Contains("Clash") ? scheme.Text("Clash") : "", ClientSchemes.Formats(scheme).Contains("SingBox") ? scheme.Text("SingBox") : "", cancellationToken);
            scheme["AuthorityNodes"] = new JsonArray(original.Select(n => (JsonNode?)JsonValue.Create(n!.Text("name"))).ToArray());
            foreach (var node in scheme["Nodes"]!.AsArray().OfType<JsonObject>()) if (scheme.Strings("AuthorityNodes").Contains(node.Text("name")) && node["AuthorityName"] == null) node["AuthorityName"] = node.Text("name");
        }
        var formats = ClientSchemes.Formats(scheme); var specification = ClientSchemes.Specification(scheme); ClientCapabilities.RequireReady(new JsonObject { ["OutputClients"] = scheme.Text("OutputClients", "Both"), ["Nodes"] = specification["manual_nodes"]!.DeepClone() }); var sources = new JsonObject();
        foreach (var format in formats) { var source = scheme.Text(format); if (source == "") throw new OperationException("所选客户端缺少来源文件。"); var fingerprint = ClientSchemes.SourceFingerprint(source); if (scheme["SourceFingerprints"] is JsonObject recorded && recorded.Text(format) != "" && recorded.Text(format) != fingerprint) throw new OperationException("来源在读取后发生变化，请重新读取。"); sources[source] = fingerprint; }
        if (scheme["Sources"] is JsonObject originalSources) foreach (var item in originalSources) { if (ClientSchemes.SourceFingerprint(item.Key) != item.Value!.ToString()) throw new OperationException("节点来源发生变化，请重新读取。"); sources[item.Key] = item.Value.DeepClone(); }
        var origins = new JsonArray(specification["manual_nodes"]!.AsArray().Where(n => n!["ManagedOrigin"] != null).Select(n => n!["ManagedOrigin"]!.DeepClone()).ToArray());
        ManagedNodeSources.Verify(store, origins);
        ForwardedNodeSources.VerifyNodes(store, specification["manual_nodes"]!.AsArray().OfType<JsonObject>());
        var directory = store.Paths.Resolve("private/client-candidates/" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(directory);
        ArchiveStore.WriteJson(SafePath.Resolve(directory, "candidate-owner.json"), new JsonObject { ["SchemeId"] = scheme.Text("Id") });
        var specFile = SafePath.Resolve(directory, "layout.private.json"); ArchiveStore.WriteJson(specFile, specification);
        var args = new List<string> { store.Paths.Resolve("scripts/build_client_authority.py"), "--spec", specFile, "--output", directory };
        foreach (var format in formats) args.AddRange([format == "Clash" ? "--clash" : "--sing-box", scheme.Text(format)]);
        var result = await tools.RunAsync(python, args, null, TimeSpan.FromSeconds(60), cancellationToken);
        if (result.ExitCode != 0 && result.Error.TrimStart().StartsWith("ClientOutputDefaultRemoved:", StringComparison.Ordinal)) throw new OperationException("输出处理会移除保留的自定义组的显式默认节点，请先调整该组默认值后再生成。", code: "ClientOutputDefaultRemoved");
        result.RequireSuccess("候选生成失败，请检查节点、连接关系与分组。");
        var candidate = new JsonObject { ["SchemeId"] = scheme.Text("Id"), ["OutputClients"] = scheme.Text("OutputClients", "Both"), ["Sources"] = sources, ["SpecFingerprint"] = ArchiveStore.Fingerprint(specification), ["ValidationStatus"] = "Pending", ["Targets"] = new JsonObject() };
        if(scheme["TemplateReference"]!=null)candidate["TemplateSnapshot"]=new JsonObject { ["Id"]=scheme.Text("Id"),["OutputClients"]=scheme.Text("OutputClients","Both"),["TemplateReference"]=scheme["TemplateReference"]!.DeepClone(),["Clash"]=scheme.Text("Clash"),["SingBox"]=scheme.Text("SingBox") };
        candidate["ManagedSources"] = origins;
        candidate["NodeGroupSnapshot"] = new JsonObject { ["Nodes"] = scheme["Nodes"]!.DeepClone(), ["GroupReferences"] = scheme["GroupReferences"]?.DeepClone() ?? new JsonArray() };
        candidate["ForwardedSources"] = new JsonArray(specification["manual_nodes"]!.AsArray().OfType<JsonObject>().Where(n => n["ForwardedOrigin"] != null).Select(n => n["ForwardedOrigin"]!.DeepClone()).ToArray());
        candidate["ChainSources"] = new JsonArray(specification["manual_nodes"]!.AsArray().OfType<JsonObject>().Where(n => n["TcpChainOrigin"] != null).Select(n => n["TcpChainOrigin"]!.DeepClone()).ToArray());
        candidate["InboundSources"] = new JsonArray(specification["manual_nodes"]!.AsArray().OfType<JsonObject>().Where(n => n["InboundOrigin"] != null).Select(n => n["InboundOrigin"]!.DeepClone()).ToArray());
        foreach (var format in formats) { candidate[format] = SafePath.Resolve(directory, format == "Clash" ? "Clash_General.candidate.yaml" : "sing-box-general.candidate.json"); candidate[format + "Hash"] = ClientSchemes.SourceFingerprint(candidate.Text(format)); }
        VerifySources(candidate); scheme["Candidate"] = candidate; Save(scheme); return candidate;
    }
    private void VerifySources(JsonObject candidate)
    {
        if(candidate["TemplateSnapshot"] is JsonObject template)new ClientTemplateStore(store,tools,assets,python).Verify(template);
        ClientSourceBarrier.RequireAvailable(store,"Scheme",candidate.Text("SchemeId"));
        if (candidate["NodeGroupSnapshot"] is JsonObject groups) new ClientNodeGroupStore(store).Verify(groups);
        foreach (var source in candidate["Sources"]!.AsObject()) if (ClientSchemes.SourceFingerprint(source.Key) != source.Value!.ToString()) throw new OperationException("来源已变化，请重新生成候选。");
        if (candidate["ManagedSources"] is JsonArray origins) ManagedNodeSources.Verify(store, origins);
        if (candidate["ForwardedSources"] is JsonArray forwarding) ForwardedNodeSources.VerifyOrigins(store, forwarding);
        if (candidate["ChainSources"] is JsonArray chains) TcpChains.VerifyOrigins(store, chains);
        if (candidate["InboundSources"] is JsonArray inbounds) InboundSources.VerifyOrigins(store, inbounds);
    }
    private void VerifyCandidate(JsonObject scheme, JsonObject candidate)
    {
        new ClientTemplateStore(store,tools,assets,python).Verify(scheme);
        ClientSourceBarrier.RequireAvailable(store,"Scheme",scheme.Text("Id"));
        new ClientNodeGroupStore(store).Verify(scheme);
        if (!ClientDraftState.Matches(scheme, candidate)) throw new OperationException("方案已变化，请重新生成候选。");
        foreach (var format in ClientSchemes.Formats(scheme)) if (ClientSchemes.SourceFingerprint(candidate.Text(format)) != candidate.Text(format + "Hash")) throw new OperationException("候选已被外部修改。");
        if (candidate["Sources"] != null) VerifySources(candidate);
    }
    public async Task ValidateAsync(JsonObject scheme, CancellationToken cancellationToken)
    {
        var candidate = scheme["Candidate"]?.AsObject() ?? throw new OperationException("请先生成候选。");
        candidate["ValidationStatus"] = "Pending"; candidate.Remove("ValidationError"); candidate["Targets"] = new JsonObject(); Save(scheme);
        try
        {
            VerifyCandidate(scheme, candidate);
            foreach (var format in ClientSchemes.Formats(scheme))
            {
                var xhttp=format=="SingBox"&&ArchiveStore.ReadJson(candidate.Text(format))["outbounds"]!.AsArray().Any(o=>o!.Text("transport.type")=="xhttp");
                var core = format == "Clash" ? "mihomo" : xhttp?"may-core":"sing-box";
                if(xhttp&&!assets.Supports(core,"vless-xhttp-round20"))throw new OperationException("候选含 May XHTTP 扩展，缺少可核对来源的配套 May Core。");
                var executable = assets.ResolveCore(core);
                await ProtocolValidation.VerifyVersion(assets, tools, core, executable, cancellationToken);
                if (format == "Clash")
                {
                    var data = SafePath.Resolve(Path.GetDirectoryName(candidate.Text(format))!, "validation-data-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(data);
                    try
                    {
                        if (Directory.Exists(assets.DataDirectory)) foreach (var file in Directory.EnumerateFiles(assets.DataDirectory)) { SafePath.CheckLinks(file); File.Copy(file, SafePath.Resolve(data, Path.GetFileName(file))); }
                        (await tools.RunAsync(executable, ["-t", "-d", data, "-f", candidate.Text(format)], null, TimeSpan.FromSeconds(40), cancellationToken)).RequireSuccess("Mihomo 校验失败。");
                    }
                    finally { SafePath.CheckTree(data); Directory.Delete(data, true); }
                }
                else (await tools.RunAsync(executable, ["check", "-c", candidate.Text(format)], null, TimeSpan.FromSeconds(40), cancellationToken)).RequireSuccess("sing-box 核心校验失败。");
            }
            VerifyCandidate(scheme, candidate); candidate["ValidationStatus"] = "Passed"; Save(scheme);
        }
        catch (Exception error)
        {
            candidate["ValidationStatus"] = error is OperationCanceledException ? "Pending" : "Failed";
            candidate["ValidationError"] = error is OperationCanceledException ? "校验已取消，请重新校验。" : SafeFailures.Describe(error).Message;
            Save(scheme); throw;
        }
    }
    public void PreparePublish(JsonObject scheme, string clash, string sing)
    {
        var candidate = scheme["Candidate"]?.AsObject() ?? throw new OperationException("请先生成候选。"); VerifyCandidate(scheme, candidate);
        if (candidate.Text("ValidationStatus") != "Passed") throw new OperationException("请先校验候选配置。");
        var targets = new JsonObject(); var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var selected in ClientSchemes.SelectedTargets(scheme, clash, sing)) { ClientSchemes.ValidatePublishPath(store.Paths, selected.Path); var path = Path.GetFullPath(selected.Path); if (!seen.Add(path)) throw new OperationException("配置文件不能使用同一路径。"); targets[path] = ClientSchemes.SourceFingerprint(path); }
        candidate["Targets"] = targets; Save(scheme);
    }
    public void Publish(JsonObject scheme, string clash, string sing)
    {
        var candidate = scheme["Candidate"]?.AsObject() ?? throw new OperationException("请先生成候选。"); VerifyCandidate(scheme, candidate);
        new CandidatePublisher(store.Paths, verifyManagedSources: VerifySources).Publish(candidate, clash, sing);
    }
    private void MigrateManagedSources(JsonObject scheme)
    {
        if (scheme["Sources"] is not JsonObject sources) return;
        var resolvedFiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var instance in store.ListInstances())
        {
            var directory = store.Paths.Instance(instance.RelativePath);
            var files = new[] { "deployment-plan.json", "secrets.dotnet.private.json" }.Select(n => SafePath.Resolve(directory, n)).ToArray();
            if (!files.Any(sources.ContainsKey)) continue;
            var secrets = store.ReadSecret(files[1]);
            try
            {
                foreach (var pair in ClientProfiles.Nodes(instance.Plan, secrets))
                {
                    bool SameConnection(JsonObject node) => node["clash"] is JsonObject clash && node["sing_box"] is JsonObject sing && ManagedNodeSources.Fingerprint(pair with { Clash = clash, SingBox = sing }) == ManagedNodeSources.Fingerprint(pair);
                    foreach (var node in scheme["Nodes"]!.AsArray().OfType<JsonObject>().Where(n => n["ManagedOrigin"] == null && (n.Text("name") == pair.Name || SameConnection(n))).ToArray())
                    {
                        if (!SameConnection(node)) throw new OperationException("旧方案的受管节点已变化，请重新选择此节点更新来源。");
                        node["ManagedOrigin"] = ManagedNodeSources.Origin(instance.RelativePath, pair);
                    }
                }
                foreach (var file in files.Where(sources.ContainsKey)) resolvedFiles.Add(file);
            }
            finally { secrets.Clear(); }
        }
        // Decide after visiting every instance. A multi-instance scheme must
        // migrate in one pass; ambiguous rows retain their old source checks.
        if (scheme["Nodes"]!.AsArray().OfType<JsonObject>().All(n => n["ManagedOrigin"] != null)) foreach (var file in resolvedFiles) sources.Remove(file);
    }
}
