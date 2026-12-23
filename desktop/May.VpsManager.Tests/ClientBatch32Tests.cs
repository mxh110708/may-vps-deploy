using System.Text.Json.Nodes;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

internal sealed partial class BoundaryTests
{
    public async Task RunClientBatch32Tests()
    {
        using var f = new Fixture(repository); ClientBatch32Model(f); await ClientBatch32Runtime(f);
        Console.WriteLine($"PASS: {assertions} round32 batch, native fragments, source identity and reviewed publication assertions; no production connections.");
    }
    private static JsonObject Batch32Scheme(Fixture f)
    {
        var scheme = OutputScheme(f); var landing = scheme["Nodes"]![2]!;
        landing["kind"] = "landing"; landing["transit_group"] = "US-West-LA Entry"; return scheme;
    }
    private void ClientBatch32Model(Fixture f)
    {
        DraftLifecycle(f);
        var scheme = Batch32Scheme(f); var nodes = scheme["Nodes"]!.AsArray().OfType<JsonObject>().ToArray(); var ids = nodes.Select(n => n.Text("Id")).ToArray(); var original = ArchiveStore.Fingerprint(scheme);
        var move = ClientNodeBatch.Preview(scheme, "MoveStart", [ids[1]]);
        Check(move.Ready && move.Scheme["Nodes"]![0]!.Text("Id") == ids[1] && ArchiveStore.Fingerprint(scheme) == original, "batch preview mutated draft or used names as identities");
        move.Scheme["Nodes"]![0]!["sing_box"]!["password"] = "caller-mutation"; ClientNodeBatch.Apply(scheme, move);
        Check(scheme["Nodes"]![0]!.Text("sing_box.password") == nodes[1].Text("sing_box.password"), "batch trusted mutable preview contents");
        Refuses(() => ClientNodeBatch.Apply(scheme, move), "stale batch order applied");
        var sorted = ClientNodeBatch.Preview(scheme, "Sort", [ids[0], ids[1]]); ClientNodeBatch.Apply(scheme, sorted);
        Check(scheme["Nodes"]![0]!.Text("Id") == ids[0] && scheme["Nodes"]![2]!.Text("Id") == ids[2], "batch sorting moved unselected slots");
        Check(!ClientNodeBatch.Preview(scheme, "Remove", ids).Ready, "batch removed every entry");
        Check(!ClientNodeBatch.Preview(scheme, "Region", [ids[2]], "Europe Entry").Ready, "landing accepted as region entry");
        var orphan = ClientNodeBatch.Preview(scheme, "Region", [ids[0], ids[1]], "Europe Entry"); Check(!orphan.Ready, "moving region orphaned landing");
        scheme["Nodes"]![0]!["sing_box"]!["detour"] = "EntryB";
        Check(!ClientNodeBatch.Preview(scheme, "Remove", [ids[1]]).Ready, "bulk deletion broke native node upstream"); scheme["Nodes"]![0]!["sing_box"]!.AsObject().Remove("detour");
        scheme["Layout"]!["business_groups"]![0]!["default"] = "Landing";
        Check(!ClientNodeBatch.Preview(scheme, "Remove", [ids[2]]).Ready, "bulk deletion silently reset selected business default"); scheme["Layout"]!["business_groups"]![0]!["default"] = scheme.Text("Layout.default_exit_group");
        Refuses(() => ClientNodeBatch.Preview(scheme, "Remove", [ids[0], ids[0]]), "duplicate batch identities accepted");
        Refuses(() => ClientNodeBatch.Preview(scheme, "Region", [ids[0]], "unknown"), "unknown region accepted");
        var groupId = Guid.NewGuid().ToString("N"); foreach (var n in scheme["Nodes"]!.AsArray().Take(2)) n!["GroupOrigin"] = new JsonObject { ["Id"] = groupId };
        Check(!ClientNodeBatch.Preview(scheme, "DetachGroup", [ids[0]]).Ready && !ClientNodeBatch.Preview(scheme, "Remove", [ids[0]]).Ready, "group batch lost unselected group members");
        var detached = ClientNodeBatch.Preview(scheme, "DetachGroup", [ids[0], ids[1]]); ClientNodeBatch.Apply(scheme, detached);
        Check(scheme["Nodes"]![0]!["GroupOrigin"] == null && scheme["Nodes"]![1]!["GroupOrigin"] == null, "full group detach left links");
        scheme["Nodes"]![0]!["Source"] = new JsonObject { ["Kind"] = "Subscription", ["Id"] = Guid.NewGuid().ToString("N") };
        var conn = ClientNodeImport.ConnectionFingerprint(scheme["Nodes"]![0]!.AsObject()); ClientNodeBatch.Apply(scheme, ClientNodeBatch.Preview(scheme, "DetachSubscription", [ids[0]]));
        Check(scheme["Nodes"]![0]!.Text("Source.Kind") == "Manual" && ClientNodeImport.ConnectionFingerprint(scheme["Nodes"]![0]!.AsObject()) == conn, "subscription detach dropped connection");
        var frag = ClientNodeFragments.Preview(scheme, "SingBox", [ids[2]]); var native = ClientNodeFragments.Build(scheme, frag);
        Check(frag.Ready && frag.Rows.Count == 3 && frag.Rows.Count(r => r.Dependency) == 2 && frag.Groups.SequenceEqual(new[] { "US-West-LA Entry" }), "landing fragment did not disclose full region closure");
        Check(native["outbounds"]!.AsArray().Count == 4 && native["outbounds"]![2]!.Text("detour") == "US-West-LA Entry", "fragment dropped group or landing detour");
        var transit = scheme.DeepClone().AsObject(); var extra = transit["Nodes"]![1]!.DeepClone().AsObject(); extra["Id"] = Guid.NewGuid().ToString("N"); extra["name"] = "EuropeEntry"; extra["region_group"] = "Europe Entry"; extra["clash"]!["name"] = "EuropeEntry"; extra["sing_box"]!["tag"] = "EuropeEntry"; extra["clash"]!["port"] = 445; extra["sing_box"]!["server_port"] = 445; transit["Nodes"]!.AsArray().Add(extra);
        var transitLanding = transit["Nodes"]![2]!; transitLanding["clash"]!["dialer-proxy"] = "US-West-LA Entry"; transitLanding["sing_box"]!["detour"] = "US-West-LA Entry";
        var changeTransit = ClientNodeBatch.Preview(transit, "Transit", [ids[2]], "Europe Entry"); Check(changeTransit.Ready, "valid batch upstream change refused"); ClientNodeBatch.Apply(transit, changeTransit);
        Check(transit["Nodes"]![2]!.Text("clash.dialer-proxy") == "Europe Entry" && transit["Nodes"]![2]!.Text("sing_box.detour") == "Europe Entry", "batch upstream metadata diverged from native fields");
        Check(new[] { "Clash", "SingBox" }.All(format => { var p = ClientNodeFragments.Preview(transit, format, [ids[2]]); return p.Ready && p.Rows.Count == 2 && p.Groups.SequenceEqual(new[] { "Europe Entry" }); }), "batch transit change cannot export either native dependency closure");
        scheme["Nodes"]![1]!["sing_box"]!["detour"] = "EntryA"; scheme["Nodes"]![0]!["sing_box"]!["detour"] = "EntryB";
        Check(!ClientNodeFragments.Preview(scheme, "SingBox", [ids[0]]).Ready, "cyclic fragment accepted");
        scheme["Nodes"]![0]!["sing_box"]!["detour"] = "Unknown policy"; Check(!ClientNodeFragments.Preview(scheme, "SingBox", [ids[0]]).Ready, "unknown policy flattened in fragment");
        scheme["Nodes"]![0]!["sing_box"]!.AsObject().Remove("detour"); scheme["Nodes"]![1]!["sing_box"]!.AsObject().Remove("detour");
        var alone = ClientNodeFragments.Preview(scheme, "Clash", [ids[0]]); Check(alone.Rows.Count == 1 && alone.Groups.Count == 0 && ClientNodeFragments.Build(scheme, alone)["proxies"]!.AsArray().Count == 1, "standalone fragment exposed unselected nodes");
        scheme["Nodes"]![0]!["clash"]!["ech-opts"] = new JsonObject { ["enable"] = true, ["config"] = "opaque==" };
        Refuses(() => ClientNodeFragments.Build(scheme, alone), "stale fragment reused after parameter change");
        var advanced = ClientNodeFragments.Build(scheme, ClientNodeFragments.Preview(scheme, "Clash", [ids[0]])); Check(advanced["proxies"]![0]!.Text("ech-opts.config") == "opaque==", "native fragment lost unshareable settings");
        scheme["OutputRules"] = ClientOutputRules.New(); scheme["OutputRules"]!["Enabled"] = true; scheme["OutputRules"]!["Prefix"] = "导出 · ";
        Check(ClientNodeFragments.Build(scheme, ClientNodeFragments.Preview(scheme, "SingBox", [ids[2]]))["outbounds"]![2]!.Text("tag") == "导出 · Landing", "fragment ignored output naming");
        scheme["OutputClients"] = "SingBox"; Refuses(() => ClientNodeFragments.Preview(scheme, "Clash", [ids[0]]), "fragment used unselected client");
    }
    private void DraftLifecycle(Fixture f)
    {
        var saved = Batch32Scheme(f);
        Check(default(ClientDraftState).Changed(saved), "new draft incorrectly treated as saved");
        saved["Candidate"] = new JsonObject
        {
            ["SchemeId"] = saved.Text("Id"), ["SpecFingerprint"] = ArchiveStore.Fingerprint(ClientSchemes.Specification(saved)),
            ["ValidationStatus"] = "Passed", ["Targets"] = new JsonObject { ["old"] = "stale" }
        };
        var before = ArchiveStore.Fingerprint(saved);
        var draft = ClientDraftState.Open(saved);
        var state = ClientDraftState.Saved(draft);
        Check(!state.Changed(draft) && !state.Changed(null), "unmodified or closed draft reported dirty");
        Check(draft.Text("Candidate.ValidationStatus") == "Pending" && draft["Candidate"]!["Targets"]!.AsObject().Count == 0,
            "opening saved scheme retained old validation or target approval");
        draft["Name"] = "Renamed";
        Check(state.Changed(draft) && ArchiveStore.Fingerprint(saved) == before, "renaming changed the saved scheme");
        draft["Candidate"]!["ValidationStatus"] = "Passed";
        draft["Targets"]!["SingBox"] = "same";
        draft["Targets"]!["Clash"] = "same";
        Check(!ClientSchemes.CanExport(draft), "same path allowed for both formats");
        draft["Targets"]!["Clash"] = "second";
        Check(ClientSchemes.CanExport(draft), "changing output paths invalidated validated nodes");
        var candidate = draft["Candidate"]!.AsObject();
        Check(ClientDraftState.Matches(draft, candidate), "display name or target path changed generation inputs");
        draft["Nodes"]![0]!["region_group"] = "Europe Entry";
        Check(!ClientDraftState.Matches(draft, candidate) && ClientDraftState.Open(draft)["Candidate"] == null,
            "reopening a changed entry retained the old candidate");
        ClientDraftState.Invalidate(draft);
        Check(!ClientSchemes.CanExport(draft) && draft["Candidate"] == null, "edited scheme retained validation");
        draft["OutputClients"] = "None";
        Check(!ClientSchemes.CanExport(draft), "empty selection allowed review");
    }

    private async Task RegionalSourceRoundtrip(Fixture f, ClientWorkbench bench)
    {
        var source = Batch32Scheme(f);
        source["Nodes"]![1]!["region_group"] = "Europe Entry";
        source["Nodes"]![2]!["transit_group"] = "Europe Entry";
        await bench.BuildAsync(source, default);
        var clash = source.Text("Candidate.Clash");
        var sing = source.Text("Candidate.SingBox");
        var files = new JsonObject { ["Clash"] = clash, ["SingBox"] = sing };
        var draft = ClientSchemes.New(f.Paths);
        var before = ArchiveStore.Fingerprint(draft);
        var regions = draft["Layout"]!.Strings("region_groups");
        JsonObject Hashes() => new() { ["Clash"] = ClientSchemes.SourceFingerprint(clash), ["SingBox"] = ClientSchemes.SourceFingerprint(sing) };
        var hashes = Hashes();
        var paired = await bench.ReadSourcesAsync(clash, sing, default, regions);
        var copy = ClientDraftState.WithSources(draft, files, hashes, paired);
        var eu = ClientTopology.Regions(copy).Single(r => r.Name == "Europe Entry");
        Check(eu.Entries.Single().Text("name") == "EntryB" && eu.Landings.Single().Text("name") == "Landing",
            "paired import silently moved the European route");
        Check(copy["Nodes"]!.AsArray().All(n => Guid.TryParseExact(n!.Text("Id"), "N", out _)), "imported node lacks identity");
        Check(ArchiveStore.Fingerprint(draft) == before && !File.Exists(ServerOutboundRouting.SchemeFile(f.Paths, draft.Text("Id"))),
            "import altered original draft");
        await bench.BuildAsync(copy, default);
        await bench.ValidateAsync(copy, default);
        var opened = ClientDraftState.Open(bench.LoadScheme(copy.Text("Id")));
        Check(opened.Text("Candidate.ValidationStatus") == "Pending", "unchanged source import unexpectedly requires regeneration");
        var reloaded = await bench.ReadSourcesAsync(copy.Text("Candidate.Clash"), copy.Text("Candidate.SingBox"), default, regions);
        Check(reloaded.Single(n => n!.Text("name") == "Landing")!.Text("transit_group") == "Europe Entry",
            "roundtrip rewrote regional chain");
        foreach (var single in new[] { await bench.ReadSourcesAsync(clash, "", default, regions), await bench.ReadSourcesAsync("", sing, default, regions) })
            Check(single.Single(n => n!.Text("name") == "EntryB")!.Text("region_group") == "Europe Entry", "single format lost region");
        var altered = ArchiveStore.ReadJson(sing);
        altered["outbounds"]!.AsArray().Single(n => n!.Text("tag") == "Landing")!["detour"] = "US-West-LA Entry";
        ArchiveStore.WriteJson(sing, altered);
        Refuses(() => ClientDraftState.WithSources(draft, files, hashes, paired), "second source changed while importing");
        Check(ArchiveStore.Fingerprint(draft) == before, "failed import left a partial draft");
        var conflicting = await bench.ReadSourcesAsync(clash, sing, default, regions);
        var unresolved = ClientDraftState.WithSources(draft, files, Hashes(), conflicting);
        Check(ClientTopology.Unassigned(unresolved).SequenceEqual(new[] { "Landing" }), "conflicting upstream silently chosen");
        Refuses(() => ClientSchemes.Specification(unresolved), "unresolved landing exported");
        var landing = unresolved["Nodes"]!.AsArray().Single(n => n!.Text("name") == "Landing")!;
        landing["transit_group"] = "Europe Entry";
        Check(ClientTopology.Unassigned(unresolved).Count == 0, "explicit assignment did not resolve conflict");
        await bench.BuildAsync(unresolved, default);
        await bench.ValidateAsync(unresolved, default);
        var resolved = await bench.ReadSourcesAsync(unresolved.Text("Candidate.Clash"), unresolved.Text("Candidate.SingBox"), default, regions);
        Check(resolved.Single(n => n!.Text("name") == "Landing")!.Text("transit_group") == "Europe Entry",
            "explicit conflict resolution not applied to both outputs");
        unresolved["Nodes"]![0]!["region_group"] = null;
        Refuses(() => ClientSchemes.Specification(unresolved), "unassigned entry silently omitted");
    }

    private async Task ClientBatch32Runtime(Fixture f)
    {
        var python = Environment.GetEnvironmentVariable("MAY_TEST_PYTHON");
        if (string.IsNullOrEmpty(python) || !OperatingSystem.IsWindows()) { Console.WriteLine("SKIP: round32 pinned Windows cores need MAY_TEST_PYTHON."); return; }
        var scheme = Batch32Scheme(f); var bench = new ClientWorkbench(f.Store, new ExternalToolRunner(), new ValidationAssets(new AppPaths(repository), "windows-amd64"), python);
        await RegionalSourceRoundtrip(f, bench);
        var export = f.Paths.Resolve("exports"); Directory.CreateDirectory(export); var files = new[] { Path.Combine(export, "nodes.yaml"), Path.Combine(export, "nodes.json") };
        var id = scheme["Nodes"]![2]!.Text("Id"); var before = ArchiveStore.Fingerprint(scheme);
        foreach (var (format, file) in new[] { ("Clash", files[0]), ("SingBox", files[1]) })
        {
            var preview = ClientNodeFragments.Preview(scheme, format, [id]); await bench.SaveFragmentAsync(scheme, preview, file, default);
            await RefusesAsync(() => bench.SaveFragmentAsync(scheme, preview, file, default), "fragment overwrote existing file");
            using var stop = new CancellationTokenSource(); stop.Cancel(); var absent = Path.Combine(export, "canceled" + Path.GetExtension(file));
            try { await bench.SaveFragmentAsync(scheme, preview, absent, stop.Token); throw new Exception("canceled fragment succeeded"); } catch (OperationCanceledException) { Check(!File.Exists(absent), "cancel created fragment"); }
        }
        var imported = await bench.ReadSourcesAsync(files[0], files[1], default); Check(imported.Count == 3 && ArchiveStore.Fingerprint(scheme) == before, "native fragments did not reimport or mutated scheme");
        var merged = ClientSchemes.New(f.Paths); merged["Nodes"] = imported;
        foreach (var node in imported.OfType<JsonObject>()) { node["Id"] = Guid.NewGuid().ToString("N"); node["kind"] = "entry"; node["region_group"] = "US-West-LA Entry"; }
        // Native landing detours reference the disclosed selector. The importer
        // preserves these fields; complete output restores that selector by name.
        imported[2]!["kind"] = "landing"; imported[2]!["transit_group"] = "US-West-LA Entry";
        await bench.BuildAsync(merged, default); await bench.ValidateAsync(merged, default); Check(merged.Text("Candidate.ValidationStatus") == "Passed", "native merge round trip rejected by pinned cores");
        await bench.BuildAsync(scheme, default); await bench.ValidateAsync(scheme, default);
        var clash = Path.Combine(export, "review.yaml"); var sing = Path.Combine(export, "review.json"); var fp = ArchiveStore.Fingerprint(scheme);
        var review = await bench.PreviewPublishAsync(scheme, clash, sing, default);
        Check(ArchiveStore.Fingerprint(scheme) == fp && !File.Exists(clash) && !Directory.Exists(f.Paths.Resolve("private/client-publish")), "difference preview wrote metadata, journal or target");
        Check(review.Targets.All(t => t.BeforeHash == "missing" && t.Summary.Contains(t.Format == "Clash" ? "节点／出站：新增 3" : "节点／出站：新增 5")) && !string.Join(";", review.Targets).Contains("synthetic-a"), "diff summary missing changes or leaked credentials");
        File.WriteAllText(clash, "proxies: []\n"); Refuses(() => bench.PublishReviewed(scheme, review), "external target change overwritten"); Check(!File.Exists(sing), "stale review partially exported peer");
        review = await bench.PreviewPublishAsync(scheme, clash, sing, default); bench.PublishReviewed(scheme, review);
        Check(File.Exists(sing) && ClientSchemes.SourceFingerprint(sing) == scheme.Text("Candidate.SingBoxHash"), "reviewed export content mismatch");
        // First use: the full export must preserve both similarly named entries and the same landing dependency.
        var exported = (await bench.ReadSourcesAsync(clash, sing, default)).OfType<JsonObject>().ToArray();
        Check(exported.Select(n => n.Text("name")).Order().SequenceEqual(new[] { "EntryA", "EntryB", "Landing" }),
            "full export lost a similarly named entry or did not pair both formats");
        var landing = exported.Single(n => n.Text("name") == "Landing");
        Check(landing.Text("sing_box.detour") == "US-West-LA Entry" && landing.Text("clash.dialer-proxy") == "US-West-LA Entry",
            "full export changed the landing dependency");
        Check(exported.Where(n => n != landing).All(n => n.Text("sing_box.detour") == "" && n.Text("clash.dialer-proxy") == ""),
            "entry was silently turned into a chained node");
        var same = await bench.PreviewPublishAsync(scheme, clash, sing, default); var journals = Directory.GetDirectories(f.Paths.Resolve("private/client-publish")).Length;
        bench.PublishReviewed(scheme, same); Check(Directory.GetDirectories(f.Paths.Resolve("private/client-publish")).Length == journals, "identical export created unnecessary transaction");
        var candidateFile = scheme.Text("Candidate.SingBox"); var candidateBytes = File.ReadAllBytes(candidateFile); File.AppendAllText(candidateFile, " ");
        Refuses(() => bench.PublishReviewed(scheme, same), "modified candidate reused reviewed export"); File.WriteAllBytes(candidateFile, candidateBytes);
        var sourceFile = scheme.Text("SingBox"); var sourceBytes = File.ReadAllBytes(sourceFile); File.AppendAllText(sourceFile, " ");
        Refuses(() => bench.PublishReviewed(scheme, same), "modified source template reused reviewed export"); File.WriteAllBytes(sourceFile, sourceBytes);
        var fragmentSource = Path.Combine(export, "source.json"); File.WriteAllText(fragmentSource, "{}"); scheme["Sources"] = new JsonObject { [fragmentSource] = ClientSchemes.SourceFingerprint(fragmentSource) };
        var sourced = ClientNodeFragments.Preview(scheme, "SingBox", [id]); File.WriteAllText(fragmentSource, "{\"changed\":true}");
        await RefusesAsync(() => bench.GenerateFragmentAsync(scheme, sourced, default), "fragment exported stale file-backed origin"); scheme.Remove("Sources");
        using (var large = new FileStream(clash, FileMode.Create, FileAccess.Write)) large.SetLength(16 * 1024 * 1024 + 1);
        await RefusesAsync(() => bench.PreviewPublishAsync(scheme, clash, sing, default), "oversized review target read without bound");
        scheme["Name"] = "Changed after preview"; Refuses(() => bench.PublishReviewed(scheme, same), "scheme identity changed after preview");
        File.WriteAllText(clash, "password: [private-parser-value"); await RefusesAsync(() => bench.PreviewPublishAsync(scheme, clash, sing, default), "malformed target parsed as empty");
        Check(!Directory.EnumerateFiles(export, ".may-fragment-*").Any(), "fragment temporary secrets retained");
    }
}
