using System.Text.Json.Nodes;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

internal sealed partial class BoundaryTests
{
    public void RunSchemeCatalogTests()
    {
        SchemeBrowsingExperience();
        Console.WriteLine($"PASS: {assertions} local scheme catalog assertions; no native client or remote service.");
    }

    private void SchemeBrowsingExperience()
    {
        using var fixture = new Fixture(repository);
        var workbench = new ClientWorkbench(fixture.Store, new FakeTools(), new FakeAssets(), "unused");
        Check(workbench.CountArchives() == 0, "empty scheme directory required for overview");
        var legacy = ClientSchemes.New(fixture.Paths);
        legacy["Layout"]!.AsObject().Remove("business_policy");
        legacy["Candidate"] = new JsonObject { ["ValidationStatus"] = "Passed" };
        var file = ServerOutboundRouting.SchemeFile(fixture.Paths, legacy.Text("Id"));
        fixture.Store.WriteSecret(file, legacy);
        var original = File.ReadAllBytes(file);
        var timestamp = File.GetLastWriteTimeUtc(file);
        var cancelled = ClientSchemes.New(fixture.Paths);
        Check(ClientDraftState.HasOutput(cancelled) && !File.Exists(ServerOutboundRouting.SchemeFile(fixture.Paths, cancelled.Text("Id"))),
            "new wizard wrote an archive before confirmation");

        var draft = workbench.List().Single();
        Check(draft.Text("Layout.business_policy") == "GoogleServices.v1" && draft["Candidate"] == null,
            "old export candidate was usable after layout upgrade");
        Check(JsonNode.DeepEquals(draft, workbench.LoadScheme(legacy.Text("Id"))),
            "resource and template entry points returned a different layout from the list");
        Check(original.SequenceEqual(File.ReadAllBytes(file)), "browsing silently rewrote the saved scheme");
        for (var pass = 0; pass < 2; pass++)
        {
            var view = workbench.BrowseSchemes();
            Check(view.Issues.Length == 0 && JsonNode.DeepEquals(view.Schemes.Single(), draft) &&
                timestamp == File.GetLastWriteTimeUtc(file) && original.SequenceEqual(File.ReadAllBytes(file)),
                "read-only view persisted a migration or touched the archive");
        }
        workbench.Save(draft);
        var saved = fixture.Store.ReadSecret(file);
        Check(JsonNode.DeepEquals(saved, draft), "saving failed to persist the upgraded layout");

        var future = ClientSchemes.New(fixture.Paths);
        future["Layout"]!["business_policy"] = "FuturePolicy.v2";
        var futureFile = ServerOutboundRouting.SchemeFile(fixture.Paths, future.Text("Id"));
        fixture.Store.WriteSecret(futureFile, future);
        using (File.Open(futureFile, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Check(workbench.CountArchives() == 2, "overview tried to open a locked scheme");
            var locked = workbench.BrowseSchemes();
            Check(locked.Schemes.Length == 1 && locked.Issues.Single().Reason.Contains("占用"),
                "one locked file hid the rest");
        }
        Refuses(() => workbench.List().ToArray(), "unknown layout silently accepted");
        Check(JsonNode.DeepEquals(fixture.Store.ReadSecret(futureFile), future), "future layout was overwritten");

        var badFile = ServerOutboundRouting.SchemeFile(fixture.Paths, Guid.NewGuid().ToString("N"));
        File.WriteAllText(badFile, "invalid-archive-synthetic-private");
        var badTime = File.GetLastWriteTimeUtc(badFile);
        var malformed = ClientSchemes.New(fixture.Paths);
        malformed["Nodes"] = new JsonArray((JsonNode?)null);
        var malformedFile = ServerOutboundRouting.SchemeFile(fixture.Paths, malformed.Text("Id"));
        fixture.Store.WriteSecret(malformedFile, malformed);
        var viewMixed = workbench.BrowseSchemes();
        Check(viewMixed.Schemes.Single().Text("Id") == legacy.Text("Id") && viewMixed.Issues.Length == 3 &&
            viewMixed.Issues.Any(i => i.Archive == Path.GetFileName(futureFile) && i.Reason.Contains("版本")) &&
            viewMixed.Issues.Any(i => i.Archive == Path.GetFileName(malformedFile) && i.Reason.Contains("节点")) &&
            viewMixed.Issues.All(i => !i.Reason.Contains("synthetic-private")), "archive issues were lost or exposed raw contents");
        Refuses(() => workbench.Delete(saved), "partial catalog allowed deletion");
        Check(File.Exists(file) && File.ReadAllText(badFile) == "invalid-archive-synthetic-private" &&
            File.GetLastWriteTimeUtc(badFile) == badTime, "partial browse or rejected deletion modified files");
        File.Delete(badFile);
        File.Delete(malformedFile);
        fixture.Store.WriteSecret(futureFile, saved);
        Check(workbench.BrowseSchemes().Issues.Single().Reason.Contains("身份"), "wrong archive identity not reported");
        Refuses(() => workbench.LoadScheme(future.Text("Id")), "another scheme was opened under a stale ID");
        Refuses(() => workbench.List().ToArray(), "list accepted an archive with a mismatched ID");
    }
}
