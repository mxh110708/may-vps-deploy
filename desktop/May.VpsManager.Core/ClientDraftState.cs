using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

// This state belongs to one editing session. It is never serialized into the scheme.
public readonly record struct ClientDraftState
{
    private readonly string? savedFingerprint;
    private ClientDraftState(JsonObject saved) => savedFingerprint = ArchiveStore.Fingerprint(saved);
    public static ClientDraftState Saved(JsonObject saved) => new(saved);
    public bool Changed(JsonObject? current) =>
        current != null && (savedFingerprint == null || ArchiveStore.Fingerprint(current) != savedFingerprint);

    public static JsonObject Open(JsonObject saved)
    {
        var draft = saved.DeepClone().AsObject();
        if (draft["Candidate"] is JsonObject candidate)
        {
            if (!Matches(draft, candidate))
            {
                Invalidate(draft);
                return draft;
            }
            // Neither the last validation nor the last review authorizes a new session.
            candidate["ValidationStatus"] = "Pending";
            candidate.Remove("ValidationError");
            candidate["Targets"] = new JsonObject();
        }
        return draft;
    }

    // The generation spec excludes the display name and export destinations.
    // Actual file, source and target verification still belongs to ClientWorkbench.
    public static bool Matches(JsonObject draft, JsonObject candidate)
    {
        if (candidate["SchemeId"] != null && candidate.Text("SchemeId") != draft.Text("Id")) return false;
        if (!HasOutput(draft) || candidate.Text("OutputClients", "Both") != draft.Text("OutputClients", "Both")) return false;
        try { return candidate.Text("SpecFingerprint") == ArchiveStore.Fingerprint(ClientSchemes.Specification(draft)); }
        catch (OperationException) { return false; }
    }

    public static void Invalidate(JsonObject draft) => draft.Remove("Candidate");
    public static bool HasOutput(JsonObject draft) => draft.Text("OutputClients", "Both") is "SingBox" or "Clash" or "Both";

    // Stage both formats together. A failed read must not leave half of the draft rebound.
    public static JsonObject WithSources(JsonObject current, JsonObject files, JsonObject hashes, JsonArray nodes)
    {
        if (nodes.Count == 0) throw new OperationException("来源中没有可用于所选客户端的节点。");
        var draft = current.DeepClone().AsObject();
        foreach (var format in ClientSchemes.Formats(draft))
        {
            var path = files.Text(format);
            if (hashes.Text(format) == "missing" || hashes.Text(format) != ClientSchemes.SourceFingerprint(path))
                throw new OperationException("读取期间来源发生变化，请重新读取。");
            draft[format] = path;
        }
        draft["SourceMode"] = "ExistingAuthority";
        draft["SourceFingerprints"] = hashes.DeepClone();
        draft["Sources"] = new JsonObject();
        draft.Remove("TemplateReference");
        var destination = draft["Nodes"]!.AsArray();
        var retained = destination.OfType<JsonObject>().ToDictionary(n => n.Text("name"), StringComparer.Ordinal);
        var names = new JsonArray();
        foreach (var source in nodes.OfType<JsonObject>())
        {
            var name = source.Text("name");
            names.Add(name);
            if (retained.TryGetValue(name, out var existing))
            {
                existing["AuthorityName"] = name;
                continue;
            }
            var copy = source.DeepClone().AsObject();
            copy["Id"] = Guid.NewGuid().ToString("N");
            copy["AuthorityName"] = name;
            destination.Add(copy);
        }
        draft["AuthorityNodes"] = names;
        Invalidate(draft);
        return draft;
    }

    public static ClientExportStatus Export(JsonObject draft)
    {
        if (!HasOutput(draft)) return new(false, "请先选择生成目标。");
        if (draft["Nodes"] is not JsonArray { Count: > 0 }) return new(false, "先添加入口节点，再生成配置。");
        if (draft["Candidate"] == null) return new(false, "请生成配置，再校验所选客户端。");
        switch (draft.Text("Candidate.ValidationStatus"))
        {
            case "Failed":
                return new(false, "校验未通过：" + draft.Text("Candidate.ValidationError", "请修正后重新生成并校验。"));
            case "Passed":
                break;
            default:
                return new(false, "请点击“校验配置”，所有目标通过后才能审阅并导出。");
        }
        var paths = ClientSchemes.Formats(draft).Select(format => draft.Text("Targets." + format)).ToArray();
        if (paths.Any(string.IsNullOrWhiteSpace)) return new(false, "校验已通过，请为每个客户端填写导出位置。");
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        if (paths.Distinct(comparer).Count() != paths.Length) return new(false, "两个客户端需要不同的导出位置。");
        return new(true, "校验已通过。请审阅文件差异，确认后才会写入目标文件。");
    }
}

public sealed record ClientExportStatus(bool CanReview, string Hint);
