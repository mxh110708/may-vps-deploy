using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

// The editor and the workbench share only identifiers. Never store an outbound or
// credentials in the selection, or infer a route from the running client.
public sealed record DiagnosticNodeOption(string Key, string Name, string Region);
public sealed record DiagnosticPathSelection(
    IReadOnlyList<DiagnosticNodeOption> Entries, IReadOnlyList<DiagnosticNodeOption> Landings,
    DiagnosticNodeOption? Entry, DiagnosticNodeOption? Landing, string? Issue)
{
    public string Description => Issue ?? (Landing == null
        ? $"本机 → {Entry!.Name} → 网站"
        : $"本机 → {Entry!.Name} → {Landing.Name} → 网站");

    public bool Includes(JsonObject report)
    {
        static string Key(JsonObject row, string prefix) => row.Text(prefix + "Id") != "" ? row.Text(prefix + "Id") :
            row.Text(prefix + "Name") != "" ? "legacy:" + row.Text(prefix + "Name") : "";
        return Issue == null && Key(report, "Entry") == Entry!.Key && Key(report, "Landing") == (Landing?.Key ?? "");
    }

    public static void SelectScheme(JsonObject selection, string id)
    {
        if (selection.Text("Scheme") == id) return;
        selection["Scheme"] = id;
        selection["Entry"] = "";
        selection["Landing"] = "";
        selection.Remove("History");
    }

    public static DiagnosticPathSelection Bind(JsonObject scheme, JsonObject selection)
    {
        SelectScheme(selection, scheme.Text("Id"));
        static DiagnosticNodeOption Option(JsonObject node, string region)
        {
            var id = node.Text("Id");
            // Legacy drafts can still use a lightweight check without a persistent node ID.
            return new(id == "" ? "legacy:" + node.Text("name") : id, node.Text("name"), region);
        }

        var regions = ClientTopology.Regions(scheme);
        var entries = regions.SelectMany(r => r.Entries.Select(n => Option(n, r.Name))).ToArray();
        if (entries.Length == 0) return new(entries, [], null, null, "请先添加已分组的入口。");
        var keys = scheme["Nodes"]!.AsArray().OfType<JsonObject>().Select(n => Option(n, "").Key).ToArray();
        if (keys.Distinct(StringComparer.Ordinal).Count() != keys.Length)
            throw new OperationException("节点标识重复，无法确定诊断路径。请核对方案。");
        if (selection.Text("Entry") == "" && entries.Length == 1) selection["Entry"] = entries[0].Key;
        var entry = entries.SingleOrDefault(e => e.Key == selection.Text("Entry"));
        if (entry == null) return new(entries, [], null, null, selection.Text("Entry") == ""
            ? "请选择要检查的具体入口。" : "原入口已不可用，请重新选择。");

        var landings = regions.Single(r => r.Name == entry.Region).Landings.Select(n => Option(n, entry.Region)).ToArray();
        var landing = landings.SingleOrDefault(n => n.Key == selection.Text("Landing"));
        // A missing landing must not silently turn a two-hop test into an entry-only test.
        var issue = selection.Text("Landing") != "" && landing == null
            ? "原落地不在当前入口组，请重新选择落地或明确选择仅使用入口。" : null;
        return new(entries, landings, entry, landing, issue);
    }
}
