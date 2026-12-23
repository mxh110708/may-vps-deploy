using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public sealed partial class WorkflowEngine
{
    private static void RecordInstalledProgram(Context c, string component, JsonObject versions, string? scope = null)
    {
        var selection = c.Request.Kind == OperationKind.InstallComponent ? c.Request.Options["InstallationVersions"] as JsonObject : c.Plan["InstallationVersions"] as JsonObject;
        c.State.Put("InstalledProgramVersions." + (scope ?? component), new JsonObject { ["Component"] = component, ["Version"] = versions.Text(component + ".version"), ["AssetName"] = versions.Text(component + ".assets." + TargetPlatform.Asset(c.State, versions, component) + ".name"), ["Sha256"] = versions.Text(component + ".assets." + TargetPlatform.Asset(c.State, versions, component) + ".sha256"), ["Source"] = selection?.Text("Source", "Fixed") ?? "Fixed", ["TaskId"] = c.Id, ["At"] = DateTimeOffset.UtcNow });
        c.Save();
    }
}
