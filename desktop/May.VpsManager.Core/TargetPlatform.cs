using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public static class TargetPlatform
{
    public static string Require(JsonObject audit)
    {
        var arch = audit.Text("Architecture");
        return (audit.Text("OsId"), audit.Text("OsVersion"), arch) switch
        {
            ("debian", "12" or "13", "x86_64") => "amd64",
            ("debian", "12" or "13", "aarch64") => "arm64",
            ("ubuntu", "24.04", "x86_64") => "amd64",
            _ => throw new OperationException("目标需要 Debian 12/13 amd64、Debian 12/13 ARM64 或 Ubuntu 24.04 LTS amd64。")
        };
    }

    public static bool Arm(JsonObject state) => state.Text("Audit.Architecture") == "aarch64";

    public static string Asset(JsonObject state, JsonObject versions, string component)
    {
        var arch = Arm(state) ? "arm64" : "amd64";
        if (arch == "arm64")
        {
            var asset = versions.At(component + ".assets.arm64");
            if (versions.Text(component + ".assets.amd64.url") != "" || asset.Text("name") == "" ||
                !asset.Text("name").Contains("arm64", StringComparison.Ordinal) || asset.Text("sha256").Length != 64)
                throw new OperationException("当前 ARM64 仅支持随包核验过的固定版本，请勿选择在线最新或未适配组件。");
        }
        return arch;
    }

    public static void Guard(JsonObject state, OperationRequest request)
    {
        if (request.Kind == OperationKind.BbrKernel && (Arm(state) || state.Text("Audit.OsId") == "ubuntu"))
            throw new OperationException("预编译内核仅用于 Debian amd64。");
        if (Arm(state) && (request.Kind is OperationKind.MayMonitor or OperationKind.Komari or OperationKind.CheckComponentUpdate ||
            request.Kind == OperationKind.InstallComponent && request.Options.Text("Component") is "Cloudflared" or "KomariController" ||
            request.Options.Text("Source") == "Latest" || request.Options.Text("InstallationVersions.Source") == "Latest"))
            throw new OperationException("ARM64 未开放该组件或在线升级，请使用已校验的固定版本。");
    }
}
