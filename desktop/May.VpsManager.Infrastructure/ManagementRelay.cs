using System.Net;
using System.Text.Json.Nodes;
using May.VpsManager.Core;
using Renci.SshNet;

namespace May.VpsManager.Infrastructure;

// An explicitly selected transport, never an automatic retry of a failed operation.
// Only the socket destination changes. HostTrust always sees the original endpoint.
internal sealed class ManagementRelay(PrivateKeyFile key, SshClient client, ForwardedPortLocal forward) : IDisposable
{
    public int Port => checked((int)forward.BoundPort);
    public void Dispose()
    {
        try { forward.Dispose(); }
        finally { client.Dispose(); key.Dispose(); }
    }

    public static async Task<ManagementRelay?> OpenAsync(ArchiveStore store, string purpose, string host, int port, CancellationToken token)
    {
        var path = store.Paths.Resolve("private/management-routes.private.json");
        if (!File.Exists(path)) return null;
        var settings = ArchiveStore.ReadJson(path);
        if (settings.Number("SchemaVersion") != 1 || settings["Routes"] is not JsonArray routes)
            throw new OperationException("管理跳板配置格式无效。");
        JsonObject? match = null;
        foreach (var item in routes)
        {
            if (item is not JsonObject rule || rule.Text("Purpose") is not ("SSH" or "IPv6Probe") ||
                !IPAddress.TryParse(rule.Text("Target"), out var address) || rule["Ports"] is not JsonArray ports ||
                ports.Count == 0 || ports.Any(p => p is not JsonValue v || !v.TryGetValue<int>(out var n) || n is < 1 or > 65535))
                throw new OperationException("管理跳板需要明确的用途、目标地址和端口。");
            if (rule.Text("Purpose") != purpose || !IPAddress.TryParse(host, out var target) || !target.Equals(address)) continue;
            if (match != null || !ports.Any(p => p!.GetValue<int>() == port))
                throw new OperationException("跳板规则重复或目标端口未获准。请核对管理跳板配置。");
            match = rule;
        }
        if (match == null) return null;
        var via = InstanceFiles.Relative(AppPaths.Segment(match.Text("Provider")), AppPaths.Segment(match.Text("Instance")));
        var directory = store.Paths.Instance(via);
        var plan = ArchiveStore.ReadJson(SafePath.Resolve(directory, InstanceFiles.Plan));
        var status = InstanceLifecycle.Read(store, via, plan);
        var gateway = plan.Text("Server.IPv4");
        var destination = IPAddress.Parse(host);
        if (via != InstanceFiles.Relative(plan) || !status.Managed || status.NeedsRecovery || plan.Flag("DesktopImport.OfflineOnly") ||
            !IPAddress.TryParse(gateway, out var ip) || ip.ToString() != gateway || ip.Equals(destination) ||
            IPAddress.TryParse(plan.Text("Server.IPv6"), out var ipv6) && ipv6.Equals(destination))
            throw new OperationException("跳板必须为另一台已纳管且无需恢复的实例。");
        var state = ArchiveStore.ReadJson(SafePath.Resolve(directory, InstanceFiles.State));
        var managementPort = state.Number("CurrentManagementPort", plan.Number("Ports.SshPrimary"));
        if (managementPort is < 1 or > 65535 || managementPort != plan.Number("Ports.SshPrimary") && managementPort != plan.Number("Ports.SshRescue"))
            throw new OperationException("跳板 SSH 端口与归档不符。");
        var file = SafePath.Resolve(directory, "ssh/" + AppPaths.Segment(plan.Text("SshKey.ManagedFileName", "id_vps_management")));
        var trust = new HostTrust(store);
        var privateKey = new PrivateKeyFile(file);
        var ssh = new SshClient(gateway, managementPort, "root", privateKey);
        var local = new ForwardedPortLocal("127.0.0.1", 0, host, (uint)port);
        var relay = new ManagementRelay(privateKey, ssh, local);
        try
        {
            ssh.HostKeyReceived += (_, e) =>
            {
                e.CanTrust = false;
                e.CanTrust = trust.IsTrusted(HostTrust.Identity(gateway, managementPort, e.HostKeyName, e.HostKey));
            };
            ssh.ConnectionInfo.Timeout = TimeSpan.FromSeconds(20);
            await ssh.ConnectAsync(token);
            ssh.AddForwardedPort(local);
            local.Start();
            token.ThrowIfCancellationRequested();
            return relay;
        }
        catch (Exception error)
        {
            relay.Dispose();
            if (error is OperationCanceledException) throw;
            throw TransportFailures.Describe(error, "管理跳板");
        }
    }
}
