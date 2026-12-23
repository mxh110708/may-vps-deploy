using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

// Presentation hints only. A saved but disabled rule still needs a visible maintenance entry.
public sealed record InstanceFeatureUsage(int TcpRules, int UdpRules, int Tunnels, int Chains,
    int Inbounds, int ManagedCertificateCount, bool HasInboundResources, bool HasMonitoring)
{
    public static InstanceFeatureUsage Read(JsonObject plan, JsonObject state)
    {
        var model = plan["InboundModel"] as JsonObject ?? InboundCatalog.Empty();
        var inbounds = InboundCatalog.Items(model, "Inbounds").Count();
        var certificates = InboundCatalog.Items(model, "Certificates").ToArray();
        var monitoring = MaintenanceTargets.Monitoring(plan, state).Any(t =>
            t.Installed || t.RequiresVerification ||
            state.Flag("MonitoringInventory." + (t.Scope == "Tunnel" ? "Cloudflared" : t.Scope) + ".Installed"));
        return new(
            TcpForwarding.Rules(plan["TcpForwarding"] as JsonObject).Count(),
            UdpForwarding.Rules(plan["UdpForwarding"] as JsonObject).Count(),
            WireGuardTunnels.Components.Count(key => plan[key] != null),
            (plan["TcpChains"] as JsonArray)?.Count ?? (plan["TcpChain"] == null ? 0 : 1),
            inbounds, certificates.Count(ManagedCertificates.Managed),
            inbounds > 0 || certificates.Length > 0 || InboundCatalog.Items(model, "Users").Any()
                || InboundCatalog.Items(model, "Outbounds").Any(),
            monitoring);
    }
}
