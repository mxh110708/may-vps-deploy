using System.Net;
using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

// Local preferences are not deployment plans and are never sent to a server.
public static class InstancePreferences
{
    public static string FileName(AppPaths paths, string instance) =>
        SafePath.Resolve(paths.Instance(instance), "resource-preferences.dotnet.private.json");

    public static JsonObject Read(ArchiveStore store, string instance)
    {
        var file = FileName(store.Paths, instance);
        if (!File.Exists(file)) return new JsonObject { ["Version"] = 1, ["Instance"] = instance };
        try
        {
            var value = store.ReadSecret(file);
            Validate(value, instance);
            return value;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or
                                   InvalidOperationException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
        { throw new OperationException("本机资源设置无法读取，请核对归档与当前账户。"); }
    }

    private static void Validate(JsonObject value, string instance)
    {
        if (value.Number("Version") != 1 || value.Text("Instance") != instance ||
            value.Text("Group").Length > 60 || value.Text("Tags").Length > 240 ||
            (value.Text("Group") + value.Text("Tags")).Any(char.IsControl))
            throw new OperationException("本机资源设置的版本、归属、分组或标签无效。");
        if (value.ContainsKey("Mappings") && value["Mappings"] is not JsonObject)
            throw new OperationException("交付映射无效，请核对归档。");
        _ = new InstancePorts(value);
    }

    public static void Save(ArchiveStore store, string instance, JsonObject value, string original, string planHash)
    {
        using var held = store.LockInstanceGuard(instance);
        Validate(value, instance);
        var plan = TcpChains.Plan(store, instance);
        if (ArchiveStore.Fingerprint(plan) != planHash || ArchiveStore.Fingerprint(Read(store, instance)) != original)
            throw new OperationException("实例或资源设置已变化，请重新打开。");
        if (InstanceLifecycle.Read(store, instance, plan).NeedsRecovery)
            throw new OperationException("请先核对未完成事务。");
        store.WriteSecret(FileName(store.Paths, instance), value);
    }
}

public sealed class InstancePorts
{
    public readonly record struct SocketKey(string Network, string Address, int Port)
    {
        public bool Overlaps(SocketKey other)
        {
            if (Port != other.Port || Network != other.Network) return false;
            if (Address == other.Address || Address is "*" or "::" || other.Address is "*" or "::") return true;
            if (Address == "v6-only") return other.Address.Contains(':');
            if (other.Address == "v6-only") return Address.Contains(':');
            return (Address == "0.0.0.0" && !other.Address.Contains(':')) ||
                   (other.Address == "0.0.0.0" && !Address.Contains(':'));
        }
    }

    private readonly bool[] allowed = new bool[65536];
    private readonly bool custom;
    public InstancePorts(JsonObject settings)
    {
        var include = settings.Text("Allowed").Trim();
        custom = include != "";
        if (!custom) Array.Fill(allowed, true, 1, 65535);
        else Set(include, true);
        var exclude = settings.Text("Reserved").Trim();
        if (exclude != "") Set(exclude, false);
    }

    public bool Available(JsonObject plan, JsonObject state, SocketKey socket) =>
        socket.Port is >= 1 and <= 65535 && allowed[socket.Port] && !Occupied(plan, state, "").Any(socket.Overlaps);

    private void Set(string ranges, bool value)
    {
        static int Parse(string text) => int.TryParse(text.Trim(), System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out var n) && n is >= 1 and <= 65535
                ? n : throw new OperationException("端口范围仅接受 1–65535，例如 443,22000-22100。");
        var parts = ranges.Replace('，', ',').Split(',');
        if (parts.Length > 128) throw new OperationException("端口区间过多，最多 128 段。");
        foreach (var part in parts)
        {
            var pair = part.Split('-');
            var start = Parse(pair[0]); var end = Parse(pair[^1]);
            if (pair.Length > 2 || start > end) throw new OperationException("端口范围无效，请从小到大填写。");
            Array.Fill(allowed, value, start, end - start + 1);
        }
    }

    public static IEnumerable<SocketKey> Bindings(JsonObject item, string component)
    {
        if (component == "InboundModel")
        {
            foreach (var port in Hysteria2Ports.ListenerPorts(item))
            {
                var address = item.Text("Listener.Address");
                if (!InboundCatalog.UdpOnly(item)) yield return new("Tcp", address, port);
                if (InboundCatalog.UsesUdp(item)) yield return new("Udp", address, port);
            }
        }
        else
        {
            var address = item.Text("ListenFamily") switch { "IPv4" => "0.0.0.0", "IPv6" => "v6-only", _ => "*" };
            yield return new(component == "TcpForwarding" ? "Tcp" : "Udp", address, item.Number("ListenPort"));
        }
    }

    public static IEnumerable<JsonObject> Members(JsonObject? configuration, string component) =>
        (configuration?[component == "InboundModel" ? "Inbounds" : "Rules"] as JsonArray ?? []).OfType<JsonObject>();

    private static IEnumerable<SocketKey> Occupied(JsonObject plan, JsonObject state, string except, bool reserveManagementUdp = true)
    {
        foreach (var key in new[] { "Ports.SshPrimary", "Ports.SshRescue", "Server.BootstrapSshPort", "MayMonitorServer.Port" })
            yield return new("Tcp", "*", plan.Number(key));
        // Keep management numbers out of automatic allocations and hopping ranges.
        // A manually chosen standalone UDP listener does not bind the SSH TCP socket.
        if (reserveManagementUdp)
            foreach (var key in new[] { "Ports.SshPrimary", "Ports.SshRescue", "Server.BootstrapSshPort" })
                yield return new("Udp", "*", plan.Number(key));
        if (state.Flag("KomariController.Installed")) yield return new("Tcp", "*", plan.Number("KomariController.Port", 25774));
        if (state.Flag("Cloudflared.Installed")) yield return new("Tcp", "*", plan.Number("Cloudflared.MetricsPort", 20241));
        if (plan.Text("Reality.TargetMode") == "LocalOwnedTls") yield return new("Tcp", "*", plan.Number("Reality.LocalHttpsPort"));
        foreach (var (role, field) in new[] { ("RealityEntry", "XrayPrimary"), ("RealityEntry", "XrayBackup"),
            ("AnyTlsEntry", "AnyTlsPrimary"), ("ShadowsocksLanding", "LandingShadowsocks") })
            if (plan.Flag("ProtocolInventory." + role + ".Installed", DeploymentPlans.Uses(plan, role)))
            {
                yield return new("Tcp", "*", plan.Number("Ports." + field));
                if (role == "ShadowsocksLanding") yield return new("Udp", "*", plan.Number("Ports." + field));
            }
        foreach (var peer in WireGuardTunnels.Peers(plan)) yield return new("Udp", "*", peer.Number("ListenPort"));
        foreach (var component in new[] { "InboundModel", "TcpForwarding", "UdpForwarding" })
            if (component != except)
                foreach (var item in Members(plan[component] as JsonObject, component))
                    foreach (var key in Bindings(item, component)) yield return key;
    }

    public static void CheckConflicts(JsonObject plan, JsonObject state, string component, JsonObject candidate)
    {
        var used = Occupied(plan, state, component, reserveManagementUdp: component != "UdpForwarding").ToLookup(k => k.Port);
        foreach (var item in Members(candidate, component))
            foreach (var key in Bindings(item, component))
                if (used[key.Port].Any(key.Overlaps))
                    throw new OperationException($"{key.Network} 端口 {key.Port} 与管理、隧道或其他组件监听冲突。");
    }

    public void CheckPolicy(JsonObject plan, string component, JsonObject candidate)
    {
        var prior = Members(plan[component] as JsonObject, component).ToDictionary(i => i.Text("Id"));
        foreach (var item in Members(candidate, component))
        {
            var old = prior.GetValueOrDefault(item.Text("Id"));
            HashSet<SocketKey> unchanged = old == null || (!old.Flag("Enabled") && item.Flag("Enabled"))
                ? [] : Bindings(old, component).ToHashSet();
            foreach (var key in Bindings(item, component))
                if (!allowed[key.Port] && !unchanged.Contains(key))
                    throw new OperationException($"端口 {key.Port} 不在本实例可用范围或已保留。请更换端口或先调整资源设置。");
        }
    }

    public int Allocate(JsonObject plan, JsonObject state, string component, JsonObject draft, JsonObject item)
    {
        var used = Occupied(plan, state, component).ToLookup(k => k.Port);
        // Within one component the native registry reserves a port even for disabled entries.
        var taken = Members(draft, component).SelectMany(i => Bindings(i, component)).Select(k => k.Port).ToHashSet();
        var remote = (state.At("ResourceObservation.SocketBindings") as JsonArray ?? []).OfType<JsonObject>()
            .Select(j => new SocketKey(j.Text("Network"), j.Text("Address"), j.Number("Port"))).ToLookup(k => k.Port);
        var required = Bindings(item, component).ToArray();
        var first = custom ? 1 : 22000;
        for (var offset = 0; offset < 65535; offset++)
        {
            var p = (first + offset - 1) % 65535 + 1;
            if (!allowed[p] || taken.Contains(p) || !custom && p < 1024) continue;
            if (required.All(k => !used[p].Concat(remote[p]).Any((k with { Port = p }).Overlaps))) return p;
        }
        throw new OperationException("没有空闲的可用端口。请检查保留范围和最近监听记录。");
    }
}
