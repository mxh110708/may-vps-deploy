using System.Net;
using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public static class ResourceEndpoints
{
    public static IEnumerable<(string Family, string Address)> Addresses(JsonObject plan, JsonObject inbound)
    {
        var bind = IPAddress.Parse(inbound.Text("Listener.Address"));
        if (bind.Equals(IPAddress.Any) || bind.Equals(IPAddress.IPv6Any))
        {
            if (plan.Text("Server.IPv4") != "") yield return ("IPv4", plan.Text("Server.IPv4"));
            if (bind.Equals(IPAddress.IPv6Any) && plan.Text("Server.IPv6") != "") yield return ("IPv6", plan.Text("Server.IPv6"));
        }
        else yield return (bind.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "IPv4" : "IPv6", bind.ToString());
    }

    private static string Origin(JsonObject inbound, string address) => ArchiveStore.Fingerprint(new JsonObject
    {
        ["Address"] = address, ["Listener"] = inbound["Listener"]!.DeepClone(), ["Protocol"] = inbound.Text("Protocol")
    });

    public static void Map(JsonObject settings, JsonObject inbound, string family, string address, string external)
    {
        var key = InboundCatalog.Id(inbound.Text("Id")) + "-" + family;
        settings["Mappings"] ??= new JsonObject();
        var mappings = settings["Mappings"]!.AsObject();
        if (external.Trim() == "") { mappings.Remove(key); return; }
        if (inbound.Text("Options.HopPorts") != "") throw new OperationException("跳跃端口不支持单端点映射。");
        if (!IPEndPoint.TryParse(external.Trim(), out var endpoint) || endpoint.Port == 0 ||
            endpoint.Address.AddressFamily != IPAddress.Parse(address).AddressFamily ||
            IPAddress.IsLoopback(endpoint.Address) || endpoint.Address.IsIPv4MappedToIPv6 ||
            endpoint.Address.Equals(IPAddress.Any) || endpoint.Address.Equals(IPAddress.IPv6Any) ||
            endpoint.Address.IsIPv6Multicast || endpoint.Address.IsIPv6LinkLocal ||
            endpoint.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && endpoint.Address.GetAddressBytes()[0] >= 224)
            throw new OperationException("请填写同地址族的单播 IP 和端口，IPv6 用 [地址]:端口。");
        mappings[key] = new JsonObject { ["Origin"] = Origin(inbound, address), ["Endpoint"] = endpoint.ToString() };
    }

    public static IPEndPoint Resolve(JsonObject settings, JsonObject inbound, string family, string address)
    {
        var mapping = settings["Mappings"]?[inbound.Text("Id") + "-" + family];
        if (mapping == null) return new(IPAddress.Parse(address), inbound.Number("Listener.Port"));
        if (mapping.Text("Origin") != Origin(inbound, address) || inbound.Text("Options.HopPorts") != "" ||
            !IPEndPoint.TryParse(mapping.Text("Endpoint"), out var endpoint))
            throw new OperationException("原地址或监听已变化，请先重新核对或清除交付映射。");
        return endpoint;
    }

    public static string Describe(JsonObject plan, JsonObject inbound, JsonObject settings)
    {
        var lines = new List<string> { "监听 " + new IPEndPoint(IPAddress.Parse(inbound.Text("Listener.Address")), inbound.Number("Listener.Port")) };
        foreach (var (family, address) in Addresses(plan, inbound))
        {
            var direct = new IPEndPoint(IPAddress.Parse(address), inbound.Number("Listener.Port"));
            string delivered;
            try { delivered = Resolve(settings, inbound, family, address).ToString(); }
            catch (OperationException) { delivered = "映射已失效，请重新核对"; }
            lines.Add(family + " 对外连接 " + direct + " · 交付 " + delivered);
        }
        if (inbound.Text("Options.HopPorts") != "") lines.Add("UDP 跳跃 " + inbound.Text("Options.HopPorts"));
        return string.Join("\n", lines);
    }

    public static string DescribeForward(JsonObject plan, JsonObject rule)
    {
        var families = rule.Text("ListenFamily");
        var addresses = new List<string>();
        foreach (var family in new[] { "IPv4", "IPv6" })
            if ((families == family || families == "DualStack") && IPAddress.TryParse(plan.Text("Server." + family), out var address))
                addresses.Add(new IPEndPoint(address, rule.Number("ListenPort")).ToString());
        var targets = ForwardTargetGroups.Targets(rule).Select(t => IPAddress.TryParse(t.Address, out var target) &&
            t.Port is > 0 and <= 65535 ? new IPEndPoint(target, t.Port).ToString() : "目标未核实");
        return $"监听 {families}:{rule.Number("ListenPort")}\n对外连接 {string.Join("、", addresses)}\n转发目标 {string.Join("、", targets)}\n交付使用经核验的中转入口，不能直接改用目标。";
    }
}
