using System.Net;
using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

// A deliberately small projection. Do not include client keys, script payloads or raw records.
internal sealed record NetworkService(string Kind, string Name, bool Pending, string Detail,
    string[] Targets, string[] Sources, string[] References);

public static partial class NetworkExtras
{
    private static readonly (string Kind, string Name)[] Services =
    [
        ("nft", "nftables 高性能转发"), ("sni", "SNI 端口复用"),
        ("wire", "WireGuard 客户端"), ("shape", "整机与端口带宽管理")
    ];

    public static string Label(string kind) => Services.Single(s => s.Kind == kind).Name;

    internal static IEnumerable<NetworkService> Inventory(ArchiveStore store, string host, JsonObject plan, string? only = null)
    {
        // A missing directory means none of the four optional services is present.
        // Check the path once and propagate permission, link and malformed-directory errors.
        var directory = SafePath.Resolve(store.Paths.Instance(host), "extras");
        FileAttributes attributes;
        try { attributes = File.GetAttributes(directory); }
        catch (Exception error) when (error is DirectoryNotFoundException or FileNotFoundException) { yield break; }
        if ((attributes & FileAttributes.Directory) == 0 || (attributes & FileAttributes.ReparsePoint) != 0)
            throw new OperationException("网络扩展归档目录异常，请核对。");
        foreach (var (kind, name) in Services)
        {
            if (only != null && only != kind) continue;
            var record = Record(store, host, kind);
            try
            {
                var pending = record.Flag("Pending");
                if (!pending && record.Text("Live.Hash", "Absent") == "Absent") continue;
                var config = (record.At("Live.Config") ?? record.At("Request.Config")) as JsonObject
                    ?? throw new OperationException("网络扩展缺少配置，请核对归档。");
                var targets = new HashSet<string>();
                var sources = new HashSet<string>();
                var uses = new HashSet<string>();
                var rules = config["Rules"] as JsonArray ?? [];
                if (kind == "nft")
                {
                    if (rules.Count == 0) throw new OperationException("内核转发缺少规则，不能判断依赖。");
                    foreach (var rule in rules)
                    {
                        if (!IPAddress.TryParse(rule.Text("Target"), out var ip) ||
                            !IPNetwork.TryParse(rule.Text("Source"), out var net))
                            throw new OperationException("内核转发的目标或来源无法识别。");
                        targets.Add(ip.ToString());
                        if (net.PrefixLength > 0) sources.Add(net.ToString());
                    }
                }
                if (kind is "sni" or "shape")
                {
                    foreach (var section in new[] { "InboundModel", "TcpForwarding", "UdpForwarding" })
                    foreach (var item in InstancePorts.Members(plan[section] as JsonObject, section))
                    {
                        var used = kind == "sni"
                            ? section == "InboundModel" && item.Text("Protocol") == "AnyTLS" &&
                              (config["Routes"] as JsonArray ?? []).Any(r => r.Number("Target") == item.Number("Listener.Port"))
                            : InstancePorts.Bindings(item, section).Any(b => rules.Any(r =>
                                r.Number("Port") == b.Port && r.Text("Protocol") == b.Network.ToLowerInvariant()));
                        if (used) uses.Add(OperationsResources.Key(host, section == "InboundModel" ? "Inbound" : section[..^3], item.Text("Id")));
                    }
                }
                var detail = kind switch
                {
                    "nft" => $"固定 IPv4 转发 · {rules.Count} 条规则",
                    "shape" => $"发送上限 {config.Number("Total")} Mbps · {rules.Count} 条端口规则",
                    "wire" => $"UDP 端口 {config.Number("Port")}",
                    _ => $"TCP 端口 {config.Number("Port")}"
                };
                yield return new(kind, name, pending, detail, [.. targets], [.. sources], [.. uses]);
            }
            finally { record.Clear(); }
        }
    }

    internal static void GuardReferences(ArchiveStore store, string host, JsonObject plan)
    {
        var ip = plan.Text("Server.IPv4");
        if (ip == "") return;
        foreach (var (_, _, owner) in store.InstanceDirectories())
        {
            if (owner == host || !File.Exists(PathFor(store, owner, "nft"))) continue;
            var relay = Inventory(store, owner, new JsonObject(), "nft").SingleOrDefault();
            if (relay != null && (relay.Targets.Contains(ip) || relay.Sources.Contains(ip + "/32")))
                throw new OperationException($"{owner} 的 nftables 转发仍引用此机的目标或单一来源地址，请先核对并解除引用。");
        }
    }
}
