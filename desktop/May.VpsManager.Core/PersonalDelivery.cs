using System.Text;
using System.Text.Json.Nodes;

namespace May.VpsManager.Core;

public sealed record DeliveryReceipt(string Owner, string[] Grants, int[] Revisions, string[] Nodes, string Format,
    string Digest, DateTimeOffset At, string Status);
public sealed record DeliveryReview(long Version, DeliveryReceipt Receipt, string Target, string Sources);

public sealed partial class LocalAccess
{
    private (DeliveryReview Review, byte[] Data, byte[] Validation, bool Clash) PrepareDelivery(
        string owner, string[] selected, string format, string file)
    {
        var b = Read();
        _ = b.Person(owner);
        if (b.Busy || selected.Length == 0 || selected.Distinct().Count() != selected.Length ||
            format is not ("SingBox" or "Clash" or "Shadowrocket" or "Links" or "SingFragment" or "ClashFragment"))
            throw new OperationException("请从同一使用者的已核验授权中明确选择线路，先处理未确认变更。");
        ClientSchemes.ValidatePublishPath(store.Paths, file);
        var target = Path.GetFullPath(file);
        var clash = format is "Clash" or "ClashFragment";
        var suffix = format is "Links" or "Shadowrocket" ? ".txt" : clash ? ".yaml" : ".json";
        if (!(target.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) || clash && target.EndsWith(".yml", StringComparison.OrdinalIgnoreCase)) || File.Exists(target) ||
            !Directory.Exists(Path.GetDirectoryName(target)) || Path.GetFileName(target).Contains(':') || target.StartsWith(@"\\"))
            throw new OperationException("请选择现有本地目录下未占用的 " + suffix + " 文件。");
        var grants = selected.Select(b.Find).ToArray();
        var nodes = new List<JsonObject>();
        var proofs = new JsonArray();
        var now = DateTimeOffset.UtcNow;
        foreach (var g in grants)
        {
            if (g.Carry != null || g.Frozen || g.Owner != owner || g.State != "Active" || g.Verified == null || g.Until <= now ||
                g.Policy?.Enforce == true && (g.Meter == null || g.Meter.Reason != "open" || now - g.Meter.At > TimeSpan.FromMinutes(10)))
                throw new OperationException("包含非本人、未核验、暂停、过期、已限制或撤销的授权。强制策略须有十分钟内的可用实况。");
            var plan = TcpChains.Plan(store, g.Instance);
            var item = Listener(plan["InboundModel"]!.AsObject(), g.Inbound);
            var state = State(g.Instance);
            if (state.Text("Inbounds.LastCheck") != "Passed" || !DateTimeOffset.TryParse(state.Text("Inbounds.ValidationById." + g.Inbound + ".At"), out var verified) ||
                verified > now.AddMinutes(2) || now - verified > TimeSpan.FromHours(24))
                throw new OperationException("真实连接验收缺失或已超过一天，请先复查独立入站。");
            var node = InboundSources.Create(store, g.Instance, g.Inbound, g.User, g.Family);
            var native = node["sing_box"]!.AsObject();
            var value = native.Text(g.Protocol == "Reality" ? "uuid" : "password");
            if (g.Endpoint != Endpoint(node) || g.Protocol != item.Text("Protocol") || g.Port != item.Number("Listener.Port") ||
                g.Identity != ArchiveStore.Fingerprint(new JsonObject { ["Value"] = value }) ||
                node.Text("kind") != "entry" || native.ContainsKey("detour") || node["clash"]!.AsObject().ContainsKey("dialer-proxy") ||
                g.Exclusive && !item.Strings("UserIds").SequenceEqual([g.User]))
                throw new OperationException("此路径不符合独立直达授权，禁止将仅中转线路降级成交付直达凭据。");
            proofs.Add(node["InboundOrigin"]!.DeepClone());
            var label = "Line-" + (nodes.Count + 1) + "-" + g.Protocol + "-" + g.Family;
            node["name"] = label;
            node["clash"]!["name"] = label;
            native["tag"] = label;
            nodes.Add(node);
        }
        var array = new JsonArray(nodes.Select(n => n[clash ? "clash" : "sing_box"]!.DeepClone()).ToArray());
        var doc = new JsonObject { [clash ? "proxies" : "outbounds"] = array };
        var fragment = ArchiveStore.JsonBytes(doc);
        var names = new JsonArray(nodes.Select(n => (JsonNode?)JsonValue.Create(n.Text("name"))).ToArray());
        if (clash)
        {
            doc["proxy-groups"] = new JsonArray(new JsonObject { ["name"] = "Lines", ["type"] = "select", ["proxies"] = names });
            doc["rules"] = new JsonArray("MATCH,Lines");
            doc["mixed-port"] = 10808;
            doc["allow-lan"] = false;
        }
        else
        {
            array.Insert(0, new JsonObject { ["type"] = "selector", ["tag"] = "Lines", ["outbounds"] = names, ["default"] = names[0]!.ToString() });
            doc["route"] = new JsonObject { ["final"] = "Lines" };
            doc["inbounds"] = new JsonArray(new JsonObject { ["type"] = "mixed", ["listen"] = "127.0.0.1", ["listen_port"] = 10808 });
        }
        var validation = ArchiveStore.JsonBytes(doc);
        var bytes = format switch
        {
            "Shadowrocket" => Encoding.UTF8.GetBytes(string.Join("\n", nodes.Select(ClientShareLinks.Shadowrocket)) + "\n"),
            "Links" => Encoding.UTF8.GetBytes(string.Join("\n", nodes.Select(ClientShareLinks.Encode)) + "\n"),
            "ClashFragment" or "SingFragment" => fragment,
            _ => validation
        };
        var receipt = new DeliveryReceipt(owner, selected.ToArray(), grants.Select(g => g.Revision).ToArray(),
            nodes.Select(n => n.Text("Id")).ToArray(), format, ArchiveStore.Digest(bytes), now, "待核对");
        return (new(b.Version, receipt, target, ArchiveStore.Fingerprint(proofs)), bytes, validation, clash);
    }

    public DeliveryReview PreviewDelivery(string owner, string[] selected, string format, string file) =>
        PrepareDelivery(owner, selected, format, file).Review;

    public async Task Deliver(DeliveryReview review, Func<byte[], bool, CancellationToken, Task> check, CancellationToken token)
    {
        var r = review.Receipt;
        var prepared = PrepareDelivery(r.Owner, r.Grants, r.Format, review.Target);
        await check(prepared.Validation, prepared.Clash, token);
        using var guard = Enter();
        var b = Current(review.Version);
        var fresh = PrepareDelivery(r.Owner, r.Grants, r.Format, review.Target);
        if (Hash(fresh.Review with { Receipt = fresh.Review.Receipt with { At = r.At } }) != Hash(review) ||
            !fresh.Validation.SequenceEqual(prepared.Validation)) throw new OperationException("授权或来源已变，请重新审阅。");
        token.ThrowIfCancellationRequested();
        var tmp = Path.Combine(Path.GetDirectoryName(review.Target)!, ".may-" + InboundCatalog.NewId());
        using (var output = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            try { output.Write(fresh.Data); output.Flush(true); }
            catch { output.Dispose(); File.Delete(tmp); throw; }
        }
        try
        {
            token.ThrowIfCancellationRequested();
            b.Deliveries.Add(r);
            Save(b);
            SafePath.CheckLinks(review.Target);
            if (ClientSchemes.SourceFingerprint(tmp) != r.Digest) throw new OperationException("临时文件已被改动。");
            File.Move(tmp, review.Target, false);
            b.Deliveries[^1] = r with { Status = "已保存，接收未知", At = DateTimeOffset.UtcNow };
            Save(b);
        }
        finally { if (File.Exists(tmp) && ClientSchemes.SourceFingerprint(tmp) == r.Digest) File.Delete(tmp); }
    }
}
