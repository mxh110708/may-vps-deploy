using System.Text.Json.Nodes;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;
using Microsoft.UI.Xaml.Controls;

namespace May.VpsManager.Desktop;

public sealed partial class MainWindow
{
    private static string RelaySummary(JsonNode? config)
    {
        var address = config.Text("Address");
        return string.Join("\n", (config?["Rules"] as JsonArray ?? []).Select(rule =>
            $"{rule.Text("Protocol").ToUpperInvariant()}  {address}:{rule.Number("Port")} → {rule.Text("Target")}:{rule.Number("Destination")}  ·  来源 {rule.Text("Source")}"));
    }

    private async Task ExtraSheet(string kind, string? instance = null)
    {
        var host = instance ?? resourceFilter.Text("Instance");
        if (host == "") throw new OperationException("请先在运维资源中选择一台已管理的实例。");
        var current = NetworkExtras.Record(store, host, kind);
        var version = NetworkExtras.Stamp(store, host, kind);
        var hash = current.Text("Live.Hash", "Absent");
        var exists = hash != "Absent";
        var pending = current.Flag("Pending");
        var label = NetworkExtras.Label(kind);
        var actions = new List<(string, string)> { ("inspect", "读取并核对实况") };
        if (!pending) actions.Add(exists ? ("remove", "移除该扩展") : ("apply", "配置该扩展"));
        if (kind == "wire" && !pending && current.Flag("Live.Active")) actions.Add(("save", "导出客户端 .conf"));
        var data = new JsonObject { ["Port"] = kind == "wire" ? 51821 : 443, ["Network"] = "10.77.23.0/30", ["Total"] = 100, ["Ingress"] = 0 };
        var message = kind switch
        {
            "nft" => "仅用于已启用 IPv4 转发的托管防火墙。目标看到转发机地址。请限定来源网段，0.0.0.0/0 会对所有来源开放。新连接按规则转发，现有会话可能保留连接跟踪。更换规则前请移除旧规则。",
            "sni" => "需要 HAProxy。仅转发到已启用的自用 AnyTLS，要求精确 SNI 和本机可达端口。ECH、未知域名和受管个人监听不参与。不关闭原监听。启用和移除会改变 IPv4 交付端口，完成后须复查入站、更新来源并重新交付。",
            "wire" => "需要 wireguard-tools。每台一份独立客户端身份，专用 /30，只有到本机隧道地址的路由。不会接管客户端默认路由。移除会使原密钥失效。",
            _ => "需要 tc。发送方向按队列整形，接收方向超限会丢包，包含管理流量。可为独立入站、转发源端口或单人专用授权设置上限。重启后需重新审阅。"
        };
        var previous = kind == "nft" ? RelaySummary(current.At("Live.Config")) : current["Live"]?.ToJsonString();
        var panel = Column(Text(host), Text(message, 13, true),
            Text(pending ? "上次操作待核对" : exists ? "上次记录 · " + previous : "未记录已安装版本", 13, true),
            Choice("操作", data, "Action", actions));
        current.Clear();
        if (!exists && !pending)
        {
            if (kind == "shape")
            {
                panel.Children.Add(Field("出口网卡名称", data, "Device"));
                panel.Children.Add(Fields(Field("发送上限 Mbps", data, "Total", numeric: true), Field("接收上限 Mbps，0 不限", data, "Ingress", numeric: true)));
            }
            else if (kind != "nft") panel.Children.Add(Field("监听端口", data, "Port", numeric: true));
            if (kind == "wire") panel.Children.Add(Field("新建私人网段 /30", data, "Network"));
            else
            {
                var lines = Field(kind == "nft" ? "协议 本机端口 目标IPv4 目标端口 来源CIDR，每行一条，如 tcp 14443 192.0.2.2 8443 198.51.100.1/32" :
                    kind == "sni" ? "每行一个域名和目标端口，如 a.example.org 8443" :
                    "每行如 tcp 8443 30、udp 9443 20 或 user 授权ID 50。留空仅限制整机。", data, "Rows");
                lines.AcceptsReturn = true;
                lines.MinHeight = 98;
                panel.Children.Add(lines);
            }
        }
        if (!await AccessDialog(label, panel, "继续")) return;
        var action = data.Text("Action");
        if (action == "save")
        {
            if (!await AccessDialog("导出私密文件", Text("仅交给自己的设备。文件包含客户端私钥，不要经公共渠道分享。"), "选择新文件")) return;
            var file = await PickFile(true, ".conf");
            if (file != null) WireClient.Save(store, host, file, hash);
            return;
        }
        var keys = action == "apply" && kind == "wire" ? WireClient.Generate() : null;
        try
        {
            var prepared = action == "apply" ? NetworkExtras.Prepare(store, host, kind, data, keys.Text("Public")) : null;
            var fingerprint = prepared == null ? null : ArchiveStore.Fingerprint(prepared);
            var summary = kind == "nft" ? (prepared == null ? previous : RelaySummary(prepared)) : prepared?.ToJsonString() ?? hash;
            if (action != "inspect" && !await AccessDialog("审阅" + label, Text(host + "\n" + message + "\n" + summary +
                "\n不会开放云防火墙端口或安装系统软件包。"), action == "remove" ? "确认移除" : "应用到所选实例")) return;
            JsonObject? result = null;
            await RunBackground(label, async token =>
                result = await Task.Run(() => engine.NetworkExtra(host, kind, action, version, fingerprint, data, keys, token)));
            if (result != null && !closing)
                await AccessDialog(label, Text(result.Text("Hash") == "Absent" ?
                    (kind == "nft" ? "未配置转发。IPv4 转发开关" + (result.Flag("IPv4Forwarding") ? "已开启。" : "未开启，请先核对服务器网络设置。") : "服务器上没有此项扩展。") :
                    (kind == "nft" ? (result.Flag("Active") ? "规则已加载，目标连通性须另行测试。" : "规则已保存，请检查 IPv4 转发和本机地址。") +
                        "\n" + RelaySummary(result["Config"]) : (result.Flag("Active") ? "运行中" : "未运行") + "\n" + result.ToJsonString())), "完成");
        }
        finally { keys?.Clear(); }
    }
}
