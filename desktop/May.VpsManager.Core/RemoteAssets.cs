using System.Text;
using System.Text.RegularExpressions;
using May.VpsManager.Core;

namespace May.VpsManager.Core;

public sealed class RemoteAssets(AppPaths paths)
{
    // One release can change a shell module, its embedded Python helper or a
    // rollback dependency. Review the installed program set as a single unit.
    // Never cache by file size/timestamp or traverse the private archive here.
    internal static string ProgramFingerprint(AppPaths paths)
    {
        var manifest = new System.Text.Json.Nodes.JsonObject();
        foreach (var (folder, pattern) in new[] { ("assets/remote", "*.sh"), ("scripts", "*.py") })
        {
            var directory = paths.Resolve(folder);
            if (!Directory.Exists(directory)) continue;
            foreach (var file in Directory.EnumerateFiles(directory, pattern).Order(StringComparer.Ordinal))
            {
                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                    throw new OperationException("执行模块不能使用文件链接，请核对安装目录。");
                using var stream = File.OpenRead(file);
                manifest[folder + "/" + Path.GetFileName(file)] =
                    Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(stream));
            }
        }
        manifest["config/versions.json"] = ClientSchemes.SourceFingerprint(paths.Resolve("config/versions.json"));
        return ArchiveStore.Fingerprint(manifest);
    }

    public string Read(string name)
    {
        if (!Regex.IsMatch(name, @"^[a-z0-9-]+\.sh$")) throw new OperationException("远端模块名称无效。");
        return File.ReadAllText(paths.Resolve("assets/remote/" + name)).Replace("\r\n", "\n").Replace('\r', '\n');
    }
    // Old pending transactions belong to another application. Never reuse or clear them.
    private const string PreviousOwnerGuard = "if [ -e /var/lib/may-vps-deploy/transaction.owner ] || [ -L /var/lib/may-vps-deploy/transaction.owner ]; then echo 'Resolve previous deployment transaction first' >&2; exit 1; fi\n";
    public string Payload(string asset, IReadOnlyDictionary<string, string> parameters)
    {
        if (asset == "instance-address.sh") return AddressPayload(parameters);
        var text = new StringBuilder("# May asset: " + asset + "\nset -euo pipefail\n" + PreviousOwnerGuard);
        foreach (var (name, value) in parameters.OrderBy(p => p.Key))
        {
            if (!Regex.IsMatch(name, "^[A-Z][A-Z0-9_]*$")) throw new OperationException("远端参数名称无效。");
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(value));
            if (name == "PROXY_HEALTH")
            {
                text.Append("umask 077\nVPS_PARAM_PROXY_HEALTH_FILE=$(mktemp /tmp/may-forward-health.XXXXXXXXXX)\nexport VPS_PARAM_PROXY_HEALTH_FILE\ntrap 'rm -f -- \"$VPS_PARAM_PROXY_HEALTH_FILE\"' EXIT\nbase64 -d > \"$VPS_PARAM_PROXY_HEALTH_FILE\" <<'MAY_FORWARD_HEALTH_B64'\n").Append(encoded).Append("\nMAY_FORWARD_HEALTH_B64\n"); continue;
            }
            if (name == "PROBES_JSON")
            {
                text.Append("VPS_PARAM_PROBES_JSON_FILE=$(mktemp /tmp/may-server-probes.XXXXXXXXXX)\nchmod 0600 \"$VPS_PARAM_PROBES_JSON_FILE\"\nexport VPS_PARAM_PROBES_JSON_FILE\ntrap 'rm -f -- \"$VPS_PARAM_PROBES_JSON_FILE\"' EXIT\nbase64 -d > \"$VPS_PARAM_PROBES_JSON_FILE\" <<'MAY_SERVER_PROBES_B64'\n").Append(encoded).Append("\nMAY_SERVER_PROBES_B64\n");
                continue;
            }
            if (name == "INBOUND_DOCUMENT")
            {
                text.Append("VPS_PARAM_INBOUND_DOCUMENT_FILE=$(mktemp /tmp/may-inbound-document.XXXXXXXXXX)\nchmod 0600 \"$VPS_PARAM_INBOUND_DOCUMENT_FILE\"\nexport VPS_PARAM_INBOUND_DOCUMENT_FILE\ntrap 'rm -f -- \"$VPS_PARAM_INBOUND_DOCUMENT_FILE\"' EXIT\nbase64 -d > \"$VPS_PARAM_INBOUND_DOCUMENT_FILE\" <<'MAY_INBOUND_DOCUMENT_B64'\n").Append(encoded).Append("\nMAY_INBOUND_DOCUMENT_B64\n");
                continue;
            }
            text.Append("export VPS_PARAM_").Append(name).Append("=\"$(printf '%s' '").Append(encoded).Append("' | base64 -d)\"\n");
        }
        void Program(string variable, params string[] sources)
        {
            var program = string.Join("\n", sources.Select(source => File.ReadAllText(paths.Resolve(source)).Replace("\r\n", "\n")));
            // Pin the UDP worker inside the recovery program as well as the
            // managed file; old snapshots must not depend on the current app.
            if (variable is "VPS_TCP_FORWARD_PROGRAM" or "VPS_UDP_FORWARD_PROGRAM")
                foreach (var (name, source) in new[] { ("TCP_PROXY_WORKER_SOURCE", "tcp-proxy-worker.py"), ("UDP_WORKER_SOURCE", "udp-forward-worker.py"), ("FORWARD_GROUP_SOURCE", "forward-target-groups.py"), ("FORWARD_GROUP_WORKER_SOURCE", "forward-group-worker.py"), ("PROXY_HEALTH_SOURCE", "forward-proxy-health.py") })
                    program = name + " = " + System.Text.Json.JsonSerializer.Serialize(File.ReadAllText(paths.Resolve("scripts/" + source)).Replace("\r\n", "\n")) + "\n" + program;
            if (variable == "VPS_WIREGUARD_PROGRAM")
            {
                var slot = parameters.TryGetValue("WIREGUARD_SLOT", out var selectedSlot) ? selectedSlot : "0";
                if (slot is not ("0" or "1")) throw new OperationException("隧道槽位无效。");
                var runtime = "WG_SLOT = " + slot + "\n" + File.ReadAllText(paths.Resolve("scripts/wireguard-runtime.py")).Replace("\r\n", "\n");
                program = "WIREGUARD_RUNTIME_SOURCE = " + System.Text.Json.JsonSerializer.Serialize(runtime) + "\nexec(WIREGUARD_RUNTIME_SOURCE.split(\"\\nif __name__ ==\", 1)[0])\n" + program;
            }
            if (variable == "VPS_INBOUND_POLICY_PROGRAM")
            {
                var host = File.ReadAllText(paths.Resolve("scripts/server-xhttp.py")).Replace("\r\n", "\n") + "\n" + File.ReadAllText(paths.Resolve("scripts/inbound-host.py")).Replace("\r\n", "\n");
                program = "INBOUND_HOST_SOURCE = " + System.Text.Json.JsonSerializer.Serialize(host) + "\nexec(INBOUND_HOST_SOURCE.split(\"\\nif __name__==\", 1)[0])\n" + program;
            }
            var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(program));
            text.Append("export ").Append(variable).Append("=\"$(printf '%s' '").Append(encoded).Append("' | base64 -d)\"\n");
        }
        if (asset.StartsWith("wireguard-", StringComparison.Ordinal) && asset != "wireguard-pair-rollback.sh" || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("COMPONENTS", out var wgScopes) && wgScopes.Split(',').Contains("WireGuardTunnel")) Program("VPS_WIREGUARD_PROGRAM", "scripts/forwarding-host.py", "scripts/wireguard-host.py");
        if (asset == "network-audit.sh" || asset.StartsWith("kernel-", StringComparison.Ordinal)) Program("VPS_BBR_PROGRAM", "scripts/bbr-runtime.py");
        if (asset.StartsWith("kernel-", StringComparison.Ordinal))
        {
            Program("VPS_KERNEL_PROGRAM", "scripts/kernel-runtime.py", "scripts/kernel-engine.py");
        }
        if (asset == "component-release-latest.sh") Program("VPS_COMPONENT_RELEASE_PROGRAM", "scripts/component-releases.py");
        if (asset.StartsWith("managed-certificate-", StringComparison.Ordinal) || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("COMPONENTS", out var certificateScopes) && certificateScopes.Split(',').Contains("Certificates")) Program("VPS_CERTIFICATE_PROGRAM", "scripts/managed-certificates.py");
        if (asset == "resource-certificates-read.sh") Program("VPS_RESOURCE_CERTIFICATES_PROGRAM", "scripts/resource-certificates.py");
        if (asset == "inbound-policy-probe.sh") Program("VPS_INBOUND_POLICY_PROGRAM", "scripts/application-udp-probe.py", "scripts/inbound-policy-probe.py");
        if (asset == "server-hop-probe.sh") Program("VPS_APPLICATION_UDP_PROGRAM", "scripts/server-xhttp.py", "scripts/application-udp-probe.py");
        if (asset == "may-monitor-lifecycle.sh") Program("VPS_MAY_MONITOR_PROGRAM", "scripts/may-monitor-lifecycle.py");
        if (asset == "network-extras.sh")
        {
            if (parameters.ContainsKey("NFT_RELAY")) text.Append(Read("firewall-tools.sh")).Append('\n');
            else Program("VPS_NETWORK_EXTRAS", "scripts/network-extras.py");
        }
        if (asset == "access-budget.sh") Program("VPS_BUDGET_PROGRAM", "scripts/access-budget.py");
        if (asset is "inbound-read.sh" or "inbound-apply.sh" || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("COMPONENTS", out var inboundScopes) && inboundScopes.Split(',').Contains("Inbounds")) Program("VPS_INBOUND_PROGRAM", "scripts/server-xhttp.py", "scripts/inbound-host.py");
        if (asset is "tcp-forward-read.sh" or "tcp-forward-apply.sh" || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("COMPONENTS", out var scopes) && scopes.Split(',').Contains("TcpForwarding")) Program("VPS_TCP_FORWARD_PROGRAM", "scripts/forwarding-host.py", "scripts/tcp-forwarding.py");
        if (asset is "udp-forward-read.sh" or "udp-forward-apply.sh" || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("COMPONENTS", out var udpScopes) && udpScopes.Split(',').Contains("UdpForwarding")) Program("VPS_UDP_FORWARD_PROGRAM", "scripts/forwarding-host.py", "scripts/udp-forwarding.py");
        if (asset is "network-preflight.sh" or "network-apply.sh" || asset == "protocol-migration-arm-rollback.sh" && parameters.TryGetValue("NETWORK_SNAPSHOT", out var network) && network == "true") text.Append(Read("network-tools.sh")).Append('\n');
        if (asset is "nftables-apply.sh" or "component-firewall-add.sh" or "firewall-preflight.sh" or "protocol-migration-arm-rollback.sh") text.Append(Read("firewall-tools.sh")).Append('\n');
        if (parameters.ContainsKey("EXPECTED_TRANSACTION")) text.Append(Read("maintenance-mutation-guard.sh")).Append("\nvps_begin_mutation || exit 1\n");
        if (parameters.TryGetValue("INSTALL_COMPONENT", out var component))
        {
            text.Append("export VPS_PARAM_COMPONENT='").Append(component is "RealityEntry" or "AnyTlsEntry" or "ShadowsocksLanding" or "KomariAgent" or "KomariController" or "Tunnel" ? component : throw new OperationException("安装组件名称无效。")).Append("'\nexport VPS_PARAM_REQUIRE_ABSENT=true\n").Append(Read("component-install-preflight.sh")).Append('\n');
            if (parameters.ContainsKey("EXPECTED_TRANSACTION")) text.Append("vps_transaction_check || exit 1\n");
        }
        return text.Append(Read(asset)).Append('\n').ToString();
    }
    public string AddressProgram()
    {
        var sources = new Dictionary<string, string>();
        foreach (var name in new[] { "forwarding-host", "tcp-forwarding", "udp-forwarding", "tcp-proxy-worker", "udp-forward-worker", "forward-target-groups", "forward-group-worker", "forward-proxy-health", "wireguard-runtime", "wireguard-host", "server-xhttp", "inbound-host" }) sources[name] = File.ReadAllText(paths.Resolve("scripts/" + name + ".py")).Replace("\r\n", "\n");
        var firewall = Read("firewall-tools.sh"); var start = firewall.IndexOf("def table(", StringComparison.Ordinal); var end = firewall.IndexOf("def identity(", start, StringComparison.Ordinal);
        sources["firewall-canonical"] = "import re, ipaddress, subprocess\n" + firewall[start..end];
        var transport = File.ReadAllText(paths.Resolve("scripts/instance-address-launcher.py")).Replace("\r\n", "\n") + Read("instance-address.sh");
        return "# Address transport: " + ArchiveStore.Digest(Encoding.UTF8.GetBytes(transport)) + "\nADDRESS_SOURCES = " + System.Text.Json.JsonSerializer.Serialize(sources) + "\n" + File.ReadAllText(paths.Resolve("scripts/instance-address.py")).Replace("\r\n", "\n");
    }
    private string AddressPayload(IReadOnlyDictionary<string, string> parameters)
    {
        if (parameters.Count != 2 || !parameters.ContainsKey("ADDRESS_DOCUMENT") || !new[] { "Inspect", "Prepare", "Bridge", "Apply", "Finalize", "Status", "Rollback", "Commit" }.Contains(parameters.GetValueOrDefault("ADDRESS_ACTION"))) throw new OperationException("换址远端参数无效。");
        var program = AddressProgram();
        // Large pinned programs and private documents travel through mode-0600
        // files, avoiding environment/argv size limits and process listings.
        var script = new StringBuilder("# May asset: instance-address.sh\nset -euo pipefail\n" + PreviousOwnerGuard + "umask 077\nVPS_ADDRESS_PROGRAM_FILE=$(mktemp /tmp/may-address-program.XXXXXXXX)\nVPS_PARAM_ADDRESS_DOCUMENT_FILE=$(mktemp /tmp/may-address-document.XXXXXXXX)\nexport VPS_PARAM_ADDRESS_DOCUMENT_FILE\ntrap 'rm -f -- \"$VPS_ADDRESS_PROGRAM_FILE\" \"$VPS_PARAM_ADDRESS_DOCUMENT_FILE\"' EXIT\n");
        script.Append("base64 -d > \"$VPS_ADDRESS_PROGRAM_FILE\" <<'MAY_ADDRESS_PROGRAM_B64'\n").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(program))).Append("\nMAY_ADDRESS_PROGRAM_B64\n");
        script.Append("base64 -d > \"$VPS_PARAM_ADDRESS_DOCUMENT_FILE\" <<'MAY_ADDRESS_DOCUMENT_B64'\n").Append(Convert.ToBase64String(Encoding.UTF8.GetBytes(parameters["ADDRESS_DOCUMENT"]))).Append("\nMAY_ADDRESS_DOCUMENT_B64\n");
        script.Append("export VPS_PARAM_ADDRESS_ACTION='").Append(parameters["ADDRESS_ACTION"]).Append("'\nexport VPS_ADDRESS_PROGRAM_FILE\n").Append(Read("instance-address.sh").Replace("raise RuntimeError('Address launcher must be rendered by the reviewed application.')", File.ReadAllText(paths.Resolve("scripts/instance-address-launcher.py")).Replace("\r\n", "\n"), StringComparison.Ordinal)); return script.ToString();
    }
    public static string Marker(string text, string name, bool required = true)
    {
        if (!Regex.IsMatch(name, "^[A-Z][A-Z0-9_]*$")) throw new OperationException("远端标记名称无效。");
        var match = Regex.Match(text.Replace("\r\n", "\n"), "(?m)^VPSMANAGER_" + name + "_B64=([A-Za-z0-9+/=]*)$");
        if (!match.Success) { if (required) throw new OperationException("远端步骤缺少结果标记：" + name); return ""; }
        return Encoding.UTF8.GetString(Convert.FromBase64String(match.Groups[1].Value));
    }
    public static void RequireMarker(CommandResult result, string marker)
    {
        result.RequireSuccess("远端步骤执行失败；请核对任务阶段与恢复记录。");
        if (!result.Output.Split('\n').Any(l => l.TrimEnd('\r') == "VPSMANAGER_" + marker)) throw new OperationException("远端步骤未确认完成：" + marker);
    }
}
