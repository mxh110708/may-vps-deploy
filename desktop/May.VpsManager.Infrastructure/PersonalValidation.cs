using May.VpsManager.Core;

namespace May.VpsManager.Infrastructure;

public sealed partial class ClientWorkbench
{
    public async Task CheckPersonal(byte[] document, bool clash, CancellationToken token)
    {
        var name = clash ? "mihomo" : "sing-box";
        var core = assets.ResolveCore(name);
        await ProtocolValidation.VerifyVersion(assets, tools, name, core, token);
        var dir = store.Paths.Resolve("private/access/check-" + InboundCatalog.NewId());
        Directory.CreateDirectory(dir);
        try
        {
            var file = SafePath.Resolve(dir, clash ? "client.yaml" : "client.json");
            await File.WriteAllBytesAsync(file, document, token);
            var result = await tools.RunAsync(core, clash ? ["-t", "-d", dir, "-f", file] : ["check", "-c", file],
                null, TimeSpan.FromSeconds(40), token);
            if (result.ExitCode != 0) throw new OperationException("个人配置未通过固定客户端核心校验。");
        }
        finally { SafePath.CheckTree(dir); Directory.Delete(dir, true); }
    }
}
