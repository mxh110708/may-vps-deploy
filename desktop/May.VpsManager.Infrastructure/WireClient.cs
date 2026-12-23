using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using May.VpsManager.Core;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace May.VpsManager.Infrastructure;

public static class WireClient
{
    public static JsonObject Generate()
    {
        var key = new X25519PrivateKeyParameters(new SecureRandom());
        return new JsonObject { ["Private"] = Convert.ToBase64String(key.GetEncoded()),
            ["Public"] = Convert.ToBase64String(key.GeneratePublicKey().GetEncoded()) };
    }

    public static void Save(ArchiveStore store, string host, string path, string expected)
    {
        using var guard = store.LockInstanceGuard(host);
        var book = NetworkExtras.Record(store, host, "wire");
        var server = book.Text("Live.Server");
        var plan = TcpChains.Plan(store, host);
        if (book.Flag("Pending") || !book.Flag("Live.Active") || book.Text("Live.Hash") != expected ||
            book.Text("Live.Config.PublicKey") != book.Text("Client.Public") || book.Text("Client.Private") == "" ||
            Convert.FromBase64String(server).Length != 32 || !path.EndsWith(".conf", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(@"\\") || Path.GetFileName(path).Contains(':')) throw new OperationException("请核对受管客户端身份和本地 .conf 新文件。");
        var bytes = IPAddress.Parse(book.Text("Live.Config.Network").Split('/')[0]).GetAddressBytes();
        bytes[3]++;
        var address = new IPAddress(bytes).ToString();
        bytes[3]++;
        var client = new IPAddress(bytes);
        var endpoint = new IPEndPoint(IPAddress.Parse(plan.Text("Server.IPv4")), book.Number("Live.Config.Port"));
        var text = $"[Interface]\nPrivateKey = {book.Text("Client.Private")}\nAddress = {client}/32\n\n" +
            $"[Peer]\nPublicKey = {server}\nEndpoint = {endpoint}\nAllowedIPs = {address}/32\nPersistentKeepalive = 25\n";
        ClientSchemes.ValidatePublishPath(store.Paths, path);
        var temp = path + "." + InboundCatalog.NewId();
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                output.Write(Encoding.ASCII.GetBytes(text));
                output.Flush(true);
            }
            File.Move(temp, path, false);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
