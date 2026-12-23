using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using May.VpsManager.Core;

namespace May.VpsManager.Infrastructure;

public sealed record SchemeReadIssue(string Archive, string Reason);
public sealed record SchemeBrowseResult(JsonObject[] Schemes, SchemeReadIssue[] Issues);

// Directory queries have no access to the workbench's write, publication or native tool services.
internal sealed class ClientSchemeCatalog(AppPaths paths, Func<string, JsonObject> readSecret)
{
    private IEnumerable<string> SchemeFiles()
    {
        var directory = paths.Resolve("private/client-schemes");
        if (!Directory.Exists(directory)) return [];
        SafePath.CheckTree(directory);
        return Directory.EnumerateFiles(directory, "*.dotnet.private.json");
    }

    // The overview counts archives, without decrypting or validating their contents.
    public int CountArchives() => SchemeFiles().Count();

    // Only read-only screens may use a partial result. Never feed it to dependency checks.
    public SchemeBrowseResult Browse()
    {
        List<JsonObject> readable = [];
        List<SchemeReadIssue> issues = [];
        foreach (var file in SchemeFiles().Order(StringComparer.Ordinal))
        {
            try { readable.Add(ReadArchive(file)); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                JsonException or InvalidOperationException or OperationException or FormatException or CryptographicException)
            {
                var reason = error switch
                {
                    OperationException safe => safe.Message,
                    IOException or UnauthorizedAccessException => "文件被占用或无读取权限。",
                    CryptographicException => "当前账户无法解密，请核对归档来源。",
                    _ => "归档格式损坏，请检查备份。"
                };
                issues.Add(new(Path.GetFileName(file), reason));
            }
        }
        return new(readable.ToArray(), issues.ToArray());
    }

    public IEnumerable<JsonObject> List() => SchemeFiles().Select(ReadArchive).ToArray();

    public JsonObject LoadScheme(string id) => ReadArchive(ServerOutboundRouting.SchemeFile(paths, id));

    private JsonObject ReadArchive(string file)
    {
        if (new FileInfo(file).Length > 16 * 1024 * 1024) throw new OperationException("方案归档超出读取范围。");
        var scheme = readSecret(file);
        // Browsing must never commit a migration. Save persists the normalized layout.
        ClientSchemes.CheckArchive(scheme, file, normalizeInMemory: true);
        return scheme;
    }
}
