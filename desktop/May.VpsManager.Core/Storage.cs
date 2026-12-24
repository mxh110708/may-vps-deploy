using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace May.VpsManager.Core;

public static class InstanceFiles
{
    public const string DirectoryName = "May-VPS-Manager";
    public const string Plan = "instance-plan.json";
    public const string State = "instance-state.json";
    public const string Secrets = "secrets.dotnet.private.json";

    public static string Relative(string provider, string instance) => provider + "/" + instance + "/" + DirectoryName;
    public static string Relative(JsonObject plan) => Relative(plan.Text("Provider"), plan.Text("Instance"));
}

public sealed class AppPaths
{
    public string Root { get; }
    public string Private { get; private set; }
    public string Instances => Resolve("private/instances");
    internal string LocationRoot { get; }
    internal string Locator => SafePath.Resolve(LocationRoot, PrivateDirectory.LocationFile);
    internal bool External => LocationRoot != Root;
    public AppPaths(string root) : this(root, null, null) { }
    // Only interactive desktop starts use this profile. Headless QA stays inside its fixture.
    public static AppPaths ForDesktop(string root, string profile, Action<string>? secure = null) =>
        new(root, profile, secure);
    private AppPaths(string root, string? profile, Action<string>? secure)
    {
        Root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
        SafePath.CheckLinks(Root);
        LocationRoot = Root;
        if (profile != null)
        {
            if (!Path.IsPathFullyQualified(profile)) throw new OperationException("无法确定用户数据目录。");
            var id = ArchiveStore.Digest(Encoding.UTF8.GetBytes(Root.ToUpperInvariant()))[..24];
            LocationRoot = PrivateDirectory.Validate(Root, SafePath.Resolve(profile, "VPS-Archives/Manager/" + id));
            if (File.Exists(SafePath.Resolve(Root, PrivateDirectory.LocationFile)) ||
                Directory.Exists(ResolveLocal()) && Directory.EnumerateFileSystemEntries(ResolveLocal()).Any())
                throw new OperationException("程序目录含旧归档或定位文件。请使用独立的新目录启动，原资料已保留。");
            if (!File.Exists(Locator))
            {
                if (Directory.Exists(LocationRoot) && Directory.EnumerateFileSystemEntries(LocationRoot).Any())
                    throw new OperationException("用户目录中已有归档记录但缺少定位文件，请核对备份。");
                Directory.CreateDirectory(LocationRoot);
                secure?.Invoke(LocationRoot);
                var data = SafePath.Resolve(LocationRoot, "data");
                Directory.CreateDirectory(data);
                var owner = Guid.NewGuid().ToString("N");
                ArchiveStore.WriteJson(SafePath.Resolve(data, PrivateDirectory.OwnershipFile),
                    new JsonObject { ["SchemaVersion"] = 1, ["OwnerId"] = owner, ["AppRoot"] = Root });
                ArchiveStore.WriteJson(Locator, new JsonObject { ["SchemaVersion"] = 1, ["OwnerId"] = owner, ["Directory"] = data });
            }
        }
        Private = PrivateDirectory.Load(Root, Locator, External);
        string ResolveLocal() => SafePath.Resolve(Root, "private");
    }
    public string Resolve(string relative)
    {
        if (relative == "private") { SafePath.CheckLinks(Private); return Private; }
        return relative.StartsWith("private/", StringComparison.Ordinal) ? SafePath.Resolve(Private, relative[8..]) : SafePath.Resolve(Root, relative);
    }
    internal void SetPrivate(string directory) => Private = directory;
    public string Instance(string relative) => SafePath.Resolve(Instances, relative);
    public static string Segment(string value)
    {
        value = value.Trim();
        if (value is "." or ".." || !Regex.IsMatch(value, @"^[\p{L}\p{N}][\p{L}\p{N}._ -]{0,63}$") || value.EndsWith('.') || value.EndsWith(' ') || Regex.IsMatch(value, @"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", RegexOptions.IgnoreCase))
            throw new OperationException("名称包含路径或系统保留字符。");
        return value;
    }
}

public static class SafePath
{
    public static string Resolve(string root, string relative)
    {
        if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative) || relative.Contains(':') || relative.Contains('\\') || relative.Split('/').Any(p => p is ".." or "." or ""))
            throw new OperationException("路径超出允许范围。");
        var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(root, relative));
        if (!full.StartsWith(fullRoot, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) throw new OperationException("路径超出允许范围。");
        CheckLinks(full);
        return full;
    }
    public static void CheckLinks(string full)
    {
        for (var path = Path.GetFullPath(full); !string.IsNullOrEmpty(path); path = Path.GetDirectoryName(path))
        {
            try { if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new OperationException("目录包含链接，已停止操作。"); }
            catch (FileNotFoundException) { if (new FileInfo(path).LinkTarget != null) throw new OperationException("目录包含链接，已停止操作。"); }
            catch (DirectoryNotFoundException) { if (new DirectoryInfo(path).LinkTarget != null) throw new OperationException("目录包含链接，已停止操作。"); }
        }
    }
    public static void CheckTree(string root)
    {
        CheckLinks(root);
        // Enumeration already includes the attributes of each entry, including hidden
        // files and dangling links. Recheck the ancestry before descending every directory.
        foreach (var entry in new DirectoryInfo(root).EnumerateFileSystemInfos())
        {
            var attributes = entry.Attributes;
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new OperationException("目录包含链接，已停止操作。");
            if ((attributes & FileAttributes.Directory) != 0) CheckTree(entry.FullName);
        }
    }
}

public sealed class ArchiveStore(AppPaths paths, ISecretProtector protector)
{
    internal ArchiveStore WithPrivateRoot(string directory) { var scoped = new AppPaths(Paths.Root); scoped.SetPrivate(directory); return new ArchiveStore(scoped, protector); }
    public AppPaths Paths { get; } = paths;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };
    public static string Digest(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static string Fingerprint(JsonNode node) => Digest(Encoding.UTF8.GetBytes(Canonical(node)));
    private static string Canonical(JsonNode? node) => node switch
    {
        JsonObject o => "{" + string.Join(',', o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => JsonSerializer.Serialize(p.Key) + ":" + Canonical(p.Value))) + "}",
        JsonArray a => "[" + string.Join(',', a.Select(Canonical)) + "]",
        _ => node?.ToJsonString() ?? "null"
    };
    public static JsonObject ReadJson(string path)
    {
        SafePath.CheckLinks(path);
        return JsonNode.Parse(File.ReadAllBytes(path))?.AsObject() ?? throw new OperationException("归档内容无效。");
    }
    public static byte[] JsonBytes(JsonNode value) => Encoding.UTF8.GetBytes(value.ToJsonString(JsonOptions));
    public static void WriteJson(string path, JsonNode value) => AtomicWrite(path, JsonBytes(value));
    public static void AtomicWrite(string path, byte[] bytes)
    {
        SafePath.CheckLinks(path); Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".write-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { stream.Write(bytes); stream.Flush(true); }
            SafePath.CheckLinks(path); File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    public void WriteSecret(string path, JsonObject data)
    {
        // DPAPI is randomized; an unchanged archive must retain its ciphertext.
        if (File.Exists(path))
        {
            var previous = ReadSecret(path);
            try { if (Fingerprint(previous) == Fingerprint(data)) return; }
            finally { previous.Clear(); }
        }
        var clear = Encoding.UTF8.GetBytes(data.ToJsonString());
        try { WriteJson(path, new JsonObject { ["schema_version"] = 1, ["protection"] = protector.Format, ["data"] = Convert.ToBase64String(protector.Protect(clear)) }); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
    public JsonObject ReadSecret(string path) => OpenSecret(ReadJson(path));
    internal JsonObject OpenSecret(JsonObject value)
    {
        if (value.Text("protection") != protector.Format) throw new OperationException("凭据由其他系统或账号保护，请由维护者转换。");
        var clear = protector.Unprotect(Convert.FromBase64String(value.Text("data")));
        try { return JsonNode.Parse(clear) as JsonObject ?? throw new OperationException("加密归档内容无效。"); } finally { CryptographicOperations.ZeroMemory(clear); }
    }
    public FileStream LockInstanceGuard(string relative)
    {
        OperationPolicy.Validate(new(OperationKind.HealthAudit, relative, new()));
        var identity = Path.GetFullPath(Paths.Instance(relative)); if (OperatingSystem.IsWindows()) identity = identity.ToUpperInvariant();
        var file = Paths.Resolve("private/instance-locks/" + Digest(Encoding.UTF8.GetBytes(identity)) + ".lock");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        try { return new FileStream(file, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { throw new OperationException("该实例已有任务运行，请等待其结束。", code: "InstanceBusy"); }
    }
    public IDisposable LockInstance(string relative)
    {
        var guard = LockInstanceGuard(relative);
        try
        {
            var directory = Paths.Instance(relative); Directory.CreateDirectory(directory);
            var operation = new FileStream(SafePath.Resolve(directory, ".operation.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            return new InstanceLock(guard, operation);
        }
        catch (IOException) { guard.Dispose(); throw new OperationException("该实例已有任务运行，请等待其结束。", code: "InstanceBusy"); }
        catch { guard.Dispose(); throw; }
    }
    private sealed class InstanceLock(FileStream guard, FileStream operation) : IDisposable
    {
        public void Dispose() { try { operation.Dispose(); } finally { guard.Dispose(); } }
    }
    public IEnumerable<(string RelativePath, JsonObject Plan)> ListInstances() => ScanInstances(null);

    // A view may report individual failures. Changes that depend on all references cannot skip them.
    internal (string RelativePath, JsonObject Plan)[] RequireCompleteInstances() =>
        ScanInstances(issue => throw new OperationException(issue + " 无法核对完整引用，已停止变更。")).ToArray();

    internal IEnumerable<(string Provider, string Instance, string RelativePath)> InstanceDirectories()
    {
        if (!Directory.Exists(Paths.Instances)) yield break;
        SafePath.CheckTree(Paths.Instances);
        // A plan inside an instance's backup is data, not another instance.
        // Discovery and operations must agree on the same canonical archive boundary.
        foreach (var providerDirectory in Directory.EnumerateDirectories(Paths.Instances).Order(StringComparer.Ordinal))
        {
            var provider = Path.GetFileName(providerDirectory);
            if (!ArchiveSegment(provider)) continue;
            foreach (var instanceDirectory in Directory.EnumerateDirectories(providerDirectory).Order(StringComparer.Ordinal))
            {
                var instance = Path.GetFileName(instanceDirectory);
                if (!ArchiveSegment(instance)) continue;
                yield return (provider, instance, InstanceFiles.Relative(provider, instance));
            }
        }
    }
    public IEnumerable<(string RelativePath, JsonObject Plan)> ScanInstances(Action<string>? unreadable)
    {
        foreach (var (provider, instance, relative) in InstanceDirectories())
        {
            var file = SafePath.Resolve(Paths.Instance(relative), InstanceFiles.Plan);
            if (!File.Exists(file)) continue;
            JsonObject? plan = null;
            try { plan = ReadJson(file); }
            catch (Exception e) when (e is JsonException || unreadable != null &&
                e is IOException or UnauthorizedAccessException or InvalidOperationException or OperationException)
            {
                unreadable?.Invoke(relative + (e is IOException or UnauthorizedAccessException
                    ? " 的实例计划被占用或无读取权限。" : " 的实例计划格式无效。"));
                continue;
            }
            if (plan.Text("Provider") == provider && plan.Text("Instance") == instance) yield return (relative, plan);
            else unreadable?.Invoke(relative + " 的实例计划身份与所在目录不符。");
        }
    }
    private static bool ArchiveSegment(string name)
    {
        try { return AppPaths.Segment(name) == name; }
        catch (OperationException) { return false; }
    }
    public void AppendHistory(TaskRecord record) => new TaskHistory(this).Append(record);
}
