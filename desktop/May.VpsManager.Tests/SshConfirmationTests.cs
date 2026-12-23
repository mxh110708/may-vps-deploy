using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using May.VpsManager.Core;
using May.VpsManager.Infrastructure;

internal sealed partial class BoundaryTests
{
    private async Task LocalSshConfirmation(Fixture fixture, string python)
    {
        var root = fixture.Paths.Resolve("loopback"); Directory.CreateDirectory(root);
        var script = Path.Combine(repository, "desktop/May.VpsManager.Tests/fixtures/ssh_confirmation_server.py");
        var statsFile = Path.Combine(root, "stats.json"); var readyFile = Path.Combine(root, "ready.json");
        async Task<Process> Start()
        {
            if (File.Exists(readyFile)) File.Delete(readyFile);
            var start = new ProcessStartInfo(python) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
            foreach (var arg in new[] { script, "--ready", readyFile, "--stats", statsFile, "--operations" }) start.ArgumentList.Add(arg);
            var process = Process.Start(start)!;
            try
            {
                for (var i = 0; i < 200 && !File.Exists(readyFile); i++) { if (process.HasExited) throw new Exception("Loopback fixture failed to start."); await Task.Delay(50); }
                if (!File.Exists(readyFile)) throw new Exception("Loopback fixture startup timed out.");
                return process;
            }
            catch { Stop(process); throw; }
        }
        static void Stop(Process process) { if (!process.HasExited) { process.Kill(true); process.WaitForExit(5000); } process.Dispose(); }
        var process = await Start();
        try
        {
            var endpoint = new SshEndpoint("127.0.0.1", ArchiveStore.ReadJson(readyFile).Number("port"), "fixture", null, "fixture-only");
            var factory = new SshSessionFactory(fixture.Store, TimeSpan.FromSeconds(3));
            var user = new HostTestUser(async (_, token) =>
            {
                Check(ArchiveStore.ReadJson(statsFile).Number("auth") == 0, "identity probe sent credentials before approval");
                await Task.Delay(TimeSpan.FromSeconds(6), token); return true;
            });
            await using (await factory.OpenAsync(endpoint, user, default)) { }
            Check(user.Confirmations == 1 && ArchiveStore.ReadJson(statsFile).Number("exec") == 0, "delayed confirmation failed or sent command");
            var known = new HostTestUser((_, _) => throw new Exception("Trusted host unexpectedly asked again."));
            await using (await factory.OpenAsync(endpoint, known, default)) { }
            Check(known.Confirmations == 0, "known identity requested repeated trust");
            var pinnedIdentity = ArchiveStore.ReadJson(fixture.Paths.Resolve("private/ssh-hosts.dotnet.json")).Text(ArchiveStore.Digest(Encoding.UTF8.GetBytes(endpoint.Host)));
            await using (await factory.OpenAsync(endpoint with { ExpectedHostFingerprint = pinnedIdentity }, known, default)) { }
            var beforeWrongPin = ArchiveStore.ReadJson(statsFile).Number("auth");
            await RefusesAsync(async () => { await using var rejected = await factory.OpenAsync(endpoint with { ExpectedHostFingerprint = "SHA256:" + new string('A', 43) }, known, default); }, "an already trusted address bypassed the explicit original-host pin");
            Check(ArchiveStore.ReadJson(statsFile).Number("auth") == beforeWrongPin && known.Confirmations == 0, "wrong explicit host pin sent credentials or asked to replace trust");
            await using (var session = await factory.OpenAsync(endpoint, known, default))
            {
                var payload = "# MAY_TRANSPORT_FIXTURE\r\nset -euo pipefail\r\nprintf 'VPSMANAGER_SCRIPT_OK\\n'\r\n" + string.Concat(Enumerable.Repeat("# 中文节点\r\n", 4096));
                var result = await session.RunScriptAsync(payload, TimeSpan.FromSeconds(10), false, default);
                RemoteAssets.RequireMarker(result, "SCRIPT_OK");
                var stats = ArchiveStore.ReadJson(statsFile);
                Check(stats.Number("uploads") == 1 && stats.Number("chmod") == 1 && stats.Number("script_exec") == 1, "script transfer skipped upload, permissions or actual Bash execution");
                Check(stats.Number("last_mode") == 384, "remote script permissions are not owner-only 0600");
                Check(stats.Number("upload_bytes") > 32768 && !stats.Flag("upload_has_cr"), "multi-buffer UTF-8 upload changed or retained CRLF");
                Check(stats.Number("temporary_files") == 0 && stats.Number("cleanup") == 1, "successful script left temporary materials");
                var downloaded = await session.ReadFileAsync("/fixture/read-only.txt", default);
                Check(Encoding.UTF8.GetString(downloaded) == "fixture-read-only\n", "real SFTP read changed content");
                result = await session.RunScriptAsync("# MAY_TRANSPORT_FIXTURE\nprintf 'fixture-error-details\\n' >&2\nexit 7\n", TimeSpan.FromSeconds(10), true, default);
                Check(result.ExitCode == 7 && result.Error.Trim() == "fixture-error-details", "remote failure lost exit status or error channel");
                stats = ArchiveStore.ReadJson(statsFile);
                Check(stats.Number("temporary_files") == 0 && stats.Number("cleanup") == 2, "failed script left temporary materials");
                try { await session.RunScriptAsync(payload + "# DENY_PERMISSIONS\r\n", TimeSpan.FromSeconds(10), false, default); throw new Exception("SFTP permission failure accepted."); }
                catch (OperationException error) { Check(error.Code == "SftpAccessDenied", "script permission failure lost its typed cause"); }
                stats = ArchiveStore.ReadJson(statsFile);
                Check(stats.Number("script_exec") == 2 && stats.Number("temporary_files") == 0 && stats.Number("cleanup") == 3, "permission failure executed script or leaked temporary materials");
                using var canceled = new CancellationTokenSource(); canceled.Cancel();
                try { await session.RunScriptAsync(payload, TimeSpan.FromSeconds(10), false, canceled.Token); throw new Exception("Canceled script executed."); }
                catch (OperationCanceledException) { Check(ArchiveStore.ReadJson(statsFile).Number("exec") == stats.Number("exec"), "pre-canceled transport sent remote commands"); }
                var artifact = Path.Combine(root, "kernel-upload.bin"); var binary = Enumerable.Range(0, 131072).Select(n => (byte)n).ToArray(); File.WriteAllBytes(artifact, binary);
                var uploaded = await session.UploadTemporaryFileAsync(artifact, default);
                Check(uploaded.EndsWith("/kernel.deb", StringComparison.Ordinal) && (await session.ReadFileAsync(uploaded, default)).SequenceEqual(binary), "binary SFTP upload corrupted bytes or used a command argument");
                stats = ArchiveStore.ReadJson(statsFile); Check(stats.Number("last_mode") == 384, "binary kernel upload is not private 0600");
                await session.RunAsync("rm -f -- '" + uploaded + "'; rmdir -- '" + uploaded[..uploaded.LastIndexOf('/')] + "'", TimeSpan.FromSeconds(10), default);
                try { await session.UploadTemporaryFileAsync(artifact, canceled.Token); throw new Exception("Canceled binary upload started."); }
                catch (OperationCanceledException) { Check(ArchiveStore.ReadJson(statsFile).Number("uploads") == stats.Number("uploads"), "pre-canceled binary upload sent data"); }
                using (var duringUpload = new CancellationTokenSource())
                {
                    var partial = new byte[1048576]; Encoding.UTF8.GetBytes("MAY_CANCEL_UPLOAD_FIXTURE\n").CopyTo(partial, 0); File.WriteAllBytes(artifact, partial);
                    var uploading = session.UploadTemporaryFileAsync(artifact, duringUpload.Token);
                    var marker = Path.ChangeExtension(readyFile, ".upload-started"); var started = Stopwatch.StartNew();
                    while (!File.Exists(marker) && !uploading.IsCompleted && started.Elapsed < TimeSpan.FromSeconds(10)) await Task.Delay(10);
                    Check(File.Exists(marker), "cancel test did not reach a real in-flight SFTP write");
                    duringUpload.Cancel();
                    try { await uploading; throw new Exception("Canceled in-flight upload completed."); }
                    catch (OperationCanceledException) { Check(duringUpload.IsCancellationRequested, "upload cancellation lost its caller token"); }
                    stats = ArchiveStore.ReadJson(statsFile);
                    Check(stats.Number("temporary_files") == 0, "canceled upload left a partial remote kernel");
                }
                // Reuse the same session after cancellation and the deadline source's disposal.
                File.WriteAllBytes(artifact, binary);
                uploaded = await session.UploadTemporaryFileAsync(artifact, default);
                Check((await session.ReadFileAsync(uploaded, default)).SequenceEqual(binary), "upload cancellation damaged the next SFTP transfer");
                await session.RunAsync("rm -f -- '" + uploaded + "'; rmdir -- '" + uploaded[..uploaded.LastIndexOf('/')] + "'", TimeSpan.FromSeconds(10), default);
            }
            try { await using var invalid = await factory.OpenAsync(endpoint with { Password = "wrong-fixture-only" }, known, default); throw new Exception("Wrong password accepted."); }
            catch (OperationException error) { Check(error.Code == "SshAuthenticationFailed", "authentication failure lost typed cause"); }
            var jump = fixture.Plan("Jump");
            jump.Put("Server.IPv4", JsonValue.Create(endpoint.Host));
            jump.Put("Ports.SshPrimary", JsonValue.Create(endpoint.Port));
            fixture.SaveInstance(jump);
            var dir = fixture.Paths.Instance(InstanceFiles.Relative(jump));
            new ManagedKeys(new NoopKeyAccess()).Prepare(SafePath.Resolve(dir, "ssh"), "");
            var routes = fixture.Paths.Resolve("private/management-routes.private.json");
            var target = endpoint with { Host = "192.0.2.45", Port = 2222 };
            ArchiveStore.WriteJson(routes, new JsonObject
            {
                ["SchemaVersion"] = 1, ["Routes"] = new JsonArray(new JsonObject
                {
                    ["Purpose"] = "SSH", ["Target"] = target.Host, ["Ports"] = new JsonArray(target.Port),
                    ["Provider"] = "Example", ["Instance"] = "Jump"
                })
            });
            try
            {
                await RefusesAsync(async () => { await using var pending = await factory.OpenAsync(target, known, default); }, "uncommitted relay accepted");
                var stateFile = SafePath.Resolve(dir, InstanceFiles.State);
                var state = ArchiveStore.ReadJson(stateFile);
                state.Put("DeploymentTransaction.Status", JsonValue.Create("Committed"));
                ArchiveStore.WriteJson(stateFile, state);
                await RefusesAsync(async () => { await using var blocked = await factory.OpenAsync(target with { Port = 2223 }, known, default); }, "relay allowed unlisted port");
                var relayUser = new HostTestUser((identity, _) => Task.FromResult(identity.Host == target.Host && identity.Port == target.Port));
                await using var nested = await factory.OpenAsync(target, relayUser, default);
                Check(relayUser.Confirmations == 1 && (await nested.ReadFileAsync("/fixture/read-only.txt", default)).Length > 0, "relay lost original endpoint identity or SFTP");
                await RefusesAsync(async () => { await using var blocked = await factory.OpenAsync(target with { ExpectedHostFingerprint = "SHA256:" + new string('A', 43) }, known, default); }, "relay bypassed target fingerprint");
            }
            finally { File.Delete(routes); }
            var isolatedStore = new ArchiveStore(new AppPaths(Path.Combine(root, "cancelled")), new TestProtector());
            var cancel = new HostTestUser((_, _) => Task.FromResult(false));
            try { await using var canceled = await new SshSessionFactory(isolatedStore, TimeSpan.FromSeconds(3)).OpenAsync(endpoint, cancel, default); throw new Exception("Canceled host trusted."); }
            catch (OperationCanceledException) { Check(cancel.Confirmations == 1 && !File.Exists(isolatedStore.Paths.Resolve("private/ssh-hosts.dotnet.json")), "canceled trust saved"); }
            var fingerprint = ClientSchemes.SourceFingerprint(fixture.Paths.Resolve("private/ssh-hosts.dotnet.json"));
            Stop(process); process = await Start();
            endpoint = endpoint with { Port = ArchiveStore.ReadJson(readyFile).Number("port") };
            try { await using var changed = await factory.OpenAsync(endpoint, known, default); throw new Exception("Changed key accepted."); }
            catch (OperationException error) { Check(error.Code == "HostIdentityChanged", "host key change lacks explicit reason"); }
            Check(fingerprint == ClientSchemes.SourceFingerprint(fixture.Paths.Resolve("private/ssh-hosts.dotnet.json")) && ArchiveStore.ReadJson(statsFile).Number("auth") == 0, "changed host updated trust or sent credentials");
        }
        finally { Stop(process); }
    }
}

internal sealed class HostTestUser(Func<HostIdentity, CancellationToken, Task<bool>> confirmation) : IUserInteraction
{
    public int Confirmations { get; private set; }
    public Task<bool> ConfirmHostAsync(HostIdentity identity, CancellationToken token) { Confirmations++; return confirmation(identity, token); }
    public Task<bool> ConfirmAsync(UserDecision decision, CancellationToken token) => Task.FromResult(false);
    public Task<string?> SecretAsync(string title, CancellationToken token) => Task.FromResult<string?>(null);
}
