using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Subflow.Core.Updates;

public sealed record UpdateCheckResult(
    bool Ok,
    bool HasUpdate,
    string CurrentVersion,
    string LatestVersion,
    string ReleaseUrl,
    string ReleaseNotes,
    string? AssetName,
    string? AssetDownloadUrl,
    long AssetSizeBytes,
    string? ExpectedSha256,
    bool IsInstalledEdition,
    string? ErrorMessage = null);

/// <summary>
/// Privacy-respecting, proxy-aware GitHub Releases update checker and SHA-256-verified self-upgrader.
/// Only makes network requests when explicitly invoked by the user or when <see cref="AppSettings.AutoCheckUpdates"/> is opted in.
/// </summary>
public static class UpdateService
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/Zia6/subflow/releases/latest";

    public static string GetCurrentVersionString()
    {
        var ver = typeof(UpdateService).Assembly.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "0.3.3";
    }

    public static bool IsInstalledEdition()
        => File.Exists(Path.Combine(AppContext.BaseDirectory, "unins000.exe"));

    public static async Task<UpdateCheckResult> CheckForUpdatesAsync(
        ProxyServerConfig? preferredProxy,
        CancellationToken ct = default)
    {
        string currentVer = GetCurrentVersionString();
        bool installed = IsInstalledEdition();

        try
        {
            string json = await FetchStringWithProxyFallbackAsync(LatestReleaseApiUrl, preferredProxy, ct)
                .ConfigureAwait(false);

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string rawTag = root.TryGetProperty("tag_name", out var tagProp) ? (tagProp.GetString() ?? "") : "";
            string latestVer = NormalizeVersionTag(rawTag);
            string htmlUrl = root.TryGetProperty("html_url", out var urlProp)
                ? (urlProp.GetString() ?? "https://github.com/Zia6/subflow/releases/latest")
                : "https://github.com/Zia6/subflow/releases/latest";
            string body = root.TryGetProperty("body", out var bodyProp) ? (bodyProp.GetString() ?? "") : "";

            string targetExt = installed ? ".exe" : ".zip";
            string? assetName = null;
            string? downloadUrl = null;
            long assetSize = 0;
            string? sha256 = null;

            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsProp.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out var np) ? (np.GetString() ?? "") : "";
                    if (!name.EndsWith(targetExt, StringComparison.OrdinalIgnoreCase))
                        continue;

                    assetName = name;
                    downloadUrl = asset.TryGetProperty("browser_download_url", out var dp) ? dp.GetString() : null;
                    assetSize = asset.TryGetProperty("size", out var sp) && sp.TryGetInt64(out long sz) ? sz : 0;

                    if (asset.TryGetProperty("digest", out var digProp))
                    {
                        string? rawDigest = digProp.GetString();
                        sha256 = ParseSha256Digest(rawDigest);
                    }
                    break;
                }
            }

            bool newer = IsNewerVersion(currentVer, latestVer);
            return new UpdateCheckResult(
                Ok: true,
                HasUpdate: newer,
                CurrentVersion: currentVer,
                LatestVersion: string.IsNullOrEmpty(latestVer) ? currentVer : latestVer,
                ReleaseUrl: htmlUrl,
                ReleaseNotes: body,
                AssetName: assetName,
                AssetDownloadUrl: downloadUrl,
                AssetSizeBytes: assetSize,
                ExpectedSha256: sha256,
                IsInstalledEdition: installed);
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(
                Ok: false,
                HasUpdate: false,
                CurrentVersion: currentVer,
                LatestVersion: currentVer,
                ReleaseUrl: "https://github.com/Zia6/subflow/releases/latest",
                ReleaseNotes: "",
                AssetName: null,
                AssetDownloadUrl: null,
                AssetSizeBytes: 0,
                ExpectedSha256: null,
                IsInstalledEdition: installed,
                ErrorMessage: ex.Message);
        }
    }

    public static async Task<string> DownloadAndVerifyUpdateAsync(
        UpdateCheckResult update,
        ProxyServerConfig? preferredProxy,
        Action<int>? onProgressPercent,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(update.AssetDownloadUrl) || string.IsNullOrWhiteSpace(update.AssetName))
            throw new InvalidOperationException("No downloadable release package was found for this edition.");

        if (string.IsNullOrWhiteSpace(update.ExpectedSha256))
            throw new InvalidOperationException("Release asset is missing a SHA-256 digest; refusing unverified self-upgrade.");

        string stageDir = Path.Combine(Path.GetTempPath(), "Subflow", "Updates");
        Directory.CreateDirectory(stageDir);

        string safeFileName = Path.GetFileName(update.AssetName);
        string finalPath = Path.Combine(stageDir, safeFileName);
        string partPath = finalPath + $".{Guid.NewGuid():N}.part";

        // Reuse already downloaded package if its SHA-256 already matches
        if (File.Exists(finalPath) && VerifyFileSha256(finalPath, update.ExpectedSha256))
        {
            onProgressPercent?.Invoke(100);
            return finalPath;
        }

        try
        {
            await DownloadFileWithProxyFallbackAsync(
                update.AssetDownloadUrl,
                partPath,
                update.AssetSizeBytes,
                preferredProxy,
                onProgressPercent,
                ct).ConfigureAwait(false);

            if (!VerifyFileSha256(partPath, update.ExpectedSha256))
                throw new CryptographicException("Downloaded update package failed SHA-256 integrity verification.");

            File.Move(partPath, finalPath, overwrite: true);
            onProgressPercent?.Invoke(100);
            return finalPath;
        }
        finally
        {
            if (File.Exists(partPath))
            {
                try { File.Delete(partPath); } catch { }
            }
        }
    }

    public static void LaunchVerifiedUpdate(string verifiedPackagePath, bool isInstalledEdition)
    {
        if (isInstalledEdition && verifiedPackagePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            var psi = new ProcessStartInfo
            {
                FileName = verifiedPackagePath,
                Arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /AUTOLAUNCH",
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(psi);
            return;
        }

        if (verifiedPackagePath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            string extractDir = Path.Combine(Path.GetTempPath(), "Subflow", "Updates", "portable_" + Guid.NewGuid().ToString("N")[..8]);
            Directory.CreateDirectory(extractDir);
            ZipFile.ExtractToDirectory(verifiedPackagePath, extractDir, overwriteFiles: true);

            string? extractedExe = Directory.GetFiles(extractDir, "Subflow.exe", SearchOption.AllDirectories).FirstOrDefault()
                ?? throw new FileNotFoundException("Subflow.exe not found inside portable archive.");

            string targetDir = AppContext.BaseDirectory.TrimEnd('\\');
            string targetExe = Path.Combine(targetDir, "Subflow.exe");
            int currentPid = Environment.ProcessId;

            string scriptPath = Path.Combine(Path.GetTempPath(), "Subflow", "Updates", $"apply_portable_{currentPid}.ps1");
            string psScript = $@"
$ErrorActionPreference = 'SilentlyContinue'
for ($i = 0; $i -lt 40; $i++) {{
    if (-not (Get-Process -Id {currentPid} -ErrorAction SilentlyContinue)) {{ break }}
    Start-Sleep -Milliseconds 250
}}
Copy-Item -LiteralPath '{extractedExe.Replace("'", "''")}' -Destination '{targetExe.Replace("'", "''")}' -Force
Start-Process -FilePath '{targetExe.Replace("'", "''")}' -ArgumentList '--relaunch','--autostart'
Remove-Item -LiteralPath '{extractDir.Replace("'", "''")}' -Recurse -Force
";
            File.WriteAllText(scriptPath, psScript, Encoding.UTF8);

            Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{scriptPath}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });
        }
    }

    public static bool IsNewerVersion(string currentVersion, string candidateVersion)
    {
        if (!TryParseSemVer(currentVersion, out var cur) || !TryParseSemVer(candidateVersion, out var cand))
            return false;

        return cand.CompareTo(cur) > 0;
    }

    public static bool VerifyFileSha256(string filePath, string expectedSha256Hex)
    {
        string? cleanExpected = ParseSha256Digest(expectedSha256Hex);
        if (string.IsNullOrEmpty(cleanExpected) || cleanExpected.Length != 64 || !File.Exists(filePath))
            return false;

        using var fs = File.OpenRead(filePath);
        byte[] actualBytes = SHA256.HashData(fs);
        string actualHex = Convert.ToHexString(actualBytes);
        return string.Equals(actualHex, cleanExpected, StringComparison.OrdinalIgnoreCase);
    }

    public static string? ParseSha256Digest(string? rawDigest)
    {
        if (string.IsNullOrWhiteSpace(rawDigest))
            return null;

        string trimmed = rawDigest.Trim();
        if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed["sha256:".Length..].Trim();

        return trimmed.Length == 64 ? trimmed.ToLowerInvariant() : null;
    }

    private static string NormalizeVersionTag(string tag)
        => tag.Trim().TrimStart('v', 'V');

    private static bool TryParseSemVer(string raw, out Version parsed)
    {
        parsed = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        string clean = NormalizeVersionTag(raw);
        int dash = clean.IndexOf('-');
        if (dash > 0)
            clean = clean[..dash];

        string[] parts = clean.Split('.');
        if (parts.Length < 2)
            return false;

        if (!int.TryParse(parts[0], out int major) || !int.TryParse(parts[1], out int minor))
            return false;

        int patch = parts.Length >= 3 && int.TryParse(parts[2], out int p) ? p : 0;
        parsed = new Version(major, minor, patch);
        return true;
    }

    private static HttpClient CreateHttpClient(ProxyServerConfig? proxy, TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        };

        if (proxy is not null && !string.IsNullOrWhiteSpace(proxy.Host) && proxy.Port is > 0 and < 65536)
        {
            string scheme = proxy.Protocol == ProxyProtocol.Socks5 ? "socks5" : "http";
            string formattedHost = proxy.Host.Contains(':') && !proxy.Host.StartsWith('[') ? $"[{proxy.Host}]" : proxy.Host;
            var webProxy = new WebProxy(new Uri($"{scheme}://{formattedHost}:{proxy.Port}"));
            if (!string.IsNullOrEmpty(proxy.Username))
            {
                webProxy.Credentials = new NetworkCredential(proxy.Username, proxy.Password ?? "");
            }
            handler.Proxy = webProxy;
            handler.UseProxy = true;
        }
        else
        {
            handler.UseProxy = false;
        }

        var client = new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"Subflow/{GetCurrentVersionString()}");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        return client;
    }

    private static async Task<string> FetchStringWithProxyFallbackAsync(
        string url,
        ProxyServerConfig? preferredProxy,
        CancellationToken ct)
    {
        if (preferredProxy is not null)
        {
            try
            {
                using var proxiedClient = CreateHttpClient(preferredProxy, TimeSpan.FromSeconds(8));
                using var resp = await proxiedClient.GetAsync(url, ct).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            }
            catch when (!ct.IsCancellationRequested)
            {
                // Fall back to direct connection if local proxy client is currently closed
            }
        }

        using var directClient = CreateHttpClient(null, TimeSpan.FromSeconds(8));
        using var directResp = await directClient.GetAsync(url, ct).ConfigureAwait(false);
        directResp.EnsureSuccessStatusCode();
        return await directResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private static async Task DownloadFileWithProxyFallbackAsync(
        string url,
        string destinationFile,
        long expectedBytes,
        ProxyServerConfig? preferredProxy,
        Action<int>? onProgressPercent,
        CancellationToken ct)
    {
        if (preferredProxy is not null)
        {
            try
            {
                using var proxiedClient = CreateHttpClient(preferredProxy, TimeSpan.FromMinutes(4));
                await StreamDownloadToFileAsync(proxiedClient, url, destinationFile, expectedBytes, onProgressPercent, ct)
                    .ConfigureAwait(false);
                return;
            }
            catch when (!ct.IsCancellationRequested)
            {
                try { if (File.Exists(destinationFile)) File.Delete(destinationFile); } catch { }
            }
        }

        using var directClient = CreateHttpClient(null, TimeSpan.FromMinutes(4));
        await StreamDownloadToFileAsync(directClient, url, destinationFile, expectedBytes, onProgressPercent, ct)
            .ConfigureAwait(false);
    }

    private static async Task StreamDownloadToFileAsync(
        HttpClient client,
        string url,
        string destinationFile,
        long fallbackTotalBytes,
        Action<int>? onProgressPercent,
        CancellationToken ct)
    {
        using var resp = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        long totalLen = resp.Content.Headers.ContentLength ?? fallbackTotalBytes;
        await using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var fileStream = new FileStream(destinationFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536, useAsync: true);

        byte[] buffer = new byte[65536];
        long downloaded = 0;
        int lastPercent = -1;

        while (true)
        {
            int n = await netStream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (n <= 0) break;

            await fileStream.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
            downloaded += n;

            if (totalLen > 0)
            {
                int pct = (int)Math.Clamp((downloaded * 100L) / totalLen, 0, 99);
                if (pct != lastPercent)
                {
                    lastPercent = pct;
                    onProgressPercent?.Invoke(pct);
                }
            }
        }

        await fileStream.FlushAsync(ct).ConfigureAwait(false);
    }
}
