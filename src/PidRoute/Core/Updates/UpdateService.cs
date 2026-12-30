using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PidRoute.Core.Diagnostics;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Updates;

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
    string? ErrorMessage = null,
    bool IsPrepared = false);

/// <summary>
/// Privacy-respecting, proxy-aware GitHub Releases update checker and SHA-256-verified self-upgrader.
/// Supports multi-attempt HTTP <c>Range</c> resume over unstable proxies and domestic CDN mirror fallback
/// strictly pinned against the official GitHub SHA-256 package digest.
/// </summary>
public static class UpdateService
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/Zia6/pidroute/releases/latest";
    private const string OfficialReleaseDownloadPrefix = "https://github.com/Zia6/pidroute/releases/download/";

    // Domestic CDN mirror fallbacks used ONLY when both configured proxy and direct GitHub CDN fail;
    // every downloaded package is verified against the official GitHub API SHA-256 digest before execution.
    private static readonly string[] DomesticMirrorPrefixes =
    [
        "https://ghfast.top/",
        "https://gh-proxy.com/"
    ];

    public static string GetCurrentVersionString()
    {
        var ver = typeof(UpdateService).Assembly.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "0.20.0";
    }

    public static bool IsInstalledEdition()
    {
        string baseDir = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        return File.Exists(Path.Combine(baseDir, "unins000.exe"));
    }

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
                ? (urlProp.GetString() ?? "https://github.com/Zia6/pidroute/releases/latest")
                : "https://github.com/Zia6/pidroute/releases/latest";
            string body = root.TryGetProperty("body", out var bodyProp) ? (bodyProp.GetString() ?? "") : "";

            string expectedName = ReleaseFileName(latestVer, installed);
            string? assetName = null;
            string? downloadUrl = null;
            long assetSize = 0;
            string? sha256 = null;

            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsProp.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out var np) ? (np.GetString() ?? "") : "";
                    if (name != expectedName)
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

            // Fallback: parse SHA-256 checksum from release notes body if asset.digest field was omitted
            if (string.IsNullOrEmpty(sha256) && !string.IsNullOrEmpty(assetName) && !string.IsNullOrEmpty(body))
            {
                sha256 = TryExtractSha256FromReleaseNotes(body, assetName);
            }

            bool newer = IsNewerVersion(currentVer, latestVer);
            var result = new UpdateCheckResult(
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
            if (!newer) return result;
            if (!IsOfficialPackage(result)) return result with { AssetDownloadUrl = null };
            return result with { IsPrepared = await Task.Run(() => IsPrepared(result), ct).ConfigureAwait(false) };
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(
                Ok: false,
                HasUpdate: false,
                CurrentVersion: currentVer,
                LatestVersion: currentVer,
                ReleaseUrl: "https://github.com/Zia6/pidroute/releases/latest",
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
        CancellationToken ct = default,
        string? customStageDir = null)
    {
        if (string.IsNullOrWhiteSpace(update.AssetDownloadUrl) || string.IsNullOrWhiteSpace(update.AssetName))
            throw new InvalidOperationException("No downloadable release package was found for this edition.");

        if (string.IsNullOrWhiteSpace(update.ExpectedSha256))
            throw new InvalidOperationException("Release asset is missing a SHA-256 digest; refusing unverified self-upgrade.");

        if (update.AssetName != ReleaseFileName(update.LatestVersion, update.IsInstalledEdition) ||
            Path.GetFileName(update.AssetName) != update.AssetName ||
            (customStageDir is null && !IsOfficialPackage(update)))
            throw new InvalidDataException("Unexpected release asset or version.");
        string stageDir = customStageDir ?? UpdatesDirectory;
        RejectLink(Path.GetDirectoryName(stageDir)!);
        RejectLink(stageDir);
        Directory.CreateDirectory(stageDir);

        string safeFileName = Path.GetFileName(update.AssetName);
        string finalPath = Path.Combine(stageDir, safeFileName);
        string digestTag = ParseSha256Digest(update.ExpectedSha256)?[..12] ?? "pkg";
        // Deterministic .part path per target SHA-256 so even manual UI retries resume from existing bytes on disk
        string partPath = $"{finalPath}.{digestTag}.part";

        RejectLink(finalPath);
        RejectLink(partPath);
        // Reuse a verified local package without contacting the CDN.
        if (File.Exists(finalPath) && new FileInfo(finalPath).Length == update.AssetSizeBytes &&
            VerifyFileSha256(finalPath, update.ExpectedSha256))
        {
            if (customStageDir is null)
                AppLogger.Shared.Info($"[Updater] Reusing cached SHA-256 verified package: {finalPath}");
            ReportProgressSafe(onProgressPercent, 100);
            return finalPath;
        }

        await DownloadWithResumableFallbacksAsync(
            update.AssetDownloadUrl,
            partPath,
            update.AssetSizeBytes,
            preferredProxy,
            onProgressPercent,
            ct,
            customStageDir).ConfigureAwait(false);

        if ((update.AssetSizeBytes > 0 && new FileInfo(partPath).Length != update.AssetSizeBytes) ||
            !VerifyFileSha256(partPath, update.ExpectedSha256))
        {
            try { File.Delete(partPath); } catch { }
            throw new CryptographicException("Downloaded update package failed SHA-256 integrity verification.");
        }

        File.Move(partPath, finalPath, overwrite: true);
        if (customStageDir is null)
            AppLogger.Shared.Info($"[Updater] SHA-256 verified ({update.ExpectedSha256[..12]}...): {finalPath}");
        ReportProgressSafe(onProgressPercent, 100);
        return finalPath;
    }

    private static string UpdatesDirectory => Path.Combine(Path.GetTempPath(), "PidRoute", "Updates");

    private static string ReleaseFileName(string version, bool installed) => installed
        ? $"PidRoute-Setup-v{version}-x64.exe" : $"PidRoute-Portable-v{version}-x64.zip";

    internal static bool IsOfficialPackage(UpdateCheckResult result)
    {
        string version = result.LatestVersion;
        if (!result.Ok || !result.HasUpdate || !Version.TryParse(version, out var parsed) ||
            parsed.Build < 0 || parsed.Revision >= 0 || parsed.ToString() != version ||
            !IsNewerVersion(result.CurrentVersion, version)) return false;
        string expected = ReleaseFileName(version, result.IsInstalledEdition);
        return result.AssetName == expected && result.AssetSizeBytes > 0 &&
            result.AssetDownloadUrl == $"{OfficialReleaseDownloadPrefix}v{version}/{expected}" &&
            ParseSha256Digest(result.ExpectedSha256) is not null;
    }

    internal static bool MatchesSelection(UpdateCheckResult result, string? version, string? digest) =>
        IsOfficialPackage(result) && result.LatestVersion == version &&
        ParseSha256Digest(result.ExpectedSha256) == ParseSha256Digest(digest);

    private static void RejectLink(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) &&
            File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("The update cache path is redirected.");
    }

    internal static bool IsPrepared(UpdateCheckResult result, string? stageDirectory = null)
    {
        if (!IsOfficialPackage(result)) return false;
        string folder = stageDirectory ?? UpdatesDirectory;
        string file = Path.Combine(folder, result.AssetName!);
        try
        {
            if (!File.Exists(file)) return false;
            RejectLink(Path.GetDirectoryName(folder)!);
            RejectLink(folder);
            RejectLink(file);
            return new FileInfo(file).Length == result.AssetSizeBytes && VerifyFileSha256(file, result.ExpectedSha256!);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    internal static ProcessStartInfo StartInfo(string path, bool installed, bool engineRunning, bool elevated)
    {
        var start = new ProcessStartInfo { FileName = path, UseShellExecute = false };
        if (installed)
        {
            start.Arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /NOCLOSEAPPLICATIONS /AUTOLAUNCH" +
                (engineRunning ? "" : " /KEEPSTOPPED");
            if (!elevated)
            {
                // Only after the user explicitly selects installation.
                start.UseShellExecute = true;
                start.Verb = "runas";
            }
        }
        else
        {
            start.ArgumentList.Add("--relaunch");
            start.ArgumentList.Add("--wait-for-instance");
            start.ArgumentList.Add(engineRunning ? "--autostart" : "--keep-stopped");
        }
        return start;
    }

    internal static void LaunchVerifiedUpdate(string verifiedPackagePath, UpdateCheckResult result, bool engineRunning)
    {
        if (!IsOfficialPackage(result) || result.IsInstalledEdition != IsInstalledEdition() ||
            verifiedPackagePath != Path.Combine(UpdatesDirectory, result.AssetName!))
            throw new InvalidDataException("Selected release changed. Check for updates again.");

        // Verify again under an open read handle that excludes concurrent writes
        // and deletion through the launch or archive extraction.
        RejectLink(verifiedPackagePath);
        using var source = new FileStream(verifiedPackagePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (source.Length != result.AssetSizeBytes ||
            !Convert.ToHexString(SHA256.HashData(source)).Equals(ParseSha256Digest(result.ExpectedSha256), StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("Update package integrity check failed.");

        void Start(string path)
        {
            var info = StartInfo(path, result.IsInstalledEdition, engineRunning, Driver.WinDivertEngine.IsAdministrator());
            using var process = Process.Start(info) ?? throw new IOException("The update could not start.");
        }

        if (result.IsInstalledEdition) Start(verifiedPackagePath);
        else
        {
            source.Position = 0;
            using var zip = new ZipArchive(source, ZipArchiveMode.Read);
            var path = Environment.ProcessPath ?? throw new FileNotFoundException("Missing executable path.");
            PortableUpdate.Apply(zip, path, result.LatestVersion, () => Start(path));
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

        if (trimmed.Length != 64)
            return null;

        for (int i = 0; i < 64; i++)
        {
            char c = trimmed[i];
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex) return null;
        }

        return trimmed.ToLowerInvariant();
    }

    private static string? TryExtractSha256FromReleaseNotes(string notes, string assetName)
    {
        foreach (string rawLine in notes.Split('\n'))
        {
            if (!rawLine.Contains(assetName, StringComparison.OrdinalIgnoreCase))
                continue;

            foreach (string token in rawLine.Split([' ', '`', ':', '\t', '\r', '*', '-'], StringSplitOptions.RemoveEmptyEntries))
            {
                string? parsed = ParseSha256Digest(token);
                if (parsed is not null)
                    return parsed;
            }
        }
        return null;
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

    private static HttpClient CreateHttpClient(
        ProxyServerConfig? proxy,
        TimeSpan connectTimeout,
        TimeSpan overallTimeout,
        bool isJsonApi)
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = isJsonApi
                ? (DecompressionMethods.GZip | DecompressionMethods.Deflate)
                : DecompressionMethods.None,
            ConnectTimeout = connectTimeout
        };

        if (proxy is not null && proxy.Protocol.UsesTls())
        {
            handler.UseProxy = false;
            handler.ConnectCallback = (context, token) =>
                ProxyTunnel.OpenUpdateStreamAsync(proxy, context.DnsEndPoint, token);
        }
        else if (proxy is not null && !string.IsNullOrWhiteSpace(proxy.Host) && proxy.Port is > 0 and < 65536)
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
            Timeout = overallTimeout
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"PidRoute/{GetCurrentVersionString()}");
        client.DefaultRequestHeaders.Accept.ParseAdd(isJsonApi ? "application/vnd.github+json" : "application/octet-stream, */*");
        return client;
    }

    private static async Task<string> FetchStringWithProxyFallbackAsync(
        string url,
        ProxyServerConfig? preferredProxy,
        CancellationToken ct)
    {
        Exception? proxyError = null;
        if (preferredProxy is not null)
        {
            for (int attempt = 1; attempt <= 2; attempt++)
            {
                try
                {
                    using var proxiedClient = CreateHttpClient(preferredProxy, TimeSpan.FromSeconds(12), TimeSpan.FromSeconds(18), isJsonApi: true);
                    using var resp = await proxiedClient.GetAsync(url, ct).ConfigureAwait(false);
                    resp.EnsureSuccessStatusCode();
                    return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    proxyError = ex;
                    if (attempt < 2)
                        await Task.Delay(500, ct).ConfigureAwait(false);
                }
            }
        }

        try
        {
            using var directClient = CreateHttpClient(null, TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(12), isJsonApi: true);
            using var directResp = await directClient.GetAsync(url, ct).ConfigureAwait(false);
            directResp.EnsureSuccessStatusCode();
            return await directResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        }
        catch (Exception directEx) when (!ct.IsCancellationRequested && proxyError is not null)
        {
            throw new HttpRequestException(
                $"Proxy ({preferredProxy!.Host}:{preferredProxy.Port}) failed: {proxyError.Message}; Direct fallback failed: {directEx.Message}",
                proxyError);
        }
    }

    private static async Task DownloadWithResumableFallbacksAsync(
        string url,
        string destinationPartFile,
        long expectedBytes,
        ProxyServerConfig? preferredProxy,
        Action<int>? onProgressPercent,
        CancellationToken ct,
        string? customStageDir = null)
    {
        var errors = new List<string>();

        // 1. Primary Channel: Configured local/upstream proxy with 15s connect timeout & 3 HTTP Range resume attempts
        if (preferredProxy is not null)
        {
            using var proxiedClient = CreateHttpClient(
                preferredProxy,
                connectTimeout: TimeSpan.FromSeconds(15),
                overallTimeout: TimeSpan.FromMinutes(10),
                isJsonApi: false);

            for (int attempt = 1; attempt <= 3; attempt++)
            {
                try
                {
                    await StreamDownloadResumableOnceAsync(
                        proxiedClient,
                        url,
                        destinationPartFile,
                        expectedBytes,
                        onProgressPercent,
                        ct).ConfigureAwait(false);
                    if (customStageDir is null)
                        AppLogger.Shared.Info($"[Updater] Downloaded release asset via proxy {preferredProxy.Host}:{preferredProxy.Port} (attempt {attempt})");
                    return;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    if (customStageDir is null)
                        AppLogger.Shared.Warn($"[Updater] Proxy download attempt {attempt}/3 ({preferredProxy.Host}:{preferredProxy.Port}) failed: {ex.Message}");
                    if (attempt == 3)
                        errors.Add($"Proxy {preferredProxy.Host}:{preferredProxy.Port}: {ex.Message}");
                    else
                        await Task.Delay(750 * attempt, ct).ConfigureAwait(false);
                }
            }
        }

        // 2. Secondary Channel: Direct official GitHub CDN (with Range resume from any bytes already downloaded!)
        try
        {
            using var directClient = CreateHttpClient(
                proxy: null,
                connectTimeout: TimeSpan.FromSeconds(8),
                overallTimeout: TimeSpan.FromMinutes(8),
                isJsonApi: false);

            await StreamDownloadResumableOnceAsync(
                directClient,
                url,
                destinationPartFile,
                expectedBytes,
                onProgressPercent,
                ct).ConfigureAwait(false);
            return;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            errors.Add($"Direct GitHub: {ex.Message}");
        }

        // 3. Tertiary Channel: Domestic CDN mirrors (ONLY for official PidRoute GitHub release URLs;
        // output is strictly verified against official GitHub SHA-256 digest before use!)
        if (url.StartsWith(OfficialReleaseDownloadPrefix, StringComparison.OrdinalIgnoreCase))
        {
            using var mirrorClient = CreateHttpClient(
                proxy: null,
                connectTimeout: TimeSpan.FromSeconds(10),
                overallTimeout: TimeSpan.FromMinutes(8),
                isJsonApi: false);

            foreach (string prefix in DomesticMirrorPrefixes)
            {
                string mirrorUrl = prefix + url;
                try
                {
                    await StreamDownloadResumableOnceAsync(
                        mirrorClient,
                        mirrorUrl,
                        destinationPartFile,
                        expectedBytes,
                        onProgressPercent,
                        ct).ConfigureAwait(false);
                    return;
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    errors.Add($"Mirror ({new Uri(prefix).Host}): {ex.Message}");
                }
            }
        }

        throw new HttpRequestException(string.Join(" | ", errors));
    }

    internal static async Task StreamDownloadResumableOnceAsync(
        HttpClient client,
        string url,
        string destinationPartFile,
        long expectedBytes,
        Action<int>? onProgressPercent,
        CancellationToken ct)
    {
        long existingLen = 0;
        if (File.Exists(destinationPartFile))
        {
            existingLen = new FileInfo(destinationPartFile).Length;
            if (expectedBytes > 0 && existingLen == expectedBytes)
            {
                ReportProgressSafe(onProgressPercent, 99);
                return;
            }
            if (expectedBytes > 0 && existingLen > expectedBytes)
            {
                // Corrupt oversized partial file -> reset cleanly
                File.Delete(destinationPartFile);
                existingLen = 0;
            }
        }

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (existingLen > 0)
        {
            req.Headers.Range = new RangeHeaderValue(existingLen, null);
        }

        using var headerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        headerCts.CancelAfter(TimeSpan.FromSeconds(25));
        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, headerCts.Token)
            .ConfigureAwait(false);

        if (resp.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
        {
            if (File.Exists(destinationPartFile))
                File.Delete(destinationPartFile);
            throw new IOException("HTTP 416 Range Not Satisfiable; reset partial download buffer.");
        }

        resp.EnsureSuccessStatusCode();

        // Reject HTML login/anti-hotlink walls immediately so they never corrupt binary .part files
        string? mediaType = resp.Content.Headers.ContentType?.MediaType;
        if (string.Equals(mediaType, "text/html", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Upstream returned text/html instead of binary release package.");
        }

        bool isPartial = resp.StatusCode == HttpStatusCode.PartialContent && existingLen > 0;
        long startOffset = isPartial ? existingLen : 0;
        long? contentLen = resp.Content.Headers.ContentLength;
        long totalLen = contentLen.HasValue ? (startOffset + contentLen.Value) : expectedBytes;

        await using var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var fileStream = new FileStream(
            destinationPartFile,
            isPartial ? FileMode.Append : FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            65536,
            useAsync: true);

        byte[] buffer = new byte[65536];
        long downloaded = startOffset;
        int lastPercent = -1;

        while (true)
        {
            // Per-chunk 30s stall watchdog prevents hung TCP sockets from stalling indefinitely
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(TimeSpan.FromSeconds(30));

            int n = await netStream.ReadAsync(buffer, readCts.Token).ConfigureAwait(false);
            if (n <= 0) break;

            await fileStream.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
            downloaded += n;

            if (totalLen > 0)
            {
                int pct = (int)Math.Clamp((downloaded * 100L) / totalLen, 0, 99);
                if (pct != lastPercent)
                {
                    lastPercent = pct;
                    ReportProgressSafe(onProgressPercent, pct);
                }
            }
        }

        await fileStream.FlushAsync(ct).ConfigureAwait(false);

        if (totalLen > 0 && downloaded < totalLen)
        {
            throw new IOException($"Download stream ended prematurely ({downloaded}/{totalLen} bytes).");
        }
    }

    private static void ReportProgressSafe(Action<int>? callback, int percent)
    {
        if (callback is null) return;
        try { callback(percent); } catch { }
    }
}
