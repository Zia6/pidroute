using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using PidRoute.Core.Updates;

namespace PidRoute.Core.Diagnostics;

internal static class UpdateChecks
{
    public static async Task RunAsync(Action<bool, string> check)
    {
        using (var document = new StreamReader(ClientPage.Open()))
        {
            var html = document.ReadToEnd();
            check(html.Contains("updBtnDownload") && html.Contains("id=\"rulesContainer\"") &&
                  html.Contains("const probeInfo =") && !html.Contains("src=\"proxy-probes.js\"") &&
                  html.Contains("const routeCheckView =") && html.Contains(".check-verdict") &&
                  html.Contains("const ruleEdits =") && html.Contains("#ruleChangeNotice") &&
                  !html.Contains("src=\"rule-edits.js\"") && !html.Contains("href=\"rule-edits.css\"") &&
                  html.Contains("const ruleImpact =") && html.Contains(".impact-row") &&
                  !html.Contains("src=\"route-checks.js\"") && !html.Contains("href=\"route-checks.css\"") &&
                  html.Contains("const trafficView =") && html.Contains(".traffic-chart") &&
                  !html.Contains("src=\"traffic.js\"") && !html.Contains("href=\"traffic.css\"") &&
                  ClientPage.IsDocument(ClientPage.Url) && !ClientPage.IsDocument("about:blank") &&
                  !ClientPage.IsDocument(ClientPage.Url + "?page=1") && !ClientPage.IsDocument(null),
                "Packaged UI is embedded and the native bridge accepts only its exact document");
        }
        check(ClientPage.CanOpenLink("https://github.com/Zia6/pidroute/releases/tag/v1.2.3") &&
              ClientPage.CanOpenLink("https://zia6.github.io/pidroute/") &&
              !ClientPage.CanOpenLink("https://github.com/Zia6/pidroute-copy") &&
              !ClientPage.CanOpenLink("https://example.org/pidroute/") &&
              !ClientPage.CanOpenLink("http://github.com/Zia6/pidroute"),
            "External links are confined to project HTTPS locations");

        var directory = Directory.CreateTempSubdirectory("PidRoute_Upgrade_");
        try
        {
            byte[] payload = "test package"u8.ToArray();
            string hash = Convert.ToHexString(SHA256.HashData(payload));
            const string file = "PidRoute-Setup-v1.2.3-x64.exe";
            const string root = "https://github.com/Zia6/pidroute/releases/download/v1.2.3/";
            var available = new UpdateCheckResult(true, true, "1.1.0", "1.2.3", "", "", file, root + file,
                payload.Length, hash, true);
            check(UpdateService.MatchesSelection(available, "1.2.3", "sha256:" + hash.ToLowerInvariant()) &&
                  !UpdateService.MatchesSelection(available, "1.2.4", hash) &&
                  !UpdateService.MatchesSelection(available, "1.2.3", new string('1', 64)),
                "An update request is bound to the displayed release version and package digest");
            check(!UpdateService.IsOfficialPackage(available with { IsInstalledEdition = false }) &&
                  !UpdateService.IsOfficialPackage(available with { AssetName = "other.exe" }) &&
                  !UpdateService.IsOfficialPackage(available with { AssetDownloadUrl = "https://example.org/" + file }) &&
                  !UpdateService.IsOfficialPackage(available with { ExpectedSha256 = null }) &&
                  !UpdateService.IsOfficialPackage(available with { AssetSizeBytes = 0 }) &&
                  !UpdateService.IsOfficialPackage(available with { LatestVersion = "1.2" }),
                "Wrong edition, filename, origin, size or missing checksum make an update ineligible");
            var path = Path.Combine(directory.FullName, file);
            File.WriteAllBytes(path, payload);
            bool good = UpdateService.IsPrepared(available, directory.FullName);
            // No HTTP server, process launch or installation required for a cache hit.
            var cached = await UpdateService.DownloadAndVerifyUpdateAsync(available, null, null,
                new CancellationToken(canceled: true), directory.FullName);
            File.WriteAllBytes(path, new byte[payload.Length]);
            check(good && cached == path && !UpdateService.IsPrepared(available, directory.FullName),
                "Download-only packages are reusable offline and same-size cache changes invalidate readiness");

            var elevated = UpdateService.StartInfo(path, installed: true, engineRunning: false, elevated: true);
            var standard = UpdateService.StartInfo(path, installed: true, engineRunning: true, elevated: false);
            var portable = UpdateService.StartInfo(path, installed: false, engineRunning: false, elevated: false);
            check(!elevated.UseShellExecute && string.IsNullOrEmpty(elevated.Verb) &&
                  elevated.Arguments.Contains("/KEEPSTOPPED") && elevated.Arguments.Contains("/NOCLOSEAPPLICATIONS") &&
                  standard.UseShellExecute && standard.Verb == "runas" && !standard.Arguments.Contains("/KEEPSTOPPED"),
                "Only explicit installed upgrades from a standard process request Windows consent, pause state is preserved");
            check(!portable.UseShellExecute && portable.ArgumentList.SequenceEqual(["--relaunch", "--wait-for-instance", "--keep-stopped"]) &&
                  UpdateService.StartInfo(path, false, true, true).ArgumentList.Contains("--autostart"),
                "Portable restart uses the app directly and waits for the instance without an elevation request");
            CheckPortable(check, directory.FullName);
        }
        finally { directory.Delete(true); }
    }

    private static void CheckPortable(Action<bool, string> check, string directory)
    {
        string target = Path.Combine(directory, "PidRoute.exe");
        string current = Environment.ProcessPath!;
        string version = UpdateService.GetCurrentVersionString();
        // Under a framework runner the host might be dotnet.exe. Use the product
        // assembly for version metadata when no PidRoute apphost was started.
        if (FileVersionInfo.GetVersionInfo(current).ProductName != "PidRoute")
            current = Path.Combine(AppContext.BaseDirectory, "PidRoute.dll");

        using var buffer = new FileStream(Path.Combine(directory, "portable.zip"), FileMode.CreateNew, FileAccess.ReadWrite);
        using (var source = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            source.CreateEntryFromFile(current, "PidRoute/PidRoute.exe", CompressionLevel.NoCompression);
            foreach (string driver in new[] { "WinDivert.dll", "WinDivert64.sys" })
            {
                string file = Path.Combine(directory, driver);
                File.WriteAllText(file, "test driver " + driver);
                source.CreateEntryFromFile(file, "PidRoute/" + driver, CompressionLevel.NoCompression);
            }
        }
        buffer.Position = 0;
        using var archive = new ZipArchive(buffer, ZipArchiveMode.Read);
        var initial = "original"u8.ToArray();
        File.WriteAllBytes(target, initial);
        bool IsOriginal() => new FileInfo(target).Length == initial.Length && File.ReadAllBytes(target).SequenceEqual(initial);
        bool failed = false;
        try { PortableUpdate.Apply(archive, target, version, () => throw new IOException("Failed to restart.")); }
        catch (IOException) { failed = true; }
        check(failed && IsOriginal() && Directory.GetFiles(directory, "*.tmp").Length == 0,
            "Failed portable restart restores the old program without starting a process");

        bool wrong = false;
        try { PortableUpdate.Apply(archive, target, "0.0.0", () => { }); }
        catch (InvalidDataException) { wrong = true; }
        check(wrong && IsOriginal(), "A mismatched product version cannot replace a portable program");
        bool started = false;
        PortableUpdate.Apply(archive, target, version, () => started = true);
        check(started && File.ReadAllBytes(target + ".previous").SequenceEqual(initial) &&
              new FileInfo(target).Length == new FileInfo(current).Length,
            "Portable update stages an exact release file and retains the previous program");
        File.WriteAllText(Path.Combine(directory, "WinDivert.dll"), "changed");
        bool rejected = false;
        try { PortableUpdate.Apply(archive, target, version, () => { }); }
        catch (InvalidOperationException) { rejected = true; }
        check(rejected, "A changed driver requires a full portable package instead of an incomplete upgrade");
    }
}
