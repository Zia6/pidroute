using System.Text;
using System.Text.Json;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class ProfileChecks
{
    public static void Run(Action<bool, string> check)
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        var primary = settings.Proxies.Single();
        primary.Host = "private-host.invalid";
        primary.Username = "private-account";
        primary.EncryptedPassword = "dpapi:private-secret";
        primary.Password = "private-password";
        primary.Name = "Office";
        var profile = settings.GetActiveProfile();
        profile.Rules =
        [
            new() { DisplayName = "Git", ExecutablePath = @"C:\Tools\git.exe", IncludeSpawned = false,
                TargetNetworks = "10.0.0.0/8", TargetPorts = "443", ProxyId = primary.Id, IconDataUrl = "private-icon" },
            new() { DisplayName = "Toolchain", MatchScope = RuleMatchScope.Directory, DirectoryPrefix = @"C:\Tools", Enabled = false },
            new() { DisplayName = "Local", ProcessName = "helper.exe", Action = RuleAction.Direct }
        ];
        var package = RuleProfileFile.FromActiveProfile(settings);
        var encoded = package.Encode();
        var json = Encoding.UTF8.GetString(encoded);
        check(!json.Contains("private-") && !json.Contains("dpapi") && !json.Contains(primary.Id)
              && !json.Contains(profile.Rules[0].Id) && !json.Contains("password", StringComparison.OrdinalIgnoreCase),
            "Rule export omits proxy addresses, credentials, icons, profile IDs and rule IDs");

        var directory = Directory.CreateTempSubdirectory("PidRoute_Profile_");
        try
        {
            var path = Path.Combine(directory.FullName, "office.pidroute.json");
            File.WriteAllText(path, "prior export");
            package.Write(path);
            using var stream = File.OpenRead(path);
            var loaded = RuleProfileFile.Read(stream);
            var local = new ProxyServerConfig { Id = "new", Name = "Office" };
            settings.Proxies.Add(local);
            var imported = loaded.Bind(settings, "Work copy", primary.Id, [local.Id]);
            check(imported.Id != profile.Id && settings.ActiveProfileId == profile.Id && settings.Profiles.Count == 1 &&
                  imported.Rules.All(r => profile.Rules.All(old => old.Id != r.Id)) &&
                  imported.Rules[0] is { IncludeSpawned: false, ProxyId: "new", TargetPorts: "443", TargetNetworks: "10.0.0.0/8" }
                  && imported.Rules[1] is { Enabled: false, MatchScope: RuleMatchScope.Directory, ProxyId: "default" }
                  && imported.Rules[2].Action == RuleAction.Direct && imported.DefaultProxyId == primary.Id,
                "Imported rules keep order and conditions, use new IDs and explicit local bindings without switching");
            check(Reject(() => loaded.Bind(settings, "Work", primary.Id, ["other"])) &&
                  Reject(() => loaded.Bind(settings, "Work", primary.Id, [])) &&
                  Reject(() => loaded.Bind(settings, profile.Name, primary.Id, [local.Id])) &&
                  Reject(() => loaded.Bind(settings, "Work", null, [local.Id])),
                "Profile binding rejects stale nodes, silently omitted defaults and duplicate names");
        }
        finally { directory.Delete(true); }

        bool Invalid(string content) => Reject(() => RuleProfileFile.Read(new MemoryStream(Encoding.UTF8.GetBytes(content))));
        check(Invalid(json.Replace("\"version\": 1", "\"version\": 7")) &&
              Invalid(json.Replace("\"name\": \"Git\"", "\"name\": \"Git\", \"password\": \"x\"")) &&
              Invalid(json.Replace("\"enabled\": true,", "")) &&
              Invalid(json.Replace("\"443\"", "\"70000\"")) &&
              Invalid(json.Replace("\"proxySlot\": 0", "\"proxySlot\": 99")) &&
              Invalid(json.Replace("\"ExactPath\"", "65")) &&
              Invalid(json.Replace(@"C:\\Tools\\git.exe", @"\\\\server\\share\\foo.exe")) &&
              Invalid("{\"rules\": [null]}") && Invalid(new string(' ', RuleProfileFile.MaxBytes + 1)),
            "Untrusted profiles reject unknown fields and versions, malformed targets, remote paths and oversized input");
    }

    private static bool Reject(Action action)
    {
        try { action(); return false; }
        catch (Exception ex) when (ex is InvalidDataException or FormatException or JsonException)
        {
            return true;
        }
    }
}
