using System.Text.Json;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class RuleEditChecks
{
    private sealed class Store : ISettingsStore
    {
        public string SettingsFilePath => "";
        public SettingsLoadResult Load() => throw new NotSupportedException();
        internal bool Fail { get; set; }
        internal int Writes { get; private set; }

        public SettingsSaveResult Save(AppSettings settings)
        {
            Writes++;
            return Fail ? new(false, "Disk full") : new(true, null);
        }
    }

    internal static void Run(Action<bool, string> check)
    {
        var initial = SelfTestSuite.SettingsWithTestProxy();
        initial.Proxies[0].Password = "fixture-password";
        initial.Profiles.Add(new() { Id = "other", Name = "Other", Rules = [new() { ProcessName = "other.exe" }] });
        initial.ActiveRules =
        [
            new() { Id = "git", ProcessName = "git.exe", Launcher = "Code.exe", Action = RuleAction.Proxy, TargetPorts = "443" },
            new() { Id = "other-git", ProcessName = "git.exe", Action = RuleAction.Direct }
        ];
        initial.EnsureValidStructure();
        var git = new RoutePreviewRequest("git.exe", ["Code.exe"], "192.0.2.24", 443);
        RouteChecks.Add(initial, git);
        RouteChecks.Add(initial, git with { Parents = ["pwsh.exe"] });

        var edits = new RuleEditHistory();
        var store = new Store();
        string profile = initial.ActiveProfileId;
        RuleEditResult Save(AppSettings current, params AppRule[] rules) =>
            edits.Replace(current, store, current.Revision, profile, rules);
        RuleEditResult Undo(AppSettings current) => edits.Undo(current, store, current.Revision, profile);
        check(edits.Describe(initial) is null && Undo(initial).Changed && store.Writes == 0,
            "No undo can be requested before a successful rule edit");
        check(edits.Replace(initial, store, Guid.NewGuid(), profile, []).Changed &&
              edits.Replace(initial, store, initial.Revision, "other", []).Changed && store.Writes == 0,
            "Rule-only writes reject stale revisions and wrong profiles before writing");

        var storedRules = JsonSerializer.Serialize(initial.ActiveRules);
        var edit = Save(initial, initial.ActiveRules[1]);
        var changed = edit.Settings;
        check(edit.Ok && store.Writes == 1 && changed.ActiveRules is [{ Id: "other-git" }] &&
              changed.Revision != initial.Revision && initial.ActiveRules.Count == 2 &&
              edits.Describe(changed) is { Total: 2, Passed: 1, Changed: 1, Regressions: 1, Fixes: 0 },
            "Deleting an earlier rule records one lost expectation and leaves its input generation unchanged");
        var summary = JsonSerializer.Serialize(edits.Describe(changed));
        check(!summary.Contains("fixture-password") && !summary.Contains("Code.exe") && !summary.Contains("192.0.2."),
            "Rule change summaries contain counts only");
        check(Save(changed, changed.ActiveRules[0].DeepClone()).Unchanged && store.Writes == 1 &&
              edits.Describe(changed) is not null, "Saving an unchanged rule preserves the useful undo slot");
        check(edits.Undo(changed, store, initial.Revision, profile).Changed &&
              edits.Undo(changed, store, changed.Revision, "other").Changed && store.Writes == 1 &&
              edits.Describe(changed) is not null,
            "Out-of-order undo clicks cannot consume a newer change");

        store.Fail = true;
        check(!Save(changed).Ok && edits.Describe(changed) is not null && changed.ActiveRules.Count == 1,
            "A failed save leaves both rules and last undo intact");
        var failedUndo = Undo(changed);
        check(!failedUndo.Ok && failedUndo.Error == "Disk full" && ReferenceEquals(failedUndo.Settings, changed) &&
              edits.Describe(changed) is not null, "An undo can be retried after a storage error");
        store.Fail = false;
        var recovered = Undo(changed);
        var restored = recovered.Settings;
        check(recovered.Ok && JsonSerializer.Serialize(restored.ActiveRules) == storedRules &&
              RouteChecks.Run(restored).All(row => row.Status == RouteCheckStatus.Match) &&
              restored.GetActiveProfile().Rules[0] != initial.ActiveRules[0],
            "Undo restores exact order, identity, conditions and route decisions on an isolated generation");
        check(restored.Profiles.Single(p => p.Id == "other").Rules.Single().ProcessName == "other.exe" &&
              restored.Proxies[0].Password == "fixture-password" && restored.LocalRouteChecks.Count == 2,
            "Rule undo preserves other profiles, credentials and local checks");
        check(edits.Describe(restored) is null && Undo(restored).Changed && store.Writes == 4,
            "Successful undo consumes the slot without introducing a redo loop");

        var reversed = Save(restored, restored.ActiveRules[1], restored.ActiveRules[0]).Settings;
        var empty = Save(reversed).Settings;
        var backOne = Undo(empty).Settings;
        check(backOne.ActiveRules is [{ Id: "other-git" }, { Id: "git" }] && edits.Describe(backOne) is null,
            "Two consecutive edits restore only the immediately previous order, including an empty active list");
        var corrected = Save(backOne, initial.ActiveRules.ToArray()).Settings;
        check(edits.Describe(corrected) is { Total: 2, Passed: 2, Fixes: 1, Regressions: 0 },
            "The rule notice counts a restored expectation separately");
        var next = corrected.DeepClone();
        check(Undo(next).Changed && edits.Describe(corrected) is null,
            "A new settings generation invalidates the undo slot even for the same profile");
        var toggled = corrected.ActiveRules[0].DeepClone();
        toggled.Enabled = false;
        var paused = Save(corrected, toggled, corrected.ActiveRules[1]).Settings;
        paused.ActiveProfileId = "other";
        check(Undo(paused).Changed && edits.Describe(paused) is null,
            "A switched profile cannot restore another profile's list");
        var childDraft = initial.GetActiveProfile().DeepClone();
        var plan = ChildDirectPlan.Describe(childDraft, "", "helper.exe", "Code.exe");
        plan.ApplyTo(childDraft, "helper.exe", "Helper", null);
        var child = Save(initial, childDraft.Rules.ToArray());
        check(child.Ok && child.Settings.ActiveRules[0] is { Launcher: "Code.exe", Action: RuleAction.Direct } &&
              JsonSerializer.Serialize(Undo(child.Settings).Settings.ActiveRules) == storedRules,
            "The child-process direct shortcut can be undone without disturbing existing rules");
        var invalid = initial.ActiveRules[0].DeepClone();
        invalid.TargetPorts = "0";
        int count = store.Writes;
        try
        {
            Save(initial, invalid);
            check(false, "Invalid rule change accepted");
        }
        catch (RuleFieldFormatException ex)
        {
            check(ex.Field == "targetPorts" && store.Writes == count && edits.Describe(initial) is null,
                "Field validation runs before disk writes or undo creation");
        }
    }

    // A v0.9.0-shaped settings file with neither transport nor newer filters.
    // Use the self-test's private directory, never the user's actual profile.
    internal static void TestOlderSettings(string testRoot, Action<bool, string> check)
    {
        string appData = Path.Combine(testRoot, "legacy09");
        string folder = Path.Combine(appData, "PidRoute");
        Directory.CreateDirectory(folder);
        string file = Path.Combine(folder, "settings.json");
        const string json = """
            {
              "schemaVersion": 3, "language": "en", "autoStartEngine": false, "autoCheckUpdates": false,
              "activeProfileId": "office", "defaultProxyId": "local",
              "proxies": [
                { "id": "local", "name": "Office", "host": "127.0.0.1", "port": 17891,
                  "protocol": "Http", "backupProxyId": "reserve" },
                { "id": "reserve", "name": "Backup", "host": "127.0.0.1", "port": 17892, "protocol": "Socks5" }
              ],
              "profiles": [
                { "id": "home", "name": "Home", "rules": [] },
                { "id": "office", "name": "Office", "defaultProxyId": "local",
                  "rules": [{ "id": "git", "displayName": "Git", "processName": "git.exe",
                    "action": "Proxy", "proxyId": "local", "targetPorts": "443", "includeSpawned": false }]
                }
              ]
            }
            """;
        File.WriteAllText(file, json);
        var store = new JsonSettingsStore(appDataRoot: appData);
        var loaded = store.Load();
        var before = loaded.Settings;
        check(!loaded.WasCorruptOrRecovered && File.ReadAllText(file) == json &&
              !File.Exists(store.BackupFilePath) && !JsonSettingsStore.WantsAutomaticRouting(appData) &&
              before.ActiveProfileId == "office" && before.Profiles.Count == 2 && before.Language == "en" &&
              before.Proxies[0].BackupProxyId == "reserve" && !before.AutoCheckUpdates,
            "v0.9.0 settings load without writes, implicit proxy discovery or startup changes");
        var request = new RoutePreviewRequest("git.exe", [], "192.0.2.20", 443);
        var tcp = RoutePreview.TryCreate(request, before, _ => null, out _);
        var udp = RoutePreview.TryCreate(request with { IsUdp = true }, before, _ => null, out _);
        check(tcp is { Action: RuleAction.Proxy, PrimaryProxyId: "local", BackupName: "Backup" } &&
              udp?.Action == RuleAction.Direct && before.ActiveRules is [{ IncludeSpawned: false }],
            "v0.9.0 rules remain TCP only, retain their backup proxy and respect child scope");
        var edits = new RuleEditHistory();
        var removed = edits.Replace(before, store, before.Revision, "office", []);
        check(removed.Ok && store.Load().Settings.ActiveRules.Count == 0 && File.ReadAllText(store.BackupFilePath) == json,
            "First rule change backs up the original v0.9.0 file exactly");
        var undo = edits.Undo(removed.Settings, store, removed.Settings.Revision, "office");
        var reopened = new JsonSettingsStore(appDataRoot: appData).Load();
        var after = reopened.Settings;
        check(undo.Ok && !reopened.WasCorruptOrRecovered && !JsonSettingsStore.WantsAutomaticRouting(appData) &&
              after.ActiveProfileId == "office" && after.Profiles[0].Id == "home" && after.Profiles[0].Rules.Count == 0 &&
              after.ActiveRules is [{ Id: "git", TargetPorts: "443", IncludeSpawned: false, Transport: RuleTransport.Tcp }] &&
              after.Proxies[0].BackupProxyId == "reserve" && !after.AutoStartEngine && !after.AutoCheckUpdates &&
              new RuleEditHistory().Describe(after) is null,
            "v0.9.0 edit, undo and settings reload preserve profiles and startup preferences without persisting undo");
        after.AutoStartEngine = true;
        var plan = StartupPlan.From(["--relaunch", "--keep-stopped"]);
        check(store.Save(after).Ok && JsonSettingsStore.WantsAutomaticRouting(appData) &&
              plan.KeepStopped && !plan.ForceStart && !plan.CanRequestElevation,
            "An explicit paused upgrade does not prompt or erase the older auto-start preference");
    }
}
