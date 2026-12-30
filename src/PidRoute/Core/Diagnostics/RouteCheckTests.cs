using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class RouteCheckTests
{
    internal static void Run(Action<bool, string> check)
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        var primary = settings.Proxies.Single();
        primary.Name = "Private node";
        var rule = new AppRule
        {
            DisplayName = "Git from an IDE", ProcessName = "git.exe", Action = RuleAction.Proxy,
            Launcher = "Code.exe", TargetPorts = "443", ProxyId = primary.Id
        };
        settings.ActiveRules = [rule];
        string[] parents = [@"C:\Private\Code.exe"];
        var request = new RoutePreviewRequest("git.exe", parents, "192.0.2.10", 443, Host: "Private.Example.");
        var direct = request with { Parents = ["pwsh.exe"] };
        check(RouteChecks.Add(settings, request).Ok && RouteChecks.Add(settings, direct).Ok &&
              RouteChecks.Run(settings) is [{ Expected: RuleAction.Proxy, Status: RouteCheckStatus.Match },
                  { Expected: RuleAction.Direct, Status: RouteCheckStatus.Match }],
            "Offline checks distinguish the same program under two different launchers");
        check(RouteChecks.Add(settings, request with
            { Program = "GIT.EXE", Parents = ["C:/Private/code.exe"], Host = "private.example" }) == (false, "Duplicate"),
            "Equivalent names, slash styles and normalized domains do not create a duplicate check");
        check(!RouteChecks.Add(settings, request with { Address = "bad" }).Ok && RouteChecks.Count(settings) == 2,
            "Invalid input never becomes a passing baseline");

        parents[0] = "changed";
        var copy = settings.DeepClone();
        copy.LocalRouteChecks[0].Input.Parents![0] = "other.exe";
        check(RouteChecks.Run(settings)[0].Status == RouteCheckStatus.Match &&
              RouteChecks.Run(copy)[0].Status == RouteCheckStatus.ChangedAction,
            "Stored paths are independent of the request and of later edits to a transaction copy");
        rule.DisplayName = "Renamed rule";
        primary.Name = "Renamed proxy";
        check(RouteChecks.Run(settings).All(row => row.Status == RouteCheckStatus.Match),
            "Rule and proxy label changes preserve a saved route");
        var other = primary.DeepClone();
        other.Id = "different-node";
        settings.Proxies.Add(other);
        rule.ProxyId = other.Id;
        check(RouteChecks.Run(settings)[0].Status == RouteCheckStatus.ChangedProxy,
            "A different primary proxy is detected even with identical labels");
        rule.ProxyId = "missing";
        check(RouteChecks.Run(settings)[0] is { Actual: RuleAction.Block, Status: RouteCheckStatus.Unavailable } &&
              !RouteChecks.Add(settings, request with { Parents = ["Code.exe"], Address = "192.0.2.11" }).Ok,
            "Missing proxy blocks are not accepted as a valid block baseline");
        rule.ProxyId = primary.Id;
        var unexpected = new AppRule { DisplayName = "Unexpected", ProcessName = "git.exe", Action = RuleAction.Block };
        settings.ActiveRules.Insert(0, unexpected);
        check(RouteChecks.Run(settings).All(row => row.Status == RouteCheckStatus.ChangedAction),
            "Checks find a newly shadowed action after reordering");
        settings.ActiveRules.RemoveAt(0);

        var exported = Encoding.UTF8.GetString(RuleProfileFile.FromActiveProfile(settings).Encode());
        check(!exported.Contains("private.example") && !exported.Contains("192.0.2.10") &&
              !exported.Contains("Private") && !exported.Contains("localRouteChecks", StringComparison.OrdinalIgnoreCase),
            "Portable profiles exclude saved checks and their program paths and targets");

        var profile = settings.ActiveProfileId;
        var id = settings.LocalRouteChecks[0].Id;
        settings.Profiles.Add(new() { Id = "other", Name = "Other" });
        settings.ActiveProfileId = "other";
        check(RouteChecks.Run(settings).Count == 0 && !RouteChecks.Remove(settings, id).Ok,
            "A different profile cannot read or remove another profile's checks");
        settings.ActiveProfileId = profile;
        var pruned = settings.DeepClone();
        pruned.Profiles.RemoveAt(0);
        pruned.EnsureValidStructure();
        check(pruned.LocalRouteChecks.Count == 0, "Deleting a profile also removes its local checks");
        var bounded = JsonSettingsStore.CreateCleanDefaults();
        for (int i = 1; i <= RouteChecks.PerProfileLimit; i++)
            RouteChecks.Add(bounded, direct with { Port = i });
        check(RouteChecks.Count(bounded) == 64 && RouteChecks.Add(bounded, direct) == (false, "Limit"),
            "The per-profile limit bounds manual route check storage");

        var end = request with { Parents = ["Code.exe"], Address = "127.0.0.1", Port = primary.Port };
        check(RouteChecks.Add(settings, end).Ok && RouteChecks.Run(settings)[^1] is
            { Actual: RuleAction.Direct, Reason: "Upstream" },
            "Offline checks and real routing share upstream endpoint exclusions");
        var dir = Directory.CreateTempSubdirectory("PidRoute-route-checks-");
        try
        {
            var path = Path.Combine(dir.FullName, "saved.json");
            var store = new JsonSettingsStore(path);
            check(store.Save(settings).Ok && RouteChecks.Run(store.Load().Settings).All(x => x.Status == RouteCheckStatus.Match) &&
                  RouteChecks.Count(store.Load().Settings) == 3, "Explicit checks survive native settings save and reload");

            (int Exit, string Line) Run(params string[] args)
            {
                using var output = new StringWriter();
                int exit = RouteCheckCommand.Run(args, output);
                return (exit, output.ToString());
            }
            (int Exit, string Line) Verify() => Run("--check-routes", "--settings", path);
            string original = File.ReadAllText(path);
            string backup = File.ReadAllText(path + ".bak");
            var report = Verify();
            using var summary = JsonDocument.Parse(report.Line);
            check(report.Exit == 0 && summary.RootElement.GetProperty("passed").GetInt32() == 3 &&
                  !new[] { "192.0.2", "Private", "Code.exe", "git.exe", primary.Id, primary.Name }
                    .Any(value => report.Line.Contains(value, StringComparison.OrdinalIgnoreCase)) &&
                  File.ReadAllText(path) == original && File.ReadAllText(path + ".bak") == backup,
                "CLI output is read-only and omits local program, account, node and destination identifiers");

            bool Reject(Action<JsonObject> mutate)
            {
                var malformed = JsonNode.Parse(original)!.AsObject();
                mutate(malformed);
                File.WriteAllText(path, malformed.ToJsonString());
                return Verify() is { Exit: 2 } failed && failed.Line.Contains("InvalidSettings");
            }
            check(Reject(o => o["localRouteChecks"]![1]!.AsObject().Remove("expected")) &&
                  Reject(o => o["localRouteChecks"]![0]!.AsObject().Remove("proxyId")),
                "Missing expectations or primary identity cannot default to a pass");
            check(Reject(o => o["profiles"]!.AsArray().Add(o["profiles"]![0]!.DeepClone())) &&
                  Reject(o => o["localRouteChecks"]!.AsArray().Add(o["localRouteChecks"]![0]!.DeepClone())) &&
                  Reject(o => o["proxies"]!.AsArray().Add(o["proxies"]![0]!.DeepClone())),
                "An ambiguous profile, check or proxy identity rejects the whole CLI input");
            check(Reject(o =>
            {
                var list = o["localRouteChecks"]!.AsArray();
                while (list.Count <= RouteChecks.PerProfileLimit)
                {
                    var next = list[0]!.DeepClone();
                    next["id"] = Guid.NewGuid();
                    list.Add(next);
                }
            }), "Oversized suites are rejected before running any partial checks");
            File.WriteAllText(path, original);
            settings.ActiveRules.Insert(0, unexpected);
            check(store.Save(settings).Ok && Verify() is { Exit: 1 } mismatch && mismatch.Line.Contains("ChangedAction"),
                "CLI returns 1 for changed actions");
            settings.LocalRouteChecks.Clear();
            check(store.Save(settings).Ok && Verify() is { Exit: 2 } empty && empty.Line.Contains("NoChecks"),
                "An empty suite cannot report a green build");
            File.WriteAllText(path, """{"private-path":""");
            check(Verify().Exit == 2 && !Verify().Line.Contains("private-path") &&
                  File.ReadAllText(path) == """{"private-path":""" && Run("--check-routes", "--bad").Exit == 2,
                "Malformed files and invalid command arguments never trigger recovery, disclosure or a UI fallback");
            File.Delete(path);
            check(Verify().Exit == 2 && !File.Exists(path), "The headless command never restores a missing primary from backup");
        }
        finally { dir.Delete(recursive: true); }
        check(RouteChecks.Remove(settings, id).Error == "Stale" && RouteChecks.Remove(copy, id).Ok &&
              RouteChecks.Count(copy) == 1, "Removing a saved check is exact and stale IDs are rejected");
    }
}
