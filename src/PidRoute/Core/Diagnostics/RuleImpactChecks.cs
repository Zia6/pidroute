using System.Text.Json;
using PidRoute.Core.Routing;

namespace PidRoute.Core.Diagnostics;

internal static class RuleImpactChecks
{
    internal static void Run(Action<bool, string> check)
    {
        var settings = SelfTestSuite.SettingsWithTestProxy();
        var original = settings.Proxies.Single();
        original.Name = "Work";
        var secondary = original.DeepClone();
        secondary.Id = "different";
        var third = original.DeepClone();
        third.Id = "third";
        settings.Proxies.AddRange([secondary, third]);
        var source = new AppRule
        {
            ProcessName = "git.exe", Launcher = "Code.exe", TargetDomains = "git.example", TargetPorts = "443",
            Action = RuleAction.Proxy, ProxyId = original.Id
        };
        settings.ActiveRules = [source];
        check(RuleImpact.Preview(settings, []).Total == 0, "Empty suites are not labelled as passing drafts");
        var input = new RoutePreviewRequest("git.exe", ["Code.exe"], "192.0.2.7", 443, Host: "git.example");
        RouteChecks.Add(settings, input);
        RouteChecks.Add(settings, input with { Parents = ["pwsh.exe"] });
        RouteChecks.Add(settings, input with { Address = "2001:db8::7", Port = 80 });
        var swapped = source.DeepClone();
        swapped.Launcher = "pwsh.exe";
        var explained = RoutePreview.TryCreate(input, settings, _ => null, out _);
        var compact = RoutePreview.TryCreate(input, settings, _ => null, out _, includeTrace: false);
        check(explained is { Steps.Count: > 0 } && compact is { Steps.Count: 0 } &&
              explained.Action == compact.Action && explained.PrimaryProxyId == compact.PrimaryProxyId &&
              explained.RuleId == compact.RuleId && explained.Reason == compact.Reason,
            "Batched checks omit the rule trace while preserving the detailed preview decision");
        var snapshot = JsonSerializer.Serialize(settings);
        var revision = settings.Revision;
        var impact = RuleImpact.Preview(settings, [swapped]);
        check(impact is { Total: 3, PassingBefore: 3, PassingAfter: 1, Regressions: 2, Fixes: 0 } &&
              impact.Changes is [
                  { Index: 1, Kind: RuleChangeKind.Regression, Before.Action: RuleAction.Proxy, After.Action: RuleAction.Direct },
                  { Index: 2, Kind: RuleChangeKind.Regression, Before.Action: RuleAction.Direct, After.Action: RuleAction.Proxy }
              ], "Draft preview identifies both launcher changes and preserves original check numbers");
        check(settings.Revision == revision && JsonSerializer.Serialize(settings) == snapshot &&
              ReferenceEquals(settings.ActiveRules.Single(), source) && swapped.MatchScope is null &&
              !JsonSerializer.Serialize(impact).Contains(original.Id),
            "Impact preview does not mutate settings, drafts or the saved suite and never exposes internal IDs");

        var renamed = source.DeepClone();
        renamed.DisplayName = "Only a label";
        check(RuleImpact.Preview(settings, [renamed]) is { PassingAfter: 3, Changes.Count: 0 },
            "A rename cannot produce a spurious impact");
        var wrong = source.DeepClone();
        wrong.ProxyId = secondary.Id;
        check(RuleImpact.Preview(settings, [wrong]).Changes.Single() is
              { Kind: RuleChangeKind.Regression, After.Status: RouteCheckStatus.ChangedProxy },
            "Same-label proxies are compared by identity before saving");
        settings.ActiveRules = [wrong];
        var again = wrong.DeepClone();
        again.ProxyId = third.Id;
        check(RuleImpact.Preview(settings, [again]) is { Regressions: 0, Fixes: 0,
                Changes: [{ Index: 1, Kind: RuleChangeKind.Different, After.Status: RouteCheckStatus.ChangedProxy }] },
            "Switching between two different wrong primaries is visible without counting a new regression");
        var restored = RuleImpact.Preview(settings, [source]);
        check(restored is { PassingBefore: 2, PassingAfter: 3, Regressions: 0, Fixes: 1,
                Changes: [{ Kind: RuleChangeKind.Fixed }] },
            "A fixed route is distinguished from a newly broken route");
        var block = new AppRule { ProcessName = "git.exe", Action = RuleAction.Block };
        check(RuleImpact.Preview(settings, [block, source]) is { PassingAfter: 0, Regressions: 2, Changes.Count: 3 },
            "A draft inserted above an existing rule uses actual first-match priority");
        var missing = source.DeepClone();
        missing.ProxyId = "unknown";
        check(RuleImpact.Preview(settings, [missing]).Changes.Single().After is
            { Status: RouteCheckStatus.Unavailable, Action: RuleAction.Block },
            "An unresolved proxy is not treated as a deliberate blocked route");
        try
        {
            var broken = source.DeepClone();
            broken.TargetPorts = "0";
            _ = RuleImpact.Preview(settings, [broken]);
            check(false, "Invalid draft passed impact validation");
        }
        catch (RuleFieldFormatException e)
        {
            check(e.Field == "targetPorts" && settings.ActiveRules.Single().ProxyId == secondary.Id,
                "Rule validation identifies the same bad field without committing the draft");
        }
    }
}
