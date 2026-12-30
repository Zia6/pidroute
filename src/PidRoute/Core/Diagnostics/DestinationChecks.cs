using System.Net;
using System.Text.Json;
using PidRoute.Core.Driver;
using PidRoute.Core.Routing;

namespace PidRoute.Core.Diagnostics;

internal static class DestinationChecks
{
    public static void Run(Action<bool, string> check)
    {
        CheckPreview(check);
        var parent = new ProcessMetadata { Pid = 500, CreationFileTime = 5, ProcessName = "Code.exe" };
        var git = new ProcessMetadata { Pid = 502, ParentPid = 500, CreationFileTime = 8, ProcessName = "git.exe" };
        var limited = new AppRule
        {
            ProcessName = "git", Action = RuleAction.Direct,
            TargetNetworks = "10.0.0.0/8, !10.1.0.0/16, 2001:db8:8::/48, 192.0.2.1",
            TargetPorts = "443, 8000-8099, !8080"
        };
        var generic = new AppRule { ProcessName = "git.exe", Action = RuleAction.Block };
        var editor = new AppRule { ProcessName = "Code", Action = RuleAction.Proxy, TargetPorts = "443" };
        var matcher = new ProcessRuleMatcher();
        var rules = new List<AppRule> { limited, generic, editor };
        AppRule? Winner(string ip, ushort port) => matcher.Evaluate(git.Pid, rules,
            pid => pid == git.Pid ? git : pid == parent.Pid ? parent : null,
            target: new(IPAddress.Parse(ip), port)).MatchedRule;

        check(Winner("10.2.3.4", 443) == limited && Winner("10.1.0.1", 443) == generic &&
              Winner("10.2.3.4", 8080) == generic && Winner("10.3.4.5", 8000) == limited &&
              Winner("10.3.4.5", 8099) == limited && Winner("10.3.4.5", 8100) == generic,
            "Destination IP and port filters intersect, inclusive ranges work and exclusions win");
        check(Winner("2001:db8:8::c", 443) == limited && Winner("2001:db8:9::1", 443) == generic &&
              Winner("::ffff:192.0.2.1", 443) == limited && Winner("192.0.2.2", 443) == generic,
            "IPv6 CIDR, IPv4-mapped destinations and strict single-host boundaries");
        generic.Enabled = false;
        check(Winner("192.0.2.2", 443) == editor && Winner("192.0.2.2", 80) == null,
            "A child's destination miss continues to the parent's filtered rule then falls back to direct");
        var clone = JsonSerializer.Deserialize<AppRule>(JsonSerializer.Serialize(limited.DeepClone()))!;
        clone.TargetPorts = "!443";
        check(!clone.Destinations.Matches(new(IPAddress.Parse("10.2.3.4"), 443)) &&
              clone.Destinations.Matches(new(IPAddress.Parse("10.2.3.4"), 123)) &&
              Winner("10.2.3.4", 443) == limited && clone.TargetNetworks == limited.TargetNetworks,
            "Only exclusions, JSON round trip, deep clone and compiled filter invalidation");

        static bool Rejects(string? network, string? ports)
        {
            try { _ = DestinationFilter.Compile(network, ports); return false; }
            catch (DestinationFormatException error)
            {
                return error.Field is "targetNetworks" or "targetPorts" && !string.IsNullOrEmpty(error.InvalidValue);
            }
        }

        check(new[] { "10", "0xffffffff", "10.0.1.4/8", "192.0.2.1/33", "022.2.2.2",
            "example.com", "10.0.0.0/8,!", "fe80::1%2", "::/129", "[::1]:22", ",,",
            "127.0.0.1/8", new string('a', 1025) }.All(s => Rejects(s, null)) &&
            new[] { "0", "88888", "-2", "33-2", "1-2-3", "*", "!", "80,bad", "443.5",
                string.Join(',', Enumerable.Repeat(80, 65)) }.All(s => Rejects(null, s)),
            "Malformed targets, non-network CIDRs, domain names and excess inputs cannot widen rules");

        var profile = new RoutingProfile { Rules = rules };
        var plan = ChildDirectPlan.Describe(profile, "", git.ProcessName);
        check(plan.ExistingRuleId == generic.Id && plan.ExistingRuleId != limited.Id,
            "Child direct plan only reuses unrestricted rules");
        var specific = limited.DeepClone();
        specific.Action = RuleAction.Proxy;
        generic.Enabled = true;
        var tree = new RuleProcessTreeService().BuildRuleTrees([specific, generic], [git],
            [
                new ConnectionRecord { Pid = 502, ProcessCreationFileTime = 8, MatchedRuleId = specific.Id, BytesSent = 91 },
                new ConnectionRecord { Pid = 502, ProcessCreationFileTime = 8, MatchedRuleId = generic.Id, BytesSent = 3 },
                new ConnectionRecord { Pid = 502, ProcessCreationFileTime = 7, MatchedRuleId = generic.Id, BytesSent = 5 }
            ], 15_000);
        check(tree[specific.Id].Roots.Single().Status == ProcessTreeNodeStatus.Conditional &&
              tree[generic.Id].TotalConnections == 1 && tree[specific.Id].TotalBytes == 91 && tree[generic.Id].TotalBytes == 3,
            "Process trees mark conditional routes and separate rule traffic even when a PID is reused");
    }

    private static void CheckPreview(Action<bool, string> check)
    {
        var settings = new AppSettings
        {
            Proxies = [new() { Id = "px", Name = "Work", Host = "192.0.2.51", Port = 7890,
                Username = "private-user", Password = "private-password" }]
        };
        settings.EnsureValidStructure();
        settings.ActiveRules = [
            new() { ProcessName = "git", Enabled = false },
            new() { ProcessName = "git", TargetPorts = "22" },
            new() { ProcessName = "git", TargetNetworks = "10.0.0.0/8", Action = RuleAction.Direct },
            new() { ProcessName = "code", IncludeSpawned = false },
            new() { ExecutablePath = @"C:\IDE\Code.exe", DisplayName = "Code" }
        ];
        using var engine = new WinDivertEngine(settings);
        var request = new RoutePreviewRequest("git.exe", [@"C:\IDE\Code.exe"], "203.0.113.8", 443);
        RoutePreview? Evaluate(RoutePreviewRequest input) =>
            RoutePreview.TryCreate(input, settings, engine.PreviewBypassReason, out _);
        var inherited = Evaluate(request);
        check(inherited is { Action: RuleAction.Proxy, Reason: "Parent", ProxyName: "Work" } &&
              inherited.Steps.Select(s => s.Check).SequenceEqual(
                  [RuleCheck.Disabled, RuleCheck.Port, RuleCheck.Address, RuleCheck.NoChildren, RuleCheck.Match]) &&
              !JsonSerializer.Serialize(inherited).Contains("private-", StringComparison.Ordinal),
            "Offline explanation uses real matching order, records each skip and never returns proxy credentials");
        check(Evaluate(request with { Address = "10.0.0.3" }) is { Action: RuleAction.Direct, Reason: "Rule" } &&
              Evaluate(request with { Parents = [] }) is { Action: RuleAction.Direct, Reason: "Default" },
            "Preview distinguishes an explicit direct rule from the default");
        check(Evaluate(request with { Address = "192.0.2.51", Port = 7890 })?.Reason == "Upstream" &&
              new[] { "127.0.0.1", "224.1.2.3", "::1", "fe80::3", "ff02::1" }
                  .All(ip => Evaluate(request with { Address = ip })?.Reason == "Local"),
            "Preview respects the engine's proxy endpoint, loopback, link-local and multicast exclusions");
        check(Evaluate(request with { Address = "example.test" }) is null &&
              Evaluate(request with { Program = "git,other" }) is null &&
              Evaluate(request with { Port = 65536 }) is null &&
              Evaluate(request with { Parents = Enumerable.Repeat("a", 7).ToArray() }) is null,
            "Preview rejects domains, compound process names, invalid ports and excess parents");
        settings.ActiveRules[^1].ProxyId = "offline";
        check(Evaluate(request) is { Action: RuleAction.Block, Reason: "MissingProxy" },
            "Preview agrees with fail-closed behavior for missing bindings");
    }
}
