using System.Net;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class RuleReviewChecks
{
    internal static void Run(Action<bool, string> check)
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        AppRule Make(string name = "app") => new() { DisplayName = "Rule", ProcessName = name, Action = RuleAction.Direct };
        bool CoveredBy(AppRule earlier, AppRule later)
        {
            settings.ActiveRules = [earlier, later];
            return RuleReview.Inspect(settings) is [{ Index: 1, EarlierIndex: 0, Reason: "Shadowed" } issue] &&
                issue.RuleId == later.Id;
        }
        var general = Make("app.exe; node");
        var narrow = Make("NODE");
        narrow.TargetPorts = "443";
        narrow.Launcher = "Code.exe";
        narrow.TargetDomains = "*.example.com";
        narrow.TargetNetworks = "2001:db8::/32";
        narrow.Action = RuleAction.Block;
        check(CoveredBy(general, narrow) && !CoveredBy(narrow, general),
            "Review finds an earlier unconditional multi-program rule, never the reverse");
        general.IncludeSpawned = false;
        check(!CoveredBy(general, narrow), "A descendant may still use the later rule when the first excludes children");
        narrow.IncludeSpawned = false;
        general.Transport = RuleTransport.Udp;
        check(!CoveredBy(general, narrow), "A UDP-only rule cannot shadow TCP");
        general.Transport = RuleTransport.Both;
        general.Launcher = "terminal.exe";
        check(!CoveredBy(general, narrow), "Different launcher conditions can select different rules");
        general.Launcher = "code.exe";
        check(CoveredBy(general, narrow), "A rule covering both protocols can shadow an equivalent launcher scope");
        general.Enabled = false;
        check(!CoveredBy(general, narrow), "Disabled rules neither shadow nor report conflicts");

        var folder = new AppRule { DirectoryPrefix = "C:/Dev", MatchScope = RuleMatchScope.Directory };
        var file = new AppRule { ExecutablePath = @"c:\dev\bin\tool.exe", MatchScope = RuleMatchScope.ExactPath };
        var sibling = new AppRule { ExecutablePath = @"c:\developer\tool.exe", MatchScope = RuleMatchScope.ExactPath };
        check(CoveredBy(folder, file) && !CoveredBy(folder, sibling) && !CoveredBy(file, folder),
            "Review respects case-insensitive nested directory boundaries and file scope");

        var wide = Make();
        var small = Make();
        wide.TargetPorts = "1-500,501-65535,!8080";
        small.TargetPorts = "443-8040";
        wide.TargetNetworks = "10.0.0.0/9,10.128.0.0/9,2001:db8::/32,!10.1.0.0/16";
        small.TargetNetworks = "10.0.0.0/8,!10.1.0.0/16,2001:db8:2::/48";
        check(CoveredBy(wide, small), "Merged CIDRs, IPv6, adjacent port ranges and exclusions can contain a later rule");
        small.TargetNetworks = "10.0.0.0/8";
        check(!CoveredBy(wide, small), "An earlier IP exception leaves part of a later range reachable");
        small.TargetNetworks = "10.0.0.1";
        small.TargetPorts = "8079-8081";
        check(!CoveredBy(wide, small), "One reachable port is enough to suppress a false shadow warning");
        wide.TargetNetworks = "0.0.0.0/0,::/0";
        small.TargetNetworks = null;
        wide.TargetPorts = null;
        check(CoveredBy(wide, small), "IPv4 and IPv6 default prefixes cover both address families without overflow");
        wide.TargetNetworks = "::/0";
        check(!CoveredBy(wide, small), "A single family cannot subsume a dual-stack rule");

        wide.TargetNetworks = null;
        wide.TargetDomains = "*.example.com,!corp.example.com";
        small.TargetDomains = "api.example.com, *.cdn.example.com";
        check(CoveredBy(wide, small), "Nested and exact domain alternatives contained by a wildcard are recognized");
        small.TargetDomains = "*.example.com";
        check(!CoveredBy(wide, small), "A parent wildcard exception leaves a later rule reachable");
        small.TargetDomains = "example.com";
        check(!CoveredBy(wide, small), "The domain apex is outside a subdomain rule");
        wide.TargetDomains = "!*.example.com";
        small.TargetDomains = "!*.example.com, !office.test";
        check(CoveredBy(wide, small) && !CoveredBy(small, wide) && !CoveredBy(wide, Make()),
            "Negative-only rules honor narrower exceptions and never cover no-host requests");

        var badPorts = Make("one");
        badPorts.TargetPorts = "10-70,!1-40,!41-80";
        var badNetworks = Make("two");
        badNetworks.TargetNetworks = "2001:db8::/32,!::/0";
        var badDomains = Make("three");
        badDomains.TargetDomains = "api.example.com,!*.example.com";
        var needsHost = Make("four");
        needsHost.TargetDomains = "api.example.com";
        var missing = Make("five");
        missing.Action = RuleAction.Proxy;
        missing.ProxyId = "no-such-proxy";
        var udp = Make("six");
        udp.Transport = RuleTransport.Both;
        udp.Action = RuleAction.Proxy;
        settings.Proxies.Single().Protocol = ProxyProtocol.Https;
        settings.SniffTlsSni = false;
        settings.ActiveRules = [badPorts, badNetworks, badDomains, needsHost, missing, udp, Make("")];
        var before = System.Text.Json.JsonSerializer.Serialize(settings);
        var issues = RuleReview.Inspect(settings);
        check(issues.Select(f => f.Reason).SequenceEqual(["EmptyPorts", "EmptyNetworks", "EmptyDomains",
            "NoObservation", "MissingProxy", "UdpBlocked", "EmptyProgram"]) &&
            before == System.Text.Json.JsonSerializer.Serialize(settings),
            "Review separates exclusions, observation, missing bindings, UDP and incomplete scope without altering settings");
        CheckIntervals(check);
    }

    private static void CheckIntervals(Action<bool, string> check)
    {
        // Exhaust the small port universe used by the generated cases and compare
        // set inclusion to the real packet matcher's result for every pair.
        var random = new Random(117);
        var cases = new List<(DestinationFilter.Coverage Set, bool[] Matches)>();
        for (int i = 0; i < 48; i++)
        {
            string Range()
            {
                int low = random.Next(1, 32);
                return $"{low}-{random.Next(low, 33)}";
            }
            var filter = DestinationFilter.Compile(null, $"{Range()},{Range()},!{Range()},!{Range()}");
            cases.Add((new(filter), Enumerable.Range(1, 32).Select(p =>
                filter.Matches(new(IPAddress.Loopback, (ushort)p))).ToArray()));
        }
        check(cases.All(a => cases.All(b => a.Set.Covers(b.Set) == Enumerable.Range(0, 32)
              .All(i => !b.Matches[i] || a.Matches[i]))),
            "2,304 computed port containment relationships agree with the runtime matcher");
    }
}
