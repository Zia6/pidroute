using System.Net;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class AddressRangeChecks
{
    internal static void Run(Action<bool, string> check)
    {
        static bool Matches(DestinationFilter filter, string address, ushort port = 443) =>
            filter.Matches(new(IPAddress.Parse(address), port));
        const string range = "192.0.2.10-192.0.2.25";
        var ipv4 = DestinationFilter.Compile(range + ",!192.0.2.12-192.0.2.16", "80,443");
        check(Matches(ipv4, "192.0.2.10") && Matches(ipv4, "::ffff:192.0.2.25", 80) &&
              !Matches(ipv4, "192.0.2.9") && !Matches(ipv4, "192.0.2.26") && !Matches(ipv4, "192.0.2.10", 81),
            "Inclusive IPv4 intervals combine with port limits and mapped targets");
        check(!Matches(ipv4, "192.0.2.12") && !Matches(ipv4, "192.0.2.16") && Matches(ipv4, "192.0.2.17") &&
              !Matches(ipv4, "2001:db8::10"), "Range exclusions win at both ends without crossing address families");
        var ipv6 = DestinationFilter.Compile("2001:db8::fffe-2001:db8::1:1, 203.0.113.9-203.0.113.9", null);
        check(Matches(ipv6, "2001:db8::fffe") && Matches(ipv6, "2001:db8::1:0") &&
              Matches(ipv6, "2001:db8::1:1") && !Matches(ipv6, "2001:db8::1:2") &&
              Matches(ipv6, "203.0.113.9") && !Matches(ipv6, "203.0.113.10"),
            "IPv6 ranges cross 16-bit boundaries and can coexist with singleton IPv4 ranges");

        const string end = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        var entire = DestinationFilter.Compile($"::-{end},0.0.0.0-255.255.255.255", null);
        var prefixes = DestinationFilter.Compile("::/0,0.0.0.0/0", null);
        check(entire.Covers(prefixes) && prefixes.Covers(entire) && Matches(entire, "::") && Matches(entire, end),
            "Full-width ranges and zero-length prefixes agree without arithmetic overflow");
        var except = DestinationFilter.Compile($"!::-{end}", null);
        check(Matches(except, "10.0.0.1") && !Matches(except, "2001:db8::1") &&
              DestinationFilter.Compile(range + ",!" + range, null).NoAddresses,
            "Exclusion-only ranges preserve other families and review detects an entirely empty rule");
        var halves = DestinationFilter.Compile("192.0.2.0-192.0.2.127,192.0.2.128/25", null);
        check(halves.Covers(DestinationFilter.Compile("192.0.2.0/24", null)) &&
              !ipv4.Covers(DestinationFilter.Compile(range, "443")),
            "Coverage merges adjacent ranges and CIDRs without hiding excluded holes");

        static bool Invalid(string network)
        {
            try { _ = DestinationFilter.Compile(network, null); return false; }
            catch (RuleFieldFormatException ex) { return ex.Field == "targetNetworks"; }
        }
        check(new[] { "10.0.0.1-10.0.0.0", "10.0.0.1-12", "10.0.0.1-::1", "::-1.1.1.1",
            "10.0.0.1/32-10.0.0.2", "!10.0.0.1-10.0.0.2/32", "::2-::1", "::1-::2-::3",
            "127.0.0.1-", "-127.0.0.1", "fe80::1-fe80::2%3", "192.0.2.1 - 192.0.2.2",
            "10.0.0.1-10.0.0.2\0", "10.1-10.2", "0x7f000001-127.0.0.5" }.All(Invalid),
            "Mixed families, reversed, incomplete and ambiguous ranges are rejected before saving");

        var settings = JsonSettingsStore.CreateCleanDefaults();
        var rule = new AppRule { ProcessName = "git.exe", DisplayName = "By address", Action = RuleAction.Block,
            TargetNetworks = range, Transport = RuleTransport.Both };
        var second = new AppRule { ProcessName = "git.exe", DisplayName = "More specific",
            Action = RuleAction.Direct, TargetNetworks = "192.0.2.16/29" };
        settings.ActiveRules = [rule, second];
        check(RuleReview.Inspect(settings) is [{ Reason: "Shadowed", Index: 1, EarlierIndex: 0 }],
            "Review finds a whole CIDR masked by one earlier address range");
        var request = new RoutePreviewRequest("git.exe", [], "192.0.2.16", 443, IsUdp: true);
        RoutePreview? Preview(RoutePreviewRequest test) => RoutePreview.TryCreate(test, settings, _ => null, out _);
        check(Preview(request)?.Action == RuleAction.Block &&
              Preview(request with { IsUdp = false })?.Action == RuleAction.Block &&
              Preview(request with { Address = "192.0.2.26" })?.Action == RuleAction.Direct,
            "TCP and UDP preview agree on interval priority and direct fallback");
        var profile = RuleProfileFile.FromActiveProfile(settings);
        var loaded = RuleProfileFile.Read(new MemoryStream(profile.Encode())).Bind(settings, "Test", settings.Proxies[0].Id, []);
        bool refused = false;
        try { _ = (profile with { Version = 4 }).Encode(); } catch (InvalidDataException) { refused = true; }
        check(profile.Version == 5 && refused && loaded.Rules[0].TargetNetworks == range,
            "Only version 5 profiles may carry inclusive address ranges");
        rule.TargetNetworks = "192.0.2.12";
        check(RuleProfileFile.FromActiveProfile(settings).Version == 2 && Preview(request)?.Action == RuleAction.Direct,
            "Replacing a range invalidates its compiled filter and preserves the oldest compatible format");

        CheckGenerated(check, v6: false);
        CheckGenerated(check, v6: true);
    }

    // Each case is restricted to a 32-address universe. Enumerating it provides an
    // independent oracle for matching and exact containment between every pair.
    private static void CheckGenerated(Action<bool, string> check, bool v6)
    {
        string Address(int i) => v6 ? $"2001:db8::{i:x}" : $"192.0.2.{i}";
        var samples = Enumerable.Range(0, 32).Select(i => new ConnectionTarget(IPAddress.Parse(Address(i)), 443)).ToArray();
        var random = new Random(v6 ? 912 : 712);
        var cases = new List<(DestinationFilter Filter, uint Mask)>();
        bool matches = true;
        for (int i = 0; i < 64; i++)
        {
            (string Text, uint Mask) One()
            {
                int low = random.Next(32), high = random.Next(low, 32);
                uint mask = 0;
                for (int bit = low; bit <= high; bit++) mask |= 1u << bit;
                return ($"{Address(low)}-{Address(high)}", mask);
            }
            var a = One();
            var b = One();
            var exclude = One();
            uint expected = (a.Mask | b.Mask) & ~exclude.Mask;
            var filter = DestinationFilter.Compile($"{a.Text},{b.Text},!{exclude.Text}", null);
            for (int bit = 0; bit < samples.Length; bit++)
                matches &= filter.Matches(samples[bit]) == ((expected & (1u << bit)) != 0);
            cases.Add((filter, expected));
        }
        check(matches && cases.All(a => cases.All(b => a.Filter.Covers(b.Filter) == ((b.Mask & ~a.Mask) == 0))),
            $"IPv{(v6 ? 6 : 4)}: 2,048 matches and 4,096 coverage checks agree with independent enumeration");
    }
}
