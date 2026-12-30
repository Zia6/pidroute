namespace PidRoute.Core.Routing;

internal sealed record RuleFinding(int Index, string RuleId, string Reason, int? EarlierIndex = null);

/// <summary>
/// On-demand analysis of a single profile. A shadow is reported only if one
/// earlier rule covers every supported way the later rule can match, including
/// indirect children. Partial overlaps may be intentional and are left alone.
/// </summary>
internal static class RuleReview
{
    private sealed class Scope(AppRule rule)
    {
        private static string PathKey(string? value) => (value ?? "").Trim().Replace('/', '\\');

        private RuleMatchScope Kind { get; } = rule.GetEffectiveScope();
        private string File { get; } = PathKey(rule.ExecutablePath);
        private string Folder { get; } = PathKey(rule.DirectoryPrefix).TrimEnd('\\') + "\\";
        private HashSet<string> Names { get; } = new((rule.ProcessName ?? "").Split([';', ','],
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);

        internal bool Empty => Kind switch
        {
            RuleMatchScope.ExactPath => File.Length == 0,
            RuleMatchScope.Directory => string.IsNullOrWhiteSpace(rule.DirectoryPrefix),
            _ => Names.Count == 0
        };

        internal bool Covers(Scope later) => Kind switch
        {
            RuleMatchScope.ExactPath => later.Kind == Kind && File.Equals(later.File, StringComparison.OrdinalIgnoreCase),
            RuleMatchScope.Directory => later.Kind switch
            {
                RuleMatchScope.ExactPath => later.File.StartsWith(Folder, StringComparison.OrdinalIgnoreCase),
                RuleMatchScope.Directory => later.Folder.StartsWith(Folder, StringComparison.OrdinalIgnoreCase),
                _ => false
            },
            // Name matching accepts a stem or full filename. Restrict multi-name
            // comparisons to equal tokens; a missing file path must never imply one.
            _ => later.Kind == RuleMatchScope.ProcessName && Names.IsSupersetOf(later.Names)
        };
    }

    private sealed class Candidate(int index, AppRule rule, Scope program, DestinationFilter.Coverage targets)
    {
        internal int Index { get; } = index;
        private AppRule Rule { get; } = rule;
        private Scope Program { get; } = program;
        private DestinationFilter.Coverage Destinations { get; } = targets;

        internal bool Covers(Candidate later)
        {
            if ((later.Rule.IncludeSpawned && !Rule.IncludeSpawned) ||
                (Rule.Transport != RuleTransport.Both && Rule.Transport != later.Rule.Transport) ||
                (Rule.Launcher is not null &&
                 !Rule.Launcher.Equals(later.Rule.Launcher, StringComparison.OrdinalIgnoreCase)))
                return false;
            return Program.Covers(later.Program) && Destinations.Covers(later.Destinations) &&
                Rule.Domains.Covers(later.Rule.Domains);
        }
    }

    internal static List<RuleFinding> Inspect(AppSettings settings)
    {
        var results = new List<RuleFinding>();
        var prior = new List<Candidate>();
        var rules = settings.ActiveRules;
        for (int i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (!rule.Enabled) continue;
            var program = new Scope(rule);
            var targets = new DestinationFilter.Coverage(rule.Destinations);
            string? issue = program.Empty ? "EmptyProgram" :
                targets.NoPorts ? "EmptyPorts" :
                targets.NoAddresses ? "EmptyNetworks" :
                rule.Domains.IsEmpty ? "EmptyDomains" :
                rule.Domains != DomainFilter.Any && !settings.SniffTlsSni ? "NoObservation" : null;
            if (issue is not null)
            {
                results.Add(new(i, rule.Id, issue));
                continue;
            }
            var current = new Candidate(i, rule, program, targets);
            var covering = prior.Find(earlier => earlier.Covers(current));
            if (covering is not null)
            {
                results.Add(new(i, rule.Id, "Shadowed", covering.Index));
                continue;
            }
            prior.Add(current);

            if (rule.Action != RuleAction.Proxy) continue;
            var proxy = RoutingPolicyService.ResolveProxy(settings, rule).Proxy;
            if (proxy is null) results.Add(new(i, rule.Id, "MissingProxy"));
            else if (rule.AppliesTo(true) && proxy.Protocol != ProxyProtocol.Socks5)
                results.Add(new(i, rule.Id, "UdpBlocked"));
        }
        return results;
    }
}
