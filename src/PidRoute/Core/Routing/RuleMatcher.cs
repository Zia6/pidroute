namespace PidRoute.Core.Routing;

public sealed class ProcessMetadata
{
    public uint Pid { get; init; }
    public uint ParentPid { get; init; }
    public long CreationFileTime { get; init; }
    public string FullPath { get; init; } = "";
    public string ProcessName { get; init; } = "";
}

public sealed record RuleEvaluationResult(
    RuleAction Action,
    AppRule? MatchedRule,
    ProcessMetadata? LeafProcess,
    bool IsUnknownProcess = false,
    IReadOnlyList<ProcessMetadata>? AncestryChain = null,
    bool DependsOnProtocol = false,
    int MatchedDepth = 0,
    bool AwaitingDomain = false)
{
    /// <summary>
    /// Formats a root-to-leaf process penetration breadcrumb (e.g. "Code.exe ▸ cmd.exe ▸ python.exe")
    /// when a connection matched via subprocess inheritance. Returns null for direct depth-0 matches.
    /// </summary>
    public string? FormatAncestryBreadcrumb()
    {
        if (AncestryChain is null || AncestryChain.Count <= 1)
            return null;

        return string.Join(" ▸ ", AncestryChain.Select(static p => p.ProcessName));
    }
}

public interface IRuleMatcher
{
    RuleEvaluationResult Evaluate(
        uint pid,
        IReadOnlyList<AppRule> rules,
        Func<uint, ProcessMetadata?> processLookup,
        uint selfPid = 0,
        Func<uint, long, ProcessMetadata?>? parentLookup = null,
        ConnectionTarget? target = null);
}

/// <summary>
/// Evaluates process rules using strict <see cref="RuleMatchScope"/> boundaries
/// (<c>ExactPath</c>, <c>Directory</c>, or <c>ProcessName</c>) and up to 6 levels of
/// creation-time-verified ancestor process inheritance.
/// </summary>
public sealed class ProcessRuleMatcher : IRuleMatcher
{
    internal const int MaxAncestorDepth = 6;

    public RuleEvaluationResult Evaluate(
        uint pid,
        IReadOnlyList<AppRule> rules,
        Func<uint, ProcessMetadata?> processLookup,
        uint selfPid = 0,
        Func<uint, long, ProcessMetadata?>? parentLookup = null,
        ConnectionTarget? target = null)
        => EvaluateCore(pid, rules, processLookup, selfPid, parentLookup, target, trace: null);

    internal static RuleEvaluationResult EvaluateCore(
        uint pid,
        IReadOnlyList<AppRule> rules,
        Func<uint, ProcessMetadata?> processLookup,
        uint selfPid,
        Func<uint, long, ProcessMetadata?>? parentLookup,
        ConnectionTarget? target,
        List<RuleTraceStep>? trace)
    {
        if (pid == 0 || (selfPid != 0 && pid == selfPid))
            return new RuleEvaluationResult(RuleAction.Direct, null, null);

        var leaf = processLookup(pid);
        if (leaf is null)
            return new RuleEvaluationResult(RuleAction.Direct, null, null, IsUnknownProcess: true);

        // Load ancestry on demand. A launcher condition may look ahead without
        // consuming an ancestor's own chance to match, or widening the six-level
        // identity-checked walk. An ordinary leaf match performs no parent lookup.
        List<ProcessMetadata>? chain = null;
        bool exhausted = false;
        ProcessMetadata? At(int depth)
        {
            if (depth == 0) return leaf;
            if (depth > MaxAncestorDepth) return null;
            chain ??= new(MaxAncestorDepth + 1) { leaf };
            while (chain.Count <= depth && !exhausted)
            {
                var child = chain[^1];
                uint parentPid = child.ParentPid;
                if (parentPid <= 4) { exhausted = true; break; }
                var parent = parentLookup is null ? processLookup(parentPid) :
                    parentLookup(parentPid, child.CreationFileTime);
                if (parent is null || parent.Pid != parentPid ||
                    (child.CreationFileTime > 0 && parent.CreationFileTime > child.CreationFileTime))
                { exhausted = true; break; }
                foreach (var visited in chain)
                {
                    if (visited.Pid == parent.Pid && visited.CreationFileTime == parent.CreationFileTime)
                    { exhausted = true; break; }
                }
                if (!exhausted) chain.Add(parent);
            }
            return depth < chain.Count ? chain[depth] : null;
        }

        for (int depth = 0; At(depth) is { } process; depth++)
        {
            for (int i = 0; i < rules.Count; i++)
            {
                var rule = rules[i];
                if (trace is null && (!rule.Enabled || (depth > 0 && !rule.IncludeSpawned))) continue;
                if (!MatchesSingleProcess(process, rule)) continue;
                var reason = !rule.Enabled ? RuleCheck.Disabled
                    : depth > 0 && !rule.IncludeSpawned ? RuleCheck.NoChildren
                    : target is null ? RuleCheck.Match
                    : !rule.AppliesTo(target.Value.IsUdp) ? RuleCheck.Transport
                    : rule.Destinations.Test(target.Value);

                bool pending = false;
                if (reason == RuleCheck.Match && target is { } destination && rule.Domains != DomainFilter.Any)
                {
                    pending = destination.AwaitHost && !destination.IsUdp;
                    if (!pending) reason = rule.Domains.Test(destination.Host);
                }

                int through = depth;
                if (reason == RuleCheck.Match && rule.Launcher is { } launcher)
                {
                    reason = RuleCheck.Launcher;
                    for (int parent = depth + 1; At(parent) is { } candidate; parent++)
                    {
                        if (!LauncherCondition.Matches(launcher, candidate)) continue;
                        through = parent;
                        reason = RuleCheck.Match;
                        break;
                    }
                }
                trace?.Add(new(i + 1, rule.Id, rule.DisplayName, process.ProcessName, reason));
                if (reason != RuleCheck.Match) continue;

                if (pending)
                {
                    // Preserve the entire observed chain at connect time. The
                    // host may be available after a short-lived parent has exited.
                    _ = At(MaxAncestorDepth);
                    var snapshot = chain!.ToArray();
                    Array.Reverse(snapshot);
                    return new(rule.Action, rule, leaf, AncestryChain: snapshot,
                        MatchedDepth: depth, AwaitingDomain: true);
                }

                // Include the launcher only if it was required to justify this
                // decision. Never leak lookahead from an earlier skipped rule.
                if (through == 0) return new(rule.Action, rule, leaf, AncestryChain: [leaf]);
                var observed = new ProcessMetadata[through + 1];
                for (int n = 0; n <= through; n++) observed[through - n] = chain![n];
                return new(rule.Action, rule, leaf, AncestryChain: observed, MatchedDepth: depth);
            }
        }

        return new(RuleAction.Direct, null, leaf);
    }

    internal static RuleEvaluationResult ResolveDomain(RuleEvaluationResult pending, IReadOnlyList<AppRule> rules,
        ConnectionTarget destination, string? host)
    {
        if (!pending.AwaitingDomain || pending.AncestryChain is not { Count: > 0 } observed)
            throw new ArgumentException("Missing connect-time process snapshot.", nameof(pending));
        // The same PID can occur twice with different creation timestamps. Replay
        // exact chain positions and validate the links instead of looking up live PIDs.
        int next = observed.Count - 2;
        var leaf = observed[^1];
        ProcessMetadata? Parent(uint pid, long childCreation) =>
            next >= 0 && observed[next].Pid == pid && observed[next + 1].CreationFileTime == childCreation
                ? observed[next--] : null;
        return EvaluateCore(leaf.Pid, rules, _ => leaf, 0, Parent,
            destination with { AwaitHost = false, Host = host }, trace: null);
    }

    public static bool MatchesSingleProcess(ProcessMetadata proc, AppRule rule)
    {
        return rule.GetEffectiveScope() switch
        {
            RuleMatchScope.ExactPath => MatchesExactPath(proc, rule),
            RuleMatchScope.Directory => MatchesDirectory(proc, rule),
            RuleMatchScope.ProcessName => MatchesProcessName(proc, rule),
            _ => false
        };
    }

    private static bool MatchesExactPath(ProcessMetadata proc, AppRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.ExecutablePath) || string.IsNullOrEmpty(proc.FullPath))
            return false;

        return string.Equals(
            NormalizePath(proc.FullPath),
            NormalizePath(rule.ExecutablePath),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesDirectory(ProcessMetadata proc, AppRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.DirectoryPrefix) || string.IsNullOrEmpty(proc.FullPath))
            return false;

        string normalizedProc = NormalizePath(proc.FullPath);
        string prefix = NormalizePath(rule.DirectoryPrefix).TrimEnd('\\') + "\\";
        return normalizedProc.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesProcessName(ProcessMetadata proc, AppRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.ProcessName) || string.IsNullOrEmpty(proc.ProcessName))
            return false;

        string procFile = proc.ProcessName;
        string procStem = Path.GetFileNameWithoutExtension(procFile);

        foreach (string token in rule.ProcessName.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (string.Equals(procFile, token, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(procStem, token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizePath(string path)
        => path.Trim().Replace('/', '\\');
}
