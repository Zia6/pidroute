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
    bool DependsOnProtocol = false)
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

        var direct = FirstMatch(leaf, rules, inherited: false, target, trace);
        if (direct is not null)
            return new RuleEvaluationResult(direct.Action, direct, leaf, AncestryChain: [leaf]);

        // 2. Ancestor chain evaluation for rules that opt into IncludeSpawned
        var chainFromLeaf = new List<ProcessMetadata>(MaxAncestorDepth + 1) { leaf };
        uint curParent = leaf.ParentPid;
        long childCreation = leaf.CreationFileTime;
        for (int depth = 0; depth < MaxAncestorDepth && curParent > 4; depth++)
        {
            var parentMeta = parentLookup is null
                ? processLookup(curParent)
                : parentLookup(curParent, childCreation);
            if (parentMeta is null)
                break;

            // Creation-time monotonic check prevents recycled Windows PIDs from inheriting unrelated rules
            if (childCreation > 0 && parentMeta.CreationFileTime > 0 && parentMeta.CreationFileTime > childCreation)
                break;

            // An exited ancestor's PID can be reused by a descendant. Only a repeated
            // instance is a cycle. The chain is at most seven nodes, so scan it in place.
            foreach (var visited in chainFromLeaf)
            {
                if (visited.Pid == parentMeta.Pid && visited.CreationFileTime == parentMeta.CreationFileTime)
                    return new RuleEvaluationResult(RuleAction.Direct, null, leaf);
            }
            chainFromLeaf.Add(parentMeta);

            var inherited = FirstMatch(parentMeta, rules, inherited: true, target, trace);
            if (inherited is not null)
            {
                chainFromLeaf.Reverse();
                return new RuleEvaluationResult(inherited.Action, inherited, leaf, AncestryChain: chainFromLeaf);
            }

            childCreation = parentMeta.CreationFileTime;
            curParent = parentMeta.ParentPid;
        }

        return new RuleEvaluationResult(RuleAction.Direct, null, leaf);
    }

    // The process tree asks for the first possible candidate without a destination.
    // Packet workers never allocate explanation steps. Only the offline preview requests them.
    private static AppRule? FirstMatch(ProcessMetadata process, IReadOnlyList<AppRule> rules,
        bool inherited, ConnectionTarget? target, List<RuleTraceStep>? trace)
    {
        for (int i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (trace is null && (!rule.Enabled || (inherited && !rule.IncludeSpawned))) continue;
            if (!MatchesSingleProcess(process, rule)) continue;
            var reason = !rule.Enabled ? RuleCheck.Disabled
                : inherited && !rule.IncludeSpawned ? RuleCheck.NoChildren
                : target is null ? RuleCheck.Match
                : !rule.AppliesTo(target.Value.IsUdp) ? RuleCheck.Transport
                : rule.Destinations.Test(target.Value);
            trace?.Add(new(i + 1, rule.Id, rule.DisplayName, process.ProcessName, reason));
            if (reason == RuleCheck.Match) return rule;
        }
        return null;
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
