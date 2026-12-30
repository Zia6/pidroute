using System.Collections.Concurrent;
using System.Text.Json.Serialization;

namespace PidRoute.Core.Routing;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProcessTreeNodeStatus
{
    RootMatch,
    Inherited,
    Overridden,
    Unmanaged,
    Conditional
}

public sealed class ProcessTreeNodeView
{
    public uint Pid { get; init; }
    public uint ParentPid { get; init; }
    public string ProcessName { get; init; } = "";
    public string ExecutablePath { get; init; } = "";
    public int Depth { get; set; }
    // A scoped tree starts at the matched program. The inspector needs the
    // observed path above that root to reproduce the same launcher decision.
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? LauncherParents { get; internal set; }
    public ProcessTreeNodeStatus Status { get; init; }
    public string EffectiveAction { get; init; } = "Direct";
    public string? OverriddenByRuleId { get; init; }
    public string? OverriddenByRuleName { get; init; }
    public bool IsExited { get; init; }
    public int ExitedAgoSeconds { get; init; }
    public int ConnectionCount { get; init; }
    public long BytesSent { get; init; }
    public long BytesReceived { get; init; }
    public string? LastHost { get; init; }
    public List<ProcessTreeNodeView> Children { get; init; } = [];
}

public sealed class RuleProcessTreeSummary
{
    public string RuleId { get; init; } = "";
    public int ActiveProcessCount { get; set; }
    public int GhostProcessCount { get; set; }
    public int UnmanagedChildCount { get; set; }
    public int OverriddenChildCount { get; set; }
    public int TotalConnections { get; set; }
    public long TotalBytes { get; set; }
    public List<ProcessTreeNodeView> Roots { get; init; } = [];
}

/// <summary>
/// Builds real-time hierarchical process trees per <see cref="AppRule"/>, combining live OS process
/// snapshots with a 60-second ephemeral ("ghost") retention ledger so short-lived CLI children
/// (<c>git-remote-https.exe</c>, <c>curl.exe</c>, <c>pip.exe</c>) remain inspectable after exit.
/// </summary>
public sealed class RuleProcessTreeService
{
    public const long DefaultGhostRetentionMs = 60_000;
    private const int MaxTreeDepth = 6;
    private const int MaxGhostCapacity = 512;

    private readonly record struct ProcInstanceKey(uint Pid, long CreationFileTime);

    private sealed class GhostEntry
    {
        public required ProcessMetadata Meta { get; init; }
        public ProcInstanceKey? ExplicitParentKey { get; set; }
        public string? LastMatchedRuleId { get; set; }
        public long LastSeenTickMs;
    }

    private sealed class UnifiedNode
    {
        public required ProcInstanceKey Key { get; init; }
        public required ProcessMetadata Meta { get; init; }
        public ProcInstanceKey? ParentKey { get; set; }
        public bool IsExited { get; init; }
        public int ExitedAgoSeconds { get; init; }
        public string? HintRuleId { get; set; }
    }

    private sealed class TrafficRollup
    {
        public int ConnectionCount;
        public long BytesSent;
        public long BytesReceived;
        public string? LastHost;
        public long LatestConnId;
    }

    private readonly IRuleMatcher _matcher;
    private readonly long _ghostRetentionMs;
    private readonly ConcurrentDictionary<ProcInstanceKey, GhostEntry> _ghostLedger = new();

    public RuleProcessTreeService(IRuleMatcher? matcher = null, long ghostRetentionMs = DefaultGhostRetentionMs)
    {
        _matcher = matcher ?? new ProcessRuleMatcher();
        _ghostRetentionMs = ghostRetentionMs;
    }

    /// <summary>
    /// Records an intercepted process and its root-to-leaf ancestry chain so transient subprocesses
    /// stay visible as ghost nodes for <see cref="DefaultGhostRetentionMs"/> after termination.
    /// </summary>
    public void RecordInterceptedActivity(
        AppRule? matchedRule,
        IReadOnlyList<ProcessMetadata>? ancestryChain,
        ProcessMetadata? leafFallback,
        long nowTickMs)
    {
        if (matchedRule is null)
            return;

        IReadOnlyList<ProcessMetadata> chain = ancestryChain is { Count: > 0 }
            ? ancestryChain
            : (leafFallback is not null ? [leafFallback] : []);

        if (chain.Count == 0)
            return;

        ProcInstanceKey? prevKey = null;
        for (int i = 0; i < chain.Count; i++)
        {
            var meta = chain[i];
            if (meta.Pid <= 4) continue;

            var key = new ProcInstanceKey(meta.Pid, meta.CreationFileTime);
            var parentKey = prevKey;
            string ruleId = matchedRule.Id;

            _ghostLedger.AddOrUpdate(
                key,
                _ => new GhostEntry
                {
                    Meta = meta,
                    ExplicitParentKey = parentKey,
                    LastMatchedRuleId = ruleId,
                    LastSeenTickMs = nowTickMs
                },
                (_, existing) =>
                {
                    Volatile.Write(ref existing.LastSeenTickMs, nowTickMs);
                    existing.LastMatchedRuleId = ruleId;
                    if (parentKey.HasValue)
                        existing.ExplicitParentKey = parentKey;
                    return existing;
                });

            prevKey = key;
        }

        TrimCapacityIfNeeded(nowTickMs);
    }

    public void Clear()
    {
        _ghostLedger.Clear();
    }

    public Dictionary<string, RuleProcessTreeSummary> BuildRuleTrees(
        IReadOnlyList<AppRule> rules,
        IReadOnlyList<ProcessMetadata> liveProcesses,
        IEnumerable<ConnectionRecord> recentConnections,
        long nowTickMs,
        uint selfPid = 0,
        Func<uint, long, ProcessMetadata?>? parentLookup = null)
    {
        var result = new Dictionary<string, RuleProcessTreeSummary>(StringComparer.Ordinal);
        foreach (var r in rules)
        {
            result[r.Id] = new RuleProcessTreeSummary { RuleId = r.Id };
        }

        if (rules.Count == 0)
            return result;

        // 1. Index live processes
        var unified = new Dictionary<ProcInstanceKey, UnifiedNode>();
        var liveByPid = new Dictionary<uint, UnifiedNode>();

        foreach (var proc in liveProcesses)
        {
            if (proc.Pid <= 4 || (selfPid != 0 && proc.Pid == selfPid))
                continue;

            var key = new ProcInstanceKey(proc.Pid, proc.CreationFileTime);
            var node = new UnifiedNode
            {
                Key = key,
                Meta = proc,
                IsExited = false,
                ExitedAgoSeconds = 0
            };
            unified[key] = node;
            liveByPid[proc.Pid] = node;

            // Keep existing ghost entry refreshed while the process is still alive so the 60s
            // countdown starts from actual process exit / last seen tick rather than first packet!
            if (_ghostLedger.TryGetValue(key, out var trackedGhost))
            {
                Volatile.Write(ref trackedGhost.LastSeenTickMs, nowTickMs);
                node.HintRuleId = trackedGhost.LastMatchedRuleId;
            }
        }

        // 2. Sweep expired ghosts & merge surviving exited ghosts
        var ghostByPidLatest = new Dictionary<uint, UnifiedNode>();
        foreach (var kvp in _ghostLedger)
        {
            var key = kvp.Key;
            var ghost = kvp.Value;
            if (unified.ContainsKey(key))
                continue;

            // If another live process now reuses the same PID (different CreationFileTime),
            // keep the exited ghost distinct via its (Pid, CreationFileTime) key until retention expires.
            long ageMs = nowTickMs - Volatile.Read(ref ghost.LastSeenTickMs);
            if (ageMs > _ghostRetentionMs)
            {
                _ghostLedger.TryRemove(key, out _);
                continue;
            }

            int agoSec = Math.Max(1, (int)(ageMs / 1000));
            var gNode = new UnifiedNode
            {
                Key = key,
                Meta = ghost.Meta,
                ParentKey = ghost.ExplicitParentKey,
                IsExited = true,
                ExitedAgoSeconds = agoSec,
                HintRuleId = ghost.LastMatchedRuleId
            };
            unified[key] = gNode;

            if (!ghostByPidLatest.TryGetValue(key.Pid, out var prevG) ||
                ghost.Meta.CreationFileTime >= prevG.Meta.CreationFileTime)
            {
                ghostByPidLatest[key.Pid] = gNode;
            }
        }

        // Routing history outlives display ghosts when a live orphan still references an ancestor.
        // Resolve by child creation time, not by the latest occupant of a reused PID.
        if (parentLookup is not null)
        {
            foreach (var leaf in unified.Values.ToArray())
            {
                var child = leaf;
                for (int depth = 0; depth < MaxTreeDepth; depth++)
                {
                    var parent = parentLookup(child.Meta.ParentPid, child.Meta.CreationFileTime);
                    if (parent is null || parent.Pid <= 4 || parent.Pid == child.Meta.Pid) break;
                    var key = new ProcInstanceKey(parent.Pid, parent.CreationFileTime);
                    if (!unified.TryGetValue(key, out var parentNode))
                    {
                        parentNode = new UnifiedNode { Key = key, Meta = parent, IsExited = true };
                        unified[key] = parentNode;
                    }
                    child.ParentKey = key;
                    child = parentNode;
                }
            }
        }

        if (unified.Count == 0)
            return result;

        // 3. Resolve parent links with creation-time monotonic guard against Windows PID reuse
        var childrenMap = new Dictionary<ProcInstanceKey, List<UnifiedNode>>();
        foreach (var node in unified.Values)
        {
            ProcInstanceKey? resolvedParent = null;

            if (parentLookup is not null)
            {
                var parent = parentLookup(node.Meta.ParentPid, node.Meta.CreationFileTime);
                if (parent is not null)
                {
                    var key = new ProcInstanceKey(parent.Pid, parent.CreationFileTime);
                    if (unified.ContainsKey(key)) resolvedParent = key;
                }
            }
            else if (node.ParentKey.HasValue && unified.TryGetValue(node.ParentKey.Value, out var explicitParent))
            {
                if (IsValidParentCreationTime(explicitParent.Meta, node.Meta))
                    resolvedParent = explicitParent.Key;
            }

            if (parentLookup is null && !resolvedParent.HasValue && node.Meta.ParentPid > 4 && node.Meta.ParentPid != node.Meta.Pid)
            {
                if (liveByPid.TryGetValue(node.Meta.ParentPid, out var liveParent) &&
                    IsValidParentCreationTime(liveParent.Meta, node.Meta))
                {
                    resolvedParent = liveParent.Key;
                }
                else if (ghostByPidLatest.TryGetValue(node.Meta.ParentPid, out var ghostParent) &&
                         IsValidParentCreationTime(ghostParent.Meta, node.Meta))
                {
                    resolvedParent = ghostParent.Key;
                }
            }

            node.ParentKey = resolvedParent;
            if (resolvedParent.HasValue)
            {
                if (!childrenMap.TryGetValue(resolvedParent.Value, out var list))
                {
                    list = [];
                    childrenMap[resolvedParent.Value] = list;
                }
                list.Add(node);
            }
        }

        // 4. One process may reach different destinations through different rules.
        // Only attribute a connection to the rule that actually handled that connection.
        var trafficByKey = new Dictionary<(ProcInstanceKey Process, string RuleId), TrafficRollup>();
        foreach (var conn in recentConnections)
        {
            if (conn.Pid == 0 || conn.MatchedRuleId is null) continue;

            ProcInstanceKey? targetKey = null;
            var exactKey = new ProcInstanceKey(conn.Pid, conn.ProcessCreationFileTime);
            if (conn.ProcessCreationFileTime != 0 && unified.ContainsKey(exactKey))
            {
                targetKey = exactKey;
            }
            else if (conn.ProcessCreationFileTime != 0) continue; // Never transfer records to a recycled PID.
            else if (liveByPid.TryGetValue(conn.Pid, out var lp))
            {
                targetKey = lp.Key;
            }
            else if (ghostByPidLatest.TryGetValue(conn.Pid, out var gp))
            {
                targetKey = gp.Key;
            }

            if (!targetKey.HasValue) continue;

            var trafficKey = (targetKey.Value, conn.MatchedRuleId);
            if (!trafficByKey.TryGetValue(trafficKey, out var roll))
            {
                roll = new TrafficRollup();
                trafficByKey[trafficKey] = roll;
            }

            roll.ConnectionCount++;
            roll.BytesSent += conn.Sent;
            roll.BytesReceived += conn.Received;
            if (conn.Id >= roll.LatestConnId && !string.IsNullOrEmpty(conn.Host))
            {
                roll.LatestConnId = conn.Id;
                string cleanHost = conn.Host;
                int parenIdx = cleanHost.IndexOf(" (", StringComparison.Ordinal);
                if (parenIdx > 0) cleanHost = cleanHost[..parenIdx];
                roll.LastHost = conn.DestinationPort > 0 ? $"{cleanHost}:{conn.DestinationPort}" : cleanHost;
            }
        }

        // Evaluate the two transports independently. A combined rule may have a different
        // winner for UDP than for TCP. Only pay for a second pass when UDP rules exist.
        var tcpRules = rules.Where(r => r.AppliesTo(false)).ToArray();
        var udpRules = rules.Where(r => r.AppliesTo(true)).ToArray();
        var tcp = new Dictionary<ProcInstanceKey, RuleEvaluationResult>(unified.Count);
        var udp = new Dictionary<ProcInstanceKey, RuleEvaluationResult>();
        var combined = new Dictionary<ProcInstanceKey, RuleEvaluationResult>();
        foreach (var node in unified.Values)
        {
            var tcpResult = tcp[node.Key] = EvaluateNodeInUniverse(node, tcpRules, unified, selfPid);
            if (udpRules.Length == 0) continue;
            var udpResult = udp[node.Key] = EvaluateNodeInUniverse(node, udpRules, unified, selfPid);
            combined[node.Key] = tcpResult.MatchedRule?.Id == udpResult.MatchedRule?.Id
                ? tcpResult : tcpResult with { DependsOnProtocol = true };
        }

        // 6. Build per-rule hierarchical trees
        foreach (var rule in rules)
        {
            var evalByKey = rule.Transport switch
            {
                RuleTransport.Udp => udp,
                RuleTransport.Both => combined,
                _ => tcp
            };
            var summary = result[rule.Id];

            // Find direct matching nodes for this rule; exclude self-matching children whose parent
            // also belongs to this rule's tree so multi-process apps (Electron / Chromium / VS Code)
            // group cleanly under their true top-level parent process.
            var directMatches = unified.Values
                .Where(n => ProcessRuleMatcher.MatchesSingleProcess(n.Meta, rule) &&
                    (rule.Launcher is null || FindLauncherParents(n, rule.Launcher, unified) is not null))
                .ToList();

            var directSet = directMatches.Select(n => n.Key).ToHashSet();

            var topRoots = directMatches
                .Where(n => !HasAncestorInRule(n, directSet, unified))
                .OrderBy(n => n.IsExited ? 1 : 0)
                .ThenBy(n => n.Meta.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(n => n.Meta.Pid)
                .ToList();

            var visited = new HashSet<ProcInstanceKey>();
            foreach (var rootNode in topRoots)
            {
                var builtRoot = BuildSubtree(
                    rootNode,
                    depth: 0,
                    rule,
                    childrenMap,
                    trafficByKey,
                    evalByKey,
                    summary,
                    visited);
                if (builtRoot is null) continue;
                if (rule.Launcher is { } launcher)
                    builtRoot.LauncherParents = FindLauncherParents(rootNode, launcher, unified);
                summary.Roots.Add(builtRoot);
            }
        }

        return result;
    }

    private RuleEvaluationResult EvaluateNodeInUniverse(
        UnifiedNode leaf,
        IReadOnlyList<AppRule> rules,
        Dictionary<ProcInstanceKey, UnifiedNode> unified,
        uint selfPid)
    {
        // Keep the leaf separate from its ancestors. Follow the snapshot's exact
        // (PID, creation time) links even when multiple generations share a PID.
        ProcessMetadata? LookupParent(uint pid, long childCreation)
        {
            var child = leaf;
            for (int d = 0; d < MaxTreeDepth && child.ParentKey is { } key; d++)
            {
                if (!unified.TryGetValue(key, out var parent)) break;
                if (key.Pid == pid && child.Key.CreationFileTime == childCreation)
                    return parent.Meta;
                child = parent;
            }
            return null;
        }

        return _matcher.Evaluate(leaf.Meta.Pid, rules,
            pid => pid == leaf.Meta.Pid ? leaf.Meta : null, selfPid, LookupParent);
    }

    private static string[]? FindLauncherParents(UnifiedNode leaf, string launcher,
        Dictionary<ProcInstanceKey, UnifiedNode> unified)
    {
        var chain = new List<string>();
        var current = leaf;
        while (chain.Count < ProcessRuleMatcher.MaxAncestorDepth &&
               current.ParentKey is { } key && key.Pid > 4 && unified.TryGetValue(key, out var parent))
        {
            if (parent.Key == leaf.Key || !IsValidParentCreationTime(parent.Meta, current.Meta)) return null;
            chain.Add(string.IsNullOrWhiteSpace(parent.Meta.FullPath) ? parent.Meta.ProcessName : parent.Meta.FullPath);
            if (LauncherCondition.Matches(launcher, parent.Meta)) return chain.ToArray();
            current = parent;
        }
        return null;
    }

    private static bool HasAncestorInRule(
        UnifiedNode node,
        HashSet<ProcInstanceKey> directSet,
        Dictionary<ProcInstanceKey, UnifiedNode> unified)
    {
        var cur = node.ParentKey;
        for (int d = 0; d < MaxTreeDepth && cur.HasValue; d++)
        {
            if (directSet.Contains(cur.Value))
                return true;
            if (!unified.TryGetValue(cur.Value, out var pNode))
                break;
            cur = pNode.ParentKey;
        }
        return false;
    }

    private static ProcessTreeNodeView? BuildSubtree(
        UnifiedNode current,
        int depth,
        AppRule targetRule,
        Dictionary<ProcInstanceKey, List<UnifiedNode>> childrenMap,
        Dictionary<(ProcInstanceKey Process, string RuleId), TrafficRollup> trafficByKey,
        Dictionary<ProcInstanceKey, RuleEvaluationResult> evalByKey,
        RuleProcessTreeSummary summary,
        HashSet<ProcInstanceKey> visited)
    {
        if (!visited.Add(current.Key))
            return null;

        bool directMatch = ProcessRuleMatcher.MatchesSingleProcess(current.Meta, targetRule);
        var eval = evalByKey[current.Key];
        bool wonByThisRule = eval.MatchedRule is not null && eval.MatchedRule.Id == targetRule.Id;

        ProcessTreeNodeStatus status;
        string effectiveAction;
        string? overriddenBy = null;

        if (eval.DependsOnProtocol || (eval.MatchedRule is { } candidate && (candidate.Destinations != DestinationFilter.Any || candidate.Domains != DomainFilter.Any)))
        {
            status = ProcessTreeNodeStatus.Conditional;
            effectiveAction = "Conditional";
        }
        else if (!targetRule.Enabled)
        {
            // When rule is disabled, still allow user to preview its process tree in passive state
            status = depth == 0 || directMatch ? ProcessTreeNodeStatus.RootMatch :
                     (targetRule.IncludeSpawned ? ProcessTreeNodeStatus.Inherited : ProcessTreeNodeStatus.Unmanaged);
            effectiveAction = eval.Action.ToString();
            if (eval.MatchedRule is not null && eval.MatchedRule.Id != targetRule.Id)
            {
                status = ProcessTreeNodeStatus.Overridden;
                overriddenBy = eval.MatchedRule.DisplayName;
            }
        }
        else if (wonByThisRule)
        {
            status = (depth == 0 || directMatch) ? ProcessTreeNodeStatus.RootMatch : ProcessTreeNodeStatus.Inherited;
            effectiveAction = targetRule.Action.ToString();
        }
        else if (eval.MatchedRule is not null && eval.MatchedRule.Id != targetRule.Id)
        {
            status = ProcessTreeNodeStatus.Overridden;
            effectiveAction = eval.Action.ToString();
            overriddenBy = string.IsNullOrWhiteSpace(eval.MatchedRule.DisplayName)
                ? eval.MatchedRule.ProcessName
                : eval.MatchedRule.DisplayName;
        }
        else
        {
            // Not matched by any enabled rule -> unmanaged child because targetRule.IncludeSpawned == false
            status = ProcessTreeNodeStatus.Unmanaged;
            effectiveAction = RuleAction.Direct.ToString();
        }

        trafficByKey.TryGetValue((current.Key, targetRule.Id), out var traffic);
        int connCount = traffic?.ConnectionCount ?? 0;
        long sent = traffic?.BytesSent ?? 0;
        long recv = traffic?.BytesReceived ?? 0;

        // Update summary counters
        if (current.IsExited)
        {
            if (status is ProcessTreeNodeStatus.RootMatch or ProcessTreeNodeStatus.Inherited or ProcessTreeNodeStatus.Conditional)
                summary.GhostProcessCount++;
        }
        else
        {
            if (status is ProcessTreeNodeStatus.RootMatch or ProcessTreeNodeStatus.Inherited or ProcessTreeNodeStatus.Conditional)
                summary.ActiveProcessCount++;
            else if (status == ProcessTreeNodeStatus.Unmanaged)
                summary.UnmanagedChildCount++;
            else if (status == ProcessTreeNodeStatus.Overridden)
                summary.OverriddenChildCount++;
        }

        if (status is ProcessTreeNodeStatus.RootMatch or ProcessTreeNodeStatus.Inherited or ProcessTreeNodeStatus.Conditional)
        {
            summary.TotalConnections += connCount;
            summary.TotalBytes += sent + recv;
        }

        var childViews = new List<ProcessTreeNodeView>();
        if (depth < MaxTreeDepth && childrenMap.TryGetValue(current.Key, out var rawChildren))
        {
            var orderedChildren = rawChildren
                .OrderBy(c => c.IsExited ? 1 : 0)
                .ThenByDescending(c => trafficByKey.TryGetValue((c.Key, targetRule.Id), out var t) ? t.ConnectionCount : 0)
                .ThenBy(c => c.IsExited ? c.ExitedAgoSeconds : 0)
                .ThenBy(c => c.Meta.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.Meta.Pid);

            foreach (var child in orderedChildren)
            {
                var childView = BuildSubtree(
                    child,
                    depth + 1,
                    targetRule,
                    childrenMap,
                    trafficByKey,
                    evalByKey,
                    summary,
                    visited);
                if (childView is not null)
                    childViews.Add(childView);
            }
        }

        return new ProcessTreeNodeView
        {
            Pid = current.Meta.Pid,
            ParentPid = current.Meta.ParentPid,
            ProcessName = current.Meta.ProcessName,
            ExecutablePath = current.Meta.FullPath,
            Depth = depth,
            Status = status,
            EffectiveAction = effectiveAction,
            OverriddenByRuleId = status == ProcessTreeNodeStatus.Overridden ? eval.MatchedRule?.Id : null,
            OverriddenByRuleName = overriddenBy,
            IsExited = current.IsExited,
            ExitedAgoSeconds = current.ExitedAgoSeconds,
            ConnectionCount = connCount,
            BytesSent = sent,
            BytesReceived = recv,
            LastHost = traffic?.LastHost,
            Children = childViews
        };
    }

    private static bool IsValidParentCreationTime(ProcessMetadata parent, ProcessMetadata child)
        => parent.CreationFileTime <= 0 || child.CreationFileTime <= 0 || parent.CreationFileTime <= child.CreationFileTime;

    private void TrimCapacityIfNeeded(long nowTickMs)
    {
        if (_ghostLedger.Count <= MaxGhostCapacity)
            return;

        foreach (var kvp in _ghostLedger)
        {
            if ((nowTickMs - Volatile.Read(ref kvp.Value.LastSeenTickMs)) > _ghostRetentionMs)
                _ghostLedger.TryRemove(kvp.Key, out _);
        }

        if (_ghostLedger.Count <= MaxGhostCapacity)
            return;

        var oldest = _ghostLedger
            .OrderBy(kvp => Volatile.Read(ref kvp.Value.LastSeenTickMs))
            .Take(_ghostLedger.Count - MaxGhostCapacity)
            .Select(kvp => kvp.Key)
            .ToList();

        foreach (var key in oldest)
            _ghostLedger.TryRemove(key, out _);
    }
}
