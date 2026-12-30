using System.Text.Json.Serialization;

namespace PidRoute.Core.Routing;

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum RuleCheck { Match, Disabled, NoChildren, Port, Address, Transport, Launcher, Domain, NoHost }

internal sealed record RuleTraceStep(int Position, string RuleId, string RuleName, string Program, RuleCheck Check);

internal sealed record RoutePreviewRequest(string? Program, string[]? Parents, string? Address, int Port, bool IsUdp = false,
    string? Host = null);

/// <summary>
/// A read-only explanation based solely on supplied process names/paths and the current profile.
/// The first parent is the immediate launcher. Never probe files, resolve host names or contact a server.
/// </summary>
internal sealed record RoutePreview(
    RuleAction Action, string Reason, string? RuleId, string? ProxyName, IReadOnlyList<RuleTraceStep> Steps,
    string? BackupName = null)
{
    // Compare primary identity locally. A display name is neither unique nor permanent.
    internal string? PrimaryProxyId { get; init; }

    public static RoutePreview? TryCreate(RoutePreviewRequest request, AppSettings settings,
        Func<ConnectionTarget, string?> bypass, out string? error, bool includeTrace = true)
    {
        error = null;
        if (request.Port is < 1 or > 65535) { error = "Port"; return null; }
        if (!DestinationFilter.TryParseAddress(request.Address?.Trim() ?? "", out var address))
        { error = "Address"; return null; }

        var parents = request.Parents ?? [];
        if (parents.Length > ProcessRuleMatcher.MaxAncestorDepth)
        { error = "Parents"; return null; }

        var chain = new ProcessMetadata[1 + parents.Length];
        for (int i = 0; i < chain.Length; i++)
        {
            var entry = (i == 0 ? request.Program : parents[i - 1])?.Trim().Trim('"').Replace('/', '\\');
            if (string.IsNullOrWhiteSpace(entry) || entry.Length > 1024 || entry.Any(char.IsControl)
                || entry.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 || entry.EndsWith('\\')
                || (entry.Contains('\\') ? !Path.IsPathFullyQualified(entry) : entry.IndexOfAny([',', ';', ':']) >= 0))
            { error = i == 0 ? "Program" : "Parents"; return null; }

            chain[i] = new ProcessMetadata
            {
                Pid = (uint)(100 + i),
                ParentPid = i + 1 == chain.Length ? 0 : (uint)(101 + i),
                ProcessName = Path.GetFileName(entry),
                FullPath = entry.Contains('\\') ? entry : ""
            };
        }

        string? host = null;
        if (!string.IsNullOrWhiteSpace(request.Host))
        {
            if (request.IsUdp || !DomainFilter.TryNormalize(request.Host.Trim(), out var canonical))
            { error = "Host"; return null; }
            if (settings.SniffTlsSni) host = canonical;
        }
        var target = new ConnectionTarget(address, (ushort)request.Port, request.IsUdp, host);
        if (bypass(target) is { } reason)
            return new(RuleAction.Direct, reason, null, null, []);

        // Batch checks only need the decision. Avoid allocating one trace row
        // per examined rule when comparing dozens of cases against a large profile.
        List<RuleTraceStep>? trace = includeTrace ? [] : null;
        var evaluation = ProcessRuleMatcher.EvaluateCore(chain[0].Pid, settings.ActiveRules,
            id => chain[id - 100], 0, null, target, trace);
        IReadOnlyList<RuleTraceStep> steps = trace is null ? [] : trace;
        if (evaluation.MatchedRule is not { } rule)
            return new(RuleAction.Direct, "Default", null, null, steps);

        var source = evaluation.MatchedDepth > 0 ? "Parent" : "Rule";
        if (evaluation.Action != RuleAction.Proxy)
            return new(evaluation.Action, source, rule.Id, null, steps);

        var resolution = RoutingPolicyService.ResolveProxy(settings, rule);
        if (request.IsUdp && resolution.Proxy is { Protocol: not ProxyProtocol.Socks5 })
            return new(RuleAction.Block, "UdpProxy", rule.Id, null, steps);
        return resolution.Proxy is null
            ? new(RuleAction.Block, "MissingProxy", rule.Id, null, steps)
            : new(RuleAction.Proxy, source, rule.Id, resolution.Proxy.Name, steps,
                request.IsUdp ? null : RoutingPolicyService.ResolveBackup(settings, resolution.Proxy)?.Name)
                { PrimaryProxyId = resolution.Proxy.Id };
    }
}
