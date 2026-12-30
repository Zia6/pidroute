namespace PidRoute.Core.Routing;

public enum ProxyResolutionStatus
{
    Resolved,
    NoProxiesConfigured,
    MissingBoundProxy
}

public sealed record ProxyResolutionResult(
    ProxyResolutionStatus Status,
    ProxyServerConfig? Proxy,
    string? DiagnosticMessage = null);

public enum ProxyRemovalStrategy
{
    RebindToDefault,
    RebindToReplacement,
    DisableAffectedRules
}

public sealed record AffectedRuleRef(
    string ProfileId,
    string ProfileName,
    string RuleId,
    string RuleDisplayName);

public sealed record ProxyDeletionImpact(
    string ProxyId,
    string ProxyName,
    bool IsGlobalDefault,
    IReadOnlyList<string> AffectedProfileNames,
    IReadOnlyList<AffectedRuleRef> AffectedRules,
    IReadOnlyList<string> BackedUpProxyNames)
{
    public bool HasImpact => IsGlobalDefault || AffectedProfileNames.Count > 0 || AffectedRules.Count > 0 || BackedUpProxyNames.Count > 0;
}

/// <summary>
/// Centralizes upstream proxy resolution and referential integrity across profiles and rules.
/// Guarantees that deleting or invalidating a bound proxy never silently reroutes traffic to an unexpected egress.
/// </summary>
public static class RoutingPolicyService
{
    public static ProxyResolutionResult ResolveProxy(AppSettings settings, AppRule? rule)
    {
        if (settings.Proxies.Count == 0)
        {
            return new ProxyResolutionResult(
                ProxyResolutionStatus.NoProxiesConfigured,
                null,
                "No upstream proxies are configured.");
        }

        // Explicit per-rule proxy binding: fail closed if the referenced proxy ID is missing
        if (rule is not null &&
            !string.IsNullOrWhiteSpace(rule.ProxyId) &&
            !string.Equals(rule.ProxyId, "default", StringComparison.OrdinalIgnoreCase))
        {
            var specific = settings.Proxies.FirstOrDefault(p => p.Id == rule.ProxyId);
            if (specific is not null)
                return new ProxyResolutionResult(ProxyResolutionStatus.Resolved, specific);

            return new ProxyResolutionResult(
                ProxyResolutionStatus.MissingBoundProxy,
                null,
                $"Rule '{rule.DisplayName}' is bound to missing proxy ID '{rule.ProxyId}'.");
        }

        var activeProfile = settings.GetActiveProfile();
        string? effectiveDefaultId = !string.IsNullOrWhiteSpace(activeProfile.DefaultProxyId)
            ? activeProfile.DefaultProxyId
            : settings.DefaultProxyId;

        if (!string.IsNullOrWhiteSpace(effectiveDefaultId))
        {
            var def = settings.Proxies.FirstOrDefault(p => p.Id == effectiveDefaultId);
            if (def is not null)
                return new ProxyResolutionResult(ProxyResolutionStatus.Resolved, def);
        }

        if (!string.IsNullOrWhiteSpace(settings.DefaultProxyId))
        {
            var globalDef = settings.Proxies.FirstOrDefault(p => p.Id == settings.DefaultProxyId);
            if (globalDef is not null)
                return new ProxyResolutionResult(ProxyResolutionStatus.Resolved, globalDef);
        }

        return new ProxyResolutionResult(ProxyResolutionStatus.Resolved, settings.Proxies[0]);
    }

    public static ProxyServerConfig? ResolveBackup(AppSettings settings, ProxyServerConfig primary)
    {
        if (string.IsNullOrWhiteSpace(primary.BackupProxyId) || primary.BackupProxyId == primary.Id) return null;
        return settings.Proxies.FirstOrDefault(p =>
            p.Id == primary.BackupProxyId && primary.Protocol.MayUseBackup(p.Protocol));
    }

    public static ProxyDeletionImpact AnalyzeProxyDeletionImpact(AppSettings settings, string proxyId)
    {
        var px = settings.Proxies.FirstOrDefault(p => p.Id == proxyId);
        string pxName = px?.Name ?? proxyId;

        bool isGlobalDefault = string.Equals(settings.DefaultProxyId, proxyId, StringComparison.Ordinal);
        var affectedProfiles = new List<string>();
        var affectedRules = new List<AffectedRuleRef>();

        foreach (var prof in settings.Profiles)
        {
            if (string.Equals(prof.DefaultProxyId, proxyId, StringComparison.Ordinal))
                affectedProfiles.Add(prof.Name);

            foreach (var rule in prof.Rules)
            {
                if (string.Equals(rule.ProxyId, proxyId, StringComparison.Ordinal))
                {
                    affectedRules.Add(new AffectedRuleRef(
                        prof.Id,
                        prof.Name,
                        rule.Id,
                        string.IsNullOrWhiteSpace(rule.DisplayName) ? rule.ProcessName : rule.DisplayName));
                }
            }
        }

        var backedUp = settings.Proxies.Where(p => p.BackupProxyId == proxyId).Select(p => p.Name).ToArray();
        return new ProxyDeletionImpact(proxyId, pxName, isGlobalDefault, affectedProfiles, affectedRules, backedUp);
    }

    public static (bool Ok, string? Error) RemoveProxy(
        AppSettings settings,
        string proxyId,
        ProxyRemovalStrategy strategy = ProxyRemovalStrategy.RebindToDefault,
        string? replacementProxyId = null)
    {
        if (settings.Proxies.Count <= 1)
            return (false, "At least one upstream proxy node must remain configured.");

        int removed = settings.Proxies.RemoveAll(p => p.Id == proxyId);
        if (removed == 0)
            return (false, $"Proxy '{proxyId}' was not found.");

        // Losing a named backup must not silently opt the primary into another egress.
        foreach (var proxy in settings.Proxies)
            if (proxy.BackupProxyId == proxyId) proxy.BackupProxyId = null;

        string fallbackDefaultId = !string.IsNullOrWhiteSpace(replacementProxyId) &&
                                   settings.Proxies.Any(p => p.Id == replacementProxyId)
            ? replacementProxyId
            : settings.Proxies[0].Id;

        if (string.Equals(settings.DefaultProxyId, proxyId, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(settings.DefaultProxyId) ||
            !settings.Proxies.Any(p => p.Id == settings.DefaultProxyId))
        {
            settings.DefaultProxyId = fallbackDefaultId;
        }

        foreach (var prof in settings.Profiles)
        {
            if (string.Equals(prof.DefaultProxyId, proxyId, StringComparison.Ordinal))
                prof.DefaultProxyId = settings.DefaultProxyId;

            foreach (var rule in prof.Rules)
            {
                if (!string.Equals(rule.ProxyId, proxyId, StringComparison.Ordinal))
                    continue;

                switch (strategy)
                {
                    case ProxyRemovalStrategy.RebindToReplacement when !string.IsNullOrWhiteSpace(replacementProxyId):
                        rule.ProxyId = fallbackDefaultId;
                        break;
                    case ProxyRemovalStrategy.DisableAffectedRules:
                        rule.ProxyId = "default";
                        rule.Enabled = false;
                        break;
                    default:
                        rule.ProxyId = "default";
                        break;
                }
            }
        }

        settings.EnsureValidStructure();
        return (true, null);
    }
}
