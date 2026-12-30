namespace PidRoute.Core.Routing;

/// <summary>
/// Describes the exact change shown before saving a direct rule from the process tree.
/// A restricted change never edits an unrestricted rule for the same executable.
/// </summary>
internal sealed record ChildDirectPlan(
    string ProfileId,
    RuleMatchScope Scope,
    string Target,
    int ExistingIndex,
    string? ExistingRuleId,
    string? ExistingRuleName,
    RuleAction? ExistingAction,
    bool? ExistingEnabled,
    bool IncludeSpawned,
    string? Launcher = null)
{
    public static ChildDirectPlan Describe(RoutingProfile profile, string executablePath, string processName,
        string? launcher = null)
    {
        bool hasPath = !string.IsNullOrWhiteSpace(executablePath);
        var scope = hasPath ? RuleMatchScope.ExactPath : RuleMatchScope.ProcessName;
        var target = hasPath ? NormalizePath(executablePath) : processName.Trim();
        int index = profile.Rules.FindIndex(rule =>
            string.Equals(rule.Launcher, launcher, StringComparison.OrdinalIgnoreCase) &&
            rule.Transport == RuleTransport.Tcp && rule.Destinations == DestinationFilter.Any &&
            rule.Domains == DomainFilter.Any &&
            rule.GetEffectiveScope() == scope &&
            string.Equals(hasPath ? NormalizePath(rule.ExecutablePath) : rule.ProcessName?.Trim(),
                target, StringComparison.OrdinalIgnoreCase));

        var existing = index < 0 ? null : profile.Rules[index];
        return new(profile.Id, scope, target, index, existing?.Id, existing?.DisplayName,
            existing?.Action, existing?.Enabled, existing?.IncludeSpawned ?? (launcher is null), launcher);
    }

    // Apply only to the transaction's private copy after verifying the preview.
    public AppRule ApplyTo(RoutingProfile profile, string processName, string friendlyName, string? iconUrl)
    {
        var rule = ExistingIndex < 0 ? new AppRule
        {
            DisplayName = friendlyName,
            MatchScope = Scope,
            Launcher = Launcher,
            ProcessName = processName,
            ExecutablePath = Scope == RuleMatchScope.ExactPath ? Target : null,
            IncludeSpawned = IncludeSpawned,
            IconDataUrl = iconUrl
        } : profile.Rules[ExistingIndex];

        if (ExistingIndex >= 0) profile.Rules.RemoveAt(ExistingIndex);
        rule.Action = RuleAction.Direct;
        rule.Enabled = true;
        profile.Rules.Insert(0, rule);
        return rule;
    }

    private static string NormalizePath(string? path) => (path ?? string.Empty).Trim().Replace('/', '\\');
}
