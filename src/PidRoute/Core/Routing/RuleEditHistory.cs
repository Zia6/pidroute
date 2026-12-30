using PidRoute.Core.Storage;

namespace PidRoute.Core.Routing;

/// <summary>Only counts cross the bridge. The one-step rule snapshot stays in native memory.</summary>
internal sealed record RuleEditSummary(int Total, int Passed, int Changed, int Regressions, int Fixes);

/// <summary>
/// One undo slot for the active profile. Any subsequent settings commit invalidates
/// it, even if the user switches away and back to the same profile. No undo stack,
/// credentials, program arguments or connection records are persisted.
/// </summary>
internal sealed class RuleEditHistory
{
    private sealed record Entry(Guid Revision, string Profile, List<AppRule> Rules, RuleEditSummary Summary);
    private Entry? _previous;

    internal RuleEditSummary? Describe(AppSettings current)
    {
        if (_previous is { } entry &&
            (entry.Revision != current.Revision || entry.Profile != current.ActiveProfileId))
            _previous = null;
        return _previous?.Summary;
    }

    internal static bool IsCurrent(AppSettings current, Guid revision, string? profile) =>
        current.Revision == revision && current.ActiveProfileId == profile;

    private static Entry Capture(AppSettings previous, AppSettings committed)
    {
        var summary = new RuleEditSummary(0, 0, 0, 0, 0);
        if (RouteChecks.Count(previous) != 0)
        {
            var impact = RuleImpact.Compare(previous, committed);
            summary = new(impact.Total, impact.PassingAfter, impact.Changes.Count, impact.Regressions, impact.Fixes);
        }
        return new(committed.Revision, committed.ActiveProfileId,
            previous.ActiveRules.Select(rule => rule.DeepClone()).ToList(), summary);
    }

    internal RuleEditResult Replace(AppSettings current, ISettingsStore store, Guid revision, string? profile,
        IReadOnlyList<AppRule> rules)
    {
        if (!IsCurrent(current, revision, profile)) return RuleEditResult.Stale(current);
        return Commit(current, store, rules, restoring: false);
    }

    internal RuleEditResult Undo(AppSettings current, ISettingsStore store, Guid revision, string? profile)
    {
        if (!IsCurrent(current, revision, profile) || Describe(current) is null)
            return RuleEditResult.Stale(current);
        return Commit(current, store, _previous!.Rules, restoring: true);
    }

    private RuleEditResult Commit(AppSettings current, ISettingsStore store, IReadOnlyList<AppRule> rules, bool restoring)
    {
        // Finish validation, route comparison and copying before the disk write.
        // A failed operation must not replace the live snapshot or consume undo.
        var candidate = RuleImpact.Prepare(current, rules);
        if (!restoring && SameRules(current.ActiveRules, candidate.ActiveRules))
            return new(current, Ok: true, Unchanged: true);
        var previous = restoring ? null : Capture(current, candidate);
        var saved = store.Save(candidate);
        if (!saved.Ok) return new(current, Ok: false, Error: saved.ErrorMessage);
        _previous = previous;
        return new(candidate, Ok: true, Warning: saved.BackupWarning);
    }

    // An unchanged save must not replace an earlier, useful undo with a no-op.
    // Icon data is presentation metadata, hydrated by the host when available.
    private static bool SameRules(IReadOnlyList<AppRule> left, IReadOnlyList<AppRule> right)
    {
        if (left.Count != right.Count) return false;
        for (int i = 0; i < left.Count; i++)
        {
            var a = left[i];
            var b = right[i];
            if (a.Id != b.Id || a.DisplayName != b.DisplayName || a.GetEffectiveScope() != b.GetEffectiveScope() ||
                a.ProcessName != b.ProcessName || a.ExecutablePath != b.ExecutablePath ||
                a.DirectoryPrefix != b.DirectoryPrefix || a.Action != b.Action || a.Transport != b.Transport ||
                a.Launcher != b.Launcher || a.ProxyId != b.ProxyId || a.TargetNetworks != b.TargetNetworks ||
                a.TargetPorts != b.TargetPorts || a.TargetDomains != b.TargetDomains ||
                a.IncludeSpawned != b.IncludeSpawned || a.Enabled != b.Enabled) return false;
        }
        return true;
    }
}

internal sealed record RuleEditResult(AppSettings Settings, bool Ok, bool Changed = false, bool Unchanged = false,
    string? Error = null, string? Warning = null)
{
    internal static RuleEditResult Stale(AppSettings settings) => new(settings, Ok: false, Changed: true);
}
