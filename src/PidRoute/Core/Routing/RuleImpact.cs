using System.Text.Json.Serialization;

namespace PidRoute.Core.Routing;

/// <summary>
/// Compares the active policy with the editor's unsaved set of rules, using
/// exactly the same cases and proxy identities. No store or engine is needed.
/// </summary>
internal sealed record RuleImpact(int Total, int PassingBefore, int PassingAfter, int Regressions,
    int Fixes, IReadOnlyList<RuleImpactRow> Changes)
{
    internal static RuleImpact Preview(AppSettings current, IReadOnlyList<AppRule> proposed)
    {
        var draft = current.DeepClone();
        draft.ActiveRules = proposed.Select(rule => rule.DeepClone()).ToList();
        draft.EnsureValidStructure();

        var before = RouteChecks.Run(current);
        var after = RouteChecks.Run(draft);
        var changes = new List<RuleImpactRow>();
        int passingBefore = 0, passingAfter = 0, regressions = 0, fixes = 0;
        for (int i = 0; i < before.Count; i++)
        {
            var previous = before[i];
            var next = after[i];
            bool passed = previous.Status == RouteCheckStatus.Match;
            bool passes = next.Status == RouteCheckStatus.Match;
            if (passed) passingBefore++;
            if (passes) passingAfter++;
            if (previous.Status == next.Status && previous.Actual == next.Actual &&
                previous.ActualPrimaryId == next.ActualPrimaryId) continue;

            var kind = passed ? RuleChangeKind.Regression : passes ? RuleChangeKind.Fixed : RuleChangeKind.Different;
            if (kind == RuleChangeKind.Regression) regressions++;
            if (kind == RuleChangeKind.Fixed) fixes++;
            changes.Add(new(i + 1, kind, next.Input, next.Expected, next.ExpectedProxy,
                new(previous.Actual, previous.ActualProxy, previous.Status),
                new(next.Actual, next.ActualProxy, next.Status)));
        }
        return new(before.Count, passingBefore, passingAfter, regressions, fixes, changes);
    }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum RuleChangeKind { Regression, Fixed, Different }

internal sealed record RuleImpactRow(int Index, RuleChangeKind Kind, RoutePreviewRequest Input,
    RuleAction Expected, string? ExpectedProxy, RouteOutcome Before, RouteOutcome After);

internal sealed record RouteOutcome(RuleAction? Action, string? Proxy, RouteCheckStatus Status);
