using System.Net;
using System.Text.Json.Serialization;

namespace PidRoute.Core.Routing;

// Local to one profile. These are explicitly saved examples, never activity history.
internal sealed record SavedRouteCheck(
    Guid Id, string ProfileId, RoutePreviewRequest Input,
    // A missing field must not silently become Direct (the zero enum value).
    RuleAction Expected = (RuleAction)(-1), string? ProxyId = null)
{
    internal SavedRouteCheck Copy() => this with
    {
        Input = Input with { Parents = Input.Parents?.ToArray() }
    };
}

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum RouteCheckStatus { Match, ChangedAction, ChangedProxy, Unavailable, Invalid }

internal sealed record RouteCheckRow(Guid Id, RoutePreviewRequest Input, RuleAction Expected, string? ExpectedProxy,
    RuleAction? Actual, string? ActualProxy, string? Reason, RouteCheckStatus Status)
{
    [JsonIgnore]
    internal string? ActualPrimaryId { get; init; }
}

/// <summary>
/// Check network outcomes against the current policy. A rule rename or a different
/// matching rule is fine if it produces the same action and primary proxy.
/// </summary>
internal static class RouteChecks
{
    internal const int PerProfileLimit = 64;

    internal static bool IsUnavailable(RoutePreview result) => result.Reason is "MissingProxy" or "UdpProxy";

    private static IEnumerable<SavedRouteCheck> Active(AppSettings settings) =>
        settings.LocalRouteChecks.Where(check => check.ProfileId == settings.ActiveProfileId);

    internal static int Count(AppSettings settings) => Active(settings).Count();

    internal static IReadOnlyList<RouteCheckRow> Run(AppSettings settings)
    {
        var endpoints = new DirectEndpoints(settings);
        var rows = new List<RouteCheckRow>();
        foreach (var check in Active(settings))
        {
            var preview = RoutePreview.TryCreate(check.Input, settings, endpoints.PreviewBypassReason, out _, includeTrace: false);
            string? expectedProxy = check.Expected == RuleAction.Proxy
                ? settings.Proxies.FirstOrDefault(p => p.Id == check.ProxyId)?.Name : null;
            var status = preview is null || !Enum.IsDefined(check.Expected) ? RouteCheckStatus.Invalid :
                IsUnavailable(preview) ? RouteCheckStatus.Unavailable :
                preview.Action != check.Expected ? RouteCheckStatus.ChangedAction :
                check.Expected == RuleAction.Proxy && (expectedProxy is null || preview.PrimaryProxyId != check.ProxyId)
                    ? RouteCheckStatus.ChangedProxy : RouteCheckStatus.Match;
            rows.Add(new(check.Id, check.Input, check.Expected, expectedProxy, preview?.Action,
                preview?.ProxyName, preview?.Reason, status) { ActualPrimaryId = preview?.PrimaryProxyId });
        }
        return rows;
    }

    // Called on a transaction copy after checking the revision shown to the user.
    // Derive the expectation natively, never trust a client-provided pass or proxy ID.
    internal static (bool Ok, string? Error) Add(AppSettings settings, RoutePreviewRequest request)
    {
        if (Count(settings) >= PerProfileLimit) return (false, "Limit");
        var endpoints = new DirectEndpoints(settings);
        var preview = RoutePreview.TryCreate(request, settings, endpoints.PreviewBypassReason, out _, includeTrace: false);
        if (preview is null || IsUnavailable(preview)) return (false, "Unavailable");

        var input = Canonical(request);
        if (Active(settings).Any(c => SameInput(c.Input, input))) return (false, "Duplicate");
        settings.LocalRouteChecks.Add(new(Guid.NewGuid(), settings.ActiveProfileId, input, preview.Action, preview.PrimaryProxyId));
        return (true, null);
    }

    internal static (bool Ok, string? Error) Remove(AppSettings settings, Guid id)
    {
        int index = settings.LocalRouteChecks.FindIndex(c => c.ProfileId == settings.ActiveProfileId && c.Id == id);
        if (index < 0) return (false, "Stale");
        settings.LocalRouteChecks.RemoveAt(index);
        return (true, null);
    }

    private static RoutePreviewRequest Canonical(RoutePreviewRequest request)
    {
        static string Program(string name) => name.Trim().Trim('"').Replace('/', '\\');
        return request with
        {
            Program = Program(request.Program!),
            Parents = (request.Parents ?? []).Select(Program).ToArray(),
            Address = IPAddress.Parse(request.Address!.Trim()).ToString(),
            Host = !string.IsNullOrWhiteSpace(request.Host) && DomainFilter.TryNormalize(request.Host.Trim(), out var host)
                ? host : null
        };
    }

    private static bool SameInput(RoutePreviewRequest a, RoutePreviewRequest b) =>
        a.IsUdp == b.IsUdp && a.Port == b.Port && a.Address == b.Address && a.Host == b.Host &&
        string.Equals(a.Program, b.Program, StringComparison.OrdinalIgnoreCase) &&
        (a.Parents ?? []).SequenceEqual(b.Parents ?? [], StringComparer.OrdinalIgnoreCase);
}
