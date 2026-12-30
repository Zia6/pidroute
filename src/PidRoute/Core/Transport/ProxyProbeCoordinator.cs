using PidRoute.Core.Storage;

namespace PidRoute.Core.Transport;

/// <summary>
/// The desktop starts probes and commits their results on its UI thread. Network
/// work is bounded across single and group requests, outside any settings transaction.
/// </summary>
internal sealed class ProxyProbeCoordinator
{
    internal const int MaxConcurrent = 4;
    private readonly SemaphoreSlim _slots = new(MaxConcurrent);
    private readonly Dictionary<string, long> _latest = new(StringComparer.Ordinal);
    private long _sequence;

    internal sealed record Attempt(ProxyServerConfig Snapshot, long Number);
    internal sealed record Outcome(Attempt Attempt, ProbeReport Report);

    // Unsaved drafts are useful to test, but cannot supersede a stored measurement.
    internal Attempt Begin(ProxyServerConfig proxy, bool stored)
    {
        long number = stored ? ++_sequence : 0;
        if (stored) _latest[proxy.Id] = number;
        return new(proxy.DeepClone(), number);
    }

    internal async Task<Outcome> RunAsync(Attempt attempt,
        Func<ProxyServerConfig, Task<ProbeReport>> measure)
    {
        await _slots.WaitAsync().ConfigureAwait(false);
        try { return new(attempt, await measure(attempt.Snapshot).ConfigureAwait(false)); }
        finally { _slots.Release(); }
    }

    // Only the latest request for the exact endpoint and credentials may update
    // its card, even when a slow batch finishes after a new single-node check.
    internal bool ApplyCurrent(AppSettings candidate, IEnumerable<Outcome> outcomes)
    {
        bool applied = false;
        foreach (var (attempt, report) in outcomes)
        {
            string id = attempt.Snapshot.Id;
            if (attempt.Number == 0 || !_latest.TryGetValue(id, out var number) || number != attempt.Number) continue;
            _latest.Remove(id);
            var target = candidate.Proxies.FirstOrDefault(p => p.Id == id);
            if (target is null || !ProxyDraft.SameConnection(target, attempt.Snapshot)) continue;
            target.LastLatencyMs = report.RttMs ?? -1;
            target.LastProbe = report;
            applied = true;
        }
        return applied;
    }
}
