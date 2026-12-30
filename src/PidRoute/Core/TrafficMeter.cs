using System.Collections.Concurrent;

namespace PidRoute.Core;

internal readonly record struct TrafficSample(long Sent, long Received)
{
    public static TrafficSample operator +(TrafficSample a, TrafficSample b)
        => new(a.Sent + b.Sent, a.Received + b.Received);
}

internal sealed record ProgramTraffic(string Program, TrafficSample Total, TrafficSample Rate);
internal sealed record TrafficSnapshot(long ElapsedSeconds, string? Focus, TrafficSample[] History,
    IReadOnlyList<ProgramTraffic> Programs);

/// <summary>
/// Counts application bytes at the relay, independently of the recent connection list.
/// A snapshot is a live view. Only completed seconds contribute to transfer rates.
/// Empty program name is reserved for unknown/overflow entries.
/// </summary>
internal sealed class TrafficMeter
{
    internal const int HistorySeconds = 60;
    internal const int ProgramLimit = 256;

    private readonly Func<long> _milliseconds;
    private Session _session;

    internal TrafficMeter(Func<long>? milliseconds = null)
    {
        _milliseconds = milliseconds ?? (() => Environment.TickCount64);
        _session = new Session(_milliseconds());
    }

    // Relay callbacks always resolve the current session, including on long-lived connections.
    internal void Clear() => Interlocked.Exchange(ref _session, new Session(_milliseconds()));

    internal void Record(string program, int sent, int received)
    {
        if (sent < 0 || received < 0 || (sent == 0 && received == 0)) return;
        var session = Volatile.Read(ref _session);
        var series = session.GetSeries(program);
        series.Add(session.Elapsed(_milliseconds()), sent, received);
    }

    internal TrafficSnapshot Snapshot(string? focus = null)
    {
        var session = Volatile.Read(ref _session);
        long now = session.Elapsed(_milliseconds());
        if (focus is not null && !session.Contains(focus)) focus = null;
        var history = new TrafficSample[HistorySeconds];
        var programs = new List<ProgramTraffic>();
        foreach (var (name, series) in session.Entries)
        {
            var total = series.Total;
            if (total == default) continue;
            programs.Add(new(name, total, series.At(now - 1)));
            if (focus is not null && !string.Equals(focus, name, StringComparison.OrdinalIgnoreCase)) continue;
            for (int i = 0; i < history.Length; i++)
                history[i] += series.At(now - HistorySeconds + i);
        }
        return new(now, focus, history, programs);
    }

    private sealed class Session(long start)
    {
        private readonly ConcurrentDictionary<string, Series> _programs = new(StringComparer.OrdinalIgnoreCase);
        private readonly Lock _newProgram = new();
        private readonly Series _other = new();
        private volatile bool _full;

        internal long Elapsed(long milliseconds) => Math.Max(0, milliseconds - start) / 1000;
        internal bool Contains(string name) => name == "" ? _other.Total != default : _programs.ContainsKey(name);
        internal IEnumerable<KeyValuePair<string, Series>> Entries => _programs.Append(new("", _other));

        internal Series GetSeries(string program)
        {
            if (program.Length == 0) return _other;
            if (_programs.TryGetValue(program, out var series)) return series;
            if (_full) return _other;
            lock (_newProgram)
            {
                if (_programs.TryGetValue(program, out series)) return series;
                if (_full) return _other;
                series = new Series();
                _programs[program] = series;
                _full = _programs.Count >= ProgramLimit;
                return series;
            }
        }
    }

    private sealed class Counters(long second)
    {
        internal readonly long Second = second;
        private long _sent;
        private long _received;

        internal TrafficSample Read() => new(Interlocked.Read(ref _sent), Interlocked.Read(ref _received));

        internal void Add(int sent, int received)
        {
            if (sent > 0) Interlocked.Add(ref _sent, sent);
            if (received > 0) Interlocked.Add(ref _received, received);
        }
    }

    private sealed class Series
    {
        private readonly Counters _total = new(0);
        // The extra slot belongs to the in-progress second.
        private readonly Counters?[] _buckets = new Counters[HistorySeconds + 1];

        internal TrafficSample Total => _total.Read();

        internal TrafficSample At(long second)
        {
            if (second < 0) return default;
            var bucket = Volatile.Read(ref _buckets[second % _buckets.Length]);
            return bucket?.Second == second ? bucket.Read() : default;
        }

        internal void Add(long second, int sent, int received)
        {
            _total.Add(sent, received);
            ref var slot = ref _buckets[second % _buckets.Length];
            while (true)
            {
                var current = Volatile.Read(ref slot);
                if (current?.Second == second)
                {
                    current.Add(sent, received);
                    return;
                }
                // A delayed writer must not replace a newer second after rollover.
                if (current?.Second > second) return;
                var next = new Counters(second);
                next.Add(sent, received);
                if (Interlocked.CompareExchange(ref slot, next, current) == current) return;
            }
        }
    }
}
