using System.Text.Json;

namespace PidRoute.Core.Diagnostics;

internal static class TrafficChecks
{
    internal static void Run(Action<bool, string> check)
    {
        long clock = 9_800;
        var meter = new TrafficMeter(() => clock);
        var tcp = new ConnectionRecord
        {
            Traffic = meter, ProcessName = "Git.exe", Host = "internal.example",
            Action = RuleAction.Proxy, ProxyName = "Office tunnel"
        };
        var udp = new ConnectionRecord
        {
            Traffic = meter, ProcessName = "git.EXE", Transport = "UDP", Action = RuleAction.Proxy
        };
        tcp.AddSent(1024);
        udp.AddReceived(2700);
        var initial = meter.Snapshot();
        check(initial.ElapsedSeconds == 0 && initial.Programs.Single().Total == new TrafficSample(1024, 2700) &&
              initial.History.Length == 60 && initial.History.All(v => v == default),
            "Traffic groups same-name processes across protocols and omits partial seconds from rates");
        check(tcp.Sent == 1024 && udp.Received == 2700 && tcp.Received == 0 && udp.Sent == 0,
            "Traffic aggregation preserves individual connection counters");
        var serialized = JsonSerializer.Serialize(initial);
        check(!serialized.Contains(tcp.Host) && !serialized.Contains(tcp.ProxyName) &&
              !JsonSerializer.Serialize(tcp).Contains(nameof(ConnectionRecord.Traffic)),
            "Traffic snapshots contain no destination or proxy names and records never serialize the meter");

        meter.Record("node.exe", 100, 500);
        clock += 1000;
        tcp.AddReceived(65);
        var all = meter.Snapshot();
        var git = meter.Snapshot("Git.exe");
        check(all.History[^1] == new TrafficSample(1124, 3200) && all.History[^2] == default &&
              git.History[^1] == new TrafficSample(1024, 2700) &&
              git.Programs.Single(x => x.Program == "Git.exe").Rate == git.History[^1] &&
              git.Programs.Count == 2 && meter.Snapshot("unknown").Focus is null,
            "Traffic charts isolate one app without changing totals or including current partial bytes");
        clock += 59_000;
        tcp.AddSent(8);
        check(meter.Snapshot().History[0] == new TrafficSample(1124, 3200),
            "The oldest completed second survives an active sixtieth second");
        clock += 1000;
        udp.AddReceived(7);
        check(meter.Snapshot().History[0] == new TrafficSample(0, 65) &&
              meter.Snapshot().History[^1] == new TrafficSample(8, 0),
            "Ring rollover preserves distinct completed seconds");
        clock += 3_600_000;
        var idle = meter.Snapshot();
        check(idle.History.All(v => v == default) && idle.Programs.All(v => v.Rate == default) &&
              idle.Programs.Sum(x => x.Total.Sent) == 1132, "Idle gaps drain the chart but retain totals");

        meter.Clear();
        check(meter.Snapshot().Programs.Count == 0 && meter.Snapshot().ElapsedSeconds == 0,
            "Clearing usage removes the app list, elapsed time and all buckets");
        tcp.AddReceived(100);
        check(meter.Snapshot().Programs.Single().Total == new TrafficSample(0, 100) && tcp.Received == 165,
            "An open transfer continues after reset without clearing its activity record");
        foreach (var action in new[] { RuleAction.Block, RuleAction.Direct })
        {
            var excluded = new ConnectionRecord { Traffic = meter, ProcessName = "private.exe", Action = action };
            excluded.AddSent(999);
            excluded.AddReceived(55);
        }
        check(meter.Snapshot().Programs.Count == 1, "Direct and blocked records never enter proxy totals");

        meter.Clear();
        Parallel.For(0, 40_000, i => meter.Record(i % 2 == 0 ? "Git.exe" : "git.exe", 100_000, 80_000));
        clock += 1000;
        var same = meter.Snapshot().Programs.Single();
        check(same.Rate == same.Total && same.Total == new TrafficSample(4_000_000_000L, 3_200_000_000L),
            "Parallel transfers share one app and preserve counters beyond 32 bits");
        meter.Clear();
        Parallel.For(0, 450, i => meter.Record($"job{i}.exe", 5, 18));
        clock += 1000;
        var limit = meter.Snapshot("");
        check(limit.Programs.Count == 257 && limit.Programs.Sum(x => x.Total.Sent) == 450 * 5 &&
              limit.History[^1] == new TrafficSample(194 * 5, 194 * 18),
            "High-cardinality names are bounded and excess transfers retain their byte totals");
    }
}
