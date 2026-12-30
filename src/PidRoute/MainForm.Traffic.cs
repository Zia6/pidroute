using System.Text.Json;
using PidRoute.Core;

namespace PidRoute;

public sealed partial class MainForm
{
    private TrafficMeter? _demoTraffic;

    private void ReplyWithTraffic(string requestId, JsonElement request, bool clear)
    {
        var meter = _demoMode ? _demoTraffic ??= CreateDemoTraffic() : _engine.Traffic;
        string? focus = !clear && request.TryGetProperty("focus", out var value) &&
            value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        if (clear) meter.Clear();
        SendReply(requestId, meter.Snapshot(focus));
    }

    // A deterministic minute of synthetic transfers, never taken from the user's network.
    private static TrafficMeter CreateDemoTraffic()
    {
        long tick = 0;
        var meter = new TrafficMeter(() => tick);
        var random = new Random(94);
        for (int i = 0; i < TrafficMeter.HistorySeconds; i++)
        {
            double burst = Math.Exp(-Math.Pow((i - 17) / 3.5, 2)) +
                0.8 * Math.Exp(-Math.Pow((i - 42) / 6.0, 2));
            meter.Record("python.exe", random.Next(32000, 88000), (int)(random.Next(1250000, 2100000) * burst));
            meter.Record("language_server_windows_x64.exe", random.Next(18000, 152000), random.Next(26000, 410000));
            if (i is >= 22 and < 36)
                meter.Record("git-remote-https.exe", random.Next(310000, 772000), random.Next(16000, 91000));
            if (i >= 50)
                meter.Record("Code.exe", random.Next(17000, 120000), random.Next(260000, 750000));
            tick += 1000;
        }
        return meter;
    }
}
