using System.Text.Json;
using PidRoute.Core;
using PidRoute.Core.Storage;
using PidRoute.Core.Transport;

namespace PidRoute;

public sealed partial class MainForm
{
    private readonly ProxyProbeCoordinator _probes = new();

    private static Task<ProbeReport> DiagnoseProxyAsync(ProxyServerConfig proxy) =>
        ProxyLatencyProber.DiagnoseAsync(proxy);

    private void ApplyProbeResults(IEnumerable<ProxyProbeCoordinator.Outcome> outcomes)
    {
        if (_allowExit || IsDisposed) return;
        // Preserve the existing numeric latency on disk, never the detailed report.
        var (ok, error, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore,
            candidate => _probes.ApplyCurrent(candidate, outcomes) ? (true, null) : (false, null));
        if (ok) _settings = committed;
        var problem = ok ? warning : error;
        if (!string.IsNullOrEmpty(problem))
        {
            _storageWarning = problem;
            _engine.AddLog($"[Storage Warning] {problem}");
        }
    }

    private async Task TestProxyAsync(string requestId, JsonElement message, bool udp)
    {
        var proxy = message.GetProperty("proxy").Deserialize<ProxyServerConfig>(JsonOpts);
        if (proxy is null)
        {
            SendReply(requestId, new { ok = false });
            return;
        }
        string? password = message.TryGetProperty("newPassword", out var p) ? p.GetString() : null;
        bool clear = message.TryGetProperty("clearPassword", out var c) && c.GetBoolean();
        var saved = _settings.Proxies.FirstOrDefault(p => p.Id == proxy.Id);
        if (!ProxyDraft.TryPrepare(proxy, saved, password, clear, _settings.Language, out var invalid))
        {
            SendReply(requestId, new { ok = false, message = invalid });
            return;
        }

        if (udp)
        {
            var support = await ProxyLatencyProber.CheckUdpSupportAsync(proxy);
            SendReply(requestId, new { ok = support.Ok, report = support });
            return;
        }

        bool stored = saved is not null && ProxyDraft.SameConnection(proxy, saved);
        var attempt = _probes.Begin(proxy, stored);
        var outcome = await _probes.RunAsync(attempt, DiagnoseProxyAsync);
        if (_allowExit || IsDisposed) return;
        if (stored) ApplyProbeResults([outcome]);
        SendReply(requestId, new { ok = outcome.Report.Ok, report = outcome.Report, state = BuildFullState() });
    }

    private async Task TestAllProxiesAsync(string requestId)
    {
        var tasks = _settings.Proxies.Select(proxy =>
            _probes.RunAsync(_probes.Begin(proxy, stored: true), DiagnoseProxyAsync)).ToArray();
        var results = await Task.WhenAll(tasks);
        if (_allowExit || IsDisposed) return;
        if (results.Length > 0) ApplyProbeResults(results);
        SendReply(requestId, new { ok = true, state = BuildFullState() });
    }
}
