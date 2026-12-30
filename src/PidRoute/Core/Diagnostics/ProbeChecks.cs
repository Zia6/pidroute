using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using PidRoute.Core.Storage;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Diagnostics;

// No public test URL or local proxy configuration is used here.
internal static class ProbeChecks
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        foreach (var (error, issue) in new (Exception, ProbeIssue)[]
        {
            (new OperationCanceledException(), ProbeIssue.Timeout),
            (new SocketException((int)SocketError.ConnectionRefused), ProbeIssue.Refused),
            (new SocketException((int)SocketError.HostNotFound), ProbeIssue.NameResolution),
            (new SocketException((int)SocketError.HostUnreachable), ProbeIssue.Unreachable),
            (new IOException("hidden", new SocketException((int)SocketError.ConnectionReset)), ProbeIssue.Closed),
            (new EndOfStreamException(), ProbeIssue.Closed),
            (new AuthenticationException("private.example"), ProbeIssue.Tls),
            (new Exception("secret"), ProbeIssue.Failed)
        })
        {
            var failure = ProbeReport.FailedAt(ProbeStage.Connect, error);
            check(!failure.Ok && failure.Issue == issue && failure.Stage == ProbeStage.Connect &&
                  !JsonSerializer.Serialize(failure).Contains(error.Message),
                $"Classify {issue} without using raw error strings");
        }

        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = deadline.Token;
        foreach (var (status, issue) in new (int, ProbeIssue)[]
                 { (403, ProbeIssue.Denied), (407, ProbeIssue.Credentials), (502, ProbeIssue.TunnelRejected) })
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var proxy = new ProxyServerConfig { Port = ((IPEndPoint)listener.LocalEndpoint).Port, Protocol = ProxyProtocol.Http };
            var pending = ProxyLatencyProber.DiagnoseAsync(proxy, "probe.example", cancellationToken: ct);
            using var peer = await listener.AcceptTcpClientAsync(ct);
            var stream = peer.GetStream();
            var headers = await FailoverChecks.ReadHeadersAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} secret-private.example\r\n\r\n"), ct);
            var report = await pending;
            check(headers.StartsWith("CONNECT probe.example:443 ") && !report.Ok && report.Issue == issue &&
                  report.Stage == ProbeStage.Tunnel && report.HttpCode == status &&
                  !JsonSerializer.Serialize(report).Contains("secret") && !report.ToLatency().Message.Contains("secret"),
                $"Loopback CONNECT {status} retains only its numeric status and classified reason");
        }
        foreach (string line in new[] { "HTTP/1.1 2000 OK", "HTTP/1.1 200OK", "HTTP/1.12 200", "HTTP/1.0 +20", "HTTP/1.1 20" })
        {
            using var malformed = new SelfTestSuite.DuplexMockStream(Encoding.ASCII.GetBytes(line + "\r\n\r\n"), 3);
            try
            {
                await new HttpConnectConnector().HandshakeAsync(malformed, new("example.org", IPAddress.None, 443, new()), ct);
                check(false, "Accepted malformed proxy response");
            }
            catch (ProxyNegotiationException ex)
            {
                check(ex is { Issue: ProbeIssue.Protocol, HttpCode: null } && !ex.Message.Contains(line),
                    $"Reject malformed CONNECT status without echoing peer text ({line.Length} characters)");
            }
        }

        foreach (var (reply, issue) in new (byte[], ProbeIssue)[]
        {
            ([5, 255], ProbeIssue.AuthMethod),
            ([5, 2, 1, 1], ProbeIssue.Credentials),
            ([5, 0, 5, 2, 0, 1], ProbeIssue.Denied),
            ([5, 0, 5, 5, 0, 1], ProbeIssue.TunnelRejected),
            ([4, 1], ProbeIssue.Protocol)
        })
        {
            using var stream = new SelfTestSuite.DuplexMockStream(reply, 1);
            try
            {
                var config = new ProxyServerConfig { Protocol = ProxyProtocol.Socks5, Username = "sample", Password = "secret" };
                await new Socks5Connector().HandshakeAsync(stream, new("example.org", IPAddress.None, 443, config), ct);
                check(false, "SOCKS5 invalid negotiation unexpectedly succeeded");
            }
            catch (IOException ex)
            {
                var report = ProbeReport.FailedAt(ProbeStage.Tunnel, ex);
                check(!report.Ok && report.Issue == issue && !JsonSerializer.Serialize(report).Contains("secret") &&
                      (reply.Length < 6 || report.SocksReply == reply[3]),
                    $"SOCKS5 distinguishes {issue} without exposing credentials");
            }
        }
        foreach (var (status, expected) in new (int, ProbeIssue?)[]
                 { (200, null), (204, null), (407, ProbeIssue.TargetStatus), (500, ProbeIssue.TargetStatus) })
        {
            using var stream = new SelfTestSuite.DuplexMockStream(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status} secret-private.example\r\n"), 1);
            var report = await ProxyLatencyProber.MeasureResponseAsync(stream, "check.example", ct);
            check(report.Stage == ProbeStage.Response && report.HttpCode == status && report.Issue == expected &&
                  (report.RttMs is > 0) == (expected is null) && !JsonSerializer.Serialize(report).Contains("secret"),
                $"Target HTTP {status} is distinct from the proxy handshake and strips its reason phrase");
        }
        await CheckOrderingAsync(check, ct);
    }

    private static async Task CheckOrderingAsync(Action<bool, string> check, CancellationToken ct)
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        var proxy = settings.Proxies.Single();
        var coordinator = new ProxyProbeCoordinator();
        var slow = coordinator.Begin(proxy, true);
        var recent = coordinator.Begin(proxy, true);
        var success = new ProbeReport(ProbeStage.Response, HttpCode: 204, RttMs: 42);
        var error = new ProbeReport(ProbeStage.Connect, ProbeIssue.Timeout);
        check(coordinator.ApplyCurrent(settings, [new(recent, success)]) &&
              !coordinator.ApplyCurrent(settings, [new(slow, error)]) && proxy.LastLatencyMs == 42 &&
              proxy.LastProbe == success && settings.DeepClone().Proxies[0].LastProbe == success,
            "A late result in an older batch cannot replace a newer measurement");
        var draft = coordinator.Begin(proxy, false);
        check(!coordinator.ApplyCurrent(settings, [new(draft, error)]) && proxy.LastProbe == success,
            "An unsaved draft does not change the stored proxy result");
        var stale = coordinator.Begin(proxy, true);
        proxy.Password = "other";
        check(!coordinator.ApplyCurrent(settings, [new(stale, error)]) && proxy.LastProbe == success,
            "Credential changes invalidate a pending probe");
        var pending = coordinator.Begin(proxy, true);
        proxy.Host = "changed.example";
        check(!coordinator.ApplyCurrent(settings, [new(pending, error)]) &&
              !JsonSerializer.Serialize(settings).Contains("LastProbe", StringComparison.OrdinalIgnoreCase),
            "An edited address drops stale results and the detailed report stays off disk");
        var edited = proxy.DeepClone();
        edited.Host = "127.0.0.1";
        check(ProxyDraft.TryPrepare(edited, proxy, null, true, "en", out _) &&
              edited.LastProbe is null && edited.LastLatencyMs is null, "Changing the endpoint clears results");
        var finished = coordinator.Begin(proxy, true);
        check(coordinator.ApplyCurrent(settings, [new(finished, error)]) &&
              proxy.LastLatencyMs == -1 && proxy.LastProbe?.Issue == ProbeIssue.Timeout,
            "A current failure keeps the legacy numeric marker and a precise in-memory cause");

        int active = 0;
        int started = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<ProbeReport> Measure(ProxyServerConfig target)
        {
            Interlocked.Increment(ref started);
            Interlocked.Increment(ref active);
            try { await release.Task.WaitAsync(ct); return success; }
            finally { Interlocked.Decrement(ref active); }
        }
        var attempts = Enumerable.Range(0, 12).Select(_ =>
            coordinator.RunAsync(coordinator.Begin(proxy, false), Measure)).ToArray();
        bool bounded = active == ProxyProbeCoordinator.MaxConcurrent && started == active;
        release.TrySetResult();
        var reports = await Task.WhenAll(attempts);
        check(bounded && active == 0 && started == 12 && reports.All(result => result.Report == success),
            "Single and group probes share four slots, release all slots and finish every queued check");
    }
}
