using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace PidRoute.Core.Transport;

/// <summary>
/// Measures true end-to-end HTTP round-trip latency over an established TLS proxy tunnel
/// (Unified-Delay probe) with full status-line framing and HTTP 204 status verification.
/// </summary>
public static class ProxyLatencyProber
{
    private const int MaxStatusHeaderBytes = 4096;

    // This is deliberately a capability check, not a reachability claim. It
    // performs the relay's real negotiation but sends no UDP payload or DNS query
    // to a third-party test endpoint, and never updates the TCP latency display.
    internal static async Task<ProbeReport> CheckUdpSupportAsync(ProxyServerConfig proxy,
        CancellationToken cancellationToken = default)
    {
        var stage = ProbeStage.Connect;
        if (proxy.Protocol != ProxyProtocol.Socks5) return new(ProbeStage.Udp, ProbeIssue.UdpUnsupported);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var client = new TcpClient();
            _ = await Socks5Connector.OpenUdpControlAsync(client, proxy, deadline.Token, s => stage = s)
                .ConfigureAwait(false);
            return new(ProbeStage.Udp);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is IOException or SocketException or ArgumentException or OperationCanceledException)
        {
            return ProbeReport.FailedAt(stage, ex);
        }
    }

    public static async Task<(bool Ok, int LatencyMs, string Message)> ProbeAsync(
        ProxyServerConfig cfg,
        string testHost = "cp.cloudflare.com",
        ushort testPort = 443,
        ProxyConnectorRegistry? registry = null) =>
        (await DiagnoseAsync(cfg, testHost, testPort, registry).ConfigureAwait(false)).ToLatency();

    internal static async Task<ProbeReport> DiagnoseAsync(
        ProxyServerConfig cfg, string testHost = "cp.cloudflare.com", ushort testPort = 443,
        ProxyConnectorRegistry? registry = null, CancellationToken cancellationToken = default)
    {
        var connectors = registry ?? ProxyConnectorRegistry.CreateDefault();
        var stage = ProbeStage.Connect;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromMilliseconds(6500));
        try
        {
            var request = new ProxyConnectRequest(testHost, IPAddress.None, testPort, cfg);
            using var tunnel = await ProxyTunnel.ConnectAsync(request, connectors, cts.Token, onStage: s => stage = s)
                .ConfigureAwait(false);
            if (tunnel.Handshake.InitialDownstreamBytes.Length != 0) return new(stage, ProbeIssue.Protocol);

            // Report proxy TLS failures separately from a test site's certificate failure.
            stage = ProbeStage.TargetTls;
            await using var ssl = new SslStream(tunnel.Stream, leaveInnerStreamOpen: true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = testHost
            }, cts.Token).ConfigureAwait(false);

            stage = ProbeStage.Response;
            return await MeasureResponseAsync(ssl, testHost, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            return ProbeReport.FailedAt(stage, ex);
        }
    }

    /// <summary>
    /// Sends <c>HEAD /generate_204</c> over an already-established stream, reads until a complete
    /// <c>\r\n</c>-terminated HTTP status line arrives, and validates HTTP 204 (or 200) response status.
    /// </summary>
    public static async Task<(bool Ok, int LatencyMs, string Message)> MeasureHttp204RoundTripAsync(
        Stream tunnelStream,
        string testHost,
        CancellationToken ct) =>
        (await MeasureResponseAsync(tunnelStream, testHost, ct).ConfigureAwait(false)).ToLatency();

    internal static async Task<ProbeReport> MeasureResponseAsync(Stream tunnelStream, string testHost, CancellationToken ct)
    {
        byte[] probeReq = Encoding.ASCII.GetBytes(
            $"HEAD /generate_204 HTTP/1.1\r\nHost: {testHost}\r\nUser-Agent: PidRoute/0.6\r\nConnection: close\r\n\r\n");

        var sw = Stopwatch.StartNew();
        await tunnelStream.WriteAsync(probeReq, ct).ConfigureAwait(false);
        await tunnelStream.FlushAsync(ct).ConfigureAwait(false);

        byte[] buf = new byte[MaxStatusHeaderBytes];
        int total = 0;
        int lineEnd = -1;

        while (total < buf.Length)
        {
            int n = await tunnelStream.ReadAsync(buf.AsMemory(total, buf.Length - total), ct).ConfigureAwait(false);
            if (n <= 0)
                break;

            total += n;
            lineEnd = HttpConnectConnector.FindLineEnd(buf.AsSpan(0, total));
            if (lineEnd >= 0)
                break;
        }
        sw.Stop();

        if (total == 0)
            return new(ProbeStage.Response, ProbeIssue.Closed);

        if (lineEnd < 0)
            return new(ProbeStage.Response, ProbeIssue.Protocol);

        string statusLine = Encoding.ASCII.GetString(buf, 0, lineEnd).Trim();
        int statusCode = HttpConnectConnector.ParseHttpStatusCode(statusLine);
        if (statusCode < 0) return new(ProbeStage.Response, ProbeIssue.Protocol);
        if (statusCode is not (204 or 200)) return new(ProbeStage.Response, ProbeIssue.TargetStatus, statusCode);
        int rtt = Math.Max(1, (int)sw.ElapsedMilliseconds);
        return new(ProbeStage.Response, HttpCode: statusCode, RttMs: rtt);
    }

    public static async Task<List<DetectedLocalProxy>> DetectLocalProxiesAsync()
    {
        (int Port, ProxyProtocol Proto, string Label)[] candidates =
        [
            (7897, ProxyProtocol.Http, "Local HTTP Proxy (7897)"),
            (7890, ProxyProtocol.Http, "Local HTTP Proxy (7890)"),
            (7891, ProxyProtocol.Socks5, "Local SOCKS5 Proxy (7891)"),
            (10808, ProxyProtocol.Socks5, "Local SOCKS5 Proxy (10808)"),
            (10809, ProxyProtocol.Http, "Local HTTP Proxy (10809)"),
            (2080, ProxyProtocol.Socks5, "Local SOCKS5 Proxy (2080)"),
            (1080, ProxyProtocol.Socks5, "Local SOCKS5 Proxy (1080)"),
            (8080, ProxyProtocol.Http, "Local HTTP / Debug Proxy (8080)"),
            (8888, ProxyProtocol.Http, "Local Debug Proxy (8888)")
        ];

        var tasks = candidates.Select(async c =>
        {
            try
            {
                using var cts = new CancellationTokenSource(180);
                using var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                await sock.ConnectAsync(IPAddress.Loopback, c.Port, cts.Token).ConfigureAwait(false);
                return new DetectedLocalProxy
                {
                    Host = "127.0.0.1",
                    Port = c.Port,
                    SuggestedProtocol = c.Proto,
                    Hint = c.Label
                };
            }
            catch
            {
                return null;
            }
        });

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.Where(r => r is not null).Select(r => r!).ToList();
    }
}
