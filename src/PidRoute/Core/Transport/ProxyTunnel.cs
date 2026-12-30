using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace PidRoute.Core.Transport;

/// <summary>
/// Owns one established tunnel. Failover ends when negotiation succeeds. Client data,
/// including any bytes buffered while reading SNI, can only be sent to the winner.
/// </summary>
internal sealed class ProxyTunnel : IDisposable
{
    public Socket Socket { get; }
    public Stream Stream { get; }
    public ProxyHandshakeResult Handshake { get; }

    private ProxyTunnel(Socket socket, Stream stream, ProxyHandshakeResult handshake)
        => (Socket, Stream, Handshake) = (socket, stream, handshake);

    public static async Task<ProxyTunnel> OpenAsync(TrackedFlow flow, string host, ProxyConnectorRegistry connectors,
        CancellationToken ct, TimeSpan? primaryTimeout = null)
    {
        var backup = flow.BackupProxy;
        var primary = flow.Proxy ?? throw new InvalidOperationException("A proxy route has no upstream.");
        bool canSwitch = backup is not null && primary.Id != backup.Id &&
            primary.Protocol.MayUseBackup(backup.Protocol);
        try
        {
            var timeout = primaryTimeout ?? TimeSpan.FromSeconds(canSwitch ? 5 : 10);
            return await ConnectOnceAsync(primary, flow, host, connectors, timeout, ct).ConfigureAwait(false);
        }
        catch (Exception error) when (canSwitch && !ct.IsCancellationRequested && IsUnavailable(error))
        {
            ct.ThrowIfCancellationRequested();
            if (flow.Record is { } record)
            {
                record.FailedPrimary = primary.Name;
                record.ProxyName = backup!.Name;
            }

            // Exactly one independent attempt. Do not recurse into the backup's own policy.
            return await ConnectOnceAsync(backup!, flow, host, connectors, TimeSpan.FromSeconds(10), ct)
                .ConfigureAwait(false);
        }
    }

    // Never route around an explicit refusal (e.g. CONNECT 403/407 or SOCKS policy errors).
    private static bool IsUnavailable(Exception error) => error is
        SocketException or OperationCanceledException or EndOfStreamException or IOException { InnerException: SocketException };

    private static async Task<ProxyTunnel> ConnectOnceAsync(ProxyServerConfig proxy, TrackedFlow flow, string target,
        ProxyConnectorRegistry connectors, TimeSpan timeout, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);
        var request = new ProxyConnectRequest(target, flow.OrigDstIp, flow.OrigDstPort, proxy);
        return await ConnectAsync(request, connectors, linked.Token).ConfigureAwait(false);
    }

    // One path for relay, latency checks and TLS-proxied update downloads. Only
    // negotiate CONNECT/SOCKS authentication after TLS has authenticated the proxy.
    internal static async Task<ProxyTunnel> ConnectAsync(ProxyConnectRequest request,
        ProxyConnectorRegistry connectors, CancellationToken ct, X509ChainPolicy? chainPolicy = null,
        Action<ProbeStage>? onStage = null)
    {
        var proxy = request.Proxy;
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        Stream? stream = null;
        try
        {
            await socket.ConnectAsync(proxy.Host, proxy.Port, ct).ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: true);
            var protocol = proxy.Protocol;
            if (protocol.UsesTls())
            {
                onStage?.Invoke(ProbeStage.ProxyTls);
                var tls = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = tls;
                // System trust and hostname validation by default. Tests can supply
                // an isolated local root through X509ChainPolicy, never a trust-all callback.
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = proxy.Host,
                    CertificateChainPolicy = chainPolicy
                }, ct).ConfigureAwait(false);
                protocol = protocol == ProxyProtocol.Https ? ProxyProtocol.Http : ProxyProtocol.Socks5;
            }
            onStage?.Invoke(ProbeStage.Tunnel);
            var response = await connectors.Resolve(protocol)
                .HandshakeAsync(stream, request, ct).ConfigureAwait(false);
            return new ProxyTunnel(socket, stream, response);
        }
        catch
        {
            stream?.Dispose();
            socket.Dispose();
            throw;
        }
    }

    // SocketsHttpHandler owns the returned stream. The update server will wait for
    // a ClientHello, so unsolicited data immediately following CONNECT is invalid.
    internal static async ValueTask<Stream> OpenUpdateStreamAsync(ProxyServerConfig proxy, DnsEndPoint endpoint,
        CancellationToken ct, X509ChainPolicy? chainPolicy = null)
    {
        var request = new ProxyConnectRequest(endpoint.Host, IPAddress.None, checked((ushort)endpoint.Port), proxy);
        var tunnel = await ConnectAsync(request, ProxyConnectorRegistry.CreateDefault(), ct, chainPolicy).ConfigureAwait(false);
        if (tunnel.Handshake.InitialDownstreamBytes.Length == 0) return tunnel.Stream;
        tunnel.Dispose();
        throw new IOException("Unexpected proxy payload before update request.");
    }

    public void Dispose() => Stream.Dispose();
}
