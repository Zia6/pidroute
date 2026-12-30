using System.Net.Sockets;

namespace PidRoute.Core.Transport;

/// <summary>
/// Owns one established tunnel. Failover ends when negotiation succeeds. Client data,
/// including any bytes buffered while reading SNI, can only be sent to the winner.
/// </summary>
internal sealed class ProxyTunnel : IDisposable
{
    public Socket Socket { get; }
    public NetworkStream Stream { get; }
    public ProxyHandshakeResult Handshake { get; }

    private ProxyTunnel(Socket socket, NetworkStream stream, ProxyHandshakeResult handshake)
        => (Socket, Stream, Handshake) = (socket, stream, handshake);

    public static async Task<ProxyTunnel> OpenAsync(TrackedFlow flow, string host, ProxyConnectorRegistry connectors,
        CancellationToken ct, TimeSpan? primaryTimeout = null)
    {
        var backup = flow.BackupProxy;
        var primary = flow.Proxy;
        bool canSwitch = backup is not null && primary.Id != backup.Id;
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
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        NetworkStream? stream = null;
        try
        {
            await socket.ConnectAsync(proxy.Host, proxy.Port, linked.Token).ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: true);
            var request = new ProxyConnectRequest(target, flow.OrigDstIp, flow.OrigDstPort, proxy);
            var response = await connectors.Resolve(proxy.Protocol)
                .HandshakeAsync(stream, request, linked.Token).ConfigureAwait(false);
            return new ProxyTunnel(socket, stream, response);
        }
        catch
        {
            stream?.Dispose();
            socket.Dispose();
            throw;
        }
    }

    public void Dispose() => Stream.Dispose();
}
