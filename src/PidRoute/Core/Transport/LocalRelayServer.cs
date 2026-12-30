using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using PidRoute.Core.Routing;

namespace PidRoute.Core.Transport;

public sealed class TrackedFlow
{
    public bool IsIpv6 { get; init; }
    public ushort ClientPort { get; init; }
    public uint OrigDstV4NetworkOrder { get; init; }
    public byte[]? OrigDstV6Bytes { get; init; }
    public IPAddress OrigDstIp { get; init; } = IPAddress.None;
    public ushort OrigDstPort { get; init; }
    public uint Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public string? MatchedRuleName { get; init; }
    public ProxyServerConfig? Proxy { get; init; }
    // A pending domain decision is resolved once, before opening any upstream
    // socket. Null means Block. RelayDirect always uses the original numeric IP.
    internal Func<string?, TrackedFlow?>? ResolveHost;
    internal bool RelayDirect { get; init; }
    public ProxyServerConfig? BackupProxy { get; init; }
    public DnsCacheLookup? DnsHint { get; init; }
    public ConnectionRecord? Record { get; init; }
    public long CreatedTick { get; init; } = Environment.TickCount64;
    public long LastSeenTick;
    public bool ClientFinSeen;
    public bool ServerFinSeen;
    public long FinCompleteTick;
}

/// <summary>
/// Dual-stack local transparent TCP relay with staged startup rollback, extensible upstream
/// <see cref="IProxyConnector"/> strategies, coalesced downstream payload preservation, and
/// half-close vs transport-fault differentiation.
/// </summary>
public sealed class LocalRelayServer : IDisposable
{
    private readonly Func<bool, ushort, TrackedFlow?> _flowLookup;
    private readonly Func<AppSettings> _getSettings;
    private readonly Action<string> _log;
    private readonly ProxyConnectorRegistry _connectors;

    private Socket? _listenerV4;
    private Socket? _listenerV6;
    private CancellationTokenSource? _cts;

    public int Port { get; private set; }

    public LocalRelayServer(
        Func<bool, ushort, TrackedFlow?> flowLookup,
        Func<AppSettings> getSettings,
        Action<string> log,
        ProxyConnectorRegistry? connectors = null)
    {
        _flowLookup = flowLookup;
        _getSettings = getSettings;
        _log = log;
        _connectors = connectors ?? ProxyConnectorRegistry.CreateDefault();
    }

    public void Start(int port, IPAddress? bindV4 = null, IPAddress? bindV6 = null)
    {
        Stop();
        try
        {
            var cts = new CancellationTokenSource();
            _cts = cts;

            _listenerV4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            _listenerV4.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _listenerV4.Bind(new IPEndPoint(bindV4 ?? IPAddress.Any, port));
            _listenerV4.Listen(512);

            int effectivePort = ((IPEndPoint)_listenerV4.LocalEndPoint!).Port;

            _listenerV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            _listenerV6.DualMode = false;
            _listenerV6.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            _listenerV6.Bind(new IPEndPoint(bindV6 ?? IPAddress.IPv6Any, effectivePort));
            _listenerV6.Listen(512);

            Port = effectivePort;
            _ = Task.Run(() => AcceptLoopAsync(_listenerV4, isIpv6: false, cts.Token), CancellationToken.None);
            _ = Task.Run(() => AcceptLoopAsync(_listenerV6, isIpv6: true, cts.Token), CancellationToken.None);
        }
        catch
        {
            // Staged rollback: guarantee v4 socket is closed immediately if v6 bind fails
            Stop();
            throw;
        }
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _cts?.Dispose(); } catch { }
        _cts = null;

        try { _listenerV4?.Close(); _listenerV4?.Dispose(); } catch { }
        try { _listenerV6?.Close(); _listenerV6?.Dispose(); } catch { }
        _listenerV4 = null;
        _listenerV6 = null;
        Port = 0;
    }

    private async Task AcceptLoopAsync(Socket listener, bool isIpv6, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(ct).ConfigureAwait(false);
            }
            catch
            {
                break;
            }

            _ = Task.Run(() => HandleClientAsync(client, isIpv6, ct), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(Socket clientSocket, bool isIpv6, CancellationToken ct)
    {
        using (clientSocket)
        {
            clientSocket.NoDelay = true;
            if (clientSocket.RemoteEndPoint is not IPEndPoint remoteEp)
                return;

            ushort clientPort = (ushort)remoteEp.Port;
            var flow = _flowLookup(isIpv6, clientPort);
            if (flow is null)
                return;

            var settings = _getSettings();
            var proxyCfg = flow.Proxy;
            var record = flow.Record;

            try
            {
                await using var clientStream = new NetworkStream(clientSocket, ownsSocket: false);

                // A deferred snapshot belongs to one accepted client. Drop the closure
                // from the long-lived flow table before waiting for application bytes.
                var resolve = Interlocked.Exchange(ref flow.ResolveHost, null);
                if (resolve is null && flow.Proxy is null) return;
                // 1. Read the application-provided name, if present.
                var (initBuf, initLen, sniffedHost) = await ProtocolSniffer
                    .PeekInitialClientHelloAsync(clientStream, settings.SniffTlsSni, ct)
                    .ConfigureAwait(false);

                string? observed = DomainFilter.TryNormalize(sniffedHost, out var host) ? host : null;
                if (resolve is not null)
                {
                    var resolved = resolve(observed);
                    if (resolved is null) return;
                    if (resolved.RelayDirect)
                    {
                        await RelayDirectAsync(clientStream, clientSocket, resolved,
                            initBuf.AsMemory(0, initLen), ct).ConfigureAwait(false);
                        return;
                    }
                    flow = resolved;
                    proxyCfg = flow.Proxy;
                    record = flow.Record;
                }

                string targetHost = ResolveConnectTarget(sniffedHost, flow, settings.UseDnsFallbackForTarget);
                if (record is not null)
                {
                    record.ObservedHost = observed;
                    if (!string.IsNullOrEmpty(sniffedHost))
                        record.Host = sniffedHost;
                    else if (flow.DnsHint is not null)
                        record.Host = $"{flow.DnsHint.Domain} ({flow.OrigDstIp})";
                }

                // 2. Establish upstream proxy tunnel via registered protocol connector
                var sw = Stopwatch.StartNew();
                using var tunnel = await ProxyTunnel.OpenAsync(flow, targetHost, _connectors, ct).ConfigureAwait(false);
                var upstreamStream = tunnel.Stream;
                var handshake = tunnel.Handshake;

                sw.Stop();
                if (record is not null)
                {
                    record.LatencyMs = (int)sw.ElapsedMilliseconds;
                    record.Status = "Connected";
                }

                // 3a. Forward any downstream tunnel bytes coalesced with the proxy handshake response first
                if (handshake.InitialDownstreamBytes.Length > 0)
                {
                    await clientStream.WriteAsync(handshake.InitialDownstreamBytes, ct).ConfigureAwait(false);
                    if (record is not null)
                        Interlocked.Add(ref record.BytesReceived, handshake.InitialDownstreamBytes.Length);
                }

                // 3b. Forward peeked client payload bytes to upstream
                if (initLen > 0)
                {
                    await upstreamStream.WriteAsync(initBuf.AsMemory(0, initLen), ct).ConfigureAwait(false);
                    if (record is not null)
                        Interlocked.Add(ref record.BytesSent, initLen);
                }

                // 4. Full-duplex streaming with half-close preservation and fault propagation
                await PumpBidirectionalAsync(
                    clientStream,
                    upstreamStream,
                    clientSocket,
                    tunnel.Socket,
                    record,
                    ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                if (record is not null) record.Status = "Closed";
            }
            catch (Exception ex)
            {
                if (record is not null)
                {
                    record.Status = "Error";
                    record.ErrorDetail = ex.Message;
                }
                _log($"[Relay:{record?.ProxyName ?? proxyCfg?.Name ?? "Host policy"}] {flow.ProcessName} -> {flow.OrigDstIp}:{flow.OrigDstPort} error: {ex.Message}");
            }
        }
    }

    private static async Task RelayDirectAsync(Stream client, Socket fromApp, TrackedFlow flow,
        ReadOnlyMemory<byte> firstBytes, CancellationToken ct)
    {
        // A host can only be classified after the application has connected to
        // the local relay. Direct means no upstream proxy and no DNS substitution.
        using var socket = new Socket(flow.OrigDstIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await socket.ConnectAsync(flow.OrigDstIp, flow.OrigDstPort, timeout.Token).ConfigureAwait(false);
        }
        using var direct = new NetworkStream(socket);
        if (!firstBytes.IsEmpty) await direct.WriteAsync(firstBytes, ct).ConfigureAwait(false);
        await PumpBidirectionalAsync(client, direct, fromApp, socket, null, ct).ConfigureAwait(false);
    }

    internal static string ResolveConnectTarget(string? sniffedHost, TrackedFlow flow, bool allowDnsFallback)
    {
        if (!string.IsNullOrEmpty(sniffedHost))
        {
            // A numeric HTTP authority is not a DNS name. Keep the application's
            // original destination even when the HTTP header names a different IP.
            return IPAddress.TryParse(sniffedHost, out _) ? flow.OrigDstIp.ToString() : sniffedHost;
        }

        if (allowDnsFallback && flow.DnsHint is { IsSharedMultiDomainIp: false } hint && !string.IsNullOrEmpty(hint.Domain))
            return hint.Domain;

        return flow.OrigDstIp.ToString();
    }

    internal static async Task PumpBidirectionalAsync(
        Stream clientStream,
        Stream upstreamStream,
        Socket? clientSock,
        Socket? upstreamSock,
        ConnectionRecord? record,
        CancellationToken engineCt)
    {
        using var pumpCts = CancellationTokenSource.CreateLinkedTokenSource(engineCt);
        Exception? firstFault = null;

        async Task CopyOneWayAsync(Stream src, Stream dst, Socket? dstSocket, bool isUpload)
        {
            byte[] buf = ArrayPool<byte>.Shared.Rent(32768);
            try
            {
                while (!pumpCts.Token.IsCancellationRequested)
                {
                    int n = await src.ReadAsync(buf.AsMemory(), pumpCts.Token).ConfigureAwait(false);
                    if (n == 0)
                    {
                        // Send TLS close_notify before the TCP FIN. Leave the other
                        // direction alive for servers which respond only after EOF.
                        if (dst is SslStream encrypted)
                            await encrypted.ShutdownAsync().WaitAsync(pumpCts.Token).ConfigureAwait(false);
                        try { dstSocket?.Shutdown(SocketShutdown.Send); } catch { }
                        return;
                    }

                    await dst.WriteAsync(buf.AsMemory(0, n), pumpCts.Token).ConfigureAwait(false);
                    if (record is not null)
                    {
                        if (isUpload) Interlocked.Add(ref record.BytesSent, n);
                        else Interlocked.Add(ref record.BytesReceived, n);
                    }
                }
            }
            catch (OperationCanceledException) when (pumpCts.Token.IsCancellationRequested)
            {
                // Cancelled due to engine stop or sibling direction fault
            }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref firstFault, ex, null);
                try { pumpCts.Cancel(); } catch { }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        var up = CopyOneWayAsync(clientStream, upstreamStream, upstreamSock, isUpload: true);
        var down = CopyOneWayAsync(upstreamStream, clientStream, clientSock, isUpload: false);
        await Task.WhenAll(up, down).ConfigureAwait(false);

        if (firstFault is not null && !engineCt.IsCancellationRequested)
            throw firstFault;

        if (record is not null && record.Status == "Connected")
            record.Status = "Closed";
    }

    public void Dispose() => Stop();
}
