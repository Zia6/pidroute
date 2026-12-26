using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace Subflow.Core;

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
    public ProxyServerConfig Proxy { get; init; } = new();
    public string? DnsDomain { get; init; }
    public ConnectionRecord? Record { get; init; }
    public long CreatedTick { get; init; } = Environment.TickCount64;
}

public sealed class LocalRelayServer : IDisposable
{
    private readonly Func<bool, ushort, TrackedFlow?> _flowLookup;
    private readonly Func<AppSettings> _getSettings;
    private readonly Action<string> _log;

    private Socket? _listenerV4;
    private Socket? _listenerV6;
    private CancellationTokenSource? _cts;

    public int Port { get; private set; }

    public LocalRelayServer(
        Func<bool, ushort, TrackedFlow?> flowLookup,
        Func<AppSettings> getSettings,
        Action<string> log)
    {
        _flowLookup = flowLookup;
        _getSettings = getSettings;
        _log = log;
    }

    public void Start(int port)
    {
        Stop();
        Port = port;
        _cts = new CancellationTokenSource();

        _listenerV4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        _listenerV4.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _listenerV4.Bind(new IPEndPoint(IPAddress.Any, port));
        _listenerV4.Listen(512);

        _listenerV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        _listenerV6.DualMode = false;
        _listenerV6.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        _listenerV6.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
        _listenerV6.Listen(512);

        _ = Task.Run(() => AcceptLoopAsync(_listenerV4, isIpv6: false, _cts.Token));
        _ = Task.Run(() => AcceptLoopAsync(_listenerV6, isIpv6: true, _cts.Token));
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listenerV4?.Close(); _listenerV4?.Dispose(); } catch { }
        try { _listenerV6?.Close(); _listenerV6?.Dispose(); } catch { }
        _listenerV4 = null;
        _listenerV6 = null;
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

                // 1. Sniff TLS SNI / HTTP Host from initial bytes
                var (initBuf, initLen, sniffedHost) = await ProtocolSniffer
                    .PeekInitialClientHelloAsync(clientStream, settings.SniffTlsSni, ct)
                    .ConfigureAwait(false);

                string targetHost = !string.IsNullOrEmpty(sniffedHost)
                    ? sniffedHost
                    : (!string.IsNullOrEmpty(flow.DnsDomain) ? flow.DnsDomain : flow.OrigDstIp.ToString());

                if (record is not null && !string.IsNullOrEmpty(sniffedHost))
                    record.Host = sniffedHost;

                // 2. Connect to the rule's designated upstream proxy server
                var sw = Stopwatch.StartNew();
                using var upstreamSocket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(10_000);

                await upstreamSocket.ConnectAsync(proxyCfg.Host, proxyCfg.Port, connectCts.Token).ConfigureAwait(false);
                await using var upstreamStream = new NetworkStream(upstreamSocket, ownsSocket: false);

                if (proxyCfg.Protocol == ProxyProtocol.Socks5)
                {
                    await NegotiateSocks5Async(upstreamStream, targetHost, flow.OrigDstIp, flow.OrigDstPort, proxyCfg, connectCts.Token)
                        .ConfigureAwait(false);
                }
                else
                {
                    await NegotiateHttpConnectAsync(upstreamStream, targetHost, flow.OrigDstPort, proxyCfg, connectCts.Token)
                        .ConfigureAwait(false);
                }

                sw.Stop();
                if (record is not null)
                {
                    record.LatencyMs = (int)sw.ElapsedMilliseconds;
                    record.Status = "Connected";
                }

                // 3. Replay peeked ClientHello / initial payload
                if (initLen > 0)
                {
                    await upstreamStream.WriteAsync(initBuf.AsMemory(0, initLen), ct).ConfigureAwait(false);
                    if (record is not null)
                        Interlocked.Add(ref record.BytesSent, initLen);
                }

                // 4. Full-duplex streaming
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var upTask = PumpAsync(clientStream, upstreamStream, clientSocket, upstreamSocket, isUpload: true, record, linked.Token);
                var downTask = PumpAsync(upstreamStream, clientStream, upstreamSocket, clientSocket, isUpload: false, record, linked.Token);
                await Task.WhenAll(upTask, downTask).ConfigureAwait(false);

                if (record is not null && record.Status == "Connected")
                    record.Status = "Closed";
            }
            catch (Exception ex)
            {
                if (record is not null)
                    record.Status = "Error";
                _log($"[Relay:{proxyCfg.Name}] {flow.ProcessName} -> {flow.OrigDstIp}:{flow.OrigDstPort} failed: {ex.Message}");
            }
        }
    }

    private static async Task PumpAsync(
        NetworkStream src,
        NetworkStream dst,
        Socket srcSock,
        Socket dstSock,
        bool isUpload,
        ConnectionRecord? record,
        CancellationToken ct)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(32768);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n = await src.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false);
                if (n <= 0) break;
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                if (record is not null)
                {
                    if (isUpload) Interlocked.Add(ref record.BytesSent, n);
                    else Interlocked.Add(ref record.BytesReceived, n);
                }
            }
        }
        catch
        {
            // Normal teardown on reset/cancel
        }
        finally
        {
            try { dstSock.Shutdown(SocketShutdown.Send); } catch { }
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static async Task NegotiateHttpConnectAsync(
        NetworkStream stream,
        string targetHost,
        ushort targetPort,
        ProxyServerConfig cfg,
        CancellationToken ct)
    {
        string formattedHost = targetHost.Contains(':') && !targetHost.StartsWith('[')
            ? $"[{targetHost}]"
            : targetHost;

        var sb = new StringBuilder(256);
        sb.Append($"CONNECT {formattedHost}:{targetPort} HTTP/1.1\r\n");
        sb.Append($"Host: {formattedHost}:{targetPort}\r\n");
        sb.Append("Proxy-Connection: Keep-Alive\r\n");
        if (!string.IsNullOrEmpty(cfg.Username))
        {
            var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cfg.Username}:{cfg.Password ?? ""}"));
            sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
        }
        sb.Append("\r\n");

        byte[] req = Encoding.ASCII.GetBytes(sb.ToString());
        await stream.WriteAsync(req, ct).ConfigureAwait(false);

        byte[] respBuf = new byte[4096];
        int total = 0;
        int headerEnd = -1;
        while (total < respBuf.Length)
        {
            int n = await stream.ReadAsync(respBuf.AsMemory(total, respBuf.Length - total), ct).ConfigureAwait(false);
            if (n <= 0)
                throw new IOException("HTTP proxy closed connection during CONNECT");
            total += n;
            headerEnd = FindHeaderEnd(respBuf.AsSpan(0, total));
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0)
            throw new IOException("HTTP proxy CONNECT response header too large");

        string statusLine = Encoding.ASCII.GetString(respBuf, 0, Math.Min(headerEnd, 128)).Split("\r\n")[0];
        if (!statusLine.Contains(" 200 ", StringComparison.Ordinal) && !statusLine.EndsWith(" 200", StringComparison.Ordinal))
            throw new IOException($"HTTP CONNECT rejected: {statusLine}");
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
                return i + 4;
        }
        return -1;
    }

    private static async Task NegotiateSocks5Async(
        NetworkStream stream,
        string targetHost,
        IPAddress fallbackIp,
        ushort targetPort,
        ProxyServerConfig cfg,
        CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrEmpty(cfg.Username);
        byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await stream.WriteAsync(greeting, ct).ConfigureAwait(false);

        byte[] choice = new byte[2];
        await ReadExactAsync(stream, choice, ct).ConfigureAwait(false);
        if (choice[0] != 0x05)
            throw new IOException("Invalid SOCKS5 greeting");

        if (choice[1] == 0x02 && hasAuth)
        {
            byte[] u = Encoding.UTF8.GetBytes(cfg.Username!);
            byte[] p = Encoding.UTF8.GetBytes(cfg.Password ?? "");
            byte[] authReq = new byte[3 + u.Length + p.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)u.Length;
            Buffer.BlockCopy(u, 0, authReq, 2, u.Length);
            authReq[2 + u.Length] = (byte)p.Length;
            Buffer.BlockCopy(p, 0, authReq, 3 + u.Length, p.Length);
            await stream.WriteAsync(authReq, ct).ConfigureAwait(false);

            byte[] authResp = new byte[2];
            await ReadExactAsync(stream, authResp, ct).ConfigureAwait(false);
            if (authResp[1] != 0x00)
                throw new IOException("SOCKS5 authentication failed");
        }
        else if (choice[1] != 0x00)
        {
            throw new IOException($"SOCKS5 unsupported auth method: {choice[1]}");
        }

        byte[] req;
        if (!IPAddress.TryParse(targetHost, out var parsedIp))
        {
            byte[] dom = Encoding.ASCII.GetBytes(targetHost);
            req = new byte[7 + dom.Length];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = 0x03; // DOMAINNAME (remote DNS resolution)
            req[4] = (byte)dom.Length;
            Buffer.BlockCopy(dom, 0, req, 5, dom.Length);
            req[5 + dom.Length] = (byte)(targetPort >> 8);
            req[6 + dom.Length] = (byte)(targetPort & 0xFF);
        }
        else
        {
            byte[] ipBytes = parsedIp.GetAddressBytes();
            bool v6 = parsedIp.AddressFamily == AddressFamily.InterNetworkV6;
            req = new byte[6 + ipBytes.Length];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = v6 ? (byte)0x04 : (byte)0x01;
            Buffer.BlockCopy(ipBytes, 0, req, 4, ipBytes.Length);
            req[4 + ipBytes.Length] = (byte)(targetPort >> 8);
            req[5 + ipBytes.Length] = (byte)(targetPort & 0xFF);
        }

        await stream.WriteAsync(req, ct).ConfigureAwait(false);

        byte[] hdr = new byte[4];
        await ReadExactAsync(stream, hdr, ct).ConfigureAwait(false);
        if (hdr[1] != 0x00)
            throw new IOException($"SOCKS5 CONNECT failed with code {hdr[1]}");

        int restLen = hdr[3] switch
        {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => await ReadDomainSkipLenAsync(stream, ct).ConfigureAwait(false),
            _ => throw new IOException($"Unknown SOCKS5 ATYP {hdr[3]}")
        };
        if (restLen > 0)
        {
            byte[] skip = new byte[restLen];
            await ReadExactAsync(stream, skip, ct).ConfigureAwait(false);
        }
    }

    private static async Task<int> ReadDomainSkipLenAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] lenByte = new byte[1];
        await ReadExactAsync(stream, lenByte, ct).ConfigureAwait(false);
        return lenByte[0] + 2;
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buf, CancellationToken ct)
    {
        int read = 0;
        while (read < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(read, buf.Length - read), ct).ConfigureAwait(false);
            if (n <= 0) throw new EndOfStreamException();
            read += n;
        }
    }

    public static async Task<(bool Ok, int LatencyMs, string Message)> TestProxyAsync(
        ProxyServerConfig cfg,
        string testHost = "www.gstatic.com",
        ushort testPort = 443)
    {
        try
        {
            using var cts = new CancellationTokenSource(6500);
            using var sock = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await sock.ConnectAsync(cfg.Host, cfg.Port, cts.Token).ConfigureAwait(false);
            await using var stream = new NetworkStream(sock, ownsSocket: false);

            if (cfg.Protocol == ProxyProtocol.Socks5)
                await NegotiateSocks5Async(stream, testHost, IPAddress.None, testPort, cfg, cts.Token).ConfigureAwait(false);
            else
                await NegotiateHttpConnectAsync(stream, testHost, testPort, cfg, cts.Token).ConfigureAwait(false);

            // Unified-delay end-to-end test: complete TLS handshake so Clash/Mihomo actually dials the remote proxy node,
            // then time a real HTTP/1.1 /generate_204 round-trip over the encrypted tunnel.
            await using var ssl = new SslStream(stream, leaveInnerStreamOpen: true);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = testHost
            }, cts.Token).ConfigureAwait(false);

            byte[] probeReq = Encoding.ASCII.GetBytes(
                $"HEAD /generate_204 HTTP/1.1\r\nHost: {testHost}\r\nUser-Agent: Subflow/2.0\r\nConnection: close\r\n\r\n");

            var sw = Stopwatch.StartNew();
            await ssl.WriteAsync(probeReq, cts.Token).ConfigureAwait(false);
            await ssl.FlushAsync(cts.Token).ConfigureAwait(false);

            byte[] resp = new byte[256];
            int n = await ssl.ReadAsync(resp, cts.Token).ConfigureAwait(false);
            sw.Stop();

            if (n <= 0)
                return (false, -1, "Empty response from target through proxy");

            string status = Encoding.ASCII.GetString(resp, 0, Math.Min(n, 64)).Split("\r\n")[0];
            if (!status.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase))
                return (false, -1, $"Unexpected response: {status}");

            int rtt = Math.Max(1, (int)sw.ElapsedMilliseconds);
            return (true, rtt, $"{rtt} ms");
        }
        catch (Exception ex)
        {
            return (false, -1, ex.Message);
        }
    }

    /// <summary>
    /// Scans well-known local proxy client ports in parallel (<250ms) to help users add existing local proxies with 1 click.
    /// </summary>
    public static async Task<List<DetectedLocalProxy>> DetectLocalProxiesAsync()
    {
        (int Port, ProxyProtocol Proto, string Label)[] candidates =
        [
            (7897, ProxyProtocol.Http, "Clash Verge / Mihomo (7897)"),
            (7890, ProxyProtocol.Http, "Clash Mixed (7890)"),
            (7891, ProxyProtocol.Socks5, "Clash SOCKS5 (7891)"),
            (10808, ProxyProtocol.Socks5, "v2rayN SOCKS5 (10808)"),
            (10809, ProxyProtocol.Http, "v2rayN HTTP (10809)"),
            (2080, ProxyProtocol.Socks5, "Sing-box / NekoRay (2080)"),
            (1080, ProxyProtocol.Socks5, "Local SOCKS5 (1080)")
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

    public void Dispose() => Stop();
}
