using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using PidRoute.Core.Driver;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Diagnostics;

/// <summary>All tests use local sockets and user-mode WinDivert helpers. No elevation or external network.</summary>
internal static class UdpChecks
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckRules(check);
        CheckOwnerTable(check);
        check(WinDivertNative.WinDivertHelperCompileFilter(WinDivertEngine.UdpFilter,
            WinDivertNative.WINDIVERT_LAYER_NETWORK, IntPtr.Zero, 0, out _, out _), "Opt-in UDP filter compiles");
        foreach (bool v6 in new[] { false, true })
        {
            var local = new IPEndPoint(IPAddress.Parse(v6 ? "2001:db8::1" : "192.0.2.1"), 42321);
            var remote = new IPEndPoint(IPAddress.Parse(v6 ? "2001:db8::2" : "198.51.100.2"), 443);
            CheckPackets(local, remote, check);
            if (!v6 || Socket.OSSupportsIPv6)
            {
                try { await CheckRelayAsync(local, remote, check).ConfigureAwait(false); }
                catch (Exception ex) { check(false, $"SOCKS5 UDP loopback ({remote.AddressFamily}): {ex}"); }
            }
        }
        try
        {
            await CheckCapabilityAsync(check, accept: true).ConfigureAwait(false);
            await CheckCapabilityAsync(check, accept: false).ConfigureAwait(false);
        }
        catch (Exception ex) { check(false, $"UDP support probe: {ex}"); }
        try { await CheckDeniedAsync(check).ConfigureAwait(false); }
        catch (Exception ex) { check(false, $"SOCKS5 UDP rejection: {ex}"); }
    }

    private static void CheckRules(Action<bool, string> check)
    {
        var settings = SelfTestSuite.SettingsWithTestProxy();
        var old = JsonSerializer.Deserialize<AppRule>("""{"ProcessName":"test.exe","DisplayName":"Legacy"}""")!;
        settings.ActiveRules = [old];
        var v1 = RuleProfileFile.FromActiveProfile(settings);
        check(!WinDivertEngine.NeedsUdp(settings) && old.AppliesTo(false) && !old.AppliesTo(true) &&
              v1.Version == 1 && !Encoding.UTF8.GetString(v1.Encode()).Contains("transport"),
            "Existing rules stay TCP-only without enabling UDP capture or changing the v1 interchange format");
        var rule = new AppRule { DisplayName = "Data", ProcessName = "test.exe", Transport = RuleTransport.Udp };
        settings.ActiveRules.Add(rule);
        var v2 = RuleProfileFile.Read(new MemoryStream(RuleProfileFile.FromActiveProfile(settings).Encode()));
        var bound = v2.Bind(settings, "Imported", settings.Proxies[0].Id, []);
        bool rejected = false;
        try { _ = (v2 with { Version = 1 }).Encode(); }
        catch (InvalidDataException) { rejected = true; }
        check(rejected && v2.Version == 2 && bound.Rules[1].Transport == RuleTransport.Udp &&
              settings.DeepClone().ActiveRules[1].Transport == RuleTransport.Udp,
            "UDP survives clone and versioned profile import, v1 cannot misinterpret a UDP rule");

        RoutePreview? Preview(bool udp) => RoutePreview.TryCreate(new("test.exe", [], "192.0.2.5", 443, udp),
            settings, _ => null, out _);
        settings.Proxies[0].Protocol = ProxyProtocol.Http;
        var denied = Preview(true);
        check(WinDivertEngine.NeedsUdp(settings) && denied is { Action: RuleAction.Block, Reason: "UdpProxy" } &&
              denied.Steps[0].Check == RuleCheck.Transport && Preview(false)?.RuleId == old.Id,
            "Protocol mismatch falls through to the correct rule, HTTP cannot relay UDP");
        settings.Proxies[0].Protocol = ProxyProtocol.Socks5;
        check(Preview(true) is { Action: RuleAction.Proxy, BackupName: null } udp && udp.RuleId == rule.Id,
            "UDP preview uses only the selected SOCKS5 proxy");
        rule.Enabled = false;
        check(!WinDivertEngine.NeedsUdp(settings) && Preview(true)?.Action == RuleAction.Direct,
            "Disabling the last UDP rule turns off UDP capture");
        rule.Enabled = true;
        rule.Transport = RuleTransport.Both;
        var process = new ProcessMetadata { Pid = 100, ProcessName = "test.exe", CreationFileTime = 10 };
        var tree = new RuleProcessTreeService().BuildRuleTrees(settings.ActiveRules, [process], [], 15_000);
        check(tree[rule.Id].Roots.Single().Status == ProcessTreeNodeStatus.Conditional &&
              rule.AppliesTo(true) && rule.AppliesTo(false),
            "A combined rule with different TCP and UDP winners is marked conditional");
    }

    private static void CheckOwnerTable(Action<bool, string> check)
    {
        var table = new UdpOwnerTable();
        foreach (var ip in new[] { IPAddress.Any, IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6) continue;
            using var client = new UdpClient(new IPEndPoint(ip, 0));
            var ep = (IPEndPoint)client.Client.LocalEndPoint!;
            var addr = new IPEndPoint(ip.Equals(IPAddress.Any) ? IPAddress.Loopback : ip, ep.Port);
            check(table.Resolve(addr) == (uint)Environment.ProcessId, $"Native UDP owner lookup for {ip}");
        }

        if (Socket.OSSupportsIPv6)
        {
            using var dual = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true };
            dual.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
            int dualPort = ((IPEndPoint)dual.LocalEndPoint!).Port;
            check(table.Resolve(new IPEndPoint(IPAddress.Loopback, dualPort)) == (uint)Environment.ProcessId,
                "Dual-stack AF_INET6 UDP socket sending IPv4 packets resolves to its owning PID");
        }

        var local = new IPEndPoint(IPAddress.Loopback, 51234);
        byte[] data = new byte[4 + 12 * 2];
        data[0] = 2;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(8), (ushort)local.Port);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(20), (ushort)local.Port);
        data[12] = 42;
        data[24] = 77;
        local.Address.TryWriteBytes(data.AsSpan(16), out _);
        check(UdpOwnerTable.FindOwner(data, local) == 0 && UdpOwnerTable.FindOwner(data.AsSpan(0, 15), local) == 0,
            "Ambiguous and truncated UDP owner tables never select an arbitrary PID");
        data[16] = 192;
        check(UdpOwnerTable.FindOwner(data, local) == 42, "A different interface's UDP binding is ignored");
    }

    private static void CheckPackets(IPEndPoint local, IPEndPoint remote, Action<bool, string> check)
    {
        string family = local.AddressFamily.ToString();
        byte[] payload = [0xff, 0, 7, 0, 5];
        var codec = new Socks5Datagram(remote);
        var framed = codec.Wrap(payload);
        check(codec.TryUnwrap(framed, out var decoded) && decoded.Span.SequenceEqual(payload) &&
              codec.TryUnwrap(codec.Wrap([]), out var empty) && empty.IsEmpty,
            $"UDP binary and empty datagrams round-trip ({family})");
        framed[2] = 1;
        bool noFragment = !codec.TryUnwrap(framed, out _);
        framed[2] = 0;
        framed[framed.Length - payload.Length - 1] ^= 1;
        check(noFragment && !codec.TryUnwrap(framed, out _) && !codec.TryUnwrap(framed.AsMemory(0, 4), out _),
            $"UDP fragments, wrong source ports and truncated replies are discarded ({family})");

        var reply = UdpPacket.BuildReply(local, remote, payload, 4, 2, out var address);
        check(UdpPacket.TryParse(reply, out var packet) && packet.Local.Equals(remote) && packet.Remote.Equals(local) &&
              reply.AsSpan(packet.Offset, packet.Length).SequenceEqual(payload) &&
              BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(packet.Offset - 2)) != 0 &&
              address.NetworkIfIdx == 4 && address.NetworkSubIfIdx == 2 && !address.Outbound &&
              address.IPv6 == (local.AddressFamily == AddressFamily.InterNetworkV6),
            $"WinDivert reply endpoint reversal, interface, length and checksum ({family})");
        reply[packet.Offset - 3] = 1;
        check(!UdpPacket.TryParse(reply, out _) && !UdpPacket.TryParse(reply.AsSpan(0, 23), out _),
            $"Malformed packet lengths do not reach the UDP relay ({family})");
    }

    private static async Task CheckRelayAsync(IPEndPoint local, IPEndPoint remote, Action<bool, string> check)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ct = deadline.Token;
        bool v6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
        var ip = v6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        using var server = new TcpListener(ip, 0);
        server.Start();
        using var socket = new UdpClient(new IPEndPoint(ip, 0));
        var proxy = new ProxyServerConfig { Protocol = ProxyProtocol.Socks5, Host = ip.ToString(),
            Port = ((IPEndPoint)server.LocalEndpoint).Port };
        var key = new UdpFlowKey(42, 12, local, remote, 3, 0, "rule", proxy.Id);
        var meter = new TrafficMeter();
        var record = new ConnectionRecord { ProcessName = "voice.exe", Action = RuleAction.Proxy, Traffic = meter };
        var received = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var relay = new Socks5UdpRelay((flow, bytes) =>
        {
            if (flow == key) received.TrySetResult(bytes.ToArray());
        });
        byte[] payload = [1, 2, 3, 0, 0, 0xff];
        int records = 0;
        ConnectionRecord Start() { records++; return record; }
        check(relay.Enqueue(key, proxy, payload, Start) == UdpEnqueueResult.Queued &&
              relay.Enqueue(key, proxy, [4, 5], Start) == UdpEnqueueResult.Queued && records == 1,
            $"Two datagrams share one association and one activity record ({ip})");

        using var connection = await server.AcceptTcpClientAsync(ct);
        var stream = connection.GetStream();
        var request = await ReadCommandAsync(stream, v6, ct);
        check(request[0] == 5 && request[1] == 3 && request[2] == 0 && request[3] == (v6 ? 4 : 1) &&
              request.Skip(4).All(b => b == 0) && !socket.Client.Poll(0, SelectMode.SelectRead),
            $"UDP ASSOCIATE requests a wildcard binding before sending application data ({ip})");
        request[1] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(request.Length - 2),
            (ushort)((IPEndPoint)socket.Client.LocalEndPoint!).Port);
        await stream.WriteAsync(request, ct);
        var first = await socket.ReceiveAsync(ct);
        var second = await socket.ReceiveAsync(ct);
        var framed = first.Buffer;
        int header = v6 ? 22 : 10;
        check(framed.AsSpan(0, 3).SequenceEqual(new byte[3]) && framed[3] == (v6 ? 4 : 1) &&
              framed.AsSpan(4, header - 6).SequenceEqual(remote.Address.GetAddressBytes()) &&
              BinaryPrimitives.ReadUInt16BigEndian(framed.AsSpan(header - 2)) == remote.Port &&
              framed.AsSpan(header).SequenceEqual(payload) && second.Buffer.AsSpan(header).SequenceEqual(new byte[] { 4, 5 }),
            $"Real UDP loopback preserves order, payload and destination ({ip})");
        // An incorrect source port must not win even when a reply is sent from the trusted relay socket.
        var wrong = second.Buffer;
        wrong[header - 1] ^= 1;
        await socket.SendAsync(wrong, first.RemoteEndPoint, ct);
        await socket.SendAsync(framed, first.RemoteEndPoint, ct);
        var answer = await received.Task.WaitAsync(ct);
        connection.Close();
        while (record.Status == "Connected") await Task.Delay(10, ct);
        check(answer.SequenceEqual(payload) && record.Sent == 8 && record.Received == 6 && record.Status == "Closed",
            $"Unexpected sender ignored, payload-only counters and control EOF close ({ip})");
        check(meter.Snapshot().Programs.Single().Total == new TrafficSample(8, 6),
            $"UDP usage excludes SOCKS headers and discarded datagrams ({ip})");
    }

    private static async Task<byte[]> ReadCommandAsync(NetworkStream stream, bool v6, CancellationToken ct)
    {
        byte[] bytes = new byte[3];
        await stream.ReadExactlyAsync(bytes, ct);
        if (!bytes.SequenceEqual(new byte[] { 5, 1, 0 })) throw new IOException("Unexpected greeting");
        await stream.WriteAsync(new byte[] { 5, 0 }, ct);
        var command = new byte[v6 ? 22 : 10];
        await stream.ReadExactlyAsync(command, ct);
        return command;
    }

    private static async Task CheckCapabilityAsync(Action<bool, string> check, bool accept)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ct = timeout.Token;
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        using var sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var proxy = new ProxyServerConfig { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1",
            Port = ((IPEndPoint)server.LocalEndpoint).Port, LastLatencyMs = 456 };
        var probe = ProxyLatencyProber.CheckUdpSupportAsync(proxy, ct);
        using var connection = await server.AcceptTcpClientAsync(ct);
        var stream = connection.GetStream();
        var request = await ReadCommandAsync(stream, false, ct);
        bool correct = request[1] == 3;
        request[1] = accept ? (byte)0 : (byte)7;
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(8), (ushort)((IPEndPoint)sink.Client.LocalEndPoint!).Port);
        await stream.WriteAsync(request, ct);
        var result = await probe;
        bool closed;
        try { closed = await stream.ReadAsync(new byte[1], ct) == 0; }
        catch (IOException ex) when (!accept && ex.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
        {
            // On an explicit denial the client stops at REP, leaving BND.ADDR unread.
            // Windows can reset this socket instead of sending an orderly FIN.
            closed = true;
        }
        check(correct && result.Ok == accept && result.Stage == ProbeStage.Udp &&
              (accept || result is { Issue: ProbeIssue.UdpUnsupported, SocksReply: 7 }) &&
              closed && !sink.Client.Poll(0, SelectMode.SelectRead)
              && proxy.LastLatencyMs == 456,
            $"UDP capability check {(accept ? "acceptance" : "denial")} closes control without payload or TCP latency changes");
    }

    private static async Task CheckDeniedAsync(Action<bool, string> check)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ct = deadline.Token;
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        using var sink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var proxy = new ProxyServerConfig { Host = "127.0.0.1", Protocol = ProxyProtocol.Socks5,
            Port = ((IPEndPoint)server.LocalEndpoint).Port };
        var key = new UdpFlowKey(88, 15, new(IPAddress.Loopback, 42),
            (IPEndPoint)sink.Client.LocalEndPoint!, 3, 0, "rule", proxy.Id);
        var record = new ConnectionRecord();
        var relay = new Socks5UdpRelay((_, _) => throw new InvalidOperationException());
        using (relay)
        {
            check(relay.Enqueue(key, proxy, new byte[65507], () => record) == UdpEnqueueResult.TooLarge,
                "Oversized UDP payload is refused before opening the control channel");
            for (int i = 0; i < 8; i++) relay.Enqueue(key, proxy, [255], () => record);
            check(relay.Enqueue(key, proxy, [255], () => record) == UdpEnqueueResult.Busy,
                "UDP queues have a fixed upper bound while negotiation is pending");
            using var connection = await server.AcceptTcpClientAsync(ct);
            var stream = connection.GetStream();
            await ReadCommandAsync(stream, false, ct);
            await stream.WriteAsync(new byte[] { 5, 7, 0, 1 }, ct);
            while (record.Status == "Connecting") await Task.Delay(10, ct);
            check(record.Status == "Error" && record.Sent == 0 && !sink.Client.Poll(0, SelectMode.SelectRead) &&
                  record.ErrorDetail?.Contains("ASSOCIATE") == true,
                "A rejected UDP association cannot silently retry the original destination directly");
        }
        check(relay.Enqueue(key, proxy, [], () => record) == UdpEnqueueResult.Stopping,
            "Disposed UDP relays cannot accept new datagrams");
    }
}
