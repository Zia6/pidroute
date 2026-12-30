using System.Net;
using System.Net.Sockets;
using System.Text;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Diagnostics;

internal static class FailoverChecks
{
    public static async Task RunAsync(Action<bool, string> check)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = deadline.Token;
        using var primaryServer = new TcpListener(IPAddress.Loopback, 0);
        using var backupServer = new TcpListener(IPAddress.Loopback, 0);
        primaryServer.Start();
        backupServer.Start();
        var primary = new ProxyServerConfig
        {
            Id = "a", Name = "Primary", Port = ((IPEndPoint)primaryServer.LocalEndpoint).Port,
            BackupProxyId = "b", Username = "primary-user", Password = "primary-pass"
        };
        var backup = new ProxyServerConfig
        {
            Id = "b", Name = "Backup", Port = ((IPEndPoint)backupServer.LocalEndpoint).Port,
            BackupProxyId = "a", Username = "backup-user", Password = "backup-pass"
        };
        var settings = new AppSettings { Proxies = [primary, backup], SniffTlsSni = false };
        settings.EnsureValidStructure();
        var clone = settings.DeepClone();
        var impact = RoutingPolicyService.AnalyzeProxyDeletionImpact(clone, "b");
        var removed = RoutingPolicyService.RemoveProxy(clone, "b");
        check(impact.HasImpact && impact.BackedUpProxyNames.SequenceEqual(["Primary"]) && removed.Ok
              && clone.Proxies.Single().BackupProxyId is null && primary.BackupProxyId == "b",
            "Removing a backup discloses affected primaries and clears only their backup binding");

        TrackedFlow Flow() => new()
        {
            Proxy = primary, BackupProxy = RoutingPolicyService.ResolveBackup(settings, primary),
            OrigDstIp = IPAddress.Parse("192.0.2.8"), OrigDstPort = 443,
            Record = new ConnectionRecord { ProxyName = primary.Name, Action = RuleAction.Proxy }
        };

        // Primary closes before completing the handshake. Verify the only actual application
        // payload goes to the backup and no primary credential is reused.
        var flow = Flow();
        using var relay = new LocalRelayServer((_, _) => flow, () => settings, _ => { });
        relay.Start(0, IPAddress.Loopback, IPAddress.IPv6Loopback);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, relay.Port, ct);
        var clientStream = client.GetStream();
        await clientStream.WriteAsync("one-request"u8.ToArray(), ct);
        client.Client.Shutdown(SocketShutdown.Send);
        string primaryHeaders;
        using (var first = await primaryServer.AcceptTcpClientAsync(ct))
        {
            primaryHeaders = await ReadHeadersAsync(first.GetStream(), ct);
            check(first.Available == 0, "Primary receives no application payload before CONNECT succeeds");
        }
        using (var second = await backupServer.AcceptTcpClientAsync(ct))
        {
            var stream = second.GetStream();
            string headers = await ReadHeadersAsync(stream, ct);
            string authA = Convert.ToBase64String("primary-user:primary-pass"u8);
            string authB = Convert.ToBase64String("backup-user:backup-pass"u8);
            check(primaryHeaders.Contains(authA) && !primaryHeaders.Contains(authB) &&
                  headers.Contains(authB) && !headers.Contains(authA) && headers.StartsWith("CONNECT 192.0.2.8:443 "),
                "Each proxy uses its own credentials for the original destination");
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\nok"u8.ToArray(), ct);
            second.Client.Shutdown(SocketShutdown.Send);
            using var payload = new MemoryStream();
            await stream.CopyToAsync(payload, ct);
            using var reply = new MemoryStream();
            await clientStream.CopyToAsync(reply, ct);
            check(Encoding.ASCII.GetString(payload.ToArray()) == "one-request" &&
                  Encoding.ASCII.GetString(reply.ToArray()) == "ok" &&
                  flow.Record is { FailedPrimary: "Primary", ProxyName: "Backup", Sent: 11, Received: 2 },
                "Live loopback failover sends one payload and retains coalesced reply bytes and telemetry");
        }

        var connectors = ProxyConnectorRegistry.CreateDefault();
        foreach (int status in new[] { 403, 407 })
        {
            var denied = Flow();
            var connect = ProxyTunnel.OpenAsync(denied, "example.test", connectors, ct);
            using var proxy = await primaryServer.AcceptTcpClientAsync(ct);
            _ = await ReadHeadersAsync(proxy.GetStream(), ct);
            await proxy.GetStream().WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Denied\r\n\r\n"), ct);
            bool refused = false;
            try { using var unexpected = await connect; }
            catch (IOException) { refused = true; }
            check(refused && !backupServer.Pending() && denied.Record?.FailedPrimary is null,
                $"HTTP {status} is final and never triggers failover");
        }

        var timeout = Flow();
        var delayed = ProxyTunnel.OpenAsync(timeout, "example.test", connectors, ct, TimeSpan.FromMilliseconds(300));
        using (var stalled = await primaryServer.AcceptTcpClientAsync(ct))
        using (var alternate = await backupServer.AcceptTcpClientAsync(ct))
        {
            _ = await ReadHeadersAsync(alternate.GetStream(), ct);
            await alternate.GetStream().WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            using var success = await delayed;
            check(timeout.Record?.FailedPrimary == primary.Name && !backupServer.Pending(),
                "Negotiation timeout tries exactly one configured backup");
        }

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var stopping = Flow();
        var stopped = ProxyTunnel.OpenAsync(stopping, "example.test", connectors, cancel.Token);
        using (var stalled = await primaryServer.AcceptTcpClientAsync(ct))
        {
            _ = await ReadHeadersAsync(stalled.GetStream(), ct);
            cancel.Cancel();
            bool cancelled = false;
            try { using var unexpected = await stopped; }
            catch (OperationCanceledException) { cancelled = true; }
            check(cancelled && !backupServer.Pending() && stopping.Record?.FailedPrimary is null,
                "Engine shutdown cancels negotiation without contacting the backup");
        }

        var failed = ProxyTunnel.OpenAsync(Flow(), "example.test", connectors, ct);
        foreach (var listener in new[] { primaryServer, backupServer })
        {
            using var closed = await listener.AcceptTcpClientAsync(ct);
            _ = await ReadHeadersAsync(closed.GetStream(), ct);
        }
        bool aborted = false;
        try { using var unexpected = await failed; }
        catch (IOException) { aborted = true; }
        check(aborted && !primaryServer.Pending() && !backupServer.Pending(),
            "Failure of both proxies ends the connection even when backups reference each other");
    }

    internal static async Task<string> ReadHeadersAsync(Stream stream, CancellationToken ct)
    {
        byte[] buffer = new byte[4096];
        for (int length = 1; length <= buffer.Length; length++)
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(length - 1, 1), ct);
            if (buffer.AsSpan(0, length).EndsWith("\r\n\r\n"u8))
                return Encoding.ASCII.GetString(buffer, 0, length);
        }
        throw new IOException("Test proxy header too large.");
    }
}
