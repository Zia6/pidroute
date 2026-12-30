using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Diagnostics;

/// <summary>Real TLS endpoints on loopback. The test root is trusted only by a single in-memory chain policy.</summary>
internal static class TlsProxyChecks
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var primary = new ProxyServerConfig { Protocol = ProxyProtocol.Https };
        var backup = new ProxyServerConfig { Protocol = ProxyProtocol.Socks5 };
        primary.BackupProxyId = backup.Id;
        var settings = new AppSettings { Proxies = [primary, backup] };
        check(RoutingPolicyService.ResolveBackup(settings, primary) is null,
            "A TLS proxy cannot silently fail over to a plaintext proxy");
        backup.Protocol = ProxyProtocol.Socks5Tls;
        check(RoutingPolicyService.ResolveBackup(settings, primary) == backup &&
              !backup.Protocol.MayUseBackup(ProxyProtocol.Http), "TLS-to-TLS backup is allowed in both directions");

        try
        {
            using var authorityKey = RSA.Create(2048);
            var issuer = new CertificateRequest("CN=PidRoute Local Test CA", authorityKey,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            issuer.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            issuer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            var now = DateTimeOffset.UtcNow;
            using var root = issuer.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            using var leafKey = RSA.Create(2048);
            using var server = MakeCertificate(root, leafKey, IPAddress.Loopback, now);
            using var other = MakeCertificate(root, leafKey, IPAddress.Parse("192.0.2.142"), now);
            X509ChainPolicy TrustRoot() => new()
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { root },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            };
            await RejectInvalidAsync(server, null, check).ConfigureAwait(false);
            await TestProbeTlsFailureAsync(server, true, check).ConfigureAwait(false);
            await TestProbeTlsFailureAsync(server, false, check).ConfigureAwait(false);
            await RejectInvalidAsync(other, TrustRoot(), check).ConfigureAwait(false);
            await TestHttpAsync(server, TrustRoot(), check).ConfigureAwait(false);
            await TestSocksAsync(server, TrustRoot(), check).ConfigureAwait(false);
            await TestUpdateStreamAsync(server, TrustRoot(), check).ConfigureAwait(false);
        }
        catch (Exception ex) { check(false, $"TLS proxy integration failed: {ex}"); }
    }

    private static X509Certificate2 MakeCertificate(X509Certificate2 root, RSA key, IPAddress address, DateTimeOffset now)
    {
        var request = new CertificateRequest("CN=PidRoute Test Server", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(address);
        request.CertificateExtensions.Add(names.Build());
        using var cert = request.Create(root, now.AddMinutes(-10), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
        // Schannel requires a key container for server authentication. Import
        // only the throwaway server key, with no PersistKeySet and no store change.
        using var withKey = cert.CopyWithPrivateKey(key);
        byte[] pfx = withKey.Export(X509ContentType.Pfx);
        try { return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private static ProxyServerConfig Start(TcpListener server, ProxyProtocol protocol)
    {
        server.Start();
        return new ProxyServerConfig { Protocol = protocol, Host = "127.0.0.1",
            Port = ((IPEndPoint)server.LocalEndpoint).Port, Username = "demo", Password = "test" };
    }

    private static Task<ProxyTunnel> OpenAsync(ProxyServerConfig proxy, X509ChainPolicy? policy, CancellationToken ct) =>
        ProxyTunnel.ConnectAsync(new("service.example", IPAddress.None, 443, proxy),
            ProxyConnectorRegistry.CreateDefault(), ct, policy);

    private static Task AcceptAsync(SslStream tls, X509Certificate2 cert, CancellationToken ct) =>
        tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, ct);

    private static async Task RejectInvalidAsync(X509Certificate2 cert, X509ChainPolicy? trust, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var proxy = Start(listener, ProxyProtocol.Https);
        var client = OpenAsync(proxy, trust, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        using var server = new SslStream(peer.GetStream());
        bool sentCredentials = false;
        Exception? serverFailure = null;
        try
        {
            await AcceptAsync(server, cert, ct);
            sentCredentials = await server.ReadAsync(new byte[1], ct) > 0;
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException)
        {
            serverFailure = ex;
            peer.Dispose();
        }
        bool refused = false;
        try { using var connection = await client; }
        catch (AuthenticationException) { refused = true; }
        catch (Exception ex) when (serverFailure is not null)
        { throw new AggregateException(serverFailure, ex); }
        check(refused && !sentCredentials, trust is null
            ? "Untrusted TLS proxy refused before CONNECT or authentication"
            : "Trusted issuer with wrong proxy hostname refused before CONNECT or authentication");
    }

    private static async Task TestProbeTlsFailureAsync(X509Certificate2 cert, bool proxyTls, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var proxy = Start(listener, proxyTls ? ProxyProtocol.Https : ProxyProtocol.Http);
        var pending = ProxyLatencyProber.DiagnoseAsync(proxy, "127.0.0.1", cancellationToken: ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        var stream = peer.GetStream();
        if (!proxyTls)
        {
            _ = await FailoverChecks.ReadHeadersAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 200 Established\r\n\r\n"u8.ToArray(), ct);
        }
        using var tls = new SslStream(stream);
        try { await AcceptAsync(tls, cert, ct); }
        catch (Exception ex) when (ex is IOException or AuthenticationException) { }
        var report = await pending;
        var stage = proxyTls ? ProbeStage.ProxyTls : ProbeStage.TargetTls;
        check(report is { Ok: false, Issue: ProbeIssue.Tls } && report.Stage == stage,
            $"Untrusted certificate failure isolated at {stage} in the real probe");
    }

    private static async Task TestHttpAsync(X509Certificate2 cert, X509ChainPolicy trust, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var proxy = Start(listener, ProxyProtocol.Https);
        var client = OpenAsync(proxy, trust, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        using var tls = new SslStream(peer.GetStream());
        await AcceptAsync(tls, cert, ct);
        var header = await FailoverChecks.ReadHeadersAsync(tls, ct);
        await tls.WriteAsync("HTTP/1.1 200 OK\r\n\r\nwelcome"u8.ToArray(), ct);
        using var tunnel = await client;
        check(tls.IsEncrypted && header.StartsWith("CONNECT service.example:443 HTTP/1.1") &&
              header.Contains("Proxy-Authorization: Basic " + Convert.ToBase64String("demo:test"u8)) &&
              tunnel.Handshake.InitialDownstreamBytes.AsSpan().SequenceEqual("welcome"u8),
            "HTTPS proxy authenticates inside TLS and preserves coalesced tunnel bytes");

        using var pair = new TcpListener(IPAddress.Loopback, 0);
        pair.Start();
        using var app = new TcpClient();
        await app.ConnectAsync((IPEndPoint)pair.LocalEndpoint, ct);
        using var downstream = await pair.AcceptTcpClientAsync(ct);
        var record = new ConnectionRecord { Status = "Connected" };
        var pump = LocalRelayServer.PumpBidirectionalAsync(downstream.GetStream(), tunnel.Stream,
            downstream.Client, tunnel.Socket, record, ct);
        await app.GetStream().WriteAsync("request"u8.ToArray(), ct);
        byte[] bytes = new byte[7];
        await tls.ReadExactlyAsync(bytes, ct);
        await tls.WriteAsync("response"u8.ToArray(), ct);
        byte[] reply = new byte[8];
        await app.GetStream().ReadExactlyAsync(reply, ct);
        app.Client.Shutdown(SocketShutdown.Send);
        int eof = await tls.ReadAsync(new byte[1], ct);
        await tls.ShutdownAsync().WaitAsync(ct);
        await pump.WaitAsync(ct);
        check(bytes.AsSpan().SequenceEqual("request"u8) && reply.AsSpan().SequenceEqual("response"u8) && eof == 0 &&
              record is { Status: "Closed", Sent: 7, Received: 8 },
            "TLS relay pumps both ways, counts only payload bytes and handles a clean shutdown");
    }

    private static async Task TestSocksAsync(X509Certificate2 cert, X509ChainPolicy trust, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var proxy = Start(listener, ProxyProtocol.Socks5Tls);
        var client = OpenAsync(proxy, trust, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        using var tls = new SslStream(peer.GetStream());
        await AcceptAsync(tls, cert, ct);
        var greeting = new byte[4];
        await tls.ReadExactlyAsync(greeting, ct);
        await tls.WriteAsync(new byte[] { 5, 2 }, ct);
        var login = new byte[11];
        await tls.ReadExactlyAsync(login, ct);
        await tls.WriteAsync(new byte[] { 1, 0 }, ct);
        byte[] request = new byte[5 + "service.example".Length + 2];
        await tls.ReadExactlyAsync(request, ct);
        await tls.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
        using var tunnel = await client;
        check(tls.IsEncrypted && greeting.SequenceEqual(new byte[] { 5, 2, 0, 2 }) &&
              login.AsSpan().SequenceEqual("\u0001\u0004demo\u0004test"u8) && request[1] == 1 && request[3] == 3 &&
              Encoding.ASCII.GetString(request, 5, request[4]) == "service.example" &&
              request[^2] == 1 && request[^1] == 187,
            "SOCKS5 over TLS negotiates authentication and a remote hostname without plaintext fallback");
        var udp = await ProxyLatencyProber.CheckUdpSupportAsync(proxy, ct);
        check(!udp.Ok && !listener.Pending(), "TLS-only SOCKS configuration never opens a plaintext UDP control socket");
    }

    private static async Task TestUpdateStreamAsync(X509Certificate2 cert, X509ChainPolicy trust, Action<bool, string> check)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var proxy = Start(listener, ProxyProtocol.Https);
        var open = ProxyTunnel.OpenUpdateStreamAsync(proxy, new DnsEndPoint("updates.example", 443), ct, trust);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        using var tls = new SslStream(peer.GetStream());
        await AcceptAsync(tls, cert, ct);
        string header = await FailoverChecks.ReadHeadersAsync(tls, ct);
        await tls.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
        using var transport = await open;
        using var nested = new SslStream(transport);
        using var target = new SslStream(tls);
        await Task.WhenAll(AcceptAsync(target, cert, ct), nested.AuthenticateAsClientAsync(
            new SslClientAuthenticationOptions { TargetHost = "127.0.0.1", CertificateChainPolicy = trust }, ct));
        await target.WriteAsync("inner"u8.ToArray(), ct);
        byte[] data = new byte[5];
        await nested.ReadExactlyAsync(data, ct);
        check(data.AsSpan().SequenceEqual("inner"u8) && header.StartsWith("CONNECT updates.example:443 ") &&
              transport is SslStream { IsAuthenticated: true } && nested.IsEncrypted,
            "Update connection retains the outer proxy TLS layer and a separate destination TLS session");
    }
}
