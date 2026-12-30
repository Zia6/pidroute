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

internal static class DomainChecks
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var filter = DomainFilter.Compile("*.EXAMPLE.com., !intranet.example.com; 例子.中国");
        check(filter.Test("a.b.example.com") == RuleCheck.Match && filter.Test("example.com") == RuleCheck.Domain &&
              filter.Test("intranet.example.com") == RuleCheck.Domain && filter.Test("wrongexample.com") == RuleCheck.Domain &&
              filter.Test("a.example.com.other") == RuleCheck.Domain && filter.Test("xn--fsqu00a.xn--fiqs8s") == RuleCheck.Match,
            "Canonical, suffix-boundary, nested, excluded and IDN host patterns agree");
        var except = DomainFilter.Compile("!private.test");
        check(except.Test("public.test") == RuleCheck.Match && except.Test(null) == RuleCheck.NoHost &&
              except.Test("private.test") == RuleCheck.Domain, "Negative-only patterns still require a visible domain");
        static bool Reject(string pattern)
        {
            try { DomainFilter.Compile(pattern); return false; }
            catch (RuleFieldFormatException) { return true; }
        }
        check(new[] { "?", "!", "a.*.com", "https://example.com/", "*.127.0.0.1", "a..b", "test:80",
            "bad name", new string('a', 64) + ".com", string.Join(",", Enumerable.Repeat("a", 65)) }.All(Reject),
            "Domain conditions reject URLs, IPs, ambiguous labels, partial wildcards and excessive lists");

        var settings = JsonSettingsStore.CreateCleanDefaults();
        var rule = new AppRule { DisplayName = "App", ProcessName = "app.exe", Action = RuleAction.Block,
            Launcher = "IDE.exe", TargetDomains = "*.example.com", TargetPorts = "443" };
        var parent = new AppRule { DisplayName = "IDE", ProcessName = "IDE", Action = RuleAction.Direct };
        settings.ActiveRules = [rule, parent];
        var leaf = new ProcessMetadata { Pid = 101, ParentPid = 100, ProcessName = "app.exe", CreationFileTime = 200 };
        var ide = new ProcessMetadata { Pid = 100, ProcessName = "IDE.exe", CreationFileTime = 100 };
        var target = new ConnectionTarget(IPAddress.Parse("2001:db8::42"), 443, AwaitHost: true);
        RuleEvaluationResult Match(ConnectionTarget t) =>
            new ProcessRuleMatcher().Evaluate(101, settings.ActiveRules, pid => pid == 101 ? leaf : ide, target: t);
        var pending = Match(target);
        RuleEvaluationResult Resolve(string? host) =>
            ProcessRuleMatcher.ResolveDomain(pending, settings.ActiveRules, target, host);
        check(pending.AwaitingDomain && Resolve("api.example.com") is { Action: RuleAction.Block, MatchedDepth: 0 } &&
              Resolve("other.test").MatchedRule == parent && Resolve(null).MatchedRule == parent &&
              Resolve(null).FormatAncestryBreadcrumb() == "IDE.exe ▸ app.exe",
            "A deferred IPv6 rule replays the retained launcher and inherited fallback after the parent has exited");
        check(!Match(target with { Port = 80 }).AwaitingDomain &&
              !Match(target with { AwaitHost = false }).AwaitingDomain &&
              !Match(target with { IsUdp = true }).AwaitingDomain,
            "Irrelevant ports, UDP and disabled observation never request TCP classification");
        var request = new RoutePreviewRequest("app.exe", ["IDE.exe"], "2001:db8::42", 443, Host: "Api.Example.com.");
        RoutePreview? Preview(RoutePreviewRequest req) => RoutePreview.TryCreate(req, settings, _ => null, out _);
        check(Preview(request)?.RuleId == rule.Id && Preview(request with { Host = "example.com" }) is { } mismatch &&
              mismatch.Steps[0].Check == RuleCheck.Domain && Preview(request with { Host = "bad:443" }) is null,
            "Offline preview normalizes observed names, explains mismatches and rejects malformed host input");
        settings.SniffTlsSni = false;
        check(Preview(request) is { } disabled && disabled.RuleId == parent.Id && disabled.Steps[0].Check == RuleCheck.NoHost,
            "The inspector skips domain rules when the application disables hostname observation");
        rule.TargetPorts = null;
        check(ChildDirectPlan.Describe(settings.GetActiveProfile(), "", "app.exe", "IDE.exe").ExistingIndex < 0,
            "A direct shortcut never overwrites a domain-specific rule");
        var file = RuleProfileFile.FromActiveProfile(settings);
        var restored = RuleProfileFile.Read(new MemoryStream(file.Encode()))
            .Bind(settings, "Domains", settings.Proxies[0].Id, []);
        bool rejected = false;
        try { _ = (file with { Version = 3 }).Encode(); } catch (InvalidDataException) { rejected = true; }
        check(rejected && file.Version == 4 && restored.Rules[0].TargetDomains == rule.TargetDomains &&
              settings.DeepClone().ActiveRules[0].TargetDomains == rule.TargetDomains,
            "Version 4 profiles and independent clones retain host conditions, earlier formats cannot omit them");
        rule.Transport = RuleTransport.Both;
        rejected = false;
        try { settings.EnsureValidStructure(); } catch (RuleFieldFormatException) { rejected = true; }
        check(rejected, "Host-dependent rules cannot include UDP");

        await CheckSnifferAsync(check);
        await CheckRelayAsync(check, "Office.Example.COM", RuleAction.Direct);
        await CheckRelayAsync(check, "api.example.com", RuleAction.Proxy);
        await CheckRelayAsync(check, "elsewhere.test", RuleAction.Block);
        await CheckRelayAsync(check, null, RuleAction.Block);
    }

    private static async Task CheckSnifferAsync(Action<bool, string> check)
    {
        var hello = SelfTestSuite.BuildMinimalClientHello("API.Example.com");
        byte[] split = [.. hello[..24], .. hello[..5], .. hello[24..]];
        BinaryPrimitives.WriteUInt16BigEndian(split.AsSpan(3), 19);
        BinaryPrimitives.WriteUInt16BigEndian(split.AsSpan(27), (ushort)(hello.Length - 24));
        using var tls = new SelfTestSuite.DuplexMockStream(split, 1);
        var captured = await ProtocolSniffer.PeekInitialClientHelloAsync(tls, true, default);
        check(captured.SniffedHost == "api.example.com" && captured.InitialBytes.AsSpan(0, captured.Length).SequenceEqual(split)
              && ProtocolSniffer.TryExtractTlsSni(split.AsSpan(0, split.Length - 1)) is null,
            "A ClientHello split into TCP bytes and TLS records retains all framing and rejects truncation");
        byte[] headers = "GET / HTTP/1.1\r\nHost: API.example.com:8080\r\n\r\n"u8.ToArray();
        using var partial = new SelfTestSuite.DuplexMockStream(headers, 1);
        var http = await ProtocolSniffer.PeekInitialClientHelloAsync(partial, true, default);
        check(http.SniffedHost == "api.example.com" && http.Length == headers.Length &&
              ProtocolSniffer.TryExtractHttpHost("GET / HTTP/1.1\r\nHOST: a.test\r\nHost: b.test\r\n\r\n"u8) is null &&
              ProtocolSniffer.TryExtractHttpHost("GET / HTTP/1.1\r\nHost: a.test"u8) is null &&
              ProtocolSniffer.TryExtractHttpHost("GET / HTTP/1.1\r\n\r\nHost: body.test\r\n\r\n"u8) is null,
            "Only a single complete HTTP Host in initial headers is usable, never an incomplete field or a body");
        check(LocalRelayServer.ResolveConnectTarget("192.0.2.17",
            new TrackedFlow { OrigDstIp = IPAddress.Loopback }, true) == "127.0.0.1",
            "Numeric HTTP Host values cannot replace the original TCP destination");
    }

    private static async Task CheckRelayAsync(Action<bool, string> check, string? host, RuleAction expected)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ct = deadline.Token;
        using var destination = new TcpListener(IPAddress.Loopback, 0);
        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        destination.Start();
        proxy.Start();
        var settings = JsonSettingsStore.CreateCleanDefaults();
        var node = settings.Proxies.Single();
        node.Host = "127.0.0.1";
        node.Protocol = ProxyProtocol.Http;
        node.Port = ((IPEndPoint)proxy.LocalEndpoint).Port;
        settings.ActiveRules =
        [
            new() { DisplayName = "Office", ProcessName = "app", TargetDomains = "office.example.com", Action = RuleAction.Direct },
            new() { DisplayName = "API", ProcessName = "app", TargetDomains = "*.example.com", Action = RuleAction.Proxy },
            new() { DisplayName = "Others", ProcessName = "app", Action = RuleAction.Block }
        ];
        settings.EnsureValidStructure();
        using var engine = new WinDivertEngine(settings); // Do not start a driver. Exercise the real TCP policy and relay.
        var target = new ConnectionTarget(IPAddress.Loopback, (ushort)((IPEndPoint)destination.LocalEndpoint).Port,
            AwaitHost: true);
        var pending = new ProcessRuleMatcher().Evaluate(40, settings.ActiveRules,
            _ => new() { Pid = 40, ProcessName = "app.exe" }, target: target);
        var flow = engine.CreateTcpFlow(settings, pending, 40, 0, target,
            new DnsCacheLookup("office.example.com", false), Environment.TickCount64)!;
        using var relay = new LocalRelayServer((_, _) => flow, () => settings, _ => { });
        relay.Start(0, IPAddress.Loopback, IPAddress.IPv6Loopback);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, relay.Port, ct);
        var clientStream = client.GetStream();
        byte[] request = host is null ? "opaque-data"u8.ToArray() :
            Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4\r\n\r\nbody");
        await clientStream.WriteAsync(request, ct);
        client.Client.Shutdown(SocketShutdown.Send);

        if (expected == RuleAction.Block)
        {
            bool closed;
            try { closed = await clientStream.ReadAsync(new byte[1], ct) == 0; }
            catch (IOException) { closed = true; }
            var item = JsonSerializer.SerializeToElement(engine.GetRecentConnectionsSnapshot().Single());
            check(closed && engine.Traffic.Snapshot().Programs.Count == 0 && !proxy.Pending() && !destination.Pending() &&
                  item.GetProperty("Action").GetString() == "Block" && item.GetProperty("ObservedHost").GetString() == host,
                $"Loopback: {(host is null ? "missing Host with a misleading DNS hint" : "unrelated Host")} opens no upstream socket");
            return;
        }

        using var accepted = await (expected == RuleAction.Direct ? destination : proxy).AcceptTcpClientAsync(ct);
        var upstream = accepted.GetStream();
        if (expected == RuleAction.Proxy)
        {
            var headers = await FailoverChecks.ReadHeadersAsync(upstream, ct);
            check(headers.StartsWith($"CONNECT api.example.com:{target.Port} ", StringComparison.Ordinal) && accepted.Available == 0,
                "The selected HTTP proxy sees the observed host and no user data before CONNECT succeeds");
            await upstream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
        }
        byte[] received = new byte[request.Length];
        await upstream.ReadExactlyAsync(received, ct);
        bool eof = await upstream.ReadAsync(new byte[1], ct) == 0;
        await upstream.WriteAsync("done"u8.ToArray(), ct);
        accepted.Client.Shutdown(SocketShutdown.Send);
        byte[] reply = new byte[4];
        await clientStream.ReadExactlyAsync(reply, ct);
        bool downstreamEnded = await clientStream.ReadAsync(new byte[1], ct) == 0;
        var records = engine.GetRecentConnectionsSnapshot();
        check(eof && request.SequenceEqual(received) && reply.AsSpan().SequenceEqual("done"u8) &&
              !proxy.Pending() && !destination.Pending() && flow.ResolveHost is null &&
              (expected == RuleAction.Direct ? records.Count == 0 :
               JsonSerializer.SerializeToElement(records.Single()).GetProperty("ObservedHost").GetString() == host),
            $"Loopback: {expected} uses one upstream, preserves bytes and half-close, and releases its deferred policy");
        engine.ClearConnections();
        var programs = engine.Traffic.Snapshot().Programs;
        check(downstreamEnded && (expected == RuleAction.Direct ? programs.Count == 0 :
              programs.Single().Total == new TrafficSample(request.Length, reply.Length)),
            $"Loopback: {expected} usage counts only proxied application bytes once even after clearing activity");
    }
}
