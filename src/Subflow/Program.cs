using Subflow.Core;

namespace Subflow;

internal static class Program
{
    private static Mutex? _singleInstanceMutex;
    public const string ShutdownEventName = @"Local\Subflow_Shutdown_Event";

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--selftest", StringComparer.OrdinalIgnoreCase))
        {
            bool isCi = args.Contains("--ci", StringComparer.OrdinalIgnoreCase);
            return RunSelfTestAsync(isCi).GetAwaiter().GetResult();
        }

        if (args.Contains("--quit-existing", StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var ev = EventWaitHandle.OpenExisting(ShutdownEventName);
                ev.Set();
            }
            catch { }
            return 0;
        }

        int demoIdx = Array.FindIndex(args, a => string.Equals(a, "--demo-screenshot", StringComparison.OrdinalIgnoreCase));
        if (demoIdx >= 0 && demoIdx + 1 < args.Length)
        {
            bool zhDemo = args.Contains("--zh", StringComparer.OrdinalIgnoreCase);
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm(forceAutoStart: false, startMinimized: false, screenshotDir: args[demoIdx + 1], demoMode: true, demoLang: zhDemo ? "zh" : "en"));
            return 0;
        }

        int ssIdx = Array.FindIndex(args, a => string.Equals(a, "--screenshot", StringComparison.OrdinalIgnoreCase));
        if (ssIdx >= 0 && ssIdx + 1 < args.Length)
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm(forceAutoStart: false, startMinimized: false, screenshotDir: args[ssIdx + 1], demoMode: false));
            return 0;
        }

        // Prompt UAC automatically on normal desktop launch so kernel packet diversion works out-of-the-box
        if (!WinDivertEngine.IsAdministrator() &&
            !args.Contains("--no-elevate", StringComparer.OrdinalIgnoreCase) &&
            !args.Contains("--relaunch", StringComparer.OrdinalIgnoreCase))
        {
            string? exe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exe))
            {
                try
                {
                    string forwarded = string.Join(" ", args.Select(a => $"\"{a}\""));
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = exe,
                        Arguments = $"--relaunch {forwarded}".Trim(),
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    System.Diagnostics.Process.Start(psi);
                    return 0;
                }
                catch
                {
                    // User declined UAC prompt: fall through to non-elevated UI preview mode with elevation banner
                }
            }
        }

        bool createdNew;
        _singleInstanceMutex = new Mutex(true, @"Local\Subflow_SingleInstance_Mutex", out createdNew);
        if (!createdNew && !args.Contains("--relaunch", StringComparer.OrdinalIgnoreCase))
        {
            MessageBox.Show(
                "Subflow is already running in the system tray.\nSubflow 已经在系统托盘中运行。",
                "Subflow",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 0;
        }

        ApplicationConfiguration.Initialize();
        bool forceAutoStart = args.Contains("--autostart", StringComparer.OrdinalIgnoreCase);
        bool startMinimized = args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        Application.Run(new MainForm(forceAutoStart, startMinimized));
        return 0;
    }

    private static unsafe (int Addr, int Ip4, int Ip6, int Tcp, int Udp) GetStructSizes() => (
        sizeof(WinDivertNative.WINDIVERT_ADDRESS),
        sizeof(WinDivertNative.WINDIVERT_IPHDR),
        sizeof(WinDivertNative.WINDIVERT_IPV6HDR),
        sizeof(WinDivertNative.WINDIVERT_TCPHDR),
        sizeof(WinDivertNative.WINDIVERT_UDPHDR)
    );

    private static async Task<int> RunSelfTestAsync(bool isCi)
    {
        var lines = new List<string>();
        int failures = 0;
        void Assert(bool cond, string label)
        {
            lines.Add($"{(cond ? "[PASS]" : "[FAIL]")} {label}");
            if (!cond) failures++;
        }

        // 1. Struct sizes against windivert.h
        var (sAddr, sIp4, sIp6, sTcp, sUdp) = GetStructSizes();
        Assert(sAddr == 80, $"sizeof(WINDIVERT_ADDRESS) == {sAddr} (expected 80)");
        Assert(sIp4 == 20, $"sizeof(WINDIVERT_IPHDR) == {sIp4} (expected 20)");
        Assert(sIp6 == 40, $"sizeof(WINDIVERT_IPV6HDR) == {sIp6} (expected 40)");
        Assert(sTcp == 20, $"sizeof(WINDIVERT_TCPHDR) == {sTcp} (expected 20)");
        Assert(sUdp == 8, $"sizeof(WINDIVERT_UDPHDR) == {sUdp} (expected 8)");

        // 2. Real WinDivert.dll filter compilation check
        bool sockFilterOk = WinDivertNative.WinDivertHelperCompileFilter(
            "event == CONNECT", WinDivertNative.WINDIVERT_LAYER_SOCKET, IntPtr.Zero, 0, out _, out uint sockErrPos);
        Assert(sockFilterOk, $"WinDivert SOCKET filter compile (errPos={sockErrPos})");

        int rp = 34010;
        string netFilter =
            $"not impostor and (" +
            $"(tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
            $"(ipv6 and tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
            $"(udp and not outbound and udp.SrcPort == 53) or " +
            $"(ipv6 and udp and not outbound and udp.SrcPort == 53))";
        bool netFilterOk = WinDivertNative.WinDivertHelperCompileFilter(
            netFilter, WinDivertNative.WINDIVERT_LAYER_NETWORK, IntPtr.Zero, 0, out _, out uint netErrPos);
        Assert(netFilterOk, $"WinDivert NETWORK filter compile (errPos={netErrPos})");

        // 3. TLS ClientHello SNI parser check
        byte[] sampleClientHello = BuildMinimalClientHello("www.googleapis.com");
        string? sni = ProtocolSniffer.TryExtractTlsSni(sampleClientHello);
        Assert(sni == "www.googleapis.com", $"TLS SNI parser extracted '{sni}'");

        // 4. Multi-proxy resolution check (App A -> Proxy 1, App B -> Proxy 2, App C -> Default)
        var multiSettings = new AppSettings
        {
            Proxies =
            [
                new ProxyServerConfig { Id = "px-1", Name = "Proxy One", Host = "127.0.0.1", Port = 7890 },
                new ProxyServerConfig { Id = "px-2", Name = "Proxy Two", Host = "127.0.0.1", Port = 10808, Protocol = ProxyProtocol.Socks5 }
            ],
            DefaultProxyId = "px-1"
        };
        var ruleDefault = new AppRule { ProcessName = "a.exe", ProxyId = "default" };
        var ruleCustom = new AppRule { ProcessName = "b.exe", ProxyId = "px-2" };
        Assert(multiSettings.ResolveProxyForRule(ruleDefault)?.Id == "px-1", "Default proxy binding resolves to px-1");
        Assert(multiSettings.ResolveProxyForRule(ruleCustom)?.Id == "px-2", "Per-app custom proxy binding resolves to px-2");

        // 5. Local port auto-detection check (+ live proxy ping when not running on headless CI)
        var detected = await LocalRelayServer.DetectLocalProxiesAsync();
        Assert(detected is not null, $"Local proxy port scanner completed (found {detected?.Count ?? 0} active local port(s))");

        if (!isCi && detected is { Count: > 0 })
        {
            var px = new ProxyServerConfig
            {
                Host = detected[0].Host,
                Port = detected[0].Port,
                Protocol = detected[0].SuggestedProtocol
            };
            var (ok, ms, msg) = await LocalRelayServer.TestProxyAsync(px);
            Assert(ok && ms >= 1, $"Unified-delay ping via {px.Host}:{px.Port} -> {msg}");
        }

        Console.WriteLine(string.Join(Environment.NewLine, lines));
        return failures == 0 ? 0 : 1;
    }

    private static byte[] BuildMinimalClientHello(string hostname)
    {
        byte[] hostBytes = System.Text.Encoding.ASCII.GetBytes(hostname);
        int sniExtPayloadLen = 2 + 1 + 2 + hostBytes.Length;
        int extsTotalLen = 4 + sniExtPayloadLen;
        int chBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsTotalLen;
        int recordPayloadLen = 4 + chBodyLen;

        var buf = new List<byte>();
        buf.AddRange([0x16, 0x03, 0x01, (byte)(recordPayloadLen >> 8), (byte)(recordPayloadLen & 0xFF)]);
        buf.AddRange([0x01, 0x00, (byte)(chBodyLen >> 8), (byte)(chBodyLen & 0xFF)]);
        buf.AddRange([0x03, 0x03]);
        buf.AddRange(new byte[32]);
        buf.Add(0x00);
        buf.AddRange([0x00, 0x02, 0x13, 0x01]);
        buf.AddRange([0x01, 0x00]);
        buf.AddRange([(byte)(extsTotalLen >> 8), (byte)(extsTotalLen & 0xFF)]);
        buf.AddRange([0x00, 0x00, (byte)(sniExtPayloadLen >> 8), (byte)(sniExtPayloadLen & 0xFF)]);
        int listLen = 1 + 2 + hostBytes.Length;
        buf.AddRange([(byte)(listLen >> 8), (byte)(listLen & 0xFF), 0x00, (byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF)]);
        buf.AddRange(hostBytes);
        return [.. buf];
    }
}
