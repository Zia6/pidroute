using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using PidRoute.Core.Diagnostics;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Driver;

/// <summary>
/// Dual-stack Windows Filtering Platform (WinDivert 2.2) packet interception engine.
/// Maintains separate IPv4 and IPv6 socket attribution tables, two-way FIN + idle TTL flow GC,
/// fail-closed proxy resolution, and unknown-PID telemetry counters.
/// </summary>
public sealed partial class WinDivertEngine : IDisposable
{
    private const int NUM_PACKET_THREADS = 4;
    private const int MAX_PACKET_SIZE = 65535;

    private const byte DECISION_UNKNOWN = 0;
    private const byte DECISION_DIRECT = 1;
    private const byte DECISION_DIVERT = 2;
    private const byte DECISION_BLOCK = 3;

    private const long SocketAttributionTtlMs = 8_000;
    private const long FinGraceWindowMs = 15_000;
    private const long IdleFlowTimeoutMs = 600_000; // 10 minutes
    private const string FirewallRuleName = "PidRoute Local Transparent Relay";

    internal sealed record SocketConnectAttribution(
        uint Pid,
        ushort RemotePort,
        long RecordedTickMs);

    private readonly ProcessTreeTracker _processTracker;
    private readonly RuleProcessTreeService _processTreeService = new();
    private readonly DnsSnooper _dnsSnooper = new();
    private readonly LocalRelayServer _relay;
    private readonly AppLogger _logger;
    private readonly ConcurrentQueue<ConnectionRecord> _recentConnections = new();
    private readonly object _treeSnapshotLock = new();
    private Dictionary<string, RuleProcessTreeSummary> _cachedRuleTrees = new();
    private long _lastTreeSnapshotTickMs;
    private const long TreeSnapshotCacheTtlMs = 1_500;

    private volatile AppSettings _settings;
    private volatile (uint IpNetOrder, ushort Port)[] _proxyEndpointsV4 = [];
    private volatile (byte[] IpBytes, ushort Port)[] _proxyEndpointsV6 = [];
    private volatile bool _running;
    private volatile bool _everStarted;
    private long _nextConnId;
    private long _unknownPidFlowCount;

    private IntPtr _netHandle = IntPtr.Zero;
    private IntPtr _sockHandle = IntPtr.Zero;
    private Thread? _sockThread;
    private readonly List<Thread> _packetThreads = [];
    private System.Threading.Timer? _gcTimer;
    private CancellationTokenSource? _processPollCancellation;
    private Task? _processPollTask;

    // Separate IPv4 and IPv6 socket connect attribution tables so shared port numbers never collide across address families
    private readonly SocketConnectAttribution?[] _sockAttrV4 = new SocketConnectAttribution?[65536];
    private readonly SocketConnectAttribution?[] _sockAttrV6 = new SocketConnectAttribution?[65536];

    private readonly byte[] _decisionV4 = new byte[65536];
    private readonly byte[] _decisionV6 = new byte[65536];
    private readonly TrackedFlow?[] _flowsV4 = new TrackedFlow?[65536];
    private readonly TrackedFlow?[] _flowsV6 = new TrackedFlow?[65536];

    private ushort _relayPortHostOrder;

    public bool IsRunning => _running;
    public long UnknownPidFlowCount => Interlocked.Read(ref _unknownPidFlowCount);
    public ProcessTreeTracker ProcessTracker => _processTracker;

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public WinDivertEngine(AppSettings initialSettings, AppLogger? logger = null)
    {
        _settings = initialSettings;
        _logger = logger ?? AppLogger.Shared;
        _processTracker = new ProcessTreeTracker();
        _relay = new LocalRelayServer(LookupTrackedFlow, () => _settings, AddLog);
        RefreshProxyEndpointsCache(initialSettings);
    }

    public void UpdateSettings(AppSettings updated)
    {
        _settings = updated;
        Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
        RefreshProxyEndpointsCache(updated);
        UpdateUdpInterception();
        Array.Clear(_decisionV4);
        Array.Clear(_decisionV6);
        for (int p = 1; p < 65536; p++)
        {
            if (_flowsV4[p] is not null) _decisionV4[p] = DECISION_DIVERT;
            if (_flowsV6[p] is not null) _decisionV6[p] = DECISION_DIVERT;
        }
        AddLog($"Updated routing profile '{updated.GetActiveProfile().Name}' ({updated.Proxies.Count} proxies, {updated.ActiveRules.Count} rules)");
    }

    private void RefreshProxyEndpointsCache(AppSettings s)
    {
        var listV4 = new List<(uint, ushort)>();
        var listV6 = new List<(byte[], ushort)>();

        foreach (var px in s.Proxies)
        {
            ushort port = (ushort)px.Port;
            if (IPAddress.TryParse(px.Host, out var ip))
            {
                if (ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    listV4.Add((BitConverter.ToUInt32(ip.GetAddressBytes(), 0), port));
                }
                else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    listV6.Add((ip.GetAddressBytes(), port));
                }
            }
            else if (string.Equals(px.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                listV4.Add((BitConverter.ToUInt32([127, 0, 0, 1], 0), port));
                byte[] v6Loop = new byte[16];
                v6Loop[15] = 1;
                listV6.Add((v6Loop, port));
            }
        }

        _proxyEndpointsV4 = [.. listV4];
        _proxyEndpointsV6 = [.. listV6];
    }

    private bool IsConfiguredProxyEndpointV4(uint dstIpNetOrder, ushort dstPortHostOrder)
    {
        var endpoints = _proxyEndpointsV4;
        for (int i = 0; i < endpoints.Length; i++)
        {
            if (endpoints[i].Port == dstPortHostOrder && endpoints[i].IpNetOrder == dstIpNetOrder)
                return true;
        }
        return false;
    }

    private unsafe bool IsConfiguredProxyEndpointV6(byte* dstAddr6, ushort dstPortHostOrder)
    {
        var endpoints = _proxyEndpointsV6;
        for (int i = 0; i < endpoints.Length; i++)
        {
            if (endpoints[i].Port != dstPortHostOrder) continue;
            byte[] candidate = endpoints[i].IpBytes;
            bool match = true;
            for (int b = 0; b < 16; b++)
            {
                if (dstAddr6[b] != candidate[b]) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    private TrackedFlow? LookupTrackedFlow(bool isIpv6, ushort clientPort)
        => isIpv6 ? Volatile.Read(ref _flowsV6[clientPort]) : Volatile.Read(ref _flowsV4[clientPort]);

    public (bool Ok, string Error) Start()
    {
        if (_running)
            return (true, "");

        if (!IsAdministrator())
            return (false, "Administrator privileges are required to load WinDivert kernel driver.");

        if (_settings.Proxies.Count == 0)
            return (false, "Please configure at least one upstream proxy server first.");

        try
        {
            Array.Clear(_decisionV4);
            Array.Clear(_decisionV6);
            Array.Clear(_flowsV4);
            Array.Clear(_flowsV6);
            Array.Clear(_sockAttrV4);
            Array.Clear(_sockAttrV6);

            RefreshProxyEndpointsCache(_settings);
            _relayPortHostOrder = (ushort)_settings.LocalRelayPort;

            // Observe parents before interception starts, even if they never open a socket.
            _processTracker.SnapshotLiveProcesses();
            _processPollCancellation = new CancellationTokenSource();
            _processPollTask = PollProcessesAsync(_processPollCancellation.Token);

            EnsureFirewallInboundRule(_relayPortHostOrder);
            _everStarted = true;
            _relay.Start(_relayPortHostOrder);

            _sockHandle = WinDivertNative.WinDivertOpen(
                "event == CONNECT",
                WinDivertNative.WINDIVERT_LAYER_SOCKET,
                0,
                WinDivertNative.WINDIVERT_FLAG_SNIFF | WinDivertNative.WINDIVERT_FLAG_RECV_ONLY);

            _running = true;

            if (_sockHandle != IntPtr.Zero && _sockHandle != new IntPtr(-1))
            {
                WinDivertNative.WinDivertSetParam(_sockHandle, WinDivertNative.WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
                _sockThread = new Thread(SocketMonitorLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.AboveNormal,
                    Name = "PidRoute-SockMap"
                };
                _sockThread.Start();
            }
            else
            {
                _sockHandle = IntPtr.Zero;
                AddLog($"[Info] SOCKET layer unavailable (err={Marshal.GetLastWin32Error()}), using kernel TCP table fallback");
            }

            int rp = _relayPortHostOrder;
            string filter =
                $"not impostor and (" +
                $"(tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
                $"(ipv6 and tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
                $"(udp and not outbound and udp.SrcPort == 53) or " +
                $"(ipv6 and udp and not outbound and udp.SrcPort == 53))";

            _netHandle = WinDivertNative.WinDivertOpen(filter, WinDivertNative.WINDIVERT_LAYER_NETWORK, 123, 0);
            if (_netHandle == IntPtr.Zero || _netHandle == new IntPtr(-1))
            {
                int err = Marshal.GetLastWin32Error();
                _netHandle = IntPtr.Zero;
                Stop();
                return (false, $"WinDivertOpen failed (Win32 Error {err}). Ensure WinDivert64.sys is not blocked by security software.");
            }

            WinDivertNative.WinDivertSetParam(_netHandle, WinDivertNative.WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
            WinDivertNative.WinDivertSetParam(_netHandle, WinDivertNative.WINDIVERT_PARAM_QUEUE_TIME, 2000);
            WinDivertNative.WinDivertSetParam(_netHandle, WinDivertNative.WINDIVERT_PARAM_QUEUE_SIZE, 33553920);

            _packetThreads.Clear();
            for (int i = 0; i < NUM_PACKET_THREADS; i++)
            {
                var t = new Thread(PacketLoop)
                {
                    IsBackground = true,
                    Priority = ThreadPriority.Highest,
                    Name = $"PidRoute-Pkt-{i}"
                };
                _packetThreads.Add(t);
                t.Start();
            }

            UpdateUdpInterception();
            _gcTimer = new System.Threading.Timer(_ => SweepExpiredFlows(), null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));

            var defPx = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
            AddLog($"Engine started (local relay :{_relayPortHostOrder}, default proxy: {defPx?.Name ?? "none"})");
            return (true, "");
        }
        catch (Exception ex)
        {
            Stop();
            return (false, ex.Message);
        }
    }

    public void Stop()
    {
        if (!_running && _netHandle == IntPtr.Zero && _sockHandle == IntPtr.Zero && _processPollTask is null)
            return;

        _running = false;
        UpdateUdpInterception();
        _processPollCancellation?.Cancel();
        try { _processPollTask?.GetAwaiter().GetResult(); } catch (OperationCanceledException) { }
        _processPollTask = null;
        _processPollCancellation?.Dispose();
        _processPollCancellation = null;
        // Record a final observation bound at pause time so exits during an idle/paused window
        // do not inherit a much later resume timestamp.
        try { _processTracker.SnapshotLiveProcesses(validateIdentities: false); } catch { }

        try { _gcTimer?.Dispose(); } catch { }
        _gcTimer = null;

        if (_sockHandle != IntPtr.Zero)
        {
            WinDivertNative.WinDivertShutdown(_sockHandle, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH);
            WinDivertNative.WinDivertClose(_sockHandle);
            _sockHandle = IntPtr.Zero;
        }

        if (_netHandle != IntPtr.Zero)
        {
            WinDivertNative.WinDivertShutdown(_netHandle, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH);
            WinDivertNative.WinDivertClose(_netHandle);
            _netHandle = IntPtr.Zero;
        }

        try { _sockThread?.Join(1500); } catch { }
        foreach (var t in _packetThreads)
        {
            try { t.Join(2000); } catch { }
        }
        _packetThreads.Clear();

        _relay.Stop();
        AddLog("Engine stopped; all traffic restored to direct connection.");
    }

    private async Task PollProcessesAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            try { _processTracker.SnapshotLiveProcesses(validateIdentities: false); }
            catch (Exception ex) { AddLog($"[Info] Process snapshot failed: {ex.Message}"); }
        }
    }

    private unsafe void SocketMonitorLoop()
    {
        IntPtr handle = _sockHandle;
        while (_running && handle != IntPtr.Zero)
        {
            if (!WinDivertNative.WinDivertRecv(handle, null, 0, out _, out var addr))
            {
                int err = Marshal.GetLastWin32Error();
                if (!_running || err is 6 or 232 or 995) break;
                Thread.Sleep(2);
                continue;
            }

            if (addr.Event == WinDivertNative.WINDIVERT_EVENT_SOCKET_CONNECT &&
                addr.SocketProtocol == 6 &&
                addr.SocketLocalPort != 0 &&
                addr.SocketProcessId != 0)
            {
                RecordSocketConnectAttribution(
                    addr.IPv6,
                    addr.SocketLocalPort,
                    addr.SocketRemotePort,
                    addr.SocketProcessId,
                    Environment.TickCount64);
            }
        }
    }

    internal void RecordSocketConnectAttribution(bool isIpv6, ushort localPort, ushort remotePort, uint pid, long tickMs)
    {
        var entry = new SocketConnectAttribution(pid, remotePort, tickMs);
        if (isIpv6)
            Volatile.Write(ref _sockAttrV6[localPort], entry);
        else
            Volatile.Write(ref _sockAttrV4[localPort], entry);
    }

    internal uint ResolveSocketPid(ushort srcPortHostOrder, ushort dstPortHostOrder, bool isIpv6, long nowTickMs)
    {
        var cached = isIpv6
            ? Volatile.Read(ref _sockAttrV6[srcPortHostOrder])
            : Volatile.Read(ref _sockAttrV4[srcPortHostOrder]);

        if (cached is not null &&
            cached.Pid != 0 &&
            (nowTickMs - cached.RecordedTickMs) <= SocketAttributionTtlMs &&
            (cached.RemotePort == 0 || cached.RemotePort == dstPortHostOrder))
        {
            return cached.Pid;
        }

        return _processTracker.LookupTcpOwnerPid(srcPortHostOrder, dstPortHostOrder, isIpv6);
    }

    internal void SweepExpiredFlows(long? nowOverrideMs = null)
    {
        long now = nowOverrideMs ?? Environment.TickCount64;
        SweepFamily(_flowsV4, _decisionV4, now);
        SweepFamily(_flowsV6, _decisionV6, now);

        static void SweepFamily(TrackedFlow?[] flows, byte[] decisions, long nowMs)
        {
            for (int port = 1; port < 65536; port++)
            {
                var flow = Volatile.Read(ref flows[port]);
                if (flow is null) continue;

                long finDone = Volatile.Read(ref flow.FinCompleteTick);
                long lastSeen = Volatile.Read(ref flow.LastSeenTick);
                if (lastSeen == 0) lastSeen = flow.CreatedTick;

                bool expiredAfterTwoWayFin = finDone > 0 && (nowMs - finDone) >= FinGraceWindowMs;
                bool expiredIdle = (nowMs - lastSeen) >= IdleFlowTimeoutMs;

                if (expiredAfterTwoWayFin || expiredIdle)
                {
                    if (Interlocked.CompareExchange(ref flows[port], null, flow) == flow)
                    {
                        Volatile.Write(ref decisions[port], DECISION_UNKNOWN);
                    }
                }
            }
        }
    }

    private static void MarkFlowActivityAndFin(TrackedFlow flow, bool isFromClient, bool isFin, long nowMs)
    {
        Volatile.Write(ref flow.LastSeenTick, nowMs);
        if (!isFin) return;

        if (isFromClient) flow.ClientFinSeen = true;
        else flow.ServerFinSeen = true;

        if (flow.ClientFinSeen && flow.ServerFinSeen && Volatile.Read(ref flow.FinCompleteTick) == 0)
        {
            Volatile.Write(ref flow.FinCompleteTick, nowMs);
        }
    }

    private unsafe void PacketLoop()
    {
        byte[] managedBuf = GC.AllocateArray<byte>(MAX_PACKET_SIZE, pinned: true);
        fixed (byte* pkt = managedBuf)
        {
            IntPtr handle = _netHandle;
            while (_running && handle != IntPtr.Zero)
            {
                if (!WinDivertNative.WinDivertRecv(handle, pkt, MAX_PACKET_SIZE, out uint pktLen, out var addr))
                {
                    int err = Marshal.GetLastWin32Error();
                    if (!_running || err is 6 or 232 or 995) break;
                    Thread.Sleep(2);
                    continue;
                }

                WinDivertNative.WinDivertHelperParsePacket(
                    pkt, pktLen,
                    out var ip4, out var ip6,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    out var tcp, out var udp,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);

                if (udp != null && tcp == null)
                {
                    if (!addr.Outbound && WinDivertNative.Ntohs(udp->SrcPort) == 53)
                    {
                        int udpPayloadLen = WinDivertNative.Ntohs(udp->Length) - sizeof(WinDivertNative.WINDIVERT_UDPHDR);
                        byte* udpPayload = (byte*)udp + sizeof(WinDivertNative.WINDIVERT_UDPHDR);
                        if (udpPayloadLen > 0 && (udpPayload + udpPayloadLen) <= (pkt + pktLen))
                        {
                            _dnsSnooper.SnoopDnsResponse(udpPayload, udpPayloadLen);
                        }
                    }
                    WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
                    continue;
                }

                if (tcp == null)
                {
                    WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
                    continue;
                }

                if (ip4 != null)
                {
                    ProcessIpv4Tcp(handle, pkt, pktLen, ref addr, ip4, tcp);
                }
                else if (ip6 != null)
                {
                    ProcessIpv6Tcp(handle, pkt, pktLen, ref addr, ip6, tcp);
                }
                else
                {
                    WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
                }
            }
        }
    }

    private unsafe void ProcessIpv4Tcp(
        IntPtr handle,
        byte* pkt,
        uint pktLen,
        ref WinDivertNative.WINDIVERT_ADDRESS addr,
        WinDivertNative.WINDIVERT_IPHDR* ip4,
        WinDivertNative.WINDIVERT_TCPHDR* tcp)
    {
        if (RelayIngressGuard.ShouldDrop(addr.Outbound, addr.Loopback,
                WinDivertNative.Ntohs(tcp->DstPort), _relayPortHostOrder))
            return;

        if (!addr.Outbound)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        ushort sp = WinDivertNative.Ntohs(tcp->SrcPort);
        ushort dp = WinDivertNative.Ntohs(tcp->DstPort);
        ushort relayPort = _relayPortHostOrder;
        long now = Environment.TickCount64;

        if (sp == relayPort)
        {
            var flow = Volatile.Read(ref _flowsV4[dp]);
            if (flow is not null)
            {
                MarkFlowActivityAndFin(flow, isFromClient: false, isFin: tcp->Fin, now);
                tcp->SrcPort = WinDivertNative.Htons(flow.OrigDstPort);
                bool bothLoopback = ((ip4->SrcAddr & 0xFF) == 127) && ((ip4->DstAddr & 0xFF) == 127);
                if (!bothLoopback)
                {
                    (ip4->SrcAddr, ip4->DstAddr) = (ip4->DstAddr, ip4->SrcAddr);
                    addr.Outbound = false;
                }

                if (tcp->Rst)
                {
                    Volatile.Write(ref _flowsV4[dp], null);
                    Volatile.Write(ref _decisionV4[dp], DECISION_UNKNOWN);
                }

                WinDivertNative.WinDivertHelperCalcChecksums(pkt, pktLen, ref addr, 0);
                WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
                return;
            }
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        if (IsConfiguredProxyEndpointV4(ip4->DstAddr, dp))
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        if (tcp->Syn && !tcp->Ack)
        {
            Volatile.Write(ref _flowsV4[sp], null);
            Volatile.Write(ref _decisionV4[sp], DECISION_UNKNOWN);
        }

        byte dec = Volatile.Read(ref _decisionV4[sp]);
        if (dec == DECISION_DIRECT)
        {
            if (tcp->Fin || tcp->Rst)
                Volatile.Write(ref _decisionV4[sp], DECISION_UNKNOWN);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }
        if (dec == DECISION_BLOCK)
        {
            if (tcp->Fin || tcp->Rst)
                Volatile.Write(ref _decisionV4[sp], DECISION_UNKNOWN);
            return;
        }

        var tracked = Volatile.Read(ref _flowsV4[sp]);
        if (tracked is not null)
        {
            MarkFlowActivityAndFin(tracked, isFromClient: true, isFin: tcp->Fin, now);
            if (tcp->Rst)
            {
                Volatile.Write(ref _flowsV4[sp], null);
                Volatile.Write(ref _decisionV4[sp], DECISION_UNKNOWN);
            }
            RedirectOutboundIpv4ToRelay(handle, pkt, pktLen, ref addr, ip4, tcp, relayPort);
            return;
        }

        if (tcp->Fin || tcp->Rst)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        byte dstFirstOctet = (byte)(ip4->DstAddr & 0xFF);
        if (IsLocalOrMulticastV4(dstFirstOctet))
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        uint pid = ResolveSocketPid(sp, dp, isIpv6: false, now);
        if (pid == 0)
            Interlocked.Increment(ref _unknownPidFlowCount);

        if (pid == _processTracker.CurrentPid)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var curSettings = _settings;
        var dstIpObj = new IPAddress(ip4->DstAddr);
        var eval = _processTracker.EvaluatePid(pid, curSettings.ActiveRules, new(dstIpObj, dp));
        if (eval.IsUnknownProcess && pid > 4)
            Interlocked.Increment(ref _unknownPidFlowCount);

        if (eval.Action == RuleAction.Direct)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var dnsHint = _dnsSnooper.Lookup(dstIpObj);
        string procLabel = eval.LeafProcess?.ProcessName ?? (pid == 0 ? "unknown" : $"pid-{pid}");

        if (eval.Action == RuleAction.Block)
        {
            _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
            Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
            var blockRec = RecordConnection(pid, procLabel, eval, null, dnsHint?.Domain, dstIpObj, dp, "IPv4", RuleAction.Block);
            blockRec.Status = "Blocked";
            Volatile.Write(ref _decisionV4[sp], DECISION_BLOCK);
            return;
        }

        var proxyRes = RoutingPolicyService.ResolveProxy(curSettings, eval.MatchedRule);
        if (proxyRes.Status != ProxyResolutionStatus.Resolved || proxyRes.Proxy is null)
        {
            // Fail closed if a rule explicitly points to a missing proxy rather than silently leaking
            _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
            Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
            var failRec = RecordConnection(pid, procLabel, eval, null, dnsHint?.Domain, dstIpObj, dp, "IPv4", RuleAction.Block);
            failRec.Status = "Blocked (Missing Proxy)";
            AddLog($"[Policy] Blocked {procLabel} -> {dstIpObj}:{dp}: {proxyRes.DiagnosticMessage}");
            Volatile.Write(ref _decisionV4[sp], DECISION_BLOCK);
            return;
        }

        _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
        Volatile.Write(ref _lastTreeSnapshotTickMs, 0);

        var rec = RecordConnection(
            pid,
            procLabel,
            eval,
            proxyRes.Proxy.Name,
            dnsHint?.Domain,
            dstIpObj,
            dp,
            "IPv4",
            RuleAction.Proxy);

        var newFlow = new TrackedFlow
        {
            IsIpv6 = false,
            ClientPort = sp,
            OrigDstV4NetworkOrder = ip4->DstAddr,
            OrigDstIp = dstIpObj,
            OrigDstPort = dp,
            Pid = pid,
            ProcessName = procLabel,
            MatchedRuleName = eval.MatchedRule?.DisplayName,
            Proxy = proxyRes.Proxy,
            BackupProxy = RoutingPolicyService.ResolveBackup(curSettings, proxyRes.Proxy),
            DnsHint = dnsHint,
            Record = rec,
            LastSeenTick = now
        };
        Volatile.Write(ref _flowsV4[sp], newFlow);
        Volatile.Write(ref _decisionV4[sp], DECISION_DIVERT);

        RedirectOutboundIpv4ToRelay(handle, pkt, pktLen, ref addr, ip4, tcp, relayPort);
    }

    private static unsafe void RedirectOutboundIpv4ToRelay(
        IntPtr handle,
        byte* pkt,
        uint pktLen,
        ref WinDivertNative.WINDIVERT_ADDRESS addr,
        WinDivertNative.WINDIVERT_IPHDR* ip4,
        WinDivertNative.WINDIVERT_TCPHDR* tcp,
        ushort relayPort)
    {
        tcp->DstPort = WinDivertNative.Htons(relayPort);
        bool bothLoopback = ((ip4->SrcAddr & 0xFF) == 127) && ((ip4->DstAddr & 0xFF) == 127);
        if (!bothLoopback)
        {
            (ip4->SrcAddr, ip4->DstAddr) = (ip4->DstAddr, ip4->SrcAddr);
            addr.Outbound = false;
        }
        WinDivertNative.WinDivertHelperCalcChecksums(pkt, pktLen, ref addr, 0);
        WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
    }

    private unsafe void ProcessIpv6Tcp(
        IntPtr handle,
        byte* pkt,
        uint pktLen,
        ref WinDivertNative.WINDIVERT_ADDRESS addr,
        WinDivertNative.WINDIVERT_IPV6HDR* ip6,
        WinDivertNative.WINDIVERT_TCPHDR* tcp)
    {
        if (RelayIngressGuard.ShouldDrop(addr.Outbound, addr.Loopback,
                WinDivertNative.Ntohs(tcp->DstPort), _relayPortHostOrder))
            return;

        if (!addr.Outbound)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        ushort sp = WinDivertNative.Ntohs(tcp->SrcPort);
        ushort dp = WinDivertNative.Ntohs(tcp->DstPort);
        ushort relayPort = _relayPortHostOrder;
        long now = Environment.TickCount64;

        if (sp == relayPort)
        {
            var flow = Volatile.Read(ref _flowsV6[dp]);
            if (flow is not null)
            {
                MarkFlowActivityAndFin(flow, isFromClient: false, isFin: tcp->Fin, now);
                tcp->SrcPort = WinDivertNative.Htons(flow.OrigDstPort);
                if (!IsBothIpv6Loopback(ip6))
                {
                    SwapIpv6Addresses(ip6);
                    addr.Outbound = false;
                }

                if (tcp->Rst)
                {
                    Volatile.Write(ref _flowsV6[dp], null);
                    Volatile.Write(ref _decisionV6[dp], DECISION_UNKNOWN);
                }

                WinDivertNative.WinDivertHelperCalcChecksums(pkt, pktLen, ref addr, 0);
                WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
                return;
            }
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        if (IsConfiguredProxyEndpointV6(ip6->DstAddr, dp))
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        if (tcp->Syn && !tcp->Ack)
        {
            Volatile.Write(ref _flowsV6[sp], null);
            Volatile.Write(ref _decisionV6[sp], DECISION_UNKNOWN);
        }

        byte dec = Volatile.Read(ref _decisionV6[sp]);
        if (dec == DECISION_DIRECT)
        {
            if (tcp->Fin || tcp->Rst)
                Volatile.Write(ref _decisionV6[sp], DECISION_UNKNOWN);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }
        if (dec == DECISION_BLOCK)
        {
            if (tcp->Fin || tcp->Rst)
                Volatile.Write(ref _decisionV6[sp], DECISION_UNKNOWN);
            return;
        }

        var tracked = Volatile.Read(ref _flowsV6[sp]);
        if (tracked is not null)
        {
            MarkFlowActivityAndFin(tracked, isFromClient: true, isFin: tcp->Fin, now);
            if (tcp->Rst)
            {
                Volatile.Write(ref _flowsV6[sp], null);
                Volatile.Write(ref _decisionV6[sp], DECISION_UNKNOWN);
            }
            RedirectOutboundIpv6ToRelay(handle, pkt, pktLen, ref addr, ip6, tcp, relayPort);
            return;
        }

        if (tcp->Fin || tcp->Rst)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        if (IsIpv6LocalOrMulticast(ip6->DstAddr))
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        uint pid = ResolveSocketPid(sp, dp, isIpv6: true, now);
        if (pid == 0)
            Interlocked.Increment(ref _unknownPidFlowCount);

        if (pid == _processTracker.CurrentPid)
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var curSettings = _settings;
        var dstIpObj = new IPAddress(new ReadOnlySpan<byte>(ip6->DstAddr, 16));
        var eval = _processTracker.EvaluatePid(pid, curSettings.ActiveRules, new(dstIpObj, dp));
        if (eval.IsUnknownProcess && pid > 4)
            Interlocked.Increment(ref _unknownPidFlowCount);

        if (eval.Action == RuleAction.Direct)
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var dnsHint = _dnsSnooper.Lookup(dstIpObj);
        string procLabel = eval.LeafProcess?.ProcessName ?? (pid == 0 ? "unknown" : $"pid-{pid}");

        if (eval.Action == RuleAction.Block)
        {
            _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
            Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
            var blockRec = RecordConnection(pid, procLabel, eval, null, dnsHint?.Domain, dstIpObj, dp, "IPv6", RuleAction.Block);
            blockRec.Status = "Blocked";
            Volatile.Write(ref _decisionV6[sp], DECISION_BLOCK);
            return;
        }

        var proxyRes = RoutingPolicyService.ResolveProxy(curSettings, eval.MatchedRule);
        if (proxyRes.Status != ProxyResolutionStatus.Resolved || proxyRes.Proxy is null)
        {
            _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
            Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
            var failRec = RecordConnection(pid, procLabel, eval, null, dnsHint?.Domain, dstIpObj, dp, "IPv6", RuleAction.Block);
            failRec.Status = "Blocked (Missing Proxy)";
            AddLog($"[Policy] Blocked {procLabel} -> [{dstIpObj}]:{dp}: {proxyRes.DiagnosticMessage}");
            Volatile.Write(ref _decisionV6[sp], DECISION_BLOCK);
            return;
        }

        _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
        Volatile.Write(ref _lastTreeSnapshotTickMs, 0);

        var rec = RecordConnection(
            pid,
            procLabel,
            eval,
            proxyRes.Proxy.Name,
            dnsHint?.Domain,
            dstIpObj,
            dp,
            "IPv6",
            RuleAction.Proxy);

        var newFlow = new TrackedFlow
        {
            IsIpv6 = true,
            ClientPort = sp,
            OrigDstV6Bytes = dstIpObj.GetAddressBytes(),
            OrigDstIp = dstIpObj,
            OrigDstPort = dp,
            Pid = pid,
            ProcessName = procLabel,
            MatchedRuleName = eval.MatchedRule?.DisplayName,
            Proxy = proxyRes.Proxy,
            BackupProxy = RoutingPolicyService.ResolveBackup(curSettings, proxyRes.Proxy),
            DnsHint = dnsHint,
            Record = rec,
            LastSeenTick = now
        };
        Volatile.Write(ref _flowsV6[sp], newFlow);
        Volatile.Write(ref _decisionV6[sp], DECISION_DIVERT);

        RedirectOutboundIpv6ToRelay(handle, pkt, pktLen, ref addr, ip6, tcp, relayPort);
    }

    private static unsafe void RedirectOutboundIpv6ToRelay(
        IntPtr handle,
        byte* pkt,
        uint pktLen,
        ref WinDivertNative.WINDIVERT_ADDRESS addr,
        WinDivertNative.WINDIVERT_IPV6HDR* ip6,
        WinDivertNative.WINDIVERT_TCPHDR* tcp,
        ushort relayPort)
    {
        tcp->DstPort = WinDivertNative.Htons(relayPort);
        if (!IsBothIpv6Loopback(ip6))
        {
            SwapIpv6Addresses(ip6);
            addr.Outbound = false;
        }
        WinDivertNative.WinDivertHelperCalcChecksums(pkt, pktLen, ref addr, 0);
        WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
    }

    private static unsafe void SwapIpv6Addresses(WinDivertNative.WINDIVERT_IPV6HDR* ip6)
    {
        for (int i = 0; i < 16; i++)
        {
            byte t = ip6->SrcAddr[i];
            ip6->SrcAddr[i] = ip6->DstAddr[i];
            ip6->DstAddr[i] = t;
        }
    }

    private static unsafe bool IsIpv6Loopback(byte* a)
    {
        for (int i = 0; i < 15; i++)
            if (a[i] != 0) return false;
        return a[15] == 1;
    }

    private static unsafe bool IsBothIpv6Loopback(WinDivertNative.WINDIVERT_IPV6HDR* ip6)
        => IsIpv6Loopback(ip6->SrcAddr) && IsIpv6Loopback(ip6->DstAddr);

    private static bool IsLocalOrMulticastV4(byte firstOctet) => firstOctet == 127 || firstOctet >= 224;

    // Use the same address and endpoint exemptions as the two packet paths, without opening a socket.
    internal unsafe string? PreviewBypassReason(ConnectionTarget target)
    {
        var bytes = target.Address.GetAddressBytes();
        if (bytes.Length == 4)
        {
            if (IsConfiguredProxyEndpointV4(BitConverter.ToUInt32(bytes), target.Port)) return "Upstream";
            return IsLocalOrMulticastV4(bytes[0]) ? "Local" : null;
        }
        fixed (byte* address = bytes)
        {
            if (IsConfiguredProxyEndpointV6(address, target.Port)) return "Upstream";
            return IsIpv6LocalOrMulticast(address) ? "Local" : null;
        }
    }

    private static unsafe bool IsIpv6LocalOrMulticast(byte* a)
    {
        if (IsIpv6Loopback(a)) return true;
        if (a[0] == 0xFF) return true;
        if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80) return true;
        bool v4Mapped = true;
        for (int i = 0; i < 10; i++) if (a[i] != 0) { v4Mapped = false; break; }
        if (v4Mapped && a[10] == 0xFF && a[11] == 0xFF && a[12] == 127)
            return true;
        return false;
    }

    private ConnectionRecord RecordConnection(
        uint pid,
        string procName,
        RuleEvaluationResult eval,
        string? proxyName,
        string? dnsDom,
        IPAddress dstIp,
        ushort dstPort,
        string ipVer,
        RuleAction action,
        string transport = "TCP")
    {
        var rec = new ConnectionRecord
        {
            Id = Interlocked.Increment(ref _nextConnId),
            Time = DateTime.Now.ToString("HH:mm:ss"),
            Pid = pid,
            ProcessCreationFileTime = eval.LeafProcess?.CreationFileTime ?? 0,
            ProcessName = procName,
            MatchedRuleId = eval.MatchedRule?.Id,
            MatchedRule = eval.MatchedRule?.DisplayName,
            AncestryPath = eval.FormatAncestryBreadcrumb(),
            ObservedChain = eval.AncestryChain,
            ProxyName = proxyName,
            Host = !string.IsNullOrEmpty(dnsDom) ? $"{dnsDom} ({dstIp})" : dstIp.ToString(),
            DestinationIp = dstIp.ToString(),
            DestinationPort = dstPort,
            IpVersion = ipVer,
            Transport = transport,
            Action = action,
            Status = action == RuleAction.Proxy ? "Connecting" : (action == RuleAction.Block ? "Blocked" : "Direct")
        };

        _recentConnections.Enqueue(rec);
        while (_recentConnections.Count > 250)
            _recentConnections.TryDequeue(out _);

        return rec;
    }

    public Dictionary<string, RuleProcessTreeSummary> GetRuleTreesSnapshot(bool forceRefresh = false)
    {
        long now = Environment.TickCount64;
        long last = Volatile.Read(ref _lastTreeSnapshotTickMs);
        if (!forceRefresh && last > 0 && (now - last) < TreeSnapshotCacheTtlMs)
        {
            lock (_treeSnapshotLock)
            {
                if (_cachedRuleTrees.Count > 0)
                    return _cachedRuleTrees;
            }
        }

        var rules = _settings.ActiveRules.ToList();
        var liveProcs = _processTracker.SnapshotLiveProcesses();
        var conns = _recentConnections.ToArray();
        var built = _processTreeService.BuildRuleTrees(rules, liveProcs, conns, now,
            _processTracker.CurrentPid, _processTracker.GetObservedParent);

        lock (_treeSnapshotLock)
        {
            _cachedRuleTrees = built;
            Volatile.Write(ref _lastTreeSnapshotTickMs, now);
            return _cachedRuleTrees;
        }
    }

    internal string[]? GetObservedProgramChain(long connectionId) =>
        _recentConnections.FirstOrDefault(c => c.Id == connectionId)?.ObservedChain?
            .Reverse().Select(p => string.IsNullOrWhiteSpace(p.FullPath) ? p.ProcessName : p.FullPath).ToArray();

    public List<object> GetRecentConnectionsSnapshot()
    {
        return _recentConnections
            .Reverse()
            .Take(120)
            .Select(c => (object)new
            {
                c.Id,
                c.Time,
                c.Pid,
                c.ProcessName,
                c.MatchedRuleId,
                c.MatchedRule,
                c.AncestryPath,
                c.ProxyName,
                c.FailedPrimary,
                c.Host,
                c.DestinationIp,
                c.DestinationPort,
                c.IpVersion,
                c.Transport,
                Action = c.Action.ToString(),
                Sent = c.Sent,
                Received = c.Received,
                c.LatencyMs,
                c.Status,
                c.ErrorDetail
            })
            .ToList();
    }

    public void ClearConnections()
    {
        while (_recentConnections.TryDequeue(out _)) { }
        _processTreeService.Clear();
        Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
    }

    public List<string> GetRecentLogs() => _logger.GetRecentMemoryLines(100);

    public void AddLog(string msg) => _logger.LogAuto(msg);

    private void EnsureFirewallInboundRule(ushort relayPort)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath)) return;

        try
        {
            RunNetsh($"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
            // Restrict firewall allow rule strictly to PidRoute.exe + TCP + the active local relay port
            RunNetsh($"advfirewall firewall add rule name=\"{FirewallRuleName}\" dir=in action=allow program=\"{exePath}\" enable=yes profile=any protocol=TCP localport={relayPort}");
        }
        catch (Exception ex)
        {
            AddLog($"[Firewall] Auto-allow warning: {ex.Message}");
        }
    }

    private static void RemoveFirewallInboundRule()
    {
        try
        {
            RunNetsh($"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
        }
        catch { }
    }

    private static void RunNetsh(string arguments)
    {
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "netsh.exe",
            Arguments = arguments,
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        proc?.WaitForExit(3000);
    }

    private static void TryStopWinDivertService()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = "stop WinDivert",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(1500);
        }
        catch
        {
            // Safe best-effort: Windows SCM only unloads WinDivert64.sys if no other process holds an open handle
        }
    }

    public void Dispose()
    {
        Stop();
        if (_everStarted && IsAdministrator())
        {
            RemoveFirewallInboundRule();
            TryStopWinDivertService();
        }
    }
}
