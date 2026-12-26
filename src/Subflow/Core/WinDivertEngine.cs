using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Subflow.Core;

public sealed class WinDivertEngine : IDisposable
{
    private const int NUM_PACKET_THREADS = 4;
    private const int MAX_PACKET_SIZE = 65535;
    private const byte DECISION_UNKNOWN = 0;
    private const byte DECISION_DIRECT = 1;
    private const byte DECISION_DIVERT_OR_BLOCK = 2;
    private const byte DECISION_BLOCK = 3;

    private readonly ProcessTreeTracker _processTracker;
    private readonly DnsSnooper _dnsSnooper = new();
    private readonly LocalRelayServer _relay;
    private readonly ConcurrentQueue<string> _logs = new();
    private readonly ConcurrentQueue<ConnectionRecord> _recentConnections = new();

    private volatile AppSettings _settings;
    private volatile (uint IpNetOrder, ushort Port)[] _proxyEndpointsV4 = [];
    private volatile bool _running;
    private long _nextConnId;

    private IntPtr _netHandle = IntPtr.Zero;
    private IntPtr _sockHandle = IntPtr.Zero;
    private Thread? _sockThread;
    private readonly List<Thread> _packetThreads = [];

    private readonly uint[] _sockPidByPort = new uint[65536];
    private readonly long[] _sockTickByPort = new long[65536];

    private readonly byte[] _decisionV4 = new byte[65536];
    private readonly byte[] _decisionV6 = new byte[65536];
    private readonly TrackedFlow?[] _flowsV4 = new TrackedFlow?[65536];
    private readonly TrackedFlow?[] _flowsV6 = new TrackedFlow?[65536];

    private ushort _relayPortHostOrder;

    public bool IsRunning => _running;
    public ProcessTreeTracker ProcessTracker => _processTracker;

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public WinDivertEngine(AppSettings initialSettings)
    {
        _settings = initialSettings;
        _processTracker = new ProcessTreeTracker();
        _relay = new LocalRelayServer(LookupTrackedFlow, () => _settings, AddLog);
        RefreshProxyEndpointsCache(initialSettings);
    }

    public void UpdateSettings(AppSettings updated)
    {
        _settings = updated;
        RefreshProxyEndpointsCache(updated);
        Array.Clear(_decisionV4);
        Array.Clear(_decisionV6);
        for (int p = 1; p < 65536; p++)
        {
            if (_flowsV4[p] is not null) _decisionV4[p] = DECISION_DIVERT_OR_BLOCK;
            if (_flowsV6[p] is not null) _decisionV6[p] = DECISION_DIVERT_OR_BLOCK;
        }
        AddLog($"Updated routing profile '{updated.GetActiveProfile().Name}' ({updated.Proxies.Count} proxies, {updated.ActiveRules.Count} rules)");
    }

    private void RefreshProxyEndpointsCache(AppSettings s)
    {
        var list = new List<(uint, ushort)>();
        foreach (var px in s.Proxies)
        {
            ushort port = (ushort)px.Port;
            if (IPAddress.TryParse(px.Host, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                list.Add((BitConverter.ToUInt32(ip.GetAddressBytes(), 0), port));
            }
            else if (string.Equals(px.Host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                list.Add((BitConverter.ToUInt32([127, 0, 0, 1], 0), port));
            }
        }
        _proxyEndpointsV4 = [.. list];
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
            Array.Clear(_sockPidByPort);
            Array.Clear(_sockTickByPort);

            RefreshProxyEndpointsCache(_settings);
            _relayPortHostOrder = (ushort)_settings.LocalRelayPort;

            EnsureFirewallInboundRule();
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
                    Name = "Subflow-SockMap"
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
                    Name = $"Subflow-Pkt-{i}"
                };
                _packetThreads.Add(t);
                t.Start();
            }

            var defPx = _settings.ResolveProxyForRule(null);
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
        if (!_running && _netHandle == IntPtr.Zero && _sockHandle == IntPtr.Zero)
            return;

        _running = false;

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
                ushort port = addr.SocketLocalPort;
                Volatile.Write(ref _sockTickByPort[port], 0);
                Volatile.Write(ref _sockPidByPort[port], addr.SocketProcessId);
                Volatile.Write(ref _sockTickByPort[port], Environment.TickCount64);
            }
        }
    }

    private uint ResolveSocketPid(ushort srcPortHostOrder, bool isIpv6)
    {
        long tick = Volatile.Read(ref _sockTickByPort[srcPortHostOrder]);
        uint pid = Volatile.Read(ref _sockPidByPort[srcPortHostOrder]);
        if (tick != 0 && pid != 0 && (Environment.TickCount64 - tick) <= 8000)
            return pid;

        return _processTracker.LookupTcpOwnerPid(srcPortHostOrder, isIpv6);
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
        if (!addr.Outbound)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        ushort sp = WinDivertNative.Ntohs(tcp->SrcPort);
        ushort dp = WinDivertNative.Ntohs(tcp->DstPort);
        ushort relayPort = _relayPortHostOrder;

        if (sp == relayPort)
        {
            var flow = Volatile.Read(ref _flowsV4[dp]);
            if (flow is not null)
            {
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

        // Bypass ALL configured upstream proxy endpoints so traffic to any proxy server never loops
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
        if (dstFirstOctet == 127 || dstFirstOctet >= 224)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        uint pid = ResolveSocketPid(sp, isIpv6: false);
        if (pid == _processTracker.CurrentPid)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var curSettings = _settings;
        var (action, matchedRule, leafProc) = _processTracker.EvaluatePid(pid, curSettings.ActiveRules);
        var dstIpObj = new IPAddress(ip4->DstAddr);
        string? dnsDom = _dnsSnooper.LookupDomain(dstIpObj);

        if (action == RuleAction.Direct)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var targetProxy = curSettings.ResolveProxyForRule(matchedRule);
        if (action == RuleAction.Proxy && targetProxy is null)
        {
            Volatile.Write(ref _decisionV4[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var rec = RecordConnection(
            pid,
            leafProc?.ProcessName ?? $"pid-{pid}",
            matchedRule?.DisplayName,
            action == RuleAction.Proxy ? targetProxy?.Name : null,
            dnsDom,
            dstIpObj,
            dp,
            "IPv4",
            action);

        if (action == RuleAction.Block)
        {
            rec.Status = "Blocked";
            Volatile.Write(ref _decisionV4[sp], DECISION_BLOCK);
            return;
        }

        var newFlow = new TrackedFlow
        {
            IsIpv6 = false,
            ClientPort = sp,
            OrigDstV4NetworkOrder = ip4->DstAddr,
            OrigDstIp = dstIpObj,
            OrigDstPort = dp,
            Pid = pid,
            ProcessName = leafProc?.ProcessName ?? $"pid-{pid}",
            MatchedRuleName = matchedRule?.DisplayName,
            Proxy = targetProxy!,
            DnsDomain = dnsDom,
            Record = rec
        };
        Volatile.Write(ref _flowsV4[sp], newFlow);
        Volatile.Write(ref _decisionV4[sp], DECISION_DIVERT_OR_BLOCK);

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
        if (!addr.Outbound)
        {
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        ushort sp = WinDivertNative.Ntohs(tcp->SrcPort);
        ushort dp = WinDivertNative.Ntohs(tcp->DstPort);
        ushort relayPort = _relayPortHostOrder;

        if (sp == relayPort)
        {
            var flow = Volatile.Read(ref _flowsV6[dp]);
            if (flow is not null)
            {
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

        uint pid = ResolveSocketPid(sp, isIpv6: true);
        if (pid == _processTracker.CurrentPid)
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var curSettings = _settings;
        var (action, matchedRule, leafProc) = _processTracker.EvaluatePid(pid, curSettings.ActiveRules);
        byte[] dst6Bytes = new byte[16];
        Marshal.Copy((IntPtr)ip6->DstAddr, dst6Bytes, 0, 16);
        var dstIpObj = new IPAddress(dst6Bytes);
        string? dnsDom = _dnsSnooper.LookupDomain(dstIpObj);

        if (action == RuleAction.Direct)
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var targetProxy = curSettings.ResolveProxyForRule(matchedRule);
        if (action == RuleAction.Proxy && targetProxy is null)
        {
            Volatile.Write(ref _decisionV6[sp], DECISION_DIRECT);
            WinDivertNative.WinDivertSend(handle, pkt, pktLen, IntPtr.Zero, in addr);
            return;
        }

        var rec = RecordConnection(
            pid,
            leafProc?.ProcessName ?? $"pid-{pid}",
            matchedRule?.DisplayName,
            action == RuleAction.Proxy ? targetProxy?.Name : null,
            dnsDom,
            dstIpObj,
            dp,
            "IPv6",
            action);

        if (action == RuleAction.Block)
        {
            rec.Status = "Blocked";
            Volatile.Write(ref _decisionV6[sp], DECISION_BLOCK);
            return;
        }

        var newFlow = new TrackedFlow
        {
            IsIpv6 = true,
            ClientPort = sp,
            OrigDstV6Bytes = dst6Bytes,
            OrigDstIp = dstIpObj,
            OrigDstPort = dp,
            Pid = pid,
            ProcessName = leafProc?.ProcessName ?? $"pid-{pid}",
            MatchedRuleName = matchedRule?.DisplayName,
            Proxy = targetProxy!,
            DnsDomain = dnsDom,
            Record = rec
        };
        Volatile.Write(ref _flowsV6[sp], newFlow);
        Volatile.Write(ref _decisionV6[sp], DECISION_DIVERT_OR_BLOCK);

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
        string? ruleName,
        string? proxyName,
        string? dnsDom,
        IPAddress dstIp,
        ushort dstPort,
        string ipVer,
        RuleAction action)
    {
        var rec = new ConnectionRecord
        {
            Id = Interlocked.Increment(ref _nextConnId),
            Time = DateTime.Now.ToString("HH:mm:ss"),
            Pid = pid,
            ProcessName = procName,
            MatchedRule = ruleName,
            ProxyName = proxyName,
            Host = !string.IsNullOrEmpty(dnsDom) ? dnsDom : dstIp.ToString(),
            DestinationIp = dstIp.ToString(),
            DestinationPort = dstPort,
            IpVersion = ipVer,
            Action = action,
            Status = action == RuleAction.Proxy ? "Connecting" : (action == RuleAction.Block ? "Blocked" : "Direct")
        };

        _recentConnections.Enqueue(rec);
        while (_recentConnections.Count > 250)
            _recentConnections.TryDequeue(out _);

        return rec;
    }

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
                c.MatchedRule,
                c.ProxyName,
                c.Host,
                c.DestinationIp,
                c.DestinationPort,
                c.IpVersion,
                Action = c.Action.ToString(),
                Sent = c.Sent,
                Received = c.Received,
                c.LatencyMs,
                c.Status
            })
            .ToList();
    }

    public void ClearConnections()
    {
        while (_recentConnections.TryDequeue(out _)) { }
    }

    public List<string> GetRecentLogs() => _logs.Reverse().Take(80).ToList();

    public void AddLog(string msg)
    {
        _logs.Enqueue($"[{DateTime.Now:HH:mm:ss}] {msg}");
        while (_logs.Count > 120)
            _logs.TryDequeue(out _);
    }

    private void EnsureFirewallInboundRule()
    {
        try
        {
            string exePath = Environment.ProcessPath ?? "";
            if (string.IsNullOrEmpty(exePath)) return;

            const string ruleName = "Subflow Transparent Relay";
            var checkPsi = new ProcessStartInfo("netsh.exe", $"advfirewall firewall show rule name=\"{ruleName}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true
            };
            using var checkProc = Process.Start(checkPsi);
            checkProc?.WaitForExit(4000);
            if (checkProc?.ExitCode == 0) return;

            var addPsi = new ProcessStartInfo(
                "netsh.exe",
                $"advfirewall firewall add rule name=\"{ruleName}\" dir=in action=allow program=\"{exePath}\" enable=yes profile=any")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true
            };
            using var addProc = Process.Start(addPsi);
            addProc?.WaitForExit(6000);
            if (addProc?.ExitCode == 0)
                AddLog("Added Windows Firewall inbound allow rule for local transparent relay.");
        }
        catch
        {
            // Best effort
        }
    }

    public void Dispose() => Stop();
}
