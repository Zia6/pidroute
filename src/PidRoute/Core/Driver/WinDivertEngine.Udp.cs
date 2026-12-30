using System.ComponentModel;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Driver;

public sealed partial class WinDivertEngine
{
    private UdpInterception? _udp;
    private string? _udpStartError;
    internal string? UdpError => _udpStartError ?? _udp?.Error;
    internal const string UdpFilter = "outbound and udp and not loopback and not impostor";

    internal static bool NeedsUdp(AppSettings settings) =>
        settings.ActiveRules.Any(r => r.Enabled && r.AppliesTo(udp: true));

    // Called only from the engine lifecycle/settings owner. TCP-only profiles never
    // open an outbound UDP handle, including all profiles created before 0.10.
    private void UpdateUdpInterception()
    {
        _udpStartError = null;
        if (!_running || !NeedsUdp(_settings))
        {
            _udp?.Dispose();
            _udp = null;
            return;
        }

        try
        {
            if (_udp?.Error is not null)
            {
                _udp.Dispose();
                _udp = null;
            }
            if (_udp is null) _udp = new UdpInterception(this);
            else _udp.ResetSessions();
        }
        catch (Exception ex)
        {
            _udpStartError = ex.Message;
            AddLog($"[UDP] Capture unavailable: {ex.Message}");
        }
    }

    private sealed class UdpInterception : IDisposable
    {
        private readonly WinDivertEngine _engine;
        private readonly IntPtr _handle;
        private readonly Thread _thread;
        private readonly UdpOwnerTable _owners = new();
        private readonly object _gate = new();
        private readonly Dictionary<UdpFlowKey, long> _reported = [];
        private Socks5UdpRelay _sessions;
        private volatile bool _stopping;
        private volatile string? _error;

        internal string? Error => _error;

        internal UdpInterception(WinDivertEngine engine)
        {
            _engine = engine;
            _handle = WinDivertNative.WinDivertOpen(UdpFilter, WinDivertNative.WINDIVERT_LAYER_NETWORK, 122, 0);
            if (_handle == IntPtr.Zero || _handle == new IntPtr(-1))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            try
            {
                _sessions = new(InjectReply);
                _thread = new Thread(Run) { IsBackground = true, Name = "PidRoute-UDP" };
                _thread.Start();
            }
            catch
            {
                WinDivertNative.WinDivertClose(_handle);
                throw;
            }
        }

        internal void ResetSessions()
        {
            Socks5UdpRelay previous;
            lock (_gate)
            {
                previous = _sessions;
                _sessions = new(InjectReply);
                _reported.Clear();
            }
            previous.Dispose();
        }

        private unsafe void Run()
        {
            byte[] buffer = GC.AllocateArray<byte>(65575, pinned: true);
            fixed (byte* start = buffer)
            {
                while (!_stopping)
                {
                    if (!WinDivertNative.WinDivertRecv(_handle, start, (uint)buffer.Length, out uint size, out var addr))
                    {
                        if (_stopping) break;
                        _error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                        _engine.AddLog($"[UDP] Capture ended: {_error}");
                        // Drop the handle's filter if receive fails. Never leave the machine's
                        // unrelated UDP traffic queued behind a worker that has already exited.
                        WinDivertNative.WinDivertShutdown(_handle, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH);
                        break;
                    }

                    bool direct = true;
                    try
                    {
                        var bytes = buffer.AsSpan(0, (int)size);
                        if (!_stopping && UdpPacket.TryParse(bytes, out var packet))
                        {
                            lock (_gate)
                                Route(packet, bytes.Slice(packet.Offset, packet.Length), addr, ref direct);
                        }
                    }
                    catch (Exception ex)
                    {
                        if (_error is null) _engine.AddLog($"[UDP] Packet processing failed: {ex.Message}");
                        _error = ex.Message;
                    }
                    if (direct)
                        WinDivertNative.WinDivertSend(_handle, start, size, IntPtr.Zero, in addr);
                }
            }
        }

        private void Route(UdpPacket packet, ReadOnlySpan<byte> payload,
            WinDivertNative.WINDIVERT_ADDRESS addr, ref bool direct)
        {
            var target = new ConnectionTarget(packet.Remote.Address, (ushort)packet.Remote.Port, IsUdp: true);
            if (_engine.PreviewBypassReason(target) is not null) return;
            var pid = _owners.Resolve(packet.Local);
            if (pid == _engine._processTracker.CurrentPid) return;
            var settings = _engine._settings;
            var eval = _engine._processTracker.EvaluatePid(pid, settings.ActiveRules, target);
            if (pid == 0 || eval.IsUnknownProcess)
            {
                Interlocked.Increment(ref _engine._unknownPidFlowCount);
                return;
            }
            if (eval.Action == RuleAction.Direct || eval.LeafProcess is not { } leaf ||
                eval.MatchedRule is not { } rule) return;

            // The original packet is consumed as soon as Proxy/Block wins. This
            // remains true across queue overflow, unsupported proxies and failures.
            direct = false;
            var proxy = eval.Action == RuleAction.Proxy ? RoutingPolicyService.ResolveProxy(settings, rule).Proxy : null;
            var key = new UdpFlowKey(pid, leaf.CreationFileTime, packet.Local, packet.Remote,
                addr.NetworkIfIdx, addr.NetworkSubIfIdx, rule.Id, proxy?.Id ?? "");

            ConnectionRecord Record(RuleAction action)
            {
                _engine._processTreeService.RecordInterceptedActivity(rule, eval.AncestryChain, leaf, Environment.TickCount64);
                Volatile.Write(ref _engine._lastTreeSnapshotTickMs, 0);
                string ipVersion = packet.Remote.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";
                return _engine.RecordConnection(pid, leaf.ProcessName, eval, proxy?.Name, null,
                    target.Address, target.Port, ipVersion, action, "UDP");
            }

            string? error = null;
            if (eval.Action == RuleAction.Proxy)
            {
                if (proxy?.Protocol != ProxyProtocol.Socks5)
                    error = "UDP requires a SOCKS5 proxy with UDP ASSOCIATE.";
                else
                {
                    var result = _sessions.Enqueue(key, proxy, payload, () => Record(RuleAction.Proxy));
                    if (result == UdpEnqueueResult.Queued) return;
                    error = $"UDP datagram dropped ({result}).";
                }
            }

            // Record blocked streams, not one UI row per packet.
            var now = Environment.TickCount64;
            if (_reported.TryGetValue(key, out var last) && now - last < 5000) return;
            if (_reported.Count >= 512)
            {
                foreach (var old in _reported.Where(pair => now - pair.Value >= 5000).Select(pair => pair.Key).ToArray())
                    _reported.Remove(old);
                if (_reported.Count >= 512) return;
            }
            _reported[key] = now;
            var record = Record(RuleAction.Block);
            if (error is not null)
            {
                record.ErrorDetail = error;
                record.Status = "Error";
            }
        }

        private unsafe void InjectReply(UdpFlowKey key, ReadOnlyMemory<byte> payload)
        {
            if (_stopping || _owners.Resolve(key.Local) != key.Pid ||
                _engine._processTracker.GetProcessInfo(key.Pid)?.CreationFileTime != key.Created)
                throw new IOException("The original UDP socket is no longer available.");

            var packet = UdpPacket.BuildReply(key.Local, key.Remote, payload.Span, key.Interface, key.SubInterface,
                out var address);
            fixed (byte* bytes = packet)
                if (!WinDivertNative.WinDivertSend(_handle, bytes, (uint)packet.Length, IntPtr.Zero, in address))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public void Dispose()
        {
            _stopping = true;
            WinDivertNative.WinDivertShutdown(_handle, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH);
            _thread.Join();
            _sessions.Dispose();
            WinDivertNative.WinDivertClose(_handle);
        }
    }
}
