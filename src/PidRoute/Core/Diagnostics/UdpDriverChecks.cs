using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using PidRoute.Core.Driver;

namespace PidRoute.Core.Diagnostics;

/// <summary>
/// Driver smoke test for disposable, already elevated Windows runners. Scoped to
/// one loopback port pair allocated by this test. Never request elevation, alter
/// firewall policy, run the full engine or interact with another application's sockets.
/// </summary>
internal static class UdpDriverChecks
{
    internal static bool IsHostedWindowsRunner =>
        Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true" &&
        Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") == "github-hosted" &&
        Environment.GetEnvironmentVariable("RUNNER_OS") == "Windows";

    internal static async Task RunAsync(Action<bool, string> check)
    {
        if (!WinDivertEngine.IsAdministrator())
        {
            check(false, "The hosted Windows runner has no driver privileges");
            return;
        }
        foreach (var ip in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6) continue;
            try { check(await RoundTripAsync(ip), $"Kernel UDP capture, owner and reply on isolated {ip} ports"); }
            catch (Exception ex) { check(false, $"Kernel UDP loopback test on {ip} failed: {ex}"); }
        }
    }

    private static async Task<bool> RoundTripAsync(IPAddress ip)
    {
        using var app = new UdpClient(new IPEndPoint(ip, 0));
        using var sink = new UdpClient(new IPEndPoint(ip, 0));
        var local = (IPEndPoint)app.Client.LocalEndPoint!;
        var remote = (IPEndPoint)sink.Client.LocalEndPoint!;
        string family = ip.AddressFamily == AddressFamily.InterNetworkV6 ? "ipv6" : "ip";
        string filter = $"loopback and outbound and {family} and udp and " +
            $"udp.SrcPort == {local.Port} and udp.DstPort == {remote.Port} and " +
            $"{family}.SrcAddr == {ip} and {family}.DstAddr == {ip}";
        var handle = WinDivertNative.WinDivertOpen(filter, WinDivertNative.WINDIVERT_LAYER_NETWORK, 122, 0);
        if (handle == 0 || handle == -1) throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            using var registration = timeout.Token.Register(() =>
                WinDivertNative.WinDivertShutdown(handle, WinDivertNative.WINDIVERT_SHUTDOWN_BOTH));
            byte[] request = [0, 19, 84, 21];
            byte[] expected = [77, 1, 1, 0];
            await app.SendAsync(request, remote, timeout.Token);
            CaptureAndReply(handle, local, remote, request, expected);
            var reply = await app.ReceiveAsync(timeout.Token);
            return reply.RemoteEndPoint.Equals(remote) && reply.Buffer.SequenceEqual(expected)
                && !sink.Client.Poll(0, SelectMode.SelectRead);
        }
        finally { WinDivertNative.WinDivertClose(handle); }
    }

    private static unsafe void CaptureAndReply(IntPtr handle, IPEndPoint local, IPEndPoint remote,
        byte[] request, byte[] expected)
    {
        byte* bytes = stackalloc byte[1024];
        if (!WinDivertNative.WinDivertRecv(handle, bytes, 1024, out uint size, out var addr))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var raw = new ReadOnlySpan<byte>(bytes, (int)size);
        if (!addr.Loopback || !UdpPacket.TryParse(raw, out var packet) ||
            !packet.Local.Equals(local) || !packet.Remote.Equals(remote) ||
            !raw.Slice(packet.Offset, packet.Length).SequenceEqual(request) ||
            new UdpOwnerTable().Resolve(local) != Environment.ProcessId)
            throw new InvalidDataException("Unexpected loopback endpoints, payload or PID.");

        var reply = UdpPacket.BuildReply(local, remote, expected, addr.NetworkIfIdx, addr.NetworkSubIfIdx, out var inbound);
        // WinDivert represents loopback as outbound only. Production remote replies are inbound.
        inbound.Outbound = true;
        fixed (byte* response = reply)
            if (!WinDivertNative.WinDivertSend(handle, response, (uint)reply.Length, IntPtr.Zero, in inbound))
                throw new Win32Exception(Marshal.GetLastWin32Error());
    }
}
