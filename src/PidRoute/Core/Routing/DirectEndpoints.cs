using System.Net;
using System.Net.Sockets;

namespace PidRoute.Core.Routing;

/// <summary>
/// Immutable bypass addresses shared by packets and offline checks. Keep literal
/// endpoints only. Constructing a snapshot must never perform a DNS lookup.
/// </summary>
internal sealed class DirectEndpoints
{
    private readonly (uint IpNetOrder, ushort Port)[] _proxyEndpointsV4;
    private readonly (byte[] IpBytes, ushort Port)[] _proxyEndpointsV6;

    internal DirectEndpoints(AppSettings s)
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

    internal bool IsConfiguredProxyEndpointV4(uint dstIpNetOrder, ushort dstPortHostOrder)
    {
        var endpoints = _proxyEndpointsV4;
        for (int i = 0; i < endpoints.Length; i++)
        {
            if (endpoints[i].Port == dstPortHostOrder && endpoints[i].IpNetOrder == dstIpNetOrder)
                return true;
        }
        return false;
    }

    internal unsafe bool IsConfiguredProxyEndpointV6(byte* dstAddr6, ushort dstPortHostOrder)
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

    internal static unsafe bool IsIpv6Loopback(byte* a)
    {
        for (int i = 0; i < 15; i++)
            if (a[i] != 0) return false;
        return a[15] == 1;
    }

    internal static bool IsLocalOrMulticastV4(byte firstOctet) => firstOctet == 127 || firstOctet >= 224;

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

    internal static unsafe bool IsIpv6LocalOrMulticast(byte* a)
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
}
