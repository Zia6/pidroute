using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PidRoute.Core.Transport;

/// <summary>
/// RFC 1928 / RFC 1929 SOCKS5 upstream tunnel negotiator with remote domain resolution (ATYP 0x03).
/// </summary>
public sealed class Socks5Connector : IProxyConnector
{
    public ProxyProtocol Protocol => ProxyProtocol.Socks5;

    public async Task<ProxyHandshakeResult> HandshakeAsync(
        Stream proxyStream,
        ProxyConnectRequest request,
        CancellationToken ct)
    {
        await AuthenticateAsync(proxyStream, request.Proxy, ct).ConfigureAwait(false);
        await ExecuteCommandAsync(proxyStream, 0x01, request.TargetHost, request.TargetPort, ct).ConfigureAwait(false);
        return ProxyHandshakeResult.Empty;
    }

    internal static async Task<(NetworkStream Control, IPEndPoint Relay)> OpenUdpControlAsync(
        TcpClient client, ProxyServerConfig proxy, CancellationToken ct)
    {
        if (proxy.Protocol != ProxyProtocol.Socks5)
            throw new IOException("UDP requires a SOCKS5 proxy.");
        await client.ConnectAsync(proxy.Host, proxy.Port, ct).ConfigureAwait(false);
        var peer = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
        if (peer.IsIPv4MappedToIPv6) peer = peer.MapToIPv4();
        var stream = client.GetStream();
        var relay = await AssociateUdpAsync(stream, proxy, peer, ct).ConfigureAwait(false);
        return (stream, relay);
    }

    internal static async Task<IPEndPoint> AssociateUdpAsync(Stream stream, ProxyServerConfig proxy,
        IPAddress server, CancellationToken ct)
    {
        await AuthenticateAsync(stream, proxy, ct).ConfigureAwait(false);
        string any = server.AddressFamily == AddressFamily.InterNetworkV6 ? "::" : "0.0.0.0";
        var (address, name, port) = await ExecuteCommandAsync(stream, 0x03, any, 0, ct).ConfigureAwait(false);
        if (address?.IsIPv4MappedToIPv6 == true) address = address.MapToIPv4();
        if (name is not null && name.Equals(proxy.Host, StringComparison.OrdinalIgnoreCase)) address = server;
        if (IPAddress.Any.Equals(address) || IPAddress.IPv6Any.Equals(address)) address = server;
        // Only contact the configured server. A response must not turn the client into a
        // general UDP sender to a third host. Remote multi-host relays are unsupported.
        if (port == 0 || !server.Equals(address))
            throw new IOException("SOCKS5 UDP relay must use the proxy server address and a nonzero port.");
        return new IPEndPoint(server, port);
    }

    private static async Task AuthenticateAsync(Stream proxyStream, ProxyServerConfig proxy, CancellationToken ct)
    {
        bool hasAuth = !string.IsNullOrEmpty(proxy.Username);
        byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await proxyStream.WriteAsync(greeting, ct).ConfigureAwait(false);

        byte[] choice = new byte[2];
        await ReadExactAsync(proxyStream, choice, ct).ConfigureAwait(false);
        if (choice[0] != 0x05)
            throw new IOException("Invalid SOCKS5 server version in greeting.");

        if (choice[1] == 0x02 && hasAuth)
        {
            byte[] u = Encoding.UTF8.GetBytes(proxy.Username!);
            byte[] p = Encoding.UTF8.GetBytes(proxy.Password ?? "");
            if (u.Length > 255 || p.Length > 255)
                throw new IOException("SOCKS5 credentials exceed 255-byte RFC 1929 field limit.");

            byte[] authReq = new byte[3 + u.Length + p.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)u.Length;
            Buffer.BlockCopy(u, 0, authReq, 2, u.Length);
            authReq[2 + u.Length] = (byte)p.Length;
            Buffer.BlockCopy(p, 0, authReq, 3 + u.Length, p.Length);
            await proxyStream.WriteAsync(authReq, ct).ConfigureAwait(false);

            byte[] authResp = new byte[2];
            await ReadExactAsync(proxyStream, authResp, ct).ConfigureAwait(false);
            if (authResp[0] != 0x01 || authResp[1] != 0x00)
                throw new IOException("SOCKS5 username/password authentication rejected.");
        }
        else if (choice[1] != 0x00)
        {
            throw new IOException($"SOCKS5 proxy requires unsupported authentication method (0x{choice[1]:X2}).");
        }
    }

    private static async Task<(IPAddress? Address, string? Host, ushort Port)> ExecuteCommandAsync(
        Stream stream, byte command, string host, ushort port, CancellationToken ct)
    {
        byte[] packet = BuildCommandPacket(command, host, port);
        await stream.WriteAsync(packet, ct).ConfigureAwait(false);
        byte[] reply = new byte[4];
        await ReadExactAsync(stream, reply, ct).ConfigureAwait(false);
        if (reply[0] != 5 || reply[2] != 0)
            throw new IOException("Malformed SOCKS5 response.");
        if (reply[1] != 0)
            throw new IOException($"SOCKS5 {(command == 3 ? "UDP ASSOCIATE" : "CONNECT")} failed with reply code 0x{reply[1]:X2}.");
        int count = reply[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            0x03 => await ReadDomainBoundAddrLenAsync(stream, ct).ConfigureAwait(false),
            _ => throw new IOException($"Unknown SOCKS5 address type 0x{reply[3]:X2}.")
        };
        var bound = new byte[count + 2];
        await ReadExactAsync(stream, bound, ct).ConfigureAwait(false);
        ushort boundPort = BinaryPrimitives.ReadUInt16BigEndian(bound.AsSpan(count));
        return reply[3] == 3
            ? (null, Encoding.ASCII.GetString(bound, 0, count), boundPort)
            : (new IPAddress(bound.AsSpan(0, count)), null, boundPort);
    }

    private static byte[] BuildCommandPacket(byte command, string targetHost, ushort targetPort)
    {
        if (!IPAddress.TryParse(targetHost, out var parsedIp))
        {
            byte[] dom = Encoding.ASCII.GetBytes(targetHost);
            if (dom.Length > 255)
                throw new IOException("Target hostname exceeds 255-byte SOCKS5 limit.");

            byte[] req = new byte[7 + dom.Length];
            req[0] = 0x05;
            req[1] = command;
            req[2] = 0x00;
            req[3] = 0x03;
            req[4] = (byte)dom.Length;
            Buffer.BlockCopy(dom, 0, req, 5, dom.Length);
            req[5 + dom.Length] = (byte)(targetPort >> 8);
            req[6 + dom.Length] = (byte)(targetPort & 0xFF);
            return req;
        }
        else
        {
            byte[] ipBytes = parsedIp.GetAddressBytes();
            bool isV6 = parsedIp.AddressFamily == AddressFamily.InterNetworkV6;
            byte[] req = new byte[6 + ipBytes.Length];
            req[0] = 0x05;
            req[1] = command;
            req[2] = 0x00;
            req[3] = isV6 ? (byte)0x04 : (byte)0x01;
            Buffer.BlockCopy(ipBytes, 0, req, 4, ipBytes.Length);
            req[4 + ipBytes.Length] = (byte)(targetPort >> 8);
            req[5 + ipBytes.Length] = (byte)(targetPort & 0xFF);
            return req;
        }
    }

    private static async Task<int> ReadDomainBoundAddrLenAsync(Stream stream, CancellationToken ct)
    {
        byte[] lenByte = new byte[1];
        await ReadExactAsync(stream, lenByte, ct).ConfigureAwait(false);
        return lenByte[0];
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buf, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(offset, buf.Length - offset), ct).ConfigureAwait(false);
            if (n <= 0)
                throw new EndOfStreamException("SOCKS5 stream closed unexpectedly during negotiation.");
            offset += n;
        }
    }
}
