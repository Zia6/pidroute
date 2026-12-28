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
        bool hasAuth = !string.IsNullOrEmpty(request.Proxy.Username);
        byte[] greeting = hasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await proxyStream.WriteAsync(greeting, ct).ConfigureAwait(false);

        byte[] choice = new byte[2];
        await ReadExactAsync(proxyStream, choice, ct).ConfigureAwait(false);
        if (choice[0] != 0x05)
            throw new IOException("Invalid SOCKS5 server version in greeting.");

        if (choice[1] == 0x02 && hasAuth)
        {
            byte[] u = Encoding.UTF8.GetBytes(request.Proxy.Username!);
            byte[] p = Encoding.UTF8.GetBytes(request.Proxy.Password ?? "");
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
            if (authResp[1] != 0x00)
                throw new IOException("SOCKS5 username/password authentication rejected.");
        }
        else if (choice[1] != 0x00)
        {
            throw new IOException($"SOCKS5 proxy requires unsupported authentication method (0x{choice[1]:X2}).");
        }

        byte[] connectPacket = BuildConnectPacket(request.TargetHost, request.TargetPort);
        await proxyStream.WriteAsync(connectPacket, ct).ConfigureAwait(false);

        byte[] replyHdr = new byte[4];
        await ReadExactAsync(proxyStream, replyHdr, ct).ConfigureAwait(false);
        if (replyHdr[1] != 0x00)
            throw new IOException($"SOCKS5 CONNECT failed with reply code 0x{replyHdr[1]:X2}.");

        int remainingAddrAndPort = replyHdr[3] switch
        {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => await ReadDomainBoundAddrLenAsync(proxyStream, ct).ConfigureAwait(false),
            _ => throw new IOException($"Unknown SOCKS5 address type 0x{replyHdr[3]:X2}.")
        };

        if (remainingAddrAndPort > 0)
        {
            byte[] boundRest = new byte[remainingAddrAndPort];
            await ReadExactAsync(proxyStream, boundRest, ct).ConfigureAwait(false);
        }

        return ProxyHandshakeResult.Empty;
    }

    private static byte[] BuildConnectPacket(string targetHost, ushort targetPort)
    {
        if (!IPAddress.TryParse(targetHost, out var parsedIp))
        {
            byte[] dom = Encoding.ASCII.GetBytes(targetHost);
            if (dom.Length > 255)
                throw new IOException("Target hostname exceeds 255-byte SOCKS5 limit.");

            byte[] req = new byte[7 + dom.Length];
            req[0] = 0x05;
            req[1] = 0x01;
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
            req[1] = 0x01;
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
        return lenByte[0] + 2;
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
