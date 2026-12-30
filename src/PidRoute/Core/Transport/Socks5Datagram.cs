using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace PidRoute.Core.Transport;

/// <summary>
/// RFC 1928 section 7. One association is pinned to one numeric remote endpoint.
/// The complete header (including RSV, FRAG and port) must match on the return path.
/// </summary>
internal sealed class Socks5Datagram
{
    private const int MaxDatagram = 65_507;
    private readonly byte[] _header;
    public int MaxPayload => MaxDatagram - _header.Length;

    public Socks5Datagram(IPEndPoint remote)
    {
        var address = remote.Address.GetAddressBytes();
        _header = new byte[6 + address.Length];
        _header[3] = remote.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
        address.CopyTo(_header, 4);
        BinaryPrimitives.WriteUInt16BigEndian(_header.AsSpan(4 + address.Length), checked((ushort)remote.Port));
    }

    public byte[] Wrap(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayload) throw new ArgumentOutOfRangeException(nameof(payload));
        var datagram = new byte[_header.Length + payload.Length];
        _header.CopyTo(datagram, 0);
        payload.CopyTo(datagram.AsSpan(_header.Length));
        return datagram;
    }

    public bool TryUnwrap(ReadOnlyMemory<byte> datagram, out ReadOnlyMemory<byte> payload)
    {
        if (datagram.Length > MaxDatagram || !datagram.Span.StartsWith(_header))
        {
            payload = default;
            return false;
        }
        payload = datagram[_header.Length..];
        return true;
    }
}
