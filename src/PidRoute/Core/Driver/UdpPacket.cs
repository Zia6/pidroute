using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace PidRoute.Core.Driver;

/// <summary>Copy only endpoints and verified payload offsets out of the native receive buffer.</summary>
internal readonly record struct UdpPacket(IPEndPoint Local, IPEndPoint Remote, int Offset, int Length)
{
    internal static unsafe bool TryParse(ReadOnlySpan<byte> packet, out UdpPacket result)
    {
        result = default;
        if (packet.Length < 28) return false;
        fixed (byte* start = packet)
        {
            if (!WinDivertNative.WinDivertHelperParsePacket(start, (uint)packet.Length, out var v4,
                out var v6, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out _, out var udp,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) || udp == null)
                return false;
            int offset = (int)((byte*)udp - start);
            int udpLength = WinDivertNative.Ntohs(udp->Length);
            if (offset < 20 || udpLength < 8 || offset + udpLength != packet.Length) return false;
            ushort sourcePort = WinDivertNative.Ntohs(udp->SrcPort);
            ushort destinationPort = WinDivertNative.Ntohs(udp->DstPort);
            if (sourcePort == 0 || destinationPort == 0) return false;

            if (v4 != null)
            {
                if ((WinDivertNative.Ntohs(v4->FragOff0) & 0x3fff) != 0 ||
                    WinDivertNative.Ntohs(v4->Length) != packet.Length) return false;
                result = new(new(new IPAddress(v4->SrcAddr), sourcePort),
                    new(new IPAddress(v4->DstAddr), destinationPort), offset + 8, udpLength - 8);
            }
            else if (v6 != null && offset >= 40 && WinDivertNative.Ntohs(v6->Length) + 40 == packet.Length)
            {
                result = new(new(new IPAddress(packet[8..24]), sourcePort),
                    new(new IPAddress(packet[24..40]), destinationPort), offset + 8, udpLength - 8);
            }
            else return false;
            return true;
        }
    }

    // The inbound datagram belongs to the original application socket. Never replay
    // outbound flags, IP options, checksums or an unverified address supplied by a proxy.
    internal static unsafe byte[] BuildReply(IPEndPoint local, IPEndPoint remote, ReadOnlySpan<byte> payload,
        uint ifIndex, uint subIfIndex, out WinDivertNative.WINDIVERT_ADDRESS address)
    {
        bool v6 = local.AddressFamily == AddressFamily.InterNetworkV6;
        if (local.AddressFamily != remote.AddressFamily) throw new ArgumentException("UDP address family mismatch.");
        int header = v6 ? 40 : 20;
        ushort udpLength = checked((ushort)(8 + payload.Length));
        var packet = new byte[header + udpLength];
        var span = packet.AsSpan();
        if (v6)
        {
            span[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(span[4..], udpLength);
            span[6] = 17;
            span[7] = 64;
            remote.Address.TryWriteBytes(span[8..], out _);
            local.Address.TryWriteBytes(span[24..], out _);
        }
        else
        {
            span[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(span[2..], checked((ushort)packet.Length));
            span[8] = 64;
            span[9] = 17;
            remote.Address.TryWriteBytes(span[12..], out _);
            local.Address.TryWriteBytes(span[16..], out _);
        }
        var udp = span[header..];
        BinaryPrimitives.WriteUInt16BigEndian(udp, (ushort)remote.Port);
        BinaryPrimitives.WriteUInt16BigEndian(udp[2..], (ushort)local.Port);
        BinaryPrimitives.WriteUInt16BigEndian(udp[4..], udpLength);
        payload.CopyTo(udp[8..]);

        address = new()
        {
            NetworkIfIdx = ifIndex,
            NetworkSubIfIdx = subIfIndex,
            FlagsBitfield = v6 ? WinDivertNative.FLAG_IPV6 : 0
        };
        fixed (byte* bytes = packet)
            if (!WinDivertNative.WinDivertHelperCalcChecksums(bytes, (uint)packet.Length, ref address, 0))
                throw new IOException("Cannot compute UDP checksums.");
        return packet;
    }
}
