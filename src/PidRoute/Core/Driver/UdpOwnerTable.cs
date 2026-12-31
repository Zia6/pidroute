using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace PidRoute.Core.Driver;

/// <summary>
/// Unlike TCP, an unconnected UDP socket can use sendto() without a CONNECT event.
/// Query its actual owner by family, address and port, including dual-stack IPv6 sockets
/// (<c>IPV6_V6ONLY = 0</c>) sending IPv4 datagrams. Never assign shared sockets to the
/// first PID in a port-only cache. Reuse scratch space, not ownership.
/// </summary>
internal sealed class UdpOwnerTable
{
    private const uint OwnerPid = 1;
    private const uint InsufficientBuffer = 122;
    private const int MaxBytes = 8 * 1024 * 1024;
    private byte[] _buffer = new byte[16 * 1024];
    private readonly object _gate = new();

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern unsafe uint GetExtendedUdpTable(
        byte* table, ref uint size, int order, int family, uint tableClass, uint reserved);

    internal uint Resolve(IPEndPoint local)
    {
        lock (_gate)
        {
            uint v4OrExact = QueryFamilyOwner(local, out bool conflict);
            if (conflict) return 0;
            if (local.AddressFamily != AddressFamily.InterNetwork || !Socket.OSSupportsIPv6)
                return v4OrExact;

            // Dual-stack AF_INET6 sockets sending IPv4 packets are listed only in the IPv6 UDP table
            // under [::]:port or [::ffff:a.b.c.d]:port. Check both tables to prevent false ambiguity or misses.
            var mappedLocal = new IPEndPoint(local.Address.MapToIPv6(), local.Port);
            uint dualOwner = QueryFamilyOwner(mappedLocal, out bool dualConflict);
            if (dualConflict) return 0;
            if (v4OrExact != 0 && dualOwner != 0 && v4OrExact != dualOwner)
                return 0;
            return v4OrExact != 0 ? v4OrExact : dualOwner;
        }
    }

    private unsafe uint QueryFamilyOwner(IPEndPoint local, out bool conflict)
    {
        conflict = false;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            uint size = (uint)_buffer.Length;
            uint status;
            fixed (byte* table = _buffer)
                status = GetExtendedUdpTable(table, ref size, 0, (int)local.AddressFamily, OwnerPid, 0);
            if (status == 0 && size <= _buffer.Length)
                return FindOwner(_buffer.AsSpan(0, (int)size), local, out conflict);
            if (status != InsufficientBuffer || size is 0 or > MaxBytes) break;
            _buffer = new byte[Math.Min(MaxBytes, (int)size + 4096)];
        }
        return 0;
    }

    internal static uint FindOwner(ReadOnlySpan<byte> table, IPEndPoint local)
        => FindOwner(table, local, out _);

    internal static uint FindOwner(ReadOnlySpan<byte> table, IPEndPoint local, out bool conflict)
    {
        conflict = false;
        bool v6 = local.AddressFamily == AddressFamily.InterNetworkV6;
        int rowSize = v6 ? 28 : 12;
        int portOffset = rowSize - 8;
        if (table.Length < sizeof(uint)) return 0;
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        table = table[sizeof(uint)..];
        if (count > table.Length / rowSize) return 0;

        Span<byte> bytes = stackalloc byte[16];
        if (!local.Address.TryWriteBytes(bytes, out int length)) return 0;
        uint owner = 0;
        for (int i = 0; i < count; i++, table = table[rowSize..])
        {
            if (BinaryPrimitives.ReadUInt16BigEndian(table[portOffset..]) != local.Port) continue;
            var address = table[..length];
            if (address.ContainsAnyExcept((byte)0) && !bytes[..length].SequenceEqual(address)) continue;
            uint pid = BinaryPrimitives.ReadUInt32LittleEndian(table[(portOffset + 4)..]);
            if (pid == 0 || (owner != 0 && pid != owner))
            {
                conflict = true;
                return 0;
            }
            owner = pid;
        }
        return owner;
    }
}
