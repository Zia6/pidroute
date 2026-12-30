using System.Runtime.InteropServices;

namespace PidRoute.Core.Driver;

internal static unsafe class WinDivertNative
{
    public const int WINDIVERT_LAYER_NETWORK = 0;
    public const int WINDIVERT_LAYER_SOCKET = 3;

    public const byte WINDIVERT_EVENT_NETWORK_PACKET = 0;
    public const byte WINDIVERT_EVENT_SOCKET_CONNECT = 4;
    public const byte WINDIVERT_EVENT_SOCKET_CLOSE = 7;

    public const ulong WINDIVERT_FLAG_SNIFF = 0x0001;
    public const ulong WINDIVERT_FLAG_RECV_ONLY = 0x0004;

    public const int WINDIVERT_PARAM_QUEUE_LENGTH = 0;
    public const int WINDIVERT_PARAM_QUEUE_TIME = 1;
    public const int WINDIVERT_PARAM_QUEUE_SIZE = 2;

    public const int WINDIVERT_SHUTDOWN_BOTH = 0x3;

    private const uint FLAG_OUTBOUND = 1u << 17;
    private const uint FLAG_LOOPBACK = 1u << 18;
    private const uint FLAG_IMPOSTOR = 1u << 19;
    internal const uint FLAG_IPV6 = 1u << 20;

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    public struct WINDIVERT_ADDRESS
    {
        [FieldOffset(0)] public long Timestamp;
        [FieldOffset(8)] public uint FlagsBitfield;
        [FieldOffset(12)] public uint Reserved2;

        // WINDIVERT_DATA_NETWORK
        [FieldOffset(16)] public uint NetworkIfIdx;
        [FieldOffset(20)] public uint NetworkSubIfIdx;

        // WINDIVERT_DATA_SOCKET
        [FieldOffset(16)] public ulong SocketEndpointId;
        [FieldOffset(24)] public ulong SocketParentEndpointId;
        [FieldOffset(32)] public uint SocketProcessId;
        [FieldOffset(36)] public fixed uint SocketLocalAddr[4];
        [FieldOffset(52)] public fixed uint SocketRemoteAddr[4];
        [FieldOffset(68)] public ushort SocketLocalPort;
        [FieldOffset(70)] public ushort SocketRemotePort;
        [FieldOffset(72)] public byte SocketProtocol;

        public byte Event => (byte)((FlagsBitfield >> 8) & 0xFF);

        public bool Outbound
        {
            get => (FlagsBitfield & FLAG_OUTBOUND) != 0;
            set
            {
                if (value) FlagsBitfield |= FLAG_OUTBOUND;
                else FlagsBitfield &= ~FLAG_OUTBOUND;
            }
        }

        public bool Loopback => (FlagsBitfield & FLAG_LOOPBACK) != 0;
        public bool Impostor => (FlagsBitfield & FLAG_IMPOSTOR) != 0;
        public bool IPv6 => (FlagsBitfield & FLAG_IPV6) != 0;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct WINDIVERT_IPHDR
    {
        public byte HdrLenAndVersion;
        public byte TOS;
        public ushort Length;
        public ushort Id;
        public ushort FragOff0;
        public byte TTL;
        public byte Protocol;
        public ushort Checksum;
        public uint SrcAddr;
        public uint DstAddr;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct WINDIVERT_IPV6HDR
    {
        public uint VersionClassFlow;
        public ushort Length;
        public byte NextHdr;
        public byte HopLimit;
        public fixed byte SrcAddr[16];
        public fixed byte DstAddr[16];
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct WINDIVERT_TCPHDR
    {
        public ushort SrcPort;
        public ushort DstPort;
        public uint SeqNum;
        public uint AckNum;
        public byte DataOffsetAndReserved;
        public byte Flags;
        public ushort Window;
        public ushort Checksum;
        public ushort UrgPtr;

        public bool Fin => (Flags & 0x01) != 0;
        public bool Syn => (Flags & 0x02) != 0;
        public bool Rst => (Flags & 0x04) != 0;
        public bool Ack => (Flags & 0x10) != 0;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct WINDIVERT_UDPHDR
    {
        public ushort SrcPort;
        public ushort DstPort;
        public ushort Length;
        public ushort Checksum;
    }

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        int layer,
        short priority,
        ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(
        IntPtr handle,
        byte* pPacket,
        uint packetLen,
        out uint pRecvLen,
        out WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSend(
        IntPtr handle,
        byte* pPacket,
        uint packetLen,
        IntPtr pSendLen,
        in WINDIVERT_ADDRESS pAddr);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperParsePacket(
        byte* pPacket,
        uint packetLen,
        out WINDIVERT_IPHDR* ppIpHdr,
        out WINDIVERT_IPV6HDR* ppIpv6Hdr,
        IntPtr pProtocol,
        IntPtr ppIcmpHdr,
        IntPtr ppIcmpv6Hdr,
        out WINDIVERT_TCPHDR* ppTcpHdr,
        out WINDIVERT_UDPHDR* ppUdpHdr,
        IntPtr ppData,
        IntPtr pDataLen,
        IntPtr ppNext,
        IntPtr pNextLen);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCalcChecksums(
        byte* pPacket,
        uint packetLen,
        ref WINDIVERT_ADDRESS pAddr,
        ulong flags);

    [DllImport("WinDivert.dll", CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCompileFilter(
        [MarshalAs(UnmanagedType.LPStr)] string filter,
        int layer,
        IntPtr @object,
        uint objLen,
        out IntPtr errorStr,
        out uint errorPos);

    public static ushort Ntohs(ushort net) => (ushort)((net >> 8) | (net << 8));
    public static ushort Htons(ushort host) => (ushort)((host >> 8) | (host << 8));
}
