using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace Subflow.Core;

public sealed class DnsSnooper
{
    private readonly ConcurrentDictionary<string, string> _ipToDomain = new(StringComparer.OrdinalIgnoreCase);

    public string? LookupDomain(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();
        return _ipToDomain.TryGetValue(ip.ToString(), out var dom) ? dom : null;
    }

    public unsafe void SnoopDnsResponse(byte* payload, int len)
    {
        if (len < 12) return;

        ushort flags = (ushort)((payload[2] << 8) | payload[3]);
        // QR bit must be 1 (response)
        if ((flags & 0x8000) == 0) return;

        ushort qdCount = (ushort)((payload[4] << 8) | payload[5]);
        ushort anCount = (ushort)((payload[6] << 8) | payload[7]);
        if (qdCount == 0 || anCount == 0 || anCount > 64) return;

        int offset = 12;
        string? queryDomain = ReadDnsName(payload, len, ref offset);
        if (string.IsNullOrEmpty(queryDomain)) return;

        // Skip rest of first question (QTYPE + QCLASS = 4 bytes) and any extra questions
        if (offset + 4 > len) return;
        offset += 4;
        for (int q = 1; q < qdCount; q++)
        {
            if (ReadDnsName(payload, len, ref offset) is null || offset + 4 > len)
                return;
            offset += 4;
        }

        string canonicalDomain = queryDomain.TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(canonicalDomain)) return;

        for (int a = 0; a < anCount && offset < len; a++)
        {
            string? ansName = ReadDnsName(payload, len, ref offset);
            if (ansName is null || offset + 10 > len) return;

            ushort rtype = (ushort)((payload[offset] << 8) | payload[offset + 1]);
            ushort rdLength = (ushort)((payload[offset + 8] << 8) | payload[offset + 9]);
            offset += 10;

            if (offset + rdLength > len) return;

            if (rtype == 1 && rdLength == 4) // A record
            {
                var ip = new IPAddress(new ReadOnlySpan<byte>(payload + offset, 4));
                _ipToDomain[ip.ToString()] = canonicalDomain;
            }
            else if (rtype == 28 && rdLength == 16) // AAAA record
            {
                var ip6 = new IPAddress(new ReadOnlySpan<byte>(payload + offset, 16));
                _ipToDomain[ip6.ToString()] = canonicalDomain;
            }

            offset += rdLength;
        }
    }

    private static unsafe string? ReadDnsName(byte* msg, int msgLen, ref int offset)
    {
        var sb = new StringBuilder(64);
        int pos = offset;
        bool jumped = false;
        int jumps = 0;

        while (pos < msgLen && jumps < 12)
        {
            byte b = msg[pos];
            if (b == 0)
            {
                if (!jumped) offset = pos + 1;
                return sb.ToString();
            }

            if ((b & 0xC0) == 0xC0)
            {
                if (pos + 1 >= msgLen) return null;
                int ptr = ((b & 0x3F) << 8) | msg[pos + 1];
                if (ptr >= msgLen) return null;
                if (!jumped)
                {
                    offset = pos + 2;
                    jumped = true;
                }
                pos = ptr;
                jumps++;
                continue;
            }

            int labelLen = b;
            pos++;
            if (pos + labelLen > msgLen) return null;
            if (sb.Length > 0) sb.Append('.');
            for (int i = 0; i < labelLen; i++)
                sb.Append((char)msg[pos + i]);
            pos += labelLen;
        }

        return null;
    }
}
