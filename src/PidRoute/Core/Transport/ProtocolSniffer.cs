using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using PidRoute.Core.Routing;

namespace PidRoute.Core.Transport;

/// <summary>
/// Non-intrusive initial payload peeker that extracts TLS 1.2/1.3 ClientHello SNI
/// (including multi-segment Post-Quantum key-share handshakes) or HTTP/1.x Host headers.
/// </summary>
public static class ProtocolSniffer
{
    public static async Task<(byte[] InitialBytes, int Length, string? SniffedHost)> PeekInitialClientHelloAsync(
        Stream clientStream,
        bool enableSniff,
        CancellationToken ct)
    {
        if (!enableSniff) return ([], 0, null);
        byte[] buffer = new byte[8192];
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(150);
        int total = 0;
        try
        {
            do
            {
                if (total == buffer.Length)
                {
                    if (buffer.Length >= MaxInitialBytes) break;
                    Array.Resize(ref buffer, MaxInitialBytes);
                }
                int n = await clientStream.ReadAsync(buffer.AsMemory(total), deadline.Token).ConfigureAwait(false);
                if (n == 0) break;
                if (total == 0) deadline.CancelAfter(180);
                total += n;
            }
            while (NeedsMore(buffer.AsSpan(0, total)));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }

        // Always replay exactly the bytes consumed, including trailing user data,
        // even on a timeout, truncated record, or an unknown application protocol.
        string? host = total == 0 ? null : buffer[0] == 22
            ? TryExtractTlsSni(buffer.AsSpan(0, total))
            : TryExtractHttpHost(buffer.AsSpan(0, total));
        return (buffer, total, host);
    }

    private const int MaxInitialBytes = 24 * 1024;

    private static bool NeedsMore(ReadOnlySpan<byte> data)
    {
        if (data[0] != 22)
        {
            if (data[0] is not ((byte)'G' or (byte)'P' or (byte)'H' or (byte)'D' or (byte)'O' or (byte)'C' or (byte)'T'))
                return false;
            int firstLine = data.IndexOf("\r\n"u8);
            if (firstLine < 0) return data.Length < 8192 && (data.Length < 12 || data[..12].Contains((byte)' '));
            return data[..firstLine].IndexOf(" HTTP/1."u8) >= 0 && data.IndexOf("\r\n\r\n"u8) < 0;
        }

        int required = 0, received = 0;
        while (data.Length >= 5)
        {
            if (data[0] != 22 || data[1] != 3) return false;
            int length = BinaryPrimitives.ReadUInt16BigEndian(data[3..]);
            if (length is 0 or > 16384) return false;
            if (data.Length < length + 5) return true;
            if (received == 0)
            {
                if (length < 4 || data[5] != 1) return false;
                required = HelloLength(data);
                if (required > MaxInitialBytes) return false;
            }
            received += length;
            if (received >= required) return false;
            data = data[(length + 5)..];
        }
        return true;
    }

    private static int HelloLength(ReadOnlySpan<byte> record) =>
        4 + (record[6] << 16) + (record[7] << 8) + record[8];

    public static string? TryExtractTlsSni(ReadOnlySpan<byte> data)
    {
        if (data.Length < 9 || data[0] != 22 || data[1] != 3 || data[5] != 1) return null;
        int required = HelloLength(data);
        if (required is < 42 or > MaxInitialBytes) return null;
        int first = BinaryPrimitives.ReadUInt16BigEndian(data[3..]);
        if (first is < 4 or > 16384 || first + 5 > data.Length) return null;
        if (required <= first) return ParseHello(data.Slice(5, required));

        // Some servers receive a ClientHello fragmented across several TLS records.
        // Assemble only this handshake, excluding record headers and later messages.
        byte[] combined = new byte[required];
        int copied = 0;
        while (data.Length >= 5 && copied < required)
        {
            if (data[0] != 22 || data[1] != 3) return null;
            int length = BinaryPrimitives.ReadUInt16BigEndian(data[3..]);
            if (length is 0 or > 16384 || data.Length < length + 5) return null;
            int take = Math.Min(length, required - copied);
            data.Slice(5, take).CopyTo(combined.AsSpan(copied));
            copied += take;
            data = data[(5 + length)..];
        }
        return copied == required ? ParseHello(combined) : null;
    }

    private static string? ParseHello(ReadOnlySpan<byte> hello)
    {
        int pos = 4 + 2 + 32;
        if (hello[pos] > 32) return null;
        pos += 1 + hello[pos];
        if (pos + 2 > hello.Length) return null;
        int suites = BinaryPrimitives.ReadUInt16BigEndian(hello[pos..]);
        if (suites == 0 || (suites & 1) != 0) return null;
        pos += 2 + suites;
        if (pos >= hello.Length) return null;
        pos += 1 + hello[pos];
        if (pos + 2 > hello.Length) return null;
        int extensions = BinaryPrimitives.ReadUInt16BigEndian(hello[pos..]);
        pos += 2;
        if (pos + extensions != hello.Length) return null;

        string? host = null;
        while (pos + 4 <= hello.Length)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(hello[pos..]);
            int size = BinaryPrimitives.ReadUInt16BigEndian(hello[(pos + 2)..]);
            pos += 4;
            if (size > hello.Length - pos) return null;
            if (type == 0)
            {
                if (host is not null || size < 6) return null;
                var names = hello.Slice(pos, size);
                if (BinaryPrimitives.ReadUInt16BigEndian(names) != size - 2 || names[2] != 0 ||
                    BinaryPrimitives.ReadUInt16BigEndian(names[3..]) != size - 5 ||
                    !DomainFilter.TryNormalize(Encoding.ASCII.GetString(names[5..]), out host)) return null;
            }
            pos += size;
        }
        return pos == hello.Length ? host : null;
    }

    public static string? TryExtractHttpHost(ReadOnlySpan<byte> data)
    {
        data = data[..Math.Min(data.Length, MaxInitialBytes)];
        int end = data.IndexOf("\r\n\r\n"u8);
        if (end <= 0) return null;
        var lines = Encoding.ASCII.GetString(data[..end]).Split("\r\n");
        if (!lines[0].EndsWith(" HTTP/1.0", StringComparison.Ordinal) &&
            !lines[0].EndsWith(" HTTP/1.1", StringComparison.Ordinal)) return null;
        string? host = null;
        foreach (var line in lines.Skip(1))
        {
            if (line.Length == 0 || char.IsWhiteSpace(line[0])) return null;
            if (!line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)) continue;
            if (host is not null) return null;
            string authority = line[5..].Trim();
            int colon = authority.LastIndexOf(':');
            if (authority.StartsWith('['))
            {
                int close = authority.IndexOf(']');
                if (close <= 1 || !IPAddress.TryParse(authority[1..close], out var ipv6) ||
                    ipv6.AddressFamily != AddressFamily.InterNetworkV6 || ipv6.ScopeId != 0) return null;
                if (close + 1 < authority.Length && (colon != close + 1 || !ValidPort(authority[(colon + 1)..])))
                    return null;
                host = ipv6.ToString();
                continue;
            }
            if (colon >= 0)
            {
                if (!ValidPort(authority[(colon + 1)..])) return null;
                authority = authority[..colon];
            }
            if (IPAddress.TryParse(authority, out var ip)) host = ip.ToString();
            else if (!DomainFilter.TryNormalize(authority, out host)) return null;
        }
        return host;
    }

    private static bool ValidPort(string text) =>
        ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port != 0;
}
