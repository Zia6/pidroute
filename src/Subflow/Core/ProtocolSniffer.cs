using System.Net.Sockets;
using System.Text;

namespace Subflow.Core;

public static class ProtocolSniffer
{
    public static async Task<(byte[] InitialBytes, int Length, string? SniffedHost)> PeekInitialClientHelloAsync(
        NetworkStream clientStream,
        bool enableSniff,
        CancellationToken ct)
    {
        byte[] buffer = new byte[8192];
        if (!enableSniff)
            return (buffer, 0, null);

        int totalRead = 0;
        try
        {
            using var cts1 = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts1.CancelAfter(150);
            int n = await clientStream.ReadAsync(buffer.AsMemory(0, buffer.Length), cts1.Token).ConfigureAwait(false);
            if (n <= 0)
                return (buffer, 0, null);
            totalRead = n;

            // TLS record check (0x16 = Handshake, 0x03 = SSL3/TLS1.x)
            if (totalRead >= 5 && buffer[0] == 0x16 && buffer[1] == 0x03)
            {
                string? sni = TryExtractTlsSni(buffer.AsSpan(0, totalRead));
                if (!string.IsNullOrEmpty(sni))
                    return (buffer, totalRead, sni);

                // Post-quantum TLS 1.3 ClientHello (e.g. X25519MLKEM768) often spans 2 TCP segments (~2 KB)
                int recordLen = 5 + ((buffer[3] << 8) | buffer[4]);
                int targetLen = Math.Min(recordLen, buffer.Length);
                if (totalRead < targetLen)
                {
                    using var cts2 = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts2.CancelAfter(120);
                    while (totalRead < targetLen)
                    {
                        int more = await clientStream.ReadAsync(
                            buffer.AsMemory(totalRead, targetLen - totalRead),
                            cts2.Token).ConfigureAwait(false);
                        if (more <= 0) break;
                        totalRead += more;
                        sni = TryExtractTlsSni(buffer.AsSpan(0, totalRead));
                        if (!string.IsNullOrEmpty(sni))
                            return (buffer, totalRead, sni);
                    }
                }
            }

            string? httpHost = TryExtractHttpHost(buffer.AsSpan(0, totalRead));
            return (buffer, totalRead, httpHost);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            // Server-speaks-first protocol (e.g. SSH/SMTP) or delayed client payload: proceed immediately
            string? partialHost = totalRead > 0
                ? (TryExtractTlsSni(buffer.AsSpan(0, totalRead)) ?? TryExtractHttpHost(buffer.AsSpan(0, totalRead)))
                : null;
            return (buffer, totalRead, partialHost);
        }
    }

    public static string? TryExtractTlsSni(ReadOnlySpan<byte> data)
    {
        if (data.Length < 44 || data[0] != 0x16 || data[1] != 0x03)
            return null;

        // Handshake message type 0x01 = ClientHello
        if (data[5] != 0x01)
            return null;

        int pos = 9; // Skip TLS record hdr (5) + Handshake hdr (4)
        pos += 2 + 32; // client_version (2) + random (32)
        if (pos >= data.Length) return null;

        int sessionIdLen = data[pos];
        pos += 1 + sessionIdLen;
        if (pos + 2 > data.Length) return null;

        int cipherSuitesLen = (data[pos] << 8) | data[pos + 1];
        pos += 2 + cipherSuitesLen;
        if (pos + 1 > data.Length) return null;

        int compMethodsLen = data[pos];
        pos += 1 + compMethodsLen;
        if (pos + 2 > data.Length) return null;

        int extensionsLen = (data[pos] << 8) | data[pos + 1];
        pos += 2;
        int extEnd = Math.Min(data.Length, pos + extensionsLen);

        while (pos + 4 <= extEnd)
        {
            int extType = (data[pos] << 8) | data[pos + 1];
            int extLen = (data[pos + 2] << 8) | data[pos + 3];
            pos += 4;

            if (extType == 0x0000) // server_name
            {
                if (pos + 5 > extEnd) return null;
                int listLen = (data[pos] << 8) | data[pos + 1];
                int listEnd = Math.Min(extEnd, pos + 2 + listLen);
                int cur = pos + 2;
                while (cur + 3 <= listEnd)
                {
                    byte nameType = data[cur];
                    int nameLen = (data[cur + 1] << 8) | data[cur + 2];
                    cur += 3;
                    if (cur + nameLen > listEnd) return null;
                    if (nameType == 0x00 && nameLen > 0 && nameLen <= 253)
                    {
                        var host = Encoding.ASCII.GetString(data.Slice(cur, nameLen)).Trim();
                        if (IsValidHostname(host))
                            return host.ToLowerInvariant();
                    }
                    cur += nameLen;
                }
                return null;
            }

            pos += extLen;
        }

        return null;
    }

    public static string? TryExtractHttpHost(ReadOnlySpan<byte> data)
    {
        if (data.Length < 16) return null;

        // Quick check for ASCII HTTP method start
        char c0 = (char)data[0];
        if (c0 is not ('G' or 'P' or 'H' or 'D' or 'O' or 'C' or 'T'))
            return null;

        int scanLen = Math.Min(data.Length, 2048);
        string text = Encoding.ASCII.GetString(data[..scanLen]);
        if (!text.Contains(" HTTP/1.", StringComparison.Ordinal))
            return null;

        foreach (var line in text.Split("\r\n"))
        {
            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                var rawHost = line[5..].Trim();
                if (string.IsNullOrEmpty(rawHost)) return null;
                // Strip optional :port (careful with IPv6 brackets)
                if (rawHost.StartsWith('['))
                {
                    int close = rawHost.IndexOf(']');
                    return close > 1 ? rawHost[1..close] : null;
                }
                int colon = rawHost.IndexOf(':');
                var host = colon > 0 ? rawHost[..colon] : rawHost;
                return IsValidHostname(host) ? host.ToLowerInvariant() : null;
            }
        }

        return null;
    }

    private static bool IsValidHostname(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return false;
        foreach (char c in host)
        {
            if (!(char.IsLetterOrDigit(c) || c == '.' || c == '-'))
                return false;
        }
        return true;
    }
}
