using System.Text;

namespace PidRoute.Core.Transport;

/// <summary>
/// RFC 9110 HTTP CONNECT upstream tunnel negotiator.
/// Preserves any coalesced tunnel bytes read past the <c>\r\n\r\n</c> header terminator.
/// </summary>
public sealed class HttpConnectConnector : IProxyConnector
{
    private const int MaxResponseHeaderBytes = 16384;

    public ProxyProtocol Protocol => ProxyProtocol.Http;

    public async Task<ProxyHandshakeResult> HandshakeAsync(
        Stream proxyStream,
        ProxyConnectRequest request,
        CancellationToken ct)
    {
        string formattedHost = request.TargetHost.Contains(':') && !request.TargetHost.StartsWith('[')
            ? $"[{request.TargetHost}]"
            : request.TargetHost;

        var sb = new StringBuilder(256);
        sb.Append($"CONNECT {formattedHost}:{request.TargetPort} HTTP/1.1\r\n");
        sb.Append($"Host: {formattedHost}:{request.TargetPort}\r\n");
        sb.Append("Proxy-Connection: Keep-Alive\r\n");

        if (!string.IsNullOrEmpty(request.Proxy.Username))
        {
            string rawCreds = $"{request.Proxy.Username}:{request.Proxy.Password ?? ""}";
            string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCreds));
            sb.Append($"Proxy-Authorization: Basic {encoded}\r\n");
        }
        sb.Append("\r\n");

        byte[] reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await proxyStream.WriteAsync(reqBytes, ct).ConfigureAwait(false);
        await proxyStream.FlushAsync(ct).ConfigureAwait(false);

        byte[] respBuf = new byte[MaxResponseHeaderBytes];
        int totalRead = 0;
        int headerEnd = -1;

        while (totalRead < respBuf.Length)
        {
            int n = await proxyStream.ReadAsync(respBuf.AsMemory(totalRead, respBuf.Length - totalRead), ct)
                .ConfigureAwait(false);
            if (n <= 0)
                throw new EndOfStreamException("HTTP proxy closed connection before completing CONNECT header.");

            totalRead += n;
            headerEnd = FindHeaderEnd(respBuf.AsSpan(0, totalRead));
            if (headerEnd >= 0)
                break;
        }

        if (headerEnd < 0)
            throw new IOException("HTTP proxy CONNECT response header exceeded 16 KB limit.");

        int firstLineEnd = FindLineEnd(respBuf.AsSpan(0, headerEnd));
        string statusLine = Encoding.ASCII.GetString(respBuf, 0, firstLineEnd > 0 ? firstLineEnd : headerEnd).Trim();
        int statusCode = ParseHttpStatusCode(statusLine);
        if (statusCode != 200)
            throw ProxyNegotiationException.Http(statusCode);

        int leftoverLen = totalRead - headerEnd;
        if (leftoverLen <= 0)
            return ProxyHandshakeResult.Empty;

        byte[] leftover = new byte[leftoverLen];
        Buffer.BlockCopy(respBuf, headerEnd, leftover, 0, leftoverLen);
        return new ProxyHandshakeResult(leftover);
    }

    internal static int ParseHttpStatusCode(string statusLine)
    {
        // Require an exact three-digit status. A prefix such as "200" in
        // "2000" or "200OK" does not establish a tunnel.
        if (!statusLine.StartsWith("HTTP/1.0 ", StringComparison.OrdinalIgnoreCase) &&
            !statusLine.StartsWith("HTTP/1.1 ", StringComparison.OrdinalIgnoreCase)) return -1;
        ReadOnlySpan<char> rest = statusLine.AsSpan(9).TrimStart(' ');
        if (rest.Length < 3 || (rest.Length > 3 && rest[3] != ' ')) return -1;
        if (rest[0] is < '1' or > '5' || !char.IsAsciiDigit(rest[1]) || !char.IsAsciiDigit(rest[2])) return -1;
        return (rest[0] - '0') * 100 + (rest[1] - '0') * 10 + rest[2] - '0';
    }

    internal static int FindHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
                return i + 4;
        }
        return -1;
    }

    internal static int FindLineEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 2; i++)
        {
            if (span[i] == '\r' && span[i + 1] == '\n')
                return i;
        }
        return -1;
    }
}
