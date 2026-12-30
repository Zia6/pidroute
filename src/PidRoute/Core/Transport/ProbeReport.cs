using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json.Serialization;

namespace PidRoute.Core.Transport;

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum ProbeStage { Connect, ProxyTls, Tunnel, TargetTls, Response, Udp }

[JsonConverter(typeof(JsonStringEnumConverter))]
internal enum ProbeIssue
{
    Timeout, NameResolution, Refused, Unreachable, Closed, Tls, Credentials, AuthMethod,
    Denied, TunnelRejected, UdpUnsupported, UdpAddress, Protocol, TargetStatus, Failed
}

/// <summary>
/// A bounded, structured result. Never store or return a peer-provided reason
/// phrase, stack trace, host, username or credentials as diagnostic text.
/// </summary>
internal sealed record ProbeReport(ProbeStage Stage, ProbeIssue? Issue = null, int? HttpCode = null,
    byte? SocksReply = null, int? RttMs = null)
{
    public bool Ok => Issue is null;

    internal static ProbeReport FailedAt(ProbeStage stage, Exception error)
    {
        if (error is ProxyNegotiationException e)
            return new(stage, e.Issue, e.HttpCode, e.SocksReply);
        var issue = error switch
        {
            OperationCanceledException or TimeoutException => ProbeIssue.Timeout,
            SocketException socket => FromSocket(socket.SocketErrorCode),
            IOException { InnerException: SocketException socket } => FromSocket(socket.SocketErrorCode),
            AuthenticationException => ProbeIssue.Tls,
            EndOfStreamException => ProbeIssue.Closed,
            IOException when stage is ProbeStage.Tunnel or ProbeStage.Udp => ProbeIssue.Protocol,
            _ => ProbeIssue.Failed
        };
        return new(stage, issue);
    }

    private static ProbeIssue FromSocket(SocketError code) => code switch
    {
        SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData or SocketError.NoRecovery => ProbeIssue.NameResolution,
        SocketError.ConnectionRefused => ProbeIssue.Refused,
        SocketError.TimedOut => ProbeIssue.Timeout,
        SocketError.NetworkDown or SocketError.NetworkUnreachable or SocketError.HostDown or
            SocketError.HostUnreachable => ProbeIssue.Unreachable,
        SocketError.ConnectionAborted or SocketError.ConnectionReset or SocketError.Shutdown => ProbeIssue.Closed,
        _ => ProbeIssue.Failed
    };

    // Preserve the existing public tuple for callers that only need HTTP timing.
    internal (bool Ok, int LatencyMs, string Message) ToLatency() =>
        Ok && RttMs is { } ms ? (true, ms, $"{ms} ms (HTTP RTT)") : (false, -1, $"{Stage}: {Issue}");
}

// An explicit rejection remains an IOException, never a transport outage that
// would allow routing to a backup. Keep only validated numeric reply codes.
internal sealed class ProxyNegotiationException(ProbeIssue issue, int? httpCode = null, byte? socksReply = null, bool udp = false)
    : IOException(httpCode is not null ? $"HTTP CONNECT rejected ({httpCode})" :
        socksReply is not null ? $"SOCKS5 {(udp ? "UDP ASSOCIATE" : "CONNECT")} reply 0x{socksReply:X2}" : $"Proxy negotiation failed ({issue})")
{
    internal ProbeIssue Issue { get; } = issue;
    internal int? HttpCode { get; } = httpCode;
    internal byte? SocksReply { get; } = socksReply;

    internal static ProxyNegotiationException Http(int status) => status switch
    {
        407 => new(ProbeIssue.Credentials, status),
        403 => new(ProbeIssue.Denied, status),
        >= 100 and <= 599 => new(ProbeIssue.TunnelRejected, status),
        _ => new(ProbeIssue.Protocol)
    };

    internal static ProxyNegotiationException Socks(byte reply, bool udp) => new(reply switch
    {
        2 => ProbeIssue.Denied,
        7 when udp => ProbeIssue.UdpUnsupported,
        _ => ProbeIssue.TunnelRejected
    }, socksReply: reply, udp: udp);
}
