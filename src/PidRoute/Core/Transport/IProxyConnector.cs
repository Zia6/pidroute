using System.Net;

namespace PidRoute.Core.Transport;

public sealed record ProxyConnectRequest(
    string TargetHost,
    IPAddress FallbackIp,
    ushort TargetPort,
    ProxyServerConfig Proxy);

/// <summary>
/// Captures any downstream tunnel payload bytes that arrived coalesced in the same TCP read
/// immediately following the proxy handshake header (critical for server-speaks-first protocols like SSH).
/// </summary>
public sealed record ProxyHandshakeResult(byte[] InitialDownstreamBytes)
{
    public static readonly ProxyHandshakeResult Empty = new([]);
}

public interface IProxyConnector
{
    ProxyProtocol Protocol { get; }
    Task<ProxyHandshakeResult> HandshakeAsync(Stream proxyStream, ProxyConnectRequest request, CancellationToken ct);
}

public sealed class ProxyConnectorRegistry
{
    private readonly Dictionary<ProxyProtocol, IProxyConnector> _connectors = new();

    public static ProxyConnectorRegistry CreateDefault()
    {
        var reg = new ProxyConnectorRegistry();
        reg.Register(new HttpConnectConnector());
        reg.Register(new Socks5Connector());
        return reg;
    }

    public void Register(IProxyConnector connector) => _connectors[connector.Protocol] = connector;

    public IProxyConnector Resolve(ProxyProtocol protocol)
    {
        if (_connectors.TryGetValue(protocol, out var connector))
            return connector;
        throw new NotSupportedException($"No proxy connector registered for protocol '{protocol}'.");
    }
}
