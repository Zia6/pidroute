using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace PidRoute.Core.Transport;

public sealed record DnsCacheLookup(
    string Domain,
    bool IsSharedMultiDomainIp);

/// <summary>
/// Bounded, TTL-aware passive DNS response cache.
/// Detects multi-domain shared CDN IPs so display telemetry stays informative without hijacking ambiguous targets.
/// </summary>
public sealed class DnsSnooper
{
    private const int MinTtlSeconds = 30;
    private const int MaxTtlSeconds = 3600;

    private sealed record DnsEntry(
        string Domain,
        long ExpiresAtTick,
        long UpdatedAtTick,
        bool IsSharedIp);

    private readonly int _maxEntries;
    private readonly Func<long> _clockMs;
    private readonly ConcurrentDictionary<string, DnsEntry> _ipToEntry = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _ipToEntry.Count;

    public DnsSnooper(int maxEntries = 4096, Func<long>? clockMs = null)
    {
        _maxEntries = Math.Max(16, maxEntries);
        _clockMs = clockMs ?? (() => Environment.TickCount64);
    }

    public DnsCacheLookup? Lookup(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        string key = ip.ToString();
        if (!_ipToEntry.TryGetValue(key, out var entry))
            return null;

        if (_clockMs() > entry.ExpiresAtTick)
        {
            _ipToEntry.TryRemove(key, out _);
            return null;
        }

        return new DnsCacheLookup(entry.Domain, entry.IsSharedIp);
    }

    public string? LookupDisplayDomain(IPAddress ip)
    {
        var hit = Lookup(ip);
        return hit?.Domain;
    }

    public void RecordMapping(IPAddress ip, string domain, uint ttlSeconds)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return;

        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        string canonical = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(canonical))
            return;

        long now = _clockMs();
        long clampedTtlMs = Math.Clamp((long)ttlSeconds, MinTtlSeconds, MaxTtlSeconds) * 1000L;
        long expires = now + clampedTtlMs;
        string key = ip.ToString();

        _ipToEntry.AddOrUpdate(
            key,
            _ => new DnsEntry(canonical, expires, now, IsSharedIp: false),
            (_, existing) =>
            {
                bool stillValid = now <= existing.ExpiresAtTick;
                bool shared = stillValid &&
                              (existing.IsSharedIp || !string.Equals(existing.Domain, canonical, StringComparison.OrdinalIgnoreCase));
                return new DnsEntry(canonical, expires, now, shared);
            });

        if (_ipToEntry.Count > _maxEntries)
            EvictExpiredOrOldest(now);
    }

    public unsafe void SnoopDnsResponse(byte* payload, int len)
    {
        if (len < 12) return;

        ushort flags = (ushort)((payload[2] << 8) | payload[3]);
        if ((flags & 0x8000) == 0) return;

        ushort qdCount = (ushort)((payload[4] << 8) | payload[5]);
        ushort anCount = (ushort)((payload[6] << 8) | payload[7]);
        if (qdCount == 0 || anCount == 0 || anCount > 64) return;

        int offset = 12;
        string? queryDomain = ReadDnsName(payload, len, ref offset);
        if (string.IsNullOrEmpty(queryDomain)) return;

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
            uint ttl = ((uint)payload[offset + 4] << 24)
                     | ((uint)payload[offset + 5] << 16)
                     | ((uint)payload[offset + 6] << 8)
                     | payload[offset + 7];
            ushort rdLength = (ushort)((payload[offset + 8] << 8) | payload[offset + 9]);
            offset += 10;

            if (offset + rdLength > len) return;

            if (rtype == 1 && rdLength == 4)
            {
                var ip = new IPAddress(new ReadOnlySpan<byte>(payload + offset, 4));
                RecordMapping(ip, canonicalDomain, ttl);
            }
            else if (rtype == 28 && rdLength == 16)
            {
                var ip6 = new IPAddress(new ReadOnlySpan<byte>(payload + offset, 16));
                RecordMapping(ip6, canonicalDomain, ttl);
            }

            offset += rdLength;
        }
    }

    private void EvictExpiredOrOldest(long now)
    {
        foreach (var kv in _ipToEntry)
        {
            if (now > kv.Value.ExpiresAtTick)
                _ipToEntry.TryRemove(kv.Key, out _);
        }

        int excess = _ipToEntry.Count - _maxEntries;
        if (excess <= 0) return;

        foreach (var kv in _ipToEntry.OrderBy(e => e.Value.UpdatedAtTick).Take(excess + (_maxEntries / 16)))
        {
            _ipToEntry.TryRemove(kv.Key, out _);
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
