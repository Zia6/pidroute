using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace PidRoute.Core.Routing;

/// <summary>The destination on the original packet, before redirection or host name inference.</summary>
public readonly record struct ConnectionTarget(IPAddress Address, ushort Port, bool IsUdp = false,
    string? Host = null, bool AwaitHost = false);

/// <summary>
/// Compile once per rule revision. Within a field, alternatives are ORed, exclusions win,
/// and an exclusion alone means "all except". Address and port restrictions must both match.
/// </summary>
internal sealed class DestinationFilter
{
    private const int MaxItems = 64;
    private const int MaxLength = 1024;
    // Normalize once while validating the settings, never inside a packet callback.
    // Unconstrained fields reuse immutable full intervals, including port-only rules.
    private static readonly Interval[] AllPorts = [new(1, ushort.MaxValue)];
    private static readonly Interval[] AllV4 = [new(0, uint.MaxValue)];
    private static readonly Interval[] AllV6 = [new(0, UInt128.MaxValue)];
    private readonly Interval[] _ports, _ipv4, _ipv6;

    public static readonly DestinationFilter Any = new(null, null);

    private DestinationFilter(string? networks, string? ports)
    {
        _ipv4 = AllV4;
        _ipv6 = AllV6;
        _ports = AllPorts;
        if (!string.IsNullOrWhiteSpace(networks))
        {
            List<AddressRange> included = [], excluded = [];
            foreach (var item in Split(networks, "targetNetworks"))
            {
                var token = Unwrap(item, out bool exclude);
                if (!TryParseRange(token, out var range))
                    throw new DestinationFormatException("targetNetworks", item);
                (exclude ? excluded : included).Add(range);
            }

            _ipv4 = Allowed(AddressFamily.InterNetwork, AllV4);
            _ipv6 = Allowed(AddressFamily.InterNetworkV6, AllV6);

            // A positive entry restricts both families. An exclusion on its own
            // leaves the opposite family unrestricted.
            Interval[] Allowed(AddressFamily family, Interval[] all) =>
                Interval.Allowed(included.Count == 0 ? all :
                    included.Where(n => n.Family == family).Select(n => n.Values),
                    excluded.Where(n => n.Family == family).Select(n => n.Values));
        }

        if (!string.IsNullOrWhiteSpace(ports))
        {
            List<Interval> included = [], excluded = [];
            foreach (var item in Split(ports, "targetPorts"))
            {
                var token = Unwrap(item, out bool exclude);
                int dash = token.IndexOf('-');
                var first = dash < 0 ? token : token[..dash];
                var last = dash < 0 ? token : token[(dash + 1)..];
                if (!ushort.TryParse(first, NumberStyles.None, CultureInfo.InvariantCulture, out var low) ||
                    !ushort.TryParse(last, NumberStyles.None, CultureInfo.InvariantCulture, out var high) ||
                    low == 0 || low > high)
                    throw new DestinationFormatException("targetPorts", item);
                (exclude ? excluded : included).Add(new(low, high));
            }
            _ports = Interval.Allowed(included.Count == 0 ? AllPorts : included, excluded);
        }
    }

    public static DestinationFilter Compile(string? networks, string? ports)
        => string.IsNullOrWhiteSpace(networks) && string.IsNullOrWhiteSpace(ports)
            ? Any : new(networks, ports);

    public bool Matches(ConnectionTarget target) => Test(target) == RuleCheck.Match;

    public RuleCheck Test(ConnectionTarget target)
    {
        if (this == Any) return RuleCheck.Match;
        if (_ports != AllPorts && !Interval.Contains(_ports, target.Port)) return RuleCheck.Port;
        if (_ipv4 == AllV4 && _ipv6 == AllV6) return RuleCheck.Match;
        var address = target.Address.IsIPv4MappedToIPv6 ? target.Address.MapToIPv4() : target.Address;
        var set = address.AddressFamily == AddressFamily.InterNetwork ? _ipv4 : _ipv6;
        return Interval.Contains(set, Number(address)) ? RuleCheck.Match : RuleCheck.Address;
    }

    private static string[] Split(string? text, string field)
    {
        if (string.IsNullOrWhiteSpace(text)) return [];
        if (text.Length > MaxLength || text.Contains('\0')) throw new DestinationFormatException(field, "…");
        var items = text.Split([',', ';', '，', '；', ' ', '\t', '\n', '\r'],
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (items.Length is 0 or > MaxItems) throw new DestinationFormatException(field, "…");
        return items;
    }

    private static string Unwrap(string item, out bool exclude)
    {
        exclude = item.StartsWith('!');
        return exclude ? item[1..] : item;
    }

    // IPAddress.TryParse alone accepts "10", shortened octets and hex / octal addresses.
    internal static bool TryParseAddress(string text, out IPAddress address)
    {
        if (IPAddress.TryParse(text, out address!) && !text.Contains('%') && !text.Contains('\0'))
            return address.AddressFamily == AddressFamily.InterNetwork
                ? text == address.ToString()
                : !address.IsIPv4MappedToIPv6 && !text.Contains('[') && !text.Contains(']');
        return false;
    }

    private readonly record struct AddressRange(AddressFamily Family, Interval Values);

    private static UInt128 Number(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out int length);
        return length == 4 ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    private static bool TryParseRange(string token, out AddressRange range)
    {
        range = default;
        int separator = token.AsSpan().IndexOfAny('-', '/');
        if (!TryParseAddress(separator < 0 ? token : token[..separator], out var ip)) return false;
        var family = ip.AddressFamily;
        UInt128 low = Number(ip);
        UInt128 high = low;

        if (separator >= 0 && token[separator] == '-')
        {
            if (!TryParseAddress(token[(separator + 1)..], out var end) || end.AddressFamily != family) return false;
            high = Number(end);
            if (low > high) return false;
        }
        else if (separator >= 0)
        {
            int width = family == AddressFamily.InterNetwork ? 32 : 128;
            if (!int.TryParse(token.AsSpan(separator + 1), NumberStyles.None,
                    CultureInfo.InvariantCulture, out int prefix) || prefix > width) return false;
            int hostBits = width - prefix;
            UInt128 mask = hostBits == 128 ? UInt128.MaxValue : (UInt128.One << hostBits) - 1;
            // Reject host bits instead of silently broadening a mistyped network.
            if ((low & mask) != 0) return false;
            high = low | mask;
        }
        range = new(family, new(low, high));
        return true;
    }

    private readonly record struct Interval(UInt128 Low, UInt128 High)
    {
        internal static bool Contains(Interval[] ranges, UInt128 value)
        {
            int low = 0, high = ranges.Length - 1;
            while (low <= high)
            {
                int mid = (low + high) / 2;
                if (value < ranges[mid].Low) high = mid - 1;
                else if (value > ranges[mid].High) low = mid + 1;
                else return true;
            }
            return false;
        }

        internal static Interval[] Allowed(IEnumerable<Interval> included, IEnumerable<Interval> excluded)
        {
            var result = new List<Interval>();
            var skips = Merge(excluded);
            foreach (var range in Merge(included))
            {
                var start = range.Low;
                bool exhausted = false;
                foreach (var skip in skips)
                {
                    if (skip.High < start) continue;
                    if (skip.Low > range.High) break;
                    if (skip.Low > start) result.Add(new(start, skip.Low - 1));
                    if (skip.High >= range.High) { exhausted = true; break; }
                    start = skip.High + 1;
                }
                if (!exhausted) result.Add(new(start, range.High));
            }
            return [.. result];
        }

        private static List<Interval> Merge(IEnumerable<Interval> intervals)
        {
            var result = new List<Interval>();
            foreach (var item in intervals.OrderBy(r => r.Low))
            {
                if (result.Count == 0 || (item.Low > result[^1].High && item.Low - result[^1].High > 1))
                    result.Add(item);
                else if (result[^1].High < item.High)
                    result[^1] = new(result[^1].Low, item.High);
            }
            return result;
        }
    }
}

internal sealed class DestinationFormatException(string field, string value) : RuleFieldFormatException(field, value);

internal class RuleFieldFormatException(string fieldName, string value)
    : FormatException($"Invalid {fieldName}: {value[..Math.Min(value.Length, 60)]}")
{
    public string Field { get; } = fieldName;
    public string InvalidValue => value[..Math.Min(value.Length, 60)];
}
