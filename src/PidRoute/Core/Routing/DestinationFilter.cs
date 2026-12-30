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
internal sealed partial class DestinationFilter
{
    private const int MaxItems = 64;
    private const int MaxLength = 1024;
    private readonly List<IPNetwork> _networks = [];
    private readonly List<IPNetwork> _excludedNetworks = [];
    private readonly List<PortRange> _ports = [];
    private readonly List<PortRange> _excludedPorts = [];

    public static readonly DestinationFilter Any = new(null, null);

    private readonly record struct PortRange(ushort First, ushort Last);

    private DestinationFilter(string? networks, string? ports)
    {
        foreach (var item in Split(networks, "targetNetworks"))
        {
            var token = Unwrap(item, out var exclude);
            if (!TryParseNetwork(token, out var network))
                throw new DestinationFormatException("targetNetworks", item);
            (exclude ? _excludedNetworks : _networks).Add(network);
        }

        foreach (var item in Split(ports, "targetPorts"))
        {
            var token = Unwrap(item, out var exclude);
            int dash = token.IndexOf('-');
            var first = dash < 0 ? token : token[..dash];
            var last = dash < 0 ? token : token[(dash + 1)..];
            if (!ushort.TryParse(first, NumberStyles.None, CultureInfo.InvariantCulture, out var low) ||
                !ushort.TryParse(last, NumberStyles.None, CultureInfo.InvariantCulture, out var high) ||
                low == 0 || low > high)
                throw new DestinationFormatException("targetPorts", item);
            (exclude ? _excludedPorts : _ports).Add(new(low, high));
        }
    }

    public static DestinationFilter Compile(string? networks, string? ports)
        => string.IsNullOrWhiteSpace(networks) && string.IsNullOrWhiteSpace(ports)
            ? Any : new(networks, ports);

    public bool Matches(ConnectionTarget target) => Test(target) == RuleCheck.Match;

    public RuleCheck Test(ConnectionTarget target)
    {
        if (this == Any) return RuleCheck.Match;
        if ((_ports.Count != 0 && !Contains(_ports, target.Port)) || Contains(_excludedPorts, target.Port))
            return RuleCheck.Port;
        var address = target.Address.IsIPv4MappedToIPv6 ? target.Address.MapToIPv4() : target.Address;
        if ((_networks.Count != 0 && !Contains(_networks, address)) || Contains(_excludedNetworks, address))
            return RuleCheck.Address;
        return RuleCheck.Match;
    }

    private static bool Contains(List<IPNetwork> networks, IPAddress address)
    {
        foreach (var network in networks)
            if (network.Contains(address)) return true;
        return false;
    }

    private static bool Contains(List<PortRange> ranges, ushort port)
    {
        foreach (var range in ranges)
            if (port >= range.First && port <= range.Last) return true;
        return false;
    }

    private static string[] Split(string? text, string field)
    {
        if (string.IsNullOrWhiteSpace(text)) return [];
        if (text.Length > MaxLength) throw new DestinationFormatException(field, "…");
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

    private static bool TryParseNetwork(string token, out IPNetwork network)
    {
        network = default;
        int slash = token.IndexOf('/');
        if (!TryParseAddress(slash == -1 ? token : token[..slash], out var ip)) return false;
        int width = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int prefix = width;
        if (slash >= 0 && (!int.TryParse(token.AsSpan(slash + 1), NumberStyles.None,
                CultureInfo.InvariantCulture, out prefix) || prefix > width))
            return false;

        // Refuse host bits after the prefix so an accidental "/8" never widens one host silently.
        var bytes = ip.GetAddressBytes();
        for (int bit = prefix; bit < width; bit++)
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0) return false;
        network = new IPNetwork(ip, prefix);
        return true;
    }
}

internal sealed class DestinationFormatException(string field, string value) : RuleFieldFormatException(field, value);

internal class RuleFieldFormatException(string fieldName, string value)
    : FormatException($"Invalid {fieldName}: {value[..Math.Min(value.Length, 60)]}")
{
    public string Field { get; } = fieldName;
    public string InvalidValue => value[..Math.Min(value.Length, 60)];
}
