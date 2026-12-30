using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace PidRoute.Core.Routing;

// Build canonical, disjoint intervals for the profile review only. Packet handling
// keeps its short-circuit checks and never pays for sorting or set differences.
internal sealed partial class DestinationFilter
{
    private readonly record struct Interval(UInt128 Low, UInt128 High)
    {
        internal static Interval For(IPNetwork network)
        {
            var ip = network.BaseAddress;
            bool v4 = ip.AddressFamily == AddressFamily.InterNetwork;
            Span<byte> bytes = stackalloc byte[16];
            ip.TryWriteBytes(bytes, out _);
            UInt128 first = v4 ? BinaryPrimitives.ReadUInt32BigEndian(bytes) :
                BinaryPrimitives.ReadUInt128BigEndian(bytes);
            int hostBits = (v4 ? 32 : 128) - network.PrefixLength;
            UInt128 mask = hostBits == 128 ? UInt128.MaxValue : (UInt128.One << hostBits) - 1;
            return new(first, first | mask);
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

        internal static bool Covers(Interval[] earlier, Interval[] later)
        {
            int i = 0;
            foreach (var range in later)
            {
                while (i < earlier.Length && earlier[i].High < range.Low) i++;
                if (i == earlier.Length || earlier[i].Low > range.Low || earlier[i].High < range.High)
                    return false;
            }
            return true;
        }
    }

    internal sealed class Coverage
    {
        private readonly Interval[] _ports, _ipv4, _ipv6;

        public Coverage(DestinationFilter filter)
        {
            _ports = Interval.Allowed(filter._ports.Count == 0 ? [new(1, ushort.MaxValue)] :
                filter._ports.Select(p => new Interval(p.First, p.Last)),
                filter._excludedPorts.Select(p => new Interval(p.First, p.Last)));
            _ipv4 = Addresses(AddressFamily.InterNetwork, uint.MaxValue);
            _ipv6 = Addresses(AddressFamily.InterNetworkV6, UInt128.MaxValue);

            Interval[] Addresses(AddressFamily family, UInt128 maximum) =>
                Interval.Allowed(filter._networks.Count == 0 ? [new(0, maximum)] :
                    filter._networks.Where(n => n.BaseAddress.AddressFamily == family).Select(Interval.For),
                    filter._excludedNetworks.Where(n => n.BaseAddress.AddressFamily == family).Select(Interval.For));
        }

        internal bool NoPorts => _ports.Length == 0;
        internal bool NoAddresses => _ipv4.Length == 0 && _ipv6.Length == 0;
        internal bool Covers(Coverage later) => Interval.Covers(_ports, later._ports)
            && Interval.Covers(_ipv4, later._ipv4) && Interval.Covers(_ipv6, later._ipv6);
    }
}
