namespace PidRoute.Core.Routing;

// The packet matcher and rule review use the same canonical, disjoint intervals.
// Sorting and subtraction occur only when a rule is compiled.
internal sealed partial class DestinationFilter
{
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

    internal bool NoPorts => _ports.Length == 0;
    internal bool NoAddresses => _ipv4.Length == 0 && _ipv6.Length == 0;
    internal bool Covers(DestinationFilter later) => Interval.Covers(_ports, later._ports)
        && Interval.Covers(_ipv4, later._ipv4) && Interval.Covers(_ipv6, later._ipv6);
}
