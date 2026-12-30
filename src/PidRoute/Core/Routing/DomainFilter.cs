using System.Globalization;
using System.Net;

namespace PidRoute.Core.Routing;

/// <summary>Matchers for the host visible on this TCP connection, never an IP-to-DNS guess.</summary>
internal sealed class DomainFilter
{
    private readonly record struct Pattern(string Name, bool Subdomains)
    {
        internal bool Matches(string host) => Subdomains
            ? host.Length > Name.Length + 1 && host[host.Length - Name.Length - 1] == '.' &&
              host.EndsWith(Name, StringComparison.Ordinal)
            : host.Equals(Name, StringComparison.Ordinal);
    }

    private static readonly IdnMapping Idn = new() { UseStd3AsciiRules = true };
    internal static readonly DomainFilter Any = new();
    private readonly List<Pattern> _include = [];
    private readonly List<Pattern> _exclude = [];

    private DomainFilter() { }

    internal static DomainFilter Compile(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return Any;
        if (text.Length > 1024) throw new RuleFieldFormatException("targetDomains", text);
        var items = text.Split([',', ';', '，', '；', '\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (items.Length is 0 or > 64) throw new RuleFieldFormatException("targetDomains", text);
        var result = new DomainFilter();
        foreach (var item in items)
        {
            bool excluded = item.StartsWith('!');
            string name = excluded ? item[1..].TrimStart() : item;
            bool subdomains = name.StartsWith("*.", StringComparison.Ordinal);
            if (subdomains) name = name[2..];
            if (!TryNormalize(name, out var canonical))
                throw new RuleFieldFormatException("targetDomains", item);
            var list = excluded ? result._exclude : result._include;
            list.Add(new(canonical, subdomains));
        }
        return result;
    }

    internal RuleCheck Test(string? canonical)
    {
        if (this == Any) return RuleCheck.Match;
        if (canonical is null) return RuleCheck.NoHost;
        foreach (var pattern in _exclude)
            if (pattern.Matches(canonical)) return RuleCheck.Domain;
        foreach (var pattern in _include)
            if (pattern.Matches(canonical)) return RuleCheck.Match;
        return _include.Count == 0 ? RuleCheck.Match : RuleCheck.Domain;
    }

    // Domain patterns are either a single name or all descendants of a name.
    // Intersecting two patterns yields the narrower one or no names at all.
    internal bool IsEmpty => _include.Count != 0 && _include.All(IsExcluded);

    private bool IsExcluded(Pattern part)
    {
        foreach (var excluded in _exclude)
            if (Contains(excluded, part)) return true;
        return false;
    }

    private static bool Contains(Pattern outer, Pattern inner)
        => inner.Subdomains
            ? outer.Subdomains && (outer == inner || outer.Matches(inner.Name))
            : outer.Matches(inner.Name);

    internal bool Covers(DomainFilter other)
    {
        if (this == Any || this == other) return true;
        if (other == Any) return false; // No Host is possible only without a domain condition.
        if (other._include.Count == 0)
        {
            if (_include.Count != 0) return false;
            foreach (var excluded in _exclude)
                if (!other.IsExcluded(excluded)) return false;
            return true;
        }
        foreach (var part in other._include)
        {
            if (other.IsExcluded(part)) continue;
            if (_include.Count != 0 && !_include.Any(outer => Contains(outer, part))) return false;
            foreach (var excluded in _exclude)
            {
                if (Contains(excluded, part)) return false;
                if (Contains(part, excluded) && !other.IsExcluded(excluded)) return false;
            }
        }
        return true;
    }

    internal static bool TryNormalize(string? value, out string canonical)
    {
        canonical = "";
        if (string.IsNullOrWhiteSpace(value) || value.Length > 1024) return false;
        if (value.EndsWith('.')) value = value[..^1];
        if (value.Length == 0 || value.Any(char.IsControl)) return false;
        string ascii;
        try { ascii = Idn.GetAscii(value).ToLowerInvariant(); }
        catch (ArgumentException) { return false; }
        if (ascii.Length is 0 or > 253 || IPAddress.TryParse(ascii, out _)) return false;
        foreach (var label in ascii.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-') return false;
            foreach (char c in label)
                if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
        }
        canonical = ascii;
        return true;
    }
}
