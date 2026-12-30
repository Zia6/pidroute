namespace PidRoute.Core.Profiles;

public sealed record NetworkBinding(Guid NetworkId, string ProfileId, string? Label = null);

/// <summary>Local preferences only. No Windows network identifiers enter a portable rules file.</summary>
public sealed class NetworkProfileOptions
{
    public bool Enabled { get; set; }
    public List<NetworkBinding> Bindings { get; set; } = [];

    internal NetworkProfileOptions Copy() => new() { Enabled = Enabled, Bindings = [.. Bindings] };

    internal void Reconcile(IReadOnlyList<RoutingProfile> profiles)
    {
        // Do not arbitrarily choose a winner for duplicate IDs in a hand-edited file.
        var known = profiles.Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        Bindings = (Bindings ?? []).Where(b => b is not null && b.NetworkId != Guid.Empty)
            .GroupBy(b => b.NetworkId).Where(g => g.Count() == 1).Select(g => g.Single())
            .Where(b => known.Contains(b.ProfileId) && IsLabel(b.Label))
            .Select(b => b with { Label = string.IsNullOrWhiteSpace(b.Label) ? null : b.Label.Trim() }).ToList();
        if (Bindings.Count == 0) Enabled = false;
    }

    private static bool IsLabel(string? value) => value is null ||
        (value.Length <= 64 && !value.Any(char.IsControl));

    internal bool CanSave(AppSettings settings, IEnumerable<Guid> offered)
    {
        var allowed = offered.Concat(settings.NetworkProfiles.Bindings.Select(b => b.NetworkId)).ToHashSet();
        return Bindings is not null && (!Enabled || Bindings.Count > 0) &&
            Bindings.All(b => b is not null && b.NetworkId != Guid.Empty && allowed.Contains(b.NetworkId) &&
                settings.Profiles.Any(p => p.Id == b.ProfileId) && IsLabel(b.Label)) &&
            Bindings.Select(b => b.NetworkId).Distinct().Count() == Bindings.Count;
    }

    internal NetworkChoice Resolve(IEnumerable<Guid> connected)
    {
        if (!Enabled) return NetworkChoice.None;
        var active = connected.ToHashSet();
        var matches = Bindings.Where(b => active.Contains(b.NetworkId)).OrderBy(b => b.NetworkId).ToList();
        if (matches.Count == 0) return NetworkChoice.None;
        var profile = matches[0].ProfileId;
        if (matches.Any(b => b.ProfileId != profile)) return NetworkChoice.Conflict;
        // Ignore unrelated adapters. A second mapped network can still mark a
        // real transition even when it selects the same target as the first.
        return new(profile, string.Join(",", matches.Select(b => b.NetworkId)));
    }
}

internal sealed record NetworkChoice(string? ProfileId, string Key)
{
    internal static readonly NetworkChoice None = new(null, "");
    internal static readonly NetworkChoice Conflict = new(null, "conflict");
}

/// <summary>One decision per stable network change. A manual profile remains
/// in effect until a different mapping has actually been observed.</summary>
internal sealed class NetworkTransitions
{
    private NetworkChoice? _last;
    private NetworkChoice? _candidate;
    private bool _manual;

    public void ManualSelection() => _manual = _last is null || _candidate is not null;

    public void Reset()
    {
        _candidate = _last = null;
        _manual = false;
    }

    public void ReadFailed() => _candidate = null;

    public string? Observe(NetworkChoice choice, string currentProfile, bool immediate = false)
    {
        if (choice == _last)
        {
            _candidate = null;
            _manual = false;
            return null;
        }
        if (!immediate && _candidate != choice)
        {
            _candidate = choice;
            return null;
        }

        bool keepManual = _manual;
        _manual = false;
        _candidate = null;
        _last = choice;
        return keepManual || choice.ProfileId == currentProfile ? null : choice.ProfileId;
    }
}
