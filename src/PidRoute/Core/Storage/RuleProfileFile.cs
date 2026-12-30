using System.Text.Json;
using System.Text.Json.Serialization;

namespace PidRoute.Core.Storage;

/// <summary>
/// Explicit interchange format. Do not serialize AppSettings, AppRule or ProxyServerConfig into a shareable file.
/// A proxy binding is an index into a list of labels, never an address, password or local identifier.
/// </summary>
internal sealed record RuleProfileFile(string Format, int Version, string Name,
    string[] ProxyLabels, PortableRule[] Rules)
{
    internal const int MaxBytes = 1024 * 1024;
    private const string FormatName = "PidRoute.RuleProfile";
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        MaxDepth = 8
    };

    internal static RuleProfileFile FromActiveProfile(AppSettings settings)
    {
        var profile = settings.GetActiveProfile();
        var labels = new List<string>();
        var slots = new Dictionary<string, int>(StringComparer.Ordinal);
        int? SlotFor(AppRule rule)
        {
            if (rule.Action != RuleAction.Proxy || string.IsNullOrWhiteSpace(rule.ProxyId) ||
                rule.ProxyId.Equals("default", StringComparison.OrdinalIgnoreCase)) return null;
            if (slots.TryGetValue(rule.ProxyId, out int slot)) return slot;
            var proxy = settings.Proxies.FirstOrDefault(p => p.Id == rule.ProxyId)
                ?? throw new InvalidDataException("An assigned proxy is missing.");
            slots.Add(rule.ProxyId, labels.Count);
            labels.Add(proxy.Name);
            return labels.Count - 1;
        }

        var rules = profile.Rules.Select(rule =>
        {
            var scope = rule.GetEffectiveScope();
            var program = scope switch
            {
                RuleMatchScope.ExactPath => rule.ExecutablePath,
                RuleMatchScope.Directory => rule.DirectoryPrefix,
                _ => rule.ProcessName
            };
            return new PortableRule(rule.DisplayName, scope, program ?? "", rule.Action, SlotFor(rule),
                rule.IncludeSpawned, rule.Enabled, rule.TargetNetworks, rule.TargetPorts, rule.Transport, rule.Launcher, rule.TargetDomains);
        }).ToArray();
        // Older importers must reject a condition they cannot honor.
        int version = rules.Any(r => r.Networks?.Contains('-') == true) ? 5 :
            rules.Any(r => r.Domains is not null) ? 4 :
            rules.Any(r => r.Launcher is not null) ? 3 :
            rules.Any(r => r.Transport != RuleTransport.Tcp) ? 2 : 1;
        var file = new RuleProfileFile(FormatName, version, profile.Name, [.. labels], rules);
        file.Validate();
        return file;
    }

    internal static RuleProfileFile Read(Stream source)
    {
        // Even a file that grows between the picker and this read stays bounded.
        using var data = new MemoryStream();
        byte[] buffer = new byte[16384];
        int read;
        while ((read = source.Read(buffer)) > 0)
        {
            if (data.Length + read > MaxBytes) throw new InvalidDataException("Profile exceeds 1 MiB.");
            data.Write(buffer, 0, read);
        }

        var bytes = data.GetBuffer().AsSpan(0, (int)data.Length);
        if (bytes.StartsWith(System.Text.Encoding.UTF8.Preamble)) bytes = bytes[3..];
        var file = JsonSerializer.Deserialize<RuleProfileFile>(bytes, Options)
            ?? throw new InvalidDataException("Empty file.");
        file.Validate();
        return file;
    }

    internal byte[] Encode()
    {
        Validate();
        var data = JsonSerializer.SerializeToUtf8Bytes(this, Options);
        if (data.Length > MaxBytes) throw new InvalidDataException("Profile exceeds 1 MiB.");
        return data;
    }

    internal void Write(string destination)
    {
        var bytes = Encode();
        var tmp = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmp, destination, overwrite: true);
        }
        finally { if (File.Exists(tmp)) File.Delete(tmp); }
    }

    private void Validate()
    {
        if (Format != FormatName || Version is < 1 or > 5 || !IsLabel(Name) ||
            Rules is null || Rules.Length > 512 || ProxyLabels is null || ProxyLabels.Length > 64 ||
            ProxyLabels.Any(label => !IsLabel(label)))
            throw new InvalidDataException("Unsupported or invalid profile.");

        foreach (var rule in Rules)
        {
            if (rule is null || !Enum.IsDefined(rule.Transport) ||
                (Version < 5 && rule.Networks?.Contains('-') == true) ||
                (rule.Domains is not null && (Version < 4 || rule.Transport != RuleTransport.Tcp)) ||
                (rule.Launcher is not null && (Version < 3 || !Routing.LauncherCondition.TryNormalize(rule.Launcher, out var launcher)
                 || launcher is null || launcher != rule.Launcher)) ||
                (Version == 1 && rule.Transport != RuleTransport.Tcp) || !Enum.IsDefined(rule.Scope) || !Enum.IsDefined(rule.Action) ||
                !IsLabel(rule.Name) || string.IsNullOrWhiteSpace(rule.Program) ||
                rule.Program.Length > 1024 || rule.Program.Any(char.IsControl) ||
                !IsSafeProgram(rule.Scope, rule.Program) ||
                (rule.ProxySlot is int slot && (slot < 0 || slot >= ProxyLabels.Length || rule.Action != RuleAction.Proxy)))
                throw new InvalidDataException("Invalid application rule.");
            _ = Routing.DomainFilter.Compile(rule.Domains);
            _ = Routing.DestinationFilter.Compile(rule.Networks, rule.Ports);
        }
    }

    internal static bool IsLabel(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 128 && !value.Any(char.IsControl);

    private static bool IsSafeProgram(RuleMatchScope scope, string program)
    {
        if (program.IndexOfAny(['*', '?', '"', '|', '<', '>']) >= 0) return false;
        if (scope == RuleMatchScope.ProcessName)
            return program.IndexOfAny(['\\', '/', ':']) < 0 &&
                program.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length > 0;

        // Imported paths must be drive-qualified. No UNC, device namespaces or alternate streams.
        if (!Path.IsPathFullyQualified(program) || !char.IsAsciiLetter(program[0]) ||
            program[1] != ':' || program.AsSpan(2).Contains(':')) return false;
        return scope != RuleMatchScope.ExactPath || program.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    // The caller saves the result as an inactive, independent profile in a settings transaction.
    internal RoutingProfile Bind(AppSettings settings, string name, string? defaultProxyId, string[] bindings)
    {
        bool Exists(string? id) => settings.Proxies.Any(p => p.Id == id);
        if (!IsLabel(name) || settings.Profiles.Any(p => string.Equals(p.Name.Trim(), name.Trim(),
                StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Invalid or duplicate name.");
        if (bindings.Length != ProxyLabels.Length || bindings.Any(id => !Exists(id)) ||
            (defaultProxyId is not null && !Exists(defaultProxyId)) ||
            (defaultProxyId is null && Rules.Any(r => r.Action == RuleAction.Proxy && r.ProxySlot is null)))
            throw new InvalidDataException("Select a local proxy for each binding.");

        return new RoutingProfile
        {
            Id = "prof-" + Guid.NewGuid().ToString("N"),
            Name = name.Trim(),
            DefaultProxyId = defaultProxyId,
            Rules = Rules.Select(rule => new AppRule
            {
                Id = "rule-" + Guid.NewGuid().ToString("N"),
                DisplayName = rule.Name,
                MatchScope = rule.Scope,
                ProcessName = rule.Scope == RuleMatchScope.ProcessName ? rule.Program : Path.GetFileName(rule.Program),
                ExecutablePath = rule.Scope == RuleMatchScope.ExactPath ? rule.Program : null,
                DirectoryPrefix = rule.Scope == RuleMatchScope.Directory ? rule.Program : null,
                IncludeSpawned = rule.IncludeSpawned,
                Enabled = rule.Enabled,
                Action = rule.Action,
                Transport = rule.Transport,
                Launcher = rule.Launcher,
                ProxyId = rule.ProxySlot is int slot ? bindings[slot] : "default",
                TargetNetworks = rule.Networks,
                TargetDomains = rule.Domains,
                TargetPorts = rule.Ports
            }).ToList()
        };
    }
}

internal sealed record PortableRule(string Name, RuleMatchScope Scope, string Program, RuleAction Action,
    int? ProxySlot, bool IncludeSpawned, bool Enabled, string? Networks, string? Ports,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] RuleTransport Transport = RuleTransport.Tcp,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Launcher = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Domains = null);
