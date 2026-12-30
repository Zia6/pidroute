using System.Text.Json.Serialization;
using PidRoute.Core.Profiles;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RuleAction
{
    Direct,
    Proxy,
    Block
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyProtocol
{
    Http,
    Socks5,
    Https,
    Socks5Tls
}

internal static class ProxyProtocols
{
    internal static bool UsesTls(this ProxyProtocol protocol) =>
        protocol is ProxyProtocol.Https or ProxyProtocol.Socks5Tls;

    internal static bool MayUseBackup(this ProxyProtocol protocol, ProxyProtocol backup) =>
        !protocol.UsesTls() || backup.UsesTls();
}

/// <summary>
/// Defines the exact matching boundary of an <see cref="AppRule"/> so selecting a single
/// executable never unintentionally captures unrelated binaries in the same folder or
/// identically named binaries in other directories.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RuleMatchScope
{
    ExactPath,
    Directory,
    ProcessName
}

public sealed class ProxyServerConfig
{
    public string Id { get; set; } = "px-" + Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "Local Proxy";
    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Http;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 7890;
    public string? Username { get; set; }

    /// <summary>
    /// DPAPI-encrypted secret persisted on disk ("dpapi:..."). Never exposed to WebView2 DOM.
    /// </summary>
    public string? EncryptedPassword { get; set; }

    /// <summary>
    /// Decrypted runtime secret held in memory only; excluded from JSON persistence.
    /// </summary>
    [JsonIgnore]
    public string? Password { get; set; }

    [JsonIgnore]
    public bool HasPassword => !string.IsNullOrEmpty(Password) || !string.IsNullOrEmpty(EncryptedPassword);

    // One explicit alternative for this proxy, used only before a tunnel is established.
    public string? BackupProxyId { get; set; }
    public int? LastLatencyMs { get; set; }

    // Only the existing numeric latency is persisted. A previous run's failure
    // can be shown as a failure, but cannot be labelled a timeout without evidence.
    [JsonIgnore]
    internal ProbeReport? LastProbe { get; set; }

    public ProxyServerConfig DeepClone() => new()
    {
        Id = Id,
        Name = Name,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        EncryptedPassword = EncryptedPassword,
        Password = Password,
        LastProbe = LastProbe,
        BackupProxyId = BackupProxyId,
        LastLatencyMs = LastLatencyMs
    };

    public ProxyServerConfig CloneWithoutSecrets() => new()
    {
        Id = Id,
        Name = Name,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        BackupProxyId = BackupProxyId,
        LastLatencyMs = LastLatencyMs
    };
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RuleTransport
{
    Tcp,
    Udp,
    Both
}

public sealed class AppRule
{
    public string Id { get; set; } = "rule-" + Guid.NewGuid().ToString("N")[..8];
    public string DisplayName { get; set; } = "";
    public RuleMatchScope? MatchScope { get; set; }
    public string ProcessName { get; set; } = "";
    public string? ExecutablePath { get; set; }
    public string? DirectoryPrefix { get; set; }
    public RuleAction Action { get; set; } = RuleAction.Proxy;
    public RuleTransport Transport { get; set; } = RuleTransport.Tcp;
    public string? Launcher { get; set; }

    public bool AppliesTo(bool udp) => Transport == RuleTransport.Both ||
        Transport == (udp ? RuleTransport.Udp : RuleTransport.Tcp);

    /// <summary>
    /// Target proxy ID from <see cref="AppSettings.Proxies"/>, or "default" to follow profile/global default.
    /// </summary>
    public string? ProxyId { get; set; } = "default";

    private string? _targetNetworks;
    private string? _targetPorts;
    private string? _targetDomains;
    private DomainFilter? _domains;
    private DestinationFilter? _destinations;

    public string? TargetNetworks
    {
        get => _targetNetworks;
        set { _targetNetworks = value; _destinations = null; }
    }

    public string? TargetPorts
    {
        get => _targetPorts;
        set { _targetPorts = value; _destinations = null; }
    }

    public string? TargetDomains
    {
        get => _targetDomains;
        set { _targetDomains = value; _domains = null; }
    }

    internal DomainFilter Domains => _domains ??= DomainFilter.Compile(TargetDomains);

    // Prepared during settings validation, before publishing a snapshot to packet workers.
    internal DestinationFilter Destinations =>
        _destinations ??= DestinationFilter.Compile(TargetNetworks, TargetPorts);

    public bool IncludeSpawned { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public string? IconDataUrl { get; set; }

    public AppRule DeepClone() => new()
    {
        Id = Id,
        DisplayName = DisplayName,
        MatchScope = MatchScope,
        ProcessName = ProcessName,
        ExecutablePath = ExecutablePath,
        DirectoryPrefix = DirectoryPrefix,
        Action = Action,
        Transport = Transport,
        Launcher = Launcher,
        ProxyId = ProxyId,
        TargetNetworks = TargetNetworks,
        TargetPorts = TargetPorts,
        TargetDomains = TargetDomains,
        IncludeSpawned = IncludeSpawned,
        Enabled = Enabled,
        IconDataUrl = IconDataUrl
    };

    /// <summary>
    /// Resolves the effective scope, seamlessly upgrading v1/v2 rules that predate explicit <see cref="MatchScope"/>.
    /// </summary>
    public RuleMatchScope GetEffectiveScope()
    {
        if (MatchScope.HasValue)
            return MatchScope.Value;

        if (!string.IsNullOrWhiteSpace(ExecutablePath))
            return RuleMatchScope.ExactPath;

        if (!string.IsNullOrWhiteSpace(DirectoryPrefix) && string.IsNullOrWhiteSpace(ProcessName))
            return RuleMatchScope.Directory;

        return RuleMatchScope.ProcessName;
    }
}

public sealed class RoutingProfile
{
    public string Id { get; set; } = "prof-default";
    public string Name { get; set; } = "Default";
    public string? DefaultProxyId { get; set; }
    public List<AppRule> Rules { get; set; } = [];

    public RoutingProfile DeepClone() => new()
    {
        Id = Id,
        Name = Name,
        DefaultProxyId = DefaultProxyId,
        Rules = Rules.Select(r => r.DeepClone()).ToList()
    };
}

public sealed class DiscoveredApp
{
    public string DisplayName { get; init; } = "";
    public string ProcessName { get; init; } = "";
    public string ExecutablePath { get; init; } = "";
    public int ProcessCount { get; set; }
    public bool HasWindow { get; set; }
    public string? IconDataUrl { get; init; }
}

public sealed class DetectedLocalProxy
{
    public string Host { get; init; } = "127.0.0.1";
    public int Port { get; init; }
    public ProxyProtocol SuggestedProtocol { get; init; }
    public string Hint { get; init; } = "";
}

public sealed class ConnectionRecord
{
    public long Id { get; init; }
    public string Time { get; init; } = "";
    public uint Pid { get; init; }
    public long ProcessCreationFileTime { get; init; }
    public string ProcessName { get; init; } = "";
    public string? MatchedRuleId { get; init; }
    public string? MatchedRule { get; init; }
    public string? AncestryPath { get; init; }
    // Retain the observed portion of the process chain in memory until this connection rolls off.
    // It is read on demand by the inspector, never included in logs or the polling response.
    internal IReadOnlyList<ProcessMetadata>? ObservedChain { get; init; }
    public string? ProxyName { get; set; }
    public string? FailedPrimary { get; set; }
    public string Host { get; set; } = "";
    public string DestinationIp { get; init; } = "";
    // Never infer a rule hostname from DNS telemetry or the displayed host label.
    public string? ObservedHost { get; set; }
    public ushort DestinationPort { get; init; }
    public string IpVersion { get; init; } = "IPv4";
    public string Transport { get; init; } = "TCP";
    public RuleAction Action { get; init; }
    internal TrafficMeter? Traffic { get; init; }
    public long BytesSent;
    public long BytesReceived;

    internal void AddSent(int bytes)
    {
        if (bytes <= 0) return;
        Interlocked.Add(ref BytesSent, bytes);
        if (Action == RuleAction.Proxy) Traffic?.Record(ProcessName, bytes, 0);
    }

    internal void AddReceived(int bytes)
    {
        if (bytes <= 0) return;
        Interlocked.Add(ref BytesReceived, bytes);
        if (Action == RuleAction.Proxy) Traffic?.Record(ProcessName, 0, bytes);
    }

    public int LatencyMs { get; set; }
    public string Status { get; set; } = "Connecting";
    public string? ErrorDetail { get; set; }

    public long Sent => Interlocked.Read(ref BytesSent);
    public long Received => Interlocked.Read(ref BytesReceived);
}

public sealed class AppSettings
{
    // A fresh in-memory generation for each committed copy. Never persisted or exported.
    internal Guid Revision { get; } = Guid.NewGuid();
    public int SchemaVersion { get; set; } = 3;
    public string Language { get; set; } = "zh";
    public int LocalRelayPort { get; set; } = 34010;
    public bool SniffTlsSni { get; set; } = true;

    /// <summary>
    /// When false (safe default), passive DNS cache is used for telemetry display only and never
    /// overrides the connection target IP when TLS SNI / HTTP Host is absent (prevents multi-domain CDN collisions).
    /// </summary>
    public bool UseDnsFallbackForTarget { get; set; } = false;

    public bool AutoStartEngine { get; set; } = true;

    /// <summary>
    /// Opt-in startup update check (defaults to false to honor zero-unrequested-network privacy policy).
    /// </summary>
    public bool AutoCheckUpdates { get; set; } = false;
    public NetworkProfileOptions NetworkProfiles { get; set; } = new();

    // Deliberately separate from portable profiles, discovery and connection history.
    [JsonInclude]
    internal List<SavedRouteCheck> LocalRouteChecks { get; set; } = [];

    public List<ProxyServerConfig> Proxies { get; set; } = [];
    public string? DefaultProxyId { get; set; }
    public string ActiveProfileId { get; set; } = "prof-default";
    public List<RoutingProfile> Profiles { get; set; } = [];

    /// <summary>
    /// Creates an isolated copy (including runtime-decrypted proxy credentials) for copy-on-write transactions.
    /// </summary>
    public AppSettings DeepClone() => new()
    {
        SchemaVersion = SchemaVersion,
        Language = Language,
        LocalRelayPort = LocalRelayPort,
        SniffTlsSni = SniffTlsSni,
        UseDnsFallbackForTarget = UseDnsFallbackForTarget,
        AutoStartEngine = AutoStartEngine,
        AutoCheckUpdates = AutoCheckUpdates,
        NetworkProfiles = NetworkProfiles.Copy(),
        LocalRouteChecks = LocalRouteChecks.Select(c => c.Copy()).ToList(),
        DefaultProxyId = DefaultProxyId,
        ActiveProfileId = ActiveProfileId,
        Proxies = Proxies.Select(p => p.DeepClone()).ToList(),
        Profiles = Profiles.Select(p => p.DeepClone()).ToList()
    };

    [JsonIgnore]
    public List<AppRule> ActiveRules
    {
        get => GetActiveProfile().Rules;
        set => GetActiveProfile().Rules = value;
    }

    public RoutingProfile GetActiveProfile()
    {
        var prof = Profiles.FirstOrDefault(p => p.Id == ActiveProfileId) ?? Profiles.FirstOrDefault();
        if (prof is null)
        {
            prof = new RoutingProfile { Id = "prof-default", Name = "Default" };
            Profiles.Add(prof);
            ActiveProfileId = prof.Id;
        }
        return prof;
    }

    public void EnsureValidStructure()
    {
        if (LocalRelayPort is <= 1024 or >= 65535)
            LocalRelayPort = 34010;

        if (Profiles.Count == 0)
            Profiles.Add(new RoutingProfile { Id = "prof-default", Name = "Default" });

        if (!Profiles.Any(p => p.Id == ActiveProfileId))
            ActiveProfileId = Profiles[0].Id;

        NetworkProfiles ??= new();
        NetworkProfiles.Reconcile(Profiles);
        LocalRouteChecks ??= [];
        LocalRouteChecks.RemoveAll(c => c is null || c.Input is null || c.Id == Guid.Empty ||
            !Profiles.Any(p => p.Id == c.ProfileId));

        if (Proxies.Count > 0)
        {
            if (string.IsNullOrWhiteSpace(DefaultProxyId) || !Proxies.Any(p => p.Id == DefaultProxyId))
                DefaultProxyId = Proxies[0].Id;

            foreach (var prof in Profiles)
            {
                if (!string.IsNullOrWhiteSpace(prof.DefaultProxyId) &&
                    !Proxies.Any(p => p.Id == prof.DefaultProxyId))
                {
                    prof.DefaultProxyId = DefaultProxyId;
                }
            }
        }

        foreach (var prof in Profiles)
        {
            prof.Rules ??= [];
            foreach (var rule in prof.Rules)
            {
                if (!Enum.IsDefined(rule.Transport))
                    throw new InvalidDataException("Unknown rule transport.");
                if (!LauncherCondition.TryNormalize(rule.Launcher, out string? launcher))
                    throw new RuleFieldFormatException("launcher", rule.Launcher!);
                rule.Launcher = launcher;
                if (rule.Domains != DomainFilter.Any && rule.Transport != RuleTransport.Tcp)
                    throw new RuleFieldFormatException("domainTransport", rule.TargetDomains!);
                _ = rule.Destinations;
                rule.MatchScope ??= rule.GetEffectiveScope();
                if (string.IsNullOrWhiteSpace(rule.ProxyId))
                    rule.ProxyId = "default";
            }
        }
    }
}
