using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Subflow.Core;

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
    Socks5
}

public sealed class ProxyServerConfig
{
    public string Id { get; set; } = "px-" + Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "Local Proxy";
    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Http;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 7890;
    public string? Username { get; set; }
    public string? Password { get; set; }
    public int? LastLatencyMs { get; set; }
}

public sealed class AppRule
{
    public string Id { get; set; } = "rule-" + Guid.NewGuid().ToString("N")[..8];
    public string DisplayName { get; set; } = "";
    public string ProcessName { get; set; } = "";
    public string? ExecutablePath { get; set; }
    public string? DirectoryPrefix { get; set; }
    public RuleAction Action { get; set; } = RuleAction.Proxy;
    /// <summary>
    /// Target proxy ID from Proxies list, or null/"default" to follow DefaultProxyId.
    /// </summary>
    public string? ProxyId { get; set; } = "default";
    public bool IncludeSpawned { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public string? IconDataUrl { get; set; }
}

public sealed class RoutingProfile
{
    public string Id { get; set; } = "prof-default";
    public string Name { get; set; } = "Default";
    public string? DefaultProxyId { get; set; }
    public List<AppRule> Rules { get; set; } = [];
}

public sealed class DiscoveredApp
{
    public string DisplayName { get; set; } = "";
    public string ProcessName { get; set; } = "";
    public string ExecutablePath { get; set; } = "";
    public int ProcessCount { get; set; }
    public bool HasWindow { get; set; }
    public string? IconDataUrl { get; set; }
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
    public long Id { get; set; }
    public string Time { get; set; } = "";
    public uint Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string? MatchedRule { get; set; }
    public string? ProxyName { get; set; }
    public string Host { get; set; } = "";
    public string DestinationIp { get; set; } = "";
    public ushort DestinationPort { get; set; }
    public string IpVersion { get; set; } = "IPv4";
    public RuleAction Action { get; set; }
    public long BytesSent;
    public long BytesReceived;
    public int LatencyMs { get; set; }
    public string Status { get; set; } = "Active";

    public long Sent => Interlocked.Read(ref BytesSent);
    public long Received => Interlocked.Read(ref BytesReceived);
}

public sealed class AppSettings
{
    public int SchemaVersion { get; set; } = 2;
    public string Language { get; set; } = "zh";
    public int LocalRelayPort { get; set; } = 34010;
    public bool SniffTlsSni { get; set; } = true;
    public bool AutoStartEngine { get; set; } = true;

    public List<ProxyServerConfig> Proxies { get; set; } = [];
    public string? DefaultProxyId { get; set; }
    public string ActiveProfileId { get; set; } = "prof-default";
    public List<RoutingProfile> Profiles { get; set; } = [];

    // Convenience accessor for active profile rules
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

    public ProxyServerConfig? ResolveProxyForRule(AppRule? rule)
    {
        if (Proxies.Count == 0) return null;

        if (rule is not null &&
            !string.IsNullOrWhiteSpace(rule.ProxyId) &&
            !string.Equals(rule.ProxyId, "default", StringComparison.OrdinalIgnoreCase))
        {
            var specific = Proxies.FirstOrDefault(p => p.Id == rule.ProxyId);
            if (specific is not null) return specific;
        }

        var prof = GetActiveProfile();
        var profDefaultId = !string.IsNullOrWhiteSpace(prof.DefaultProxyId) ? prof.DefaultProxyId : DefaultProxyId;
        if (!string.IsNullOrWhiteSpace(profDefaultId))
        {
            var def = Proxies.FirstOrDefault(p => p.Id == profDefaultId);
            if (def is not null) return def;
        }

        return Proxies[0];
    }

    private static string SettingsPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Subflow", "settings.json");

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                var raw = File.ReadAllText(SettingsPath);
                var node = JsonNode.Parse(raw);

                // Seamless migration from v1 single-proxy schema if present
                if (node is JsonObject obj && obj["proxies"] is null && obj["proxy"] is JsonObject legacyProxyObj)
                {
                    var migrated = MigrateFromV1(obj, legacyProxyObj);
                    migrated.Save();
                    return migrated;
                }

                var loaded = JsonSerializer.Deserialize<AppSettings>(raw, JsonOpts);
                if (loaded is not null)
                {
                    loaded.EnsureValidStructure();
                    return loaded;
                }
            }
        }
        catch
        {
            // Fall back to clean defaults
        }

        var fresh = CreateCleanDefaults();
        fresh.Save();
        return fresh;
    }

    private static AppSettings MigrateFromV1(JsonObject root, JsonObject legacyProxyObj)
    {
        var legacyProxy = legacyProxyObj.Deserialize<ProxyServerConfig>(JsonOpts) ?? new ProxyServerConfig();
        if (string.IsNullOrWhiteSpace(legacyProxy.Id))
            legacyProxy.Id = "px-migrated";

        var legacyRules = root["rules"]?.Deserialize<List<AppRule>>(JsonOpts) ?? [];
        foreach (var r in legacyRules)
        {
            if (string.IsNullOrWhiteSpace(r.ProxyId))
                r.ProxyId = "default";
        }

        var s = new AppSettings
        {
            SchemaVersion = 2,
            LocalRelayPort = root["localRelayPort"]?.GetValue<int>() ?? 34010,
            SniffTlsSni = root["sniffTlsSni"]?.GetValue<bool>() ?? true,
            AutoStartEngine = root["autoStartEngine"]?.GetValue<bool>() ?? true,
            Proxies = [legacyProxy],
            DefaultProxyId = legacyProxy.Id,
            ActiveProfileId = "prof-default",
            Profiles =
            [
                new RoutingProfile
                {
                    Id = "prof-default",
                    Name = "Default",
                    DefaultProxyId = legacyProxy.Id,
                    Rules = legacyRules
                }
            ]
        };
        return s;
    }

    public void EnsureValidStructure()
    {
        if (Profiles.Count == 0)
        {
            Profiles.Add(new RoutingProfile { Id = "prof-default", Name = "Default" });
        }
        if (!Profiles.Any(p => p.Id == ActiveProfileId))
        {
            ActiveProfileId = Profiles[0].Id;
        }
        if (Proxies.Count > 0 && (string.IsNullOrWhiteSpace(DefaultProxyId) || !Proxies.Any(p => p.Id == DefaultProxyId)))
        {
            DefaultProxyId = Proxies[0].Id;
        }
    }

    public void Save()
    {
        try
        {
            EnsureValidStructure();
            var dir = Path.GetDirectoryName(SettingsPath)!;
            Directory.CreateDirectory(dir);
            File.WriteAllText(SettingsPath, JsonSerializer.Serialize(this, JsonOpts));
        }
        catch
        {
            // Best effort
        }
    }

    /// <summary>
    /// Clean, vendor-neutral initial state for open-source users, with auto-detected local proxy if one is listening.
    /// </summary>
    private static AppSettings CreateCleanDefaults()
    {
        var detected = LocalRelayServer.DetectLocalProxiesAsync().GetAwaiter().GetResult();
        var initialProxies = new List<ProxyServerConfig>();

        if (detected.Count > 0)
        {
            foreach (var d in detected)
            {
                initialProxies.Add(new ProxyServerConfig
                {
                    Id = $"px-{d.Port}",
                    Name = d.Hint,
                    Protocol = d.SuggestedProtocol,
                    Host = d.Host,
                    Port = d.Port
                });
            }
        }
        else
        {
            initialProxies.Add(new ProxyServerConfig
            {
                Id = "px-default",
                Name = "Local Proxy (7890)",
                Protocol = ProxyProtocol.Http,
                Host = "127.0.0.1",
                Port = 7890
            });
        }

        string defId = initialProxies[0].Id;
        return new AppSettings
        {
            SchemaVersion = 2,
            Proxies = initialProxies,
            DefaultProxyId = defId,
            ActiveProfileId = "prof-default",
            Profiles =
            [
                new RoutingProfile
                {
                    Id = "prof-default",
                    Name = "Default",
                    DefaultProxyId = defId,
                    Rules = []
                }
            ]
        };
    }
}
