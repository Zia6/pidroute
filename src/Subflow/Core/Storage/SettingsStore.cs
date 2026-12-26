using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Subflow.Core.Security;

namespace Subflow.Core.Storage;

public sealed record SettingsLoadResult(
    AppSettings Settings,
    bool WasCorruptOrRecovered,
    string? WarningMessage);

public sealed record SettingsSaveResult(
    bool Ok,
    string? ErrorMessage);

public interface ISettingsStore
{
    string SettingsFilePath { get; }
    SettingsLoadResult Load(Func<IReadOnlyList<DetectedLocalProxy>>? localProxyDetector = null);
    SettingsSaveResult Save(AppSettings settings);
}

/// <summary>
/// Crash-safe, atomic JSON persistence store with DPAPI credential encryption,
/// non-destructive corrupt-file preservation, and automatic v1/v2 schema migration.
/// </summary>
public sealed class JsonSettingsStore : ISettingsStore
{
    private readonly string _settingsPath;
    private readonly ICredentialProtector _protector;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public string SettingsFilePath => _settingsPath;

    public JsonSettingsStore(string? customSettingsPath = null, ICredentialProtector? protector = null)
    {
        _settingsPath = customSettingsPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Subflow",
            "settings.json");
        _protector = protector ?? new DpapiCredentialProtector();
    }

    public SettingsLoadResult Load(Func<IReadOnlyList<DetectedLocalProxy>>? localProxyDetector = null)
    {
        if (!File.Exists(_settingsPath))
        {
            var initial = CreateCleanDefaults(localProxyDetector);
            Save(initial);
            return new SettingsLoadResult(initial, WasCorruptOrRecovered: false, WarningMessage: null);
        }

        try
        {
            string raw = File.ReadAllText(_settingsPath, Encoding.UTF8);
            var (parsed, migratedLegacyPlaintext) = ParseAndHydrate(raw);
            if (migrationsNeeded(parsed, migratedLegacyPlaintext))
            {
                Save(parsed);
            }
            return new SettingsLoadResult(parsed, WasCorruptOrRecovered: false, WarningMessage: null);
        }
        catch (Exception primaryEx)
        {
            // Never overwrite a damaged settings.json in place: preserve the original file as a timestamped backup
            string preservedName = PreserveCorruptFile(_settingsPath);
            string bakPath = _settingsPath + ".bak";

            if (File.Exists(bakPath))
            {
                try
                {
                    string bakRaw = File.ReadAllText(bakPath, Encoding.UTF8);
                    var (recovered, _) = ParseAndHydrate(bakRaw);
                    string warn = $"settings.json 损坏（原件已完整保留至 {Path.GetFileName(preservedName)}），已自动从上一版备份 settings.json.bak 恢复。({primaryEx.Message})";
                    return new SettingsLoadResult(recovered, WasCorruptOrRecovered: true, WarningMessage: warn);
                }
                catch
                {
                    // Backup also unreadable; proceed to in-memory safe defaults without clobbering disk
                }
            }

            var safeFallback = CreateCleanDefaults(localProxyDetector);
            string fallbackWarn = $"settings.json 解析失败（原文件已完整保留为 {Path.GetFileName(preservedName)}，未被覆盖）。当前以临时默认配置启动。({primaryEx.Message})";
            return new SettingsLoadResult(safeFallback, WasCorruptOrRecovered: true, WarningMessage: fallbackWarn);
        }

        static bool migrationsNeeded(AppSettings s, bool hadPlaintextSecret) =>
            hadPlaintextSecret || s.SchemaVersion < 3;
    }

    public SettingsSaveResult Save(AppSettings settings)
    {
        try
        {
            settings.EnsureValidStructure();
            settings.SchemaVersion = Math.Max(settings.SchemaVersion, 3);

            foreach (var px in settings.Proxies)
            {
                px.EncryptedPassword = !string.IsNullOrEmpty(px.Password)
                    ? _protector.Protect(px.Password)
                    : null;
            }

            string? dir = Path.GetDirectoryName(_settingsPath);
            if (string.IsNullOrEmpty(dir))
                return new SettingsSaveResult(false, "Invalid settings directory path.");

            Directory.CreateDirectory(dir);

            string json = JsonSerializer.Serialize(settings, JsonOpts);
            // Validate serialized output parses cleanly before touching disk files
            using (JsonDocument.Parse(json)) { }

            string tmpPath = _settingsPath + $".{Guid.NewGuid():N}.tmp";
            string bakPath = _settingsPath + ".bak";

            try
            {
                byte[] utf8Bytes = Encoding.UTF8.GetBytes(json);
                using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(utf8Bytes, 0, utf8Bytes.Length);
                    fs.Flush(flushToDisk: true);
                }

                if (File.Exists(_settingsPath))
                {
                    File.Replace(tmpPath, _settingsPath, bakPath, ignoreMetadataErrors: true);
                }
                else
                {
                    File.Move(tmpPath, _settingsPath, overwrite: true);
                }
            }
            finally
            {
                if (File.Exists(tmpPath))
                {
                    try { File.Delete(tmpPath); } catch { }
                }
            }

            return new SettingsSaveResult(true, null);
        }
        catch (Exception ex)
        {
            return new SettingsSaveResult(false, ex.Message);
        }
    }

    private (AppSettings Settings, bool HadLegacyPlaintext) ParseAndHydrate(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new JsonException("Settings file is empty.");

        var node = JsonNode.Parse(raw) as JsonObject
            ?? throw new JsonException("Root JSON element must be an object.");

        bool hadPlaintextPassword = false;

        // Migrate v1 single-proxy schema
        if (node["proxies"] is null && node["proxy"] is JsonObject legacyProxyObj)
        {
            var migrated = MigrateFromV1(node, legacyProxyObj, out hadPlaintextPassword);
            HydrateDecryptedPasswords(migrated, ref hadPlaintextPassword, node["proxies"] as JsonArray);
            migrated.EnsureValidStructure();
            return (migrated, hadPlaintextPassword);
        }

        var loaded = JsonSerializer.Deserialize<AppSettings>(raw, JsonOpts)
            ?? throw new JsonException("Deserialized settings was null.");

        HydrateDecryptedPasswords(loaded, ref hadPlaintextPassword, node["proxies"] as JsonArray);
        loaded.EnsureValidStructure();
        return (loaded, hadPlaintextPassword);
    }

    private void HydrateDecryptedPasswords(AppSettings settings, ref bool hadPlaintext, JsonArray? rawProxies)
    {
        for (int i = 0; i < settings.Proxies.Count; i++)
        {
            var px = settings.Proxies[i];

            // Check if legacy v2 JSON had plaintext "password" property
            string? legacyPlain = null;
            if (rawProxies is not null && i < rawProxies.Count && rawProxies[i] is JsonObject rawPxObj)
            {
                if (rawPxObj["password"] is JsonValue pwVal && pwVal.TryGetValue<string>(out var s) && !string.IsNullOrEmpty(s))
                {
                    legacyPlain = s;
                    hadPlaintext = true;
                }
            }

            if (!string.IsNullOrEmpty(px.EncryptedPassword))
            {
                if (!px.EncryptedPassword.StartsWith("dpapi:", StringComparison.Ordinal))
                    hadPlaintext = true;

                px.Password = _protector.Unprotect(px.EncryptedPassword);
            }
            else if (!string.IsNullOrEmpty(legacyPlain))
            {
                px.Password = legacyPlain;
                px.EncryptedPassword = _protector.Protect(legacyPlain);
            }
        }
    }

    private static AppSettings MigrateFromV1(JsonObject root, JsonObject legacyProxyObj, out bool hadPlaintext)
    {
        hadPlaintext = false;
        var legacyProxy = legacyProxyObj.Deserialize<ProxyServerConfig>(JsonOpts) ?? new ProxyServerConfig();
        if (string.IsNullOrWhiteSpace(legacyProxy.Id))
            legacyProxy.Id = "px-migrated";

        if (legacyProxyObj["password"] is JsonValue pw && pw.TryGetValue<string>(out var plain) && !string.IsNullOrEmpty(plain))
        {
            legacyProxy.Password = plain;
            hadPlaintext = true;
        }

        var legacyRules = root["rules"]?.Deserialize<List<AppRule>>(JsonOpts) ?? [];
        foreach (var r in legacyRules)
        {
            if (string.IsNullOrWhiteSpace(r.ProxyId))
                r.ProxyId = "default";
        }

        return new AppSettings
        {
            SchemaVersion = 3,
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
    }

    private static string PreserveCorruptFile(string path)
    {
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        string corruptCopy = $"{path}.corrupt.{stamp}";
        try
        {
            File.Copy(path, corruptCopy, overwrite: true);
        }
        catch
        {
            // Keep original untouched even if copy fails
        }
        return corruptCopy;
    }

    public static AppSettings CreateCleanDefaults(Func<IReadOnlyList<DetectedLocalProxy>>? detector = null)
    {
        IReadOnlyList<DetectedLocalProxy> detected = [];
        if (detector is not null)
        {
            try { detected = detector(); } catch { }
        }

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
            SchemaVersion = 3,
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
