using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PidRoute.Core.Diagnostics;
using PidRoute.Core.Security;

namespace PidRoute.Core.Storage;

public sealed record SettingsLoadResult(
    AppSettings Settings,
    bool WasCorruptOrRecovered,
    string? WarningMessage);

public sealed record SettingsSaveResult(
    bool Ok,
    string? ErrorMessage,
    string? BackupWarning = null);

public interface ISettingsStore
{
    string SettingsFilePath { get; }
    SettingsLoadResult Load(Func<IReadOnlyList<DetectedLocalProxy>>? localProxyDetector = null);
    SettingsSaveResult Save(AppSettings settings);
}

/// <summary>
/// Copy-on-write transaction coordinator that mutates an isolated clone of <see cref="AppSettings"/>
/// and swaps the live in-memory reference only after primary disk persistence succeeds.
/// </summary>
public static class SettingsTransaction
{
    public static (bool Ok, string? Error, string? Warning, AppSettings ActiveSettings) TryCommit(
        AppSettings current,
        ISettingsStore store,
        Func<AppSettings, (bool Ok, string? Error)> mutateCandidate)
    {
        var candidate = current.DeepClone();
        var (mutOk, mutErr) = mutateCandidate(candidate);
        if (!mutOk)
            return (false, mutErr, null, current);

        candidate.EnsureValidStructure();
        var saveRes = store.Save(candidate);
        if (!saveRes.Ok)
            return (false, saveRes.ErrorMessage, null, current);

        return (true, null, saveRes.BackupWarning, candidate);
    }
}

/// <summary>
/// Crash-safe, atomic JSON persistence store with DPAPI credential encryption,
/// plaintext-free backup rotation, immediate repair writes upon backup recovery,
/// and non-destructive corrupt-file preservation.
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
    public string BackupFilePath => _settingsPath + ".bak";

    public JsonSettingsStore(
        string? customSettingsPath = null,
        ICredentialProtector? protector = null,
        string? appDataRoot = null,
        Action<string>? migrationWarning = null)
    {
        _settingsPath = customSettingsPath ?? ResolveDefaultSettingsPath(
            appDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            migrationWarning ?? (message => AppLogger.Shared.Warn(message)));
        _protector = protector ?? new DpapiCredentialProtector();
    }

    // Read just the startup preference before showing any elevation UI. Do not
    // migrate, repair, decrypt credentials or create defaults in the launcher.
    internal static bool WantsAutomaticRouting(string? appDataRoot = null)
    {
        var root = appDataRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (string.IsNullOrEmpty(root)) return false;
        var file = Path.Combine(root, "PidRoute", "settings.json");
        if (!File.Exists(file))
        {
            if (File.Exists(file + ".bak")) return false; // recover in the ordinary desktop first
            file = Path.Combine(root, "Subflow", "settings.json");
        }
        try
        {
            using var stream = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            using var document = JsonDocument.Parse(stream);
            var settings = document.RootElement;
            if (settings.ValueKind != JsonValueKind.Object) return false;
            if (settings.TryGetProperty("autoStartEngine", out var enabled))
                return enabled.ValueKind == JsonValueKind.True;
            // Settings from before the toggle always started the engine.
            return settings.TryGetProperty("proxy", out var legacy) && legacy.ValueKind == JsonValueKind.Object;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private static string ResolveDefaultSettingsPath(string appDataRoot, Action<string> logWarning)
    {
        string newPath = Path.Combine(appDataRoot, "PidRoute", "settings.json");
        // Keep the legacy directory name only as a migration source/fallback for existing users.
        string legacyPath = Path.Combine(appDataRoot, "Subflow", "settings.json");
        bool hasPrimary = File.Exists(legacyPath);
        bool hasBackup = File.Exists(legacyPath + ".bak");
        if (File.Exists(newPath) || (!hasPrimary && !hasBackup))
            return newPath;

        bool resume = File.Exists(newPath + ".bak");
        if (resume)
        {
            // A crash between the two moves leaves only the copied backup. Never
            // replace an independent PidRoute backup or assume an unreadable one is ours.
            if (!hasPrimary || !hasBackup) return newPath;
            try
            {
                if (!File.ReadAllBytes(newPath + ".bak").AsSpan().SequenceEqual(File.ReadAllBytes(legacyPath + ".bak")))
                    return newPath;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                logWarning($"[Storage Warning] Could not confirm an interrupted migration; keeping PidRoute backup: {ex.Message}");
                return newPath;
            }
        }

        bool copiedBackup = false;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(newPath)!);
            // Publish the backup first and primary last; never replace an existing destination.
            if (hasBackup && !resume)
            {
                CopyLegacyFileAtomically(legacyPath + ".bak", newPath + ".bak");
                copiedBackup = true;
            }
            if (hasPrimary)
                CopyLegacyFileAtomically(legacyPath, newPath);
            return newPath;
        }
        catch (Exception ex)
        {
            if (File.Exists(newPath)) return newPath;
            // Roll back only our new backup so a failed primary copy can be retried next launch.
            if (copiedBackup)
            {
                try { File.Delete(newPath + ".bak"); } catch { }
            }
            logWarning($"[Storage Warning] Settings migration failed; using the legacy settings path for this session: {ex.Message}");
            return legacyPath;
        }
    }

    private static void CopyLegacyFileAtomically(string source, string destination)
    {
        string tempPath = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            // The legacy files are read-only inputs; an interrupted copy cannot publish truncated JSON.
            using (var input = File.OpenRead(source))
            using (var output = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }
            File.Move(tempPath, destination, overwrite: false);
        }
        finally
        {
            try { File.Delete(tempPath); } catch { }
        }
    }

    public SettingsLoadResult Load(Func<IReadOnlyList<DetectedLocalProxy>>? localProxyDetector = null)
    {
        if (!File.Exists(_settingsPath))
        {
            if (File.Exists(BackupFilePath))
            {
                try
                {
                    string bakRaw = File.ReadAllText(BackupFilePath, Encoding.UTF8);
                    var (recovered, bakHadPlaintext) = ParseAndHydrate(bakRaw);
                    string result = RepairPrimaryWithoutRotatingCorruptToBackup(recovered, refreshBackupIfPlaintext: bakHadPlaintext);

                    string warn = "主配置文件 settings.json 缺失。" + result;
                    return new SettingsLoadResult(recovered, WasCorruptOrRecovered: true, WarningMessage: warn);
                }
                catch
                {
                    // Backup is unreadable; fall through to creating clean defaults
                }
            }

            var initial = CreateCleanDefaults(localProxyDetector);
            Save(initial);
            return new SettingsLoadResult(initial, WasCorruptOrRecovered: false, WarningMessage: null);
        }

        try
        {
            string raw = File.ReadAllText(_settingsPath, Encoding.UTF8);
            var (parsed, migratedLegacyPlaintext) = ParseAndHydrate(raw);
            bool backupHasPlaintext = BackupContainsLegacyPlaintext(BackupFilePath);

            if (migratedLegacyPlaintext || backupHasPlaintext || parsed.SchemaVersion < 3)
            {
                // Persist encrypted primary file AND synchronize an encrypted .bak so legacy plaintext never lingers in backups
                bool hadPlaintextOnDisk = migratedLegacyPlaintext || backupHasPlaintext;
                try
                {
                    if (hadPlaintextOnDisk)
                        WriteSanitizedPrimaryAndBackup(parsed);
                    else
                    {
                        var saved = Save(parsed);
                        if (!saved.Ok || saved.BackupWarning != null)
                            return new(parsed, false, saved.ErrorMessage ?? saved.BackupWarning);
                    }
                }
                catch (Exception ex)
                {
                    // A valid configuration must never be discarded because migration failed.
                    string migWarn = hadPlaintextOnDisk
                        ? $"已加载原配置，但凭据加密迁移写入未完成，旧文件可能仍含明文凭据：{ex.Message}"
                        : $"已加载原配置，但配置结构升级写入未完成：{ex.Message}";
                    return new(parsed, false, migWarn);
                }
            }

            return new SettingsLoadResult(parsed, WasCorruptOrRecovered: false, WarningMessage: null);
        }
        catch (Exception primaryEx)
        {
            // 1. Always preserve the damaged primary file intact as a timestamped .corrupt copy
            string preservedName = PreserveCorruptFile(_settingsPath);

            if (File.Exists(BackupFilePath))
            {
                try
                {
                    string bakRaw = File.ReadAllText(BackupFilePath, Encoding.UTF8);
                    var (recovered, bakHadPlaintext) = ParseAndHydrate(bakRaw);

                    // 2. Dedicated repair write: heal settings.json directly WITHOUT rotating the corrupt primary file into .bak!
                    string result = RepairPrimaryWithoutRotatingCorruptToBackup(recovered, refreshBackupIfPlaintext: bakHadPlaintext);

                    string warn = $"settings.json 损坏（原件已完整保留至 {Path.GetFileName(preservedName)}），{result}({primaryEx.Message})";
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
    }

    public SettingsSaveResult Save(AppSettings settings)
    {
        string? backupWarning = null;
        try
        {
            string json = PrepareValidatedEncryptedJson(settings);
            string? dir = Path.GetDirectoryName(_settingsPath);
            if (string.IsNullOrEmpty(dir))
                return new SettingsSaveResult(false, "Invalid settings directory path.");

            Directory.CreateDirectory(dir);

            // Guard against poisoning .bak: only rotate existing primary into .bak if existing primary is valid, plaintext-free JSON
            bool canRotateExistingToBackup = File.Exists(_settingsPath) && IsValidAndEncryptedSettingsFile(_settingsPath);

            if (canRotateExistingToBackup)
            {
                try
                {
                    WriteAtomicFile(_settingsPath, json, rotateToBackupPath: BackupFilePath);
                }
                catch (Exception rotEx) when (rotEx is IOException or UnauthorizedAccessException)
                {
                    // Primary commit must not be falsely reported as failed if only .bak rotation is blocked
                    WriteAtomicFile(_settingsPath, json, rotateToBackupPath: null);
                    backupWarning = $"主配置已保存，但备份文件更新失败：{rotEx.Message}";
                }
            }
            else
            {
                WriteAtomicFile(_settingsPath, json, rotateToBackupPath: null);
            }

            // If no valid backup exists yet (or existing backup still had legacy plaintext), seed a clean encrypted backup
            if (backupWarning is null && (!File.Exists(BackupFilePath) || BackupContainsLegacyPlaintext(BackupFilePath)))
            {
                try
                {
                    WriteAtomicFile(BackupFilePath, json, rotateToBackupPath: null);
                }
                catch (Exception bakEx) when (bakEx is IOException or UnauthorizedAccessException)
                {
                    backupWarning = $"主配置已保存，但备份文件写入失败：{bakEx.Message}";
                }
            }

            return new SettingsSaveResult(true, null, backupWarning);
        }
        catch (Exception ex)
        {
            return new SettingsSaveResult(false, ex.Message);
        }
    }

    private void WriteSanitizedPrimaryAndBackup(AppSettings settings)
    {
        string json = PrepareValidatedEncryptedJson(settings);
        WriteAtomicFile(_settingsPath, json, rotateToBackupPath: null);
        WriteAtomicFile(BackupFilePath, json, rotateToBackupPath: null);
    }

    private string RepairPrimaryWithoutRotatingCorruptToBackup(AppSettings recovered, bool refreshBackupIfPlaintext)
    {
        try
        {
            string json = PrepareValidatedEncryptedJson(recovered);
            WriteAtomicFile(_settingsPath, json, rotateToBackupPath: null);
            if (refreshBackupIfPlaintext)
                WriteAtomicFile(BackupFilePath, json, rotateToBackupPath: null);
            return "已从有效备份重建主配置。";
        }
        catch (Exception ex)
        {
            return refreshBackupIfPlaintext
                ? $"已加载备份，但修复写入未完成，旧文件可能仍含明文凭据：{ex.Message}"
                : $"已加载有效备份，但重建主配置文件未完成（当前以内存配置运行）：{ex.Message}";
        }
    }

    private string PrepareValidatedEncryptedJson(AppSettings settings)
    {
        settings.EnsureValidStructure();
        settings.SchemaVersion = Math.Max(settings.SchemaVersion, 3);

        foreach (var px in settings.Proxies)
        {
            px.EncryptedPassword = !string.IsNullOrEmpty(px.Password)
                ? _protector.Protect(px.Password)
                : null;
        }

        string json = JsonSerializer.Serialize(settings, JsonOpts);
        using (JsonDocument.Parse(json)) { }
        return json;
    }

    private static void WriteAtomicFile(string targetPath, string content, string? rotateToBackupPath)
    {
        string tmpPath = targetPath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] utf8Bytes = Encoding.UTF8.GetBytes(content);
            using (var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                fs.Write(utf8Bytes, 0, utf8Bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            if (rotateToBackupPath is not null && File.Exists(targetPath))
            {
                File.Replace(tmpPath, targetPath, rotateToBackupPath, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(tmpPath, targetPath, overwrite: true);
            }
        }
        finally
        {
            if (File.Exists(tmpPath))
            {
                try { File.Delete(tmpPath); } catch { }
            }
        }
    }

    private bool IsValidAndEncryptedSettingsFile(string path)
    {
        try
        {
            string raw = File.ReadAllText(path, Encoding.UTF8);
            var (_, hadPlaintext) = ParseAndHydrate(raw);
            return !hadPlaintext;
        }
        catch
        {
            return false;
        }
    }

    private bool BackupContainsLegacyPlaintext(string bakPath)
    {
        if (!File.Exists(bakPath))
            return false;

        try
        {
            string raw = File.ReadAllText(bakPath, Encoding.UTF8);
            var (_, hadPlaintext) = ParseAndHydrate(raw);
            return hadPlaintext;
        }
        catch
        {
            return false;
        }
    }

    private (AppSettings Settings, bool HadLegacyPlaintext) ParseAndHydrate(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new JsonException("Settings file is empty.");

        var node = JsonNode.Parse(raw) as JsonObject
            ?? throw new JsonException("Root JSON element must be an object.");

        bool hadPlaintextPassword = false;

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
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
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
            AutoStartEngine = false,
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
