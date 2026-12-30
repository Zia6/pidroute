using System.Text.Json;
using PidRoute.Core;
using PidRoute.Core.Storage;

namespace PidRoute;

public sealed partial class MainForm
{
    private const string ProfileFilter = "PidRoute (*.pidroute.json)|*.pidroute.json";
    private (string Token, RuleProfileFile File)? _pendingProfile;
    private readonly ToolStripMenuItem _trayProfiles = new();

    private void RefreshTrayProfiles()
    {
        var menu = _trayProfiles.DropDownItems;
        while (menu.Count > 0)
        {
            var old = menu[0];
            menu.RemoveAt(0);
            old.Dispose();
        }
        foreach (var profile in _settings.Profiles)
        {
            var id = profile.Id;
            var item = new ToolStripMenuItem(profile.Name.Replace("&", "&&"))
            {
                Checked = id == _settings.ActiveProfileId
            };
            item.Click += (_, _) =>
            {
                if (id == _settings.ActiveProfileId) return;
                if (SwitchProfile(id) is { } error)
                    _trayIcon.ShowBalloonTip(4000, "PidRoute", error, ToolTipIcon.Warning);
                else
                    SendReply("push", BuildFullState());
            };
            menu.Add(item);
        }
    }

    private string? CommitProfileChange(Func<AppSettings, (bool Ok, string? Error)> mutate)
    {
        var (ok, error, warning, committed) = SettingsTransaction.TryCommit(_settings, _settingsStore, mutate);
        if (!ok) return error ?? "Save failed";
        var switched = committed.ActiveProfileId != _settings.ActiveProfileId;
        _settings = committed;
        _storageWarning = warning;
        if (switched)
        {
            HydrateActiveProfileRuleIcons();
            _engine.UpdateSettings(_settings);
        }
        UpdateTrayState();
        return null;
    }

    private string? SwitchProfile(string? id, bool automatic = false)
    {
        var error = CommitProfileChange(candidate =>
        {
            if (id is null || !candidate.Profiles.Any(p => p.Id == id))
                return (false, "Profile not found.");
            candidate.ActiveProfileId = id;
            return (true, null);
        });
        if (error is null && !automatic) MarkManualProfile();
        return error;
    }

    private void HandleProfileRequest(string requestId, string command, JsonElement message)
    {
        bool en = _settings.Language == "en";
        try
        {
            string? error;
            switch (command)
            {
                case "switchProfile":
                    error = SwitchProfile(message.GetProperty("profileId").GetString());
                    break;

                case "exportProfile":
                    using (var picker = new SaveFileDialog
                    {
                        Filter = ProfileFilter, DefaultExt = "pidroute.json", AddExtension = true,
                        FileName = "PidRoute-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".pidroute.json",
                        OverwritePrompt = true, RestoreDirectory = true
                    })
                    {
                        if (picker.ShowDialog(this) != DialogResult.OK)
                        {
                            SendReply(requestId, new { canceled = true });
                            return;
                        }
                        if (!picker.FileName.EndsWith(".pidroute.json", StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Invalid extension.");
                        RuleProfileFile.FromActiveProfile(_settings).Write(picker.FileName);
                        SendReply(requestId, new { ok = true });
                        return;
                    }

                case "pickProfile":
                    _pendingProfile = null;
                    using (var picker = new OpenFileDialog
                    {
                        Filter = ProfileFilter + "|JSON (*.json)|*.json", CheckFileExists = true,
                        RestoreDirectory = true, Multiselect = false
                    })
                    {
                        if (picker.ShowDialog(this) != DialogResult.OK)
                        {
                            SendReply(requestId, new { canceled = true });
                            return;
                        }
                        using var stream = File.OpenRead(picker.FileName);
                        var file = RuleProfileFile.Read(stream);
                        var token = Guid.NewGuid().ToString("N");
                        _pendingProfile = (token, file);
                        SendReply(requestId, new { ok = true, token, file });
                        return;
                    }

                case "importProfile":
                    if (_pendingProfile is not { } preview || message.GetProperty("token").GetString() != preview.Token)
                    {
                        SendReply(requestId, new { ok = false, error = en ? "Reopen the file." : "请重新打开方案文件。" });
                        return;
                    }
                    var name = message.GetProperty("name").GetString() ?? "";
                    var defaultId = message.GetProperty("defaultProxyId").GetString();
                    var bindings = message.GetProperty("bindings").Deserialize<string[]>() ?? [];
                    error = CommitProfileChange(candidate =>
                    {
                        var profile = preview.File.Bind(candidate, name, defaultId, bindings);
                        candidate.Profiles.Add(profile);
                        return (true, null);
                    });
                    if (error is null) _pendingProfile = null;
                    break;

                default:
                    throw new InvalidDataException("Unknown profile operation.");
            }
            SendReply(requestId, new { ok = error is null, error, state = BuildFullState() });
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or FormatException or
            IOException or UnauthorizedAccessException or ArgumentException)
        {
            string error = command switch
            {
                "exportProfile" => en ? "Couldn't export. Check program paths, names and write access."
                    : "导出失败，请检查程序路径、方案名称和文件写入权限。",
                "importProfile" => en ? "Check the new name and local proxy choices."
                    : "请检查新方案名称和本机代理节点。",
                _ => en ? "Choose a valid PidRoute rule profile (up to 1 MiB, 512 rules)."
                    : "请选择有效的 PidRoute 规则方案，文件不超过 1 MiB，最多 512 条规则。"
            };
            SendReply(requestId, new { ok = false, error });
        }
    }
}
