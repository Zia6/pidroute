using System.Text.Json;
using PidRoute.Core.Routing;
using PidRoute.Core.Updates;

namespace PidRoute;

public sealed partial class MainForm
{
    private Task<UpdateCheckResult>? _checkingUpdate;
    private bool _transferringUpdate;

    // All requests enter on the UI thread. Startup, the tray and the settings
    // button share the same check and never replace a package in flight.
    private async Task<UpdateCheckResult> CheckAndNotifyUpdateAsync(bool manualTrigger)
    {
        if (_transferringUpdate && _latestUpdate is not null) return _latestUpdate;
        if (_checkingUpdate is not null) return await _checkingUpdate;
        var proxy = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
        _checkingUpdate = UpdateService.CheckForUpdatesAsync(proxy);
        try
        {
            _latestUpdate = await _checkingUpdate;
            if (!IsDisposed && !_allowExit)
            {
                SendReply("push", BuildFullState());
                if (_latestUpdate.Ok && _latestUpdate.HasUpdate && !manualTrigger && _trayIcon.Visible)
                {
                    bool en = _settings.Language == "en";
                    string title = en ? $"PidRoute v{_latestUpdate.LatestVersion} available"
                        : $"发现 PidRoute 新版本 v{_latestUpdate.LatestVersion}";
                    string body = en ? "Open PidRoute to review the release." : "打开 PidRoute 查看更新内容。";
                    _trayIcon.ShowBalloonTip(4500, title, body, ToolTipIcon.Info);
                }
            }
            return _latestUpdate;
        }
        finally { _checkingUpdate = null; }
    }

    private async Task TransferUpdateAsync(string requestId, JsonElement message, bool install)
    {
        var selected = _latestUpdate;
        if (_demoMode || _screenshotDir is not null || _transferringUpdate || _checkingUpdate is not null ||
            selected is null || !message.TryGetProperty("version", out var version) ||
            !message.TryGetProperty("sha256", out var hash) ||
            version.ValueKind != JsonValueKind.String || hash.ValueKind != JsonValueKind.String ||
            !UpdateService.MatchesSelection(selected, version.GetString(), hash.GetString()))
        {
            SendReply(requestId, new { ok = false, changed = true });
            return;
        }

        _transferringUpdate = true;
        try
        {
            var proxy = RoutingPolicyService.ResolveProxy(_settings, null).Proxy;
            void Progress(int percent) => SendReply("updateProgress", new
            {
                percent, stage = percent >= 99 || selected.IsPrepared ? "verifying" : "downloading"
            });

            var path = await Task.Run(() => UpdateService.DownloadAndVerifyUpdateAsync(selected, proxy, Progress));
            if (IsDisposed || _allowExit) return;
            _latestUpdate = selected with { IsPrepared = true };
            if (!install)
            {
                SendReply(requestId, new { ok = true, update = _latestUpdate });
                return;
            }

            SendReply("updateProgress", new { percent = 100, stage = "launching" });
            UpdateService.LaunchVerifiedUpdate(path, selected, _engine.IsRunning);
            SendReply(requestId, new { ok = true });
            await Task.Delay(250);
            if (!IsDisposed && !_allowExit) ExitApplication();
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // A declined Windows prompt leaves the running session intact.
            SendReply(requestId, new { ok = false, canceled = true, update = _latestUpdate });
        }
        catch (Exception ex)
        {
            _engine.AddLog($"[Update Error] {ex.Message}");
            _latestUpdate = selected with { IsPrepared = false };
            SendReply(requestId, new { ok = false, error = ex.Message, update = _latestUpdate });
        }
        finally { _transferringUpdate = false; }
    }
}
