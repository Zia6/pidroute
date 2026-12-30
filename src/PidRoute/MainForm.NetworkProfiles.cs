using System.Text.Json;
using PidRoute.Core.Profiles;

namespace PidRoute;

public sealed partial class MainForm
{
    private readonly NetworkTransitions _networkTransitions = new();
    private System.Windows.Forms.Timer? _networkTimer;
    private Task<ConnectedNetwork[]?>? _networkRead;
    private (Guid Revision, Guid[]? Connected)? _networkEdit;
    private string _networkStatus = "Checking";
    private bool _networkStopped;

    // Summary only. Network identifiers and aliases never enter the normal
    // WebView state or the profile export. Editing has a separate, scoped RPC.
    private object NetworkSummary() => new
    {
        _settings.NetworkProfiles.Enabled,
        count = _settings.NetworkProfiles.Bindings.Count,
        activeCount = _settings.NetworkProfiles.Bindings.Count(b => b.ProfileId == _settings.ActiveProfileId),
        status = _networkStatus
    };

    private void SetNetworkTimer()
    {
        bool enabled = !_networkStopped && _screenshotDir is null && _settings.NetworkProfiles.Enabled;
        if (!enabled)
        {
            _networkTimer?.Stop();
            return;
        }
        if (_networkTimer is null)
        {
            _networkTimer = new System.Windows.Forms.Timer { Interval = 2500 };
            _networkTimer.Tick += async (_, _) => await ObserveNetworkAsync(startup: false);
        }
        _networkTimer.Start();
    }

    private void StopNetworkObserver()
    {
        _networkStopped = true;
        _networkTimer?.Dispose();
        _networkTimer = null;
        _networkEdit = null;
    }

    private async Task<ConnectedNetwork[]?> ReadNetworksAsync(bool names)
    {
        if (_demoMode)
        {
            bool en = _settings.Language == "en";
            return [new(new Guid("00000000-0000-0000-0000-000000000011"), names ? (en ? "Studio" : "工作室") : null)];
        }
        if (_screenshotDir is not null || _networkStopped) return null;
        // Serialize COM calls. A stalled OS service cannot queue up an unbounded
        // number of thread-pool workers or hold the form open on exit.
        try
        {
            if (_networkRead is { IsCompleted: false } prior)
                await prior.WaitAsync(TimeSpan.FromSeconds(1));
            if (_networkRead is { IsCompleted: false } || _networkStopped) return null;
            _networkRead = Task.Run<ConnectedNetwork[]?>(() =>
            {
                try { return WindowsNetworks.ReadConnected(names); }
                catch (Exception) { return null; }
            });
            return await _networkRead.WaitAsync(TimeSpan.FromSeconds(2));
        }
        catch (TimeoutException) { return null; }
    }

    private static string NetworkStatus(NetworkChoice choice, string current) => choice == NetworkChoice.Conflict
        ? "Conflict" : choice.ProfileId is null ? "Unmapped" : choice.ProfileId == current ? "Matched" : "Manual";

    private async Task ObserveNetworkAsync(bool startup)
    {
        if (_networkStopped || !_settings.NetworkProfiles.Enabled || _screenshotDir is not null ||
            _networkRead is { IsCompleted: false }) return;

        var snapshot = _settings;
        var connected = await ReadNetworksAsync(names: false);
        if (_networkStopped || !ReferenceEquals(snapshot, _settings)) return;
        if (connected is null)
        {
            _networkTransitions.ReadFailed();
            _networkStatus = "Unavailable";
            return;
        }

        var choice = snapshot.NetworkProfiles.Resolve(connected.Select(n => n.Id));
        var target = _networkTransitions.Observe(choice, snapshot.ActiveProfileId, immediate: startup);
        if (target is not null)
        {
            // Commit the new profile before publishing it to the relay. A failed
            // write leaves the last active settings, engine and UI untouched.
            if (SwitchProfile(target, automatic: true) is not null)
            {
                _networkStatus = "Failed";
                return;
            }
            _networkStatus = "Matched";
            if (!startup) SendReply("push", BuildFullState());
            return;
        }
        if (_networkStatus != "Failed" || choice.ProfileId is null || choice.ProfileId == _settings.ActiveProfileId)
            _networkStatus = NetworkStatus(choice, _settings.ActiveProfileId);
    }

    private void MarkManualProfile()
    {
        if (!_settings.NetworkProfiles.Enabled) return;
        _networkTransitions.ManualSelection();
        _networkStatus = "Manual";
    }

    private async Task ShowNetworkProfilesAsync(string requestId)
    {
        var snapshot = _settings;
        var networks = await ReadNetworksAsync(names: true);
        if (_networkStopped) return;
        if (!ReferenceEquals(snapshot, _settings))
        {
            SendReply(requestId, new { ok = false, changed = true });
            return;
        }
        _networkEdit = (snapshot.Revision, networks?.Select(n => n.Id).ToArray());
        SendReply(requestId, new { ok = true, snapshot.Revision, options = snapshot.NetworkProfiles, networks });
    }

    private async Task SaveNetworkProfilesAsync(string requestId, JsonElement message)
    {
        var snapshot = _settings;
        void Changed() => SendReply(requestId, new { ok = false, changed = true, state = BuildFullState() });
        if (_networkEdit is not { } edit || edit.Revision != snapshot.Revision ||
            !message.TryGetProperty("revision", out var revision) || revision.ValueKind != JsonValueKind.String ||
            !revision.TryGetGuid(out var expected) || expected != snapshot.Revision)
        { Changed(); return; }

        NetworkProfileOptions? options;
        try { options = message.GetProperty("options").Deserialize<NetworkProfileOptions>(JsonOpts); }
        catch (JsonException) { options = null; }
        if (options is null || !options.CanSave(snapshot, edit.Connected ?? []))
        {
            SendReply(requestId, new { ok = false, invalid = true });
            return;
        }
        // Disabling must work even if Windows can no longer list networks. When
        // enabling, re-read the IDs so the switch agrees with the displayed preview.
        if (options.Enabled)
        {
            var fresh = await ReadNetworksAsync(names: false);
            if (_networkStopped) return;
            if (fresh is null || edit.Connected is null)
            {
                SendReply(requestId, new { ok = false, unavailable = true });
                return;
            }
            if (!ReferenceEquals(snapshot, _settings) || !edit.Connected.SequenceEqual(fresh.Select(n => n.Id)))
            { Changed(); return; }
        }
        var choice = options.Resolve(edit.Connected ?? []);
        var error = CommitProfileChange(candidate =>
        {
            candidate.NetworkProfiles = options;
            if (choice.ProfileId is not null) candidate.ActiveProfileId = choice.ProfileId;
            return (true, null);
        });
        if (error is null)
        {
            _networkEdit = null;
            _networkTransitions.Reset();
            _networkTransitions.Observe(choice, _settings.ActiveProfileId, immediate: true);
            _networkStatus = NetworkStatus(choice, _settings.ActiveProfileId);
            SetNetworkTimer();
        }
        SendReply(requestId, new { ok = error is null, error, state = BuildFullState() });
    }
}
