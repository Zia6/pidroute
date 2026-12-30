using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using PidRoute.Core;
using PidRoute.Core.Storage;

namespace PidRoute;

public sealed partial class MainForm
{
    // Demo screenshots should not steal foreground focus or read/write a user profile.
    protected override bool ShowWithoutActivation => _screenshotDir is not null || base.ShowWithoutActivation;

    private sealed class DemoSettingsStore(AppSettings initial) : ISettingsStore
    {
        private AppSettings _value = initial;
        public string SettingsFilePath => "";
        public SettingsLoadResult Load() => new(_value.DeepClone(), false, null);
        public SettingsSaveResult Save(AppSettings settings)
        {
            _value = settings.DeepClone();
            return new(true, null);
        }
    }

    private async Task CaptureDemoRuleEditAsync(string suffix)
    {
        if (!_demoMode || _screenshotDir is null || _settingsStore is not DemoSettingsStore) return;
        var core = _webView.CoreWebView2;
        var initial = JsonSerializer.Serialize(_settings.ActiveRules);

        async Task<bool> Ready(string expression)
        {
            for (int attempt = 0; attempt < 30; attempt++)
            {
                await Task.Delay(70);
                if (await core.ExecuteScriptAsync(expression) == "true") return true;
            }
            return false;
        }

        // Exercise the same draft, save and undo commands used by the editor.
        // Only emit the final frame if both the host and the page saw the undo.
        await core.ExecuteScriptAsync(
            "openRuleModal(1); document.getElementById('rmLauncherGroup').open=true; " +
            "document.getElementById('rmLauncher').value='Code.exe'; saveRuleModal(true);");
        if (!await Ready("!document.getElementById('draftImpact').hidden")) return;
        await Task.Delay(220);
        await using (var preview = File.Create(Path.Combine(_screenshotDir, $"rule_impact{suffix}.png")))
            await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, preview);
        await core.ExecuteScriptAsync("saveRuleModal()");
        if (!await Ready("appState.ruleChange?.passed === 3 && !document.getElementById('ruleChangeNotice').hidden") ||
            _ruleEdits.Describe(_settings) is not { Fixes: 1, Passed: 3 }) return;
        await Task.Delay(220);
        using var frame = new MemoryStream();
        await core.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, frame);
        await core.ExecuteScriptAsync("document.getElementById('undoRuleChange').click()");
        if (!await Ready("!appState.ruleChange && document.getElementById('ruleChangeNotice').hidden") ||
            _ruleEdits.Describe(_settings) is not null || JsonSerializer.Serialize(_settings.ActiveRules) != initial) return;
        await core.ExecuteScriptAsync("document.getElementById('toastStack').replaceChildren()");
        await File.WriteAllBytesAsync(Path.Combine(_screenshotDir, $"rule_undo{suffix}.png"), frame.ToArray());
    }
}
