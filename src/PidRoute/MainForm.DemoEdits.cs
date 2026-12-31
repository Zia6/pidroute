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
}
