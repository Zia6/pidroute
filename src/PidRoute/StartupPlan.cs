namespace PidRoute;

/// <summary>
/// Starting the desktop and starting the packet engine are separate choices.
/// A background invocation must never wait for interactive Windows consent.
/// </summary>
internal readonly record struct StartupPlan(
    bool Minimized, bool KeepStopped, bool ForceStart, bool CanRequestElevation)
{
    internal static StartupPlan From(string[] args)
    {
        bool Has(string name) => args.Contains(name, StringComparer.OrdinalIgnoreCase);
        bool minimized = Has("--minimized");
        bool stopped = Has("--manage") || Has("--keep-stopped");
        bool requested = Has("--autostart");
        bool interactive = !stopped && !minimized && !requested &&
            !Has("--relaunch") && !Has("--no-elevate") && !Has("--screenshot");
        // Legacy sign-in tasks also include --autostart. They open the tray, but
        // the saved setting determines whether the engine starts at sign-in.
        return new(minimized, stopped, requested && !minimized && !stopped, interactive);
    }

    internal bool NeedsConsent(bool administrator, Func<bool> readPreference) =>
        CanRequestElevation && !administrator && readPreference();
}
