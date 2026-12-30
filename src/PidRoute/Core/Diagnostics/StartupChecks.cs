using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class StartupChecks
{
    internal static void Run(Action<bool, string> check)
    {
        var normal = StartupPlan.From([]);
        check(normal.NeedsConsent(false, () => true) && !normal.NeedsConsent(false, () => false),
            "An ordinary launch requests privileges only for saved automatic routing");
        static bool UnexpectedRead() => throw new InvalidOperationException("Unnecessary startup settings read");
        check(!normal.NeedsConsent(true, UnexpectedRead),
            "A process already running as administrator does not request elevation again");
        foreach (string flag in new[] { "--manage", "--keep-stopped", "--no-elevate", "--relaunch",
                     "--autostart", "--minimized", "--screenshot", "--check-routes", "--unknown" })
        {
            check(!StartupPlan.From([flag.ToUpperInvariant()]).NeedsConsent(false, UnexpectedRead),
                $"{flag} never triggers automatic interactive elevation");
        }
        check(RouteCheckCommand.IsRequested(["--CHECK-ROUTES"]) && RouteCheckCommand.IsRequested(["--settings", "file"]) &&
              RouteCheckCommand.IsRequested(["--check-route"]) && !RouteCheckCommand.IsRequested(["--manage"]),
            "Offline checks and incomplete CLI requests return before starting a desktop");
        var manage = StartupPlan.From(["--manage", "--autostart"]);
        var update = StartupPlan.From(["--relaunch", "--wait-for-instance", "--keep-stopped"]);
        var resume = StartupPlan.From(["--relaunch", "--wait-for-instance", "--autostart"]);
        var signIn = StartupPlan.From(["--relaunch", "--autostart", "--minimized"]);
        check(manage.KeepStopped && !manage.ForceStart && update.KeepStopped && !update.ForceStart,
            "Management and paused upgrade launches stay stopped, even in an elevated process");
        check(resume.ForceStart && !resume.KeepStopped && !signIn.ForceStart && signIn.Minimized,
            "Explicit engine activation is distinct from a legacy minimized sign-in shortcut");

        var root = Directory.CreateTempSubdirectory("PidRoute-startup-");
        try
        {
            bool Read() => JsonSettingsStore.WantsAutomaticRouting(root.FullName);
            check(!Read() && !root.EnumerateFileSystemInfos().Any() && !JsonSettingsStore.CreateCleanDefaults().AutoStartEngine,
                "Fresh setup opens paused without creating any files in the launcher");
            var store = new JsonSettingsStore(Path.Combine(root.CreateSubdirectory("Fresh").FullName, "settings.json"));
            var setup = store.Load().Settings;
            check(!setup.AutoStartEngine && setup.Proxies.Count == 0 && setup.DefaultProxyId is null &&
                  setup.ActiveRules.Count == 0 && store.Load().Settings.Proxies.Count == 0,
                "Fresh setup never scans listeners or assumes a proxy exists on a conventional port");
            setup.Proxies.Add(new() { Id = "local", Port = 8123 });
            setup.EnsureValidStructure();
            check(store.Save(setup).Ok && store.Load().Settings is { DefaultProxyId: "local", Proxies: [{ Port: 8123 }] },
                "The first explicitly saved proxy becomes the default and survives restart");
            string old = Path.Combine(root.CreateSubdirectory("Subflow").FullName, "settings.json");
            File.WriteAllText(old, """{"proxy":{"name":"legacy"}}""");
            check(Read() && !Directory.Exists(Path.Combine(root.FullName, "PidRoute")),
                "Legacy defaults are observed without a migration or credential read");
            string current = Path.Combine(root.CreateSubdirectory("PidRoute").FullName, "settings.json");
            File.WriteAllText(current + ".bak", """{"autoStartEngine":true}""");
            check(!Read() && !File.Exists(current), "Pending recovery waits for a normal settings load");
            File.WriteAllText(current, """{"autoStartEngine":false,"proxies":[]}""");
            check(!Read(), "An explicit pause takes precedence over backup and legacy settings");
            File.WriteAllText(current, """{"autoStartEngine":true,"proxies":[]}""");
            check(!Read(), "An empty profile never requests admin rights even with automatic routing selected");
            File.WriteAllText(current, """{"autoStartEngine":true,"proxies":[null]}""");
            check(!Read(), "A malformed proxy list cannot by itself trigger a startup consent prompt");
            File.WriteAllText(current, """{"autoStartEngine":true,"proxies":[{"port":8123}]}""");
            check(Read(), "An existing opt-in to automatic routing is preserved");
            foreach (string invalid in new[] { "{", "[]", "{}", """{"autoStartEngine":"yes"}""" })
            {
                File.WriteAllText(current, invalid);
                check(!Read() && File.ReadAllText(current) == invalid,
                    "Malformed or unknown settings never prompt or trigger launcher repair");
            }
            File.WriteAllText(current, """{"autoStartEngine":true}""");
            using var held = File.Open(current, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            check(!Read(), "Unreadable settings do not trigger an elevation prompt");
        }
        finally { root.Delete(recursive: true); }
    }
}
