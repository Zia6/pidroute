using PidRoute.Core.Diagnostics;
using PidRoute.Core.Driver;
using PidRoute.Core.Storage;

namespace PidRoute;

internal static class Program
{
    // Share the mutex with Subflow during upgrades.
    private const string InstanceMutexName = @"Local\Subflow_SingleInstance_Mutex";
    internal const string ShowEventName = @"Local\PidRoute_Show_Window";
    // Keep the legacy event so --quit-existing works across old and new versions.
    public const string ShutdownEventName = @"Local\Subflow_Shutdown_Event";

    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--version", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine(Core.Updates.UpdateService.GetCurrentVersionString());
            return 0;
        }
        if (args.Contains("--help", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine("PidRoute [--manage | --minimized | --quit-existing | --version]");
            return 0;
        }

        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

        if (args.Contains("--selftest", StringComparer.OrdinalIgnoreCase))
        {
            bool isCi = args.Contains("--ci", StringComparer.OrdinalIgnoreCase);
            return SelfTestSuite.RunAllAsync(isCi).GetAwaiter().GetResult();
        }

        if (args.Contains("--quit-existing", StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var ev = EventWaitHandle.OpenExisting(ShutdownEventName);
                ev.Set();
            }
            catch { }
            return 0;
        }

        int demoIdx = Array.FindIndex(args, a => string.Equals(a, "--demo-screenshot", StringComparison.OrdinalIgnoreCase));
        if (demoIdx >= 0 && demoIdx + 1 < args.Length)
        {
            bool zhDemo = args.Contains("--zh", StringComparer.OrdinalIgnoreCase);
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm(forceAutoStart: false, startMinimized: false, screenshotDir: args[demoIdx + 1], demoMode: true, demoLang: zhDemo ? "zh" : "en"));
            return 0;
        }

        int ssIdx = Array.FindIndex(args, a => string.Equals(a, "--screenshot", StringComparison.OrdinalIgnoreCase));
        string? screenshotDir = ssIdx >= 0 && ssIdx + 1 < args.Length ? args[ssIdx + 1] : null;

        // Check the instance before any elevation request. The first launcher
        // keeps the mutex until the child starts, so a double-click cannot race
        // the UAC dialog and cause a second elevation request.
        using var instance = SingleInstance.TryEnter(InstanceMutexName, ShowEventName, args, notifyIfUnreachable: true);
        if (instance is null) return 0;

        TryCleanupPreviousPortableBinary();

        var plan = StartupPlan.From(args);
        if (plan.NeedsConsent(WinDivertEngine.IsAdministrator(), () => JsonSettingsStore.WantsAutomaticRouting()))
        {
            string? exe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exe))
            {
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = exe,
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    psi.ArgumentList.Add("--relaunch");
                    psi.ArgumentList.Add("--wait-for-instance");
                    foreach (var arg in args) psi.ArgumentList.Add(arg);
                    using var launched = System.Diagnostics.Process.Start(psi);
                    return 0;
                }
                catch
                {
                    // User declined UAC prompt: fall through to non-elevated UI preview mode with elevation banner
                }
            }
        }

        ApplicationConfiguration.Initialize();
        if (screenshotDir is not null)
        {
            Application.Run(new MainForm(forceAutoStart: false, startMinimized: false, screenshotDir: screenshotDir));
            return 0;
        }
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) =>
            AppLogger.Shared.Error($"[Unhandled UI ThreadException] {e.Exception}");
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            AppLogger.Shared.Error($"[Unhandled AppDomain Exception] {e.ExceptionObject}");
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            AppLogger.Shared.Error($"[Unobserved Task Exception] {e.Exception.Flatten().InnerException?.Message ?? e.Exception.Message}");
            e.SetObserved();
        };

        bool enableUpdateCheck = args.Contains("--enable-update-check", StringComparer.OrdinalIgnoreCase);
        AppLogger.Shared.Info($"PidRoute starting (PID={Environment.ProcessId}, Admin={WinDivertEngine.IsAdministrator()}, Minimized={plan.Minimized}, KeepStopped={plan.KeepStopped})");
        Application.Run(new MainForm(plan.ForceStart, plan.Minimized, enableUpdateCheck: enableUpdateCheck, keepStopped: plan.KeepStopped));
        return 0;
    }

    private static void TryCleanupPreviousPortableBinary()
    {
        try
        {
            if (Core.Updates.UpdateService.IsInstalledEdition()) return;
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe)) return;
            string previous = exe + ".previous";
            if (File.Exists(previous) && !File.GetAttributes(previous).HasFlag(FileAttributes.ReparsePoint))
                File.Delete(previous);
        }
        catch { }
    }
}
