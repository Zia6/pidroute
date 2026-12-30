using PidRoute.Core.Diagnostics;
using PidRoute.Core.Driver;

namespace PidRoute;

internal static class Program
{
    // Share the mutex with Subflow during upgrades.
    private const string InstanceMutexName = @"Local\Subflow_SingleInstance_Mutex";
    // Keep the legacy event so --quit-existing works across old and new versions.
    public const string ShutdownEventName = @"Local\Subflow_Shutdown_Event";

    [STAThread]
    static int Main(string[] args)
    {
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

        // Prompt UAC automatically on normal desktop launch so kernel packet diversion works out-of-the-box
        if (screenshotDir is null && !WinDivertEngine.IsAdministrator() &&
            !args.Contains("--no-elevate", StringComparer.OrdinalIgnoreCase) &&
            !args.Contains("--relaunch", StringComparer.OrdinalIgnoreCase))
        {
            string? exe = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(exe))
            {
                try
                {
                    string forwarded = string.Join(" ", args.Select(a => $"\"{a}\""));
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = exe,
                        Arguments = $"--relaunch {forwarded}".Trim(),
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    System.Diagnostics.Process.Start(psi);
                    return 0;
                }
                catch
                {
                    // User declined UAC prompt: fall through to non-elevated UI preview mode with elevation banner
                }
            }
        }

        // --relaunch suppresses a second UAC prompt. Only an in-app elevation
        // handoff needs to wait for the outgoing UI thread to finish shutdown.
        using var instance = SingleInstance.TryAcquire(InstanceMutexName,
            args.Contains("--wait-for-instance", StringComparer.OrdinalIgnoreCase) ? 10_000 : 0);
        if (instance is null)
        {
            if (args.Contains("--minimized", StringComparer.OrdinalIgnoreCase)) return 0;
            MessageBox.Show(
                "PidRoute is already running in the system tray.\nPidRoute 已经在系统托盘中运行。",
                "PidRoute",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 0;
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

        bool forceAutoStart = args.Contains("--autostart", StringComparer.OrdinalIgnoreCase);
        bool keepStopped = args.Contains("--keep-stopped", StringComparer.OrdinalIgnoreCase);
        bool startMinimized = args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        bool enableUpdateCheck = args.Contains("--enable-update-check", StringComparer.OrdinalIgnoreCase);
        AppLogger.Shared.Info($"PidRoute starting (PID={Environment.ProcessId}, Admin={WinDivertEngine.IsAdministrator()}, Minimized={startMinimized}, KeepStopped={keepStopped})");
        Application.Run(new MainForm(forceAutoStart, startMinimized, enableUpdateCheck: enableUpdateCheck, keepStopped: keepStopped));
        return 0;
    }
}
