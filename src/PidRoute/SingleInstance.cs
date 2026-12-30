namespace PidRoute;

// Acquire and release on the same thread that runs the WinForms message loop.
internal sealed class SingleInstance : IDisposable
{
    private readonly Mutex _mutex;

    private SingleInstance(Mutex mutex) => _mutex = mutex;

    internal static SingleInstance? TryEnter(string mutexName, string showEvent, string[] args)
    {
        bool Has(string argument) => args.Contains(argument, StringComparer.OrdinalIgnoreCase);
        var instance = TryAcquire(mutexName, Has("--wait-for-instance") ? 10_000 : 0);
        if (instance is not null || Has("--minimized") || Has("--autostart") || Has("--screenshot") ||
            Has("--relaunch") || Has("--no-elevate")) return instance;

        // A foreground shortcut may ask a compatible instance to show its window.
        // If access is denied, an older version owns the mutex or startup is still
        // in progress, leave it alone. Do not elevate just to send this signal.
        try
        {
            if (EventWaitHandle.TryOpenExisting(showEvent, out var signal))
                using (signal) signal.Set();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException) { }
        return null;
    }

    internal static SingleInstance? TryAcquire(string name, int timeoutMs)
    {
        Mutex mutex;
        try { mutex = new Mutex(false, name); }
        catch (UnauthorizedAccessException) { return null; } // Existing elevated instance.

        try
        {
            if (mutex.WaitOne(timeoutMs)) return new SingleInstance(mutex);
        }
        catch (AbandonedMutexException)
        {
            // WaitOne grants ownership if the previous process exited unexpectedly.
            return new SingleInstance(mutex);
        }
        mutex.Dispose();
        return null;
    }

    public void Dispose()
    {
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}
