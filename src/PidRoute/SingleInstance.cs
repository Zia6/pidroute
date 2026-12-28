namespace PidRoute;

// Acquire and release on the same thread that runs the WinForms message loop.
internal sealed class SingleInstance : IDisposable
{
    private readonly Mutex _mutex;

    private SingleInstance(Mutex mutex) => _mutex = mutex;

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
