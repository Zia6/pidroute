using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace PidRoute;

// Acquire and release on the same thread that runs the WinForms message loop.
internal sealed class SingleInstance : IDisposable
{
    private const uint EVENT_MODIFY_STATE = 0x0002;
    private const uint SDDL_REVISION_1 = 1;
    // Allow the interactive user (IU) in the same Local\ logon session to signal
    // window activation even when PidRoute is running elevated as Administrator.
    private const string InteractiveShowEventSddl = "D:(A;;0x1F0003;;;SY)(A;;0x1F0003;;;BA)(A;;0x00100002;;;IU)";

    private readonly Mutex _mutex;

    private SingleInstance(Mutex mutex) => _mutex = mutex;

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string StringSecurityDescriptor,
        uint StringSDRevision,
        out IntPtr SecurityDescriptor,
        IntPtr SecurityDescriptorSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateEventW(
        ref SECURITY_ATTRIBUTES lpEventAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bManualReset,
        [MarshalAs(UnmanagedType.Bool)] bool bInitialState,
        string lpName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenEventW(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        string lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetEvent(IntPtr hEvent);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    internal static EventWaitHandle CreateShowEvent(string name)
    {
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                InteractiveShowEventSddl, SDDL_REVISION_1, out IntPtr sd, IntPtr.Zero) && sd != IntPtr.Zero)
        {
            try
            {
                var sa = new SECURITY_ATTRIBUTES
                {
                    nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                    lpSecurityDescriptor = sd,
                    bInheritHandle = false
                };
                IntPtr handle = CreateEventW(ref sa, bManualReset: false, bInitialState: false, name);
                if (handle != IntPtr.Zero)
                {
                    var ev = new EventWaitHandle(false, EventResetMode.AutoReset);
                    ev.SafeWaitHandle.Dispose();
                    ev.SafeWaitHandle = new SafeWaitHandle(handle, ownsHandle: true);
                    return ev;
                }
            }
            finally
            {
                LocalFree(sd);
            }
        }
        return new EventWaitHandle(false, EventResetMode.AutoReset, name);
    }

    internal static bool TrySignalShowEvent(string showEvent)
    {
        IntPtr hEvent = OpenEventW(EVENT_MODIFY_STATE, false, showEvent);
        if (hEvent == IntPtr.Zero) return false;
        try { return SetEvent(hEvent); }
        finally { CloseHandle(hEvent); }
    }

    internal static SingleInstance? TryEnter(
        string mutexName,
        string showEvent,
        string[] args,
        bool notifyIfUnreachable = false)
    {
        bool Has(string argument) => args.Contains(argument, StringComparer.OrdinalIgnoreCase);
        var instance = TryAcquire(mutexName, Has("--wait-for-instance") ? 10_000 : 0);
        if (instance is not null || Has("--minimized") || Has("--autostart") || Has("--screenshot") ||
            Has("--relaunch") || Has("--no-elevate")) return instance;

        if (!TrySignalShowEvent(showEvent) && notifyIfUnreachable)
        {
            MessageBox.Show(
                "PidRoute is already running in the system tray.\nPidRoute 已经在系统托盘中运行。",
                "PidRoute",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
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
