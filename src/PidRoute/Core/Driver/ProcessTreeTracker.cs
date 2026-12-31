using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using PidRoute.Core.Routing;

namespace PidRoute.Core.Driver;

/// <summary>
/// Queries Windows kernel process metadata, parent PID ancestry, TCP table socket ownership,
/// and executable icons while delegating rule evaluation to <see cref="IRuleMatcher"/>.
/// </summary>
public sealed class ProcessTreeTracker
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;

    private readonly IRuleMatcher _matcher;
    private readonly ProcessAncestryStore _ancestry = new();
    private readonly object _snapshotLock = new();
    private readonly object _identityLock = new(); // Held per PID so snapshots never stall packet threads
    private readonly ConcurrentDictionary<string, string?> _iconCache = new(StringComparer.OrdinalIgnoreCase);

    public uint CurrentPid { get; } = (uint)Environment.ProcessId;

    public ProcessTreeTracker(IRuleMatcher? matcher = null)
    {
        _matcher = matcher ?? new ProcessRuleMatcher();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHDefExtractIconW(
        string pszIconFile,
        int iIndex,
        uint uFlags,
        out IntPtr phiconLarge,
        out IntPtr phiconSmall,
        uint nIconSize);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out PROCESS_BASIC_INFORMATION processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int TableClass,
        uint Reserved);

    public ProcessMetadata? GetProcessInfo(uint pid)
    {
        lock (_identityLock) return GetProcessInfoCore(pid);
    }

    private ProcessMetadata? GetProcessInfoCore(uint pid)
    {
        if (pid <= 4) return null;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
        {
            _ancestry.Retire(pid, Environment.TickCount64, DateTime.UtcNow.ToFileTimeUtc());
            return null;
        }

        try
        {
            if (!GetProcessTimes(hProc, out long creation, out long exit, out _, out _) || creation == 0)
            {
                _ancestry.Retire(pid, Environment.TickCount64, DateTime.UtcNow.ToFileTimeUtc());
                return null;
            }

            var cached = _ancestry.GetLive(pid);
            if (cached is not null &&
                cached.CreationFileTime == creation &&
                creation != 0)
            {
                if (exit != 0)
                {
                    _ancestry.Retire(pid, Environment.TickCount64, exit, exactExitTime: true);
                    return null;
                }
                _ancestry.TouchLive(pid, creation, DateTime.UtcNow.ToFileTimeUtc());
                return cached;
            }

            char[] buf = new char[1024];
            uint len = (uint)buf.Length;
            string fullPath = "";
            if (QueryFullProcessImageNameW(hProc, 0, buf, ref len) && len > 0)
            {
                fullPath = new string(buf, 0, (int)len);
            }

            uint parentPid = 0;
            if (NtQueryInformationProcess(hProc, 0, out var pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) == 0)
            {
                parentPid = (uint)pbi.InheritedFromUniqueProcessId.ToInt64();
            }

            var meta = new ProcessMetadata
            {
                Pid = pid,
                ParentPid = parentPid,
                CreationFileTime = creation,
                FullPath = fullPath,
                ProcessName = string.IsNullOrEmpty(fullPath) ? $"pid-{pid}" : Path.GetFileName(fullPath)
            };

            _ancestry.Observe(meta, Environment.TickCount64, DateTime.UtcNow.ToFileTimeUtc());
            if (exit != 0)
            {
                _ancestry.Retire(pid, Environment.TickCount64, exit, exactExitTime: true);
                return null;
            }
            return meta;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public RuleEvaluationResult EvaluatePid(uint pid, IReadOnlyList<AppRule> rules, ConnectionTarget target)
        => _matcher.Evaluate(pid, rules, GetProcessInfo, CurrentPid, GetParentInfo, target);

    public ProcessMetadata? GetParentInfo(uint pid, long childCreationFileTime)
    {
        lock (_identityLock)
        {
            // Polls may skip unchanged Toolhelp entries; routing must always verify PID reuse.
            GetProcessInfoCore(pid);
            return _ancestry.GetParent(pid, childCreationFileTime);
        }
    }

    // Display-only: relies on identities validated by the snapshot taken just before the tree is built.
    public ProcessMetadata? GetObservedParent(uint pid, long childCreationFileTime)
        => _ancestry.GetParent(pid, childCreationFileTime);

    /// <summary>
    /// Captures a fast Win32 Toolhelp32 snapshot of all running user processes, populating
    /// creation timestamps and full image paths via the internal process metadata cache
    /// while pruning exited PIDs from the cache.
    /// </summary>
    public List<ProcessMetadata> SnapshotLiveProcesses(bool validateIdentities = true)
    {
        lock (_snapshotLock) return SnapshotLiveProcessesCore(validateIdentities);
    }

    private List<ProcessMetadata> SnapshotLiveProcessesCore(bool validateIdentities)
    {
        var list = new List<ProcessMetadata>(256);
        var alivePids = new HashSet<uint>();

        long snapshotStart = DateTime.UtcNow.ToFileTimeUtc();
        IntPtr hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (hSnap == IntPtr.Zero || hSnap == new IntPtr(-1))
            return list;

        try
        {
            var entry = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(hSnap, ref entry))
                return list;

            do
            {
                uint pid = entry.th32ProcessID;
                if (pid <= 4 || pid == CurrentPid)
                    continue;

                alivePids.Add(pid);
                var known = _ancestry.GetLive(pid);
                var meta = !validateIdentities && known is not null &&
                           known.ParentPid == entry.th32ParentProcessID &&
                           string.Equals(known.ProcessName, entry.szExeFile, StringComparison.OrdinalIgnoreCase)
                    ? known
                    : GetProcessInfo(pid);
                if (meta is not null)
                {
                    list.Add(meta);
                }
                else if (!string.IsNullOrEmpty(entry.szExeFile))
                {
                    // Protected system/antivirus process where OpenProcess is denied: still preserve parent-child link
                    list.Add(new ProcessMetadata
                    {
                        Pid = pid,
                        ParentPid = entry.th32ParentProcessID,
                        CreationFileTime = 0,
                        FullPath = "",
                        ProcessName = entry.szExeFile
                    });
                }
            }
            while (Process32NextW(hSnap, ref entry));
        }
        finally
        {
            CloseHandle(hSnap);
        }

        // Prune dead PIDs from _procCache so long-running tray sessions stay bounded
        // The ancestry store now retains those identities as bounded, reference-aware tombstones.
        _ancestry.Prune(alivePids, Environment.TickCount64, DateTime.UtcNow.ToFileTimeUtc(), snapshotStart);

        return list;
    }

    /// <summary>
    /// Resolves socket owning PID from the Windows kernel TCP table by address family, local port,
    /// and expected remote port (disambiguating rapid ephemeral port reuse).
    /// </summary>
    public unsafe uint LookupTcpOwnerPid(ushort localPortHostOrder, ushort expectedRemotePortHostOrder, bool isIpv6)
    {
        int size = 0;
        int af = isIpv6 ? AF_INET6 : AF_INET;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return 0;

        IntPtr buf = Marshal.AllocHGlobal(size + 4096);
        try
        {
            size += 4096;
            if (GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return 0;

            byte* ptr = (byte*)buf;
            uint numEntries = *(uint*)ptr;
            ushort targetLocalNet = WinDivertNative.Htons(localPortHostOrder);
            ushort targetRemoteNet = expectedRemotePortHostOrder != 0
                ? WinDivertNative.Htons(expectedRemotePortHostOrder)
                : (ushort)0;

            uint fallbackLocalOnlyPid = 0;

            if (!isIpv6)
            {
                // MIB_TCPROW_OWNER_PID = 24 bytes: state(4), localAddr(4), localPort(4), remoteAddr(4), remotePort(4), owningPid(4)
                byte* row = ptr + 4;
                for (uint i = 0; i < numEntries; i++, row += 24)
                {
                    ushort localNet = *(ushort*)(row + 8);
                    if (localNet != targetLocalNet) continue;

                    ushort remoteNet = *(ushort*)(row + 16);
                    uint pid = *(uint*)(row + 20);
                    if (targetRemoteNet == 0 || remoteNet == targetRemoteNet)
                        return pid;
                    if (fallbackLocalOnlyPid == 0)
                        fallbackLocalOnlyPid = pid;
                }
            }
            else
            {
                // MIB_TCP6ROW_OWNER_PID = 56 bytes: localAddr(16), localScope(4), localPort(4), remoteAddr(16), remoteScope(4), remotePort(4), state(4), owningPid(4)
                byte* row = ptr + 4;
                for (uint i = 0; i < numEntries; i++, row += 56)
                {
                    ushort localNet = *(ushort*)(row + 20);
                    if (localNet != targetLocalNet) continue;

                    ushort remoteNet = *(ushort*)(row + 44);
                    uint pid = *(uint*)(row + 52);
                    if (targetRemoteNet == 0 || remoteNet == targetRemoteNet)
                        return pid;
                    if (fallbackLocalOnlyPid == 0)
                        fallbackLocalOnlyPid = pid;
                }
            }

            return fallbackLocalOnlyPid;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    public string? GetIconDataUrl(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        return _iconCache.GetOrAdd(exePath, static path =>
        {
            IntPtr hLarge = IntPtr.Zero;
            IntPtr hSmall = IntPtr.Zero;
            try
            {
                // Request a sharp 48x48 shell icon first so High-DPI displays never upscale 32x32 bitmaps.
                uint packedSizes = (16u << 16) | 48u;
                if (SHDefExtractIconW(path, 0, 0, out hLarge, out hSmall, packedSizes) == 0 && hLarge != IntPtr.Zero)
                {
                    using var hiIcon = Icon.FromHandle(hLarge);
                    using var hiBmp = hiIcon.ToBitmap();
                    using var hiMs = new MemoryStream();
                    hiBmp.Save(hiMs, ImageFormat.Png);
                    return "data:image/png;base64," + Convert.ToBase64String(hiMs.ToArray());
                }
            }
            catch
            {
                // Fall back to GDI associated icon extraction below.
            }
            finally
            {
                if (hLarge != IntPtr.Zero) DestroyIcon(hLarge);
                if (hSmall != IntPtr.Zero) DestroyIcon(hSmall);
            }

            try
            {
                using var icon = Icon.ExtractAssociatedIcon(path);
                if (icon is null) return null;
                using var bmp = icon.ToBitmap();
                using var ms = new MemoryStream();
                bmp.Save(ms, ImageFormat.Png);
                return "data:image/png;base64," + Convert.ToBase64String(ms.ToArray());
            }
            catch
            {
                return null;
            }
        });
    }

    public string? ResolveProgramIconDataUrl(string? executablePath, string? directoryPrefix, string? processName)
    {
        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var byExe = GetIconDataUrl(executablePath);
            if (byExe is not null) return byExe;
        }

        string? primaryProc = ExtractPrimaryExeToken(processName);

        if (!string.IsNullOrWhiteSpace(directoryPrefix) && Directory.Exists(directoryPrefix))
        {
            try
            {
                string folderHint = Path.GetFileName(directoryPrefix.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) + ".exe";
                string? best = null;
                foreach (string file in Directory.EnumerateFiles(directoryPrefix, "*.exe", SearchOption.TopDirectoryOnly))
                {
                    string name = Path.GetFileName(file);
                    if (name.StartsWith("unins", StringComparison.OrdinalIgnoreCase)) continue;
                    if ((primaryProc is not null && name.Equals(primaryProc, StringComparison.OrdinalIgnoreCase)) ||
                        name.Equals(folderHint, StringComparison.OrdinalIgnoreCase))
                    {
                        best = file;
                        break;
                    }
                    best ??= file;
                }
                if (best is not null)
                {
                    var byDir = GetIconDataUrl(best);
                    if (byDir is not null) return byDir;
                }
            }
            catch { }
        }

        if (primaryProc is not null)
        {
            foreach (var proc in SnapshotLiveProcesses())
            {
                if (proc.ProcessName.Equals(primaryProc, StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(proc.FullPath))
                {
                    var liveIcon = GetIconDataUrl(proc.FullPath);
                    if (liveIcon is not null) return liveIcon;
                }
            }

            string? envPath = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrWhiteSpace(envPath))
            {
                foreach (string rawDir in envPath.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
                {
                    try
                    {
                        string candidate = Path.Combine(rawDir.Trim(), primaryProc);
                        if (File.Exists(candidate))
                        {
                            var pathIcon = GetIconDataUrl(candidate);
                            if (pathIcon is not null) return pathIcon;
                        }
                    }
                    catch { }
                }
            }
        }

        return null;
    }

    private static string? ExtractPrimaryExeToken(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return null;
        foreach (string part in processName.Split([';', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            string token = Path.GetFileName(part.Trim());
            if (string.IsNullOrWhiteSpace(token)) continue;
            if (!token.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                token += ".exe";
            return token;
        }
        return null;
    }

    public List<DiscoveredApp> DiscoverRunningApps()
    {
        var map = new Dictionary<string, DiscoveredApp>(StringComparer.OrdinalIgnoreCase);
        var systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                uint pid = (uint)proc.Id;
                if (pid <= 4 || pid == CurrentPid) continue;

                var meta = GetProcessInfo(pid);
                if (meta is null || string.IsNullOrEmpty(meta.FullPath)) continue;

                bool hasWin = false;
                try { hasWin = proc.MainWindowHandle != IntPtr.Zero; } catch { }

                if (!hasWin && meta.FullPath.StartsWith(systemRoot, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!map.TryGetValue(meta.FullPath, out var item))
                {
                    string friendly = Path.GetFileNameWithoutExtension(meta.ProcessName);
                    try
                    {
                        var vi = FileVersionInfo.GetVersionInfo(meta.FullPath);
                        if (!string.IsNullOrWhiteSpace(vi.FileDescription))
                            friendly = vi.FileDescription.Trim();
                        else if (!string.IsNullOrWhiteSpace(vi.ProductName))
                            friendly = vi.ProductName.Trim();
                    }
                    catch { }

                    item = new DiscoveredApp
                    {
                        DisplayName = friendly,
                        ProcessName = meta.ProcessName,
                        ExecutablePath = meta.FullPath,
                        ProcessCount = 0,
                        HasWindow = hasWin,
                        IconDataUrl = GetIconDataUrl(meta.FullPath)
                    };
                    map[meta.FullPath] = item;
                }

                item.ProcessCount++;
                if (hasWin) item.HasWindow = true;
            }
            catch
            {
                // Ignore transient exited processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return map.Values
            .OrderByDescending(a => a.HasWindow)
            .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
