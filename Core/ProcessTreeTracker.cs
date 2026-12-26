using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace Subflow.Core;

public sealed class ProcessMetadata
{
    public uint Pid { get; init; }
    public uint ParentPid { get; init; }
    public long CreationFileTime { get; init; }
    public string FullPath { get; init; } = "";
    public string ProcessName { get; init; } = "";
}

public sealed class ProcessTreeTracker
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;

    private readonly ConcurrentDictionary<uint, ProcessMetadata> _procCache = new();
    private readonly ConcurrentDictionary<string, string?> _iconCache = new(StringComparer.OrdinalIgnoreCase);

    public uint CurrentPid { get; } = (uint)Environment.ProcessId;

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

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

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
        if (pid <= 4) return null;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
        {
            _procCache.TryRemove(pid, out _);
            return null;
        }

        try
        {
            long creation = 0;
            GetProcessTimes(hProc, out creation, out _, out _, out _);

            if (_procCache.TryGetValue(pid, out var cached) &&
                cached.CreationFileTime == creation &&
                creation != 0)
            {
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

            _procCache[pid] = meta;
            return meta;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    /// <summary>
    /// Evaluates active rules against a PID, walking parent ancestors up to 6 levels when IncludeSpawned is true.
    /// </summary>
    public (RuleAction Action, AppRule? MatchedRule, ProcessMetadata? LeafProcess) EvaluatePid(uint pid, IReadOnlyList<AppRule> rules)
    {
        if (pid == 0 || pid == CurrentPid)
            return (RuleAction.Direct, null, null);

        var leaf = GetProcessInfo(pid);
        if (leaf is null)
            return (RuleAction.Direct, null, null);

        // 1. Direct match on the process itself first
        foreach (var rule in rules)
        {
            if (!rule.Enabled) continue;
            if (MatchesSingleProcess(leaf, rule))
                return (rule.Action, rule, leaf);
        }

        // 2. Walk ancestor chain for rules with IncludeSpawned == true (subprocess tree inheritance)
        uint curParent = leaf.ParentPid;
        long childCreation = leaf.CreationFileTime;
        for (int depth = 0; depth < 6 && curParent > 4 && curParent != pid; depth++)
        {
            var parentMeta = GetProcessInfo(curParent);
            if (parentMeta is null)
                break;

            // Guard against recycled PIDs: parent must not have been created after child
            if (childCreation > 0 && parentMeta.CreationFileTime > childCreation)
                break;

            foreach (var rule in rules)
            {
                if (!rule.Enabled || !rule.IncludeSpawned) continue;
                if (MatchesSingleProcess(parentMeta, rule))
                    return (rule.Action, rule, leaf);
            }

            if (parentMeta.ParentPid == curParent)
                break;
            childCreation = parentMeta.CreationFileTime;
            curParent = parentMeta.ParentPid;
        }

        return (RuleAction.Direct, null, leaf);
    }

    private static bool MatchesSingleProcess(ProcessMetadata proc, AppRule rule)
    {
        if (!string.IsNullOrWhiteSpace(rule.ExecutablePath) &&
            !string.IsNullOrEmpty(proc.FullPath) &&
            string.Equals(proc.FullPath, rule.ExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rule.DirectoryPrefix) &&
            !string.IsNullOrEmpty(proc.FullPath))
        {
            var prefix = rule.DirectoryPrefix.TrimEnd('\\', '/') + "\\";
            if (proc.FullPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(rule.ProcessName) &&
            !string.IsNullOrEmpty(proc.ProcessName))
        {
            var names = rule.ProcessName.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var n in names)
            {
                if (string.Equals(proc.ProcessName, n, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Path.GetFileNameWithoutExtension(proc.ProcessName), n, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public unsafe uint LookupTcpOwnerPid(ushort localPortHostOrder, bool isIpv6)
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
            ushort targetNetPort = WinDivertNative.Htons(localPortHostOrder);

            if (!isIpv6)
            {
                // MIB_TCPROW_OWNER_PID = 24 bytes: state(4), localAddr(4), localPort(4), remoteAddr(4), remotePort(4), owningPid(4)
                byte* row = ptr + 4;
                for (uint i = 0; i < numEntries; i++, row += 24)
                {
                    ushort portNet = *(ushort*)(row + 8);
                    if (portNet == targetNetPort)
                        return *(uint*)(row + 20);
                }
            }
            else
            {
                // MIB_TCP6ROW_OWNER_PID = 56 bytes: localAddr(16), localScope(4), localPort(4), remoteAddr(16), remoteScope(4), remotePort(4), state(4), owningPid(4)
                byte* row = ptr + 4;
                for (uint i = 0; i < numEntries; i++, row += 56)
                {
                    ushort portNet = *(ushort*)(row + 20);
                    if (portNet == targetNetPort)
                        return *(uint*)(row + 52);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
        return 0;
    }

    public string? GetIconDataUrl(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return null;

        return _iconCache.GetOrAdd(exePath, static path =>
        {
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

                // Skip noisy OS core background binaries unless they have a visible window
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
                // Ignore exited processes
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
