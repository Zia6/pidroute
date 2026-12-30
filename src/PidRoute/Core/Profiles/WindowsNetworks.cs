using System.Runtime.InteropServices;

namespace PidRoute.Core.Profiles;

internal sealed record ConnectedNetwork(Guid Id, string? Name);

/// <summary>
/// Read connected Windows network profiles from Network List Manager (netlistmgr.h).
/// No adapter scans, Wi-Fi location requests, registry edits or network probes.
/// The background observer needs GUIDs only. Names stay in the open editor.
/// </summary>
internal static class WindowsNetworks
{
    private static readonly Guid ManagerClass = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");

    [ComImport, Guid("DCB00000-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IManager
    {
        [return: MarshalAs(UnmanagedType.Interface)]
        IEnumeration GetNetworks(uint flags);
    }

    [ComImport, Guid("DCB00003-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IEnumeration
    {
        [PreserveSig] int GetEnumerator(out IntPtr enumerator);
        [PreserveSig]
        int Next(uint count, [MarshalAs(UnmanagedType.Interface)] out INetwork? network, ref uint fetched);
    }

    [ComImport, Guid("DCB00002-570F-4A9B-8D69-199FDBA5723B"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetwork
    {
        [return: MarshalAs(UnmanagedType.BStr)]
        string GetName();
        void SetName([MarshalAs(UnmanagedType.BStr)] string name);
        [return: MarshalAs(UnmanagedType.BStr)] string GetDescription();
        void SetDescription([MarshalAs(UnmanagedType.BStr)] string description);
        [PreserveSig] int GetNetworkId(out Guid id);
    }

    internal static ConnectedNetwork[] ReadConnected(bool includeNames = false)
    {
        const uint connected = 1;
        var type = Type.GetTypeFromCLSID(ManagerClass, throwOnError: true)!;
        var manager = (IManager)Activator.CreateInstance(type)!;
        try
        {
            var enumerator = manager.GetNetworks(connected);
            try
            {
                var found = new Dictionary<Guid, ConnectedNetwork>();
                while (true)
                {
                    uint fetched = 0;
                    int hr = enumerator.Next(1, out var network, ref fetched);
                    Marshal.ThrowExceptionForHR(hr);
                    if (network is null || fetched == 0) break;
                    try
                    {
                        Marshal.ThrowExceptionForHR(network.GetNetworkId(out Guid id));
                        if (id != Guid.Empty)
                            found.TryAdd(id, new(id, includeNames ? network.GetName() : null));
                    }
                    finally { Marshal.ReleaseComObject(network); }
                }
                return [.. found.Values.OrderBy(n => n.Id)];
            }
            finally { Marshal.ReleaseComObject(enumerator); }
        }
        finally { Marshal.ReleaseComObject(manager); }
    }
}
