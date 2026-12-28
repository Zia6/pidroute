namespace PidRoute.Core.Routing;

public static class RelayIngressGuard
{
    // WinDivert 2.2: injected packets proceed to the next priority, never back to this handle.
    // Reflected client traffic therefore bypasses this guard; genuine remote ingress does not.
    public static bool ShouldDrop(bool outbound, bool loopback, ushort destinationPort, ushort relayPort)
        => !outbound && !loopback && relayPort != 0 && destinationPort == relayPort;
}
