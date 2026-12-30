using System.Net;
using System.Net.Sockets;
using PidRoute.Core.Routing;
using PidRoute.Core.Transport;

namespace PidRoute.Core.Driver;

public sealed partial class WinDivertEngine
{
    // IPv4 and IPv6 share the same decision path. Only the first potentially
    // matching rule can request a second pass after the initial TCP payload.
    private byte PlanTcp(uint pid, ushort sourcePort, IPAddress address, ushort port,
        long now, out TrackedFlow? flow)
    {
        flow = null;
        var settings = _settings;
        var target = new ConnectionTarget(address, port, AwaitHost: settings.SniffTlsSni);
        var eval = _processTracker.EvaluatePid(pid, settings.ActiveRules, target);
        if (eval.IsUnknownProcess && pid > 4)
            Interlocked.Increment(ref _unknownPidFlowCount);
        if (!eval.AwaitingDomain && eval.Action == RuleAction.Direct) return DECISION_DIRECT;
        flow = CreateTcpFlow(settings, eval, pid, sourcePort, target, _dnsSnooper.Lookup(address), now);
        return flow is null ? DECISION_BLOCK : DECISION_DIVERT;
    }

    // Null is an explicit block. Ordinary direct connections have already been
    // reinjected unchanged by the caller. Only a deferred decision can return
    // a direct connection that still needs the local relay.
    internal TrackedFlow? CreateTcpFlow(AppSettings settings, RuleEvaluationResult eval, uint pid,
        ushort sourcePort, ConnectionTarget target, DnsCacheLookup? dns, long now)
    {
        var address = target.Address;
        bool v6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        string process = eval.LeafProcess?.ProcessName ?? $"pid-{pid}";
        string ipVersion = v6 ? "IPv6" : "IPv4";
        ConnectionRecord? record = null;
        ProxyServerConfig? proxy = null;
        Func<string?, TrackedFlow?>? resolve = null;

        if (eval.AwaitingDomain)
        {
            resolve = host =>
            {
                var final = ProcessRuleMatcher.ResolveDomain(eval, settings.ActiveRules, target, host);
                return CreateTcpFlow(settings, final, pid, sourcePort, target with { AwaitHost = false, Host = host },
                    dns, Environment.TickCount64);
            };
        }
        else if (eval.Action != RuleAction.Direct)
        {
            _processTreeService.RecordInterceptedActivity(eval.MatchedRule, eval.AncestryChain, eval.LeafProcess, now);
            Volatile.Write(ref _lastTreeSnapshotTickMs, 0);
            if (eval.Action == RuleAction.Proxy)
            {
                var result = RoutingPolicyService.ResolveProxy(settings, eval.MatchedRule);
                proxy = result.Proxy;
                if (proxy is null)
                    AddLog($"[Policy] Blocked {process} -> {address}:{target.Port}: {result.DiagnosticMessage}");
            }

            record = RecordConnection(pid, process, eval, proxy?.Name, target.Host ?? dns?.Domain,
                address, target.Port, ipVersion, proxy is null ? RuleAction.Block : RuleAction.Proxy);
            record.ObservedHost = target.Host;
            if (proxy is null)
            {
                if (eval.Action == RuleAction.Proxy) record.Status = "Blocked (Missing Proxy)";
                return null;
            }
        }

        byte[] bytes = address.GetAddressBytes();
        return new TrackedFlow
        {
            IsIpv6 = v6,
            ClientPort = sourcePort,
            OrigDstV4NetworkOrder = v6 ? 0 : BitConverter.ToUInt32(bytes),
            OrigDstV6Bytes = v6 ? bytes : null,
            OrigDstIp = address,
            OrigDstPort = target.Port,
            Pid = pid,
            ProcessName = process,
            MatchedRuleName = eval.MatchedRule?.DisplayName,
            ResolveHost = resolve,
            RelayDirect = !eval.AwaitingDomain && eval.Action == RuleAction.Direct,
            Proxy = proxy,
            BackupProxy = proxy is null ? null : RoutingPolicyService.ResolveBackup(settings, proxy),
            DnsHint = dns,
            Record = record,
            LastSeenTick = now
        };
    }
}
