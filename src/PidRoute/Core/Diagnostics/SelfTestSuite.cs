using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PidRoute.Core.Driver;
using PidRoute.Core.Routing;
using PidRoute.Core.Security;
using PidRoute.Core.Storage;
using PidRoute.Core.Transport;
using PidRoute.Core.Updates;

namespace PidRoute.Core.Diagnostics;

/// <summary>
/// Comprehensive deterministic &amp; loopback regression test suite covering WinDivert ABI layout,
/// process-tree rule boundaries, referential integrity, atomic DPAPI storage, HTTP CONNECT
/// coalesced payload framing, dual-stack socket attribution, DNS TTL bounds, staged bind rollback,
/// half-close vs fault status, and HTTP 204 probe status validation.
/// </summary>
public static class SelfTestSuite
{
    public static async Task<int> RunAllAsync(bool isCi)
    {
        var lines = new List<string>();
        int failures = 0;

        void Check(bool cond, string label)
        {
            lines.Add($"{(cond ? "[PASS]" : "[FAIL]")} {label}");
            if (!cond) failures++;
        }

        // 0. WinDivert ABI & Kernel Filter Compilation
        var (sAddr, sIp4, sIp6, sTcp, sUdp) = GetStructSizes();
        Check(sAddr == 80 && sIp4 == 20 && sIp6 == 40 && sTcp == 20 && sUdp == 8,
            $"WinDivert ABI struct layout ({sAddr}/{sIp4}/{sIp6}/{sTcp}/{sUdp})");

        bool sockFilterOk = WinDivertNative.WinDivertHelperCompileFilter(
            "event == CONNECT", WinDivertNative.WINDIVERT_LAYER_SOCKET, IntPtr.Zero, 0, out _, out uint sockErr);
        int rp = 34010;
        string netFilter =
            $"not impostor and (" +
            $"(tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
            $"(ipv6 and tcp and (outbound or loopback or tcp.DstPort == {rp} or tcp.SrcPort == {rp})) or " +
            $"(udp and not outbound and udp.SrcPort == 53) or " +
            $"(ipv6 and udp and not outbound and udp.SrcPort == 53))";
        bool netFilterOk = WinDivertNative.WinDivertHelperCompileFilter(
            netFilter, WinDivertNative.WINDIVERT_LAYER_NETWORK, IntPtr.Zero, 0, out _, out uint netErr);
        Check(sockFilterOk && netFilterOk, $"WinDivert SOCKET & NETWORK filter compilation (err={sockErr}/{netErr})");

        // 1. Issue #1: ExactPath single-EXE rule boundaries & anti-PID-reuse ancestor walk
        TestRuleMatchBoundaries(Check);
        DestinationChecks.Run(Check);
        AddressRangeChecks.Run(Check);
        RouteCheckTests.Run(Check);
        RuleImpactChecks.Run(Check);
        RuleEditChecks.Run(Check);
        TrafficChecks.Run(Check);
        RuleReviewChecks.Run(Check);
        LauncherChecks.Run(Check);
        await DomainChecks.RunAsync(Check).ConfigureAwait(false);
        ProfileChecks.Run(Check);
        NetworkProfileChecks.Run(Check);
        await UdpChecks.RunAsync(Check).ConfigureAwait(false);
        if (isCi && UdpDriverChecks.IsHostedWindowsRunner)
        {
            NetworkProfileChecks.CheckHostedReader(Check);
            await UdpDriverChecks.RunAsync(Check).ConfigureAwait(false);
        }
        TestExitedIntermediateInheritance(Check);
        TestAncestorPidReusedByLeaf(Check);
        TestSingleInstanceHandoff(Check);
        StartupChecks.Run(Check);
        TestProxyDraft(Check);
        TestRelayIngressGuard(Check);

        // 2. Issue #2: Proxy deletion impact & fail-closed missing bound proxy
        TestProxyReferentialIntegrity(Check);

        // 3 & 4. Issue #3 & #4: Corrupt file preservation, atomic .bak save & DPAPI credential encryption
        TestAtomicStorageAndDpapiSecrets(Check);
        TestDefaultSettingsMigration(Check);
        TestLegacyCredentialEntropy(Check);

        // 5. Issue #5: HTTP CONNECT coalesced server-first bytes & fragmented headers over live loopback relay
        await TestHttpConnectCoalescedAndLoopbackRelayAsync(Check).ConfigureAwait(false);
        await FailoverChecks.RunAsync(Check).ConfigureAwait(false);
        await TlsProxyChecks.RunAsync(Check).ConfigureAwait(false);
        await ProbeChecks.RunAsync(Check).ConfigureAwait(false);

        // 6. Issue #6: Dual-stack separate socket attribution & remote-port verification
        TestDualStackSocketAttribution(Check);

        // 7. Issue #7: DNS TTL expiration, bounded capacity & shared-IP target safety
        TestDnsTtlAndSharedIpSafety(Check);

        // 8. Issue #8: LocalRelayServer staged rollback when second listener fails to bind
        TestRelayStagedBindRollback(Check);

        // 9. Issue #9: Bidirectional pump half-close EOF ("Closed") vs mid-stream fault ("Error")
        await TestBidirectionalPumpHalfCloseAndFaultAsync(Check).ConfigureAwait(false);

        // 10. Issue #10: Latency prober fragmented HTTP 204 acceptance vs HTTP 502 rejection + TLS SNI
        await TestProbeStatusFramingAndTlsSniAsync(Check).ConfigureAwait(false);

        // 11. UpdateService SemVer comparison, SHA-256 package integrity & HTTP Range resumable download
        TestUpdateServiceSemVerAndSha256(Check);
        await UpdateChecks.RunAsync(Check).ConfigureAwait(false);
        await TestUpdateResumableRangeDownloadAsync(Check).ConfigureAwait(false);

        // 12. Visual Process Tree: ancestry breadcrumbs, 60s ghost retention, overrides & unmanaged preview
        TestVisualProcessTreeAndGhostRetention(Check);
        TestChildDirectPreview(Check);

        // 13. Frameless window Win32 WS_MINIMIZEBOX taskbar click-to-minimize style & pure client bounds
        TestFramelessWindowTaskbarMinimizeStyle(Check);

        // 14. Persistent rolling AppLogger rotation & automatic credential redaction
        TestRollingAppLoggerAndSecretRedaction(Check);

        // Live local port scanner (+ real proxy probe outside headless CI)
        var detected = await ProxyLatencyProber.DetectLocalProxiesAsync().ConfigureAwait(false);
        Check(detected is not null, $"Local proxy port scanner completed ({detected?.Count ?? 0} active port(s))");

        if (!isCi && detected is { Count: > 0 })
        {
            var px = new ProxyServerConfig
            {
                Host = detected[0].Host,
                Port = detected[0].Port,
                Protocol = detected[0].SuggestedProtocol
            };
            var (ok, ms, msg) = await ProxyLatencyProber.ProbeAsync(px).ConfigureAwait(false);
            Check(ok && ms >= 1, $"Live post-TLS HTTP 204 probe via {px.Host}:{px.Port} -> {msg}");
        }

        Console.WriteLine(string.Join(Environment.NewLine, lines));
        return failures == 0 ? 0 : 1;
    }

    // Keep fixture-only endpoints out of real first-run configurations.
    internal static AppSettings SettingsWithTestProxy()
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        settings.Proxies = [new() { Id = "px-default", Name = "Local Proxy (7890)" }];
        settings.DefaultProxyId = settings.GetActiveProfile().DefaultProxyId = "px-default";
        return settings;
    }

    private static void TestProxyDraft(Action<bool, string> check)
    {
        var saved = new ProxyServerConfig { Host = "proxy.example", Port = 1080, Username = "demo",
            Password = "sample", EncryptedPassword = "stored", LastLatencyMs = 53 };
        var draft = saved.CloneWithoutSecrets();
        draft.Host = "PROXY.EXAMPLE";
        draft.Name = "Renamed";
        check(ProxyDraft.TryPrepare(draft, saved, null, false, "en", out _) &&
              draft.Password == saved.Password && draft.LastLatencyMs == 53,
            "A display rename and host case change preserve the stored credential and latency");
        bool Refuses(Action<ProxyServerConfig> change)
        {
            var edit = saved.DeepClone();
            change(edit);
            return !ProxyDraft.TryPrepare(edit, saved, null, false, "en", out var error) &&
                !string.IsNullOrEmpty(error) && !edit.HasPassword && edit.LastLatencyMs is null;
        }
        check(Refuses(p => p.Host = "changed.example") && Refuses(p => p.Port++) &&
              Refuses(p => p.Username = "other") && Refuses(p => p.Protocol = ProxyProtocol.Socks5),
            "Moving a proxy or changing the account cannot carry a saved credential into a probe or save");
        draft.Port = 8888;
        check(ProxyDraft.TryPrepare(draft, saved, "replacement", false, "en", out _) &&
              draft.Password == "replacement" && draft.EncryptedPassword is null && draft.LastLatencyMs is null &&
              !ProxyDraft.SameConnection(saved, draft),
            "A newly supplied credential resets stale latency and encrypted state");
        check(ProxyDraft.TryPrepare(draft, saved, null, true, "zh", out _) && !draft.HasPassword && saved.HasPassword,
            "An explicit clear only affects the draft until save");
        draft.EncryptedPassword = "untrusted-field";
        check(ProxyDraft.TryPrepare(draft, null, null, false, "zh", out _) && !draft.HasPassword,
            "Only native settings can supply stored proxy credentials");
    }

    private static void TestSingleInstanceHandoff(Action<bool, string> check)
    {
        string name = "PidRoute_SelfTest_" + Guid.NewGuid().ToString("N");
        using var ready = new ManualResetEventSlim();
        bool duplicateRejected = false, timeoutRejected = false, acquired = false;
        var contender = new Thread(() =>
        {
            using var duplicate = SingleInstance.TryAcquire(name, 0);
            duplicateRejected = duplicate is null;
            using var timedOut = SingleInstance.TryAcquire(name, 20);
            timeoutRejected = timedOut is null;
            ready.Set();
            using var elevated = SingleInstance.TryAcquire(name, 5000);
            acquired = elevated is not null;
        });
        using (var owner = SingleInstance.TryAcquire(name, 0))
        {
            check(owner is not null, "First instance owns a fresh mutex");
            contender.Start();
            ready.Wait();
        }
        contender.Join();
        check(duplicateRejected && timeoutRejected, "Duplicate and timed-out relaunch cannot bypass a live owner");
        check(acquired, "Elevation handoff can acquire the mutex after shutdown");

        string showName = name + "_show";
        using var show = new EventWaitHandle(false, EventResetMode.AutoReset, showName);
        using var initial = SingleInstance.TryEnter(name, showName, []);
        bool Enter(params string[] args)
        {
            bool rejected = false;
            var thread = new Thread(() =>
            {
                using var duplicate = SingleInstance.TryEnter(name, showName, args);
                rejected = duplicate is null;
            });
            thread.Start();
            thread.Join();
            return rejected;
        }
        check(initial is not null && Enter() && show.WaitOne(0),
            "Foreground duplicates activate the existing window before reaching elevation");
        check(Enter("--minimized") && Enter("--autostart") && Enter("--no-elevate") &&
              Enter("--relaunch") && !show.WaitOne(0),
            "Background and duplicate relaunches return quietly without activation");
    }

    private static void TestDefaultSettingsMigration(Action<bool, string> check)
    {
        string root = Path.Combine(Path.GetTempPath(), "PidRoute_MigrationTest_" + Guid.NewGuid().ToString("N"));
        // These fixtures intentionally use the old directory name to verify real upgrade inputs.
        string Legacy(string scenario) => Path.Combine(root, scenario, "Subflow", "settings.json");
        string Current(string scenario) => Path.Combine(root, scenario, "PidRoute", "settings.json");
        const string primary = """{"schemaVersion":3,"language":"en","proxies":[],"profiles":[]}""";
        const string backup = """{"schemaVersion":3,"language":"zh","proxies":[],"profiles":[]}""";
        void Write(string path, string content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
        }
        JsonSettingsStore Store(string scenario, Action<string>? warning = null) =>
            new(appDataRoot: Path.Combine(root, scenario), migrationWarning: warning);

        try
        {
            Write(Legacy("both"), primary);
            Write(Legacy("both") + ".bak", backup);
            var both = Store("both");
            check(both.SettingsFilePath == Current("both") &&
                  File.ReadAllText(Current("both")) == primary &&
                  File.ReadAllText(Current("both") + ".bak") == backup,
                "Default settings migration copies both primary and backup");
            check(both.Load().Settings.Language == "en" &&
                  File.ReadAllText(Legacy("both")) == primary &&
                  File.ReadAllText(Legacy("both") + ".bak") == backup,
                "Migration preserves language and leaves legacy files untouched");
            check(Directory.GetFiles(Path.GetDirectoryName(Current("both"))!, "*.tmp").Length == 0,
                "Successful migration leaves no temporary copy files");

            Write(Legacy("interrupted"), primary);
            Write(Legacy("interrupted") + ".bak", backup);
            Write(Current("interrupted") + ".bak", backup);
            var resumed = Store("interrupted").Load();
            check(!resumed.WasCorruptOrRecovered && resumed.Settings.Language == "en" &&
                  Store("interrupted").Load().Settings.Language == "en" &&
                  File.ReadAllText(Current("interrupted") + ".bak") == backup,
                "Interrupted migration resumes the primary copy before falling back to the older backup");

            Write(Legacy("distinct"), primary);
            Write(Legacy("distinct") + ".bak", primary);
            Write(Current("distinct") + ".bak", backup);
            check(Store("distinct").Load().Settings.Language == "zh",
                "An independent PidRoute backup wins over both legacy files");

            Write(Legacy("existing"), primary);
            Write(Current("existing"), backup);
            var existing = Store("existing");
            check(existing.SettingsFilePath == Current("existing") &&
                  File.ReadAllText(Current("existing")) == backup &&
                  !File.Exists(Current("existing") + ".bak"),
                "Existing new primary wins without copying legacy settings");

            Write(Legacy("existing-backup"), primary);
            Write(Current("existing-backup") + ".bak", backup);
            var existingBackup = Store("existing-backup");
            check(existingBackup.SettingsFilePath == Current("existing-backup") &&
                  !File.Exists(Current("existing-backup")) &&
                  File.ReadAllText(Current("existing-backup") + ".bak") == backup,
                "Existing new backup also prevents legacy migration");

            Write(Legacy("backup-only") + ".bak", primary);
            var backupOnly = Store("backup-only");
            bool copiedOnlyBackup = !File.Exists(Current("backup-only")) &&
                                    File.ReadAllText(Current("backup-only") + ".bak") == primary;
            check(copiedOnlyBackup && backupOnly.Load().Settings.Language == "en" &&
                  File.Exists(Current("backup-only")) &&
                  !File.Exists(Legacy("backup-only")) &&
                  File.ReadAllText(Legacy("backup-only") + ".bak") == primary,
                "Legacy backup alone is copied and recovered without altering the legacy directory");

            var empty = Store("empty");
            check(empty.SettingsFilePath == Current("empty") && !Directory.Exists(Path.Combine(root, "empty")),
                "No legacy settings selects the new path without creating migration files");

            Write(Legacy("custom"), primary);
            string customPath = Path.Combine(root, "custom", "custom.json");
            var custom = new JsonSettingsStore(customPath, appDataRoot: Path.Combine(root, "custom"));
            check(custom.SettingsFilePath == customPath && !File.Exists(Current("custom")) &&
                  !File.Exists(customPath),
                "Custom settings paths never trigger default-path migration");

            Write(Legacy("blocked"), primary);
            Write(Legacy("blocked") + ".bak", backup);
            File.WriteAllText(Path.GetDirectoryName(Current("blocked"))!, "blocked destination directory");
            string? warning = null;
            var blocked = Store("blocked", message => warning = message);
            check(blocked.SettingsFilePath == Legacy("blocked") &&
                  blocked.Load().Settings.Language == "en" && warning?.Contains("legacy settings path") == true &&
                  File.ReadAllText(Legacy("blocked")) == primary &&
                  File.ReadAllText(Legacy("blocked") + ".bak") == backup,
                "Migration failure logs a warning and loads legacy settings instead of defaults");

            Write(Legacy("blocked-primary"), primary);
            Write(Legacy("blocked-primary") + ".bak", backup);
            Directory.CreateDirectory(Current("blocked-primary"));
            var blockedPrimary = Store("blocked-primary", _ => { });
            check(blockedPrimary.SettingsFilePath == Legacy("blocked-primary") &&
                  !File.Exists(Current("blocked-primary") + ".bak") &&
                  Directory.GetFiles(Path.GetDirectoryName(Current("blocked-primary"))!, "*.tmp").Length == 0,
                "Failed primary publication rolls back the copied backup and cleans up temporary files");
            Directory.Delete(Current("blocked-primary"));
            var retried = Store("blocked-primary");
            check(retried.SettingsFilePath == Current("blocked-primary") &&
                  File.ReadAllText(Current("blocked-primary")) == primary,
                "Migration retries successfully after a failed primary publication");
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private static void TestLegacyCredentialEntropy(Action<bool, string> check)
    {
        if (!OperatingSystem.IsWindows())
            return;

        // Use the literal old entropy independently of the protector to catch accidental renames.
        byte[] cipher = ProtectedData.Protect(
            Encoding.UTF8.GetBytes("LegacyUpgradePassword#42"),
            Encoding.ASCII.GetBytes("Subflow.ProxyCredential.v1"),
            DataProtectionScope.CurrentUser);
        check(new DpapiCredentialProtector().Unprotect("dpapi:" + Convert.ToBase64String(cipher)) ==
              "LegacyUpgradePassword#42",
            "Saved credentials encrypted with the legacy entropy still decrypt after the rename");
    }

    private static void TestRelayIngressGuard(Action<bool, string> check)
    {
        check(RelayIngressGuard.ShouldDrop(false, false, 34010, 34010) &&
              !RelayIngressGuard.ShouldDrop(true, false, 34010, 34010) &&
              !RelayIngressGuard.ShouldDrop(false, true, 34010, 34010) &&
              !RelayIngressGuard.ShouldDrop(false, false, 443, 34010) &&
              !RelayIngressGuard.ShouldDrop(false, false, 0, 0),
            "Relay ingress guard drops only non-loopback inbound TCP to the active relay port (IPv4/IPv6)");
    }

    private static void TestAncestorPidReusedByLeaf(Action<bool, string> check)
    {
        var store = new ProcessAncestryStore();
        var ide = new ProcessMetadata { Pid = 100, CreationFileTime = 10, ProcessName = "Code.exe" };
        var shell = new ProcessMetadata { Pid = 200, ParentPid = 100, CreationFileTime = 20, ProcessName = "cmd.exe" };
        var git = new ProcessMetadata { Pid = 100, ParentPid = 200, CreationFileTime = 50, ProcessName = "git.exe" };
        store.Observe(ide, 0);
        store.Observe(shell, 0);
        store.Retire(ide.Pid, 1, 30, exactExitTime: true);
        store.Observe(git, 2);
        store.Prune(new HashSet<uint> { git.Pid, shell.Pid }, 3, 60);
        var block = new AppRule { ProcessName = "Code.exe", IncludeSpawned = true, Action = RuleAction.Block };
        var direct = new AppRule { ProcessName = "git.exe", Action = RuleAction.Direct };
        var matcher = new ProcessRuleMatcher();
        var trees = new RuleProcessTreeService();
        var routed = matcher.Evaluate(git.Pid, [block], store.GetLive, parentLookup: store.GetParent);
        var tree = trees.BuildRuleTrees([block], [shell, git], [], 4, parentLookup: store.GetParent);
        var leaf = tree[block.Id].Roots.Single().Children.Single().Children.Single();
        check(routed.Action == RuleAction.Block && routed.LeafProcess == git &&
              routed.FormatAncestryBreadcrumb() == "Code.exe ▸ cmd.exe ▸ git.exe" &&
              leaf.Status == ProcessTreeNodeStatus.Inherited && leaf.EffectiveAction == "Block",
            "A descendant reusing an exited ancestor PID inherits Block in routing and UI");
        var overridden = trees.BuildRuleTrees([block, direct], [shell, git], [], 5, parentLookup: store.GetParent);
        var exempt = overridden[block.Id].Roots.Single().Children.Single().Children.Single();
        check(matcher.Evaluate(git.Pid, [block, direct], store.GetLive, parentLookup: store.GetParent).MatchedRule == direct &&
              exempt.Status == ProcessTreeNodeStatus.Overridden && exempt.EffectiveAction == "Direct",
            "A leaf-specific exemption wins even when a historical ancestor shares its PID");
    }

    private static void TestExitedIntermediateInheritance(Action<bool, string> check)
    {
        var ide = new ProcessMetadata { Pid = 100, CreationFileTime = 10, ProcessName = "Code.exe" };
        var shell = new ProcessMetadata { Pid = 200, ParentPid = 100, CreationFileTime = 20, ProcessName = "cmd.exe" };
        var git = new ProcessMetadata { Pid = 300, ParentPid = 200, CreationFileTime = 30, ProcessName = "git.exe" };
        var rule = new AppRule { ProcessName = "Code.exe", MatchScope = RuleMatchScope.ProcessName, IncludeSpawned = true, Action = RuleAction.Proxy };
        var store = new ProcessAncestryStore();
        foreach (var meta in new[] { ide, shell, git }) store.Observe(meta, 0);
        store.Retire(shell.Pid, 1, 40);
        var matcher = new ProcessRuleMatcher();
        var eval = matcher.Evaluate(git.Pid, [rule], store.GetLive, parentLookup: store.GetParent);
        check(eval.MatchedRule == rule, "Exited intermediate: IDE -> cmd (exited) -> git still inherits");

        var python = new ProcessMetadata { Pid = 400, ParentPid = 300, CreationFileTime = 35, ProcessName = "python.exe" };
        store.Observe(python, 1);
        store.Retire(git.Pid, 2, 40);
        store.Prune(new HashSet<uint> { 100, 400 }, 120_000, 50);
        check(matcher.Evaluate(400, [rule], store.GetLive, parentLookup: store.GetParent).MatchedRule == rule,
            "Two exited intermediates remain referenced beyond the 60-second grace period");

        var reused = new ProcessMetadata { Pid = 200, CreationFileTime = 60, ProcessName = "other.exe" };
        store.Observe(reused, 120_000);
        check(store.GetParent(200, 30) == shell &&
              matcher.Evaluate(400, [rule], store.GetLive, parentLookup: store.GetParent).MatchedRule == rule,
            "Reused live PID resolves to the older matching tombstone");
        check(store.GetParent(200, 50) is null,
            "A child created after an observed exit cannot inherit through the old PID instance");
        store.Retire(200, 120_001, 80);
        var newest = new ProcessMetadata { Pid = 200, CreationFileTime = 90, ProcessName = "new.exe" };
        store.Observe(newest, 120_002);
        check(store.GetParent(200, 30) == shell && store.GetParent(200, 70) == reused &&
              store.GetParent(200, 0) is null,
            "Multiple PID generations select the correct tombstone; unknown child identity is rejected");
        var missing = new ProcessAncestryStore();
        missing.Observe(new ProcessMetadata { Pid = 200, CreationFileTime = 60, ProcessName = "Code.exe" }, 0);
        missing.Observe(git, 0);
        check(matcher.Evaluate(300, [rule], missing.GetLive, parentLookup: missing.GetParent).MatchedRule is null,
            "Reused PID without matching tombstone does not inherit");
        check(matcher.Evaluate(0, [rule], missing.GetLive).Action == RuleAction.Direct &&
              matcher.Evaluate(999, [rule], missing.GetLive) is { Action: RuleAction.Direct, IsUnknownProcess: true },
            "PID zero and failed leaf lookup remain Direct");
        var replaced = new ProcessAncestryStore();
        replaced.Observe(shell, 0);
        replaced.Observe(reused, 1);
        check(replaced.GetLive(200) == reused && replaced.GetParent(200, 30) == shell,
            "Observing a new live identity tombstones the previous PID occupant");

        var direct = new AppRule { ProcessName = "python.exe", MatchScope = RuleMatchScope.ProcessName, Action = RuleAction.Direct };
        check(matcher.Evaluate(400, [direct, rule], store.GetLive, parentLookup: store.GetParent).MatchedRule == direct,
            "Explicit Direct exemption still wins over retained ancestry");
        var directShell = new AppRule { ProcessName = "cmd.exe", MatchScope = RuleMatchScope.ProcessName, Action = RuleAction.Direct };
        check(matcher.Evaluate(400, [directShell, rule], store.GetLive, parentLookup: store.GetParent).MatchedRule == directShell,
            "An exited intermediate's Direct rule still wins over a more distant Proxy rule");

        var trees = new RuleProcessTreeService();
        trees.RecordInterceptedActivity(rule, [ide, shell, git, python], python, 0);
        var tree = trees.BuildRuleTrees([rule], [ide, newest, python], [], 120_003, parentLookup: store.GetParent)[rule.Id];
        check(tree.ActiveProcessCount == 2 &&
              tree.Roots.Single().Children.Single().Children.Single().Children.Single() is
                  { Pid: 400, Status: ProcessTreeNodeStatus.Inherited, IsExited: false },
            "UI retains a long-lived orphan under its rule after the ghost window, including reused PIDs");

        var depthStore = new ProcessAncestryStore();
        depthStore.Observe(ide, 0);
        uint parent = ide.Pid;
        for (uint depth = 1; depth <= 7; depth++)
        {
            var child = new ProcessMetadata { Pid = 500 + depth, ParentPid = parent, CreationFileTime = 10 + depth, ProcessName = "child.exe" };
            depthStore.Observe(child, 0);
            parent = child.Pid;
        }
        for (uint pid = 501; pid <= 505; pid++) depthStore.Retire(pid, 1, 1000);
        check(matcher.Evaluate(506, [rule], depthStore.GetLive, parentLookup: depthStore.GetParent).MatchedRule == rule &&
              matcher.Evaluate(507, [rule], depthStore.GetLive, parentLookup: depthStore.GetParent).MatchedRule is null,
            "Retained ancestry preserves the six-level limit");

        var expiring = new ProcessAncestryStore();
        expiring.Observe(shell, 0);
        expiring.Retire(200, 0, 40);
        expiring.Prune(new HashSet<uint>(), 60_000, 50);
        check(expiring.TombstoneCount == 1, "Unreferenced tombstone survives the grace period");
        expiring.Prune(new HashSet<uint>(), 60_001, 50);
        check(expiring.TombstoneCount == 0, "Unreferenced tombstone expires after grace");
        store.Prune(new HashSet<uint>(), 120_003, 100);
        for (long now = 180_004; now <= 420_008; now += 60_001)
            store.Prune(new HashSet<uint>(), now, 100);
        check(store.TombstoneCount == 0, "Retained chains eventually expire when all descendants exit");
        var bounded = new ProcessAncestryStore(capacity: 2);
        for (uint pid = 100; pid < 110; pid++)
        {
            bounded.Observe(new ProcessMetadata { Pid = pid, CreationFileTime = pid }, pid);
            bounded.Retire(pid, pid, 200);
        }
        check(bounded.TombstoneCount == 2, "Tombstone capacity is a hard bound");
        var racing = new ProcessAncestryStore();
        racing.Observe(new ProcessMetadata { Pid = 50, CreationFileTime = 100 }, 0);
        racing.Observe(new ProcessMetadata { Pid = 51, CreationFileTime = 210 }, 0);
        racing.Prune(new HashSet<uint>(), 1, 220, snapshotStartFileTime: 200);
        check(racing.GetLive(50) is null && racing.GetLive(51) is not null,
            "Snapshot pruning keeps a process that started after the snapshot began");

        const long t0 = 1_000_000_000L;
        const long sec = 10_000_000L; // 1 second in 100-ns FILETIME units
        var paused = new ProcessAncestryStore();
        var prePauseShell = new ProcessMetadata { Pid = 200, ParentPid = 100, CreationFileTime = t0, ProcessName = "cmd.exe" };
        paused.Observe(ide, 0, t0);
        paused.Observe(prePauseShell, 0, t0);
        // Active polling confirms PID 200 alive through t0 + 10s, then engine pauses for 10 minutes.
        paused.Prune(new HashSet<uint> { 100, 200 }, 10_000, t0 + 10 * sec, snapshotStartFileTime: t0 + 10 * sec);
        var prePauseChild = new ProcessMetadata { Pid = 301, ParentPid = 200, CreationFileTime = t0 + 9 * sec, ProcessName = "git.exe" };
        var midPauseOrphan = new ProcessMetadata { Pid = 302, ParentPid = 200, CreationFileTime = t0 + 300 * sec, ProcessName = "node.exe" };
        paused.Observe(prePauseChild, 10_000, t0 + 10 * sec);
        // Resume snapshot at t0 + 600s finds PID 200 exited and midPauseOrphan alive from an unobserved PID reuse.
        paused.Observe(midPauseOrphan, 600_000, t0 + 600 * sec);
        paused.Prune(new HashSet<uint> { 100, 301, 302 }, 600_000, t0 + 600 * sec, snapshotStartFileTime: t0 + 600 * sec);
        check(matcher.Evaluate(301, [rule], paused.GetLive, parentLookup: paused.GetParent).MatchedRule == rule &&
              matcher.Evaluate(302, [rule], paused.GetLive, parentLookup: paused.GetParent).MatchedRule is null,
            "Paused/unobserved polling gap caps inferred exit time so unobserved PID reuse cannot inherit");
        Parallel.For(0, 500, i =>
        {
            uint pid = (uint)(1000 + i);
            bounded.Observe(new ProcessMetadata { Pid = pid, CreationFileTime = pid }, i);
            bounded.GetParent(200, 30);
            bounded.Retire(pid, i, 2000);
        });
        check(bounded.TombstoneCount <= 2, "Concurrent tombstone reads and writes remain bounded");
    }

    private static unsafe (int Addr, int Ip4, int Ip6, int Tcp, int Udp) GetStructSizes() => (
        sizeof(WinDivertNative.WINDIVERT_ADDRESS),
        sizeof(WinDivertNative.WINDIVERT_IPHDR),
        sizeof(WinDivertNative.WINDIVERT_IPV6HDR),
        sizeof(WinDivertNative.WINDIVERT_TCPHDR),
        sizeof(WinDivertNative.WINDIVERT_UDPHDR)
    );

    private static void TestUpdateServiceSemVerAndSha256(Action<bool, string> check)
    {
        bool semVerOk = UpdateService.IsNewerVersion("0.3.2", "v0.3.3") &&
                        UpdateService.IsNewerVersion("0.3.3", "v0.4.0-rc1") &&
                        !UpdateService.IsNewerVersion("0.3.3", "v0.3.3") &&
                        !UpdateService.IsNewerVersion("0.3.10", "v0.3.2");
        check(semVerOk, "UpdateService compares semantic versions accurately across tags and multi-digit patches");

        string tmpPkg = Path.Combine(Path.GetTempPath(), "PidRoute_UpdVerify_" + Guid.NewGuid().ToString("N")[..8] + ".bin");
        try
        {
            byte[] payload = Encoding.UTF8.GetBytes("pidroute-verified-update-payload");
            File.WriteAllBytes(tmpPkg, payload);
            string expectedHex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(payload)).ToLowerInvariant();

            bool validAccepted = UpdateService.VerifyFileSha256(tmpPkg, "sha256:" + expectedHex);
            File.WriteAllBytes(tmpPkg, Encoding.UTF8.GetBytes("tampered-payload"));
            bool tamperRejected = !UpdateService.VerifyFileSha256(tmpPkg, "sha256:" + expectedHex);

            check(validAccepted && tamperRejected,
                "UpdateService verifies SHA-256 package digests and rejects tampered update payloads");
        }
        finally
        {
            try { if (File.Exists(tmpPkg)) File.Delete(tmpPkg); } catch { }
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern int GetWindowLong(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    private static void TestFramelessWindowTaskbarMinimizeStyle(Action<bool, string> check)
    {
        const int GWL_STYLE = -16;
        const int WS_MINIMIZEBOX = 0x00020000;
        const int WS_SYSMENU = 0x00080000;
        const int WM_SYSCOMMAND = 0x0112;
        const int SC_MINIMIZE = 0xF020;

        string dummySnapDir = Path.Combine(Path.GetTempPath(), "PidRoute_StyleCheck_" + Guid.NewGuid().ToString("N")[..8]);
        using var form = new MainForm(forceAutoStart: false, startMinimized: false, screenshotDir: dummySnapDir, demoMode: true);
        IntPtr hwnd = form.Handle;
        int style = GetWindowLong(hwnd, GWL_STYLE);
        bool hasMinAndSysMenu = (style & WS_MINIMIZEBOX) != 0 && (style & WS_SYSMENU) != 0;
        bool pureClientArea = form.ClientSize == form.Size;

        var hostWork = Screen.FromHandle(hwnd).WorkingArea;
        var initialBounds = form.Bounds;
        int leftMargin = initialBounds.Left - hostWork.Left;
        int rightMargin = hostWork.Right - initialBounds.Right;
        int topMargin = initialBounds.Top - hostWork.Top;
        int bottomMargin = hostWork.Bottom - initialBounds.Bottom;
        bool centeredOnHostDisplay = leftMargin >= 0 && rightMargin >= 0 && topMargin >= 0 && bottomMargin >= 0 &&
                                     Math.Abs(leftMargin - rightMargin) <= 1 &&
                                     Math.Abs(topMargin - bottomMargin) <= 1;

        SendMessage(hwnd, WM_SYSCOMMAND, new IntPtr(SC_MINIMIZE), IntPtr.Zero);
        bool minimizedViaSysCommand = form.WindowState == FormWindowState.Minimized;

        // Verify cross-thread SendReply from an MTA background thread never throws WebView2 STA InvalidOperationException
        bool backgroundSendReplySafe = true;
        try
        {
            Task.Run(() => form.SendReply("updateProgress", new { percent = 42, stage = "downloading" }))
                .GetAwaiter().GetResult();
        }
        catch
        {
            backgroundSendReplySafe = false;
        }

        check(hasMinAndSysMenu && pureClientArea && minimizedViaSysCommand && backgroundSendReplySafe,
            "Frameless MainForm supports Win32 taskbar SC_MINIMIZE and thread-safe background SendReply");

        // Verify High-DPI laptop & multi-monitor centering + off-screen rescue
        var scenarios = new (Rectangle Work, int Dpi)[]
        {
            (new Rectangle(0, 0, 3840, 2088), 144),        // 4K desktop @ 150%
            (new Rectangle(0, 0, 1920, 1008), 144),        // 1080p laptop @ 150%
            (new Rectangle(0, 0, 2560, 1516), 168),        // 2.5K laptop @ 175%
            (new Rectangle(0, 0, 2560, 1504), 192),        // 2.5K laptop @ 200%
            (new Rectangle(0, 0, 1366, 720), 120),         // Compact laptop @ 125%
            (new Rectangle(-1920, -1040, 1920, 1040), 96)  // Negative-origin secondary display @ 100%
        };

        bool matrixCenteredAndProportional = scenarios.All(s =>
        {
            var layout = MainForm.CalculateCenteredLayout(s.Work, s.Dpi);
            var b = layout.Bounds;
            int lm = b.Left - s.Work.Left;
            int rm = s.Work.Right - b.Right;
            int tm = b.Top - s.Work.Top;
            int bm = s.Work.Bottom - b.Bottom;
            return b.Width >= layout.MinimumSize.Width &&
                   b.Height >= layout.MinimumSize.Height &&
                   b.Width <= (int)Math.Round(s.Work.Width * 0.84) &&
                   b.Height <= (int)Math.Round(s.Work.Height * 0.84) &&
                   lm >= 0 && rm >= 0 && tm >= 0 && bm >= 0 &&
                   Math.Abs(lm - rm) <= 1 && Math.Abs(tm - bm) <= 1;
        });

        var laptopWork = new Rectangle(0, 0, 1920, 1008);
        var laptopLayout = MainForm.CalculateCenteredLayout(laptopWork, 144);
        var rescued = MainForm.ClampOrRecenterBounds(
            new Rectangle(3100, 1200, 1710, 1110),
            laptopWork,
            laptopLayout.MinimumSize,
            laptopLayout.Bounds.Size);
        bool rescueCentered = rescued == laptopLayout.Bounds;

        check(centeredOnHostDisplay && matrixCenteredAndProportional && rescueCentered,
            $"High-DPI window layout centers accurately across laptop/4K displays (host Bounds={initialBounds} @ {form.DeviceDpi} DPI in {hostWork})");
    }

    private static void TestRollingAppLoggerAndSecretRedaction(Action<bool, string> check)
    {
        string logDir = Path.Combine(Path.GetTempPath(), "PidRoute_LogTest_" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var logger = new AppLogger(logDir, maxFileBytes: 4096, maxArchiveCount: 2);
            logger.Warn("Auth test http://alice:superSecret123@10.0.0.5:8080 and Proxy-Authorization: Basic dXNlcjpwYXNz and dpapi:AQAAANCMnd8BFdER");

            logger.Info(@"[Relay:DemoOffice] demo.exe -> [2001:db8::1]:443 C:\Users\DemoPerson");
            logger.Error(@"Verify failed on C:\Users\DemoPerson\Temp\pkg.exe: CryptographicException SHA-256 mismatch (via 127.0.0.1:7897 FileVersion 0.4.5.0)");
            string bundle = logger.ExportDiagnosticBundle("0.4.7", isAdmin: false, isEngineRunning: false);
            bool redactedOk = !bundle.Contains("superSecret123", StringComparison.Ordinal) &&
                              !bundle.Contains("dXNlcjpwYXNz", StringComparison.Ordinal) &&
                              !bundle.Contains("AQAAANCMnd8BFdER", StringComparison.Ordinal) &&
                              bundle.Contains("http://***@", StringComparison.Ordinal) &&
                              !new[] { "alice", "10.0.0.5", "DemoOffice", "DemoPerson", "2001:db8" }.Any(x => bundle.Contains(x)) &&
                              bundle.Contains("CryptographicException SHA-256 mismatch", StringComparison.Ordinal) &&
                              bundle.Contains("127.0.0.1:7897", StringComparison.Ordinal) &&
                              bundle.Contains("FileVersion 0.4.5.0", StringComparison.Ordinal) &&
                              bundle.Contains("dpapi:***", StringComparison.Ordinal);

            var boundary = new AppLogger(Path.Combine(logDir, "boundary"));
            boundary.Warn(new string('x', AppLogger.MaxSingleEntryChars - 46) +
                " socks5://demo:dummyOnly123" + new string('A', 50) + "@localhost");
            string oldLine = "socks5://demo:dummyOnly123 ...[truncated]";
            string[] outputs = { boundary.GetRecentMemoryLines().Single(),
                File.ReadAllText(boundary.ActiveLogFilePath),
                boundary.ExportDiagnosticBundle("0.4.7", false, false),
                AppLogger.RedactForExport(oldLine) };
            check(outputs.All(s => !s.Contains("dummyOnly123") && !s.Contains("demo:")),
                "Credentials crossing the truncation boundary stay out of memory, disk and exports");

            string[] paths = { @"C:\Users\Demo Person\Private Folder\settings.json",
                @"C:\Users\张 三\PidRoute\pidroute.log", @"\\fileserver\Private Share\profile.json",
                @"""C:\Program Files (x86)\PidRoute\App.exe""", @"'\\server\My Share\app.log'",
                @"D:/Build Artifacts/a.zip" };
            check(paths.All(p => AppLogger.RedactForExport("Failed " + p + ": access denied") ==
                "Failed [path]: access denied"), "Spaced, quoted, Unicode and UNC paths keep trailing errors");

            string hosts = AppLogger.RedactForExport("Server=192.0.2.1 Resolver=203.0.113.9:443");
            string versions = "FileVersion 0.4.7.0 Version=1.2.3.4 ver=9.8.7.6 127.0.0.1:7890";
            check(hosts == "Server=[ip] Resolver=[ip]:443" &&
                AppLogger.RedactForExport(versions) == versions,
                "Only complete version fields exempt dotted quads from address redaction");

            // Write > 12 KB to trigger rotation across pidroute.log, pidroute.1.log, pidroute.2.log (and cap pidroute.3.log)
            logger.Info(new string('x', 5500));
            bool memBounded = logger.GetRecentMemoryLines(5).All(l => l.Length <= AppLogger.MaxSingleEntryChars + 64);
            check(new FileInfo(logger.ActiveLogFilePath).Length <= 4096 && memBounded,
                "Single oversized log entry stays within both disk and memory IPC bounds");
            string payloadLine = new string('x', 420);
            for (int i = 0; i < 35; i++)
                logger.Info($"Rolling entry #{i} {payloadLine}");

            // Force one exact rollover so pidroute.log has 1 line while pidroute.1.log holds preceding entries
            string postRollBundle = logger.ExportDiagnosticBundle("0.4.7", isAdmin: false, isEngineRunning: false);
            bool crossArchiveExportOk = postRollBundle.Contains("Rolling entry #34", StringComparison.Ordinal) &&
                                        postRollBundle.Contains("Rolling entry #28", StringComparison.Ordinal);

            bool activeExists = File.Exists(Path.Combine(logDir, "pidroute.log"));
            bool arch1Exists = File.Exists(Path.Combine(logDir, "pidroute.1.log"));
            bool arch2Exists = File.Exists(Path.Combine(logDir, "pidroute.2.log"));
            bool arch3Absent = !File.Exists(Path.Combine(logDir, "pidroute.3.log"));

            check(redactedOk && crossArchiveExportOk && activeExists && arch1Exists && arch2Exists && arch3Absent,
                "AppLogger redacts PII without swallowing trailing errors and stitches rolled log archives on export");
        }
        finally
        {
            try { if (Directory.Exists(logDir)) Directory.Delete(logDir, recursive: true); } catch { }
        }
    }

    private static async Task TestUpdateResumableRangeDownloadAsync(Action<bool, string> check)
    {
        byte[] fullPayload = new byte[12_288];
        for (int i = 0; i < fullPayload.Length; i++)
            fullPayload[i] = (byte)((i * 31 + 17) & 0xFF);

        string expectedSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fullPayload)).ToLowerInvariant();
        string stageDir = Path.Combine(Path.GetTempPath(), "PidRoute_RangeTest_" + Guid.NewGuid().ToString("N")[..8]);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        int requestCount = 0;
        bool sawValidRangeHeader = false;

        var serverTask = Task.Run(async () =>
        {
            while (requestCount < 2)
            {
                using var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                requestCount++;
                using var ns = client.GetStream();

                // Read HTTP request headers
                var reqBuf = new List<byte>(512);
                byte[] one = new byte[1];
                while (reqBuf.Count < 8192)
                {
                    int r = await ns.ReadAsync(one).ConfigureAwait(false);
                    if (r <= 0) break;
                    reqBuf.Add(one[0]);
                    int c = reqBuf.Count;
                    if (c >= 4 && reqBuf[c - 4] == '\r' && reqBuf[c - 3] == '\n' && reqBuf[c - 2] == '\r' && reqBuf[c - 1] == '\n')
                        break;
                }

                string reqText = Encoding.ASCII.GetString(reqBuf.ToArray());
                if (requestCount == 1)
                {
                    // Attempt 1: advertise 12288 bytes, write 5000 bytes, then drop TCP connection mid-stream!
                    string hdr = $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {fullPayload.Length}\r\nConnection: close\r\n\r\n";
                    await ns.WriteAsync(Encoding.ASCII.GetBytes(hdr)).ConfigureAwait(false);
                    await ns.WriteAsync(fullPayload.AsMemory(0, 5000)).ConfigureAwait(false);
                    await ns.FlushAsync().ConfigureAwait(false);
                }
                else
                {
                    // Attempt 2: verify Range: bytes=5000- header and respond 206 Partial Content with remaining 7288 bytes
                    sawValidRangeHeader = reqText.Contains("Range: bytes=5000-", StringComparison.OrdinalIgnoreCase);
                    int rem = fullPayload.Length - 5000;
                    string hdr = $"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 5000-{fullPayload.Length - 1}/{fullPayload.Length}\r\nContent-Length: {rem}\r\nConnection: close\r\n\r\n";
                    await ns.WriteAsync(Encoding.ASCII.GetBytes(hdr)).ConfigureAwait(false);
                    await ns.WriteAsync(fullPayload.AsMemory(5000, rem)).ConfigureAwait(false);
                    await ns.FlushAsync().ConfigureAwait(false);
                }
            }
        });

        try
        {
            // Point preferredProxy to the loopback HTTP server itself (acting as HTTP proxy for plain http:// target)
            var proxyCfg = new ProxyServerConfig
            {
                Host = "127.0.0.1",
                Port = port,
                Protocol = ProxyProtocol.Http
            };
            var upd = new UpdateCheckResult(
                Ok: true,
                HasUpdate: true,
                CurrentVersion: "0.4.0",
                LatestVersion: "0.4.1",
                ReleaseUrl: "https://github.com/Zia6/pidroute/releases/tag/v0.4.1",
                ReleaseNotes: "",
                AssetName: "PidRoute-Setup-v0.4.1-x64.exe",
                AssetDownloadUrl: $"http://127.0.0.1:{port}/PidRoute-Setup-v0.4.1-x64.exe",
                AssetSizeBytes: fullPayload.Length,
                ExpectedSha256: expectedSha,
                IsInstalledEdition: true);

            string verifiedFile = await UpdateService.DownloadAndVerifyUpdateAsync(
                upd,
                proxyCfg,
                onProgressPercent: null,
                ct: CancellationToken.None,
                customStageDir: stageDir).ConfigureAwait(false);

            await serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

            bool ok = requestCount == 2 &&
                      sawValidRangeHeader &&
                      File.Exists(verifiedFile) &&
                      UpdateService.VerifyFileSha256(verifiedFile, expectedSha);
            check(ok, "UpdateService automatically resumes interrupted proxy downloads via HTTP 206 Range and verifies SHA-256");
        }
        finally
        {
            listener.Stop();
            try { if (Directory.Exists(stageDir)) Directory.Delete(stageDir, recursive: true); } catch { }
        }
    }

    private static void TestChildDirectPreview(Action<bool, string> check)
    {
        var profile = new RoutingProfile
        {
            Rules = [
                new AppRule { DisplayName = "Tools", ProcessName = "git.exe", Action = RuleAction.Proxy },
                new AppRule { DisplayName = "Tools", ExecutablePath = @"C:\bin\git.exe", Action = RuleAction.Block,
                    Enabled = false, IncludeSpawned = false }
            ]
        };
        var plan = ChildDirectPlan.Describe(profile, "C:/Bin/Git.exe", "git.exe");
        check(plan.ExistingRuleId == profile.Rules[1].Id && plan.ExistingAction == RuleAction.Block &&
              plan.ExistingEnabled == false && !plan.IncludeSpawned && !profile.Rules[1].Enabled,
            "Preview finds the disabled path rule without changing it or the same-named process rule");

        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var json = JsonSerializer.Serialize(plan, options);
        var reviewed = JsonSerializer.Deserialize<ChildDirectPlan>(json, options);
        var candidate = profile.DeepClone();
        var applied = plan.ApplyTo(candidate, "git.exe", "Git", null);
        check(reviewed == plan && applied.Id == plan.ExistingRuleId && applied.Enabled && !applied.IncludeSpawned &&
              applied.Action == RuleAction.Direct && candidate.Rules[0] == applied && candidate.Rules.Count == 2 &&
              candidate.Rules[1].Action == RuleAction.Proxy && profile.Rules[1].Action == RuleAction.Block,
            "Confirmed path change matches its preview, reuses the right rule and preserves child scope");

        var byName = ChildDirectPlan.Describe(profile, "", "node.exe");
        var newRule = byName.ApplyTo(candidate, "node.exe", "Node", null);
        check(byName.Scope == RuleMatchScope.ProcessName && byName.ExistingRuleId is null &&
              newRule is { ExecutablePath: null, ProcessName: "node.exe", IncludeSpawned: true, Action: RuleAction.Direct },
            "Missing path previews a name rule including child processes");

        profile.Rules[1].IncludeSpawned = true;
        bool changed = reviewed != ChildDirectPlan.Describe(profile, plan.Target, "git.exe");
        profile.Rules[1].IncludeSpawned = false;
        profile.Id = "another-profile";
        check(changed && reviewed != ChildDirectPlan.Describe(profile, plan.Target, "git.exe"),
            "Switching profile or changing child scope invalidates the original preview");
    }

    private static void TestVisualProcessTreeAndGhostRetention(Action<bool, string> check)
    {
        var matcher = new ProcessRuleMatcher();
        var treeSvc = new RuleProcessTreeService(matcher, ghostRetentionMs: 60_000);

        var exemptOllamaRule = new AppRule
        {
            Id = "r-exempt-ollama",
            DisplayName = "Ollama Direct",
            MatchScope = RuleMatchScope.ExactPath,
            ProcessName = "ollama.exe",
            ExecutablePath = @"C:\Apps\Ollama\ollama.exe",
            Action = RuleAction.Direct,
            IncludeSpawned = true,
            Enabled = true
        };

        var ideRule = new AppRule
        {
            Id = "r-ide",
            DisplayName = "AI IDE",
            MatchScope = RuleMatchScope.ExactPath,
            ProcessName = "Code.exe",
            ExecutablePath = @"C:\Apps\IDE\Code.exe",
            Action = RuleAction.Proxy,
            IncludeSpawned = true,
            Enabled = true
        };

        var mainOnlyRule = new AppRule
        {
            Id = "r-db",
            DisplayName = "DB Client",
            MatchScope = RuleMatchScope.ExactPath,
            ProcessName = "db.exe",
            ExecutablePath = @"C:\Apps\DB\db.exe",
            Action = RuleAction.Direct,
            IncludeSpawned = false,
            Enabled = true
        };

        var rules = new List<AppRule> { exemptOllamaRule, ideRule, mainOnlyRule };

        var codeRoot = new ProcessMetadata { Pid = 1000, ParentPid = 400, CreationFileTime = 100, ProcessName = "Code.exe", FullPath = @"C:\Apps\IDE\Code.exe" };
        var codeHelper = new ProcessMetadata { Pid = 1010, ParentPid = 1000, CreationFileTime = 110, ProcessName = "Code.exe", FullPath = @"C:\Apps\IDE\Code.exe" };
        var pwsh = new ProcessMetadata { Pid = 1100, ParentPid = 1000, CreationFileTime = 120, ProcessName = "pwsh.exe", FullPath = @"C:\Program Files\PowerShell\7\pwsh.exe" };
        var python = new ProcessMetadata { Pid = 1200, ParentPid = 1100, CreationFileTime = 130, ProcessName = "python.exe", FullPath = @"C:\Python\python.exe" };
        var gitGhost = new ProcessMetadata { Pid = 1300, ParentPid = 1100, CreationFileTime = 140, ProcessName = "git-remote-https.exe", FullPath = @"C:\Git\git-remote-https.exe" };
        var ollama = new ProcessMetadata { Pid = 1400, ParentPid = 1000, CreationFileTime = 150, ProcessName = "ollama.exe", FullPath = @"C:\Apps\Ollama\ollama.exe" };
        var dbRoot = new ProcessMetadata { Pid = 2000, ParentPid = 400, CreationFileTime = 200, ProcessName = "db.exe", FullPath = @"C:\Apps\DB\db.exe" };
        var dbSshChild = new ProcessMetadata { Pid = 2100, ParentPid = 2000, CreationFileTime = 210, ProcessName = "ssh.exe", FullPath = @"C:\Windows\System32\OpenSSH\ssh.exe" };

        var allLookup = new Dictionary<uint, ProcessMetadata>
        {
            [1000] = codeRoot, [1010] = codeHelper, [1100] = pwsh, [1200] = python,
            [1300] = gitGhost, [1400] = ollama, [2000] = dbRoot, [2100] = dbSshChild
        };

        var pyEval = matcher.Evaluate(1200, rules, pid => allLookup.GetValueOrDefault(pid));
        var rootEval = matcher.Evaluate(1000, rules, pid => allLookup.GetValueOrDefault(pid));
        check(pyEval.FormatAncestryBreadcrumb() == "Code.exe ▸ pwsh.exe ▸ python.exe" &&
              rootEval.FormatAncestryBreadcrumb() is null,
            "ProcessRuleMatcher formats multi-hop subprocess ancestry breadcrumbs accurately");

        var gitEval = matcher.Evaluate(1300, rules, pid => allLookup.GetValueOrDefault(pid));
        treeSvc.RecordInterceptedActivity(gitEval.MatchedRule, gitEval.AncestryChain, gitEval.LeafProcess, nowTickMs: 10_000);

        var conns = new[]
        {
            new ConnectionRecord
            {
                Id = 1,
                Pid = 1300,
                ProcessCreationFileTime = 140,
                ProcessName = "git-remote-https.exe",
                MatchedRuleId = ideRule.Id,
                Host = "github.com (140.82.113.4)",
                DestinationPort = 443,
                BytesSent = 1200,
                BytesReceived = 8800
            }
        };

        // Simulate git-remote-https.exe exited 12 seconds ago while other processes remain live
        var liveAt22s = new List<ProcessMetadata> { codeRoot, codeHelper, pwsh, python, ollama, dbRoot, dbSshChild };
        var treesAt22s = treeSvc.BuildRuleTrees(rules, liveAt22s, conns, nowTickMs: 22_000);

        var ideTree = treesAt22s[ideRule.Id];
        bool singleTopRoot = ideTree.Roots.Count == 1 && ideTree.Roots[0].Pid == 1000;
        var pwshView = ideTree.Roots[0].Children.FirstOrDefault(c => c.Pid == 1100);
        var ghostView = pwshView?.Children.FirstOrDefault(c => c.Pid == 1300);
        var ollamaView = ideTree.Roots[0].Children.FirstOrDefault(c => c.Pid == 1400);
        var dbTree = treesAt22s[mainOnlyRule.Id];
        var unmanagedSshView = dbTree.Roots.FirstOrDefault()?.Children.FirstOrDefault(c => c.Pid == 2100);

        check(ollamaView?.OverriddenByRuleId == exemptOllamaRule.Id &&
              pwshView?.OverriddenByRuleId == null && unmanagedSshView?.OverriddenByRuleId == null,
            "Only an overridden process links to the winning rule by its stable ID");

        check(singleTopRoot &&
              ideTree.ActiveProcessCount == 4 && // CodeRoot, CodeHelper, pwsh, python
              ideTree.GhostProcessCount == 1 &&
              ideTree.OverriddenChildCount == 1 &&
              ghostView is { IsExited: true, ExitedAgoSeconds: 12, ConnectionCount: 1, LastHost: "github.com:443" } &&
              ollamaView is { Status: ProcessTreeNodeStatus.Overridden, EffectiveAction: "Direct", OverriddenByRuleName: "Ollama Direct" } &&
              unmanagedSshView is { Status: ProcessTreeNodeStatus.Unmanaged, EffectiveAction: "Direct" },
            "RuleProcessTreeService groups self-spawned roots, retains 60s exited ghosts, and marks overridden/unmanaged children");

        // Advance past 60s retention window -> exited ghost must be evicted automatically
        var treesAt75s = treeSvc.BuildRuleTrees(rules, liveAt22s, conns, nowTickMs: 75_000);
        var ideTreeAfterExpiry = treesAt75s[ideRule.Id];
        var pwshAfterExpiry = ideTreeAfterExpiry.Roots[0].Children.FirstOrDefault(c => c.Pid == 1100);
        check(ideTreeAfterExpiry.GhostProcessCount == 0 &&
              (pwshAfterExpiry?.Children.All(c => c.Pid != 1300) ?? false),
            "RuleProcessTreeService evicts exited ghost subprocesses once 60-second retention window expires");

        var tracker = new ProcessTreeTracker(matcher);
        var osLive = tracker.SnapshotLiveProcesses();
        check(osLive.Count > 0 && osLive.All(p => p.Pid > 4 && p.Pid != tracker.CurrentPid),
            $"ProcessTreeTracker Toolhelp32 live process snapshot succeeded ({osLive.Count} user processes)");
    }

    private static void TestRuleMatchBoundaries(Action<bool, string> check)
    {
        var matcher = new ProcessRuleMatcher();
        var rule = new AppRule
        {
            DisplayName = "Target IDE",
            MatchScope = RuleMatchScope.ExactPath,
            ProcessName = "ide.exe",
            ExecutablePath = @"C:\Apps\Suite\ide.exe",
            DirectoryPrefix = @"C:\Apps\Suite", // Even if populated from legacy JSON, ExactPath must ignore folder/name!
            Action = RuleAction.Proxy,
            IncludeSpawned = true,
            Enabled = true
        };

        var table = new Dictionary<uint, ProcessMetadata>
        {
            [100] = new() { Pid = 100, ParentPid = 4, CreationFileTime = 1000, FullPath = @"C:\Apps\Suite\ide.exe", ProcessName = "ide.exe" },
            [101] = new() { Pid = 101, ParentPid = 100, CreationFileTime = 1500, FullPath = @"C:\Windows\System32\curl.exe", ProcessName = "curl.exe" },
            [102] = new() { Pid = 102, ParentPid = 4, CreationFileTime = 1200, FullPath = @"C:\Apps\Suite\sibling_tool.exe", ProcessName = "sibling_tool.exe" },
            [103] = new() { Pid = 103, ParentPid = 4, CreationFileTime = 1300, FullPath = @"D:\Other\ide.exe", ProcessName = "ide.exe" },
            // PID 200 created AFTER child 201 (simulates recycled parent PID)
            [200] = new() { Pid = 200, ParentPid = 4, CreationFileTime = 9000, FullPath = @"C:\Apps\Suite\ide.exe", ProcessName = "ide.exe" },
            [201] = new() { Pid = 201, ParentPid = 200, CreationFileTime = 5000, FullPath = @"C:\Temp\orphan.exe", ProcessName = "orphan.exe" }
        };

        ProcessMetadata? Lookup(uint pid) => table.GetValueOrDefault(pid);

        var rTarget = matcher.Evaluate(100, [rule], Lookup);
        var rChild = matcher.Evaluate(101, [rule], Lookup);
        var rSibling = matcher.Evaluate(102, [rule], Lookup);
        var rSameNameOtherDir = matcher.Evaluate(103, [rule], Lookup);
        var rRecycledParent = matcher.Evaluate(201, [rule], Lookup);

        check(rTarget.Action == RuleAction.Proxy && rChild.Action == RuleAction.Proxy,
            "ExactPath matches target EXE and authentic spawned child process");
        check(rSibling.Action == RuleAction.Direct && rSameNameOtherDir.Action == RuleAction.Direct && rRecycledParent.Action == RuleAction.Direct,
            "ExactPath rejects same-folder unrelated EXE, other-folder same-name EXE, and recycled parent PID");
    }

    private static void TestProxyReferentialIntegrity(Action<bool, string> check)
    {
        var settings = new AppSettings
        {
            Proxies =
            [
                new ProxyServerConfig { Id = "px-a", Name = "Node A", Port = 7890 },
                new ProxyServerConfig { Id = "px-b", Name = "Node B", Port = 10808, Protocol = ProxyProtocol.Socks5 }
            ],
            DefaultProxyId = "px-a",
            ActiveProfileId = "p1",
            Profiles =
            [
                new RoutingProfile
                {
                    Id = "p1",
                    Name = "Dev",
                    DefaultProxyId = "px-b",
                    Rules =
                    [
                        new AppRule { Id = "r-bound", DisplayName = "Bound App", ProxyId = "px-b", Enabled = true },
                        new AppRule { Id = "r-dangling", DisplayName = "Dangling App", ProxyId = "px-ghost", Enabled = true }
                    ]
                }
            ]
        };

        var danglingRes = RoutingPolicyService.ResolveProxy(settings, settings.Profiles[0].Rules[1]);
        check(danglingRes.Status == ProxyResolutionStatus.MissingBoundProxy && danglingRes.Proxy is null,
            "Missing explicitly-bound proxy fails closed instead of silently routing to another proxy");

        var impact = RoutingPolicyService.AnalyzeProxyDeletionImpact(settings, "px-b");
        check(impact.HasImpact && impact.AffectedRules.Count == 1 && impact.AffectedProfileNames.Contains("Dev"),
            "Proxy deletion impact analyzer identifies all referencing profiles and rules");

        var (ok, _) = RoutingPolicyService.RemoveProxy(settings, "px-b", ProxyRemovalStrategy.DisableAffectedRules);
        check(ok && !settings.Profiles[0].Rules[0].Enabled && settings.Profiles[0].DefaultProxyId == "px-a",
            "RemoveProxy synchronizes profile defaults and disables affected rules when requested");
    }

    private static void TestAtomicStorageAndDpapiSecrets(Action<bool, string> check)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "PidRoute_SelfTest_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            RuleEditChecks.TestOlderSettings(tempDir, check);
            string cfgPath = Path.Combine(tempDir, "settings.json");
            var store = new JsonSettingsStore(cfgPath, new DpapiCredentialProtector());

            var s1 = SelfTestSuite.SettingsWithTestProxy();
            s1.Proxies[0].Username = "corp_user";
            s1.Proxies[0].Password = "UltraSecret#9921!";

            var save1 = store.Save(s1);
            string rawDiskJson = File.ReadAllText(cfgPath, Encoding.UTF8);
            bool noPlaintextOnDisk = !rawDiskJson.Contains("UltraSecret#9921!", StringComparison.Ordinal) &&
                                     rawDiskJson.Contains("\"dpapi:", StringComparison.Ordinal);

            var reload1 = store.Load();
            check(save1.Ok && noPlaintextOnDisk && reload1.Settings.Proxies[0].Password == "UltraSecret#9921!",
                "DPAPI encrypts proxy password at rest (zero plaintext in settings.json) and round-trips cleanly");

            // Trigger a second save so settings.json.bak is created atomically
            reload1.Settings.Language = "en";
            var save2 = store.Save(reload1.Settings);
            bool bakCreated = File.Exists(cfgPath + ".bak");

            // Corrupt primary settings.json and verify:
            // 1) Original corrupt bytes are preserved in settings.json.corrupt.*
            // 2) Primary settings.json is immediately repaired on recovery
            // 3) Next Save() does NOT rotate the old corrupt bytes into settings.json.bak!
            string corruptPayload = "{ \"schemaVersion\": 3, \"broken_json\": ";
            File.WriteAllText(cfgPath, corruptPayload, Encoding.UTF8);

            var recoveredLoad = store.Load();
            string[] corruptBackups = Directory.GetFiles(tempDir, "settings.json.corrupt.*");
            bool corruptPreserved = corruptBackups.Length == 1 &&
                                    File.ReadAllText(corruptBackups[0], Encoding.UTF8) == corruptPayload;

            recoveredLoad.Settings.Language = "zh";
            var saveAfterRecovery = store.Save(recoveredLoad.Settings);
            string bakAfterNextSave = File.ReadAllText(cfgPath + ".bak", Encoding.UTF8);
            bool bakStayedValidAfterRecovery = !bakAfterNextSave.Contains("broken_json", StringComparison.Ordinal) &&
                                               bakAfterNextSave.Contains("\"schemaVersion\": 3", StringComparison.Ordinal);

            check(save2.Ok && bakCreated && recoveredLoad.WasCorruptOrRecovered && corruptPreserved && saveAfterRecovery.Ok && bakStayedValidAfterRecovery,
                "Corrupt settings.json is preserved to .corrupt, repaired on recovery, and never poisons .bak on next save");

            // Legacy v2 plaintext migration must NOT leave plaintext password in settings.json.bak
            string legacyPlainJson = """
            {
              "schemaVersion": 2,
              "proxies": [
                { "id": "px-old", "name": "Old", "protocol": "Http", "host": "127.0.0.1", "port": 8080, "username": "u", "password": "LegacyPlainPassword#42" }
              ],
              "defaultProxyId": "px-old",
              "activeProfileId": "prof-default",
              "profiles": [{ "id": "prof-default", "name": "Default", "rules": [] }]
            }
            """;
            string migPath = Path.Combine(tempDir, "migrated.json");
            File.WriteAllText(migPath, legacyPlainJson, Encoding.UTF8);
            File.WriteAllText(migPath + ".bak", legacyPlainJson, Encoding.UTF8);
            var migStore = new JsonSettingsStore(migPath, new DpapiCredentialProtector());
            var migLoad = migStore.Load();
            string blockedMigration = Path.Combine(tempDir, "blockedMigration.json");
            File.WriteAllText(blockedMigration, legacyPlainJson);
            Directory.CreateDirectory(blockedMigration + ".bak");
            var migrated = new JsonSettingsStore(blockedMigration).Load();
            check(migrated.Settings.Proxies[0].Id == "px-old" && migrated.WarningMessage != null &&
                  !migrated.WasCorruptOrRecovered, "Backup failure preserves valid migrated settings");
            string migPrimaryRaw = File.ReadAllText(migPath, Encoding.UTF8);
            string migBakRaw = File.ReadAllText(migPath + ".bak", Encoding.UTF8);
            bool zeroPlaintextInPrimaryAndBak =
                migLoad.Settings.Proxies[0].Password == "LegacyPlainPassword#42" &&
                !migPrimaryRaw.Contains("LegacyPlainPassword#42", StringComparison.Ordinal) &&
                !migBakRaw.Contains("LegacyPlainPassword#42", StringComparison.Ordinal) &&
                migBakRaw.Contains("\"dpapi:", StringComparison.Ordinal);

            check(zeroPlaintextInPrimaryAndBak,
                "Legacy plaintext password migration sanitizes both settings.json and settings.json.bak");

            // Copy-on-write SettingsTransaction must leave live in-memory settings untouched when Save fails
            var liveSettings = SelfTestSuite.SettingsWithTestProxy();
            string originalProxyName = liveSettings.Proxies[0].Name;
            // Lock file exclusively to force Save() failure
            string lockedPath = Path.Combine(tempDir, "locked.json");
            using (var lockFs = new FileStream(lockedPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                var lockedStore = new JsonSettingsStore(lockedPath, new DpapiCredentialProtector());
                var (txOk, _, _, activeAfterFail) = SettingsTransaction.TryCommit(liveSettings, lockedStore, candidate =>
                {
                    candidate.Proxies[0].Name = "MutatedBeforeFailure";
                    candidate.Proxies.Add(new ProxyServerConfig { Id = "px-extra", Name = "Extra" });
                    return (true, null);
                });

                check(!txOk &&
                      ReferenceEquals(activeAfterFail, liveSettings) &&
                      liveSettings.Proxies.Count == 1 &&
                      liveSettings.Proxies[0].Name == originalProxyName,
                    "SettingsTransaction copy-on-write keeps in-memory state unchanged when persistence fails");
            }

            // Missing primary settings.json must auto-recover from valid settings.json.bak
            string missingPath = Path.Combine(tempDir, "missing_primary.json");
            var missingStore = new JsonSettingsStore(missingPath, new DpapiCredentialProtector());
            var savedBeforeLoss = SelfTestSuite.SettingsWithTestProxy();
            savedBeforeLoss.Proxies[0].Name = "RecoveredBackupNode";
            missingStore.Save(savedBeforeLoss);
            File.Delete(missingPath);
            var missingLoad = missingStore.Load();
            bool primaryRecreated = File.Exists(missingPath) &&
                                    missingLoad.WasCorruptOrRecovered &&
                                    missingLoad.Settings.Proxies[0].Name == "RecoveredBackupNode";
            check(primaryRecreated,
                "Missing primary settings.json auto-recovers from valid settings.json.bak and rebuilds primary file");

            // Unwritable backup path must NOT report primary commit as failed or desync memory vs disk
            string bakBlockedPath = Path.Combine(tempDir, "bak_blocked.json");
            var bakBlockedStore = new JsonSettingsStore(bakBlockedPath, new DpapiCredentialProtector());
            var initBakBlocked = SelfTestSuite.SettingsWithTestProxy();
            bakBlockedStore.Save(initBakBlocked);
            File.Delete(bakBlockedPath + ".bak");
            // Create a directory at .bak path so backup rotation/write fails while primary remains writable
            Directory.CreateDirectory(bakBlockedPath + ".bak");
            var (bakFailTxOk, _, bakWarn, activeAfterBakWarn) = SettingsTransaction.TryCommit(initBakBlocked, bakBlockedStore, candidate =>
            {
                candidate.Proxies[0].Name = "CommittedDespiteBackupError";
                return (true, null);
            });
            var diskAfterBakWarn = bakBlockedStore.Load();
            check(bakFailTxOk &&
                  !string.IsNullOrEmpty(bakWarn) &&
                  activeAfterBakWarn.Proxies[0].Name == "CommittedDespiteBackupError" &&
                  diskAfterBakWarn.Settings.Proxies[0].Name == "CommittedDespiteBackupError",
                "Primary save succeeds with warning when backup path is unwritable, keeping memory and disk consistent");
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static async Task TestHttpConnectCoalescedAndLoopbackRelayAsync(Action<bool, string> check)
    {
        // 5a. Direct connector unit test with coalesced 200 header + server-first SSH banner
        string sshBanner = "SSH-2.0-OpenSSH_9.9_PidRouteTest\r\n";
        byte[] coalesced = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 Connection established\r\nProxy-Agent: Mock\r\n\r\n" + sshBanner);

        using var fakeStream = new DuplexMockStream(coalesced, chunkSize: coalesced.Length);
        var httpConn = new HttpConnectConnector();
        var hs = await httpConn.HandshakeAsync(
            fakeStream,
            new ProxyConnectRequest("git.example.com", IPAddress.Loopback, 22, new ProxyServerConfig()),
            CancellationToken.None).ConfigureAwait(false);

        string preservedBanner = Encoding.ASCII.GetString(hs.InitialDownstreamBytes);

        // 5b. Fragmented 3-byte-per-read HTTP CONNECT header + trailing bytes:
        // InitialDownstreamBytes (the 2 bytes crossing \r\n\r\n) + subsequent stream reads must reconstruct sshBanner 100% verbatim
        using var fragStream = new DuplexMockStream(coalesced, chunkSize: 3);
        var hsFrag = await httpConn.HandshakeAsync(
            fragStream,
            new ProxyConnectRequest("git.example.com", IPAddress.Loopback, 22, new ProxyServerConfig()),
            CancellationToken.None).ConfigureAwait(false);

        using var reconstructed = new MemoryStream();
        reconstructed.Write(hsFrag.InitialDownstreamBytes);
        await fragStream.CopyToAsync(reconstructed).ConfigureAwait(false);
        string fragFullBanner = Encoding.ASCII.GetString(reconstructed.ToArray());

        check(preservedBanner == sshBanner && hsFrag.InitialDownstreamBytes.Length > 0 && fragFullBanner == sshBanner,
            "HTTP CONNECT preserves coalesced server-first tunnel bytes across single & fragmented reads");

        // 5c. Full LocalRelayServer end-to-end loopback test
        using var mockProxyListener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        mockProxyListener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        mockProxyListener.Listen(4);
        int mockProxyPort = ((IPEndPoint)mockProxyListener.LocalEndPoint!).Port;

        var proxyTask = Task.Run(async () =>
        {
            using var accepted = await mockProxyListener.AcceptAsync().ConfigureAwait(false);
            await using var ns = new NetworkStream(accepted, ownsSocket: false);
            byte[] reqBuf = new byte[1024];
            _ = await ns.ReadAsync(reqBuf).ConfigureAwait(false);
            // Send 200 header AND server greeting in one single TCP send, then half-close write
            byte[] combined = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\nHELLO-FROM-TUNNEL");
            await ns.WriteAsync(combined).ConfigureAwait(false);
            accepted.Shutdown(SocketShutdown.Send);
        });

        TrackedFlow? activeFlow = null;
        var testSettings = new AppSettings
        {
            SniffTlsSni = false,
            Proxies = [new ProxyServerConfig { Id = "px-loop", Host = "127.0.0.1", Port = mockProxyPort, Protocol = ProxyProtocol.Http }]
        };
        var connRec = new ConnectionRecord { Id = 1, Action = RuleAction.Proxy };

        using var relay = new LocalRelayServer((_, _) => activeFlow, () => testSettings, _ => { });
        relay.Start(0, IPAddress.Loopback, IPAddress.IPv6Loopback);

        using var clientSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        clientSock.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        ushort clientLocalPort = (ushort)((IPEndPoint)clientSock.LocalEndPoint!).Port;

        activeFlow = new TrackedFlow
        {
            IsIpv6 = false,
            ClientPort = clientLocalPort,
            OrigDstIp = IPAddress.Parse("198.51.100.10"),
            OrigDstPort = 22,
            ProcessName = "ssh.exe",
            Proxy = testSettings.Proxies[0],
            Record = connRec
        };

        await clientSock.ConnectAsync(IPAddress.Loopback, relay.Port).ConfigureAwait(false);
        await using var clientNs = new NetworkStream(clientSock, ownsSocket: false);
        clientSock.Shutdown(SocketShutdown.Send);

        using var ms = new MemoryStream();
        await clientNs.CopyToAsync(ms).ConfigureAwait(false);
        await proxyTask.ConfigureAwait(false);

        string clientReceived = Encoding.ASCII.GetString(ms.ToArray());
        check(clientReceived == "HELLO-FROM-TUNNEL" && connRec.Received == "HELLO-FROM-TUNNEL".Length,
            "LocalRelayServer delivers coalesced post-CONNECT downstream bytes end-to-end and counts telemetry");
    }

    private static void TestDualStackSocketAttribution(Action<bool, string> check)
    {
        using var engine = new WinDivertEngine(new AppSettings());
        engine.RecordSocketConnectAttribution(isIpv6: false, localPort: 55100, remotePort: 443, pid: 4100, tickMs: 1000);
        engine.RecordSocketConnectAttribution(isIpv6: true, localPort: 55100, remotePort: 443, pid: 6200, tickMs: 1000);

        uint v4Pid = engine.ResolveSocketPid(55100, 443, isIpv6: false, nowTickMs: 1500);
        uint v6Pid = engine.ResolveSocketPid(55100, 443, isIpv6: true, nowTickMs: 1500);
        uint wrongRemotePid = engine.ResolveSocketPid(55100, 8443, isIpv6: false, nowTickMs: 1500);

        check(v4Pid == 4100 && v6Pid == 6200 && wrongRemotePid != 4100,
            "IPv4 & IPv6 socket attribution tables are isolated and verify remote target port");
    }

    private static void TestDnsTtlAndSharedIpSafety(Action<bool, string> check)
    {
        long fakeClock = 10_000;
        var dns = new DnsSnooper(maxEntries: 16, clockMs: () => fakeClock);
        var cdnIp = IPAddress.Parse("104.16.10.20");

        dns.RecordMapping(cdnIp, "alpha.cdn.example", ttlSeconds: 60);
        var singleHit = dns.Lookup(cdnIp);

        dns.RecordMapping(cdnIp, "beta.cdn.example", ttlSeconds: 60);
        var sharedHit = dns.Lookup(cdnIp);

        var flow = new TrackedFlow
        {
            OrigDstIp = cdnIp,
            OrigDstPort = 443,
            DnsHint = sharedHit
        };

        // Even if UseDnsFallbackForTarget were enabled, shared multi-domain IP must NOT substitute domain!
        string targetDefault = LocalRelayServer.ResolveConnectTarget(sniffedHost: null, flow, allowDnsFallback: false);
        string targetOptInShared = LocalRelayServer.ResolveConnectTarget(sniffedHost: null, flow, allowDnsFallback: true);

        // Advance clock past 60s TTL
        fakeClock += 65_000;
        var expiredHit = dns.Lookup(cdnIp);

        for (int i = 0; i < 40; i++)
            dns.RecordMapping(IPAddress.Parse($"192.0.2.{i + 1}"), $"host{i}.example", 120);

        check(singleHit is { IsSharedMultiDomainIp: false } &&
              sharedHit is { IsSharedMultiDomainIp: true } &&
              targetDefault == "104.16.10.20" &&
              targetOptInShared == "104.16.10.20" &&
              expiredHit is null &&
              dns.Count <= 16,
            "DnsSnooper enforces TTL expiry, capacity cap, and prevents multi-domain CDN IP target hijacking");
    }

    private static void TestRelayStagedBindRollback(Action<bool, string> check)
    {
        // Occupy IPv6 loopback on an ephemeral port while leaving IPv4 loopback free on that port
        using var blockerV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        blockerV6.DualMode = false;
        blockerV6.ExclusiveAddressUse = true;
        blockerV6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        blockerV6.Listen(1);
        int contestedPort = ((IPEndPoint)blockerV6.LocalEndPoint!).Port;

        using var relay = new LocalRelayServer((_, _) => null, () => new AppSettings(), _ => { });
        bool secondBindFailedAsExpected = false;
        try
        {
            relay.Start(contestedPort, IPAddress.Loopback, IPAddress.IPv6Loopback);
        }
        catch (SocketException)
        {
            secondBindFailedAsExpected = true;
        }

        // Verify IPv4 socket was rolled back and released immediately so another socket can bind right away
        bool canRebindIpv4Immediately = false;
        try
        {
            using var verifyV4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            verifyV4.ExclusiveAddressUse = true;
            verifyV4.Bind(new IPEndPoint(IPAddress.Loopback, contestedPort));
            canRebindIpv4Immediately = true;
        }
        catch
        {
            canRebindIpv4Immediately = false;
        }

        check(secondBindFailedAsExpected && canRebindIpv4Immediately && relay.Port == 0,
            "LocalRelayServer rolls back IPv4 listener immediately when IPv6 listener bind fails");
    }

    private static async Task TestBidirectionalPumpHalfCloseAndFaultAsync(Action<bool, string> check)
    {
        // Clean EOF half-close -> Status == "Closed"
        var cleanRec = new ConnectionRecord { Status = "Connected" };
        using var clientIn = new MemoryStream(Encoding.ASCII.GetBytes("PING"));
        using var upstreamOut = new MemoryStream();
        await LocalRelayServer.PumpBidirectionalAsync(
            new CompositeDuplexStream(clientIn, new MemoryStream()),
            new CompositeDuplexStream(new MemoryStream(Encoding.ASCII.GetBytes("PONG-AFTER-HALF-CLOSE")), upstreamOut),
            null, null, cleanRec, CancellationToken.None).ConfigureAwait(false);

        // Mid-stream IOException -> propagates fault instead of silently marking "Closed"
        bool faultCaught = false;
        try
        {
            await LocalRelayServer.PumpBidirectionalAsync(
                new FaultingStream(),
                new CompositeDuplexStream(new BlockingReadStream(), new MemoryStream()),
                null, null, new ConnectionRecord { Status = "Connected" }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (IOException)
        {
            faultCaught = true;
        }

        check(cleanRec.Status == "Closed" && cleanRec.Sent == 4 && cleanRec.Received == 21 && faultCaught,
            "Bidirectional pump preserves half-close EOF transfers and cancels sibling stream on IO fault");
    }

    private static async Task TestProbeStatusFramingAndTlsSniAsync(Action<bool, string> check)
    {
        // Fragmented 204 status line -> OK
        byte[] ok204 = Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\nDate: Sat\r\n\r\n");
        using var frag204 = new DuplexMockStream(ok204, chunkSize: 4);
        var (okGood, rttGood, _) = await ProxyLatencyProber.MeasureHttp204RoundTripAsync(frag204, "cp.cloudflare.com", CancellationToken.None)
            .ConfigureAwait(false);

        // HTTP 502 error response -> must NOT pass!
        byte[] bad502 = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\n\r\n");
        using var stream502 = new DuplexMockStream(bad502, chunkSize: bad502.Length);
        var (okBad, _, _) = await ProxyLatencyProber.MeasureHttp204RoundTripAsync(stream502, "cp.cloudflare.com", CancellationToken.None)
            .ConfigureAwait(false);

        byte[] sampleHello = BuildMinimalClientHello("api.github.com");
        string? sni = ProtocolSniffer.TryExtractTlsSni(sampleHello);

        check(okGood && rttGood >= 1 && !okBad && sni == "api.github.com",
            "Latency prober validates fragmented HTTP 204, rejects HTTP 502, and TLS SNI parser extracts hostname");
    }

    internal static byte[] BuildMinimalClientHello(string hostname)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(hostname);
        int sniExtPayloadLen = 2 + 1 + 2 + hostBytes.Length;
        int extsTotalLen = 4 + sniExtPayloadLen;
        int chBodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extsTotalLen;
        int recordPayloadLen = 4 + chBodyLen;

        var buf = new List<byte>();
        buf.AddRange([0x16, 0x03, 0x01, (byte)(recordPayloadLen >> 8), (byte)(recordPayloadLen & 0xFF)]);
        buf.AddRange([0x01, 0x00, (byte)(chBodyLen >> 8), (byte)(chBodyLen & 0xFF)]);
        buf.AddRange([0x03, 0x03]);
        buf.AddRange(new byte[32]);
        buf.Add(0x00);
        buf.AddRange([0x00, 0x02, 0x13, 0x01]);
        buf.AddRange([0x01, 0x00]);
        buf.AddRange([(byte)(extsTotalLen >> 8), (byte)(extsTotalLen & 0xFF)]);
        buf.AddRange([0x00, 0x00, (byte)(sniExtPayloadLen >> 8), (byte)(sniExtPayloadLen & 0xFF)]);
        int listLen = 1 + 2 + hostBytes.Length;
        buf.AddRange([(byte)(listLen >> 8), (byte)(listLen & 0xFF), 0x00, (byte)(hostBytes.Length >> 8), (byte)(hostBytes.Length & 0xFF)]);
        buf.AddRange(hostBytes);
        return [.. buf];
    }

    internal sealed class DuplexMockStream(byte[] readPayload, int chunkSize) : Stream
    {
        private int _readPos;
        public MemoryStream Written { get; } = new();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => readPayload.Length;
        public override long Position { get => _readPos; set => throw new NotSupportedException(); }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_readPos >= readPayload.Length) return 0;
            int n = Math.Min(Math.Min(count, chunkSize), readPayload.Length - _readPos);
            Buffer.BlockCopy(readPayload, _readPos, buffer, offset, n);
            _readPos += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_readPos >= readPayload.Length) return ValueTask.FromResult(0);
            int n = Math.Min(Math.Min(buffer.Length, chunkSize), readPayload.Length - _readPos);
            readPayload.AsMemory(_readPos, n).CopyTo(buffer);
            _readPos += n;
            return ValueTask.FromResult(n);
        }

        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Written.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class CompositeDuplexStream(Stream reader, Stream writer) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() => writer.Flush();
        public override int Read(byte[] buffer, int offset, int count) => reader.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => reader.ReadAsync(buffer, ct);
        public override void Write(byte[] buffer, int offset, int count) => writer.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => writer.WriteAsync(buffer, ct);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class FaultingStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("Simulated reset");
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => ValueTask.FromException<int>(new IOException("Simulated reset"));
        public override void Write(byte[] buffer, int offset, int count) { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class BlockingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => 0;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => 0;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            await Task.Delay(5000, ct).ConfigureAwait(false);
            return 0;
        }
        public override void Write(byte[] buffer, int offset, int count) { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
