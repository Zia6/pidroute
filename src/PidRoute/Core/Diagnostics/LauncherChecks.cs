using System.Net;
using PidRoute.Core.Routing;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class LauncherChecks
{
    internal static void Run(Action<bool, string> check)
    {
        const string idePath = @"C:\IDE\Code.exe";
        const string gitPath = @"C:\Tools\git.exe";
        static ProcessMetadata Proc(uint pid, uint parent, string path, long time) =>
            new() { Pid = pid, ParentPid = parent, FullPath = path, ProcessName = Path.GetFileName(path),
                CreationFileTime = time };
        var ide = Proc(100, 0, idePath, 1);
        var cmd = Proc(101, 100, @"C:\Windows\cmd.exe", 2);
        var git = Proc(102, 101, gitPath, 3);
        var terminal = Proc(103, 0, @"C:\Terminal.exe", 1);
        var other = Proc(104, 103, gitPath, 3);
        var child = Proc(105, 102, @"C:\Tools\worker.exe", 4);
        var processes = new[] { ide, cmd, git, terminal, other, child };
        var matcher = new ProcessRuleMatcher();
        var fallback = new AppRule { DisplayName = "Normal git", ProcessName = "git", Action = RuleAction.Proxy };
        var scoped = new AppRule { DisplayName = "IDE git", ProcessName = "git", Action = RuleAction.Direct,
            Launcher = idePath, IncludeSpawned = false };
        var settings = JsonSettingsStore.CreateCleanDefaults();
        settings.ActiveRules = [scoped, fallback];
        ProcessMetadata? Lookup(uint pid) => processes.FirstOrDefault(p => p.Pid == pid);
        var target = new ConnectionTarget(IPAddress.Parse("203.0.113.11"), 443);
        RuleEvaluationResult Decide(uint pid) => matcher.Evaluate(pid, settings.ActiveRules, Lookup, target: target);
        var match = Decide(git.Pid);
        check(match.MatchedRule == scoped && match.MatchedDepth == 0 && match.AncestryChain?.Count == 3 &&
              match.FormatAncestryBreadcrumb() == "Code.exe ▸ cmd.exe ▸ git.exe",
            "Launcher-qualified leaf match retains indirect launcher evidence for the activity inspector");
        check(Decide(other.Pid) is { MatchedRule: var selected, AncestryChain.Count: 1 } && selected == fallback &&
              Decide(child.Pid).MatchedRule == fallback,
            "The same Git path from Terminal and an excluded child retain their original rule");
        scoped.IncludeSpawned = true;
        check(Decide(child.Pid) is { MatchedDepth: 1, AncestryChain.Count: 4 } inherited &&
              inherited.MatchedRule == scoped, "A launcher condition also applies to separately opted-in descendants");
        var tree = new RuleProcessTreeService().BuildRuleTrees(settings.ActiveRules, processes, [], 15_000);
        var root = tree[scoped.Id].Roots.Single();
        check(root.Pid == git.Pid && root.LauncherParents?.SequenceEqual([cmd.FullPath, idePath]) == true &&
              root.Children.Single().Status == ProcessTreeNodeStatus.Inherited,
            "Launcher-specific tree omits unrelated instances and carries the exact observed parents");
        var reused = Proc(ide.Pid, 0, idePath, 5);
        check(matcher.Evaluate(git.Pid, settings.ActiveRules, p => p == ide.Pid ? reused : Lookup(p), target: target)
                .MatchedRule == fallback, "A recycled parent created later than its child cannot satisfy a launcher condition");
        var cycle = Proc(cmd.Pid, git.Pid, cmd.FullPath, 3);
        check(matcher.Evaluate(git.Pid, settings.ActiveRules, p => p == cmd.Pid ? cycle : Lookup(p), target: target)
                .MatchedRule == fallback, "Cyclic ancestry stops without borrowing a launcher from another generation");

        RoutePreview? Preview(string[] parents, bool udp = false) => RoutePreview.TryCreate(
            new(gitPath, parents, "203.0.113.11", 443, udp), settings, _ => null, out _);
        check(Preview([cmd.FullPath, idePath]) is { Action: RuleAction.Direct, Reason: "Rule" } &&
              Preview(["Code.exe"]) is { Action: RuleAction.Proxy } bare && bare.Steps[0].Check == RuleCheck.Launcher &&
              Preview([@"C:\Alternate\Code.exe"])?.RuleId == fallback.Id,
            "Offline checks distinguish a leaf launcher constraint from inheritance and never broaden an exact path to name");
        scoped.Launcher = "code.exe";
        scoped.Transport = RuleTransport.Udp;
        scoped.TargetPorts = "443";
        check(Preview(["CODE.EXE"], true)?.RuleId == scoped.Id && Preview([idePath])?.RuleId == fallback.Id &&
              Preview(["a", "b", "c", "d", "e", idePath], true)?.RuleId == scoped.Id &&
              Preview(["a", "b", "c", "d", "e", "f", idePath], true) is null,
            "Launcher name combines with UDP, ports and the six-ancestor bound");

        int calls = 0;
        var fast = matcher.Evaluate(git.Pid, [fallback], p => { calls++; return Lookup(p); }, target: target);
        check(fast.MatchedRule == fallback && calls == 1, "Unconditional leaf routing still avoids parent queries");

        var profile = settings.GetActiveProfile();
        var plan = ChildDirectPlan.Describe(profile, gitPath, "git.exe", idePath);
        var applied = plan.ApplyTo(profile, "git.exe", "Git", null);
        var again = ChildDirectPlan.Describe(profile, gitPath, "git.exe", idePath.ToLowerInvariant());
        var global = ChildDirectPlan.Describe(profile, gitPath, "git.exe");
        check(applied.Launcher == idePath && !applied.IncludeSpawned && again.ExistingRuleId == applied.Id &&
              global.ExistingRuleId is null && profile.Rules[2] == fallback && fallback.Action == RuleAction.Proxy,
            "Tree shortcut defaults to a narrow new rule, scoped and global changes never overwrite one another");
        var file = RuleProfileFile.FromActiveProfile(settings);
        var restored = RuleProfileFile.Read(new MemoryStream(file.Encode()))
            .Bind(settings, "Scoped", settings.Proxies[0].Id, []);
        bool rejected = false;
        try { _ = (file with { Version = 2 }).Encode(); } catch (InvalidDataException) { rejected = true; }
        check(rejected && file.Version == 3 && restored.Rules[0].Launcher == idePath &&
              restored.Rules[1].Launcher == "code.exe" && settings.DeepClone().ActiveRules[0].Launcher == idePath,
            "Launcher conditions round-trip through clones and version 3 profiles, never earlier schemas");
        check(LauncherCondition.TryNormalize("\"C:/IDE/Code.exe\"", out var clean) && clean == idePath &&
              new[] { "?", "*.exe", "a,b", @"\\host\path\a.exe", @"C:\..\a.exe", @"folder\app.exe",
                @"C:\bin", "a\nb", @"C:\bin\x.exe:other" }.All(sample =>
                !LauncherCondition.TryNormalize(sample, out _)),
            "Launcher validation rejects ambiguous or unsupported forms before a configuration is applied");
    }
}
