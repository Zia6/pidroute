using System.Text;
using PidRoute.Core.Profiles;
using PidRoute.Core.Storage;

namespace PidRoute.Core.Diagnostics;

internal static class NetworkProfileChecks
{
    internal static void Run(Action<bool, string> check)
    {
        var settings = JsonSettingsStore.CreateCleanDefaults();
        var personal = settings.ActiveProfileId;
        var office = "prof-work";
        settings.Profiles.Add(new() { Id = office, Name = "Work" });
        var home = Guid.NewGuid();
        var work = Guid.NewGuid();
        var wired = Guid.NewGuid();
        var unknown = Guid.NewGuid();
        var options = settings.NetworkProfiles;
        check(!options.Enabled && options.Bindings.Count == 0 && options.Resolve([work]) == NetworkChoice.None,
            "Existing installs have no automatic network profile decisions by default");

        options.Enabled = true;
        options.Bindings = [new(home, personal), new(work, office, "local-only-label"), new(wired, office)];
        settings.EnsureValidStructure();
        var current = options.Resolve([work]);
        var both = options.Resolve([work, wired]);
        check(current.ProfileId == office && options.Resolve([unknown, work]) == current &&
              both.ProfileId == office && options.Resolve([wired, work]) == both,
            "Use the Windows profile ID, ignore unmapped adapters and allow several networks mapped to one profile");
        check(options.Resolve([work, home]) == NetworkChoice.Conflict && options.Resolve([unknown]) == NetworkChoice.None &&
              options.Resolve([]) == NetworkChoice.None, "Conflicting, unrecognized or disconnected networks never select a profile");

        var transitions = new NetworkTransitions();
        check(transitions.Observe(current, personal, immediate: true) == office &&
              transitions.Observe(current, office) is null, "Initial network selection is immediate and idempotent");
        transitions.ManualSelection();
        check(transitions.Observe(current, personal) is null && transitions.Observe(current, personal) is null,
            "A manual selection survives repeated observations on the same network");
        transitions.Observe(NetworkChoice.None, personal);
        check(transitions.Observe(current, personal) is null && transitions.Observe(current, personal) is null,
            "A single transient disconnect cannot override a manual choice");
        transitions.Observe(NetworkChoice.None, personal);
        transitions.Observe(NetworkChoice.None, personal);
        bool firstSample = transitions.Observe(current, personal) is null;
        transitions.ReadFailed();
        check(firstSample && transitions.Observe(current, personal) is null &&
              transitions.Observe(current, personal) == office,
            "A stable reconnection switches once, and failed reads break a pending sample pair");
        transitions.Observe(options.Resolve([home]), office);
        transitions.ManualSelection();
        check(transitions.Observe(options.Resolve([home]), office) is null &&
              transitions.Observe(options.Resolve([home]), office) is null,
            "A manual switch during network stabilization takes precedence");
        transitions.Reset();
        check(transitions.Observe(NetworkChoice.Conflict, personal, immediate: true) is null &&
              transitions.Observe(both, personal) is null && transitions.Observe(both, personal) == office,
            "A conflicting VPN and LAN must settle on one mapped profile before a switch");

        var copy = settings.DeepClone();
        copy.NetworkProfiles.Bindings.Clear();
        copy.EnsureValidStructure();
        check(!copy.NetworkProfiles.Enabled && settings.NetworkProfiles.Enabled && options.Bindings.Count == 3 &&
              copy.Revision != settings.Revision, "Settings clones isolate network choices and invalidate old editor revisions");
        var changed = settings.DeepClone();
        changed.Profiles.RemoveAt(1);
        changed.EnsureValidStructure();
        check(changed.NetworkProfiles.Bindings is [{ NetworkId: var left }] && left == home,
            "Deleting a profile removes only the assignments that pointed to it");
        var invalid = new NetworkProfileOptions { Enabled = true, Bindings = [new(work, office), new(work, personal)] };
        check(!invalid.CanSave(settings, [work]), "The editor refuses competing assignments for the same network");
        invalid.Reconcile(settings.Profiles);
        check(!invalid.Enabled && invalid.Bindings.Count == 0, "Ambiguous stored assignments cannot silently choose a route");
        bool Accept(NetworkBinding binding, params Guid[] available) =>
            new NetworkProfileOptions { Enabled = true, Bindings = [binding] }.CanSave(settings, available);
        check(Accept(new(home, office)) && Accept(new(unknown, personal), unknown) &&
              !Accept(new(unknown, personal)) && !Accept(new(Guid.Empty, personal), Guid.Empty) &&
              !Accept(new(work, "missing")) && !Accept(new(work, office, "a\nb")) &&
              !Accept(new(work, office, new string('a', 65))),
            "Network choices accept only connected or remembered IDs, existing profiles and bounded labels");
        var directory = Directory.CreateTempSubdirectory("PidRoute_Network_");
        try
        {
            var file = new JsonSettingsStore(Path.Combine(directory.FullName, "local.json"));
            bool saved = file.Save(settings).Ok;
            var restored = file.Load().Settings;
            check(saved && restored.NetworkProfiles.Enabled &&
                  restored.NetworkProfiles.Bindings.SequenceEqual(options.Bindings) &&
                  restored.NetworkProfiles.Resolve([work]).ProfileId == office, "Local network preferences survive a settings round trip");
            var package = Encoding.UTF8.GetString(RuleProfileFile.FromActiveProfile(restored).Encode());
            check(!package.Contains("local-only-label") && !package.Contains(home.ToString()) &&
                  !package.Contains(work.ToString()) && !package.Contains("networkId"),
                "Exported profiles contain no Windows network identifiers or user labels");
        }
        finally { directory.Delete(true); }
    }

    // Windows integration check on an isolated hosted runner only. Report neither
    // local names nor IDs. The runner may legitimately have no connected profiles.
    internal static void CheckHostedReader(Action<bool, string> check)
    {
        var networks = WindowsNetworks.ReadConnected();
        check(networks.All(n => n.Id != Guid.Empty && n.Name is null) &&
              networks.Select(n => n.Id).Distinct().Count() == networks.Length,
            "Windows Network List Manager enumerates connected profile IDs without fetching names");
    }
}
