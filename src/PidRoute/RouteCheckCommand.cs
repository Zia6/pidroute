using System.Text.Json;
using PidRoute.Core;
using PidRoute.Core.Routing;

namespace PidRoute;

/// <summary>
/// A read-only entry point for scripts. Never start the desktop, acquire the instance
/// mutex, load the driver, decrypt proxy passwords or repair an existing file.
/// </summary>
internal static class RouteCheckCommand
{
    private const string Flag = "--check-routes";
    // Even an incomplete command must not open the desktop or trigger UAC.
    internal static bool IsRequested(string[] args) => args.Any(arg =>
        arg.StartsWith("--check-route", StringComparison.OrdinalIgnoreCase) ||
        arg.StartsWith("--settings", StringComparison.OrdinalIgnoreCase));

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false
    };

    // Validate identity and cardinality before any in-memory reconciliation. In
    // particular, never turn a dropped check or an ambiguous ID into a green run.
    private static bool IsWellFormed(AppSettings settings)
    {
        if (settings.SchemaVersion != 3 || settings.Profiles is null || settings.Proxies is null ||
            settings.LocalRouteChecks is null) return false;
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in settings.Profiles)
        {
            if (p is null || string.IsNullOrWhiteSpace(p.Id) || !ids.Add(p.Id) || p.Rules is null ||
                p.Rules.Any(r => r is null || !Enum.IsDefined(r.Action))) return false;
        }
        if (!ids.Contains(settings.ActiveProfileId)) return false;

        var proxies = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in settings.Proxies)
        {
            if (p is null || string.IsNullOrWhiteSpace(p.Id) || !proxies.Add(p.Id) ||
                !Enum.IsDefined(p.Protocol) || p.Port is < 1 or > 65535) return false;
        }
        var checks = new HashSet<Guid>();
        var totals = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var c in settings.LocalRouteChecks)
        {
            if (c is null || c.Input is null || c.Id == Guid.Empty || !checks.Add(c.Id) ||
                !ids.Contains(c.ProfileId) || !Enum.IsDefined(c.Expected) ||
                (c.Expected == RuleAction.Proxy) != !string.IsNullOrWhiteSpace(c.ProxyId)) return false;
            int count = totals.GetValueOrDefault(c.ProfileId) + 1;
            if (count > RouteChecks.PerProfileLimit) return false;
            totals[c.ProfileId] = count;
        }
        return true;
    }

    internal static int Run(string[] args, TextWriter output)
    {
        int Error(string code)
        {
            output.WriteLine(JsonSerializer.Serialize(new { version = 1, error = code }));
            return 2;
        }

        if (args.Length is not (1 or 3) || !args[0].Equals(Flag, StringComparison.OrdinalIgnoreCase) ||
            (args.Length == 3 && !args[1].Equals("--settings", StringComparison.OrdinalIgnoreCase)))
            return Error("Usage");

        try
        {
            var path = args.Length == 3 ? args[2] : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PidRoute", "settings.json");
            using var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            var settings = JsonSerializer.Deserialize<AppSettings>(file, Json);
            if (settings is null || !IsWellFormed(settings)) return Error("InvalidSettings");
            settings.EnsureValidStructure();
            var rows = RouteChecks.Run(settings);
            if (rows.Count == 0) return Error("NoChecks");
            int passed = rows.Count(row => row.Status == RouteCheckStatus.Match);
            // The index corresponds to the UI. Do not emit paths, host names,
            // account or endpoint information, even in a failing build log.
            var results = rows.Select((row, i) => new
            {
                index = i + 1, row.Expected, row.Actual, row.Status, row.Reason
            });
            output.WriteLine(JsonSerializer.Serialize(new { version = 1, total = rows.Count, passed, results }, Json));
            return passed == rows.Count ? 0 : 1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Error("UnreadableSettings");
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException or
            InvalidDataException or InvalidOperationException or NotSupportedException or NullReferenceException)
        {
            // Diagnosing a malformed local file must not echo a private field.
            return Error("InvalidSettings");
        }
    }
}
