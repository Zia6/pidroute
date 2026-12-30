namespace PidRoute.Core.Routing;

/// <summary>
/// One exact executable path or basename. No wildcard, substring, command-line or
/// filesystem lookup. A full path never falls back to a bare name if unavailable.
/// </summary>
internal static class LauncherCondition
{
    internal static bool TryNormalize(string? input, out string? launcher)
    {
        launcher = null;
        if (string.IsNullOrWhiteSpace(input)) return true;
        var candidate = input.Trim();
        if (candidate.Length >= 2 && candidate[0] == '"' && candidate[^1] == '"')
            candidate = candidate[1..^1].Trim();
        candidate = candidate.Replace('/', '\\');
        if (candidate.Length is 0 or > 1024 || candidate.Any(char.IsControl) ||
            candidate.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0) return false;
        if (candidate.Contains('\\'))
        {
            if (candidate.Length < 4 || !char.IsAsciiLetter(candidate[0]) ||
                candidate[1] != ':' || candidate[2] != '\\' || candidate.AsSpan(2).Contains(':') ||
                !candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
            var parts = candidate[3..].Split('\\');
            if (parts.Any(part => part.Length == 0 || part is "." or "..")) return false;
        }
        else if (candidate.IndexOfAny([':', ';', ',']) >= 0 || candidate is "." or "..")
            return false;
        launcher = candidate;
        return true;
    }

    internal static bool Matches(string launcher, ProcessMetadata process)
    {
        if (launcher.Contains('\\'))
            return !string.IsNullOrWhiteSpace(process.FullPath) &&
                launcher.Equals(process.FullPath.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase);
        return launcher.Equals(process.ProcessName, StringComparison.OrdinalIgnoreCase) ||
               launcher.Equals(Path.GetFileNameWithoutExtension(process.ProcessName), StringComparison.OrdinalIgnoreCase);
    }
}
