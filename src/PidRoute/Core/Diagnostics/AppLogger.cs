using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace PidRoute.Core.Diagnostics;

public enum AppLogLevel
{
    Info,
    Warn,
    Error
}

/// <summary>
/// Thread-safe persistent rolling diagnostic logger with automatic credential redaction
/// and bounded disk footprint (<c>%LOCALAPPDATA%\PidRoute\logs\pidroute.log</c>).
/// </summary>
public sealed partial class AppLogger
{
    public const long DefaultMaxFileBytes = 2 * 1024 * 1024; // 2 MB per file
    public const int DefaultMaxArchiveCount = 2;             // pidroute.log + pidroute.1.log + pidroute.2.log (6 MB max)
    public const int MaxSingleEntryChars = 4096;
    private const int MaxMemoryLines = 200;

    private static readonly Lazy<AppLogger> SharedInstance = new(() => new AppLogger(GetDefaultLogDirectory()));
    public static AppLogger Shared => SharedInstance.Value;

    private readonly string _logDir;
    private readonly string _activeLogPath;
    private readonly long _maxFileBytes;
    private readonly int _maxArchiveCount;
    private readonly object _fileLock = new();
    private readonly ConcurrentQueue<string> _memoryRing = new();

    [GeneratedRegex(@"(?i)(https?|socks5)://[^/\s?#]+@", RegexOptions.CultureInvariant)]
    private static partial Regex UrlCredentialRegex();

    [GeneratedRegex(@"(?i)(Proxy-Authorization|Authorization)\s*:\s*(?:Basic|Bearer)\s+[^\s,;]+", RegexOptions.CultureInvariant)]
    private static partial Regex BasicAuthHeaderRegex();

    [GeneratedRegex(@"(?i)dpapi:[A-Za-z0-9+/=]+", RegexOptions.CultureInvariant)]
    private static partial Regex DpapiTokenRegex();

    // Unquoted paths may contain whitespace. Prefer hiding ambiguous suffixes to leaking path segments.
    [GeneratedRegex(@"(?i)""(?:[a-z]:[\\/]|\\\\)[^""\r\n]*""|'(?:[a-z]:[\\/]|\\\\)[^'\r\n]*'|(?:\b[a-z]:[\\/]|\\\\)(?:\?\\[a-z]:\\)?[^:\r\n]*", RegexOptions.CultureInvariant)]
    private static partial Regex WindowsPathExportRegex();

    [GeneratedRegex(@"(?i)\[Relay:[^\]]*\]", RegexOptions.CultureInvariant)]
    private static partial Regex RelayLabelExportRegex();

    [GeneratedRegex(@"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4CandidateRegex();

    [GeneratedRegex(@"(?i)(?:[a-f0-9]{0,4}:){2,}[a-f0-9:]+(?:%\d+)?", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv6CandidateRegex();

    public string LogDirectory => _logDir;
    public string ActiveLogFilePath => _activeLogPath;

    public AppLogger(
        string logDirectory,
        long maxFileBytes = DefaultMaxFileBytes,
        int maxArchiveCount = DefaultMaxArchiveCount)
    {
        _logDir = logDirectory;
        _activeLogPath = Path.Combine(logDirectory, "pidroute.log");
        _maxFileBytes = Math.Max(4096, maxFileBytes);
        _maxArchiveCount = Math.Max(1, maxArchiveCount);
    }

    public static string GetDefaultLogDirectory()
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PidRoute", "logs");

    public void Info(string message) => Write(AppLogLevel.Info, message);
    public void Warn(string message) => Write(AppLogLevel.Warn, message);
    public void Error(string message, Exception? ex = null)
        => Write(AppLogLevel.Error, ex is null ? message : $"{message} ({ex.GetType().Name}: {ex.Message})");

    /// <summary>
    /// Auto-classifies legacy bracketed engine messages (e.g. "[Update Error] ...", "[Storage Warning] ...")
    /// and writes them to both the in-memory UI ring buffer and the rolling disk log.
    /// </summary>
    public void LogAuto(string message)
    {
        AppLogLevel level = InferLevel(message);
        Write(level, message);
    }

    public void Write(AppLogLevel level, string rawMessage)
    {
        if (string.IsNullOrWhiteSpace(rawMessage))
            return;

        // Do not cut off the terminating @ before the credential matcher runs.
        string sanitized = rawMessage.Length > 64 * 1024
            ? "[Oversized log entry omitted]"
            : RedactSecrets(rawMessage.Trim());
        if (sanitized.Length > MaxSingleEntryChars)
            sanitized = string.Concat(sanitized.AsSpan(0, MaxSingleEntryChars), " ...[shortened]");

        string levelTag = level switch
        {
            AppLogLevel.Error => "ERROR",
            AppLogLevel.Warn => "WARN",
            _ => "INFO"
        };

        var now = DateTime.Now;
        string uiLine = $"[{now:HH:mm:ss}] [{levelTag}] {sanitized}";
        string diskLine = $"{now:yyyy-MM-dd HH:mm:ss.fff} [{levelTag,-5}] [T{Environment.CurrentManagedThreadId}] {sanitized}{Environment.NewLine}";

        _memoryRing.Enqueue(uiLine);
        while (_memoryRing.Count > MaxMemoryLines)
            _memoryRing.TryDequeue(out _);

        PersistLineToDisk(diskLine, now);
    }

    public List<string> GetRecentMemoryLines(int maxCount = 120)
        => _memoryRing.Reverse().Take(maxCount).ToList();

    public void ClearMemoryLines()
    {
        while (_memoryRing.TryDequeue(out _)) { }
    }

    /// <summary>
    /// Builds a sanitized diagnostic bundle (environment header + recent disk/memory logs across rollovers)
    /// for 1-click clipboard export.
    /// </summary>
    public string ExportDiagnosticBundle(string appVersion, bool isAdmin, bool isEngineRunning)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== PidRoute Diagnostic Report ===");
        sb.AppendLine($"Timestamp : {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"Version   : v{appVersion} (x64)");
        sb.AppendLine($"OS        : {Environment.OSVersion}");
        sb.AppendLine($"Elevated  : {isAdmin} | EngineRunning: {isEngineRunning}");
        sb.AppendLine(@"LogPath   : %LOCALAPPDATA%\PidRoute\logs");
        sb.AppendLine("=================================");

        List<string> lines = ReadRecentDiskLines(160);
        if (lines.Count == 0)
        {
            lines = _memoryRing.ToList();
        }

        foreach (string line in lines)
            sb.AppendLine(RedactForExport(line));

        return sb.ToString();
    }

    public static string RedactForExport(string line)
    {
        if (string.IsNullOrEmpty(line))
            return line;

        // Older builds could cut credentials before the closing @. Never re-export such lines.
        if (line.EndsWith("...[truncated]", StringComparison.Ordinal))
            return "[Legacy truncated entry omitted]";

        string clean = RedactSecrets(line);
        clean = WindowsPathExportRegex().Replace(clean, "[path]");
        clean = RelayLabelExportRegex().Replace(clean, "[Relay]");

        clean = Ipv4CandidateRegex().Replace(clean, m =>
        {
            string val = m.Value;
            // Preserve local loopback / unspecified diagnostic addresses (zero PII, vital for local proxy debugging)
            if (val is "127.0.0.1" or "0.0.0.0")
                return val;

            // Compare a whole field name, so "Server=" cannot match "ver=".
            var prefix = clean.AsSpan(0, m.Index).TrimEnd();
            bool assignment = prefix.EndsWith("=", StringComparison.Ordinal);
            if (assignment)
                prefix = prefix[..^1].TrimEnd();
            int start = prefix.Length;
            while (start > 0 && (char.IsLetterOrDigit(prefix[start - 1]) || prefix[start - 1] == '_'))
                start--;
            var field = prefix[start..];
            if (field.Equals("Version", StringComparison.OrdinalIgnoreCase) ||
                field.Equals("FileVersion", StringComparison.OrdinalIgnoreCase) ||
                field.Equals("AssemblyVersion", StringComparison.OrdinalIgnoreCase) ||
                (assignment && field.Equals("ver", StringComparison.OrdinalIgnoreCase)))
                return val;

            return IPAddress.TryParse(val, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? "[ip]"
                : val;
        });

        clean = Ipv6CandidateRegex().Replace(clean, m =>
        {
            string val = m.Value;
            if (!val.Contains("::", StringComparison.Ordinal) && val.Count(static c => c == ':') <= 2)
                return val;

            string withoutZone = val.Contains('%') ? val[..val.IndexOf('%')] : val;
            if (IPAddress.TryParse(withoutZone, out var ip6) && IPAddress.IsLoopback(ip6))
                return val;

            return "[ip]";
        });

        return clean;
    }

    public static string RedactSecrets(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        string res = UrlCredentialRegex().Replace(input, "$1://***@");
        res = BasicAuthHeaderRegex().Replace(res, "$1: ***");
        res = DpapiTokenRegex().Replace(res, "dpapi:***");
        return res;
    }

    private static AppLogLevel InferLevel(string msg)
    {
        if (msg.Contains("Error", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("Exception", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("Blocked (Missing Proxy)", StringComparison.OrdinalIgnoreCase))
        {
            return AppLogLevel.Error;
        }

        if (msg.Contains("Warn", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("[Policy]", StringComparison.OrdinalIgnoreCase))
        {
            return AppLogLevel.Warn;
        }

        return AppLogLevel.Info;
    }

    private void PersistLineToDisk(string diskLine, DateTime timestamp)
    {
        int byteLen = Encoding.UTF8.GetByteCount(diskLine);
        if (byteLen > _maxFileBytes)
        {
            diskLine = $"{timestamp:yyyy-MM-dd HH:mm:ss.fff} [WARN ] [T{Environment.CurrentManagedThreadId}] Oversized log entry omitted ({byteLen} bytes > limit {_maxFileBytes}).{Environment.NewLine}";
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(diskLine);
        lock (_fileLock)
        {
            try
            {
                Directory.CreateDirectory(_logDir);
                RotateIfExceedsLimit_NoLock(utf8.Length);
                using var fs = new FileStream(_activeLogPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                fs.Write(utf8, 0, utf8.Length);
            }
            catch
            {
                // Logging must never crash or disrupt packet routing
            }
        }
    }

    private void RotateIfExceedsLimit_NoLock(int incomingBytes)
    {
        if (!File.Exists(_activeLogPath))
            return;

        long currentLen = new FileInfo(_activeLogPath).Length;
        if (currentLen + incomingBytes <= _maxFileBytes)
            return;

        string oldest = Path.Combine(_logDir, $"pidroute.{_maxArchiveCount}.log");
        if (File.Exists(oldest))
            File.Delete(oldest);

        for (int i = _maxArchiveCount - 1; i >= 1; i--)
        {
            string src = Path.Combine(_logDir, $"pidroute.{i}.log");
            string dst = Path.Combine(_logDir, $"pidroute.{i + 1}.log");
            if (File.Exists(src))
                File.Move(src, dst, overwrite: true);
        }

        File.Move(_activeLogPath, Path.Combine(_logDir, "pidroute.1.log"), overwrite: true);
    }

    private List<string> ReadRecentDiskLines(int maxLines)
    {
        lock (_fileLock)
        {
            try
            {
                var activeTail = ReadFileTail_NoLock(_activeLogPath, maxLines);
                if (activeTail.Count >= maxLines)
                    return activeTail;

                // If pidroute.log just rotated, stitch trailing lines from pidroute.1.log so exported context isn't empty
                string prevArchive = Path.Combine(_logDir, "pidroute.1.log");
                if (!File.Exists(prevArchive))
                    return activeTail;

                int needed = maxLines - activeTail.Count;
                var prevTail = ReadFileTail_NoLock(prevArchive, needed);
                prevTail.AddRange(activeTail);
                return prevTail;
            }
            catch
            {
                return [];
            }
        }
    }

    private static List<string> ReadFileTail_NoLock(string path, int maxLines)
    {
        if (maxLines <= 0 || !File.Exists(path))
            return [];

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        var queue = new Queue<string>(Math.Min(maxLines + 1, 256));
        while (sr.ReadLine() is { } line)
        {
            queue.Enqueue(line);
            if (queue.Count > maxLines)
                queue.Dequeue();
        }
        return queue.ToList();
    }
}
