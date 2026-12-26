using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;

namespace Subflow.Core.Diagnostics;

public enum AppLogLevel
{
    Info,
    Warn,
    Error
}

/// <summary>
/// Thread-safe persistent rolling diagnostic logger with automatic credential redaction
/// and bounded disk footprint (<c>%LOCALAPPDATA%\Subflow\logs\subflow.log</c>).
/// </summary>
public sealed partial class AppLogger
{
    public const long DefaultMaxFileBytes = 2 * 1024 * 1024; // 2 MB per file
    public const int DefaultMaxArchiveCount = 2;             // subflow.log + subflow.1.log + subflow.2.log (6 MB max)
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

    public string LogDirectory => _logDir;
    public string ActiveLogFilePath => _activeLogPath;

    public AppLogger(
        string logDirectory,
        long maxFileBytes = DefaultMaxFileBytes,
        int maxArchiveCount = DefaultMaxArchiveCount)
    {
        _logDir = logDirectory;
        _activeLogPath = Path.Combine(logDirectory, "subflow.log");
        _maxFileBytes = Math.Max(4096, maxFileBytes);
        _maxArchiveCount = Math.Max(1, maxArchiveCount);
    }

    public static string GetDefaultLogDirectory()
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Subflow", "logs");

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

        string sanitized = RedactSecrets(rawMessage.Trim());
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

        PersistLineToDisk(diskLine);
    }

    public List<string> GetRecentMemoryLines(int maxCount = 120)
        => _memoryRing.Reverse().Take(maxCount).ToList();

    public void ClearMemoryLines()
    {
        while (_memoryRing.TryDequeue(out _)) { }
    }

    /// <summary>
    /// Builds a sanitized diagnostic bundle (environment header + recent disk/memory logs) for 1-click clipboard export.
    /// </summary>
    public string ExportDiagnosticBundle(string appVersion, bool isAdmin, bool isEngineRunning)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== Subflow Diagnostic Report ===");
        sb.AppendLine($"Timestamp : {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"Version   : v{appVersion} (x64)");
        sb.AppendLine($"OS        : {Environment.OSVersion}");
        sb.AppendLine($"Elevated  : {isAdmin} | EngineRunning: {isEngineRunning}");
        sb.AppendLine(@"LogPath   : %LOCALAPPDATA%\Subflow\logs");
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

    private static string RedactForExport(string line)
    {
        // Re-filter archives produced by older versions, including previously retained usernames.
        string clean = RedactSecrets(line);
        clean = Regex.Replace(clean, @"(?i)\b[a-z]:[\\/][^\r\n]*", "[path]");
        clean = Regex.Replace(clean, @"(?i)\[Relay:[^\]]*\]", "[Relay]");
        clean = Regex.Replace(clean, @"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", "[ip]");
        clean = Regex.Replace(clean, @"(?i)(?:[a-f0-9]{0,4}:){2,}[a-f0-9:]+(?:%\d+)?", m =>
            m.Value.Contains("::") || m.Value.Count(c => c == ':') > 2 ? "[ip]" : m.Value);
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

    private void PersistLineToDisk(string diskLine)
    {
        if (Encoding.UTF8.GetByteCount(diskLine) > _maxFileBytes)
            diskLine = "[WARN] Oversized log entry omitted." + Environment.NewLine;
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

        string oldest = Path.Combine(_logDir, $"subflow.{_maxArchiveCount}.log");
        if (File.Exists(oldest))
            File.Delete(oldest);

        for (int i = _maxArchiveCount - 1; i >= 1; i--)
        {
            string src = Path.Combine(_logDir, $"subflow.{i}.log");
            string dst = Path.Combine(_logDir, $"subflow.{i + 1}.log");
            if (File.Exists(src))
                File.Move(src, dst, overwrite: true);
        }

        File.Move(_activeLogPath, Path.Combine(_logDir, "subflow.1.log"), overwrite: true);
    }

    private List<string> ReadRecentDiskLines(int maxLines)
    {
        lock (_fileLock)
        {
            try
            {
                if (!File.Exists(_activeLogPath))
                    return [];

                using var fs = new FileStream(_activeLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                var all = new Queue<string>(maxLines + 1);
                while (sr.ReadLine() is { } line)
                {
                    all.Enqueue(line);
                    if (all.Count > maxLines)
                        all.Dequeue();
                }
                return all.ToList();
            }
            catch
            {
                return [];
            }
        }
    }
}
