using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;

namespace PidRoute.Core.Updates;

/// <summary>Replace only the portable program, in the same directory and with
/// the current user's permissions. A driver change needs a full new archive.</summary>
internal static class PortableUpdate
{
    internal static void Apply(ZipArchive archive, string executable, string version, Action restart)
    {
        if (!Path.GetFileName(executable).Equals("PidRoute.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Extract the full portable release into a new folder.");
        var directory = Path.GetDirectoryName(executable)!;
        if (IsLink(executable) || IsLink(directory)) throw new IOException("The portable path is redirected.");

        // Read only the known release entries. Never extract arbitrary filenames.
        ZipArchiveEntry Entry(string file)
        {
            var entries = archive.Entries.Where(e =>
                e.FullName.Replace('\\', '/').Equals("PidRoute/" + file, StringComparison.OrdinalIgnoreCase)).ToList();
            if (entries.Count != 1 || entries[0].Length is <= 0 or > 256 * 1024 * 1024)
                throw new InvalidDataException($"Missing or invalid {file}.");
            return entries[0];
        }

        foreach (var file in new[] { "WinDivert.dll", "WinDivert64.sys" })
        {
            var target = Path.Combine(directory, file);
            if (!File.Exists(target) || IsLink(target)) throw new InvalidDataException($"Missing local {file}.");
            using var current = File.OpenRead(target);
            using var packaged = Entry(file).Open();
            if (!SHA256.HashData(current).AsSpan().SequenceEqual(SHA256.HashData(packaged)))
                throw new InvalidOperationException("Driver files changed. Extract the full portable release into a new folder.");
        }

        var replacement = Entry("PidRoute.exe");
        var temp = Path.Combine(directory, $".PidRoute-{Guid.NewGuid():N}.tmp");
        var previous = Path.Combine(directory, "PidRoute.exe.previous");
        if (File.Exists(previous) && (IsLink(previous) || FileVersionInfo.GetVersionInfo(previous).ProductName != "PidRoute"))
            throw new IOException("The rollback path is in use.");

        bool ownsTemporary = false;
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                ownsTemporary = true;
                using var source = replacement.Open();
                source.CopyTo(output);
                output.Flush(flushToDisk: true);
                if (output.Length != replacement.Length) throw new InvalidDataException("Incomplete portable executable.");
            }
            var metadata = FileVersionInfo.GetVersionInfo(temp);
            if (metadata.ProductName != "PidRoute" ||
                $"{metadata.FileMajorPart}.{metadata.FileMinorPart}.{metadata.FileBuildPart}" != version)
                throw new InvalidDataException("Portable package version does not match the selected release.");

            File.Replace(temp, executable, previous);
            ownsTemporary = false;
            try { restart(); }
            catch
            {
                // A launch failure must leave the previous image available at the original path.
                File.Replace(previous, executable, null);
                throw;
            }
        }
        finally
        {
            if (ownsTemporary) File.Delete(temp);
        }
    }

    private static bool IsLink(string path) => File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint);
}
