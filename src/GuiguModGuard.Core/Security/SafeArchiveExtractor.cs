using System.IO.Compression;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Scanning;

namespace GuiguModGuard.Core.Security;

public static class SafeArchiveExtractor
{
    public static IReadOnlyList<string> Extract(string archivePath, string destinationRoot, ScanOptions options,
        CancellationToken cancellationToken)
    {
        var fullArchivePath = Path.GetFullPath(archivePath);
        var fullDestination = Path.GetFullPath(destinationRoot);
        if (Directory.Exists(fullDestination) && Directory.EnumerateFileSystemEntries(fullDestination).Any())
        {
            throw new IOException("解压目标目录必须为空，以避免覆盖已有文件。");
        }

        Directory.CreateDirectory(fullDestination);
        var extracted = new List<string>();
        long total = 0;
        using var archive = ZipFile.OpenRead(fullArchivePath);
        if (archive.Entries.Count > options.MaxArchiveEntries)
        {
            throw new InvalidDataException("压缩包条目数超过上限。");
        }

        foreach (var entry in archive.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ArchiveScanner.IsSafeEntryName(entry.FullName))
            {
                throw new InvalidDataException($"危险压缩包路径：{entry.FullName}");
            }

            if (string.IsNullOrEmpty(entry.Name))
            {
                continue;
            }

            total += entry.Length;
            if (total > options.MaxArchiveBytes)
            {
                throw new InvalidDataException("压缩包解压总体积超过上限。");
            }

            var targetPath = Path.GetFullPath(Path.Combine(fullDestination,
                entry.FullName.Replace('/', Path.DirectorySeparatorChar)));
            if (!targetPath.StartsWith(fullDestination + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"压缩包路径越界：{entry.FullName}");
            }

            Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
            using var source = entry.Open();
            using var destination = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            var buffer = new byte[128 * 1024];
            int read;
            while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                destination.Write(buffer, 0, read);
            }
            extracted.Add(targetPath);
        }

        return extracted;
    }
}
