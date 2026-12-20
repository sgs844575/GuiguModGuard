using System.IO.Compression;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public static class ArchiveScanner
{
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".com", ".scr"
    };

    public static bool LooksLikeArchive(string path)
    {
        var extension = Path.GetExtension(path).ToLowerInvariant();
        return extension is ".zip" or ".rar" or ".7z";
    }

    public static void ScanZipStream(Stream stream, FileReport archiveReport, ScanOptions options,
        CancellationToken cancellationToken, int depth)
    {
        cancellationToken.ThrowIfCancellationRequested();
        stream.Position = 0;

        try
        {
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            if (archive.Entries.Count > options.MaxArchiveEntries)
            {
                AddFinding(archiveReport, "ARCHIVE_TOO_MANY_ENTRIES", "压缩包条目过多",
                    $"条目数超过 {options.MaxArchiveEntries}，未继续扫描。", Severity.High, FindingCategory.Archive);
                archiveReport.Scanned = false;
                return;
            }

            long totalUncompressed = 0;
            foreach (var entry in archive.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                totalUncompressed += entry.Length;

                if (totalUncompressed > options.MaxArchiveBytes)
                {
                    AddFinding(archiveReport, "ARCHIVE_BOMB_LIMIT", "压缩包解压体积超过上限",
                        $"声明解压体积超过 {options.MaxArchiveBytes / (1024 * 1024)} MB，可能为压缩炸弹。",
                        Severity.High, FindingCategory.Archive);
                    archiveReport.Scanned = false;
                    return;
                }
            }

            foreach (var entry in archive.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ScanEntry(archive, entry, archiveReport, options, cancellationToken, depth);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            AddFinding(archiveReport, "ARCHIVE_UNSUPPORTED", "压缩包无法完整读取",
                "仅支持未加密 ZIP；RAR/7Z、加密或损坏压缩包需要先解压到隔离目录后再检测。",
                Severity.Medium, FindingCategory.Scanner, ex.Message);
            archiveReport.Scanned = false;
        }
    }

    private static void ScanEntry(ZipArchive archive, ZipArchiveEntry entry, FileReport archiveReport,
        ScanOptions options, CancellationToken cancellationToken, int depth)
    {
        var relativePath = archiveReport.RelativePath + "!" + entry.FullName;
        var displayPath = archiveReport.FilePath + "!" + entry.FullName;

        if (!IsSafeEntryName(entry.FullName))
        {
            AddFinding(archiveReport, "ARCHIVE_PATH_TRAVERSAL", "压缩包包含危险路径",
                "条目使用绝对路径、盘符或 .. 路径穿越，安装时可能覆盖压缩包目录之外的文件。",
                Severity.Critical, FindingCategory.Archive, entry.FullName);
            return;
        }

        if (string.IsNullOrEmpty(entry.Name))
        {
            return;
        }

        if (ExecutableExtensions.Contains(Path.GetExtension(entry.FullName)))
        {
            AddFinding(archiveReport, "ARCHIVE_EXECUTABLE_ENTRY", "压缩包包含可执行/脚本条目",
                "可执行 DLL、程序或脚本是 MOD 常见内容，也可能是载荷，应结合静态检测结果复核。",
                Severity.Info, FindingCategory.Archive, entry.FullName);
        }

        if (entry.Length > options.MaxFileBytes)
        {
            AddFinding(archiveReport, "ARCHIVE_ENTRY_TOO_LARGE", "压缩包条目过大",
                $"条目超过 {options.MaxFileBytes / (1024 * 1024)} MB，已跳过。", Severity.Medium,
                FindingCategory.Archive, entry.FullName);
            archiveReport.Scanned = false;
            return;
        }

        var compressionRatio = entry.Length > 1024 * 1024 && entry.CompressedLength > 0
            ? entry.Length / (double)entry.CompressedLength
            : 0;
        if (compressionRatio > 200)
        {
            AddFinding(archiveReport, "ARCHIVE_HIGH_COMPRESSION", "压缩包条目压缩比异常",
                $"条目压缩比约 {compressionRatio:F0}:1，应警惕压缩炸弹或隐藏载荷。", Severity.High,
                FindingCategory.Archive, entry.FullName);
        }

        try
        {
            using var entryStream = entry.Open();
            using var buffer = FileScanner.CopyToSeekable(entryStream, entry.Length, options.MaxFileBytes,
                cancellationToken);
            var entryReport = FileScanner.ScanStream(buffer, buffer.Length, displayPath, relativePath, options,
                cancellationToken, scanArchive: false);
            MergeReport(archiveReport, entryReport);

            if (depth < options.MaxArchiveDepth && IsZipName(entry.FullName))
            {
                buffer.Position = 0;
                ScanZipStream(buffer, archiveReport, options, cancellationToken, depth + 1);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException or
                                       System.Security.SecurityException)
        {
            AddFinding(archiveReport, "ARCHIVE_ENTRY_UNREADABLE", "压缩包条目无法扫描",
                "条目可能加密、损坏或触发了大小限制。", Severity.Medium, FindingCategory.Archive,
                $"{entry.FullName}: {ex.Message}");
            archiveReport.Scanned = false;
        }
    }

    public static bool IsSafeEntryName(string entryName)
    {
        if (string.IsNullOrWhiteSpace(entryName) || entryName.IndexOf('\0') >= 0)
        {
            return false;
        }

        var normalized = entryName.Replace('\\', '/');
        if (normalized.StartsWith("/", StringComparison.Ordinal) ||
            normalized.IndexOf(':') >= 0 ||
            Path.IsPathRooted(normalized))
        {
            return false;
        }

        return normalized.Split('/').All(segment => segment is not (".." or "."));
    }

    public static bool IsZipName(string name) =>
        string.Equals(Path.GetExtension(name), ".zip", StringComparison.OrdinalIgnoreCase);

    private static void MergeReport(FileReport target, FileReport source)
    {
        target.Findings.AddRange(source.Findings);
        foreach (var capability in source.NetworkCapabilities)
        {
            if (!target.NetworkCapabilities.Contains(capability, StringComparer.OrdinalIgnoreCase))
            {
                target.NetworkCapabilities.Add(capability);
            }
        }
    }

    private static void AddFinding(FileReport report, string ruleId, string title, string description,
        Severity severity, FindingCategory category, string? evidence = null)
    {
        report.Findings.Add(new Finding
        {
            RuleId = ruleId,
            Title = title,
            Description = description,
            Severity = severity,
            Category = category,
            FilePath = report.FilePath,
            RelativePath = report.RelativePath,
            Evidence = evidence
        });
    }
}
