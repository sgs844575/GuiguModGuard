using System.Security.Cryptography;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public static class FileScanner
{
    public static FileReport ScanFile(string path, string relativePath, ScanOptions options,
        CancellationToken cancellationToken)
    {
        var report = new FileReport
        {
            FilePath = path,
            RelativePath = relativePath,
            Length = new FileInfo(path).Length
        };

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 64 * 1024, options: FileOptions.SequentialScan);
        ScanSeekableStream(stream, report, options, cancellationToken, scanArchive: true);
        return report;
    }

    public static FileReport ScanStream(Stream stream, long length, string displayPath, string relativePath,
        ScanOptions options, CancellationToken cancellationToken, bool scanArchive = false)
    {
        var report = new FileReport
        {
            FilePath = displayPath,
            RelativePath = relativePath,
            Length = length
        };

        if (!stream.CanSeek)
        {
            using var buffer = CopyToSeekable(stream, length, options.MaxFileBytes, cancellationToken);
            ScanSeekableStream(buffer, report, options, cancellationToken, scanArchive);
        }
        else
        {
            ScanSeekableStream(stream, report, options, cancellationToken, scanArchive);
        }

        return report;
    }

    private static void ScanSeekableStream(Stream stream, FileReport report, ScanOptions options,
        CancellationToken cancellationToken, bool scanArchive)
    {
        if (report.Length > options.MaxFileBytes)
        {
            report.Scanned = false;
            report.SkipReason = $"文件超过 {options.MaxFileBytes / (1024 * 1024)} MB 上限";
            report.Findings.Add(CreateScannerFinding(report, "FILE_TOO_LARGE", "文件过大，未完整扫描",
                "为避免卡顿和资源耗尽，跳过大文件。可手动提高上限或使用专业杀毒软件。", Severity.Medium));
            return;
        }

        report.Scanned = true;
        stream.Position = 0;
        report.Sha256 = ComputeSha256(stream, cancellationToken);
        stream.Position = 0;

        var isArchive = scanArchive && ArchiveScanner.LooksLikeArchive(report.FilePath);
        if (isArchive)
        {
            ArchiveScanner.ScanZipStream(stream, report, options, cancellationToken, depth: 0);
            report.IsArchive = true;
            return;
        }

        if (LooksLikePeImage(stream))
        {
            var metadataOk = ManagedAssemblyAnalyzer.Analyze(stream, report, options, cancellationToken);
            if (!metadataOk)
            {
                report.Scanned = false;
            }
        }

        stream.Position = 0;
        FileContentAnalyzer.AnalyzeStream(stream, report, options, cancellationToken);
    }

    public static string ComputeSha256(Stream stream, CancellationToken cancellationToken)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[128 * 1024];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            hash.AppendData(buffer, 0, read);
        }

        return HexUtility.ToHexString(hash.GetHashAndReset());
    }

    public static MemoryStream CopyToSeekable(Stream source, long expectedLength, int maxBytes,
        CancellationToken cancellationToken)
    {
        var target = new MemoryStream();
        var buffer = new byte[128 * 1024];
        long total = 0;
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            total += read;
            if (total > maxBytes)
            {
                target.Dispose();
                throw new InvalidDataException($"解压后的条目超过 {maxBytes} 字节上限。");
            }

            target.Write(buffer, 0, read);
        }

        if (expectedLength >= 0 && total != expectedLength)
        {
            target.Dispose();
            throw new InvalidDataException("解压后的条目长度与 ZIP 目录声明不一致。");
        }

        target.Position = 0;
        return target;
    }

    private static bool LooksLikePeImage(Stream stream)
    {
        var header = new byte[2];
        stream.Position = 0;
        var read = stream.Read(header, 0, header.Length);
        stream.Position = 0;
        return read == 2 && header[0] == (byte)'M' && header[1] == (byte)'Z';
    }

    private static Finding CreateScannerFinding(FileReport report, string ruleId, string title, string description,
        Severity severity) => new()
    {
        RuleId = ruleId,
        Title = title,
        Description = description,
        Severity = severity,
        Category = FindingCategory.Scanner,
        FilePath = report.FilePath,
        RelativePath = report.RelativePath
    };
}
