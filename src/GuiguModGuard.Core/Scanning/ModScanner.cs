using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public static class ModScanner
{
    public static async Task<ScanReport> ScanGameAsync(string gameRoot, ScanOptions options, ScanTrigger trigger,
        IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var started = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var report = new ScanReport
        {
            Trigger = trigger,
            StartedAtUtc = started,
            GameRoot = Path.GetFullPath(gameRoot),
            Limitations = new List<string> { EngineInfo.Limitations }
        };

        var discovery = ModPackageDiscoverer.Discover(report.GameRoot, options.IncludeSteamWorkshop,
            options.WorkshopPath);
        report.Roots.AddRange(discovery.Roots);
        report.Messages.AddRange(discovery.Messages);
        var hashLists = HashListStore.Load(options);
        var totalUnits = Math.Max(1, discovery.Packages.Count);
        var completedUnits = 0;

        foreach (var discovered in discovery.Packages)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress
            {
                Phase = "扫描 MOD 包",
                CurrentPath = discovered.RootPath,
                CompletedUnits = completedUnits,
                TotalUnits = totalUnits
            });

            var package = new PackageReport
            {
                Name = discovered.Name,
                RootPath = discovered.RootPath,
                RootKind = discovered.RootKind
            };

            foreach (var file in discovered.Files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var relativePath = PathUtility.GetRelativePath(report.GameRoot, file);
                try
                {
                    var fileReport = FileScanner.ScanFile(file, relativePath, options, cancellationToken);
                    hashLists.Apply(fileReport);
                    package.Files.Add(fileReport);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                               System.Security.SecurityException)
                {
                    package.Files.Add(new FileReport
                    {
                        FilePath = file,
                        RelativePath = relativePath,
                        Length = 0,
                        Scanned = false,
                        SkipReason = ex.Message,
                        Findings = new List<Finding>
                        {
                            new()
                            {
                                RuleId = "FILE_READ_ERROR",
                                Title = "MOD 文件无法读取",
                                Description = "文件可能被占用、无权限或已删除。",
                                Severity = Severity.Medium,
                                Category = FindingCategory.Scanner,
                                FilePath = file,
                                RelativePath = relativePath,
                                Evidence = ex.Message
                            }
                        }
                    });
                }
            }

            package.TotalBytes = package.Files.Sum(file => file.Length);
            package.Fingerprint = ComputePackageFingerprint(package);
            package.Findings = package.Files.SelectMany(file => file.Findings).ToList();
            report.Packages.Add(package);
            completedUnits++;
        }

        report.Findings = report.Packages.SelectMany(package => package.Findings).ToList();
        var defender = await WindowsDefenderScanner.ScanRootsAsync(discovery.Roots, options, progress,
            cancellationToken).ConfigureAwait(false);
        report.Findings.AddRange(defender.Findings);
        report.Messages.AddRange(defender.Messages);
        report.Messages.Add($"已扫描 {report.Packages.Count} 个 MOD 包、{report.Packages.Sum(package => package.Files.Count)} 个文件。");

        stopwatch.Stop();
        report.CompletedAtUtc = DateTimeOffset.UtcNow;
        report.Summary = Summarize(report, stopwatch.ElapsedMilliseconds);
        report.Summary.Incomplete |= discovery.LimitReached || report.Summary.SkippedFileCount > 0 || defender.Incomplete;
        report.Summary.RiskLevel = DetermineRiskLevel(report.Summary);
        return report;
    }

    public static async Task<ScanReport> ScanArchiveAsync(string archivePath, ScanOptions options,
        IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var started = DateTimeOffset.UtcNow;
        var stopwatch = Stopwatch.StartNew();
        var fullPath = Path.GetFullPath(archivePath);
        var report = new ScanReport
        {
            Trigger = ScanTrigger.ArchiveImport,
            StartedAtUtc = started,
            GameRoot = Path.GetDirectoryName(fullPath) ?? string.Empty,
            Roots = new List<string> { fullPath },
            Limitations = new List<string> { EngineInfo.Limitations }
        };

        var relativePath = Path.GetFileName(fullPath);
        progress?.Report(new ScanProgress { Phase = "扫描压缩包", CurrentPath = fullPath });
        var file = FileScanner.ScanFile(fullPath, relativePath, options, cancellationToken);
        HashListStore.Load(options).Apply(file);
        var package = new PackageReport
        {
            Name = $"[压缩包] {Path.GetFileNameWithoutExtension(fullPath)}",
            RootPath = fullPath,
            RootKind = "Archive",
            Files = new List<FileReport> { file },
            TotalBytes = file.Length,
            Findings = file.Findings
        };
        package.Fingerprint = ComputePackageFingerprint(package);
        report.Packages.Add(package);
        report.Findings = file.Findings.ToList();

        var defender = await WindowsDefenderScanner.ScanRootsAsync(new[] { fullPath }, options, progress,
            cancellationToken).ConfigureAwait(false);
        report.Findings.AddRange(defender.Findings);
        report.Messages.AddRange(defender.Messages);

        stopwatch.Stop();
        report.CompletedAtUtc = DateTimeOffset.UtcNow;
        report.Summary = Summarize(report, stopwatch.ElapsedMilliseconds);
        report.Summary.Incomplete |= !file.Scanned || defender.Incomplete;
        report.Summary.RiskLevel = DetermineRiskLevel(report.Summary);
        return report;
    }

    public static ScanSummary Summarize(ScanReport report, long durationMilliseconds = 0)
    {
        var summary = new ScanSummary
        {
            PackageCount = report.Packages.Count,
            FileCount = report.Packages.Sum(package => package.Files.Count),
            FindingCount = report.Findings.Count,
            DurationMilliseconds = durationMilliseconds,
            KnownThreatDetected = report.Findings.Any(finding => finding.Category == FindingCategory.KnownThreat),
            NetworkCapabilityDetected = report.Findings.Any(finding => finding.Category == FindingCategory.Network) ||
                                         report.Packages.SelectMany(package => package.Files)
                                             .Any(file => file.NetworkCapabilities.Count > 0),
            ProcessExecutionDetected = report.Findings.Any(finding => finding.Category == FindingCategory.ProcessExecution)
        };

        foreach (var finding in report.Findings)
        {
            switch (finding.Severity)
            {
                case Severity.Critical:
                    summary.CriticalCount++;
                    break;
                case Severity.High:
                    summary.HighCount++;
                    break;
                case Severity.Medium:
                    summary.MediumCount++;
                    break;
                case Severity.Low:
                    summary.LowCount++;
                    break;
                case Severity.Info:
                    summary.InfoCount++;
                    break;
            }
        }

        summary.ScannedFileCount = report.Packages.SelectMany(package => package.Files).Count(file => file.Scanned);
        summary.SkippedFileCount = report.Packages.SelectMany(package => package.Files).Count(file => !file.Scanned);
        return summary;
    }

    public static RiskLevel DetermineRiskLevel(ScanSummary summary)
    {
        if (summary.Incomplete)
        {
            return RiskLevel.Incomplete;
        }

        if (summary.CriticalCount > 0 || summary.HighCount > 0)
        {
            return RiskLevel.HighRisk;
        }

        if (summary.MediumCount > 0)
        {
            return RiskLevel.NeedsReview;
        }

        return summary.LowCount > 0 || summary.InfoCount > 0 ? RiskLevel.Informational : RiskLevel.Clean;
    }

    public static string ComputePackageFingerprint(PackageReport package)
    {
        var content = string.Join("\n", package.Files
            .OrderBy(file => file.RelativePath, StringComparer.OrdinalIgnoreCase)
            .Select(file => $"{file.RelativePath}\t{file.Length}\t{file.Sha256}"));
        using var sha256 = SHA256.Create();
        return HexUtility.ToHexString(sha256.ComputeHash(Encoding.UTF8.GetBytes(content)));
    }

    public static RiskLevel PackageRisk(PackageReport package)
    {
        if (package.Files.Any(file => !file.Scanned))
        {
            return RiskLevel.Incomplete;
        }

        var maxSeverity = package.Findings.Count == 0 ? Severity.Info : package.Findings.Max(finding => finding.Severity);
        return maxSeverity switch
        {
            Severity.Critical or Severity.High => RiskLevel.HighRisk,
            Severity.Medium => RiskLevel.NeedsReview,
            Severity.Low => RiskLevel.Informational,
            _ => RiskLevel.Clean
        };
    }
}
