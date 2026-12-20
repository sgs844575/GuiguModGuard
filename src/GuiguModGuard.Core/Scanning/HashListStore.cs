using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public sealed class HashListStore
{
    public HashSet<string> Allowlist { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Denylist { get; } = new(StringComparer.OrdinalIgnoreCase);

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "GuiguModGuard",
        "hash-lists");

    public static HashListStore Load(ScanOptions options)
    {
        var store = new HashListStore();
        LoadInto(store.Allowlist, options.AllowlistPath);
        foreach (var path in options.AdditionalAllowlistPaths)
        {
            LoadInto(store.Allowlist, path);
        }

        LoadInto(store.Denylist, options.DenylistPath);
        return store;
    }

    public void Apply(FileReport report)
    {
        if (string.IsNullOrWhiteSpace(report.Sha256))
        {
            return;
        }

        report.HashAllowlisted = Allowlist.Contains(report.Sha256);
        report.HashDenylisted = Denylist.Contains(report.Sha256);
        if (report.HashDenylisted)
        {
            report.Findings.Add(new Finding
            {
                RuleId = "KNOWN_MALICIOUS_HASH",
                Title = "SHA256 命中本地威胁黑名单",
                Description = "该文件哈希出现在用户维护的威胁黑名单中。本工具不会联网查询或上传哈希。",
                Severity = Severity.Critical,
                Category = FindingCategory.KnownThreat,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath,
                Evidence = report.Sha256
            });
            return;
        }

        if (!report.HashAllowlisted)
        {
            return;
        }

        report.Findings.RemoveAll(finding => finding.Category is not (FindingCategory.KnownThreat or
            FindingCategory.Archive or FindingCategory.Scanner));
        report.NetworkCapabilities.Clear();
        report.Findings.Add(new Finding
        {
            RuleId = "HASH_ALLOWLISTED",
            Title = "SHA256 命中本地信任白名单",
            Description = "该文件哈希由用户明确信任；常规静态行为提示已抑制，黑名单、压缩包路径和扫描错误仍会保留。",
            Severity = Severity.Info,
            Category = FindingCategory.Integrity,
            FilePath = report.FilePath,
            RelativePath = report.RelativePath,
            Evidence = report.Sha256
        });
    }

    private static void LoadInto(HashSet<string> target, string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return;
        }

        var info = new FileInfo(path);
        if (info.Length > 4 * 1024 * 1024)
        {
            return;
        }

        foreach (var rawLine in File.ReadLines(path))
        {
            var segments = rawLine.Split(new[] { '#' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0)
            {
                continue;
            }

            var line = segments[0].Trim();
            if (line.Length is < 32 or > 128)
            {
                continue;
            }

            var hash = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)[0].Trim();
            if (hash.Length == 64 && hash.All(Uri.IsHexDigit))
            {
                target.Add(hash);
            }
        }
    }
}
