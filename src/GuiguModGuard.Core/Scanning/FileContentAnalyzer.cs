using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public static class FileContentAnalyzer
{
    private const int ChunkSize = 1024 * 1024;
    private const int OverlapBytes = 512;
    private const int MaxEvidencePerRule = 12;

    private static readonly Regex UrlRegex = new(
        @"https?://[^\s<>""']{4,320}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex DomainRegex = new(
        @"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|io|gg|xyz|top|ru|tk|me|cc|vip|shop|online|site)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex IpRegex = new(
        @"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?\b",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex CommandRegex = new(
        "(?:powershell(?:\\.exe)?|cmd\\.exe\\s*/[ck]|wscript\\.exe|cscript\\.exe|mshta(?:\\.exe)?|regsvr32(?:\\.exe)?|rundll32(?:\\.exe)?|schtasks(?:\\.exe)?|bitsadmin(?:\\.exe)?|certutil(?:\\.exe)?|Invoke-WebRequest|Invoke-Expression|DownloadString|FromBase64String|EncodedCommand|-[wn]\\s*hidden|-nop|-noprofile|curl\\s|wget\\s)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex SensitivePathRegex = new(
        "(?:\\\\AppData\\\\Local\\\\|\\\\AppData\\\\Roaming\\\\|\\\\LocalAppData\\\\|\\\\Steam\\\\config\\\\|loginusers\\.vdf|ssfn\\d*|Local State|Login Data|\\\\Cookies\\\\|wallet\\.dat)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex PersistenceRegex = new(
        "(?:\\\\Startup\\\\|CurrentVersion\\\\Run|schtasks(?:\\.exe)?\\s*/[cs]|New-Service|sc\\.exe\\s+create)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex HighEntropyBlobRegex = new(
        @"\b[A-Za-z0-9+/=]{160,8192}\b",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    public static FileReport AnalyzeFile(string path, string relativePath, ScanOptions options, CancellationToken cancellationToken)
    {
        var report = new FileReport
        {
            FilePath = path,
            RelativePath = relativePath,
            Length = new FileInfo(path).Length
        };

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 64 * 1024, options: FileOptions.SequentialScan);
        AnalyzeStream(stream, report, options, cancellationToken);
        return report;
    }

    public static void AnalyzeStream(Stream stream, FileReport report, ScanOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (report.Length > options.MaxContentBytesPerFile)
        {
            return;
        }

        var evidence = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var networkCapabilities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var isTextLike = IsTextLike(report.FilePath);

        var buffer = new byte[ChunkSize + OverlapBytes];
        var carry = new byte[OverlapBytes];
        var carryLength = 0;
        long totalRead = 0;

        while (totalRead < options.MaxContentBytesPerFile)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var toRead = (int)Math.Min(ChunkSize, options.MaxContentBytesPerFile - totalRead);
            var read = stream.Read(buffer, carryLength, toRead);
            if (read <= 0)
            {
                break;
            }

            var available = carryLength + read;
            var ascii = Encoding.ASCII.GetString(buffer, 0, available);
            var unicode = Encoding.Unicode.GetString(buffer, 0, available);
            totalRead += read;

            foreach (var text in new[] { ascii, unicode })
            {
                ScanPattern(UrlRegex, text, "NETWORK_URL", "发现 HTTP/HTTPS 地址", "MOD 中含有网络地址，可能在运行时访问该地址。", Severity.Low, FindingCategory.Network, evidence, networkCapabilities, "HttpUrl", report, cancellationToken);

                if (isTextLike)
                {
                    ScanPattern(DomainRegex, text, "NETWORK_DOMAIN", "发现外部域名", "MOD 中含有外部域名，需要确认其用途。", Severity.Low, FindingCategory.Network, evidence, networkCapabilities, "Domain", report, cancellationToken);
                    ScanPattern(IpRegex, text, "NETWORK_IP", "发现 IP 地址", "文本类 MOD 文件中含有 IP 地址，可能在运行时连接该地址。", Severity.Low, FindingCategory.Network, evidence, networkCapabilities, "IpAddress", report, cancellationToken);
                }

                ScanPattern(CommandRegex, text, "SHELL_COMMAND", "发现命令执行特征", "MOD 中含有 shell、脚本下载或编码命令特征，应人工检查调用上下文。", Severity.High, FindingCategory.ProcessExecution, evidence, null, null, report, cancellationToken);
                ScanPattern(SensitivePathRegex, text, "SENSITIVE_PATH", "发现敏感路径访问特征", "MOD 中含有浏览器、Steam 或凭据相关路径，应确认是否收集敏感信息。", Severity.Medium, FindingCategory.SensitiveAccess, evidence, null, null, report, cancellationToken);
                ScanPattern(PersistenceRegex, text, "PERSISTENCE_FEATURE", "发现持久化特征", "MOD 中含有启动项、服务或计划任务相关特征。", Severity.High, FindingCategory.Persistence, evidence, null, null, report, cancellationToken);
                ScanPattern(HighEntropyBlobRegex, text, "ENCODED_BLOB", "发现长编码数据块", "MOD 中含有较长的 Base64/十六进制样式数据块，可能用于隐藏载荷；也可能是正常资源。", Severity.Medium, FindingCategory.Obfuscation, evidence, null, null, report, cancellationToken);
            }

            if (read == 0)
            {
                break;
            }

            if (available > OverlapBytes)
            {
                Array.Copy(buffer, available - OverlapBytes, carry, 0, OverlapBytes);
                carryLength = OverlapBytes;
            }
            else
            {
                carryLength = available;
                Array.Copy(buffer, 0, carry, 0, carryLength);
            }
        }

        foreach (var capability in networkCapabilities)
        {
            if (!report.NetworkCapabilities.Contains(capability, StringComparer.OrdinalIgnoreCase))
            {
                report.NetworkCapabilities.Add(capability);
            }
        }
    }

    private static void ScanPattern(
        Regex regex,
        string text,
        string ruleId,
        string title,
        string description,
        Severity severity,
        FindingCategory category,
        Dictionary<string, HashSet<string>> evidence,
        HashSet<string>? networkCapabilities,
        string? capability,
        FileReport report,
        CancellationToken cancellationToken)
    {
        if (evidence.TryGetValue(ruleId, out var seen) && seen.Count >= MaxEvidencePerRule)
        {
            return;
        }

        MatchCollection matches;
        try
        {
            matches = regex.Matches(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return;
        }

        if (!evidence.TryGetValue(ruleId, out seen))
        {
            seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            evidence[ruleId] = seen;
        }

        foreach (Match match in matches)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var value = match.Value.Trim();
            if (value.Length == 0 || !seen.Add(value))
            {
                continue;
            }

            if (capability != null && networkCapabilities != null)
            {
                networkCapabilities.Add(capability);
            }

            report.Findings.Add(new Finding
            {
                RuleId = ruleId,
                Title = title,
                Description = description,
                Severity = severity,
                Category = category,
                FilePath = report.FilePath,
                RelativePath = report.RelativePath,
                Evidence = Truncate(value, 360)
            });

            if (seen.Count >= MaxEvidencePerRule)
            {
                break;
            }
        }
    }

    private static bool IsTextLike(string path)
    {
        var extension = Path.GetExtension(path).ToLowerInvariant();
        return extension is ".txt" or ".json" or ".cfg" or ".ini" or ".xml" or ".config" or ".cs" or ".bat" or
            ".cmd" or ".ps1" or ".vbs" or ".js" or ".html" or ".htm" or ".md" or ".yaml" or ".yml" or ".log" or
            ".url" or ".lnk";
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value.Substring(0, maxLength) + "…";
}
