using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Policy;
using GuiguModGuard.Core.Scanning;

namespace GuiguModGuard.Core.Reporting;

public sealed class SavedReport
{
    public string JsonPath { get; set; } = string.Empty;
    public string? HtmlPath { get; set; }
}

public static class ReportStore
{
    private static readonly object EventFileLock = new();
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static readonly JsonSerializerOptions EventJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string DefaultDirectory(string gameRoot) => Path.Combine(gameRoot, "ModGuardReports");

    public static SavedReport Save(ScanReport report, string directory, bool includeHtml = true)
    {
        Directory.CreateDirectory(directory);
        var timestamp = report.CompletedAtUtc.ToLocalTime().ToString("yyyyMMdd-HHmmss-fff");
        var baseName = $"{timestamp}-{report.Trigger}-{report.ScanId.Substring(0, 8)}";
        var jsonPath = Path.Combine(directory, baseName + ".json");
        var json = JsonSerializer.Serialize(report, JsonOptions);
        WriteAtomically(jsonPath, json);

        string? htmlPath = null;
        if (includeHtml)
        {
            htmlPath = Path.Combine(directory, baseName + ".html");
            WriteAtomically(htmlPath, HtmlReportRenderer.Render(report));
        }

        return new SavedReport { JsonPath = jsonPath, HtmlPath = htmlPath };
    }

    public static void AppendEvent(string path, RuntimeEventEnvelope runtimeEvent)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var line = JsonSerializer.Serialize(runtimeEvent, EventJsonOptions) + Environment.NewLine;
        lock (EventFileLock)
        {
            using var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false));
            writer.Write(line);
        }
    }

    private static void WriteAtomically(string path, string content)
    {
        var temporaryPath = path + ".tmp";
        File.WriteAllText(temporaryPath, content, new UTF8Encoding(false));
        if (File.Exists(path))
        {
            File.Delete(path);
        }

        File.Move(temporaryPath, path);
    }
}

public static class HtmlReportRenderer
{
    public static string Render(ScanReport report)
    {
        var html = new StringBuilder();
        html.Append("""
            <!doctype html>
            <html lang="zh-CN"><head><meta charset="utf-8">
            <title>鬼谷八荒 MOD 安全检测报告</title>
            <style>
            body{font-family:"Microsoft YaHei UI",sans-serif;margin:24px;color:#1f2937;background:#f8fafc}
            h1{font-size:24px} .card{padding:14px;background:white;border:1px solid #dbe3ee;border-radius:8px;margin:12px 0}
            table{border-collapse:collapse;width:100%;background:white;font-size:13px}
            th,td{border:1px solid #dbe3ee;padding:7px;text-align:left;vertical-align:top}
            th{background:#eef2f7} .critical,.high{color:#b91c1c;font-weight:bold}
            .medium{color:#b45309}.low,.info{color:#0369a1}.muted{color:#64748b;font-size:12px}
            code,pre{white-space:pre-wrap;word-break:break-all} .scroll{max-height:720px;overflow:auto}
            </style></head><body>
            """);
        html.Append("<h1>鬼谷八荒 MOD 安全检测报告</h1>");
        html.Append($"<div class='card'><b>结论：</b>{Escape(report.VerdictText)}<br>");
        html.Append($"<b>触发方式：</b>{Escape(report.Trigger.ToString())}　<b>时间：</b>{Escape(report.CompletedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"))}<br>");
        html.Append($"<b>MOD 包：</b>{report.Summary.PackageCount}　<b>文件：</b>{report.Summary.FileCount}　<b>发现：</b>{report.Summary.FindingCount}　<b>联网能力：</b>{(report.Summary.NetworkCapabilityDetected ? "是" : "未发现")}<br>");
        html.Append($"<b>严重/高危/中危：</b>{report.Summary.CriticalCount}/{report.Summary.HighCount}/{report.Summary.MediumCount}</div>");
        html.Append($"<div class='card muted'>{Escape(EngineInfo.Limitations)}</div>");
        html.Append("<h2>发现明细</h2><div class='scroll'><table><thead><tr><th>级别</th><th>文件</th><th>规则</th><th>说明</th><th>证据</th></tr></thead><tbody>");
        foreach (var finding in report.Findings.OrderByDescending(finding => finding.Severity).Take(3000))
        {
            var css = finding.Severity switch
            {
                Severity.Critical => "critical",
                Severity.High => "high",
                Severity.Medium => "medium",
                Severity.Low => "low",
                _ => "info"
            };
            html.Append($"<tr><td class='{css}'>{Escape(ScanPolicy.SeverityText(finding.Severity))}</td><td>{Escape(finding.Location)}</td><td>{Escape(finding.Title)}<br><code>{Escape(finding.RuleId)}</code></td><td>{Escape(finding.Description)}<br>{Escape(finding.Member)}</td><td>{Escape(finding.Evidence)}</td></tr>");
        }

        html.Append("</tbody></table></div><h2>MOD 包</h2><table><thead><tr><th>名称</th><th>风险</th><th>文件数</th><th>大小</th><th>SHA256 指纹</th></tr></thead><tbody>");
        foreach (var package in report.Packages)
        {
            html.Append($"<tr><td>{Escape(package.Name)}</td><td>{Escape(ScanPolicy.RiskText(ModScanner.PackageRisk(package)))}</td><td>{package.Files.Count}</td><td>{package.TotalBytes:N0} B</td><td><code>{Escape(package.Fingerprint)}</code></td></tr>");
        }

        html.Append("</tbody></table>");
        if (report.Messages.Count > 0)
        {
            html.Append("<h2>扫描日志</h2><pre>");
            foreach (var message in report.Messages)
            {
                html.Append(Escape(message)).Append('\n');
            }

            html.Append("</pre>");
        }

        html.Append($"<p class='muted'>引擎 {Escape(report.EngineVersion)}　Scan ID {Escape(report.ScanId)}</p></body></html>");
        return html.ToString();
    }

    private static string Escape(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);
}
