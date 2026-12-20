using System.Diagnostics;
using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Scanning;

public sealed class DefenderScanResult
{
    public bool Requested { get; set; }
    public bool Available { get; set; }
    public bool Incomplete { get; set; }
    public string? ExecutablePath { get; set; }
    public List<Finding> Findings { get; set; } = new();
    public List<string> Messages { get; set; } = new();
}

public static class WindowsDefenderScanner
{
    public static string? FindExecutable()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Windows Defender", "MpCmdRun.exe")
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public static async Task<DefenderScanResult> ScanRootsAsync(IEnumerable<string> roots, ScanOptions options,
        IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var result = new DefenderScanResult { Requested = options.UseWindowsDefender };
        if (!options.UseWindowsDefender)
        {
            return result;
        }

        result.ExecutablePath = FindExecutable();
        if (result.ExecutablePath == null)
        {
            result.Incomplete = true;
            result.Messages.Add("已请求 Windows Defender 复核，但未找到 MpCmdRun.exe；可能未启用 Defender 或系统不支持。");
            return result;
        }

        result.Available = true;
        foreach (var root in roots.Where(Directory.Exists))
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress { Phase = "Windows Defender 复核", CurrentPath = root });
            try
            {
                await ScanOneRootAsync(result, root, options.DefenderTimeoutSeconds, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                result.Incomplete = true;
                result.Messages.Add($"Defender 无法扫描 {root}：{ex.Message}");
            }
        }

        return result;
    }

    private static async Task ScanOneRootAsync(DefenderScanResult result, string root, int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = result.ExecutablePath!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            Arguments = $"-Scan -ScanType 3 -File {Quote(root)} -DisableRemediation"
        };

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            result.Incomplete = true;
            result.Messages.Add($"Defender 进程未能启动：{root}");
            return;
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

        try
        {
#if NETFRAMEWORK
            var completed = await Task.Run(() => process.WaitForExit(timeoutSeconds * 1000), timeoutCts.Token)
                .ConfigureAwait(false);
            if (!completed)
            {
                TryKill(process);
                result.Incomplete = true;
                result.Messages.Add($"Defender 扫描超时（{timeoutSeconds} 秒）：{root}");
                return;
            }
#else
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
#endif
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);
            result.Incomplete = true;
            result.Messages.Add($"Defender 扫描超时（{timeoutSeconds} 秒）：{root}");
            return;
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        var output = string.Join(Environment.NewLine, stdout, stderr);
        var exitCode = process.ExitCode;
        if (exitCode == 0)
        {
            result.Messages.Add($"Windows Defender 未报告威胁：{root}");
            return;
        }

        if (exitCode == 2 || output.Contains("detected", StringComparison.OrdinalIgnoreCase) ||
            output.Contains("检测到威胁", StringComparison.Ordinal))
        {
            result.Findings.Add(new Finding
            {
                RuleId = "DEFENDER_THREAT",
                Title = "Windows Defender 报告威胁",
                Description = "Defender 在禁用修复/隔离的情况下报告了威胁。请打开 Windows 安全中心查看详情。",
                Severity = Severity.Critical,
                Category = FindingCategory.KnownThreat,
                FilePath = root,
                RelativePath = root,
                Evidence = Truncate(output.Trim(), 3000)
            });
            result.Messages.Add($"Windows Defender 报告威胁（退出码 {exitCode}）：{root}");
            return;
        }

        result.Incomplete = true;
        result.Messages.Add($"Windows Defender 返回未识别状态（退出码 {exitCode}）：{root}；{Truncate(output.Trim(), 800)}");
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
#if NETFRAMEWORK
                process.Kill();
#else
                process.Kill(entireProcessTree: true);
#endif
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // The scan result remains incomplete even if the timed-out process cannot be terminated.
        }
    }

    private static string Quote(string value) => "\"" + value.Replace("\"", "\\\"") + "\"";

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value.Substring(0, maxLength) + "…";
}
