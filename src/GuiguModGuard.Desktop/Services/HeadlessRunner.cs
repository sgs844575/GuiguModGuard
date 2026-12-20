using System.IO;
using System.Text;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Policy;
using GuiguModGuard.Core.Reporting;
using GuiguModGuard.Core.Scanning;

namespace GuiguModGuard.Desktop.Services;

public static class HeadlessRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        string? gameRoot = null;
        string? jsonPath = null;
        var useDefender = false;
        var blockHighRisk = true;
        var installRuntime = false;
        var includeWorkshop = true;
        string? workshopPath = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "--game" when i + 1 < args.Length:
                    gameRoot = args[++i];
                    break;
                case "--json" when i + 1 < args.Length:
                    jsonPath = args[++i];
                    break;
                case "--defender":
                    useDefender = true;
                    break;
                case "--allow-high-risk":
                    blockHighRisk = false;
                    break;
                case "--install-runtime":
                    installRuntime = true;
                    break;
                case "--no-workshop":
                    includeWorkshop = false;
                    break;
                case "--workshop" when i + 1 < args.Length:
                    workshopPath = args[++i];
                    break;
            }
        }

        if (installRuntime)
        {
            if (string.IsNullOrWhiteSpace(gameRoot))
            {
                return 2;
            }

            var install = RuntimeInstaller.Install(gameRoot);
            if (!install.Success)
            {
                return 2;
            }
        }

        if (string.IsNullOrWhiteSpace(gameRoot))
        {
            return 2;
        }

        if (!Directory.Exists(gameRoot))
        {
            return 2;
        }

        RuntimeInstaller.WriteBuildTrustList();
        var hashDirectory = HashListStore.DefaultDirectory;
        var options = new ScanOptions
        {
            UseWindowsDefender = useDefender,
            IncludeSteamWorkshop = includeWorkshop,
            WorkshopPath = workshopPath,
            AllowlistPath = Path.Combine(hashDirectory, "allow.txt"),
            AdditionalAllowlistPaths = new List<string> { Path.Combine(hashDirectory, "modguard-build.txt") },
            DenylistPath = Path.Combine(hashDirectory, "deny.txt")
        };
        var report = await ModScanner.ScanGameAsync(gameRoot, options, ScanTrigger.Offline, null,
            CancellationToken.None).ConfigureAwait(false);
        ReportStore.Save(report, ReportStore.DefaultDirectory(gameRoot), includeHtml: true);
        if (!string.IsNullOrWhiteSpace(jsonPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(jsonPath))!);
            File.WriteAllText(jsonPath,
                System.Text.Json.JsonSerializer.Serialize(report, ReportStore.JsonOptions),
                new System.Text.UTF8Encoding(false));
        }

        return ScanPolicy.DecideLaunch(report, blockHighRisk).Allowed ? 0 : 3;
    }
}
