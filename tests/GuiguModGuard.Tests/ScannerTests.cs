using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Policy;
using GuiguModGuard.Core.Reporting;
using GuiguModGuard.Core.Scanning;
using GuiguModGuard.Core.Security;
using Xunit;

namespace GuiguModGuard.Tests;

public class ScannerTests
{
    [Fact]
    public async Task ManagedAssembly_ReportsProcessAndNetworkApis()
    {
        using var game = new TempGame();
        CopyFixture(typeof(TestFixtures.SuspiciousMod).Assembly.Location, game.ModPath("Suspicious", "Suspicious.dll"));

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions(), ScanTrigger.Offline, null,
            CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "PROCESS_START");
        Assert.Contains(report.Findings, finding => finding.RuleId == "NETWORK_API_CALL");
        Assert.Contains(report.Findings, finding => finding.RuleId is "NETWORK_URL" or "NETWORK_IL_URL");
        Assert.True(report.Summary.ProcessExecutionDetected);
        Assert.True(report.Summary.NetworkCapabilityDetected);
        Assert.Equal(RiskLevel.HighRisk, report.Summary.RiskLevel);
    }

    [Fact]
    public async Task BenignAssembly_DoesNotProduceHighRiskFindings()
    {
        using var game = new TempGame();
        CopyFixture(typeof(BenignFixture.BenignMod).Assembly.Location, game.ModPath("Benign", "Benign.dll"));

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions(), ScanTrigger.Offline, null,
            CancellationToken.None);

        Assert.DoesNotContain(report.Findings, finding => finding.Severity is Severity.High or Severity.Critical);
        Assert.NotEqual(RiskLevel.HighRisk, report.Summary.RiskLevel);
    }

    [Fact]
    public void RawContentScanner_ReadsUtf16StringsFromDll()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Suspicious", "Suspicious.dll");
        CopyFixture(typeof(TestFixtures.SuspiciousMod).Assembly.Location, dll);

        var report = FileContentAnalyzer.AnalyzeFile(dll, "Mods/Suspicious/Suspicious.dll", new ScanOptions(),
            CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId is "NETWORK_URL" or "NETWORK_DOMAIN");
    }

    [Fact]
    public void RawContentScanner_ReadsUtf16StringsFromMemory()
    {
        var bytes = Encoding.Unicode.GetBytes("prefix?https://example.invalid/collect suffix");
        using var stream = new MemoryStream(bytes);
        var report = new FileReport { FilePath = "memory.txt", RelativePath = "memory.txt", Length = bytes.Length };

        FileContentAnalyzer.AnalyzeStream(stream, report, new ScanOptions(), CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "NETWORK_URL");
    }

    [Fact]
    public void RawContentScanner_ReadsUtf16StringsFromDllBytes()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Suspicious", "Suspicious.dll");
        CopyFixture(typeof(TestFixtures.SuspiciousMod).Assembly.Location, dll);
        var bytes = File.ReadAllBytes(dll);
        using var stream = new MemoryStream(bytes);
        var report = new FileReport { FilePath = dll, RelativePath = "Suspicious.dll", Length = bytes.Length };

        FileContentAnalyzer.AnalyzeStream(stream, report, new ScanOptions(), CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "NETWORK_URL");
    }

    [Fact]
    public async Task TextFile_ReportsUrlAndShellCommand()
    {
        using var game = new TempGame();
        Directory.CreateDirectory(Path.Combine(game.Root, "Mods", "TextMod"));
        File.WriteAllText(Path.Combine(game.Root, "Mods", "TextMod", "config.txt"),
            "endpoint=https://example.invalid/api\ncommand=powershell.exe -enc AAAABBBB\n");

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions(), ScanTrigger.Offline, null,
            CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId is "NETWORK_URL" or "NETWORK_IL_URL");
        Assert.Contains(report.Findings, finding => finding.RuleId == "SHELL_COMMAND");
    }

    [Fact]
    public async Task Archive_RejectsPathTraversalAndScansEmbeddedAssembly()
    {
        using var game = new TempGame();
        var archivePath = Path.Combine(game.Root, "mod.zip");
        using (var archive = ZipFile.Open(archivePath, ZipArchiveMode.Create))
        {
            var traversal = archive.CreateEntry("../escape.txt");
            using (var writer = new StreamWriter(traversal.Open(), Encoding.UTF8))
            {
                writer.Write("must not be extracted");
            }

            var fixture = archive.CreateEntry("Payload/Suspicious.dll");
            using var source = File.OpenRead(typeof(TestFixtures.SuspiciousMod).Assembly.Location);
            using var target = fixture.Open();
            source.CopyTo(target);
        }

        var report = await ModScanner.ScanArchiveAsync(archivePath, new ScanOptions(), null, CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "ARCHIVE_PATH_TRAVERSAL" &&
                                                  finding.Severity == Severity.Critical);
        Assert.Contains(report.Findings, finding => finding.RuleId == "PROCESS_START");
        Assert.Contains(report.Findings, finding => finding.RuleId is "NETWORK_URL" or "NETWORK_IL_URL");
    }

    [Fact]
    public async Task Denylist_TurnsHashMatchIntoKnownThreat()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Suspicious", "Suspicious.dll");
        CopyFixture(typeof(TestFixtures.SuspiciousMod).Assembly.Location, dll);
        var deny = Path.Combine(game.Root, "deny.txt");
        File.WriteAllText(deny, Sha256(dll));

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions { DenylistPath = deny },
            ScanTrigger.Offline, null, CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "KNOWN_MALICIOUS_HASH");
        Assert.True(report.Summary.KnownThreatDetected);
        Assert.Equal(RiskLevel.HighRisk, report.Summary.RiskLevel);
    }

    [Fact]
    public async Task Allowlist_SuppressesBehaviorHintsButKeepsTrustRecord()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Suspicious", "Suspicious.dll");
        CopyFixture(typeof(TestFixtures.SuspiciousMod).Assembly.Location, dll);
        var allow = Path.Combine(game.Root, "allow.txt");
        File.WriteAllText(allow, Sha256(dll));

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions { AllowlistPath = allow },
            ScanTrigger.Offline, null, CancellationToken.None);

        Assert.DoesNotContain(report.Findings, finding => finding.RuleId == "PROCESS_START");
        Assert.DoesNotContain(report.Findings, finding => finding.RuleId == "NETWORK_API_CALL");
        Assert.Contains(report.Findings, finding => finding.RuleId == "HASH_ALLOWLISTED");
        Assert.Empty(report.Packages.Single().Files.Single().NetworkCapabilities);
    }

    [Fact]
    public async Task RuntimeTriggers_StartupAndReloadProduceSeparateReports()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Benign", "Benign.dll");
        CopyFixture(typeof(BenignFixture.BenignMod).Assembly.Location, dll);

        var startup = await ModScanner.ScanGameAsync(game.Root, new ScanOptions(), ScanTrigger.Startup, null,
            CancellationToken.None);
        var startupFingerprint = startup.Packages.Single().Fingerprint;
        File.AppendAllText(Path.Combine(game.Root, "Mods", "Benign", "note.txt"), "changed");
        var reload = await ModScanner.ScanGameAsync(game.Root, new ScanOptions(), ScanTrigger.Reload, null,
            CancellationToken.None);

        Assert.Equal(ScanTrigger.Startup, startup.Trigger);
        Assert.Equal(ScanTrigger.Reload, reload.Trigger);
        Assert.NotEqual(startupFingerprint, reload.Packages.Single().Fingerprint);
    }

    [Fact]
    public async Task UnsupportedArchive_MarksScanIncomplete()
    {
        using var game = new TempGame();
        var archivePath = Path.Combine(game.Root, "unsupported.rar");
        File.WriteAllText(archivePath, "not a zip");

        var report = await ModScanner.ScanArchiveAsync(archivePath, new ScanOptions(), null, CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "ARCHIVE_UNSUPPORTED");
        Assert.True(report.Summary.Incomplete);
        Assert.Equal(RiskLevel.Incomplete, report.Summary.RiskLevel);
    }

    [Fact]
    public async Task HashList_AllowsBlankLinesAndComments()
    {
        using var game = new TempGame();
        var dll = game.ModPath("Benign", "Benign.dll");
        CopyFixture(typeof(BenignFixture.BenignMod).Assembly.Location, dll);
        var deny = Path.Combine(game.Root, "deny.txt");
        File.WriteAllText(deny, $"\n# comment\n{Sha256(dll)}\n\n");

        var report = await ModScanner.ScanGameAsync(game.Root, new ScanOptions { DenylistPath = deny },
            ScanTrigger.Offline, null, CancellationToken.None);

        Assert.Contains(report.Findings, finding => finding.RuleId == "KNOWN_MALICIOUS_HASH");
    }

    [Fact]
    public void SafeExtractor_RejectsTraversalBeforeWritingOutside()
    {
        using var game = new TempGame();
        var archivePath = Path.Combine(game.Root, "traversal.zip");
        using (var archive = ZipFile.Open(archivePath, ZipArchiveMode.Create))
        {
            archive.CreateEntry("../outside.txt");
        }

        var destination = Path.Combine(game.Root, "extracted");
        Assert.Throws<InvalidDataException>(() =>
            SafeArchiveExtractor.Extract(archivePath, destination, new ScanOptions(), CancellationToken.None));
        Assert.False(File.Exists(Path.Combine(game.Root, "outside.txt")));
    }

    [Fact]
    public void ReportStore_RoundTripsChineseTextAndFindings()
    {
        using var game = new TempGame();
        var report = new ScanReport
        {
            GameRoot = game.Root,
            Trigger = ScanTrigger.Verification,
            StartedAtUtc = DateTimeOffset.UtcNow,
            CompletedAtUtc = DateTimeOffset.UtcNow,
            Findings = new List<Finding>
            {
                new()
                {
                    RuleId = "TEST",
                    Title = "中文检测标题",
                    Description = "中文说明",
                    Severity = Severity.Medium,
                    Category = FindingCategory.Network,
                    RelativePath = "Mods/测试.dll",
                    Evidence = "https://example.invalid/测试"
                }
            }
        };
        report.Summary = ModScanner.Summarize(report, 12);
        report.Summary.RiskLevel = ModScanner.DetermineRiskLevel(report.Summary);

        var saved = ReportStore.Save(report, Path.Combine(game.Root, "reports"), includeHtml: true);
        Assert.True(File.Exists(saved.JsonPath));
        Assert.True(File.Exists(saved.HtmlPath));
        var loaded = System.Text.Json.JsonSerializer.Deserialize<ScanReport>(File.ReadAllText(saved.JsonPath),
            ReportStore.JsonOptions);
        Assert.NotNull(loaded);
        Assert.Equal("中文检测标题", loaded.Findings[0].Title);
        Assert.Contains("中文检测标题", File.ReadAllText(saved.HtmlPath!));
    }

    [Fact]
    public void WorkshopLocator_DerivesCorrectSteamAppIdFromGameRoot()
    {
        using var game = new TempGame();
        var steamRoot = Path.Combine(game.Root, "SteamLibrary");
        var gameRoot = Path.Combine(steamRoot, "steamapps", "common", "Guigubahuang");
        Directory.CreateDirectory(gameRoot);

        var derived = WorkshopLocator.DeriveFromGameRoot(gameRoot);

        Assert.Equal(Path.Combine(steamRoot, "steamapps", "workshop", "content", "1468810"), derived);
    }

    [Fact]
    public async Task WorkshopMod_IsGroupedAndScannedOutsideGameRoot()
    {
        using var game = new TempGame();
        var workshop = Path.Combine(game.Root, "workshop", "1468810");
        var item = Path.Combine(workshop, "123456789");
        var modDirectory = Path.Combine(item, "Mods", "DownloadedMod");
        Directory.CreateDirectory(modDirectory);
        File.Copy(typeof(TestFixtures.SuspiciousMod).Assembly.Location,
            Path.Combine(modDirectory, "DownloadedMod.dll"));

        var report = await ModScanner.ScanGameAsync(game.Root,
            new ScanOptions { IncludeSteamWorkshop = true, WorkshopPath = workshop }, ScanTrigger.Offline, null, CancellationToken.None);

        var package = Assert.Single(report.Packages, package => package.RootKind == "Workshop");
        Assert.Equal("Workshop 123456789", package.Name);
        Assert.Contains(report.Findings, finding => finding.RuleId == "PROCESS_START");
        Assert.Contains(report.Findings, finding => finding.RuleId == "NETWORK_API_CALL");
        Assert.Contains(workshop, report.Roots);
    }

    [Fact]
    public void WorkshopLocator_CustomContentRootIsNormalizedToAppId()
    {
        using var game = new TempGame();
        var content = Path.Combine(game.Root, "steamapps", "workshop", "content");
        var appRoot = Path.Combine(content, "1468810");
        Directory.CreateDirectory(appRoot);

        var discovery = WorkshopLocator.Discover(game.Root, content);

        Assert.Contains(appRoot, discovery.Roots);
    }

    [Fact]
    public void RuntimeEventJsonl_UsesOneCompleteObjectPerLine()
    {
        using var game = new TempGame();
        var path = Path.Combine(game.Root, "events.jsonl");
        ReportStore.AppendEvent(path, new RuntimeEventEnvelope { EventType = "one", Payload = "{\"value\":1}" });
        ReportStore.AppendEvent(path, new RuntimeEventEnvelope { EventType = "two", Payload = "{\"value\":2}" });

        var lines = File.ReadAllLines(path);
        Assert.Equal(2, lines.Length);
        Assert.Equal("one", JsonSerializer.Deserialize<RuntimeEventEnvelope>(lines[0], ReportStore.JsonOptions)!.EventType);
        Assert.Equal("two", JsonSerializer.Deserialize<RuntimeEventEnvelope>(lines[1], ReportStore.JsonOptions)!.EventType);
    }

    [Fact]
    public void LaunchPolicy_BlocksHighRiskAndIncompleteScans()
    {
        var report = new ScanReport();
        report.Summary = new ScanSummary { RiskLevel = RiskLevel.HighRisk };
        Assert.False(ScanPolicy.DecideLaunch(report, blockHighRisk: true).Allowed);
        Assert.True(ScanPolicy.DecideLaunch(report, blockHighRisk: false).Allowed);

        report.Summary.RiskLevel = RiskLevel.Incomplete;
        Assert.False(ScanPolicy.DecideLaunch(report, blockHighRisk: true).Allowed);
    }

    [Fact]
    public void ArchiveNameValidator_RejectsAbsoluteAndTraversalNames()
    {
        Assert.True(ArchiveScanner.IsSafeEntryName("Mods/Good/file.dll"));
        Assert.False(ArchiveScanner.IsSafeEntryName("../outside.dll"));
        Assert.False(ArchiveScanner.IsSafeEntryName("/absolute.dll"));
        Assert.False(ArchiveScanner.IsSafeEntryName("C:\\absolute.dll"));
        Assert.False(ArchiveScanner.IsSafeEntryName("Mods/../../outside.dll"));
    }

    private static void CopyFixture(string source, string destination)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.Copy(source, destination);
    }

    private static string Sha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private sealed class TempGame : IDisposable
    {
        public TempGame()
        {
            Root = Path.Combine(Path.GetTempPath(), "GuiguModGuardTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path.Combine(Root, "Mods"));
        }

        public string Root { get; }

        public string ModPath(string package, string file) => Path.Combine(Root, "Mods", package, file);

        public void Dispose()
        {
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }
}
