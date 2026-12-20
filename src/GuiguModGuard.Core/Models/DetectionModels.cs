namespace GuiguModGuard.Core.Models;

public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum RiskLevel
{
    Clean = 0,
    Informational = 1,
    NeedsReview = 2,
    HighRisk = 3,
    Incomplete = 4
}

public enum FindingCategory
{
    VirusHeuristic,
    KnownThreat,
    Network,
    ProcessExecution,
    Persistence,
    NativeInterop,
    SensitiveAccess,
    Archive,
    Obfuscation,
    Integrity,
    Scanner
}

public enum ScanTrigger
{
    Offline,
    Startup,
    Reload,
    Manual,
    ArchiveImport,
    Verification
}

public sealed class Finding
{
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public Severity Severity { get; set; }
    public FindingCategory Category { get; set; }
    public string FilePath { get; set; } = string.Empty;
    public string RelativePath { get; set; } = string.Empty;
    public string? Member { get; set; }
    public string? Evidence { get; set; }
    public long? Offset { get; set; }

    public string Location => string.IsNullOrWhiteSpace(RelativePath)
        ? FilePath
        : string.IsNullOrWhiteSpace(FilePath)
            ? RelativePath
            : $"{RelativePath} ({FilePath})";
}

public sealed class FileReport
{
    public string FilePath { get; set; } = string.Empty;
    public string RelativePath { get; set; } = string.Empty;
    public long Length { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public bool IsManagedAssembly { get; set; }
    public bool IsPeImage { get; set; }
    public bool IsArchive { get; set; }
    public string? AssemblyName { get; set; }
    public string? AssemblyVersion { get; set; }
    public bool HashAllowlisted { get; set; }
    public bool HashDenylisted { get; set; }
    public bool Scanned { get; set; }
    public string? SkipReason { get; set; }
    public List<string> NetworkCapabilities { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
}

public sealed class PackageReport
{
    public string Name { get; set; } = string.Empty;
    public string RootPath { get; set; } = string.Empty;
    public string RootKind { get; set; } = string.Empty;
    public long TotalBytes { get; set; }
    public string Fingerprint { get; set; } = string.Empty;
    public List<FileReport> Files { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
    public bool TrustedHash => Files.Count > 0 && Files.All(file => file.HashAllowlisted && !file.HashDenylisted);
}

public sealed class ScanSummary
{
    public int PackageCount { get; set; }
    public int FileCount { get; set; }
    public int ScannedFileCount { get; set; }
    public int SkippedFileCount { get; set; }
    public int FindingCount { get; set; }
    public int CriticalCount { get; set; }
    public int HighCount { get; set; }
    public int MediumCount { get; set; }
    public int LowCount { get; set; }
    public int InfoCount { get; set; }
    public bool KnownThreatDetected { get; set; }
    public bool NetworkCapabilityDetected { get; set; }
    public bool ProcessExecutionDetected { get; set; }
    public bool Incomplete { get; set; }
    public RiskLevel RiskLevel { get; set; }
    public long DurationMilliseconds { get; set; }
}

public sealed class ScanReport
{
    public int SchemaVersion { get; set; } = 1;
    public string ScanId { get; set; } = Guid.NewGuid().ToString("N");
    public string EngineVersion { get; set; } = EngineInfo.Version;
    public ScanTrigger Trigger { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; }
    public DateTimeOffset CompletedAtUtc { get; set; }
    public string GameRoot { get; set; } = string.Empty;
    public List<string> Roots { get; set; } = new();
    public List<PackageReport> Packages { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
    public List<string> Messages { get; set; } = new();
    public List<string> Limitations { get; set; } = new();
    public ScanSummary Summary { get; set; } = new();

    public string VerdictText => Summary.RiskLevel switch
    {
        RiskLevel.Clean => "未发现已知威胁或明确联网能力",
        RiskLevel.Informational => "未发现已知威胁，存在一般信息或低风险线索",
        RiskLevel.NeedsReview => "需要人工复核联网、进程或敏感访问能力",
        RiskLevel.HighRisk => "发现高风险行为，不建议直接加载",
        RiskLevel.Incomplete => "扫描不完整，不能据此判断安全",
        _ => "未知"
    };
}

public sealed class ScanOptions
{
    public bool UseWindowsDefender { get; set; }
    public bool IncludeSteamWorkshop { get; set; }
    public string? WorkshopPath { get; set; }
    public bool ScanArchives { get; set; } = true;
    public bool IncludeLargeAssetStrings { get; set; } = true;
    public int MaxFileBytes { get; set; } = 128 * 1024 * 1024;
    public int MaxArchiveBytes { get; set; } = 512 * 1024 * 1024;
    public int MaxArchiveEntries { get; set; } = 10_000;
    public int MaxArchiveDepth { get; set; } = 2;
    public int MaxFiles { get; set; } = 20_000;
    public int DefenderTimeoutSeconds { get; set; } = 120;
    public string? AllowlistPath { get; set; }
    public List<string> AdditionalAllowlistPaths { get; set; } = new();
    public string? DenylistPath { get; set; }
    public int MaxContentBytesPerFile { get; set; } = 16 * 1024 * 1024;
}

public sealed class ScanProgress
{
    public string Phase { get; set; } = string.Empty;
    public string CurrentPath { get; set; } = string.Empty;
    public int CompletedUnits { get; set; }
    public int TotalUnits { get; set; }
}

public enum NetworkObservationSource
{
    RuntimeApi,
    DesktopProcess,
    StaticAnalysis
}

public sealed class NetworkObservation
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public NetworkObservationSource Source { get; set; }
    public int ProcessId { get; set; }
    public string? ProcessName { get; set; }
    public string? Endpoint { get; set; }
    public string? Method { get; set; }
    public string? Details { get; set; }
}

public sealed class RuntimeEventEnvelope
{
    public int SchemaVersion { get; set; } = 1;
    public string SessionId { get; set; } = string.Empty;
    public string EventType { get; set; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public int? ProcessId { get; set; }
    public string? Payload { get; set; }
}
