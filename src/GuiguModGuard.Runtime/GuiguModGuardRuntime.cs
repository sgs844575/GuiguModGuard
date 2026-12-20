using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using GuiguModGuard.Core;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Reporting;
using GuiguModGuard.Core.Scanning;
using MelonLoader;

[assembly: MelonInfo(typeof(global::GuiguModGuard.Runtime.GuiguModGuardRuntime), "鬼谷八荒 MOD 安全检测", "1.0.1", "Local ModGuard")]
[assembly: MelonProcess("guigubahuang.exe")]
[assembly: MelonPriority(-1000)]

namespace GuiguModGuard.Runtime;

public sealed class RuntimeConfig
{
    public bool EnableNetworkHooks { get; set; } = true;
    public bool EnableProcessHooks { get; set; } = true;
    public bool ScanSteamWorkshop { get; set; } = true;
    public string WorkshopPath { get; set; } = string.Empty;
    public bool BlockHighRiskOnStartup { get; set; }
    public bool BlockProcessStart { get; set; }
    public int RescanDebounceMilliseconds { get; set; } = 1800;
}

public sealed class GuiguModGuardRuntime : MelonMod
{
    private const int F8VirtualKey = 0x77;
    private static readonly string[] TrustedDependencyFiles =
    {
        "Microsoft.Bcl.AsyncInterfaces.dll", "System.Buffers.dll", "System.Collections.Immutable.dll",
        "System.Memory.dll", "System.Numerics.Vectors.dll", "System.Reflection.Metadata.dll",
        "System.Runtime.CompilerServices.Unsafe.dll", "System.Text.Encodings.Web.dll",
        "System.Text.Json.dll", "System.Threading.Tasks.Extensions.dll", "System.ValueTuple.dll"
    };
    private string _gameRoot = string.Empty;
    private string _reportDirectory = string.Empty;
    private string _eventPath = string.Empty;
    private string _trustListPath = string.Empty;
    private RuntimeConfig _config = new();
    private CancellationTokenSource _cancellation = new();
    private readonly SemaphoreSlim _scanLock = new(1, 1);
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly HashSet<string> _installedPatches = new(StringComparer.Ordinal);
    private Dictionary<string, string> _lastFingerprints = new(StringComparer.OrdinalIgnoreCase);
    private int _reloadRequested;
    private DateTimeOffset _lastWatcherEventUtc;
    private DateTimeOffset _lastManualScanUtc;
    private bool _f8WasDown;

    public override void OnPreSupportModule()
    {
        _gameRoot = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule?.FileName ??
                                         Environment.GetCommandLineArgs().FirstOrDefault() ??
                                         Assembly.GetExecutingAssembly().Location) ?? _gameRoot;
        _reportDirectory = ReportStore.DefaultDirectory(_gameRoot);
        _eventPath = Path.Combine(_reportDirectory, $"runtime-events-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.jsonl");
        Directory.CreateDirectory(_reportDirectory);
        _config = RuntimeConfigStore.LoadOrCreate(Path.Combine(_reportDirectory, "runtime-config.json"));
        _trustListPath = CreateRuntimeTrustList();

        MelonLogger.Msg($"MOD 安全检测已启动。报告目录：{_reportDirectory}");
        MelonLogger.Msg("启动后将执行运行时静态扫描；MOD 文件变化会自动重扫，也可按 F8 手动扫描。");
        RuntimeEventWriter.Write(_eventPath, "runtime_started", new
        {
            gameRoot = _gameRoot,
            config = _config
        });

        StartWatchers();
        _ = RunInitialScanAsync();
    }

    public override void OnApplicationStart()
    {
        InstallInstrumentation();
    }

    public override void OnSceneWasInitialized(int buildIndex, string sceneName)
    {
        InstallInstrumentation();
    }

    public override void OnUpdate()
    {
        var f8Down = (User32.GetAsyncKeyState(F8VirtualKey) & 0x8000) != 0;
        if (f8Down && !_f8WasDown && DateTimeOffset.UtcNow - _lastManualScanUtc > TimeSpan.FromSeconds(2))
        {
            _lastManualScanUtc = DateTimeOffset.UtcNow;
            MelonLogger.Msg("[ModGuard] F8：开始手动重扫。");
            _ = QueueScanAsync(ScanTrigger.Manual);
        }

        _f8WasDown = f8Down;
        if (Volatile.Read(ref _reloadRequested) == 0 ||
            DateTimeOffset.UtcNow - _lastWatcherEventUtc < TimeSpan.FromMilliseconds(Math.Max(500, _config.RescanDebounceMilliseconds)))
        {
            return;
        }

        Interlocked.Exchange(ref _reloadRequested, 0);
        MelonLogger.Msg("[ModGuard] 检测到 MOD 文件变化/重载，开始运行时重扫。");
        _ = QueueScanAsync(ScanTrigger.Reload);
    }

    public override void OnApplicationQuit()
    {
        _cancellation.Cancel();
        foreach (var watcher in _watchers)
        {
            watcher.EnableRaisingEvents = false;
            watcher.Dispose();
        }

        try
        {
            HarmonyInstance.UnpatchSelf();
        }
        catch (Exception ex)
        {
            MelonLogger.Warning($"[ModGuard] 卸载网络钩子失败：{ex.Message}");
        }

        RuntimeEventWriter.Write(_eventPath, "runtime_stopped", null);
        RuntimeEventWriter.FlushNow();
        MelonLogger.Msg("[ModGuard] MOD 安全检测已停止。");
    }

    private async Task RunInitialScanAsync()
    {
        try
        {
            var report = await ScanAsync(ScanTrigger.Startup).ConfigureAwait(false);
            if (_config.BlockHighRiskOnStartup && report.Summary.RiskLevel is RiskLevel.HighRisk or RiskLevel.Incomplete)
            {
                MelonLogger.Error($"[ModGuard] 安全策略阻止继续启动：{report.VerdictText}");
                RuntimeEventWriter.Write(_eventPath, "launch_blocked", new { report.Summary });
                Environment.Exit(3);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            MelonLogger.Error($"[ModGuard] 启动扫描失败：{ex}");
            RuntimeEventWriter.Write(_eventPath, "scan_failed", new { error = ex.ToString() });
        }
    }

    private async Task QueueScanAsync(ScanTrigger trigger)
    {
        try
        {
            await ScanAsync(trigger).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            MelonLogger.Error($"[ModGuard] 运行时扫描失败：{ex}");
            RuntimeEventWriter.Write(_eventPath, "scan_failed", new { trigger = trigger.ToString(), error = ex.ToString() });
        }
    }

    private async Task<ScanReport> ScanAsync(ScanTrigger trigger)
    {
        await _scanLock.WaitAsync(_cancellation.Token).ConfigureAwait(false);
        try
        {
            var options = new ScanOptions
            {
                UseWindowsDefender = false,
                IncludeSteamWorkshop = _config.ScanSteamWorkshop,
                WorkshopPath = string.IsNullOrWhiteSpace(_config.WorkshopPath) ? null : _config.WorkshopPath,
                AllowlistPath = _trustListPath,
                DenylistPath = Path.Combine(Path.GetDirectoryName(_trustListPath)!, "deny.txt")
            };
            var progress = new Progress<ScanProgress>(value =>
            {
                if (!string.IsNullOrWhiteSpace(value.CurrentPath))
                {
                    MelonLogger.Msg($"[ModGuard] {value.Phase}: {value.CurrentPath}");
                }
            });

            var report = await ModScanner.ScanGameAsync(_gameRoot, options, trigger, progress, _cancellation.Token)
                .ConfigureAwait(false);
            var saved = ReportStore.Save(report, _reportDirectory, includeHtml: false);
            var fingerprints = report.Packages.ToDictionary(package => package.RootPath, package => package.Fingerprint,
                StringComparer.OrdinalIgnoreCase);
            var changed = _lastFingerprints.Count > 0 && !fingerprints.OrderBy(pair => pair.Key)
                .SequenceEqual(_lastFingerprints.OrderBy(pair => pair.Key));
            _lastFingerprints = fingerprints;

            MelonLogger.Msg($"[ModGuard] {trigger} 扫描完成：{report.VerdictText}；" +
                            $"包 {report.Summary.PackageCount}，文件 {report.Summary.FileCount}，" +
                            $"发现 {report.Summary.FindingCount}，联网能力 {(report.Summary.NetworkCapabilityDetected ? "有" : "未发现")}。");
            MelonLogger.Msg($"[ModGuard] 报告：{saved.JsonPath}");
            RuntimeEventWriter.Write(_eventPath, "scan_completed", new
            {
                trigger = trigger.ToString(),
                report.Summary,
                changed,
                reportPath = saved.JsonPath
            });
            return report;
        }
        finally
        {
            _scanLock.Release();
        }
    }

    private void StartWatchers()
    {
        var roots = ModPackageDiscoverer.DefaultRoots(_gameRoot);
        if (_config.ScanSteamWorkshop)
        {
            roots.AddRange(WorkshopLocator.Discover(_gameRoot, _config.WorkshopPath).Roots);
        }

        foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(root))
            {
                continue;
            }

            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size
                };
                watcher.Created += OnModFileChanged;
                watcher.Changed += OnModFileChanged;
                watcher.Deleted += OnModFileChanged;
                watcher.Renamed += OnModFileChanged;
                watcher.Error += (_, args) => MelonLogger.Warning($"[ModGuard] 文件监视错误：{args.GetException().Message}");
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                MelonLogger.Warning($"[ModGuard] 无法监视 {root}：{ex.Message}");
            }
        }
    }

    private void OnModFileChanged(object sender, FileSystemEventArgs args)
    {
        _lastWatcherEventUtc = DateTimeOffset.UtcNow;
        Interlocked.Exchange(ref _reloadRequested, 1);
    }

    private void InstallInstrumentation()
    {
        var before = _installedPatches.Count;
        try
        {
            NetworkInstrumentation.Install(HarmonyInstance, _installedPatches, _config.EnableNetworkHooks,
                _config.EnableProcessHooks, _config.BlockProcessStart, _eventPath);
            if (_installedPatches.Count > before)
            {
                MelonLogger.Msg($"[ModGuard] 网络/进程行为钩子已安装 {_installedPatches.Count} 个。");
            }
        }
        catch (Exception ex)
        {
            MelonLogger.Error($"[ModGuard] 网络钩子安装失败：{ex}");
            RuntimeEventWriter.Write(_eventPath, "instrumentation_failed", new { error = ex.ToString() });
        }
    }

    private string CreateRuntimeTrustList()
    {
        var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "GuiguModGuard", "hash-lists");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "runtime-self.txt");
        var runtimeLocation = string.IsNullOrWhiteSpace(Location)
            ? Assembly.GetExecutingAssembly().Location
            : Location;
        var coreLocation = typeof(ModScanner).Assembly.Location;
        var coreDirectory = Path.GetDirectoryName(coreLocation)!;
        var locations = new[] { runtimeLocation, coreLocation }
            .Concat(TrustedDependencyFiles.Select(name => Path.Combine(coreDirectory, name)))
            .Where(File.Exists)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var lines = new List<string> { "# 自动生成：仅信任本次已加载的 ModGuard 运行时程序集。" };
        foreach (var location in locations)
        {
            using var stream = File.OpenRead(location);
            lines.Add(FileScanner.ComputeSha256(stream, CancellationToken.None));
        }

        File.WriteAllLines(path, lines, new UTF8Encoding(false));
        return path;
    }
}

internal static class User32
{
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    internal static extern short GetAsyncKeyState(int virtualKey);
}
