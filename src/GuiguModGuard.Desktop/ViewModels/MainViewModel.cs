using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using GuiguModGuard.Core.Models;
using GuiguModGuard.Core.Policy;
using GuiguModGuard.Core.Reporting;
using GuiguModGuard.Core.Scanning;
using GuiguModGuard.Desktop.Services;
using Microsoft.Win32;

namespace GuiguModGuard.Desktop.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly AppSettings _settings;
    private readonly ProcessNetworkMonitor _processMonitor;
    private readonly DispatcherTimer _autoMonitorTimer;
    private RuntimeEventTailer? _runtimeTailer;
    private CancellationTokenSource? _cancellation;
    private ScanReport? _currentReport;
    private SavedReport? _savedReport;
    private string _desktopEventPath = string.Empty;
    private int _monitoredPid;
    private bool _manualMonitorStopped;
    private bool _isBusy;
    private bool _shutdown;
    private string _gameRoot = string.Empty;
    private string _summaryText = "尚未执行检测。";
    private string _riskText = "请选择游戏目录后运行离线检测，或直接安全启动游戏。";
    private string _scanProgressText = string.Empty;
    private string _statusText = "就绪。所有扫描均在本地完成。";
    private string _logText = string.Empty;

    public MainViewModel()
    {
        _settings = SettingsService.Load();
        _gameRoot = _settings.GameRoot;
        RuntimeInstaller.WriteBuildTrustList();
        _processMonitor = new ProcessNetworkMonitor(OnNetworkObservation);
        _autoMonitorTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _autoMonitorTimer.Tick += AutoMonitorTick;
        _autoMonitorTimer.Start();
        ResetRuntimeTailer();

        BrowseGameCommand = new AsyncCommand(BrowseGameAsync);
        ScanCommand = new AsyncCommand(ScanAsync);
        ScanArchiveCommand = new AsyncCommand(ScanArchiveAsync);
        SafeLaunchCommand = new AsyncCommand(SafeLaunchAsync);
        StartMonitoringCommand = new AsyncCommand(StartMonitoringAsync);
        StopMonitoringCommand = new AsyncCommand(StopMonitoringAsync);
        InstallRuntimeCommand = new AsyncCommand(InstallRuntimeAsync);
        OpenReportsCommand = new AsyncCommand(OpenReportsAsync);
        ExportJsonCommand = new AsyncCommand(ExportJsonAsync);
        ExportHtmlCommand = new AsyncCommand(ExportHtmlAsync);
        OpenHashListsCommand = new AsyncCommand(OpenHashListsAsync);
        ImportBlacklistCommand = new AsyncCommand(ImportBlacklistAsync);
        CancelCommand = new AsyncCommand(CancelAsync);
        foreach (var command in Commands)
        {
            command.ErrorHandler = ex => Log($"错误：{ex.Message}");
        }

        Log("桌面端已启动。离线扫描不会加载 MOD 程序集，也不会上传文件或哈希。");
        Log("运行时网络页签会同时显示桌面进程表连接和游戏内钩子记录。");
    }

    public ObservableCollection<PackageRow> Packages { get; } = new();
    public ObservableCollection<FindingRow> Findings { get; } = new();
    public ObservableCollection<NetworkRow> NetworkEvents { get; } = new();
    public ObservableCollection<string> Logs { get; } = new();

    public AsyncCommand BrowseGameCommand { get; }
    public AsyncCommand ScanCommand { get; }
    public AsyncCommand ScanArchiveCommand { get; }
    public AsyncCommand SafeLaunchCommand { get; }
    public AsyncCommand StartMonitoringCommand { get; }
    public AsyncCommand StopMonitoringCommand { get; }
    public AsyncCommand InstallRuntimeCommand { get; }
    public AsyncCommand OpenReportsCommand { get; }
    public AsyncCommand ExportJsonCommand { get; }
    public AsyncCommand ExportHtmlCommand { get; }
    public AsyncCommand OpenHashListsCommand { get; }
    public AsyncCommand ImportBlacklistCommand { get; }
    public AsyncCommand CancelCommand { get; }

    private IEnumerable<AsyncCommand> Commands => new[]
    {
        BrowseGameCommand, ScanCommand, ScanArchiveCommand, SafeLaunchCommand, StartMonitoringCommand,
        StopMonitoringCommand, InstallRuntimeCommand, OpenReportsCommand, ExportJsonCommand, ExportHtmlCommand,
        OpenHashListsCommand, ImportBlacklistCommand, CancelCommand
    };

    public string GameRoot
    {
        get => _gameRoot;
        set => SetProperty(ref _gameRoot, value);
    }

    public bool UseDefender
    {
        get => _settings.UseWindowsDefender;
        set => UpdateSetting(nameof(AppSettings.UseWindowsDefender), value);
    }

    public bool BlockHighRisk
    {
        get => _settings.BlockHighRiskOnLaunch;
        set => UpdateSetting(nameof(AppSettings.BlockHighRiskOnLaunch), value);
    }

    public bool AutoMonitor
    {
        get => _settings.AutoMonitorGameProcess;
        set => UpdateSetting(nameof(AppSettings.AutoMonitorGameProcess), value);
    }

    public bool ScanSteamWorkshop
    {
        get => _settings.ScanSteamWorkshop;
        set => UpdateSetting(nameof(AppSettings.ScanSteamWorkshop), value);
    }

    public string WorkshopPath
    {
        get => _settings.WorkshopPath;
        set => UpdateSetting(nameof(AppSettings.WorkshopPath), value ?? string.Empty);
    }

    public bool NetworkHooksEnabled
    {
        get => _settings.NetworkHooksEnabled;
        set => UpdateSetting(nameof(AppSettings.NetworkHooksEnabled), value);
    }

    public bool ProcessHooksEnabled
    {
        get => _settings.ProcessHooksEnabled;
        set => UpdateSetting(nameof(AppSettings.ProcessHooksEnabled), value);
    }

    public bool BlockProcessStart
    {
        get => _settings.BlockProcessStart;
        set => UpdateSetting(nameof(AppSettings.BlockProcessStart), value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetProperty(ref _isBusy, value);
    }

    public string SummaryText
    {
        get => _summaryText;
        private set => SetProperty(ref _summaryText, value);
    }

    public string RiskText
    {
        get => _riskText;
        private set => SetProperty(ref _riskText, value);
    }

    public string ScanProgressText
    {
        get => _scanProgressText;
        private set => SetProperty(ref _scanProgressText, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string LogText
    {
        get => _logText;
        private set => SetProperty(ref _logText, value);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private Task BrowseGameAsync()
    {
        var dialog = new OpenFolderDialog
        {
            Title = "选择鬼谷八荒安装目录",
            Multiselect = false
        };
        if (dialog.ShowDialog() != true)
        {
            return Task.CompletedTask;
        }

        GameRoot = dialog.FolderName;
        _settings.GameRoot = GameRoot;
        SettingsService.Save(_settings);
        ResetRuntimeTailer();
        Log($"游戏目录已设置为 {GameRoot}");
        return Task.CompletedTask;
    }

    private async Task ScanAsync()
    {
        await RunScanAsync().ConfigureAwait(true);
    }

    private async Task<ScanReport?> RunScanAsync()
    {
        if (IsBusy)
        {
            return null;
        }

        if (!ValidateGameRoot())
        {
            return null;
        }

        IsBusy = true;
        _cancellation = new CancellationTokenSource();
        ScanProgressText = "正在准备扫描…";
        StatusText = "正在离线扫描 MOD…";
        var started = DateTimeOffset.Now;
        try
        {
            var options = CreateScanOptions();
            var progress = new Progress<ScanProgress>(value => Application.Current.Dispatcher.Invoke(() =>
            {
                ScanProgressText = string.IsNullOrWhiteSpace(value.CurrentPath)
                    ? value.Phase
                    : $"{value.Phase}: {value.CurrentPath}";
            }));
            var report = await ModScanner.ScanGameAsync(GameRoot, options, ScanTrigger.Offline, progress,
                _cancellation.Token).ConfigureAwait(true);
            _currentReport = report;
            _savedReport = ReportStore.Save(report, ReportStore.DefaultDirectory(GameRoot), includeHtml: true);
            UpdateReport(report);
            ResetRuntimeTailer();
            StatusText = $"扫描完成，用时 {(DateTimeOffset.Now - started).TotalSeconds:F1} 秒。";
            Log($"离线扫描完成：{report.VerdictText}");
            Log($"报告：{_savedReport.JsonPath}");
            return report;
        }
        catch (OperationCanceledException)
        {
            StatusText = "扫描已取消。";
            Log("扫描已取消。");
            return null;
        }
        catch (Exception ex)
        {
            StatusText = "扫描失败，详见日志。";
            Log($"扫描失败：{ex}");
            return null;
        }
        finally
        {
            IsBusy = false;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    private async Task ScanArchiveAsync()
    {
        if (IsBusy)
        {
            return;
        }

        var dialog = new OpenFileDialog
        {
            Title = "选择要检测的 MOD 压缩包",
            Filter = "压缩包|*.zip;*.rar;*.7z|所有文件|*.*",
            CheckFileExists = true
        };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        IsBusy = true;
        _cancellation = new CancellationTokenSource();
        StatusText = "正在检测压缩包…";
        ScanProgressText = dialog.FileName;
        try
        {
            var report = await ModScanner.ScanArchiveAsync(dialog.FileName, CreateScanOptions(), null,
                _cancellation.Token).ConfigureAwait(true);
            _currentReport = report;
            var reportDirectory = Directory.Exists(GameRoot)
                ? ReportStore.DefaultDirectory(GameRoot)
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "GuiguModGuard", "reports");
            _savedReport = ReportStore.Save(report, reportDirectory, includeHtml: true);
            UpdateReport(report);
            StatusText = "压缩包检测完成。工具只读取压缩包，不会自动解压或安装。";
            Log($"压缩包检测完成：{report.VerdictText}");
            Log($"报告：{_savedReport.JsonPath}");
        }
        catch (OperationCanceledException)
        {
            StatusText = "压缩包检测已取消。";
        }
        catch (Exception ex)
        {
            StatusText = "压缩包检测失败，详见日志。";
            Log($"压缩包检测失败：{ex}");
        }
        finally
        {
            IsBusy = false;
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    private async Task SafeLaunchAsync()
    {
        var report = await RunScanAsync().ConfigureAwait(true);
        if (report == null)
        {
            return;
        }

        var decision = ScanPolicy.DecideLaunch(report, BlockHighRisk);
        Log(decision.Reason);
        if (!decision.Allowed)
        {
            StatusText = "安全启动已阻止游戏运行。";
            return;
        }

        try
        {
            RuntimeInstaller.UpdateRuntimeConfig(GameRoot, _settings);
            var executable = Path.Combine(GameRoot, "guigubahuang.exe");
            Process.Start(new ProcessStartInfo(executable)
            {
                WorkingDirectory = GameRoot,
                UseShellExecute = true
            });
            StatusText = "游戏已启动；桌面端会自动开始监测游戏进程连接。";
            Log("游戏已启动。游戏内 MOD 会再次执行启动扫描并安装网络/进程钩子。");
        }
        catch (Exception ex)
        {
            StatusText = "游戏启动失败，详见日志。";
            Log($"游戏启动失败：{ex.Message}");
        }
    }

    private Task StartMonitoringAsync()
    {
        _manualMonitorStopped = false;
        var process = FindGameProcess();
        if (process == null)
        {
            StatusText = "未找到正在运行的 guigubahuang.exe；请先启动游戏。";
            Log(StatusText);
            return Task.CompletedTask;
        }

        StartMonitor(process);
        StatusText = $"正在监测游戏进程 PID {process.Id} 的 TCP/UDP 连接。";
        return Task.CompletedTask;
    }

    private Task StopMonitoringAsync()
    {
        _manualMonitorStopped = true;
        _processMonitor.Stop();
        _monitoredPid = 0;
        StatusText = "桌面网络监测已停止；游戏内钩子仍可能继续记录。";
        return Task.CompletedTask;
    }

    private Task InstallRuntimeAsync()
    {
        if (!ValidateGameRoot())
        {
            return Task.CompletedTask;
        }

        var result = RuntimeInstaller.Install(GameRoot);
        StatusText = result.Message;
        Log(result.Message);
        if (result.Success)
        {
            RuntimeInstaller.UpdateRuntimeConfig(GameRoot, _settings);
            _settings.GameRoot = GameRoot;
            SettingsService.Save(_settings);
            ResetRuntimeTailer();
            Log($"运行时 MOD 安装目录：{result.TargetDirectory}");
        }

        return Task.CompletedTask;
    }

    private Task OpenReportsAsync()
    {
        var directory = ReportStore.DefaultDirectory(GameRoot);
        Directory.CreateDirectory(directory);
        OpenFolder(directory);
        return Task.CompletedTask;
    }

    private Task ExportJsonAsync()
    {
        if (_currentReport == null)
        {
            StatusText = "请先执行一次检测。";
            return Task.CompletedTask;
        }

        var dialog = new SaveFileDialog
        {
            Title = "导出 JSON 报告",
            Filter = "JSON 报告|*.json",
            FileName = $"ModGuard-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dialog.ShowDialog() == true)
        {
            File.WriteAllText(dialog.FileName, JsonSerializer.Serialize(_currentReport, ReportStore.JsonOptions),
                new UTF8Encoding(false));
            StatusText = $"JSON 报告已导出：{dialog.FileName}";
        }

        return Task.CompletedTask;
    }

    private Task ExportHtmlAsync()
    {
        if (_currentReport == null)
        {
            StatusText = "请先执行一次检测。";
            return Task.CompletedTask;
        }

        var dialog = new SaveFileDialog
        {
            Title = "导出 HTML 报告",
            Filter = "HTML 报告|*.html",
            FileName = $"ModGuard-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dialog.ShowDialog() == true)
        {
            File.WriteAllText(dialog.FileName, HtmlReportRenderer.Render(_currentReport), new UTF8Encoding(false));
            StatusText = $"HTML 报告已导出：{dialog.FileName}";
        }

        return Task.CompletedTask;
    }

    private Task OpenHashListsAsync()
    {
        Directory.CreateDirectory(HashListStore.DefaultDirectory);
        OpenFolder(HashListStore.DefaultDirectory);
        return Task.CompletedTask;
    }

    private Task ImportBlacklistAsync()
    {
        var dialog = new OpenFileDialog
        {
            Title = "导入 SHA256 威胁黑名单",
            Filter = "文本文件|*.txt;*.sha256;*.list|所有文件|*.*",
            CheckFileExists = true
        };
        if (dialog.ShowDialog() != true)
        {
            return Task.CompletedTask;
        }

        Directory.CreateDirectory(HashListStore.DefaultDirectory);
        var target = Path.Combine(HashListStore.DefaultDirectory, "deny.txt");
        if (File.Exists(target))
        {
            var backup = target + ".bak-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff");
            File.Copy(target, backup);
            Log($"旧黑名单已备份：{backup}");
        }

        File.Copy(dialog.FileName, target, overwrite: true);
        StatusText = $"威胁黑名单已导入：{target}";
        Log("黑名单每行一个 64 位 SHA256；本工具不会上传该名单。");
        return Task.CompletedTask;
    }

    private Task CancelAsync()
    {
        _cancellation?.Cancel();
        StatusText = "已请求取消当前扫描。";
        return Task.CompletedTask;
    }

    private ScanOptions CreateScanOptions() => new()
    {
        UseWindowsDefender = UseDefender,
        IncludeSteamWorkshop = ScanSteamWorkshop,
        WorkshopPath = string.IsNullOrWhiteSpace(WorkshopPath) ? null : WorkshopPath,
        AllowlistPath = Path.Combine(HashListStore.DefaultDirectory, "allow.txt"),
        AdditionalAllowlistPaths = new List<string> { Path.Combine(HashListStore.DefaultDirectory, "modguard-build.txt") },
        DenylistPath = Path.Combine(HashListStore.DefaultDirectory, "deny.txt")
    };

    private bool ValidateGameRoot()
    {
        if (Directory.Exists(GameRoot) && File.Exists(Path.Combine(GameRoot, "guigubahuang.exe")))
        {
            return true;
        }

        StatusText = "游戏目录无效：请选择包含 guigubahuang.exe 的安装目录。";
        Log(StatusText);
        return false;
    }

    private void UpdateReport(ScanReport report)
    {
        Packages.Clear();
        Findings.Clear();
        foreach (var package in report.Packages)
        {
            Packages.Add(new PackageRow(package));
        }

        foreach (var finding in report.Findings.OrderByDescending(finding => finding.Severity))
        {
            Findings.Add(new FindingRow(finding));
        }

        SummaryText = $"MOD 包 {report.Summary.PackageCount}　文件 {report.Summary.FileCount}　" +
                      $"发现 {report.Summary.FindingCount}　严重 {report.Summary.CriticalCount}　" +
                      $"高危 {report.Summary.HighCount}　中危 {report.Summary.MediumCount}";
        RiskText = $"{ScanPolicy.RiskText(report.Summary.RiskLevel)}：{report.VerdictText}　" +
                   $"联网能力：{(report.Summary.NetworkCapabilityDetected ? "检测到" : "未发现")}　" +
                   $"已知威胁：{(report.Summary.KnownThreatDetected ? "检测到" : "未报告")}";
        ScanProgressText = string.Empty;
    }

    private void AutoMonitorTick(object? sender, EventArgs e)
    {
        if (_shutdown || _manualMonitorStopped || !AutoMonitor)
        {
            return;
        }

        var process = FindGameProcess();
        if (process == null)
        {
            if (_processMonitor.IsRunning)
            {
                _processMonitor.Stop();
                _monitoredPid = 0;
                Log("游戏进程已退出，桌面网络监测停止。");
            }

            return;
        }

        if (!_processMonitor.IsRunning || _monitoredPid != process.Id)
        {
            StartMonitor(process);
            Application.Current.Dispatcher.Invoke(() => StatusText = $"已自动监测游戏进程 PID {process.Id}。");
        }
    }

    private void StartMonitor(Process process)
    {
        _desktopEventPath = Path.Combine(ReportStore.DefaultDirectory(GameRoot),
            $"desktop-network-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.jsonl");
        _monitoredPid = process.Id;
        _processMonitor.Start(process.Id);
        Log($"桌面网络监测已启动：PID {process.Id}，日志 {_desktopEventPath}");
    }

    private void OnNetworkObservation(NetworkObservation observation)
    {
        Application.Current.Dispatcher.BeginInvoke(() =>
        {
            AddNetworkRow(new NetworkRow
            {
                Timestamp = observation.TimestampUtc,
                Source = "桌面进程表",
                Endpoint = observation.Endpoint ?? string.Empty,
                Method = observation.Method ?? string.Empty,
                Details = observation.Details ?? string.Empty
            });
            if (!string.IsNullOrWhiteSpace(_desktopEventPath))
            {
                try
                {
                    ReportStore.AppendEvent(_desktopEventPath, new RuntimeEventEnvelope
                    {
                        SessionId = Path.GetFileNameWithoutExtension(_desktopEventPath),
                        EventType = "desktop_network",
                        ProcessId = observation.ProcessId,
                        Payload = JsonSerializer.Serialize(observation, ReportStore.JsonOptions)
                    });
                }
                catch (Exception ex)
                {
                    Log($"桌面网络日志写入失败：{ex.Message}");
                }
            }
        });
    }

    private void ResetRuntimeTailer()
    {
        _runtimeTailer?.Dispose();
        _runtimeTailer = new RuntimeEventTailer(ReportStore.DefaultDirectory(GameRoot));
        _runtimeTailer.EventReceived += OnRuntimeEvent;
    }

    private void OnRuntimeEvent(RuntimeEventDisplay display)
    {
        Application.Current.Dispatcher.Invoke(() =>
        {
            if (display.EventType is "network_api" or "process_start" or "instrumentation_failed" or
                "launch_blocked" or "scan_failed")
            {
                AddNetworkRow(new NetworkRow
                {
                    Timestamp = display.Timestamp,
                    Source = "游戏内钩子",
                    Endpoint = display.Endpoint,
                    Method = display.Method,
                    Details = display.Details
                });
            }

            if (display.EventType == "scan_completed" && !string.IsNullOrWhiteSpace(display.Details))
            {
                Log($"游戏内扫描报告：{display.Details}");
            }
        });
    }

    private void AddNetworkRow(NetworkRow row)
    {
        NetworkEvents.Insert(0, row);
        while (NetworkEvents.Count > 3000)
        {
            NetworkEvents.RemoveAt(NetworkEvents.Count - 1);
        }
    }

    private void Log(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        Logs.Add(line);
        while (Logs.Count > 500)
        {
            Logs.RemoveAt(0);
        }

        LogText = string.Join(Environment.NewLine, Logs);
    }

    private static Process? FindGameProcess()
    {
        try
        {
            return Process.GetProcessesByName("guigubahuang").FirstOrDefault();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    private static void OpenFolder(string path)
    {
        Process.Start(new ProcessStartInfo(path)
        {
            UseShellExecute = true
        });
    }

    public void Shutdown()
    {
        if (_shutdown)
        {
            return;
        }

        _shutdown = true;
        _autoMonitorTimer.Stop();
        _processMonitor.Stop();
        _runtimeTailer?.Dispose();
        _settings.GameRoot = GameRoot;
        try
        {
            SettingsService.Save(_settings);
        }
        catch (Exception ex)
        {
            Log($"设置保存失败：{ex.Message}");
        }
    }

    private bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void UpdateSetting(string propertyName, object value, [CallerMemberName] string? caller = null)
    {
        var property = typeof(AppSettings).GetProperty(propertyName);
        if (property == null || Equals(property.GetValue(_settings), value))
        {
            return;
        }

        property.SetValue(_settings, value);
        OnPropertyChanged(caller);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public sealed class PackageRow
{
    public PackageRow(PackageReport package)
    {
        Name = package.Name;
        RootKind = package.RootKind;
        RootPath = package.RootPath;
        FileCount = package.Files.Count;
        FindingCount = package.Findings.Count;
        SizeText = FormatSize(package.TotalBytes);
        RiskText = ScanPolicy.RiskText(ModScanner.PackageRisk(package));
        NetworkText = package.Files.Any(file => file.NetworkCapabilities.Count > 0) ? "检测到" : "未发现";
    }

    public string Name { get; }
    public string RootKind { get; }
    public string RootPath { get; }
    public int FileCount { get; }
    public int FindingCount { get; }
    public string SizeText { get; }
    public string RiskText { get; }
    public string NetworkText { get; }

    private static string FormatSize(long bytes) => bytes switch
    {
        >= 1024 * 1024 * 1024 => $"{bytes / (1024d * 1024 * 1024):F2} GB",
        >= 1024 * 1024 => $"{bytes / (1024d * 1024):F2} MB",
        >= 1024 => $"{bytes / 1024d:F1} KB",
        _ => $"{bytes} B"
    };
}

public sealed class FindingRow
{
    public FindingRow(Finding finding)
    {
        SeverityText = ScanPolicy.SeverityText(finding.Severity);
        CategoryText = finding.Category.ToString();
        Title = finding.RuleId + " · " + finding.Title;
        Location = string.IsNullOrWhiteSpace(finding.Member)
            ? finding.RelativePath
            : finding.RelativePath + " :: " + finding.Member;
        Description = finding.Description;
        Evidence = Truncate(finding.Evidence ?? string.Empty, 600);
    }

    public string SeverityText { get; }
    public string CategoryText { get; }
    public string Title { get; }
    public string Location { get; }
    public string Description { get; }
    public string Evidence { get; }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value.Substring(0, maxLength) + "…";
}

public sealed class NetworkRow
{
    public DateTimeOffset Timestamp { get; set; }
    public string Source { get; set; } = string.Empty;
    public string Endpoint { get; set; } = string.Empty;
    public string Method { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public string TimeText => Timestamp.ToLocalTime().ToString("HH:mm:ss.fff");
}
