using System.IO;
using System.Text;
using System.Text.Json;
using GuiguModGuard.Core.Scanning;

namespace GuiguModGuard.Desktop.Services;

public sealed class RuntimeInstallResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string TargetDirectory { get; set; } = string.Empty;
}

public static class RuntimeInstaller
{
    private static readonly string[] RequiredFiles = { "GuiguModGuard.Runtime.dll", "GuiguModGuard.Core.dll" };
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public static bool IsInstalled(string gameRoot) =>
        File.Exists(Path.Combine(gameRoot, "Mods", "GuiguModGuard.Runtime.dll")) &&
        File.Exists(Path.Combine(gameRoot, "UserLibs", "GuiguModGuard.Core.dll"));

    public static RuntimeInstallResult Install(string gameRoot)
    {
        var gameExe = Path.Combine(gameRoot, "guigubahuang.exe");
        var loader = Path.Combine(gameRoot, "MelonLoader", "MelonLoader.dll");
        if (!File.Exists(gameExe) || !File.Exists(loader))
        {
            return new RuntimeInstallResult
            {
                Success = false,
                Message = "未找到游戏 EXE 或 MelonLoader。请确认游戏目录，并先安装 MelonLoader。"
            };
        }

        var sourceDirectory = Path.Combine(AppContext.BaseDirectory, "RuntimeMod");
        var modsDirectory = Path.Combine(gameRoot, "Mods");
        var librariesDirectory = Path.Combine(gameRoot, "UserLibs");
        var sourceFiles = Directory.EnumerateFiles(sourceDirectory, "*.dll", SearchOption.TopDirectoryOnly)
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (var file in RequiredFiles)
        {
            if (!File.Exists(Path.Combine(sourceDirectory, file)))
            {
                return new RuntimeInstallResult
                {
                    Success = false,
                    Message = $"发布包缺少运行时文件：{file}。请使用 scripts\\build-release.ps1 生成完整发布包。"
                };
            }
        }

        Directory.CreateDirectory(modsDirectory);
        Directory.CreateDirectory(librariesDirectory);
        WriteBuildTrustList();
        var messages = new List<string>();
        foreach (var source in sourceFiles)
        {
            var file = Path.GetFileName(source);
            var target = file.Equals("GuiguModGuard.Runtime.dll", StringComparison.OrdinalIgnoreCase)
                ? Path.Combine(modsDirectory, file)
                : Path.Combine(librariesDirectory, file);
            if (File.Exists(target))
            {
                if (FilesEqual(source, target))
                {
                    messages.Add($"{file} 已是最新版本。");
                    continue;
                }

                var backupDirectory = Path.Combine(gameRoot, "ModGuardReports", "backups");
                Directory.CreateDirectory(backupDirectory);
                var backup = Path.Combine(backupDirectory,
                    file + "." + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff") + ".bak");
                File.Copy(target, backup);
                messages.Add($"已备份旧版 {file} 到 {backup}。");
            }

            var temporary = target + ".tmp";
            File.Copy(source, temporary, overwrite: true);
            File.Move(temporary, target, overwrite: true);
            messages.Add($"已安装 {file}。");
        }

        var legacyDirectory = Path.Combine(modsDirectory, "GuiguModGuard");
        if (Directory.Exists(legacyDirectory))
        {
            var backupDirectory = Path.Combine(gameRoot, "ModGuardReports", "backups");
            Directory.CreateDirectory(backupDirectory);
            var legacyBackup = Path.Combine(backupDirectory,
                "Mods-GuiguModGuard-subfolder-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff"));
            Directory.Move(legacyDirectory, legacyBackup);
            messages.Add($"已迁移旧版子目录安装：{legacyBackup}");
        }

        return new RuntimeInstallResult
        {
            Success = true,
            Message = string.Join(Environment.NewLine, messages),
            TargetDirectory = modsDirectory
        };
    }

    public static void WriteBuildTrustList()
    {
        var sourceDirectory = Path.Combine(AppContext.BaseDirectory, "RuntimeMod");
        if (!Directory.Exists(sourceDirectory))
        {
            return;
        }

        Directory.CreateDirectory(GuiguModGuard.Core.Scanning.HashListStore.DefaultDirectory);
        var path = Path.Combine(GuiguModGuard.Core.Scanning.HashListStore.DefaultDirectory, "modguard-build.txt");
        var lines = Directory.EnumerateFiles(sourceDirectory, "*.dll", SearchOption.TopDirectoryOnly)
            .OrderBy(file => file, StringComparer.OrdinalIgnoreCase)
            .Select(file =>
            {
                using var stream = File.OpenRead(file);
                return $"{FileScanner.ComputeSha256(stream, CancellationToken.None)}  {Path.GetFileName(file)}";
            })
            .ToList();
        lines.Insert(0, "# 自动生成：仅信任桌面发布包 RuntimeMod 中的构建产物。");
        File.WriteAllLines(path, lines, new UTF8Encoding(false));
    }

    public static void UpdateRuntimeConfig(string gameRoot, AppSettings settings)
    {
        var directory = Path.Combine(gameRoot, "ModGuardReports");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "runtime-config.json");
        var config = new RuntimeConfigFile();
        if (File.Exists(path))
        {
            try
            {
                config = JsonSerializer.Deserialize<RuntimeConfigFile>(File.ReadAllText(path), JsonOptions) ??
                          new RuntimeConfigFile();
            }
            catch (JsonException)
            {
                // Keep a valid default configuration if the user edited the JSON incorrectly.
            }
        }

        config.EnableNetworkHooks = settings.NetworkHooksEnabled;
        config.EnableProcessHooks = settings.ProcessHooksEnabled;
        config.BlockProcessStart = settings.BlockProcessStart;
        config.ScanSteamWorkshop = settings.ScanSteamWorkshop;
        config.WorkshopPath = settings.WorkshopPath ?? string.Empty;
        File.WriteAllText(path, JsonSerializer.Serialize(config, JsonOptions), new UTF8Encoding(false));
    }

    private sealed class RuntimeConfigFile
    {
        public bool EnableNetworkHooks { get; set; } = true;
        public bool EnableProcessHooks { get; set; } = true;
        public bool BlockHighRiskOnStartup { get; set; }
        public bool BlockProcessStart { get; set; }
        public bool ScanSteamWorkshop { get; set; } = true;
        public string WorkshopPath { get; set; } = string.Empty;
        public int RescanDebounceMilliseconds { get; set; } = 1800;
    }

    private static bool FilesEqual(string left, string right)
    {
        using var leftStream = File.OpenRead(left);
        using var rightStream = File.OpenRead(right);
        return FileScanner.ComputeSha256(leftStream, CancellationToken.None)
            .Equals(FileScanner.ComputeSha256(rightStream, CancellationToken.None), StringComparison.OrdinalIgnoreCase);
    }
}
