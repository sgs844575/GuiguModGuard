using System.IO;
using System.Text;
using System.Text.Json;

namespace GuiguModGuard.Desktop.Services;

public sealed class AppSettings
{
    public string GameRoot { get; set; } = @"E:\SteamLibrary\steamapps\common\鬼谷八荒";
    public bool UseWindowsDefender { get; set; }
    public bool BlockHighRiskOnLaunch { get; set; } = true;
    public bool AutoMonitorGameProcess { get; set; } = true;
    public bool ScanSteamWorkshop { get; set; } = true;
    public string WorkshopPath { get; set; } = string.Empty;
    public bool NetworkHooksEnabled { get; set; } = true;
    public bool ProcessHooksEnabled { get; set; } = true;
    public bool BlockProcessStart { get; set; }
}

public static class SettingsService
{
    public static string SettingsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "GuiguModGuard",
        "settings.json");

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(SettingsPath))
            {
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(SettingsPath), Options) ?? new AppSettings();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        return new AppSettings();
    }

    public static void Save(AppSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!);
        var temporaryPath = SettingsPath + ".tmp";
        File.WriteAllText(temporaryPath, JsonSerializer.Serialize(settings, Options), new UTF8Encoding(false));
        File.Move(temporaryPath, SettingsPath, overwrite: true);
    }
}
