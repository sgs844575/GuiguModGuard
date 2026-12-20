using System.Text;
using System.Text.Json;

namespace GuiguModGuard.Runtime;

internal static class RuntimeConfigStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static RuntimeConfig LoadOrCreate(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                return JsonSerializer.Deserialize<RuntimeConfig>(File.ReadAllText(path), Options) ?? new RuntimeConfig();
            }

            var config = new RuntimeConfig();
            using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false));
            writer.Write(JsonSerializer.Serialize(config, Options));
            return config;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new RuntimeConfig();
        }
    }
}
