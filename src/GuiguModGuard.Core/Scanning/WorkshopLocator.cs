using System.Text.RegularExpressions;

namespace GuiguModGuard.Core.Scanning;

public sealed class WorkshopDiscovery
{
    public List<string> Roots { get; } = new();
    public List<string> Messages { get; } = new();
}

public static class WorkshopLocator
{
    public const int GuigubahuangSteamAppId = 1468810;
    private const int MaxWorkshopRoots = 32;

    private static readonly Regex LibraryPathRegex = new(
        "\"path\"\\s+\"([^\"]+)\"",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    public static WorkshopDiscovery Discover(string gameRoot, string? customPath = null)
    {
        var result = new WorkshopDiscovery();
        var candidates = new List<string>();

        var normalizedCustom = string.IsNullOrWhiteSpace(customPath)
            ? null
            : NormalizeCustomPath(customPath!);

        if (normalizedCustom != null)
        {
            candidates.Add(normalizedCustom);
        }
        else
        {
            var derived = DeriveFromGameRoot(gameRoot);
            if (derived != null)
            {
                candidates.Add(derived);
            }

            foreach (var library in FindSteamLibraries())
            {
                candidates.Add(Path.Combine(library, "steamapps", "workshop", "content",
                    GuigubahuangSteamAppId.ToString()));
            }
        }

        foreach (var candidate in candidates.Where(path => !string.IsNullOrWhiteSpace(path))
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (result.Roots.Count >= MaxWorkshopRoots)
            {
                result.Messages.Add("创意工坊目录数量超过上限，未继续发现。");
                break;
            }

            if (Directory.Exists(candidate))
            {
                if (!result.Roots.Contains(candidate, StringComparer.OrdinalIgnoreCase))
                {
                    result.Roots.Add(candidate);
                }
            }
            else if (normalizedCustom != null &&
                     candidate.Equals(normalizedCustom, StringComparison.OrdinalIgnoreCase))
            {
                result.Messages.Add($"自定义创意工坊目录不存在：{candidate}");
            }
        }

        if (result.Roots.Count == 0)
        {
            result.Messages.Add("未发现鬼谷八荒 Steam 创意工坊目录；如果已订阅 MOD，请确认 Steam Library 路径或填写自定义目录。");
        }
        else
        {
            result.Messages.Add($"已发现 {result.Roots.Count} 个鬼谷八荒创意工坊目录。");
        }

        return result;
    }

    public static string? DeriveFromGameRoot(string gameRoot)
    {
        try
        {
            var directory = new DirectoryInfo(Path.GetFullPath(gameRoot));
            while (directory != null)
            {
                if (directory.Name.Equals("steamapps", StringComparison.OrdinalIgnoreCase))
                {
                    return Path.Combine(directory.FullName, "workshop", "content",
                        GuigubahuangSteamAppId.ToString());
                }

                directory = directory.Parent;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                       System.Security.SecurityException)
        {
        }

        return null;
    }

    public static IReadOnlyList<string> FindSteamLibraries()
    {
        var libraries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var programFiles64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        foreach (var steamRoot in new[] { programFiles, programFiles64 }
                     .Where(path => !string.IsNullOrWhiteSpace(path))
                     .Select(path => Path.Combine(path, "Steam")))
        {
            AddLibraryFromVdf(Path.Combine(steamRoot, "steamapps", "libraryfolders.vdf"), libraries);
            AddLibraryFromVdf(Path.Combine(steamRoot, "config", "libraryfolders.vdf"), libraries);
        }

        return libraries.ToList();
    }

    private static void AddLibraryFromVdf(string path, HashSet<string> libraries)
    {
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length > 4 * 1024 * 1024)
            {
                return;
            }

            var text = File.ReadAllText(path);
            foreach (Match match in LibraryPathRegex.Matches(text))
            {
                var library = match.Groups[1].Value.Replace("\\\\", "\\");
                if (Directory.Exists(library))
                {
                    libraries.Add(library);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RegexMatchTimeoutException)
        {
        }
    }

    private static string NormalizeCustomPath(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var parent = Path.GetFileName(Path.GetDirectoryName(fullPath));
        if (string.Equals(Path.GetFileName(fullPath), "content", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(parent, "content", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(Path.GetFileName(fullPath), GuigubahuangSteamAppId.ToString(), StringComparison.Ordinal))
        {
            return Path.Combine(fullPath, GuigubahuangSteamAppId.ToString());
        }

        return fullPath;
    }
}
