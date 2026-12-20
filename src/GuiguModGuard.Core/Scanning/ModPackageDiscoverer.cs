using System.Globalization;

namespace GuiguModGuard.Core.Scanning;

public sealed class DiscoveryResult
{
    public List<string> Roots { get; } = new();
    public List<DiscoveredPackage> Packages { get; } = new();
    public List<string> Messages { get; } = new();
    public bool LimitReached { get; set; }
    public int SkippedReparsePoints { get; set; }
}

public sealed class DiscoveredPackage
{
    public string Name { get; set; } = string.Empty;
    public string RootPath { get; set; } = string.Empty;
    public string RootKind { get; set; } = string.Empty;
    public List<string> Files { get; } = new();
}

public static class ModPackageDiscoverer
{
    private static readonly string[] DefaultRootNames = { "Mods", "Plugins", "UserLibs" };
    private static readonly HashSet<string> ExcludedDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "ModGuardReports",
        ".modguard",
        "obj",
        "bin"
    };

    public static DiscoveryResult Discover(string gameRoot, bool includeWorkshop = false, string? workshopPath = null)
    {
        if (string.IsNullOrWhiteSpace(gameRoot))
        {
            throw new ArgumentException("游戏目录不能为空。", nameof(gameRoot));
        }
        var result = new DiscoveryResult();
        var packages = new Dictionary<string, DiscoveredPackage>(StringComparer.OrdinalIgnoreCase);
        var fileCount = 0;

        foreach (var rootName in DefaultRootNames)
        {
            var rootPath = Path.Combine(gameRoot, rootName);
            result.Roots.Add(rootPath);
            if (!Directory.Exists(rootPath))
            {
                result.Messages.Add($"目录不存在，已跳过：{rootPath}");
                continue;
            }

            foreach (var file in EnumerateSafeFiles(rootPath, result))
            {
                if (fileCount >= 20_000)
                {
                    result.LimitReached = true;
                    break;
                }

                var relative = PathUtility.GetRelativePath(rootPath, file);
                var firstSegment = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)[0];
                var isDirectFile = !relative.Contains(Path.DirectorySeparatorChar) &&
                                   !relative.Contains(Path.AltDirectorySeparatorChar);
                var packageName = isDirectFile ? $"[独立文件] {firstSegment}" : firstSegment;
                var packageRoot = isDirectFile ? rootPath : Path.Combine(rootPath, firstSegment);
                var key = $"{rootName}|{packageName}";

                if (!packages.TryGetValue(key, out var package))
                {
                    package = new DiscoveredPackage
                    {
                        Name = packageName,
                        RootPath = packageRoot,
                        RootKind = rootName
                    };
                    packages[key] = package;
                }

                package.Files.Add(file);
                fileCount++;
            }

            if (result.LimitReached)
            {
                result.Messages.Add($"达到 20,000 个文件上限，扫描结果不完整：{rootPath}");
                break;
            }
        }

        if (includeWorkshop && !result.LimitReached)
        {
            AddWorkshopPackages(gameRoot, workshopPath, packages, result, ref fileCount);
        }

        result.Packages.AddRange(packages.Values
            .OrderBy(package => package.RootKind, StringComparer.OrdinalIgnoreCase)
            .ThenBy(package => package.Name, StringComparer.OrdinalIgnoreCase));
        return result;
    }

    private static void AddWorkshopPackages(string gameRoot, string? workshopPath,
        Dictionary<string, DiscoveredPackage> packages, DiscoveryResult result, ref int fileCount)
    {
        var workshop = WorkshopLocator.Discover(gameRoot, workshopPath);
        result.Messages.AddRange(workshop.Messages);
        foreach (var root in workshop.Roots)
        {
            result.Roots.Add(root);
            if (result.LimitReached)
            {
                break;
            }

            string[] itemDirectories;
            try
            {
                itemDirectories = Directory.GetDirectories(root);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                                           System.Security.SecurityException)
            {
                result.Messages.Add($"无法读取创意工坊目录 {root}：{ex.Message}");
                continue;
            }

            if (itemDirectories.Length == 0)
            {
                AddWorkshopPackage(root, "Workshop Root", root, packages, result, ref fileCount);
                continue;
            }

            foreach (var itemDirectory in itemDirectories)
            {
                if (result.LimitReached)
                {
                    break;
                }

                if (IsReparsePoint(itemDirectory))
                {
                    result.SkippedReparsePoints++;
                    result.Messages.Add($"已跳过创意工坊重解析点：{itemDirectory}");
                    continue;
                }

                var itemName = Path.GetFileName(itemDirectory);
                AddWorkshopPackage(itemDirectory, $"Workshop {itemName}", itemDirectory, packages, result,
                    ref fileCount);
            }
        }
    }

    private static void AddWorkshopPackage(string packageRoot, string packageName, string displayRoot,
        Dictionary<string, DiscoveredPackage> packages, DiscoveryResult result, ref int fileCount)
    {
        var key = $"Workshop|{displayRoot}|{packageName}";
        if (!packages.TryGetValue(key, out var package))
        {
            package = new DiscoveredPackage
            {
                Name = packageName,
                RootPath = packageRoot,
                RootKind = "Workshop"
            };
            packages[key] = package;
        }

        foreach (var file in EnumerateSafeFiles(packageRoot, result))
        {
            if (fileCount >= 20_000)
            {
                result.LimitReached = true;
                result.Messages.Add("达到 20,000 个文件上限，创意工坊扫描结果不完整。");
                break;
            }

            package.Files.Add(file);
            fileCount++;
        }

        if (package.Files.Count == 0)
        {
            packages.Remove(key);
        }
    }

    public static List<string> DefaultRoots(string gameRoot) =>
        DefaultRootNames.Select(name => Path.Combine(gameRoot, name)).ToList();

    private static IEnumerable<string> EnumerateSafeFiles(string rootPath, DiscoveryResult result)
    {
        var pending = new Stack<string>();
        pending.Push(rootPath);

        while (pending.Count > 0)
        {
            var current = pending.Pop();
            string[] subdirectories;
            string[] files;

            try
            {
                subdirectories = Directory.GetDirectories(current);
                files = Directory.GetFiles(current);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                result.Messages.Add($"无法读取目录 {current}：{ex.Message}");
                continue;
            }

            foreach (var subdirectory in subdirectories)
            {
                var name = Path.GetFileName(subdirectory);
                if (ExcludedDirectoryNames.Contains(name))
                {
                    continue;
                }

                if (IsReparsePoint(subdirectory))
                {
                    result.SkippedReparsePoints++;
                    result.Messages.Add($"已跳过重解析点/联接：{subdirectory}");
                    continue;
                }

                pending.Push(subdirectory);
            }

            foreach (var file in files)
            {
                if (IsReparsePoint(file))
                {
                    result.SkippedReparsePoints++;
                    result.Messages.Add($"已跳过重解析点文件：{file}");
                    continue;
                }

                yield return file;
            }
        }
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}
