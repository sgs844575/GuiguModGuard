namespace GuiguModGuard.Core;

public static class PathUtility
{
    public static string GetRelativePath(string relativeTo, string path)
    {
        if (string.Equals(relativeTo, path, StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        var relativeUri = new Uri(AppendSeparator(relativeTo));
        var pathUri = new Uri(AppendSeparator(path));
        return Uri.UnescapeDataString(relativeUri.MakeRelativeUri(pathUri).ToString())
            .Replace('/', Path.DirectorySeparatorChar);
    }

    private static string AppendSeparator(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            throw new ArgumentException("路径不能为空。", nameof(path));
        }

        if (!path.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal) &&
            !path.EndsWith(Path.AltDirectorySeparatorChar.ToString(), StringComparison.Ordinal))
        {
            return path + Path.DirectorySeparatorChar;
        }

        return path;
    }
}
