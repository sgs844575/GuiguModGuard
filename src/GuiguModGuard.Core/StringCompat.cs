namespace System;

public static class StringCompat
{
    public static bool Contains(this string source, string value, StringComparison comparisonType) =>
        source.IndexOf(value, comparisonType) >= 0;
}
