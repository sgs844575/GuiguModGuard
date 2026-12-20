namespace GuiguModGuard.Core;

public static class HexUtility
{
    public static string ToHexString(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", string.Empty);
}
