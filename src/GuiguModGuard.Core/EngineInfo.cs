namespace GuiguModGuard.Core;

public static class EngineInfo
{
    public const string Version = "1.0.1";
    public const string ProductName = "鬼谷八荒 MOD 安全检测器";
    public const string SchemaVersion = "1";

    public const string Limitations =
        "本工具不是完整杀毒引擎。静态规则只能发现已知特征、可疑 API 与字符串，无法证明 MOD 无害；" +
        "运行时网络监测记录已建立连接，无法保证捕获极短连接，也不能仅凭连接判断具体 MOD。";
}
