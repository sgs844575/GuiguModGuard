using GuiguModGuard.Core.Models;

namespace GuiguModGuard.Core.Policy;

public sealed class LaunchDecision
{
    public bool Allowed { get; set; }
    public string Reason { get; set; } = string.Empty;
}

public static class ScanPolicy
{
    public static LaunchDecision DecideLaunch(ScanReport report, bool blockHighRisk)
    {
        if (!blockHighRisk)
        {
            return new LaunchDecision
            {
                Allowed = true,
                Reason = "安全启动拦截已关闭；请自行确认扫描结果。"
            };
        }

        if (report.Summary.RiskLevel == RiskLevel.Incomplete)
        {
            return new LaunchDecision
            {
                Allowed = false,
                Reason = "扫描不完整，安全启动已阻止游戏运行。请查看跳过的文件或 Defender 状态。"
            };
        }

        if (report.Summary.RiskLevel == RiskLevel.HighRisk)
        {
            return new LaunchDecision
            {
                Allowed = false,
                Reason = "检测到高危/已知威胁特征，安全启动已阻止游戏运行。请先禁用可疑 MOD 或加入人工复核后的黑/白名单。"
            };
        }

        return new LaunchDecision
        {
            Allowed = true,
            Reason = "扫描未触发安全启动拦截条件。此结果不代表 MOD 绝对安全。"
        };
    }

    public static string RiskText(RiskLevel riskLevel) => riskLevel switch
    {
        RiskLevel.Clean => "未发现明确风险",
        RiskLevel.Informational => "信息/低风险",
        RiskLevel.NeedsReview => "需要复核",
        RiskLevel.HighRisk => "高风险",
        RiskLevel.Incomplete => "扫描不完整",
        _ => "未知"
    };

    public static string SeverityText(Severity severity) => severity switch
    {
        Severity.Critical => "严重",
        Severity.High => "高危",
        Severity.Medium => "中危",
        Severity.Low => "低危",
        Severity.Info => "信息",
        _ => "未知"
    };
}
