# 验证记录

验证日期：2026-12-20

## 自动化测试

命令：

```powershell
dotnet test .\tests\GuiguModGuard.Tests\GuiguModGuard.Tests.csproj -c Release
```

结果：**21 通过，0 失败，0 跳过**。

覆盖内容：

1. 托管 DLL 的 `Process.Start`、HttpClient 与 URL 静态检测；
2. 无害 DLL 不产生高危发现；
3. DLL 内 UTF16 URL 的原始内容扫描；
4. 文本中的 URL 与 shell 命令；
5. ZIP 路径穿越与内嵌 DLL 扫描；
6. SHA256 黑名单；
7. SHA256 白名单抑制行为提示；
8. 安全解压拒绝路径穿越；
9. JSON/HTML 报告中文往返；
10. 高危/不完整扫描的启动拦截；
11. 压缩包名称校验；
12. Startup/Reload 两种运行时扫描触发与包指纹变化；
13. 不支持压缩包标记为扫描不完整；
14. 哈希名单空行/注释；
15. 真实本机 IPv4 TCP 连接监测（测试进程回环连接）；
16. JSONL 事件每行一个完整对象，可被桌面端直接解析；
17. Steam 创意工坊 AppID 1468810 路径推导；
18. 游戏根目录之外的创意工坊 MOD 包分组与静态检测；
19. 自定义创意工坊 `content` 目录规范化；
20. 其余回归测试覆盖哈希名单、压缩包和启动策略。

测试样本只编译，不执行。

## 真实目录离线扫描

使用已安装桌面端执行：

```powershell
& "E:\SteamLibrary\steamapps\common\鬼谷八荒\ModGuardDesktop\GuiguModGuard.Desktop.exe" `
  --headless-scan `
  --game "E:\SteamLibrary\steamapps\common\鬼谷八荒" `
  --json "D:\Projects\DesktopProjects\guigubahuangModDesktop\release\verification-scan.json"
```

结果：

- MOD 包：14（当前创意工坊目录为空，未生成空包）
- 文件：14
- 已扫描：14
- 跳过：0
- 自动发现创意工坊根目录：`E:\SteamLibrary\steamapps\workshop\content\1468810`
- 严重/高危：0
- 中危：3（现有 `GGBH_MOD.dll` 的动态加载/反射线索）
- 信息：13（ModGuard 自身构建产物白名单记录）
- 已知威胁：未发现
- 联网能力：未发现
- 扫描不完整：否
- 风险等级：需要复核
- 安全启动策略：允许继续

报告：`release\verification-scan-workshop.json`

## Windows Defender 复核

使用同一命令增加 `--defender`，并输出 `release\verification-defender-workshop.json`。

结果：

- `Mods`：未报告威胁
- `Plugins`：未报告威胁
- `UserLibs`：未报告威胁
- `steamapps\workshop\content\1468810`：未报告威胁
- Defender 集成未标记扫描不完整

Defender 使用 `-DisableRemediation`，未自动修复或隔离文件。

## 桌面 UI 冒烟测试

启动 `ModGuardDesktop\GuiguModGuard.Desktop.exe` 后：

- 主窗口成功创建；
- 标题为“鬼谷八荒 MOD 安全检测器”；
- 正常关闭。

## 运行时 MOD 元数据验证

使用只读元数据工具检查实际安装文件，不加载或执行游戏程序集：

```powershell
dotnet run --project .\tools\VerifyRuntimeMetadata\VerifyRuntimeMetadata.csproj -- `
  "E:\SteamLibrary\steamapps\common\鬼谷八荒" `
  "E:\SteamLibrary\steamapps\common\鬼谷八荒\Mods\GuiguModGuard.Runtime.dll"
```

结果：**23 项全部通过**。确认了 MelonLoader 生命周期、HarmonyInstance、UnityWebRequest、HttpClient、Socket 目标方法，以及运行时插件的 `MelonMod` 继承和三个程序集属性。完整输出见 `docs\runtime-metadata-verification.json`。

## 隔离游戏内运行时验证

使用 `scripts\test-runtime-isolated.ps1` 在临时目录创建隔离游戏副本，加载：

- ModGuard 运行时；
- 官方基础 MOD `GGBH_MOD.dll`，因为其他 MOD 可能依赖它；
- 一个无害的 `RuntimeProbe`，发送 `https://example.invalid/modguard-runtime-probe`；
- 不复制其他第三方 MOD。

结果：**9 项检查全部通过**。

- MelonLoader 实际加载 3 个 MOD；
- Startup 扫描：16 个包/文件，0 高危，5 中危，2 低危，13 条自身信任记录；
- 游戏根目录之外的创意工坊 `Workshop 123456789` 被纳入 Startup 扫描；
- 新增 `Mods\ReloadProbe\reload-probe.txt` 后自动触发 Reload 扫描；
- 新增创意工坊作品 `Workshop 987654321` 后自动触发 Reload 扫描；
- Reload 扫描：18 个包/文件，检测到 `reload.invalid` 和 `workshop.invalid`；
- 安装网络/进程钩子；
- `UnityWebRequest.Get` 调用产生 `network_api` 事件；
- JSONL 每行一个完整对象，桌面端可直接解析；
- 日志确认按预期加载 `GGBH_MOD`。

证据目录：`docs\runtime-isolated`

- `summary.json`：9 项检查结果；
- `*-Startup-*.json`：启动扫描报告；
- `*-Reload-*.json`：重载扫描报告；
- `runtime-events-*.jsonl`：运行时事件；
- `Latest.log`：MelonLoader 实际加载日志。

测试结束后已关闭隔离游戏并删除临时副本。

## 启动闪退回归验证

复现结果：

- 仅加载官方基础 MOD `GGBH_MOD.dll` 与 ModGuard 依赖时，游戏可正常运行；
- 同时加载官方基础 MOD `GGBH_MOD.dll` 和 ModGuard 时，游戏在钩子安装阶段以 `0xC0000005` 崩溃；
- 即使关闭全部网络/进程钩子仍会崩溃，说明问题来自钩子安装前的全程序集反射枚举，而不是钩子本身。

根因：`NetworkInstrumentation.Install` 使用 `Assembly.GetTypes()` 和全量 `GetMethods()` 遍历已加载程序集。在 IL2CPP/MelonLoader 与官方基础 MOD 同时加载时，该反射操作会触发 Mono 原生访问冲突。

修复：

- 全部钩子关闭时立即返回，不做任何反射枚举；
- 改为按已知类型名只查找 UnityWebRequest、HttpClient、WebClient、HttpWebRequest、WebRequest、Socket、TcpClient、UdpClient、Dns 和 Process；
- 只反射这些目标类型的方法，不再遍历其他程序集中的全部类型。

修复后，在隔离副本中同时加载 `GGBH_MOD.dll`、ModGuard、默认网络/进程钩子和创意工坊测试内容，游戏持续运行超过 35 秒，未再出现 `0xC0000005` 崩溃；启动扫描、Reload 扫描和网络事件均正常。

正式目录验证：安装修复版后实际启动游戏，持续运行 40 秒，`GGBH_MOD.dll` 与 ModGuard 同时正常加载，未再闪退。

`System.Net.HttpWebRequest.GetRequestStream`、`System.Net.WebRequest.GetRequestStream` 和 `System.Net.WebRequest.GetResponse` 仍可能输出 Harmony IL Compile Error 警告。这些方法无法安装钩子，会被跳过，不影响游戏启动和其余检测功能。

## 运行时 MOD 验证边界

- 游戏内插件已针对安装的 MelonLoader 0.5.4 程序集编译成功；
- 目标框架为 `.NET Framework 4.7.2`，与现有已加载 MOD 一致；
- 已在隔离副本中实际验证 Unity/IL2CPP 加载、启动扫描、文件监视重扫和网络钩子；
- 修复后已在正式目录实际启动游戏并稳定运行 40 秒；
- 正式目录启动后仍应检查 `MelonLoader\Logs\Latest.log` 和 `ModGuardReports\runtime-events-*.jsonl`。
