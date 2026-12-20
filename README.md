# 鬼谷八荒 MOD 安全检测器（GuiguModGuard）

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

面向《鬼谷八荒》的本地 MOD 安全检测工具，包含 **WPF 桌面端** 和 **MelonLoader 游戏内 MOD**。用于对下载的 MOD 进行静态病毒/风险线索检测、联网行为检测、Windows Defender 复核，以及游戏启动和 MOD 重载时的自动扫描。

> 本项目只读取和分析 MOD 文件，不会通过 `Assembly.Load` 执行可疑程序集，也不会自动删除、隔离或上传 MOD。静态检测和运行时钩子都不能证明一个 MOD 绝对安全，请结合来源可信度、Defender 和人工复核。

## 目录

- [功能概览](#功能概览)
- [项目横幅](#项目横幅)
- [支持环境](#支持环境)
- [快速开始](#快速开始)
- [安装目录](#安装目录)
- [桌面端使用](#桌面端使用)
- [游戏内运行时检测](#游戏内运行时检测)
- [检测与风险等级](#检测与风险等级)
- [报告](#报告)
- [命令行扫描](#命令行扫描)
- [哈希名单](#哈希名单)
- [项目结构](#项目结构)
- [构建与测试](#构建与测试)
- [安全说明与限制](#安全说明与限制)
- [常见问题](#常见问题)
- [卸载](#卸载)
- [贡献](#贡献)
- [许可证](#许可证)

## 功能概览

| 能力 | 桌面端 | 游戏内 MOD |
|---|---|---|
| 离线静态扫描 | ✅ | — |
| 游戏启动时扫描 | — | ✅ |
| MOD 新增/修改/删除/重载后重扫 | — | ✅ |
| `F8` 手动重扫 | — | ✅ |
| Steam 创意工坊 MOD 发现与扫描 | ✅ | ✅ |
| 托管 DLL / ZIP / 文本内容检测 | ✅ | ✅ |
| SHA256 黑名单/白名单 | ✅ | ✅ |
| Windows Defender 自定义复核 | ✅ | 默认关闭 |
| 游戏进程 TCP/UDP 连接监测 | ✅ | — |
| UnityWebRequest/HttpClient/Socket/DNS/Process.Start 行为钩子 | — | ✅ |
| JSON / HTML / JSONL 报告 | ✅ | ✅ |

## 项目横幅

![GuiguModGuard 项目横幅](docs/banner.svg)

## 支持环境

已验证环境：

- Windows 10/11 x64
- 《鬼谷八荒》Unity 2020.3.9 IL2CPP
- MelonLoader 0.5.4 Open-Beta
- 桌面端：`.NET 8`，自包含 `win-x64`，无需单独安装 .NET Runtime
- 游戏内 MOD：`.NET Framework 4.7.2`
- 构建：.NET SDK 11、PowerShell 5.1+

仓库只包含工具源码和测试样本，不包含游戏程序、第三方 MOD 或 MelonLoader 二进制。

## 快速开始

### 克隆仓库

```powershell
git clone https://github.com/sgs844575/GuiguModGuard.git
cd GuiguModGuard
```

### 方式一：使用本地发布包

构建后会生成：

```text
release/
├─ GuiguModGuard-1.0.0-win-x64/
└─ GuiguModGuard-1.0.0-win-x64.zip
```

将 `GuiguModGuard-1.0.0-win-x64` 文件夹放到任意位置，然后运行：

```text
GuiguModGuard.Desktop.exe
```

必须保留程序旁的 `RuntimeMod` 文件夹，桌面端的“安装/修复运行时 MOD”功能会使用它。

### 方式二：从源码构建并安装

在项目目录运行 PowerShell：

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 `
  -GameRoot "E:\SteamLibrary\steamapps\common\鬼谷八荒"

powershell.exe -ExecutionPolicy Bypass -File .\scripts\install-to-game.ps1 `
  -GameRoot "E:\SteamLibrary\steamapps\common\鬼谷八荒"
```

`GameRoot` 应指向包含 `guigubahuang.exe` 和 `MelonLoader` 的游戏根目录。

构建脚本会完成：

1. 还原并编译桌面端、共享扫描核心和 net472 游戏内 MOD；
2. 运行自动化测试；
3. 发布自包含桌面端；
4. 打包游戏内 MOD 及其依赖；
5. 生成 ZIP 和 `SHA256SUMS.txt`。

## 安装目录

安装后的布局：

```text
<游戏根目录>/
├─ ModGuardDesktop/
│  ├─ GuiguModGuard.Desktop.exe
│  ├─ RuntimeMod/
│  ├─ docs/
│  └─ SHA256SUMS.txt
├─ Mods/
│  └─ GuiguModGuard.Runtime.dll
├─ UserLibs/
│  ├─ GuiguModGuard.Core.dll
│  └─ ...运行时依赖
└─ ModGuardReports/
   ├─ runtime-config.json
   ├─ runtime-events-*.jsonl
   └─ ...扫描报告
```

> MelonLoader 0.5.4 不会递归加载 `Mods` 子目录，因此 `GuiguModGuard.Runtime.dll` 必须直接放在 `Mods` 根目录。安装脚本只管理本工具的文件，不会覆盖其他 MOD。

## 桌面端使用

### 离线检测

离线扫描不要求游戏运行，默认扫描：

- `Mods`
- `Plugins`
- `UserLibs`
- Steam 创意工坊目录（默认开启）

默认不扫描游戏自带的 `Mod\modFQA` 教程/表格目录，避免把非加载内容误认为 MOD。需要检测其他文件时，可使用“压缩包检测”或专业杀毒软件。

每个顶层文件夹作为一个 MOD 包；根目录下的独立 DLL 作为单独包。扫描内容包括：

- SHA256、文件大小、程序集名称；
- 托管程序集 IL 调用：进程启动、HTTP/Socket/DNS/UnityWebRequest、注册表、动态加载、P/Invoke；
- 字符串：URL、域名、IP、shell/编码命令、敏感路径、持久化特征；
- ZIP：路径穿越、压缩炸弹、可执行条目、嵌套 DLL；
- 本机 DLL：敏感 API 名称、签名状态；
- 本地 SHA256 黑/白名单；
- 可选 Windows Defender 自定义扫描。

勾选“调用 Windows Defender 复核”后才会调用本机 `MpCmdRun.exe`。Defender 使用 `-DisableRemediation`，不会自动修复或隔离文件。Defender 的云保护行为由 Windows 安全中心设置决定。

### Steam 创意工坊兼容

《鬼谷八荒》Steam App ID 为 **1468810**。创意工坊 MOD 通常不在游戏根目录，而在：

```text
<Steam库>/steamapps/workshop/content/1468810/<作品ID>/
```

工具会：

- 从游戏路径推导 Steam 库；
- 解析 Steam `libraryfolders.vdf`，发现多个 Steam 库；
- 自动扫描所有找到的 `1468810` 创意工坊目录；
- 将每个作品目录作为一个 `Workshop <作品ID>` 包；
- 对创意工坊目录执行启动扫描和文件监视；
- 在桌面端提供开关和自定义目录输入。

自定义目录可以填写 `...\workshop\content` 或 `...\workshop\content\1468810`，工具会规范化路径。创意工坊目录为空时不会生成空 MOD 包。

### 压缩包检测

选择 `.zip` 后会直接读取压缩包内条目并检测，**不会自动解压或安装**。RAR/7Z、加密或损坏 ZIP 会标记为扫描不完整。

### 安全启动

“安全启动游戏”会先执行一次离线扫描：

- 默认发现高危或扫描不完整时阻止启动；
- 通过后启动 `guigubahuang.exe`；
- 桌面端自动监测游戏进程连接；
- 游戏内 MOD 会再次扫描并安装行为钩子。

这是降低风险的措施，不是沙箱。若 MOD 在加载阶段已经执行恶意代码，游戏内检测无法撤销该行为。

### 运行时网络/进程页签

页面显示两类证据：

1. **桌面进程表**：通过 Windows IP Helper 读取游戏 PID 的 TCP/UDP 连接；
2. **游戏内钩子**：记录 UnityWebRequest、HttpClient、WebClient、Socket、DNS 和 Process.Start 调用。

桌面监测不需要管理员权限。UDP 表只能看到本机绑定端点，看不到真实远程目的地址；极短 TCP 连接也可能在 500ms 轮询之间建立和关闭。需要完整报文级审计时，请使用 ETW、Wireshark 或防火墙日志。

## 游戏内运行时检测

插件加载后：

- `OnPreSupportModule`：建立文件监视并执行启动扫描；
- `OnApplicationStart`：安装 Harmony 网络/进程钩子；
- MOD 文件新增、修改、删除、重命名：防抖后自动重扫；
- 游戏中按 `F8`：手动重扫；
- `OnApplicationQuit`：停止监视并写事件日志。

游戏内日志位于：

```text
<游戏根目录>/MelonLoader/Logs/Latest.log
<游戏根目录>/ModGuardReports/runtime-events-*.jsonl
<游戏根目录>/ModGuardReports/<时间>-Startup-<ID>.json
```

### 运行时配置

编辑 `ModGuardReports\runtime-config.json`，下次启动生效：

```json
{
  "enableNetworkHooks": true,
  "enableProcessHooks": true,
  "scanSteamWorkshop": true,
  "workshopPath": "",
  "blockHighRiskOnStartup": false,
  "blockProcessStart": false,
  "rescanDebounceMilliseconds": 1800
}
```

- `blockHighRiskOnStartup: true`：启动扫描发现高危/不完整时退出游戏。由于其他 MOD 可能已加载，不能替代桌面端“安全启动”。
- `blockProcessStart: true`：拦截被钩子覆盖的 `Process.Start`。可能误拦截正常 MOD，默认关闭。
- `scanSteamWorkshop: true`：扫描并监视 Steam 创意工坊 MOD。
- `workshopPath`：留空时自动发现；也可填写自定义创意工坊目录。
- 游戏内默认不调用 Defender，避免阻塞游戏启动。

## 检测与风险等级

| 等级 | 含义 |
|---|---|
| 未发现明确风险 | 未触发规则，不代表绝对安全 |
| 信息/低风险 | URL、域名、一般 P/Invoke 等需要了解 |
| 需要复核 | 联网 API、敏感路径、动态加载等中危线索 |
| 高风险 | 进程执行、持久化、敏感本机 API、已知威胁等 |
| 扫描不完整 | 文件过大、无法读取、Defender 不可用/超时、压缩包不支持等 |

静态联网线索不等于实际联网，实际连接也不等于恶意。检测结果应作为人工复核的起点，而不是最终结论。

## 报告

- JSON：完整结构化结果，适合归档或脚本处理；
- HTML：可直接用浏览器打开；
- 桌面网络日志：`desktop-network-*.jsonl`；
- 游戏内事件：`runtime-events-*.jsonl`。

## 命令行扫描

桌面端支持无界面扫描：

```powershell
& ".\GuiguModGuard.Desktop.exe" `
  --headless-scan `
  --game "E:\SteamLibrary\steamapps\common\鬼谷八荒" `
  --json ".\ModGuardReport.json"
```

可选参数：

| 参数 | 说明 |
|---|---|
| `--defender` | 启用本机 Defender 复核 |
| `--allow-high-risk` | 只扫描，不因高危/不完整返回阻止码 |
| `--no-workshop` | 跳过 Steam 创意工坊 |
| `--workshop <目录>` | 使用自定义创意工坊目录 |
| `--install-runtime` | 从桌面端旁的 `RuntimeMod` 安装游戏内插件 |

退出码：

- `0`：通过启动策略；
- `3`：被高危/不完整结果阻止；
- `2`：参数或环境错误。

## 哈希名单

目录：

```text
%LOCALAPPDATA%\GuiguModGuard\hash-lists\
├─ allow.txt
├─ deny.txt
├─ modguard-build.txt
└─ runtime-self.txt
```

格式：每行一个 64 位 SHA256，支持 `#` 注释。桌面端可“导入威胁黑名单”。

- `deny.txt`：命中即标记已知威胁；
- `allow.txt`：命中后抑制常规行为提示，但保留黑名单、压缩包路径和扫描错误；
- `runtime-self.txt`：游戏内插件自动生成，仅信任本次已加载的 ModGuard 运行时程序集；
- `modguard-build.txt`：桌面端自动生成，仅信任发布包 `RuntimeMod` 中的构建产物；安装文件哈希不一致时不会获得信任。

白名单表示明确信任，请勿随意添加来源不明的哈希。

## 项目结构

```text
GuiguModGuard/
├─ src/
│  ├─ GuiguModGuard.Core/          # 共享扫描核心（net472 / net8.0）
│  ├─ GuiguModGuard.Desktop/       # WPF 桌面端
│  └─ GuiguModGuard.Runtime/       # MelonLoader 游戏内 MOD
├─ tests/
│  └─ GuiguModGuard.Tests/         # 自动化测试与测试样本
├─ tools/
│  ├─ VerifyRuntimeMetadata/       # 只读元数据验证工具
│  └─ RuntimeProbeMod/            # 隔离运行时测试探针
├─ scripts/                        # 构建、安装、隔离验证脚本
├─ docs/                           # 测试记录、截图、运行时证据
└─ GuiguModGuard.slnx
```

核心模块：

- `ModScanner`：扫描流程与报告汇总；
- `ModPackageDiscoverer`：游戏目录和创意工坊包发现；
- `WorkshopLocator`：Steam 库与创意工坊路径解析；
- `ManagedAssemblyAnalyzer`：静态 IL 调用分析；
- `FileContentAnalyzer`：字符串、URL、命令和敏感路径分析；
- `ArchiveScanner`：ZIP 安全检测；
- `WindowsDefenderScanner`：Defender 集成；
- `HashListStore`：SHA256 黑/白名单；
- `ReportStore`：JSON/HTML/JSONL 报告。

## 构建与测试

需要 .NET SDK 11（或支持 `.slnx` 的更新版本）：

```powershell
dotnet build .\GuiguModGuard.slnx -c Release `
  "-p:GameRoot=E:\SteamLibrary\steamapps\common\鬼谷八荒"

dotnet test .\tests\GuiguModGuard.Tests\GuiguModGuard.Tests.csproj -c Release

powershell.exe -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 `
  -GameRoot "E:\SteamLibrary\steamapps\common\鬼谷八荒"
```

测试覆盖静态 IL/字符串检测、压缩包路径穿越、哈希名单、报告序列化、JSONL 事件完整性、Steam 创意工坊发现与扫描、Startup/Reload 触发和真实本机 IPv4 TCP 连接监测。

当前验证结果：

- 自动化测试：**21/21 通过**；
- 隔离游戏运行时检查：**9/9 通过**；
- 官方基础 `GGBH_MOD.dll` 同时加载回归：**通过，未再出现启动闪退**；
- 正式目录启动验证：**持续运行 40 秒正常**；
- 运行时元数据检查：**23/23 通过**。

详细记录见 [docs/TESTING.md](docs/TESTING.md)。

### 隔离运行时验证

如果不希望直接加载其他第三方 MOD，可运行：

```powershell
dotnet build .\tools\RuntimeProbeMod\RuntimeProbeMod.csproj -c Release `
  "-p:GameRoot=E:\SteamLibrary\steamapps\common\鬼谷八荒"

powershell.exe -ExecutionPolicy Bypass -File .\scripts\test-runtime-isolated.ps1 -KeepStage
```

脚本会在临时目录创建隔离游戏副本，加载：

- ModGuard 运行时；
- 官方基础 MOD `GGBH_MOD.dll`，因为其他 MOD 可能依赖它；
- 一个无害的 `RuntimeProbe`，发送 `https://example.invalid/modguard-runtime-probe`；
- 不复制其他第三方 MOD。

验证：

- 启动扫描；
- 游戏目录和 Steam 创意工坊作品新增时的重扫；
- 网络/进程钩子安装；
- JSONL 事件完整性；
- 官方基础 MOD 与 ModGuard 同时加载时的启动兼容性。

证据写入 `release\runtime-isolated`。该测试不会在正式目录中启动游戏，也不会加载其他第三方 MOD。

## 安全说明与限制

- 不是完整杀毒引擎，无法检测所有免杀、加壳、逻辑后门或零日威胁；
- 静态联网线索不等于实际联网，实际连接也不等于恶意；
- 游戏内 Harmony 钩子无法覆盖所有原生 DLL、直接系统调用或尚未加载的程序集；
- 文件监视依赖 MelonLoader/文件系统事件，极短变化可能漏报，可随时按 `F8` 重扫；
- Defender 可能受系统排除项、定义更新和权限影响；
- 不要用本工具替代专业杀毒软件、防火墙和最小权限原则；
- 构建/安装过程不会执行任何已下载 MOD；
- 隔离运行时验证会加载 ModGuard、官方基础 MOD `GGBH_MOD.dll` 和无害探针，但不会加载其他第三方 MOD。

## 常见问题

### 为什么默认不扫描 `Mod\modFQA`？

该目录主要包含游戏教程、表格和资源，不是实际加载的 MOD 目录。默认扫描 `Mods`、`Plugins`、`UserLibs` 和 Steam 创意工坊，可以减少误报和无关文件扫描。

### 创意工坊 MOD 没有出现在结果中？

依次检查：

1. 是否勾选“扫描 Steam 创意工坊 MOD”；
2. Steam 是否已把作品订阅到当前账号；
3. `steamapps\workshop\content\1468810` 下是否存在作品目录；
4. 若使用多个 Steam 库，是否在桌面端填写了自定义创意工坊路径；
5. 运行时是否设置 `scanSteamWorkshop: true`。

### 游戏内 MOD 没有加载？

检查：

- `GuiguModGuard.Runtime.dll` 是否直接位于 `Mods` 根目录；
- `GuiguModGuard.Core.dll` 及依赖是否位于 `UserLibs`；
- `MelonLoader\Logs\Latest.log` 中是否存在加载错误；
- 游戏和 MelonLoader 版本是否与支持环境一致。

### 扫描提示“不完整”怎么办？

查看报告中的 `limitations` 和文件级错误。常见原因包括文件过大、无法读取、压缩包不支持/加密/损坏，或 Defender 超时。不要忽略“不完整”结果后直接启动游戏。

## 卸载

关闭游戏后删除：

```text
Mods\GuiguModGuard.Runtime.dll
UserLibs\GuiguModGuard.Core.dll
UserLibs\Microsoft.Bcl.AsyncInterfaces.dll
UserLibs\System.Buffers.dll
UserLibs\System.Collections.Immutable.dll
UserLibs\System.Memory.dll
UserLibs\System.Numerics.Vectors.dll
UserLibs\System.Reflection.Metadata.dll
UserLibs\System.Runtime.CompilerServices.Unsafe.dll
UserLibs\System.Text.Encodings.Web.dll
UserLibs\System.Text.Json.dll
UserLibs\System.Threading.Tasks.Extensions.dll
UserLibs\System.ValueTuple.dll
ModGuardDesktop
```

`ModGuardReports` 可保留作审计，也可自行删除。不要删除 `Mods` 下的其他 MOD。

## 贡献

欢迎提交 Issue 或 Pull Request。贡献时请：

- 不要提交游戏程序、第三方 MOD、构建产物或个人配置；
- 新增检测规则时同时添加测试样本；
- 修改扫描逻辑后运行完整测试；
- 在 PR 中说明变更目的、验证方式和安全影响。

## 许可证

本项目采用 [GNU General Public License v3.0](LICENSE)。

- 作者：逆流无邪
- 版权：`Copyright (C) 2026 逆流无邪`

你可以在遵守 GPLv3 条款的前提下自由使用、修改和分发本项目。发布基于本项目的衍生版本时，需要保留版权与许可声明，并以相同或兼容的 GPL 条款公开对应源码。
