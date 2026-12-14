---
title: "CTF Misc - Defender 提交样本同意项探测"
categories: ["misc"]
topics: ["SubmitSamplesConsent 取值", "Spynet 与云查前置", "BAFS 依赖链", "MpCmdRun 验证", "注册表读取遥测", "离线 hive 取证"]
signals: ["HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Spynet\\SubmitSamplesConsent 值为 2", "策略键 HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet 下有同名值", "Get-MpPreference 输出 SubmitSamplesConsent 为 NeverSend", "Microsoft-Windows-Windows Defender/Operational 出现 5007 配置变更", "MpCmdRun.exe -ValidateMapsConnection 返回连接失败", "CloudExtendedTimeout 被设为 50 且首见样本被长时间挂起", "DisableBlockAtFirstSeen 为 1", "WinDefend 服务停止或 Get-MpComputerStatus 显示第三方 AV 接管"]
load_when: "需要判断某台 Windows 主机是否会把样本上传微软云查、首见样本会被挂起多久，或要写低噪声的 Defender 配置探测脚本时加载。"
---

# CTF Misc - Defender 提交样本同意项探测

> **适用版本**：Windows 10 20H1–11 25H2（Defender 平台 4.18 与各月度平台更新），含 Windows Server 2019/2022 的 Defender 角色。
> **最后更新**：2026-12-14
> **覆盖**：`SubmitSamplesConsent` 的取值与生效链、云查与 BAFS 的依赖关系、`MpCmdRun` 的连通性验证、读键动作的可见性差异、离线 hive 取证路径。
> **参考**：Microsoft Learn 的 Defender 云端保护与命令行文档、Sysmon 与注册表审计文档、ATT&CK T1562 的对抗条目。
> **边界**：`knowledge/misc-windows-edr-telemetry.md` 讲 EDR 遥测通道与事件归集；本文只讲 Defender 样本提交同意项这一个开关，及其探测方式与残留。

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

这个开关决定"样本会不会被送到微软"，也间接决定"首见样本会不会被云查挂起"。先把事实读出来，再谈绕过。

| 观测点 | 典型值 | 判读 |
|---|---|---|
| `Spynet\SubmitSamplesConsent` | `0x0` Always prompt / `0x1` Send safe samples / `0x2` Never send / `0x3` Send all samples | 本机策略，可能被上层策略覆盖 |
| `Policies\...\Spynet\SubmitSamplesConsent` | 同上取值 | 存在即优先，MDM/组策略下发 |
| `Get-MpPreference` 的 `SubmitSamplesConsent` | 枚举名而非数字 | 反映"最终生效值"，不是原始键 |
| `SpynetReporting` / `MAPSReporting` | `0` 关闭 / `1` 基本 / `2` 高级 | 云查是否开启，与提交是两件事 |
| `CloudExtendedTimeout` | `0`–`50` 秒 | 首见样本被云端挂起的最长时间 |
| `DisableBlockAtFirstSeen` | `0` / `1` | 关闭 BAFS 后，未收录样本不会被拦 |
| 事件 5007 | 配置变更 | 谁在什么时候改了 Defender 配置 |
| `MpCmdRun -ValidateMapsConnection` | 成功/失败 | 主机到微软云查的实际连通性 |
| `Get-MpComputerStatus.AMRunningMode` | `Normal` / `Passive` | Passive 时 Defender 不主动拦 |
| `WinDefend` 服务 | `Running` / `Stopped` | 停止意味着云查链路整条断掉 |

- 三个值必须分开看：`SpynetReporting` 管"要不要问云"，`SubmitSamplesConsent` 管"要不要传样本"，`CloudExtendedTimeout` 管"愿意等多久"。只关其中一个，结论会错。
- 策略键存在时，本地键的值没有意义；`Get-MpPreference` 之所以更可信，是因为它读的是生效配置。
- 事件 5007 是"配置被改"的硬证据；如果题目问"谁动过"，先查它再查 Sysmon。

## 核心知识点

### 键位、取值与生效链

- 本机键：`HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet\SubmitSamplesConsent`，`REG_DWORD`，取值 0/1/2/3，语义分别是"每次询问""自动发送安全样本""从不发送""自动发送全部样本"。
- 策略键：`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\SubmitSamplesConsent`，同一套取值；组策略与 MDM 都落在这里，优先级高于本机键。
- 生效顺序：策略键 > 本机键 > 平台默认（客户端默认 1）。`Get-MpPreference` 显示的是合成后的结果，所以它和 `reg query` 的结果不一致是正常的，不是读错。
- 写入这个键会触发 Defender 自身的事件 5007（配置变更），并可能被篡改防护回滚；回滚后键值恢复原样，事件里能看到"改动被拒"的痕迹。
- 32 位进程访问 `HKLM\SOFTWARE` 会被重定向到 `Wow6432Node`，用 `reg query ... /reg:64` 才能读对位置，这是脚本判错的第一大原因。

- 值类型必须是 `REG_DWORD`；写成 `REG_SZ` 的 `"2"` 不会生效，`Get-MpPreference` 会回退到默认值，而 `reg query` 照样读得出来——这是"读得到但行为不符"的典型。
- 键可能根本不存在：出厂镜像上常见"未设置"而不是 0/1/2/3，此时生效值来自组策略或平台默认，必须把"缺失"当成独立状态处理。
- 读键不需要管理员，写键需要；这就是"读键探测几乎零门槛、改键关闭提交必然留痕"的根因。
- 同一台机器上可能有多方写这个键（GPO、Intune、第三方管理软件），最后写者生效；读到的值与"谁在控制"必须分开判断。
- `Spynet` 键下还有 `SpynetReporting` 等值，它决定"是否把元数据发给微软"，与 `SubmitSamplesConsent` 是两层开关，改一个不会动另一个。
- 被篡改防护回滚后，`reg query` 能立刻看出值恢复，但 5007 事件有写入延迟，取证时不能只看一侧。
- 若 `Policies` 路径下已存在同名值，删本机键不会有任何效果——排查"改了没用"先看策略侧。

### 样本提交与云查、BAFS 的依赖关系

- 云查（MAPS）分基本与高级两档，决定"是否把元数据发给微软"；样本提交是另一层，决定"是否把文件本身发出去"。
- BAFS（首次见即拦）要求云保护开启**且**自动样本提交可用；把 `SubmitSamplesConsent` 设为 2 等于关掉 BAFS 的云端判定能力，未收录样本只能靠本地引擎与启发式。
- `CloudExtendedTimeout` 控制首见样本被挂起等待云端 verdict 的秒数，上限 50；把它调大是"提高检出"的防守动作，对攻击方的意义是"首见运行会被拖住更久"。
- `DisableBlockAtFirstSeen=1` 是显式关闭 BAFS，常见于性能优先的服务器；这类主机对全新样本几乎不设防。
- 因此"能不能过"要看三个值的组合，而不是单看提交开关：云查关 + 提交关 + BAFS 关 = 完全本地判定；三者全开 = 首见样本极可能被挂起并上报。

- MAPS 基本成员只上报"是否见过、来源、信誉"，高级成员才带更多上下文与文件片段；判断"会不会被传"之前，先确认是哪一档。
- BAFS 的判定发生在文件首次落盘或首次执行时，同一哈希第二次遇到就走本地缓存，所以"首见"实验只能用从未出现过的样本做。
- `CloudExtendedTimeout` 以秒为单位，调大会明显拉长首见程序的启动时间，这本身就是可观测信号，不只是"提高检出"。
- 提交开关关闭后，Defender 仍可能通过其他上报通道（手动提交、企业上报策略）外发文件，不能一概而论。
- 云查与提交都关时，检测完全依赖本地特征与启发式，免杀重点应转向静态特征与行为链，而不是"防上传"。
- 这三项都是"读配置即可判断"的量，不需要触发任何检测动作，属于最安全的情报收集。
- 反过来，若题目要求"样本不被上报"，正确思路是让文件在提交前就被判为无害或已收录，而不是单纯关开关——开关本身会被监控。
- 自动化分析环境里，提交状态会改变"样本是否进入样本库"，进而影响后续同哈希判定，做实验要隔离，避免污染结论。

### MpCmdRun 与可观测验证

- `MpCmdRun.exe -ValidateMapsConnection` 是官方提供的连通性自检，直接告诉您这台机器能不能连到微软云查；它比 ping 域名可靠，因为它走的是 Defender 自己的通道。
- `MpCmdRun.exe -GetFiles` 收集支持日志（含配置与近期检测），是取证时最省事的证据包；`-SignatureUpdate` 只更新特征，不产生样本提交。
- 这些调用都会留下进程创建记录（4688/Sysmon 1）与命令行；在"低噪声"要求下，它是最响的一步。
- 关键点：`-ValidateMapsConnection` 成功只证明"能连"，不证明"会传"；传不传仍由 `SubmitSamplesConsent` 决定。

- `-ValidateMapsConnection` 需要管理员权限，非提升 shell 下报的是权限错误，而不是"连不上"，别把两者混为一谈。
- 它的成功只说明通道可用，签名库是否最新要用 `Get-MpComputerStatus` 的 `AntivirusSignatureVersion` 单独确认。
- `-GetFiles` 把日志打包到 `%ProgramData%\Microsoft\Windows Defender\Support`，其中的 `MPLog` 记录了扫描与配置变更历史，取证价值高。
- `MpCmdRun.exe` 是微软签名二进制，篡改防护不会拦它；但命令行照样进 4688，所以"用官方工具就无痕"不成立。
- `-Scan -ScanType 3 -File <path>` 可按需扫描单个文件，是"验证某样本是否被本地引擎检出"最快的手段。
- 这些子命令的参数随平台更新有增删，脚本应做版本与存在性判断，不要写死输出文本。
- 在 Server Core 或精简镜像上，`MpCmdRun.exe` 可能根本不存在，先测存在性再谈行为。
- 取证顺序建议：先 `Get-MpComputerStatus` 拿配置快照，再 `-GetFiles` 拿日志，最后才做需要联网的 `-ValidateMapsConnection`。

### 读键动作的可见性

- Sysmon 的 12/13/14 分别是"键创建/删除""值写入""键值重命名"，**都不记录读取**；所以"读注册表被 Sysmon 抓到"是不成立的。
- 要记录读取，只能靠注册表 SACL 审计（4656/4663 对象访问）或 EDR 的内核回调；前者需要在键上预先配置审计，后者取决于产品。
- PowerShell 路线会额外留下 4104 脚本块日志与 AMSI 记录；`reg query` 路线只留 4688 的命令行。这是两条路线最大的检测差异。
- 直接调 `NtQueryValueKey` 不产生进程创建，但会在 EDR 的内核回调里出现"非预期进程读取安全配置"的行为特征。
- 结论：探测的噪声排序是 离线 hive < `reg query` < 原生 API < `Get-MpPreference` < `MpCmdRun`。

- 读动作是否可见取决于审计策略，而不是 Sysmon；默认配置下"读了哪个键"基本不可见，这正是离线 hive 路线最安全的原因。
- 离线 hive 路线不碰目标机的运行时，只读磁盘上的 `SOFTWARE` 与 `SYSTEM`，除拷贝文件外不创建任何进程。
- 若目标机开了对象访问审计，4663 会带对象名与访问掩码，但需要预先在键上配置 SACL，真实环境里极少见。
- EDR 的内核回调能看到值查询，但多数产品只对 LSA、Defender 策略这类敏感键告警，普通读取不进告警队列。
- `Get-ItemProperty` 与 `reg query` 的日志差异巨大：前者进 4104 与 AMSI，后者只进 4688，这是选型第一原则。
- `Get-MpPreference` 走 WMI/CIM，除进程创建外还可能留下 WMI 活动日志，比 `reg query` 更响。
- 时间维度同样重要：短时间内批量读多个键，在 EDR 行为分析里比单次读取显眼得多。
- 这条结论对写入同样成立：写键可见性远高于读键，任何"改配置"的动作都应以"必然被发现"为前提设计。

### 时效性：当前版本窗口与失效分层

| 状态 | 机制 | 版本/年份锚点 |
|---|---|---|
| 仍然成立 | 键位与 0–3 取值语义 | Win10 22H2 到 Win11 25H2（2023–2026 的各次平台更新）的官方文档仍列同一映射 |
| 仍然成立 | BAFS 需要云保护与样本提交同时可用 | 2024–2026 的官方文档把两者列为前置条件 |
| 仍然成立 | 5007 记录 Defender 配置变更 | 事件目录跨版本稳定，2025 的日志通道仍含该 ID |
| 条件可用 | `Get-MpPreference` 读生效值 | 第三方 AV 接管时命令报 `Invalid class`，只能退回读键（Win11 23H2 起常见） |
| 条件可用 | 直接改本机键关提交 | 篡改防护 2023 后默认开启，改动会回滚并留 5007 |
| 窗口收窄 | 用 `DisableAntiSpyware=1` 关 Defender | 2020-08 起对消费级系统忽略该值，仅部分企业策略路径仍有效 |
| 窗口收窄 | 只靠 PowerShell 探测 | 4104 与 AMSI 留痕，低噪声场景改用 `reg query` 或离线 hive（2024 后的 EDR 默认策略） |
| 已失效 | MSE 时代的 `Microsoft Antimalware` 键 | Win7/8.1 的旧位置，Win10 起不适用 |
| 仅历史题 | 用 `WinDefend` 服务停止判断"Defender 已关" | 现代平台有自保护与被动模式，服务停止不等于不拦 |
| 条件可用 | 用 `Get-MpComputerStatus` 判断实时保护 | 被动模式或第三方 AV 接管时字段含义变化（以官方文档为准） |
| 窗口收窄 | 直接读 `Spynet` 本机键判断"是否上报" | 策略键与 MDM 覆盖时本机键不代表生效值，2023–2026 的托管设备普遍如此 |

## 攻击链与解题流程

### Step 1：确认 Defender 是否在管

**目的**：先排除"第三方 AV 接管"这种让后续所有读数失去意义的情况。

**命令**：

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, AMServiceEnabled, RealTimeProtectionEnabled, IsTamperProtected
Get-Service WinDefend | Select-Object Status, StartType
```

**失败分支**：报 `Get-MpComputerStatus : Invalid class` 或 `The term 'Get-MpComputerStatus' is not recognized`，说明 Defender 模块不可用或被第三方 AV 接管，改用 `reg query` 直读键；报 `Access is denied` 说明不是管理员，先提权；`AMRunningMode` 为 `Passive` 时检测仍在但不主动拦，结论要单独标注。

### Step 2：读生效配置

**目的**：拿到"最终生效"的三个值，而不是猜。

**命令**：

```powershell
Get-MpPreference | Select-Object SubmitSamplesConsent, MAPSReporting, CloudExtendedTimeout, DisableBlockAtFirstSeen, CloudBlockLevel
Get-MpComputerStatus | Select-Object AntivirusSignatureVersion, AntivirusSignatureLastUpdated
```

**失败分支**：`SubmitSamplesConsent` 显示为枚举名（如 `NeverSend`）而不是数字，属正常，别当成解析失败；命令超时或返回空对象，说明 WMI 仓库损坏，改用 `Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference`；仍失败则走 Step 3。

### Step 3：读原始键与策略覆盖

**目的**：分清"本机设置"与"上层策略"，这是判断会不会被覆盖的关键。

**命令**：

```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet" /v SubmitSamplesConsent /reg:64
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet" /v SubmitSamplesConsent /reg:64
reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet" /v CloudExtendedTimeout /reg:64
reg query "HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet" /v DisableBlockAtFirstSeen /reg:64
```

**失败分支**：`ERROR: The system was unable to find the specified registry key or value.`（退出码 1）说明该值没被显式设置，此时取平台默认值而不是判"关闭"；`Access is denied`（退出码 5）说明权限不足或被篡改防护拦截；读到的值与 `Get-MpPreference` 不一致，优先信 `Get-MpPreference`。

### Step 4：验证云查连通性

**目的**：区分"配置允许上传"与"网络真的能上传"。

**命令**：

```cmd
"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -ValidateMapsConnection
"%ProgramFiles%\Windows Defender\MpCmdRun.exe" -GetFiles
```

**失败分支**：输出 `ValidateMapsConnection failed` 并带连接类错误码（常见 `0x80072efd`，即无法建立连接），说明出口被代理/防火墙拦了，此时即使 `SubmitSamplesConsent=3` 也不会真上传；返回 `0x80070005` 是权限问题，用管理员重试；命令不存在说明平台版本过旧或路径被改，改查 `Get-Command MpCmdRun.exe`。

### Step 5：给出结论并标注不确定性

**目的**：把"会不会上传/会不会被挂起"落成一句话结论，附带证据链。

**命令**：

```powershell
$p = Get-MpPreference
[pscustomobject]@{
  Upload = $p.SubmitSamplesConsent
  Cloud  = $p.MAPSReporting
  Hold   = $p.CloudExtendedTimeout
  BAFS   = -not $p.DisableBlockAtFirstSeen
} | Format-List
wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /q:"*[System[(EventID=5007)]]" /c:5 /rd:true /f:text
```

**失败分支**：`wevtutil` 报 `The specified channel could not be found`，说明日志通道被清理或系统精简，改用 `Get-WinEvent -ListLog *Defender*` 找现存通道；事件 5007 为空但键值被改过，说明改动早于日志保留期，结论要降级为"疑似"；`CloudExtendedTimeout` 读不到时不要臆测，按 0 处理并注明。

## 常见变体与绕过

### 变体 1：`reg query` 直读

机制：只调用注册表 API，不加载 PowerShell。检测差异：留 4688 命令行，无 4104/AMSI；比 PowerShell 安静一个数量级。

### 变体 2：`Get-MpPreference`

机制：走 Defender 的 PowerShell 模块读生效值。检测差异：4104 脚本块与 AMSI 都会记录，且模块加载本身可被监测。

### 变体 3：原生 `NtQueryValueKey`

机制：自己实现注册表读取，不产生进程创建。检测差异：无 4688，但 EDR 内核回调能看到"非预期进程读安全配置"。

### 变体 4：只读策略键

机制：假定 MDM 已下发，直接读策略位置。检测差异：策略键不存在时会误判为"未配置"，需与 Step 3 的本机键对照。

### 变体 5：WMI 读 `MSFT_MpPreference`

机制：走 `root/Microsoft/Windows/Defender` 命名空间。检测差异：留 WMI-Activity 日志，且比 CIM 调用更容易被拦。

### 变体 6：`MpCmdRun -ValidateMapsConnection`

机制：用官方工具验证云查连通。检测差异：进程创建 + 真实出网，是最响的探测方式，但结论最硬。

### 变体 7：离线 hive 分析

机制：把 `C:\Windows\System32\config\SOFTWARE` 拷出来离线解析，目标主机零遥测。检测差异：主机侧无任何记录；证据来自镜像采集链，考的是取证规范而不是免杀。

### 变体 8：写入探测

机制：改一个无关的 Spynet 值，观察是否被回滚并产生 5007。检测差异：5007 + Sysmon 13（值写入），等于主动暴露；只在需要确认"是否被监控"时用。

### 变体 9：MDM 策略存储旁证

机制：读 `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Defender` 判断是否有 MDM 在管。检测差异：该路径随 MDM 产品差异大，以实测为准，不能当唯一判据。

### 变体 10：从扫描历史推断

机制：看 `C:\ProgramData\Microsoft\Windows Defender\Scans\History` 下是否有提交/上报痕迹。检测差异：路径与结构随平台版本变化，只能作旁证，且读取本身会留文件访问记录。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `reg.exe` | 直读本机键与策略键 | 务必加 `/reg:64` |
| `Get-MpPreference` | 读生效配置 | 会留 4104/AMSI |
| `Get-MpComputerStatus` | 运行模式与签名状态 | 判断是否被动模式 |
| `Get-CimInstance MSFT_MpPreference` | WMI 路径读配置 | 命名空间 `root/Microsoft/Windows/Defender` |
| `MpCmdRun.exe` | 连通性验证与日志收集 | `-ValidateMapsConnection`、`-GetFiles` |
| `wevtutil` | 查 5007 等事件 | `/q:` 用 XPath 过滤 |
| `Get-WinEvent` | 事件检索 | 比 wevtutil 好用但更重 |
| `regipy` | 离线解析注册表 hive | 纯 Python，只读 |
| `python-registry` | 另一套离线解析库 | 适合写小脚本 |
| Registry Explorer | 图形化看 hive | 取证时快速定位 |
| `hivex` | Linux 侧读 hive | 配合 `hivexsh` 查询 |
| Volatility 3 | 内存镜像里的注册表 | 需要对应符号 |
| Sysmon | 12/13/14 看写入 | 读操作不会出现 |

只读的离线 hive 检查脚本（不写盘、不联网，只输出证据）：

```python
#!/usr/bin/env python3
"""检查离线 SOFTWARE hive 中的 Defender 样本提交配置。"""
from regipy.registry import RegistryHive
import sys

PATH = r"\Microsoft\Windows Defender\Spynet"
POLICY = r"\Policies\Microsoft\Windows Defender\Spynet"
NAMES = ("SubmitSamplesConsent", "SpynetReporting", "MAPSReporting",
         "CloudExtendedTimeout", "DisableBlockAtFirstSeen")

def dump(hive, path):
    try:
        key = hive.get_key(path)
    except Exception as e:
        print(f"[miss] {path}: {e}")
        return {}
    out = {}
    for v in key.values:
        if v.name in NAMES:
            out[v.name] = v.value
    print(f"[key ] {path} -> {out}")
    return out

def main(hive_path):
    hive = RegistryHive(hive_path)
    local = dump(hive, PATH)
    policy = dump(hive, POLICY)
    eff = dict(local)
    eff.update(policy)          # 策略覆盖本机
    consent = eff.get("SubmitSamplesConsent")
    hold = eff.get("CloudExtendedTimeout", 0) or 0
    print(f"[eff ] consent={consent} hold={hold}s")
    if consent in (0, 2):
        print("[concl] 不会自动上传样本；BAFS 云端判定基本不可用")
    elif consent in (1, 3):
        print("[concl] 会自动上传；首见样本可能被挂起至多 %ss" % hold)
    else:
        print("[concl] 值缺失，按平台默认（1）处理，需标注不确定性")

if __name__ == "__main__":
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| `Get-MpPreference` 与 `reg query` 值不同 | 策略键覆盖了本机键 | 同时读 `Policies\...\Spynet` 对照 |
| 改了键但重启后又变回去 | 篡改防护回滚 | 查 5007 与 `IsTamperProtected` |
| `reg query` 报"找不到指定的注册表项或值" | 值未被显式设置 | 按平台默认值处理，不要判为关闭 |
| 读到的值是 `Wow6432Node` 下的 | 32 位进程重定向 | 加 `/reg:64` 重读 |
| Sysmon 里看不到读键动作 | 12/13/14 只记录写 | 需要 SACL 审计或 EDR 才能看读取 |
| `ValidateMapsConnection` 成功但样本没上传 | 连通 ≠ 允许提交 | 看 `SubmitSamplesConsent` 是否为 2 |
| 服务已停止却仍有告警 | 被动模式或第三方 AV 接管 | `AMRunningMode` 与 `AntivirusEnabled` |
| 事件 5007 查不到 | 日志被清理或保留期已过 | `Get-WinEvent -ListLog *Defender*` 看现存通道 |

## 进阶方向

- 把"云查开/关 × 提交开/关 × BAFS 开/关"八种组合在测试机上跑一遍，记录首见样本的挂起时长分布。
- 对比 `CloudExtendedTimeout` 取 0 与 50 时，同一未收录样本的首次运行行为差异。
- 用 SACL 在一个无害键上开审计，验证 4663 到底能不能看到"读"，再推广到真实目标。
- 研究 MDM 下发路径（`PolicyManager` 存储）与组策略路径的优先级，写出判定优先级的小工具。
- 在 Windows 11 25H2 上重跑 Step 2，记录 `Get-MpPreference` 新增字段，评估旧脚本的兼容性。
- 把离线 hive 分析与内存镜像分析（Volatility 3）结合，验证"目标主机零遥测"的取证结论是否成立。

## 参考来源

- [Microsoft Defender Antivirus in Windows](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows)（访问于 2026-12-14）
- [Cloud protection and Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-microsoft-defender-antivirus)（访问于 2026-12-14）
- [Get-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/get-mppreference)（访问于 2026-12-14）
- [MpCmdRun command-line arguments](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)（访问于 2026-12-14）
- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
- [Event 4663: An attempt was made to access an object](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663)（访问于 2026-12-14）
- [ATT&CK T1562.001: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)（访问于 2026-12-14）
- [regipy](https://github.com/airbus-cert/regipy)（访问于 2026-12-14）
