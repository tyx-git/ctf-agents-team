---
title: "CTF Forensics - PowerShell 4104/转录抑制"
categories: ["forensics"]
topics:
  - "4104、4103 与转录三条独立日志管道的配置面"
  - "ScriptBlockId 分片与 MessageTotal 配对：截断与丢失的区分"
  - "策略键、通道禁用、引擎降级、转发断链四层抑制"
  - "PSv2 降级的版本窗口与 24H2 之后的失效"
  - "抑制后的补位证据：4688、Sysmon、网络与文件侧"
signals:
  - "PowerShell/Operational 只有 400/403 而 4104 为零"
  - "4104 的 MessageNumber/MessageTotal 配对不完整，缺中间片"
  - "4103 有模块事件但同期 4104 无对应 ScriptBlockId"
  - "`EnableScriptBlockLogging` 为 0，且策略键 LastWrite 落在触发窗口"
  - "4688 命令行出现 `-Version 2` 而 PowerShell 侧无 4104"
  - "`Transcription\\OutputDirectory` 指向不存在目录或空目录"
  - "通道 `enabled: false`，或 evtx 首条 EventRecordID 从 1 重新开始"
  - "`ConsoleHost_history.txt` 的 mtime 与同期 4688 启动时间不匹配"
load_when: "目标机上 PowerShell 活动明显存在但 4104/4103/转录中至少一条完全缺失或成片截断，需要判断是策略未启用、被定向关闭、通道被禁、引擎降级还是转发断链，并给出可复核的缺口边界时加载本文"
---

# CTF Forensics - PowerShell 4104/转录抑制

> **适用版本**：Windows PowerShell 5.0/5.1（WMF 5 起支持脚本块日志）与 PowerShell 7.x（`PowerShellCore/Operational`）；Windows 10 1507 以上 / Windows 11 22H2–25H2。
> **最后更新**：2026-12-14
> **覆盖**：三条日志管道的配置与字段、4104 分片结构、四层抑制手段的原语与残留，以及「脚本确实执行过但没有脚本日志」如何用补位证据闭环。
> **参考**：Microsoft `about_Logging_Windows`、PowerShell 引擎事件参考、MITRE T1562.002/T1562.006、SigmaHQ 相关规则。
> **边界**：本文只写「日志被抑制后如何反推」。Sigma 规则的写法与规则工程见 `misc-sigma`，跨源时间线拼接方法见 `misc-log2timeline`。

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

PowerShell 的日志不是一个开关，而是**三条互不依赖的管道**：脚本块日志（4104）、模块日志（4103）、转录（文本文件）。攻击方要制造「脚本存在但内容不可见」，必须同时在三条上做功；只压住一条，另外两条就会成为反证。取证方要做的不是「找 4104」，而是**先确定这台机器本来该有哪几条、现在缺的是哪一条**。

| # | 观察到的现象 | 更可能的机制 | 下一步验证 |
|---|---|---|---|
| 1 | 有 400/403，无 4104 | 策略未启用或被置 0 | 查 `ScriptBlockLogging` 键值与 LastWrite |
| 2 | 4104 有但 MessageTotal 与实收片数不符 | 采集中途丢片、通道截断、或清理时按片删 | 按 `ScriptBlockId` 聚合，数 `MessageNumber` 覆盖 |
| 3 | 4103 有模块记录，4104 完全没有 | 只关了脚本块日志 | 两条管道的键值分别读 |
| 4 | 有 4104，无转录文件 | 只关了转录 | `Transcription\EnableTranscripting` 与输出目录 |
| 5 | `-Version 2` 出现在 4688，但无 4104/无 AMSI 检测 | 引擎降级双盲 | EID 400 的 `EngineVersion`/`HostVersion` 字段 |
| 6 | 通道 `enabled: false` | `wevtutil sl /e:false` | `wevtutil gl`；首条 EventRecordID 是否回 1 |
| 7 | 通道正常但只有最近几天的事件 | 容量覆盖（不是删除） | 通道 `MaximumSizeInBytes` 与首条事件时间 |
| 8 | 本地 4104 完整，集中侧没有 | WEF 订阅被停或转发失败 | 订阅状态、`SubscriptionManager` 事件、集中侧接收时间 |
| 9 | 4104 时间序列出现整齐空洞 | 定向删记录（需离线改 evtx） | chunk 校验、记录 ID 连续性 |
| 10 | 有 4104 但内容是「乱码/Base64」 | 不是抑制，是编码参数（`-EncodedCommand`） | 解码后看是否仍是同一段脚本 |

Triage 的次序建议是「策略 → 通道 → 引擎 → 转发」：策略层最容易读（一个 DWORD），通道层次之（一个 `enabled`），引擎层要看事件字段，转发层要另一台机器的配合。先易后难可以避免在「是不是被删了」这种需要离线取证才能回答的问题上过早投入。

必须先建立一个基线事实：**4104 默认不开**。企业环境靠 GPO 打开，个人机器通常没有。因此「没有 4104」在绝大多数机器上是常态而非异常——判断是否被定向抑制，前提是证明「这台机器曾经开过」。可用的证据是策略键存在且曾写入、历史 4104 事件、或组策略处理记录。没有这个前提，「4104 缺失」什么也证明不了，这是这类题最常见的失分点。

## 核心知识点

### 三条独立管道：4104、4103、转录

| 管道 | 配置位置 | 事件/产物 | 关键字段 | 缺失时的现象 |
|---|---|---|---|---|
| 脚本块日志 | `...\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` | EID 4104 | `ScriptBlockText`、`ScriptBlockId`、`MessageNumber`、`MessageTotal`、`Path` | 无脚本内容，只剩引擎状态 |
| 模块日志 | `...\PowerShell\ModuleLogging\EnableModuleLogging` + `ModuleNames` 子键 | EID 4103 | `ContextInfo`、`UserData`、`Payload` | 看得见调用了哪个模块，看不见命令 |
| 转录 | `...\PowerShell\Transcription\EnableTranscripting`、`OutputDirectory`、`EnableInvocationHeader` | `PowerShell_transcript.*.txt` | 头部元数据（主机、用户、PSVersion、进程 ID）与逐条输入输出 | 无文本文件；4104 可能仍在 |

三条管道的覆盖范围不同，这个差异是取证上的抓手：

- 4104 记录**编译单元的文本**，包括 `Invoke-Expression` 拼接出来的字符串、`-EncodedCommand` 解码后的内容、以及交互式一行命令。它是内容层最强的证据。
- 4103 记录**模块调用与参数对象**，对已经编译成 cmdlet 的调用更敏感，对纯字符串拼接不敏感。
- 转录记录**控制台输入输出**，包括提示符与错误输出，但只覆盖 `Start-Transcript` 之后、且宿主支持转录的会话；`-Command` 一次性执行通常不产生转录。

因此「4104 被关但 4103 还在」是可能且常见的形态：攻击方只需改一个 DWORD，就能让内容层失效而模块层照常。反过来「4103 被关但 4104 在」也能构造，只是意义不大——4104 的文本里通常已经包含模块名。

注册表位置要注意三套：`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\...`（机器策略）、`HKCU\SOFTWARE\Policies\...`（用户策略）、以及 PowerShell 7 使用的同一策略路径但写入 `PowerShellCore/Operational` 通道。只查 HKLM 会漏掉用户级设置，这是排查时的第一个坑。

### 4104 的分片与截断：怎么看出「少了一半」

4104 不是一条事件一条脚本。引擎把脚本文本按块切开，每块一条事件，用 `ScriptBlockId`（同一 GUID 共享）、`MessageNumber`（从 1 开始的序号）、`MessageTotal`（本次编译总片数，单条事件时也是 1）三个字段自描述。

由此可以构造一个非常硬的完整性判据：

```
完整 <=> 对每个 ScriptBlockId，收到的 MessageNumber 集合 == {1..MessageTotal}
```

三种不完整各有含义：

1. **MessageTotal=N，实收 < N**：采集中途丢事件（转发断、写入失败、或按片删）。缺口位置由缺失的 MessageNumber 直接指出。
2. **MessageTotal=1，但 `ScriptBlockText` 明显在中间截断**（没有闭合的括号/引号）且没有后续片：引擎侧截断，通常是单事件文本上限导致的（量级在 20KB 左右，随版本变化，`未验证` 精确阈值）。
3. **同一 `ScriptBlockId` 出现两组 MessageNumber=1**：脚本被重复编译（循环里的 `Invoke-Expression`），不是丢片。另外 `MessageTotal` 只描述**这一次编译**的分片数而非脚本总长度，所以统计要按 `ScriptBlockId` 而不是按事件条数。

### 抑制面的四层：策略键、通道、引擎、转发

| 层 | 原语 | 前置条件 | 必然残留 |
|---|---|---|---|
| 策略 | 把 `EnableScriptBlockLogging` 置 0 或删键 | 管理员；域策略会在刷新时回写 | 策略键 LastWrite、组策略刷新记录、历史 4104 的断点 |
| 通道 | `wevtutil sl <channel> /e:false` | 管理员 | `wevtutil gl` 的 `enabled: false`；通道停止写入的时间点 |
| 引擎 | `powershell -Version 2` | 目标机仍安装 .NET 2.0/3.5 且未移除 v2 引擎 | 4688 命令行、EID 400 的 `EngineVersion`/`HostVersion` |
| 转发 | 停 WEF 订阅、改目标、断网络 | 域内权限或网络位置 | 订阅状态、`SubscriptionManager` 事件、集中侧接收断点 |

四层的取证优先级不同：策略层和通道层是**配置证据**（可以离线读 hive 与通道配置），引擎层是**行为证据**（要命令行或事件字段），转发层是**架构证据**（要另一台机器）。CTF 若只给单机镜像，前两层足够定案；若给的是集中日志，第四层才是主角。

还要注意「看起来像删除」的假象：通道容量覆盖会把旧事件挤掉，表现为「只有最近几天」；这不产生任何清除记录，也不改变 `enabled`。判据是首条事件的时间与通道容量是否匹配业务量——覆盖是平滑的，删除是断崖的。

### PSv2 降级：一条「看版本」的捷径与其消亡

PowerShell 2.0 引擎早于 AMSI 与脚本块日志，`powershell.exe -Version 2` 一旦成功即同时获得「无内容日志」与「无送检」，是性价比最高的双盲。约束有三：依赖 .NET Framework 2.0/3.5 可选功能（1809 后默认不装，没装直接报错退出）；Win11 24H2 / Server 2025 起该引擎不再随系统提供（以版本窗口为准）；失败本身也留痕，`-Version 2` 会出现在 4688 命令行里。判据是 EID 400 的 `EngineVersion`/`HostVersion` 为 `2.0` 与 4688 命令行里的 `-Version 2` 同时出现，只有其一只能算「尝试降级」。

### 抑制之后还剩什么：五条补位证据

| 补位源 | 能证明 | 强度 | 局限 |
|---|---|---|---|
| Security 4688 | 某时刻启动过 `powershell.exe`，命令行可见 | 强（需开启命令行审核） | 不覆盖脚本内容；只覆盖进程创建 |
| Sysmon EID 1 | 同上，且带父进程与哈希 | 强 | 依赖 Sysmon 部署 |
| 网络 EID 3/22、5156 | 脚本发起的连接目标 | 中 | 加密后只见目标不见内容 |
| 文件 EID 11 / `$UsnJrnl` | 落地文件、`ConsoleHost_history.txt` 写入 | 中 | 需知道落地点 |
| Defender 1116/1117 | 该脚本触发过检测 | 强 | 依赖检测命中，且可能被 AMSI 侧一并压掉 |
| 转录文件系统元数据 | 曾产生过转录 | 弱 | 只能证明「曾经有」，不能还原内容 |

组合方式决定结论强度。最经典的闭环是 **4688 显示 `powershell.exe` 启动且命令行可疑 → 同期 4104 为零 → Sysmon EID 11 显示 `ConsoleHost_history.txt` 被写入**，三条同向即证明「脚本执行过且日志被抑制」。反之若 4688、Sysmon 都没有、只剩「4104 为空」，结论只能写「本机未开启脚本块日志」，属于环境事实而非攻击证据，这个区分必须在报告里写清。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| PowerShell 5.0 / WMF 5（2016）引入 4104/4103/转录 | 三条管道成型，字段结构至今稳定 | 仍是分析基线；字段名未变 |
| PowerShell 5.1（2016）默认不启用 | 「没有 4104」长期是常态 | 仍成立；判断抑制必须先证明曾启用 |
| 2018–2020 `-Version 2` 与反射置位主流 | 一条命令同时绕开 AMSI 与日志 | 反射置位在 .NET 4.8 后收窄；v2 在 24H2 后失效 |
| PowerShell 7.x（2019 起）写 `PowerShellCore/Operational` | 新增一条通道，4104 语义相同但通道名不同 | 仍有效；只查 Windows PowerShell 通道会漏掉 pwsh |
| Windows 11 24H2 / Server 2025（2024）移除 PSv2 | `-Version 2` 直接失败 | 新装环境基本不可用；老系统仍是有效缺口 |
| 通道容量（默认约 15 MB，随版本/策略） | 高频环境会自然覆盖旧事件 | 造成「像被删」的假象，需与断崖式删除区分 |
| 2025–2026 集中化采集 | 本地缺口常被 WEF/代理补齐 | 单机取证的说服力下降，必须声明采集架构 |

表里最实用的一行是「24H2 移除 PSv2」：它让一类经典答案在 2026 年的新环境里直接不成立。做题时若目标机是 24H2 而答案写「降级到 v2」，属于没有核对版本窗口的硬伤。

## 攻击链与解题流程

### Step 1 清点三条管道的当前状态

**目的**：先确定「本来该有什么」，否则后面所有缺口都无法解释。

**命令**：

```powershell
# 1) 策略键（机器 + 用户）与转录
reg.exe query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /s
reg.exe query "HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /s
reg.exe query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" /s

# 2) 通道状态与容量
wevtutil.exe gl "Microsoft-Windows-PowerShell/Operational"
wevtutil.exe gl "PowerShellCore/Operational"

# 3) 事件存在性（只看有没有，不取内容）
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 200 |
  Group-Object Id | Select-Object Name, Count
```

**失败分支**：`wevtutil gl` 报「找不到通道」说明该通道从未创建（PowerShell 从未运行或通道被删，通道被删后会在下次使用时重建）。`Get-WinEvent` 报「没有符合条件的事件」时要区分「空通道」与「通道不存在」，前者返回空数组，后者抛异常。注册表查询返回「找不到」不等于没启用——可能是策略从未下发，此时应看组策略处理记录。

### Step 2 建立「曾启用」的前提

**目的**：证明这台机器在某个时点确实产生过 4104，从而把「缺失」变成「中断」。

**命令**：

```powershell
# 最老与最新的 4104，用于确定覆盖区间
Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -Oldest -MaxEvents 1 |
  Where-Object Id -eq 4104 | Select-Object TimeCreated, RecordId

Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 1 |
  Where-Object Id -eq 4104 | Select-Object TimeCreated, RecordId

# 组策略处理记录（域环境）
Get-WinEvent -LogName "Microsoft-Windows-GroupPolicy/Operational" -MaxEvents 50 |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：若历史上一条 4104 都没有，前提不成立，本报告只能写「环境未启用脚本块日志」，不能写「日志被抑制」。此时若仍怀疑存在隐藏活动，应转向 Sysmon EID 1 / 4688 / 网络侧，而不是继续在 4104 上找。若 `-Oldest` 取不到目标事件（前 N 条都不是 4104），要显式翻页而非直接放弃。

### Step 3 施加抑制并记录 t0

**目的**：在可控时间点切断某一条管道，保留另外两条作为对照。

**命令**：

```powershell
# 方式 A：策略置 0（需管理员；域策略会回写）
reg.exe add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 0 /f

# 方式 B：禁通道（事件在写入端被丢弃）
wevtutil.exe sl "Microsoft-Windows-PowerShell/Operational" /e:false

# 方式 C：引擎降级（先确认 v2 是否可用）
powershell.exe -Version 2 -Command "$PSVersionTable.PSVersion"

# 记录 t0
"t0=$(Get-Date -Format o)" | Out-File -Encoding utf8 C:\Windows\Temp\ps_t0.txt
```

**失败分支**：`-Version 2` 在 24H2 上直接报错退出，本路径作废，必须在报告里写明「目标版本不支持」，不能假装成功。`reg add` 返回拒绝访问说明有更高级策略锁定（如 GPO 强制），此时抑制只能持续到下一次策略刷新（默认 90 分钟），缺口窗口要按刷新周期估算。方式 B 之后 `Start-Transcript` 仍可能成功，因为转录与通道是两条路。

### Step 4 在缺口内执行并留下对照

**目的**：让「有执行、无日志」在同一时间窗内成立，并留下足以证明执行的其他证据。

**命令**：

```powershell
# 目标行为：写文件 + 起一次网络请求（都可被其他源观测）
Set-Content -Path "$env:TEMP\psdemo.txt" -Value "marker-2026" -Encoding utf8
Invoke-WebRequest -Uri "http://127.0.0.1:8080/probe" -TimeoutSec 3 -ErrorAction SilentlyContinue

# 对照一：4688（需开启命令行审核）
Get-WinEvent -LogName Security -MaxEvents 100 |
  Where-Object { $_.Id -eq 4688 -and $_.Message -match 'powershell' } |
  Select-Object TimeCreated, @{n='Cmd';e={$_.Properties[8].Value}}

# 对照二：Sysmon EID 1 / 11
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object { $_.Id -in 1,11 } | Select-Object TimeCreated, Id, Message
```

**失败分支**：4688 的命令行字段需要「审核进程创建」+「在进程创建事件中包含命令行」两项同时开启，缺一项就只能对数量不能对内容。Sysmon 未部署时对照为空。两条对照都没有时，只能退到文件系统证据（`$MFT`、`$UsnJrnl`），结论强度下降一档，需在报告里标注。

### Step 5 取证反推：算缺口率并定位抑制层

**目的**：给出量化结论：缺口窗口、缺口率、以及最可能的抑制层。

**命令**：

```powershell
$start = [datetime]'2026-12-14T10:00:00'
$end   = [datetime]'2026-12-14T12:00:00'

$ps = Get-WinEvent -FilterHashtable @{
        LogName='Microsoft-Windows-PowerShell/Operational'
        Id=4104; StartTime=$start; EndTime=$end }
$proc = Get-WinEvent -FilterHashtable @{
        LogName='Security'; Id=4688; StartTime=$start; EndTime=$end } |
        Where-Object { $_.Properties[5].Value -match 'powershell|pwsh' }

"4104 条数={0}  powershell 启动数={1}" -f $ps.Count, $proc.Count
```

**失败分支**：`$proc` 为空（4688 未开）时缺口率无法计算，改用一个弱代理指标：`4104 条数 / 该时段 PowerShell 进程的 EID 400 条数`——每次引擎启动至少一条 400，正常环境这个比值不会为 0。若连 400 都没有，说明 PowerShell 根本没运行，结论应是「窗口内无活动」，而不是「被抑制」。

## 常见变体与绕过

1. **只关 4104**：`EnableScriptBlockLogging=0`，4103 与转录照旧。表现为「知道调用过什么模块，但不知道命令内容」。
2. **只关 4103**：4104 仍在，绕这条没有实际收益，多见于「误配」而非攻击。
3. **只停转录**：`EnableTranscripting=0`，4104 完整。转录的缺失只影响「有没有那份 txt」，不影响内容证据。
4. **禁整条通道**：`wevtutil sl /e:false`。比改策略彻底，但 `enabled: false` 是硬指纹，且恢复时会有一条新的引擎启动事件。
5. **PSv2 降级**：一箭双雕（无 4104、无 AMSI），但受 .NET 3.5 与系统版本限制，24H2 起基本失效。
6. **进程内卸载 provider/注册结构置位**：只影响当前进程，退出即无痕。判据是「同一时段其他 PowerShell 进程日志正常，只有某一个进程全程无 4104」。
7. **`-EncodedCommand` 混淆**：不是抑制——4104 记录的是**解码后**的文本。把它当成绕过是常见误判，实际只是让命令行侧（4688）不可读。
8. **通道容量覆盖**：不删日志，用高频事件把目标窗口挤掉。特征是首条事件时间平滑后移，无清除记录。
9. **删除 evtx 文件**：文件被删后通道在下次写入时自动重建，`$MFT` 里留下删除记录，`$UsnJrnl` 里有 `FILE_DELETE`。这是唯一会留下文件系统级证据的路径。
10. **转发断链**：本地日志完整，集中侧缺失。单机取证会得出「一切正常」的错误结论，必须同时看订阅与集中侧。
11. **只清 Security 通道以外**：清空 `PowerShell/Operational` 不产生 1102（1102 只属于 Security 通道），所以「没有 1102」不能证明「没被清」。判据改为首条 `EventRecordID` 与文件 chunk 结构。

## 工具与脚本模板

| 工具/命令 | 用途 | 读写性质 |
|---|---|---|
| `wevtutil gl <channel>` | 通道启用状态、容量、日志路径 | 只读 |
| `wevtutil qe <channel> /f:text` | 按 XPath 取事件（可离线文件） | 只读 |
| `Get-WinEvent -FilterHashtable` | 时间窗 + EventID 过滤 | 只读 |
| `Get-WinEvent -ListLog` | 全通道清单与是否启用 | 只读 |
| `reg query ...\PowerShell\ScriptBlockLogging` | 策略面 | 只读 |
| `gpresult /h report.html` | 组策略是否下发（含 PowerShell 模板） | 只读 |
| `logman query providers \| findstr /i powershell` | provider 是否注册 | 只读 |
| `EvtxECmd`（Eric Zimmerman） | 批量解析 evtx 为 CSV | 只读 |
| `chainsaw hunt` + SigmaHQ | 批量筛抑制类行为 | 只读 |
| Timeline Explorer | 多源 CSV 时间线对齐 | 只读 |
| Volatility3 `windows.cmdline` | 离线进程命令行 | 只读 |
| `Get-Content ConsoleHost_history.txt` | PSReadLine 历史（只覆盖交互式） | 只读 |

下面是一个只读脚本，按 `ScriptBlockId` 校验 4104 分片完整性并输出时间空洞：

```python
#!/usr/bin/env python3
# 只读脚本：校验 4104 分片完整性（MessageNumber 覆盖 1..MessageTotal）
# 导出：
#   Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -Oldest |
#     Where-Object Id -eq 4104 |
#     Select-Object TimeCreated,
#       @{n='Sbid';e={$_.Properties[3].Value}},
#       @{n='Num';e={[int]$_.Properties[0].Value}},
#       @{n='Total';e={[int]$_.Properties[1].Value}},
#       @{n='Len';e={$_.Properties[2].Value.Length}} |
#     Export-Csv -NoTypeInformation -Encoding utf8 ps4104.csv
# 用法：python check_4104.py ps4104.csv
import argparse
import csv
import sys
from collections import defaultdict
from datetime import datetime

FORMATS = ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S")


def parse_time(text):
    text = (text or "").strip()
    for fmt in FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        return datetime.fromisoformat(text.replace("Z", "")).replace(tzinfo=None)
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_path")
    ap.add_argument("--gap", type=int, default=900, help="报告超过该秒数的空档")
    args = ap.parse_args()

    blocks = defaultdict(lambda: {"nums": set(), "total": 0, "times": [], "bytes": 0})
    with open(args.csv_path, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            sid = (row.get("Sbid") or row.get("ScriptBlockId") or "").strip()
            if not sid:
                continue
            rec = blocks[sid]
            try:
                rec["nums"].add(int(row.get("Num") or 0))
                rec["total"] = max(rec["total"], int(row.get("Total") or 0))
            except ValueError:
                continue
            t = parse_time(row.get("TimeCreated"))
            if t:
                rec["times"].append(t)
            try:
                rec["bytes"] += int(row.get("Len") or 0)
            except ValueError:
                pass

    bad = 0
    for sid, rec in sorted(blocks.items()):
        need = set(range(1, rec["total"] + 1))
        missing, extra = sorted(need - rec["nums"]), sorted(rec["nums"] - need)
        if missing or extra:
            bad += 1
            print(f"[不完整] {sid} total={rec['total']} 缺片={missing} 越界={extra} 文本量={rec['bytes']}")
    print(f"脚本块={len(blocks)} 不完整={bad}")
    times = sorted(t for rec in blocks.values() for t in rec["times"])
    for a, b in zip(times, times[1:]):
        if (b - a).total_seconds() >= args.gap:
            print(f"[时间空洞] {a} -> {b} ({(b - a).total_seconds():.0f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

判读：`缺片` 非空说明采集或写入丢片（不是引擎行为）；同一 `Sbid` 的 `total` 与实收条数差异越大，缺口越可疑；若 `不完整=0` 但 `[时间空洞]` 明显，问题在「事件没产生」而不是「事件没收到」。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把「没有 4104」当成被抑制 | 绝大多数机器本来就默认关闭 | 先证明该机曾产生过 4104 或策略键存在 |
| 把 4104 分片当重复事件去重 | 丢失中间片，脚本内容拼不回来 | 按 `ScriptBlockId` + `MessageNumber` 排序拼接 |
| 用事件条数判断脚本数量 | 长脚本被算成几十条 | 按 `ScriptBlockId` 去重计数 |
| 把通道覆盖当成删除 | 「只剩最近几天」，结论写「日志被清」 | 看首条事件时间与容量是否平滑匹配业务量 |
| 把 `-EncodedCommand` 当抑制 | 以为命令内容不可见 | 4104 里就是解码后的明文 |
| 时区混用 | 4104 与 4688 差 8 小时，缺口错位 | 统一 `ToUniversalTime()` 后再比对 |

## 进阶方向

1. **通道级删除的离线取证**：evtx chunk 校验与 `EventRecordID` 连续性检测，判定「删了一条」与「清了整条」的差别（需离线工具，`未验证` 具体字段布局）。
2. **进程级抑制的识别**：同一时段「其他 PowerShell 进程有 4104、某一进程全程无」的统计判据，以及它与「该进程只跑了不需要编译的 cmdlet」的区分。
3. **PowerShell 7 与 Windows PowerShell 双通道对齐**：`PowerShellCore/Operational` 的字段差异与合并分析。
4. **转录文件的元数据价值**：头部 `PSVersion`/`Process ID` 与 4688 的 PID 对齐，可用于证明「转录存在但内容被截断」。

## 参考来源

- [about_Logging_Windows（脚本块日志、模块日志、转录）](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) （访问于 2026-12-14）
- [about_Logging（PowerShell 7 日志与通道）](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging) （访问于 2026-12-14）
- [wevtutil 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.002 Disable Windows Event Logging](https://attack.mitre.org/techniques/T1562/002/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.006 Indicator Blocking](https://attack.mitre.org/techniques/T1562/006/) （访问于 2026-12-14）
- [SigmaHQ/sigma 规则仓库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
- [Get-WinEvent 文档](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent) （访问于 2026-12-14）
- [Eric Zimmerman 工具集（EvtxECmd / Timeline Explorer）](https://ericzimmerman.github.io/) （访问于 2026-12-14）
