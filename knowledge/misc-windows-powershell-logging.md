---
title: "CTF Misc - PowerShell 日志绕过（4104/转录/CLM）"
categories: ["misc"]
topics:
  - "4104 脚本块日志字段语义"
  - "模块日志与转录配置"
  - "编码命令为何仍被记录"
  - "PowerShell v2 引擎降级现状"
  - "CLM 与 __PSLockDownPolicy"
  - "4104 与 4688 交叉验证"
signals:
  - "Microsoft-Windows-PowerShell/Operational 中持续出现事件 4104"
  - "4688 的命令行含 -EncodedCommand 且为 base64"
  - "Documents 目录存在 PowerShell_transcript.* 文件"
  - "$ExecutionContext.SessionState.LanguageMode 返回 ConstrainedLanguage"
  - "环境变量 __PSLockDownPolicy 值为 4"
  - "Get-WindowsOptionalFeature 显示 MicrosoftWindowsPowerShellV2 已禁用"
  - "运行 powershell.exe -Version 2 立即退出且无 400 事件"
load_when: "需要通过 PowerShell 落地执行但目标开了脚本块日志、或拿到一批 4104/4688 事件要判断攻击面时加载；用于确认哪些日志面真的会记、v2 降级是否还成立、以及怎么用事件差异反推执行链"
---

# CTF Misc - PowerShell 日志绕过（4104/转录/CLM）

> **适用版本**：Windows 10 22H2（PowerShell 5.1 + 可选 v2 引擎）/ Windows 11 23H2–24H2（5.1，v2 引擎已移除）/ PowerShell 7.4–7.5
> **最后更新**：2026-12-13
> **覆盖**：4104/4103/4105/4106 字段、转录与模块日志、编码命令的解码链、v2 降级现状、CLM 与 JEA、检测交叉验证
> **参考**：about_logging_windows、about_language_modes、App Control 文档、DeepBlueCLI、Chainsaw、Sysmon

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

PowerShell 的日志不是"开或关"，而是七八个互相独立的通道：脚本块日志、模块日志、转录、AMSI、进程审计、PSReadLine 历史、引擎生命周期事件。绕过方真正要回答的问题是"我这条命令会被写进哪几个通道"，而不是"日志能不能关"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `Microsoft-Windows-PowerShell/Operational` 有 4104 | 脚本块日志（SBL）开启 | 看 `ScriptBlockText` 是否完整 |
| 有 4104 但 `Properties[4]`（Path）为空 | 命令来自 `-Command`/交互，非脚本文件 | 与 4688 命令行对照 |
| 同一次执行只有 4688 没有 4104 | SBL 关、进程审计开 | 4688 是否含完整命令行 |
| `Documents\PowerShell_transcript.*` 存在 | 转录（Transcription）开启 | 打开看是否含时间戳与主机名 |
| `LanguageMode` 为 `ConstrainedLanguage` | CLM 生效，`Add-Type`/`New-Object` 受限 | 判断是 AppLocker 还是 WDAC 触发 |
| `__PSLockDownPolicy = 4` | 环境级锁定，可能被父进程传递 | 查系统级变量与父进程 |
| `Get-PSSessionConfiguration` 有自定义端点 | JEA 或受限端点 | 看 `SessionType` 与可见命令 |
| `pwsh.exe` 存在且能起 | PS7 不走 `powershell.exe` 的策略链 | 对比两者的 4104 写法 |
| `ConsoleHost_history.txt` 有内容 | 交互式历史，脚本执行不会写这里 | 只作为交互行为证据 |

判据里最容易误判的是"没有 4104 就等于没记录"：4104 的写入依赖策略下发后**新启动**的进程，策略刚打开时已经在跑的 `powershell.exe` 不会回溯记录历史脚本块。

## 核心知识点

### 一条命令会落进哪几个通道

| 通道 | 位置 | 触发条件 | 内容粒度 |
| --- | --- | --- | --- |
| 脚本块日志 4104 | `Microsoft-Windows-PowerShell/Operational` | `EnableScriptBlockLogging=1` | 每个编译过的脚本块全文 |
| 调用日志 4105/4106 | 同上 | `EnableScriptBlockInvocationLogging=1` | 块开始/结束，只有 ID 与路径 |
| 模块日志 4103 | 同上 | `EnableModuleLogging=1` + `ModuleNames` | 管道执行与参数 |
| 引擎生命周期 400/403 | `Windows PowerShell`（经典日志） | 默认开启 | `HostApplication`、`EngineVersion` |
| 转录 | `Documents\PowerShell_transcript.<host>.<时间>.txt` | GPO 或 `Start-Transcript` | 含提示符、命令、输出 |
| 进程创建 4688 | `Security` | 审核进程创建 + 命令行包含策略 | 命令行原文（`-enc` 为 base64） |
| AMSI | 无独立日志文件 | 宿主加载 `amsi.dll` | 扫描结果进 Defender 1116/1117 |
| PSReadLine 历史 | `%APPDATA%\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | 仅交互式 | 输入行，不含脚本内容 |

策略注册表位置（下发给机器）：`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`（`EnableScriptBlockLogging`）、`...\ModuleLogging`（`EnableModuleLogging`/`ModuleNames`）、`...\Transcription`（`EnableTranscripting`/`OutputDirectory`/`EnableInvocationHeader`）。4688 的命令行开关在 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit` 的 `ProcessCreationIncludeCmdLine_Enabled`。

**版本窗口**：SBL 从 PowerShell 5.0 / WMF 5.0（2016）起提供，5.1 与 7.x 都支持；**当前状态**：默认关闭，企业环境常开，且开启后无法被非管理员进程关闭。

### 4104 的字段语义与截断边界

4104 的 `Properties` 顺序是 `[0] MessageNumber`、`[1] MessageTotal`、`[2] ScriptBlockText`、`[3] ScriptBlockId`、`[4] Path`。一条超过字段上限的脚本会被**拆分**成多条事件，靠 `MessageNumber`/`MessageTotal` 重组；`ScriptBlockId` 在同一次执行内稳定，是跨事件关联的主键。

关键语义有两个：其一，4104 记录的是**编译后的脚本块文本**，不是命令行原文，所以 `-EncodedCommand` 在这里已经是解码后的明文；其二，字段有长度上限（5.1 上单条 `ScriptBlockText` 约 20 KB），超长块会被截断，截断点在版本间不一致，必须实测 `(Get-WinEvent ...).Properties[2].Value.Length` 才能确认目标机的行为。

路径字段（`Properties[4]`）为空表示脚本块不来自文件——`-Command`、管道、`Invoke-Expression` 的字符串都在这一类。这正是"无文件执行"在 4104 里的形状：没有路径，但全文在。

**版本窗口**：5.1 / 7.2+ 字段布局一致；**当前状态**：可用，且开启后进程内无法关闭（策略在进程启动时读取）。

### 编码命令与混淆为什么仍然被记录

`-EncodedCommand` 收的是 UTF-16LE 的 base64，`powershell.exe` 在解析阶段就解码，解码结果才进入编译流程，因此 4104 看到的是明文。同理，`[ScriptBlock]::Create($s)`、`iex $s`、`& ([scriptblock]::Create(...))` 都会在编译时被记录，块内容即被拼接后的字符串。AMSI 的扫描点在编译之前，所以"先混淆再执行"对 AMSI 也无效——混淆只是让静态特征变形，不改变"明文进入编译器"这个事实。

真正会改变记录结果的是三种情况：脚本块根本没被编译（比如用 `Add-Type` 走 C# 编译器，源码仍会被 AMSI 扫，但 4104 记录的是外层脚本块）；日志策略在进程启动后才下发（该进程整个生命周期都不记）；以及执行发生在不加载 `System.Management.Automation` 的宿主里（此时连 4104 的生产者都不存在）。

**版本窗口**：全版本一致；**当前状态**：编码与字符串拼接不再构成任何日志优势，只对静态扫描有意义。

### v2 引擎降级：现状与判定

`powershell.exe -Version 2` 要求两个前提同时成立：`.NET Framework 3.5` 功能启用，以及 `MicrosoftWindowsPowerShellV2` 可选功能启用。v2 引擎不支持脚本块日志（SBL 在 5.0 才引入），所以历史上这是最省事的降级路径。

现状是这条路基本被堵死：**Windows 11 已移除 PowerShell 2.0 引擎**，`-Version 2` 直接失败；Windows 10 22H2 上该功能默认禁用，需要管理员显式安装并从 Windows Update 拉取源文件。判定方法不是看报错文本，而是看三处：`Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2` 的状态、`$PSVersionTable.PSVersion.Major` 是否真能变成 2、以及 `Windows PowerShell` 经典日志里 400 事件的 `EngineVersion` 字段。

检测侧的判据很稳：任何 `EngineVersion=2.0` 的 400 事件，在 2020 年之后的环境里都属于异常，直接告警即可，不需要看命令行内容。

**版本窗口**：Win7–Win10 21H1 常见可用，Win10 22H2 需手动启用，Win11 全系不可用；**当前状态**：已失效（Win11）/ 条件可用（Win10 需管理员装功能）。

### CLM 与 `__PSLockDownPolicy`

`ConstrainedLanguage` 限制的是语言特性而不是日志：`Add-Type`、`New-Object` 任意 COM、`[Reflection.Assembly]::Load`、`$ExecutionContext.InvokeCommand` 全部受限，但 `Invoke-Expression`、字符串拼接、`Get-ChildItem` 仍然可用。查看方式是 `$ExecutionContext.SessionState.LanguageMode`。

锁定值通过环境变量 `__PSLockDownPolicy` 传递，值为 `4` 时进入 ConstrainedLanguage；系统级变量放在 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`，AppLocker/WDAC 也会在进程启动时写入。因为它是**环境变量**，子进程可以继承父进程的值，这也是历史上各种"改环境变量解锁"手法的根源——但微软明确说明 CLM 不是安全边界，真正的边界是 AppLocker 或 WDAC 的代码完整性策略；能改环境变量本身就意味着你已经能在该用户上下文里起进程。

JEA 是另一层：`New-PSSessionConfigurationFile -SessionType RestrictedRemoteServer` 生成的端点只暴露白名单命令，`Get-PSSessionConfiguration` 可列出，注册信息在 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin\<name>`。JEA 端点通常同时强制 CLM 与转录，所以"连上去执行"往往比本地执行留下更多记录。

**版本窗口**：5.0+；**当前状态**：CLM 可用但非边界；WDAC 的 `Enabled:UMCI` 策略才是硬约束。

### 检测侧：4104 与 4688 的交叉验证

单看 4104 会被"日志被清/被刷"干扰，单看 4688 只有 base64。两者交叉后信息量最大：4688 给出进程树与命令行（含 `-EncodedCommand` 的 base64），4104 给出解码后的脚本全文与 `ScriptBlockId`，时间戳相差通常在毫秒级。分析时按 `ScriptBlockId` 分组，再按时间窗关联 4688，可以还原"谁在什么时候执行了哪段脚本"。

再叠三层证据：`4103`（模块日志）给出实际调用的 cmdlet 与参数；转录文件给出输出；Sysmon 1 给出带哈希的进程创建（当 4688 的命令行策略没开时，Sysmon 1 是唯一来源）。Defender 侧看 **1116/1117**：AMSI 命中时 1116 的 `Threat Name` 形如 `Trojan:PowerShell/...`，处置动作在 1117。

反过来，防守方最常犯的错是只收 4104 而不开 4688 命令行，导致"有脚本全文但不知道谁起的进程"；攻击方最常犯的错是以为清掉 `ConsoleHost_history.txt` 就没事，而 4104 早已落盘。

## 攻击链与解题流程

### Step 1 枚举日志姿态

**目的**：在执行前把目标机的日志面完整摸一遍，避免"以为关了其实开着"。

**命令**：

```powershell
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
foreach ($k in 'ScriptBlockLogging','ModuleLogging','Transcription') {
  Get-ItemProperty "$base\$k" -ErrorAction SilentlyContinue |
    Select-Object @{n='Key';e={$k}}, EnableScriptBlockLogging, EnableModuleLogging, EnableTranscripting, OutputDirectory
}
Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational','Windows PowerShell' |
  Select-Object LogName, IsEnabled, MaximumSizeInBytes, RecordCount
```

**失败分支**：`Get-ItemProperty` 报 `Cannot find path` 说明策略键不存在（即未配置，不是关闭）；`Get-WinEvent -ListLog` 报 `The specified channel could not be found` 时，改用 `wevtutil el | findstr -i powershell` 确认通道名（本地化系统上名称可能不同）。

### Step 2 建立基线

**目的**：用一条无害命令确认"实际会写哪些事件"，比读文档可靠。

**命令**：

```powershell
$t0 = Get-Date
Write-Output "baseline-$($t0.Ticks)"
Start-Sleep -Milliseconds 800
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; StartTime=$t0} -MaxEvents 20 |
  Select-Object Id, TimeCreated, @{n='Len';e={if ($_.Id -eq 4104) { $_.Properties[2].Value.Length } else { 0 }}}
```

**失败分支**：返回空集说明 SBL 未开启或事件延迟落盘（默认有数秒缓冲），把 `StartTime` 放宽到 2 分钟重试；若 4104 的 `Len` 为 0，说明该字段被裁剪，改看 `MessageNumber/MessageTotal` 与 `ScriptBlockId`。

### Step 3 判定降级可行性

**目的**：确认 v2 引擎与第三方宿主是否可用，决定是"降级"还是"换执行面"。

**命令**：

```powershell
Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 |
  Select-Object FeatureName, State
Test-Path "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
Get-Command pwsh.exe -ErrorAction SilentlyContinue | Select-Object Source, Version
```

**失败分支**：`Get-WindowsOptionalFeature` 在非管理员会话返回 `Requires elevation`，改用 `dism /online /get-featureinfo /featurename:MicrosoftWindowsPowerShellV2`；若 `State` 为 `Disabled`，即使装上也需要重启与更新源，成本高于收益。

### Step 4 选择执行面

**目的**：在"会被记录"的前提下选一条记录最少的路径，而不是暴力关日志（关日志需要管理员且会在 4657 与注册表事件里留痕）。

**命令**：

```powershell
@(
  @{ Name='powershell.exe'; Args='-NoProfile -Command' },
  @{ Name='powershell.exe'; Args='-Version 2 -Command' },
  @{ Name='pwsh.exe';      Args='-NoProfile -Command' },
  @{ Name='wscript.exe';   Args='//nologo' }
) | ForEach-Object {
  $p = Get-Command $_.Name -ErrorAction SilentlyContinue
  [pscustomobject]@{ Host=$_.Name; Found=[bool]$p; Path=if ($p) { $p.Source } else { $null } }
}
```

**失败分支**：`-Version 2` 返回非零且无 400 事件，说明引擎缺失，转向 `pwsh.exe`（PS7 的 SBL 写同一通道，但不继承机器级 AppLocker 的 PS 策略）；`wscript.exe` 不产生 4104，但会走 AMSI，若目标 DFIR 只看 PS 日志则记录更少。

### Step 5 检测侧复核

**目的**：用防守方的查询确认自己的执行留下了什么，形成可交付的结论。

**命令**：

```powershell
$since = (Get-Date).AddMinutes(-10)
$sb = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$since}
$pr = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -ErrorAction SilentlyContinue
"4104={0} 4688={1}" -f @($sb).Count, @($pr).Count
$sb | Group-Object { $_.Properties[3].Value } |
  Sort-Object Count -Descending | Select-Object -First 5 Name, Count
```

**失败分支**：4688 查询报 `The specified channel could not be found` 或计数为 0，说明进程审计未开，此时唯一证据是 Sysmon 1；若 4104 计数为 0 而进程确实执行过，检查是否命中了"策略在进程启动后下发"的窗口。

## 常见变体与绕过

1. **`-EncodedCommand`** → 全版本可写；不解码日志，只解 4688 观感，与主线差异是命令行可读性下降而 4104 不受影响。
2. **字符串拼接 + `iex`** → 编译时拼接结果仍进 4104；比主线多一层静态混淆，对日志零收益。
3. **`Add-Type` 内联 C#** → 4104 只记外层块，C# 源码走 AMSI 但不出现在 4104；条件是可编译（需 .NET 编译器组件，CLM 下禁止）。
4. **v2 引擎降级** → 仅 Win10 22H2 且手动启用功能时可用；Win11 全系失效，判定看 400 事件的 `EngineVersion`。
5. **第三方宿主（自写 .NET/COM 宿主）** → 不加载 `System.Management.Automation` 时不产生 4104；代价是要自己承载执行逻辑，且 AMSI 仍可能被宿主加载。
6. **PS7（pwsh.exe）** → 不走 `powershell.exe` 的机器策略读取路径，SBL 策略仍可能经 `Microsoft-Windows-PowerShell/Operational` 生效；需要实测目标机是否对 PS7 也下发了策略。
7. **日志刷写（log flooding）** → 小容量通道（`wevtutil gl` 看 `maxSize`）被无关事件填满后旧事件回卷；不需要管理员，但会留下明显的量级异常。
8. **超大脚本块** → 触发 4104 的字段截断/拆分，关键逻辑藏在被截掉的尾部；条件依赖目标版本的截断阈值，且 `MessageTotal` 会暴露总长。
9. **JEA 端点** → 只能调白名单命令，且强制转录；与主线差异是"记录更全但能力更窄"。
10. **不落地执行（`Invoke-Command` 到远端）** → 本地只记 4104 的连接块，目标端记完整脚本块与 4688；跨机场景下本地证据最少。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/用法 |
| --- | --- | --- |
| `Get-WinEvent` | 查 4104/4103/4688 | `-FilterHashtable @{LogName=...;Id=4104}` |
| `wevtutil` | 通道开关、容量、导出 | `gl`、`sl /e:true`、`qe ... /f:text` |
| `Get-PSSessionConfiguration` | 枚举 JEA/受限端点 | `-Name *` 后看 `SessionType` |
| `Get-ExecutionPolicy -List` | 各作用域策略 | `-List` 看 MachinePolicy 优先 |
| `Get-WindowsOptionalFeature` | v2 引擎是否存在 | `-FeatureName MicrosoftWindowsPowerShellV2` |
| `$PSVersionTable` | 引擎版本与版本线 | `PSVersion`、`PSEdition`、`OS` |
| `DeepBlueCLI` | 批量分析 Security/PS 日志 | `.\DeepBlue.ps1 -log Security` |
| `Chainsaw` | EVTX 快速狩猎（Sigma） | `chainsaw hunt evtx/ -s sigma/` |
| `EvtxECmd` | EVTX 转 CSV 后做统计 | `-d evtx/ -o out/` |
| `Sysmon` | 补 1/7 事件（4688 未开时） | `-c config.xml`、`sysmon -c` |
| `PSScriptAnalyzer` | 检测脚本中的可疑写法 | `Invoke-ScriptAnalyzer -Path . -Severity Warning` |
| `Event Viewer` | 手工 XPath 过滤 | `*[System[(EventID=4104)]]` |

```powershell
# pslog-posture.ps1 —— 枚举 PowerShell 日志姿态并抽取 4104 样本
# 用法: powershell -NoProfile -File pslog-posture.ps1 [-MaxEvents 5]
# 输出: 先打印姿态表，再打印每条 4104 的 id/长度/前 200 字符
param([int]$MaxEvents = 5)

$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$posture = [ordered]@{
    PSVersion     = $PSVersionTable.PSVersion.ToString()
    PSEdition     = $PSVersionTable.PSEdition
    LanguageMode  = $ExecutionContext.SessionState.LanguageMode.ToString()
    LockDown      = if ($env:__PSLockDownPolicy) { $env:__PSLockDownPolicy } else { '<unset>' }
    SBL           = (Get-ItemProperty "$base\ScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockLogging
    InvocationLog = (Get-ItemProperty "$base\ScriptBlockLogging" -ErrorAction SilentlyContinue).EnableScriptBlockInvocationLogging
    ModuleLog     = (Get-ItemProperty "$base\ModuleLogging" -ErrorAction SilentlyContinue).EnableModuleLogging
    Transcript    = (Get-ItemProperty "$base\Transcription" -ErrorAction SilentlyContinue).EnableTranscripting
}
$posture.GetEnumerator() | ForEach-Object { '{0,-13} = {1}' -f $_.Key, $_.Value }

try {
    $log = Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction Stop
    '{0,-13} = enabled={1} size={2} records={3}' -f 'Channel', $log.IsEnabled, $log.MaximumSizeInBytes, $log.RecordCount
} catch {
    'Channel       = <not found>'
}

try {
    $evts = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104
    } -MaxEvents $MaxEvents -ErrorAction Stop
} catch {
    "no 4104 events: $($_.Exception.Message)"
    return
}

foreach ($e in $evts) {
    $text = [string]$e.Properties[2].Value
    $head = if ($text.Length -gt 200) { $text.Substring(0, 200) } else { $text }
    '{0}  id={1}  msg={2}/{3}  len={4}' -f $e.TimeCreated.ToString('s'),
        $e.Properties[3].Value, $e.Properties[0].Value, $e.Properties[1].Value, $text.Length
    '    ' + ($head -replace "`r?`n", ' ')
}
```

脚本只读事件与注册表，不修改任何策略；`Get-ItemProperty` 全部带 `-ErrorAction SilentlyContinue`，未配置的键显示为空而不是中断。`Properties` 的下标按 5.1/7.x 的公开布局取，若目标系统字段不同，先打印 `$e.Properties.Count` 再调整。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 以为 `-Version 2` 一定生效 | 命令直接退出，无 400 的 `EngineVersion=2.0` | `Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2` |
| 以为策略关了就立即生效 | 当前进程仍继续写 4104 | 重启 `powershell.exe` 后再跑 Step 2 基线 |
| 只查 4104 不查 4688 | 有脚本全文但无法定位进程 | 同一时间窗查 4688/Sysmon 1 |
| 把 `ConsoleHost_history.txt` 当脚本日志 | 文件里只有交互输入 | 用 4104 与转录核对，历史文件不覆盖 `-File` 执行 |
| 以为混淆能躲 4104 | 密文/拼接串在日志里是明文 | `Properties[2].Value` 直接看 |
| 忽略 4104 截断 | 关键尾部缺失，误判脚本完整 | 比对 `MessageNumber/MessageTotal` 与 `Length` |
| 在 CLM 下试 `Add-Type` | `Cannot add type. The language mode is restricted` | `$ExecutionContext.SessionState.LanguageMode` |
| 误判转录目录 | 找不到 `PowerShell_transcript.*` 就断言未开 | 查 `Transcription\OutputDirectory`，可能被重定向到共享盘 |

## 进阶方向

1. **ETW 直采**：绕开 EVTX 落盘，直接订阅 `Microsoft-Windows-PowerShell` provider（GUID `{A0C1853B-5C40-4B15-8766-3CF1C58F985A}`）的事件，理解"日志被清但 ETW 已被消费"的时间差。
2. **WDAC 与 PS 策略的关系**：读 App Control for Business 的策略格式，搞清 `Enabled:UMCI` 如何同时驱动 CLM 与脚本块日志，比研究单点绕过更有价值。
3. **PS7 的策略继承**：对比 `powershell.exe` 与 `pwsh.exe` 读取策略的代码路径（`SystemPolicy` 类），确认哪些机器级策略对 PS7 无效。
4. **事件取证**：用 Chainsaw/DeepBlueCLI 的 Sigma 规则反推检测逻辑，再回头评估自己的执行链在哪些规则下必然命中。

## 参考来源

- [about_Logging_Windows — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) （访问于 2026-12-13）
- [about_Language_Modes — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes) （访问于 2026-12-13）
- [App Control for Business overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol) （访问于 2026-12-13）
- [Just Enough Administration (JEA) overview](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/overview) （访问于 2026-12-13）
- [Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-audit) （访问于 2026-12-13）
- [about_Execution_Policies — Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies) （访问于 2026-12-13）
- [Sysmon — Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [DeepBlueCLI — SANS](https://github.com/sans-blue-team/DeepBlueCLI) （访问于 2026-12-13）
- [Chainsaw — WithSecure Labs](https://github.com/WithSecureLabs/chainsaw) （访问于 2026-12-13）
