---
title: "CTF Reverse - PowerShell Runspace 内存执行"
categories: ["reverse"]
topics:
  - "Runspace 与 Pipeline 的对象模型"
  - "4104 脚本块日志的捕获边界"
  - "AMSI 对内存执行的可见性"
  - "Add-Type 与反射加载的落地差异"
  - "宿主选择与语言模式约束"
signals:
  - "非 powershell.exe/pwsh 进程加载了 System.Management.Automation.dll"
  - "Microsoft-Windows-PowerShell/Operational 出现 4104，但 400/403 引擎事件缺失"
  - "进程加载 amsi.dll 却没有任何命令行或脚本文件痕迹"
  - "PowerShell 进程拉起 csc.exe，或 %TEMP% 出现随机命名的 .cs/.dll"
  - "命令行含 -EncodedCommand，而 4104 记录的是解码后的脚本文本"
  - "4103 模块日志显示 Import-Module，但没有交互式会话或转录文件"
  - "powershell.exe 的父进程是 Office/浏览器/服务宿主等异常父进程"
  - "存在 Enter-PSHostProcess 的命名管道连接，跨进程复用 Runspace"
load_when: "目标出现无文件的 PowerShell 执行、4104/AMSI 事件与进程模块不一致，或需要判断 Runspace/Add-Type 路径在目标版本上的检测面时加载本文。"
---

# CTF Reverse - PowerShell Runspace 内存执行

> **适用版本**：Windows 11 24H2（26100）；Windows PowerShell 5.1（.NET Framework 4.8.1）与 PowerShell 7.4 LTS/7.5 主线（7.6 以官方发布为准）
> **最后更新**：2026-12-14
> **覆盖**：Runspace 对象模型、4104/4103 日志关系、AMSI 可见性、Add-Type/反射加载差异、宿主与语言模式约束；不覆盖 PowerShell 语法基础与具体 C2 框架
> **参考**：Microsoft PowerShell Hosting Quickstart、about_Logging_Windows、AMSI 文档、MITRE ATT&CK T1059.001
> **边界**：与 `knowledge/forensics-powershell-logging-evasion.md` 的分工：该文讲日志通道、GPO 与事件字段全集，本文只讲“Runspace 内存执行”这一路径如何被看见、哪里仍有缺口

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

Runspace 的关键特征是“PowerShell 引擎在进程内，但没有 powershell.exe 的命令行”。判断顺序是：先看日志策略是否开启，再看宿主进程是否加载 SMA，最后用 4104/AMSI 把“执行了什么”补上。

1. **非 powershell/pwsh 进程加载 `System.Management.Automation.dll`** → 进程内托管了 PowerShell 引擎 → `Get-Process | ForEach { $_.Modules | ? ModuleName -eq 'System.Management.Automation.dll' }`，注意受保护进程读不到模块。
2. **4104 有脚本块文本，400/403 却没有配对** → 引擎不是通过 `powershell.exe` 正常启停，而是宿主内创建 Runspace → 用 4104 的 `ScriptBlock ID` 与进程创建时间对齐。
3. **4104 的文本与命令行 `-EncodedCommand` 不一致** → 4104 记录的是解码后的脚本，编码参数只是传输层 → 以 4104 为准做 IOC 提取。
4. **`amsi.dll` 已加载但 Defender 无 1116/1117** → AMSI 会话存在但内容未被判恶意，或宿主未注册 provider → 查 `Microsoft-Windows-Windows Defender/Operational` 的时间窗。
5. **PowerShell 进程拉起 csc.exe** → `Add-Type -TypeDefinition` 走 CodeDom 编译，不是纯内存 → Procmon 过滤 `csc.exe` 与 `%TEMP%` 写入。
6. **`%TEMP%` 出现随机命名 `.cs`/`.dll`/`.pdb`** → Add-Type 的编译中间产物（是否保留取决于版本与参数）→ `Get-ChildItem $env:TEMP -Filter *.cs | Sort LastWriteTime -Desc`。
7. **4103 有 `Import-Module` 但没有转录文件** → ModuleLogging 开启、Transcription 未开 → 分别查三个策略注册表键，不要合并判断。
8. **`Enter-PSHostProcess`/`Debug-Runspace` 的命名管道连接** → 复用另一个进程的 Runspace，跨进程执行 → 查 `\\.\pipe\` 下的 PS 相关管道与 4104 的进程归属。
9. **父进程异常（Office、浏览器、服务宿主）** → 白进程被用作 PowerShell 宿主，命令行不可见 → 看进程树与模块加载时间，而非只看进程名。

## 核心知识点

### Runspace 与 Pipeline 的对象模型

PowerShell 引擎的核心对象是 `Runspace`（执行上下文）与 `Pipeline`（命令序列）。宿主进程通过 `RunspaceFactory.CreateRunspace(InitialSessionState)` 建 Runspace，`Open()` 后把 `PowerShell` 实例绑上去，再 `AddScript`/`AddCommand` 并 `Invoke()`。整个过程不经过 `powershell.exe` 的命令行解析，因此进程创建事件里看不到 `-Command`。

```csharp
// 只示意对象关系，不是完整宿主
var iss = InitialSessionState.CreateDefault2();
using (var rs = RunspaceFactory.CreateRunspace(iss)) {
    rs.Open();
    using (var ps = PowerShell.Create()) {
        ps.Runspace = rs;
        ps.AddScript("Get-Process | Measure-Object");  // 脚本块在此编译
        var result = ps.Invoke();
    }
}
```

三个容易混淆的点。其一是 `CreateDefault2()` 与 `CreateDefault()` 的差别：前者只加载 Microsoft.PowerShell.Core 的最小会话状态，后者加载完整模块，检测面上“加载了哪些模块”不同。其二是 `RunspacePool`：它复用 Runspace 并发执行，4104 里的 ScriptBlock ID 会分散到多个 Runspace，关联时要按 `RunspaceId` 而非进程。其三是 `InitialSessionState.ImportPSModule`：模块在 Open 时加载，4103 会留下 Import-Module 记录，即使没有交互式会话。

在非 PowerShell 进程里托管引擎，需要加载 `System.Management.Automation.dll`。Framework 版位于 GAC（`GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35`），PS7 版位于 `$PSHOME`。这个 DLL 的加载是“进程内有 PowerShell”的最直接证据，比进程名可靠。

### 4104/4103/400 的关系

4104 是 ScriptBlock 日志：策略 `EnableScriptBlockLogging=1` 时，引擎在脚本块编译/调用时把文本写入 `Microsoft-Windows-PowerShell/Operational`，多段文本用 `MessageNumber`/`MessageTotal` 拼接。它对 `AddScript`、`Invoke-Expression`、`-EncodedCommand` 一视同仁——记录的是引擎看到的文本，不是命令行原文。未开启策略时（客户端默认关闭，企业常经 GPO 开启）没有任何 4104。

4103 是 ModuleLogging 的管线执行明细，记录模块、命令与参数；它比 4104 更“结构化”，但只覆盖已加载模块的命令。400/403 是引擎启停事件，正常 `powershell.exe` 会话会成对出现；宿主内 Runspace 往往没有这对事件，这正是 Triage 里的关键差异。

```powershell
# 按 ScriptBlock ID 聚合多段 4104
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 500 |
  Where-Object Id -eq 4104 |
  ForEach-Object { [xml]$x = $_.ToXml(); [pscustomobject]@{
      Time = $_.TimeCreated
      ScriptBlockId = $x.Event.EventData.Data[2].'#text'
      Text = $x.Event.EventData.Data[0].'#text' } }
```

策略位置固定在 `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`（另有 `ModuleLogging`、`Transcription` 两个同级键）。判断“有没有日志”先读这三个键，再看事件；只查事件会把“策略没开”误判成“技术免杀”。

### AMSI 对 Runspace 的可见性

AMSI 是进程内的扫描接口：`amsi.dll` 被加载后，引擎把待执行内容交给已注册的 provider（Defender 等）。Runspace 走的是同一套引擎，因此 `AddScript`/`Invoke-Expression` 的内容在交给解释器前会经过 AMSI 回调；这也是为什么“内存执行”不等于“AMSI 不可见”。

但可见性有前提：宿主进程必须加载 `amsi.dll` 并初始化 AMSI 会话。若宿主是自实现的 .NET 程序，SMA 初始化时通常会触发加载；若进程禁止/失败初始化，则没有扫描。另一个变量是 provider 注册状态与 Defender 版本，因此“同一段脚本在 A 机被拦、B 机通过”很常见。

公开的 AMSI 绕过（改 `amsiInitFailed`、patch `AmsiScanBuffer` 等）属于已广泛检测的形态，本文不给出字节串；只提示验证方法：看进程是否加载 `amsi.dll`、`AmsiScanBuffer` 是否被改成跳转、以及 Defender 1116/1117 是否缺失。2024 年后这些改动本身就会触发 EDR 告警（具体版本未逐版验证）。

### Add-Type 与反射加载的落地差异

`Add-Type -TypeDefinition` 在 Windows PowerShell 5.1 上走 CodeDom：通常会拉起 `csc.exe` 子进程，并在 `%TEMP%` 留下临时 `.cs`/`.dll`（是否清理取决于版本与参数，需在目标环境实测）。这意味着“Add-Type 是纯内存”的说法不成立：Sysmon 事件 1（csc.exe）与 11（临时文件）都能看到。

PowerShell 7 改用 Roslyn 在进程内编译，临时文件与子进程行为不同；同一段脚本在 5.1 与 7.x 上的取证结果可能完全相反。另一个路径是 `[System.Reflection.Assembly]::Load(byte[])`：它不经过编译器，直接把程序集字节交给 CLR，落地痕迹最少，但会触发 CLR 的 AssemblyLoad 事件（见 CLR Hosting 卡）。

```powershell
# 只做体检：看当前会话里 Add-Type 留下的程序集与临时目录
[AppDomain]::CurrentDomain.GetAssemblies() |
  Where-Object { $_.IsDynamic -or $_.Location -like '*Temp*' } |
  Select-Object FullName, Location
```

判断“用了哪条路”不要只看脚本，要看进程树与文件：csc.exe 子进程指向 Add-Type；无子进程但有 `Assembly.Load` 调用栈指向反射；两者都没有而 4104 有文本，说明是纯脚本解释执行。

### 宿主选择与语言模式约束

常见宿主有三类：`powershell.exe`/`pwsh` 自身（有命令行，最容易被进程审计抓）；自定义 .NET 程序（加载 SMA，命令行干净）；合法工具进程（InstallUtil、msbuild 等，白名单宿主）。宿主选择直接决定进程创建事件长什么样，但不决定 4104——只要策略开启，脚本块文本照样落日志。

语言模式是另一层约束。AppLocker/WDAC 可把会话压到 ConstrainedLanguage，此时 `Add-Type`、任意 .NET 方法调用、`[Ref].Assembly` 之类路径会被拦；`$ExecutionContext.SessionState.LanguageMode` 可读当前模式。`__PSLockdownPolicy` 环境变量是 WDAC 的锁定开关之一。检测上，“进程是 FullLanguage 且加载了 SMA 但父进程可疑”比“进程名是 powershell”更有意义。

```powershell
$ExecutionContext.SessionState.LanguageMode
[Environment]::GetEnvironmentVariable('__PSLockdownPolicy', 'Machine')
```

### 时效性：当前版本窗口与失效分层

- **依赖窗口**：Windows PowerShell 5.1 随 Windows 11 26100 提供，仅安全修复；PowerShell 7.4 LTS（2023-11）与 7.5（2025-01）为当前主线；Runspace API 自 5.1 起未变。
- **当前状态**：Runspace 内存执行“可用”，它不是漏洞而是公开 API；4104 覆盖“条件可用”（取决于策略是否开启）；AMSI 覆盖“条件可用”（取决于宿主是否初始化与 provider 版本）；“不落 .ps1 就无痕”已失效。
- **失效原因**：企业 GPO 普遍开启 ScriptBlockLogging 后，`AddScript` 文本会落 4104；Defender 的 AMSI 与 ASR 规则（如“阻止可能混淆的脚本”）把检测点前移到内容层；WDAC/ConstrainedLanguage 在高安全基线里限制反射与 `Add-Type`。
- **近 24 个月变化（2024–2026）**：PowerShell 7.4/7.5 继续推进，5.1 行为冻结；微软持续更新 AMSI 签名与 ASR 规则；EDR 更常同时订阅 4104、AMSI 与模块加载，三者交叉后“无命令行”不再是盲区（覆盖率随产品与策略变化，未逐版本验证）。
- **检测面残留**：即便 4104 被策略关闭，进程加载 SMA/amsi、CLR AssemblyLoad、临时文件与网络行为仍可组合出证据链；反过来，只有 4104 而没有进程/模块上下文，也可能是别的进程写入的日志，需按 `ScriptBlock ID` 关联。

## 攻击链与解题流程

### Step 1：确认日志策略与事件通道

**目的**：先判断“能看到什么”，避免把策略缺失误判为技术绕过。

**命令**：
```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' | Select LogName, IsEnabled, RecordCount
```

**失败分支**：注册表键不存在说明策略未下发；事件日志被清（1102）或轮转，改用集中式日志/EDR 遥测；PS7 与 5.1 通道不同，分别查。

### Step 2：判定宿主与执行路径

**目的**：区分 `powershell.exe`、自定义 .NET 宿主、白名单工具宿主，决定后续取证面。

**命令**：
```powershell
Get-CimInstance Win32_Process | Where-Object {
  $_.CommandLine -match 'powershell|pwsh' -or $_.Name -match 'InstallUtil|msbuild'
} | Select ProcessId, ParentProcessId, Name, CommandLine
```

**失败分支**：命令行被清空或进程已退出，转用 Sysmon 事件 1 的历史与 4104 的进程上下文；模块列表读不到时用 pe-sieve 的内存模块扫描。

### Step 3：用 4104/4103 还原脚本内容

**目的**：把“执行了什么”从日志里还原，拿到 IOC 与下一阶段地址。

**命令**：
```powershell
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104
} -MaxEvents 200 | ForEach-Object {
  [xml]$x = $_.ToXml()
  [pscustomobject]@{ Time=$_.TimeCreated; Id=$x.Event.EventData.Data[2].'#text';
                     Text=$x.Event.EventData.Data[0].'#text' }
} | Format-List
```

**失败分支**：文本被分片（`MessageTotal>1`）时按 `ScriptBlock ID` 聚合；只有 4103 没有 4104，说明 ScriptBlockLogging 未开而 ModuleLogging 开了，改用命令参数还原。

### Step 4：内存与进程取证

**目的**：确认 Runspace 是否仍在进程内、是否加载了额外程序集。

**命令**：
```text
pe-sieve /pid <pid> /out .\dump
# 或
procdump -ma <pid> proc.dmp
strings -a -el proc.dmp | findstr /i "System.Management.Automation"
```

**失败分支**：进程已退出，转用 ETW/WER 留下的 dump 或 EDR 的内存遥测；dump 太大时先按模块基址裁剪 `System.Management.Automation` 附近区域。

### Step 5：归因并固化检测

**目的**：把策略状态、4104 文本、AMSI 事件与进程模块拼成时间线，形成可回归规则。

**命令**：
```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 100 |
  Where-Object Id -in 1116,1117 | Select TimeCreated, Id, Message
Get-AuthenticodeSignature .\host.exe | Format-List Status
```

**失败分支**：AMSI 无事件且确认 `amsi.dll` 已加载，说明内容未命中签名，不能据此判“绕过”；改用 4104 文本做静态规则，并标注“仅检测面”。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| `PowerShell.Create()` + `AddScript` | 已有 SMA 宿主 | 最直接，4104 记录文本 | 宿主必须加载 SMA；AMSI 可见 |
| `RunspacePool` 并发 | 需要并行执行 | Runspace 复用，事件分散 | 按 RunspaceId 关联；资源占用高 |
| `InitialSessionState.CreateDefault2()` | 想减小加载面 | 只加载 Core 模块 | 模块日志更少，但 4104 仍在 |
| 自定义 .NET 宿主 | 需要无命令行 | 进程名干净，需自带 SMA | 模块加载与 CLR ETW 暴露 |
| PS7 + Microsoft.PowerShell.SDK | 跨平台/新版 | Roslyn 编译，临时文件少 | 与 5.1 取证结果不同 |
| `Add-Type -TypeDefinition` | 需要 C# 能力 | 5.1 拉起 csc.exe，留临时文件 | 进程树与 %TEMP% 可查 |
| `[Assembly]::Load(byte[])` | 已有程序集字节 | 不经编译器，落地最少 | CLR AssemblyLoad 事件可见 |
| `Invoke-Expression` 拼接 | 纯脚本场景 | 仍走引擎，4104 记录拼接后文本 | 混淆只增加阅读成本 |
| `-EncodedCommand` 子进程 | 需要独立进程 | 命令行有编码串，4104 记录解码文本 | 进程创建事件直接暴露 |
| `Enter-PSHostProcess` 复用 | 目标已有 PS 进程 | 跨进程复用 Runspace，无新进程 | 命名管道与 4104 归属可查 |

## 工具与脚本模板

- **Sysmon**：事件 1（进程创建，含命令行）、7（镜像加载）、11（文件写入），是 Runspace 宿主的基础时间线。
- **Process Explorer**：看进程的模块与环境块，确认 SMA、amsi.dll 是否加载。
- **Process Monitor**：过滤 `csc.exe`、`%TEMP%`、`System.Management.Automation.dll`，验证 Add-Type 落地。
- **API Monitor**：抓 `AmsiScanBuffer`、`Assembly.Load`、`CreateProcessW`，看调用栈。
- **logman / wpr**：订阅 `Microsoft-Windows-PowerShell` 与 `Microsoft-Windows-DotNETRuntime`，补事件日志之外的 ETW。
- **Get-WinEvent**：按 `FilterHashtable` 精确取 4104/4103/400/403，支持 XPath 过滤。
- **EvtxECmd**：批量解析 EVTX，适合把 4104 拉平成 CSV 做统计。
- **Chainsaw / Hayabusa**：基于 Sigma 的 EVTX 狩猎，快速筛“无 400/403 的 4104”。
- **Sigma**：写检测规则（如“非 powershell 进程加载 SMA”），跨 SIEM 复用。
- **pe-sieve**：扫进程内存中的 PE/脚本片段，确认是否有额外程序集。
- **dnSpy / ILSpy**：反编译宿主 EXE，确认是否引用 `System.Management.Automation`。
- **Frida**：hook `AmsiScanBuffer`/`Assembly.Load` 打印参数（实验环境）。
- **PowerShell 7**：用 `pwsh -NoProfile` 复现 7.x 行为，与 5.1 对照。

```powershell
# runspace-audit.ps1 —— 只读审计：日志策略、近期 Runspace 事件、可疑宿主进程
# 用法: powershell -NoProfile -ExecutionPolicy Bypass -File .\runspace-audit.ps1
param([int]$Days = 1)

$ErrorActionPreference = 'Continue'
$out = [ordered]@{}

# 1) 三个日志策略键（未配置即默认关闭）
$paths = @{
    ScriptBlock = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    Module      = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    Transcript  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
}
foreach ($k in $paths.Keys) {
    $p = Get-ItemProperty -Path $paths[$k] -ErrorAction SilentlyContinue
    if ($null -eq $p) {
        $out["Policy_$k"] = '未配置（默认关闭）'
    } else {
        $v = $p.PSObject.Properties | Where-Object { $_.Name -like 'Enable*' } | Select-Object -First 1
        $out["Policy_$k"] = if ($v) { "$($v.Name)=$($v.Value)" } else { '键存在但无 Enable* 值' }
    }
}

# 2) 近 N 天的 4104/4103/400/403 计数
$since = (Get-Date).AddDays(-$Days)
$ev = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    Id        = 4104, 4103, 400, 403
    StartTime = $since
} -ErrorAction SilentlyContinue
$out['Events'] = if ($ev) {
    ($ev | Group-Object Id | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
} else { '无（策略未开或日志已轮转）' }

# 3) 非 powershell/pwsh 进程加载 SMA 的宿主（受保护进程会漏检）
$suspect = foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
    if ($p.ProcessName -in @('powershell', 'pwsh')) { continue }
    try {
        $m = $p.Modules | Where-Object { $_.ModuleName -eq 'System.Management.Automation.dll' }
        if ($m) { [pscustomobject]@{ Pid = $p.Id; Name = $p.ProcessName } }
    } catch { }
}
$out['SuspectHosts'] = if ($suspect) {
    ($suspect | ForEach-Object { "$($_.Pid):$($_.Name)" }) -join ', '
} else { '未发现（受保护进程或位数不符可能漏检）' }

$out.GetEnumerator() | ForEach-Object { '{0,-22} {1}' -f $_.Key, $_.Value }
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 4104 里没有 `AddScript` 的内容 | ScriptBlockLogging 未开或日志已轮转 | 读 `ScriptBlockLogging` 键，查日志 `RecordCount` 与 1102 |
| 进程有 SMA 但没有 4104 | 只是加载了程序集，未执行脚本块 | 查 CLR AssemblyLoad 与 ETW，或看是否只初始化了 Runspace |
| 以为 Add-Type 纯内存 | 5.1 走 CodeDom，会拉 csc.exe/临时文件 | Procmon 过滤 `csc.exe` 与 `%TEMP%` |
| 4104 的 ScriptBlock ID 对不上进程 | RunspacePool 复用，日志按 Runspace 归属 | 按 `RunspaceId`/时间窗聚合，而非只按 PID |
| `amsi.dll` 已加载却没有扫描事件 | 内容未命中签名，或宿主初始化失败 | 用已知测试串做阳性对照，确认 provider 工作 |
| 5.1 的结论套到 PS7 上 | 两者日志通道与编译路径不同 | 分别在 5.1 与 7.x 复现，记录版本 |
| `-EncodedCommand` 被当成“加密传输” | 4104 记录解码后的文本 | 直接看 4104，不要只看命令行 |
| 受保护进程读不到模块便判“无 SMA” | 权限/位数限制导致枚举失败 | 用管理员 + 同位数进程，或 EDR 遥测 |

## 进阶方向

- 4104 与 AMSI 事件的时序关联能否稳定定位“内容在内存中被二次解码”的时点（未验证）。
- PS7 与 5.1 在 ScriptBlockLogging 字段上的差异，需要按版本抓样本对照（未验证）。
- `Enter-PSHostProcess` 命名管道的可观测性在不同 Windows 版本上的差异（未验证）。
- WDAC/ConstrainedLanguage 对 `Assembly.Load(byte[])` 的实际拦截边界（未验证）。
- 自实现 .NET 宿主未初始化 AMSI 时，Defender 是否仍能通过其他层看到脚本内容（未验证）。

## 参考来源

- [Windows PowerShell Host Quickstart](https://learn.microsoft.com/en-us/powershell/scripting/developer/hosting/windows-powershell-host-quickstart) （访问于 2026-12-14）
- [RunspaceFactory Class](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.runspacefactory) （访问于 2026-12-14）
- [about_Logging_Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows) （访问于 2026-12-14）
- [How AMSI Helps](https://learn.microsoft.com/en-us/windows/win32/amsi/how-amsi-helps) （访问于 2026-12-14）
- [about_Language_Modes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes) （访问于 2026-12-14）
- [PowerShell GitHub Repository](https://github.com/PowerShell/PowerShell) （访问于 2026-12-14）
- [MITRE ATT&CK T1059.001: PowerShell](https://attack.mitre.org/techniques/T1059/001/) （访问于 2026-12-14）
- [Event Tracing for Windows](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) （访问于 2026-12-14）
