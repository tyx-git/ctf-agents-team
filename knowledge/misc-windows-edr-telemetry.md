---
title: "CTF Misc - Defender/EDR 遥测位与规避取舍"
categories: ["misc"]
topics:
  - "Defender 五层扫描面"
  - "WdFilter minifilter 高度"
  - "ETW-TI provider GUID"
  - "Sysmon 1/3/7/8/10/11/13/22"
  - "4688 与 4104 的启用前提"
  - "遥测缺口与规避代价表"
signals:
  - "Get-MpComputerStatus 的 AMRunningMode 返回 Normal、Passive 或 EDR Block Mode"
  - "fltmc filters 列表中出现 WdFilter，Altitude 为 328010"
  - "wevtutil gl Security 显示 maxSize 为 20971520 且 retention 为 false"
  - "auditpol /get /category:* 中 Process Creation 为 No Auditing"
  - "logman query -ets 里没有 EventLog-Microsoft-Windows-Sysmon/Operational 会话"
  - "Microsoft-Windows-Windows Defender/Operational 出现 5001 或 5007 事件"
  - "sysmon64 服务不存在，或 sysmon -c 输出为空配置"
  - "Set-MpPreference 修改实时保护返回 0x80070005 且 Get-MpPreference 值未变"
load_when: "需要评估目标机器的可观测面、决定先降噪还是换执行链时加载；也可用于自查实验机的日志与 ETW 覆盖是否足以复现检测"
---

# CTF Misc - Defender/EDR 遥测位与规避取舍

> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/24H2（26100）；Defender 平台 4.18.x，Sysmon 15.x；对照 Ubuntu 22.04/24.04 的 auditd 与 eBPF 覆盖
> **最后更新**：2026-12-13
> **覆盖**：Defender 的五层扫描面、内核回调与 ETW-TI 的不可关闭性、4688/4104 与 Sysmon 的字段差异、遥测缺口的四种成因、规避手段的代价表与五分钟自查
> **参考**：Microsoft Learn 的 AMSI/ETW 文档、Sysmon 官方事件表、MITRE ATT&CK T1562.001 与 T1562.006、sysmon-modular 与 Sigma 规则集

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

判断一台 Windows 主机的可观测面，不能只看“装没装杀软”。真正的判据是四层是否同时在线：应用层（AMSI）、用户态日志（4104/4688）、内核回调与 ETW-TI、文件与网络 minifilter。缺任何一层，可用的执行面都会不同。下表按“先看什么”排序。

| 观察点 | 含义 | 下一步 |
|---|---|---|
| `AMRunningMode=Normal` 且 `RealTimeProtectionEnabled=True` | Defender 主动模式，AMSI + 行为监控 + 云判定全开 | 按最强假设规划，任何落地即扫描 |
| `AMRunningMode=Passive` | 第三方 AV 注册后 Defender 退居被动，只做定期扫描 | 不要误判成“已关闭”，行为监控可能仍在 |
| `AMRunningMode=EDR Block Mode` | 被动模式但仍按 EDR 策略阻断（2022 后常见） | 防御强度接近主动模式，需按 Normal 处理 |
| `fltmc filters` 有 `WdFilter`，Altitude 328010 | 文件 minifilter 在位，`IRP_MJ_CREATE` 会被扫 | 落地文件必然过引擎，考虑内存执行或白名单路径 |
| `auditpol` 的 Process Creation 为 `Success` | 4688 有记录 | 再查命令行是否被包含（默认不包含） |
| `logman query -ets` 无 Sysmon 会话 | 无进程/网络/映像加载细粒度遥测 | 只有 4688 与 Defender 自身日志可依赖 |
| `wevtutil gl Security` 的 `maxSize` 仅 20 MB | 高频事件会快速覆盖，攻击窗口记录可能已滚掉 | 检查是否有 WEF 转发到收集器 |
| `Microsoft-Windows-PowerShell/Operational` 被禁用 | 4104 缺失，脚本内容不可见 | 但 AMSI 仍在进程内扫描脚本 |
| ETW 会话含 `Microsoft-Windows-Threat-Intelligence` | EDR 在用内核遥测，用户态补丁无效 | 放弃“关日志”路线，转向降噪或换执行面 |
| `Get-MpComputerStatus` 的 `IsTamperProtected=True` | 篡改防护开启，改 Defender 配置会被回滚 | 不要尝试 `Set-MpPreference`，会留下 5007 |

快速判定：先 `Get-MpComputerStatus` 看模式，再 `fltmc filters` 看内核层，最后 `logman query -ets` + `auditpol` 看日志层。三层都有 → 按“全遥测”规划；缺 Sysmon 且缺 4688 命令行 → 可观测面主要剩下 Defender 的检测事件与网络侧。

## 核心知识点

### Defender 的五个扫描面与各自触发时机

**AMSI** 是进程内组件，`amsi.dll` 被 PowerShell、.NET CLR、VBScript/JScript 宿主、Office VBA 加载；脚本在**执行前**以明文缓冲送 `AmsiScanBuffer`，因此编码命令、`-EncodedCommand`、字符串拼接在解码后仍会被扫。它只覆盖“进程内脚本内容”，对原生 PE 的机器码无感。

**ETW 消费**是第二层：Defender 订阅 `Microsoft-Windows-Threat-Intelligence`、`Microsoft-Antimalware-Scan-Interface` 以及内核进程/映像 provider。这一层看到的是行为序列而不是文件内容，因此对无文件、反射加载、跨进程操作更敏感。

**内核 minifilter** 是 `WdFilter.sys`，Altitude `328010`，挂在 `IRP_MJ_CREATE`、`IRP_MJ_WRITE`、`IRP_MJ_SET_INFORMATION` 上。它决定“写盘即扫描”，也决定了对 `FILE_ATTRIBUTE_DEVICE`、命名管道、`\Device\NamedPipe\` 的可见性。`fltmc filters` 能确认它是否加载。

**内存扫描**由 `MpEngine.dll` 承担，触发点有三类：进程创建时的首次扫描（内核回调触发）、定时全盘/快速扫描（`MpCmdRun.exe -Scan -ScanType 1/2/3`）、以及行为监控判定可疑后的按需扫描。它扫描的是私有可执行页与模块间空洞，这也是 sleep 混淆要对抗的主要对手。

**云判定（MAPS）** 在本地引擎给出“未知”时把元数据（文件哈希、PE 头特征、部分内容）送云端；`SubmitSamplesConsent` 决定是否上传样本本体。它的延迟是秒级，因此“落地即执行”的窗口比“落地后等待”更小，但断网环境会直接失效。

### 内核回调与 ETW-TI：用户态为什么关不掉

EDR 的内核侧通常注册五类回调：`PsSetCreateProcessNotifyRoutineEx`（进程创建/退出，可阻止）、`PsSetCreateThreadNotifyRoutine`（线程）、`PsSetLoadImageNotifyRoutine`（映像映射）、`ObRegisterCallbacks`（句柄操作，常用 `OB_OPERATION_HANDLE_CREATE` 做句柄剥离）、`CmRegisterCallbackEx`（注册表）。这些回调由内核在对象管理器路径上调用，用户态没有任何 API 能注销别人的回调。

ETW-TI（Threat Intelligence）是同一思路的日志面：provider GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`，覆盖 `KERNEL_THREATINT_TASK_ALLOCVM`、`KERNEL_THREATINT_TASK_PROTECTVM`、`KERNEL_THREATINT_TASK_MAPVIEW`、`KERNEL_THREATINT_TASK_QUEUEUSERAPC`、`KERNEL_THREATINT_TASK_SETCONTEXT`、`KERNEL_THREATINT_TASK_READVM`、`KERNEL_THREATINT_TASK_WRITEVM` 等事件，载荷里带源/目标 PID、目标地址、保护属性与调用栈。

关键点：该会话只能由内核组件通过 `EtwpStartTrace` 开启。用户态 `StartTrace` 指定该 provider 会返回 `ERROR_ACCESS_DENIED`（5），`logman start` 同样失败。这意味着常见的“inline patch `ntdll!EtwEventWrite`”只对用户态 provider 有效，对 TI 完全无效——补丁打完后 `Get-WinEvent` 里看不到事件，但 EDR 后台照样收到内核事件。

### 审计策略：4688 与 Sysmon 1 的字段对照

4688 与 Sysmon 事件 1 都记录进程创建，但字段与前提差异很大，误判常出在这里。

| 字段 | 4688（Security） | Sysmon 1 |
|---|---|---|
| 命令行 | 仅当 `ProcessCreationIncludeCmdLine_Enabled=1` 时存在，否则为空 | 始终记录 `CommandLine` |
| 父进程 | `Creator Process Name` + `Creator Process ID`（Win10 起） | `ParentImage` + `ParentCommandLine` + `ParentProcessId` |
| 映像哈希 | 无 | `Hashes`（可配 `MD5,SHA256,IMPHASH`） |
| 完整性级别 | `Mandatory Label\...` | `IntegrityLevel` |
| 登录会话 | `SubjectLogonId` | `LogonId` |
| 用户 | `SubjectUserName`/`SubjectDomainName` | `User` |

开启 4688 需要两条策略同时到位：`Advanced Audit Configuration > Detailed Tracking > Audit Process Creation` 设为 Success，以及 `Administrative Templates > System > Audit Process Creation > Include command line in process creation events` 启用（落盘为注册表 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit` 下的 `ProcessCreationIncludeCmdLine_Enabled=1`）。只开前者时命令行字段是 `<null>`，很多“为什么没看到命令行”的问题都是这个原因。

PowerShell 侧另有两层：`Microsoft-Windows-PowerShell/Operational` 的 4104（ScriptBlock 日志，需 `ScriptBlockLogging` 策略）记录**解码后**的脚本文本；4103（ModuleLogging）记录管道输入输出。4104 与 AMSI 相互独立——关掉 AMSI 不会让 4104 消失，反之亦然，这是评估时最容易搞错的一点。

### 遥测缺口的四种成因

| 成因 | 具体表现 | 攻击方能否利用 | 检测方如何补 |
|---|---|---|---|
| 未启用 | 工作站默认不开 Process Creation；4104 需 GPO | 能，4688/4104 直接缺失 | 基线策略 + 定期 `auditpol` 取证 |
| 被禁用 | 服务停止、日志被 `wevtutil sl /e:false` 关闭 | 能，但留下 4688 与 1102 | 服务状态告警 + 日志转发 |
| 容量与轮转 | `maxSize` 20 MB、`retention=false`，高频事件覆盖旧记录 | 能，攻击窗口记录可能已被冲掉 | WEF 转发到收集器，本地只作缓冲 |
| 未部署采集器 | 无 Sysmon、无 EDR Agent、只采 Security 日志 | 能，进程/网络/映像加载细节全无 | 补 Sysmon 15.x + 合理配置 |

第四类最常见也最致命：只有 Security 日志时，能看到进程创建与登录，但看不到网络连接（5156 依赖筛选平台审计且默认关闭）、映像加载、注册表写入、命名管道。攻击链里凡是“不落新进程”的动作（注入、反射加载、注册表持久化）在这类环境里几乎不可见。

### 规避取舍的代价表

| 手段 | 需要的权限 | 留下的新遥测 | 失效条件 |
|---|---|---|---|
| 停 Sysmon 服务 | 管理员 | 7036/7045、Sysmon 事件 4（服务状态变化）、`sc stop` 的 4688 | 服务被 EDR 守护或被配置为不可停 |
| 清空 Security 日志 | 管理员 | 事件 1102（审计日志被清除） | 1102 被实时转发，等于自曝 |
| 停 ETW 会话 | `SeSystemProfilePrivilege` | `logman stop` 的 4688 | TI 会话不可从用户态停止 |
| 关实时保护 | 管理员 + 关闭 Tamper Protection | 5001/5007，策略回滚 | 云端策略秒级回滚，且留 5007 |
| 换执行面（LOLBAS/签名二进制） | 无 | Sysmon 1/7 依然记录，命令行异常 | 父进程链与参数被规则命中 |
| 内核驱动摘回调 | 管理员 + 可加载签名驱动 | 7045、Sysmon 6、CodeIntegrity 3004/3033 | HVCI 开启或驱动在黑名单 |

这张表的核心结论：**没有“零成本”的关日志手段**。每一次关闭动作本身都会产生一条比原事件更显眼的事件——1102、5007、7045、Sysmon 4 都是高置信度告警源。因此工程上的最优解通常是“降噪 + 换执行面”，而不是“关日志”。

### 五分钟自查：这台机器到底能看见什么

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode,RealTimeProtectionEnabled,
  BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion
fltmc filters | Select-String 'WdFilter|FileInfo|bindflt'
auditpol /get /category:* | Select-String 'Process Creation|Logon|Object Access'
wevtutil gl Security | Select-String 'maxSize|retention|autoBackup'
logman query -ets | Select-String 'Sysmon|Threat-Intelligence|EventLog'
(Get-Service sysmon64 -ErrorAction SilentlyContinue).Status
Get-WinEvent -ListLog 'Microsoft-Windows-Windows Defender/Operational' |
  Select-Object LogName,IsEnabled,MaximumSizeInBytes,RecordCount
```

判读顺序：`AMRunningMode` 决定强度；`fltmc` 决定文件落地面；`auditpol` 与 `wevtutil` 决定日志面；`logman` 决定是否有 ETW-TI。四项都拿到后，再谈“用什么执行面”。

### 检测侧：遥测被篡改的痕迹

日志被清 → 1102，且清除动作本身在 Security 日志里带执行者账户；服务被停 → 7036（状态变化）与 7045（新服务）成对出现；Sysmon 被停 → Sysmon 事件 4 明确写“state changed to stopped”。这些是“关闭动作比原事件更响”的直接体现。

ETW 被 patch 的检测不走日志，走**内存比对**：EDR 周期性把 `ntdll!EtwEventWrite` 的前 16 字节与磁盘副本或已知 stub 比对，发现 `jmp`/`ret` 立即告警；另一种是自校验——调用 `EtwEventWrite` 后立刻用 `EtwEventWriteTransfer` 或私有会话验证事件是否到达，返回值与到达状态不一致即判定被 hook。这两种手段都不依赖被篡改的日志面，因此关日志无法对抗。

Defender 配置被改 → 5007 记录“配置已更改”，且 `Get-MpPreference` 与注册表 `HKLM\SOFTWARE\Microsoft\Windows Defender\Features` 的基线不符。Tamper Protection 开启时改动会被静默回滚，回滚本身也可能写 5007。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是遥测的产生机制（AMSI 的进程内缓冲、ETW provider、minifilter altitude、内核回调）；L2 实现/库层是 Defender 的五个扫描面与 4688、4104 的具体字段前提；L3 工具/环境层是 Get-MpComputerStatus、fltmc、logman、auditpol 能读到什么；L4 题型/出题层是「四层是否同时在线」决定用哪条执行面。缺任何一层，能用的技术都不同。
- **L1｜AMSI 只覆盖进程内脚本内容**：仍然成立。amsi.dll 由 PowerShell、.NET CLR、VBScript 与 JScript 宿主、Office VBA 加载，脚本在执行前以明文送 AmsiScanBuffer，所以 -EncodedCommand 与字符串拼接在解码后仍会被扫；但它对原生 PE 的机器码无感，绕过脚本层不等于绕过机器码层。
- **L1｜ETW-TI 会话只能由内核组件开启**：仍然成立。这一路 provider 专门服务于内核威胁情报，用户态 StartTrace 指定它返回 ERROR_ACCESS_DENIED（5），logman start 同样失败；这意味着 inline patch ntdll!EtwEventWrite 只对用户态 provider 有效，补丁打完后本地看不到事件，而 EDR 后台照样收到内核事件。
- **L2｜WdFilter 的 altitude 决定「写盘即扫描」**：仍然成立。WdFilter.sys 挂在 IRP_MJ_CREATE、IRP_MJ_WRITE 与 IRP_MJ_SET_INFORMATION 上，altitude 328010，fltmc filters 能确认它是否加载；它同时决定命名管道的可见性，因此「落地文件必然过引擎」这条假设在装了 Defender 的机器上基本成立。
- **L2｜4688 与 Sysmon 1 的字段差异决定能不能看到命令行**：仍然成立。4688 的命令行只在 ProcessCreationIncludeCmdLine_Enabled=1 时存在，否则为空；Sysmon 1 始终记录 CommandLine 并带 Hashes 与 ParentCommandLine。只开审核策略不开注册表开关，是「有事件没命令行」的唯一原因，也是判断可观测面时最容易搞错的一步。
- **L2｜4104 与 AMSI 相互独立**：仍然成立。4104 记录解码后的脚本文本，需要 ScriptBlockLogging 策略；关掉 AMSI 不会让 4104 消失，反之亦然。并且 4104 只覆盖 PowerShell，cscript 与 wscript 跑的 VBScript、JScript 只剩文件创建与进程创建可见，评估脚本面时必须分开算。
- **L3｜AMRunningMode 的三个取值语义不同**：窗口收窄。Normal 是主动模式、Passive 是第三方 AV 接管后只做定期扫描、EDR Block Mode 是 2022 年后（含 2024 年起的 24H2）常见的「被动但仍阻断」；把 Passive 当关闭会导致「落地即被扫」的误判（「关 AMSI 即全盲」的旧结论已失效），判断时同时看 BehaviorMonitorEnabled 与 1116 是否仍出现。
- **L3｜Tamper Protection 让配置修改被静默回滚**：仍然成立。IsTamperProtected=True 时 Set-MpPreference 会失败或被回滚，并留下 5007「配置已更改」；这条比「关实时保护」本身更值得关注，因为回滚与告警是自动的，不需要管理员在场。
- **L4｜题型判据：没有零成本的关日志手段**：仍然成立。停 Sysmon 留 7036 与 7045 还有 Sysmon 4、清 Security 留 1102、关实时保护留 5001 与 5007、内核摘回调留 7045 与 CodeIntegrity 3004；每一次关闭动作都产生一条比原事件更显眼的记录，所以工程上的最优解通常是降噪加换执行面，而不是关日志。
- **验证**：`Get-MpComputerStatus | Select-Object AMRunningMode,RealTimeProtectionEnabled,IsTamperProtected`、`fltmc filters | Select-String WdFilter`、`logman query -ets | Select-String 'Sysmon|Threat-Intelligence'`、`auditpol /get /category:* | Select-String 'Process Creation'` 四条各跑一次并记录输出；四项都拿到之前不要下「有没有遥测」的结论，某条报 Access is denied 本身就是该层需要更高权限的结论。

## 攻击链与解题流程

### Step 1 盘点 AV/EDR 在位与模式
**目的**：确定防御强度，避免把 Passive 当成关闭、把 EDR Block Mode 当成被动。
**命令**：

```powershell
Get-MpComputerStatus | Format-List AMRunningMode,RealTimeProtectionEnabled,BehaviorMonitorEnabled,
  OnAccessProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion,AntivirusSignatureLastUpdated
Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct |
  Select-Object displayName,productState,timestamp
fltmc filters
```

**失败分支**：`Get-MpComputerStatus` 报 `The term is not recognized` 说明 Defender 模块被移除（Server Core 或第三方 AV 彻底接管），改用 `Get-Service WinDefend` 与 `fltmc` 判断；`root\SecurityCenter2` 在 Server 版本不存在，属正常，跳过即可。

### Step 2 盘点日志与审计策略
**目的**：确认 4688 是否带命令行、4104 是否存在、Security 日志容量是否足以覆盖攻击窗口。
**命令**：

```powershell
auditpol /get /category:* | Select-String 'Process Creation|Logon/Logoff|Object Access|Policy Change'
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
  -ErrorAction SilentlyContinue | Select-Object ProcessCreationIncludeCmdLine_Enabled
wevtutil gl Security
Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' | Select-Object IsEnabled,RecordCount
wecutil gs * 2>$null | Select-String 'Subscription|Enabled'
```

**失败分支**：`auditpol` 需要管理员，普通权限返回 `Access is denied`，改用 `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"` 间接判断；`wecutil gs *` 无输出说明没有 WEF 订阅，本地日志是唯一副本（这对攻击方是好消息，对取证是坏消息）。

### Step 3 盘点 ETW 会话与 Sysmon 配置
**目的**：确定是否存在内核遥测与进程级细粒度日志，决定“关日志”路线是否值得尝试。
**命令**：

```powershell
logman query -ets
$svc = Get-CimInstance Win32_Service -Filter "Name='sysmon64'"
if ($svc) { $svc.PathName; & 'C:\Windows\sysmon64.exe' -c }
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5 |
  Select-Object Id,TimeCreated,@{n='Msg';e={$_.Message.Substring(0,80)}}
```

**失败分支**：Sysmon 服务路径被改名或用了 `SysmonDrv` 旧名时 `Get-CimInstance` 查不到，改 `Get-Service | ? Name -match 'sysmon'`；`sysmon -c` 需要与安装时相同的权限，`Access is denied` 时改读 `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters` 下的 `ConfigFile`。

### Step 4 基于代价表选择执行面
**目的**：把“能不能执行”翻译成“执行后留下什么”，选出性价比最高的一条链。
**命令**：

```powershell
$cand = @(
  [pscustomobject]@{Path='powershell -NoP -Enc'; Needs='none'; NewTelemetry='4104+AMSI+Sysmon1'},
  [pscustomobject]@{Path='rundll32 侧加载';   Needs='写目录'; NewTelemetry='Sysmon1/7'},
  [pscustomobject]@{Path='计划任务+mshta';    Needs='普通用户'; NewTelemetry='106/4698+Sysmon1'},
  [pscustomobject]@{Path='服务二进制';        Needs='管理员'; NewTelemetry='7045+4697+Sysmon1'},
  [pscustomobject]@{Path='驱动摘回调';        Needs='管理员+签名'; NewTelemetry='7045+6+CodeIntegrity'}
)
$cand | Format-Table -AutoSize
# 逐项验证可行性（示例：检查是否允许创建计划任务）
schtasks /query /tn "\Microsoft\Windows\Defrag\ScheduledDefrag" 2>&1 | Select-Object -First 3
```

**失败分支**：`schtasks /query` 返回 `Access is denied` 说明任务计划服务被策略限制，改查 `Get-Service Schedule` 与 GPO `AllowTaskScheduling`；若候选全被判死，说明环境是“管理员 + 全遥测”，只能转向不落新进程的内存执行，并接受调用栈侧的风险。

### Step 5 自测与回退验证
**目的**：在本机装上与目标同版本的 Sysmon 与配置，跑一遍自己的链，确认会产生哪些事件，而不是靠猜。
**命令**：

```powershell
# 实验机：安装 Sysmon 并加载与目标一致的配置
& 'C:\Tools\Sysmon64.exe' -accepteula -i 'C:\Tools\sysmon-config.xml'
# 触发一次候选动作后，只看最近 2 分钟的相关事件
$since = (Get-Date).AddMinutes(-2)
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=$since; Id=1,3,7,8,10,11,13
} | Select-Object Id,TimeCreated,@{n='Image';e={$_.Properties[4].Value}} |
  Format-Table -AutoSize
```

**失败分支**：`-i` 安装报 `The service is already installed` 时先 `sysmon64 -u` 卸载再装；事件查询为空但确认动作已执行，说明配置里 `Include`/`Exclude` 规则把它过滤了，`sysmon -c` 打印当前配置核对，不要用默认配置下结论。

## 常见变体与绕过

1. **停 Sysmon 服务** → 需要管理员，且服务可能被 EDR 守护 → 与主线差异：留下 7036/7045 与 Sysmon 4，成本高于收益。
2. **停 ETW 会话** → 需要 `SeSystemProfilePrivilege`，仅对用户态会话有效 → 差异：TI 会话停不掉，等于只关了“自己看得到的日志”。
3. **清空事件日志** → 管理员一条命令 → 差异：1102 是最高置信度的反取证信号，且常被实时转发。
4. **inline patch `EtwEventWrite`** → 只需进程内写权限，无需管理员 → 差异：对 ETW-TI 无效；EDR 会用内存比对与自校验发现。
5. **走 LOLBAS 减少新进程** → 无需权限，借签名程序执行 → 差异：Sysmon 1 仍在，检测点从“进程名”变成“命令行 + 父进程链”。
6. **走 WMI/COM 远程** → 域内凭据 → 差异：4688 变少但 4688 的 `Creator Process` 指向 `WmiPrvSE.exe`，Sysmon 19/20/21 有记录。
7. **走计划任务** → 普通用户可建自身任务 → 差异：106（TaskScheduler）与 4698 成对出现，且 `schtasks` 命令行本身被 4688 记录。
8. **断网执行** → 阻断云判定与 C2 → 差异：本地引擎与行为监控仍在，且“首次联网失败”本身是可观测事件。
9. **延迟/错峰执行** → 拉长事件时间窗，绕过“短时间内多事件”关联规则 → 差异：单事件仍被记录，只有关联检测受影响；代价是驻留时间变长。
10. **内核驱动摘回调** → 管理员 + 可加载签名驱动 → 差异：7045/6 与 CodeIntegrity 3004/3033 是强信号，HVCI 下直接失败。

## 工具与脚本模板

- **Sysmon 15.x** — 进程/网络/映像/注册表/管道/DNS 的核心采集器 — 关键参数：`sysmon64 -i config.xml -accepteula`、`sysmon64 -c` 打印配置、`sysmon64 -u` 卸载。
- **sysmon-modular（Olaf Hartong）** — 按 ATT&CK 技术分组的高覆盖配置 — 关键参数：`-i sysmonconfig.xml`，注意其中 `NetworkConnect` 与 `ImageLoad` 的开关。
- **SwiftOnSecurity sysmon-config** — 偏“低噪声”的基线配置，适合对照“默认看不见什么” — 关键参数：`sysmon -i sysmonconfig-export.xml`。
- **Sigma** — 规则格式与跨后端转换，用于判断某动作是否会被现成规则命中 — 关键参数：`sigma convert -t splunk <rule.yml>`。
- **chainsaw** — 对 EVTX 做快速狩猎，验证自测产生的事件是否命中已知规则 — 关键参数：`chainsaw hunt evtx/ -s sigma/ --mapping mapping.yml`。
- **`Get-MpComputerStatus` / `Get-MpPreference`** — 读 Defender 模式与策略，判断云判定与 ASR 是否开启 — 关键参数：`Get-MpPreference | select DisableRealtimeMonitoring,CloudBlockLevel,SubmitSamplesConsent`。
- **`auditpol`** — 读/改审计子类别 — 关键参数：`auditpol /get /category:*`、`/set /subcategory:"Process Creation" /success:enable`。
- **`wevtutil`** — 读日志容量、启用状态与清空（清空会产生 1102） — 关键参数：`wevtutil gl Security`、`wevtutil sl <log> /ms:104857600`。
- **`logman`** — 枚举/启停 ETW 会话 — 关键参数：`logman query -ets`、`logman stop <name> -ets`。
- **`fltmc`** — 列出 minifilter 与 altitude，确认 WdFilter 是否在位 — 关键参数：`fltmc filters`、`fltmc instances -f WdFilter`。
- **`MpCmdRun.exe`** — 触发按需扫描、收集支持日志，用于复现“为什么被杀” — 关键参数：`-Scan -ScanType 3 -File <path>`、`-GetFiles`。
- **Sysinternals Autoruns** — 查持久化点与自启服务，验证 7045 类痕迹 — 关键参数：`autorunsc64 -a * -h -s -nobanner`。
- **`wecutil`** — 查 WEF 订阅，判断日志是否有远端副本 — 关键参数：`wecutil gs *`、`wecutil gr <sub>`。

遥测盘点脚本（PowerShell，只读；输出一张“层 × 状态”的表，便于和代价表对照）：

```powershell
function Get-TelemetryPosture {
  [CmdletBinding()] param()
  $rows = New-Object System.Collections.Generic.List[object]
  function Row([string]$layer,[string]$item,[string]$state,[string]$detail){
    $rows.Add([pscustomobject]@{Layer=$layer;Item=$item;State=$state;Detail=$detail})
  }

  $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
  if ($mp) {
    Row 'AV' 'AMRunningMode' $mp.AMRunningMode "RTP=$($mp.RealTimeProtectionEnabled) BM=$($mp.BehaviorMonitorEnabled)"
    Row 'AV' 'TamperProtection' $(if($mp.IsTamperProtected){'ON'}else{'OFF'}) $mp.TamperProtectionSource
  } else { Row 'AV' 'Defender' 'ABSENT' 'Get-MpComputerStatus 不可用' }

  $flt = (fltmc filters 2>$null) -join "`n"
  Row 'Kernel' 'WdFilter' $(if($flt -match 'WdFilter'){'LOADED'}else{'MISSING'}) 'altitude 328010'

  $audit = (auditpol /get /category:* 2>$null) -join "`n"
  Row 'Audit' 'ProcessCreation' $(if($audit -match 'Process Creation.*Success'){'ON'}else{'OFF'}) $audit.Length
  Row 'Audit' 'CmdlineIncluded' $(if((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled -eq 1){'YES'}else{'NO'}) '4688 命令行字段'

  $ets = (logman query -ets 2>$null) -join "`n"
  Row 'ETW' 'SysmonSession' $(if($ets -match 'Sysmon'){'PRESENT'}else{'ABSENT'}) ''
  Row 'ETW' 'ThreatIntelligence' $(if($ets -match 'Threat-Intelligence'){'PRESENT'}else{'ABSENT'}) '内核遥测'

  $sec = (wevtutil gl Security 2>$null) -join "`n"
  Row 'Log' 'SecurityMaxSize' 'INFO' (($sec -split "`n" | Select-String 'maxSize').Line.Trim())
  Row 'Log' 'PowerShell4104' $(if((Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction SilentlyContinue).IsEnabled){'ON'}else{'OFF'}) ''

  $rows | Format-Table -AutoSize
}
Get-TelemetryPosture
```

I/O 说明：全只读，不修改任何配置；`State` 列取值 `ON/OFF/PRESENT/ABSENT/LOADED/MISSING/INFO`，可直接作为决策输入。若某行抛错，说明该层需要更高权限或组件缺失——这本身也是结论。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 `AMRunningMode=Passive` 当成关闭 | 落地即被扫，误以为环境宽松 | `Get-MpComputerStatus \| select AntivirusEnabled,BehaviorMonitorEnabled`，再看 1116 是否仍出现 |
| 以为 4688 一定有命令行 | 日志里 `Process Command Line` 为空 | `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled` |
| 以为关掉 AMSI 就看不到脚本 | 4104 仍完整记录解码后文本 | `Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 5 \| ? Id -eq 4104` |
| 用 `logman stop` 停 TI 会话 | 命令失败或会话重启，事件仍到达 | `logman query -ets \| findstr Threat` 前后对比，配合 EDR 侧事件确认 |
| 认为清日志能抹掉痕迹 | 1102 立刻被触发并被转发 | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102}` |
| 只看 Security 日志判断可观测面 | 漏掉网络/映像/注册表维度 | `logman query -ets` 与 `Get-Service sysmon64` 检查是否有 Sysmon |
| 用默认 Sysmon 配置做自测 | 事件被 `Exclude` 规则过滤，误判“没有遥测” | `sysmon64 -c` 打印当前配置，检查目标事件类型是否被排除 |
| 忽略日志容量 | 攻击窗口的记录已被覆盖 | `wevtutil gl Security` 看 `maxSize` 与 `RecordCount`，估算留存时长 |
| 在 32 位进程里查 `Sysnative` 路径 | 路径不存在或读错注册表视图 | 统一用 64 位 PowerShell，必要时 `C:\Windows\Sysnative\` |

## 进阶方向

1. **ETW-TI 事件语义**：读 Microsoft 的 Threat-Intelligence 事件清单，理解每个 `KERNEL_THREATINT_TASK_*` 的字段（目标进程、基址、保护值），这决定了“哪种注入在原语层就被记录”。
2. **minifilter 与云判定的交互**：`WdFilter` 只做本地扫描，云判定在 `MpSvc` 侧异步进行，理解这个时序才能解释“落地时没报、几秒后被杀”。
3. **审计子类别的默认值差异**：工作站、服务器、域控的默认审计策略不同，读 `auditpol /get /category:*` 的默认基线比背事件号更有用。
4. **日志转发的单点**：WEF 与第三方 SIEM 的采集延迟、缓冲与丢失策略，决定了“本地清日志”在什么条件下真的有效。

## 参考来源

- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [sysmon-modular - ATT&CK aligned Sysmon configuration](https://github.com/olafhartong/sysmon-modular) （访问于 2026-12-13）
- [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) （访问于 2026-12-13）
- [Sigma - generic signature format for SIEM systems](https://github.com/SigmaHQ/sigma) （访问于 2026-12-13）
- [MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-13）
- [MITRE ATT&CK T1562.006 Indicator Blocking](https://attack.mitre.org/techniques/T1562/006/) （访问于 2026-12-13）
- [Antimalware Scan Interface (AMSI) portal](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) （访问于 2026-12-13）
- [Event Tracing for Windows (ETW) portal](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal) （访问于 2026-12-13）
- [chainsaw - rapid EVTX hunting](https://github.com/WithSecureLabs/chainsaw) （访问于 2026-12-13）
