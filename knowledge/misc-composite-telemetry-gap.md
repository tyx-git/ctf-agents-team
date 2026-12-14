---
title: "CTF Misc - 多层遥测缺口叠加（CTF 综合）"
categories: ["misc"]
topics: ["WDAC 拒绝驱动加载", "ETW provider 降级", "云查延迟与判定窗口", "EventRecordID 断号", "遥测缺口定位", "时间线反推"]
signals: ["CodeIntegrity 3077 存在但目标服务 START_TYPE 为 4", "Autologger 提供程序键 Enabled=0 而会话仍在运行", "通道 EventRecordID 中段跳号且没有 1102", "缺口窗内 Sysmon 全静默但 $MFT 有写入", "MAPSReporting=0 且 5001/5010 缺失", "Kernel-General 12/13 与 System 41 互斥", "chunk header 首末记录号与解析结果不符", "EVTX 文件 last write 早于内部最后一条事件时间"]
load_when: "当题目给出「日志看似完整但关键事件缺失」的 Windows 镜像，或要求构造并自证多层遥测缺口时加载，用于定位缺口层、判定缺口类型与反推禁用顺序。"
---

# CTF Misc - 多层遥测缺口叠加（CTF 综合）

> **适用版本**：Windows 10 20H1（19041）– Windows 11 25H2（26200）；代码完整性与驱动加载部分同样覆盖 Server 2019–2025；取证工具链为跨平台只读分析。
> **最后更新**：2026-12-14
> **覆盖**：四层缺口（代码完整性与加载 / ETW 与 Provider / 云查与判定 / 日志采集与存储）的叠加机制、缺口签名、构造约束、顺序反推与验证命令。
> **参考**：Microsoft Learn 的 App Control、ETW、Defender 文档，厂商红队研究（Beazley、Palantir）与事件日志取证工具文档、SANS 日记。
> **边界**：`knowledge/misc-wdac-edr-block.md` 只讲 WDAC 单层如何让 EDR 驱动不加载，`knowledge/misc-etw-autologger-tampering.md` 只讲 Autologger 与用户态补丁的单点手法，`knowledge/forensics-etw-userpatch.md` 讲 ETW 篡改的提取与比对；本文不重复单层细节，只讲三层以上叠加后**缺口如何被判定、顺序如何被反推**；`knowledge/misc-windows-edr-telemetry.md` 提供 Sysmon/ETW 遥测项清单，本文不重复单点采集细节，以及哪些矛盾对无法同时伪造。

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

本题型的题干很少给「日志被删了」这种直白提示，通常只给一句「请还原完整攻击时间线」。真正的入口是**找一个缺口窗，再用外部时钟证明它不该是空的**。下面 11 条按「越靠前越硬」排列，命中 2 条以上就应当切到本卡的四层模型。

1. `Microsoft-Windows-CodeIntegrity/Operational` 里有 3077（强制阻止）或 3076（审计），同时 `sc qc <被保护服务>` 显示 `START_TYPE : 4   DISABLED`，且 `System` 里找不到对应的 7045（服务安装）。三者同时成立说明拦截发生在**启动阶段**，运行期根本没有加载动作可记。
2. `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\<Session>\{ProviderGuid}` 的 `Enabled` 为 0 或整个键缺失，而 `logman query -ets` 里同名会话仍在运行。注册表改动对已启动会话无效，这个组合直接说明「改动发生在本次启动之后」，下次启动才生效。
3. 某通道的 `EventRecordID` 中段跳号，但 `Security` 里没有 1102、`System`/`Application` 里没有 104。清空会留这两条记账事件；没有记账却断号，只可能是选择性删除或离线改写。
4. EVTX 的 chunk header 记录的首/末 `EventRecordID` 与解析出来的实际首末不一致，或 chunk checksum 不匹配。这是文件被离线编辑的硬证据，与「谁删的」无关，先坐实「被改过」。
5. `Microsoft-Windows-Kernel-General` 的 12（系统启动）/13（系统关闭）成对出现，同一时段 `System` 里却还有 41 或 6008（非正常关机）。两套关机记账互斥，必然有一套是补写或伪造的。
6. 缺口窗内 Sysmon 的 1（进程创建）为 0 条，但 `$MFT` 有该 exe 的写入记录、`$UsnJrnl:$J` 有 `FILE_CREATE`/`DATA_EXTEND`、Prefetch 或 Amcache 有首次执行痕迹。执行侧有痕迹而采集侧空白，缺口被定位到 ETW 消费者或 Provider，而不是「没运行」。
7. `Get-MpComputerStatus` 返回 `RealTimeProtectionEnabled=False`，而 `Windows Defender/Operational` 里没有 5001/5010/5007。关闭动作没有走正常的配置接口，说明是服务/驱动层被改，或被更高优先级的策略覆盖。
8. `Win32_DeviceGuard` 的 `CodeIntegrityPolicyEnforcementStatus` 显示未强制，但 `C:\Windows\System32\CodeIntegrity\SiPolicy.p7b` 确实存在且 mtime 较新。策略已落盘但未生效，典型原因是下发后没有重启。
9. EVTX 文件的 `$STANDARD_INFORMATION` 最后写入时间早于其内部最后一条事件的 `SystemTime`。时间倒挂意味着文件被整体替换或回填，而不是被系统正常追加。
10. 存在 1116/1117（检出/处置）但时间比对应进程执行晚 30 秒以上，同窗内有 `MsMpEng.exe` 或 `MpCmdRun.exe` 的出网行为。这是「云查事后回执」，本地在阻断时刻没有任何记录，属于时间差而非删除。
11. 证据包只有 `Security`/`System`/`Application` 三个通道，Sysmon 与 PowerShell 通道缺失，但对应注册表配置键存在。这是**采集侧缺口**，与攻击无关，必须先排除，否则后面所有推理都建在错误的空白上。

## 核心知识点

### 四层模型：每一层缺的东西不一样

把「遥测」拆成四个互相依赖的层，任何一层被拆掉，缺的都不是同一种记录。这是判定缺口类型的坐标系。

| 层 | 动作面 | 缺掉什么 | 删不掉的残留 |
| --- | --- | --- | --- |
| L1 加载与代码完整性 | WDAC 策略、驱动黑名单、ELAM | EDR 内核驱动与其用户态服务整条链不启动，连带所有内核回调、后续 ETW 提供程序 | `SiPolicy.p7b` 的 mtime、3077/3089、服务 `Start=4`、`Win32_DeviceGuard` 状态 |
| L2 采集与 Provider | Provider 关闭、Autologger 删项、用户态 patch、会话停止 | 特定 provider 的事件流（进程、网络、注册表、镜像加载） | Autologger 键、`logman query -ets`、被 patch 模块的页属性与首字节 |
| L3 判定与云查 | MAPS/Spynet 关闭、提交同意度、超时参数、断网 | 判定回执与阻断动作，但**样本仍可能已被执行** | 5001/5010、`Get-MpPreference` 读回值、1116 的时间偏移、出网记录 |
| L4 采集与存储 | 通道禁用、清空、选择性删除、导出不全 | 已落盘事件的连续性 | 1102/104、断号、chunk 结构、文件时间戳、`$UsnJrnl` |

层间耦合是本题型的真正难点：**L1 失效会顺带清空 L2/L3/L4 的大量正常事件**，于是「缺口」看起来像「事情没发生」。举例，EDR 驱动在启动阶段被拒后，它自己的 1000/1001 服务事件、网络回调、以及依赖它的遥测一起消失，日志里只剩一片干净——干净本身是异常，但需要外部时钟才能证明。可用的外部时钟有：`$MFT` 与 `$FILE_NAME` 双时间戳、`$UsnJrnl:$J`、Prefetch、Amcache、ShimCache、SRUM（`SRUDB.dat`）、以及镜像外的网络设备日志。

因此判定顺序必须是：先用外部时钟证明「某时刻有活动」，再回到日志里证明「该活动应留痕却无痕」，最后才讨论是谁、用什么手法删的。反过来做（先猜手法再找证据）在 CTF 里几乎必然跑偏。

### 缺口签名：断号、空洞与「本该出现的事件」

`EventRecordID` 是每通道单调递增的整数，是整个事件日志里**唯一不依赖系统时钟的顺序证据**。系统时间可以改（`Kernel-General` 的 1 就记录改时动作），记录号凭空造不出来，除非重写整个文件。所以缺口签名分三类：

- **清空型**：`EventRecordID` 从 1 重新计数。若采集区间跨过清空点，同一通道会出现两段低编号，且第二条 1102（或 104）本身会留在新日志的第一条位置附近。file 级删除导致日志服务重建文件时同样是这个形态，区别是 `$UsnJrnl` 里有 `FILE_DELETE`。
- **选择性删除型**：中段跳号，编号不重启。此时文件总长度通常会缩水，chunk 内记录数与被删前不一致；若攻击者顺手修了 chunk header，checksum 仍会对不上。
- **注入型**：编号连续但时间戳非单调，或出现重复编号。EVTX 的时间戳在记录头里是 FILETIME，注入者往往只顾 `SystemTime` 字段而忽略 chunk header 的时序约束。

要判断「这个空白是不是缺口」，必须先有基线频率。同一镜像的干净时段、或同类机器的对照时段，取缺口前后各 1 小时的中位数作为期望值，按缺口时长估算应有条数；得出「应有约 N 条、实际 0 条」的量化结论，比「这里很可疑」有力得多。结构上可以粗算上限：EVTX 文件头 4096 字节，每个 chunk 64 KiB，单 chunk 约容纳 512 条记录，chunk header 内记着本 chunk 的首末记录号——三者交叉能框出「物理上最多写了多少条」。

还有一个反直觉的点：**空白处的两侧往往不对称**。删除者通常从「事件发生后」开始清理，所以缺口左边界锐利（最后一条事件紧贴攻击动作），右边界模糊（清理完成后到下一次正常事件之间有空窗）。左右边界的形态差异，是反推操作起止时间的重要线索。

### Provider 降级：三个 enable 位与两种生效时机

「关掉一个 provider」有三个可落点，取证时必须分别看，否则会把「运行期关闭」误判成「注册表被改」：

1. provider 聚合启用位 `ProviderEnableInfo.IsEnabled`——直接反映当前是否有任何会话在收该 provider。
2. 每会话启用位 `EnableInfo[i].IsEnabled`——同一 provider 可被多个会话分别开关。
3. Autologger 注册表项——只在**启动时**被内核读取，改动不影响已运行会话。

由此得到两种截然不同的生效时机：`EnableTraceEx2` 带 `EVENT_CONTROL_CODE_DISABLE_PROVIDER` 立即生效，但**重启后自愈**；删 Autologger 键或把 `Enabled` 置 0，本次启动无效、下次启动永久生效。这个差异是定序的关键——如果证据显示「注册表干净但存在缺口」，说明是运行期操作；如果「注册表脏且缺口从某次启动开始连续存在」，说明是持久化关闭。

用户态 patch 的边界也要说清：patch `EtwEventWrite` 一类只在**当前进程**内生效，新起的进程立刻恢复；改成直调 `NtTraceEvent` 或走 `EtwEventWriteFull` 变体可以绕开一部分采集点，但绕不开内核侧的 Thru-ETW 路径。检测不看调用名，看模块内存页是否出现 `PAGE_EXECUTE_READWRITE` 与函数序言被改写。

`Microsoft-Windows-Threat-Intelligence` 只对反恶意软件 PPL 签名组件开放，普通管理员既不能启也不能关。这意味着 ETW 这一层的「干净降级」在 2023 年后基本只剩两条路：让承载它的驱动在 L1 就不加载，或者接受 EtwTi 侧仍有记录。CTF 里若发现 EtwTi provider 在场而其它 provider 全灭，基本可以判定攻击者走的是用户态路线而非驱动路线。

### 时效性：当前版本窗口与失效分层

| 状态 | 具体机制 | 版本/年份锚点 | 今天还能不能用 |
| --- | --- | --- | --- |
| 仍然成立 | 管理员权限下删 Autologger 键、置 `Enabled=0`、`wevtutil sl <ch> /e:false` | 2023–2026 未见语义变化 | 可用，但只影响下次启动，且注册表改动本身是持久残留 |
| 仍然成立 | WDAC 多策略格式（Base + Supplemental）在启动阶段拒绝驱动，事件落 3076/3077、签名信息落 3089 | 2024-12 起被公开用作「关 EDR」手法，2025 年持续讨论 | 可用；必须重启，且已运行进程不受新策略影响 |
| 条件可用 | 用户态 patch ETW 写函数，只对本进程生效 | 2020 年起公开，2024 后 EDR 普遍在驱动层补位 | 单用无法制造整机缺口，需与 L1 叠加 |
| 窗口收窄 | Win11 24H2 干净安装默认启用内存完整性（HVCI），KDP 把 `ci.dll` 代码页设为只读 | 24H2（26100），2024-10 起 | 内核补丁型降级成本显著上升，数据型改写仍有空间 |
| 窗口收窄 | Defender 篡改防护默认开启，直接改注册表配置被拒或回滚 | 消费版长期默认，企业版 2023 起逐步默认 | 直改注册表不再是可靠原语，需从服务/驱动或策略层入手 |
| 窗口收窄 | 2026-04 起累积更新把「已知易受攻击驱动」的阻止推进到代码完整性强制，被拦驱动落 3077 而不只是 3076 | 2026-04 更新，以该月发布说明为准 | 旧的「驱动黑名单只审计」假设失效，测试环境也要预置策略 |
| 已失效 | 停 `EventLog` 服务制造全通道静默 | 服务受保护，2019 后即不可停 | 不可用；只能关单通道，且关通道本身可被 `IsEnabled` 枚举 |
| 已失效 | ISO/IMG/VHD 容器「免 MOTW」 | Win11 22H2 起容器内文件默认继承 MOTW，2022-11 | 不可依赖，受保护视图仍会触发 |
| 仅历史题 | Win7/2012 时代直接删 `*.evtx` 文件即可 | 2012 前后 | 现在会留 `$UsnJrnl` 的 `FILE_DELETE` 且日志服务重建文件、编号归 1 |
| 仅历史题 | 无 PPL 约束时直接关 EtwTi | 2018 前后 | 现在用户态无权限，只能从驱动加载层绕过 |

### CTF 出题视角：怎样叠加才算「可解」

出题侧的最小可行结构是三层，缺一不可：**L1 制造不可逆的加载缺失 → L2 制造语义级空白（不删日志）→ L4 制造一条可判定的矛盾**。L3 一般不做配置更改，只用时间差（云查回执晚于执行）充当叙事噪声，因为改配置会留下太好找的注册表证据。

必须提供两类锚点，否则题目无解：

- 一个**外部时钟**：`$MFT`、`$UsnJrnl` 或镜像外的设备日志，用来证明缺口窗内确有活动。
- 一段**对照基线**：干净的相邻时段，让解题者能算出「应有条数」。

出题时最容易犯的错是「删得太干净」。全删之后只剩一片空白，解题者无法区分「攻击者来过」与「这台机器本来就没记」。正确做法是留一处**过度清理**（例如把 1102 也删了，但编号从 1 重启仍然留痕）和一处**清理不足**（例如忘了改 chunk header），形成两个梯度，让不同水平的解题者都能拿到分。

另一个设计要点：不要要求解题者恢复被删记录——那需要磁盘级雕刻且成功率和题目无关。要考的是「推断缺失了什么、以什么顺序被删」，答案是一个事件集合加一个序关系，可判定、可校验。

### 顺序反推：从残留到动作序列

反推只有两条主轴，交叉即可定序：

- **主轴一：最晚可见事件**。每个通道的最后一条记录是清理起点的时间上界；越接近清理的通道，越可能是最后被处理的。
- **主轴二：生效是否需重启**。需重启的动作（WDAC 下发、服务 `Start=4`、Autologger 改键）必然排在某次 12 事件之前；不需重启的动作（`EnableTraceEx2` 关闭、`wevtutil cl`、选择性删记录）排在之后。

由此可得几条稳定的判据：`SiPolicy.p7b` 的 mtime 早于最后一次 12 事件、且 3077 首次出现紧随该次启动，说明策略是「下发—重启—生效」；若 3077 出现在运行中而不伴随启动事件，则该事件本身可疑。服务被置 4 而无 7045，说明是直接改注册表而非走安装接口，因为 SCM 安装服务必留 7045。Autologger 键的 LastWrite 若晚于最后一次 12 事件却早于缺口起点，说明改动发生在「本次启动之后、清理之前」，即攻击者先改配置、再等重启生效、期间完成主体动作。

最后一条经验：**顺序结论必须能自证**。写成「先 A 后 B」时，要给出一个如果顺序颠倒就会不成立的观测（例如「若先删日志再改策略，则 3077 不可能出现在被删时段的事件里」）。CTF 评分点通常就落在这个反证上。

## 攻击链与解题流程

### Step 1：冻结证据并建立时钟基线

**目的**：在任何分析之前把「顺序证据」和「外部时钟」固定下来，避免边看边改、也避免把采集缺口当成攻击缺口。

**命令**：

```powershell
$out = "C:\cases\case01"; New-Item -ItemType Directory -Force $out | Out-Null
Get-WinEvent -ListLog * | Select-Object LogName,IsEnabled,RecordCount,FileSize,LastWriteTime |
  Export-Csv "$out\channels.csv" -NoTypeInformation -Encoding utf8
wevtutil el | ForEach-Object {
  $safe = $_ -replace '[\\/:*?"<>|]','_'
  wevtutil epl $_ "$out\$safe.evtx" 2>> "$out\export.err"
}
```

**失败分支**：`wevtutil epl` 对已禁用的通道报 `The specified channel could not be found. Check channel configuration.`（15007）——这不是导出失败，而是「通道被禁用」本身的第一条信号，记进 `channels.csv` 的 `IsEnabled=False` 里。报 `Access is denied.`（5）说明当前不是管理员，改从镜像离线挂载取证，别在原地提权。`channels.csv` 里 `RecordCount=0` 但 `FileSize>0` 的通道要单独标出，那是「清空后未再写入」的典型形态。

### Step 2：分层验证缺口是否真的成立

**目的**：逐层确认「缺的是哪一层」，不要一上来就假设是日志被删。

**命令**：

```powershell
sc.exe qc "WinDefend"; sc.exe qc "Sense"
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus
logman query -ets
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger' -ErrorAction SilentlyContinue |
  ForEach-Object { $s = $_.PSChildName
    Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue |
      ForEach-Object { [pscustomobject]@{ Session=$s; Provider=$_.PSChildName
        Enabled = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Enabled } } } |
  Where-Object { $_.Enabled -eq 0 } | Format-Table -Auto
```

**失败分支**：`sc qc` 报 `[SC] OpenService 失败 1060`（服务不存在）说明是卸载而非停用，转去查 7045、`DriverStore\FileRepository` 与 `setupapi.dev.log`。`logman query -ets` 返回 `0x80071069` 或提示找不到数据收集器集，说明没有任何跟踪会话在跑——若此时 Autologger 注册表键还在，就是「会话层被停」而不是「配置被删」。`Get-CimInstance` 报命名空间不存在，说明该系统未启用 VBS，`Win32_DeviceGuard` 这条判据作废，改用 3077 与 `SiPolicy.p7b` mtime。

### Step 3：对齐时间窗与重启边界

**目的**：把缺口窗与启动/关机边界对齐，确定「哪些缺口跨越了重启」——跨越重启的缺口只能由持久化配置解释。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; Id=12,13,41,6005,6006,6008,6013} -MaxEvents 200 |
  Sort-Object TimeCreated | Format-Table TimeCreated,Id,ProviderName -Auto
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'; Id=3033,3076,3077,3089} -MaxEvents 50 |
  Select-Object TimeCreated,Id,@{n='Head';e={ ($_.Message -split "`n")[0] }}
```

**失败分支**：只有 3076 没有 3077，说明策略停在审计模式，L1 缺口**未成立**，别继续往下推。12/13 缺失而同窗有 41 或 6008，说明关机前事件日志服务已被停掉，问题在 L4 而不是 L1，转去查服务停止的 7034/7036 与 `Control\WMI\Autologger` 的 `EventLog-*` 会话。3033 大量出现但 3077 为零，通常是测试签名或 Secure Boot 关闭环境，先把启动配置对齐再谈策略。

### Step 4：计算缺口集合并自校验

**目的**：把「可疑的空白」量化成「缺了多少条、缺在哪个编号段」，并用脚本输出可复核的证据包，而不是靠肉眼扫日志。

**命令**：

```powershell
# 只读：不改注册表、不停服务、不删事件，仅枚举与统计
pwsh .\Get-TelemetryGapInventory.ps1 -OutFile .\gaps.json
Get-Content .\gaps.json | ConvertFrom-Json |
  Select-Object -ExpandProperty Channels |
  Where-Object { $_.GapCount -gt 0 } |
  Sort-Object GapCount -Descending | Format-Table Channel,Enabled,Records,GapCount,FirstId,LastId -Auto
```

**失败分支**：`Get-WinEvent -MaxEvents` 在大日志上超时或抛 `The wait operation timed out`，把 `-Sample` 调小或按通道分批取，别加大超时掩盖问题。若所有通道 `GapCount=0` 却仍有空白时段，说明缺口不在记录连续性上，而是**语义空白**（事件在，但某一类事件全缺），转去按 `Provider/EventID` 做频次对比而不是查编号。脚本报 `Get-MpComputerStatus 不是可识别的命令`，说明该镜像未安装 Defender 模块，L3 判据只能靠事件 1116/1117 与出网记录。

### Step 5：反推顺序并写成可复现报告

**目的**：输出「事件集合 + 序关系 + 一个反证」，让结论可被判分或复核。

**命令**：

```bash
# Linux 侧只读分析：先统一导出再排序，避免工具内建排序掩盖时钟问题
chainsaw dump --evtx ./evtx --json --output ./dump.json
jq -r '.[] | [.Event.System.TimeCreated."#attributes".SystemTime,
              .Event.System.EventID, .Event.System.Channel,
              .Event.System.EventRecordID] | @tsv' dump.json \
  | sort -k1,1 > timeline.tsv
awk -F'\t' '{print $3}' timeline.tsv | sort | uniq -c | sort -rn | head -20
```

**失败分支**：`chainsaw` 对某个 chunk 报解析失败或记录数不符，这本身就是「文件被离线改过」的证据，把它当作结论而不是障碍，改用 `evtx_dump` 逐 chunk 读原始结构。`jq` 报 `Cannot iterate over null` 说明导出为单对象而非数组，加 `-c` 或用 `. | to_entries`。时间线排序后出现同一 `EventRecordID` 对应两个不同 `SystemTime`，直接判注入，不必再比对内容。

## 常见变体与绕过

### 变体 1：只降 Provider 不删日志

机制差异：保留全部通道与文件完整性，只让特定 provider 停止投递，外观上「日志完整、时间连续」。检测差异：断号完全查不到，必须做「同 provider 频次对比」——某类事件在缺口窗内从有到无、而其它 provider 正常，才是判据。

### 变体 2：删 Autologger 条目而非置 0

机制差异：整键删除比置 `Enabled=0` 更彻底，且不会留下值为 0 的可疑项。检测差异：`Enabled` 键缺失与值为 0 要分开统计；对照同版本镜像的默认 Autologger 清单，缺项比改值更显眼，因为默认清单是稳定的。

### 变体 3：运行期 `EnableTraceEx2` 关闭

机制差异：立即生效、重启自愈、零注册表改动。检测差异：注册表干净但缺口只存在于单次启动内，且下一次启动后该 provider 自动恢复——「自愈」这个行为本身就是签名。

### 变体 4：用户态写函数 patch

机制差异：只影响本进程，子进程不受影响。检测差异：看模块页属性与函数序言，而不是看事件缺失；同一 payload 若派生新进程，新进程的遥测会正常出现，形成「父静默子正常」的诡异形态。

### 变体 5：EtwTi 前置条件打穿

机制差异：不关 provider，而是让承载 PPL 签名的驱动在启动阶段不被加载，EtwTi 侧随之无记录。检测差异：EtwTi provider 存在但无任何内核事件投递，且伴随 3077 与服务 `Start=4`，三条同时命中才算成立。

### 变体 6：云查时间差（不改配置）

机制差异：完全不碰任何安全配置，靠 block-at-first-sight 的回执延迟制造「执行时刻无阻断记录」。检测差异：1116/1117 的时间戳晚于进程执行数十秒，且中间有 `MsMpEng.exe` 出网；配置读回是完全干净的。

### 变体 7：WDAC 补充策略延迟生效

机制差异：策略文件已落盘但未重启，`CodeIntegrityPolicyEnforcementStatus` 仍为未强制。检测差异：`SiPolicy.p7b` mtime 与 3077 首次出现之间存在一次 12 事件，缺这一次就说明策略还没生效，题目里常被用来制造「假缺口」。

### 变体 8：通道级禁用而非清空

机制差异：`wevtutil sl <ch> /e:false` 让通道停止写入，不产生 1102/104。检测差异：`Get-WinEvent -ListLog` 的 `IsEnabled` 直接暴露；但若采集者只导出了 evtx 文件，文件里看不到这个位，必须回到注册表 `...\EventLog\<Channel>` 的 `Enabled` 值。

### 变体 9：采集侧缺口伪装成攻击缺口

机制差异：证据包本身不全（只导了三个通道、或导出时服务已停），与攻击无关。检测差异：Sysmon/PowerShell 通道缺失但配置键存在、且 `$MFT` 显示这些日志文件在采集时段仍在增长——说明是没导出来，不是没写。

### 变体 10：时间线整体平移

机制差异：改系统时间后执行，再改回，制造「事件发生在错误时段」而非「事件缺失」。检测差异：`Kernel-General` 的 1（系统时间已更改）成对出现；`$MFT` 的 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 时间戳出现固定偏移；跨机器日志对齐时该时段对不上。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
| --- | --- | --- |
| `wevtutil` | 枚举/导出/查询通道，`el`/`epl`/`qe`/`gl`/`sl` | `qe` 的 XPath 参数以 `--help` 为准 |
| `Get-WinEvent` | 按 `FilterHashtable`/`FilterXPath` 精确取事件 | `-MaxEvents` 取最新优先，注意排序 |
| `logman` | `query -ets` 看活动会话，`query providers` 看 provider 状态 | 无会话时返回 0x80071069 类错误 |
| EvtxECmd | 批量导出 EVTX 为 CSV，保留 `RecordNumber` 与 `Channel` | 导出时勾选原始字段 |
| Chainsaw | 规则化 hunt 与 `dump`，适合大批量时间线 | 解析失败常意味着 chunk 被改 |
| Hayabusa | 多规则快速时间线，内置通道一致性告警 | 规则集随版本变化 |
| python-evtx | 直接读记录与 chunk header，校验编号连续性 | 只读库，适合写自定义探针 |
| libevtx（`evtxexport`/`evtxinfo`） | 底层结构导出，跨平台 | 对损坏文件容错较好 |
| MFTECmd | `$MFT` 与 `$J` 导出，含 `$SI`/`$FN` 双时间戳 | 判 timestomp 的主力 |
| AmcacheParser / PECmd | 首次执行与预取痕迹，补位「执行侧有、采集侧无」 | 与 Sysmon 1 交叉 |
| RECmd / Registry Explorer | 注册表 hive 的 LastWrite 与值历史 | Autologger、服务 `Start` 都靠它 |
| `Get-MpComputerStatus` / `Get-MpPreference` | Defender 运行态与配置读回 | 读回值比写入返回码可信 |
| `Get-CimInstance Win32_DeviceGuard` | VBS/HVCI/CI 策略强制状态 | 命名空间为 `root\Microsoft\Windows\DeviceGuard` |
| Velociraptor / KAPE | 采集与批量只读拉取 | 采集脚本本身要留痕，避免污染 |

只读脚本（输出证据，不改系统状态）：

```powershell
# Get-TelemetryGapInventory.ps1 — 只读：不写注册表、不停服务、不删除任何事件
param([string]$OutFile = ".\telemetry-gaps.json", [int]$Sample = 50000)
$ErrorActionPreference = "Continue"

$channels = Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object { $_.RecordCount -gt 0 }
$gaps = foreach ($ch in $channels) {
    $ids = Get-WinEvent -LogName $ch.LogName -MaxEvents $Sample -ErrorAction SilentlyContinue |
           ForEach-Object { $_.RecordID }
    if (-not $ids) { continue }
    $sorted = @($ids | Sort-Object)
    $holes = for ($i = 1; $i -lt $sorted.Count; $i++) {
        $step = $sorted[$i] - $sorted[$i - 1]
        if ($step -gt 1) {
            [pscustomobject]@{ After = $sorted[$i - 1]; Before = $sorted[$i]; Missing = $step - 1 }
        }
    }
    [pscustomobject]@{
        Channel  = $ch.LogName; Enabled = $ch.IsEnabled; Records = $ch.RecordCount
        Sampled  = $sorted.Count; FirstId = $sorted[0]; LastId = $sorted[-1]
        GapCount = @($holes).Count; Holes = @($holes)
    }
}

$autoOff = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Autologger' -ErrorAction SilentlyContinue |
  ForEach-Object { $s = $_.PSChildName
    Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
      $v = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Enabled
      if ($v -eq 0) { [pscustomobject]@{ Session = $s; Provider = $_.PSChildName } } } }

[pscustomobject]@{
    Generated          = (Get-Date).ToString("o")
    Channels           = @($gaps)
    AutologgerDisabled = @($autoOff)
    Defender = Get-MpComputerStatus -ErrorAction SilentlyContinue |
               Select-Object AMServiceEnabled, RealTimeProtectionEnabled, IsTamperProtected
    DeviceGuard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard `
                  -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue |
                  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning,
                                CodeIntegrityPolicyEnforcementStatus
} | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding utf8
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 看到断号就判「日志被清空」 | 清空会让编号从 1 重启并留 1102/104；断号是选择性删除 | 查该通道 `FirstId` 是否为 1、同窗有无 1102 |
| 通道 `IsEnabled=False` 就判「攻击者关的」 | 很多通道出厂即关闭（如未装 Sysmon） | 与同版本镜像的默认 `Get-WinEvent -ListLog` 对照 |
| Autologger 项 `Enabled=0` 但仍有事件 | provider 被其它会话或运行期 `EnableTraceEx2` 打开了 | `logman query -ets` 与 `query providers` 交叉 |
| 没看到 3077 就判「策略没拦」 | 可能停在审计模式（3076）、或策略未重启生效 | 查 `SiPolicy.p7b` mtime、12 事件、`CodeIntegrityPolicyEnforcementStatus` |
| 用记录号排序直接出时间线 | 清空后编号重排，跨段排序会打乱真实顺序 | 先按「编号连续段」分组，再段内按时间排 |
| 只看 `$SI` 时间戳判 timestomp | `$STANDARD_INFORMATION` 可被用户态工具改写 | 同时导 `$FILE_NAME`（0x30）与 `$UsnJrnl` 对齐 |
| 把 1116 当成「当时就拦住了」 | 云查回执晚于执行，本地无阻断记录 | 比对进程执行时间与 1116 时间差、看出网记录 |
| 认为删掉 evtx 文件就无痕 | 文件删除留 `FILE_DELETE`，日志服务会重建文件且编号归 1 | `$UsnJrnl:$J` 查 `FILE_DELETE`，看重建后的 `FirstId` |
| 改注册表「成功」但配置没变 | 篡改防护回滚，写入返回码不可信 | 用 `Get-MpPreference` 读回实际值 |

## 进阶方向

1. 在同一镜像上做「干净跑 / 被改跑」双跑对照，把各通道的事件频率量化成基线表，替代凭经验的「感觉太少」。
2. 写只读探针读取 `ProviderEnableInfo` 与各会话 `EnableInfo[i]`，验证「注册表干净但会话已关」这条判据的可复现性。
3. 复现 EtwTi 的 PPL 前置条件链：从驱动加载失败到用户态无补位的完整因果，验证「EtwTi 在场即排除驱动路线」是否总成立。
4. 在副本上做 EVTX 二进制实验：改一条记录的 `SystemTime`，观察 chunk header 与 checksum 的具体反应，建立「改一条」的最小检测特征。
5. 在隔离网段测 block-at-first-sight 的本地可见性，量化「执行到回执」的时间分布，作为时间差判据的阈值来源。
6. 研究 `$UsnJrnl` 的 reason 标志组合，推断「停服务 → 删文件 → 重启」这类操作序，与注册表 LastWrite 交叉。
7. 跟踪 Secure Boot 证书 2026-06 前后的到期与 KEK/DB 更新窗口，评估启动链基线变化对 3077 判据的影响（以 Microsoft 公告为准）。
8. 把本卡四层模型映射到 MITRE ATT&CK 的 T1562 子技术，做一张「层 → 子技术 → 残留」对照表，便于出题时挑组合。

## 参考来源

- [Disabling EDR With WDAC](https://labs.beazley.security/articles/disabling-edr-with-wdac)（访问于 2026-12-14）
- [Code Integrity Event ID 3077: App Control block](https://evtxparser.com/en/events/code-integrity/3077)（访问于 2026-12-14）
- [Microsoft recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)（访问于 2026-12-14）
- [Configuring and Starting an AutoLogger Session](https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session)（访问于 2026-12-14）
- [Tampering with Windows Event Tracing: Background, Offense, and Defense](https://blog.palantir.com/tampering-with-windows-event-tracing-background-offense-and-defense-4be7ac62ac63)（访问于 2026-12-14）
- [Investigating Gaps in your Windows Event Logs (SANS ISC)](https://isc.sans.edu/diary/25328)（访问于 2026-12-14）
- [EventHawk: missing record IDs](https://github.com/Mihir-Choudhary/EventHawk/blob/main/docs/09b-missing-record-ids.md)（访问于 2026-12-14）
- [Beyond 1102: detecting selective EVTX deletion in Chainsaw](https://0xfuzz.com/blog/chainsaw-analyse-gaps-evtx-deletion)（访问于 2026-12-14）
