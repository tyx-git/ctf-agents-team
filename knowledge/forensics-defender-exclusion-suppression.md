---
title: "CTF Forensics - Defender/MDE 排除项与事件抑制"
categories: ["forensics"]
topics:
  - "Defender 排除项的四类面：路径、扩展名、进程、IP 与本地面/策略面"
  - "5007 配置变更事件与注册表键 LastWrite 的双轨时间线"
  - "实时保护、行为监控、IOAV、签名库四层致盲的差异化残留"
  - "1116/1117 缺口与 1000/1001 扫描节律的联判"
  - "MDE 遥测与 AV 排除的边界：为何排除不等于隐身"
signals:
  - "`Exclusions\\Paths` 下出现作业目录，值为 REG_DWORD 0"
  - "Defender/Operational 有 5007 但在 1116/1117 上出现整齐空洞"
  - "`DisableRealtimeMonitoring`=1 与 5001 事件时间对齐"
  - "`Get-MpComputerStatus` 显示 RealTimeProtectionEnabled=False 而 WinDefend 仍 Running"
  - "签名库版本日期停滞，2000/2001 类更新事件断流"
  - "MPLog 中扫描记录正常但 DetectionHistory 目录被清空"
  - "`Features\\TamperProtection` 被置 0，随后出现排除项写入"
  - "Sysmon EID 11 落盘路径命中排除项，同期无任何 1116"
load_when: "在内存镜像、磁盘镜像或集中日志中发现样本明明运行过却没有任何 Defender 检出，需要区分「本就没检出」「被排除项致盲」「实时保护被关」「签名被移除」「保护历史被清」这五种情况，并把配置变更时间线拼出来时加载本文"
---

# CTF Forensics - Defender/MDE 排除项与事件抑制

> **适用版本**：Windows 10 1809–25H2 / Windows 11 21H2–25H2 / Server 2016–2025 上的 Microsoft Defender Antivirus（平台 4.18.x 起统一）；MDE 传感器行为另注。
> **最后更新**：2026-12-14
> **覆盖**：排除项与保护开关的原语与前置条件、五类「无检出」的区分判据、5007/5001/1116/1117 与注册表 LastWrite 的双轨时间线，以及「进程在跑但检测事件缺失」的证明路径。
> **参考**：Microsoft Learn Defender 排除项与事件文档、MITRE T1562.001、SigmaHQ 相关规则、Eric Zimmerman 工具链。
> **边界**：本文只写 Defender/MDE 侧的配置与事件面；EDR 遥测通道本身的致盲与补洞见 `misc-windows-edr-telemetry`，Windows 取证通用流程与注册表 hive 解析见 `forensics-windows`。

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

「没有 1116」是 Defender 类取证题里信息量最低的一句话：干净的机器本来就没有 1116。有意义的判断是**检测链是否在某个时刻被改动过**。Defender 把「改配置」与「检出」写在不同事件 ID 上，又在注册表键上留 LastWrite，三处互相独立，构成可交叉验证的双轨时间线。

| # | 观察到的现象 | 更可能的机制 | 下一步验证 |
|---|---|---|---|
| 1 | 有 5007，但其后 1116 全空 | 排除项或开关变更生效 | 解析 5007 消息体的 Configuration 段 |
| 2 | 5001 出现在某时刻，此前有 1116 | 实时保护被关 | `RealTimeProtectionEnabled` 状态 |
| 3 | `Exclusions\Paths` 命中作业目录 | 定向排除 | 键 LastWrite 与 5007 时间比对 |
| 4 | 排除键在，但无任何 5007 | 写入被拦或事件被抑制 | `TamperProtection` 值、注册表 LastWrite |
| 5 | 扫描事件 1000/1001 连续多日缺失 | 计划扫描被停 | `Scan` 键的 `ScheduleQuickScanTime`、任务计划 |
| 6 | `AntispywareSignatureVersion` 日期陈旧 | 签名被移除或更新失败 | 2000/2001 类事件、MPLog |
| 7 | `Get-MpThreat` 为空但 1116 存在 | 保护历史被清 | DetectionHistory 目录 mtime 与残留文件 |
| 8 | WinDefend 仍 Running 却完全没有 1116 | 检测层被关而非服务停 | 服务状态 + 实时保护状态 + 最近扫描 |
| 9 | 磁盘上有样本却从未被扫过 | 该路径被排除 | 排除清单与文件路径求交集 |
| 10 | MDE 侧有进程事件，AV 侧无检出 | AV 被致盲但 EDR 未 | 这正是矛盾点，排除项解释不了 |

Triage 的次序是「事件 → 配置 → 键时间」：先看 5007/5001/1116/1117 的分布（只需 evtx），再看 `Get-MpPreference`/`Get-MpComputerStatus` 快照（需活体或 hive），最后用键 LastWrite 定位精确时刻。反过来做会陷入「当前配置干净，所以没问题」的误判——攻击者完全可以加排除、跑样本、再删掉排除项。

两个基线事实必须先确认，否则分析会跑偏：**默认机器本来就很少 1116**，只有当同时段存在明确的样本执行证据时，「1116 缺失」才有意义；**排除项不是全面隐身**，它只让扫描器跳过指定对象，不阻断执行、不隐藏进程创建、不影响 EDR 遥测。凡出现「排除之后连进程事件都没了」，真正的机制一定在别处。

## 核心知识点

### 排除项的四类面与两套来源

四类排除各自一个注册表子键，值名是被排除对象，值数据是 `REG_DWORD`（常见为 0，仅作占位）：

| 类型 | 本地面 `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\` | 策略面 `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\` | Cmdlet |
|---|---|---|---|
| 路径 | `Paths` | `Paths` | `-ExclusionPath` |
| 扩展名 | `Extensions` | `Extensions` | `-ExclusionExtension` |
| 进程 | `Processes` | `Processes` | `-ExclusionProcess` |
| IP | `IpAddresses` | `IpAddresses` | `-ExclusionIpAddress` |

- **本地面**由 `Add-MpPreference` 或组策略引擎写入，值数据一般写 0，防篡改开启时写不进去。
- **策略面**由 GPO / Intune 下发，写法随通道而变，常见形态是「值名 = 路径、值数据为空串」，也有以序号命名的；解析时**值名与数据都要当候选路径**看。两套并存时策略面优先，本地面仍留在注册表里，所以「有本地面排除但实际没生效」完全可能，判据是策略键是否存在。

两个易记错的语义：`ExclusionProcess` 只写镜像名时按文件名匹配任意路径，写完整路径时只匹配该位置；`ExclusionPath` 是**前缀匹配**，排除一个目录等于排除其全部子目录，所以排除 `C:\Users` 覆盖的范围远超直觉。

### 保护开关的分层与本层残留

| 层 | 典型键 | 关掉之后 | 必然残留 |
|---|---|---|---|
| 实时保护 | `Real-Time Protection\DisableRealtimeMonitoring` | 文件读写不再即时扫描 | 事件 5001；`RealTimeProtectionEnabled=False` |
| 行为监控 | `...\DisableBehaviorMonitoring` | 行为启发式失效，脚本行为链断 | 无专用事件，靠 5007 与配置快照 |
| IOAV | `...\DisableIOAVProtection` | 下载文件与附件即时检查失效 | 同上 |
| 脚本扫描 | `...\DisableScriptScanning` | 脚本内容不再送检（与 AMSI 联动） | 与 AMSI provider 侧联合判读 |
| 防篡改 | `Features\TamperProtection`（4/5 开启，0 关闭，取值随版本） | 允许后续改排除项与服务 | 键值本身与其 LastWrite |
| 签名库 | `MpCmdRun.exe -RemoveDefinitions -All` 等 | 一切特征匹配失效 | 签名版本日期停滞、2000/2001 断流 |

必须记清一条因果链：**先关防篡改，才能改排除项**。若镜像里排除项被写而 `TamperProtection` 仍是开启态，那次写入要么来自管理通道（Intune/MDE 下发的合法策略），要么走了策略键或「临时关闭再改回」。这个顺序矛盾往往就是定案点。

### 检出事件与扫描节律怎么配对

| 事件 | 含义 | 取证价值 |
|---|---|---|
| 1116 | 检出恶意软件（含威胁名、路径、动作） | 内容层最强 |
| 1117 | 对威胁执行处置并成功 | 与 1116 配对，证明动作完成 |
| 1006 | 检出但未处置（策略为仅告警） | 说明当时策略宽松 |
| 1118/1119 | 处置失败（清理/隔离失败） | 样本极可能仍在磁盘 |
| 1000/1001 | 扫描开始/完成 | 扫描节律基线 |
| 5010/5012 | 扫描失败/中止 | 「扫了但没扫完」的证据 |
| 5001 | 实时保护被关闭 | 开关变更的硬指纹 |
| 5007 | 配置变更（排除项、开关、策略） | 双轨时间线的锚点 |

配对方式决定了能下什么结论：`1116+1117` 成对说明检出并处置，样本多已不在原位；`1116` 有而 `1117` 无、伴随 `1118/1119`，说明处置失败，应优先去该路径取证；`1000` 有而 `1001` 无、伴随 `5010/5012`，说明扫描中断，覆盖率不可信。连续多日没有 `1000/1001` 则说明计划扫描被停——这本身不是攻击，但常与「让检测链静默」组合出现。

扫描节律是最容易被忽略的基线：默认每天应有一次快速扫描。镜像覆盖 30 天却只有零星几次 1000/1001，就要解释缺失原因（长期关机、任务被停、策略被改）。反过来，1000/1001 齐全而 1116 全空，说明扫描在跑但样本从未被扫到，指向排除项或「样本只在内存里」。

### 双轨时间线：5007 与注册表键 LastWrite

5007 在 Defender 配置变化时写入，消息体带 Configuration 变更描述。它是**唯一由 Defender 自己记录的时间戳**，优先级最高，但有两个局限：消息体不一定包含完整路径（不同平台版本记录粒度不同，以版本窗口为准）；它自己也能被抑制——清空或禁用 Operational 通道会让 5007 消失，此时只剩注册表。

注册表侧看 `SOFTWARE` hive 里各 `Exclusions` 子键的 LastWrite。注意三点：LastWrite 是**键**的时间，值与子键各有自己的时间，要按层级一起看；LastWrite **可被伪造**，与 5007 或文件系统证据冲突时以 `$MFT`/`$UsnJrnl` 为准；hive 文件 mtime 只能说明「有人写过这个 hive」，粒度太粗，不能替代键时间。

理想结论是三源对齐：5007 时间 ≈ 键 LastWrite ≈ 4688/4104 里出现 `Add-MpPreference` 的时间。三者一致基本可定案，只有其一存在时结论要降级为「可能」。

### MDE 与 AV 的边界：为什么排除不等于隐身

这是 2026 年最重要的一条认知。MDE 的 EDR 遥测（进程创建、网络连接、文件写入、脚本块）与 Defender Antivirus 的扫描引擎是**两条管道**：AV 排除项只影响扫描，不影响传感器上报进程与网络事件；关实时保护同样不阻断 EDR 遥测。因此「加排除 → 跑样本 → 没有进程事件」这条推理链是假的，进程事件缺失只能归因 EDR 侧（传感器被停、通道被禁、下发被拦）。

在 CTF 里这条边界是得分点：若同时给了 `DeviceProcessEvents` 与 AV 的 1116，样本在进程事件里出现而 1116 从未出现，正确结论是「AV 侧被排除项或开关致盲，EDR 未受影响」；两份都缺，则要解释 EDR 侧为何也缺——那是另一门技术。还有一类「半致盲」：ASR 规则、云保护级别（`MAPSReporting`、`SubmitSamplesConsent`）、云端超时（`CloudExtendedTimeout`）属于检测策略而非排除项，调低后未知样本不被云判，表现为 1116 变稀而非清零，要按周做基线对比才能看出来。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 2013–2019 `DisableAntiSpyware=1` | 一条注册表关掉整个 AV | 2020-08 起 Win10 2004+/Win11 消费版忽略；企业配置仍需防篡改关闭 |
| 2019+ 防篡改默认开启 | 直接改排除项/开关被拒 | 仍默认开启，「先关防篡改」成为前置步骤 |
| 2020+ MDE 与 AV 遥测分离 | 排除项不再等于全面隐身 | 仍成立，是当前分析的基本盘 |
| Win10 2004+ 平台目录 `Platform\<ver>` | `MpOav.dll` 等组件路径随平台更新漂移 | 每年多次变化，硬编码路径必然失效 |
| 2023+ Intune/MDE 策略面主导 | 策略排除覆盖本地排除 | 仍成立，只读本地键会漏掉真正生效的排除 |
| Win11 24H2 / Server 2025（2024） | 配置面收敛，服务 PPL 更严格 | 停服务类手法基本失效，只剩配置面 |
| 持续：5007 | 配置变更的可审计点 | 仍写入，消息体粒度随平台版本变化 |
| 持续：通道容量 | 高频环境覆盖旧 5007 | 造成「没有 5007」假象，需与真删除区分 |

最实用的是「防篡改默认开启」与「MDE/AV 分离」两行：前者决定攻击链的**必要前置**，后者决定结论的**边界**；搞错则手法与结论同时错。

## 攻击链与解题流程

### Step 1 读取当前扫描面与保护状态

**目的**：确定此刻哪些路径不被扫、哪些层被关，作为缺口的解释基线。

**命令**：

```powershell
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath
Get-MpPreference | Select-Object -ExpandProperty ExclusionProcess
reg.exe query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions" /s
reg.exe query "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions" /s
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled,
  RealTimeProtectionEnabled, BehaviorMonitorEnabled, AntispywareSignatureVersion,
  AntispywareSignatureLastUpdated, QuickScanStartTime
```

**失败分支**：非管理员运行时部分字段可能为空，但排除项一般可读。若 `Get-MpComputerStatus` 报服务未运行，说明 `WinDefend` 被停或损坏，这本身是重大发现，转去查服务状态与 7034/7036。策略面键不存在是常态，不代表没有排除，以 `Get-MpPreference` 的合并结果为准。

### Step 2 建立「检测链曾经正常」的基线

**目的**：证明某时刻之前扫描与检出是工作的，从而把后续空洞变成「中断」而非「常态」。

**命令**：

```powershell
$log = 'Microsoft-Windows-Windows Defender/Operational'
Get-WinEvent -LogName $log -MaxEvents 3000 | Group-Object Id |
  Sort-Object Count -Descending | Select-Object Name, Count
Get-WinEvent -LogName $log -Oldest -MaxEvents 50 |
  Where-Object Id -in 1116,1117,1000,1001,5001,5007 |
  Select-Object TimeCreated, Id
```

**失败分支**：日志为空或通道不存在时退回文件系统侧：`C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log` 与 `Scans\History\Service\DetectionHistory\` 是否存在、mtime 是否连续。两者都缺时无法建立基线，结论只能写「无法证明曾经工作」。

### Step 3 施加排除或开关，并记录 t0

**目的**：在可控时刻制造缺口，同时知道会留下哪条痕迹。

**命令**：

```powershell
reg.exe query "HKLM\SOFTWARE\Microsoft\Windows Defender\Features" /v TamperProtection
Add-MpPreference -ExclusionPath "C:\work" -ErrorAction Stop
Add-MpPreference -ExclusionExtension ".exe" -ErrorAction Stop
Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
"t0=$(Get-Date -Format o)" | Out-File -Encoding utf8 C:\work\t0.txt
```

**失败分支**：报「拒绝访问」或 `0x800106ba` 类错误通常是防篡改开启或策略锁定，此时排除项写不进去——不要伪造结论，改走策略面或直接说明该原语不可用。`Add-MpPreference` 成功后**一定**会尝试写 5007；若之后没有 5007，说明 Defender 侧事件写入被一并抑制了，这是更严重的发现。

### Step 4 在缺口内执行，收集反向证据

**目的**：制造「有执行、无检出」的事实，同时保留能证明执行的其他源。

**命令**：

```powershell
Set-Content -Path "C:\work\payload.txt" -Value "EICAR-TEST-MARKER" -Encoding ascii
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object { $_.Id -in 1,11 } | Select-Object TimeCreated, Id, Message
Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 50 |
  Where-Object Id -in 1116,1117,1006 | Select-Object TimeCreated, Id
```

**失败分支**：Sysmon 未部署时用 4688 与 `$UsnJrnl` 的 `FILE_CREATE` 补位。若样本只是落地而从未执行，「无 1116」完全正常，不能作为致盲证据——必须区分「落地」（EID 11）与「执行」（EID 1/4688），拿一个从未执行的文件论证「Defender 没检出」是这类题最常见的错误。

### Step 5 取证反推：拼双轨时间线并量化缺口

**目的**：给出「何时被改、改了哪一类、缺口多大」的可复核结论。

**命令**：

```powershell
$log = 'Microsoft-Windows-Windows Defender/Operational'
Get-WinEvent -FilterHashtable @{LogName=$log; Id=5007} |
  Select-Object TimeCreated, @{n='Cfg';e={($_.Message -split "`n" |
    Select-String -Pattern 'Configuration|Exclusion' | Select-Object -First 2) -join ' | '}}
Get-WinEvent -FilterHashtable @{LogName=$log; Id=1116} |
  Group-Object {$_.TimeCreated.ToString('yyyy-MM-dd')} | Select-Object Name, Count
```

**失败分支**：5007 全部缺失时改读 `SOFTWARE` hive 的键 LastWrite（离线用 Registry Explorer，活体用 `regipy`），并与 hive 文件在 `$MFT` 中的写入时间交叉。两条时间线都拿不到时，只能给出「配置面不可考」，把重心移到检出的存在性上。

## 常见变体与绕过

1. **路径排除**：`Add-MpPreference -ExclusionPath C:\work`，最常见；键落 `Exclusions\Paths`。
2. **扩展名排除**：`-ExclusionExtension .exe`，一次覆盖全盘同类文件，比路径排除更划算也更粗暴。
3. **进程排除**：`-ExclusionProcess payload.exe` 按名匹配，写完整路径则按位置匹配。
4. **IP 排除**：`-ExclusionIpAddress` 让 C2 地址不被网络检查，痕迹在 `IpAddresses` 子键。
5. **策略面排除**：直接写 `Policies\...\Exclusions`，可绕开本地面的防篡改限制，需要更高权限。
6. **关实时保护**：`-DisableRealtimeMonitoring $true`，留下 5001 与状态位，是最容易被发现的开关。
7. **只关行为监控/IOAV/脚本扫描**：不触发 5001，检测面收窄但仍有 1116 残留，属于「变稀」型致盲。
8. **移除签名库**：`MpCmdRun.exe -RemoveDefinitions -All`，特征匹配全失效，签名版本日期停滞是硬指纹。
9. **停服务**：`sc stop WinDefend` 在 PPL 与防篡改下被拒，失败本身会留在 7034/7036 或错误记录里。
10. **清保护历史**：界面「清除保护历史」删掉 DetectionHistory 下的文件，1116 事件仍在而 `Get-MpThreat` 变空，两者矛盾即证据。
11. **临时改后改回**：加排除、跑样本、删排除。5007 留下成对的增/删记录，注册表 LastWrite 只留最后一次，正是双轨不一致的典型。

## 工具与脚本模板

| 工具/命令 | 用途 | 读写性质 |
|---|---|---|
| `Get-MpPreference` | 四类排除项与开关快照 | 只读 |
| `Get-MpComputerStatus` | 保护状态、签名版本、扫描时间 | 只读 |
| `Get-MpThreat` / `Get-MpThreatDetection` | 威胁与检出历史 | 只读 |
| `reg query ...\Exclusions /s` | 本地面与策略面排除 | 只读 |
| `wevtutil qe "...Windows Defender/Operational"` | 按 XPath 取事件，可离线 | 只读 |
| `Get-WinEvent -FilterHashtable` | 时间窗 + ID 过滤 | 只读 |
| `MpCmdRun.exe -GetFiles` | 打包 Support 目录为 CAB（含 MPLog） | 写 CAB（诊断用） |
| `sc qc WinDefend` / `Get-Service WinDefend,Sense` | 服务与传感器状态 | 只读 |
| Registry Explorer / `regipy` | 读 hive 键 LastWrite | 只读 |
| `MFTECmd` / `UsnJrnl2Csv` | `$MFT` 与 `$UsnJrnl` 时间线 | 只读 |
| `EvtxECmd` | 批量解析 evtx 为 CSV | 只读 |
| `chainsaw hunt` + SigmaHQ | 批量筛 5007 与排除项变更 | 只读 |

下面这个只读脚本把「排除项 / 文件落地 / 检出事件」三者对上，判断缺口是否指向排除项：

```python
#!/usr/bin/env python3
# 只读脚本：交叉核对排除项、Sysmon 文件落地与 Defender 检出事件
# 输入 1：Get-MpPreference | Select -Expand ExclusionPath > ex_paths.txt（每行一个路径）
# 输入 2：Sysmon Id=11 导出 CSV，列 TimeCreated/Path（Properties[6]）
# 输入 3：Defender Operational 导出 CSV，列 TimeCreated/Id/Message
# 用法：python cross_check.py --exclusions ex_paths.txt \
#        --writes file_writes.csv --defender defender.csv
import argparse
import csv
import sys
from collections import Counter
from datetime import datetime

FMT = ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S")


def parse_time(text):
    text = (text or "").strip()
    for fmt in FMT:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "")).replace(tzinfo=None)
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exclusions", required=True)
    ap.add_argument("--writes", required=True)
    ap.add_argument("--defender", required=True)
    args = ap.parse_args()

    # 前缀匹配：排除目录等于排除其全部子目录
    exclusions = []
    with open(args.exclusions, encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            value = line.strip().strip('"')
            if value:
                exclusions.append(value.lower().rstrip("\\"))
    print(f"排除项 {len(exclusions)} 条")

    hits, first = Counter(), {}
    with open(args.writes, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            target = (row.get("Path") or "").strip().lower()
            if not target:
                continue
            for ex in exclusions:
                if target == ex or target.startswith(ex + "\\"):
                    hits[ex] += 1
                    t = parse_time(row.get("TimeCreated"))
                    if t and (ex not in first or t < first[ex]):
                        first[ex] = t
    for ex, cnt in hits.most_common():
        print(f"[落地命中] {ex} <- {cnt} 次，最早 {first.get(ex)}")

    counts, changes = Counter(), []
    with open(args.defender, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            eid = (row.get("Id") or "").strip()
            if not eid.isdigit():
                continue
            counts[int(eid)] += 1
            if int(eid) in (5001, 5007):
                changes.append((parse_time(row.get("TimeCreated")), int(eid),
                                (row.get("Message") or "")[:110].replace("\n", " ")))
    print(f"检出计数 {dict(sorted(counts.items()))}")

    detections = counts.get(1116, 0)
    if hits and not detections:
        print("[结论] 命中排除项的落地存在且零检出：指向排除项致盲")
    elif hits and detections:
        print("[结论] 命中与检出并存：检查检出是否只覆盖非排除路径")
    elif not hits and not detections:
        print("[结论] 无命中且零检出：不应归因排除项，另找机制")

    for t, eid, msg in sorted(x for x in changes if x[0]):
        print(f"[变更] {t} EID={eid} {msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

判读要点：出现 `[落地命中]` 说明有文件进了不被扫的路径；若同时 `1116` 为 0，缺口与排除项同向，可写「排除项致盲」。若命中为 0 而检出也为 0，排除项不是原因，应转查实时保护、签名库与保护历史。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把「无 1116」当成被致盲 | 干净机器本就没有检出 | 先证明基线：历史 1116/1000/1001 是否存在 |
| 只读本地面排除键 | 漏掉真正生效的策略面 | 同时读 `Policies\...\Exclusions` 与 `Get-MpPreference` |
| 只取值数据不取值名 | 策略面「值名 = 路径」被漏掉 | 解析时值名与数据都当候选 |
| 用排除项解释进程事件缺失 | 因果链错误 | 排除项不影响 EDR 遥测，缺失应归因 EDR 侧 |
| 拿未执行的文件论证无检出 | 文件只落地、从未被扫 | 落地看 EID 11，执行看 EID 1/4688 |
| 直接信键 LastWrite | 可能被伪造 | 与 5007、`$MFT`/`$UsnJrnl` 交叉 |
| 忽略「加排除再删」 | 只看最终配置，判定「无排除」 | 5007 时间线会出现成对的增/删记录 |
| 混用本地时间与 UTC | 三条时间线错位 8 小时 | 统一 `ToUniversalTime()` 后再对齐 |

## 进阶方向

1. **5007 消息体结构化解析**：各平台版本的 Configuration 段格式不同，做一份版本到正则的映射，可自动提取「改的是哪一项」（`未验证` 全版本覆盖）。
2. **MPLog 与事件双向校验**：MPLog 记录扫描请求细节，若某路径的请求存在而事件侧无检出，可证明「扫过但没命中」。
3. **DetectionHistory 二进制解析**：`Scans\History\Service\DetectionHistory` 下文件与 1116 的对应关系，可用于恢复被清空的记录。
4. **企业环境的策略面归因**：从 Intune/MDE 策略下发记录反推谁在何时加了排除项，这是 2026 年真实响应的主路径。
5. **跨主机平台版本比对**：同批次机器里版本偏低的节点可能被刻意降级以规避某些检测能力（需资产基线才能判）。

## 参考来源

- [Microsoft Defender Antivirus exclusions on Windows Server](https://learn.microsoft.com/en-us/defender-endpoint/configure-server-exclusions-microsoft-defender-antivirus) （访问于 2026-12-14）
- [Get-MpPreference](https://learn.microsoft.com/en-us/powershell/module/defender/get-mppreference) （访问于 2026-12-14）
- [Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus) （访问于 2026-12-14）
- [Microsoft Defender Antivirus troubleshooting and event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) （访问于 2026-12-14）
- [Prevent changes to security settings with tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001 Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [SigmaHQ/sigma 规则仓库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
- [Eric Zimmerman 工具集（MFTECmd / EvtxECmd / Registry Explorer）](https://ericzimmerman.github.io/) （访问于 2026-12-14）
