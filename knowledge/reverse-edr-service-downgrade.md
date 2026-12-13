---
title: "CTF Reverse - EDR 服务降级与回滚"
categories: ["reverse"]
topics:
  - "服务停止、禁用、删除的三道权限门"
  - "驱动卸载与 minifilter 实例的额外约束"
  - "版本回滚到旧分支的可行性与代价"
  - "配置降级：云查、扫描计划与排除项"
  - "7045/4697/1102/5007 事件面与字段级取证"
signals:
  - "sc query 目标服务返回 5（拒绝访问），而 1060 才是服务不存在"
  - "sc config <svc> start= disabled 同样返回 5"
  - "服务键已删除，但 fltmc filters 仍能看到该厂商过滤器"
  - "Security 日志出现 1102（审计日志被清空）"
  - "7045 的 ImagePath 指向旧版本目录，而非当前版本安装路径"
  - "Get-MpComputerStatus 的 AMEngineVersion 比补丁基线更小"
  - "Get-MpPreference 的 DisableRealtimeMonitoring 为 True、ScanScheduleDay 为 8（从不扫描）"
  - "排除项注册表键下新增了路径或进程条目"
load_when: "需要判断 EDR 的服务能否被停止、禁用或删除，评估版本回滚与配置降级的残余面，或要为一次服务变更做字段级取证时加载本文。"
---

# CTF Reverse - EDR 服务降级与回滚
> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）、Windows Server 2019（17763）/ 2022（20348）；Defender 与第三方 agent 的版本差异在「时效性」小节统一说明
> **最后更新**：2026-12-14
> **覆盖**：只覆盖服务与配置这一侧——停止/禁用/删除的权限模型、驱动卸载、版本回滚、配置降级，以及每一步的事件面；不覆盖驱动利用、内核回调摘除与 PPL 绕过
> **参考**：Microsoft Learn（Service Security and Access Rights / ControlService / ChangeServiceConfigW / DeleteService / QueryServiceStatusEx）、MITRE ATT&CK T1489 与 T1562.001、Sysinternals Sysmon 文档
> **边界**：遥测字段的产品差异、告警调优与日志结构交给 `knowledge/misc-windows-edr-telemetry.md`；BYOVD 的驱动加载与易受攻击驱动清单见 `knowledge/misc-windows-byovd.md`；借厂商安装器达成的同一目的见 `knowledge/reverse-byoi-installer-abuse.md`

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

1. **`sc query` 返回 5 而不是 1060** → 服务存在但被 ACL 或厂商 tamper 通道拒绝，这两个码的区别就是「装没装」与「让不让你看」→ `sc query <svc> & echo %ERRORLEVEL%`
2. **`sc config ... start= disabled` 也返回 5** → 说明拦在配置写入而不是查询，属于自保护的写路径拦截 → `sc qc <svc>` 与 `sc sdshow <svc>` 对照看 DACL
3. **服务键删掉了，`fltmc filters` 里还有它** → 只删注册项不会卸载已加载的驱动，过滤仍在 I/O 路径上 → `fltmc filters & fltmc instances -v C:`
4. **`driverquery` 里该驱动状态仍是 `Running`** → 服务对象没了但驱动对象还活着，重启才会真正消失 → `driverquery /v /fo csv | findstr /i "<vendor>"`
5. **Security 1102 出现** → 审计日志被清空，这本身比任何服务变更都值得关注，且会盖住前面的证据 → `wevtutil qe Security /q:"*[System[(EventID=1102)]]" /f:text`
6. **7045 的 `ImagePath` 指向旧版本目录** → 有人装了旧版包，属于回滚而不是全新安装 → 与 `Get-Item` 的 `FileVersion` 交叉验证
7. **`AMEngineVersion`/`AMProductVersion` 变小** → 版本回滚的直接证据；但也可能是分批推送导致的滞后，需要看更新时间 → `Get-MpComputerStatus | Select AMEngineVersion, AMProductVersion`
8. **`ScanScheduleDay` 为 8** → 8 表示「从不」，是配置降级里最典型的一个值 → `Get-MpPreference | Select ScanScheduleDay, MAPSReporting, SubmitSamplesConsent`
9. **排除项键下多出条目** → 排除项是最省事的「合法降级」，进了排除列表的文件不再被扫描 → `Get-MpPreference | Select -Expand ExclusionPath`
10. **Defender Operational 出现 5007** → 配置变更事件，能对上「谁在什么时候改了策略」→ `Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 50`

## 核心知识点

### 服务控制的三道门：SCM 权限、服务 DACL 与驱动层拦截
停一个服务要连续过三关，任一关失败都表现为「返回 5」，但根因完全不同：

| 门 | 检查对象 | 关键权限/判据 | 失败表现 |
| --- | --- | --- | --- |
| SCM | `OpenSCManager` | `SC_MANAGER_CONNECT`、`SC_MANAGER_ENUMERATE_SERVICE` | 打开 SCM 就失败，影响面是全部服务 |
| 服务对象 | `OpenService` | `SERVICE_STOP`、`SERVICE_CHANGE_CONFIG`、`DELETE` | 单个服务失败，其它服务正常 |
| 驱动层 | 厂商自保护驱动 | 拦截服务/注册表写操作并伪造 `ERROR_ACCESS_DENIED` | 同 5，但同一调用在安全模式下会成功 |

第三道门最容易误判：它不是 ACL，而是内核驱动在 `NtControlService`/`NtSetValueKey` 路径上做的过滤。判据是「同一操作在安全模式/关闭自保护后成功」——这需要能改自保护状态，通常做不到，所以更实用的判据是**看服务 DACL 是否本来就允许**：`sc sdshow <svc>` 里 `BA`（Builtin Administrators）若有 `CCLCSWRPWPDTLOCRSDRCWDWO`，说明 ACL 放行，剩下的 5 就只能来自驱动层。

### 停止、禁用、删除：三条路径的语义与残留
三种动作经常被混为一谈，实际效果差别很大：

- **停止**：`ControlService(SERVICE_CONTROL_STOP)`，只影响当前运行实例，`Start` 值不变，重启后照旧启动。返回 `1061` 表示服务当前不接受控制（正在启动/停止中）。
- **禁用**：`ChangeServiceConfig(START_DISABLED)`，写 `Start=4`，**不会停止正在运行的实例**，下次开机才生效。返回 `1072` 表示服务被标记删除。
- **删除**：`DeleteService`，把服务对象标记为删除，等所有打开句柄关闭后才真正消失；注册表 `Services\<name>` 键通常在重启后彻底移除。删键而不删服务对象，或删服务对象而不重启，都会留下不一致状态。

关键细节：服务对象的 DACL 与注册表键的 ACL 是两套。`sc delete` 走的是服务对象上的 `DELETE` 权限，而直接 `reg delete` 走的是注册表键的 ACL——后者在 Defender 这类产品上通常只有 `SYSTEM` 与 `TrustedInstaller` 可写，管理员也改不动。

### 驱动卸载：为什么 minifilter 比服务难停
服务能停掉不代表驱动能卸载，二者是两套对象：

- 驱动对象由 `NtUnloadDriver` 卸载，需要 `SeLoadDriverPrivilege`；普通管理员默认没有这个特权，需要显式启用。
- minifilter 还额外受过滤器管理器约束：卷上有实例挂载时 `fltmc unload` 会失败（返回 `FLT_` 前缀的错误码），必须先 detach 实例。
- ELAM 注册的驱动（`Start=0`、`Type=1`）在启动早期加载，用户态根本无法让它「不存在」，只能等重启后不再加载。
- 卸载顺序通常要求先停用户态服务再由服务发 `NtUnloadDriver`，直接删服务键会让引用计数错乱——这是「删干净了却还在过滤」的根因。

判断驱动是否真的退出，看两处：`fltmc filters` 的列表长度，以及 `driverquery` 里该驱动的 `State`。两者都干净了才算卸载完成，且多半需要一次重启。

### 版本回滚：为什么降级仍能装、以及代价
回滚在工程上比「停服务」更可行，因为它借用的是产品的正常升级通道，只是把方向反过来：

- 安装器通常不阻止「安装同产品旧版本」，除非产品显式写了降级保护（比较 `ProductVersion` 后拒绝）。要求卸载后再装是最常见的形态。
- 旧版包的分发渠道：厂商归档下载页、企业内部软件仓库、`C:\Windows\Installer` 里的缓存 MSI、以及升级失败后留下的回滚副本。
- 回滚后的签名仍然有效（签名绑证书不绑版本），所以「签名有效」不能作为「是最新版」的判据。
- 代价是双重的：控制台的版本合规告警会立刻变红；自动更新通道会在数小时内把版本推回去，除非同时禁用了更新服务——而那又是一个独立的服务变更事件。

回滚的价值在于「旧版的某个行为差异」：更宽松的默认策略、更少的遥测项、或者一个已在新版修掉的解析缺陷。**写结论时必须带版本窗口**，不能写「旧版可用」这种无法证伪的话。

### 配置降级：云查、扫描级别与排除项
不需要停服务也能显著削弱防护，这是成本最低的一类：

| 面 | 字段/键 | 语义 | 生效前提 |
| --- | --- | --- | --- |
| 实时保护 | `DisableRealtimeMonitoring` | 关闭实时监控（旧字段，部分版本仅记录不生效） | 需 tamper 关闭 |
| 云查 | `MAPSReporting`、`SubmitSamplesConsent` | 降低或关闭云端样本上报，云查判定退化 | 需 tamper 关闭 |
| 扫描计划 | `ScanScheduleDay`（8 = 从不）、`ScanAvgCPULoadFactor` | 让例行扫描不发生或极轻 | 局部可写 |
| 首见阻断 | `DisableBlockAtFirstSeen` | 关掉「首次见到即阻断」 | 需 tamper 关闭 |
| 排除项 | `ExclusionPath`、`ExclusionExtension`、`ExclusionProcess` | 指定对象不再被扫描，是最常见的「合法降级」 | 需 tamper 关闭；落盘在 `Exclusions` 键 |
| 策略层 | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` | 策略优先于本地设置，本地改动会被覆盖 | 需域管权限或本地策略写入权 |

两个必须记住的默认值事实：策略键优先于本地键，本地改完看起来成功、`Get-MpPreference` 也可能回显新值，但真正生效的是策略；而 `DisableAntiSpyware` 这类老开关在 2020 年之后对消费级默认被忽略，在 tamper 保护开启时也基本无效——把「这个值写进去了」当成「防护被关了」是典型误判。

### 事件面：7045 / 4697 / 1102 / 4657 / 5007
每一步动作都有对应事件，字段级取证比「看到服务变了」有用得多：

| 动作 | 事件 | 关键字段 |
| --- | --- | --- |
| 安装服务 | System 7045 | `ServiceName`、`ImagePath`、`ServiceType`、`StartType`、`AccountName` |
| 安装服务（审核） | Security 4697 | `SubjectUserName`、`ServiceName`、`ServiceFileName`、`ServiceStartType` |
| 进程创建 | Security 4688 / Sysmon 1 | `NewProcessName`、`CommandLine`（需开启命令行记录）、`ParentProcessName` |
| 注册表值写入 | Security 4657 / Sysmon 13 | `ObjectName`、`ValueName`；4657 需要在该键上配 SACL |
| 日志清空 | Security 1102 | `SubjectUserName`、`SubjectDomainName` |
| Defender 配置变更 | Defender/Operational 5007 | 新旧配置项，能直接看出改了哪个字段 |
| Defender 实时保护关闭 | Defender/Operational 5001 | 关闭时间点，早于它的一切行为都可疑 |

取证顺序很重要：**先固定 1102 是否存在**，因为它会把前面所有证据一起抹掉；再看 7045/4697 建立「谁装了什么」，最后用 4657/Sysmon 13 补「改了哪个值」。只有 7045 没有 4697，说明审计策略没开；只有 4697 没有 7045，说明 System 日志被转发或清理过。

### 时效性：当前版本窗口与失效分层
**依赖窗口**：服务控制 API（`ControlService`/`ChangeServiceConfig`/`DeleteService`）的语义在 Win10 22H2 到 Win11 24H2、Server 2019/2022 上完全一致，不随构建变化。变的是**产品的自保护强度与默认配置**。

**三层状态（2026-12 视角）**：
- **原语仍成立**：用合法管理员权限停/禁/删**未受保护**的服务；读服务配置、读事件、读排除项。这些在任何版本上都成立。
- **需要额外前置条件**：停/改受保护服务需要 tamper 关闭或走厂商授权通道；卸载 minifilter 需要 `SeLoadDriverPrivilege` 且无实例挂载；改 Defender 配置需要 SYSTEM 且 tamper 关闭。
- **已被默认策略封堵/仅剩检测面**：把「停服务」当作让 EDR 失效的标准手法已不成立。tamper 保护在企业侧由 Intune/MDE 统一下发并默认开启；Defender 注册表键的 ACL 收紧到只有 `SYSTEM`/`TrustedInstaller` 可写；HVCI 让「改内核数据」这条路也基本堵死。

**近 24 个月变化（2024–2026）**：
1. 消费级与商用级的 tamper 保护都转为默认开启，`sc stop WinDefend` 的失败率明显上升，返回 5 的比例远高于 2022 年。
2. 微软在 2024–2025 推进易受攻击驱动清单与内存完整性默认化（Win11 侧 HVCI 与驱动阻止列表组合），驱动层的「换一个能加载的旧驱动」空间被压缩。
3. 配置项的可写面在收缩：排除项、云查、首见阻断这些高价值字段被集中到受保护键下，本地管理员直接改会失败。
4. 版本回滚仍在可用面内，但企业侧的版本合规校验与自动回推（数小时内）让它只能算「短窗口」，不再是稳定手法。

**结论**：这一类技术今天属于**条件可用 + 高噪声**。它能在特定配置下真的降低防护强度，但每一步都留事件，且厂商把「服务停止 + 配置变更」的组合做成了独立告警场景。

## 攻击链与解题流程

**Step 1 · 只读盘点：服务、依赖与驱动**

**目的**：先建立「哪些对象存在、谁依赖谁」的地图，避免在错误的层级上动作（停服务不等于停驱动）。

**命令**：
```powershell
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -match 'Program Files|Windows Defender' } |
  Select-Object Name, State, StartMode, ProcessId, PathName
Get-Service <agent-service> -ErrorAction SilentlyContinue | ForEach-Object {
  sc.exe enumdepend $_.Name      # 依赖链：停谁会影响谁
}
fltmc filters; fltmc instances -v C:
```

**失败分支**：`Win32_Service` 查询被 WMI 策略限制 → 退回 `sc query type= service state= all`；`enumdepend` 返回 5 → 依赖信息拿不到，改从注册表 `DependOnService` 值读；`fltmc` 非管理员不可用 → 用 `driverquery /v` 与 `Type=2` 的服务项推断。

**Step 2 · 判定保护层在哪一道门**

**目的**：区分「ACL 拒绝」与「驱动层拦截」，这决定后面还有没有合法路径。

**命令**：
```powershell
sc.exe sdshow <agent-service>          # 看 DACL 是否给 BA 写入权
(Get-MpComputerStatus).IsTamperProtected
Get-WinEvent -LogName "Microsoft-Windows-Windows Defender/Operational" -MaxEvents 20 |
  Where-Object Id -in 5001, 5007 | Select TimeCreated, Id, Message
```

**失败分支**：`sdshow` 显示 BA 有 `RPWPDT` 但操作仍返回 5 → 驱动层拦截，除授权通道外无解；`IsTamperProtected=True` → 所有写操作都会失败，转去评估「不改配置能不能达成目的」；产品日志通道名不同 → 用 `Get-WinEvent -ListLog *defender*` 或厂商文档确认真实通道。

**Step 3 · 评估回滚与降级面**

**目的**：判断「不碰服务也能削弱防护」这条路是否可行，以及降级的窗口有多长。

**命令**：
```powershell
Get-MpComputerStatus | Select AMEngineVersion, AMProductVersion, AntivirusSignatureVersion
Get-MpPreference | Select ScanScheduleDay, MAPSReporting, SubmitSamplesConsent,
  DisableRealtimeMonitoring, DisableBlockAtFirstSeen
(Get-MpPreference).ExclusionPath
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /s
```

**失败分支**：`Get-MpPreference` 报错（非 Defender 产品）→ 改读产品自己的配置键；排除项为空但 `ExclusionPath` 有值 → 是策略下发，本地改不动；策略键存在 → 本地改动会被覆盖，先确认策略归属。

**Step 4 · 在授权环境逐步复现并采证**

**目的**：把「能不能」变成「每一步留什么事件」，为检测与缓解提供可复核数据。

**命令**：
```powershell
# 隔离测试机，按「停止 → 禁用 → 删除 → 驱动卸载」逐步执行并采集
$steps = 'stop','disable','delete','unload'
foreach ($s in $steps) {
  "[$(Get-Date -f o)] step=$s" | Out-File -Append "$env:TEMP\steps.log"
  Get-WinEvent -LogName System -MaxEvents 5 | Select TimeCreated, Id | Out-File -Append "$env:TEMP\steps.log"
  # 每一步按厂商文档/最小复现执行，记录返回码与 fltmc 输出
  fltmc filters | Out-File -Append "$env:TEMP\steps.log"
}
```

**失败分支**：第一步就返回 5 → 该主机处于 tamper 保护，后续步骤全部无意义，直接跳到结论；服务被删但 `fltmc` 仍有条目 → 记录为「用户态已失效、内核仍在」，不要合并成一个结论；`1102` 出现在步骤日志里 → 说明有人清了日志，时间线需要重排。

**Step 5 · 输出「最小可检集合」与恢复路径**

**目的**：把结论写成可被检测方直接落地的形式，而不是一句「可以停」。

**命令**：
```powershell
[pscustomobject]@{
  Step         = 'stop-service'
  ReturnCode   = 5
  Gate         = 'tamper-driver'      # acl | tamper-driver | none
  Events       = '7045,4688,5007'
  Residual     = 'minifilter still attached'
  RecoverPath  = 'restart + auto-update within 4h'
} | ConvertTo-Json
```

**失败分支**：无法确定是哪道门 → 在结论里标注「未验证」并给出下一步判据（例如安全模式下复测）；恢复时间无法测量 → 用自动更新服务的下一次检查时间代替，并注明是上界。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价/检测面 |
| --- | --- | --- | --- |
| 停止服务（`ControlService`） | 无 tamper | 只影响当前实例，重启即恢复 | 7045 之外的 4688 与服务状态日志；噪声最大 |
| 禁用自启（`Start=4`） | 无 tamper | 不停当前实例，只影响下次开机 | 需重启才生效，且 Sysmon 13 记录键写入 |
| 删除服务键 | 键 ACL 可写 | 删键不等于卸载驱动，最容易留下「还在过滤」 | 7045 缺失但 `fltmc` 仍在，反而是异常信号 |
| 停依赖链 | 目标服务依赖其它服务 | 通过停依赖服务间接达成，绕过针对单一服务的规则 | 影响面大，容易触发可用性告警 |
| 驱动卸载（`NtUnloadDriver`/`fltmc unload`） | 有 `SeLoadDriverPrivilege`、无实例挂载 | 直接拆内核面，比停服务彻底 | 需要特权与 detach 实例，失败码分散 |
| WMI 服务变更 | 需要绕开用户态 hook 面 | `Win32_Service.Change`/`StopService` 走 WMI 服务 | `WMI-Activity` 日志记录查询语句与客户端 PID |
| 版本回滚 | 有旧版包且未设降级保护 | 借正常安装通道反向走，签名仍有效 | 版本合规告警 + 数小时内被回推 |
| 配置降级 | tamper 关闭或越权 | 不停服务、不删键，只削弱判定 | 5001/5007 + 配置键的 4657/Sysmon 13 |
| 排除项注入 | tamper 关闭且有 SYSTEM | 让目标路径「合法地」不被扫描 | 排除项键写入是专门规则，命中率高 |
| 服务账户降权 | 可写服务配置 | `LocalSystem` → `LocalService`，功能降级而非停止 | 服务仍运行但权限不足，监控面小 |

## 工具与脚本模板

1. **sc.exe**：`query`/`qc`/`sdshow`/`enumdepend`/`stop`/`config`/`delete`，全部服务操作的基准工具，注意退出码与文本同时看。
2. **Get-Service / Set-Service**：PowerShell 封装，`Set-Service -StartupType Disabled` 等价于 `Start=4`。
3. **Get-CimInstance Win32_Service**：结构化字段多，可一次筛出 `PathName` 在厂商目录的服务。
4. **Get-WinEvent**：按 `Id`/`ProviderName` 聚合 7045、4697、1102、5001、5007，比 wevtutil 更适合脚本。
5. **wevtutil**：`qe <channel> /q:"*[System[(EventID=7045)]]" /f:text`，无 PowerShell 时的兜底。
6. **Get-MpComputerStatus**：`IsTamperProtected`、`AMEngineVersion`、`RealTimeProtectionEnabled` 的当前值。
7. **Get-MpPreference / Set-MpPreference**：读配降级面；写操作在 tamper 开启时基本都会失败。
8. **fltmc**：`filters`、`instances -v`、`unload`，判断 minifilter 是否真的卸载。
9. **driverquery**：`/v /fo csv`，非管理员可用的驱动状态视图。
10. **reg query**：读 `Services`、`Policies`、`Exclusions` 三类键，注意 ACL 只允许读的部分。
11. **Process Monitor**：过滤 `Operation is RegSetValue` 或 `Process Name is sc.exe`，看真实写入路径。
12. **Sysmon**：EventID 1/12/13 补足 4688 与 4657 的缺口，尤其是命令行与注册表值。

```powershell
# 用途：只读体检。盘点安全产品服务的状态、配置面与保护层级，
# 并列出最近的服务安装与配置变更事件。不执行任何修改动作。
$vendorPattern = 'Defender|CrowdStrike|Sentinel|ESET|Symantec|Trend|Sophos|Trellix|Cylance'

$services = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
    Where-Object { $_.PathName -match $vendorPattern -or $_.Name -match $vendorPattern } |
    ForEach-Object {
        $svc = $_
        # 签名主体比服务名可靠：先从 ImagePath 里抠出可执行文件
        $exe = if ($svc.PathName -match '^"([^"]+)"') { $matches[1] }
               elseif ($svc.PathName) { ($svc.PathName -split ' ')[0] } else { $null }
        $signer = $null
        if ($exe -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
            $signer = (Get-AuthenticodeSignature -LiteralPath $exe).SignerCertificate.Subject
        }
        [pscustomobject]@{
            Name     = $svc.Name
            State    = $svc.State
            StartMode= $svc.StartMode
            ImagePath= $exe
            Signer   = $signer
            # sdshow 只读，用来判断 ACL 是否放行管理员写入
            Sddl     = (sc.exe sdshow $svc.Name) -join ''
        }
    }

$svcEvents = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -MaxEvents 20 -ErrorAction SilentlyContinue |
    ForEach-Object {
        $x = [xml]$_.ToXml()
        [pscustomobject]@{
            Time = $_.TimeCreated
            Name = $x.Event.EventData.Data[0].'#text'
            Path = $x.Event.EventData.Data[1].'#text'
        }
    }

$defenderChanges = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.Id -in 5001, 5007 } |
    Select-Object TimeCreated, Id

[pscustomobject]@{
    Services        = $services
    RecentServices  = $svcEvents
    DefenderChanges = $defenderChanges
    TamperProtected = try { (Get-MpComputerStatus).IsTamperProtected } catch { 'n/a' }
} | ConvertTo-Json -Depth 5
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `sc stop` 返回 5，就断定「没权限」 | 同一错误码也可能来自厂商驱动层拦截 | 先 `sc sdshow` 看 DACL 是否本就放行管理员；放行则说明拦在驱动层 |
| 服务删除成功，就认为防护已失效 | 驱动对象未卸载，minifilter 仍在 I/O 路径 | `fltmc filters` 与 `driverquery` 交叉；重启后再看一次 |
| `Set-MpPreference` 回显成功，实际配置没变 | 策略键 `HKLM\SOFTWARE\Policies\...` 优先于本地键 | 改完立刻 `Get-MpPreference` 复查，并读策略键确认归属 |
| 回滚成功但几小时后版本又变回去 | 自动更新通道仍在推送，回滚只是短窗口 | 查更新服务的下次检查时间与更新日志，把窗口时长写进结论 |
| 把 1102 当成「服务被降级」的证据 | 1102 是日志清空，是另一个独立动作 | 按时间线排序，确认 1102 与服务变更的先后关系 |
| 4688 里没有 CommandLine，就以为没有记录 | `ProcessCreationIncludeCmdLine` 未启用 | 查审核策略；改用 Sysmon 1 的 `CommandLine` |
| 服务被标记删除后仍能 query 到 | `DeleteService` 只是打标记，等句柄全关 | 看返回 1072，或重启后复查服务是否彻底消失 |
| `fltmc unload` 失败就以为是权限问题 | 卷上仍有实例挂载，必须先 detach | `fltmc instances -v <vol>` 看实例，再决定 detach 还是重启 |

## 进阶方向

1. **tamper 保护的实现边界**：究竟拦在哪些 API 路径上（服务控制、注册表、排除项写入是否同一处），缺少公开的逐 API 说明（未验证）。
2. **删除服务后驱动引用计数的恢复**：删键后重启，驱动是否一定不加载，取决于 `Start` 值是否随键一起消失，需要固定构建实测（未验证）。
3. **24H2 配置项差异**：Defender 在 24H2 上部分旧字段变成「只记录不生效」，哪些字段已失效需要逐项对照发布说明（未验证）。
4. **WMI 路径与 SCM 路径的遥测差异**：`Win32_Service.Change` 与 `sc config` 在厂商日志中的记录粒度是否一致，尚未见公开对比（未验证）。
5. **「回滚 + 排除项 + 关云查」组合的最小可检集**：三个动作单独看都能被规则覆盖，组合后的检测覆盖是否仍完整需要实测（未验证）。

## 参考来源

- [MITRE ATT&CK T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [Microsoft Learn: Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) （访问于 2026-12-14）
- [Microsoft Learn: ControlService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-controlservice) （访问于 2026-12-14）
- [Microsoft Learn: ChangeServiceConfigW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw) （访问于 2026-12-14）
- [Microsoft Learn: DeleteService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice) （访问于 2026-12-14）
- [Microsoft Learn: QueryServiceStatusEx](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [SigmaHQ 检测规则库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
