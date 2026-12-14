---
title: "CTF Misc - 伪造 AV 注册与安全中心欺骗"
categories: ["misc"]
topics: ["Windows Security Center", "SecurityCenter2 WMI", "productState 位布局", "Defender 被动模式", "注册残留对账"]
signals: ["AntiVirusProduct 多出陌生 displayName 或 instanceGuid", "Provider\\Av 注册表出现新建 GUID 子键", "Defender 进入 Passive Mode 但无第三方 AV 产品目录", "pathToSignedProductExe 指向不存在或未签名文件", "WinDefend 服务被置为禁用但无策略下发记录", "wscsvc 宿主进程加载了非微软签名模块", "安全中心 UI 显示第三方 AV 而程序目录为空", "卸载后 AV 条目仍残留导致 Defender 长期被动"]
load_when: "遇到安全中心显示异常、Defender 被莫名关闭、需要判断是否为伪造 AV 注册，或在 CTF 中还原 WSC 欺骗链时加载本文。"
---

# CTF Misc - 伪造 AV 注册与安全中心欺骗

> **适用版本**：Windows 10 1809–11 25H2 客户端；Windows Server 无 `root\SecurityCenter2` 提供程序，判据不同
> **最后更新**：2026-12-14
> **覆盖**：WSC 的 COM/WMI/注册表三层结构、伪造产品条目的字段与位布局、Defender 让位逻辑、残留对账与清理验证
> **参考**：Microsoft Learn 的 wscapi 与 Defender cmdlet 文档、2025–2026 年厂商对 DefendNot 类手法的分析、开源实现
> **边界**：首篇——仓库内尚无 SecurityCenter2 与伪造 AV 注册的专题；`knowledge/misc-windows-edr-telemetry.md` 讲 EDR 遥测缺口与事件对账，`knowledge/misc-windows-amsi-provider.md` 讲 AMSI provider 注册，本文只讲 WSC/SecurityCenter2 的 AV 注册欺骗与 Defender 让位判定。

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

伪造 AV 注册的现场通常表现为「系统看起来有防护，实际没有」：安全中心列着一个陌生杀软，Defender 却已让位。判读要同时看 WMI、注册表、服务与签名四条线，任一条缺失都只能说「疑似」。

| 可观察信号 | 落地对象 | 判读 |
|---|---|---|
| `AntiVirusProduct` 出现陌生 `displayName` | `root\SecurityCenter2` WMI | 与已安装程序列表交叉，找不到对应产品目录即可疑 |
| `instanceGuid` 与产品名不匹配、或两个条目共用一个 GUID | `AntiVirusProduct.instanceGuid` | WSC 以 GUID 为主键，复用 GUID 是覆盖而非新增 |
| `Provider\Av\{GUID}` 子键的写入时间晚于系统安装时间 | `HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av` | 新建子键是注册动作的直接残留 |
| `pathToSignedProductExe` 指向 `%TEMP%`、`%LOCALAPPDATA%` 或不存在路径 | `AntiVirusProduct.pathToSignedProductExe` | 正规 AV 不会把上报程序放在用户可写目录 |
| 该路径的 Authenticode 状态为 `NotSigned` 或链到自签根 | `Get-AuthenticodeSignature` | WSC 要求上报程序可信，未签名基本可判定伪造 |
| `Get-MpComputerStatus` 的 `AMRunningMode` 为 `Passive Mode` | Defender 状态 | 第三方 AV 健康时 Defender 主动让位，属预期机制，要结合产品真伪判断 |
| `WinDefend` 的 `Start` 为 4（禁用）且无 GPO/Intune 下发记录 | `Win32_Service` 或 `sc qc WinDefend` | 消费级 Windows 已不允许直接关闭，出现即异常 |
| `svchost.exe -k netsvcs` 加载了用户目录下的 DLL | `Get-Process -Module` | wscsvc 宿主被旁加载是伪造注册的常见实现 |
| 安全中心 UI 有产品、`Program Files` 下无对应目录 | 文件系统 | UI 读 WSC，目录是真凭据，两者矛盾即可疑 |
| 卸载第三方 AV 后条目仍在，Defender 不恢复 | WSC 注册残留 | 2026 年运维侧常见问题，也可被恶意利用维持被动 |

补充两点现场经验：

1. **Defender 被动不等于失陷**。装了正规第三方 AV 的机器同样是 `Passive Mode`，判据必须落到「这个 AV 是不是真的」。
2. **WSC 有缓存**。改完注册表后 WMI 不会立刻刷新，Triage 时若发现前后不一致，先重启 `wscsvc` 或等一个健康检查周期再下结论。

## 核心知识点

### WSC 的三层结构：COM 接口、WMI 命名空间、注册表镜像

Windows Security Center 服务 `wscsvc` 运行在 `svchost.exe -k netsvcs`，对外提供三套面：

| 层 | 入口 | 用途 | 典型观测方式 |
|---|---|---|---|
| COM | `wscapi.dll` 导出的 `WSCRegisterForChanges`、`WSCUnRegisterChanges` 等 | 安全产品向 WSC 注册状态变更回调 | 头文件 `wscapi.h`、导入表 |
| WMI | `root\SecurityCenter2` 的 `AntiVirusProduct`、`FirewallProduct`、`AntiSpywareProduct` | 消费级 Windows 的健康状态聚合 | `Get-CimInstance` |
| 注册表 | `HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av\{GUID}` | 提供程序条目的持久化镜像 | `reg query` / `Get-ChildItem` |

`WSCRegisterForChanges` 的签名是 `HRESULT WSCRegisterForChanges(LPVOID Reserved, PHANDLE phCallbackRegistration, LPTHREAD_START_ROUTINE lpCallbackAddress, PVOID pContext)`，`Reserved` 必须为 `NULL`，成功返回 `S_OK`；注销用 `WSCUnRegisterChanges`。这个 API 是给**安全产品**用的：注册一个回调，WSC 在健康状态变化时通知它。伪造注册利用的是同一套信任模型——只要能在 WSC 里挂上一个「健康的产品」，系统就认为有 AV 在岗。

三层不是实时同步的：注册表是持久层，WMI 是聚合层，COM 是通知层。因此会出现「注册表已删、WMI 仍有条目」的窗口，这正是 Triage 时最容易误判的地方。

### 产品条目里必须写什么

`AntiVirusProduct` 的关键字段与含义：

- `displayName`：安全中心 UI 显示名，可为任意字符串
- `instanceGuid`：WSC 内部主键，形如 `{XXXXXXXX-XXXX-...}`；重复使用会覆盖既有条目
- `productState`：32 位整数，编码产品类别与扫描状态
- `pathToSignedProductExe`：产品可执行文件路径，WSC 用它校验产品真实性
- `pathToSignedReportingExe`：状态上报程序路径，健康状态由它汇报
- `timestamp`：状态时间戳，用于判断新鲜度

`productState` 没有公开的稳定规范，社区常用的拆法是：高 16 位放产品类别，次高字节放实时状态，低字节放签名/更新状态。PowerShell 里可以这样拆：

```powershell
$s = 397568    # 示例值，实际以本机为准
"type   = {0}" -f ($s -shr 16)
"state  = 0x{0:X2}" -f (($s -shr 8) -band 0xFF)
"sub    = 0x{0:X2}" -f ($s -band 0xFF)
```

必须强调：不同厂商写入的值并不统一，`0x10`/`0x11` 这类「开启/关闭」的对应关系只在特定产品上成立。正确做法是拿一台已知良好的机器做基线，对比同字段，而不是背常量。

`pathToSignedProductExe` 是伪造者的硬门槛。WSC 的设计意图是只有经过签名、且通过 Microsoft 病毒计划（MVI）登记的产品才能稳定上报健康状态；实现上至少会检查路径是否存在、文件是否有有效签名。于是出现两类绕过：把路径指向一个合法签名的系统二进制（签名借用），或干脆让路径指向不存在的文件、赌 WSC 不校验。

### Defender 的让位逻辑

Defender 在检测到「有第三方 AV 且状态健康」时会主动降低自身活动：

| 状态 | 触发条件 | 观测点 |
|---|---|---|
| Normal | 无第三方 AV 或第三方不健康 | `AMRunningMode=Normal`，实时保护开启 |
| Passive Mode | 第三方 AV 注册且报告健康 | `AMRunningMode=Passive Mode`，实时保护关闭但签名仍更新 |
| EDR Block Mode | 接入 Defender for Endpoint 且第三方 AV 为主 | Win11 企业环境，`AMRunningMode=EDR Block Mode` |
| 已禁用 | 策略或服务被关 | `WinDefend` 停止，`Start=4` |

这条让位逻辑本身是合理设计：一台机器不应该跑两套实时扫描。问题在于「健康」由第三方自己上报，WSC 只做聚合。伪造一个永远报告健康的产品，Defender 就会长期处于被动，而机器实际上没有任何实时防护。

与让位相关的服务与键：

- `WinDefend`：主服务，正常为 `Running` + `Start=2`
- `WdNisSvc`：网络检查服务，随主服务联动
- `SecurityHealthService`：安全中心 UI 的后端
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet`：云查配置，被动模式下仍可能更新签名

注意：自 2020 年 8 月起，消费级 Windows 不再支持通过 `DisableAntiSpyware` 注册表值关闭 Defender，Tamper Protection 默认开启后连 `Set-MpPreference -DisableRealtimeMonitoring` 也会被拒。因此「Defender 被关」在 2023 年后的消费级机器上，要么是策略下发，要么是 WSC 让位，要么是服务被直接篡改——三者取证路径不同。

### 权限与签名门槛

一次成功的伪造注册至少要满足：

1. **管理员权限**：写 `HKLM` 下的 WSC 键、调用 WSC 的 COM 接口、重启 `wscsvc`，都需要提升。
2. **可执行路径存在**：`pathToSignedProductExe` 指向的文件必须能被打开；不存在的路径会让条目在健康检查时被剔除。
3. **签名可信**：路径指向的二进制需要有可验证的 Authenticode 签名；自签证书在默认信任策略下不通过。
4. **状态上报**：如果走完整实现，还需要一个按 WSC 约定汇报状态的组件；只写注册表往往只能骗过 UI，骗不过健康检查。

这四条解释了为什么真实样本常采用「借用合法签名二进制 + 最小注册」的组合：签名这一关最难绕，路径和注册反而是最便宜的。

检测侧对应四条硬证据：注册表子键的 ACL 与写入者、`pathToSignedProductExe` 的签名链、`wscsvc` 加载的模块列表、以及注册时间与安装时间的先后关系。四者里任意两条同时异常，基本可以定性。

### 残留与对账：注册表、WMI、事件、文件

对账表（按可靠性排序）：

| 证据 | 位置 | 可靠性 | 说明 |
|---|---|---|---|
| 签名链 | `pathToSignedProductExe` 的 Authenticode | 高 | 伪造者最难处理 |
| 文件存在性 | 产品目录、上报程序路径 | 高 | 空目录直接证伪 |
| 注册表子键 | `Provider\Av\{GUID}` 的 mtime 与 ACL | 中高 | 可被清理，但会留下删除痕迹 |
| WMI 条目 | `AntiVirusProduct` | 中 | 可被单独写入，刷新有延迟 |
| 服务状态 | `WinDefend`、`wscsvc` | 中 | 受策略影响，需排除合法下发 |
| 事件日志 | Defender Operational 5007/1116/1117、SCM 服务变更 | 中低 | 可被清除，但断号与时间线矛盾能反证 |

清理顺序与注册顺序相反：先停 `wscsvc`（或至少接受一个刷新周期），删注册表子键，再重启服务，最后用 `Get-MpComputerStatus` 确认 `AMRunningMode` 回到 `Normal`。只删 WMI 不删注册表，重启后会回归；只删注册表不重启服务，UI 可能还显示旧条目。

### 时效性：当前版本窗口与失效分层

| 状态 | 判断 | 时间/版本锚点 |
|---|---|---|
| 仍然成立 | `root\SecurityCenter2` 的 `AntiVirusProduct` 仍是消费级 Windows 的 AV 状态聚合入口 | 2023–2026，Win10/11 未改命名空间 |
| 仍然成立 | 第三方 AV 健康时 Defender 进入 Passive Mode 的让位逻辑 | 2023–2026，`AMRunningMode` 字段稳定 |
| 条件可用 | 伪造注册：需要管理员 + 可验证签名路径，缺一不可 | 2025-05 厂商分析显示该手法可复现；2026-01 运维侧仍见残留案例 |
| 条件可用 | 只写注册表骗 UI：对安全中心界面有效，对健康检查与 EDR 无效 | 2024–2026，WSC 刷新周期决定可见时间 |
| 窗口收窄 | 直接关 Defender 服务：Tamper Protection 默认开启后会被拒绝 | 2023 年起 Win11 消费级默认开启 |
| 窗口收窄 | `DisableAntiSpyware` 注册表值：消费级自 2020-08 起不再生效 | 2020 年后仅部分 Server/策略场景有效 |
| 已失效 | 杀 `MsMpEng.exe`：受保护进程轻量级（PPL）保护，句柄打开即失败 | 2021 年后全面启用 |
| 仅历史题 | `root\SecurityCenter`（无 2）的旧命名空间：Vista/Win7 时代 | Win8 起改为 SecurityCenter2 |

结论：2026 年这类手法的关键是「签名路径 + 管理员」，而不是注册表值本身；检测的关键是「签名链 + 文件存在性」，而不是 WMI 条目。

## 攻击链与解题流程

CTF 里通常是给一台机器镜像或一组日志，要求证明「Defender 是被伪造 AV 顶掉的」。按下面五步走，每步都留可复核的证据。

### Step 1：枚举 WSC 现状

**目的**：拿到当前所有 AV 条目的原始字段，建立基线。

**命令**：

```powershell
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
  Select-Object displayName, productState, instanceGuid,
                pathToSignedProductExe, pathToSignedReportingExe, timestamp |
  Format-List
```

**判读**：条目数、GUID 是否重复、路径是否落在用户可写目录，三项先看。

**失败分支**：Server SKU 或精简镜像报 `Get-CimInstance : Invalid namespace`，说明没有 `SecurityCenter2` 提供程序，改走注册表；非管理员在部分系统上报 `Access denied`，提升后重试；`Invalid class` 表示 WMI 仓储损坏，先 `winmgmt /verifyrepository`。

### Step 2：读注册表镜像与写入时间

**目的**：确认 WMI 条目是否有持久化来源，并拿到写入时间线。

**命令**：

```powershell
$root = 'HKLM:\SOFTWARE\Microsoft\Security Center\Provider\Av'
Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{
    Guid = $_.PSChildName
    KeyLastWrite = (Get-Item $_.PSPath).LastWriteTime
    Values = (Get-ItemProperty $_.PSPath).PSObject.Properties |
             Where-Object Name -notmatch '^PS' |
             ForEach-Object { "$($_.Name)=$($_.Value)" }
  }
} | Format-List
```

**判读**：子键 `LastWriteTime` 晚于系统安装时间、且没有对应安装日志，是强信号。

**失败分支**：键不存在时报 `Cannot find path`，这在干净机器上是正常的；`Requested registry access is not allowed` 需要管理员；32 位 PowerShell 访问 `HKLM\SOFTWARE` 会被重定向到 `WOW6432Node`，改用 64 位解释器。

### Step 3：验证路径与签名

**目的**：把「条目存在」升级为「条目可信/不可信」的判定。

**命令**：

```powershell
$p = (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
      Select-Object -First 1).pathToSignedProductExe
[pscustomobject]@{
  Expanded = [Environment]::ExpandEnvironmentVariables($p)
  Exists   = Test-Path ([Environment]::ExpandEnvironmentVariables($p))
  Status   = (Get-AuthenticodeSignature ([Environment]::ExpandEnvironmentVariables($p))).Status
  Signer   = (Get-AuthenticodeSignature ([Environment]::ExpandEnvironmentVariables($p))).SignerCertificate.Subject
}
```

**判读**：`Status=NotSigned` 或 `Signer` 为空即高度可疑；`Exists=False` 直接证伪。

**失败分支**：路径含 `%ProgramFiles%` 等变量时 `Test-Path` 会返回 `False`，必须先展开；`Get-AuthenticodeSignature` 对目录或损坏文件抛 `Cannot find path`，先判存在性再判签名；企业根证书未安装时合法签名也会显示 `UnknownError`，需导入根证书后复验。

### Step 4：关联服务、进程与模块

**目的**：确认注册动作是否伴随服务篡改或模块旁加载。

**命令**：

```powershell
Get-CimInstance Win32_Service -Filter "Name='wscsvc' OR Name='WinDefend'" |
  Select-Object Name, State, StartMode, ProcessId, PathName
Get-Process -Name svchost -ErrorAction SilentlyContinue |
  Where-Object { $_.Modules.FileName -match 'Security Center|Provider' } |
  Select-Object Id, @{n='Mods';e={$_.Modules.FileName -match 'Security Center'}}
```

**判读**：`WinDefend` 停止 + `wscsvc` 正常，说明是让位或服务篡改；`svchost` 加载了非系统目录模块，说明宿主被旁加载。

**失败分支**：`Get-Process -Module` 对受保护进程报 `Access is denied`，改用 `Get-CimInstance Win32_Module` 或管理员权限；`[SC] OpenService FAILED 5` 表示 `sc.exe` 未提升；32 位进程枚举 64 位 `svchost` 模块会漏项，用 64 位 PowerShell。

### Step 5：清理与回归验证（隔离靶机）

**目的**：在副本或靶机上验证「删掉伪造注册后 Defender 恢复」，形成闭环证据。

**命令**：

```powershell
$root = 'HKLM:\SOFTWARE\Microsoft\Security Center\Provider\Av'
reg export "HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av" .\wsc-av-backup.reg /y
Remove-Item "$root\{GUID-占位}" -Recurse -Force
Restart-Service wscsvc -Force
Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, IsTamperProtected
```

**判读**：`AMRunningMode` 回到 `Normal` 且 `RealTimeProtectionEnabled=True`，说明让位由该条目引起；仍为 `Passive` 则还有别的注册或策略。

**失败分支**：`Cannot delete ... keys and subkeys` 是 ACL 拒绝，先用 `takeown`/`icacls` 或 SYSTEM 权限；`Access is denied` 说明未提升；删除后 `AMRunningMode` 不恢复，通常要重启（Defender 在启动阶段重新评估），这是正常现象而非清理失败；`reg export` 报 `ERROR: The system was unable to find the specified registry key` 表示键本就不存在。

## 常见变体与绕过

1. **只写 WMI 条目**：不改注册表，安全中心 UI 可见；检测差异在于重启后条目消失，且健康检查不认。
2. **只写注册表**：WMI 有延迟，短期内 UI 不变；检测差异在于 `wscsvc` 重启后条目出现，可被时间线抓到。
3. **复用真实厂商 GUID**：覆盖既有条目状态而非新增；检测差异是条目数量不变，但 `displayName` 与路径被替换。
4. **注册防火墙/反间谍产品**：`FirewallProduct`、`AntiSpywareProduct` 影响不同健康项；检测差异是 Defender 的让位条件与 AV 不同，要看具体健康聚合。
5. **COM 接口注册**：走 `wscapi` 而非 WMI，状态更新更及时；检测差异是注册表痕迹少，但 `wscsvc` 模块列表与 COM 注册会留下线索。
6. **签名借用**：`pathToSignedProductExe` 指向合法签名的系统二进制；检测差异是签名通过但路径与产品目录不匹配。
7. **服务级禁用 + WSC 注册组合**：先把 `WinDefend` 置 4，再挂假 AV；检测差异是两条证据同时出现，反查策略下发即可证伪。
8. **卸载残留**：正规 AV 卸载不彻底，条目留在 WSC 里，Defender 长期被动；检测差异是没有恶意写入，但产品目录已空。
9. **Server SKU 盲区**：`SecurityCenter2` 不存在，攻击者改用旧命名空间或直接改服务；检测差异是 WMI 查不到，必须走注册表与服务。
10. **策略伪装**：用 GPO/Intune 下发「关闭实时保护」并把锅甩给管理；检测差异是策略键与 `gpresult` 有记录，可与伪造注册区分。

## 工具与脚本模板

| 工具 | 用途 | 备注 |
|---|---|---|
| `Get-CimInstance` | 读 `SecurityCenter2` 与 `Win32_Service` | 首选，替代 `Get-WmiObject` |
| `Get-WmiObject` | 老系统兼容 | PowerShell 7 已移除，需 `-UseWindowsPowerShell` |
| `wmic` | 命令行查 WMI | Win11 24H2 起逐步移除，脚本勿依赖 |
| `reg query` / `reg export` | 读/备份 WSC 注册表 | `export` 前先确认键存在 |
| `Get-AuthenticodeSignature` | 校验上报程序签名 | 需展开环境变量后再调用 |
| `sigcheck` | 批量签名与版本核对 | Sysinternals，支持 `-h` 算哈希 |
| `Get-MpComputerStatus` | Defender 运行模式与保护状态 | `AMRunningMode` 是核心字段 |
| `sc.exe qc` | 查服务启动类型与路径 | 需管理员 |
| `Get-Process -Module` | 查 `wscsvc` 宿主加载模块 | 受保护进程会拒绝 |
| Autoruns | 看 COM/WMI/服务自启项 | 适合找旁加载 |
| Process Monitor | 观察 WSC 键读写序列 | 需加载驱动 |
| `Get-WinEvent` | 查 Defender 5007/1116/1117 与 SCM 事件 | 支持结构化过滤 |
| `wevtutil` | 导出/查询事件通道 | 适合离线镜像 |

只读脚本：汇总 WSC 条目、注册表镜像、签名状态与 Defender 模式，输出 JSON，不做任何删除。

```powershell
# wsc_audit.ps1 —— 只读：输出 WSC AV 注册对账 JSON
$out = [ordered]@{ products = @(); registry = @(); defender = $null }

try {
  $out.products = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct `
    -ErrorAction Stop | ForEach-Object {
      $exe = [Environment]::ExpandEnvironmentVariables($_.pathToSignedProductExe)
      $sig = if (Test-Path $exe) { Get-AuthenticodeSignature $exe } else { $null }
      [ordered]@{
        name    = $_.displayName
        guid    = $_.instanceGuid
        state   = $_.productState
        exe     = $exe
        exists  = Test-Path $exe
        sig     = if ($sig) { "$($sig.Status)" } else { 'NO_FILE' }
        signer  = if ($sig) { "$($sig.SignerCertificate.Subject)" } else { '' }
      }
    }
} catch { $out.products = @{ error = "$($_.Exception.Message)" } }

$root = 'HKLM:\SOFTWARE\Microsoft\Security Center\Provider\Av'
if (Test-Path $root) {
  $out.registry = Get-ChildItem $root | ForEach-Object {
    [ordered]@{ guid = $_.PSChildName; lastWrite = (Get-Item $_.PSPath).LastWriteTime }
  }
}

try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $out.defender = [ordered]@{
    mode = "$($mp.AMRunningMode)"; rtp = $mp.RealTimeProtectionEnabled
    tamper = $mp.IsTamperProtected; av = $mp.AntivirusEnabled
  }
} catch { $out.defender = @{ error = "$($_.Exception.Message)" } }

$out | ConvertTo-Json -Depth 5
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| 在 Server 上查 `SecurityCenter2` 报 `Invalid namespace` | 该提供程序只随客户端 SKU 提供 | 改读 `Provider\Av` 注册表与服务状态 |
| 删了 WMI 条目，重启后又出现 | 注册表镜像仍在，WSC 重新聚合 | 同时删 `Provider\Av\{GUID}` 并重启 `wscsvc` |
| 注册后 UI 没变化 | WSC 有刷新周期与缓存 | 重启 `wscsvc` 或等待健康检查周期 |
| `productState` 按社区常量解读全错 | 各厂商位布局不一致 | 用同机已知良好产品做基线，逐位对比 |
| 合法 AV 的签名显示 `UnknownError` | 根证书未安装或链不完整 | 导入根证书后复验，或看 `SignerCertificate` 主体 |
| 路径 `Test-Path` 为 `False` 但程序存在 | 环境变量未展开 | 先 `ExpandEnvironmentVariables` |
| Defender 一直 `Passive`，删条目也不恢复 | 还有其它注册或策略 | 查 `gpresult /h`、Intune 策略与全部 Provider 子键 |
| 受保护进程枚举模块失败 | `Get-Process -Module` 被拒绝 | 提升权限或改用 `Win32_Module` |
| `reg export` 报找不到键 | 目标键不存在或路径拼错 | 先 `Test-Path`，再导出 |

## 进阶方向

1. 在隔离虚拟机里完整复现「注册 → 让位 → 清理 → 恢复」，记录每一步的 WSC 刷新延迟。
2. 用 Process Monitor 抓 `wscsvc` 对 `Provider\Av` 的读写序列，画出状态机。
3. 对比 Win10 1909、Win11 23H2、Win11 24H2 的 `AMRunningMode` 取值与让位条件。
4. 研究 `pathToSignedProductExe` 的签名校验实现差异，测试自签、过期证书、链不完整三种输入的返回。
5. 把 Triage 表做成 Sigma 规则，检测「`Provider\Av` 新建 + `WinDefend` 停止」的组合。
6. 分析 Server SKU 缺失 `SecurityCenter2` 时，第三方 AV 如何向系统登记，是否存在替代入口。

## 参考来源

- [WscRegisterForChanges function (wscapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/wscapi/nf-wscapi-wscregisterforchanges)（访问于 2026-12-14）
- [WscUnRegisterChanges function (wscapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/wscapi/nf-wscapi-wscunregisterchanges)（访问于 2026-12-14）
- [DefendNot: Detecting Malicious Security Product Bypass Techniques](https://huntress.com/blog/defendnot-detecting-malicious-security-product-bypass-techniques)（访问于 2026-12-14）
- [DefendNot: Turning Windows Defender Against Itself](https://binarydefense.com/resources/blog/defendnot-turning-windows-defender-against-itself)（访问于 2026-12-14）
- [Troubleshooting Persistent Third-Party AV Registration](https://vertho.tech/2026/01/28/defender-for-endpoint-migration-troubleshooting-persistent-third-party-av-registration)（访问于 2026-12-14）
- [no-defender](https://github.com/es3n1n/no-defender)（访问于 2026-12-14）
- [Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)（访问于 2026-12-14）
- [MITRE ATT&CK T1562.001: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)（访问于 2026-12-14）
