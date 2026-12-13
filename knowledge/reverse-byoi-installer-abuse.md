---
title: "CTF Reverse - BYOI 安装器滥用与 EDR 击杀窗口"
categories: ["reverse"]
topics:
  - "合法安全软件安装器为何被自保护白名单放过"
  - "升级、修复、卸载三种模式分别停掉什么"
  - "卸载授权码与代码完整性策略构成的前置条件"
  - "击杀窗口的时间线与 7045/4697 事件面"
  - "2024–2026 从 BYOVD 到 BYOI 的演化与厂商响应"
signals:
  - "安全厂商安装器进程的父进程是 cmd.exe 或 powershell.exe，而不是 explorer.exe"
  - "安装器命令行同时出现卸载/修复动作与静默开关（/qn、/quiet、-s、--silent）"
  - "安装器签名主体是安全厂商，但镜像路径落在 %TEMP% 或 ProgramData 下的随机目录"
  - "System 日志 7045 出现新服务，ImagePath 指向临时目录而非 Program Files"
  - "EDR 服务进入 STOP_PENDING 且 MsMpEng 一类进程随后消失"
  - "Get-MpComputerStatus 的 IsTamperProtected 由 True 变为 False"
  - "安装器日志落在 %TEMP%，含 uninstall/removed 关键字且退出码为 0"
  - "同一分钟内出现安全服务停止、安装器退出、外联下载三段行为"
load_when: "需要判断目标上的 EDR 能否被「合法签名安装器」这条路径停掉、评估前置条件与检测面，或要解释一次安装器活动为什么可疑时加载本文。"
---

# CTF Reverse - BYOI 安装器滥用与 EDR 击杀窗口
> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）、Windows Server 2019（17763）/ 2022（20348）；EDR 产品版本随时间快速变化，本文只写机制与版本窗口，不锁定具体厂商版本号
> **最后更新**：2026-12-14
> **覆盖**：只覆盖「用安全软件自己的安装器去停它自己」这条路径——白名单形状、三种模式、前置条件、时间线与事件面；不覆盖驱动层利用与内核回调摘除
> **参考**：Microsoft Learn（Service Security and Access Rights / ControlService / ChangeServiceConfigW / Defender 篡改保护）、MITRE ATT&CK T1562.001 与 T1489、Sysinternals Sysmon 文档
> **边界**：BYOVD 的驱动加载、易受攻击驱动清单与 RTCore 一类利用细节在 `knowledge/misc-windows-byovd.md` 与 `knowledge/pwn-windows-byovd.md`，本文只用一句话交代它与 BYOI 的分工；单纯的服务停止/禁用/回滚手法见 `knowledge/reverse-edr-service-downgrade.md`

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

1. **安装器进程的父进程不是 `explorer.exe`** → 用户双击安装的正常形态是 `explorer.exe → setup.exe`；由 `cmd.exe`/`powershell.exe`/`services.exe` 拉起说明是脚本化调用 → Sysmon 1 按 `ParentImage` 过滤所有 `*Setup*.exe`/`*Installer*.exe`
2. **命令行里动作与静默开关同时出现** → 静默意味着不需要 UI，是自动化清除的必要条件；合法的升级通常由更新服务拉起而不是交互式 shell → `Get-CimInstance Win32_Process | Where CommandLine -match 'uninstall|repair'`
3. **签名主体是安全厂商但镜像在 `%TEMP%`** → 安装器被复制出来重打包/重命名，签名仍有效但路径异常，这是最强的单点信号 → `Get-AuthenticodeSignature` + 路径比对
4. **7045 出现新的 `ImagePath` 指向临时目录** → 有人在装服务，且服务二进制不在正规安装位置 → `wevtutil qe System /q:"*[System[(EventID=7045)]]" /c:20 /rd:true /f:text`
5. **EDR 服务 `STOP_PENDING` 后进程消失** → 卸载/升级的停服务阶段真的执行了，说明自保护没有拦住本次调用 → `Get-Service <agent> | Select Status`，配合进程快照对比
6. **`IsTamperProtected` 由 True 变 False** → 篡改保护被关闭，后续一切服务/注册表修改都会「合法化」；这通常发生在安装器取得控制之后 → `(Get-MpComputerStatus).IsTamperProtected`
7. **安装日志落在 `%TEMP%` 且含 `uninstall`/`removed`** → 安装器自己的日志是最好的时间线证据，比事件日志更细 → 搜索 `%TEMP%` 下 `*install*.log`、`MSI*.log`
8. **一分钟内三段行为串起来** → 停服务 → 安装器退出 → 外联下载新载荷，这是「击杀窗口」被利用的典型形状 → 按时间排序 Sysmon 1/3/22 与 7045

## 核心知识点

### 为什么安装器天然「受信」：自保护的白名单形状
EDR 的自保护不是「谁来都拒」，而是「按调用者身份分层放行」。它必须允许自己的安装器/升级器停止服务、替换驱动、删注册表，否则产品根本没法升级。放行判据通常是三者之一或组合：

- **签名主体**：调用者镜像的 Authenticode 签名链与厂商一致；
- **安装路径**：镜像位于产品的安装目录；
- **服务名/进程名**：操作目标与自身服务列表匹配。

这个设计就是 BYOI 的根因：**只要能让「签名有效的安装器」执行，自保护就会把它当成自己人**。BYOI 不破解保护，它借用保护认可的身份。

与 BYOVD 的分工很清晰：BYOVD 是「拿一个合法但可被滥用的驱动进内核」，BYOI 是「拿一个合法且被信任的用户态安装器关掉保护」。前者要驱动签名与加载路径，后者只要管理员加一份安装包。

### 三种模式分别停掉什么
安全产品的安装器通常支持四类动作，每一类对 EDR 的影响面不同：

| 模式 | 典型参数形态 | 停掉什么 | 恢复代价 |
| --- | --- | --- | --- |
| 卸载 | `/uninstall`、`/x`、`REMOVE=ALL`、`--uninstall` | 停服务 → 卸驱动 → 删文件 → 删注册项，全链 | 需要重新安装并重新注册 |
| 修复 | `/repair`、`REINSTALL=ALL`、`--repair` | 重建文件与服务，中途会停一次服务，常要求重启 | 重启后自动恢复 |
| 升级 | 静默安装新版本包 | 停旧服务 → 装新版 → 起新服务，中间有**空窗** | 版本变化可能被控制台发现 |
| 配置变更 | 安装器的 `--config`/response file | 关闭云查、降低扫描级别、写入排除项 | 配置可被策略回滚 |

**击杀窗口**主要来自卸载与升级：卸载是不可逆的，升级留一段「服务已停、新版未起」的空窗——空窗期内驱动可能仍在内核但策略已空转，这个状态比「完全卸载」更难被判为异常，因为它看起来像一次正常升级。

### 前置条件：管理员、卸载授权与代码完整性策略
BYOI 不是「一个 exe 就能用」，前置条件比多数人想象的硬：

1. **本地管理员**：安装器要写 `Program Files`、动服务、装驱动，UAC 提权是最低门槛。以 SYSTEM 运行并不总是等价——不少安装器检测交互式会话或需要 UI 句柄。
2. **卸载授权**：2024 年之后，主流产品普遍把「卸载」改为需要**卸载密码/授权码**或**在线授权校验**，部分要求控制台侧发起。这是厂商对 BYOI 的直接响应，也是当前最硬的一道门。
3. **重启**：驱动卸载在多数实现里需要重启才能完全生效；「卸载成功但驱动还在」是常态，也是判断是否真的失效的关键分歧点。
4. **代码完整性策略**：WDAC/AppLocker 白名单只放行已知路径的已签名二进制时，把安装器复制到 `%TEMP%` 再跑会被直接拦掉——**这恰恰解释了为什么「路径异常 + 签名有效」是高价值信号**。
5. **网络**：在线授权校验、许可拉取、遥测上报都要求出网；断网环境里安装器可能直接拒绝执行。

### 安装包的可控面：MSI 缓存与产品码
Windows Installer 会把装过的包缓存在 `C:\Windows\Installer`（带隐藏+系统属性，普通用户不可枚举），并在 `HKLM\SOFTWARE\Classes\Installer\Products\<压缩后的 ProductCode>` 与 `Features` 子键下记录安装状态。由此得出一个常被忽略的结论：**只要产品码还在，原始安装介质被删掉也不影响卸载**——`msiexec /x {ProductCode}` 会直接走缓存包。

- `ProductCode` 每个产品唯一，`UpgradeCode` 跨版本相同，用后者可以一次定位同族所有版本，判断「装了哪些旧版」比看目录名可靠。
- `REINSTALL`/`REINSTALLMODE` 控制修复粒度，`REMOVE=ALL` 是卸载；这两个属性是「不换包改动作」的关键。
- 缓存包保留了厂商的 Authenticode 签名，因此**它同样满足自保护的信任判据**——这也是 BYOI 能在没有外网、没有原始安装器的情况下成立的原因。

验证方式（只读）：`Get-ChildItem C:\Windows\Installer -Filter *.msi`（需管理员）与 `reg query "HKLM\SOFTWARE\Classes\Installer\Products" /s`。检测上，从缓存目录复制包会留下文件读取记录，且缓存包名是随机十六进制、版本资源里的 `OriginalFilename` 与磁盘名不一致——这本身就是与「正常安装」区分开的特征。

### 击杀窗口：从安装器启动到安全服务消失
时间线大致分四段，每段都有可观测点：

| 段 | 典型耗时 | 可观测证据 |
| --- | --- | --- |
| 启动与预检 | 1–10 秒 | Sysmon 1（安装器 + 子进程）、镜像加载（EventID 7） |
| 停服务 | 1–5 秒 | 服务状态 `STOP_PENDING`、7045（若同时装新服务）、EDR 自身操作日志 |
| 卸驱动/删文件 | 5–60 秒 | 文件删除（Sysmon 23/26）、驱动未加载（`fltmc` 少了一项） |
| 收尾与重启提示 | 视产品 | 安装器退出码、`%TEMP%` 日志、`PendingFileRenameOperations` |

窗口内真正稀缺的是「安全服务已停、但主机还没重启」的那几十秒。此时内核驱动可能仍挂着过滤（文件 I/O 还过它），但用户态扫描与云查已失效——**「停服务」不等于「没防护」**，这是判断是否值得继续动作的核心分歧。

### 检测面：进程树、7045/4697 与安装器日志
字段级证据比「看到安装器」有用得多：

- **Sysmon 1**：`Image`、`CommandLine`、`ParentImage`、`ParentCommandLine`、`IntegrityLevel`（`System` 或 `High`）、`User`。父子链是最便宜的分类器。
- **System 7045**：`ServiceName`、`ImagePath`、`ServiceType`（`user mode service` / `kernel mode driver`）、`StartType`、`AccountName`。`ImagePath` 在临时目录 = 强信号。
- **Security 4697**：需要开启「审核安全系统扩展」，字段含 `SubjectUserName`、`ServiceFileName`、`ServiceStartType`。
- **Security 4688**：开启命令行记录后能拿到安装器的完整参数，是判定「卸载 vs 修复」最直接的证据。
- **Sysmon 13**：`TargetObject` 落在 `\Services\<name>\Start` 或产品配置键上。
- **产品自身日志**：Defender 的 `Microsoft-Windows-Windows Defender/Operational` 会在保护被关闭/配置变更时留 5001、5007；第三方产品各有自己的通道，事件 ID 不通用。
- **安装器日志**：MSI 用 `/L*v <path>` 产出详细日志，几乎逐行记录停服务、删文件、写注册表——这是复盘时间线最完整的单文件。

### 时效性：当前版本窗口与失效分层
**依赖窗口**：机制本身不依赖 Windows 构建号，而依赖产品版本与组织策略。Win10 22H2 到 Win11 24H2 上，服务控制与安装器行为没有实质变化；变的是厂商在安装器里加的门。

**三层状态（2026-12 视角）**：
- **原语仍成立**：签名安装器以管理员身份执行时，仍能停止自己的服务、替换自己的驱动。这是产品的功能性需求，不可能被彻底移除。
- **需要额外前置条件**：卸载普遍需要授权码/在线校验；部分产品要求控制台侧发起或二次确认；WDAC/AppLocker 环境需要安装器落在允许路径；驱动完全卸载需要重启。
- **已被默认策略封堵/仅剩检测面**：把「下载安装器 → 静默卸载」当作稳定手法已不成立。厂商侧加了授权门，微软侧在 2024–2025 推动易受攻击驱动清单与内存完整性默认开启（Win11 上 HVCI 与驱动阻止列表的组合），安装器路径则被纳入行为规则。

**近 24 个月变化（2024–2026）**：
1. 2024 年公开的 EDR 击杀加载器走的是 BYOVD 路线，驱动阻止列表随后收紧，攻击面明显向「合法进程/安装器」迁移。
2. 2024 下半年到 2025 年，公开报告中出现成规模的「以安全软件安装器为载体停掉防护」的活动；多数报告只给进程树与参数形态，不给稳定家族名——**不要凭报告里的时间点反推出某个确定家族**。
3. 厂商响应集中在三处：卸载授权码、安装器在线激活校验、把「安装器被非交互父进程拉起」纳入行为告警。
4. 企业侧开始用 WDAC 收紧「已签名但不在白名单路径」的二进制，使「复制安装器到临时目录」这条最省事的路径先失效。

**结论**：BYOI 今天属于**条件可用**——机制成立，但每一步都有前置门与强信号。「能停服务」与「能长期不被发现」是两件事，后者基本不成立。

## 攻击链与解题流程

**Step 1 · 定位产品与它的官方卸载通道**

**目的**：先确认目标上装的是哪家产品、卸载入口在哪、由谁发起，避免对着不存在的通道设计流程。

**命令**：
```powershell
$roots = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
Get-ItemProperty $roots -ErrorAction SilentlyContinue |
  Where-Object { $_.Publisher -match 'Security|CrowdStrike|Sentinel|ESET|Symantec|Trend|Sophos|Trellix' } |
  Select-Object DisplayName, DisplayVersion, Publisher, UninstallString, InstallLocation
```

**失败分支**：`UninstallString` 为 `msiexec /X{GUID}` 形式 → 说明走 Windows Installer，转去看 `MSI` 的产品缓存（`C:\Windows\Installer`）；键被删但服务还在 → 产品被「半卸载」过；只有控制台下发卸载 → 本地无通道，本路线不适用。

**Step 2 · 判定自保护强度与卸载授权要求**

**目的**：确认「停服务」这一步会不会被自保护直接拒绝，以及是否还需要一个卸载授权码。

**命令**：
```powershell
(Get-MpComputerStatus) | Select-Object IsTamperProtected, AMServiceEnabled, RealTimeProtectionEnabled
sc.exe qc <agent-service>            # 看配置面是否只读
sc.exe sdshow <agent-service>        # 看 DACL 是否只给 SYSTEM/厂商 SID
Get-Service <agent-service> | Select-Object Status, StartType
```

**失败分支**：`sc qc`/`sdshow` 返回 5 → 自保护在拦，说明安装器之外没有别的路；`IsTamperProtected=True` 且产品要求授权码 → 记录为「条件不满足」，不要硬试；服务名不存在但进程在 → 服务被隐藏，改从进程与驱动反推。

**Step 3 · 检查代码完整性策略是否会拦住安装器**

**目的**：判断「把安装器复制到临时目录再跑」这条路在本机是否可行——这是最常被忽略的前置条件。

**命令**：
```powershell
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object SecurityServicesRunning, CodeIntegrityPolicyEnforcementStatus
Get-AppLockerPolicy -Effective -Xml -ErrorAction SilentlyContinue | Select-String 'FilePathRule'
```

**失败分支**：`Win32_DeviceGuard` 不存在（旧构建/Server Core）→ 退回注册表 `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy`；策略处于强制模式 → 只有原路径的签名二进制能跑，「复制到 %TEMP%」直接失效；策略为审核模式 → 可执行但会留 3076/3077 事件。

**Step 4 · 在授权测试环境复现击杀窗口并采集证据**

**目的**：把「能不能停」变成「停多久、留什么证据」——这决定了检测与缓解怎么写。

**命令**：
```powershell
# 在隔离测试机上执行，先开好日志采集
$log = "$env:TEMP\window.log"
wevtutil qe System /q:"*[System[(EventID=7045)]]" /f:text /c:5 > $log
Start-Transcript -Path "$env:TEMP\transcript.log"
# 用厂商官方安装器自带的 /repair 或 /uninstall 参数（按厂商文档），全程记录
# 结束后立刻采集现场
Get-Service <agent-service> -ErrorAction SilentlyContinue | Select Status
fltmc filters | Select-String -Pattern 'WdFilter|<vendor>'
Stop-Transcript
```

**失败分支**：安装器退出码非 0 → 看 `%TEMP%\MSI*.log` 与安装器自己的日志，通常能看到「authorization failed」一类文本；退出码 0 但服务仍在 → 需要重启，检查 `PendingFileRenameOperations`；服务消失但 `fltmc` 仍在 → 只卸了用户态，驱动仍过滤，不要把此状态当成「无防护」。

**Step 5 · 把结论写成「机制 + 门 + 证据」三段**

**目的**：输出可复核的判定，而不是一句「可以停 EDR」。

**命令**：
```powershell
[pscustomobject]@{
  Product        = '<vendor>'
  Version        = (Get-Item <agent-exe>).VersionInfo.FileVersion
  UninstallGate  = 'authorization-code' | 'online-check' | 'console-only' | 'none'
  TamperProtected= (Get-MpComputerStatus).IsTamperProtected
  WindowSeconds  = 42      # 实测：停服务到驱动卸载完成
  Evidence       = '7045 + Sysmon1 + installer log'
} | ConvertTo-Json
```

**失败分支**：授权门存在但无法判定类型 → 在结论里写「未验证」，不要猜；窗口时长无法测量（驱动卸载要重启）→ 分两段记录：用户态失效时间与内核失效时间。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价/检测面 |
| --- | --- | --- | --- |
| 卸载模式 | 有管理员 + 授权码 | 最彻底，服务与驱动一起走 | 不可逆；7045/文件删除/服务消失三连 |
| 升级模式 | 有旧版包与新版包 | 只留「停旧起新」的空窗，看起来像正常运维 | 窗口短，但版本号变化会被控制台记录 |
| 修复模式 | 需要重建服务/驱动 | 会停一次服务并要求重启 | 重启本身是强信号，且恢复快 |
| 静默 + response file | 安装器支持无人值守 | 可顺带改配置（云查、扫描级别） | 配置文件落地在 %TEMP%，易被取证 |
| MSI 属性注入 | 产品基于 MSI | 用 `REINSTALL`/`REMOVE` 改动作而不换包 | 命令行特征明显，4688 一抓一个准 |
| 借安装器自定义动作 | 安装器有 post-install 脚本 | 让受信进程替自己执行命令 | 进程树里出现不该有的子进程 |
| 安装器作侧载宿主 | 安装器从安装目录加载 DLL | 借目录写权限投放同名 DLL | 与 DLL 搜索顺序问题同源，见 `knowledge/misc-windows-dll-sideloading.md` |
| 卸载后用假服务顶替 | 服务已删但引用未清 | 把服务名指向自己的二进制 | 7045 的 ImagePath 直接暴露 |
| 换 RMM 安装器 | 企业已白名单远程管理工具 | 用 RMM 的「卸载/修复」达到同样的停服效果 | RMM 进程树本身就是高风险场景 |
| 驱动安装器回到 BYOVD | 需要内核面能力 | 由安装器加载自带驱动 | 驱动签名与阻止列表两道门 |

## 工具与脚本模板

1. **sigcheck**：`sigcheck -a -h -q <setup.exe>`，一次读签名链、时间戳、版本资源与 `OriginalFilename`。
2. **Get-AuthenticodeSignature**：批量遍历安装目录与 `%TEMP%`，找「签名者是安全厂商但路径不对」的组合。
3. **Process Monitor**：过滤 `Process Name is <setup>.exe`，看它停了哪个服务、删了哪个键、写了哪个文件。
4. **Process Explorer / System Informer**：看安装器的子进程树与命令行，确认是不是有人借它执行别的东西。
5. **Sysmon**：`EventID 1/7/11/13/23/26`，本文所有时间线都从这里取。
6. **wevtutil**：`wevtutil qe System /q:"*[System[(EventID=7045)]]" /rd:true /f:text`，无 GUI 环境查服务安装。
7. **Get-WinEvent**：按 `ProviderName`/`Id` 过滤，比 wevtutil 更适合脚本化聚合。
8. **msiexec /L*v**：`msiexec /i <pkg>.msi /L*v <log>`，安装器日志是复盘时间线最完整的单文件。
9. **Get-MpComputerStatus**：看 `IsTamperProtected`、`AMServiceEnabled`、`RealTimeProtectionEnabled` 的当前值。
10. **Get-CimInstance Win32_DeviceGuard**：`SecurityServicesRunning` 与 `CodeIntegrityPolicyEnforcementStatus`，判 HVCI/WDAC 状态。
11. **sc.exe**：`qc`/`sdshow`/`queryex`，看服务配置面与 DACL 是否被收紧。
12. **Autoruns**：`autorunsc -a -nobanner`，安装器留下的自启项与服务残留一目了然。

```powershell
# 用途：只读体检。对给定的安装器镜像做「签名 + 路径 + 产品关联」检查，
# 并列出最近的服务安装事件，用于判断一次安装器活动是否可疑。
# 不执行安装器、不修改系统。
param(
    [Parameter(Mandatory = $true)][string]$InstallerPath,
    [int]$EventDays = 7
)

$f = Get-Item -LiteralPath $InstallerPath -ErrorAction Stop
$sig = Get-AuthenticodeSignature -LiteralPath $f.FullName

# 1) 签名与时间戳：签名有效但路径异常，是本技术最强的单点信号
$suspiciousPath = $f.DirectoryName -match '\\(Temp|ProgramData\\[A-Za-z0-9]{6,})\\'

# 2) 版本资源里的原始文件名，用于识别「改了名但没改资源」的副本
$origName = $f.VersionInfo.OriginalFilename
$company = $f.VersionInfo.CompanyName

# 3) 与服务安装事件对齐：看同一时间段内是否有人装过服务
$since = (Get-Date).AddDays(-$EventDays)
$svcEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'System'
    Id        = 7045
    StartTime = $since
} -ErrorAction SilentlyContinue | ForEach-Object {
    $x = [xml]$_.ToXml()
    [pscustomobject]@{
        Time        = $_.TimeCreated
        ServiceName = $x.Event.EventData.Data[0].'#text'
        ImagePath   = $x.Event.EventData.Data[1].'#text'
        ServiceType = $x.Event.EventData.Data[2].'#text'
        StartType   = $x.Event.EventData.Data[3].'#text'
    }
}

[pscustomobject]@{
    Path            = $f.FullName
    Signer          = $sig.SignerCertificate.Subject
    SignatureStatus = $sig.Status
    CompanyName     = $company
    OriginalName    = $origName
    SuspiciousPath  = [bool]$suspiciousPath
    RecentServices  = $svcEvents
} | ConvertTo-Json -Depth 4
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 安装器退出码 0，就认为 EDR 已失效 | 卸载常需重启才真正卸驱动；用户态停了内核还在 | `fltmc filters` 对比前后、`Get-Service` 看服务是否仍注册、检查 `PendingFileRenameOperations` |
| 只看 7045 判断是否装了服务 | 7045 只在 System 日志，且可能被清理/转发丢失 | 同时查 Security 4697 与 Sysmon 13 的 `\Services\` 写入 |
| 签名有效就判定「合法」 | 时间戳签名、链不全、吊销状态都可能显示 `Valid` | `sigcheck -a -h` 看吊销与时间戳；核对签发者与产品归属是否一致 |
| 以 SYSTEM 运行安装器总是失败 | 安装器检测交互式会话/需要 UI 句柄，SYSTEM 会话 0 不满足 | 看安装器日志的失败原因码；改用管理员交互会话复测 |
| 硬编码服务名做判断，换产品就失灵 | 同一厂商不同产品线服务名不同，且会改名 | 用签名主体 + 安装目录 + 驱动名做主键，服务名只作辅助 |
| 安装器提示需要卸载授权码，判为「产品有漏洞」 | 这是厂商针对 BYOI 的主动防御，不是缺陷 | 读安装器日志里的授权失败文本；查产品文档的卸载流程 |
| 把「服务已停」等同于「无防护」 | 内核 minifilter 与 ELAM 驱动可能仍在 | `fltmc filters`、驱动清单、重启后再看一次 |
| 只在一台机器上验证就推广结论 | 授权门与策略由组织统一下发，个体差异大 | 至少在「域内 / 非域 / 有 WDAC / 无 WDAC」四类主机上各测一次 |

## 进阶方向

1. **授权校验的缓存窗口**：卸载授权码校验是否会缓存、缓存多久，直接决定「一次授权能否重复使用」，公开资料没有量化数据（未验证）。
2. **升级空窗的实际时长**：不同产品在「停旧服务 → 起新服务」之间的空窗从数秒到数分钟不等，需要在多产品上实测（未验证）。
3. **WDAC 对「签名有效但路径不在白名单」的实际处置**：审核模式与强制模式的差异、以及事件 3076/3077 的可读性（未验证）。
4. **断网环境的降级行为**：在线授权与云查在断网时的失败路径不同，可能产生比联网更宽松的本地判定（未验证）。
5. **RMM 安装器与 EDR 安装器的检测差异**：企业白名单常同时放行两类，二者的进程树形态不同，规则需要分别写（未验证）。

## 参考来源

- [MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [MITRE ATT&CK T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) （访问于 2026-12-14）
- [Microsoft Learn: Prevent changes to security settings with tamper protection](https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection) （访问于 2026-12-14）
- [Microsoft Learn: Service Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) （访问于 2026-12-14）
- [Microsoft Learn: ControlService](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-controlservice) （访问于 2026-12-14）
- [Microsoft Learn: ChangeServiceConfigW](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [SigmaHQ 检测规则库](https://github.com/SigmaHQ/sigma) （访问于 2026-12-14）
