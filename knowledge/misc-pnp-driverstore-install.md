---
title: "CTF Misc - PnP 与 DriverStore 驱动安装链"
categories: ["misc"]
topics: ["driverstore", "pnputil", "pnp-manager", "setupapi-log", "driver-rank"]
signals:
  - 'DriverStore\FileRepository 下出现新的 <inf名>_<架构>_<hash> 目录，LastWriteTime 与安装事件同秒级吻合'
  - 'C:\Windows\INF 下 oem*.inf 数量变化，编号与 DriverStore 里的包目录不能一一对应'
  - 'setupapi.dev.log 尾部出现 cpy: Target Path = ...DriverStore\FileRepository\... 与 idb: {Register Driver Package 两行'
  - 'Kernel-PnP/Configuration 在时间点前后有设备配置事件，而 System 日志里没有对应的 SCM 建服务记录'
  - 'pnputil /enum-drivers 里同一原始 INF 名出现两个发布名，签名者字段不一致'
  - '某驱动在 fltmc / driverquery 中可见，但 C:\Windows\System32\drivers\ 下没有同名 .sys，实际文件在 DriverStore'
  - '设备类 GUID 下的 UpperFilters 或 LowerFilters 被追加了厂商默认值之外的名字'
load_when: "加载本文的条件：驱动只可能在 pnputil 安装后出现、需要在没有 SCM 建服务日志的主机上还原驱动包来源、或 CTF 给出 setupapi.dev.log 片段要求判断驱动是 PnP 装进去还是手工 sc create 时。"
---

# CTF Misc - PnP 与 DriverStore 驱动安装链

> **适用版本**：Windows 10 1507–11 25H2 / Server 2016–2025；`pnputil.exe` 自 Vista 起内置于 `%windir%\system32`，`/add-driver` 的 `/install` 选项在较新版本才有，低版本需分两步。
> **最后更新**：2026-12-14
> **覆盖**：DriverStore 与 FileRepository 布局、oem 编号语义、暂存与安装的分离、PnP 管理器与 SCM 两条加载路径、签名与 rank 裁决、setupapi.dev.log 与 Kernel-PnP 事件对账。
> **参考**：Microsoft Learn 的 PnPUtil 语法与驱动包文档、WDK SetupAPI 文档、Windows 驱动签名策略页、公开的 setupapi.dev.log 样本。
> **边界**：与 `knowledge/misc-windows-driver-signing.md` 分工：它讲 DSE、签名类型与 BYOVD 场景下选哪个已签名驱动，本文讲一个驱动包如何进入 DriverStore、PnP 如何把它绑定到设备并加载、以及事后用哪三条线对账；不重复签名策略本身。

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

1. **包目录新增**：`Get-ChildItem 'C:\Windows\System32\DriverStore\FileRepository' -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 10`，看是否有 `<inf名>_<架构>_<16位hash>` 形式的新目录，时间与可疑活动对齐。
2. **oem 编号漂移**：`Get-ChildItem 'C:\Windows\INF\oem*.inf' | Measure-Object` 的计数与 `pnputil /enum-drivers` 的「发布名称」条数不一致，说明有包被删或 oem inf 被单独复制。
3. **setupapi.dev.log 指纹**：`Select-String -Path 'C:\Windows\INF\setupapi.dev.log' -Pattern 'Register Driver Package','Target Path = .*FileRepository'`，命中行的时间戳构成安装时间线。
4. **无 SCM 痕迹**：`Get-WinEvent -LogName System -MaxEvents 300 | Where-Object { $_.Id -in 7045,7000,7026 }` 里没有该驱动的服务创建记录，但驱动确实在跑，说明是 PnP 路径装进来的。
5. **服务键带 InfPath**：`Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>'` 存在 `InfPath`/`InfSection` 值，这是 PnP 安装写下的标记，`sc create` 手工建的服务没有这两个值。
6. **文件不在 drivers 目录**：`driverquery /v` 显示驱动已加载，但 `Test-Path "C:\Windows\System32\drivers\<name>.sys"` 为假；真实映像从 `FileRepository` 下的包目录映射。
7. **设备实例存在**：`Get-PnpDevice -Status OK | Where-Object { $_.InstanceId -match '^USB\\|^PCI\\' }` 与驱动时间线交叉，能确定是哪个 devnode 拉起了加载。
8. **过滤驱动被追加**：`Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'` 的 `UpperFilters` 里出现非微软、非原厂条目。
9. **签名者突变**：`pnputil /enum-drivers` 输出中同一「原始名称」的两条记录，「签名者名称」一个是 Microsoft Windows Hardware Compatibility Publisher，另一个是陌生主体。
10. **日志被截断**：`setupapi.dev.log` 的 `LastWriteTime` 早于驱动加载时间，且存在 `setupapi.dev.YYYYMMDD_HHMMSS.log` 备份，说明原日志被清理或滚动过。

## 核心知识点

### DriverStore 的物理布局与 oem 编号

驱动包进入系统后落在两处，职责完全不同：

- **包仓库**：`C:\Windows\System32\DriverStore\FileRepository\<inf名>_<架构>_<hash>\`。`<hash>` 由包内容算出，同一个 INF 的不同版本会得到不同目录，所以「同名 INF 多目录」是正常现象。
- **对外视图**：`C:\Windows\INF\oem<N>.inf`。第三方包每暂存一个，系统分配一个未被占用的 `oem` 编号；这个编号是**复用**的，删掉 `oem7.inf` 后新包可能又拿到 7。
- **权威索引**：`C:\Windows\System32\DriverStore\drvstore.db`（二进制，无官方公开格式）与注册表 `HKLM\SYSTEM\DriverDatabase\` 下的 `DriverPackages`、`DeviceIDs` 子树。`pnputil` 与 SetupAPI 读的是后者。
- **访问控制**：`FileRepository` 默认只允许 `TrustedInstaller` 与 `SYSTEM` 写，管理员只能读。用 `takeown` 抢所有权会破坏后续驱动安装，属于典型自伤操作。
- **删除方式**：`pnputil /delete-driver oem<N>.inf /uninstall /force` 走正规路径；直接删目录会让 `DriverDatabase` 留下悬空项，之后装同包会报「已存在」。

包目录内的固定成员：`.inf`、`.cat`（目录签名）、`.sys`/`.dll`（映像）、`.inf` 引用的 co-installer。`.cat` 缺失或与 `.inf` 的哈希不匹配时，安装会在签名校验处失败并写 `setupapi.dev.log` 的 `sig:` 行。

### 暂存与安装：两个动作、两套证据

「装驱动」在 Windows 上是两件事，混淆这一点是复现失败的主因：

1. **暂存（stage）**：把包复制进 `FileRepository`、在 `DriverDatabase` 注册、分配 `oem` 编号。`pnputil /add-driver x.inf` 只做到这一步。
2. **安装（install）**：把包绑定到一个 devnode，创建/更新服务键，让 PnP 管理器在设备启动时加载映像。`pnputil /add-driver x.inf /install` 或 `UpdateDriverForPlugAndPlayDevices` 做这一步。

由此产生的三个可验证现象：

- 只暂存不安装时，`pnputil /enum-drivers` 有记录、`FileRepository` 有目录，但 `fltmc`/`driverquery` 看不到，`Services\` 下也没有键。
- 安装需要**匹配的 devnode**。纯内核服务型驱动（无设备）用 INF 装不上，只能 `sc create`；这类驱动在 `pnputil` 视角里永远是「已暂存」。
- 同一个包对不同设备各装一次，服务键只有一份，但 `DeviceIDs` 下会有多条映射。

对攻击方，这意味着「投放即加载」的假设通常不成立；对取证方，这意味着「有包目录」不等于「驱动跑过」，必须再找服务键或加载事件。

### PnP 装驱动 vs SCM 建服务

两条路径写出的痕迹差异稳定，可以用来反推安装方式：

| 观察点 | PnP（pnputil / SetupAPI） | SCM（sc create / CreateService） |
| --- | --- | --- |
| 服务键附加値 | 有 `InfPath`、`InfSection`、`InfPathHash` 等 | 都没有 |
| 包仓库 | `FileRepository` 有对应目录 | 没有 |
| INF 视图 | `C:\Windows\INF\oem<N>.inf` 新增 | 无变化 |
| 安装日志 | `setupapi.dev.log` 有 `Device Install` 段 | 只有 `System` 日志 7045 |
| 映像位置 | 从 `FileRepository\<pkg>\x.sys` 加载 | 通常 `System32\drivers\x.sys` |
| 卸载方式 | `pnputil /delete-driver` | `sc delete` |
| 启动类型来源 | INF 的 `StartType` 或 `AddService` | `sc create start=` 参数 |

值得注意：PnP 安装出来的驱动，其 `Services\<name>\ImagePath` 常写成 `\SystemRoot\System32\DriverStore\FileRepository\...\x.sys` 或 `system32\DRIVERS\x.sys`，具体取决于 INF 的 `AddService` 与包布局，因此**不能只凭 ImagePath 判断加载方式**，要结合 `InfPath` 值。

### 驱动包签名与 rank 的裁决顺序

同一设备可能有多个候选包，PnP 管理器按 rank 从优到劣尝试，rank 由签名与硬件 ID 匹配度共同决定：

- **rank 0x00**：驱动包签名与设备匹配最佳（WHQL 签名 + 精确硬件 ID）。
- **rank 递增**：签名弱化（仅 Authenticode、无 WHQL）、硬件 ID 匹配放宽（兼容 ID）。
- **无签名包**：在启用安全启动或 HVCI 的机器上直接被拒，`SetupDiCallClassInstaller` 返回 `0xE000024B`（`ERROR_DRIVER_BLOCKED`）或安装后加载失败 `0xC0000428`（映像哈希无效）。

签名类型与 2024–2026 的窗口：

- **WHQL / Attestation**：正规通道，需经微软签署；2021 年起新提交的内核驱动必须走该通道，交叉签名（cross-signing）不再被接受为新提交。
- **测试签名**：`bcdedit /set testsigning on` 后可用，但会留桌面水印；HVCI 开启时测试签名驱动被拒，必须同时关闭内存完整性。
- **微软易受攻击驱动黑名单**：HVCI 开启时由代码完整性策略强制，名单随 Windows 更新刷新，命中即在加载阶段被拒，与包本身签名是否有效无关。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 DriverStore 暂存 + PnP 安装 | 仍然成立 | Windows 10 1507 至 11 25H2 行为一致；`pnputil /add-driver x.inf /install` 在 Win10 2004 以后可用，更早版本需 `pnputil /add-driver` 再 `devcon update` |
| L2 SCM 手工建内核服务 | 条件可用 | 仅对无设备实例的纯内核驱动有效；2023–2026 的 EDR 普遍监控 `Services\` 下 `Type=1` 的新建键与 `Start=0/1` 变更 |
| L3 测试签名与关闭 DSE | 窗口收窄 | Windows 11 22H2 起新装机型默认开 HVCI，测试签名驱动被拒；需 `bcdedit /set testsigning on` 且关闭内存完整性，重启后桌面水印是硬指标 |
| L4 交叉签名旧驱动 | 已失效 | 2021 年起新提交必须 WHQL/Attestation；2024–2026 在 HVCI 机上加载 2015 年前交叉签名驱动报 `0xC0000428` 或 `577` |
| L5 直接改 FileRepository 文件 | 已失效 | 包目录受 `TrustedInstaller` ACL 与目录签名保护，替换 `.sys` 后加载即哈希不匹配 |
| 仅历史题 | `devcon.exe` 单文件工具 | WDK 附带的 `devcon` 已被 `pnputil` 覆盖；题目里出现 `devcon update` 说明素材来自 2018 年前的样本 |

判断顺序：先 `pnputil /enum-drivers` 看包在不在，再看设备有没有 devnode，最后看 `Win32_DeviceGuard` 的 `SecurityServicesRunning` 决定签名门槛。三者任一不满足，「装完就能跑」都不成立。

### 三条对账线与 CTF 出题面

- **线一 setupapi.dev.log**：`>>> [Device Install (DiInstallDriver)]` 开段，`cpy: Target Path = ...` 记文件落点，`idb: {Register Driver Package: ...}` 记包注册，`dvi:` 记设备实例。日志按大小滚动，旧段落进 `setupapi.dev.YYYYMMDD_HHMMSS.log`。
- **线二 事件日志**：`Microsoft-Windows-Kernel-PnP/Configuration` 的设备配置与驱动加载事件；`Microsoft-Windows-DriverFrameworks-UserMode/Operational` 的 20001/20003 记录 UMDF 宿主装载结果（编号以本机提供程序清单为准）；`System` 的 7045 只在 SCM 路径出现。
- **线三 文件系统**：`FileRepository` 目录名与 mtime、`oem*.inf` 的编号与内容、`Services\<name>` 的 `InfPath`。

典型出题面：给一份截断的 `setupapi.dev.log` 与 `pnputil /enum-drivers` 输出，问「这个包是什么时候进来的、装到哪个设备、有没有真正加载过」；或者给一台「驱动在跑但 drivers 目录干净」的机器，要求说明加载路径来自 DriverStore。答题要点是把「暂存时间」与「加载时间」分开，二者可能相差数天。

## 攻击链与解题流程

### Step 1 侦察：拿到包、设备、服务三份基线

**目的**：在改动前固定当前状态，避免把系统自带的 `oem` 包误判成投放物。

**命令**：

```cmd
pnputil /enum-drivers
```

```powershell
Get-ChildItem 'C:\Windows\System32\DriverStore\FileRepository' -Directory |
  Sort-Object LastWriteTime -Descending | Select-Object -First 10 Name, LastWriteTime
Get-ChildItem 'C:\Windows\INF\oem*.inf' | Select-Object Name, Length, LastWriteTime
```

**失败分支**：

- `pnputil` 输出为空但 `FileRepository` 有目录：包被删过、`DriverDatabase` 与磁盘不同步，先用 `pnputil /enum-drivers` 的计数与目录数对账。
- 提示「拒绝访问」读取 `FileRepository`：该目录默认只允许读，若连读都被拒说明 ACL 被改过，用 `icacls` 记录当前 ACL 再继续。
- `oem*.inf` 数量远多于 `enum-drivers` 条目：存在手工复制的 INF，这类文件不进 `DriverDatabase`，安装时会报 `0xE0000100`（`SPAPI_E_INVALID_INF_LOGCONFIG`）。

### Step 2 解析驱动包：INF 结构与签名

**目的**：确认包是否能被 PnP 接受——有没有 `[Manufacturer]`、`[Install]`、`AddService`，签名主体是谁。

**命令**：

```cmd
pnputil /enum-drivers /class Display
```

```powershell
Get-Content 'C:\Windows\INF\oem12.inf' | Select-String -Pattern '^\[|AddService|StartType|ServiceType'
Get-AuthenticodeSignature 'C:\Windows\System32\DriverStore\FileRepository\<pkg>\x.sys' |
  Select-Object Status, SignerCertificate
```

**失败分支**：

- `AddService` 缺失：这是纯 PnP 功能驱动或 UMDF 驱动，不会有 `Services\` 下的内核服务键，别按内核驱动去 `fltmc` 找。
- 签名 `Status` 为 `NotSigned`：在 HVCI 机型上必然失败；换已签名包或先关内存完整性。
- `StartType` 写成 `0`（boot start）：加载发生在 ELAM 之后、普通驱动之前，`System` 日志的顺序证据会与常规驱动错位。

### Step 3 暂存与安装

**目的**：把包放入 DriverStore 并绑定到目标 devnode，产生可验证的服务键与加载记录。

**命令**：

```cmd
pnputil /add-driver C:\stage\x.inf /install
```

```powershell
# 仅针对已存在设备时，可用 API 等价路径
$dev = Get-PnpDevice -InstanceId 'USB\VID_1234&PID_5678\5&1a2b3c&0&1'
$dev | Select-Object Status, Class, Problem
```

**失败分支**：

- 返回 `0xE0000247`（`SPAPI_E_NO_SUITABLE_DRIVER`）：INF 里没有匹配该硬件的 ID，或架构不符（x64 系统装 x86 包）。
- 返回 `0xE000024B`（`ERROR_DRIVER_BLOCKED`）：命中驱动黑名单或签名策略，先查 `Win32_DeviceGuard` 与黑名单策略，而非反复重试。
- 返回 `0x80070005`：写 `FileRepository` 需要 `TrustedInstaller` 权限，普通管理员也会被拒；不要用 `takeown` 硬改 ACL。
- 命令成功但 `fltmc`/`driverquery` 无该驱动：包只暂存未绑定设备，或该驱动是 UMDF/filter 由其他组件拉起，转到 `Get-PnpDeviceProperty` 看 devnode。

### Step 4 验证加载路径与运行态

**目的**：确认映像从 DriverStore 还是 `System32\drivers` 加载，服务键由谁创建。

**命令**：

```powershell
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>' |
  Select-Object ImagePath, Start, Type, InfPath, InfSection
Get-CimInstance Win32_SystemDriver | Where-Object Name -eq '<name>' |
  Select-Object Name, State, StartMode, PathName
Get-WinEvent -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -MaxEvents 50 |
  Select-Object TimeCreated, Id, Message
```

**失败分支**：

- `ImagePath` 指向 `System32\drivers` 但文件不存在：映像被删或从未落盘，服务仍可 `Start` 失败于 `0xC0000034`（对象名未找到）。
- `InfPath` 值存在但 `FileRepository` 无对应目录：包被 `pnputil /delete-driver` 删过，属残留服务键，重新安装会报「服务已存在」。
- `Win32_SystemDriver` 显示 `Stopped` 且 `StartMode=Boot`：驱动在启动阶段加载失败，去 `System` 日志找 7000/7026 与具体 NTSTATUS。

### Step 5 卸载与痕迹对账

**目的**：按正规路径移除包，并确认哪些痕迹必然残留（CTF 里用于反推操作顺序）。

**命令**：

```cmd
pnputil /delete-driver oem12.inf /uninstall /force
```

```powershell
Select-String -Path 'C:\Windows\INF\setupapi.dev.log' -Pattern 'oem12.inf' |
  Select-Object -Last 20 LineNumber, Line
Get-ChildItem 'C:\Windows\System32\DriverStore\FileRepository' -Filter '*x*' -Directory
```

**失败分支**：

- 返回 `0x80070020`（共享冲突）：有 devnode 仍在使用该包，先 `pnputil /delete-driver` 加 `/uninstall`，再禁用设备。
- 返回 `0xE0000243`（`SPAPI_E_NOT_DELETABLE`）：包是系统内置或由 Windows Update 托管，只能禁用设备不能删包。
- 卸载后 `setupapi.dev.log` 仍有注册记录：日志是追加型，删除动作不会抹除历史，这正是取证价值所在；不要误判为「包还在」。

## 常见变体与绕过

### 变体 1：只暂存不安装

`pnputil /add-driver x.inf` 不带 `/install`，包躺进 DriverStore 等设备插入时由 PnP 自动匹配。机制差异：没有服务键、没有加载事件，静态检查几乎无感。检测差异：必须靠 `FileRepository` 目录 mtime 与 `oem` 编号增量发现。

### 变体 2：走 SetupAPI 而非 pnputil

调用 `DiInstallDriver` / `UpdateDriverForPlugAndPlayDevices`，绕过对 `pnputil.exe` 进程创建的监控。机制差异：实际动作相同，只是调用栈不同。检测差异：`setupapi.dev.log` 仍会记 `Device Install (DiInstallDriver)`，但进程树里没有 `pnputil.exe`。

### 变体 3：复用 oem 编号

先 `/delete-driver oem7.inf` 再装新包，新包很可能又拿到 7。机制差异：编号是「最小可用」分配，不是单调递增。检测差异：只按编号比对会得出「没变化」的错误结论，必须比包目录 hash 与 `.cat` 签名者。

### 变体 4：INF 里写 boot start

`AddService` 段把 `StartType` 设为 `0`，让驱动在启动早期加载。机制差异：加载点前移到 ELAM 之后，抢在用户态 EDR 之前。检测差异：`System` 日志里该驱动的加载事件早于 `EventLog` 服务启动，时间序异常。

### 变体 5：伪装成设备类过滤驱动

在 `Control\Class\{GUID}` 的 `UpperFilters` 追加自己的 filter。机制差异：不绑定具体 devnode，对所有该类设备生效。检测差异：`UpperFilters` 的默认值有基线可比，追加项在 `Get-ItemProperty` 里一目了然。

### 变体 6：借 Windows Update 驱动投递

把包暂存后由 WU/设备安装服务在后台完成绑定。机制差异：安装动作由 `svchost` 内的服务发起，进程归因不指向操作者。检测差异：`setupapi.dev.log` 的调用者字段与服务进程 PID 能对上，且时间点在空闲期。

### 变体 7：同名 INF 双包共存

同一 INF「原始名称」暂存两个版本，靠 rank 竞争让系统选新的。机制差异：`enum-drivers` 出现两条同原始名记录，设备绑定哪一个由 rank 决定。检测差异：两条记录签名者不同是强信号；只数条数看不出问题。

### 变体 8：手工铺包再 sc create

把 `.sys` 直接放 `System32\drivers`，`sc create type= kernel` 建服务，完全跳过 DriverStore。机制差异：无包仓库痕迹、无 `oem` 编号。检测差异：`Services\` 键没有 `InfPath`，`setupapi.dev.log` 无对应段落，只能靠 7045 与文件落地时间。

### 变体 9：借签名工具的 catalog 重打包

用 `signtool` 对自制 `.cat` 签名后重打包。机制差异：签名主体是自有代码签名证书，不是微软。检测差异：`Get-AuthenticodeSignature` 的 `SignerCertificate.Subject` 与厂商名不符；HVCI 机型还会命中黑名单以外的策略拦截。

### 变体 10：驱动装完立刻删包

安装成功后 `pnputil /delete-driver ... /force`，让 DriverStore 回到干净状态，驱动继续在内存里跑。机制差异：已加载映像不受包删除影响。检测差异：`Services\` 键的 `InfPath` 指向不存在的目录，是「包被事后删除」的直接证据。

## 工具与脚本模板

1. **pnputil.exe**：`/add-driver`、`/enum-drivers`、`/delete-driver`、`/enum-devices`；参数以 `pnputil /?` 为准。
2. **devcon.exe**（WDK）：老式命令行设备管理，`devcon update` 是 `UpdateDriverForPlugAndPlayDevices` 的封装。
3. **DriverStore Explorer（RAPR）**：图形化枚举 `FileRepository` 与 `oem` 包，可导出清单。
4. **sigcheck**：`-h` 算哈希、`-i` 看签名链，用于比对包内 `.sys` 与 `.cat`。
5. **signtool**：`verify /kp /v` 校验内核签名策略，判断包是否通过 WHQL。
6. **infverif.exe**（WDK）：静态校验 INF 结构，能提前发现 `AddService` 写错。
7. **fltmc**：`fltmc filters`、`fltmc instances -f <name>`，确认加载的是不是 minifilter。
8. **driverquery /v**：`State`、`StartMode`、`PathName` 三列是快速判断加载形态的最小集。
9. **Process Monitor**：过滤 `Path contains DriverStore` 与 `Operation is CreateFile`，抓安装瞬间的文件落点。
10. **WinDbg**：`!drvobj <name>`、`lm` 定位模块基址，确认映像来自哪个路径。
11. **wevtutil**：`qe Microsoft-Windows-Kernel-PnP/Configuration`，导出原始事件 XML 保留字段。
12. **只读核查脚本**（PowerShell，仅枚举与对账）：

```powershell
# 只读：对账 DriverStore 包、oem inf、服务键与最近安装日志
$repo = 'C:\Windows\System32\DriverStore\FileRepository'
$inf  = 'C:\Windows\INF'

'== 最近 10 个包目录 =='
Get-ChildItem $repo -Directory | Sort-Object LastWriteTime -Descending |
  Select-Object -First 10 Name, LastWriteTime

'== oem inf 计数 =='
(Get-ChildItem "$inf\oem*.inf" -ErrorAction SilentlyContinue).Count

'== 服务键中带 InfPath 的项 =='
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
  ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p.InfPath) { [pscustomobject]@{ Name = $_.PSChildName; InfPath = $p.InfPath; Start = $p.Start } }
  } | Select-Object -First 20

'== setupapi.dev.log 最近 5 条注册记录 =='
Select-String -Path "$inf\setupapi.dev.log" -Pattern 'Register Driver Package' -ErrorAction SilentlyContinue |
  Select-Object -Last 5 LineNumber, Line
```

> 脚本只读目录元数据、服务键与日志文本，不安装、不删除、不改 ACL；输出可直接作为 CTF 取证阶段的时间线底稿。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把暂存当安装 | `pnputil /add-driver` 成功，`fltmc`/`driverquery` 无驱动 | 只走了 stage，没绑定 devnode | `pnputil /enum-drivers` 有条目但 `Services\` 无键 |
| 只按 oem 编号对账 | 删除再装后编号相同，误判无变化 | oem 编号复用分配 | 比对 `FileRepository` 目录 hash 与 `.cat` 签名者 |
| 用 `takeown` 抢 `FileRepository` | 后续驱动安装报 `0x80070005` | 破坏 `TrustedInstaller` ACL | `icacls` 查当前 ACL，恢复需 `SetACL`/重装驱动 |
| 认为服务键一定在 | PnP 装完找不到 `Services\<name>` | UMDF/纯 PnP 功能驱动不建内核服务 | `Get-PnpDevice` 看 devnode 的 `Service` 属性 |
| 忽略 `InfPath` 值 | 无法区分 PnP 与 `sc create` | 只看 `ImagePath` 判断加载方式 | 服务键有无 `InfPath`/`InfSection` 是硬判据 |
| 测试签名包在 HVCI 机上失败 | 加载报 `0xC0000428` 或 `577` | 内存完整性拒绝非 WHQL/测试签名 | `Win32_DeviceGuard.SecurityServicesRunning` 是否为 1 |
| 日志截断误判为无安装 | `setupapi.dev.log` 里搜不到包名 | 日志按大小滚动或被人为清理 | 找 `setupapi.dev.*.log` 备份与 `Kernel-PnP` 事件 |
| 同名 INF 双包竞争 | 装完发现加载的是旧版本 | rank 排序选了另一包 | `pnputil /enum-drivers` 两条记录的版本与签名者 |

## 进阶方向

- **drvstore.db 结构**：在 `DriverDatabase` 注册表树与 `drvstore.db` 之间建立字段映射，做不依赖 `pnputil` 的离线包枚举（挂载镜像后纯文件分析）。
- **rank 的可控性实验**：构造两个同硬件 ID、不同签名强度的包，观察 PnP 选择结果，验证「rank 先于版本号」的裁决顺序。
- **PnP 与 ELAM 的时序**：用 ETW 的 `Microsoft-Windows-Kernel-Boot` 与会话管理器事件重建 boot-start 驱动加载顺序，找出策略与 PnP 安装的交点。
- **离线镜像取证**：对 `WIM`/`VHDX` 挂载后直接读 `FileRepository` 与 `INF\oem*.inf`，配合注册表 hive 还原「上次开机时装了什么」。
- **驱动包供应链**：分析 `.cat` 与 `.inf` 的哈希绑定关系，研究只替换 `.sys` 不重签 `.cat` 时的失败点，理解目录签名的覆盖范围。
- **与 BYOVD 的衔接**：把本文的安装链与 `knowledge/misc-windows-byovd.md` 的驱动选择结合，形成「选包 → 装包 → 加载 → 卸载」的完整可验证链条。

## 参考来源

- [Microsoft Learn — PnPUtil 命令语法](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/pnputil-command-syntax)（访问于 2026-12-14）
- [Microsoft Learn — 驱动包与 DriverStore](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-store)（访问于 2026-12-14）
- [Microsoft Learn — SetupAPI 设备安装函数](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/)（访问于 2026-12-14）
- [Microsoft Learn — UpdateDriverForPlugAndPlayDevices](https://learn.microsoft.com/en-us/windows/win32/api/newdev/nf-newdev-updatedriverforplugandplaydevicesa)（访问于 2026-12-14）
- [Microsoft Learn — INF AddService 指令](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/inf-addservice-directive)（访问于 2026-12-14）
- [Microsoft Learn — 驱动签名策略概览](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing)（访问于 2026-12-14）
- [Microsoft Learn — 内核模式代码签名要求](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-)（访问于 2026-12-14）
- [Microsoft Learn — 设备安装日志 setupapi.dev.log](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-text-logs)（访问于 2026-12-14）
