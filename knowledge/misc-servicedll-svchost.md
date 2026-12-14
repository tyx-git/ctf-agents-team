---
title: "CTF Misc - ServiceDll 共享 svchost 持久化"
categories: ["misc"]
topics: ["ServiceDll", "svchost", "服务持久化", "Sysmon 7", "签名校验"]
signals: ["svchost.exe 加载了 System32 之外的 DLL 且该 DLL 未签名", "某个共享进程服务的 Parameters 键 LastWriteTime 晚于系统更新时间", "服务启动方式仍是 svchost -k 但 ServiceDll 指向 ProgramData 或用户目录", "System 日志出现 7031 或 7034 而该服务此前从未崩溃", "同一 DLL 被多个 svchost 实例加载但只对应一个服务名", "服务键 ACL 包含非 Administrators 的写权限", "svchost 命令行出现 -k 后跟非标准分组名", "7045 缺失而服务的 ImagePath 或 ServiceDll 已被改写"]
load_when: "加载本文的条件：需要在 Windows 上判断某服务是否被 ServiceDll 改写劫持、解释 svchost 加载了可疑 DLL、或从离线 SYSTEM hive 还原被篡改的服务配置时。"
---

# CTF Misc - ServiceDll 共享 svchost 持久化

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2 / Server 2008 R2–2025；`svchost` 分组模型自 Vista 稳定，`SvcHostSplitThresholdInKB` 在 Win10 之后影响进程拆分粒度。
> **最后更新**：2026-12-14
> **覆盖**：`Type=0x20` 共享进程服务的注册表契约、`Parameters\ServiceDll` 的加载语义、`-k` 分组与 `Svchost` 键的约束、改写点的权限门槛、Sysmon 7 与 7000/7031/7034 的加载时刻对账。
> **参考**：Microsoft Learn 的 Service Control Manager 与 `sc` 文档、Sysinternals Sysmon / Autoruns 文档、MITRE T1543.003、`Get-AuthenticodeSignature` 文档。
> **边界**：与 `knowledge/reverse-edr-service-downgrade.md` 的分工：它讲把 EDR 自身服务降级/停用后的行为与恢复路径，本文讲**合法服务**的 `ServiceDll` 改写为什么不需要新建服务、在什么时机被加载、留下哪些痕迹。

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

1. **`svchost.exe` 加载 System32 之外的 DLL**：Sysmon 7 的 `ImageLoaded` 不在 `C:\Windows\System32\`、`SysWOW64\`、`WinSxS\` 下，而 `Image` 是 `svchost.exe`。共享进程服务正常只加载系统目录与 `%ProgramFiles%` 下的组件。
2. **同一 DLL 只服务一个服务名**：`Get-CimInstance Win32_Service` 里某个 `PathName` 为 `svchost.exe -k <group>` 的服务，其 `Parameters\ServiceDll` 指向的 DLL 没有任何微软签名，也没有同目录的 `.mui`/版本资源。
3. **键的 `LastWriteTime` 晚于补丁时间**：`HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters` 的注册表键修改时间（离线 hive 可读）晚于系统最近一次累积更新，而该服务本身没有更新记录。
4. **7045 / 4697 缺失**：系统日志没有「服务已安装」的 7045，安全日志没有 4697，但服务的 `ImagePath` 或 `ServiceDll` 已被改写——说明改的是**已有服务**，不走安装路径。
5. **7031 / 7034 异常出现**：`服务意外终止`（7031）或 `服务终止失败`（7034）首次出现，且伴随 `FailureActions` 的重启计数增加；这通常是替换 DLL 后首次加载失败或崩溃。
6. **分组名非标准**：`svchost.exe -k <group>` 里的 `<group>` 在 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost` 下找不到，或该组 MultiSZ 里多了一个陌生服务名。
7. **ACL 异常**：`Get-Acl "HKLM:\SYSTEM\CurrentControlSet\Services\<svc>"` 出现 `Everyone`、`Users`、`INTERACTIVE` 的 `SetValue`/`WriteKey`，而默认只有 `SYSTEM` 与 `Administrators`。
8. **服务账户被改**：`ObjectName` 从 `LocalSystem` 变成 `NT AUTHORITY\NetworkService` 或某个普通用户，配合 `RequiredPrivileges` 缩减，行为上更像「降权后门」而不是系统组件。
9. **签名状态分叉**：文件有签名但 `Get-AuthenticodeSignature` 返回 `HashMismatch`（签名后又被改），或 `SignatureStatus` 为 `NotTrusted`/`Expired` 而服务仍被加载。
10. **加载时序错位**：Sysmon 7 里该 DLL 的加载时间早于服务 `Start` 事件（7036），说明它被别的宿主先加载过（例如同组另一个服务启动时顺带加载）。

## 核心知识点

### 服务对象的注册表契约

一个共享进程服务在注册表里有固定形状，改写只动其中一两个值：

| 值 | 类型 | 语义 |
| --- | --- | --- |
| `Type` | REG_DWORD | `0x20` = `SERVICE_WIN32_SHARE_PROCESS`，必须在 svchost 里跑；`0x10` 是独立进程 |
| `Start` | REG_DWORD | 0=Boot、1=System、2=Auto、3=Manual、4=Disabled；改写常配合 `2` 或 `3` |
| `ImagePath` | REG_EXPAND_SZ | 形如 `%SystemRoot%\System32\svchost.exe -k netsvcs -p` |
| `ObjectName` | REG_SZ | 运行账户，`LocalSystem` 或 `NT AUTHORITY\NetworkService` 等 |
| `Parameters\ServiceDll` | REG_EXPAND_SZ | **真正被加载的模块**，svchost 读它并 `LoadLibraryEx` |
| `Parameters\ServiceDllUnloadOnStop` | REG_DWORD | 1 = 停止时 `FreeLibrary`，便于反复替换/缩短驻留 |
| `Parameters\ServiceMain` | REG_SZ | 入口函数名，默认 `ServiceMain`；改这里可指向 DLL 内另一函数 |
| `RequiredPrivileges` | REG_MULTI_SZ | 服务持有的特权清单，缩减可降低行为告警 |
| `FailureActions` | REG_BINARY | 崩溃后的重启/重启机器策略，常被用来「自动复活」 |
| `ServiceSidType` | REG_DWORD | 1 = ` SERVICE_SID_TYPE_UNRESTRICTED`，给服务独立 SID |

两个易错点：`ServiceDll` 必须是 `REG_EXPAND_SZ`，写成 `REG_SZ` 时 `%SystemRoot%` **不会展开**，`LoadLibraryEx` 直接失败；路径可以是相对名，此时按 svchost 的工作目录（`System32`）解析，这也是「把 DLL 放进 System32」比「指向 ProgramData」更不显眼的原因。

### svchost 分组加载：`-k` 与 `Svchost` 键

`svchost.exe -k <group>` 的加载流程：

1. 读 `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost\<group>`（`REG_MULTI_SZ`），得到该组允许的服务名列表。
2. 对列表里每个服务，读 `HKLM\SYSTEM\CurrentControlSet\Services\<svc>`，确认 `Type` 含 `SERVICE_WIN32_SHARE_PROCESS`。
3. 取 `Parameters\ServiceDll`，`LoadLibraryEx(..., LOAD_LIBRARY_SEARCH_SYSTEM32?)` 加载（搜索路径随版本收紧，但绝对路径始终有效）。
4. 解析导出 `ServiceMain`（以及可选的 `SvchostPushServiceGlobals`），调用之。

推论：

- **新增服务必须进组**：只在 `Services` 下建键、不把服务名加进某个 `Svchost` 组，`svchost` 永远不会加载它——这是「新建 + 共享进程」方案的硬门槛。
- **改已有服务不需要进组**：服务本来就在组里，只改 `ServiceDll` 即可，`ImagePath`、`Type`、`Start` 全部不动，注册表 diff 极小。
- **`-s <svc>` 是隔离模式**：`svchost -k <group> -s <service>` 让该服务独占一个 svchost 实例，常用于排障；攻击侧用它能让「可疑 DLL」独占宿主，反而更容易被发现。
- **拆分阈值**：`HKLM\SYSTEM\CurrentControlSet\Control\SvcHostSplitThresholdInKB` 决定内存足够大时是否把服务拆成多个 svchost 实例；这会让「同组多服务共用一个进程」的基线在不同机器上不同，比对时要先看该值。

### 改写点与权限门槛

三条路径，代价依次升高：

| 路径 | 需要的权限 | 留痕 |
| --- | --- | --- |
| 改已有服务的 `Parameters\ServiceDll` | 服务键或 `Parameters` 键的写权限（默认 Administrators/SYSTEM） | 无 7045；只有键修改时间、Sysmon 7、服务重启事件 |
| 新建服务 + `ImagePath=svchost -k <组>` | Administrators + 组注册 | 7045、4697、`Services` 下新键、`Svchost` 组 MultiSZ 变更 |
| 新建独立进程服务（`Type=0x10`） | Administrators | 7045、进程树直接暴露，隐蔽性最差 |

`sc.exe config` 只能改 `binPath`/`start`/`obj`/`depend` 等，**不能改 `ServiceDll`**——这个值只能通过注册表写。所以「用 `sc` 改服务」的题面如果出现 `ServiceDll` 变化，说明是直接写注册表，`sc` 的 7045 自然缺失。

另外，改 `Parameters` 键需要的是该键的 `SetValue` 权限，而不是服务的 `SERVICE_CHANGE_CONFIG`；两者 ACL 独立，因此「服务 ACL 很严但 `Parameters` 键松」是真实存在的错配，值得单独检查。

### 加载时刻的可见面

| 面 | 具体信号 | 说明 |
| --- | --- | --- |
| Sysmon 7 | `Image=svchost.exe`、`ImageLoaded=<非系统目录>`、`Signed=false` | v13+（2022）起带 `Signed`、`Signature`、`SignatureStatus` 字段，直接可判 |
| System 日志 | 7000（无法启动）、7009（超时）、7023（异常终止）、7031（意外终止）、7034（终止失败）、7036（状态变更） | 7031/7034 是「DLL 崩了」的第一现场 |
| 安全日志 | 4697（安装服务）、4688（`sc.exe`/`reg.exe` 写服务键的父进程） | 4697 需「审核安全系统扩展」策略 |
| 进程面 | `services.exe → svchost.exe -k <group>` 的启动时间、`svchost` 的模块列表 | Process Explorer 的 DLL 视图可直接看加载路径 |
| 签名面 | `Get-AuthenticodeSignature`、`sigcheck -a` | `HashMismatch` 是「签名后改过」的硬证据 |
| 代码完整性 | WDAC/智能应用控制的用户态 DLL 策略、`Microsoft-Windows-CodeIntegrity` 3077 | 2023 年后企业环境常见，未签名 DLL 直接被拒 |

要注意时间差：`ServiceDll` 的加载发生在服务启动时，而 `7036`（进入运行状态）在 `ServiceMain` 返回后才写。因此「DLL 加载成功但服务没起来」的组合（Sysmon 7 有、7036 无、7031 有）是替换 DLL 未导出正确入口的典型形态。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 锚点与说明 |
| --- | --- | --- |
| 改 `Parameters\ServiceDll` 劫持已有共享服务 | 仍然成立 | 2023–2026 各版本机制未变；`ServiceDll` 仍只能由注册表写，`sc` 不覆盖 |
| 需要管理员/SYSTEM 才能写服务键 | 仍然成立 | 默认 ACL 未放宽；提权后才有此原语，纯用户级题面不适用 |
| 新建「svchost 承载」服务且不入组 | 已失效 | 不在 `Svchost` 组 MultiSZ 里的服务永远不会被该组加载；必须同时改组键 |
| 「未签名 DLL 一定能加载」 | 窗口收窄 | 2022 起 Win11 22H2 的智能应用控制、企业 WDAC 的用户态 DLL 策略都会拒载；2024–2026 默认开启面在扩大（以本机策略为准） |
| Sysmon 7 能看到每次 svchost 加载 | 条件可用 | 需 `ImageLoad` 事件开启且未被 include/exclude 规则裁掉；默认配置常只记部分路径 |
| 「7045 是服务持久化的必要条件」 | 已失效 | 改已有服务不产生 7045；只查 7045 会漏掉整类改写 |
| 「服务崩溃 = 不稳定」 | 已失效 | `FailureActions` 可配置自动重启，7031 反复出现也可能是「被重启」而非「坏了」 |
| XP/2003 的 `Svchost` 组与服务模型 | 仅历史题 | 键路径与分组名与现代系统不同，老题需按版本校正 |

判断口径：先问「`Type` 是不是 `0x20`」（决定是否走 svchost），再问「`ServiceDll` 在不在系统目录、有没有签名」（决定是否异常），最后问「7045/4697 有没有」（决定是改写还是新建）。

### 检测面：路径、签名、ACL 三线

1. **路径线**：`ServiceDll` 的解析结果（展开环境变量后）不在 `%SystemRoot%\System32`、`%SystemRoot%\SysWOW64`、`%ProgramFiles%`、`%ProgramFiles(x86)%` 下，且所在目录对普通用户可写（`ProgramData`、`%TEMP%`、用户目录）。
2. **签名线**：`Get-AuthenticodeSignature` 的 `Status` 与 `SignerCertificate.Subject`；重点看「签名者与 DLL 声称的组件不一致」（例如声称是微软组件却由第三方签名）与 `HashMismatch`。
3. **ACL 线**：服务键与 `Parameters` 键的 `SetValue` 授权对象，以及 DLL 所在目录的写权限——「可写目录 + 服务加载」是可利用性的完整条件，缺一不可。

三线交叉的意义：只命中路径线可能是第三方软件的正常安装；路径 + 签名双命中基本可定；再加上 ACL 线才能解释「为什么能被改」。

## 攻击链与解题流程

### Step 1：枚举共享进程服务与 `ServiceDll`

**目的**：拿到全量基线，后面所有异常都相对这条基线判断。

**命令**：

```powershell
# 只读：所有共享进程服务及其 ServiceDll
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -match 'svchost\.exe' } |
  ForEach-Object {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\Parameters"
    $dll = (Get-ItemProperty $key -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
    [pscustomobject]@{
      Name = $_.Name
      Group = if ($_.PathName -match '-k\s+(\S+)') { $matches[1] } else { '' }
      Start = $_.StartMode
      Account = $_.StartName
      ServiceDll = $dll
    }
  } | Sort-Object Group, Name | Format-Table -Auto
```

**失败分支**：

- 输出为空：`Get-CimInstance Win32_Service` 被 WMI 权限限制，改用 `sc.exe query type= service state= all` 再逐个 `reg query`。
- `ServiceDll` 全为空：多数服务的 `Parameters` 子键没有该值（由 DLL 自身导出决定），不是异常；重点看**有值**的那些。
- `-k` 分组解析不出来：`ImagePath` 里可能写成 `-k netsvcs -p` 或带引号，正则放宽到 `-k\s+"?(\w+)`。

### Step 2：判定可写性与分组归属

**目的**：区分「能改但没改」与「已改」，并确认新建服务方案是否可行。

**命令**：

```powershell
# 只读：服务的组归属与 ACL
$group = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost' -Name netsvcs -ErrorAction SilentlyContinue).netsvcs
$group | Select-Object -First 20
(Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\<svc>').Access |
  Select-Object IdentityReference, RegistryRights, AccessControlType
(Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\<svc>\Parameters').Access |
  Select-Object IdentityReference, RegistryRights, AccessControlType
```

```powershell
# 只读：拆分阈值与宿主实例数
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SvcHostSplitThresholdInKB -ErrorAction SilentlyContinue
Get-Process svchost | Measure-Object
```

**失败分支**：

- `Get-Acl` 报「拒绝访问」：`Parameters` 键默认只允许读，需管理员；离线取证直接读 hive 的 `$SII`/`$SD`。
- `netsvcs` 里找不到目标服务：该服务属于别的组（`LocalServiceNetworkRestricted`、`LocalServiceNoNetwork` 等），先按 `ImagePath` 的 `-k` 值定位组。
- `SvcHostSplitThresholdInKB` 不存在：系统较旧或未设置拆分，进程数与服务的对应关系更粗，比对基线时要改用「组」而非「进程」。

### Step 3：定位异常 `ServiceDll`

**目的**：把「非系统目录 + 未签名 + 目录可写」三条件叠加，筛出真正可疑的项。

**命令**：

```powershell
# 只读：路径与签名
$dll = 'C:\ProgramData\<dir>\<name>.dll'
$expanded = [Environment]::ExpandEnvironmentVariables($dll)
$expanded
Get-AuthenticodeSignature -LiteralPath $expanded |
  Select-Object Status, StatusMessage, @{n='Signer';e={$_.SignerCertificate.Subject}}
Get-Item $expanded | Select-Object FullName, Length, CreationTime, LastWriteTime
Get-Acl (Split-Path $expanded) | Select-Object -ExpandProperty Access |
  Where-Object { $_.IdentityReference -match 'Users|Everyone|INTERACTIVE' }
```

**失败分支**：

- 文件不存在：`ServiceDll` 指向已被删除的路径，服务每次启动都 7000；这类「残配置」也说明被改过。
- `Get-AuthenticodeSignature` 报 `NotSigned`：正常第三方服务也可能未签名，需结合路径与 ACL，不能单独定罪。
- `Status=HashMismatch`：文件在签名后被改动，几乎可定；继续取 `sigcheck -h` 看哈希与时间戳。

### Step 4：加载时刻对账（Sysmon 7 + 7000/7031）

**目的**：证明「这个 DLL 真的被 svchost 加载过」，而不是只躺在磁盘上。

**命令**：

```powershell
# 只读：Sysmon 7 中 svchost 加载该 DLL 的记录
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 |
  Where-Object { $_.Id -eq 7 -and $_.Message -match 'svchost\.exe' -and $_.Message -match '<dllname>' } |
  Select-Object TimeCreated, Message
```

```powershell
# 只读：服务生命周期事件
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7000,7009,7023,7031,7034,7036,7045} -MaxEvents 500 |
  Where-Object { $_.Message -match '<svc>' } | Select-Object TimeCreated, Id, Message
```

**失败分支**：

- Sysmon 7 完全没有 `svchost` 记录：Sysmon 的 `ImageLoad` 事件被 `include`/`exclude` 规则裁掉，或版本过旧；改用 Process Explorer 现场看模块，或 `driverquery` 类工具补。
- 有 7031 无 7：DLL 在 `ServiceMain` 之前就崩了（导出缺失/DllMain 异常），Sysmon 可能来不及记录；用 Application 日志的 1000/1026 补。
- 时间对不上但文件哈希一致：DLL 被加载后又替换（`ServiceDllUnloadOnStop=1` 的场景），按「加载—卸载—替换」重建序列。

### Step 5：清理与验证

**目的**：恢复配置并证明三处（注册表、文件、服务状态）都已回正。

**命令**：

```powershell
# 只读：先固定证据
reg export "HKLM\SYSTEM\CurrentControlSet\Services\<svc>" .\svc.reg /y
Get-FileHash 'C:\ProgramData\<dir>\<name>.dll' -Algorithm SHA256
Copy-Item 'C:\ProgramData\<dir>\<name>.dll' .\evidence\ -Force
```

```powershell
# 复核：值、签名、服务状态
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\<svc>\Parameters').ServiceDll
Get-Service '<svc>' | Select-Object Name, Status, StartType
sc.exe qc '<svc>'
```

**失败分支**：

- `reg export` 报「拒绝访问」：用管理员会话，或离线挂载 `SYSTEM` hive 后操作。
- 恢复 `ServiceDll` 后服务仍加载旧 DLL：DLL 仍被其他 svchost 实例映射（同组多服务共用），需 `Restart-Service` 宿主组或重启。
- 服务停在 `Stopping`：DLL 的 `ServiceMain` 挂住了停止流程，只能结束宿主进程（会产生 7034 事件）。

## 常见变体与绕过

### 变体 1：改已有服务的 `ServiceDll`（基线手法）

不动 `Type`/`ImagePath`/`Start`，只把模块换成自己的。机制差异：完全复用现有服务的加载时机与账户。检测差异：没有 7045/4697，只有键修改时间与 Sysmon 7。

### 变体 2：新建服务但指定 `svchost -k` 承载

`ImagePath` 写 `svchost.exe -k netsvcs`，同时把服务名追加进 `netsvcs` 组 MultiSZ。机制差异：走正常安装路径，`Type=0x20`。检测差异：7045 + `Services` 新键 + 组 MultiSZ 变化，三处同时出现。

### 变体 3：`ServiceDllUnloadOnStop=1` 缩短驻留

停止时卸载 DLL，便于反复替换且减少长期映射。检测差异：Sysmon 7 出现「加载—卸载—再加载」的重复序列，同一路径多次出现。

### 变体 4：服务触发器延迟启动

加 `SERVICE_TRIGGER`（如网络可用、设备到达）让服务按事件启动，避开开机高峰。检测差异：7036 出现在非启动时段，且与触发器条件时间相关。

### 变体 5：`FailureActions` 自动复活

配置崩溃后自动重启服务（甚至重启机器），让异常看起来像「不稳定」。检测差异：7031 与 7036 成对高频出现，`FailureActions` 的计数被重置。

### 变体 6：服务名伪装与近似名

用与系统服务一字之差的名字（`wuauserv` 加空格、`Winmgm` 少一个 t），或直接复用 `\Microsoft\Windows\...` 风格的显示名。检测差异：按字节比较服务名，注意尾部空格在部分工具里被 trim。

### 变体 7：`ServiceDll` 指向 UNC 路径

让 svchost 从网络位置加载（机器账户认证）。机制差异：依赖机器账户对共享的访问权限。检测差异：Sysmon 7 的 `ImageLoaded` 出现 UNC 路径，或 7000 伴随 `STATUS_NETWORK_UNREACHABLE` 类错误。

### 变体 8：降权运行减少告警

把 `ObjectName` 改为 `NT AUTHORITY\LocalService`/`NetworkService`，并缩减 `RequiredPrivileges`。机制差异：服务以低权限执行，行为更像正常组件。检测差异：服务账户与同组其他服务不一致，`RequiredPrivileges` 数量异常少。

### 变体 9：`ServiceSidType` 隔离

设置 `ServiceSidType=1` 给服务独立 SID，方便访问控制，也降低横向痕迹。检测差异：服务的 SID 出现在 ACL 中，而同组服务多数没有。

### 变体 10：换宿主为 `dllhost /Processid`

不改服务，改用 COM+ 应用承载 DLL（`dllhost.exe`）。机制差异：完全绕过 svchost 的组约束。检测差异：进程是 `dllhost.exe` 且命令行带 `/Processid:{GUID}`，对应 COM+ 目录项被新建。

## 工具与脚本模板

1. **`sc.exe`**：`qc`（看 `BINARY_PATH_NAME`/`SERVICE_START_NAME`）、`sdshow`（看 DACL）、`queryex`；不能改 `ServiceDll`。
2. **`reg.exe`**：`query`/`export` 服务键；离线取证时先整树导出再分析。
3. **`Get-CimInstance Win32_Service`**：结构化视图，含 `PathName`、`StartMode`、`StartName`、`ProcessId`。
4. **`Get-Acl` / `accesschk.exe -k`**：服务键与目录的授权对象，定位「谁能写」。
5. **`Get-AuthenticodeSignature` / `sigcheck.exe -a -h`**：签名者、时间戳、哈希是否匹配。
6. **Autoruns（Sysinternals）**：Services 页对比注册表与磁盘，能标出未签名项与路径异常。
7. **Process Explorer / System Informer**：`svchost` 的 DLL 视图直接看已加载模块路径与签名。
8. **Sysmon**：事件 7（`ImageLoad`，v13+ 带 `Signed`/`Signature`）、1（父进程）、11（文件写入）。
9. **Process Monitor**：过滤 `services.exe`/`svchost.exe` 的注册表与文件访问，观察加载前的读取序列。
10. **Registry Explorer / RegRipper**：离线读 `SYSTEM` hive 的 `Services` 树，`RegRipper` 的 `svc` 插件可批量导出。
11. **`wevtutil`**：`qe System /q:"*[System[(EventID=7045)]]"` 精确取安装事件，避免全量导出。
12. **只读核查脚本**（PowerShell，仅枚举与判定，不改任何键）：

```powershell
# 只读：列出 ServiceDll 落在非系统目录的共享进程服务，并给出签名与目录可写性
$sysRoots = @($env:SystemRoot, ${env:ProgramFiles}, ${env:ProgramFiles(x86)})
$rows = Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'svchost\.exe' } | ForEach-Object {
    $dll = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\Parameters" `
            -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
    if (-not $dll) { return }
    $path = [Environment]::ExpandEnvironmentVariables($dll)
    $inSys = $false
    foreach ($r in $sysRoots) { if ($r -and $path.StartsWith($r, 'OrdinalIgnoreCase')) { $inSys = $true } }
    if ($inSys) { return }
    $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    $dirAcl = try { (Get-Acl (Split-Path $path)).Access |
        Where-Object { $_.IdentityReference -match 'Users|Everyone|INTERACTIVE' } |
        Select-Object -ExpandProperty IdentityReference } catch { 'ACL_UNREADABLE' }
    [pscustomobject]@{
        Service   = $_.Name
        Group     = if ($_.PathName -match '-k\s+"?(\w+)') { $matches[1] } else { '' }
        ServiceDll= $dll
        Exists    = Test-Path $path
        SigStatus = if ($sig) { $sig.Status } else { 'NO_SIG_OBJECT' }
        Signer    = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        WritableBy= ($dirAcl -join ';')
    }
}
$rows | Format-List
```

> 该脚本只读注册表值、文件签名与目录 ACL，输出「非系统目录 + 签名状态 + 可写授权」三列；不修改服务配置、不重启服务。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| `sc.exe qc` 报 1060「指定的服务并未安装」 | 服务名写错，或键只在 `Services` 下但未注册到 SCM | `reg query` 确认键存在，`Get-Service` 交叉验证 |
| `sc.exe start` 报 1053「没有及时响应启动请求」 | DLL 未导出 `ServiceMain`，或入口挂起 | `dumpbin /exports` 看导出名，Application 日志 1000 |
| System 7000「无法启动」且无更细错误 | DLL 路径不存在、位数不匹配、依赖缺失 | 展开 `ServiceDll` 后 `Test-Path`，`dumpbin /headers` 看架构 |
| 7031 反复出现但服务仍「运行」 | `FailureActions` 自动重启在起作用 | 看 7036 与 7031 的成对频率，查 `FailureActions` 二进制 |
| `Get-AuthenticodeSignature` 返回 `HashMismatch` | 文件签名后被修改 | `sigcheck -h` 比对哈希与时间戳 |
| 读服务键报「拒绝访问」(5) | 键 ACL 仅 Administrators/SYSTEM | 管理员会话或离线挂载 hive |
| Sysmon 7 完全没有 `svchost` 记录 | `ImageLoad` 未启用或被规则裁剪 | `sysmon -c` 看当前配置的 `ImageLoad` 段 |
| `ServiceDll` 写了 `%SystemRoot%` 但服务仍报找不到 | 值类型是 `REG_SZ` 导致不展开 | `reg query` 看类型，应为 `REG_EXPAND_SZ` |
| 恢复配置后仍加载旧 DLL | 同组其他 svchost 实例仍映射该模块 | `Get-Process svchost | ForEach { $_.Modules }` 定位宿主 |

## 进阶方向

- **`LoadLibraryEx` 搜索路径的版本差异**：验证 `ServiceDll` 用相对名时，不同 Windows 版本（含 `LOAD_LIBRARY_SEARCH_SYSTEM32` 收紧后）实际解析到哪个目录，这决定了「相对名劫持」是否仍可用。
- **`ServiceMain` 与 `SvchostPushServiceGlobals` 的导出契约**：写一个最小 DLL 验证缺导出时的失败点（1053 vs 7000 vs 静默失败），把错误码与导出组合列成表。
- **组 MultiSZ 的可见性**：修改 `Svchost` 组后，哪些工具会立刻反映（`sc query`、Autoruns、Sysmon），哪些依赖重启，做一次基线对比。
- **WDAC 用户态 DLL 策略**：在启用 WDAC 的机器上验证「未签名 ServiceDll 被拒」的事件形态（3077 阻止），这是 2023–2026 最实质的收窄。
- **与 EDR 服务降级的交叉**：把本文的「改已有服务」与 `knowledge/reverse-edr-service-downgrade.md` 的「停用 EDR」串成一条链，看两者的日志缺口如何互补。

## 参考来源

1. [Microsoft Learn — Service Control Manager](https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager)（访问于 2026-12-14）
2. [Microsoft Learn — Services（服务程序与服务控制）](https://learn.microsoft.com/en-us/windows/win32/services/services)（访问于 2026-12-14）
3. [Microsoft Learn — sc config 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config)（访问于 2026-12-14）
4. [Microsoft Learn — StartServiceCtrlDispatcherA](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicectrldispatchera)（访问于 2026-12-14）
5. [Sysinternals — Sysmon（事件 7 ImageLoad 字段）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
6. [Sysinternals — Autoruns](https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns)（访问于 2026-12-14）
7. [Microsoft Learn — Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)（访问于 2026-12-14）
8. [MITRE ATT&CK — T1543.003 Windows Service](https://attack.mitre.org/techniques/T1543/003/)（访问于 2026-12-14）
9. [Microsoft Learn — sc query 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-query)（访问于 2026-12-14）
