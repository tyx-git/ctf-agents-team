---
title: "CTF Misc - FullTrustProcessLauncher 跳出 AppContainer"
categories: ["misc"]
topics: ["AppContainer 边界", "MSIX 包身份", "fullTrustProcess 扩展", "runFullTrust 受限能力", "AppModel 事件对账"]
signals: ["桌面进程父进程是 RuntimeBroker.exe 或 svchost.exe，自身却带包身份（PFN 可查）而 TokenIsAppContainer 为 0", "包清单 AppxManifest.xml 同时出现 rescap runFullTrust 与 desktop windows.fullTrustProcess 扩展", "同一 PFN 的包在 AppxAllUserStore 下有注册项，但 InstallLocation 指到 WindowsApps 之外的松散目录", "HKLM AppModelUnlock 的 AllowAllTrustedApps 或 AllowDevelopmentMode 被置 1", "Sysmon 1 里该进程 CommandLine 为空或极短，父进程与调用方 AppContainer 进程不是父子关系", "进程能读写 LOCALAPPDATA Packages 下自己的 LocalState 目录，却不具备 AppContainer SID", "Microsoft-Windows-AppModel-Runtime Admin 通道在进程创建前后出现同一 PFN 的激活记录", "全信任子进程由包内应用拉起，却从未出现用户双击或 shell 激活的 TWinUI 事件"]
load_when: "遇到 MSIX/AppX 包内应用需要拉起容器外桌面进程、或 CTF 给出包清单与 AppModel 事件要求还原容器外执行链、判断某进程是否由 FullTrustProcessLauncher 激活时加载。"
---

# CTF Misc - FullTrustProcessLauncher 跳出 AppContainer

> **适用版本**：Windows 10 1607（10.0.14393）起随 Desktop Bridge 提供 `FullTrustProcessLauncher`，覆盖到 Windows 11 25H2；ConPTY 与 MSIX 侧载策略的差异另算，Win11 22H2 之后未签名 MSIX 默认无法直接安装。
> **最后更新**：2026-12-14
> **覆盖**：AppContainer 的三层边界（令牌/文件系统/网络）、`runFullTrust` 受限能力与 `windows.fullTrustProcess` 扩展的清单写法、`LaunchFullTrustProcessForCurrentAppAsync` 的调用契约、父进程归因、包注册与 AppModel 事件的三线对账。
> **参考**：Microsoft UWP/MSIX 官方 API 与清单文档、Windows-universal-samples 中的 FullTrustProcessLauncher 样例、Sysinternals 文档、MITRE ATT&CK T1611、公开的 AppContainer 逃逸研究。
> **边界**：与 `knowledge/reverse-msix-appx-trust.md` 分工：该文讲包结构、签名与信任链（谁签发、如何校验、安装为何被拒），本文只讲「包内进程如何把执行合法地交给容器外的全信任进程」以及这条链在事件、注册表、进程树上的残留；通用进程注入原语见 `knowledge/misc-windows-process-injection-modern.md`。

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

1. **父子关系不对**：`Get-CimInstance Win32_Process` 中某桌面进程的 `ParentProcessId` 指向 `RuntimeBroker.exe`、`svchost.exe -k DcomLaunch` 或 `svchost.exe -k AppModel`，而该进程名与包内可执行文件同名——正常双击启动应该是 `/usr` 等价于 `explorer.exe` 作为父进程。
2. **带包身份但不在容器里**：对可疑进程调用 `GetCurrentPackageFullName` 能返回 PFN，但 `whoami /groups` 里没有 `S-1-15-2-*` 的 AppContainer SID；`TokenIsAppContainer` 为 0 却仍能访问 `%LOCALAPPDATA%\Packages\<PFN>\LocalState`。
3. **清单双声明**：`$env:ProgramFiles\WindowsApps\<PackageFullName>\AppxManifest.xml` 同时包含 `<rescap:Capability Name="runFullTrust" />` 与 `<desktop:Extension Category="windows.fullTrustProcess" Executable="...">`；只出现其中一个都不足以出容器。
4. **注册表注册面**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\<PackageFullName>` 存在，且 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\<PackageFullName>` 下的 `PackageRootFolder` 指向非 WindowsApps 目录（松散注册）。
5. **侧载开关被打开**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock` 的 `AllowAllTrustedApps` 或 `AllowDevelopmentMode` 为 `1`，且最近有 `Add-AppxPackage` 部署事件。
6. **事件通道痕迹**：`Microsoft-Windows-AppModel-Runtime/Admin` 在同一 PFN 上出现激活记录；`Microsoft-Windows-AppXDeploymentServer/Operational` 出现部署开始/完成对；`Get-AppxLog` 里能看到 `Register operation` 与包名。
7. **命令行特征**：全信任进程的 `CommandLine` 往往为空、极短，或与 manifest 里 `<desktop:ParameterGroup GroupId="..." Parameters="...">` 的参数逐字相同；正常用户启动的桌面程序命令行一般带文件路径或开关。
8. **完整性级别与宿主不一致**：该进程是 Medium IL，而拉起它的 AppContainer 进程是 Low IL——跨 IL 的父子创建在正常 Win32 语义里不可能，只有 AppModel 激活链能解释。
9. **文件落地位置**：`%LOCALAPPDATA%\Packages\<PFN>\LocalState` 或 `LocalCache` 里出现 PE、脚本、计划任务 XML；WindowsApps 本身只读，载荷通常放在包数据目录，由全信任进程读取。
10. **签名与路径交叉**：`sigcheck -a` 显示可执行文件在 WindowsApps 下由受信证书签名，但同目录清单里声明的 `Executable` 与实际运行的进程名不一致，或该 exe 的 `VS_VERSIONINFO` 与包版本号对不上。

## 核心知识点

### AppContainer 的三层边界

AppContainer 不是「一个开关」，而是三层独立约束，出容器只需要破一层就能达成多数攻击目标：

- **令牌层**：进程令牌带 AppContainer SID（`S-1-15-2-<包派生哈希>`）与 capability SID；默认完整性级别 Low（部分能力提升到 Medium），`SeChangeNotifyPrivilege` 之外的特权基本被剥离。`TokenIsAppContainer` 是查询这一层的直接字段。
- **文件系统层**：包目录 `C:\Program Files\WindowsApps\<PFN>` 只读；写入被重定向到 `%LOCALAPPDATA%\Packages\<PFN>\`（`LocalState`、`LocalCache`、`RoamingState`、`TempState`）。对 `%TEMP%`、`%APPDATA%` 的写入同样走重定向，因此「写文件到用户目录」并不等于逃出容器。
- **网络层**：默认禁止 loopback，AppContainer 连 `127.0.0.1` 会被拒；需要 `privateNetworkClientServer` 能力，或由管理员执行 `CheckNetIsolation LoopbackExempt -a -n=<PFN>` 放行。这条限制是「本地 C2/本地代理」场景下推动攻击者出容器的主要动机。

`FullTrustProcessLauncher` 破的是**令牌层**：它启动的进程没有 AppContainer SID、以 Medium IL 运行、可以自由访问用户目录和 loopback，同时仍保留包身份——这正是它比「注入 explorer」更隐蔽的原因，因为它不需要碰任何既有进程的内存。

### LaunchFullTrustProcessForCurrentAppAsync 的调用契约

```csharp
// 包内进程（有包上下文）才能调用；命名空间 Windows.ApplicationModel
var op1 = FullTrustProcessLauncher.LaunchFullTrustProcessForCurrentAppAsync();
var op2 = FullTrustProcessLauncher.LaunchFullTrustProcessForCurrentAppAsync("PayloadGroup");
var op3 = FullTrustProcessLauncher.LaunchFullTrustProcessForCurrentAppAsync("--flag value");
var op4 = FullTrustProcessLauncher.LaunchFullTrustProcessForAppAsync(packageFamilyName, "PayloadGroup");
await op1; // WinRT IAsyncAction，await 只表示「已提交」，不表示子进程已退出
```

- **版本**：类本身自 Windows 10 1607（14393）提供；带命令行字符串的 `WithArguments` 重载在后续 SDK 出现（约 1809 一代），工程里以 `Windows SDK` 的 API contract 版本与 `Windows.Foundation.UniversalApiContract` 为准，不确定时按 `MinVersion` 编译期报错判断。
- **前置**：调用方必须是打包进程（有包身份）。未打包的 exe 调用会直接失败（`UnauthorizedAccessException`，HRESULT `0x80070005`），因为它取不到「当前应用」。
- **参数组**：`parameterGroupId` 对应清单里 `<desktop:ParameterGroup GroupId="..." Parameters="...">` 的 `GroupId`；找不到对应组时抛 `ArgumentException`，`Executable` 名字对不上时抛 `FileNotFoundException`（`0x80070002`）。
- **返回值语义**：`IAsyncAction` 完成只代表激活请求被 AppModel 接受，子进程可能已经退出或正在崩溃；取证时不能把「API 返回成功」当成「payload 已执行」。

### 清单声明：runFullTrust 与 fullTrustProcess 扩展

出容器需要两处声明，缺一不可：

```xml
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
         xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10">
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
  <Applications>
    <Application Id="App" Executable="Launcher.exe" EntryPoint="Windows.FullTrustApplication">
      <Extensions>
        <desktop:Extension Category="windows.fullTrustProcess" Executable="payload\helper.exe">
          <desktop:FullTrustProcess>
            <desktop:ParameterGroup GroupId="PayloadGroup" Parameters="--stage 2" />
          </desktop:FullTrustProcess>
        </desktop:Extension>
      </Extensions>
    </Application>
  </Applications>
</Package>
```

- `runFullTrust` 是 **restricted capability**：上架商店需要说明理由并获批；侧载则只要签名受信、且设备允许侧载。
- `Executable` 是相对包根的路径，架构必须与目标系统匹配；放错位数会在创建阶段失败而不是在调用阶段。
- 参数组的元素名与嵌套层级以当前 `desktop` 命名空间的 manifest schema 为准；解析失败时 `Add-AppxPackage` 报清单校验错误（`0x80073CF0` 一类），用 `Get-AppxLog` 看具体行号。

### 激活链与父进程归因

调用发生在 AppContainer 进程里，但进程创建不在它里面完成：

1. AppContainer 进程调用 WinRT API → 进入 `AppModel` 的激活服务（broker 侧）。
2. broker 读到该 PFN 的 manifest，取出 `windows.fullTrustProcess` 扩展与参数组，拼出命令行。
3. 由 broker 宿主（`RuntimeBroker.exe` 或承载 AppModel 的 `svchost.exe`）执行创建，子进程拿到包身份、非 AppContainer 令牌。
4. 子进程的父 PID 记录为 broker，而不是调用方——这就是「父进程对不上」这条信号的来源。

因此归因不能只看父子链，必须三线合并：**包注册**（AppxAllUserStore / AppModel Repository）+ **部署事件**（AppXDeploymentServer、`Get-AppxLog`）+ **激活事件**（AppModel-Runtime、TWinUI）。三线里缺一条，就要考虑「包是用别的机制注册的」或「事件通道被关掉了」。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明与锚点 |
| --- | --- | --- |
| L1 API 本体 | 仍然成立 | 1607–11 25H2 均可用；`LaunchFullTrustProcessForCurrentAppAsync` 未进入弃用列表，2024–2026 的公开样本仍在用 |
| L2 `runFullTrust` 声明 | 条件可用 | 商店上架需审批；侧载取决于 `AllowAllTrustedApps`（企业策略）与签名，2023 年后默认收紧 |
| L3 未签名 MSIX 安装 | 窗口收窄 | Win11 22H2 之后未签名包默认拒绝，`Add-AppxPackage` 常见 `0x800B0109`（证书不受信）与 `0x80073CF0`（包无法打开） |
| L4 松散注册（`-Register`） | 条件可用 | 依赖 `AllowDevelopmentMode=1`；开发机与 CTF 环境常见，生产终端 2024 年后普遍关闭 |
| L5 检测面 | 窗口收窄 | 2024–2026 主流 EDR 已把「broker 父进程 + 带包身份 + 非 AppContainer 令牌」做成关联规则，单看父进程已不够 |
| 历史结论 | 已失效 | 「`runFullTrust` 出容器后完全无痕」在 2020 年前的文章里成立，2024 年后不成立：注册表与部署事件可完整对账；「改个清单就能静默安装」也不成立 |

判断口径：先确认 `AppModelUnlock` 与签名状态（能不能装），再确认清单双声明（能不能出容器），最后确认事件通道是否启用（能不能被发现）。三步都过才谈「窗口内」。

### 取证与检测面

- **包清单**：`InstallLocation\AppxManifest.xml` 是唯一权威声明面；`Get-AppxPackageManifest` 只是解析它。清单里 `Executable` 指向的文件哈希与签名要和 `sigcheck` 对齐。
- **注册面**：`AppxAllUserStore` 决定「装过没有」，`AppModel Repository` 决定「当前用户可见不可见」，`Appx\Packages` 下的状态目录记录部署进度。三者不一致通常意味着手动注册或异常卸载。
- **事件面**：`Microsoft-Windows-AppXDeploymentServer/Operational` 记部署，`Microsoft-Windows-AppModel-Runtime/Admin` 记包状态与激活，`Microsoft-Windows-TWinUI/Operational` 记 shell 激活。事件 ID 随 build 变动，取证时以通道内实际记录为准，不要按固定 ID 硬匹配。
- **进程面**：`Win32_Process` 的父子关系 + `SessionId` + `CommandLine`；再用令牌里的包身份与 AppContainer SID 做交叉。Sysmon 1 提供父进程 GUID，比 PID 可靠（PID 会复用）。
- **文件面**：`%LOCALAPPDATA%\Packages\<PFN>\LocalState` 与 `LocalCache` 是载荷最可能的落地目录；Sysmon 11 能看到创建，但注意包数据目录的重定向路径在事件里显示为真实路径。

## 攻击链与解题流程

### Step 1 侦察：包、开关与可疑进程

**目的**：确认设备是否具备出容器条件（可侧载、有声明 runFullTrust 的包），并定位可疑的全信任进程。

**命令**：

```powershell
# 只读：列出非框架包与签名类型
Get-AppxPackage | Where-Object { -not $_.IsFramework } |
  Select-Object Name, PackageFullName, InstallLocation, SignatureKind, Status

# 只读：侧载/开发者模式开关
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue |
  Select-Object AllowAllTrustedApps, AllowDevelopmentMode

# 只读：父进程是 broker 的桌面进程
$brokers = (Get-Process RuntimeBroker,svchost -ErrorAction SilentlyContinue).Id
Get-CimInstance Win32_Process |
  Where-Object { $_.ParentProcessId -in $brokers } |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine
```

**失败分支**：

- `Get-AppxPackage` 返回空或 `Access is denied (5)`：当前会话是非交互会话（如 SYSTEM 任务），改用 `-AllUsers` 并提权，或直接读注册表注册面。
- `AppModelUnlock` 键不存在：该机器从未开过开发者模式/侧载，`-Register` 路线不通，换受信签名 MSIX 或放弃该题。
- `CommandLine` 全为空：进程已退出或受保护，改看 `Microsoft-Windows-Kernel-Process` 的创建事件；仍是空则说明是 PPL/受保护宿主，换目标。

### Step 2 确认容器边界

**目的**：判断目标进程到底在容器内还是容器外，避免把「普通桌面进程」误判成逃逸产物。

**命令**：

```powershell
# 只读：清单里的能力与扩展
$pfn = '<PackageFullName>'
(Get-AppxPackageManifest -Package $pfn).Package.Capabilities.Capability |
  Select-Object Name
(Get-AppxPackageManifest -Package $pfn).Package.Applications.Application.Extensions.Extension |
  Select-Object Category, Executable

# 只读：loopback 豁免状态
CheckNetIsolation LoopbackExempt -s

# 只读：进程会话与包数据目录
Get-CimInstance Win32_Process -Filter "ProcessId=<pid>" | Select-Object Name, SessionId, ExecutablePath
```

**失败分支**：

- `Get-AppxPackageManifest` 报 `0x80073CF0` 或文件不存在：包只注册了存根，直接读 `InstallLocation\AppxManifest.xml`；路径也读不到时说明包已被卸载但注册表残留。
- 清单里只有 `runFullTrust` 没有 `fullTrustProcess` 扩展：该包没有出容器通道，改为检查它是否用 `AppService` 或协议激活间接拉起进程。
- `CheckNetIsolation -s` 需要权限报错：用注册表 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage\...\LoopbackExempt` 侧读（只读），不要尝试改动。

### Step 3 构造或注册包

**目的**：让一个声明了 `runFullTrust` + `windows.fullTrustProcess` 的包出现在设备上。

**命令**：

```powershell
# 只读：先验签名与清单，再决定怎么装
Get-AuthenticodeSignature .\Bundle.msix | Select-Object Status, StatusMessage, SignerCertificate
MakeAppx unpack /p .\Bundle.msix /d .\unpacked          # 只读解包，核对清单
MakeAppx pack /d .\repacked /p .\Repacked.msix /nv      # 重新打包（写操作）
signtool sign /fd SHA256 /a /f .\cert.pfx .\Repacked.msix

Add-AppxPackage -Path .\Repacked.msix                   # 写操作：注册包
Add-AppxPackage -Register .\unpacked\AppxManifest.xml   # 写操作：松散注册，需开发者模式
Get-AppxLog -All | Select-Object -First 20
```

**失败分支**：

- 返回 `0x800B0109`（CERT_E_UNTRUSTEDROOT）：签名证书不在受信根，导入根证书或换受信证书链。
- 返回 `0x80073CF0`：包无法打开——清单 XML 非法、缺 `[Content_Types].xml`、或 ZIP 结构不是 OPC 包；用 `MakeAppx unpack` 验证。
- `-Register` 报需要开发者模式：`AllowDevelopmentMode` 为 0，先开开发者模式（写操作）或改用已签名 MSIX。
- 返回 `0x80070005`：目标 `InstallLocation` 目录 ACL 拒绝，或已存在更高版本包未卸载。

### Step 4 由包内应用拉起全信任进程

**目的**：执行容器外的那一步，拿到一个带包身份、Medium IL、可访问用户目录与 loopback 的进程。

**命令**：

```csharp
// 伪代码：包内进程（打包的 Win32 或 UWP）调用，清单已声明扩展与参数组
using Windows.ApplicationModel;
await FullTrustProcessLauncher.LaunchFullTrustProcessForCurrentAppAsync("PayloadGroup");
```

```powershell
# 只读：确认落地
Get-CimInstance Win32_Process |
  Where-Object { $_.Name -eq 'helper.exe' } |
  Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath
```

**失败分支**：

- `UnauthorizedAccessException`（`0x80070005`）：清单缺 `runFullTrust`，或调用方没有包上下文（非打包 exe）。
- `FileNotFoundException`（`0x80070002`）：`Executable` 名字/相对路径错，或该文件不在包根下、位数不匹配。
- `ArgumentException`：`parameterGroupId` 与 `GroupId` 不一致；把清单里的 `GroupId` 逐字比对，注意大小写。
- 调用成功但进程立刻退出：看 `AppModel-Runtime/Admin` 是否有激活失败记录，常见原因是子进程的依赖 DLL 不在包内、或它在容器外访问了只允许容器内的资源。

### Step 5 验证与清理

**目的**：确认三线痕迹是否齐全，并按需移除包与清理落地文件。

**命令**：

```powershell
# 只读：进程、事件、注册三线对账
Get-CimInstance Win32_Process -Filter "ProcessId=<pid>" | Select-Object Name, ParentProcessId, CommandLine
Get-WinEvent -LogName 'Microsoft-Windows-AppModel-Runtime/Admin' -MaxEvents 50 |
  Select-Object TimeCreated, Id, Message
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications' |
  Select-Object -ExpandProperty PSChildName

# 写操作：移除包（确认题目允许后再执行）
Get-AppxPackage -Name '<Name>' | Remove-AppxPackage
```

**失败分支**：

- `Get-WinEvent` 报通道不存在或被禁用：`Get-WinEvent -ListLog *AppModel*` 先确认通道名；禁用状态下取证只能靠注册面与文件面，报告中要写明「该通道被关闭」这一事实。
- `Remove-AppxPackage` 返回 `0x80073Cxx`/`0x80073Dxx` 一类部署错误：先结束占用进程、确认没有依赖包，再 `Get-AppxLog` 看最后一条。
- 移除后 `AppxAllUserStore` 仍有残留项：说明是 all-users 注册，用 `-AllUsers` 移除；残留项本身就是取证信号。

## 常见变体与绕过

### 变体 1：参数组代替命令行

不改 exe，只把参数写进 `<desktop:ParameterGroup>`，调用时用 `GroupId` 触发。检测差异：命令行与清单逐字一致，反而更容易把命令行反查到具体包。

### 变体 2：拉起别的包的进程

用 `LaunchFullTrustProcessForAppAsync(packageFamilyName, groupId)` 指向另一个已安装包的全信任 exe。检测差异：AppModel 事件里出现「调用方 PFN」与「被拉起 PFN」两个包身份，二者不一致本身就是信号。

### 变体 3：复用包自带的合法 helper

不新增清单，直接调用包内已有的 updater/telemetry helper，只改参数。检测差异：签名与路径全部合法，破绽在「用户没启动过该应用却出现 helper 进程」与参数异常。

### 变体 4：让 `cmd.exe` / `powershell.exe` 当全信任进程

把 `Executable` 指向包内附带的脚本宿主副本。检测差异：WindowsApps 路径下出现 `cmd.exe` 子进程几乎必可疑，AppLocker 8003/8004 与 CodeIntegrity 3076/3077 会给出旁证。

### 变体 5：可选包延迟投放

主包只声明能力，payload 放在 `windows.optional` 可选包里，运行期再注册。检测差异：同一 PFN 的 OptionalPackage 注册事件与主包部署时间不一致。

### 变体 6：企业信任链侧载

利用内部 CA 签名 + `AllowAllTrustedApps=1`，让未上架商店的包正常安装。检测差异：证书签发量与签发对象高度集中，属供应链式信号。

### 变体 7：只借道不执行

全信任进程不跑 payload，只作为出网跳板（容器内无法 loopback 时尤其有用）。检测差异：容器进程没有出站连接，出站却来自同 PFN 的全信任子进程。

### 变体 8：外部激活包

用协议激活或 `IApplicationActivationManager` 从外部拉起包，再由包自己出容器。检测差异：TWinUI 激活事件的调用方与用户交互时间线对不上。

### 变体 9：载荷放包数据目录

payload 落在 `%LOCALAPPDATA%\Packages\<PFN>\LocalState`，由全信任进程读取，绕开 WindowsApps 只读。检测差异：包数据目录出现 PE/脚本，Sysmon 11 可记，且文件不在包签名覆盖范围内。

## 工具与脚本模板

1. **`Get-AppxPackage` / `Get-AppxPackageManifest`**：只读枚举包与解析清单，是确认双声明的第一手段。
2. **`Add-AppxPackage` / `Remove-AppxPackage`**：注册与移除，写操作；失败原因一律先看 `Get-AppxLog`。
3. **`Get-AppxLog`**：部署日志，能直接给出 HRESULT 与失败阶段，比猜事件通道快。
4. **`CheckNetIsolation`**：查看/设置 loopback 豁免；`-s` 只读查看。
5. **`MakeAppx.exe` / `signtool.exe`**：解包、重打、签名，Windows SDK 自带。
6. **Process Explorer / System Informer**：看进程的令牌、包身份、父进程与完整性级别。
7. **Sysmon**：事件 1（进程创建，含父进程 GUID）、7（映像加载）、11（文件创建）。
8. **Process Monitor**：过滤 `WindowsApps`、`Appx` 注册表与 `AppModel` 路径，看注册期实际读写。
9. **事件查看器**：`Microsoft-Windows-AppModel-Runtime/Admin`、`Microsoft-Windows-AppXDeploymentServer/Operational`、`Microsoft-Windows-TWinUI/Operational`。
10. **`sigcheck`**：校验 WindowsApps 下 exe 的签名、版本与哈希，可与包版本对账。
11. **AppLocker 事件**：8003（拒绝）/8004（允许），用于判断 WindowsApps 路径是否被策略放行。
12. **`capa` / Detect It Easy**：判断全信任 exe 的能力与编译特征，区分「自带 helper」与「后投放载荷」。
13. **只读核查脚本**（PowerShell，仅枚举，不注册任何东西）：

```powershell
# 只读：列出声明 runFullTrust 或 fullTrustProcess 的包，供 Triage 排序
Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object {
    $manifest = $null
    try { $manifest = Get-AppxPackageManifest -Package $_.PackageFullName -ErrorAction Stop } catch { return }

    $caps = @($manifest.Package.Capabilities.Capability) |
            Where-Object { $_ -and $_.Name -eq 'runFullTrust' }
    $exts = @($manifest.Package.Applications.Application.Extensions.Extension) |
            Where-Object { $_ -and $_.Category -eq 'windows.fullTrustProcess' }

    if ($caps -or $exts) {
        [pscustomobject]@{
            Name         = $_.Name
            PackageFullName = $_.PackageFullName
            InstallLocation = $_.InstallLocation
            RunFullTrust = [bool]$caps
            FullTrustExe = (@($exts) | ForEach-Object { $_.Executable }) -join ';'
        }
    }
} | Format-Table -AutoSize
```

> 清单对象的属性路径随 manifest schema 不同而变化；取不到 `Extensions` 时先 `$manifest.Package | Format-List *` 看实际结构，再改取值路径。脚本只读，不触碰 `Add-AppxPackage`。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 把「有 `runFullTrust`」当成能出容器 | 调用 API 抛 `0x80070005` | 缺少 `windows.fullTrustProcess` 扩展，或调用方无包上下文 | 用 `Get-AppxPackageManifest` 打印 `Extensions.Extension` 的 `Category` |
| `-Register` 直接失败 | 报「需要开发者模式」 | `AppModelUnlock\AllowDevelopmentMode` 为 0 | 读该键两值；`Get-AppxLog` 看 HRESULT 与阶段 |
| 装完 `Get-AppxPackage` 却看不到 | 命令返回空 | 注册到了 all-users 或另一个用户 | `Get-AppxPackage -AllUsers`（需管理员）对比 |
| 回调 `0x80070002` | 进程不出现 | `Executable` 名字/相对路径错，或位数不匹配 | 对比 `InstallLocation` 实际文件；`dumpbin /headers` 看架构 |
| 父进程是 `svchost.exe` 就判定服务注入 | 误报 | AppModel 激活由 broker 宿主创建进程 | 查令牌包身份（`GetCurrentPackageFullName`）与 `AppxAllUserStore` 注册 |
| 事件通道里查不到 | 取证结论写「无痕迹」 | 通道默认未启用或被清空 | `wevtutil gl <channel>`；报告需写明通道状态 |
| 用 PID 关联父子进程 | 时间线错乱 | PID 复用 | 改用 Sysmon 1 的 `ParentProcessGuid` 或进程启动时间 |
| 把包数据目录的文件当成非法落地 | 误判 | `LocalState` 本就是合法可写区 | 看文件是否被包清单引用、是否在签名覆盖范围外 |

## 进阶方向

- **令牌取证**：用 `NtQueryInformationToken(TokenIsAppContainer)` 与 `TokenAppContainerSid` 做一个进程级分类器，把「带包身份但非容器」的进程单独列出，作为逃逸检测的通用规则。
- **事件 ID 标定**：在 24H2/25H2 上分别抓一次 `Add-AppxPackage` 与激活，记录实际事件 ID 与字段，做成版本化映射表；不要直接套用旧文章的事件号。
- **AppService 与协议激活的旁路**：研究包在没有 `fullTrustProcess` 扩展时，能否通过 `AppServiceConnection` 或自定义协议间接拉起容器外进程，这条路径的清单要求与事件痕迹完全不同。
- **松散注册的检测**：对比 `PackageRootFolder` 指向 WindowsApps 与指向用户目录两种情况的事件差异，找出「注册成功但没有部署事件」的组合。
- **CTF 出题**：给一份 `Win32_Process` 快照 + `AppxAllUserStore` 导出 + AppModel 事件片段，要求选手判定哪个进程出了容器、依据是哪三线，并把「父进程是 broker」这条容易误判的线索做成干扰项。

## 参考来源

1. [FullTrustProcessLauncher 类（UWP API）](https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.fulltrustprocesslauncher)（访问于 2026-12-14）
2. [Windows-universal-samples（含 FullTrustProcessLauncher 样例）](https://github.com/microsoft/Windows-universal-samples)（访问于 2026-12-14）
3. [应用功能声明（runFullTrust 属受限能力）](https://learn.microsoft.com/en-us/windows/uwp/packaging/app-capability-declarations)（访问于 2026-12-14）
4. [MSIX 文档入口（打包、签名与部署）](https://learn.microsoft.com/en-us/windows/msix/)（访问于 2026-12-14）
5. [Add-AppxPackage 命令参考](https://learn.microsoft.com/en-us/powershell/module/appx/add-appxpackage)（访问于 2026-12-14）
6. [AppContainer 隔离（令牌与能力模型）](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation)（访问于 2026-12-14）
7. [MITRE ATT&CK T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/)（访问于 2026-12-14）
8. [Sysinternals Sysmon（事件 1/7/11 字段说明）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
