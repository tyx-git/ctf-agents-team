---
title: CTF Misc - COM+ 目录注册代理加载
categories: ["misc"]
topics:
  - com-plus
  - comadmin-catalog
  - servicedcomponent
  - dllhost-surrogate
  - appid
signals:
  - "进程树出现 dllhost.exe /Processid:{GUID}，且父进程不是 RPCSS 相关的 svchost"
  - "%SystemRoot%\\Registration 下 R0000000000XX.clb 的 mtime 与事件窗口对齐"
  - "HKCR\\AppID\\{GUID} 新增，RunAs 或 DllSurrogate 指向非系统目录"
  - "regsvcs.exe 或 msiexec 在短时间内完成 COM+ 应用导入，随后出现 dllhost 激活"
  - "Sysmon 7 记录 dllhost.exe 加载用户可写目录 DLL，而非 comsvcs 或 mscoree"
  - "CLSID\\InprocServer32 默认值指向 mscoree.dll，同时带 Assembly/Class/RuntimeVersion 三个值"
  - "System 日志 10016 大量出现，DCOM 激活被拒但进程仍在反复尝试"
  - "COM+ 应用的 Identity 被设为交互用户，目录项里出现密码类属性"
load_when: "加载本文的条件：题目给出 dllhost 命令行、COM+ 目录文件、CLSID/AppID 注册项，或要求判断「COM+ 应用被注册为持久化代理」与普通 COM 劫持的差别时。"
---

# CTF Misc - COM+ 目录注册代理加载

> **适用版本**：Windows 10 1809–11 25H2（COM+ 与 .NET Framework 4.8 均为内置组件）；Server 2019/2022/2025 同构；2023-03 起 DCOM 加固全面强制，远程激活面收窄。
> **最后更新**：2026-12-14
> **覆盖**：COM+ 目录（`Registration\*.clb`）结构、COMAdmin 注册路径、ServicedComponent 的 CLSID 形态、`dllhost /Processid` 宿主模型、与普通 COM 劫持的边界、取证与清理。
> **参考**：Microsoft Learn 的 COM+ 与 COMAdmin 文档、MITRE ATT&CK 的 COM 相关子技术、2023–2026 的 DCOM 加固与 .NET 注册工具说明。
> **边界**：与 `knowledge/misc-windows-com-hijacking.md` 的 HKCU CLSID / DelegateExecute / TreatAs 劫持、`knowledge/misc-windows-msi-clickonce.md` 的 MSI 投递链分工：它们讲「不写目录、只改注册表指向」，本文讲「把组件登记进 COM+ 目录并由 dllhost 承载」这一条更重的路径。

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

1. **宿主命令行**：`dllhost.exe /Processid:{XXXXXXXX-XXXX-...}`，16 进制 GUID 与某个 `HKCR\AppID` 或 COM+ 应用 `ID` 对得上；正常机器上这些 GUID 属于系统应用（如 `{02D4B3F1-FD88-11D1-960D-00805FC79235}` 是系统应用）。
2. **目录文件时间**：`C:\Windows\Registration\R0000000000XX.clb` 的 `LastWriteTime` 晚于系统安装时间，而同目录的备份文件（`RegBack`）时间更早。
3. **AppID 注册项**：`HKLM\SOFTWARE\Classes\AppID\{GUID}` 新增，`RunAs` 为交互用户或 `DllSurrogate` 为空串（表示使用系统 surrogate）。
4. **注册工具链**：`regsvcs.exe`（`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\`）出现，命令行带 `/appname:` 或直接跟 DLL 路径。
5. **代理 DLL 加载**：Sysmon 7 里 `dllhost.exe` 的 `ImageLoaded` 落在 `%TEMP%`、`%APPDATA%` 或 `C:\ProgramData` 下；正常 COM+ 只加载 `comsvcs.dll`、`mscoree.dll`、系统组件。
6. **.NET 组件指纹**：`HKCR\CLSID\{GUID}\InprocServer32` 默认值为 `mscoree.dll`，并带 `Assembly`、`Class`、`RuntimeVersion` 值；这是 `regsvcs`/`regasm` 的统一形态。
7. **激活失败日志**：`System` 日志 10016（DCOM 权限不足）成批出现，说明有进程在反复激活一个权限配置错误的 COM+ 应用。
8. **无服务、无计划任务**：`Autoruns` 里没有对应服务/任务，但 `dllhost` 周期性出现，且间隔与某个触发动作（打开文件、调用 ProgID）一致。
9. **目录项与磁盘不符**：COM+ 应用列表里有名字，但 `Components` 集合指向的 DLL 已被删除，激活时报 `0x8007007E`（模块未找到）。
10. **Identity 异常**：应用 `Identity` 被设成普通用户，注册表里出现 `Password` 类属性——COM+ 允许把凭据存在目录里，这是横向时的高价值点。

## 核心知识点

### 目录存在哪里：Registration 下的 clb 与 RegMan

COM+ 的「注册表」不是单一的 `HKLM` 键，而是一组由 **RegMan**（Registry Manager）管理的目录文件：`%SystemRoot%\Registration\R0000000000XX.clb`，通常有多个代次，配套 `RegBack` 目录做备份。`COMAdmin` 与 `dcomcnfg` 看到的「COM+ Applications」树，读的就是这份目录。

这意味着三件事：

- **离线取证**要同时看 `.clb`（目录本体）与 `HKLM\SOFTWARE\Classes\AppID`、`CLSID`（发布出去的最小面），只看注册表会漏掉组件与角色信息。
- **写入即改目录**：任何注册动作都会让某个 `.clb` 的 mtime 前进，因此「目录文件 mtime 变化」本身就是一条强证据，且很难被单点清理掉。
- **目录与注册表可能不一致**：组件被删但 AppID 还在、或反之，是识别「半清理」状态的关键。

### 注册的三条路径：regsvcs、COMAdmin、手工

| 路径 | 入口 | 产物 | 需要的权限 |
| --- | --- | --- | --- |
| .NET 服务组件 | `regsvcs.exe MyLib.dll` | 目录项 + `CLSID`/`AppID` 注册 | 管理员（写 `HKLM` + 目录） |
| COMAdmin 导入 | `InstallApplication("app.msi","Name")` | 整个应用（含组件、角色） | 管理员 |
| 手工 | 新建 `AppID` + `CLSID`，再补目录项 | 最小注册面 | 管理员 |

`regsvcs` 是最省事的一条：给一个带 `[assembly: ApplicationName("X")]`、`[ComVisible(true)]` 的 .NET 程序集，它会创建 COM+ 应用、把类登记为组件、并把 CLSID 发布到 `HKCR\CLSID`。`regsvcs /u` 反注册。它依赖 .NET Framework 4.x，`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\` 下一定存在（10/11 全系内置 4.8）。

COMAdmin 走的是 `COMAdmin.COMAdminCatalog` 这个 COM 对象，`Applications` 集合的每一项有 `ID`（AppID GUID）、`Name`、`Activation`（`Local` 表示服务器应用、`Inproc` 表示库应用）、`Identity` 等属性。`GetCollection("Components", appKey)` 取应用下的组件，组件的 `DLL` 属性就是会被 `dllhost` 加载的文件路径。

### 宿主模型：dllhost /Processid 与 surrogate

COM+ 服务器应用（`Activation=Local`）不在调用者进程里跑，而是由 **RPCSS** 依据 `AppID` 拉起 `dllhost.exe /Processid:{AppID}` 作为 surrogate 宿主，再把组件 DLL 载入这个宿主。库应用（`Activation=Inproc`）则加载进调用者进程，隐蔽性更差但不需要额外进程。

关键推论：

- 组件 DLL 必须是 **in-proc server**（导出 `DllGetClassObject`、`DllCanUnloadNow`），因为 surrogate 只做「宿主」，不做跨进程封送之外的加载。
- `dllhost` 的生命周期由 COM+ 的「应用池」参数控制（空闲回收、`Concurrency`、`Recycle`），所以同一个恶意组件可能表现为「周期性出现又消失」的短命进程。
- 宿主的身份由应用的 `Identity` 决定（交互用户 / `LocalSystem` / 指定账号），这也是权限提升面的来源。

对攻击方而言，`dllhost /Processid` 的价值在于：它是一个**微软签名、长期存在、由 svchost 之外的机制拉起**的宿主，命令行里只有 GUID，没有明显的 DLL 路径——路径藏在目录里。

### ServicedComponent 的注册形态

用 `regsvcs` 注册的 .NET 组件，在注册表里留下的形态是固定的：

```text
HKCR\CLSID\{CLSID}
  InprocServer32
    (Default)      = mscoree.dll
    Class          = Namespace.ClassName
    Assembly       = MyLib, Version=1.0.0.0, Culture=neutral, PublicKeyToken=...
    RuntimeVersion = v4.0.30319
    ThreadingModel = Both
HKCR\AppID\{AppID}
    (Default)      = 应用名
```

这套值同时出现在「合法 .NET COM 组件」和「恶意服务组件」上，因此**不能只凭 `mscoree.dll` 判定恶意**；差异在 `Assembly` 指向的文件路径、强名称、以及 COM+ 应用 `Identity`。取证时把 `Assembly` 里的程序集名与 `%WINDIR%\assembly`、GAC、应用目录对账，找不到的就是旁加载/本地投放。

原生 DLL 走的是另一套：`InprocServer32` 直接指向 DLL 全路径，导出 `DllGetClassObject` 返回自己的 `IClassFactory`。两条路最终都落到「目录里的组件 DLL 路径」这一个字段上。

### 与普通 COM 劫持的边界

| 维度 | 普通 COM 劫持 | COM+ 目录注册 |
| --- | --- | --- |
| 位置 | `HKCU\Software\Classes\CLSID` 优先于 HKLM | `HKLM` + `%SystemRoot%\Registration\*.clb` |
| 权限 | 用户级即可 | 需管理员 |
| 宿主 | 调用者进程（`InprocServer32`） | `dllhost.exe /Processid` |
| 触发 | 任意 `CoCreateInstance` | 激活该 AppID 的组件 |
| 取证 | 注册表 diff | 目录 mtime + dllhost 命令行 + AppID |
| 稳定性 | 易被用户级清理 | 目录项与注册表双写，清理需要两边都动 |

`knowledge/misc-windows-com-hijacking.md` 讲的是左列那种「改指向」；本文讲右列这种「登记进目录」，两者的检测点几乎不重叠：前者看 `HKCU` 写，后者看 `dllhost` 命令行与 `.clb` 时间。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 COM+ 目录与 `dllhost` 宿主 | 仍然成立（2023–2026） | 10/11 全系内置，`dcomcnfg` 仍可管理；Server 2019–2025 同构 |
| L2 `regsvcs` + .NET 4.8 | 仍然成立 | `regsvcs.exe` 随 .NET Framework 4.8 内置，未被移除 |
| L3 本地激活 | 条件可用 | 需要组件 DLL 可被 `dllhost` 读取、AppID 注册正确、目录项一致 |
| L4 远程激活 | 窗口收窄（2023-03 起） | DCOM 加固（KB5004442）强制后，远程激活要求更高级别的认证/完整性，未适配的调用报 `0x80070005` |
| L5 目录写入的隐蔽性 | 窗口收窄（2024–2026） | EDR 普遍监控 `Registration` 目录、`regsvcs` 进程与 `dllhost /Processid` 命令行；纯注册动作不再隐蔽 |
| L6 「COM+ 组件不进进程树」 | 已失效 | surrogate 宿主是独立进程，4688/Sysmon 1 一定看得到 |
| L7 仅历史题 | 仅历史题 | 依赖无 `dllhost` 监控、无目录 mtime 基线的老镜像；现代镜像只能作为「有注册、无稳定驻留」的证据 |

判断顺序：先确认 `HKLM\SOFTWARE\Classes\AppID` 是否可写（管理员），再看组件 DLL 是否在 `dllhost` 可读路径，最后看 EDR 是否覆盖 `dllhost /Processid`。三项全过才谈得上「稳定」。

### 取证面：目录、注册表、进程、事件

- **目录**：`Registration\*.clb` 的 mtime、大小与代次；`RegBack` 里的旧副本可做 diff。
- **注册表**：`HKCR\AppID\{GUID}` 的 `RunAs`/`DllSurrogate`，`HKCR\CLSID\{GUID}\InprocServer32` 的默认值与 `Assembly`/`Class`。
- **进程**：`dllhost.exe` 的命令行、父进程（应为 `svchost.exe -k DcomLaunch`）、加载模块（Sysmon 7）。
- **事件**：`System` 10016（DCOM 权限）、`Microsoft-Windows-COMRuntime` 通道（存在时）与 4688 的父子链。
- **配置**：应用的 `Identity`、`Activation`、`Recycle` 参数决定「什么时候出现、以谁的身份出现」，这是把进程与目录项对应起来的桥梁。

## 攻击链与解题流程

### Step 1：枚举现有 COM+ 应用与宿主

**目的**：建立基线，分清「系统自带应用」与「后来登记的应用」，避免把系统 GUID 当恶意。

**命令**：

```powershell
# 只读：COM+ 应用清单（属性取不到时用 Get-Member 看参数化属性）
$cat  = New-Object -ComObject COMAdmin.COMAdminCatalog
$apps = $cat.GetCollection('Applications')
$apps.Populate()
for ($i=0; $i -lt $apps.Count; $i++) {
  $a = $apps.Item($i)
  [pscustomobject]@{ Name=$a.Name; Key=$a.Key; Activation=$a.Value('Activation'); Identity=$a.Value('Identity') }
}
```

```powershell
# 只读：dllhost 现状与 AppID 注册项
Get-CimInstance Win32_Process -Filter "Name='dllhost.exe'" |
  Select-Object ProcessId, ParentProcessId, CommandLine
Get-ChildItem 'HKLM:\SOFTWARE\Classes\AppID' |
  Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DllSurrogate -ne $null } |
  Select-Object -First 20 PSChildName
```

**失败分支**：

- `New-Object -ComObject COMAdmin.COMAdminCatalog` 报 `0x80040154`（类未注册）：COM+ 组件被裁减（精简镜像常见），改走离线解析 `.clb` 与注册表。
- `$apps.Populate()` 报 `0x80070005`：需要管理员或「分布式 COM 用户」权限；改用 `dcomcnfg` 只读查看。
- `dllhost` 列表为空但目录里有应用：应用是库应用（`Inproc`），不产生宿主进程。

### Step 2：准备组件（原生或 .NET）

**目的**：得到一个能被 surrogate 加载的 in-proc server，先求「能加载」，再谈「稳定」。

**命令**：

```powershell
# 只读：确认 .NET 注册工具与目标目录权限
Get-ChildItem 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\regsvcs.exe' |
  Select-Object FullName, VersionInfo
icacls 'C:\ProgramData'
```

```csharp
// 形状说明：.NET 服务组件的声明面（属性决定应用名与激活方式）
[assembly: System.EnterpriseServices.ApplicationName("ProbeApp")]
[assembly: System.EnterpriseServices.ApplicationActivation(
    System.EnterpriseServices.ActivationOption.Server)]
```

**失败分支**：

- 程序集没标 `ComVisible(true)`：`regsvcs` 报「没有可注册的类」，目录里出现空应用。
- `ApplicationActivation.Server` 写成默认的 `Library`：组件进调用者进程，`dllhost` 不出现，容易被误判为「注册失败」。
- 目标 DLL 放在 `dllhost` 读不到的路径（如加密目录、用户 EFS 目录）：激活时报 `0x80070005`。

### Step 3：注册进目录（regsvcs 或 COMAdmin）

**目的**：让目录项、`AppID`、`CLSID` 三者一致，并记录每一步对 `.clb` 的影响。

**命令**：

```powershell
# 注册 .NET 服务组件（需管理员）
& 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\regsvcs.exe' .\ProbeLib.dll
```

```powershell
# 或：COMAdmin 导入一个已导出的应用包
$cat  = New-Object -ComObject COMAdmin.COMAdminCatalog
$apps = $cat.GetCollection('Applications')
$apps.Populate()
$apps.InstallApplication('C:\path\ProbeApp.msi', 'ProbeApp')
$apps.SaveChanges()
```

**失败分支**：

- `regsvcs` 报 `RA0000`/「未能加载程序集」：位数不匹配（x86 组件用 x64 的 `regsvcs`）或缺少依赖。
- `InstallApplication` 报 `0x800401F3`（无效类字符串）：MSI 不是 COM+ 导出的应用包，普通安装包不被接受。
- 注册成功但 `dcomcnfg` 看不到：看到的是另一台机器的目录（远程管理连错），或 `.clb` 被回滚。

### Step 4：触发激活并确认宿主

**目的**：验证「组件被 `dllhost` 加载」而不是「只写进了目录」。

**命令**：

```powershell
# 触发：按 ProgID 或 CLSID 激活
$o = New-Object -ComObject ProbeApp.ProbeClass
# 只读：确认宿主与模块
Get-CimInstance Win32_Process -Filter "Name='dllhost.exe'" |
  Select-Object ProcessId, CommandLine
Get-Process dllhost -Module -ErrorAction SilentlyContinue |
  Where-Object { $_.FileName -notlike 'C:\Windows\*' } |
  Select-Object ModuleName, FileName
```

**失败分支**：

- `New-Object` 报 `0x8007007E`：组件 DLL 路径失效（目录项里的 `DLL` 指向不存在的文件）。
- 报 `0x80070005`：`Identity` 或 DCOM 权限问题；查 `System` 10016 的 CLSID 与账户。
- 宿主起来了但模块列表没有目标 DLL：`Activation` 仍是 `Inproc`，或组件被「库应用」方式激活。

### Step 5：取证对账与清理

**目的**：把「目录 mtime、AppID、宿主、模块」四条线对齐；清理时两边都要动，否则留下半状态。

**命令**：

```powershell
# 只读：四条线
Get-ChildItem 'C:\Windows\Registration' -Filter '*.clb' |
  Select-Object Name, Length, LastWriteTime
Get-ItemProperty 'HKLM:\SOFTWARE\Classes\AppID\{GUID}' -ErrorAction SilentlyContinue
Get-WinEvent -LogName System -MaxEvents 300 |
  Where-Object Id -eq 10016 | Select-Object TimeCreated, Message
```

```powershell
# 清理：先反注册，再删文件（需管理员）
& 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\regsvcs.exe' /u .\ProbeLib.dll
Remove-Item 'C:\path\ProbeLib.dll' -Force
```

**失败分支**：

- `/u` 之后 `dcomcnfg` 仍有条目：目录项与注册表不同步，需在 `COMAdmin` 里显式 `Remove` 并 `SaveChanges`。
- 删除 DLL 后仍能激活：`dllhost` 已把模块映射进内存，直到宿主回收；`taskkill /f /im dllhost.exe` 会误杀系统宿主，需按 PID 精确终止。
- `.clb` mtime 没变但应用消失：改的是远程目录或另一份副本，检查是否连到了错误的机器。

## 常见变体与绕过

### 变体 1：库应用替代服务器应用

`Activation=Inproc` 让组件进调用者进程，不产生 `dllhost`。机制差异：没有宿主进程可看；检测差异转移到「哪个进程加载了非系统 DLL」，而非 `dllhost` 命令行。

### 变体 2：复用系统应用的 AppID

把组件挂到已有的系统应用下，`dllhost /Processid` 的 GUID 看起来完全正常。机制差异：宿主 GUID 合法；检测差异是「目录里多了一个组件」，只能在 `Components` 集合与 DLL 路径上发现。

### 变体 3：改已有组件的 DLL 路径

不新增应用，只把某个合法组件的 `DLL` 属性指向自己的文件。机制差异：目录项与应用名都不变；检测差异是 `Components` 集合的 `DLL` 字段变化，以及 `.clb` mtime。

### 变体 4：借 MSI 导入整包

用 COM+ 导出功能生成 `.msi`，在目标上 `InstallApplication` 导入，一次性带进应用、组件与角色。机制差异：安装行为像正常运维；检测差异是 `msiexec` 命令行与 `Registration` 目录同时变化。

### 变体 5：Identity 设为高权限账户

把应用 `Identity` 配成 `LocalSystem` 或管理员账号，激活后组件以该身份运行。机制差异：权限提升；检测差异是 `dllhost` 的 token 与父进程身份不符，事件 4624/4672 可见。

### 变体 6：延迟激活的触发链

组件只做「登记」，真正的执行由某个常见动作（打开特定扩展名、调用某 ProgID）触发。机制差异：没有常驻进程；检测差异是「进程出现时间与用户动作对齐」，而非开机时间。

### 变体 7：与普通 COM 劫持叠加

先用 HKCU 劫持把某个 ProgID 指向自己的 CLSID，再由 COM+ 目录提供宿主。机制差异：用户级写入 + 机器级宿主；检测差异是两条线都要看，单看 `HKCU` 或单看目录都会漏。

### 变体 8：清理目录但保留 AppID

删掉应用、留下 `HKCR\AppID\{GUID}`，激活时报错但注册项仍在。机制差异：留下「残影」；检测差异是「AppID 存在、目录里没有应用」，出题时常作为误导项。

### 变体 9：绕过 `regsvcs` 的纯注册表投放

手工写 `AppID`/`CLSID` 并直接调用 `CatalogServer` 的接口补目录项。机制差异：没有 `regsvcs` 进程可看；检测差异转向 `Registration` 目录写入与 RPC 调用。

### 变体 10：用系统代理宿主绕开 dllhost 监控

改走 `DllSurrogate` 指定的其他宿主（如自定义 exe），让 `dllhost /Processid` 这一特征消失。机制差异：宿主可控；检测差异是「宿主进程不是 dllhost 但 AppID 指向 surrogate」。

## 工具与脚本模板

1. **dcomcnfg / Component Services**：图形化查看 COM+ Applications、Components、Roles 与 Identity。
2. **COMAdmin.COMAdminCatalog**：脚本化枚举与导入，`Applications`、`Components`、`InstallApplication`。
3. **regsvcs.exe**：.NET 服务组件注册与反注册（`/u`），参数以 `/help` 为准。
4. **regasm.exe**：只做 COM 注册、不进 COM+ 目录，用于对照两种形态。
5. **Sysinternals Process Explorer**：看 `dllhost` 的父进程、命令行与加载模块。
6. **Sysmon**：事件 1（进程创建）、7（ImageLoad）、12/13（注册表写）三线组合。
7. **Autoruns**：`COM+` 相关页签与服务/任务对照，确认「无服务也能自启」。
8. **Process Monitor**：过滤 `Path contains Registration` 与 `Operation is RegSetValue`，抓注册动作。
9. **wevtutil**：`qe System /q:"*[System[(EventID=10016)]]"` 取 DCOM 拒绝记录。
10. **strings / dnSpy**：对组件 DLL 取 `ApplicationName`、`ComVisible`、`DllGetClassObject` 等标记。
11. **oleview / COM Viewer**：查看 CLSID 的 `InprocServer32` 与 `AppID` 绑定关系。
12. **只读核查脚本**（PowerShell，仅枚举）：

```powershell
# 只读：COM+ 应用、AppID、dllhost 宿主、Registration 时间四处对账
$reg = 'C:\Windows\Registration'
Get-ChildItem $reg -Filter '*.clb' -ErrorAction SilentlyContinue |
  Select-Object Name, Length, LastWriteTime
$cat = New-Object -ComObject COMAdmin.COMAdminCatalog
$apps = $cat.GetCollection('Applications'); $apps.Populate()
for ($i=0; $i -lt $apps.Count; $i++) {
  $a = $apps.Item($i)
  if ($a.Value('Activation') -eq 'Local') {
    [pscustomobject]@{ App=$a.Name; AppID=$a.Key; Identity=$a.Value('Identity') }
  }
}
Get-CimInstance Win32_Process -Filter "Name='dllhost.exe'" |
  Select-Object ProcessId, ParentProcessId, CommandLine
```

> 脚本只读目录文件元数据、COM+ 集合与进程命令行，不注册、不激活、不删除任何组件。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 把系统 AppID 当恶意 | 大量 `dllhost /Processid` 且 GUID 陌生 | 系统自带应用本就以 surrogate 运行 | 与 `Components` 集合及 DLL 路径对账，看是否系统目录 |
| 以为注册即常驻 | 应用在、`dllhost` 不出现 | 服务器应用按激活触发，空闲会回收 | 手动激活一次再观察宿主与模块 |
| 库应用当服务器应用 | 没有宿主进程 | `Activation=Inproc` 进调用者进程 | 看 `Activation` 属性和加载模块的进程名 |
| 只删 DLL 不反注册 | 激活报 `0x8007007E` | 目录项仍指向已删文件 | 先 `regsvcs /u` 或在 COMAdmin 里 `Remove` |
| 只删目录不删注册表 | AppID 残留、反复 10016 | 注册表与目录双写 | 两边都查，`HKCR\AppID` 与 `.clb` 时间对比 |
| 位数不匹配 | `regsvcs` 加载程序集失败 | x86 组件配 x64 注册工具 | 用对应位数的 `regsvcs`，或 `corflags` 看 32BIT 标志 |
| 把 `mscoree.dll` 当恶意 | 大量 .NET 组件都这样注册 | .NET COM 注册的统一形态 | 看 `Assembly` 指向的路径与强名称是否可信 |
| 远程激活失败误判为注册失败 | `0x80070005` | 2023-03 后 DCOM 加固强制 | 本地激活验证一次，区分加固与注册问题 |

## 进阶方向

- **目录离线解析**：研究 `.clb` 的文件结构（RegMan 管理的 catalog），尝试不依赖 `dcomcnfg` 直接从镜像里枚举应用与组件。
- **`.clb` 代次与回滚**：对比 `Registration` 与 `RegBack` 的多个代次，还原「第几次注册改了什么」。
- **DCOM 加固的影响面**：实测 2023-03 前后远程激活的错误码差异，找出「本地可激活、远程不可」的中间态。
- **surrogate 复用**：研究用自定义 `DllSurrogate` 宿主替代 `dllhost`，观察命令行特征如何变化。
- **CTF 出题**：给一份只有 `dllhost` 命令行与 `.clb` 时间的镜像，要求选手定位「哪个应用被登记、组件 DLL 在哪」——答案必须落在 `Components` 的 `DLL` 字段上。

## 参考来源

1. [Microsoft Learn — COM+ (Component Services)](https://learn.microsoft.com/en-us/windows/win32/cossdk/component-services-portal)（访问于 2026-12-14）
2. [Microsoft Learn — COMAdminCatalog object](https://learn.microsoft.com/en-us/windows/win32/cossdk/comadmincatalogobject)（访问于 2026-12-14）
3. [Microsoft Learn — ServicedComponent class](https://learn.microsoft.com/en-us/dotnet/api/system.enterpriseservices.servicedcomponent)（访问于 2026-12-14）
4. [Microsoft Learn — Regsvcs.exe (.NET Services Installation Tool)](https://learn.microsoft.com/en-us/dotnet/framework/tools/regsvcs-exe-net-services-installation-tool)（访问于 2026-12-14）
5. [Microsoft Learn — CoCreateInstance function](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance)（访问于 2026-12-14）
6. [MITRE ATT&CK — T1559.001 Component Object Model](https://attack.mitre.org/techniques/T1559/001/)（访问于 2026-12-14）
7. [Microsoft Learn — DllSurrogate registry value](https://learn.microsoft.com/en-us/windows/win32/com/dllsurrogate)（访问于 2026-12-14）
