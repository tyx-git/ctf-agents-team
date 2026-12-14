---
title: "CTF Misc - COM 劫持与 Shell 扩展持久化"
categories: ["misc"]
topics:
  - "HKCU CLSID 覆盖优先于 HKLM"
  - "InprocServer32 与 LocalServer32 差异"
  - "TreatAs 重定向与 AppID 激活身份"
  - "Shell 扩展 Approved 列表绕过"
  - "Sysmon 12/13/14 注册表遥测"
signals:
  - "HKCU\\Software\\Classes\\CLSID\\{...}\\InprocServer32 默认值为 %LOCALAPPDATA% 下 DLL"
  - "Sysmon 13 事件 TargetObject 以 \\CLSID\\{...}\\InprocServer32 结尾且 Details 为路径"
  - "explorer.exe 模块列表出现未签名 DLL，路径位于 C:\\Users\\<user>\\AppData\\Local\\"
  - "同一 CLSID 同时存在于 HKCU 与 HKLM 的 Software\\Classes\\CLSID 下"
  - "任务计划 XML 中出现 <ComHandler> 且 ClassId 指向用户目录注册的 CLSID"
  - "右键菜单出现无发布者信息的新菜单项，或添加后短暂闪退"
  - "explorer.exe 事件日志 1000/1001 记录 Faulting module 为 AppData 路径 DLL"
  - "注册表键 Software\\Classes\\CLSID 在无管理员会话中被写入（Sysmon 12）"
load_when: "需要无管理员权限的持久化，或发现 explorer/taskhostw 加载了用户目录未签名 DLL，要判断是 HKCU CLSID 覆盖、TreatAs 还是 Shell 扩展时加载"
---

# CTF Misc - COM 劫持与 Shell 扩展持久化

> **适用版本**：Windows 10 22H2 / Windows 11 23H2–24H2，x64 与 WOW64；COM 注册表合并规则自 Windows 2000 起未变
> **最后更新**：2026-12-13
> **覆盖**：HKCU CLSID 覆盖优先级、InprocServer32/LocalServer32/TreatAs/AppID 语义、Shell 扩展加载与 Approved 列表、ComHandler 计划任务、检测侧 Sysmon 12/13/14 与 4688/4104
> **参考**：MITRE T1546.015、Microsoft Learn COM 注册表条目、OleViewDotNet、UACME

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

COM 劫持的本质是「同一 CLSID 在两处注册，加载器按合并视图取了用户那份」。所以判据要围绕「双份注册」「加载进程是谁」「模块从哪来」三点，而不是只看注册表有没有写。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `HKCU\Software\Classes\CLSID\{GUID}` 存在而 `HKLM` 同名键也有 | 典型的用户级覆盖，HKCU 优先生效 | 比对两边 `InprocServer32` 默认值 |
| Sysmon 13 的 `TargetObject` 含 `\CLSID\` 且以 `InprocServer32` 结尾 | 有人在写 COM 服务器路径 | 记录 `Details`、`User`、`Image`（写入进程） |
| Sysmon 7 中 `Image=explorer.exe`、`ImageLoaded` 在 `%LOCALAPPDATA%` | 扩展被加载进资源管理器 | 反查该 DLL 对应哪个 CLSID |
| `Image=taskhostw.exe` 且加载用户目录 DLL | COM handler 型计划任务在跑 | 查 4698/4699 与任务 XML |
| 右键菜单新增项但无发布者 | 新注册的 ContextMenuHandler | 查 `*\shellex\ContextMenuHandlers` 下的 CLSID |
| explorer.exe 崩溃且 `Faulting module` 是 AppData 路径 | 扩展实现不完整或位数不对 | 事件 1000 的模块名 + `dumpbin /headers` |
| 同一 CLSID 在 `HKCR` 下读到的路径与 `HKLM` 查到的不同 | `HKCR` 是合并视图，HKCU 覆盖 | `reg query HKCR\CLSID\{...} /s` 与 `HKLM` 对比 |
| `HKLM\...\Shell Extensions\Blocked` 含该 CLSID | 扩展被策略禁用，写了也不生效 | 删除/换 CLSID 再验证 |
| COM 对象声明了 `AppID` 且 `RunAs=Interactive User` | 服务器以交互用户身份激活 | 关注会话切换与提权路径 |
| `LocalServer32` 默认值含 EXE 路径与参数 | 走进程外激活，DLL 不进场 | 检查该 EXE 的签名与落地位置 |

判据中最容易误读的是 `HKCR`：它不是一个可写的物理键，而是 `HKCU\Software\Classes` 与 `HKLM\Software\Classes` 的合并视图，**HKCU 优先**。直接写 `HKCR` 会落到 `HKLM`（通常需要管理员），而写 `HKCU\Software\Classes` 才是无提权路径。这一条决定了整个技术的权限门槛。

## 核心知识点

### 注册表布局与 HKCU 优先级

COM 激活时按 CLSID 查 `HKEY_CLASSES_ROOT\CLSID\{GUID}`，该视图由两份物理注册表合并：`HKLM\Software\Classes\CLSID`（机器级，需管理员）与 `HKCU\Software\Classes\CLSID`（用户级，当前用户可写）。同名子键同时存在时用户级胜出，这就是 COM 劫持的基础。

典型布局：

```
HKCU\Software\Classes\CLSID\{00021401-0000-0000-C000-000000000046}
  \InprocServer32
     (Default)      = C:\Users\bob\AppData\Local\Temp\link.dll
     ThreadingModel = Both
  \ProgID          (Default) = ShellLink
```

`{00021401-0000-0000-C000-000000000046}` 是 ShellLink（`IShellLink`）的 CLSID，这里只作为结构示例。选目标的原则不是「名字好听」，而是「谁会被频繁 `CoCreateInstance`」以及「宿主进程的权限与寿命」。

两个边界：其一，HKCU 覆盖只对**当前用户**生效，换用户登录即失效；其二，跨用户提权（凭据不同的 UAC 提升）时目标进程的 HKCU 是管理员账户的 hive，覆盖不跟随，这条常被误判为「方法失效」。

### InprocServer32 / LocalServer32 / TreatAs / AppID 的差异

| 键 | 语义 | 加载者 | 位数约束 |
| --- | --- | --- | --- |
| `InprocServer32` | 进程内 DLL，默认值为 DLL 路径，`ThreadingModel` 决定套间 | 调用方进程（explorer、svchost、第三方宿主） | 必须与宿主位数一致 |
| `LocalServer32` | 进程外 EXE，默认值可含参数 | 由 COM SCM 启动的新进程 | 无（独立进程） |
| `InprocHandler32` | OLE 1.0 兼容 handler，通常指向 `ole2.dll` | 调用方进程 | 同上 |
| `TreatAs` | 声明「本类由另一 CLSID 模拟」，默认值为被模拟类的 CLSID | 调用方进程按被模拟类激活 | 同上 |
| `AppID` | 激活身份与代理：`RunAs`、`DllSurrogate`、`AuthenticationLevel` | SCM | 由服务器决定 |

`TreatAs` 的价值在于「不用改目标类的实现」：把系统类的 `TreatAs` 指向自建 CLSID，后续针对原类的 `CoCreateInstance` 全部转到自建实现。它只对支持 OLE 嵌入/仿真的类生效，对纯 `IClassFactory` 调用不一定触发，这是最常见的「写了没反应」。

`AppID` 的两个实用值：`RunAs=Interactive User` 让进程外服务器在交互式用户会话中激活（可从 Session 0 服务跳到用户桌面）；`DllSurrogate` 为空串时由 `dllhost.exe` 代理加载进程内 DLL，等于给 `InprocServer32` 换了一个宿主进程，模块列表里看到的是 `dllhost.exe` 而不是 explorer。

位数是最硬的约束：64 位 explorer 只加载 64 位 `InprocServer32`，32 位宿主走 `HKLM\Software\Classes\Wow6432Node\CLSID`。不要凭记忆推断 HKCU 是否被 WOW64 重定向，用 `reg query "HKCU\Software\Classes\CLSID\{...}" /reg:32` 与 `/reg:64` 实测。

### Shell 扩展：加载点与 Approved 白名单

Shell 扩展是 COM 的一个特例：注册在 `shellex` 子键下，由 explorer 在特定时机加载。常见加载点（`HKCU\Software\Classes` 下同样可写）：

| 注册表路径 | 接口 | 触发时机 |
| --- | --- | --- |
| `*\shellex\ContextMenuHandlers\<Name>` | `IContextMenu` | 右键任意文件 |
| `Directory\shellex\ContextMenuHandlers\<Name>` | `IContextMenu` | 右键文件夹 |
| `Directory\Background\shellex\ContextMenuHandlers\<Name>` | `IContextMenu` | 右键文件夹空白处 |
| `AllFilesystemObjects\shellex\ContextMenuHandlers\<Name>` | `IContextMenu` | 文件与文件夹通用 |
| `Folder\shellex\{8895b1c6-b41f-4c1c-a562-0d564250836f}` | `IPreviewHandler` | 预览窗格（该 GUID 为 IPreviewHandler 接口） |
| `*\shellex\{bb2e617c-0920-11d1-9a0b-00c04fc2d6c1}` | `IExtractIconW` | 取图标（该 GUID 为 IExtractIconW 接口） |

两点关键机制：

1. **Approved 列表**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved`，值名是 CLSID 字符串，数据是描述。新注册的 CLSID 不在列表里时，explorer 不加载。绕过方式不是加列表（需要管理员），而是**复用已在列表里的 CLSID**，用 HKCU 把它的 `InprocServer32` 指到自己的 DLL。
2. **Blocked 列表**：同路径下 `Blocked` 子键按 CLSID 禁用扩展，优先级高于加载，写之前先查。

explorer 运行在 Medium IL，用户登录后长期存在，因此扩展一旦加载就等于获得一个「随用户会话常驻、以用户身份、可访问用户全部文件」的执行上下文。代价是 explorer 崩溃会连带影响桌面，且 `QueryContextMenu` 在每次右键时都会调用，行为检测很容易积累样本。

### 三种落点：持久化、执行宿主与提权

同一套注册表原语可以指向三个不同目标，选哪个决定了日志面：

- **持久化**：选一个被系统周期性激活的 CLSID（登录、打开资源管理器、插设备），把 `InprocServer32` 指向 DLL。优点是无需计划任务、无需服务；缺点是 DLL 必须长期留在磁盘上，且用户注销后失效。
- **执行宿主**：选 `dllhost.exe` 代理（`DllSurrogate`）或 `taskhostw.exe`（ComHandler 任务），把代码放进一个「名字正常、签名正常」的系统进程，规避「explorer 加载陌生 DLL」这类针对性规则。
- **提权**：劫持 auto-elevated COM 对象，让高完整性进程按 HKCU 解析到自建实现。这条线由 UACME 持续维护，各 Windows build 的可用 CLSID 与方法编号不同，`ICMLuaUtil` 系列是经典代表；判定是否可用必须对照 UACME 当前 master 的方法列表与目标 build，不能照抄旧文章。

提权路径的通用边界：如果目标 CLSID 在 `HKLM` 已被标记为「系统类」并由高完整性进程以 `ActivateAsActivator` 激活，HKCU 覆盖可能被忽略；此外 WDAC/AppLocker 的 DLL 规则与 Defender 的行为检测会先于注册表生效。

### ComHandler：COM 与计划任务的组合

任务计划支持 COM 处理器动作：任务 XML 里 `<Actions><ComHandler><ClassId>{GUID}</ClassId></ComHandler></Actions>`，执行时由 Task Scheduler 加载该 CLSID 对应 DLL 并调用 `ITaskHandler::Start`。

要点：

- 宿主进程是 `taskhostw.exe`（Windows 10/11），不是 explorer，也不是 `svchost.exe`；模块列表要查对进程。
- DLL 必须实现 `ITaskHandler`（`Start`/`Stop`/`Pause`/`Resume`），只实现 `DllGetClassObject` 会在 `Start` 处失败，任务状态显示 `0x80070005` 或 `0x80004005`。
- 注册仍在 HKCU 的 CLSID 下，因此不需要管理员即可完成「注册 + 建任务」两步（建当前用户任务本身也不需要提权）。
- 触发条件可以设「登录时」「空闲时」「每 N 分钟」，配合 `StartBoundary` 与 `Repetition`。

检测上这条链很显眼：4698（任务创建）会记录任务 XML，`<ComHandler>` 是强特征；随后 `taskhostw.exe` 的 Sysmon 7 会暴露 DLL 路径。

### 检测侧：Sysmon 12/13/14 与进程遥测

| 事件 | 触发 | 关键字段 | 用法 |
| --- | --- | --- | --- |
| Sysmon 12 | 注册表键/值创建删除 | `EventType`、`TargetObject`、`Image` | 捕获新建 `...\CLSID\{...}\InprocServer32` |
| Sysmon 13 | 注册表值写入 | `TargetObject`、`Details`、`Image` | 捕获把默认值改成用户目录 DLL |
| Sysmon 14 | 键值重命名 | `TargetObject`、`NewName` | 捕获先写到临时键再改名的手法 |
| Sysmon 7 | 模块加载 | `Image`、`ImageLoaded`、`Signed` | 证明扩展真的被 explorer/taskhostw 加载 |
| Sysmon 1 / 4688 | 进程创建 | `CommandLine`、`ParentImage` | 关联 `reg.exe`、`rundll32.exe`、`schtasks.exe` |
| 4104 | PowerShell 脚本块 | `ScriptBlockText` | 捕获 `New-Item ... Classes\CLSID` 一类脚本 |

高价值规则：`TargetObject` 匹配 `\\Software\\Classes\\CLSID\\\{[0-9A-Fa-f-]+\}\\(InprocServer32|LocalServer32)$` 且 `Image` 不是 `msiexec.exe`/`regsvr32.exe` 这类安装器；或 `Details` 落在 `%LOCALAPPDATA%`、`%TEMP%`、`C:\ProgramData`。

补充审计面：4657（注册表值修改）需要先给 `HKLM\SOFTWARE\Classes` 配 SACL 才会记录，默认不开；Defender 侧用 `Get-MpThreatDetection` 与事件 1116/1117 交叉确认。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层是注册表合并视图的语义（HKCR 由 HKCU 与 HKLM 两份物理键合并、同名子键用户级胜出）；L2 实现/库层是具体 CLSID 的 InprocServer32、LocalServer32、TreatAs、AppID 语义与 Shell 扩展审批；L3 工具/环境层是 OleViewDotNet、Autoruns、Sysmon 12/13/14 能证明到哪一步；L4 题型/出题层是「双份注册 + 加载进程 + 模块来源」三件套是否同时成立。越靠 L1 越难被补丁带走，越靠 L3 越容易被一次 EDR 配置更新整体抹平。
- **L1｜HKCR 是合并视图而不是可写物理键**：仍然成立。该规则自 Windows 2000 起未变，2026 年在 Win10 22H2 与 Win11 23H2/24H2 上一致；直接写 HKCR 会落到 HKLM 并需要管理员，写 HKCU\Software\Classes 才是无提权路径，这也是判断题里「哪一步需要管理员」的唯一依据。
- **L1｜TreatAs 重定向只对支持 OLE 仿真的类生效**：条件可用。它改的是「本类由另一 CLSID 模拟」这层关系而不是目标类自身的实现，纯 IClassFactory 调用不一定触发，表现为注册表写了却没加载；先用 OleViewDotNet 确认目标类支持嵌入或仿真，再决定走 TreatAs 还是 InprocServer32 覆盖。
- **L2｜InprocServer32 的位数约束与 WOW64 视图**：仍然成立。64 位 explorer 只加载 64 位 DLL，32 位宿主走 Wow6432Node；不要凭记忆推断 HKCU 是否被 WOW64 重定向，用 reg query 带 /reg:32 与 /reg:64 各查一次，再用 dumpbin /headers 对比宿主位数，位数不符的典型现象是右键无反应加事件 1000 里的 0x800700C1。
- **L2｜Shell 扩展的 Approved 白名单是硬门槛**：条件可用。新 CLSID 不在 Shell Extensions\Approved 里 explorer 直接不加载，而往列表里加需要管理员；可行做法是复用已在列表中的 CLSID，再用 HKCU 把它的 InprocServer32 指到自有 DLL，加载前还要查同路径的 Blocked 子键，因为 Blocked 的优先级高于加载。
- **L2｜ComHandler 计划任务的宿主是 taskhostw.exe**：仍然成立。任务 XML 的 ComHandler 与 ClassId 由 Task Scheduler 加载对应 DLL 并调用 ITaskHandler::Start，只实现 DllGetClassObject 会在 Start 处失败并留下 0x80004005；模块列表要查 taskhostw.exe 而不是 explorer，4698 里记录的完整任务 XML 是这条链最显眼的特征。
- **L3｜auto-elevated COM 提权的可用方法随 build 变化**：窗口收窄。UACME 的方法表按 Windows build 分批失效，2023–2026 年间每次功能更新都会封掉若干 CLSID，照抄两三年前的 CLSID 基本拿不到高完整性令牌；判定必须对照 UACME 当前 master 的方法列表与本机 build，并接受「目标类在 HKLM 被标记为系统类时 HKCU 覆盖被忽略」这条边界。
- **L3｜Sysmon 12/13/14 是这条链的主要遥测**：条件可用。12 记键创建、13 记值写入、14 记键值改名，默认配置并不保证三类都开，先 sysmon64 -c 确认；高价值规则是 TargetObject 匹配 `\\CLSID\\\{[0-9A-Fa-f-]+\}\\(InprocServer32|LocalServer32)$` 且 Image 不是安装器，或 Details 落在 AppData、Temp、ProgramData。
- **L4｜题型判据：双份注册、加载进程、模块来源**：仍然成立。只有三者同时对上才说明劫持成功——HKCU 与 HKLM 存在同名 CLSID、加载进程是 explorer 或 taskhostw 或 dllhost 之一、模块路径落在用户可写目录且签名主体与系统类不符；缺任何一条都应先怀疑「注册表写了但没人调用」，而不是怀疑技术本身失效。
- **验证**：对同一 CLSID 依次跑 `reg query "HKLM\Software\Classes\CLSID\{...}" /s` 与 `reg query "HKCU\Software\Classes\CLSID\{...}" /s` 确认双份注册，再 `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"` 排除策略禁用，最后用 `Get-Process explorer,taskhostw -ErrorAction SilentlyContinue | ForEach-Object { $_.Modules } | Where-Object { $_.FileName -like "*\Users\*" }` 看模块是否真进场；改完未重启 explorer 时模块为空属正常，重启后仍为空才是被判据挡下。

## 攻击链与解题流程

### Step 1 选目标 CLSID 并确认可覆盖

**目的**：找一个「HKLM 已注册、HKCU 未注册、会被目标进程实例化」的 CLSID。

**命令**：

```powershell
$clsid = "{00021401-0000-0000-C000-000000000046}"
reg query "HKLM\Software\Classes\CLSID\$clsid" /s
reg query "HKCU\Software\Classes\CLSID\$clsid" /s 2>$null
# 是否已被策略禁用
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked" 2>$null | Select-String $clsid
# 是否在已批准列表（Shell 扩展才需要）
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" | Select-String $clsid
```

**失败分支**：`reg query HKCU...` 返回 `ERROR: The system was unable to find the specified registry key` 是好事（说明未被占用）；若 HKCU 已有同名键且指向别的路径，说明该位置已被占用，换 CLSID；`Access is denied` 说明当前不是该 hive 的属主，检查是否在提权会话中执行。

### Step 2 观察谁会实例化该 CLSID

**目的**：避免选到「注册了永远没人调用」的类。

**命令**：

```powershell
$pm = "$env:ProgramFiles\Sysinternals\Procmon64.exe"
& $pm /Quiet /Minimized /BackingFile C:\tmp\com.pml
Start-Sleep -Seconds 2
# 手工触发：打开资源管理器、右键文件、打开设置页
& $pm /Terminate
& $pm /OpenLog C:\tmp\com.pml /SaveAs C:\tmp\com.csv
Import-Csv C:\tmp\com.csv |
  Where-Object { $_.Path -like '*CLSID*' -and $_.Operation -like 'RegOpenKey*' } |
  Group-Object Path | Sort-Object Count -Descending | Select-Object -First 20 Count, Name
```

**失败分支**：CSV 为空 → 过滤条件写错（Procmon 的 `Path` 列名在旧版本叫 `Path`，导出 CSV 后先 `Get-Member` 看列名）；`/SaveAs` 报错 → 先 `/Terminate` 再转；若目标 CLSID 从未出现，改选 `*\shellex` 或换宿主程序。

### Step 3 落地 DLL 并写用户级注册

**目的**：让 `HKCR\CLSID\{...}\InprocServer32` 在合并视图里解析到自建 DLL。

**命令**：

```powershell
$clsid = "{00021401-0000-0000-C000-000000000046}"
$dll   = "C:\Users\Public\link.dll"      # 必须与宿主位数一致
$key   = "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name '(default)' -Value $dll
Set-ItemProperty -Path $key -Name 'ThreadingModel' -Value 'Both'
Get-ItemProperty -Path $key | Format-List
```

**失败分支**：`Set-ItemProperty : Requested registry access is not allowed` → 路径拼错落到 `HKCR`（需管理员），确认前缀是 `HKCU:`；`New-Item ... already exists` 加 `-Force`；写完后 `reg query HKCR\CLSID\{...}` 仍显示旧路径 → explorer 有注册表缓存，重启 explorer 或注销重登。

### Step 4 触发并验证加载进程

**目的**：确认代码真的进了目标进程，而不是只改了注册表。

**命令**：

```powershell
# 触发：右键任意文件（Shell 扩展），或启动一个会实例化该类的程序
Start-Process explorer.exe
Start-Sleep -Seconds 3
Get-Process explorer | ForEach-Object { $_.Modules } |
  Where-Object { $_.FileName -like "*\Users\*" } |
  Select-Object ModuleName, FileName, @{n='Company';e={$_.FileVersionInfo.CompanyName}}
# 进程外/代理场景换成 dllhost / taskhostw
Get-Process dllhost, taskhostw -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Modules } | Where-Object { $_.FileName -like "*\Users\*" } |
  Select-Object ModuleName, FileName
```

**失败分支**：模块列表没有目标 DLL → 检查是否被 `Blocked`、是否位数不匹配（`dumpbin /headers` 看 machine）、`DllGetClassObject` 是否导出（`dumpbin /exports`）；explorer 直接崩溃 → 事件查看器 1000/1001 看 `Faulting module`，多半是实现不完整；`taskhostw` 里没有 → 任务 XML 的 `ClassId` 与注册的 CLSID 不一致。

### Step 5 检测自检与痕迹核对

**目的**：确认哪条遥测记录了这次劫持，决定是否换变体。

**命令**：

```powershell
$x = @"
<QueryList>
 <Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
  <Select Path="Microsoft-Windows-Sysmon/Operational">*[System[(EventID=12 or EventID=13 or EventID=14)]]</Select>
 </Query>
 <Query Id="1" Path="Security">
  <Select Path="Security">*[System[(EventID=4688)]]</Select>
 </Query>
</QueryList>
"@
$ev = Get-WinEvent -FilterXml $x -MaxEvents 400 -ErrorAction SilentlyContinue
$ev | Where-Object { $_.Message -match '\\CLSID\\' } |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Substring(0,160)}} | Format-List
Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 5
```

**失败分支**：查询无结果 → Sysmon 未装或 12/13 未在配置中启用（`sysmon64 -c` 查看）；`Security` 日志报 `The specified query is invalid` → 该通道未启用审核策略，改用只含 Sysmon 的查询；4104 缺失 → 未开启 ScriptBlock Logging（`Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`）。

## 常见变体与绕过

1. **HKCU InprocServer32 覆盖** → 同用户、同位数宿主 → 与主线一致，最基础形态。
2. **LocalServer32 改指 EXE** → 需要独立进程承载且不在乎「多一个陌生进程」→ 与主线差异是不写 DLL 而写 EXE 路径，日志面从模块加载变成进程创建（Sysmon 1）。
3. **TreatAs 重定向** → 目标类支持 OLE 仿真 → 与主线差异是不改原类键，改「模拟关系」，检测规则要匹配 `TreatAs` 才会命中。
4. **复用已批准 CLSID 的 Shell 扩展** → 新 CLSID 不在 Approved 列表 → 与主线差异是避开「加白名单需要管理员」的限制，代价是必须挑已批准的类。
5. **ComHandler 计划任务** → 需要周期或登录触发 → 与主线差异是宿主变成 `taskhostw.exe`，并在 4698 留下任务 XML。
6. **auto-elevated COM 提权** → 目标是高完整性进程 → 与主线差异是要求 CLSID 具备 auto-elevation 属性，可行性随 build 变化，须对照 UACME 当前方法表。
7. **AppID + `RunAs=Interactive User`** → 需要跨会话激活 → 与主线差异是把 Session 0 的激活重定向到交互会话，模块列表里出现的是目标 EXE。
8. **`DllSurrogate` 代理到 `dllhost.exe`** → 不想污染 explorer → 与主线差异是宿主变成 `dllhost.exe`，需同时配 `AppID`。
9. **`DelegateExecute` 间接执行** → 已有 `shell\open\command` 的 ProgID → 与主线差异是命令由 shell 委派给 CLSID，实际执行体不是命令行里的 EXE。
10. **`ExplorerCommandHandler` 右键动词** → Win10+ 的新式 verb → 与主线差异是走 `*\shell\<verb>\ExplorerCommandHandler`，不受 Approve 列表约束（需按目标版本实测）。

## 工具与脚本模板

- **OleViewDotNet**：枚举本机 COM 类、查看 `HKCR` 合并结果、直接 `CoCreateInstance` 测试；比 `oleview.exe` 更适合脚本化。
- **OleView（Windows SDK）**：老牌 COM 查看器，看 `TreatAs`、`AppID`、类型库。
- **Process Monitor**：`Operation is RegOpenKey/RegSetValue` + `Path contains CLSID`，观察谁在何时解析哪个类。
- **reg.exe**：`reg query ... /s`、`/reg:32`、`/reg:64` 三视角对比，确认 WOW64 视图。
- **Autoruns**：`-a *` 全量列出 Shell Extensions、COM 注册，按「未签名」排序最快。
- **ShellExView（NirSoft）**：按扩展类型列出已注册 Shell 扩展，支持禁用，适合验证「是不是这个 CLSID 生效」。
- **Sysmon**：12/13/14 事件，`sysmon64 -c` 确认注册表事件已启用。
- **sigcheck**：`sigcheck64 -a -q <dll>` 确认模块签名主体，判断「系统类被非微软 DLL 顶替」。
- **Process Hacker / System Informer**：按进程看模块与句柄，确认 `explorer.exe`/`taskhostw.exe` 的加载。
- **dcomcnfg**：组件服务控制台，看 AppID、激活身份、`DllSurrogate` 的实际生效配置。
- **Regshot**：写注册表前后快照对比，避免漏掉 `ProgID`/`TypeLib` 关联键。
- **Get-AuthenticodeSignature**：批量校验落地 DLL 的签名状态与时间戳。

可复制脚本：枚举当前用户的 CLSID 覆盖并与机器级注册对比。

```powershell
<#
  Find-ComHijack.ps1
  作用: 列出 HKCU\Software\Classes\CLSID 下的用户级注册，标注是否覆盖了 HKLM、
        解析 InprocServer32 路径并检测签名，输出 CSV。
  用法: .\Find-ComHijack.ps1 -Out C:\tmp\comhijack.csv
  输入: 本机注册表（当前用户 + 机器）
  输出: CSV，列 = Clsid, Hive, Server, Path, Exists, Signed, Company
#>
param([string]$Out = "$env:TEMP\comhijack.csv")

function Get-ComEntry([string]$hive, [string]$clsid) {
    $base = "${hive}:\Software\Classes\CLSID\$clsid"
    if (-not (Test-Path $base)) { return $null }
    $inproc = Join-Path $base 'InprocServer32'
    $local  = Join-Path $base 'LocalServer32'
    $server = if (Test-Path $inproc) { 'InprocServer32' } elseif (Test-Path $local) { 'LocalServer32' } else { $null }
    if (-not $server) { return $null }
    $raw = (Get-ItemProperty -Path (Join-Path $base $server) -ErrorAction SilentlyContinue).'(default)'
    $path = if ($raw) { [Environment]::ExpandEnvironmentVariables(($raw -split '"')[1]) } else { $null }
    $exists = $path -and (Test-Path $path -ErrorAction SilentlyContinue)
    $sig = if ($exists) { Get-AuthenticodeSignature -FilePath $path } else { $null }
    [pscustomobject]@{
        Clsid   = $clsid
        Hive    = $hive
        Server  = $server
        Path    = $path
        Exists  = [bool]$exists
        Signed  = if ($sig) { $sig.Status } else { 'n/a' }
        Company = if ($exists) { (Get-Item $path).VersionInfo.CompanyName } else { '' }
    }
}

$rows = foreach ($k in (Get-ChildItem 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue)) {
    $clsid = $k.PSChildName
    $user  = Get-ComEntry 'HKCU' $clsid
    if (-not $user) { continue }
    $machine = Get-ComEntry 'HKLM' $clsid
    $user | Add-Member -NotePropertyName OverridesMachine -NotePropertyValue ([bool]$machine) -PassThru
}
$rows | Sort-Object Signed, Company | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
Write-Host ("[+] {0} 条用户级 COM 注册 -> {1}" -f @($rows).Count, $Out)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `HKCR` 当可写键 | 写入失败或需要管理员 | 写 `HKCU:\Software\Classes\...`，再 `reg query HKCR\...` 看合并结果 |
| DLL 位数与宿主不符 | 右键无反应，事件 1000 记录 `0x800700C1` | `dumpbin /headers x.dll | findstr machine` 对比宿主位数 |
| 未导出 `DllGetClassObject`/`DllCanUnloadNow` | 注册成功但对象创建失败 | `dumpbin /exports x.dll` 查两个必需导出 |
| 新 CLSID 未进 Approved 列表 | Shell 扩展完全不加载 | `reg query "HKLM\...\Shell Extensions\Approved"` 搜 CLSID |
| 扩展写进 `Blocked` 的 CLSID | 改了注册表也无效 | 查 `HKLM\...\Shell Extensions\Blocked` |
| 改完没重启 explorer | 右键菜单仍旧，模块未加载 | `Stop-Process -Name explorer -Force` 后自动重启再验 |
| 只查 explorer 进程 | ComHandler 场景找不到模块 | 改查 `taskhostw.exe` 的模块列表 |
| 忘记实现 `ITaskHandler` | 任务返回 `0x80004005`，模块未加载 | 事件查看器「任务计划程序」操作日志 + `dumpbin /exports` |
| 用提权会话写 HKCU | 目标用户登录后不生效 | `whoami /user` 确认 SID 与目标用户一致 |

## 进阶方向

1. **COM 激活的内部路径**：读 Windows Internals 关于 COM/SCM 的章节与 `CoCreateInstance`→`CoGetClassObject`→`IClassFactory::CreateInstance` 调用链，理解 `TreatAs`、`ActivateAsActivator` 在哪一步介入。
2. **注册表合并的边界**：用 `OleViewDotNet` 的注册表视图对比 `HKCR`/`HKCU`/`HKLM`，找出「HKLM 优先」的特例（系统类、Protected Process 宿主）。
3. **UAC 与 COM**：跟踪 UACME 的方法演进（哪个 build 封了哪个 CLSID），理解「auto-elevated」判定与「提升后的 HKCU 是管理员 hive」这两个约束。
4. **Shell 扩展的现代替代**：研究 `IExplorerCommand` 与 `ExplorerCommandHandler`、MSIX 包扩展（`desktop4:Extension`），对照传统 `shellex` 的审批差异。
5. **检测工程**：把 Sysmon 12/13/14 与 4688 关联成「注册→加载→执行」三段规则，读 SigmaHQ 中 COM hijacking 相关规则的字段设计。

## 参考来源

- [MITRE ATT&CK T1546.015 Component Object Model Hijacking](https://attack.mitre.org/techniques/T1546/015/) （访问于 2026-12-13）
- [Microsoft Learn - Component Object Model (COM) portal](https://learn.microsoft.com/en-us/windows/win32/com/component-object-model--com--portal) （访问于 2026-12-13）
- [Microsoft Learn - InprocServer32](https://learn.microsoft.com/en-us/windows/win32/com/inprocserver32) （访问于 2026-12-13）
- [Microsoft Learn - TreatAs](https://learn.microsoft.com/en-us/windows/win32/com/treatas) （访问于 2026-12-13）
- [Microsoft Learn - ComHandler element (task scheduler schema)](https://learn.microsoft.com/en-us/windows/win32/taskschd/comhandler) （访问于 2026-12-13）
- [GitHub - tyranid/OleViewDotNet](https://github.com/tyranid/oleviewdotnet) （访问于 2026-12-13）
- [GitHub - hfiref0x/UACME](https://github.com/hfiref0x/UACME) （访问于 2026-12-13）
- [Microsoft Sysinternals - Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [GitHub - SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) （访问于 2026-12-13）
