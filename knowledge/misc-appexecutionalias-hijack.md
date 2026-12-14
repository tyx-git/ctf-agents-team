---
title: CTF Misc - AppExecutionAlias 别名劫持
categories: ["misc"]
topics: ["appexecutionalias", "reparse-point", "msix", "uac", "hijack"]
signals:
  - 用户在命令行敲 python、wt、winget 等未安装工具时仍能"执行"并弹出商店页面或报错
  - '%LOCALAPPDATA%\Microsoft\WindowsApps 目录内出现 0 字节、无图标、无法复制的 exe 条目'
  - fsutil reparsepoint query 显示标签为 AppExecLink（0x8000001b）
  - Get-Command 把某命令解析为 Application 且 Source 落在 WindowsApps 而非 Program Files
  - HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths 下出现指向用户可写目录的条目
  - 某用户目录的 PATH 前置了一个可写目录，其中放有与系统工具同名的 exe
  - Appx 包已卸载，但 HKCU\Software\Classes\Local Settings\...\Packages 下仍残留包注册
  - Sysmon 1 的 Image 落在 WindowsApps 但 ParentImage 是 cmd.exe 或脚本宿主
load_when: '当命令解析结果与文件系统所见不一致、用户在 WindowsApps 目录内发现可疑零字节 exe，或 CTF 要求判断别名与 App Paths 哪一层被劫持时加载本文。'
---

# CTF Misc - AppExecutionAlias 别名劫持

> **适用版本**：Windows 10 1709 起引入执行别名，Windows 11 全系（21H2 至 25H2）沿用；Server 2019/2022/2025 默认不带客户端别名，但机制同源。
> **最后更新**：2026-12-14
> **覆盖**：执行别名的重解析点实现、解析顺序（PATH → 别名 → 包激活 / App Paths）、可劫持面（目录 ACL、App Paths 注册表、残留包注册）与取证判读。
> **参考**：Microsoft Learn 的重解析点、App Paths 与 `ShellExecuteEx` 文档，Sysmon 与 `Get-AppxPackage` 的取证实践，以及 MITRE ATT&CK 的执行流劫持条目。
> **边界**：本文只讲别名与重解析点这一层；MSIX/AppX 的包签名与信任模型见 `knowledge/reverse-msix-appx-trust.md`。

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

1. **零字节 exe**：`Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WindowsApps"` 里条目 `Length` 为 0 或为空，`Copy-Item` 出来会失败——这是重解析点最直白的外形。
2. **重解析标签**：`fsutil reparsepoint query "$env:LOCALAPPDATA\Microsoft\WindowsApps\python.exe"` 输出 `Tag value: 0x8000001b`（`IO_REPARSE_TAG_APPEXECLINK`）；普通符号链接是 `0xA000000C`。
3. **命令解析来源**：`Get-Command python -All | Select Name, CommandType, Source` 把命中显示为 `Application` 且 `Source` 在 `WindowsApps` 下，而非 `Program Files\Python3xx`。
4. **未安装却可执行**：机器上没有装 Python，但 `python`/`python3` 能被"解析"（随后弹商店或报 `9009`），说明别名存在而包不存在。
5. **目录写权限**：`icacls "$env:LOCALAPPDATA\Microsoft\WindowsApps"` 出现 `Users:(F)` 或 `(M)`——正常应为只读/受限，可写就意味着整条链成立。
6. **PATH 顺序异常**：`$env:PATH -split ';'` 里某用户可写目录排在 `WindowsApps` 之前或紧随其后，且其中存在与别名同名的真实 exe。
7. **App Paths 落点异常**：`HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\` 下新出现子键，`(Default)` 指向 `%TEMP%`、`%APPDATA%` 一类路径。
8. **残留包注册**：`Get-AppxPackage -Name '*<名字>*'` 无结果，但 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\` 下仍有同名键。
9. **执行链异常**：Sysmon 1 里 `Image` 在 `WindowsApps`，`ParentImage` 是 `cmd.exe`/`powershell.exe`，`CommandLine` 却是某个脚本内部调用的工具名。
10. **别名目标越界**：重解析点数据里的可执行文件名与包内实际入口不一致（正常别名指向包内的 `WindowsTerminal.exe`、`python.exe` 等固定入口）。

## 核心知识点

### 执行别名的实现：0 字节重解析点

执行别名**不是**普通文件，也不是符号链接。它位于 `%LOCALAPPDATA%\Microsoft\WindowsApps\`，是一个长度为 0 的文件，文件数据区被一个重解析点占用：

- **标签**：`IO_REPARSE_TAG_APPEXECLINK` = `0x8000001b`（`fsutil` 里按十六进制显示）。
- **数据**：一串以 NUL 分隔的 UTF-16 字符串，语义顺序大致是「版本 / 包族名（Package Family Name）/ 入口点（Application Id）/ 可执行文件名」。不同 build 的字段个数略有差异，读取时按位置解析比按固定长度切更稳。
- **行为**：当命令行或 shell 把这个名字当作程序启动时，系统读重解析点 → 找到包族名 → 走 AppX 激活路径 → 用包注册信息定位真实 exe 并启动。

正因为是重解析点而非文件：

- `fs.stat` / `open()` 常失败（表现为 `EACCES`，Win32 侧多为 `ERROR_CANT_ACCESS_FILE`），因为它不是可读取的普通文件。
- `Copy-Item`/`cp` 复制出来的对象要么报错，要么复制成 0 字节空文件（此时它**退化成普通文件**，不再指向任何包）。
- 无法用「写文件内容」的方式改写别名；要改只能删掉重建成另一个重解析点。

别名由包清单 `AppxManifest.xml` 里的 `<uap5:AppExecutionAlias>` 与 `<Application Id="..." Executable="...">` 联合声明，安装包时由部署栈按清单创建别名对象。判读时两条要看同一份清单：

- `Application` 的 `Executable` 决定重解析点里那个可执行文件名；
- `AppExecutionAlias` 的 `Alias` 决定别名对象叫什么（`python.exe`、`wt.exe` 都在这一层）；
- 清单是**包里**的文件（`InstallLocation\AppxManifest.xml`），别名是**用户目录里**的对象——两者不一致就是伪造或残留的直接证据。

所以**别名的存在性来自包注册**，别名文件本身只是那份注册的一个门面。

### 解析顺序：PATH、别名、App Paths 三层

同一句 `python` 在不同调用方式下走不同层，这条差异是很多题的分歧点：

| 层 | 触发者 | 查找依据 | 典型失败表现 |
| --- | --- | --- | --- |
| PATH 搜索 | `CreateProcess`、cmd、大多数脚本宿主 | `PATH` 逐项拼名 | `ERROR_FILE_NOT_FOUND`（2） |
| 执行别名 | PATH 命中 `WindowsApps` 下的重解析点 | 重解析点 → 包族名 → AppX 注册 | 商店弹出、`9009`、`ERROR_FILE_NOT_FOUND` |
| App Paths | `ShellExecuteEx`（"运行"对话框、资源管理器双击、部分安装器） | `HKLM`/`HKCU` 的 `App Paths\<name>\` 的 `(Default)` | `ERROR_FILE_NOT_FOUND` 或 `ERROR_ELEVATION_REQUIRED`（740） |

要点：

- **`CreateProcess` 不查 App Paths**，`ShellExecuteEx` 才查；所以「双击能跑、脚本里跑不了」通常指向 App Paths 与 PATH 的差异。
- App Paths 同时读 `HKLM` 和 `HKCU`，`HKCU` 侧对普通用户可写——这是别名体系之外最便宜的劫持点。
- 商店提示（"应用安装程序"弹窗）是别名**指向的包不存在**时的兜底体验，不是别名被劫持的证据；两者必须靠包注册状态区分。

### 目录 ACL 与「可写」的真实含义

`%LOCALAPPDATA%\Microsoft\WindowsApps` 在用户配置目录下，**不等于**用户可写。默认权限形态：

- **所有者**：当前用户（因为路径在用户目录下）。
- **访问项**：`SYSTEM` 与 `Administrators` 完全控制；`Users`/`ALL APPLICATION PACKAGES` 拿到的是"读 + 执行"这类受限项；普通用户对目录内的别名对象**没有写权限**。
- **继承**：条目很少，通常看不到"用户目录默认继承"的那一套——部署栈在创建目录时把继承关掉了，这正是它区别于 `%APPDATA%` 的地方。

所以「能在该目录里放 exe」本身就是异常信号，来源只有几类：

1. **ACL 被改**（管理员或安装器的误配）：`icacls` 里出现 `Users:(F)` / `(M)` / `(W)`。
2. **目录被换成 junction**：路径仍叫 `WindowsApps`，实际落在用户可写目录，ACL 随目标生效。
3. **以 SYSTEM/TrustedInstaller 身份操作**：等于已拿到更高权限，这已不是"劫持"而是"提权后利用"。
4. **包安装流程**：只有部署栈自己（在管理员辅助下）才应当写入别名。

这条判断直接影响 CTF 出题的线索设计：**如果题面给了 `icacls` 输出，先看 `Users` 有没有写权限**；如果只给文件列表，"0 字节 + 无法写入"才是正常态，反过来"能改的 0 字节文件"就是被改过的证据。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 别名机制本身（0x8000001b 重解析点） | 仍然成立 | Windows 10 1709 至 Windows 11 25H2 未变；`wt.exe`、`winget.exe`、`python.exe` 仍是这类别名 |
| L2 直接写 `WindowsApps` 目录 | 窗口收窄 | 目录默认 ACL 不放行普通用户写入；只有 ACL 误配或以更高权限操作时才成立，2024 年后受管终端普遍加了目录监控 |
| L3 `HKCU` App Paths 劫持 | 仍然成立 | 用户级注册表始终可写，且 `ShellExecuteEx` 优先读用户配置；2023–2026 无收紧迹象 |
| L4 PATH 前置可写目录 | 仍然成立 | 依赖部署脚本把用户目录拼进 PATH，属于配置面而非系统面 |
| L5 手工构造别名指向任意 exe | 条件可用 | 可执行文件名可被改，但包族名要能对上已注册包；包不存在时退回商店兜底，需按 build 实测 |
| L6 已卸载包的残留别名 | 条件可用 | 卸载通常清理别名，但异常卸载会留下重解析点与注册键；此时解析失败会**回退到 PATH 下一项**，这正是可利用处 |

出题时若给「别名文件内容」，先解重解析点数据拿包族名，再拿包族名去比对 `Get-AppxPackage`；两边对不上就是伪造或残留。

### 取证面：三方对账（别名 / 包注册 / 启动记录）

- **别名线**：目录列表里 0 字节条目 + `fsutil reparsepoint query` 的标签与数据。
- **注册线**：`HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages\<包全名>`（包全名形如 `Name_Version_Arch__PublisherId`）。
- **包线**：`Get-AppxPackage <名字>` 的 `PackageFullName`、`InstallLocation`、`Status`。
- **启动线**：Sysmon 1 的 `Image`/`CommandLine`/`ParentImage`；AppX 部署相关事件在 `Microsoft-Windows-AppXDeploymentServer` 通道。
- **App Paths 线**：`HKLM`/`HKCU` 两处 `App Paths` 的子键与 `(Default)` 值，配合 `ShellExecuteEx` 的调用方（Sysmon 1 的父进程可判）。

三方（别名、包、启动）若只对上两方，基本可以定性为「残留」或「伪造」；三方全对上才是合法安装。

## 攻击链与解题流程

### Step 1 只读盘点：别名目录与解析结果

**目的**：确认机器上有哪些别名、它们是否指向真实包、以及命令实际解析到哪里。

**命令**：

```powershell
# 别名目录清单（只读）
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WindowsApps" -Force |
  Select-Object Name, Length, Attributes, LastWriteTime
# 命令解析来源
Get-Command python, python3, wt, winget -All -ErrorAction SilentlyContinue |
  Select-Object Name, CommandType, Source, Version
```

```powershell
# 只读：逐个别名解重解析点（fsutil 输出里看 Tag value 与 Print Name）
Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WindowsApps" -Force -Filter *.exe |
  ForEach-Object { "== $($_.Name)"; fsutil reparsepoint query $_.FullName 2>&1 }
```

**失败分支**：

- `fsutil` 报 `The file or directory is not a reparse point`：该条目是真实 exe（或已退化成 0 字节普通文件），不是别名。
- `Get-ChildItem` 报 `Access is denied`：目录 ACL 异常或当前会话不是该用户，换目标用户上下文再跑。
- `Get-Command` 什么都查不到：`WindowsApps` 不在 PATH 上（被 GPO 或安装脚本移除），此时别名机制对本会话无效。

### Step 2 判定劫持面：目录 ACL / PATH / App Paths

**目的**：在三条可能被劫持的路径里定位真正可用的那条。

**命令**：

```powershell
# 目录 ACL（是否能写）
icacls "$env:LOCALAPPDATA\Microsoft\WindowsApps"
# PATH 顺序与各项目的可写性
$env:PATH -split ';' | Where-Object { $_ } |
  ForEach-Object { "$_  -> " + (Test-Path $_ -PathType Container) }
# App Paths 两处注册表
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths' -ErrorAction SilentlyContinue |
  Select-Object PSChildName
Get-ChildItem 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths' -ErrorAction SilentlyContinue |
  ForEach-Object { "$($_.PSChildName) = " + (Get-ItemProperty $_.PSPath).'(default)' }
```

**失败分支**：

- `icacls` 全为 `RX`：目录不可写，别在这条路上耗时，转 App Paths 或 PATH。
- `HKCU` 下没有 `App Paths` 键：正常，`ShellExecuteEx` 会退回 `HKLM`；不代表不能劫持，只是还没有人建过。
- `Test-Path` 对某 PATH 项返回 `False`：该项是死路径，Windows 会跳过；但若后续被手工创建，解析顺序会变。

### Step 3 验证别名目标是否可被替换

**目的**：区分「别名指向的包还在」与「包已不在、只剩重解析点」，后者才是可利用的残留。

**命令**：

```powershell
# 只读：别名对应包是否还在
Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' |
  Select-Object Name, Version, InstallLocation, Status
# 只读：包仓库注册键
Get-ChildItem 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages' |
  Select-Object -First 5 PSChildName
```

**失败分支**：

- `Get-AppxPackage` 报 `0x80073D02`（包正在被使用）：换会话或重启后再查，别把它当成包损坏。
- 包存在但 `Status` 非 `Ok`：包注册半损坏，别名解析会失败，属残留态。
- 仓库键里包全名与 `Get-AppxPackage` 的 `PackageFullName` 不一致：说明有陈旧注册，按残留处理。

### Step 4 构造可复现的最小验证（不落地武器化字节）

**目的**：证明「同名解析被重定向」确实会生效，而不是只靠配置推断。

**命令**：

```powershell
# 最小验证：在可写目录放一个同名程序，把该目录前置到 PATH，检查解析结果
$probe = Join-Path $env:TEMP 'probe_path'
New-Item -ItemType Directory -Force $probe | Out-Null
Copy-Item "$env:SystemRoot\System32\cmd.exe" (Join-Path $probe 'probe.exe') -Force
$env:PATH = "$probe;$env:PATH"
Get-Command probe | Select-Object Name, Source, CommandType
```

```powershell
# 只读复核：确认真别名没被改动
fsutil reparsepoint query "$env:LOCALAPPDATA\Microsoft\WindowsApps\wt.exe" 2>&1 |
  Select-String 'Tag value'
```

**失败分支**：

- `Get-Command` 仍解析到别处：`PATHEXT` 缺 `.EXE`，或前置目录没生效（`$env:PATH` 只在当前会话有效）。
- 复制 `cmd.exe` 失败并报 `0x80070005`：目标目录受限，换 `%TEMP%` 下子目录。
- `wt.exe` 不在别名目录：该机器未装 Windows Terminal，改用 `winget.exe` 或 `python.exe` 验证同一机制。

### Step 5 落地取证与清理

**目的**：输出可写入报告的结论（哪一层被劫持、证据在哪、影响谁），并清理实验残留。

**命令**：

```powershell
# 取证快照（只读）：别名 + 包 + 注册三线
$wa = "$env:LOCALAPPDATA\Microsoft\WindowsApps"
Get-ChildItem $wa -Force -Filter *.exe | Select-Object Name, Length, LastWriteTime
Get-AppxPackage | Select-Object Name, PackageFullName, Status
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths" /s 2>&1
```

```powershell
# 清理实验残留
Remove-Item (Join-Path $env:TEMP 'probe_path') -Recurse -Force
```

**失败分支**：

- `reg query` 返回 `ERROR: The system was unable to find the specified registry key`：该层没有配置，结论写「未发现该层劫持」而不是「无劫持」。
- 取证时 `LastWriteTime` 全相同：目录被批量重建过（例如系统重置），时间线不可用，改以包注册键的 `LastWriteTime` 为准。
- 清理删不掉 0 字节别名：那是系统包的别名，普通用户无权删，属正常现象。

## 常见变体与绕过

### 变体 1：PATH 前置同名程序

不改任何别名，只在 PATH 更前的可写目录放同名 exe。检测差异：别名目录干净，破绽在 PATH 顺序与目录 ACL。

### 变体 2：HKCU App Paths 劫持

给 `python.exe` 之类名字建用户级 App Paths 指向任意路径。检测差异：只影响 `ShellExecuteEx` 路径（双击、"运行"框），命令行不受影响。

### 变体 3：残留别名 + PATH 回退

包被卸载但别名残留，解析失败后回退到 PATH 下一项。检测差异：`Get-AppxPackage` 查不到包，但别名文件还在，且真实命中来自后面某个目录。

### 变体 4：目录 junction 重定向

把整个 `WindowsApps` 目录换成指向用户目录的 junction。检测差异：`Get-Item $wa | Select LinkType, Target`；别名数据仍指向原包，但文件本体已在你控制之下。

### 变体 5：别名复制成普通文件

把别名 `Copy-Item` 到别处（退化成 0 字节普通 exe）。检测差异：新位置的文件 `Length=0` 且 `fsutil` 报不是重解析点。

### 变体 6：同名工具混用（python/python3/pip）

只劫持 `python3.exe` 而保留 `python.exe`，让「版本切换」看起来合理。检测差异：两个名字的解析来源不同（一个 WindowsApps、一个真实安装目录）。

### 变体 7：wt.exe 伪装终端

借用终端别名的合法性，把启动参数改成执行其它命令。检测差异：`wt.exe` 的 `CommandLine` 里出现 `;` 或多段子命令，父进程是脚本宿主。

### 变体 8：GPO/脚本重排 PATH

通过组策略或登录脚本把用户目录插到 PATH 前部。检测差异：`HKCU\Environment` 的 `Path` 与机器级 `Path` 拼接结果，配合策略注册表痕迹。

### 变体 9：商店兜底诱导

依赖「未安装 → 弹商店」的体验，诱导用户点安装。检测差异：别名合法、包不存在，证据在 AppX 部署事件与用户点击时间。

### 变体 10：别名名与 App Paths 名交叉

别名存在但 App Paths 指向别处，两条路径给出不同结果。检测差异：分别用 `Get-Command`（PATH 层）与 `ShellExecuteEx`（App Paths 层）复现，结果不一致即交叉劫持。

## 工具与脚本模板

1. **fsutil reparsepoint**：`query`/`delete`/`set`，读别名标签与数据的第一步。
2. **Get-ChildItem -Force**：别名目录里 0 字节条目的常规枚举。
3. **Get-Command -All**：看同一名字的多个解析来源与 `CommandType`。
4. **where.exe**：只走 PATH 层，用于和 `Get-Command` 的结果对照。
5. **icacls / accesschk**：判断目录与文件是否对普通用户可写。
6. **Get-AppxPackage / Get-AppxPackageManifest**：包是否存在、清单里声明了哪些别名。
7. **reg query / Get-ItemProperty**：`App Paths` 两处与 `Repository\Packages` 的读取。
8. **Sysmon 1**：`Image`、`CommandLine`、`ParentImage` 还原真实启动链。
9. **Process Monitor**：过滤 `Path` 含 `WindowsApps` 的 `CreateFile`，看重解析点被谁访问。
10. **Sigcheck**：对 WindowsApps 下"看起来像 exe"的对象查签名，能立刻暴露退化成普通文件的副本。
11. **Get-Item | Select LinkType, Target**：区分 junction/symlink 与重解析点。
12. **只读脚本**（PowerShell，解析别名并打印可见证据，不做写入）：

```powershell
# 只读：列出别名目录内的重解析点与 0 字节条目，并给出同名命令的解析来源
$wa = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps'
if (-not (Test-Path $wa)) { "no WindowsApps alias dir"; return }
Get-ChildItem $wa -Force -Filter *.exe -ErrorAction SilentlyContinue | ForEach-Object {
    $tag = ''
    try { $tag = (fsutil reparsepoint query $_.FullName 2>&1 | Select-String 'Tag value') -join '' } catch {}
    [pscustomobject]@{
        Name    = $_.Name
        Length  = $_.Length
        Tag     = if ($tag) { ($tag -split ':')[-1].Trim() } else { 'not-a-reparse-point' }
        Resolved= (Get-Command $_.BaseName -ErrorAction SilentlyContinue).Source
    }
} | Format-Table -AutoSize
```

> 脚本只读取目录、调用只读的 `fsutil reparsepoint query` 与 `Get-Command`，不创建、不删除、不改写任何别名。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把别名当符号链接 | `Get-Item` 看不到 `Target` | 标签是 `0x8000001b` 而非 `0xA000000C` | `fsutil reparsepoint query` 看 Tag value |
| 以为别名文件可写内容 | 写入报错或文件变空 | 重解析点没有可写数据区 | 写入后 `Length` 与标签变化 |
| 直连 `CreateProcess` 期望弹商店 | 返回 `ERROR_FILE_NOT_FOUND` | 别名解析依赖 shell/AppX 激活路径 | 分别在 cmd 与 `CreateProcess` 下复现对比 |
| 查 `Get-AppxPackage` 得空就断定无别名 | 结论与目录现状矛盾 | 包已卸载但别名残留 | 目录列表 + 重解析点数据 |
| 只看 `HKLM` 的 App Paths | 漏掉劫持 | `ShellExecuteEx` 同时读 `HKCU` | 两处都查，比对 `(default)` |
| 忘 `-Force` | 隐去部分条目 | 目录内有隐藏/系统属性对象 | `Get-ChildItem -Force` |
| 把商店弹窗当劫持证据 | 结论站不住 | 弹窗是包不存在时的兜底体验 | 用包注册状态区分，不看 UI |
| 复制别名后当"还在生效" | 目标程序不启动 | 复制退化为 0 字节普通文件 | `fsutil` 报非重解析点 |

## 进阶方向

- **重解析点数据格式**：在目标 build 上枚举字段边界，解释「版本/包族名/入口点/可执行名」四段在异常样本里的偏移差异。
- **AppX 激活路径**：从 `CreateProcess` 命中别名到 `AppXDeploymentServer` 拉起包，用 Procmon 画完整调用图。
- **残留态研究**：异常卸载（强杀部署服务、离线删包）留下的注册键与别名的组合，能形成哪些「解析回退」可利用面。
- **App Paths 与 UAC**：`ShellExecuteEx` 在 `740` 与自动提升之间的裁决差异，为何同一 App Paths 条目在不同 `level` 清单下行为不同。
- **CTF 出题**：给「别名目录列表 + 包注册快照 + PATH 字符串 + App Paths 导出」四份材料，要求判定劫持层与影响范围，把 0 字节与标签值做成唯一硬证据。

## 参考来源

1. [Microsoft Learn — Reparse Points](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points)（访问于 2026-12-14）
2. [Microsoft Learn — Application Registration（App Paths）](https://learn.microsoft.com/en-us/windows/win32/shell/app-registration)（访问于 2026-12-14）
3. [Microsoft Learn — ShellExecuteExW](https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shellexecuteexw)（访问于 2026-12-14）
4. [Microsoft Learn — Get-AppxPackage](https://learn.microsoft.com/en-us/powershell/module/appx/get-appxpackage)（访问于 2026-12-14）
5. [Microsoft Learn — Get-Command](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/get-command)（访问于 2026-12-14）
6. [MITRE ATT&CK — Hijack Execution Flow (T1574)](https://attack.mitre.org/techniques/T1574/)（访问于 2026-12-14）
7. [MITRE ATT&CK — Path Interception by PATH Environment Variable (T1574.007)](https://attack.mitre.org/techniques/T1574/007/)（访问于 2026-12-14）
8. [Microsoft Learn — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
