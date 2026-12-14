---
title: "CTF Misc - BITS NotifyCmdLine 回调执行"
categories: ["misc"]
topics: ["BITS", "notifycmdline", "持久化", "svchost", "qmgr 作业存储", "作业所有权"]
signals:
  - '注册表 BITS 配置键下出现 NotifyCmdLine / SetNotifyCommandLine 一类字符串值'
  - '作业 XML 中出现 <NotifyCmdLine><Command> 与 <NotifyFlags> 组合'
  - 'svchost.exe -k netsvcs 的直接子进程是 cmd.exe / powershell.exe / 非系统目录程序'
  - 'Microsoft-Windows-Bits-Client/Operational 中 59 或 60 之后紧跟同一秒内的进程创建记录'
  - '%ALLUSERSPROFILE%\Microsoft\Network\Downloader 下 qmgr*.dat 的 mtime 与大小增长，但无对应用户下载行为'
  - 'bitsadmin /list /allusers 显示 owner 为 SYSTEM 且 state 为 TRANSFERRED、notify 命令行非空的作业'
  - 'NotifyFlags 的 DWORD 值落在 0x1/0x2/0x3，而作业的字节传输量为 0'
  - 'Sysmon 3 记录到 svchost.exe 向非常规 HTTP 端点的连接，且该连接没有浏览器父链'
load_when: "加载本文的条件：题目给出 BITS 作业列表、qmgr 存储文件、Bits-Client 事件或 svchost 异常子进程，需要判断通知命令行是否构成持久化回调；或需要在受限权限下用 BITS 作业做定时执行与 SYSTEM 上下文切换时。"
---

# CTF Misc - BITS NotifyCmdLine 回调执行

> **适用版本**：Windows 7 SP1–Windows 11 25H2 / Server 2008 R2–2025；作业级通知命令需 BITS 1.5 及以上，BITS 1.2 及更早不支持（以 `bitsadmin` 文档为准）。
> **最后更新**：2026-12-14
> **覆盖**：BITS 作业模型、NotifyCmdLine/NotifyFlags 语义、qmgr 作业存储与所有权、svchost 宿主下的执行上下文、SYSTEM 注入变体与三线检测。
> **参考**：Microsoft BITS 文档与 `bitsadmin` 命令参考、MITRE ATT&CK T1197 与 DET0098、威胁情报厂商对 BITS 滥用的分析、DFIR 现场笔记。
> **边界**：与 `knowledge/misc-windows-lolbins.md` 的分工：它讲 `bitsadmin.exe` 等合法二进制被命令行滥用时的参数特征与进程树；本文讲作业本体（qmgr 存储、通知回调、所有权、服务上下文）这一数据面。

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

1. **注册表通知值**：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BITS` 下出现 `NotifyCmdLine`、`SetNotifyCommandLine` 一类字符串值；正常系统该键通常只剩 `MaxBandwidth`/`IdleLevel` 之类配置，字符串命令行本身就是异常。
2. **作业 XML 字段**：`bitsadmin /getnotifycmdline <job>` 或作业 XML 导出中出现 `<NotifyCmdLine><Command>`；同段落里 `<NotifyFlags>` 是十进制或十六进制整数，不是布尔值。
3. **进程树断口**：`svchost.exe -k netsvcs`（承载 BITS 服务）的直接子进程是 `cmd.exe`、`powershell.exe`、`rundll32.exe` 或用户目录下的可执行文件，且该 svchost 的 PID 与 `sc queryex bits` 报出的 PID 一致。
4. **事件相邻性**：`Microsoft-Windows-Bits-Client/Operational` 的 59（开始传输）或 60（停止传输）之后 1 秒内出现 4688/Sysmon 1 的进程创建，命令行与被下载文件无关。
5. **存储文件变化**：`%ALLUSERSPROFILE%\Microsoft\Network\Downloader\qmgr0.dat`、`qmgr1.dat` 的 mtime、大小在用户没有任何下载动作时发生变化；较新版本可能是 ESE 格式，需按 `BitsParser` 的支持情况判断。
6. **所有权错位**：`bitsadmin /list /allusers` 中作业 owner 为 `NT AUTHORITY\SYSTEM`，但创建时间点没有任何 SYSTEM 上下文的管理动作（补丁、驱动安装）。
7. **零传输 + 有回调**：作业 `BytesTransferred` 为 0、`State` 已是 `TRANSFERRED`/`ERROR`，说明传输是幌子，回调才是目的。
8. **NotifyFlags 语义可疑**：值等于 `0x2`（仅出错通知）或 `0x3`（传输+出错），配合一个必然失败的 URL（不存在的主机/403 路径），用"失败"稳定触发执行。
9. **网络侧映射**：Sysmon 3 中源进程是 `svchost.exe`、目标端口非 80/443 但走 HTTP 语义，且同时间段没有浏览器进程访问同一主机。
10. **残留时间线**：`Microsoft-Windows-Bits-Client/Operational` 的 3（作业创建）/4（作业修改）事件与注册表键 mtime 落在同一次登录会话内，但用户在该会话只做了浏览类操作。

## 核心知识点

### 作业模型：三条到达"执行"的路径

BITS 的作业对象是 `IBackgroundCopyJob`，执行回调只有三种落地方式，理解它们的差异是判题前提：

| 路径 | 配置位置 | 谁执行 | 文档化程度 |
| --- | --- | --- | --- |
| 作业内通知命令 | `IBackgroundCopyJob::SetNotifyCmdLine` / 作业 XML `<NotifyCmdLine>` | 作业 owner | Microsoft 文档化（BITS 1.5+） |
| `bitsadmin` 命令行 | `bitsadmin /setnotifycmdline <job> <program> [args]` | 作业 owner | 文档化 |
| 全局配置值 | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BITS` 下的命令行值 | 服务侧，按版本实现 | 未文档化，值名以实测为准 |

关键语义：**通知命令不是"下载完执行文件"，而是"由 BITS 服务在作业状态变化时用 CreateProcess 拉起一条命令行"**。因此落地文件可以完全不存在于作业的传输列表里，作业只负责"到期"。

### NotifyFlags 位语义与触发时机

`NotifyFlags` 是位掩码，来自 `bits.h` 的 `BG_JOB_NOTIFICATION_TYPE`：

- `0x0001` `BG_NOTIFY_JOB_TRANSFERRED`：整个作业传输完成。
- `0x0002` `BG_NOTIFY_JOB_ERROR`：作业进入错误态（`BG_JOB_STATE_ERROR` / `TRANSIENT_ERROR`）。
- `0x0004` `BG_NOTIFY_DISABLE`：关闭通知。
- `0x0008` `BG_NOTIFY_JOB_MODIFICATION`：作业被修改。
- `0x0010` `BG_NOTIFY_FILE_TRANSFERRED`：单个文件传输完成。

Microsoft 明确写了两条约束：**可以为"传输完成"和"出错"注册程序，不能为"作业修改"注册**；并且**程序在作业 owner 的用户上下文里执行**。这两条决定了 2024–2026 的实战形态：用 `0x2` 让一个必然失败的 URL 稳定触发；用 owner 决定落地身份（普通用户 → SYSTEM 需要另找入口，见变体 3）。

### 作业存储与所有权：qmgr 文件里有什么

作业队列由 BITS 服务的 queue manager 维护，落盘在 `%ALLUSERSPROFILE%\Microsoft\Network\Downloader\`：

- `qmgr0.dat` / `qmgr1.dat`：双缓冲的作业数据库，轮换写入；较新版本上服务端存储已换成 ESE 变体，字段布局随累积更新变化。
- 每个作业记录 owner SID、显示名、GUID、状态、传输列表、`NotifyCmdLine` 与 `NotifyFlags`。
- 作业是**按用户隔离**的：普通用户只能看到自己的作业，`/allusers` 需要管理员。

做题时的直接含义：拿到一份 `qmgr*.dat`，即使不知道完整二进制布局，也可以按 UTF-16 字符串切出 owner、URL、命令行；命令行是明文，且往往比 URL 更能说明意图。

### 服务上下文：svchost 承载与 SYSTEM 注入变体

BITS 服务（`bits`）寄宿在 `svchost.exe -k netsvcs`。通知命令由该宿主 `CreateProcess` 拉起，父进程因此是 svchost，而不是最初创建作业的进程——这是"命令行与父进程不匹配"的根因。

DEF CON 25 的 BITSInject 把这条链再推一步：本地管理员可以**把作业直接注入服务队列**（以 LocalSystem 为 owner），于是同一套回调在 SYSTEM 上下文执行。它不依赖内核漏洞，只依赖"管理员能写作业队列"这一事实，因此 2023 年后仍是提权/横向的常规选项之一。判题时要区分两种 owner：`/allusers` 列表出现 SYSTEM owner 且创建者不是可信安装器，基本可以判定为注入。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| 作业级 NotifyCmdLine | 仍然成立 | BITS 1.5 起的文档化能力，Windows 10/11 全系（含 24H2/25H2）与 Server 2016–2025 均可用 |
| 出错触发（NotifyFlags=0x2） | 仍然成立 | 用必失败 URL 做"定时器"，2023–2026 的样本里最常见；不依赖网络成功 |
| owner 上下文执行 | 仍然成立 | 通知程序在作业 owner 身份下运行，普通用户作业拿不到 SYSTEM |
| SYSTEM owner 注入 | 条件可用 | 需要本地管理员写服务队列；EDR 对"非安装器创建 SYSTEM owner 作业"有规则，2024 年后命中率上升 |
| 全局注册表通知值 | 窗口收窄 | 未文档化键，值名与生效条件随版本变化，2024 年后部分构建不再对无 owner 作业生效，以实测为准 |
| 长期存活作业 | 已失效 | 默认作业超时（`JobInactivityTimeout`，常见 90 天）与最大传输时间会清理；"一次写入永久驻留"的旧说法不成立 |
| 仅历史题 | 仅历史题 | 依赖 `bitsadmin /setnotifycmdline` 明文参数的旧题面仍会出现，但真实环境已有更隐蔽的 COM/XML 写法 |

判断口径：先确认作业 owner 与服务宿主 PID，再确认 `NotifyFlags` 是否包含"出错"位，最后看命令行是否指向已存在的落地文件——三步都成立才谈"当前窗口内可用"。

### 检测面：注册表、事件、文件三线

- **注册表**：全局键与 `HKLM\SYSTEM\CurrentControlSet\Services\BITS` 的参数值；键的 mtime 在 SYSTEM hive 里可查，写入主体靠 4657 审计（需预先给键设 SACL）。
- **事件**：`Microsoft-Windows-Bits-Client/Operational` 的 3/4（创建/修改）、59（开始传输）、60（停止传输）、61（停止且报错）；它们只描述传输，**不直接记录 notify 命令行**，必须与 4688/Sysmon 1 做时间对齐。
- **文件**：`qmgr*.dat` 的 mtime 与大小；`Downloader` 目录里 `*.tmp` 残留；落地文件与作业 URL 的不一致。
- **网络**：Sysmon 3 的源进程是 svchost，BITS 使用 `HTTP`/`HTTPS` 与 `SMB` 三类协议，端口与 UA 由服务决定。

## 攻击链与解题流程

### Step 1：枚举作业与通知配置

**目的**：在不改动系统的前提下，确认存在哪些作业、owner 是谁、是否带通知命令行。

**命令**：

```powershell
# 只读：作业清单（需管理员才能看到 /allusers）
bitsadmin /list /allusers /verbose
Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue |
  Select-Object JobId, DisplayName, Owner, JobState, TransferType
```

```powershell
# 只读：作业级通知命令行
bitsadmin /getnotifycmdline '<job display name>'
```

**失败分支**：

- `bitsadmin` 报 `0x80070005`（拒绝访问）：当前不是管理员，`/allusers` 不可用；改看当前用户队列，或从 `qmgr*.dat` 离线解析。
- `Get-BitsTransfer` 不存在： PowerShell 模块 `BitsTransfer` 未加载或系统过旧（BITS 1.2）；改用 `bitsadmin` 或 COM 接口。
- 报 `0x80070424`（服务不存在）：BITS 服务被禁用/删除；此时通知回调链已断，题目若仍要求执行，说明走的是别的分支。

### Step 2：定位作业存储与所有权

**目的**：把"作业存在"落到具体文件与 SID，建立可离线复核的证据。

**命令**：

```powershell
$store = Join-Path $env:ALLUSERSPROFILE 'Microsoft\Network\Downloader'
Get-ChildItem $store | Select-Object Name, Length, LastWriteTime
Get-Acl $store | Format-List
```

```powershell
# 只读：从存储里切 UTF-16 明文串，找命令行痕迹
$bytes = [IO.File]::ReadAllBytes("$store\qmgr0.dat")
$text  = [Text.Encoding]::Unicode.GetString($bytes)
[regex]::Matches($text, '[\x20-\x7E]{8,}') | ForEach-Object { $_.Value } |
  Select-String -Pattern 'cmd|powershell|\.exe|http'
```

**失败分支**：

- 文件被服务占用无法读取：`Copy-Item` 到临时目录再解析（共享读），不要停服务；停服务会产生 7036/7034 事件，破坏时间线。
- 切出的字符串全是乱码：该版本使用 ESE 页结构，UTF-16 连续段被打散；改用 `BitsParser` 之类专用解析器，或只依赖事件与注册表。
- 存储目录里只有 `qmgr0.dat` 没有 `qmgr1.dat`：队列较小，属正常；不要当成"文件被删"的证据。

### Step 3：构造一个带通知的最小作业（合法 API 路径）

**目的**：理解"作业 + 通知"的最小构成，便于在授权环境复现或判断题目给出的配置是否可执行。

**命令**：

```powershell
# 仅演示参数结构：先建作业、设通知、再决定是否 resume
$job = Start-BitsTransfer -DisplayName 'ctf-probe' -Source 'http://127.0.0.1:1/x' `
        -Destination "$env:TEMP\ctf-probe.bin" -Asynchronous
$job | Set-BitsTransfer -NotifyCmdLine 'C:\Windows\System32\cmd.exe', '/c whoami > %TEMP%\probe.txt'
$job | Resume-BitsTransfer -Asynchronous
```

```powershell
# 只读：核对写入结果（不 resume 就不会执行）
Get-BitsTransfer -Name 'ctf-probe' | Format-List DisplayName, JobState, @{n='Notify';e={$_.NotifyCmdLine}}
```

**失败分支**：

- `Set-BitsTransfer -NotifyCmdLine` 报参数不支持：该 cmdlet 的通知参数随 PowerShell 版本变化，改用 `bitsadmin /setnotifycmdline` 或 COM。
- 作业立即进入 `ERROR` 且 `NotifyCmdLine` 为空：`/setnotifycmdline` 在 BITS 1.2 上不可用（旧系统），换文档化的 COM 接口并检查返回 `HRESULT`。
- 命令写进去了但不执行：检查 `NotifyFlags` 是否被设为 `0x4`（`BG_NOTIFY_DISABLE`），以及作业是否真的进入了 `TRANSFERRED`/`ERROR` 终态。

### Step 4：把状态推到终态并观察触发点

**目的**：确认"触发"发生在哪一个状态跃迁上，从而把事件日志与进程创建对上。

**命令**：

```powershell
# 只读观察窗口：先开日志跟踪，再推进作业
Get-WinEvent -LogName 'Microsoft-Windows-Bits-Client/Operational' -MaxEvents 20 |
  Select-Object TimeCreated, Id, Message
```

```powershell
# 触发：让作业必然失败（目标端口关闭），命中 NotifyFlags 的 error 位
$job = Get-BitsTransfer -Name 'ctf-probe'
$job | Resume-BitsTransfer -Asynchronous
Start-Sleep -Seconds 5
Get-BitsTransfer -Name 'ctf-probe' | Format-List JobState, Error
```

**失败分支**：

- 作业停在 `CONNECTING`：BITS 自己会重试，最长可达数分钟；想快速进 `ERROR` 就用 `127.0.0.1:1` 这类立即拒绝的地址，或直接 `Complete-BitsTransfer` 走完成路径。
- 事件里只有 59 没有 60/61：传输被挂起，需 `Suspend`/`Resume` 或等超时；此时通知不会触发。
- 命令执行了但没留下文件：通知命令的 `%TEMP%` 是 owner 的临时目录，SYSTEM owner 落在 `C:\Windows\Temp`，不要按当前用户路径去找。

### Step 5：取证对账与清理

**目的**：把"注册表值 / 作业记录 / 事件 / 落地文件"四条线对齐，形成可复核结论。

**命令**：

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\BITS' -ErrorAction SilentlyContinue |
  Format-List
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Bits-Client/Operational'; Id=3,4,59,60,61} -MaxEvents 50 |
  Select-Object TimeCreated, Id, @{n='Msg';e={$_.Message.Substring(0,[Math]::Min(120,$_.Message.Length))}}
```

```powershell
# 只读：清理前后对比（清理动作本身要记录，不要静默删除）
bitsadmin /list /allusers
```

**失败分支**：

- 事件日志被清空：`Microsoft-Windows-Bits-Client/Operational` 默认容量小（常见 1 MB 级），滚动很快；改用 `qmgr*.dat` 与注册表 mtime 兜底，并明确说明"事件缺失不等于未发生"。
- 注册表键读不到：`HKLM\...\BITS` 键可能不存在（默认不创建），这不代表没有作业级通知——务必回到 Step 1 的作业级检查。
- 清理后仍反复触发：作业可能被多个 owner 各写了一份，`/allusers` 逐个 `bitsadmin /cancel`，并检查计划任务/启动项是否在重建作业。

## 常见变体与绕过

### 变体 1：出错位定时器

把 URL 指向必然 404/拒绝连接的地址，`NotifyFlags` 只留 `0x2`。传输必然失败，回调必然触发，不依赖"下载成功"，也不在磁盘上留大文件。

### 变体 2：零字节占位文件

作业传输列表里放一个 1 字节的本地/内网文件，使 `BytesTransferred` 看起来正常，掩蔽"没有真实下载"这一异常；检测上要靠 URL 与落地文件哈希不一致。

### 变体 3：SYSTEM owner 注入

管理员把作业写进服务队列（BITSInject 思路），owner 变为 LocalSystem，通知命令随 svchost 以 SYSTEM 执行；检测差异是"owner 与创建者身份不匹配"，而不是命令行本身。

### 变体 4：COM 直调绕过命令行

不调用 `bitsadmin.exe`，直接 `CoCreateInstance(CLSID_BackgroundCopyManager)` + `SetNotifyCmdLine`。差异：没有 `bitsadmin` 进程与命令行，只剩作业记录；检测转向 `qmgr` 存储与事件 3/4。

### 变体 5：作业 XML 预置

把 `<NotifyCmdLine>` 与 `<NotifyFlags>` 直接写进作业 XML 再导入（`bitsadmin /addfile` 之外的自定义导入路径）。差异：注册表与命令行都干净，只有 XML 与存储里带字段。

### 变体 6：借用系统已有作业

修改一个由 Windows Update/Store 创建的既有作业（改其通知命令行），而不是新建作业。差异：作业名与 owner 都"合法"，时间线里只有"修改"事件（4），没有"创建"事件（3）。

### 变体 7：延迟触发

配合 `NotifyFlags=0x1`（完成即触发）与一个慢速源，把执行点推到作业完成的那一刻，跨越 EDR 的短窗口关联；代价是作业长期处于 `TRANSFERRING`，`qmgr` 文件持续增长。

### 变体 8：SMB 源替代 HTTP

`\\host\share\file` 作为源，BITS 走 SMB 传输；差异是网络侧没有 HTTP UA，Sysmon 3 的目标端口是 445，容易被误判为普通文件共享访问。

### 变体 9：多作业分片

把同一次执行拆成多个作业，每个只负责一小段（下载、触发、清理），单个作业看起来都"无害"；检测必须按 GUID/时间窗聚合，而不是逐条判断。

### 变体 10：通知命令指向合法二进制

`NotifyCmdLine` 指向 `rundll32.exe`、`mshta.exe`、`regsvr32.exe` 等合法宿主，参数里才带载荷。差异：命令行主体在白名单里，命中点变成"合法宿主的异常参数"。

## 工具与脚本模板

1. **`bitsadmin.exe`**：`/list /allusers /verbose`、`/getnotifycmdline`、`/setnotifycmdline`、`/cancel`；参数以 `bitsadmin /?` 为准。
2. **`Get-BitsTransfer` / `Set-BitsTransfer`**：PowerShell `BitsTransfer` 模块，可读作业状态与通知配置；`-AllUsers` 需管理员。
3. **`BitsParser`**：离线解析 `qmgr*.dat`，输出作业 owner、URL、命令行；对 ESE 变体的支持程度以工具版本为准。
4. **Sysinternals Process Explorer / System Informer**：看 svchost 的 `-k` 分组、子进程与命令行，确认承载 BITS 的宿主 PID。
5. **Sysinternals Process Monitor**：过滤 `Path contains Downloader` 与 `Operation is Process Create`，补齐事件日志没有的文件写入顺序。
6. **Sysmon**：事件 1（进程创建）、3（网络连接）、7（映像加载）、11（文件创建）；`svchost.exe` 作父进程的 1 号事件是核心线索。
7. **事件查看器 / `Get-WinEvent`**：`Microsoft-Windows-Bits-Client/Operational` 的 3/4/59/60/61。
8. **Registry Explorer / RegRipper**：读 SYSTEM hive 里 `Services\BITS` 与 `CurrentVersion\BITS` 的 mtime、值类型。
9. **Autoruns**：`Options →Hide Signed Microsoft Entries` 后看 BITS 相关条目，但注意它不枚举作业级通知。
10. **Wireshark**：BITS 的 HTTP UA 与 `Content-Range` 分块特征，用于判定"是不是 BITS 在下载"。
11. **Volatility 3**：内存镜像里 `svcscan` 找 BITS 服务宿主，`cmdline` 找 svchost 子进程参数。
12. **只读核查脚本**（PowerShell，只读不改）：

```powershell
# 只读：汇总 BITS 全局配置、作业清单与存储文件时间，输出证据不做修改
$out = [ordered]@{}
$reg = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\BITS'
if (Test-Path $reg) {
    $out.GlobalValues = (Get-ItemProperty $reg).PSObject.Properties |
        Where-Object { $_.Name -notlike 'PS*' } |
        ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }
} else { $out.GlobalValues = 'key-absent' }

$store = Join-Path $env:ALLUSERSPROFILE 'Microsoft\Network\Downloader'
$out.StoreFiles = Get-ChildItem $store -ErrorAction SilentlyContinue |
    ForEach-Object { '{0} {1}B {2:o}' -f $_.Name, $_.Length, $_.LastWriteTime }

$out.Jobs = bitsadmin /list /allusers 2>$null | Select-String -Pattern 'Job ID|Display Name|Owner|State'
$out | ConvertTo-Json -Depth 3
```

> 脚本只读取注册表、目录元数据与 `bitsadmin` 的列表输出；不创建、不修改、不取消任何作业。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把 svchost 当父进程就判定异常 | 误报 Windows Update 触发的进程 | BITS 本来就由 svchost 拉起通知命令 | 对比作业 owner 与 `sc queryex bits` 的 PID |
| 只看 `NotifyCmdLine` 不看 `NotifyFlags` | 命令写好但从不执行 | `0x4` 关闭了通知，或不含 `0x1`/`0x2` | `bitsadmin /getnotifycmdline` + 作业 XML 双读 |
| 在 BITS 1.2 上找作业级通知 | `HRESULT 0x80070057` 或参数被忽略 | 该能力 1.5 才有 | `bitsadmin /util /version` 看版本 |
| 用 `-NotifyCmdLine` 覆盖已有通知 | 作业行为"突然正常" | 覆盖了样本写入的回调 | 先导出 XML 再改，保留原始值 |
| 以普通用户查 `/allusers` | `0x80070005` 后误判"无作业" | 权限不足，列表为空不等于不存在 | 提权或离线解析 `qmgr*.dat` |
| 用"无下载即无作业"判断 | 漏掉零传输作业 | 作业可以只用来触发回调 | 看 `NotifyFlags` 与 `State` 的组合 |
| 只查 HTTP 代理日志 | 漏掉 SMB 源 | BITS 支持 `\\host\share` | Sysmon 3 的 445 连接 + 源路径 |
| 事件日志看不到 60/61 就下结论 | 结论与存储文件矛盾 | Operational 日志容量小、滚动快 | 用 `qmgr` mtime 与进程创建时间兜底 |
| 清理时停 BITS 服务 | 时间线被 7036/7034 事件污染 | 停服务会写大量系统事件 | 先取证后清理，用 `bitsadmin /cancel` |

## 进阶方向

- **存储格式逆向**：对同一系统版本做"创建/修改/完成"三次快照，diff `qmgr*.dat`，定位 owner SID、GUID、`NotifyCmdLine` 的字段边界，做成可复用的解析器。
- **事件归因实验**：在 `NotifyFlags=0x1` 与 `0x2` 两种配置下各跑 20 次，统计 59/60/61 与进程创建的时间差分布，得到可写进检测规则的阈值。
- **SYSTEM 注入的权限边界**：验证写服务队列需要的最小权限组合（是否必须管理员，SYSTEM 能否由服务本身派生），以及 2024 后新增的服务队列校验。
- **与计划任务的耦合**：用 BITS 做"触发"，用任务计划做"重建"，观察两条持久化链互相修复时的事件指纹。
- **CTF 出题**：给一份 `qmgr0.dat` + 一段只到 59 的事件日志，要求选手解释"为什么下载没完成却执行了"。

## 参考来源

1. [bitsadmin setnotifycmdline — Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bitsadmin-setnotifycmdline)（访问于 2026-12-14）
2. [Registering to Execute a Program — BITS 文档](https://learn.microsoft.com/en-us/windows/win32/bits/registering-to-execute-a-program)（访问于 2026-12-14）
3. [ATT&CK T1197 BITS Jobs](https://attack.mitre.org/techniques/T1197)（访问于 2026-12-14）
4. [ATT&CK DET0098 BITS 作业检测策略](https://attack.mitre.org/detectionstrategies/DET0098)（访问于 2026-12-14）
5. [Attacker Use of Windows BITS — Google Cloud Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence/attacker-use-of-windows-background-intelligent-transfer-service)（访问于 2026-12-14）
6. [Persistence via BITS Job Notify Cmdline — Elastic Security](https://elastic.co/guide/en/security/8.18/persistence-via-bits-job-notify-cmdline.html)（访问于 2026-12-14）
7. [A BITS of a Problem: Investigating BITS Jobs — The DFIR Spot](https://thedfirspot.com/post/a-bits-of-a-problem-investigating-bits-jobs)（访问于 2026-12-14）
8. [BITS Jobs 取证工件 — windowsforensics.app](https://windowsforensics.app/en/artifacts/bits-jobs)（访问于 2026-12-14）
