---
title: "CTF Misc - 父进程、命令行与令牌伪造"
categories: ["misc"]
topics:
  - "PPID 伪造与 STARTUPINFOEX"
  - "UpdateProcThreadAttribute 属性表"
  - "NtCreateUserProcess 参数块"
  - "令牌窃取与 SeImpersonatePrivilege"
  - "完整性级别与 AppContainer"
  - "4688 与 Sysmon 1 父子链"
signals:
  - "Sysmon 1 的 ParentImage 为 explorer.exe 而 ParentCommandLine 为空或与该父进程历史不符"
  - "4688 的 Creator Process Name 指向一个已退出进程且 PID 已被复用"
  - "子进程的创建时间早于其 ParentProcessId 对应进程的启动时间"
  - "进程 PEB 中 CommandLine 的长度与实际参数不符或被截断"
  - "whoami /groups 显示 Mandatory Label 为 System 但父进程是普通用户态程序"
  - "同一父进程在 1 秒内创建多个非交互控制台进程"
  - "Process Explorer 中 PPID 显示为 <unknown> 或指向 Session 0 的服务"
  - "ETW-TI 记录的父 PID 与 PEB 中 ProcessParameters 的命令行不一致"
load_when: "需要让载荷看起来由合法父进程启动、判断 EDR 是否真的比对 PPID 与命令行，或看到父子链时间倒挂与令牌级别异常时加载"
---

# CTF Misc - 父进程、命令行与令牌伪造

> **适用版本**：Windows 10 1809–22H2、Windows 11 21H2–24H2；`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` 自 Vista 起存在，跨会话限制在 Win10 之后收紧
> **最后更新**：2026-12-13
> **覆盖**：PPID 伪造的 API 序列与令牌继承、NtCreateUserProcess 参数块、命令行伪造的时序窗口、完整性级别与 AppContainer、父子链一致性检测
> **参考**：微软进程与属性表文档、NtCreateUserProcess 逆向资料、Sysmon 1 字段定义、4688 事件文档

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

PPID 伪造的价值不在"骗过用户"，而在**骗过只看父子链的检测规则**：Office 不该启动 `cmd.exe`、`w3wp.exe` 不该启动 `powershell.exe`，这类规则在 EDR 里极其常见。伪造父进程就是让 `cmd.exe` 看起来由 `explorer.exe` 拉起。判断目标是否吃这一套，先看它采集的是"创建时快照"还是"运行时查询"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| Sysmon 1 的 `ParentImage` 与 `ParentCommandLine` 组合异常 | 父进程的命令行与该父进程的正常用途不符 | 对比同一父进程历史上的子进程集合 |
| `ParentProcessId` 对应进程的启动时间晚于子进程 | 时间倒挂，说明父 PID 是事后伪造或 PID 复用 | `Get-CimInstance Win32_Process` 取 CreationDate 对比 |
| 父进程已退出但子进程仍在 | PPID 指向的是已死进程，Sysmon 会显示 `<unknown>` | 检查 `InheritedFromUniqueProcessId` 与进程表是否可解析 |
| 进程令牌的 Integrity Level 为 System 但父进程是 Medium | 令牌不是继承来的，而是伪造/窃取 | `whoami /groups` 看 Mandatory Label，`Get-Process -IncludeUserName` 对照 |
| 命令行里出现与 ImagePath 不一致的解释器路径 | 参数块被手工改过 | 用 `NtQueryInformationProcess(ProcessCommandLineInformation)` 读内核侧副本比对 |
| 4688 的 `Creator Process Name` 为空或为 `-` | 创建者进程在事件写入前已退出 | 与 Sysmon 1 的 `ParentImage` 交叉验证 |
| 短时间内多个子进程的 PPID 都指向同一个非交互服务 | 批量化伪造，父进程本身不产生交互 | 看父进程的会话 ID 与桌面归属 |
| ETW-TI 中出现 `NtCreateUserProcess` 且父 PID 与 PEB 不符 | 内核侧与用户态视图不一致，典型的参数伪造 | 拉 ETW-TI 原始事件，比对 `ProcessParameters` |

Triage 的关键是**先确定对方读的是哪份数据**：内核通知回调里拿到的是创建瞬间的 `CommandLine`，而事后读 PEB 拿到的是可以被改写的副本。两者不一致本身就是最强的检测信号。

## 核心知识点

### PPID 伪造的 API 序列

标准写法是扩展启动信息，四步不能少：

```c
STARTUPINFOEXW si = {0};
si.StartupInfo.cb = sizeof(si);
SIZE_T size = 0;
InitializeProcThreadAttributeList(NULL, 1, 0, &size);      // 第一次只为拿大小
si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, size);
InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
UpdateProcThreadAttribute(si.lpAttributeList, 0,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,                  // 0x00020001
    &hParent, sizeof(HANDLE), NULL, NULL);
CreateProcessW(NULL, cmdline, NULL, NULL, FALSE,
    EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
    NULL, NULL, &si.StartupInfo, &pi);
```

`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` 的值是 `0x00020001`，由 `ProcThreadAttributeValue(1, FALSE, TRUE, FALSE)` 展开而来：低 16 位是属性号 1，`0x00020000` 是 `PROC_THREAD_ATTRIBUTE_INPUT` 位，表示该属性是"输入"语义。写错成 `0x00020002` 会直接失败。

语义上有两个必须记住的点：

1. **父进程句柄需要 `PROCESS_CREATE_PROCESS` 权限**。对同 IL 的进程，管理员能拿到；对 PPL 进程（如 `lsass.exe` 受保护时）拿不到，`UpdateProcThreadAttribute` 返回 `ERROR_ACCESS_DENIED (5)`。
2. **子进程默认继承父进程的主令牌**。把父进程设为 `winlogon.exe` 或 `services.exe`，子进程就是 SYSTEM；这也是 PPID 伪造顺带完成提权的原因。若调用者缺少分配主令牌的能力，`CreateProcess` 返回 `ERROR_ACCESS_DENIED`，此时改用 `CreateProcessWithTokenW` 显式传令牌。

跨会话是硬限制：父进程与子进程必须在同一 Session。从 Session 1 的交互进程指定 Session 0 的 `services.exe` 作父进程，会得到 `ERROR_ACCESS_DENIED` 而不是"创建成功但父进程错乱"。Windows 10 1809 之后对跨完整性级别的父进程指定也更严格，低 IL 进程指定高 IL 父进程通常直接失败。

### NtCreateUserProcess 与参数块

`CreateProcess` 只是壳，真正的实现在 `NtCreateUserProcess`，它接收一个 `PS_ATTRIBUTE_LIST`，其中 `PsAttributeParentProcess = 0`、`PsAttributeToken = 2`、`PsAttributeImageName = 5`、`PsAttributeMitigationOptions = 15`。直接调用它能做到 `CreateProcess` 做不到的两件事：**父 PID 与令牌分别指定**，以及**命令行与 ImagePathName 不一致**。

进程参数块 `RTL_USER_PROCESS_PARAMETERS` 由内核复制进新进程地址空间，`PEB+0x20`（x64）指向它，关键字段偏移：

| 字段 | x64 偏移 | 说明 |
| --- | --- | --- |
| `ImagePathName` | `+0x60` | `UNICODE_STRING`，映像的完整路径 |
| `CommandLine` | `+0x70` | `UNICODE_STRING`，命令行原文 |
| `CurrentDirectory` | `+0x38` | `CURDIR`，含 `DosPath` 与句柄 |
| `Environment` | `+0x80` | 环境块指针 |
| `WindowTitle` | `+0x90` | 窗口标题，可为空 |

`UNICODE_STRING` 本身是 `{USHORT Length; USHORT MaximumLength; PWSTR Buffer;}`，长度以字节计且不含结尾 NUL——伪造时长度算错会导致进程启动后命令行被截断，这是最常见的翻车点。

内核**不校验** `CommandLine` 与 `ImagePathName` 的一致性。也就是说，你可以让映像路径是 `C:\Windows\System32\cmd.exe`，而命令行文本写成一段完全无关的内容；解析命令行的 `cmd.exe` 会按自己的规则重新解析，而记录日志的一方看到的是参数块里的原文。这个缝隙就是命令行伪造的全部空间。

### 令牌：复制、窃取与完整性级别

拿到目标进程的令牌有两条路，差别在权限与痕迹：

```text
路径 A（句柄复制）:
  OpenProcess(PROCESS_QUERY_INFORMATION, pid) -> OpenProcessToken(TOKEN_DUPLICATE)
  -> DuplicateTokenEx(TokenPrimary) -> CreateProcessWithTokenW(hToken, LOGON_WITH_PROFILE)

路径 B（直接写入新进程）:
  NtCreateUserProcess 的 PsAttributeToken 传入复制出的主令牌
```

`CreateProcessWithTokenW` 需要 `SeImpersonatePrivilege`，服务账户（`NT AUTHORITY\SYSTEM`、`NETWORK SERVICE`、IIS 应用池）默认持有；普通管理员令牌没有这一项，所以"管理员 → SYSTEM"通常要先落到一个有该特权的服务上下文。`CreateProcessAsUser` 则需要 `SeAssignPrimaryTokenPrivilege` 与 `SeIncreaseQuotaPrivilege`，比前者更少见。

完整性级别是另一维，和用户身份正交。令牌里的 `TOKEN_MANDATORY_LABEL` 指向一个 IL SID：

| IL | SID | 典型进程 |
| --- | --- | --- |
| System | `S-1-16-16384` | `winlogon.exe`、`services.exe` |
| High | `S-1-16-12288` | 提权后的 `cmd.exe` |
| Medium | `S-1-16-8192` | 普通用户进程 |
| Low | `S-1-16-4096` | IE 保护模式、沙箱 |
| Untrusted | `S-1-16-0` | 受限令牌 |

降低 IL 只需 `SetTokenInformation(TokenIntegrityLevel)` 并写入目标 SID；**提高 IL 需要 `SeTcbPrivilege`**，普通管理员做不到。所以"伪造一个 High IL 的子进程"实际上是从 High 父进程继承，而不是自己抬高——理解这一点能避免写出永远返回 `ERROR_ACCESS_DENIED` 的代码。

AppContainer 是第三种形态：通过 `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`（`0x00020009`）传入 `SECURITY_CAPABILITIES`，进程获得低 IL + 低盒（lowbox）令牌，只能访问显式授权的资源。它常被用来模拟浏览器渲染进程，也是检测侧判定"沙箱逃逸尝试"的锚点。

### 命令行伪造的时序窗口

命令行有两个副本，理解它们的生命周期就理解了检测与绕过：

- **创建瞬间的副本**：`NtCreateUserProcess` 把 `RTL_USER_PROCESS_PARAMETERS` 复制进新进程，同时在 `EPROCESS->SeAuditProcessCreationInfo.ImageFileName` 记下映像路径。Sysmon 的 1 号事件、4688 的 `Process Command Line` 都来自这个瞬间——Sysmon 是在 `PsSetCreateProcessNotifyRoutineEx` 回调里读 `CreateInfo->CommandLine`，此时进程还没跑第一条指令。
- **运行期的副本**：`PEB->ProcessParameters->CommandLine`，位于子进程用户态内存。父进程若有 `PROCESS_VM_WRITE`，可以在 `CREATE_SUSPENDED` 状态下改写它，再 `ResumeThread`。

由此得出三条实践结论：

1. 用 `CreateProcess` 传一个"干净"的命令行、挂起、改 PEB、再恢复，只能骗过**事后读 PEB** 的采集器；Sysmon 与 4688 已经在创建瞬间记下了干净版本，反而更"干净"——如果攻击者本意是隐藏恶意参数，这条路对内核通知型 EDR 完全无效。
2. 反过来，用 `NtCreateUserProcess` 直接传入恶意命令行、但让 `ImagePathName` 指向合法程序，则内核通知里记录的就是恶意命令行——这条路骗不过 Sysmon，只能骗"只看映像路径"的规则。
3. 真正的对抗点是**让两份副本都说谎**：创建时用合法命令行，运行期在程序解析参数之前改 PEB。窗口极窄（从 `ResumeThread` 到目标进程读参数），只能对"启动后延迟解析"的程序生效。

David Wells 在 2021 年公开的 process argument spoofing 就是把第 1 条与第 3 条组合：先以合法参数创建挂起进程，改写 `CommandLine.Buffer` 指向一段新字符串，再恢复。它对依赖 PEB 的采集有效，对 Sysmon 无效——这也是为什么很多"命令行伪造"在实验室有效、在装了 Sysmon 的机器上立刻暴露。

### 一致性破绽：检测方怎么串起来

单看任何一个字段都可能被伪造，但**四份数据必须互相自洽**，伪造往往只能改其中一两份：

| 数据源 | 内容 | 伪造难度 |
| --- | --- | --- |
| `EPROCESS.InheritedFromUniqueProcessId` | 父 PID | 可伪造（PARENT_PROCESS） |
| `EPROCESS.SeAuditProcessCreationInfo.ImageFileName` | 创建时的映像路径 | 需内核权限 |
| `PEB->ProcessParameters->CommandLine` | 命令行 | 可改写（需 PROCESS_VM_WRITE） |
| ETW-TI / 内核回调快照 | 创建瞬间的父子与命令行 | 不可改写（已落盘） |

四条一致性规则最常被用于告警：

- **时间序**：父进程启动时间必须早于子进程。Sysmon 不带启动时间，但 EDR 会用 `PsGetProcessCreateTimeQuadPart` 拉父进程创建时间做比较；PPID 指向一个"后来的进程"（PID 复用）会立刻暴露。
- **会话一致**：父子必须同 Session。父进程在 Session 0、子进程在 Session 1，说明父 PID 是伪造的。
- **令牌一致**：子进程令牌的 IL 不能高于父进程（除显式提权路径）。System IL 的子进程配 Medium IL 的父进程是典型矛盾。
- **命令行一致**：`CommandLine` 的第一段应当能解析到 `ImagePathName` 指向的映像，或至少是同一目录下的相对名。`ImagePathName=C:\Windows\System32\cmd.exe` 而命令行首段是 `C:\Users\Public\a.exe`，属于硬矛盾。

### 检测侧：Sysmon 1、4688 与 ETW-TI

- **Sysmon 1（ProcessCreate）**：字段 `Image`、`CommandLine`、`ParentImage`、`ParentCommandLine`、`ParentProcessId`、`ProcessId`、`User`、`IntegrityLevel`、`CurrentDirectory`、`OriginalFileName`、`Hashes`。父进程已被回收时 `ParentImage` 显示为空或 `<unknown>`，这是最直接的伪造痕迹。
- **4688（Security）**：需开启"审核进程创建"与"在审核事件中包含命令行"。字段含 `Creator Process Name`、`Creator Process ID`、`Process Command Line`、`Token Elevation Type`、`Mandatory Label`。`Creator Process Name` 为 `-` 表示创建者已退出。
- **ETW-TI**：provider `Microsoft-Windows-Threat-Intelligence`，GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`，仅 PPL 消费者可订阅。它记录内核侧的进程/内存操作，进程创建相关事件带父 PID 与映像名，属于"事后无法篡改"的一层。
- **Defender ASR**：`Block process creations originating from PSExec and WMI commands`（GUID `d1e49aac-8f56-4280-b9ba-993a6d77406c`）与 `Block Office applications from creating child processes`（`d4f940ab-401b-4efc-aadc-ad5f3c50688a`）都是父子链规则，PPID 伪造正是为了绕它们；但 ASR 在部分版本上会同时校验发起者令牌，单改 PPID 不够。
- **进程树重建**：把 Sysmon 1 与 5（Terminate）、Sysmon 3（NetworkConnect）按 PID 关联，能看到"子进程脱离父进程存活"的形态，这是纯 PID 字段无法隐藏的。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` 的属性编码、`NtCreateUserProcess` 的 `PS_ATTRIBUTE_LIST`、令牌与完整性级别模型）｜L2 实现/库层（kernel32 的 `CreateProcessW`/`CreateProcessWithTokenW`、`NtQueryInformationProcess` 的类号、Sysmon 与 ETW-TI 字段）｜L3 工具/环境层（会话隔离、PPL、ASR、24H2 的默认缓解）｜L4 题型/出题层（父子链伪造题在 CTF 里是否还作为主线）。
- **L1｜`PARENT_PROCESS` 属性语义**：仍然成立。`0x00020001`（属性号 1 加 `PROC_THREAD_ATTRIBUTE_INPUT` 位）的编码自 Vista 起未变，Win11 24H2 仍按同一路径解析，漏 `EXTENDED_STARTUPINFO_PRESENT` 则属性表被整体忽略；写成 `0x00020002` 或漏设 `si.cb` 会得到 `87`，这两个仍是最高频的失败点。
- **L1｜PPID 伪造顺带提权（令牌继承）**：条件可用。子进程默认继承被指定父进程的主令牌，把父进程设为 `winlogon.exe`/`services.exe` 就能拿 SYSTEM，前提是能对该父进程拿到 `PROCESS_CREATE_PROCESS`；PPL 进程（`lsass.exe` 默认 `RunAsPPL`）在 2023 年后的默认配置上直接 `ERROR_ACCESS_DENIED`，可用面比正文写作时更窄。
- **L3｜跨会话与跨完整性限制**：窗口收窄。父子必须在同一 Session，Win10 1809 之后低 IL 指定高 IL 父进程通常直接失败，跨会话得到的是 `ERROR_ACCESS_DENIED` 而不是"创建成功但父进程错乱"；在 Session 0 的服务里做这件事前先用 `ProcessIdToSessionId` 比对目标会话。
- **L2｜命令行两份副本的对抗**：条件可用但方向变了。创建瞬间的副本（`PsSetCreateProcessNotifyRoutineEx` 拿到的 `CreateInfo->CommandLine`，Sysmon 1 与 4688 的来源）不可改写，PEB 里的 `CommandLine` 可被 `PROCESS_VM_WRITE` 改写；所以"挂起→改 PEB→恢复"只能骗事后读 PEB 的采集器，2021 年公开的 process argument spoofing 在装了 Sysmon 的机器上依旧立刻暴露。
- **L2｜`NtCreateUserProcess` 的独立参数指定**：仍然成立。`PsAttributeParentProcess`/`PsAttributeToken`/`PsAttributeImageName` 让父 PID、令牌与映像路径三者解耦，内核不校验 `CommandLine` 与 `ImagePathName` 的一致性，这条缝隙 2023–2026 未封；代价是实现复杂、`PS_ATTRIBUTE_NUM` 随 build 扩展，编号硬编码会踩坑。
- **L3｜4688 命令行审计的默认状态**：条件可用。4688 需要先开"审核进程创建"与"在审核事件中包含命令行"，默认关闭的机器上 `Creator Process Name` 与 `Process Command Line` 都是空的，此时父子链结论只剩 Sysmon；反过来在开了审计的环境里，`Creator Process Name` 为 `-` 就是"创建者已退出"的硬信号。
- **L2｜ETW-TI 的不可篡改性**：条件可用。`Microsoft-Windows-Threat-Intelligence`（`{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）只对 PPL 与签名消费者开放，进程与内存类事件带内核侧父 PID 与映像名，是"事后无法改写"的一层；拿不到订阅权限时不要假设这层不存在，EDR 侧通常已经在用。
- **L3｜ASR 父子链规则**：条件可用。`Block process creations originating from PSExec and WMI commands` 与 `Block Office applications from creating child processes` 两条 GUID 规则在 2023–2026 仍在，PPID 伪造正是为绕它们；但部分版本会同时校验发起者令牌，只改 PPID 不够这一点在 24H2 上更明显。
- **L4｜题型迁移**：条件可用。这类题 2023 年后更常以"给一份 Sysmon/4688 日志判断哪条父子链是伪造的"出现，而不是让你现场写注入器；正文 Step 3–Step 5 的"创建后从外部校验四份数据"最贴近出题意图，变体里"只伪造 PPID 不继承令牌"是当前成本最低的一种。
- **验证**：用 `Get-CimInstance Win32_Process -Filter "ProcessId=<child>"` 取 `ParentProcessId` 与 `CreationDate`，与该父进程的 `CreationDate` 比较确认时间不倒挂；再 `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 50` 过滤事件 1，看 `ParentImage` 是否可解析（显示 `<unknown>` 即伪造痕迹）；两步在任意 19045/22631/26100 上可复现。

## 攻击链与解题流程

### Step 1 侦察父进程与令牌面

**目的**：找出同会话、同 IL、可被指定为父进程的候选，同时确认自己是否有 `SeImpersonatePrivilege`。

**命令**：

```powershell
whoami /priv
whoami /groups | Select-String "Mandatory Label"
Get-CimInstance Win32_Process |
  Select-Object ProcessId, ParentProcessId, Name, CreationDate, SessionId |
  Sort-Object CreationDate -Descending | Select-Object -First 25
Get-Process -IncludeUserName | Where-Object SessionId -eq (Get-Process -Id $PID).SessionId |
  Select-Object Id, ProcessName, UserName | Select-Object -First 15
```

**失败分支**：`whoami /priv` 里没有 `SeImpersonatePrivilege` 且目标需要 SYSTEM，说明当前上下文不足以复制 SYSTEM 令牌，先找服务账户落地；`Win32_Process` 查不到 `SessionId` 说明 WMI 被裁剪，改用 `Get-Process | Select Id,SessionId`。

### Step 2 构造扩展启动信息

**目的**：把父进程句柄写进属性表，并确认属性值正确（`0x00020001`），避免低级错误。

**命令**：

```powershell
# 最小验证：确认目标父进程可打开，且我们能拿到 PROCESS_CREATE_PROCESS
$sig = @"
using System; using System.Runtime.InteropServices;
public class P {
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr h);
}
"@
Add-Type $sig
$h = [P]::OpenProcess(0x0080, $false, (Get-Process explorer).Id)  # PROCESS_CREATE_PROCESS
if ($h -eq [IntPtr]::Zero) { "open failed: $([ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)" }
else { "parent handle ok"; [P]::CloseHandle($h) }
```

**失败分支**：`OpenProcess` 失败并报"拒绝访问"，说明目标父进程受保护（PPL）或跨会话，换同会话的普通进程；句柄成功但后续 `UpdateProcThreadAttribute` 失败，检查属性值是否为 `0x00020001` 以及 `cb` 是否设为 `sizeof(STARTUPINFOEXW)`。

### Step 3 创建并校验父子关系

**目的**：产出一个 PPID 正确的进程，并从外部视角验证四份数据是否自洽。

**命令**：

```powershell
$child = Start-Process -FilePath "C:\Windows\System32\cmd.exe" -ArgumentList "/c timeout /t 30" -PassThru
Start-Sleep -Milliseconds 300
$c = Get-CimInstance Win32_Process -Filter "ProcessId=$($child.Id)"
"child=$($c.ProcessId) ppid=$($c.ParentProcessId) name=$($c.Name)"
(Get-CimInstance Win32_Process -Filter "ProcessId=$($c.ParentProcessId)").CreationDate
# 与子进程创建时间对比：父必须更早
$c.CreationDate
```

**失败分支**：`ParentProcessId` 显示 `0` 或 `4`，说明父进程已退出、PID 被回收，`Win32_Process` 无法解析——这本身就是要避免的破绽；`CreationDate` 比子进程晚，说明 PID 复用，换一个存活稳定的父进程。

### Step 4 命令行与映像路径对齐（或有意错位）

**目的**：明确这一步要骗谁：让内核通知看到合法命令行，还是让 PEB 读者看到合法命令行。两者的实现完全不同。

**命令**：

```powershell
# 读内核侧命令行（需要 PROCESS_QUERY_LIMITED_INFORMATION + SeDebugPrivilege）
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Text;
public class Q {
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr buf, int len, out int ret);
}
"@
$p = Get-Process -Name cmd | Select-Object -First 1
$buf = [Runtime.InteropServices.Marshal]::AllocHGlobal(4096)
$ret = 0
$st = [Q]::NtQueryInformationProcess($p.Handle, 60, $buf, 4096, [ref]$ret)  # ProcessCommandLineInformation
"status=0x{0:X8} len={1}" -f $st, $ret
# 解析 UNICODE_STRING 后与 Get-CimInstance 的 CommandLine 对比
```

**失败分支**：`0xC000000D` 表示参数/类号不对，确认 `ProcessCommandLineInformation=60` 且缓冲区够大；`0xC0000022` 表示缺 `PROCESS_QUERY_LIMITED_INFORMATION`，换句柄权限重开；两边读到的字符串不同，说明 PEB 已被改写，这正是要观察的现象。

### Step 5 检测侧核对与收尾

**目的**：确认动作在 Sysmon/4688 里留下什么，判断这条链是否可用，并清理测试进程。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 200 |
  Where-Object Id -eq 1 |
  Where-Object { $_.Message -match "cmd.exe" } |
  Select-Object -First 5 TimeCreated, Message | Format-List
wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:5 /rd:true /f:text |
  Select-String "Creator Process|Process Command Line"
Get-Process cmd -ErrorAction SilentlyContinue | Where-Object { $_.StartTime -gt (Get-Date).AddMinutes(-5) } |
  Stop-Process -Force
```

**失败分支**：Sysmon 日志不存在说明未安装或服务未运行，改用 4688（需先开审核策略）；两者都为空说明日志被清或转发到远端，转去核对 EDR 控制台；清理时误杀系统 `cmd.exe` 不影响系统，但要确认没有残留的挂起进程占着句柄。

## 常见变体与绕过

1. **PPID 伪造 + 令牌继承** → 适用条件：能打开 SYSTEM 父进程句柄；差异是顺带完成提权，但子进程 IL 变化会被 4688 的 `Mandatory Label` 记录。
2. **只伪造 PPID 不继承令牌** → 适用条件：只需要骗父子链规则；差异是保持原 IL，行为更"安静"，但父子链与令牌的矛盾成为新破绽。
3. **`NtCreateUserProcess` 直调** → 适用条件：需要父 PID 与令牌解耦；差异是能绕过 `CreateProcess` 的参数校验，但实现复杂、易崩。
4. **命令行伪造（PEB 改写）** → 适用条件：目标 EDR 事后读 PEB 且不比对内核快照；差异是只影响运行期视图，Sysmon 记录不变。
5. **映像路径与命令行错位** → 适用条件：检测只看 `ImagePathName`；差异是内核通知里就会看到矛盾，风险比第 4 条高。
6. **父进程选 `RuntimeBroker.exe`/`svchost.exe` 等高频宿主** → 适用条件：需要融入正常噪声；差异是这类父进程的子进程集合本身很杂，规则更难写，但异常命令行仍会暴露。
7. **跨会话伪造** → 适用条件：攻击者已在 Session 0；差异是被父进程必须在同会话，实际只在服务到服务之间可行。
8. **结合 AppContainer** → 适用条件：需要模拟浏览器渲染进程；差异是必须提供 `SECURITY_CAPABILITIES` 与 package SID，权限更低但更像合法沙箱进程。
9. **延迟恢复（`CREATE_SUSPENDED` + 改写 + Resume）** → 适用条件：需要精确控制首条指令前的内存状态；差异是时间窗口极短，且挂起进程本身会被 EDR 以"长时间挂起"标记。

## 工具与脚本模板

| 工具 | 用途 | 关键参数或用法 |
| --- | --- | --- |
| System Informer | 看 PPID、令牌、IL、句柄 | 进程属性 → Token/Security 页 |
| Process Explorer | 快速核对父子链与签名 | 打开 `Command Line` 列，`Verify` 签名 |
| `Get-CimInstance Win32_Process` | 脚本化取 PPID 与创建时间 | `Select ProcessId,ParentProcessId,CreationDate` |
| Sysmon | 采集 1/5/11 事件 | 配置 `ProcessCreate` 含 `ParentCommandLine` |
| Process Monitor | 观察进程创建与令牌操作 | 过滤 `Process and Thread` + `CreateProcess` |
| API Monitor | 抓 `CreateProcess`/`NtCreateUserProcess` 参数 | 挂 `kernel32`/`ntdll` API |
| NtObjectManager | 枚举/复制令牌、查 IL | `Get-NtToken`、`Get-NtProcess` |
| WinDbg | 看 `EPROCESS`/`PEB` 字段 | `dt nt!_EPROCESS InheritedFromUniqueProcessId` |
| x64dbg | 断在 `CreateProcessW` 看属性表 | 断点后检查 `lpStartupInfo` 指向的 EX 结构 |
| `whoami /priv /groups` | 当前特权与 IL | `/all` 显示完整组列表 |
| Seatbelt | 主机枚举（含令牌/特权） | `Seatbelt.exe -group=system` |
| `Get-AuthenticodeSignature` | 校验父进程签名可信度 | 与 `ParentImage` 路径组合判断 |

下面脚本用 P/Invoke 完整演示 `STARTUPINFOEX` + `PARENT_PROCESS`：参数是父 PID 与要执行的命令行，输出子进程真实 PPID，供你验证伪造是否生效。

```powershell
# Invoke-PpidSpawn.ps1 -ParentPid <pid> -CommandLine "C:\Windows\System32\cmd.exe /c whoami"
param([int]$ParentPid = 0, [string]$CommandLine = "C:\Windows\System32\cmd.exe /c whoami")
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public class Spawn {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct STARTUPINFO { public int cb; public string r; public string d; public string t;
    public int x; public int y; public int xs; public int ys; public int xc; public int yc;
    public int fill; public int flags; public short show; public short r2; public IntPtr r3;
    public IntPtr inH; public IntPtr outH; public IntPtr errH; }
  [StructLayout(LayoutKind.Sequential)]
  public struct STARTUPINFOEX { public STARTUPINFO si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)]
  public struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int pid; public int tid; }
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr l, int n, int f, ref IntPtr s);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr l, uint f, IntPtr a, ref IntPtr v, IntPtr s, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inherit,
    uint flags, IntPtr env, string dir, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
  public static string Run(int parentPid, string cmd) {
    IntPtr hParent = OpenProcess(0x0080, false, parentPid);   // PROCESS_CREATE_PROCESS
    if (hParent == IntPtr.Zero) return "open parent failed: " + Marshal.GetLastWin32Error();
    IntPtr size = IntPtr.Zero;
    InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    IntPtr list = Marshal.AllocHGlobal(size);
    if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) return "init list failed: " + Marshal.GetLastWin32Error();
    if (!UpdateProcThreadAttribute(list, 0, (IntPtr)0x00020001, ref hParent, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
      return "update attr failed: " + Marshal.GetLastWin32Error();
    STARTUPINFOEX si = new STARTUPINFOEX();
    si.si.cb = Marshal.SizeOf(si);
    si.attrs = list;
    PROCESS_INFORMATION pi;
    bool ok = CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x00080000, IntPtr.Zero, null, ref si, out pi);
    if (!ok) return "create failed: " + Marshal.GetLastWin32Error();
    return "child pid=" + pi.pid + " (requested parent " + parentPid + ")";
  }
}
"@
$result = [Spawn]::Run($ParentPid, $CommandLine)
$result
$childPid = [int]($result -replace '.*pid=(\d+).*','$1')
Get-CimInstance Win32_Process -Filter "ProcessId=$childPid" | Select-Object ProcessId, ParentProcessId, Name
```

输出解读：`ParentProcessId` 等于 `-ParentPid` 即伪造生效；若报错 `5`，换同会话父进程；若 `87`（参数错误），检查 `si.cb` 与 `0x00020001` 常量。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 属性常量写成 `0x00020002` | `UpdateProcThreadAttribute` 返回 `87` | 用 `0x00020001` 重试，断点看属性值 |
| 忘了 `EXTENDED_STARTUPINFO_PRESENT` | 属性表被忽略，PPID 仍是自己 | 检查 `CreateProcess` 的 `dwCreationFlags` 是否含 `0x00080000` |
| 父进程跨会话 | `ERROR_ACCESS_DENIED (5)` | `Get-Process -Id <ppid> | Select SessionId` 与当前对比 |
| 父进程是 PPL | `OpenProcess` 直接失败 | `Get-Process -Id <ppid> | Select Protection` 或 System Informer 看 Protection |
| 以为改了 PEB 就骗过 Sysmon | Sysmon 1 仍记录原命令行 | 对比 Sysmon 1 的 `CommandLine` 与 `NtQueryInformationProcess` 读到的值 |
| 命令行长度算错 | 进程启动后参数被截断 | `UNICODE_STRING.Length` 设为字节数（不含 NUL），`MaximumLength` 留余量 |
| 父进程在子进程启动前退出 | `ParentImage` 显示 `<unknown>` | 选长生命周期父进程，或用 `CREATE_SUSPENDED` 先挂起再确认 |
| IL 提高失败 | `SetTokenInformation` 返回 `5` | 确认是否具备 `SeTcbPrivilege`；提高 IL 应走继承而非设置 |

## 进阶方向

1. **内核侧进程创建路径**：读 `NtCreateUserProcess` 的 `PS_ATTRIBUTE_LIST` 与 `PspAllocateProcess` 的公开分析，理解父 PID、令牌、参数块三者在内核里如何分别落地，这决定了哪些字段可以独立伪造。
2. **ETW-TI 事件模型**：查 `Microsoft-Windows-Threat-Intelligence` 的 manifest，弄清进程/内存类事件携带哪些字段，判断哪些伪造在 TI 层必然暴露。
3. **令牌安全模型**：读 Windows 访问令牌与完整性级别文档，重点是 `SeAssignPrimaryTokenPrivilege` 与 `SeTcbPrivilege` 的判定位置，避免在错误的上下文里做提权。
4. **父子链检测工程**：用 Sysmon 1/5 事件重建进程树，实现"父进程创建时间晚于子进程"与"父进程已退出但子进程存活"两条规则，这是理解伪造边界最快的方式。
5. **AppContainer 沙箱**：读低盒令牌与 capability SID 的分配流程，理解为什么"看起来像浏览器子进程"需要一整套 profile，而不仅是改令牌。

## 参考来源

- [UpdateProcThreadAttribute（PROC_THREAD_ATTRIBUTE_PARENT_PROCESS）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) （访问于 2026-12-13）
- [Process Creation Flags（EXTENDED_STARTUPINFO_PRESENT）](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags) （访问于 2026-12-13）
- [CreateProcessWithTokenW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocesswithtokenw) （访问于 2026-12-13）
- [Access Tokens（令牌与特权）](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens) （访问于 2026-12-13）
- [Mandatory Integrity Control（完整性级别 SID）](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control) （访问于 2026-12-13）
- [4688(S) 已创建新进程（含命令行审计）](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) （访问于 2026-12-13）
- [Command Line Process Auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) （访问于 2026-12-13）
- [Sysmon — Sysinternals（事件 1 字段）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
