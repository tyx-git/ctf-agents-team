---
title: CTF Misc - PssCaptureSnapshot 读取 LSASS
categories: ["misc"]
topics:
  - process-snapshot
  - lsass-dump
  - va-clone
  - process-rights
  - credential-extraction
signals:
  - "Sysmon 10 对 lsass.exe 的 GrantedAccess 含 0x0080（PROCESS_CREATE_PROCESS）却不含 0x0010"
  - "进程树里出现父子同为 lsass.exe 的克隆进程，命令行为空且立即挂起"
  - "kernel32!PssCaptureSnapshot 在目标进程的导入表或 API Monitor 调用栈里出现"
  - "内存里出现含 MDMP 头的转储文件，但生成者不是 procdump 或 comsvcs.dll"
  - "EDR 只在 lsass 句柄上看到 PROCESS_QUERY_LIMITED_INFORMATION，后续却读到了完整地址空间"
  - "系统句柄表中存在类型为 Process Snapshot 的对象，且其持有进程已退出"
  - "任务管理器出现无窗口的 lsass 副本进程，其父进程 PID 等于原 lsass"
  - "Sysmon 11 记录 .dmp 落地，路径在 %TEMP% 或用户可写目录，时间紧贴 4624 登录事件"
load_when: "加载本文的条件：题目给出 lsass 句柄访问记录、克隆进程、MDMP 转储或要求区分 PssCaptureSnapshot 与 OpenProcess+ReadProcessMemory 两条读内存路径时。"
---

# CTF Misc - PssCaptureSnapshot 读取 LSASS

> **适用版本**：Windows 8.1 / Server 2012 R2 起提供 `PssCaptureSnapshot`（kernel32），Windows 10 1607–11 25H2 与 Server 2016–2025 行为一致；Windows 7 及更早无此 API，相关题目只能是模拟或历史题。
> **最后更新**：2026-12-14
> **覆盖**：进程快照 API 面、`PSS_CAPTURE_FLAGS` 与访问权限、VA clone 与克隆进程、相对 `PROCESS_VM_READ` 审计的盲区、快照对象生命周期、minidump 衔接、PPL 边界与取证。
> **参考**：Microsoft Learn 的 Process Snapshotting 系列文档、`MiniDumpWriteDump`、LSA 额外保护说明、Elastic 的两条 LSASS 克隆检测规则、pypykatz 的 minidump 解析实现。
> **边界**：与 `knowledge/reverse-crash-dump-minidump.md` 的 MDMP 容器结构与流布局、`knowledge/misc-volatility3.md` 的原始内存镜像插件分工：它们讲「转储文件怎么解析」和「整机内存怎么扫」，本文讲「内存是怎么被合法地取出来的」这一条权限与对象路径。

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

1. **访问掩码异常**：Sysmon 10 里 `SourceImage` 指向非系统工具，`TargetImage=lsass.exe`，`GrantedAccess` 含 `0x0080`（`PROCESS_CREATE_PROCESS`）但**不含** `0x0010`（`PROCESS_VM_READ`）——这是快照路径最干净的签名。
2. **父子同名进程**：进程树里 `lsass.exe` 的父进程也是 `lsass.exe`，新进程 `CommandLine` 为空、线程数为 0、状态挂起；PID 与原 lsass 不同。
3. **API 痕迹**：`kernel32.dll` 的 `PssCaptureSnapshot` 出现在被测进程的导入表；或 API Monitor 栈里 `PssCaptureSnapshot` → `NtCreateProcessEx`。
4. **转储来源可疑**：磁盘上 `.dmp` 的前 4 字节是 `MDMP`，但生成进程既不是 `procdump.exe` 也不是 `rundll32 comsvcs.dll`，而是自定义可执行体或 PowerShell。
5. **句柄对象残留**：WinDbg `!handle` 或 Process Explorer 里出现类型为 `Process Snapshot` 的内核对象，且持有进程已退出——快照对象不会随进程退出立刻被清干净。
6. **权限不匹配**：EDR 只记到对 lsass 的 `PROCESS_QUERY_LIMITED_INFORMATION`（`0x1000`）打开，随后却出现全内存读取行为，中间那一步就是快照克隆。
7. **落地时间紧贴登录**：Sysmon 11 的 `.dmp` 创建时间与 4624 类型 2/10 相差数秒，路径在 `%TEMP%`、`C:\ProgramData` 或用户目录。
8. **服务宿主调用**：调用方是 `svchost.exe` 或计划任务宿主而非交互 shell，说明投放用服务/任务启动，父子链里能看到 `services.exe`。

## 核心知识点

### API 面：四个导出与三个结构

`PssCaptureSnapshot` 及配套函数在 `kernel32.dll`（API set `api-ms-win-core-processsnapshot-l1-1-0`），共四个常用导出：

| 导出 | 作用 | 关键参数 |
| --- | --- | --- |
| `PssCaptureSnapshot` | 对目标进程做快照 | `ProcessHandle`、`PSS_CAPTURE_FLAGS`、`ThreadContextFlags`、`HPSS *` |
| `PssQuerySnapshot` | 查询快照信息 | `PSS_QUERY_INFORMATION_CLASS`，取 `PSS_QUERY_PROCESS_INFORMATION` 拿克隆进程句柄 |
| `PssWalkSnapshot` | 遍历快照内的条目 | 按 `PSS_WALK_INFORMATION_CLASS` 枚举线程/句柄/内存区 |
| `PssFreeSnapshot` | 释放快照 | 传入原进程句柄与 `HPSS` |

另有 `PssDuplicateSnapshot`，把快照对象从源进程复制到目标进程——跨进程转移快照的能力，检测上表现为「快照句柄出现在另一个进程的句柄表」。

结构上要记住三件事：`HPSS` 是不透明句柄，底层是内核对象；快照里持有一个指向目标地址空间的 **section**（不是逐页拷贝）；`PSS_QUERY_PROCESS_INFORMATION` 返回的是一个**可读的进程句柄**，指向克隆进程。

### VA clone 与克隆进程

`PSS_CAPTURE_VA_CLONE` 的语义是「把目标进程的地址空间以写时复制的方式映射成一个新进程」，这个新进程就是克隆进程：

- 它不是目标进程的子线程，而是一个独立的 `EPROCESS`，与目标共享同一批物理页，靠 section 的写时复制语义隔离。
- 克隆进程创建后**没有可执行线程**，处于挂起态；它不会跑代码，只会被当成「一个内存可读的进程」使用。
- 它继承的正是 `PssCaptureSnapshot` 调用方拿不到的读权限——调用方只需要对目标有 `PROCESS_CREATE_PROCESS`，克隆进程的读权限由内核在创建时授予快照持有者。
- 父进程关系上，克隆进程的父 PID 等于目标进程自身，这是 Elastic 两条规则之一（`Potential LSASS Clone Creation via PssCaptureSnapShot`）的核心判据。

因此 CTF 里判断「是不是快照路径」，最快的办法不是看 DLL，而是**找父子同名、命令行为空、无窗口的 lsass 副本**。这个对象在进程枚举里是真实存在的，`Get-Process lsass` 会返回两个 PID。

### 标志位与访问权限：0x0080 从哪来

`PSS_CAPTURE_FLAGS` 是位掩码，按需组合：

- `PSS_CAPTURE_NONE`：只建快照骨架，不含内容，最轻。
- `PSS_CAPTURE_VA_CLONE`：建立 VA 克隆进程（读内存的前提）。
- `PSS_CAPTURE_VA_SPACE` / `PSS_CAPTURE_VA_SPACE_SECTION_INFORMATION`：记录内存区与 section 信息，用于遍历，不做整块克隆。
- `PSS_CAPTURE_HANDLES` / `PSS_CAPTURE_HANDLE_TRACE`：记录句柄表。
- `PSS_CAPTURE_THREADS` / `PSS_CAPTURE_THREAD_CONTEXT`：记录线程与线程上下文（后者要指定 `ThreadContextFlags`）。
- `PSS_CAPTURE_AUXILIARY_PAGES`：记录辅助页。

权限对应关系是这类题的考点：克隆要 **`PROCESS_CREATE_PROCESS`（0x0080）**，所以 Sysmon 10 看到的是 `0x0080` 而不是经典 dump 的 `0x0010|0x0400`（`PROCESS_VM_READ|PROCESS_QUERY_INFORMATION`，即 `0x1010`）。某些实现会同时请求 `0x1000`（`PROCESS_QUERY_LIMITED_INFORMATION`）拿基本信息，于是掩码看起来是「能建进程、不能读内存」——但它确实读到了，差别就在这里。

### 检测盲区：为什么它能绕开 VM_READ 审计

传统 LSASS dump 的检测锚点是「某个进程以 `PROCESS_VM_READ` 打开 lsass，然后 `ReadProcessMemory`/`MiniDumpWriteDump`」。快照路径把这一步拆成两半：

1. 对目标只请求 `PROCESS_CREATE_PROCESS`，不请求 `VM_READ`；
2. 真正的读取发生在**克隆进程**上，而克隆进程的句柄是 `PssQuerySnapshot` 给的，从未经过 `OpenProcess`。

后果是：基于「lsass 句柄 + VM_READ」的单点规则直接失效；基于 `ReadProcessMemory` 源进程的规则也失效，因为源进程是克隆进程自己（它没有线程）。剩下的锚点只有行为关联——克隆进程的产生、父子同名、快照对象、随后的 `.dmp` 落地。2024–2026 的检测实践基本都转向了这条行为链，Elastic 8.19 的两条规则就是「克隆创建」与「同一进程两次访问不同 LSASS 实例」。

对 CTF 的意义：给一份只含 Sysmon 10 的日志，如果只按 `0x1010` 过滤会什么都看不到；必须按 `0x0080` 或「TargetImage 是 lsass 且 SourceImage 陌生」重新过滤。

**残留形态与生命周期**：快照句柄、克隆进程与 section 引用，是这条路径唯一稳定的物证。

- 快照句柄不释放（漏调 `PssFreeSnapshot`）时，section 一直持有目标物理页的引用，进程退出也不会立刻回收，表现为「lsass 已重启但内存占用仍偏高」。
- 克隆进程在没有被显式终止的情况下会一直挂在进程列表里，直到快照释放；这也是取证时最容易抓住的残留。
- `PssDuplicateSnapshot` 可以把快照复制到另一个进程，从而让「创建者」与「持有者」分离；这种拆分让句柄归属检查变复杂，但克隆进程仍然只有一个。
- 转储文件落地后即使删除，`$MFT` 里仍留文件名与大小；`MDMP` 头在未分配空间里可被 `wevtutil` 之外的工具雕出。

### 与 MiniDumpWriteDump 链的衔接

拿到克隆进程句柄后，最省事的落地方式是 `MiniDumpWriteDump(cloneHandle, clonePid, file, MiniDumpWithFullMemory, ...)`：

- 对 `dbghelp` 来说克隆进程就是一个普通进程，dump 流程与常规完全一致，产出标准 `MDMP`。
- 全内存标志是 `MiniDumpWithFullMemory`（`0x2`）；只要 LSASS 的关键区，可退化为 `MiniDumpWithFullMemoryInfo`，体积小一个量级。
- 若目标受 PPL 保护，克隆创建就会失败，后面的 dump 无从谈起——这是唯一的硬边界。

解析侧：`pypykatz lsa minidump <file>` 直接吃 MDMP 并还原 MSV1_0/WDigest/DPAPI 凭据；整机内存镜像才需要 Volatility3。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 API 可用性 | 仍然成立（2023–2026） | `kernel32!PssCaptureSnapshot` 在 10/11 全系与 Server 2016–2025 均可用，Win7 无此 API |
| L2 无 VM_READ 取内存 | 仍然成立 | 权限模型未变，`PROCESS_CREATE_PROCESS` 仍是克隆前提，`0x0080` 仍是最干净的锚点 |
| L3 克隆进程可见性 | 仍然成立 | 克隆进程会出现在进程枚举与 Sysmon 1 里，父子同名特征稳定 |
| L4 对 PPL 目标 | 已失效 | `RunAsPPL`/PPL 下非保护进程拿不到 `PROCESS_CREATE_PROCESS`，直接 `0xC0000022` |
| L5 对 Credential Guard 目标 | 条件可用 | 内存里能拿到 LSA 结构，但受 VBS 保护的凭据不以明文形式存在 |
| L6 单靠 0x0080 检测 | 窗口收窄（2024–2026） | 该掩码也被合法的诊断/转储工具使用，需叠加克隆进程与落盘行为 |
| L7 仅历史题 | 仅历史题 | 依赖 Win7 无快照 API 的「模拟实现」，或已修补的 `comsvcs.dll` 老写法 |

判断顺序：先确认目标保护级别（`RunAsPPL` 是否开启），再看调用方权限是否只有 `0x0080`，最后看克隆进程与 `.dmp` 是否成对出现。

### 取证面：三条链对齐

- **进程链**：Sysmon 1 里 `lsass.exe` 的父进程是 `lsass.exe`（PID 不同），`CommandLine` 空，`IntegrityLevel` 与调用方一致。
- **句柄链**：Sysmon 10 的 `GrantedAccess` 含 `0x0080`；Process Explorer 里能看到 `Process Snapshot` 类型对象。
- **文件链**：Sysmon 11 的 `.dmp` 创建，配合 `MDMP` 头与体积（全内存通常数十到数百 MB）。
- **时间链**：4624 登录 → 克隆进程创建 → `.dmp` 落地，三点间隔常在秒级；若调用方是服务宿主，还会多一层 `services.exe`。

## 攻击链与解题流程

### Step 1：确认目标与保护级别

**目的**：先判定「能不能克隆」，避免在 PPL 目标上反复试错。

**命令**：

```powershell
# 只读：LSA 保护开关与 LSASS 基本属性
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='lsass.exe'" |
  Select-Object ProcessId, ParentProcessId, CommandLine, ExecutablePath
Get-Process lsass | Select-Object Id, StartTime, @{n='MB';e={[int]($_.WorkingSet64/1MB)}}
# PPL 级别（需管理员；失败即是权限不足）
sc.exe qprotection lsass 2>&1
```

**失败分支**：

- `sc qprotection` 报 `[SC] QueryServiceConfig2 FAILED 5`：非管理员，换提升会话，或改用注册表值判断。
- `RunAsPPL` 返回 1 且 `Signer` 非微软：受保护进程，克隆会 `0xC0000022`。
- 出现两个 `lsass.exe` PID：已经有人在用快照路径，先分清新旧（`StartTime` 更早的是原始进程）。

### Step 2：核对 API 可用性与调用位宽

**目的**：确认 `PssCaptureSnapshot` 存在且当前宿主位宽与目标一致。

**命令**：

```powershell
# 只读：确认导出存在
dumpbin /exports "$env:SystemRoot\System32\kernel32.dll" | Select-String 'PssCaptureSnapshot|PssQuerySnapshot|PssDuplicateSnapshot'
```

```powershell
# 只读：当前 PowerShell 位宽（决定能否快照 64 位目标）
[Environment]::Is64BitProcess
[Environment]::Is64BitOperatingSystem
```

**失败分支**：

- `dumpbin` 找不到导出：系统低于 8.1，或读到的是 `SysWOW64` 下的 32 位 `kernel32.dll`。
- `Is64BitProcess` 为 `False` 而目标是 64 位：`PssCaptureSnapshot` 返回 `ERROR_INVALID_PARAMETER`（87），必须换 64 位宿主。
- 调用报 `EntryPointNotFoundException`：P/Invoke 写成了 `psapi.dll`/`ntdll.dll` 的导出名，快照 API 只在 `kernel32`。

### Step 3：用无害目标跑通全链

**目的**：先把「快照 → 克隆句柄 → minidump → 解析」走通，出题环境里用 `notepad.exe` 代替敏感目标。

**命令**：

```powershell
# 仅用于无害目标：确认 API 契约与标志位组合；不做任何凭据操作
$src = @'
using System; using System.Runtime.InteropServices;
public static class Snapshot {
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern int PssCaptureSnapshot(IntPtr h, uint flags, uint ctx, out IntPtr snap);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern int PssQuerySnapshot(IntPtr snap, int cls, out IntPtr info, int len);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern int PssFreeSnapshot(IntPtr h, IntPtr snap);
}
'@
Add-Type -TypeDefinition $src
$p = Start-Process notepad -PassThru
Start-Sleep -Milliseconds 500
$h = [IntPtr]::Zero; $snap = [IntPtr]::Zero
# flags: 0x1 = PSS_CAPTURE_VA_CLONE
$rc = [Snapshot]::PssCaptureSnapshot($p.Handle, 0x1, 0, [ref]$snap)
"rc=$rc snap=$snap lastError=$([ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
$p | Stop-Process -Force
```

```powershell
# 只读：验证克隆进程确实出现（父子同名、无命令行）
Get-CimInstance Win32_Process -Filter "Name='notepad.exe'" |
  Select-Object ProcessId, ParentProcessId, CommandLine
```

**失败分支**：

- `rc=87`：`PSS_CAPTURE_VA_CLONE` 传错（写成 `0x2` 是 `VA_SPACE`，不含克隆），或位宽不匹配。
- `rc=5`：对目标没有 `PROCESS_CREATE_PROCESS`，普通用户对他人进程必然如此。
- 克隆进程没出现：标志位没带 `VA_CLONE`，或快照已被 `PssFreeSnapshot` 释放（释放即销毁克隆进程）。
- `Add-Type` 报 `The type name 'Snapshot' already exists`：同会话重复定义，换类名或新开宿主。

### Step 4：换成受保护目标，观察失败面

**目的**：理解「目标换成 LSASS」时唯一变化的是句柄权限与保护级别，不是 API 本身。

**命令**：

```powershell
# 只读：不执行 dump，只验证能拿到什么权限（预期失败即结论）
$proc = Get-Process lsass
$h = $proc.Handle   # 仅同权限级别可见的句柄；管理员下通常仍不足以克隆
"handle=$h"
# 若用 OpenProcess 试探，观察返回的错误码（不要继续读取）
```

```powershell
# 只读：查看已有的 lsass 句柄访问记录
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 500 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -eq 10 -and $_.Message -match 'lsass' } |
  Select-Object TimeCreated, Id
```

**失败分支**：

- `OpenProcess` 返回 `0` 且 `GetLastError=5`：`ERROR_ACCESS_DENIED`，PPL 或权限不足的直接表现。
- 内核态返回 `0xC0000022`（`STATUS_ACCESS_DENIED`）：与 5 等价，但会在 EDR 里留下更明确的拒绝记录。
- `PssCaptureSnapshot` 返回 `ERROR_NOT_SUPPORTED`（50）：目标进程本身不允许快照（部分受保护/系统关键进程）。
- 目标恰好是 `PPL` 且调用方是 `NT AUTHORITY\SYSTEM` 仍失败：PPL 校验的是签名级别而非账户，SYSTEM 不够。

### Step 5：取证对账与清理

**目的**：把进程链、句柄链、文件链、时间链对齐，并确认残留。

**命令**：

```powershell
# 只读：四条链
Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'lsass.exe' } |
  Select-Object ProcessId, ParentProcessId, CreationDate
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 300 -ErrorAction SilentlyContinue |
  Where-Object { $_.Id -in 1,10,11 } | Select-Object TimeCreated, Id
Get-ChildItem $env:TEMP, 'C:\ProgramData' -Filter *.dmp -Recurse -ErrorAction SilentlyContinue |
  Select-Object FullName, Length, LastWriteTime
```

```powershell
# 只读：MDMP 头校验（前 4 字节）
Get-ChildItem 'C:\Windows\Temp' -Filter *.dmp -ErrorAction SilentlyContinue | ForEach-Object {
  $b = [byte[]]::new(4); $fs = [IO.File]::OpenRead($_.FullName)
  $null = $fs.Read($b,0,4); $fs.Close()
  [pscustomobject]@{ File=$_.Name; Head=[Text.Encoding]::ASCII.GetString($b); MB=[int]($_.Length/1MB) }
}
```

**失败分支**：

- 事件日志已被清：`Get-WinEvent` 报 `No events were found`，转看 `$MFT` 与 `pagefile.sys`。
- `.dmp` 头不是 `MDMP`：可能是 `MDMP` 之外的格式（如 `PAGEDU64`），说明来源不是 minidump。
- 进程列表里残留克隆体：说明快照未释放，需结束该 PID 并确认快照对象消失。

## 常见变体与绕过

### 变体 1：最小权限克隆

只请求 `PROCESS_CREATE_PROCESS`，连 `PROCESS_QUERY_INFORMATION` 都不要。机制差异：句柄掩码干净到只剩 `0x0080`；检测差异是规则必须按 `0x0080` 而非 `0x1010` 命中。

### 变体 2：`PssDuplicateSnapshot` 转移

在 A 进程建快照，复制到 B 进程持有。机制差异：创建者与持有者分离；检测差异是「A 里没有快照句柄，B 里有，但 B 没调用过 API」。

### 变体 3：只取线程与句柄

用 `PSS_CAPTURE_THREADS|PSS_CAPTURE_HANDLES` 不取 VA。机制差异：不产生克隆进程、不动地址空间；检测差异是「有快照但无同名克隆进程」，适合枚举而非取凭据。

### 变体 4：clone 上直接读 VA

拿到克隆句柄后不落盘，直接 `ReadProcessMemory` 读关键区。机制差异：完全无文件痕迹；检测差异是「克隆进程 + 对克隆句柄的 VM_READ」，没有 `.dmp`。

### 变体 5：与 comsvcs.dll 混用

先用快照拿句柄，再借 `rundll32 comsvcs.dll MiniDump` 落地。机制差异：落盘动作挂在已知 LOLBAS 上；检测差异是命令行命中 `comsvcs`，但句柄来源对不上。

### 变体 6：`VA_SPACE_SECTION_INFORMATION`

只取 section 元数据，按区段挑关键页再读。机制差异：读取量从数百 MB 降到几十 MB；检测差异是「快照对象存在但克隆进程内存占用极小」。

### 变体 7：进程枚举式的快照

用 `PssWalkSnapshot` 遍历 `PSS_WALK_VA_SPACE` 记录模块布局。机制差异：不读内容只读布局；检测差异是「快照存在但无 dump 文件、无凭据访问」。

### 变体 8：WOW64 失配

32 位宿主快照 64 位目标。机制差异：API 存在但目标地址空间不可见；检测差异是「返回 87 且没有任何克隆进程」，多数选手误判为权限问题。

### 变体 9：借服务宿主调用

在 `svchost.exe`/计划任务里调用，父进程是 `services.exe`。机制差异：不走交互 shell，父子链更短；检测差异是「服务宿主创建了 lsass 克隆」，与常规运维工具区分度更高。

### 变体 10：句柄复制接力

复制别的进程里已有的快照句柄。机制差异：不需要重新克隆；检测差异是「同一快照对象被多个进程引用」，`!handle` 里能看到引用计数大于 1。

## 工具与脚本模板

1. **API Monitor**：挂 `kernel32!PssCaptureSnapshot`/`PssQuerySnapshot`，看标志位与返回码。
2. **Process Explorer**：找父子同名进程、查 `Process Snapshot` 对象、看句柄表。
3. **Sysmon**：事件 1（克隆进程创建）、10（`0x0080` 访问）、11（`.dmp` 落地）。
4. **Procmon**：过滤 `Process Profiling`/`Create Process` 与目标 DLL 的文件写。
5. **WinDbg**：`!handle`、`!process` 查看快照对象与克隆进程的 `EPROCESS` 关系。
6. **procdump**（Sysinternals）：对照组，走 `PROCESS_VM_READ` 路径，用于比较句柄掩码。
7. **pypykatz**：`pypykatz lsa minidump <file>` 解析 MDMP 里的凭据结构。
8. **Volatility3**：整机镜像场景的插件链，与 MDMP 解析互补。
9. **dumpbin /exports**：确认 `kernel32` 的快照导出与位宽。
10. **Get-CimInstance Win32_Process**：无依赖的克隆进程枚举。
11. **wevtutil / Event Viewer**：导出 Sysmon 与 Security 日志做时间对齐。
12. **只读核查脚本**（PowerShell，仅枚举与校验）：

```powershell
# 只读：LSA 保护、克隆进程、可疑句柄访问、MDMP 文件四线一次跑完
$ppl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' `
        -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
"RunAsPPL = $ppl"
Get-CimInstance Win32_Process -Filter "Name='lsass.exe'" |
  Select-Object ProcessId, ParentProcessId, CreationDate, CommandLine |
  Format-Table -AutoSize
$logs = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' `
        -MaxEvents 300 -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -eq 10 -and $_.Message -match 'lsass' }
"lsass handle events: $($logs.Count)"
foreach ($d in (Get-ChildItem $env:TEMP, 'C:\Windows\Temp' -Filter *.dmp -ErrorAction SilentlyContinue)) {
  $b = [byte[]]::new(4); $fs = [IO.File]::OpenRead($d.FullName)
  $null = $fs.Read($b, 0, 4); $fs.Close()
  "{0}  head={1}  MB={2}" -f $d.Name, [Text.Encoding]::ASCII.GetString($b), [int]($d.Length/1MB)
}
```

> 脚本只读注册表值、进程列表、事件日志与文件头，不调用快照 API、不打开 lsass、不写任何文件。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 以为快照也要 `VM_READ` | 按 `0x1010` 过滤找不到任何记录 | 克隆只需 `PROCESS_CREATE_PROCESS`（`0x0080`） | 按 `0x0080` 重过滤 Sysmon 10 |
| 把 `VA_SPACE` 当克隆标志 | 有快照对象但没有克隆进程 | `0x1` 是 `VA_CLONE`，`0x2` 是 `VA_SPACE` | 对照 `PSS_CAPTURE_FLAGS` 位值 |
| 32 位宿主快照 64 位目标 | 返回 87，无克隆进程 | 位宽不匹配，地址空间不可见 | `[Environment]::Is64BitProcess` 先确认 |
| 克隆进程消失得莫名 | 刚建完就找不到 | `PssFreeSnapshot` 会销毁克隆进程 | 检查是否过早释放 |
| 把 PPL 失败当权限不足 | `0xC0000022`/5，SYSTEM 也失败 | PPL 校验签名级别而非账户 | `sc qprotection lsass` 看保护级别 |
| 认为 `.dmp` 一定来自 procdump | 命令行里没有已知工具 | 快照路径不经过 `procdump` | 比对父进程与克隆进程是否存在 |
| 忽略快照句柄泄漏 | 内存占用降不下来 | 快照持有 section 引用 | `!handle` 看 `Process Snapshot` 对象 |
| 把无窗口 lsass 副本当恶意进程 | 误报 | 正常诊断工具也会克隆 | 结合 `SourceImage` 与 `.dmp` 落地判断 |

## 进阶方向

- **section 与写时复制**：研究克隆进程共享物理页的粒度，解释为什么「读克隆」不会改原进程页，以及大内存目标的页文件行为。
- **`PssWalkSnapshot` 的枚举价值**：不读内存也能拿到模块布局、线程栈基址与句柄表，这条路径的检测面比克隆小得多。
- **PPL 与签名级别**：验证不同签名级别（Windows、WinTcb、WinSystem）对 `PROCESS_CREATE_PROCESS` 的放行差异，形成「能克隆/不能克隆」判定表。
- **Credential Guard 场景**：VBS 保护下快照里能看到的凭据形态与 2023–2026 的剩余攻击面。
- **CTF 出题**：只给 Sysmon 10 的一段日志，混入 `0x1010` 与 `0x0080` 两类访问，要求选手指出哪一条走的是快照路径以及为什么。

## 参考来源

1. [Microsoft Learn — PssCaptureSnapshot function](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/nf-processsnapshot-psscapturesnapshot)（访问于 2026-12-14）
2. [Microsoft Learn — PSS_CAPTURE_FLAGS enumeration](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/ne-processsnapshot-pss_capture_flags)（访问于 2026-12-14）
3. [Microsoft Learn — PssQuerySnapshot function](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/nf-processsnapshot-pssquerysnapshot)（访问于 2026-12-14）
4. [Microsoft Learn — PssDuplicateSnapshot function](https://learn.microsoft.com/en-us/windows/win32/api/processsnapshot/nf-processsnapshot-pssduplicatesnapshot)（访问于 2026-12-14）
5. [Microsoft Learn — MiniDumpWriteDump function](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump)（访问于 2026-12-14）
6. [Microsoft Learn — Configuring Additional LSA Protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)（访问于 2026-12-14）
7. [Elastic detection-rules — LSASS clone / snapshot 规则](https://github.com/elastic/detection-rules)（访问于 2026-12-14）
8. [skelsec/pypykatz — minidump 解析](https://github.com/skelsec/pypykatz)（访问于 2026-12-14）
9. [Sysinternals — ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump)（访问于 2026-12-14）
