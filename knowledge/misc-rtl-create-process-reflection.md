---
title: CTF Misc - RtlCreateProcessReflection 进程反射注入
categories: ["misc"]
topics:
  - process-reflection
  - dirty-vanity
  - process-injection
  - edr-evasion
signals:
  - 进程列表出现与目标同映像路径、但父进程与创建调用链异常的克隆体
  - EDR 只记录原进程的分配/写入，没有记录克隆体里的执行
  - ntdll!RtlCreateProcessReflection 或 RtlpProcessReflectionStartup 出现在线程起始地址
  - 目标进程被打开时请求 PROCESS_VM_OPERATION + PROCESS_CREATE_THREAD + PROCESS_DUP_HANDLE
  - 克隆体与磁盘文件哈希不一致，但 ProcessImageFileName 仍指向原路径
  - 克隆体中 user32!gSharedInfo 等 ViewUnmap 节缺失，payload 只能走 ntdll
  - 事件序列里 CreateProcess 审计缺失，却有进程创建回调与句柄继承
  - 短时间内在同一映像上出现两个进程对象、节对象不同的实例
load_when: "加载本文的条件：需要在 Windows 上做进程注入与 EDR 阶段分离、遇到同映像双进程或反射克隆取证、编写/分析 Dirty Vanity 类载荷、CTF 中给出进程列表与内存镜像要求解释克隆体来源时。"
---

# CTF Misc - RtlCreateProcessReflection 进程反射注入

> **适用版本**：Windows 7 SP1 及以上（ntdll 导出 `RtlCreateProcessReflection`）；Windows 10 1809+ 与 11 全系可用，Server 2016+ 同；跨位数（x86 目标 / x64 调用方）不支持。
> **最后更新**：2026-12-14
> **覆盖**：原语调用契约、克隆体地址空间语义、远程 fork 执行链、与 NtCreateProcessEx 的差异、检测面与 CTF 出题方式。
> **参考**：Deep Instinct《Dirty Vanity》（2025）、phnt 头文件、pe-sieve 源码、MITRE T1055、Microsoft 进程回调文档。
> **边界**：与 `knowledge/misc-windows-process-injection-modern.md` 的 CreateRemoteThread/APC/Early Bird 族分工，本文只讲 reflection 这一原语；回调类注入见 `knowledge/misc-windows-callback-injection.md`。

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

1. **同映像双实例**：`Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'notepad.exe' }` 出现两条记录，其中一条的 `ParentProcessId` 指向原进程，`CreationDate` 只差几十毫秒，但 `ExecutablePath` 相同。
2. **创建调用链缺失**：Sysmon 1 没有对应记录，Sysmon 8/10 却显示原进程被 `PROCESS_CREATE_THREAD` 打开——「创建了但没有 CreateProcess 事件」是 reflection 的典型断口。
3. **线程起始地址异常**：Process Explorer 里克隆体的首个线程起始地址落在 `ntdll!RtlpProcessReflectionStartup`，而不是映像入口点或 `kernel32!BaseThreadInitThunk` 之外的地方。
4. **节对象不同**：`Get-Process -Id <pid> | Select-Object -ExpandProperty Modules` 与磁盘文件哈希对不上；`ProcessImageFileName` 仍返回 `\Device\HarddiskVolumeX\...\notepad.exe`，但同一路径下磁盘文件的 PE 时间戳/校验和与内存不一致。
5. **句柄继承痕迹**：克隆体打开的文件/注册表句柄与原进程重叠，`handle.exe -p <clone>` 能看到原进程持有的命名对象；这与 `INHERIT_HANDLES` 标志直接相关。
6. **窗口/输入异常**：克隆体没有独立的窗口站桌面归属，`Get-Process | Where-Object { $_.MainWindowHandle -ne 0 }` 里克隆体通常为 0，但同样能读到目标进程的内存。
7. **ETW 断点**：`Microsoft-Windows-Kernel-Process` 的进程创建事件有克隆体，`Microsoft-Windows-Sysmon/Operational` 的 1 号事件没有；两条流对不上时优先怀疑 reflection。
8. **内存扫描盲区**：pe-sieve 对原进程报告「干净」，对克隆体报告未知可执行区域；HollowsHunter 扫全量时克隆体的 `ImageBase` 与原映像相同但区域 `Protection` 为 `RWX`。
9. **句柄请求掩码**：内核回调或 ETW-TI 中，原进程对目标打开句柄的 `DesiredAccess` 含 `PROCESS_VM_OPERATION|PROCESS_CREATE_THREAD|PROCESS_DUP_HANDLE` 三件套，且没有 `PROCESS_VM_WRITE`。
10. **父进程伪影**：克隆体的父 PID 在原进程退出后变成 `0`/`4`，`Win32_Process` 的 `ParentProcessId` 与 `CreationDate` 组合无法用正常的进程创建解释。

## 核心知识点

### 原语：RtlCreateProcessReflection 的调用契约

`RtlCreateProcessReflection` 是 ntdll 的未文档化导出（phnt 中有原型），语义是：给定一个已打开的进程句柄，内核创建一个**新进程对象**，其地址空间是原进程的写时复制（COW）快照；新进程的第一个线程从调用方指定的 `StartRoutine` 开始，`StartContext` 原样传入。

```c
NTSTATUS RtlCreateProcessReflection(
    HANDLE ProcessHandle,                 // 目标进程，需 PROCESS_CREATE_THREAD 等
    ULONG Flags,                          // RTL_CLONE_PROCESS_FLAGS_*
    PVOID StartRoutine,                   // 在克隆体中执行的首地址
    PVOID StartContext,                   // 传给 StartRoutine 的参数
    HANDLE EventHandle,                   // 可选的完成事件
    PRTL_CLONE_PROCESS_INFORMATION *ProcessInformation);
```

- `RTL_CLONE_PROCESS_FLAGS_CREATE_SUSPENDED = 0x1`：克隆体创建后挂起，先由调用方写入/改入口再恢复。
- `RTL_CLONE_PROCESS_FLAGS_INHERIT_HANDLES = 0x2`：克隆体继承原进程句柄表；不加时只剩最小句柄集。
- `RTL_CLONE_PROCESS_INFORMATION` 至少含 `Size`、`Process`、`Thread` 三个字段，具体布局以目标系统 ntdll 版本为准，写工具时应按 `Size` 动态分配并让 API 回填，不要硬编码偏移。

关键点：**StartRoutine 的地址在克隆体里必须有效**。因为地址空间是原进程的 COW 副本，原进程已映射的映像代码/已提交的私有页在克隆体中同样可执行；但 `SEC_IMAGE` 之外的 `ViewUnmap` 节（典型是 `user32!gSharedInfo`）不会被复制，所以 payload 不能依赖这些共享节的数据。

### 克隆体的地址空间语义

- **COW 而非拷贝**：克隆体与原进程共享物理页；任一进程写入才分裂。克隆体里 `VirtualAlloc` 得到的新页只属于克隆体，原进程看不到。
- **映像节共享**：`\KnownDlls` 与映像节由内核共享，克隆体里 `GetModuleHandle("ntdll.dll")` 返回同一基址；这使「按模块基址 + 偏移」的 shellcode 在克隆体中依旧可用。
- **ViewUnmap 缺口**：`NtMapViewOfSection` 以 `ViewUnmap` 映射的节（如 `user32!gSharedInfo`、部分 CLR 只读页）不进入克隆体，访问会缺页；这是 Dirty Vanity 强调「克隆体内只能用 ntdll」的原因。
- **句柄表**：默认只复制必要的进程/线程句柄；`INHERIT_HANDLES` 打开后复制全表，取证时可用句柄重叠反推标志位。
- **PEB 与路径**：克隆体的 `PEB->ProcessParameters.ImagePathName` 与原进程逐字相同，`NtQueryInformationProcess(ProcessImageFileName)` 也返回原路径——磁盘对账是唯一可靠的「同路径不同内容」判据。

### 远程 fork 执行链（Dirty Vanity 的核心）

Dirty Vanity 的做法不是在本进程里调 API，而是**让 reflection 发生在目标进程内部**：

1. 打开目标进程，拿到 `PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE`（写 payload 与上下文用）。
2. 在目标进程里分配两块内存：一块放 shellcode（或直接把 `StartRoutine` 指向目标中已有的 `LoadLibrary`/`ntdll` 函数），一块放 `RTL_CLONE_PROCESS_INFORMATION` 与参数。
3. `CreateRemoteThread`（或 `NtCreateThreadEx`）把线程起始地址设为 `ntdll!RtlCreateProcessReflection`，参数按 x64 调用约定布置在目标栈上。
4. 反射在新线程中执行：克隆体创建、`StartRoutine` 在克隆体中运行，原进程的线程随即返回。
5. 克隆体继续执行 payload；原进程可以立刻退出，留下一个「无创建事件、映像路径合法」的孤儿进程。

为什么 EDR 会漏：多数产品的进程创建回调能看到克隆体，但**归因**指向 `ntdll!RtlCreateProcessReflection`，而不是 `CreateProcessW`/`CreateProcessInternalW`；同时原进程只出现「分配 + 建线程」，没有对克隆体的远程写——攻击被拆成「准备」和「执行」两个阶段，分别落在不同进程上下文里。

### 与 NtCreateProcessEx / 经典 fork 的差异

| 维度 | RtlCreateProcessReflection | NtCreateProcessEx + 手工映射 | 经典 fork（POSIX 模拟） |
| --- | --- | --- | --- |
| 地址空间来源 | 目标进程 COW 快照 | 空地址空间，逐段映射 | 父进程完整副本 |
| 首次执行点 | 调用方指定 `StartRoutine` | 需自行设入口/APC | 父进程返回点 |
| 句柄继承 | 由 Flags 控制 | 调用方显式复制 | 全量继承 |
| 创建事件 | 有进程对象、无 CreateProcess | 同样无 CreateProcess | 有完整创建链 |
| 典型破绽 | 同路径双实例、ViewUnmap 缺口 | 映像未备份、Private 页多 | 父子关系异常 |
| CTF 用途 | 「克隆体里执行」类题 | 「无文件进程」类题 | 「进程复制」类题 |

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 原语（ntdll 导出） | 仍然成立 | Windows 7–11 24H2/25H2 均导出 `RtlCreateProcessReflection`，未列入受支持 API，行为随累积更新微调 |
| L2 远程调用方式 | 条件可用 | 需要目标进程允许 `PROCESS_CREATE_THREAD`；PPL/受保护进程（如 `lsass.exe`）在 2023 年后普遍拒绝，反射无法落到受保护进程 |
| L3 检测面 | 窗口收窄 | 2024–2026 主流 EDR 已把「进程创建回调 + 线程起始地址归因」做成关联规则；只在同映像双实例与 CreateProcess 缺失同时出现时命中率才高 |
| L4 利用价值 | 仍然成立 | 阶段分离仍能绕开「远程写 + 远程执行」的单一进程链检测；但克隆体自身的可执行内存仍会被周期性扫描发现 |
| 历史结论 | 已失效 | 「reflection 创建的进程对 EDR 完全不可见」在 2023 年前的旧文章里成立，2024 年后不成立；「克隆体等于完整内存副本（含 ViewUnmap）」也不成立 |

判断口径：先确认目标系统 `ntdll` 是否导出该函数（`dumpbin /exports` 或 `GetProcAddress`），再确认目标进程保护级别；两步都通过才谈「窗口内」。

### 检测视角：回调、句柄、内存三面

- **进程创建回调**：`PsSetCreateProcessNotifyRoutineEx` 能看到克隆体，但 `CreateInfo->ImageFileName` 与父进程信息来自内核，`CommandLine` 可能为空；「有进程、无命令行、无 CreateProcess 审计」是组合信号。
- **线程创建回调**：`PsSetCreateThreadNotifyRoutineEx` 记录 `StartAddress`；起始地址落在 ntdll 反射相关函数（`RtlCreateProcessReflection`、`RtlpProcessReflectionStartup`）时权重最高。
- **句柄审计**：ETW-TI 的 `KERNEL_AUDIT_API_OPENPROCESS` 能看到 `DesiredAccess`；三件套（`VM_OPERATION|CREATE_THREAD|DUP_HANDLE`）且无 `VM_WRITE` 是反射准备阶段的指纹。
- **内存扫描**：克隆体里存在 `MEM_PRIVATE` 的可执行页、且没有对应模块时，pe-sieve 会报 `implant`；但扫描发生在克隆体创建之后，只能做事后取证。
- **磁盘对账**：把 `ProcessImageFileName` 对应的磁盘文件哈希与内存映像的 PE 头/节哈希比对，克隆体若被改过入口或写入 shellcode 就会分叉。

### CTF 出题面

- 给一份进程列表 + 内存镜像，问「哪个进程是反射克隆体、依据是什么」：答案通常落在「同映像双实例 + 无 CreateProcess 事件 + ViewUnmap 缺失」。
- 给一段 Sysmon/ETW 日志，问「payload 在哪执行」：需要在原进程的分配/建线程记录与克隆体的进程创建记录之间建立时间线。
- 给一个被裁剪的 ntdll 导出表，问「该原语是否可用」：考 `GetProcAddress` 失败分支与 Windows 版本差异。
- 给一个「克隆体里 user32 调用崩溃」的现象，问原因：考 `ViewUnmap` 节不复制这一层。

## 攻击链与解题流程

### Step 1 侦察：确认原语与目标约束

**目的**：确认目标系统导出 `RtlCreateProcessReflection`、目标进程位数一致、保护级别允许打开。

**命令**：

```powershell
# 只读：枚举 ntdll 导出与系统版本
$ntdll = [System.Reflection.Assembly]::Load("System.Core") | Out-Null
$mod = Get-Process -Id $PID | Select-Object -ExpandProperty Modules | Where-Object ModuleName -eq 'ntdll.dll'
[System.Runtime.InteropServices.Marshal]::GetProcAddress($mod.BaseAddress, 'RtlCreateProcessReflection')
[System.Environment]::OSVersion.Version
```

```powershell
# 目标进程保护级别与位数
Get-CimInstance Win32_Process -Filter "ProcessId=<pid>" | Select-Object Name, ExecutablePath, ParentProcessId
Get-Process -Id <pid> | Select-Object -ExpandProperty Modules | Measure-Object
```

**失败分支**：

- `GetProcAddress` 返回 0：系统过旧或被裁剪，改用 `NtCreateProcessEx` + 手工映射，或放弃该原语。
- 目标进程是 PPL（`lsass.exe`、`MsMpEng.exe`）或不同位数：反射直接失败，`STATUS_ACCESS_DENIED`；不要反复重试，换目标。
- 打不开 `PROCESS_CREATE_THREAD`：先看 EDR 句柄规则，必要时换成本进程反射（`GetCurrentProcess()`）做验证。

### Step 2 布置上下文与 payload

**目的**：在目标进程里准备 `StartRoutine` 可达的代码与 `RTL_CLONE_PROCESS_INFORMATION` 参数块。

**命令**：

```c
// 伪代码：所有分配都在目标进程，克隆体随后 COW 继承
PVOID ctx = VirtualAllocEx(hTarget, NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE);
SIZE_T wrote = 0;
WriteProcessMemory(hTarget, ctx, &cloneInfo, sizeof(cloneInfo), &wrote);
// StartRoutine 用目标进程里已存在的 ntdll 函数地址（同基址），避免自写代码
PVOID start = (PVOID)((BYTE*)ntdllBaseInTarget + offsetOfLoadLibrary);
```

**失败分支**：

- 写 `cloneInfo` 后 API 返回 `STATUS_INVALID_PARAMETER`：`Size` 字段没有按目标 ntdll 期望的布局初始化；用 `sizeof` 与 `0x30` 之间试探，或直接从 phnt 结构体拷贝。
- `StartRoutine` 指向自己分配的页：克隆体里该页仍可执行，但扫描器会同时看到 RWX 私有页；改指向目标已有函数更隐蔽。
- 目标进程 32 位：x64 调用方无法直接反射，需要在 WoW64 侧另起 32 位宿主。

### Step 3 在目标进程内触发反射

**目的**：把「调用 reflection」这一步放进目标进程上下文，使克隆体的父进程与创建者都是目标进程。

**命令**：

```c
// 线程入口 = ntdll!RtlCreateProcessReflection，参数按 x64 约定压栈/寄存器
HANDLE hThread = CreateRemoteThread(hTarget, NULL, 0,
    (LPTHREAD_START_ROUTINE)ntdllRtlCreateProcessReflection,
    reflectionArgs, 0, NULL);
WaitForSingleObject(hThread, 5000);
```

```powershell
# 只读验证：克隆体是否出现
Get-CimInstance Win32_Process | Where-Object { $_.Name -eq '<target>.exe' } |
  Select-Object ProcessId, ParentProcessId, CreationDate, ExecutablePath
```

**失败分支**：

- 远程线程立刻退出、克隆体没出现：反射在新线程里执行，参数块地址在目标进程中不可读（`VirtualAllocEx` 的页被保护），检查 `PAGE_READWRITE` 与 `WriteProcessMemory` 返回值。
- 克隆体出现但立即崩溃：`StartRoutine` 落在 `ViewUnmap` 节（如 `user32` 的共享数据）或依赖未继承的句柄；换 `ntdll` 函数并检查 `INHERIT_HANDLES`。
- 目标进程在反射前被杀：反射要求进程对象存活，先挂起目标线程或改用 `CREATE_SUSPENDED` 标志创建克隆体。

### Step 4 在克隆体上执行与恢复

**目的**：让 payload 在克隆体中运行，并决定克隆体是「挂起后改入口」还是「直接跑 StartRoutine」。

**命令**：

```c
// StartRoutine 内：先解析 ntdll，再决定是否加载额外模块
ntdll = GetModuleHandleA("ntdll.dll");
pNtAllocateVirtualMemory = GetProcAddress(ntdll, "NtAllocateVirtualMemory");
// 只使用 ntdll 路径，避免 user32/kernel32 共享节缺口
```

```powershell
# 只读：确认克隆体线程起始地址
Get-Process -Id <clonePid> | Select-Object -ExpandProperty Threads |
  Select-Object Id, StartAddress, ThreadState
```

**失败分支**：

- `StartRoutine` 里 `LoadLibrary` 失败：克隆体没有继承原进程的已加载模块路径/句柄，改成 `LdrLoadDll` 并显式给完整路径，或在 Step 2 先把 DLL 映射进原进程。
- 克隆体里 `GetLastError` 全是 0：`StartContext` 没有正确传入（x64 第四个参数寄存器被覆盖），用调试器在 `StartRoutine` 入口断下核对。
- 恢复后原进程退出：克隆体的父进程字段只是记录，不影响运行；若需要「父进程存活」的外观，保留原进程不退出。

### Step 5 清理与验证

**目的**：关闭句柄、抹掉参数块、验证取证面是否达到预期。

**命令**：

```powershell
# 只读：三面对账
$p = Get-CimInstance Win32_Process -Filter "ProcessId=<clonePid>"
$p | Select-Object ProcessId, ParentProcessId, CreationDate, ExecutablePath
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 200 |
  Where-Object { $_.Id -in 1,8,10 } | Select-Object TimeCreated, Id, Message
```

```powershell
# 只读：内存区域与磁盘哈希
Get-FileHash '<image path>' -Algorithm SHA256
```

**失败分支**：

- 句柄没关：`handle.exe -p <target>` 仍能看到克隆体/参数块；先 `VirtualFreeEx` 再关句柄，否则下一次反射会因地址冲突失败。
- 事件对不上：Sysmon 1 缺失但 Kernel-Process 有记录，说明反射链成立；如果两者都有，说明目标系统上有额外的进程创建钩子，需要换原语。
- 磁盘哈希一致：payload 可能在私有页而非映像节，检查 `MEM_PRIVATE` 可执行区域；或克隆体尚未执行写入。

## 常见变体与绕过

### 变体 1：CREATE_SUSPENDED 后改入口

用 `RTL_CLONE_PROCESS_FLAGS_CREATE_SUSPENDED` 创建挂起的克隆体，拿到 `ProcessInformation->Thread` 后 `NtSetContextThread` 改 `Rip`，再恢复。优点是首线程起始地址不再落在反射函数上，缺点是句柄与挂起状态更显眼。

### 变体 2：不继承句柄的最小克隆

只用 `CREATE_SUSPENDED` 不带 `INHERIT_HANDLES`，克隆体只有最小句柄集；payload 全走 ntdll 分配与文件映射，减少句柄重叠这一取证信号。

### 变体 3：本进程反射（self-reflection）

`GetCurrentProcess()` 反射自己，克隆体成为「同映像、同命令行」的第二实例；常用于测试原语，也可作为「进程分裂」类 CTF 题的现象。

### 变体 4：反射到受信任宿主

选 `explorer.exe`、`RuntimeBroker.exe` 等常见宿主，克隆体继承其映像路径与签名，白名单产品容易放行；代价是宿主行为异常（窗口、COM 注册）会暴露。

### 变体 5：StartRoutine 指向系统函数

把 `StartRoutine` 指向 `ntdll!RtlExitUserThread`/`LdrLoadDll` 等已有函数，首线程起始地址完全落在合法模块内，规避「起始地址不在模块」的规则；实际逻辑靠 `StartContext` 里的结构体驱动。

### 变体 6：克隆体 + APC 二次注入

克隆体创建后只跑一个空转 `StartRoutine`，再用 `QueueUserAPC` 把真正 payload 塞进克隆体的可警报线程；把「反射」与「执行」再拆一层。

### 变体 7：跨会话/跨桌面反射

在目标会话内选一个宿主做反射，克隆体落在同一会话；跨会话需要 `SeTcbPrivilege` 或服务上下文，否则 `STATUS_ACCESS_DENIED`。

### 变体 8：WoW64 反射

32 位目标需要 32 位调用方或在 WoW64 侧用 `NtWow64CallFunction64` 之类桥接；跨位数直接失败，是 CTF 里常见的「为什么我的反射不生效」考点。

### 变体 9：反射 + 进程 Hollowing 组合

先用反射拿到一个「合法映像路径」的克隆体，再把其入口改成 shellcode；比直接 Hollowing 少一次 `CreateProcess`，但多一个克隆体的进程创建事件。

### 变体 10：检测规避型时间编排

原进程在反射后立刻退出、克隆体延迟执行；把「创建」与「执行」的时间差拉大到超过 EDR 的关联窗口，代价是克隆体长时间空转会被内存扫描发现。

## 工具与脚本模板

1. **Process Explorer / System Informer**：看线程起始地址、句柄表、映像路径与磁盘路径的差异。
2. **WinDbg**：在 `ntdll!RtlCreateProcessReflection` 与 `RtlpProcessReflectionStartup` 下断，观察参数块与克隆体创建。
3. **x64dbg**：调试克隆体首线程，核对 `StartRoutine`/`StartContext` 与 `ViewUnmap` 缺页。
4. **pe-sieve**：`pe-sieve64.exe /pid <pid> /shellc /dmode 3` 对原进程与克隆体分别扫描，比较 implant 报告。
5. **HollowsHunter**：全量扫描时对比同映像双实例的可执行私有页。
6. **API Monitor**：抓 `RtlCreateProcessReflection` 调用与参数；注意它拦截的是用户态导出。
7. **Process Monitor**：看进程/线程创建、句柄打开与文件读取，补齐 Sysmon 缺失的调用链。
8. **NtObjectManager**：`Get-NtProcess`、`Get-NtThread` 查看保护级别、句柄访问掩码与线程起始地址。
9. **Sysmon**：事件 1/8/10 与 `Microsoft-Windows-Kernel-Process` 对账。
10. **Volatility 3**：内存镜像里枚举 `_EPROCESS`，对比 `SeAuditProcessCreationInfo` 与磁盘路径。
11. **Detect It Easy**：判断克隆体映像节的编译特征与磁盘文件是否一致。
12. **只读核查脚本**（Python，仅枚举，不注入）：

```python
"""只读：列出同映像多实例与线程起始地址，判断是否存在反射克隆体嫌疑。"""
import ctypes
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

TH32CS_SNAPPROCESS = 0x2
class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
entry = PROCESSENTRY32W(); entry.dwSize = ctypes.sizeof(entry)
seen = {}
k32.Process32FirstW(snap, ctypes.byref(entry))
while True:
    seen.setdefault(entry.szExeFile, []).append((entry.th32ProcessID, entry.th32ParentProcessID))
    if not k32.Process32NextW(snap, ctypes.byref(entry)):
        break
k32.CloseHandle(snap)
for name, procs in seen.items():
    if len(procs) > 1:
        print(f"{name}: {procs}")
```

> 该脚本只读取进程快照，不打开目标、不注入；用于 CTF 取证阶段先定位「同映像双实例」再决定下一步。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 把 `StartRoutine` 写成自己分配的页 | 克隆体首线程起始地址不在任何模块内 | 私有页可执行但会被扫描规则命中 | `Get-Process` 看 `StartAddress` 是否落在模块范围 |
| 忘记 `INHERIT_HANDLES` 却依赖原句柄 | 克隆体里 `ReadFile`/注册表访问失败 | 默认只复制最小句柄集 | 对比 `handle.exe` 输出与原进程 |
| 在克隆体里调用 `user32` 共享节 | 访问 `gSharedInfo` 缺页崩溃 | `ViewUnmap` 节不复制 | WinDbg 看缺页地址落在哪个节 |
| `Size` 字段没初始化 | `STATUS_INVALID_PARAMETER` | 结构体版本差异 | 从 phnt 头文件取当前布局，打印 `Size` |
| 对 PPL/受保护进程反射 | `STATUS_ACCESS_DENIED` | 保护级别拒绝 `CREATE_THREAD` | `NtObjectManager` 查 `ProtectionLevel` |
| 反射后立即关目标句柄 | 克隆体创建成功但原进程崩溃 | 反射仍持有目标进程引用 | 先等 `EventHandle` 或克隆体出现再关 |
| 把「无 CreateProcess 事件」当唯一判据 | 误报普通服务创建 | 服务/COM 激活同样可无 Sysmon 1 | 与进程创建回调、线程起始地址联合判定 |
| 跨位数反射 | `STATUS_INVALID_PARAMETER` | x86/x64 地址空间不兼容 | 比对调用方与目标 `IsWow64Process` |

## 进阶方向

- **克隆体的页表取证**：用 `NtQueryVirtualMemory` 枚举克隆体的 `MEM_PRIVATE` 可执行页，与 pe-sieve 的 implant 区域对齐，形成「克隆体执行证据链」。
- **回调归因链**：把 `PsSetCreateProcessNotifyRoutineEx` 的 `CreateInfo->ImageFileName`、`CommandLine`、父进程 `SeAuditProcessCreationInfo` 三者组合，研究「有进程无命令行」的判据阈值。
- **跨原语组合**：reflection + `NtCreateProcessEx` + `RtlAddFunctionTable`，在无映像备份的克隆体里伪造合法调用栈，对抗调用栈归因。
- **检测工程**：用 ETW-TI 的 `KERNEL_AUDIT_API_OPENPROCESS` + 线程创建事件做状态机，比对「准备阶段」与「执行阶段」的进程 ID 不一致。
- **CTF 出题**：把「克隆体里 user32 崩溃」与「Sysmon 1 缺失」做成两条线索，要求选手同时解释原语与取证断口。

## 参考来源

1. [phnt — Windows Native API 头文件（RtlCreateProcessReflection 原型）](https://github.com/winsiderss/phnt)（访问于 2026-12-14）
2. [pe-sieve — 进程内存扫描与 RTL_CLONE_PROCESS_FLAGS 常量](https://github.com/hasherezade/pe-sieve)（访问于 2026-12-14）
3. [System Informer — 进程/线程/句柄可视化](https://github.com/winsiderss/systeminformer)（访问于 2026-12-14）
4. [Microsoft Learn — PsSetCreateProcessNotifyRoutineEx](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex)（访问于 2026-12-14）
5. [MITRE ATT&CK — T1055 Process Injection](https://attack.mitre.org/techniques/T1055/)（访问于 2026-12-14）
6. [Sysinternals Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)（访问于 2026-12-14）
7. [x64dbg 文档](https://github.com/x64dbg/x64dbg)（访问于 2026-12-14）
8. [Vergilius Project — Windows 结构体参考（EPROCESS/ETHREAD）](https://www.vergiliusproject.com/)（访问于 2026-12-14）
