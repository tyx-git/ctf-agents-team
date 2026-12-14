---
title: "CTF Pwn - NtCreateThreadEx 与 RtlCreateUserThread"
categories: ["pwn"]
topics:
  - "线程创建原语的参数契约与 flag"
  - "挂起创建与起始地址选择"
  - "自定义栈与远程线程"
  - "线程创建事件的归因面"
signals:
  - "目标进程新增线程且起始地址不在任何已加载模块内"
  - "导入表没有 CreateRemoteThread，但远程线程确实被创建"
  - "线程创建通知回调中 Create 为真而起始地址指向私有内存"
  - "调用栈出现 RtlCreateUserThread 且不在常规加载路径中"
  - "线程栈落在 MEM_MAPPED 区域而非默认的保留栈空间"
  - "线程以挂起状态创建，随后上下文被改写"
  - "线程创建事件与 image/section 映射事件时间高度接近"
  - "远程线程起始地址为 LoadLibraryW 等合法导出，但参数指向远程内存"
load_when: "需要选择或识别线程创建原语、判断远程线程起始地址是否可疑、或分析线程创建事件为何缺失时加载本文"
---

# CTF Pwn - NtCreateThreadEx 与 RtlCreateUserThread

> **适用版本**：`NtCreateThreadEx` 自 Windows Vista/Server 2008 起可用，Win7–11 24H2/25H2 语义稳定；`RtlCreateUserThread` 是 ntdll 长期导出，Win11 仍可调用；`PsSetCreateThreadNotifyRoutineEx` 需 Windows 10 及以上
> **最后更新**：2026-12-14
> **覆盖**：三个线程创建原语（`CreateRemoteThread`、`NtCreateThreadEx`、`RtlCreateUserThread`）的参数契约、flag 组合、起始地址与栈控制，以及线程创建事件的归因判据
> **参考**：CreateRemoteThread、PsSetCreateThreadNotifyRoutineEx、Waiting Thread Hijacking
> **边界**：不创建线程的执行面（APC）见 `pwn-queue-user-apc2.md`；不创建线程的执行面见 `pwn-threadless-injection.md`；用线程池 worker 承载起始地址见 `pwn-poolparty-injection.md`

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

线程创建是最容易被记录的动作之一，判据的核心是「起始地址是否属于已加载模块」。逐条如下：

1. 看到目标进程新增线程，起始地址落在 `MEM_PRIVATE` 或匿名 `MEM_MAPPED` 区域 → 意味着入口不是模块导出，直接指向投放的载荷 → 用 `NtQueryInformationThread` 取起始地址并与模块范围比对。
2. 看到二进制导入表里没有 `CreateRemoteThread`/`CreateRemoteThreadEx`，但目标进程出现远程线程 → 意味着走了 `NtCreateThreadEx` 直接调用或 `RtlCreateUserThread` → 查 ntdll 调用点与调用栈残留。
3. 看到 `PsSetCreateThreadNotifyRoutineEx` 回调里 `Create=TRUE` 且 `StartAddress` 不在模块区间 → 意味着内核侧已能直接判定异常线程 → 这条判据不依赖用户态 hook，优先级最高。
4. 看到调用栈中出现 `RtlCreateUserThread` 且调用者不是加载器/运行时 → 意味着使用了这个语义更宽的替代原语 → 记录 `StackReserved`/`StackCommit` 与默认栈的差异。
5. 看到线程的栈区域落在映射区而非默认栈保留段 → 意味着把栈也做成了载荷的一部分（自定义栈）→ 用 `VirtualQueryEx` 按 TEB 的 `StackBase`/`StackLimit` 取类型。
6. 看到线程以 `CREATE_SUSPENDED` 创建、随后 `SetThreadContext` 改 `RIP` → 意味着「挂起-改写-恢复」三段式，用于延迟暴露 → 对齐这三个事件的顺序与时间。
7. 看到线程创建事件与 section 映射/image 写入事件在毫秒级内相邻 → 意味着同一投放流程的两个阶段 → 用 PID + 时间窗做关联，不必依赖单一事件。
8. 看到远程线程起始地址是 `kernel32!LoadLibraryW` 之类的合法导出 → 意味着经典 DLL 注入，起始地址合法但参数指向远程内存 → 检查该地址是否被用作参数块的落点。
9. 看到进程句柄表新增 `Thread` 类型句柄，而目标进程是别人的 → 意味着跨进程线程创建 → 结合 `PROCESS_CREATE_THREAD` 授权判断来源进程。
10. 看到 `NtCreateThreadEx` 的 `CreateFlags` 带 `SKIP_THREAD_ATTACH` 等位 → 意味着刻意跳过 DLL 通知，降低用户态可见性 → 以内核通知与 ETW-TI 交叉验证，不要只看用户态。

## 核心知识点

### 三个原语的参数契约对照

| 原语 | 暴露面 | 关键参数 | 适用与限制 |
| --- | --- | --- | --- |
| `CreateRemoteThread` | kernel32 文档化 | `CREATE_SUSPENDED`（0x4）、`STACK_SIZE_PARAM_IS_A_RESERVATION`（0x10000） | 需要 `PROCESS_CREATE_THREAD`、`PROCESS_VM_OPERATION`、`PROCESS_VM_WRITE`、`PROCESS_VM_READ`、`PROCESS_QUERY_INFORMATION`；flag 少，行为最可预测 |
| `NtCreateThreadEx` | ntdll 未文档化导出 | `StartRoutine`、`Argument`、`CreateFlags`、`ZeroBits`、`StackSize`、`MaximumStackSize`、`AttributeList` | 可控制栈大小与零位、可用更多 flag、可传属性列表；起始地址与参数直接由调用者指定 |
| `RtlCreateUserThread` | ntdll 文档化导出 | `SecurityDescriptor`、`CreateSuspended`、`StackZeroBits`、`StackReserved`、`StackCommit`、`StartAddress`、`StartParameter` | 显式「用户线程」语义，可自定义栈保留/提交；常被当作 `CreateRemoteThread` 的替代 |

三者的共同点：都要一个目标进程句柄、一个起始地址、一个参数指针；差异在「栈怎么给」和「flag 有多少」。CTF 题面若只给了 `CreateRemoteThread` 的 hook 信息，正确答案往往是换用后两者之一，但归因面并不会因此消失。

### `NtCreateThreadEx` 的 flag 分层

`CreateFlags` 是位掩码，与「线程何时开始执行」「是否通知 DLL」「是否对调试器可见」相关。已核验的常用位是 `THREAD_CREATE_FLAGS_CREATE_SUSPENDED`（0x1）：置位后线程创建即挂起，需 `NtResumeThread` 才运行，这是「挂起-改写-恢复」的基础。其余位（如 `SKIP_THREAD_ATTACH`、`HIDE_FROM_DEBUGGER`、`SKIP_STACK_IN_SMALL` 等）的数值与语义**以 phnt 的定义为准**，不同资料给出的顺序与取值不完全一致，写作或复现时不要凭记忆拼常量。实践建议：只依赖 0x1 与 `0`（立即运行）两种组合，其余通过读取 `winternl.h`/phnt 头确认。

一个容易忽略的细节：挂起创建后，线程的初始上下文已可按 `CONTEXT` 读取与改写，这意味着「起始地址」在创建时就被固定，改写在创建之后发生——事件顺序上是「创建 → 改写 → 恢复」，检测应盯住三次动作的组合，而不是只看创建。

### `RtlCreateUserThread` 的栈控制与挂起语义

该原语显式接受 `StackReserved`/`StackCommit`/`StackZeroBits`，因此可以把线程栈放在调用者选定的区域附近（受 `ZeroBits` 约束）。这带来两个后果：

- **栈可以落在映射区**：若载荷本身在匿名 section 里，栈也可以贴着它放，`TEB->StackBase` 指向非默认区域，成为判据；
- **挂起语义等价于 `CREATE_SUSPENDED`**：创建时给 `TRUE`，线程不运行，等 `ResumeThread`；其间可改上下文、可写参数块。

它也是「没有 `CreateRemoteThread` 也能起远程线程」的主要替代品，因此在只 hook Win32 API 的环境里表现更好，但对内核通知与 ETW-TI 没有任何规避效果。

### 起始地址的合法性判定

判定顺序建议固定为三步，避免被「地址看起来像模块」误导：

1. **查模块区间**：枚举目标进程模块的 `[Base, Base+SizeOfImage)`，起始地址落在任一区间内才算「有背书」；
2. **查地址内容**：若在模块内，确认该地址是否为函数序言（`push`/`sub rsp`/`mov` 等），防止「模块内数据地址」被当作代码；
3. **查页面属性**：`VirtualQueryEx` 取该地址的 `Protect` 与 `Type`，可执行且 `MEM_IMAGE` 属正常，`MEM_PRIVATE`/`MEM_MAPPED` 属异常。

三步都通过才可判「合法起点」。实践中大量样本落在第一步就失败：起始地址在私有内存，模块区间完全不含它。反之，若起始地址是 `LoadLibraryW`，三步都会通过——此时要看**参数**，而不是起点。

### 归因面：线程创建通知、ETW-TI 与起始地址

- `PsSetCreateThreadNotifyRoutine` 在**创建者线程**上回调；`PsSetCreateThreadNotifyRoutineEx` 的 `PsCreateThreadNotifyNonSystem` 变体在**新线程**上回调（Windows 10+）。后者能拿到更完整的线程上下文，但也意味着回调执行时线程可能已被调度。
- ETW-TI 侧有线程创建/挂起/恢复相关事件，与进程创建事件可组成时间线；线程创建事件带起始地址，是「不依赖 hook」的判据。
- 起始地址是三者共同的锚点：无论哪个原语、无论 flag 怎么组合，入口地址都必须交给内核，而这个值会被记录下来。对抗方向因此不是「换 API」，而是「让入口地址看起来合法」（模块内 gadget、已加载函数、入口点改写）或「根本不创建线程」（`pwn-threadless-injection.md`、`pwn-queue-user-apc2.md`）。

### 时效性：当前版本窗口与失效分层

| 能力/检查点 | 引入窗口 | 当前状态（2026-12） | 说明与被谁取代 |
| --- | --- | --- | --- |
| `CreateRemoteThread` + `CREATE_SUSPENDED` | Windows 2000 起 | 可用 | 文档化行为，flag 少；最容易被 hook 与记录 |
| `NtCreateThreadEx`（含 0x1 挂起位） | Vista/Server 2008 起 | 可用 | 未文档化但公开；可绕过 Win32 层 hook，躲不过内核通知 |
| `RtlCreateUserThread` 自定义栈 | 长期可用 | 可用 | 栈落点可控，TEB 栈边界成为新的判据 |
| `PsSetCreateThreadNotifyRoutineEx` | Windows 10 起 | 可用（检测面） | 回调在新线程上下文执行，可拿到起始地址 |
| ETW-TI 线程与映射事件关联 | 2019–2024 逐步完善 | 可用（检测面） | 2024 年公开清单已包含线程上下文改写与 APC 排队事件 |
| 用户态 hook 覆盖远程线程创建 | 长期 | 已被绕过（对抗面） | 直接 syscall/ntdll 调用即可绕过；应以内核侧为准 |
| 「不创建线程」执行面 | 2025-04 Waiting Thread Hijacking、Entry Point Injection | 条件可用 | 完全消除线程创建事件，归因转向内存与回调，见 `pwn-threadless-injection.md` |
| 内核 shadow stack（KCET） | Win11 24H2 + HVCI | 条件可用 | 约束内核返回地址，不拦用户态线程起点，见 `pwn-process-ghosting.md` 的进阶方向 |

## 攻击链与解题流程

### Step 1：确认目标句柄与可用原语

**目的**：确定拿得到 `PROCESS_CREATE_THREAD` 等访问位，并选一个当前环境未被打点的原语。

**命令**：

```powershell
# 目标进程基本信息与保护级别
Get-Process -Id 1234 | Select-Object Id, ProcessName, Path, StartTime
# 查看目标进程已加载模块，作为「模块区间」基线
Get-Process -Id 1234 | Select-Object -ExpandProperty Modules | Select-Object ModuleName, BaseAddress
```

```c
HANDLE hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                           PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                           FALSE, target_pid);
if (!hProc) { /* 权限不足或 PPL，换目标或换执行面 */ }
```

**失败分支**：`OpenProcess` 报 `ERROR_ACCESS_DENIED` → 目标是受保护进程或无权限，改走同进程内路径或 `pwn-threadless-injection.md`；句柄拿到但 `NtCreateThreadEx` 仍失败 → 检查是否少了 `THREAD_ALL_ACCESS` 之外的必需位，或安全产品在通知里否决。

### Step 2：选择起始地址与参数落点

**目的**：决定入口落在模块内还是私有内存，这一步直接决定事后能否被判定。

**命令**：

```c
// 方案 A：模块内合法导出（如 LoadLibraryW），参数指向远程内存中的路径
// 方案 B：私有可执行内存中的存根（最小 ret，用于验证链）
// 无论哪种，先确认目标地址页属性
MEMORY_BASIC_INFORMATION mbi;
VirtualQueryEx(hProc, candidate, &mbi, sizeof(mbi));
// mbi.Type == MEM_IMAGE 且 mbi.Protect 可执行 -> 有模块背书
```

**失败分支**：`VirtualQueryEx` 返回 0 → 地址未映射，写入后再跳必崩；`mbi.Protect` 为 `PAGE_READONLY`/`PAGE_NOACCESS` → 要么先改保护（会留下保护事件），要么换落点。

### Step 3：以挂起方式创建线程

**目的**：先拿到线程句柄而不让它跑，为参数写入或上下文改写留出窗口。

**命令**：

```c
HANDLE hThread = NULL;
NTSTATUS st = NtCreateThreadEx(&hThread, THREAD_ALL_ACCESS, NULL, hProc,
                               start_routine, start_arg,
                               THREAD_CREATE_FLAGS_CREATE_SUSPENDED /* 0x1 */,
                               0, 0, 0, NULL);

// 等价替代：RtlCreateUserThread，可自定义栈
HANDLE hThread2 = NULL;
RtlCreateUserThread(hProc, NULL, TRUE /* CreateSuspended */, 0,
                    0, 0, start_routine, start_arg, &hThread2, NULL);
```

**失败分支**：`STATUS_ACCESS_DENIED` → 目标句柄缺少 `PROCESS_CREATE_THREAD`，或被杀软在通知阶段拦截；`STATUS_INVALID_PARAMETER` → `CreateFlags` 取值不对（只用 0x1 或 0），或 `RtlCreateUserThread` 的栈参数组合非法；`STATUS_THREAD_IS_TERMINATING` → 目标进程正在退出，换目标。

### Step 4：写入参数或改写上下文

**目的**：在线程尚未运行时完成参数/寄存器布局，避免运行后再改带来竞态。

**命令**：

```c
// 若起始地址需要一个指针参数：在目标进程分配并写入
NtAllocateVirtualMemory(hProc, &remote_buf, 0, &len, MEM_COMMIT, PAGE_READWRITE);
NtWriteVirtualMemory(hProc, remote_buf, param, param_len, &written);

// 或改写挂起线程的上下文（RIP/RSP/RCX 按调用约定）
CONTEXT ctx = {0};
ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
NtGetContextThread(hThread, &ctx);
ctx.Rip = (DWORD64)start_routine;
ctx.Rcx = (DWORD64)start_arg;
NtSetContextThread(hThread, &ctx);
```

**失败分支**：`NtAllocateVirtualMemory` 返回 `STATUS_CONFLICTING_ADDRESSES` → 固定地址被占用，改由内核选；上下文写入成功但恢复后仍跳原入口 → `ContextFlags` 未包含 `CONTEXT_CONTROL`，或原语在恢复时会重置上下文。

### Step 5：恢复执行并做归因验证

**目的**：触发执行，并用工具验证「线程起点是否在模块内」这一最终判据。

**命令**：

```c
ResumeThread(hThread);   // 或 NtResumeThread
WaitForSingleObject(hThread, 5000);
```

```powershell
# 验证：枚举目标进程线程并查询起始地址
python thread_probe.py 1234
```

**失败分支**：恢复后线程立即退出（`GetExitCodeThread` 非零）→ 参数块未写或入口地址无效；线程始终不运行 → 仍处于挂起，或 `SuspendThread` 计数未清零；验证脚本报起始地址查询失败 → 权限不足，改用内核侧数据（ETW-TI/进程通知）确认。

## 常见变体与绕过

1. **`NtCreateThreadEx` + `SKIP_THREAD_ATTACH`**：跳过 DLL 通知，降低用户态可见性。失效条件：内核线程通知与 ETW-TI 仍记录创建动作，flag 只影响加载器行为。
2. **`RtlCreateUserThread` 自定义栈**：栈落在映射区，载荷与栈同源。失效条件：`TEB->StackBase/Limit` 指向非默认区域，属强信号。
3. **挂起创建 + `SetThreadContext`**：先建后改，规避「创建时起点」检查若只记录首值。失效条件：创建与改写是两个事件，组合即可还原。
4. **起始地址用 `LoadLibraryW`**：起点合法，参数指向远程路径。失效条件：参数落在远程内存且该地址被写入过，写事件与映射事件可查。
5. **起始地址用模块内 gadget**：`jmp [rip+off]` 之类跳板落在合法节内。失效条件：需要先改内存，改动落在 `PAGE_EXECUTE_WRITECOPY` 页会破坏共享位。
6. **`NtCreateThreadEx` 带属性列表**：用 `PS_ATTRIBUTE_LIST` 传栈/父线程等属性。失效条件：属性列表内容也可被记录，且起始地址仍必须给出。
7. **跨会话/跨桌面创建**：目标在不同 session，句柄需相应权限。失效条件：`PROCESS_CREATE_THREAD` 之外还要能打开目标，权限链更长。
8. **复用已有线程的挂起计数**：先 `SuspendThread` 再恢复，伪装成一次挂起。失效条件：挂起/恢复事件均被记录，且线程起点不变。
9. **不创建线程（EPI/等待线程劫持）**：改写入口点或等待线程的返回路径，完全不产生线程创建事件。失效条件：归因转向内存改写与回调，见 `pwn-threadless-injection.md`。
10. **APC 队列**：`QueueUserAPC`/`NtQueueApcThread` 在已有线程上执行。失效条件：APC 排队事件与告警线程状态可查，见 `pwn-queue-user-apc2.md`。

## 工具与脚本模板

1. WinDbg `~*k`：列出目标进程所有线程的调用栈，起点异常的线程一目了然。
2. WinDbg `!thread <addr> 7`：查看线程的起始地址、TEB、栈边界与优先级。
3. Process Hacker / System Informer：线程页直接显示 `Start Address` 与所属模块，非模块地址高亮。
4. `Get-Process -Module` / `EnumProcessModules`：建立模块区间基线，供起始地址比对。
5. `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)`：脚本化取起始地址的标准手段。
6. `logman start ti -p Microsoft-Windows-Threat-Intelligence -o ti.etl`：采集线程创建/挂起/恢复与上下文改写事件。
7. Sysmon Event ID 8（CreateRemoteThread）：与 ETW-TI 互补，验证远程线程是否被记录。
8. pe-sieve / hollows_hunter：扫描线程起点异常与无备份模块，作为批处理入口。
9. Volatility3 `windows.thrdscan`：内存镜像中恢复线程对象与起始地址，用于离线取证。
10. `dumpbin /exports`：确认候选起始地址是否为模块导出，避免把数据地址当函数。
11. 下列只读脚本，枚举目标进程线程并判定起始地址是否落在已加载模块内。

```python
# thread_probe.py —— 只读：列出目标进程线程及其起始地址归属
# 用法：python thread_probe.py <pid>
import ctypes
import ctypes.wintypes as wt
import sys

TH32CS_SNAPTHREAD = 0x00000004
THREAD_QUERY_LIMITED_INFORMATION = 0x0800
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
LIST_MODULES_ALL = 0x03
ThreadQuerySetWin32StartAddress = 9

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ThreadID", wt.DWORD),
        ("th32OwnerProcessID", wt.DWORD),
        ("tpBasePri", wt.DWORD),
        ("tpDeltaPri", wt.DWORD),
        ("dwFlags", wt.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenThread.restype = wt.HANDLE
k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
ntdll.NtQueryInformationThread.argtypes = [
    wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.ULONG, ctypes.POINTER(wt.ULONG)
]
psapi.EnumProcessModulesEx.argtypes = [
    wt.HANDLE, ctypes.POINTER(wt.HMODULE), wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD
]
psapi.GetModuleInformation.argtypes = [
    wt.HANDLE, wt.HMODULE, ctypes.POINTER(MODULEINFO), wt.DWORD
]


def module_ranges(pid):
    """返回 [(base, base+size)]，用于判断起始地址是否有模块背书。"""
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return []
    try:
        mods = (wt.HMODULE * 1024)()
        need = wt.DWORD()
        if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods),
                                          ctypes.byref(need), LIST_MODULES_ALL):
            return []
        out = []
        for i in range(need.value // ctypes.sizeof(wt.HMODULE)):
            info = MODULEINFO()
            if psapi.GetModuleInformation(h, mods[i], ctypes.byref(info),
                                          ctypes.sizeof(info)):
                out.append((info.lpBaseOfDll or 0, (info.lpBaseOfDll or 0) + info.SizeOfImage))
        return out
    finally:
        k32.CloseHandle(h)


def start_address(tid):
    h = k32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, tid)
    if not h:
        return None
    try:
        buf = ctypes.c_void_p()
        ret = wt.ULONG()
        st = ntdll.NtQueryInformationThread(h, ThreadQuerySetWin32StartAddress,
                                            ctypes.byref(buf), ctypes.sizeof(buf),
                                            ctypes.byref(ret))
        return buf.value if st == 0 else None
    finally:
        k32.CloseHandle(h)


def main(pid):
    ranges = module_ranges(pid)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snap == wt.HANDLE(-1).value:
        raise SystemExit("CreateToolhelp32Snapshot 失败")
    entry = THREADENTRY32()
    entry.dwSize = ctypes.sizeof(THREADENTRY32)
    try:
        ok = k32.Thread32First(snap, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == pid:
                addr = start_address(entry.th32ThreadID)
                if addr is None:
                    print(f"[?] tid={entry.th32ThreadID:<6} 起始地址不可读（权限）")
                else:
                    inside = any(lo <= addr < hi for lo, hi in ranges)
                    tag = "模块内" if inside else "模块外"
                    mark = "  " if inside else "[!]"
                    print(f"{mark} tid={entry.th32ThreadID:<6} start=0x{addr:012x} {tag}")
            ok = k32.Thread32Next(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法：python thread_probe.py <pid>")
    main(int(sys.argv[1]))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `NtCreateThreadEx` 返回 `STATUS_INVALID_PARAMETER` | `CreateFlags` 用了猜测的常量，或栈大小参数超出限制 | 只用 0x1 与 0 两种取值验证；栈参数先传 0 让系统默认 |
| `OpenProcess` 成功但创建线程被拒 | 安全产品在线程创建通知里否决，而非句柄权限问题 | 对比 `PROCESS_CREATE_THREAD` 是否真的授予；换目标进程验证 |
| 挂起创建后恢复，线程仍跳原入口 | 上下文未包含 `CONTEXT_CONTROL`，或恢复时网易重置上下文 | 打印 `ContextFlags`，先 `NtGetContextThread` 再写回并复核 |
| 起始地址查询返回空 | 目标线程已退出，或权限不足（`THREAD_QUERY_LIMITED_INFORMATION` 之外还需要更高权限） | 线程退出则改用创建时记录值；权限问题改用内核侧事件 |
| `RtlCreateUserThread` 成功但线程立刻崩溃 | `StackReserved`/`StackCommit` 组合非法，或栈区域不可写 | 用默认栈参数复现；再逐步加自定义栈，确认每一步 `VirtualQueryEx` 结果 |
| 线程起点在模块内但仍被判定异常 | 起点是数据地址而非函数序言，或被用作跳板 | 反汇编起点前 16 字节，确认是合法序言；再检查是否有写入落在该页 |
| `LoadLibraryW` 作起点但 DLL 未加载 | 参数指针无效、字符串未以 NUL 结尾，或架构位数不匹配 | 目标进程读回参数字符串；位数用 `IsWow64Process2` 确认 |
| 线程创建事件缺失但线程存在 | 用户态 hook 被绕过，或事件采集未开启 | 打开 ETW-TI 会话与内核通知验证；不要以用户态 hook 缺席作结论 |

## 进阶方向

- **不创建线程**：`pwn-threadless-injection.md`（EPI、等待线程翻转等免线程路径）与 2025-04 的 Waiting Thread Hijacking 完全消除线程创建事件，是本文对抗设计的直接延续。
- **APC 执行面**：`pwn-queue-user-apc2.md` 覆盖 `QueueUserAPC2`/SpecialUserAPC 的队列条件与归因，用于在已有线程上触发执行。
- **入口点与回调**：`pwn-instrumentation-callback.md` 与 `pwn-shellcode-callback-execution.md` 讨论不经过线程创建的 callback 执行面。
- **线程池**：`pwn-poolparty-injection.md` 用 worker factory 承载起始地址，线程池的合法回调可掩盖起点异常。
- **映射载体**：`pwn-section-remote-map.md` 提供不落盘的内存来源，与本篇的线程创建组合即最小注入链。
- **内核态约束**：KCET 与内核 shadow stack（见 `pwn-process-ghosting.md` 的进阶方向与 SSTIC 2025 论文）只影响内核返回地址，用户态线程起点不受约束，建模时要分开。

## 参考来源

1. Microsoft Learn, *CreateRemoteThread*：`CREATE_SUSPENDED`（0x4）、`STACK_SIZE_PARAM_IS_A_RESERVATION`（0x10000）与所需五项进程访问位的权威说明。https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread （访问于 2026-12-14）
2. Microsoft Learn, *PsSetCreateThreadNotifyRoutineEx*：`PsCreateThreadNotifyNonSystem` 回调在新线程上下文执行，旧版在创建者线程执行。https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutineex （访问于 2026-12-14）
3. Check Point Research, *Waiting Thread Hijacking*（hasherezade，2025-04-14）：无需创建线程即触发执行的路径，说明线程创建事件之外仍存在执行面。https://research.checkpoint.com/2025/waiting-thread-hijacking/ （访问于 2026-12-14）
4. Kudaes, *EPI（Entry Point Injection）*：以改写入口点实现 threadless 执行的最小实现，用于对照「起点合法性」这一判据。https://github.com/Kudaes/EPI/ （访问于 2026-12-14）
5. Black Lantern Security, *Detecting Process Injection*（2024-07-16）：线程创建原语的检测面、ETW-TI 事件清单与起始地址归属判定的公开整理。https://blog.blacklanternsecurity.com/p/detecting-process-injection （访问于 2026-12-14）
6. Connor McGarr, *Kernel CET and Shadow Stacks*（2025-02-03）：KCET 需 HVCI、`CONTEXT_KERNEL_CET` 与内核上下文的关系，用于界定用户态线程起点约束的边界。https://connormcgarr.github.io/km-shadow-stacks/ （访问于 2026-12-14）
7. SSTIC 2025, *Windows Kernel Shadow Stack Mitigation*（Aulnette、Jullian）：内核 shadow stack 的实现分析与约束范围，补充上下文改写在内核侧的失效条件。https://www.sstic.org/media/SSTIC2025/SSTIC-actes/windows_kernel_shadow_stack_mitigation/SSTIC2025-Article-windows_kernel_shadow_stack_mitigation-aulnette_jullian.pdf （访问于 2026-12-14）
