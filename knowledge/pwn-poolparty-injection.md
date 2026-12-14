---
title: "CTF Pwn - PoolParty 线程池注入"
categories: ["pwn"]
topics:
  - Worker Factory 与 TP_* 结构
  - 八个变体与触发路径
  - 跨进程句柄复制
  - 线程池生命周期与归因
  - 未背书回调检测
signals:
  - "目标线程启动地址仍是 ntdll!TppWorkerThread"
  - "NtQuerySystemInformation(SystemExtendedHandleInformation) 枚举句柄"
  - "DuplicateHandle 复制 WorkerFactory 或 IoCompletion"
  - "NtQueryInformationWorkerFactory 读取 StartRoutine"
  - "TP_WORK/TP_TIMER 等结构出现在私有堆"
  - "NtSetIoCompletion 出现跨进程调用"
  - "题目提到 PoolParty、SharpParty 或线程池注入"
  - "EDR 只查 CreateRemoteThread 而漏报"
load_when: "题目要求不调用 CreateRemoteThread 完成注入，或需要利用目标已有线程池 worker 执行回调时加载。"
---

# CTF Pwn - PoolParty 线程池注入
> **适用版本**：Windows 10 1507–11 24H2 用户态；线程池结构偏移随 build 变化
> **最后更新**：2026-12-14
> **覆盖**：线程池对象模型、八个变体、句柄复制、触发回收与归因检测
> **参考**：SafeBreach PoolParty、FortiEDR 覆盖报告、SharpParty
> **边界**：本文不提供完整利用代码；无线程入口劫持见 pwn-threadless-injection.md，执行后自毁见 pwn-self-destruct.md。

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

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 目标没有 `CreateRemoteThread`，但 worker 线程执行了异常回调 | 线程池工作项被插入 | 查 `TppWorkerThread` 的调用栈与回调地址归属 |
| 线程启动地址仍是 `ntdll!TppWorkerThread` | 启动地址合法，线程创建启发式失效 | 转向回调地址、TP_* 结构与跨进程句柄 |
| 进程句柄表里出现来自其他进程的 `WorkerFactory` | 攻击者复制了线程池句柄 | 查 `DuplicateHandle` 来源与句柄权限 |
| 私有堆出现 `TP_WORK`/`TP_TIMER`/`TP_IO` 结构 | 工作项结构在目标内被伪造 | 用 WinDbg `dt nt!_TP_*` 核对布局与回调字段 |
| 出现跨进程 `NtSetIoCompletion` | 通过 IOCP 唤醒 worker | 查完成端口句柄是否被复制、调用者是谁 |
| 线程数短时间上升后回落 | 变体 1 通过新建 worker 触发 StartRoutine | 抓 worker 创建时的 StartRoutine 与 StartParameter |
| 回调地址落在私有可执行页 | 载荷未被模块背书 | `VirtualQueryEx` 看 `MEM_PRIVATE` + `PAGE_EXECUTE_*` |
| 目标启用了 ACG | 私有页不可执行，回调直接失败 | 先查 `ProcessDynamicCodePolicy`，再决定是否换原语 |

## 核心知识点

### 线程池的对象模型：Worker Factory 与 TP_*

Windows Vista 起重构了用户态线程池：每个进程有默认线程池，由 worker factory 管理 worker 线程，worker 从队列里取工作项执行。工作项不是“线程”，而是 `TP_WORK`、`TP_WAIT`、`TP_IO`、`TP_TIMER`、`TP_ALPC`、`TP_JOB`、`TP_DIRECT` 等结构，挂到对应的队列上，由 worker 线程回调。

这带来一个关键性质：**执行载荷的是目标进程本来就有的 worker 线程**，其启动地址是 `ntdll!TppWorkerThread`，看起来完全合法。攻击者不需要 `CreateRemoteThread`，也不需要改线程入口，只需要让某个工作项的“回调地址”指向自己的代码。

worker factory 自身也有 `StartRoutine` 与 `StartParameter`：新 worker 创建时会调用它做初始化。改掉这两个字段，就能让“下一个新建的 worker”执行载荷。这是八个变体里最直接的一个，但它依赖“确实会创建新 worker”，已有 worker 不会重新走 StartRoutine。

### 八个变体：注入点与触发路径

SafeBreach 在 2023-12 公开了八个变体，区别在于“伪造哪种工作项”和“用什么触发”：

1. **Worker Factory**：改 `StartRoutine`/`StartParameter`，触发条件是线程池扩容。
2. **TP_WORK**：伪造工作项并挂到工作队列，触发条件是 worker 取队列。
3. **TP_WAIT**：伪造等待项并绑定事件/句柄，触发条件是等待完成。
4. **TP_IO**：伪造 I/O 完成项，触发条件是通过 IOCP 投递完成包。
5. **TP_ALPC**：伪造 ALPC 工作项，触发条件是端口消息到达。
6. **TP_JOB**：把工作项挂到 job 对象，触发条件是 job 通知。
7. **TP_DIRECT**：直接投递工作项，触发条件是 worker 调度。
8. **TP_TIMER**：伪造定时器项并设置到期时间，触发条件是定时器到期。

它们的共同点是“向目标已有队列插入一个回调”，差异在于结构布局、所需句柄与触发 API。变体 1 不需要伪造 TP_* 结构，但需要制造 worker 扩容；变体 8 最稳定，因为定时器到期不依赖外部事件，只要时间到就会回调。

### 句柄复制与结构布局

跨进程操作线程池，第一步是拿到目标进程的线程池句柄。常见路径是：

1. `NtQuerySystemInformation(SystemExtendedHandleInformation = 0x40)` 枚举系统句柄表。
2. 按 `ObjectTypeIndex` 找 `WorkerFactory`（对象类型名随版本可能是 `TpWorkerFactory`/`WorkerFactory`）、`IoCompletion`、`Timer` 等。
3. `DuplicateHandle` 把目标句柄复制到当前进程，拿到可操作的引用。
4. 用 `NtQueryInformationWorkerFactory(WorkerFactoryBasicInformation)` 读 `StartRoutine`/`StartParameter`，确认偏移与当前值。

随后要在目标进程里分配并写入 TP_* 结构。结构大小与字段偏移随 Windows build 变化，不能硬编码；常见做法是按目标 build 的符号或逆向结果算偏移，再用 `VirtualAllocEx` + `WriteProcessMemory` 落地。回调地址、上下文参数、队列链指针都要填对，否则 worker 取到的是一个半成品结构，直接蓝屏或进程崩溃。

### 触发与回收：IOCP、定时器、ALPC

不同变体的触发方式不同：

- **IOCP**：把完成包投递到目标完成端口（`NtSetIoCompletion`），worker 取到后调用 `TP_IO` 的回调。需要目标已有完成端口，且句柄可复制。
- **定时器**：设置 `TP_TIMER` 的到期时间，到点后由线程池调度。最不依赖外部条件，但时间精度受系统时钟影响。
- **事件/等待**：`TP_WAIT` 绑定的事件被 `SetEvent` 后触发；需要能操作目标的事件句柄。
- **ALPC**：向目标端口发消息；需要端口名与连接权限。
- **Worker Factory**：制造扩容（例如让现有 worker 阻塞），新 worker 创建时执行 `StartRoutine`。

回收同样重要：工作项执行完后，线程池可能复用或释放结构。如果注入方在回调返回前释放了承载回调的页，worker 可能在下一次调度时读到已释放内存。Payload 应当快速完成（例如只 `CreateThread` 后返回），把长任务交给新线程，避免阻塞线程池导致目标卡死。

### 时效性：当前版本窗口与失效分层

| 技术/机制 | 引入或公开窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- |
| PoolParty 八变体 | 2023-12-06 Black Hat EU | 条件可用 | 私有回调页与 TP_* 结构成为主要 IOC |
| FortiEDR 覆盖声明 | 2023-12-20 | 厂商称全部拦截 | 基于内核行为策略，不依赖单一 API |
| 线程池检测复盘 | 2024-06 SpecterOps 系列 | 检测逐步转向结构归因与调用栈 | 线程创建启发式已失效 |
| SharpParty（C# 移植） | 2025-11-11 公开复盘 | 条件可用；部分 EDR 可拦 | 2025-03 报告 MDE 绕过后被补检测 |
| 用户态 CFG | Win10/11 系统 DLL 默认 | 条件拦截 | 取决于回调调用点是否插桩、页是否登记为有效目标 |
| Intel XFG | Win11 22H2+ | 条件拦截 | 对无类型哈希的私有回调可能拒绝 |
| ACG（`ProcessDynamicCodePolicy`） | Win10 1709+ | 使私有页不可执行 | 直接封死“私有页回调”路线 |
| 用户态 CET shadow stack | Win11 22H2+ | 对回调路径基本无影响 | 回调是正常 `call/ret`，不破坏影子栈 |
| 24H2 内核 shadow stack | Win11 24H2 | 仅内核态 | 不影响用户态线程池注入 |
| ARM64 PAC/BTI | ARM64 Win10+/Linux 6.x | 改变回调跳转前提 | 间接调用受 PAC/BTI 约束，需重做原语 |

结论：PoolParty 在 2026 年仍是“条件可用”的原语，但它不再是“绕过所有 EDR”的代名词。ACG、CFG/XFG 的插桩范围、以及基于调用栈/结构归因的检测，共同决定了它是否成立。把 2023 年“八个变体全过 EDR”的结论直接套到现代终端上，是过期写法。

### 归因：为什么线程启动地址仍然合法

传统注入检测看“线程起始地址是否在模块内”。PoolParty 的 worker 线程起始地址是 `ntdll!TppWorkerThread`，天然通过这一检查。归因逻辑因此要换维度：

- **回调地址**：工作项结构里的函数指针指向哪里？是否在私有页、是否在未背书模块？
- **结构归属**：`TP_*` 结构位于哪个堆？是否由 `VirtualAllocEx` 分配、是否在私有 VAD？
- **句柄来源**：目标进程为什么持有来自另一个进程的 `WorkerFactory`/`IoCompletion` 句柄？
- **调用栈**：worker 执行回调时的栈回溯是否出现“调用者不在模块内”或异常帧？
- **行为时序**：线程数突增、完成包集中投递、定时器密集到期，都是可关联的信号。

这也是为什么 FortiEDR 强调“基于内核行为而不是特定 API”：只看 `CreateRemoteThread` 或只看线程起始地址，都会漏掉这一类。

## 攻击链与解题流程

### Step 1：确认目标线程池与缓解策略

**目的**：判断目标是否有可用线程池、是否开启 ACG/CFG，避免在不可能成立的环境上浪费时间。

**命令**：

```powershell
Get-ProcessMitigation -Id <pid> | Select-String -Pattern "DynamicCode|ControlFlowGuard|XFG"
Get-Process -Id <pid> | Select-Object Id, Threads, Handles
```

**失败分支**：`Get-ProcessMitigation` 在旧系统不可用。改用 Process Hacker/System Informer 的 Mitigations 页，或 `NtQueryInformationProcess(ProcessMitigationPolicy)` 逐项读取。

### Step 2：枚举并复制线程池句柄

**目的**：拿到可操作的 WorkerFactory/IoCompletion 引用，确认目标确实有线程池对象。

**命令**：

```c
/* 只列骨架：枚举系统句柄，按类型索引筛选，再复制到当前进程 */
ULONG len = 0;
NtQuerySystemInformation(SystemExtendedHandleInformation, NULL, 0, &len);
PVOID buf = malloc(len);
NtQuerySystemInformation(SystemExtendedHandleInformation, buf, len, &len);
/* 遍历 SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX，匹配目标 PID 与对象类型 */
DuplicateHandle(hTarget, (HANDLE)entry->HandleValue, GetCurrentProcess(),
                &hDup, 0, FALSE, DUPLICATE_SAME_ACCESS);
```

**失败分支**：`NtQuerySystemInformation` 返回 `STATUS_INFO_LENGTH_MISMATCH` 是正常的“长度探测”结果，重新分配即可；若返回 `STATUS_ACCESS_DENIED`，说明权限不足，需要提升或换目标。

### Step 3：在目标进程构造 TP_* 结构

**目的**：把回调地址、上下文与队列链写进目标可访问的内存，并保证布局与目标 build 一致。

**命令**：

```c
/* 结构偏移必须按目标 build 校准；下面只表达“分配 + 写入 + 校验”三步 */
PVOID remote = VirtualAllocEx(hTarget, NULL, structSize, MEM_COMMIT | MEM_RESERVE,
                             PAGE_READWRITE);
WriteProcessMemory(hTarget, remote, &localStruct, structSize, NULL);
/* 用 ReadProcessMemory 回读关键字段，确认没有跨页截断 */
```

**失败分支**：`WriteProcessMemory` 成功但 worker 崩溃，通常是偏移错了或结构里含指针未重定位。用 WinDbg 附加目标，`dt nt!_TP_WORK <addr>` 对照字段，逐项修正。

### Step 4：挂入队列并触发 worker

**目的**：让目标已有 worker 取到工作项并调用回调，而不是新建线程。

**命令**：

```c
/* 以 IOCP 变体为例：向目标完成端口投递一个完成包 */
NTSTATUS st = NtSetIoCompletion(hIoCompletion, key, apcContext, status, info);
/* 定时器变体则设置到期时间；TP_WAIT 变体则 SetEvent 目标事件 */
```

**失败分支**：投递成功但回调不执行，可能是完成端口没有绑定 worker、或工作项结构未正确挂链。先用 Process Hacker 看目标是否有等待中的 worker，再检查 `TP_IO` 的队列指针。

### Step 5：清理与残留检查

**目的**：回收远程结构、关闭复制句柄，确认没有留下可归因的私有页或异常句柄。

**命令**：

```powershell
# 观察目标句柄与私有可执行页是否回落
handle.exe -p <pid> | findstr /i "WorkerFactory IoCompletion"
```

**失败分支**：句柄已关但 `TP_*` 结构仍被 worker 引用，直接释放会导致 UAF。等回调完成并确认队列为空后再 `VirtualFreeEx`，或接受少量残留并记录风险。

## 常见变体与绕过

1. **Worker Factory StartRoutine**：改 `StartRoutine`/`StartParameter`，等线程池扩容。失效条件：目标长期不创建新 worker，或 worker factory 受保护。
2. **TP_WORK**：伪造工作项挂队列，触发面广；需要正确的队列链与回调签名。
3. **TP_WAIT**：绑定事件/等待句柄，靠 `SetEvent` 触发；需要可操作的目标句柄。
4. **TP_IO**：通过 IOCP 投递完成包，最贴近真实 I/O 行为；需要目标已有完成端口。
5. **TP_ALPC**：向 ALPC 端口发消息触发；需要端口名与连接权限，适合有 RPC/ALPC 服务的进程。
6. **TP_JOB**：挂到 job 对象，靠 job 通知触发；适用面窄，受 job 层级影响。
7. **TP_DIRECT**：直接投递，路径最短；结构布局随 build 变化最大。
8. **TP_TIMER**：设定到期时间，不依赖外部事件；精度受系统时钟与定时器合并影响。
9. **SharpParty（C# 移植）**：把原语搬进 .NET，配合 msbuild inline task 载体；2025-11 复盘提到部分 EDR 可拦、曾有检测空窗。
10. **Module Stomping 组合**：把回调放进合法模块的 `.text`，消除“私有页”IOC；代价是模块完整性校验面。
11. **APC/线程池混合**：先用 APC 让目标进入可警报等待，再投递工作项；增加时序复杂度，不改变归因面。

## 工具与脚本模板

1. **`SafeBreach-Labs/PoolParty`**：八个变体的参考实现，读源码确认每种结构的字段与触发 API。
2. **`SharpParty`**：C# 移植，观察 .NET 侧的句柄复制与结构布局处理。
3. **`Process Hacker` / `System Informer`**：看线程、句柄、内存页与模块归属，定位 `TP_*` 结构。
4. **WinDbg `dt nt!_TP_WORK` / `_TP_TIMER` / `_TP_IO`**：核对目标 build 的结构偏移。
5. **`handle.exe -p <pid>`**：列出目标句柄，找异常的 `WorkerFactory`/`IoCompletion` 引用。
6. **ETW-TI 消费者**：按 Elastic 的方法订阅内核威胁事件，观察 worker 回调调用栈。
7. **`Volatility3`**：`windows.malfind` 找私有可执行页，`windows.handles` 看句柄表。
8. **`API Monitor`**：记录 `NtSetIoCompletion`、`DuplicateHandle`、`VirtualAllocEx` 的调用序列。
9. **`Frida`**：在用户态 hook `NtQueryInformationWorkerFactory`，观察读取行为。
10. **`x64dbg`**：在 `TppWorkerThread` 下断，跟踪 worker 取队列与回调路径。
11. **`poolmon`**：看内核池标签，辅助判断线程池对象分配异常；它不直接显示 TP_* 结构。
12. **`NtQueryInformationWorkerFactory` 小工具**：读取目标 worker factory 的 `StartRoutine`，对比磁盘/符号基线。

下面脚本只读枚举指定 PID 的线程与私有可执行页，用于人工 triage；不修改目标进程。

```python
#!/usr/bin/env python3
# PoolParty triage：列出线程起始地址归属与私有 RX 页，只读
import ctypes
import ctypes.wintypes as wt
import sys

TH32CS_SNAPTHREAD = 0x00000004
THREAD_QUERY_INFORMATION = 0x0040
ThreadQuerySetWin32StartAddress = 9
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
LIST_MODULES_ALL = 0x03

class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ThreadID", wt.DWORD),
                ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG),
                ("tpDeltaPri", wt.LONG), ("dwFlags", wt.DWORD)]

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]

class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wt.DWORD),
                ("EntryPoint", ctypes.c_void_p)]

def module_ranges(hproc):
    psapi = ctypes.WinDLL("psapi.dll")
    psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HMODULE), wt.DWORD,
                                           ctypes.POINTER(wt.DWORD), wt.DWORD]
    psapi.EnumProcessModulesEx.restype = wt.BOOL
    psapi.GetModuleInformation.argtypes = [wt.HANDLE, wt.HMODULE,
                                           ctypes.POINTER(MODULEINFO), wt.DWORD]
    psapi.GetModuleInformation.restype = wt.BOOL
    mods = (wt.HMODULE * 1024)()
    needed = wt.DWORD()
    if not psapi.EnumProcessModulesEx(hproc, mods, ctypes.sizeof(mods),
                                      ctypes.byref(needed), LIST_MODULES_ALL):
        return []
    out = []
    for i in range(needed.value // ctypes.sizeof(wt.HMODULE)):
        info = MODULEINFO()
        if psapi.GetModuleInformation(hproc, mods[i], ctypes.byref(info), ctypes.sizeof(info)):
            out.append((info.lpBaseOfDll, info.lpBaseOfDll + info.SizeOfImage))
    return out

def main(pid):
    k32 = ctypes.windll.kernel32
    ntdll = ctypes.WinDLL("ntdll")
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.OpenProcess.restype = wt.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    k32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
    k32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
    k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.OpenThread.restype = wt.HANDLE
    ntdll.NtQueryInformationThread.argtypes = [wt.HANDLE, ctypes.c_int,
                                               ctypes.POINTER(ctypes.c_void_p),
                                               ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                   ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    hproc = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not hproc:
        print("OpenProcess 失败:", k32.GetLastError())
        return
    ranges = module_ranges(hproc)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    te = THREADENTRY32(); te.dwSize = ctypes.sizeof(te)
    print("== 线程起始地址 ==")
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            ht = k32.OpenThread(THREAD_QUERY_INFORMATION, False, te.th32ThreadID)
            if ht:
                start = ctypes.c_void_p()
                ret = wt.DWORD()
                ntdll.NtQueryInformationThread(ht, ThreadQuerySetWin32StartAddress,
                                               ctypes.byref(start), ctypes.sizeof(start),
                                               ctypes.byref(ret))
                addr = start.value or 0
                backed = any(lo <= addr < hi for lo, hi in ranges)
                print("tid=%d start=%#x backed=%s" % (te.th32ThreadID, addr, backed))
                k32.CloseHandle(ht)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)
    print("== 私有可执行页 ==")
    addr = 0
    mbi = MEMORY_BASIC_INFORMATION()
    while k32.VirtualQueryEx(hproc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        prot = mbi.Protect & 0xFF
        if mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE and prot in (
                PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY):
            print("base=%#x size=%#x prot=%#x" % (mbi.BaseAddress or 0, mbi.RegionSize, prot))
        addr = (mbi.BaseAddress or 0) + mbi.RegionSize
        if addr == 0:
            break
    k32.CloseHandle(hproc)
    print("提示：线程起始地址合法不代表安全，仍需看回调地址与 TP_* 结构归属")

if __name__ == "__main__":
    if not sys.platform == "win32":
        print("此脚本仅在 Windows 上运行")
    elif len(sys.argv) != 2:
        print("用法: python poolparty_triage.py <pid>")
    else:
        main(int(sys.argv[1]))
```

运行方式：`python poolparty_triage.py <pid>`，需要能打开目标进程的查询权限。脚本不写内存、不挂起线程。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 改了 `StartRoutine` 但载荷不执行 | 没有新建 worker，已有 worker 不重走初始化 | 制造阻塞让线程池扩容，观察线程数是否上升 |
| worker 执行回调后进程崩溃 | `TP_*` 结构偏移与目标 build 不匹配 | WinDbg `dt nt!_TP_WORK` 对照字段，逐项校准 |
| `NtSetIoCompletion` 返回成功但无回调 | 完成端口未绑定 worker 或结构未挂链 | 看目标是否有等待 worker，检查队列指针 |
| 目标卡死 | 载荷长期占用 worker，线程池耗尽 | 让回调只 `CreateThread` 后立即返回 |
| 释放结构后出现 UAF | worker 仍持有工作项引用 | 等回调完成、队列为空再释放，或保留到进程退出 |
| ACG 下回调直接失败 | 私有页不可执行 | 查 `ProcessDynamicCodePolicy`，改用模块背书页 |
| CFG/XFG 拦截回调 | 调用点插桩且目标未登记为有效目标 | 查缓解策略与调用点，必要时 `SetProcessValidCallTargets` |
| 句柄复制失败 | 目标句柄受保护或权限不足 | 查 `DuplicateHandle` 错误码与目标 PPL 状态 |

## 进阶方向

- 无线程入口劫持：见 [pwn-threadless-injection.md](pwn-threadless-injection.md)，与 PoolParty 同属“复用已有线程”，但触发面不同。
- 执行后自毁：见 [pwn-self-destruct.md](pwn-self-destruct.md)，工作项回调页的释放时序会影响稳定性。
- 环境指纹：见 [pwn-sandbox-fingerprint.md](pwn-sandbox-fingerprint.md)，沙箱可能拦截 `NtQuerySystemInformation` 或加速定时器。
- 结构逆向：按目标 build 提取 `TP_*` 偏移，建立版本矩阵；这是跨版本稳定性的核心。
- 检测对抗：调用栈伪造（BeaconGate 2025-06）与去同步 unwind（Moonwalk++ 2025-12）可用于弱化归因，但都会引入新的异常特征。

## 参考来源

1. [SafeBreach-Labs/PoolParty](https://github.com/SafeBreach-Labs/PoolParty)（访问于 2026-12-14）
2. [Process Injection using Windows Thread Pools - SafeBreach](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/)（访问于 2026-12-14）
3. [The Pool Party You Will Never Forget - Black Hat EU 2023](https://i.blackhat.com/EU-23/Presentations/EU-23-Leviev-The-Pool-Party-You-Will-Never-Forget.pdf)（访问于 2026-12-14）
4. [FortiEDR coverage: PoolParty Code Injection Technique](https://www.fortiguard.com/threat-signal-report/5357/fortiedr-coverage-poolparty-code-injection-technique-1)（访问于 2026-12-14）
5. [SpecterOps - Sub Operations (Part 14)](https://specterops.io/blog/2024/06/05/part-14-sub-operations/)（访问于 2026-12-14）
6. [SharpParty: Process Injection in C#](https://www.levelblue.com/blogs/spiderlabs-blog/sharpparty-process-injection-in-c)（访问于 2026-12-14）
7. [Thread Pools - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pools)（访问于 2026-12-14）
