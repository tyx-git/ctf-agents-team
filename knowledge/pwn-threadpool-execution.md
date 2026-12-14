---
title: "CTF Pwn - 线程池回调执行"
categories: ["pwn"]
topics:
  - "TP_WORK/TP_TIMER/TP_WAIT/TP_IO 的可控字段"
  - "回调劫持的三条落地路径"
  - "WorkerFactory 配置与强制新建线程"
  - "ACG/CFG/CET 对回调执行的约束"
  - "用户态线程池的识别与审计触发面"
signals:
  - "目标进程线程 start address 落在 ntdll 的 Tp* 分发路径附近"
  - "堆上出现成组函数指针 + 参数指针 + 池指针的结构"
  - "模块导入 TpAllocWork/CreateThreadpoolWork/SubmitThreadpoolWork"
  - "进程禁止新建可执行页（ACG）但仍大量使用线程池"
  - "堆溢出可控 8～16 字节，且相邻对象含回调指针"
  - "目标线程数随负载波动，存在闲置 worker 复用"
  - "ETW-TI 出现 ThreadStart 事件但调用栈落在 ntdll"
load_when: "目标禁止新建可执行页、而堆写原语能碰到线程池对象或回调指针时加载本文"
---

# CTF Pwn - 线程池回调执行

> **适用版本**：Windows 10 1607–11 25H2（build 26200）；ntdll 用户态线程池 API 自 Vista 起稳定；ACG Win10 1709+；CET IBT Win11 22H2+（opt-in）
> **最后更新**：2026-12-14
> **覆盖**：线程池对象布局与可控字段、回调劫持路径、触发与归因、审计可见性
> **参考**：SafeBreach PoolParty（2023-12）、Microsoft 线程池 API 文档、HackMag 2025 复现文章
> **边界**：可执行堆与堆属性改造归 `pwn-executable-heap.md`，异常分发型执行面归 `pwn-windows-veh-exception.md`；本文只讨论「把已有回调指针变成调用原语」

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

线程池回调执行解决的是「不能新建可执行页，但必须让 CPU 执行到目标逻辑」的问题。它的本质不是写代码，而是**改写数据里的函数指针与参数指针**，让引擎自己把控制流交过去。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 线程 start address 落在 ntdll 内，且线程数远多于业务线程 | 用户态线程池默认 worker（`TppWorkerThread`） | 确认进程导入了 `TpAllocWork`/`CreateThreadpoolWork` |
| 堆块里出现「函数指针 + 紧随其后的参数指针」成对布局 | 疑似 `TP_WORK`/`TP_TIMER` 的回调字段 | 用 `tp_work_probe.py` 定位候选并人工确认 |
| 进程开启 ACG（禁止动态代码）却仍频繁创建线程 | 只能借已有代码执行 | 回调路线优先级最高，放弃 RWX 申请 |
| 溢出只能覆盖相邻对象的 8/16 字节 | 够改 `StartRoutine`，不够改整结构 | 选「只改两个字段」的变体，保持池一致性 |
| 目标使用 `TpAllocTimer`/`CreateThreadpoolTimer` | 定时器回调，可控到期时间 | 变体：改回调 + 令定时器立即到期 |
| 目标使用 IO 完成端口与 `TpAllocIo` | IO 回调在数据到达时触发 | 需构造一次 IO 完成事件才能派发 |
| 进程有可见的 WorkerFactory 句柄且线程数随负载变化 | 可调 `ThreadMinimum` 强制新建 worker | 用于让被改的工厂 `StartRoutine` 被执行 |
| 目标静态链接 CRT 且无 `ntdll!Tp*` 导入 | 自建线程/自定义队列 | 线程池路线不成立，转 VEH 或栈迁移 |
| ETW-TI 记录了线程创建但栈帧只有 ntdll | 检测侧已能归因「线程池派生」 | 评估是否需要在执行后恢复结构 |

补充判据：

- 线程池 worker 的栈很小（默认约 256 KB 起，按池配置），深度递归的 payload 容易栈溢出，反而成为特征。
- `TP_WORK` 对象由进程堆分配，通常与业务对象同区；堆喷时它常出现在可预测的固定偏移。
- `.NET` 的 `ThreadPool`、Go runtime 的 `M`/`P`、Chrome 的 `ThreadPool` 都不是 Win32 线程池，不适用本文结构，需另找宿主回调面。

## 核心知识点

### 线程池的三层结构

| 层 | 对象 | 攻击者关心的字段 |
|---|---|---|
| 池 | `TP_POOL` | 最大/最小线程数、回调环境 |
| 工作项 | `TP_WORK`/`TP_TIMER`/`TP_WAIT`/`TP_IO` | `StartRoutine`、`StartParameter`、池指针 |
| 执行体 | worker 线程 | start address、栈、TEB |

线程池的价值在于：**工作项是普通堆内存，回调指针就在里面**。只要有堆写原语碰到它，就等于拿到一次「用引擎自己的线程、以合法栈」调用任意函数的机会。

### 工作项里的可控点

公开 API 返回的 `PTP_WORK` 指向内部结构的偏后位置（公开实现常用 `-0x50` 回退到内部 `FULL_TP_WORK`），真正的字段在内部结构里：

| 字段 | 常见 x64 偏移（**随 build 变化，必须复核**） | 语义 |
|---|---|---|
| `StartRoutine` | 内部结构 +0x18 | 回调函数指针 |
| `StartParameter` | 内部结构 +0x20 | 传给回调的参数 |
| `CleanupGroupMember.Pool` | 内部结构 +0x78 | 回指所属池，派发时用于取上下文 |
| `Task.Callbacks` | 内部结构 +0x00 | 任务队列回调表，错误会直接崩 |

**偏移不保证跨版本一致**：Windows 10 1809 到 11 25H2 之间字段顺序稳定，但结构体填充与新增字段会让偏移漂移。落地前必须用调试器 + 堆扫描确认，不能照抄常量。

### 三条落地路径

1. **只改回调（最稳）**：把 `StartRoutine` 指向进程内已有函数（如 `WinExec`、`LoadLibraryA` 或业务里的调用点），`StartParameter` 指向自己布置的参数结构。池的其他字段不动，派发逻辑正常，唯一风险是参数布局与调用约定要匹配。
2. **改回调 + 改池指针**：当目标函数需要「池上下文」或原回调会做 `Pool` 解引用时，把 `CleanupGroupMember.Pool` 指向自己控制的内存，伪造必要字段。改动面大，容易在派发前崩溃。
3. **改 WorkerFactory 的 `StartRoutine`/`StartParameter`**：影响之后新建的 worker 线程。需要额外把 `WorkerFactoryThreadMinimum` 调大以强制新建线程（`NtSetInformationWorkerFactory` 的对应信息类，数值随头文件版本，需现查），否则已存在的 worker 不会重新读取该字段。

CTF 里 90% 的场景走第 1 条：目标函数签名简单（单指针参数）、池结构完整、只覆盖 16 字节。第 2、3 条属于「结构被破坏后仍要执行」的补救路线。

### 触发时机：谁来决定回调被执行

- `TP_WORK`：由业务调用 `SubmitThreadpoolWork`/`TpPostWork` 派发；CTF 里通常等目标自己的提交路径（如每次请求都提交），或直接调 `StartRoutine` 所在对象对应的提交 API。
- `TP_TIMER`：到期即派发；把 `dueTime` 设为负值（相对时间）可让它立即到期。已排队的定时器在修改回调后仍会按原时间触发。
- `TP_WAIT`：等待对象被信号时派发；可改等待句柄指向一个已信号的事件，或直接改回调后等业务侧信号。
- `TP_IO`：IO 完成时派发；需要构造一次完成事件（写文件/管道/套接字）才能触发。
- WorkerFactory：只在**新建线程**时读取 `StartRoutine`，所以必须配合最小线程数调整或让池扩容。

### 与缓解措施的交互

| 机制 | 对回调执行的影响 | 绕开方式 |
|---|---|---|
| ACG（`ProcessDynamicCodePolicy`） | 禁止新建可执行页，但不禁止调用已有函数 | 回调路线天然满足；只需保证目标函数在映像内 |
| CFG（控制流保护） | 间接调用校验目标是否为合法入口 | 选带 `/guard:cf` 合法地址的函数，或走已注册的跳转 thunk |
| CET IBT（Win11 22H2+，opt-in） | 间接跳转目标需以 `endbr64` 开头 | 选编译器生成的函数入口；手写 shellcode 入口会被 `#CP` |
| CET SHSTK | 影子栈校验返回地址 | 回调执行本身不伪造返回地址，天然兼容；一旦在回调里做 ROP 就会触发 |
| ETW-TI / 线程审计 | 线程 start address 与调用栈可观测 | 抑制不了，只能缩短驻留并恢复结构 |

关键结论：**回调执行绕开的是「可执行内存」限制，绕不开的是「目标函数必须合法存在」**。所以它常与「找现成调用点（call-oriented/COP）」组合使用。

### 时效性：当前版本窗口与失效分层

| 机制 | 时间窗口 | 当前状态（2026-12） | 失效/压制原因 |
|---|---|---|---|
| 线程池 API（`TpAllocWork` 等） | Vista 起 | **长期有效**：接口与结构模型稳定 | 无 |
| PoolParty 类偏移（`0x18/0x20/0x78`） | Win10 1809–11 25H2 | **需复核**：结构未变，偏移可能漂移 | 版本差异，不能跨 build 硬编码 |
| WorkerFactory `ThreadMinimum` 强制建线程 | Win10 1607+ | **有效**：2023 公开、2025 仍可复现 | 部分 EDR 监控 `NtSetInformationWorkerFactory` |
| ACG 禁止动态代码 | Win10 1709+ | **已封堵**：私有可执行页申请失败 | 回调路线因此成为首选而非备选 |
| CFG | Win10 1507+ | **条件有效**：只校验合法入口 | 选对目标函数即可绕过 |
| CET IBT | Win11 22H2+，opt-in（`/CETCOMPAT`） | **条件有效**：非默认强制 | 入口带 `endbr64` 或走合法函数 |
| ETW-TI 线程创建归因 | Win10+ | **有效**：ThreadStart 事件带栈 | 结构恢复 + 缩短驻留，不能完全消除 |

2026 年的判断：随着 ACG 与 W^X 普及，「写代码执行」的成本越来越高，而「借回调调用已有函数」不受这些策略影响，因此它从「注入技巧」变成了「受限环境下的默认执行面」。反制重心也从「拦截写内存」转向「结构完整性与线程归因」。

## 攻击链与解题流程

### Step 1：确认线程池形态

**目的**：判断目标用的是 Win32 线程池、托管线程池还是自建队列，避免对着错误结构写偏移。

**命令**：

```powershell
windbg -p <PID> -c "lm m ntdll; x ntdll!TpAlloc*; x ntdll!TpPostWork; q"
Get-Process -Id <PID> | Select-Object -ExpandProperty Threads | Measure-Object
```

**失败分支**：若 `x ntdll!TpAlloc*` 无符号解析但进程线程数正常，可能只是符号缺失；改用 `dumpbin /imports` 看静态导入，或直接跳到 Step 2 的堆扫描。若确认无 `Tp*` 导入，说明是自建线程，本文路线不成立。

### Step 2：定位工作项对象

**目的**：在堆里找到候选工作项，确认回调字段与池指针。

**命令**：

```powershell
python tp_work_probe.py <PID>
```

**失败分支**：候选为 0 时，可能是对象位于 pageheap 保护页、被压缩到不同区段，或目标使用 `TP_TIMER`（字段布局不同）。此时降低筛选条件（只要求 +0x18 落在模块内），或改用 `!heap -p -a` 手工遍历。

### Step 3：构造调用原语

**目的**：把「回调字段」变成「调用目标函数 + 参数」。

**命令**：

```text
0:000> dt ntdll!_TP_WORK 0x<内部结构地址>
0:000> eq 0x<内部结构+0x18> 0x<目标函数地址>
0:000> eq 0x<内部结构+0x20> 0x<参数结构地址>
```

**失败分支**：写入后立即崩溃，通常是 `Task.Callbacks` 或池指针被连带破坏；回退到「只写两个字段」的最小改动。若目标是 CFG 保护的间接调用且报 `0xC0000409`，说明目标函数不是合法入口，换一个带 `endbr64`/合法 `.gfids` 条目的函数。

### Step 4：触发派发

**目的**：让线程池自己把修改后的工作项派发出去。

**命令**：

```text
0:000> g                 # 等业务自身提交（请求/IO/定时器）
0:000> eb 0x<dueTime> FF FF FF FF ; g   # TP_TIMER：改相对到期时间令其立即触发
```

**失败分支**：回调始终不执行，先查池是否已空转（`~*k 3` 看 worker 是否全在等待且无提交），再查工作项是否已被取消（`SetThreadpoolTimer(pTimer, NULL, 0, 0)` 会取消）。必要时把池最小线程数调大，制造新的派发机会。

### Step 5：验证与归因

**目的**：确认回调真的在池线程上执行，并评估被检测的概率。

**命令**：

```powershell
pe-sieve64.exe /pid <PID> /shellc /threads /data
windbg -p <PID> -c "~*k 3; q"    # 观察线程栈是否出现异常回调帧
```

**失败分支**：若 PE-sieve 报「可疑线程 start address」而业务无感，说明归因已成立但未被拦截；CTF 到此即可。红队场景需在回调返回前恢复原字段，避免下一次派发崩溃。

## 常见变体与绕过

1. **`TP_WORK.StartRoutine` 覆盖**：只改回调与参数，最稳、改动面最小，适合 16 字节写原语。
2. **`TP_WORK` 池指针覆盖**：回调内部解引用池上下文时，把 `CleanupGroupMember.Pool` 指向伪造内存，填充必要字段。
3. **`TP_TIMER` 立即到期**：改回调后把 `dueTime` 设为负值，让定时器马上派发，省去等待。
4. **`TP_WAIT` 句柄替换**：把等待句柄替换为已信号的事件对象，触发 `WaitCallback`。
5. **`TP_IO` 完成注入**：改 IO 回调后构造一次完成事件（管道写/套接字收包）触发派发。
6. **WorkerFactory `StartRoutine` 覆盖**：改工厂回调并调大 `ThreadMinimum`，让新 worker 从被改入口启动。
7. **WorkerFactory `StartParameter` 覆盖**：只改参数不改回调，配合已有回调做参数注入。
8. **新建池 + 伪造池指针**：`CreateThreadpool` 建立新池，把旧工作项指过去，隔离对原池一致性的破坏。
9. **纯调用原语（callback-oriented）**：不追求执行 shellcode，只把回调当「任意函数调用」用（如 `WinExec`、`LoadLibraryA`），最贴合 ACG 环境。
10. **回调内栈迁移**：在回调里做栈迁移到可控缓冲区，再执行 ROP，绕过「回调帧太浅」的限制。
11. **跨进程版本**：用 `VirtualProtectEx`/`WriteProcessMemory` 改另一进程的工作项，需先定位堆地址（常配 `NtQueryVirtualMemory`）。
12. **失效条件**：目标为静态 CRT 自建线程、或池已被禁用、或工作项在只读区（`PAGE_READONLY`），本文路线不成立。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
|---|---|---|
| `x ntdll!TpAlloc*`（WinDbg） | 确认线程池 API 是否被导入 | 需正确符号路径 |
| `dt ntdll!_TP_WORK` | 查看结构布局（若类型可用） | 多数版本无类型信息，需自建 |
| `!heap -p -a <addr>` | 回溯堆块归属与大小 | 判断工作项是否被 pageheap 包裹 |
| `tp_work_probe.py` | 扫描候选工作项（下方脚本） | 启发式，需人工复核 |
| `pe-sieve64.exe /threads /shellc` | 线程与内存异常扫描 | 会标记非模块 start address |
| `Process Hacker` | 线程 start address / 栈可视化 | 快速看 worker 数量 |
| `API Monitor` | 观察 `TpAllocWork`/`TpPostWork` 调用 | 定位工作项分配时机 |
| `Frida` | 挂钩 `TpAllocWork` 打印返回指针 | 训练场景快速取地址 |
| `wpr.exe -start GeneralProfile` | 采集线程创建事件 | 配合 WPA 看时间线 |
| `NtSetInformationWorkerFactory` | 调 `ThreadMinimum` 强制建线程 | 信息类数值需现查 |
| 自建靶标（`CreateThreadpoolWork` + 提交循环） | 复现与调参 | 与真实服务行为接近 |

最小可跑探针（只读扫描，不改目标）：

```python
#!/usr/bin/env python3
"""tp_work_probe.py — 只读扫描目标进程中疑似线程池工作项的结构。

用法: python tp_work_probe.py <pid>
思路: 在提交态私有内存里找「+0x18 落在已加载模块内」的 8 字节指针，
      并要求 +0x20 是参数指针、+0x78 指向可读区，输出候选与上下文。
注意: 偏移随 Windows build 变化，命中结果必须用调试器复核，不要直接写。
"""
import ctypes
import ctypes.wintypes as wt
import struct
import sys

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_READABLE = {0x02, 0x04, 0x20, 0x40, 0x80}
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
CHUNK = 0x10000


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD), ("__a1", wt.DWORD),
        ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
        ("Protect", wt.DWORD), ("Type", wt.DWORD), ("__a2", wt.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD),
        ("th32ProcessID", wt.DWORD), ("GlblcntUsage", wt.DWORD),
        ("ProccntUsage", wt.DWORD), ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE),
        ("szModule", wt.WCHAR * 256), ("szExePath", wt.WCHAR * 260),
    ]


def modules(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    out = []
    if snap == -1:
        return out
    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(me)
    ok = k32.Module32FirstW(snap, ctypes.byref(me))
    while ok:
        base = me.modBaseAddr or 0
        out.append((base, base + me.modBaseSize, me.szModule))
        ok = k32.Module32NextW(snap, ctypes.byref(me))
    k32.CloseHandle(snap)
    return out


def module_of(addr, mods):
    for lo, hi, name in mods:
        if lo <= addr < hi:
            return f"{name}+{addr - lo:#x}"
    return None


def main(pid):
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        sys.exit(f"OpenProcess 失败: {ctypes.get_last_error()}")
    mods = modules(pid)
    read = k32.ReadProcessMemory
    addr, mbi = 0, MBI()
    hits = []
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                             ctypes.sizeof(mbi)):
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if (mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
                and (mbi.Protect & 0xFF) in PAGE_READABLE and size >= 0x100):
            buf = ctypes.create_string_buffer(size)
            n = ctypes.c_size_t(0)
            if read(h, ctypes.c_void_p(base), buf, size, ctypes.byref(n)):
                data = buf.raw[: n.value]
                for off in range(0, len(data) - 0x80, 8):
                    funk = struct.unpack_from("<Q", data, off + 0x18)[0]
                    target = module_of(funk, mods) if funk else None
                    if not target:
                        continue
                    param = struct.unpack_from("<Q", data, off + 0x20)[0]
                    pool = struct.unpack_from("<Q", data, off + 0x78)[0]
                    hits.append((base + off, target, param, pool))
        addr = base + size
        if addr == 0:
            break
    for base, target, param, pool in hits[:40]:
        print(f"候选 {base:#012x}  StartRoutine={target}  "
              f"StartParameter={param:#x}  Pool={pool:#x}")
    print(f"共 {len(hits)} 个候选；偏移 +0x18/+0x20/+0x78 需按 build 复核")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python tp_work_probe.py <pid>")
    main(int(sys.argv[1]))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 改完回调，派发时 `0xC0000005` | 连带破坏 `Task.Callbacks` 或池指针 | 只改 +0x18/+0x20，其余字节保持原值 |
| 回调不执行，程序正常 | 工作项已取消或池无空闲 worker | `~*k 3` 看 worker 状态；查 `SetThreadpoolTimer(..., NULL, 0, 0)` 取消 |
| 回调执行后进程退出 | 回调返回路径依赖被破坏的结构 | 在回调内恢复字段，或选无池上下文的目标函数 |
| 写入被拒 `ERROR_ACCESS_DENIED` | 目标工作项在只读页/ACG 保护 | 查页属性，改用跨进程写或换工作项 |
| CFG 报 `0xC0000409` | 间接调用目标不是合法入口 | `dumpbin /headers /guard` 或选带 `endbr64` 的函数 |
| 定时器变体永远不触发 | `dueTime` 用了正绝对时间且已过期语义不同 | 改负值（相对时间，单位 100 ns）后再等一轮 |
| 跨版本照抄 +0x18 偏移失败 | 结构随 build 漂移 | 每次先用探针脚本 + `dt` 复核，不硬编码 |

## 进阶方向

- **执行面组合**：可执行堆与线程池回调常同时出现，见 `pwn-executable-heap.md`；APC 与 shellcode 回调的同类路线见 `pwn-apc-variants.md` 与 `pwn-shellcode-callback-execution.md`；回调执行后的栈清理见 `pwn-callstack-spoofing.md`。
- **异常分发路线**：当堆写原语只能改异常链时，VEH 路线比线程池更直接，见 `pwn-windows-veh-exception.md`。
- **缓解措施细节**：CFG 的合法入口表见 `pwn-windows-cfg-bypass.md`，CET IBT/SHSTK 的硬件约束见 `pwn-cet-shadow-stack.md`。
- **堆布局**：工作项的可预测性依赖堆风水，见 `pwn-heap-grooming-deep.md`。
- **跨进程注入**：`WriteProcessMemory` + 工作项定位的组合，见 `pwn-ptrace-injection.md` 的 Windows 侧对照。
- **检测侧**：ETW-TI 的线程创建事件与结构完整性校验，是 2026 年之后的主要对抗面。

## 参考来源

1. SafeBreach Labs，《Process Injection Using Windows Thread Pools》——2023-12-06，公开 8 个 PoolParty 变体与结构偏移。https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/ （访问于 2026-12-14）
2. SafeBreach-Labs，《PoolParty》仓库——变体实现与 `FULL_TP_WORK` 结构定义。https://github.com/SafeBreach-Labs/PoolParty （访问于 2026-12-14）
3. HackMag，《Pool Party: thread pool injection in practice》——2025-06-26，含「调大 `ThreadMinimum` 强制新建 worker」的复现步骤。https://hackmag.com/security/pool-party （访问于 2026-12-14）
4. Windows Syscalls，《NtSetInformationWorkerFactory》——信息类与参数语义。https://www.windowssyscalls.com/en/syscalls/nt-set-information-worker-factory （访问于 2026-12-14）
5. Microsoft Learn，《TpAllocWork function》——工作项分配与 `StartRoutine`/`StartParameter` 契约。https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-tpallocwork （访问于 2026-12-14）
6. Microsoft Learn，《TpAllocTimer function》——定时器工作项的到期与取消语义。https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-tpalloctimer （访问于 2026-12-14）
7. Microsoft Learn，《Thread Pools》——用户态线程池的池/工作项/回调模型。https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pools （访问于 2026-12-14）
8. Microsoft Learn，《CreateThreadpoolWork function》——工作提交与取消的公开入口。https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createthreadpoolwork （访问于 2026-12-14）
9. Microsoft Learn，《SetProcessMitigationPolicy function》——ACG 等策略对动态代码的限制。https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy （访问于 2026-12-14）
