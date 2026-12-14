---
title: "CTF Pwn - QueueUserAPC2/SpecialUserAPC"
categories: ["pwn"]
topics:
  - "QueueUserAPC2 与 SpecialUserAPC 投递语义"
  - "APC_CALLBACK_DATA 上下文夺取"
  - "APC 排队与 alertable 等待模型"
  - "EtwTiLogInsertQueueUserApc 归因"
  - "免杀检测面与时序副作用"
  - "Threadless/APC 家族对照"
signals:
  - "导入表只有 kernel32!QueueUserAPC2 而没有 CreateRemoteThread 或 NtCreateThreadEx"
  - "目标线程处于 WaitForSingleObject 等非 alertable 等待却被回调打断"
  - "线程 RIP 落在 ntdll!KiUserApcDispatcher，且 APC 回调地址在非镜像内存"
  - "APC 回调参数指向 APC_CALLBACK_DATA 结构（ContextRecord 字段非空）"
  - "ETW-TI 出现 EtwTiLogInsertQueueUserApc 但进程全程无线程创建事件"
  - "投递到 32 位/WoW64 进程时 QueueUserAPC2 直接失败，SpecialUserAPC 不可用"
  - "同一线程短时间内多次被抢占，栈上出现可重入的 KiUserApcDispatcher 帧"
  - "GetProcAddress 取不到 QueueUserAPC2 且系统版本低于 Build 22000"
load_when: "题目或样本只给出 APC 相关原语、要求在无 CreateRemoteThread 的前提下取得远程执行流，或需要判断 SpecialUserAPC/APC_CALLBACK_DATA 在目标版本上是否可用时加载。"
---

# CTF Pwn - QueueUserAPC2/SpecialUserAPC

> **适用版本**：Windows 11 Build 22000（21H2）及以上、Windows Server 2022 Build 20348 及以上；Windows 10 与 Server 2019 只有经典 `QueueUserAPC`，`QueueUserAPC2` 不在它们的导出表里。32 位与 WoW64 进程不支持 SpecialUserAPC。
> **最后更新**：2026-12-14
> **覆盖**：`QueueUserAPC2` 的四个参数契约、`QUEUE_USER_APC_FLAGS` 三个枚举、`APC_CALLBACK_DATA` 结构泄露面、alertable 队列模型与 SpecialUserAPC 的语义差异、`EtwTiLogInsertQueueUserApc` 遥测下的可见性，以及在 CTF 里从「只有线程句柄」走到「稳定执行流」的完整判定链。
> **参考**：`QueueUserAPC2` 与 `QUEUE_USER_APC_FLAGS` 官方文档（2024-02-22）、`asynchronous-procedure-calls` 同步与 APC 章节、Praetorian 2025-01 的 ETW-TI 符号清单、Friends & Security 2025-05 的 CONTEXT-only 注入分析。
> **边界**：本篇只讲 APC 这条投递路径，不展开远程线程创建（见 `pwn-thread-create-primitives.md`）、不改 CONTEXT 的劫持变体（见 `pwn-thread-hijack.md`）、也不覆盖 DLL 加载通知（见 `pwn-loader-notification-tls.md`）。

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
| 导入表出现 `QueueUserAPC2`，但没有 `CreateRemoteThread`/`NtCreateThreadEx` | 走的是 APC 投递面，且刻意避开了「创建线程」这一最响的检测点 | 先确认目标是原生 x64 进程，再查线程句柄来源 |
| 出现了 `QueueUserAPC` 但目标线程从不做 alertable 等待 | 经典 APC 会永远挂在队列里，属于「设计性失效」 | 改用 SpecialUserAPC，或换投递面 |
| 反汇编里出现常量 `1` 作为第四个参数 | `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`，不需要 alertable | 检查目标版本是否 ≥ Build 22000 |
| 回调签名只有单参数，但代码把参数当结构体解引用 | 用了 `QUEUE_USER_APC_CALLBACK_DATA_CONTEXT`，参数是 `APC_CALLBACK_DATA*` | 从结构里取 `ContextRecord` 拿被中断线程的寄存器 |
| `OpenThread` 请求的访问权限是 `0x0010`（THREAD_SET_CONTEXT） | 明确的 APC 投递意图，`QueueUserAPC2` 只要求这一位 | 顺着句柄枚举找投递者 |
| ETW-TI 有 `EtwTiLogInsertQueueUserApc`，但同一进程无线程创建 | 内核侧已记录 APC 插入，用户态注入链是干净的 | 用 TI 事件的 CallStack 定位投递模块 |
| 线程在 `WaitForSingleObject`（非 Ex 版本）里被夺取执行流 | 只有 SpecialUserAPC 能做到，经典 APC 不可能 | 直接锁定 `QueueUserAPC2` 路径 |
| 32 位/WoW64 目标上投递返回失败 | SpecialUserAPC 只支持原生架构，WoW 下不可用 | 降级为经典 APC 或改 64 位宿主 |
| 回调执行时 `RIP` 仍在 `KiUserApcDispatcher` 的调用帧内 | APC 是异步抢占，栈上会多一层内核派发帧 | 回调里不要假设栈布局，别直接 `ret` 到调用者 |
| 回调执行后目标线程卡死在同一段用户代码 | Special APC 抢在临界区中间打断，且回调自身做了阻塞操作 | 用 `~*k` 对比回调前后的 `Rip`；回调内禁止任何等待原语 |
| 同一进程里只有部分线程命中 | 命中线程恰好处于用户态，其余长期在做 I/O 等待 | 按线程逐个投递并记录命中率，不要只投一次就下结论 |

判据的使用方式是「先分层、再定位」：第一层看导入表里有没有 `QueueUserAPC2`，只有它才能解释「目标线程明明不 alertable 却执行了回调」；第二层看 flag 常量与回调签名，决定参数是整数还是 `APC_CALLBACK_DATA*`；第三层看内核侧事件，判断这次投递是否已经被防守方记录。三层都吻合之后再动手写 PoC，能省掉大半的无效调试。

## 核心知识点

### APC 队列模型：三个必要条件

用户态 APC 想被执行，必须同时满足：线程处于 alertable 等待、队列非空、线程没有被内核态执行阻塞。alertable 的判定完全由等待函数决定——`SleepEx`、`WaitForSingleObjectEx`、`MsgWaitForMultipleObjectsEx`、`SignalObjectAndWait`、`WaitForMultipleObjectsEx` 这些带 `bAlertable` 的版本才会检查 APC 队列；`WaitForSingleObject` 没有这个参数，因此永远不会派发。这里有个常被忽略的细节：如果等待对象在 APC 入队前就已经满足，线程仍会正常返回，APC 继续留在队列里，直到下一次 alertable 等待才执行。这解释了为什么「投递成功但一直没反应」在调试器里看起来像投递失败。

线程池 worker 是最典型的反例：它靠 `NtWaitForWorkViaWorkerFactory` 之类的方式等待，不是 alertable 等待，所以早期「往线程池线程塞 APC」的写法在现代 Windows 上基本不工作。

### QueueUserAPC2 的签名与 flag 契约

```
BOOL QueueUserAPC2(
  PAPCFUNC            ApcRoutine,
  HANDLE              Thread,
  ULONG_PTR           Data,
  QUEUE_USER_APC_FLAGS Flags);
```

四个 flag 组合里真正有用的是三个：`QUEUE_USER_APC_FLAGS_NONE`（0，等价经典 APC，仍需 alertable）、`QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`（1，不需要 alertable）、`QUEUE_USER_APC_CALLBACK_DATA_CONTEXT`（2，改变参数含义）。后两个可以按位或起来用。线程句柄只需要 `THREAD_SET_CONTEXT`，比 `CreateRemoteThread` 需要的 `THREAD_CREATE_THREAD` 更容易在受限令牌下拿到，这是它作为免杀原语的第一层价值。

### SpecialUserAPC：语义变了，但没有变成同步

官方 Remarks 明确写了四件事，逐条都影响利用决策：其一，Special APC 总是会执行，不需要 alertable；其二，如果目标正在用户态执行，会立即被打断，如果正在系统调用或非 alertable 等待中，则等这次调用结束后执行且等待本身不被打断；其三，它和目标线程不同步，一个已经执行过 Special APC 的线程可以再次被插入执行，也就是可重入；其四，没有任何机制能阻止线程接收 Special APC。

「不同步 + 可重入」是双刃剑：免杀侧意味着不需要协调目标状态，检测侧意味着回调可能在任何指令边界上打断关键区，容易把目标搞崩。CTF 里如果不要求业务无感，通常先确保目标线程处于可控的等待状态再投递。

### APC_CALLBACK_DATA 与上下文泄露面

`QUEUE_USER_APC_CALLBACK_DATA_CONTEXT` 把回调的 `ULONG_PTR` 参数换成指向下面这个结构的指针：

```
typedef struct _APC_CALLBACK_DATA {
  ULONG_PTR Parameter;
  PCONTEXT  ContextRecord;
  ULONG_PTR Reserved0;
  ULONG_PTR Reserved1;
} APC_CALLBACK_DATA, *PAPC_CALLBACK_DATA;
```

`ContextRecord` 指向被中断那一刻的线程上下文。它本身是只读快照，不是可写的执行原语，但信息价值极高：能直接读到目标线程的 `Rip`、`Rsp`、返回地址链、以及参数寄存器，用于定位栈上的返回地址后再结合 `pwn-thread-hijack.md` 里的改写手法。反过来，如果只有 `SpecialUserAPC` 而没有这个 flag，回调拿到的就是一个普通整数，别下意识当指针解引用。

### 归因：EtwTiLogInsertQueueUserApc 看得见什么

`Microsoft-Windows-Threat-Intelligence` 提供者里有 `EtwTiLogInsertQueueUserApc`，APC 插入在进入队列时就被记录一次。它的信息粒度是「谁给哪个线程塞了一个回调地址」，配合内核调用栈可以定位到投递模块。需要注意的是 TI 提供者需要 PPL 保护级别才能消费，普通管理员拿不到；相对容易拿到的是 `Microsoft-Windows-Kernel-Audit-API-Calls`，但它覆盖的是 `NtSetContextThread` 一类，不是 APC。免杀评估时要区分「内核有记录」和「防守方能读到」这两件事，很多样本的存活期就建立在后者拿不到上。

### 时效性：当前版本窗口与失效分层

| 能力/路径 | 引入版本 | 生效窗口 | 当前状态（2026-12） | 被谁取代或限制 |
| --- | --- | --- | --- | --- |
| 经典 `QueueUserAPC` | NT 4.0 起 | 全版本 | 条件可用：目标必须做 alertable 等待 | 线程池与 CFG 时代线程多不 alertable，实战价值下降 |
| `QueueUserAPC2` + `SPECIAL_USER_APC` | Windows 11 Build 22000 / Server 2022 20348 | 22000 以上原生进程 | 可用，主力路径 | WoW64/32 位不支持；无替代品，语义未被收回 |
| `QUEUE_USER_APC_CALLBACK_DATA_CONTEXT` | 同 22000 | 同上 | 可用，信息面 | 只给只读 CONTEXT，执行仍需二次原语 |
| 依赖 user-mode 补丁隐藏 APC 行为 | 2018 前后 | 已失效 | 失效 | 内核 ETW-TI 在用户态之下，`EtwTiLogInsertQueueUserApc` 不经过被 hook 的 ntdll |
| 「线程池线程塞 APC 就会跑」的经验写法 | 旧版 | 已失效 | 失效 | 现代线程池 worker 不做 alertable 等待 |
| `NtQueueApcThreadEx2` 附带 reserve 对象 | Win10 1809 起 | 全 64 位 | 可用但签名更难稳定 | 未公开 flag 组合随版本漂移 |

当前窗口判断：2026-12 仍在支持的客户端基线是 24H2（26100）、25H2（26200）、26H1（28000，仅新设备）、26H2（26300，2026-09-29 GA）；21H2（22000）虽然是最低支持 SpecialUserAPC 的版本，但已经 EOL，实战目标实际都落在 26100 以上，SpecialUserAPC 属于「无条件可用但高可见」。2025 年之后的新检测主要来自内核 TI 事件与调用栈渲染，而不是用户态 hook，因此「卸掉 ntdll hook 就能隐身」的旧结论可以判定为完全失效。

## 攻击链与解题流程

### Step 1：确认投递面与原语可用性

**目的**：先判定目标进程架构与系统 build，避免在 32 位/WoW64 上白写一遍 SpecialUserAPC。

**命令**：

```
# 目标架构：看 IsWow64Process2 的返回，而不是只看进程位数
Get-Process -Id <pid> | Select-Object ProcessName, Path
# 系统 build：RtlGetVersion 拿真实 build（GetVersionEx 会撒谎）
[System.Environment]::OSVersion.Version.Build
# 原语是否存在：只在 22000+ 才会导出
dumpbin /exports C:\Windows\System32\kernel32.dll | findstr QueueUserAPC2
```

**失败分支**：`dumpbin` 找不到 `QueueUserAPC2` 说明本机低于 22000，直接切经典 APC 或改走 `pwn-thread-create-primitives.md`；若 `IsWow64Process2` 报告 `ProcessMachine = IMAGE_FILE_MACHINE_I386`，任何 SpecialUserAPC 尝试都会失败，必须换 64 位宿主进程。

### Step 2：枚举线程并定位可被抢占的目标

**目的**：找到处于用户态或短暂系统调用的线程，保证回调能在可接受时间内触发。

**命令**：

```
# 用 WinDbg 看线程状态与等待原因
0:000> !threads
0:000> !teb
# 用 Process Hacker 的 Threads 页看 Start Address / State / Wait Reason
```

**失败分支**：如果所有线程都在 `Wait:` 且 Wait Reason 是 `UserRequest`（典型 GUI 空闲线程），SpecialUserAPC 仍能打断，但若目标线程全在内核态长驻等待，回调要等很久；此时优先选 `ntdll!TppWorkerThread` 之外的、正在做用户态计算的主线程。

### Step 3：构造最小回调并在本进程自证

**目的**：在跨进程之前先确认 flag 组合、参数语义与派发时机符合预期。

**命令**：

```c
// 只验证派发，不做任何实际动作
static volatile LONG g_hit = 0;
void CALLBACK Probe(ULONG_PTR p) { InterlockedIncrement(&g_hit); (void)p; }
QueueUserAPC2(Probe, GetCurrentThread(), 0, QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC);
Sleep(1000);            // 非 alertable 也应当命中
printf("hit=%ld\n", g_hit);
```

**失败分支**：`hit=0` 说明系统不认 Special 语义（低于 22000 或运行在 WoW 下）；`hit` 立刻变大但回调里访问栈变量崩溃，说明是异步抢占导致栈位置不可预期，回调里只应碰全局量。

### Step 4：投递到远程线程

**目的**：把回调地址与参数送进目标进程并触发执行。

**命令**：

```c
HANDLE h = OpenThread(THREAD_SET_CONTEXT, FALSE, (DWORD)tid);
QueueUserAPC2(remoteCb, h,
              /* Data */ payloadAddr,
              QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC);
// 目标大量调用 Sleep/Wait 时，命中通常是秒级
```

**失败分支**：返回 `FALSE` 且 `GetLastError()==5` 说明 `OpenThread` 拿到的权限不够或受 PPL 保护；返回成功但长时间无执行，多半是目标线程被杀掉或进程已退出，用 `WaitForSingleObject(hProcess, 0)` 复核。

### Step 5：验证命中并采集归因数据

**目的**：确认回调真的跑了，同时记录会被防守方看到的事件链。

**命令**：

```
# TI 事件（需 PPL 权限的消费者）
0: kd> !wmitrace.searchpath
# 用户态侧：线程栈上出现 KiUserApcDispatcher
0:000> ~*k
```

**失败分支**：如果回调执行过一次后再也不命中，检查回调是否改坏了线程状态（例如在回调里改 `Rsp`）；若目标进程直接退出，回看是不是在关键区被抢占——SpecialUserAPC 可重入，重复投递同一回调会叠栈。

## 常见变体与绕过

1. **经典 alertable APC**：只用 `QueueUserAPC` 加目标可控的 alertable 等待，可见性最低但需要目标配合，常见于「目标自己有消息循环」的 GUI 进程。
2. **SpecialUserAPC 直投**：`QueueUserAPC2` + `SPECIAL_USER_APC`，不需要目标等待，是当前最主力的免杀投递面。
3. **APC_CALLBACK_DATA 上下文窃取**：加 `CALLBACK_DATA_CONTEXT`，从 `ContextRecord` 读 `Rsp` 与返回地址，再改栈做二次执行，把「投递」升级成「投递 + 定位」。
4. **Early Bird 变体**：先 `CREATE_SUSPENDED` 创建线程，把 APC 塞进新线程队列后再 `ResumeThread`，让首次 alertable 就命中；缺点是重新引入了线程创建事件。
5. **`NtQueueApcThreadEx` 家族**：带预留对象与 `ApcMode`，配合 `ThreadWow64Context` 可跨 32/64 位，签名随版本漂移，建议用符号而不是硬编码序号。
6. **线程池定向投递**：对 `ThreadPool` 线程投 SpecialUserAPC（经典 APC 无效），命中率取决于池线程是否在用户态跑回调。
7. **WoW64 降级**：目标只能是 32 位时放弃 Special，改用 `NtQueueApcThreadEx` 或改从 64 位父进程发起。
8. **APC + APC 叠加**：回调里再次投递，制造多段执行以规避单次执行时长检测；注意可重入导致栈增长。
9. **APC 回调里自旋校验**：回调先检查目标模块基址与 PE 头是否合法，不合法就返回，避免在不匹配版本上执行。
10. **配合 RW→RX 两段式**：APC 只负责跳一次，把内容写入与执行权限分离，见 `pwn-wx-two-step.md`。
11. **回调地址落在已签名模块**：把回调指到 `kernel32!Sleep` 一类签名函数，规避「回调在非镜像内存」的静态判据，代价是参数语义被限制。
12. **双线程互投**：A 线程给 B 投递、B 的回调给 A 回投，制造跨线程握手，规避单线程的重复 APC 计数异常。

## 工具与脚本模板

- **WinDbg**：`!threads`、`!teb`、`~*k` 看 `KiUserApcDispatcher` 帧；`dt ntdll!_KAPC_STATE` 确认内核队列。
- **Process Hacker / System Informer**：Threads 页看起始地址与 Wait Reason，判断目标是否可被 SpecialUserAPC 打断。
- **API Monitor**：过滤 `QueueUserAPC*`，直接抓参数里的 flag 值。
- **x64dbg**：在回调地址下断，观察派发时的栈布局与寄存器。
- **Frida**：`Interceptor.attach(Module.getExportByName('ntdll.dll','NtQueueApcThread'))` 记录入参。
- **dumpbin / objdump**：确认 `QueueUserAPC2` 是否导出，避免把版本问题误判成逻辑问题。
- **wpr / logman**：采集 ETW 会话，配合 TI 提供者看 APC 事件。
- **pe-sieve / hollows_hunter**：进程内扫描非镜像可执行内存，反查回调地址来源。
- **Volatility 3**：离线内存镜像里按线程与 APC 队列回溯。
- **IDA / Ghidra**：定位 `QueueUserAPC2` 的调用点与 flag 常量。

下面是本机自证脚本，只做「投递 + 计数」，不触碰任何远程进程：

```python
# probe_special_apc.py —— 只读/最小原语：验证本机是否支持 SpecialUserAPC
import ctypes, ctypes.wintypes as wt, time, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

class RTL_OSVERSIONINFOW(ctypes.Structure):
    _fields_ = [("dwOSVersionInfoSize", wt.DWORD), ("dwMajorVersion", wt.DWORD),
                ("dwMinorVersion", wt.DWORD), ("dwBuildNumber", wt.DWORD),
                ("dwPlatformId", wt.DWORD), ("szCSDVersion", wt.WCHAR * 128)]

osv = RTL_OSVERSIONINFOW()
osv.dwOSVersionInfoSize = ctypes.sizeof(osv)
ntdll.RtlGetVersion(ctypes.byref(osv))          # 真实 build，不受兼容性清单影响
print(f"[*] Windows build = {osv.dwBuildNumber}")

# 低于 22000 的内核没有 QueueUserAPC2 导出，先判存在再判语义
addr = ctypes.cast(k32.QueueUserAPC2, ctypes.c_void_p) if hasattr(k32, "QueueUserAPC2") else None
if not addr:
    print("[!] kernel32!QueueUserAPC2 不存在，本机只能使用经典 APC")
    sys.exit(0)
print("[+] kernel32!QueueUserAPC2 存在")

hits = ctypes.c_long(0)
CB = ctypes.WINFUNCTYPE(None, ctypes.c_size_t)      # PAPCFUNC

@CB                                        # 回调只碰全局量，避免异步抢占访问局部栈
def on_apc(param):
    hits.value += 1

SPECIAL = 0x1                              # QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC
k32.GetCurrentThread.restype = wt.HANDLE
k32.QueueUserAPC2.argtypes = [CB, wt.HANDLE, ctypes.c_size_t, wt.ULONG]
k32.QueueUserAPC2.restype = wt.BOOL

ok = k32.QueueUserAPC2(on_apc, k32.GetCurrentThread(), 0, SPECIAL)
print(f"[*] QueueUserAPC2(special) -> {ok}, err={ctypes.get_last_error()}")

# Sleep 不是 alertable 等待：若能命中，说明 Special 语义生效
k32.Sleep(1000)
time.sleep(0)
print(f"[*] hits = {hits.value}  (0 表示 Special 语义未生效或被禁)")
```

运行方式：`python probe_special_apc.py`。预期在 22000+ 的原生 64 位进程上输出 `hits = 1`；在 WoW64 Python 或低于 22000 的系统上输出 `0` 或直接走「不存在」分支。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `QueueUserAPC2` 返回成功但回调永不执行 | 目标线程既不在用户态也从不做 alertable 等待，且投递时漏了 Special flag | 反查第四参数是否为 `1`；`~*k` 看目标线程是否长期在内核态 |
| 在 32 位 Python 里测试 Special 全部失败 | WoW64 不支持 SpecialUserAPC | `IsWow64Process2` 确认 `ProcessMachine`；换 64 位解释器 |
| 回调一执行进程就崩 | 回调里访问了被抢占线程的局部变量或栈对象 | 回调只用全局量；检查崩溃栈是否停在 `KiUserApcDispatcher` |
| 同名函数地址在每个进程里不同却硬编码 | 少了模块基址解析，APC 参数按绝对地址传递 | 先 `GetModuleHandle`/`GetProcAddress` 算偏移，再投递基址+偏移 |
| ETW 里看到 APC 事件但抓不到调用栈 | TI 提供者权限不足或 `QueueUserAPC` 路径栈缺失（Elastic 8.11 已注明该限制） | 换 PPL 消费者；同时用用户态栈交叉验证 |
| 投递后目标主线程无响应但进程还活着 | Special 回调在关键区反复抢占，可重入叠栈 | 降低投递频率；回调入口先做重入保护 |
| 把 `APC_CALLBACK_DATA*` 当整数用导致参数丢失 | flag 混用：`CALLBACK_DATA_CONTEXT` 改变了参数类型 | 检查是否同时置位 `0x2`；按结构体解引用取 `Parameter` |
| 迁移到 Server 2019 后原语整体失效 | 该版本无 `QueueUserAPC2`，Server 2022 才是最低 20348 | 目标 build 对照表；改为经典 APC |

验证顺序建议固化成三步：先在单进程内用 `probe_special_apc.py` 确认语义，再在同位数进程之间确认跨进程投递与权限，最后才接目标进程。任一步失败都回到上一层，不要靠改 flag 猜。CTF 场景里最常见的浪费是「在错误的架构上反复调参数」，而架构问题在第一步就能用两行代码排除。

## 进阶方向

- 用 `APC_CALLBACK_DATA` 泄露的 `ContextRecord` 做「只读侦察 → 栈改写」两段式，把 APC 和 `pwn-thread-hijack.md` 的手法串起来。
- 研究 `NtQueueApcThreadEx2` 的 reserve 对象语义，理解为什么它能在部分版本上绕过基于「句柄权限」的检测。
- 把 APC 投递与 `EtwTiLogInsertQueueUserApc` 的采样行为对齐，量化「投递多少次才会被渲染成一条告警」。
- 在启用 CFG/IAF 的进程里测试回调地址必须落在合法间接调用目标上这一约束，评估非镜像内存回调的可行性。
- 追踪 Windows 26H1/26H2 内核里 APC 相关 TI 事件字段的变化，判断是否新增了 flag 级别的可见性。

## 参考来源

- [QueueUserAPC2 function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc2)（访问于 2026-12-14）
- [QUEUE_USER_APC_FLAGS enumeration](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ne-processthreadsapi-queue_user_apc_flags)（访问于 2026-12-14）
- [Asynchronous Procedure Calls](https://learn.microsoft.com/en-us/windows/win32/sync/asynchronous-procedure-calls)（访问于 2026-12-14）
- [QueueUserAPC function](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc)（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints — Praetorian](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [The CONTEXT-Only Attack Surface — Friends & Security](https://blog.fndsec.net/2025/05/16/the-context-only-attack-surface/)（访问于 2026-12-14）
- [Friends-Security/RedirectThread](https://github.com/Friends-Security/RedirectThread)（访问于 2026-12-14）
- [Doubling Down: Detecting In-Memory Threats with Kernel ETW Call Stacks — Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/doubling-down-etw-callstacks)（访问于 2026-12-14）
- [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)（访问于 2026-12-14）
