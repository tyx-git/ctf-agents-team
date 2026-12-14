---
title: "CTF Pwn - APC 变体与 Ex2 调度"
categories: ["pwn"]
topics:
  - "APC 两条队列与交付条件"
  - "Special User APC 内核路径"
  - "NtQueueApcThreadEx2 参数契约"
  - "alertable 与 alerted 线程状态"
  - "ETW-TI QueueApc 归因"
signals:
  - "目标线程长期 Sleep/GetMessage，从未进入 alertable 等待"
  - "导入表没有 QueueUserAPC，却在运行时解析 NtQueueApcThreadEx2"
  - "调用序列出现 NtAllocateReserveObject 与 MemoryReserveObjectTypeUserApc"
  - "32 位 WoW64 进程里 special APC 排队成功但不执行"
  - "线程用户态栈顶落在 ntdll!KiUserApcDispatcher 附近"
  - "无 CreateRemoteThread 事件但目标线程执行了非映像地址代码"
  - "APC 例程按 4 参数读取 PCONTEXT（x64 PPS_APC_ROUTINE 约定）"
load_when: "题目或样本需要在不创建线程的前提下让指定线程执行代码时加载，先判定 APC 变体与版本窗口"
---
# CTF Pwn - APC 变体与 Ex2 调度
> **适用版本**：Windows 10 1809（17763）起有 Special User APC；Windows 11 22000 / Server 2022 20348 起有文档化的 QueueUserAPC2；WoW64 进程不支持 special 变体
> **最后更新**：2026-12-14
> **覆盖**：用户态 APC 的队列语义、special/Ex2 参数契约、交付时机、线程状态判定与 ETW-TI 归因，不含内核 APC 驱动编程
> **参考**：QueueUserAPC2 文档、repnz APC 系列、Praetorian ETW-TI、Ekko 上下文操纵
> **边界**：上下文改写与影子栈交互见 `pwn-cet-shadow-stack.md`，32 位子系统与架构切换细节见 `pwn-wow64-heavens-gate.md`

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

判据按「看到什么 → 意味着什么 → 下一步」排列。前三条决定还能不能用 APC，后七条决定该用哪一档。

**三问定档**：① 目标线程近 5 秒内是否进入过 alertable 等待；② 本机 build 是否 ≥ 22000；③ 目标是 WoW64 还是 native。这三问的答案直接决定走普通 / Ex1-special / Ex2 哪一档，任何一问没验证就动笔，后面全是返工。

- 看到目标线程是 `Sleep(500)` / `GetMessage` 死循环，从未调用 `SleepEx(_, TRUE)` → 意味着普通 `QueueUserAPC` 只会排队、永不交付 → 下一步：升级到 special APC，或先找 `_LdrpInitialize` 里那次 `NtTestAlert` 窗口。
- 看到调用点先 `NtAllocateReserveObject(..., MemoryReserveObjectTypeUserApc)` 再 `NtQueueApcThreadEx` → 意味着作者在复用 KAPC 池对象、追求高频排队 → 下一步：检查 reserve handle 生命周期，以及它是否与 special 标志被同传。
- 看到 `NtQueueApcThreadEx2` / `QueueUserAPC2` 出现在动态解析表而不是导入表 → 意味着样本按 build 分支选型 → 下一步：用 `dumpbin /exports` 对照本机 build，确认 Ex2 是否导出。
- 看到目标是 32 位 WoW64 进程 → 意味着 special user APC 不被支持（官方文档限定 native 架构）→ 下一步：退回普通 APC，或换线程创建原语。
- 看到线程 RIP 在 `ntdll!KiUserApcDispatcher` 附近、栈上压着一个 `PCONTEXT` → 意味着 APC 正在交付，那个 `CONTEXT` 就是交付前状态 → 下一步：读第 4 参，判断例程是否借它做栈或寄存器重定向。
- 看到 ETW-TI 有 QueueApc 事件但 `CreateRemoteThread` 计数为 0 → 意味着执行面是 APC 而不是新线程 → 下一步：看事件里的 ApcRoutine 落在映像内还是私有内存。
- 看到样本自己把 `Sleep` 换成 `SleepEx(_, TRUE)` 或 `WaitForSingleObjectEx` → 意味着它主动制造 alertable 窗口，可能是自注入 → 下一步：分清注入方与被注入方，别把受害者代码当攻击链。
- 看到排队后目标立刻崩在 loader 锁（`LdrpLoadDll`、`RtlAcquireSRWLockExclusive`）→ 意味着 special APC 打断了 `LoadLibrary` → 下一步：这不是稳定性问题而是时序缺陷，改成"目标进入事件等待后再排队"。
- 看到例程只读前 3 个参数、从不碰第 4 个 → 意味着样本按 32 位约定写，在 x64 上能跑但拿不到上下文 → 下一步：要自定位就必须显式声明 4 参原型。
- 看到同一例程被排队多次 → 意味着队列按 FIFO 累积，线程每次 alertable 消费一条 → 下一步：确认有没有一次性门闩（event、`InterlockedExchange`），否则会重复执行。
- 看到调用点只传 3 个参数却声明 4 参原型 → 意味着 x64 约定下第 4 参读到的是栈上垃圾 → 下一步：检查函数指针类型，别用 `void (*)(void)` 强转。
- 看到同一进程里先排 APC 再 `SetThreadContext` → 意味着两条路线被串联，单独验证任一条都不足以复现 → 下一步：按时间轴分别埋点，确认先后关系。

## 核心知识点

### APC 的两条队列与三种交付条件
- 每个线程有两条队列：用户态 APC 队列与内核态 APC 队列；排队对象是 nonpaged pool 里的 `KAPC`，`NtAllocateReserveObject` 可为它预留内存以便复用。
- 交付发生在内核返回用户态的路上（`KiDeliverApc`），用户态落点是 `ntdll!KiUserApcDispatcher`；例程跑完再用保存的 `CONTEXT` 回到原执行点。
- 三种交付条件：① 线程进入 alertable 等待；② 内核在 IRQL < APC_LEVEL 的返回点交付内核 APC；③ special user APC 由内核 APC 强制触发。
- "排队成功"不等于"会执行"：等待先被满足，线程就不再 alertable，APC 留队列里等下一次。
- 内核侧可用 `KeEnterCriticalRegion` / `KeEnterGuardedRegion` 临时屏蔽普通内核 APC，这一面用户态无法直接操纵。
- 交付是同步插入的：例程运行在目标线程自己的栈上，所以例程第一件事往往是自建栈或 pivot，而不是假设栈可控。
- 排队顺序是 FIFO，但交付顺序受内核 APC 优先级影响；混合队列时"先排的先跑"只在同一队列内成立。
- `NtTestAlert` 与线程退出都会清空队列，验证"是否被执行"不能只看队列长度，必须看副作用。

### Special User APC 的内核路径
- Windows 10 1809（RS5，17763）引入。当时没有新增系统调用，而是把 `NtQueueApcThreadEx` 的 `MemoryReserveHandle` 改成联合体 `USER_APC_OPTION`：要么给 `UserApcFlags`，要么给 `MemoryReserveHandle`。
- 机制是"先排一个内核 APC，由内核在该线程下一次返回用户态时强制交付用户 APC"，因此绕过 alertable 检查。
- 交付时机由目标状态决定：正在用户态 → 立即打断；在系统调用或非 alertable 等待中 → 等它结束再交付，且等待本身不被中断。
- 代价是不可协调：可能打断持锁代码（loader 锁、堆锁）。官方文档明确说明没有"屏蔽 special APC"的设施，且 special APC 可以在自身执行期间再被投递一次。
- 文档化封装是 `QueueUserAPC2`，flags 取 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC`（值为 1），未文档化部分留在 `NtQueueApcThreadEx2`。
- 这一档最适合"目标线程从不合作"的场景，也最容易被 loader 时序反噬；两条性质同时成立，不要只记住前者。
- 它不保证"立即"执行：内核只是把它挂到线程的 special 队列，真正的插入点仍然是下一个返回用户态的时机。
- 与 Early Bird 的区别：Early Bird 靠 `_LdrpInitialize` 里的 `NtTestAlert` 消费普通 APC，special 档不依赖那次调用，且可以打断已经跑起来的线程。

### NtQueueApcThreadEx2 的参数契约
- 原型（7 参）：`NtQueueApcThreadEx2(HANDLE ThreadHandle, HANDLE UserApcReserveHandle, QUEUE_USER_APC_FLAGS Flags, PPS_APC_ROUTINE ApcRoutine, PVOID Arg1, PVOID Arg2, PVOID Arg3)`。
- `UserApcReserveHandle` 来自 `NtAllocateReserveObject(..., MemoryReserveObjectTypeUserApc)`；它与 special flag 互斥，两者同传会被内核校验直接拒绝。
- Ex2 在 insider build 19603 前后出现，正式落地随 Windows 11（22000）；`QueueUserAPC2` 的最低客户端同为此版本，服务器为 2022（20348）。
- 权限要求：线程句柄需要 `THREAD_SET_CONTEXT`；跨进程时 `ApcRoutine` 必须是目标进程地址空间中的有效地址（同架构、同 ASLR 视图）。
- x64 上 APC 例程的真实原型是 `PPS_APC_ROUTINE(Arg1, Arg2, Arg3, PCONTEXT ContextRecord)`；第 4 参是隐藏参数，也是免杀样本最喜欢的自定位入口。
- 32 位下参数个数与传参约定不同，这也是"同一份代码在 WoW64 里静默失效"的常见来源。
- 返回值语义：`STATUS_SUCCESS` 只代表入队成功；`STATUS_INVALID_PARAMETER` 通常是 flags 与 reserve 冲突或线程句柄无效；`STATUS_PROCESS_IS_TERMINATING` 说明目标已进入退出流程。
- 参数不做深拷贝：`Arg1..Arg3` 只是被塞进 `KAPC` 的三个字段，指向的内存必须由调用方保证在交付时仍然有效。

### 线程状态：alertable、alerted 与 pending
- alertable 是"等待态"：由 `SleepEx`、`WaitForSingleObjectEx`、`WaitForMultipleObjectsEx`、`SignalObjectAndWait`、`MsgWaitForMultipleObjectsEx` 置位。
- alerted 是"有 pending 标志"：`NtAlertThread` 只置位不交付，`NtTestAlert` 主动检查并清空队列，是最常用的强制交付点。
- `_LdrpInitialize` 在线程进入 Win32 start address 前会调用一次 `NtTestAlert`，这解释了 Early Bird：挂起线程/进程 → 排队 APC → `ResumeThread`，例程先于入口点执行。
- 线程终止时未消费的 APC 随线程对象释放，因此"排了没执行"不会留下可复用的队列状态。
- CTF 里判断窗口最快的方式是看目标线程栈：出现 `KERNELBASE!SleepEx`，或 `ntdll!NtWaitForSingleObject` 且 `Alertable=TRUE`，才是真窗口。
- 线程池线程的生命周期由系统控制，APC 可能在线程被回收前都没被消费，这也是官方不建议用 APC 做池线程通知的原因。
- `NtAlertThread` 单独使用时只影响"下一次可警报等待"的返回值（`STATUS_ALERTED`），不会执行例程；把它当成交付手段是常见误解。
- 判定窗口时要注意"等待原因"而非"线程状态"：`Waiting` + `UserRequest` 与 `Waiting` + `WrQueue` 的含义完全不同。

### 时效性：当前版本窗口与失效分层
- Windows 10 1809（17763）：Special User APC 引入，入口是 `NtQueueApcThreadEx` 的 flags 联合体 → 条件可用；参数容易写错，是"排队成功但不执行"的高发档。
- Windows 11 22000 / Server 2022 20348：`QueueUserAPC2` 文档化，Ex2 提供 reserve + flags 合一入口 → 当前可用；低于该 build 只有 Ex1 的 special 路线。
- WoW64：官方限定 special APC 仅 native 架构，32 位子系统进程不可用 → 该分支已封堵，架构切换细节见 `pwn-wow64-heavens-gate.md`。
- 检测侧：ETW-TI 的 `nt!EtwTiLogInsertQueueUserApc` 覆盖排队事件（该 provider 自 2019 起稳定存在），使"没有 CreateRemoteThread 就没有执行"的旧假设失效。
- 2025 年的组合路线：Praetorian（2025-01）证明 `NtContinue` 可以写 DR0–DR3 而不触发 `EtwTiLogSetContextThread`；把"APC 交付"与"上下文改写"拆成两步，是当前更常见的分层做法。
- 2025-12 的 Moonwalk++ 把"睡眠期加密 + 栈链清洗"推到 ROP 层，APC 降级为唤醒/交付触发器：被封堵的不是 APC 本身，而是"交付后立刻执行裸 shellcode"的形态。
- 已封堵对照：TxF Doppelgänging 随 TxF 弃用基本失效（与本文无直接关系，但常被误当成同类"无新线程"路线），不要混用论证。
- 仍有效但受限：Early Bird 未被封堵，但 `CREATE_SUSPENDED` 进程创建本身有遥测；APC 路径的可见性主要落在 ETW-TI 而不是内核回调。
- 版本判定的正确姿势是查文档的最低支持版本并结合 `dumpbin /exports` 实测，不要只看系统版本号：同一 build 的不同 SKU 也可能缺导出。
- `QueueUserAPC2` 的文档化也改变了可用性判断：文档给的是最低支持版本，未文档化的 Ex2 在某些 build 上存在但行为有差异，交付前应各跑一次空例程验证。
- 与线程池回调相比，APC 的失效是"条件失效"而不是"整体封堵"：目标不合作就退到 special，special 不可用就退到计时器，退路一直存在。

### 检测面：QueueApc 事件与线程归因
- 内核符号可直接枚举：`x nt!EtwTiLog*` 能看到 `EtwTiLogInsertQueueUserApc`，与 `EtwTiLogSetContextThread`、`EtwTiLogAllocExecVm` 并列。
- 事件只说明"有人排队"，判定靠 ApcRoutine 归属：落在已加载模块导出（如 `LoadLibraryA`）置信度低，落在 heap 或 private RX 置信度高。
- 线程归因看两点：线程 start address 是否等于实际执行点、用户态栈顶是否为 `KiUserApcDispatcher`。
- 用户态可做的补偿：对 ntdll 代码页做 hash 与磁盘对比、检查 `KAPC_STATE` 链表（WinDbg `dt nt!_KAPC_STATE`）、对比线程等待原因。
- 行为侧还可以看"执行点与线程栈不匹配"：APC 例程跑在目标线程栈上，若它立刻 pivot 到自建栈，回溯会出现一段无 unwind 信息的断裂（见第 31、32 篇）。
- 对新 build 的期望要放低：`QueueUserAPC2` 已是文档 API，合规软件也会调用，单凭导入项不能定罪。
- 事件里 `ApcRoutine` 为 0 时代表什么要谨慎：部分 provider 版本只在交付时补齐字段，缺失不等于"无地址"。

### 交付瞬间的栈与寄存器
- 例程被调用时 RCX/RDX/R8/R9 依次是 `Arg1..Arg3` 与 `PCONTEXT`，返回地址指向 `KiUserApcDispatcher` 内部，而不是你的调用点。
- 栈上没有任何属于调用方的帧，因此标准序言里的 `sub rsp, imm` 与保存非易失寄存器都要自己负责；直接 `jmp rsp` 的方案在这里必错。
- 非易失寄存器（RBX/RBP/RSI/RDI/R12–R15）保存着目标线程被中断时的值，例程必须原样恢复，否则目标线程会在返回后走飞。
- 若例程自行 pivot 到新栈，返回前必须把 RSP 还原，最稳的做法是用 `CONTEXT` 里的 RSP 覆盖而不是"减多少加多少"。
- 在 CET 系统上，例程返回时 `RET` 会与影子栈比对；用 `NtContinue` 恢复上下文可以绕过这条比较（细节见 `pwn-cet-shadow-stack.md`）。
- 交付发生在任意指令边界，若目标正处在 `rep movs` 或事务内存区间，例程看到的内存状态可能是不一致的，验证时要挑稳定等待点。
- FPU/SSE 状态不在 `CONTEXT` 的通用字段里：整数寄存器对了不代表浮点环境也对，涉及 SIMD 的例程要先 `fxsave`/`fxrstor`，或干脆不碰浮点。
- 交付时 `RFLAGS` 的方向位（DF）与对齐检查位（AC）继承自被中断线程，使用字符串指令前必须显式 `cld`，否则会反向写内存。

## 攻击链与解题流程

Windows pwn 题里"不创建线程执行"通常只需证明原语可交付，不需要完整加载器。下面五步是最小可复现路径，每步都给判读方式。

**判读顺序**：先确认档位（Step 1–2），再确认地址有效性（Step 3），最后才交付（Step 4）；任何一步跳过，都会把"参数写错"误判成"被检测拦截"。

### Step 1 · 判定目标线程是否存在交付窗口
**目的**：确认普通 APC 够不够用，避免写完才发现例程永不执行。
**命令**：
```
cdb -p <pid> -c "~*k 8; q" | findstr /i "SleepEx WaitForSingleObjectEx NtTestAlert"
```
**失败分支**：只看到 `NtWaitForSingleObject`（无 `Ex`）→ 该线程不是 alertable，普通 APC 死路，转 Step 2 的 special 路线。

### Step 2 · 按 build 选 APC 变体
**目的**：在 Ex2、Ex1-special、普通 APC 三档里选当前系统真能用的那一档。
**命令**：
```
dumpbin /exports C:\Windows\System32\ntdll.dll | findstr /i "NtQueueApcThreadEx"
```
**失败分支**：只有 `NtQueueApcThreadEx` 没有 `Ex2` → build < 22000，退回 Ex1 的 `UserApcFlags = 1`；两者都没有 → 只能普通 APC 或换原语。

### Step 3 · 校验 ApcRoutine 在目标进程中的有效性
**目的**：跨进程排队时地址必须落在目标进程同一模块视图里，否则交付即崩。
**命令**：
```
cdb -p <pid> -c "lm m kernel32; x kernel32!LoadLibraryA; q"
```
**失败分支**：`lm` 显示模块基址与本进程不同（ASLR 视图不同）→ 不能直接搬本进程函数指针；改为目标侧解析导出，或只传数据、由目标已有代码跳转。

### Step 4 · 交付：排队并强制触发
**目的**：用最小的排队调用验证"例程确实在目标线程上跑了一次"。
**命令**：
```c
// 只做最小原语：例程置位一个事件，不含任何加载逻辑
static HANDLE g_ev;
static VOID NTAPI apc(VOID *a, VOID *b, VOID *c, PCONTEXT ctx) { SetEvent(g_ev); }
// 关键调用（按 Ex2 契约）：传 NULL reserve + special flag，二者不可同传
// NtQueueApcThreadEx2(hThread, NULL, QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC, apc, 0, 0, 0);
// Ex1 回退：UserApcOption.UserApcFlags = QueueUserApcFlagsSpecialUserApc;
```
**失败分支**：返回 `STATUS_INVALID_PARAMETER` → 多半是 reserve handle 与 special flag 同传；返回成功但事件不置位 → 目标线程卡在不可中断的内核等待，换线程。

### Step 5 · 验证与清理
**目的**：确认只执行一次、没有残留队列项、没有打断关键锁。
**命令**：
```
cdb -p <pid> -c "~*k 6; q" | findstr /i "KiUserApcDispatcher LdrpLoadDll"
```
**失败分支**：栈上出现 `LdrpLoadDll` 且线程卡死 → special APC 打断了 loader；这是时序缺陷，改为"等目标进入事件等待后再排队"，不要原样重试。

## 常见变体与绕过

- 普通 `QueueUserAPC` + 等待合作：最老的一档，依赖目标进入 alertable；失效条件就是"目标从不合作"，优点是事件面最干净。
- Early Bird（`CREATE_SUSPENDED` + 排队 + `ResumeThread`）：吃 `_LdrpInitialize` 里那次 `NtTestAlert`，在入口点前执行；挂起进程创建本身有遥测，但原语未被封堵。
- `NtQueueApcThreadEx` + `SpecialUserApc`：RS5 起的强制交付，不需要目标合作；失效条件是 WoW64 目标或参数写错。
- `NtQueueApcThreadEx2` + reserve handle：Win11 22000 起，KAPC 对象复用、适合高频排队；与 special flag 互斥，写错即 `STATUS_INVALID_PARAMETER`。
- `QueueUserAPC2`：文档化封装，行为与 special 档一致；因为它是公开 API，导入项本身不再具备判别力。
- 内核 APC 注入（驱动场景）：在 IRQL < APC_LEVEL 的返回点交付，不经过用户态队列；对应用题几乎没有可操作性，多出现在样本分析。
- APC 只做跳板：例程第一件事是 `NtContinue`/`RtlRestoreContext` 改上下文，真正的执行点落在别处；交付与执行分离，见第 30 篇。
- APC 链：一个例程里再排下一个，保持驻留并规避"单次排队"的静态观感；失效条件是队列被清空或线程退出。
- 可等待计时器 / `SetWaitableTimerEx` 完成例程：不是显式排队，但同样以 APC 形式回调；常被误判成"定时器行为"。
- WoW64 降级：32 位目标只能普通 APC；这条分支不是"绕过"而是硬限制，架构差异见 `pwn-wow64-heavens-gate.md`。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 关键点 |
| --- | --- | --- |
| `dumpbin /exports ntdll.dll` | 确认 Ex2/`QueueUserAPC2` 是否存在 | 按 build 判断档位，别猜 |
| `dumpbin /headers` | 看目标 PE 的 machine 与子系统 | 先排除 WoW64 |
| `cdb -p <pid> -c "~*k"` | 抓所有线程栈 | 找 `SleepEx` / `KiUserApcDispatcher` |
| `cdb -p <pid> -c "!teb"` | 看 TEB 与栈边界 | 判断例程是否跑在目标线程栈 |
| WinDbg `x nt!EtwTiLog*` | 枚举 TI 事件符号 | 确认 QueueApc 事件存在 |
| WinDbg `dt nt!_KAPC_STATE` | 观察 APC 队列链表 | 有 pending 但未交付时可见 |
| System Informer | 线程等待原因、栈、模块 | 比任务管理器多一层 |
| Process Monitor | 文件/注册表副作用 | 区分"排队成功"与"真执行" |
| API Monitor | 拦截 `NtQueueApcThread*` | 看实参而非导入表 |
| `wpr -start` / `logman` | 采集 ETW-TI | 需要相应权限与 provider GUID |
| PE-sieve | 检测非映像执行与 patched 页 | 与 APC 归因互补 |
| `ntdoc.m417z.com` | 查未文档化原型 | 版本差异以文档为准 |
| WinDbg `.formats` / `?` | 快速核对 RVA 与文件偏移 | 手工解析 `.pdata` 时省一轮换算 |

下面脚本只做能力探测：确认本机支持到哪一档 APC，不排队、不注入。

```python
# apc_capability_probe.py —— 只读探测：本机支持哪一档 APC 变体
import ctypes
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")


class RTL_OSVERSIONINFOW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", wintypes.DWORD),
        ("dwMajorVersion", wintypes.DWORD),
        ("dwMinorVersion", wintypes.DWORD),
        ("dwBuildNumber", wintypes.DWORD),
        ("dwPlatformId", wintypes.DWORD),
        ("szCSDVersion", wintypes.WCHAR * 128),
    ]


def build_number() -> int:
    """RtlGetVersion 不走兼容性垫片，拿到的是真实 build。"""
    info = RTL_OSVERSIONINFOW()
    info.dwOSVersionInfoSize = ctypes.sizeof(info)
    if ntdll.RtlGetVersion(ctypes.byref(info)) != 0:
        raise OSError("RtlGetVersion failed")
    return info.dwBuildNumber


def has_export(dll, name: str) -> bool:
    try:
        return bool(ctypes.cast(getattr(dll, name), ctypes.c_void_p).value)
    except AttributeError:
        return False


def is_wow64() -> bool:
    """32 位进程跑在 64 位系统上时，special APC 分支直接不可用。"""
    kernel32 = ctypes.WinDLL("kernel32")
    return bool(kernel32.IsWow64Process() if hasattr(kernel32, "IsWow64Process") else 0)


if __name__ == "__main__":
    build = build_number()
    ex1 = has_export(ntdll, "NtQueueApcThreadEx")
    ex2 = has_export(ntdll, "NtQueueApcThreadEx2")
    apc2 = has_export(k32, "QueueUserAPC2")
    print(f"build={build} Ex1={ex1} Ex2={ex2} QueueUserAPC2={apc2}")
    # 17763 = RS5，special user APC 起点；22000 = Win11，Ex2 / QueueUserAPC2 起点
    print("special_user_apc:", "可用" if build >= 17763 else "不可用")
    print("ex2_contract:", "可用" if build >= 22000 and ex2 else "回退 Ex1")
    print("wow64_note:", "special APC 在 WoW64 下不被支持")
```

用法：`python apc_capability_probe.py`。如果输出 `ex2_contract: 回退 Ex1`，说明后面所有参数要按 `UserApcOption.UserApcFlags` 写，而不是 7 参原型。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 排队返回成功，例程从不执行 | 目标线程从未 alertable，而用的是普通 APC | `cdb -p <pid> -c "~*k 8"` 看是否有 `SleepEx` |
| Ex2 返回 `STATUS_INVALID_PARAMETER` | reserve handle 与 special flag 同传 | 两参数分别单传，各测一次 |
| 目标崩在 loader 锁 | special APC 打断了 `LoadLibrary` | 崩溃栈里找 `LdrpLoadDll` / `RtlAcquireSRWLockExclusive` |
| 32 位目标完全无反应 | WoW64 不支持 special APC | `IsWow64Process2` 判定后改路线 |
| 交付后 `0xC0000005` | ApcRoutine 地址在目标进程无效（ASLR 视图不同） | 目标侧 `lm` 与 `x` 对照函数地址 |
| 例程被执行两次 | 队列残留 + 多次 alertable | 例程里加 `InterlockedExchange` 门闩，复测计数 |
| 事件里 QueueApc 指向映像内函数 | 合规调用或 `LoadLibrary` 式注入 | 结合页属性与调用栈，不要单凭事件定性 |
| CTF 中 `jmp rsp` 失效 | APC 交付在目标线程栈，栈布局不归你控制 | 先 pivot 到自建栈，再跳 shellcode |
| 例程返回后目标线程崩溃 | 未恢复非易失寄存器或 RSP 未还原 | 用 `CONTEXT` 覆盖 RSP，逐寄存器对齐后复测 |
| 竞态下时好时坏 | 交付点落在 loader 或堆锁临界区 | 用事件同步、避开启动阶段，重复 20 次统计 |
| 例程里的 `printf` 无输出 | APC 交付线程没有控制台宿主 | 改用 `OutputDebugString` 或写文件验证 |
| 同一 build 换机器后失效 | 目标进程模块基址或缓解策略不同 | 在目标机上重跑 Step 2–3，不要复用旧地址 |

## 进阶方向

- 把交付与执行拆开：APC 只负责触发，真正的控制流交给上下文重定向（第 30 篇）。
- 研究 `QueueUserAPC2` 文档化之后的检测含义：公开 API 的导入项不再有判别力，需要转向调用点与目标地址归属。
- 对比线程池回调（`TpAllocWork` / `TpPostWork`）与 APC 的归因差异：同样是"没有新线程"，事件面完全不同。
- 在 CET 系统上验证"APC 交付 → ROP 链"的可行性边界，结论会直接影响这类样本的存活率。
- 补 WoW64 下的替代路径：`pwn-wow64-heavens-gate.md` 里的架构切换是同一问题的另一半。
- 若做样本分析，建议把 ETW-TI 的 QueueApc 事件与调用栈采集对齐时间轴，单看事件字段容易误判。
- 关注 Server SKU 与 client SKU 的导出差异：同一 build 在 Server Core 上的行为可能不同，跨版本样本要做矩阵测试。
- 把"排队-交付-返回"三段分别埋点，才能区分"没排上"、"排上没交付"与"交付了但例程自己崩了"。
- 记录每次交付的线程 ID、目标地址与返回路径，形成"原语指纹"，比单次成功更有分析价值。
- 关注 `NtQueueApcThreadEx2` 在 Server SKU 上的导出情况，跨版本矩阵能解释大量"本机可用、目标不可用"。

## 参考来源

- [QueueUserAPC2 function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc2)（访问于 2026-12-14）
- [Asynchronous Procedure Calls](https://learn.microsoft.com/en-us/windows/win32/sync/asynchronous-procedure-calls)（访问于 2026-12-14）
- [APC Series: User APC API（repnz）](https://repnz.github.io/posts/apc/user-apc/)（访问于 2026-12-14）
- [repnz/apc-research](https://github.com/repnz/apc-research)（访问于 2026-12-14）
- [NtQueueApcThreadEx2（NtDoc）](https://ntdoc.m417z.com/ntqueueapcthreadex2)（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian, 2025-01）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [Ekko Course Module 6: Context Manipulation](https://racoten.github.io/Self-Taught-Course/Project/Ekko/modules/module6.html)（访问于 2026-12-14）
- [R.I.P ROP: CET Internals in Windows 20H1](https://windows-internals.com/cet-on-windows/)（访问于 2026-12-14）
- [CONTEXT structure (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context)（访问于 2026-12-14）
