---
title: "CTF Pwn - 无新线程上下文重定向"
categories: ["pwn"]
topics:
  - "NtContinue 与 SetThreadContext 的语义差异"
  - "x64 CONTEXT 布局与 16 字节对齐"
  - "EHCONT 与影子栈两道 IP 校验"
  - "主线程阻塞点触发"
  - "EtwTiLogSetContextThread 的覆盖缺口"
signals:
  - "导入 NtContinue 或 RtlRestoreContext，却没有任何线程创建/APC 调用"
  - "RIP 被改成模块内 ret 或 jmp 型 gadget，同时 RSP 恰好减 8"
  - "目标主线程长期阻塞在 WaitForSingleObject，随后执行点突然变化"
  - "调用序列先 RtlCaptureContext 再改少量寄存器"
  - "崩溃地址 0xC0000005，CR2 落在新 RIP 附近"
  - "目标二进制带 EH Continuation 表（/guard:ehcont）"
  - "线程出现 STATUS_SINGLE_STEP 且 DR0 非零"
load_when: "需要在不创建新线程的前提下把现有线程的执行流改到别处时加载，先判定校验闸门与触发时机"
---
# CTF Pwn - 无新线程上下文重定向
> **适用版本**：`NtContinue` / `RtlRestoreContext` / `SetThreadContext` 自 NT 起存在；`/guard:ehcont` 需 VS2019 16.7+ 且为 64 位进程；CET 影子栈自 Windows 10 20H1 起在硬件支持时启用
> **最后更新**：2026-12-14
> **覆盖**：上下文改写的四条路径、CONTEXT 对齐与 shadow space 约定、EHCONT 与影子栈两道 IP 校验、主线程触发点与验证方法
> **参考**：x64 exception handling、`/guard:ehcont`、Praetorian ETW-TI、Ekko module 6、CFG 文档
> **边界**：APC 队列与交付语义见 `pwn-apc-variants.md`，影子栈硬件行为与 #CP 处理见 `pwn-cet-shadow-stack.md`，异常分发链见 `pwn-windows-veh-exception.md`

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

上下文重定向的判据集中在"没有新线程却出现新的执行点"，以及"执行点的合法性由什么校验"，两条线要同时看。

- 看到 `NtContinue` / `RtlRestoreContext` 被导入或动态解析，且没有 `CreateThread`、`CreateRemoteThread`、`QueueUserAPC` → 意味着执行流改造走的是"改寄存器"这条线 → 下一步：直接找 `CONTEXT` 的来源（`RtlCaptureContext` 还是手工拼）。
- 看到 `RIP` 指向模块里的 `ret` 或短跳板，且 `RSP` 比基线小 8 → 意味着作者在模拟一次 `CALL` 的副作用，好让目标函数看到"正常"的栈 → 下一步：检查 `RSP+8` 处是否放了一个假返回地址。
- 看到目标主线程长期阻塞在 `WaitForSingleObject`，而某条事件被 `SetEvent` 后执行点立刻变化 → 意味着用"等待点"当触发时机，不需要目标合作 → 下一步：确认改写发生在等待返回前还是返回后。
- 看到调用序列是 `RtlCaptureContext` → 改 3–6 个字段 → `NtContinue` → 意味着作者用了 Ekko 式"基线克隆"，不是全字段重写 → 下一步：只比对 `RIP`/`RSP`/参数寄存器与 `EFlags` 的差异。
- 看到崩溃是 `0xC0000005` 且 `CR2` 落在新 `RIP` 附近 → 意味着上下文指向了无效或未映射地址 → 下一步：核对目标地址是否在当前进程的模块视图内、页权限是否为 RX。
- 看到目标 PE 的 load config 带 EH Continuation 表 → 意味着 `NtContinue` 会对 `RIP` 做表校验，任意地址不再放行 → 下一步：只能在表内挑合法续延地址，或改用异常分发路径。
- 看到 `STATUS_SINGLE_STEP` 且 `DR0` 非零 → 意味着用硬件断点制造可控异常，再由 VEH 接管 → 下一步：确认 `DR7` 的 L/G 位与 `EFlags` 的 RF 位是否被正确设置与清除。
- 看到目标线程栈回溯在某个帧之后彻底断裂 → 意味着 `RSP` 与返回地址不再匹配，展开器走飞 → 下一步：用第 31、32 篇的方法检查栈帧合成或 unwind 数据。
- 看到样本改了 `SegCs`/`SegSs` 或 `EFlags` 的 IOPL 位 → 意味着它想跨越权限边界或绕过单步语义 → 下一步：先确认这些字段在用户态是否真的被遵守。
- 看到交付后目标进程直接终止而非崩溃 → 意味着命中了 CFG/XFG 的间接调用校验或影子栈失配 → 下一步：查 `STATUS_CONTROL_PROTECTION` 类错误与事件日志。
- 看到 32 位目标上同一个 PoC 完全无效 → 意味着 `WOW64_CONTEXT` 布局不同，`RIP` 要换成 `Eip` → 下一步：按 `Wow64GetThreadContext` 重写结构，而不是硬套 x64。
- 看到 `CONTEXT` 缓冲区未被 16 字节对齐就调用 `NtContinue` → 意味着恢复过程会读到错位字段 → 下一步：对齐分配（`_aligned_malloc` 或手工对齐），别用栈上裸数组。
- 看到样本只改 `RIP` 却保留原 `RSP` → 意味着目标函数拿到的栈仍是旧线程的现场，返回即走飞 → 下一步：要么重设 `RSP` 并补 shadow space，要么让目标永不返回。

## 核心知识点

### 四条改写路径的语义差异
- `SetThreadContext`：写入目标线程保存的上下文，线程下次被调度时生效；会触发 `EtwTiLogSetContextThread`，是四条路里最"响"的一条。
- `NtContinue(PCONTEXT, BOOLEAN TestAlert)`：直接用给定上下文恢复执行，越过了正常的 `RET` 返回路径，因此不触发上一条的 ETW-TI 事件。
- `RtlRestoreContext`：异常分发侧使用的恢复例程，语义上与 `NtContinue` 接近，但它承担异常记录与语言处理器的衔接，逆用时输入必须是"看起来像异常"的上下文。
- VEH 内直接改 `ExceptionRecord`/`ContextRecord`：最贴近合法异常流，校验点与 `NtContinue` 相同，但需要先制造一次异常。
- 四条路的共同点：最终都是把 `RIP`/`RSP` 换掉；差别在于"事件面"和"前置条件"，选型时先看这两项再看便利性。
- `NtTestAlert` 式的"交付"与这里的"改写"是两件事：前者让已有例程跑起来，后者连例程都不需要（见 `pwn-apc-variants.md`）。

### CONTEXT 布局与对齐契约
- x64 的 `CONTEXT` 是 1232 字节、16 字节对齐的结构；它包含整数寄存器、`EFlags`、段寄存器、`MxCsr` 与后段的 XMM 保存区。
- `Rip`、`Rsp` 之外，真正影响"能否跑起来"的是 `EFlags`（RF/TF/DF）、`SegCs` 与 `MxCsr`；只改两个指针往往在第一条 SSE 指令上崩。
- 目标函数按 Win64 约定期待：进入时 `RSP ≡ 8 (mod 16)`（因为 `CALL` 压了 8 字节返回地址）、`RCX`/`RDX`/`R8`/`R9` 是前四个参数、`[RSP+8..RSP+0x28]` 是 32 字节 shadow space。
- `NtContinue` 不执行 `CALL`，所以 `RSP` 不会自动减 8；Ekko 的做法是手工 `Rsp -= 8`，并在新 `RSP` 处放一个返回地址，之后 `RET` 才能回到合法位置。
- `CONTEXT` 必须按 `CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER` 之类标志位声明"哪些部分有效"，标志与实际字段不一致时，恢复的是旧值而不是你写的新值。
- 浮点/向量状态位于结构后段，`ContextFlags` 不含浮点时不保证被写回；用 SIMD 的 shellcode 要先确认这部分。
- 结构版本随架构与 WoW64 变化，偏移量不能跨平台硬编码；正确做法是运行时用范围探测定位字段（见本文脚本）。

### EHCONT 与影子栈：IP 校验的两道闸门
- `/guard:ehcont` 为二进制生成一张"合法 EH 续延地址"表（按 RVA 排序），供系统在恢复上下文时校验目标 IP 是否可信。
- `NtContinue` 的校验顺序：先在影子栈里找有没有对应用户 IP，找不到再查该 IP 所属二进制的 EH Continuation Table。
- 三种局面必须分清：老二进制没有 EHCONT 数据 → 允许二进制内任意地址；有数据但表为空 → 任何地址都不允许；有表 → 只允许表内地址。
- `SetThreadContext` 也要过这道闸门，所以"换一条路"并不能绕过校验，只是换了事件面。
- CET 影子栈是另一道独立闸门：它只记录返回地址，`RET` 时与主栈比对，失配触发 #CP；`NtContinue` 恢复上下文不经过 `RET`，因此可以跳过这条比较。
- 这解释了为什么 2024 年以后"直接改返回地址"的栈伪造路线集体失效，而"改上下文"仍然可用：两者踩的是不同闸门。
- 两道闸门都不是"检测"，而是"执行期强制"；不存在"关掉它"的用户态手段，只能选合法目标或换路径。

### 触发时机：为什么不需要新线程
- 主线程通常阻塞在 `WaitForSingleObject`/`SleepEx`/消息循环上，这些点都能被外部事件唤醒；唤醒本身不改变执行流，但给了你"改完立刻生效"的窗口。
- 典型时序：`CreateProcess(CREATE_SUSPENDED)` → 取主线程上下文 → 改 `RIP`/`RSP` → `ResumeThread`；或进程已运行 → `SuspendThread` → `SetThreadContext` → `ResumeThread`。
- 更隐蔽的时序：在主线程等待返回前完成改写，让它在"正常返回"的瞬间落到新执行点，外部只看得到一次普通唤醒。
- 计时器线程 + `NtContinue` 的组合（Ekko 形态）：计时器回调线程取上下文，主线程阻塞保活，回调里恢复上下文，执行点跳到 payload。
- 触发点的选择决定稳定性：`WrQueue`/`UserRequest` 这类等待被打断后线程会重新进入等待，而 `WrAlertByThreadId` 之类不会。
- 不需要新线程的收益是事件面小；代价是没有干净的栈与寄存器现场，所有 ABI 细节都要自己补齐。

### 时效性：当前版本窗口与失效分层
- `NtContinue` 写调试寄存器：Praetorian（2025-01）证明 `KeContextToTrapFrame` 会把 `DR0–DR3`/`DR6`/`DR7` 一并写入，且不产生 `EtwTiLogSetContextThread` 事件 → 条件可用，但依赖硬件断点未被占用。
- `/guard:ehcont`：VS2019 16.7 起提供，且仅 64 位进程 → 在启用该编译选项的二进制上，`NtContinue` 的目标 IP 被限制在表内；未启用该选项的二进制仍允许任意地址。
- CET 影子栈：Windows 10 20H1 起在支持硬件上部署 → 所有依赖"伪造返回地址"的栈隐藏手段失效（见第 31 篇）；上下文改写因不经过 `RET` 而仍然可用。
- CFG：Windows 10/11 client 与 Server 2019+ 默认开启 → 通过函数指针调用私有内存会终止进程，必须配合 `SetProcessValidCallTargets` 或合法的 image 目标。
- XFG（Win11 22H2+）：进一步要求调用点类型匹配 → 只改目标地址不再够，还要保证调用点来源合法。
- 2025-12 的 Moonwalk++ 把"改上下文"降级为"唤醒触发器"，真正的隐藏交给 unwind 数据（第 32 篇）：这是当前分层最清晰的一条路线。
- 已封堵对照：单纯 `SetThreadContext` 改 `RIP` 在启用 EHCONT 的进程上会被直接拒绝；这条路线在 2020 年前后大量出现在野，现在只能作为"有事件但可用"的下策。
- 仍可用但代价上升：`NtContinue` 路径不产生上下文事件，却要求攻击者自己准备 EHCONT 表内的合法目标；两者的成本差决定了近两年样本形态。
- 硬件断点走法的可用性取决于调试寄存器是否被占用（调试器、部分 EDR），部署环境的差异会直接改变结论。

### 检测面：EtwTiLogSetContextThread 的缺口与补偿
- `NtSetContextThread` 与 `NtSetInformationThread(ThreadWow64Context)` 会触发 `nt!EtwTiLogSetContextThread`，而 `NtContinue` 不会 → 只看这条事件的方案会被绕过。
- 补偿点一：`NtContinue` 必须有人先拿到 `CONTEXT`，`RtlCaptureContext` 或 `GetThreadContext` 的调用点仍是可观测行为。
- 补偿点二：目标 IP 的归属——落在私有内存或非映像页时，即便没有上下文事件也可疑。
- 补偿点三：影子栈与主栈的交叉验证，能直接指出"主栈被改过"（工具见 `ShadowStackWalk`）。
- 补偿点四：`EFlags` 的 RF/TF 位异常、`DR0–DR3` 非零而进程没有调试器，这两条在正常软件里极少出现。
- 事件本身只是"线索"：`NtContinue` 在合法软件里也有使用（异常分发、协程库），单凭导入项无法定性。

## 攻击链与解题流程

CTF 里这条链的目标通常是"证明能把主线程执行流改到指定地址"，不需要真实载荷。下面五步按可验证性排序。

**判读顺序**：先确认触发点可复现（Step 1），再确认基线上下文合法（Step 2），然后才构造与交付；跳过 Step 2 直接改，崩溃时无法区分"字段错"与"地址错"。

### Step 1 · 选触发点并确认线程可挂起
**目的**：找到"改完能立刻生效"的阻塞点，避免改完上下文线程还在睡眠。
**命令**：
```powershell
# 看目标线程的等待链；有 WaitForSingleObject/SleepEx 即可作为候选
cdb -p <pid> -c "~*k 10; q" | Select-String -Pattern "WaitForSingleObject|SleepEx|NtWaitFor"
```
**失败分支**：所有线程都处于 `Running` 或内核态等待（`WrQueue`）→ 没有稳定窗口，改为挂起进程后改主线程，再恢复。

### Step 2 · 采集基线上下文并校验对齐
**目的**：拿到一份"合法"的 `CONTEXT`，后面只改必要字段，减少崩溃面。
**命令**：
```c
CONTEXT ctx = { 0 };
ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
// 在线程挂起状态下取基线，失败就别继续：拿到的可能是旧值
if (!GetThreadContext(hThread, &ctx)) { /* 错误分支 */ }
// 校验：x64 要求 16 字节对齐
if (((uintptr_t)&ctx) & 0xF) { /* 结构体未对齐，后续 NtContinue 必崩 */ }
```
**失败分支**：`GetThreadContext` 返回 `ERROR_INVALID_PARAMETER` → `ContextFlags` 与结构不匹配或线程未挂起，先 `SuspendThread` 再重试一次。

### Step 3 · 构造目标上下文
**目的**：让目标函数看到"合法调用现场"：参数寄存器、`RSP ≡ 8 (mod 16)`、32 字节 shadow space。
**命令**：
```c
// 关键不变量：NtContinue 不压返回地址，必须手工补 CALL 的 8 字节
ctx.Rsp -= 8;
*(uintptr_t *)ctx.Rsp = 0;          // 或一个合法返回地址
ctx.Rip = (DWORD64)target;          // target 必须在 EHCONT 表内（若有该表）
ctx.Rcx = (DWORD64)arg1;            // Win64 前四个参数
ctx.Rdx = (DWORD64)arg2;
ctx.EFlags |= 0x200;                // 打开 IF，避免恢复后不响应中断
```
**失败分支**：恢复后第一条指令就 `0xC0000005` → 目标地址不在模块视图内或页不可执行；`0xC000001D`（非法指令）→ 落到了数据区，先验证字节。

### Step 4 · 交付：NtContinue 或 SetThreadContext
**目的**：用最小事件面的方式让新上下文生效。
**命令**：
```c
// 路径 A：NtContinue（不产生 EtwTiLogSetContextThread）
// 路径 B：SetThreadContext + ResumeThread（有事件，但语义更"正规"）
NtContinue(&ctx, FALSE);
// 若走 B：SetThreadContext(hThread, &ctx); ResumeThread(hThread);
```
**失败分支**：`NtContinue` 返回 `STATUS_INVALID_CONTEXT`/`STATUS_ACCESS_VIOLATION` → 校验失败，多半是 `ContextFlags` 与字段不一致，或 EHCONT 拒绝了目标 IP。

### Step 5 · 验证执行点与返回路径
**目的**：确认新执行点真的跑了、且没有把进程带进不可恢复状态。
**命令**：
```
cdb -p <pid> -c "~*k 8; r rip, rsp, eflags; q"
```
**失败分支**：栈回溯出现无 unwind 信息的断裂 → 返回地址是伪造的，目标函数一旦 `RET` 就会走飞；改成"payload 不返回"或先修好栈。

## 常见变体与绕过

- 挂起进程改主线程：`CREATE_SUSPENDED` → 取上下文 → 改 `RIP`/`RSP` → `ResumeThread`；失效条件是目标进程启动后立刻自检主线程入口。
- 运行中挂起 + `SetThreadContext`：最直接、事件最多；在启用 EHCONT 的进程上会被 IP 校验拒绝。
- 计时器线程里 `NtContinue`：Ekko 形态，交付与执行都在回调线程，主线程只负责保活；失效条件是主线程栈变量被提前回收。
- VEH 内改 `ContextRecord`：先制造异常（如 `INT3`、单步），在处理器里改 `RIP`，走异常返回路径；需要在 `EXCEPTION_CONTINUE_EXECUTION` 前完成修改。
- 硬件断点 + 单步：DR0 指向目标、DR7 使能、命中后 VEH 置 RF 跳到别处；Praetorian 用它绕开 `EtwTiLogSetContextThread`。
- 返回地址劫持：不改 `RIP` 而改栈上返回地址，等函数自然 `RET`；在 CET 下会被影子栈比对拦下。
- APC 例程内 `NtContinue`：把"交付"与"改写"拆成两步，事件面最小；例程本身仍需处理栈与寄存器（见 `pwn-apc-variants.md`）。
- 线程池回调内恢复上下文：`TpAllocWork`/`TpPostWork` 的 worker 线程上执行，归因到线程池而非"新线程"；回调返回路径要自行处理。
- `RtlRestoreContext` 假异常：伪造 `EXCEPTION_RECORD` + `CONTEXT` 走异常恢复；输入不合法时会在分发阶段就被拒。
- WoW64 变体：32 位目标要用 `WOW64_CONTEXT`（`Eip`/`Esp`），字段偏移完全不同；x64 PoC 直接搬过去必然失效。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 关键点 |
| --- | --- | --- |
| `cdb -p <pid> -c "~*k"` | 看线程等待链与栈 | 找可触发的阻塞点 |
| `cdb -p <pid> -c "r rip, rsp"` | 读数寄存器现场 | 与基线对比定位偏移 |
| WinDbg `dt nt!_KTRAP_FRAME` | 看内核保存的陷阱帧 | 判断返回用户态时的现场 |
| `dumpbin /headers` | 查 `DllCharacteristics` 与 EHCONT | 决定 IP 校验是否存在 |
| `dumpbin /loadconfig` | 看 GuardCF/GuardEHContinuation 表 | 确认闸门类型 |
| Process Explorer / System Informer | 看线程与挂起状态 | 确认改写时机 |
| API Monitor | 拦截 `NtContinue`/`NtSetContextThread` | 看实参与返回值 |
| WinDbg `!thread`（内核调试） | 看 `KTHREAD` 的 `TrapFrame` | 需要双机调试 |
| PE-sieve | 检测被改写的线程入口 | 与上下文事件互补 |
| `Get-ProcessMitigation` | 查 CFG/XFG/CET 策略 | 决定走哪条路由 |
| `dumpbin /disasm` | 确认目标地址是合法指令边界 | 避免落到指令中间 |
| `!analyze -v` | 崩溃归因 | 区分校验失败与内存错误 |
| `Wow64GetThreadContext` | 32 位目标的上下文 | 字段名与偏移全不同 |

下面脚本只读：抓住当前线程的 `CONTEXT`，用"地址范围探测"定位 `Rip`/`Rsp` 字段偏移，避免硬编码版本相关偏移。

```python
# context_scan.py —— 只读：定位 CONTEXT 中的 Rip/Rsp 字段，不修改任何状态
import ctypes
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p),
                ("SizeOfImage", wintypes.DWORD),
                ("EntryPoint", ctypes.c_void_p)]


def module_ranges():
    """枚举本进程所有模块的 [base, base+size)，用于判断指针是否落在代码区。"""
    h = k32.GetCurrentProcess()
    needed = wintypes.DWORD()
    psapi.EnumProcessModules(h, None, 0, ctypes.byref(needed))
    count = needed.value // ctypes.sizeof(ctypes.c_void_p)
    arr = (ctypes.c_void_p * count)()
    psapi.EnumProcessModules(h, arr, needed, ctypes.byref(needed))
    ranges = []
    for i in range(count):
        mi = MODULEINFO()
        if psapi.GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
            base = mi.lpBaseOfDll or 0
            ranges.append((base, base + mi.SizeOfImage))
    return ranges


def stack_limits():
    low, high = ctypes.c_size_t(), ctypes.c_size_t()
    k32.GetCurrentThreadStackLimits(ctypes.byref(low), ctypes.byref(high))
    return low.value, high.value


def main():
    buf = (ctypes.c_ubyte * 0x1000)()
    addr = ctypes.addressof(buf)
    aligned = (addr + 15) & ~15          # CONTEXT 要求 16 字节对齐
    ntdll.RtlCaptureContext.argtypes = [ctypes.c_void_p]
    ntdll.RtlCaptureContext.restype = None
    ntdll.RtlCaptureContext(ctypes.c_void_p(aligned))

    raw = ctypes.string_at(aligned, 0x400)
    mods, (lo, hi) = module_ranges(), stack_limits()

    def in_code(v):
        return any(b <= v < e for b, e in mods)

    hits = {"code": [], "stack": []}
    for off in range(0, len(raw), 8):
        v = int.from_bytes(raw[off:off + 8], "little")
        if v and in_code(v):
            hits["code"].append(off)
        if v and lo <= v < hi:
            hits["stack"].append(off)

    print("code-pointer 候选偏移:", [hex(o) for o in hits["code"]])
    print("stack-pointer 候选偏移:", [hex(o) for o in hits["stack"]])
    if hits["stack"]:
        rsp = int.from_bytes(raw[hits["stack"][0]:hits["stack"][0] + 8], "little")
        print(f"rsp={rsp:#x} 对齐余数={rsp & 0xF}（目标函数入口应为 8）")


if __name__ == "__main__":
    main()
```

用法：`python context_scan.py`。输出的两个偏移就是本机上 `Rip` 与 `Rsp` 的位置；换 build 后重跑，不要复用旧偏移。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `NtContinue` 直接返回错误码 | `ContextFlags` 与实际字段不一致 | 逐位打印 `ContextFlags`，只置需要的位 |
| 恢复后第一条指令就崩 | 目标页不可执行或地址未对齐 | `dumpbin /disasm` + 页属性检查 |
| 崩溃在 `RET` 上 | `RSP` 没有保持"减 8"的 CALL 语义 | 打印 `RSP & 0xF`，应等于 8 |
| 目标函数读到错误参数 | 只改 `RCX` 没改 `RDX`/`R8`/`R9` | 恢复前 dump 四个参数寄存器 |
| 浮点指令触发 `0xC0000005` | `MxCsr`/XMM 状态无效 | 显式设置 `MxCsr` 并检查浮点区域 |
| 启用 EHCONT 的进程拒绝新 IP | 目标地址不在 EH Continuation 表内 | `dumpbin /loadconfig` 查表，换合法续延地址 |
| CET 机器上 `RET` 触发 #CP | 返回地址与影子栈不一致 | 关闭栈伪造路线，改走 `NtContinue` |
| 32 位目标完全无反应 | `WOW64_CONTEXT` 布局不同 | 用 `Wow64GetThreadContext` 重做结构 |
| 恢复后线程立刻再次阻塞 | 目标地址是一个等待函数，参数未按约定摆好 | 用 `dumpbin /disasm` 反推参数位置后复测 |
| 只有第一次生效、后续失效 | `CONTEXT` 被复用且残留上一次字段 | 每次交付前整块清零并重设 `ContextFlags` |

## 进阶方向

- 研究"合法续延地址"的选取：EHCONT 表内的地址是天然的合法跳板，比自造 gadget 更稳。
- 把上下文改写与 unwind 伪造组合：前者负责进入，后者负责让栈看起来正常（第 32 篇）。
- 观察 `NtContinue` 在合法软件中的使用（异常分发、协程库），建立"行为基线"来减少误报。
- 对比 `RtlRestoreContext` 与 `NtContinue` 在异常记录处理上的差异，这决定了假异常路线能否成立。
- 跟踪 XFG 对"调用点类型"的要求，判断未来仅改 `RIP` 是否还够用。
- 在 AMD 与 Intel 平台上分别验证 DR 走法，硬件断点的可观测性并不一致。
- 建立"上下文改写前后"的寄存器快照对比工具，把调试经验固化成检查清单。
- 若目标进程被保护器接管，先确认 `SuspendThread`/`GetThreadContext` 是否被拒绝，再谈改写。
- 把"上下文改写"与"线程入口伪造"分开评估：前者改现场，后者改 `ETHREAD` 里的起始地址，事件面完全不同。
- 记录每次交付前后的 `RSP`、`RIP`、`EFlags` 三元组，能快速识别是"校验拒绝"还是"栈不合法"。

## 参考来源

- [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)（访问于 2026-12-14）
- [/guard:ehcont（Enable EH continuation metadata）](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-eh-continuation-metadata)（访问于 2026-12-14）
- [CONTEXT structure (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context)（访问于 2026-12-14）
- [SetThreadContext function](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadcontext)（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian, 2025-01）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [Ekko Course Module 6: Context Manipulation](https://racoten.github.io/Self-Taught-Course/Project/Ekko/modules/module6.html)（访问于 2026-12-14）
- [Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)（访问于 2026-12-14）
- [R.I.P ROP: CET Internals in Windows 20H1](https://windows-internals.com/cet-on-windows/)（访问于 2026-12-14）
- [RtlRestoreContext function (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlrestorecontext)（访问于 2026-12-14）
