---
title: "CTF Pwn - ETW-TI 与 DR 寄存器抗规避"
categories: ["pwn"]
topics:
  - "ETW-TI 威胁情报事件模型"
  - "DR0–DR7 的三条写入路径"
  - "NtContinue 与 KeContextToTrapFrame"
  - "EtwTiLogSetContextThread 的遥测缺口"
  - "硬件断点 hook 的验证与反制"
signals:
  - "样本同时导入 NtContinue、RtlCaptureContext 和 AddVectoredExceptionHandler"
  - "代码引用 CONTEXT_DEBUG_REGISTERS 常量却不调用 SetThreadContext"
  - "ETW-TI 有 AllocVM/ProtectVM 事件但缺失 SetThreadContext 事件"
  - "PE-sieve 报 patched:0、hooked:0，而目标 API 行为明显被改写"
  - "线程 DR0–DR3 指向 ntdll/amsi 中的函数，对应内存页却没有任何补丁"
  - "大量 STATUS_SINGLE_STEP（0x80000004）首次异常集中在同一 Rip"
  - "Win11 24H2 上把 Rip 改到 ret gadget 后进程以快速失败退出"
load_when: "题目或样本出现上述信号、需要判断 ETW-TI 遥测缺口与调试寄存器写入路线时加载本文"
---

# CTF Pwn - ETW-TI 与 DR 寄存器抗规避

> **适用版本**：Windows 10 1703（RS2，ETW-TI 引入）至 Windows 11 24H2/25H2；x64 为主，WOW64 单列
> **最后更新**：2026-12-14
> **覆盖**：ETW-TI 的事件源与消费门槛、DR 寄存器三条写入路径的遥测差异、NtContinue 绕过 EtwTiLogSetContextThread 的边界与验证
> **参考**：Praetorian（2025-01）、CrowdStrike（2025-06-17）、Microsoft-Windows-Threat-Intelligence
> **边界**：DR/VEH 的具体 hook 契约与 #DB 分发细节见 `pwn-hw-breakpoint-evasion.md`，线程级隐藏见 `pwn-hide-from-debugger.md`，本文只讨论「写 DR 时留下什么遥测、哪条路径没有遥测」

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

判据一律按「看到什么 → 意味着什么 → 下一步」三段式执行，先确定遥测层是否存在，再决定是否值得走 DR 路线。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 导入表有 `NtContinue`、`RtlCaptureContext`，没有 `SetThreadContext` | 走 `KeContextToTrapFrame` 写 DR，内核不会调 `EtwTiLogSetContextThread` | 查 `ContextFlags` 是否含 `CONTEXT_DEBUG_REGISTERS`、`Dr7` 掩码是否只开 L0 |
| ETW-TI 日志有 `ProtectVM`/`AllocVM`，独缺上下文事件 | 典型 patchless 组合：内存事件照写，DR 写入静默 | 回读 DR 值确认，而不是找内存补丁 |
| PE-sieve 报 `patched: 0`、`hooked: 0`，但 AMSI 不触发 | 断点型 hook 不改字节，扫描器天然看不见 | `NtGetContextThread` 取 DR0–DR3，逐个反查符号 |
| 每个目标调用都伴随一次首次机会 `0x80000004` | 执行型硬件断点在消耗 #DB | 统计 #DB 的 Rip 分布，排除单步（TF） |
| 日志里 `SetThreadContext` 事件时间戳晚于 DR 生效时刻 | 事件不是这次写入产生的，存在第二条写入路径 | 对齐事件时间与 DR 值变更点 |
| ETW-TI 完全空白，但进程确实在做注入 | 消费侧不满足 PPL+ELAM 条件，或 provider 未开 | 先 `logman query providers` 验证采集面 |
| 系统早于 Win10 1703 | 没有 ETW-TI，检测只能靠用户态 hook/内核回调 | 换检测假设，别把「无日志」当「无行为」 |
| Win11 24H2 上 DR 写入成功、断点也命中，收尾时崩溃 | 用户态 shadow stack 拦住了 `ret` 收尾 | 改成 `jmp` 或直接改 Rip 到目标函数 |
| 目标线程设过 `ThreadHideFromDebugger` | 调试事件缺失，但 ETW-TI 仍在内核侧产生 | 用 ETW-TI 交叉验证线程是否真在执行 |
| 事件只覆盖 `AllocExecVm`，没有 `ProtectExecVm` | 可执行内存是「分配即 RX」而非改权限过来的 | 查 `VirtualAlloc` 参数而不是 `VirtualProtect` |
| 同一个 Rip 的 #DB 在 4 秒内反复出现且间隔均匀 | 有人在周期性重设断点（sleep 前后重置） | 与内存权限翻转对齐，见 `pwn-hw-breakpoint-evasion.md` |

判读顺序建议固定为：先看 provider 是否存在 → 再看有没有目标事件的类别 → 最后才看事件字段。反过来做，很容易把「采集不全」误读成「攻击没做」。

## 核心知识点

### ETW-TI 的定位与事件源

- 提供者名 `Microsoft-Windows-Threat-Intelligence`，GUID `{f4e1897c-bb5d-5668-f1d8-040f4d8dd344}`；事件不在用户态 API 边界产生，而在 `nt!EtwTiLog*` 系列函数里产生。
- Win10 1703（RS2）引入，此后逐版扩充；Win10 20H1 起另有 `PsAltSystemCallHandlers`，但只有 Microsoft Defender 注册，不属于通用面。
- 实测可列举的事件源函数（Win11）：`EtwTiLogAllocExecVm`、`EtwTiLogProtectExecVm`、`EtwTiLogMapExecView`、`EtwTiLogReadWriteVm`、`EtwTiLogSetContextThread`、`EtwTiLogInsertQueueUserApc`、`EtwTiLogSuspendResumeThread`、`EtwTiLogSuspendResumeProcess`、`EtwTiLogDriverObjectLoad/UnLoad`、`EtwTiLogDeviceObjectLoadUnload`。
- 事件字段层面提供目标进程/线程、来源进程、上下文摘要等；`EVENT_ENABLE_PROPERTY_PROCESS_START_KEY` 比 PID 更适合做进程实例去重。
- 消费门槛是硬门槛：只有以 `PS_PROTECTED_ANTIMALWARE_LIGHT` 运行、签名链挂 ELAM EKU 的反恶意软件进程能通过 Secure ETW 订阅；普通管理员用 `logman` 只能看到 provider 存在，收不到事件。
- 因此「没有 ETW-TI 日志」有两种完全不同的原因：攻击没做，或采集侧不合格。Triage 时必须先排除后者。
- 事件与「谁触发」并非一一对应：同一个 `SetContextThread` 事件可能来自 `NtSetContextThread`，也可能来自 WOW64 的 `ThreadWow64Context` 分支，仅凭事件本身分不出，要靠调用栈或参数侧信息。
- ETW-TI 不做策略拦截，只做记录；它对攻击的唯一压力是「让攻击者不敢用被记录的 API」，而不是「让攻击失败」。

### DR 寄存器的三条写入路径

| 入口 | 内核路径 | 是否产生 ETW-TI |
| --- | --- | --- |
| `SetThreadContext` / `NtSetContextThread` | `PspSetContextThreadInternal` → `EtwTiLogSetContextThread` | 是（SetThreadContext 事件） |
| `NtSetInformationThread(ThreadWow64Context)` | `PspWow64SetContextThread` → `EtwTiLogSetContextThread` | 是（WOW64 侧同样记） |
| `NtContinue` | `KeContextToTrapFrame` 直接落陷阱帧 | 否（2025-01 Praetorian 复现） |
| `NtGetContextThread` | 只读路径 | 否（读取不记录） |

- 三条路径都要求 `ContextFlags` 里带 `CONTEXT_DEBUG_REGISTERS`，否则 `Dr0–Dr7` 被整段忽略——这是「写了没生效」的第一大原因。
- 用户态写 DR 必须经内核（DR 是 PL0 资源），所以不存在「纯用户态指令」写法；`mov dr0, rax` 在 ring3 直接 `#GP`。
- `NtSetContextThread` 与 `NtContinue` 的差别不在能力，而在插桩点：前者在内核上下文设置路径上被显式记录，后者复用异常返回路径。
- WOW64 分支容易被忽略：32 位进程里 `Wow64SetThreadContext` 最终也走 `PspWow64SetContextThread`，事件照产生；反过来，若只在 64 位侧看 DR，可能完全看不到 32 位侧设置的值。
- 第四条隐藏路径是内核驱动直接改线程对象里保存的陷阱帧/上下文（KTHREAD 相关字段），不经任何用户态 syscall，ETW-TI 自然也不会记；这条只对已有内核执行的场景成立。

### NtContinue 的语义边界

- 原型 `NTSTATUS NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert)`，只作用于**调用线程**，不能拿来改别的线程——想改他线程必须先让目标线程自己执行。
- 恢复是整份 CONTEXT：RIP、RSP、RFLAGS、段寄存器、XMM、调试寄存器一起替换；`TestAlert=TRUE` 会先投递挂起的 APC。
- 地址校验：用户态模式下 `Dr0–Dr3` 大于 `MmHighestUserAddress` 会被清零（ReactOS `KeContextToTrapFrame` 的同构实现如此，Windows 行为一致）；写内核地址不会「悄悄生效」，而是被抹掉。
- 调用即不返回：函数返回点由 `ContextRecord->Rip` 决定。栈没准备好就恢复，等于自己制造一次访问违例。
- `NtContinue` 常与 `RtlCaptureContext` 配对：先抓一份合法上下文做模板，只改 DR 字段，其余原样回填，风险最低。

```c
/* 最小原语：只改 DR，其它字段全部沿用当前线程 */
CONTEXT c; RtlCaptureContext(&c);
c.ContextFlags = CONTEXT_DEBUG_REGISTERS;   /* 缺这一行 = DR 段被忽略 */
c.Dr0 = (DWORD64)hook_target;               /* 必须是用户态地址 */
c.Dr7 = 0x1;                                /* L0=1, RW0=00, LEN0=00 → 执行断点 */
NtContinue(&c, FALSE);                      /* 不返回，落点由 c.Rip 决定 */
```

### 为什么 ETW-TI 补不上这个洞

- ETW-TI 的插桩点在 `PspSetContextThreadInternal` 与 `PspWow64SetContextThread`；`NtContinue` 走的是 `KeContextToTrapFrame`，这条路径上没有 `EtwTiLog*` 调用。
- 用户态 hook `ntdll!NtSetContextThread` 也拦不住：`NtContinue` 是另一个 syscall 号，压根不经过被 hook 的函数。
- 结果检测只能转向「结果证据」：DR 值本身（回读）、#DB 频率与 Rip 分布、以及调用栈归因。2025 年 Elastic 与 LACUNA 一类工作把调用栈当作行为归因主线，正是因为写入侧已经不可靠。
- 反过来说，如果日志里**有** `SetThreadContext` 事件，那 DR 极可能不是 `NtContinue` 写的，而是旧路径——这条反向推理在 CTF 日志题里很值钱。
- 补不上不等于无敌：`NtContinue` 只改本线程，且会在用户态留下 #DB 风暴；把这两点做成规则（异常密度 + 线程亲和）比追 API 更有效。
- 内核侧还有 `PsAltSystemCallHandlers` 这类回调，但注册方只有 Microsoft Defender，CTF 题里不必假设它存在。

### DR 的生效范围与竞争

- 每线程独立：内核在线程创建时把调试寄存器清零，**不继承**父线程；线程池新建的 worker 必须重新设。
- 只有 4 个槽位（DR0–DR3），执行断点要求 `RW=00`、`LEN=00`；数据断点用 `RW=01/11` 配 `LEN` 表示监视宽度。
- 命中后 DR6 的 B0–B3 置位且粘滞，需要软件清零；EFLAGS 的 RF（bit16）不置位就会在同一地址反复触发。
- EDR 通常占 1–2 个槽位做 patchless hook，并周期性回读自己的 DR 值；被覆盖本身就是一条检测信号。
- G 位在任务切换时也生效、L 位只对本任务有效；现代 Windows 上二者语义弱化，但 DR7 的保留位写错会直接 `STATUS_INVALID_PARAMETER`。

| DR7 位 | 含义 |
| --- | --- |
| 0/2/4/6 | L0–L3，局部启用 |
| 1/3/5/7 | G0–G3，全局启用（任务切换也生效） |
| 8/9 | LE/GE，精确断点（已弱化） |
| 13 | GD，保护 DR 访问 |
| 16+4i / 17+4i | RWi：00 执行、01 写、11 读写 |
| 18+4i / 19+4i | LENi：00/01/10/11 → 1/2/8/4 字节 |

### 从「写进去」到「用起来」的三道关

- 第一关结构合法：`ContextFlags` 带 `CONTEXT_DEBUG_REGISTERS`、CONTEXT 对齐、DR7 保留位为 0、`RW/LEN` 组合自洽。
- 第二关地址合法：`Dr0–DR3` 落在 `MmHighestUserAddress` 之下、目标页可执行、断点下在指令边界而非指令中间。
- 第三关收尾合法：`#DB` 有 handler 接住、RF 置位、恢复后的栈可继续执行、CET 进程里不使用 `ret` 收尾。
- 三关的失败表征完全可区分：`STATUS_INVALID_PARAMETER`、断点不触发或 `#GP`、进程被杀或 `#CP`。按表征定位，别乱改 CONTEXT。
- 常见误判是把第三关失败当成第一关：反复重写 CONTEXT 却解决不了崩溃，实际是 VEH 没返回 `EXCEPTION_CONTINUE_EXECUTION`。
- 调试顺序固定为「先回读 DR → 再看 #DB 是否发生 → 最后看 handler 返回值」，这个顺序能把三关的不确定性逐层剥掉。

### 时效性：当前版本窗口与失效分层

| 能力/路径 | 引入版本 | 当前状态 | 被谁取代 |
| --- | --- | --- | --- |
| ETW-TI provider 本身 | Win10 1703 | 可用，事件只增不减；消费侧仍限 PPL+ELAM | 无（仍是内核侧主遥测） |
| `SetThreadContext` 写 DR | NT 起即有，1703 起被记录 | 条件可用：能写，但留 SetThreadContext 事件 | 被 `NtContinue` 路径取代（2025-01 公开） |
| `NtContinue` 写 DR | 与 NtContinue 同寿；2025-01 被公开武器化 | 当前可用：Win10 20H2–Win11 24H2 实测成立，未见官方封堵 | 尚未被取代；检测侧改打调用栈归因 |
| 用户态 inline patch（AMSI/ETW） | 2016–2021 主流 | 已过时：被 ETW-TI + 完整性回读压缩 | 被 patchless 硬件断点取代 |
| 用户态 shadow stack（CET） | Win10 20H1 支持，二进制需 CETCOMPAT | 条件可用：不拦 DR 写入，拦 `ret` 收尾 | 收尾改 `jmp` 即可，不构成封堵 |
| 24H2 内核 shadow stack | Win11 24H2 公开研究（SSTIC 2025、McGarr 2025-02） | 与用户态 DR 无关；压缩内核 ROP 迁移面 | 用户态侧靠 WRSS/INCSSP 另开边界 |
| 调用栈归因检测 | 2025 Elastic、LACUNA ghost frames | 部分可用：只看「DR 生效」已不够 | 需要栈伪造配合，见 `pwn-callstack-spoofing.md` |
| BeaconGate 式 sleep gate（2025-06） | 2025 年中公开 | 条件可用：睡眠期把控制流引到合法模块 | 不解决 DR 写入本身，只解决「睡着时像正常」 |

结论：写 DR 这件事本身在 2024–2026 没有被封，被封的是「写 DR 之后不收拾栈」。把 `NtContinue` 当成静默写入原语是对的，把它当成隐身是错的。

## 攻击链与解题流程

下面五步是「验证一条 DR 写入路径能不能静默生效」的最小闭环，每一步都能独立失败、独立观测。

### Step 1 确认采集面

**目的**：先确定题目/样本所处环境到底有没有 ETW-TI，避免把「无日志」误判成「无行为」。
**命令**：`logman query providers Microsoft-Windows-Threat-Intelligence` → 看 GUID 与 Keywords；`logman query -ets` 看是否有 Secure ETW 会话在跑。
**失败分支**：provider 未注册（系统过旧或裁剪）→ 放弃 ETW-TI 假设，转 `ntdll` 导出表 + 用户态 hook 检测；权限不足 → 用管理员重试，仍失败则记录「采集不可用」并转向结果证据。

### Step 2 选定写入路径

**目的**：在「会被记录」的 `SetThreadContext` 与「不被记录」的 `NtContinue` 之间做选择，并确认目标线程归属。
**命令**：`dumpbin /imports target.exe | findstr /i "NtContinue SetThreadContext GetThreadContext"`；无符号时 `rabin2 -i target.exe | grep -i ntcontinue`。
**失败分支**：目标线程不是自己可控的 → `NtContinue` 无法跨线程，只能先注入一个让目标线程执行的跳板（APC/线程入口），否则退回 `SetThreadContext` 并接受遥测。

```powershell
# 无 Windows 分析机时的等价检查：直接看导入名是否出现在 PE 里
Select-String -Path .\target.exe -Pattern 'NtContinue','NtSetContextThread' -Encoding Byte -AllMatches
```

### Step 3 构造并写入 CONTEXT

**目的**：把 DR0–DR3、DR7 写成一个合法、最小、只含执行断点的组合。
**命令**：`RtlCaptureContext(&ctx); ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS; ctx.Dr0 = (DWORD64)target; ctx.Dr7 = 1; NtContinue(&ctx, FALSE);`（模板见「工具与脚本模板」）。
**失败分支**：返回 `STATUS_INVALID_PARAMETER` → 检查 CONTEXT 对齐与 `ContextFlags`；DR 读回为 0 → 地址超过 `MmHighestUserAddress` 被清零；进程直接退出 → 恢复的 RSP/RIP 不构成合法栈。

```c
/* 失败分支的可观测化：写完后立刻回读，别假设成功 */
CONTEXT r = {0}; r.ContextFlags = CONTEXT_DEBUG_REGISTERS;
NtGetContextThread(GetCurrentThread(), &r);
printf("dr0=%p dr7=%p\n", (void*)r.Dr0, (void*)r.Dr7);
```

### Step 4 让 #DB 有主

**目的**：注册 VEH 并正确消耗 `STATUS_SINGLE_STEP`，否则第一次命中就是进程终点。
**命令**：`AddVectoredExceptionHandler(1, h);` 中 `if (code == 0x80000004) { ctx->EFlags |= (1<<16); ctx->Rip = (DWORD64)landing; return EXCEPTION_CONTINUE_EXECUTION; }`。
**失败分支**：handler 返回 `EXCEPTION_CONTINUE_SEARCH` → 异常继续下传，进程被杀；未置 RF → 同址死循环；`landing` 选 `ret` 而在 CET 进程里 → `#CP`，改 `jmp`。

```c
if (rec->ExceptionCode == STATUS_SINGLE_STEP) {          /* 0x80000004 */
    ctx->EFlags |= (1u << 16);                            /* RF，防止重复命中 */
    ctx->Rip = (DWORD64)landing;                          /* 收尾落点，建议 jmp 而非 ret */
    return EXCEPTION_CONTINUE_EXECUTION;                  /* 交给被中断的线程继续跑 */
}
```

### Step 5 验证遥测缺口

**目的**：证明「DR 已生效」且「没有产生 SetThreadContext 事件」，两者缺一不可。
**命令**：`NtGetContextThread(GetCurrentThread(), &ctx)` 回读 DR 值；同时用 Procmon/ETW 会话抓 `Microsoft-Windows-Threat-Intelligence` 的 SetThreadContext 事件做时间对齐。
**失败分支**：事件仍出现 → 说明实际走了 `SetThreadContext`/WOW64 路径；DR 有值但断点不触发 → 检查 `RW/LEN` 与目标页可执行性；两者都成立但调用栈可疑 → 进入「进阶方向」的栈伪造。

## 常见变体与绕过

1. **`NtContinue` 直接写 DR0–DR3 做 patchless AMSI hook**：适用用户态、目标线程自控；失效于目标处于 PPL/内核态，或检测方已上调用栈归因。
2. **`NtTestAlert` + APC 把 `NtContinue` 推到目标线程**：适用于需要在他线程落地；失效于线程长期不可警报，APC 永远不投递。
3. **先清 DR 再重设**：用于撤掉 EDR 自己的断点；失效于 EDR 周期性回读校验，槽位消失即告警。
4. **走 `ThreadWow64Context` 从 32 位侧写 DR**：适用于 WOW64 进程；对纯 64 位进程无效，且同样被 ETW-TI 记录。
5. **用 `SetThreadContext` 但抢在采集器启动前**：适用早期注入；失效于事件产生在 syscall 返回前，早启动也躲不掉。
6. **#DB 里改参数寄存器（RCX/RDX/R8/R9）后继续**：适用于需要篡改实参的 hook；失效于内核已把参数复制走（如 `NtWriteVirtualMemory` 的缓冲区指针另有校验）。
7. **用 DR 做单步 trace 解混淆**：适用于逆向阶段；性能极差，且 TF 与 DR 混用会被统计特征抓到。
8. **内核驱动直接改 KTHREAD 保存的 Dr 值**：适用于已有内核执行；受 HVCI/KVAS 与驱动签名约束，用户态 CTF 题基本用不上。
9. **改 `ContextFlags` 让 DR 段被忽略**：这不是绕过而是错误——很多「静默失败」样本其实是犯了这个错。
10. **把 DR 写入和 sleep 混淆组合**：睡眠期前设 DR、醒来清掉；检测侧只能看到周期性 #DB 空洞，需与 `pwn-hide-from-debugger.md` 的线程隐藏一起看。
11. **用 `NtSetContextThread` 的 `ThreadWow64Context` 变体绕签名规则**：部分 EDR 只 hook 了 64 位路径；失效于对角色的粗粒度事件规则（只看事件类别时仍会命中）。
12. **把断点下在 syscall stub 而不是导出函数上**：参数已进寄存器、更靠近内核；失效于 stub 与被调函数之间还有转发层（如 `KERNELBASE` 转发）。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `logman query providers Microsoft-Windows-Threat-Intelligence` | 确认 provider 与 Keywords | 管理员权限；看不到事件属正常 |
| `wevtutil gp Microsoft-Windows-Threat-Intelligence` | 看事件清单元数据 | 与 `logman` 互补 |
| WinDbg `x nt!EtwTiLog*` | 枚举内核插桩点 | 需内核调试会话 |
| WinDbg `bp nt!EtwTiLogSetContextThread; k` | 抓调用栈定位写入路径 | 命中后 `k` 看 `Psp*` 帧 |
| `dumpbin /imports` | 判断样本走哪条 API | 与 `rabin2 -i` 互为备份 |
| `rabin2 -i` / `objdump -d` | 无 Windows 环境时的静态导入/调用点 | CTF Linux 主机常用 |
| x64dbg / WinDbg `r dr0-dr7` | 运行时回读 DR | 判断是否真的写进去 |
| Process Hacker / System Informer | 看线程与栈 | 不能直接看 DR，需配合调试器 |
| PE-sieve | 证明「没有内存补丁」 | patchless 场景下应当为空 |
| Moneta | 查 private RX / 线程起始地址 | 与 DR hook 组合时意义变化 |
| Volatility3 | 从内存镜像里找线程上下文 | 需 `windows` 插件集 |
| Frida（Windows） | 快速验证 hook 是否生效 | 仅做观测，不改 DR |

可直接跑的只读脚本（解码一份 CONTEXT 的调试寄存器状态，判断槽位被谁占用）：

```python
#!/usr/bin/env python3
# dr_state_triage.py —— 只读：把 CONTEXT 的 DR 状态解码成可读结论
# 用法：./dr_state_triage.py            # 跑内置样例
#       ./dr_state_triage.py d0 d1 d2 d3 d6 d7   # 传十六进制值
import sys

RW = {0: "执行", 1: "写", 2: "IO", 3: "读写"}
LEN = {0: 1, 1: 2, 2: 8, 3: 4}

def decode(dr0, dr1, dr2, dr3, dr6, dr7):
    for i, addr in enumerate((dr0, dr1, dr2, dr3)):
        local = (dr7 >> (2 * i)) & 1          # L 位：本任务局部
        rw = (dr7 >> (16 + 4 * i)) & 3        # R/W 位：断点类型
        ln = (dr7 >> (18 + 4 * i)) & 3        # LEN 位：监视宽度
        hit = (dr6 >> i) & 1                  # DR6 的 B0–B3：是否命中过
        print(f"DR{i} addr={addr:#018x} L={local} 类型={RW[rw]} 宽度={LEN[ln]} 命中过={bool(hit)}")
    active = sum((dr7 >> (2 * i)) & 1 for i in range(4))
    print(f"DR6={dr6:#x} DR7={dr7:#x} 活跃槽={active}/4")

if __name__ == "__main__":
    decode(0x7FFB12341000, 0, 0, 0, 0x1, 0x1)      # 样例：DR0 执行型、命中过
    if len(sys.argv) == 7:
        decode(*[int(x, 0) for x in sys.argv[1:]])
```

配套一行检查：`dumpbin /imports x.exe | findstr /i "NtContinue NtSetContextThread"`，两者同时出现通常意味着「先试静默路径、失败再退回被记录路径」的双路径实现。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `NtContinue` 返回 `STATUS_INVALID_PARAMETER` | `ContextFlags` 未含 `CONTEXT_DEBUG_REGISTERS`，或 CONTEXT 未按 16 字节对齐 | 打印 `ctx.ContextFlags` 与 `(uintptr_t)&ctx % 16` |
| Dr0 写入成功但回读为 0 | 地址超过 `MmHighestUserAddress`，被 `KeContextToTrapFrame` 清零 | `addr <= (uintptr_t)MmHighestUserAddress` 自检 |
| 断点只命中一次，之后不再触发 | RF 未置位，或 DR7 的 L 位被后续上下文覆盖 | 回读 DR7/DR6，确认 bit16 与 L0 |
| 第一次 #DB 后进程直接消失 | VEH 返回 `EXCEPTION_CONTINUE_SEARCH`，或被调试器先吃掉 | 打印 handler 返回值与异常派发顺序 |
| AMSI 照旧被调用 | 断点下在 `AmsiScanBuffer`，实际走 `AmsiScanString`/已启用其他路径 | 统计各断点的命中计数而非只看「有没有断」 |
| 日志里仍有 SetThreadContext 事件 | 实际用了 `NtSetContextThread`/WOW64 路径 | 事件时间与 DR 变更点对齐 |
| 新起的 worker 线程没有断点 | DR 不继承，线程创建时被清零 | 在线程入口处回读 DR7 |
| 24H2 上 `ret` 收尾触发快速失败 | 用户态 shadow stack 校验返回地址 | 换 `jmp`/直接改 Rip，或检查 CETCOMPAT 标记 |
| 断点命中在预期地址 +0x1 | 执行断点按字节触发但把地址下在指令中间 | 用反汇编确认指令边界 |

## 进阶方向

- 把「写 DR 无遥测」与「调用栈可信」拆开看：前者已成立，后者是 2025 年后的主战场，继续读 `pwn-callstack-spoofing.md` 与 `pwn-unwind-spoofing.md`。
- ETW-TI 事件字段本身也有裁剪空间（`ProtectVM` 的 BaseAddress/ProtectionMask），见 `pwn-etw-ti-fields.md`；两条线合起来才是完整的内核侧盲区图。
- `pwn-context-redirect.md` 讨论的是「不新建线程的上下文重定向」，本文只取其 DR 子集；两者一起读可以拼出 `NtContinue` 的全部用法。
- 需要落地 VEH 侧契约（参数读取、返回值伪造、Rip 重定向）时转 `pwn-hw-breakpoint-evasion.md`，不要在这里重复实现。
- 研究向：24H2 内核 shadow stack 让内核返回地址不可写，但 DR 仍在 KTHREAD 里；`pwn-cet-shadow-stack.md` 给了用户态/内核态两侧的边界。
- 检测向：把 ETW-TI 事件、DR 回读、#DB 频率三路做成关联规则，比任何单点规则都稳。
- 跨架构对照：ARM64 没有 x86 的 DR0–DR3，但有硬件断点寄存器与 `BRK`；对应内容在 `pwn-arm64-pac-mte.md` 里只作旁证，不要混用结论。

## 参考来源

- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian，2025-01-23）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [CrowdStrike Investigates the Threat of Patchless AMSI Bypass Attacks（2025-06-17）](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)（访问于 2026-12-14）
- [Introduction into Microsoft Threat Intelligence Drivers (ETW-TI)（Maisie Ng，2022-09-19）](https://maisie.ng/blog/introduction-into-microsoft-threat-intelligence-drivers-etw-ti/)（访问于 2026-12-14）
- [Microsoft-Windows-Threat-Intelligence provider 元数据（winevt-kb）](https://winevt-kb.readthedocs.io/en/stable/sources/eventlog-providers/Provider-Microsoft-Windows-Threat-Intelligence.html)（访问于 2026-12-14）
- [Investigating Kernel Mode Shadow Stacks on Windows（Connor McGarr，2025-02-03）](https://connormcgarr.github.io/km-shadow-stacks/)（访问于 2026-12-14）
- [Analyzing the Windows kernel shadow stack mitigation（SSTIC 2025，Synacktiv）](https://www.sstic.org/media/SSTIC2025/SSTIC-actes/windows_kernel_shadow_stack_mitigation/SSTIC2025-Article-windows_kernel_shadow_stack_mitigation-aulnette_jullian.pdf)（访问于 2026-12-14）
- [LACUNA Chain: Ghost Frames defeats call-stack-based detection（0xmaz）](https://0xmaz.me/posts/LACUNA-Chain-Ghost-Frames-defeats-All-EDR-layers-of-call-stack-based-detection)（访问于 2026-12-14）
- [Vectored Exception Handling（Microsoft Learn）](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)（访问于 2026-12-14）
- [Control Flow Guard for platform security（Microsoft Learn，2024-12-17 更新）](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard)（访问于 2026-12-14）
