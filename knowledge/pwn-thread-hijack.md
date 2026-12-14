---
title: "CTF Pwn - 线程劫持与 SetThreadContext"
categories: ["pwn"]
topics:
  - 挂起-取上下文-改上下文-恢复时序
  - CONTEXT 结构与 ContextFlags
  - Rip/Rsp/返回地址自洽
  - 远程上下文修改遥测
  - 等待线程劫持
signals:
  - 导入表同时出现 OpenThread、SuspendThread、GetThreadContext、SetThreadContext、ResumeThread
  - SetThreadContext 的 ContextFlags 只带 CONTEXT_CONTROL，说明只关心 Rip/Rsp
  - 线程被挂起后 Rip 被改到模块之外的可执行内存，且没有新建线程
  - ETW-TI 出现 EtwTiLogSetContextThread，但没有 WriteProcessMemory 或 VirtualAllocEx
  - Microsoft-Windows-Kernel-Audit-API-Calls 的 Event ID 4 在无远程注入行为时出现
  - 目标线程栈顶返回地址被改成模块外地址，线程仍处于等待状态
  - 恢复被挂起线程后立刻在非镜像内存取指，调用栈中没有 CreateRemoteThread
  - GetThreadContext 返回 FALSE 且 GetLastError 为 998
load_when: 遇到只改线程上下文而不新建线程的注入行为，需要判定 SetThreadContext 归因、复现线程劫持或排查上下文改写失败原因时加载。
---

# CTF Pwn - 线程劫持与 SetThreadContext

> **适用版本**：Windows 10 1809 至 Windows 11 26H2（Build 26300）；x64 主机为主线，WoW64 与 CET 场景单列。
> **最后更新**：2026-12-14
> **覆盖**：`SetThreadContext`/`GetThreadContext` 的契约与失败模式、挂起时序、栈与调用约定自洽、`EtwTiLogSetContextThread` 与 Kernel-Audit-API 归因、等待线程劫持与 `NtContinue` 两条旁路。
> **参考**：Microsoft Learn 的 `SetThreadContext`/`SuspendThread`/`CONTEXT` 文档、Check Point Research 的等待线程劫持研究、Praetorian 的 ETW-TI 调试寄存器分析、CrowdStrike 的 Kernel-Audit-API 事件对照。
> **边界**：本文只讲「改已存在线程的 CONTEXT」，投递侧见同目录 `pwn-queue-user-apc2.md`，回调侧见 `pwn-callback-execution-surfaces.md`，加载器侧见 `pwn-loader-notification-tls.md`；Linux 的等价原语不在本文范围。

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

拿到样本或内存镜像时，先按下面这张表把「是不是 CONTEXT 型劫持」判掉，再决定要不要深入：

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 导入表出现 `OpenThread` + `SuspendThread` + `GetThreadContext` + `SetThreadContext` + `ResumeThread` 五连 | 典型的手动上下文改写，不依赖线程创建 | 直接进 Step 2，先在本进程 worker 线程复现 |
| 只出现 `SetThreadContext` 而不见 `GetThreadContext` | 上下文是「自己拼」的，不是读改 | 重点看 `ContextFlags` 与 `Rsp` 初值来源，拼错必崩 |
| `ContextFlags` 只有 `CONTEXT_CONTROL` | 只改 `Rip`/`Rsp`，寄存器参数复用目标线程现有值 | 复现时先 dump 目标线程寄存器，评估可用性 |
| `ContextFlags` 含 `CONTEXT_INTEGER` | 要注入参数（RCX/RDX/R8/R9） | 按 x64 调用约定布置参数与影子空间 |
| ETW-TI 出现 `EtwTiLogSetContextThread` 而无线程创建事件 | 内核侧已记录远程 CONTEXT 修改 | 转看调用栈与源进程，别只盯用户态 hook |
| `Microsoft-Windows-Kernel-Audit-API-Calls` 出现 Event ID 4 | `NtSetContextThread` 被调用过，本地/远程都会记录 | 与 TI 事件交叉对时间线，确认是哪个线程发起 |
| 线程栈顶返回地址指向模块外，线程仍处于 `Wait` 状态 | 等待线程劫持：不挂起、不写 CONTEXT，只改栈 | 转 Check Point WTH 分支，重点查栈写入来源 |
| 恢复后立刻在 `PAGE_EXECUTE_READWRITE` 私有内存取指 | 上下文被改成「执行原语」落点 | 用 `VirtualQuery` 校落点属性，判断是否需要两步 |
| `GetThreadContext`/`SetThreadContext` 返回 FALSE 且错误码 998 | CONTEXT 缓冲区未 16 字节对齐 | 手工把地址对齐到 16 字节边界再传 |

判断顺序建议：**先看有没有新建线程**（没有则排除 `CreateRemoteThread` 家族），**再看有没有回调注册**（没有则排除 APC/FLS/TLS），**最后看 CONTEXT 相关的五次调用**。三者都否，才轮到纯栈改写或异常路径改写。

## 核心知识点

### CONTEXT 结构与 ContextFlags 契约

x64 的 `CONTEXT` 是定长 `0x4D0` 字节（23H2/22631 实测，布局属稳定 ABI）：`P1Home..P6Home` 六个 8 字节槽占 `0x00`–`0x2F`，`ContextFlags` 在 `0x30`，`MxCsr` 在 `0x34`，`SegCs..SegSs` 六个 WORD 占 `0x38`–`0x43`，`EFlags` 在 `0x44`，`Dr0..Dr7` 占 `0x48`–`0x77`，`Rax` 从 `0x78` 起、`Rsp` 在 `0x98`、`Rip` 在 `0xF8`。

`ContextFlags` 是「选择器」而不是普通字段：写 `Rip`/`Rsp`/`EFlags` 必须带 `CONTEXT_CONTROL`，写通用寄存器必须带 `CONTEXT_INTEGER`，写 `Dr*` 必须带 `CONTEXT_DEBUG_REGISTERS`，并且 x64 上必须或上 `CONTEXT_AMD64`（`0x00100000`）。缺架构位时内核会按 32 位布局解释同一块内存，表现为「调用成功但字段错位」。

两个文档级契约必须记住：**缓冲区要 16 字节对齐**（实测未对齐直接返回 `FALSE`，`GetLastError()` 是 `998`/`ERROR_NOACCESS`）；**不要对运行中的线程设上下文**，微软原文就是「结果不可预测，先 `SuspendThread`」。取上下文同理，对跑着的线程拿到的只是快照。

### 挂起时序：为什么必须先 SuspendThread

`SuspendThread` 返回的是**旧的挂起计数**，不是布尔值。计数是累加的：调两次 `SuspendThread` 就要调两次 `ResumeThread` 才真正跑起来，漏一次目标线程就永久冻结——这是排查「改了没反应」时最常见的自伤。

更隐蔽的是内核等待中的线程。目标线程卡在 `WaitForSingleObject` 之类的系统调用里时，挂起计数只是加一，真正停下来要等它回到用户态或 APC 派发点。这段窗口里写进去的 `Rip` 可能被内核返回路径覆盖，表现出来就是「`SetThreadContext` 成功、`ResumeThread` 成功、但什么都没发生」。Check Point 在 2025-04 的等待线程劫持研究里就是拿这个竞态当靶子：既然挂起-改-恢复不可靠且可被观测，那就干脆不挂起，改栈上返回地址。

工程上的写法：`SuspendThread` 之后**复读一次** `GetThreadContext`，确认 `Rip` 已稳定（两次读数一致）再写；写完再复读一次确认落地，最后 `ResumeThread`。

### 栈自洽：Rip/Rsp/返回地址三件套

只改 `Rip` 是新手最容易翻车的地方。把 `Rip` 指到一个函数地址而不改 `Rsp` 时，函数序言会照用目标线程的旧栈，函数返回时从 `[Rsp]` 取返回地址，而那里通常是栈上的随机数据，于是恢复瞬间在 `Rip=0` 附近取指、`0xC0000005` 崩掉。

三种可用的摆法：一是把 `Rip` 指向一个「自旋 gadget」（形如 `jmp -2` 的两字节死循环），让控制流先钉住，再靠别的原语接管；二是自己铺一条短栈——在可写内存里放好 `[参数…][返回地址]`，把 `Rsp` 指过去，返回地址填 `ExitThread` 或 `RtlExitUserThread`，让函数返回时体面收场；三是复用目标线程现有栈，只把 `[Rsp]` 处的返回地址替换成安全落点，再让 `Rip` 指向目标函数。

x64 还有一条硬规则：**`call` 之前 `Rsp` 必须 16 字节对齐**，进入函数后因为压了返回地址而变成 `Rsp % 16 == 8`，函数再 `sub rsp, 0x28` 给影子空间。手拼栈时算错这一步，`movaps` 类指令会直接 `#GP`，报错点还落在系统 DLL 里，很难对上你的 bug。

### 参数注入与调用约定

x64 前四个整型参数走 `RCX`、`RDX`、`R8`、`R9`，浮点走 `XMM0`–`XMM3`，第五个起上栈，且调用者要预留 32 字节影子空间。所以「只改 `Rip` 到 `LoadLibraryA`」能不能成立，取决于目标线程此刻 `RCX` 里是不是恰好有一个合法模块名字符串指针——这种侥幸在 CTF 里能过，在真实目标上失败率极高。

要稳定注入参数，就必须带 `CONTEXT_INTEGER` 一起写四个寄存器，并自己保证它们指向的地址在目标进程内可读。字符串、结构体得先写进目标进程（`VirtualAllocEx`+`WriteProcessMemory`，或复用已有映射），这就把「纯执行原语」退化回了「分配+写入+执行」三步，EDR 的 2-of-3 检测模型重新生效——这也是为什么只改 CONTEXT 的手法在被检测面上并不天然更优，它省掉的是线程创建事件，不是内存写入事件。

### 归因与遥测：两条互不覆盖的事件流

内核里有两条与 CONTEXT 相关的事件流，覆盖范围不同，不能互相替代：

- **ETW-TI 的 `nt!EtwTiLogSetContextThread`**：Praetorian 在 2025-01 的分析里把它和 `EtwTiLogAllocExecVm`、`EtwTiLogProtectExecVm`、`EtwTiLogMapExecView`、`EtwTiLogInsertQueueUserApc`、`EtwTiLogSuspendResumeThread` 并列；它对**远程** CONTEXT 修改稳定触发。它还漏一个口子：`NtContinue` 写 `Dr0`–`Dr3` 不经过 `NtSetContextThread`，因此不产生这条事件。
- **`Microsoft-Windows-Kernel-Audit-API-Calls` 的 Event ID 4（`KERNEL_AUDIT_API_SETCONTEXTTHREAD`）**：CrowdStrike 在 2025-06 的补丁绕过分析里明确，`nt!NtSetContextThread` 返回前会 `EtwWrite` 这条事件，**本地与远程都记录**，消费它只需要管理员权限，不需要 PPL。

两条流叠加的结论：远程改上下文基本躲不掉，本地改上下文看 Audit-API 有没有被采集；而 `NtContinue` 与异常返回路径（`RtlGuardRestoreContext` → `NtContinue`）两边都不落，这也是 2025 年那批「补丁式 AMSI 绕过」改用 VEH 改调试寄存器的原因。

### 时效性：当前版本窗口与失效分层

- **`SetThreadContext` 本身**：Windows 2000 起就有，至今未封堵，状态**可用**；26H2（26300）、26H1（28000）、25H2（26200）、24H2（26100）行为一致，无版本差异。
- **`Wow64SetThreadContext`**：Vista 起提供，用于 64 位进程操作 WOW64 线程；64 位进程对 WOW64 线程误用 `SetThreadContext` 会写到错误的架构视图，状态**条件可用**。
- **ETW-TI `EtwTiLogSetContextThread`**：Win10 早期的 Threat Intelligence 提供者即包含，2025-01 的公开分析确认远程覆盖；**未被移除**，只是覆盖不全（本地、`NtContinue` 路径漏）。
- **Kernel-Audit-API 的 Event ID 4**：2020 年前后随该 provider 提供，2025-06 的公开分析确认**本地+远程**都记录；**条件可用**——依赖防守方是否使能该 provider 且持有管理员权限采集。
- **调试寄存器路径（`NtContinue` / VEH²）**：2025-01 与 2025-06 两次公开分析后成为主流替代，状态**可用但热门**，硬件断点类检测（Elastic 8.11 的 `hardware_breakpoint_set` 行为标签）已覆盖其结果面。
- **CET 影子栈下的 `Rip` 改写**：用户态硬件强制栈保护在 Win10 后期引入、24H2 起与内核态版本并行推进；开启该保护的线程上，「改 `Rip` 跳 gadget 再 `ret`」在返回时由影子栈校验失败抬 `#CP`，状态**受限**，需改用不返回的落点或未开保护的线程。
- **等待线程劫持**：2025-04 公开，绕过的是挂起/恢复的**观测面**而不是 `SetThreadContext` 本身；微软未针对该手法发布专门缓解，状态**可用**，检测依赖栈写入与返回地址异常。

## 攻击链与解题流程

### Step 1：确认权限、导出与目标线程

**目的**：在动手改上下文之前，先把「能不能改」和「改哪个线程」定下来，避免把失败误判成技术问题。

**命令**：

```text
0:000> !threads                    # 目标进程全部线程与等待状态
0:000> ~*e ? @rip                  # 逐线程打印 Rip，找落在 ntdll 等待里的
0:000> dt ntdll!_CONTEXT           # 确认本构建的字段偏移（0x98 Rsp / 0xF8 Rip）
```

```powershell
# 只用 Win32 侧确认目标进程可打开（不写入）
$p = Get-Process -Id $pid
$p.Threads | Select-Object Id, ThreadState, WaitReason | Format-Table
```

**失败分支**：`OpenThread` 返回 `NULL` 且 `GetLastError()` 是 `5`（拒绝访问）→ 目标是 PPL/受保护进程或完整性级别更高，需要换目标或先处理保护；`!threads` 里所有线程都处在同一种等待且 `Rip` 全在 `ntdll` → 优先考虑等待线程劫持分支（改栈，不挂起）。

### Step 2：挂起并复读上下文

**目的**：把目标线程停在一个确定状态，并验证读到的上下文是稳定的，而不是抓到一帧正在变化的快照。

**命令**：

```c
HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                      THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                      FALSE, tid);
DWORD prev = SuspendThread(h);                 // 返回旧挂起计数，不是 bool
CONTEXT ctx = {0};                             // 必须 16 字节对齐
ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
GetThreadContext(h, &ctx);                     // 之后应复读一次比对 Rip
```

**失败分支**：`GetThreadContext` 返回 `FALSE` 且错误码 `998` → 缓冲区没对齐到 16 字节，手工 `(addr + 15) & ~15`；`ctx.Rip == 0` → 线程在内核等待中，挂起尚未生效，`Sleep(20)` 后重读；两次读数 `Rip` 不一致 → 线程没停住，改用 `NtSuspendThread` 并检查挂起计数。

### Step 3：构造自洽的上下文

**目的**：让新的 `Rip` 有合法的栈与返回地址支撑，避免恢复瞬间崩溃。

**命令**：

```c
// 方案 A：钉住控制流，等第二步接管
ctx.Rip = loop_gadget_addr;      // 形如 jmp -2 的两字节自旋
// 方案 B：铺短栈，返回即退线程
// [Rsp] = RtlExitUserThread；[Rsp+8] = 退出码
ctx.Rsp = prepared_stack_top;    // 调用前 16 字节对齐，进入函数后为 8
ctx.Rcx = arg0_addr; ctx.Rdx = arg1; ctx.R8 = arg2; ctx.R9 = arg3;
ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
```

**失败分支**：恢复后在系统 DLL 里 `#GP` 或 `0xC0000005` → 十有八九是 `Rsp` 对齐算错或返回地址落在不可读页；`Rip` 落到函数却立刻返回 `0` → 返回地址取到了旧栈里的垃圾，改走方案 B。

### Step 4：写回并恢复，复读验证落地

**目的**：确认写入真的生效，而不是被内核返回路径覆盖。

**命令**：

```c
BOOL ok = SetThreadContext(h, &ctx);           // ContextFlags 必须含 CONTEXT_CONTROL
CONTEXT after = {0}; after.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
GetThreadContext(h, &after);                   // 复读校验 Rip 是否等于目标值
ResumeThread(h);                               // 挂起计数 -1，勿漏
```

**失败分支**：`SetThreadContext` 返回 `TRUE` 但复读 `Rip` 未变 → 目标是 WOW64 线程（改用 `Wow64SetThreadContext`）或 `ContextFlags` 漏了 `CONTEXT_CONTROL`；`ResumeThread` 后毫无反应 → 挂起计数没归零（之前多挂过一次），再调一次 `ResumeThread` 并对齐计数。

### Step 5：归因采集与清理

**目的**：把本次操作在遥测里长什么样固定下来，便于对照检测规则；同时把句柄与挂起状态清干净。

**命令**：

```powershell
# 采集 Kernel-Audit-API（需管理员）；Event ID 4 = KERNEL_AUDIT_API_SETCONTEXTTHREAD
logman start ctxaudit -p "Microsoft-Windows-Kernel-Audit-API-Calls" 0xffffffffffffffff 5 -o ctx.etl -ets
logman stop ctxaudit -ets
```

```text
0:000> !wmitrace.searchpath ; !wmitrace.strdump    # 或用 WPR 会话看 TI 提供者
```

**失败分支**：`ctx.etl` 里没有 Event ID 4 → provider 没被使能到、关键字写错，或操作走的是 `NtContinue`/异常返回路径（不经 `NtSetContextThread`）；有 TI 事件但无 Audit 事件 → 大概率是远程路径且采集器只开了 TI；清理阶段漏 `CloseHandle` 会让挂起计数残留，务必先 `ResumeThread` 到计数归零。

## 常见变体与绕过

1. **经典挂起-改-恢复**：`SuspendThread` → `GetThreadContext` → 改 `Rip`/`Rsp` → `SetThreadContext` → `ResumeThread`，最直白，也最容易被五连调用签名命中。
2. **新建挂起线程**：`CreateRemoteThread` 带 `CREATE_SUSPENDED`，在运行前就写 CONTEXT，省掉一次挂起竞争；代价是留下线程创建事件。
3. **等待线程劫持**：不挂起、不写 CONTEXT，直接改等待线程栈上的返回地址（Check Point 2025-04），绕开 `EtwTiLogSuspendResumeThread` 与大部分 CONTEXT 规则。
4. **`NtContinue` 改调试寄存器**：用 `NtContinue` 写 `Dr0`–`Dr3` 设置硬件断点触发执行，不产生 `EtwTiLogSetContextThread` 与 Audit-API 事件（Praetorian 2025-01）。
5. **VEH² 异常路径**：注册两个 VEH，在 `EXCEPTION_BREAKPOINT` 的返回路径上改上下文、在 `EXCEPTION_SINGLE_STEP` 处接管执行；`RtlGuardRestoreContext` 最终走 `NtContinue`，同样避开 `NtSetContextThread`（CrowdStrike 2025-06）。
6. **跨架构上下文**：64 位进程对 WOW64 线程用 `Wow64SetThreadContext`，或直接 `NtSetInformationThread(ThreadWow64Context)`；混用架构视图是最常见的「写了没生效」。
7. **两步劫持**：先只把 `Rip` 改到一个自旋 gadget 钉住线程，第二步再用别的原语（写入/映射）接管；两步之间不产生 CONTEXT 事件，规避「单次调用即判定」的相关性规则。
8. **寄存器复用式**：只写 `CONTEXT_CONTROL`，指望目标线程 `RCX` 里正好有可用指针（如已加载模块名），成功率高依赖目标状态，CTF 里常见、实战里脆弱。
9. **栈替换式**：把 `Rsp` 整体挪到自己映射的可写页，铺完整调用帧，返回地址填 `RtlExitUserThread`，做到「执行完即干净退出」。
10. **与 APC 组合**：先用 `pwn-queue-user-apc2.md` 的 Special APC 把线程打断到用户态确定位置，再改 CONTEXT，规避内核等待里的竞态。
11. **挂起计数错配**：故意多次 `SuspendThread` 让防守方 `ResumeThread` 一次无效，制造「线程假活」；分析时要看计数而不是布尔状态。
12. **CET 下的落点替换**：开启影子栈时放弃 `ret` 型落点，改用不返回的自旋/系统调用落点，避免 `#CP`。

## 工具与脚本模板

- **WinDbg**：`dt ntdll!_CONTEXT` 校字段偏移，`.context`/`~*k` 看线程栈，`!threads` 看等待状态。
- **x64dbg**：附加后手动挂起线程、改 `Rip`，验证寄存器可见性；插件可对比 CONTEXT 前后差异。
- **Process Hacker / System Informer**：看线程挂起计数与起始地址，确认样本没有新建线程。
- **API Monitor**：过滤 `GetThreadContext`/`SetThreadContext`/`Wow64SetThreadContext`，抓 `ContextFlags` 实际值。
- **wpr / logman**：手动使能 `Microsoft-Windows-Kernel-Audit-API-Calls`，对照 Event ID 4 的出现时机。
- **pywintrace**：Python 侧消费 TI 与 Audit-API 事件，做「本地 vs 远程」对照实验。
- **pe-sieve / Moneta / hollows_hunter**：扫描被劫持线程的落点是否落在非镜像内存。
- **Volatility 3**：离线镜像按线程找异常 `Rip` 与栈上被改写的返回地址。
- **Frida**：`Thread.backtrace` 与 `Interceptor.attach` 包 `SetThreadContext`，记录每次调用的 `Rip` 目标。
- **IDA / Ghidra**：定位自旋 gadget、`push reg; push reg; ret` 型修栈序列与栈铺陈逻辑。
- **Sysinternals `handle.exe`**：确认目标进程里有哪些线程句柄被打开，反推劫持意图。
- **`dumpbin /exports`**：确认 `Wow64SetThreadContext`、`NtContinue` 等导出是否存在，避免在旧构建上白跑。

下面脚本只读：校验本机 `CONTEXT` 布局、16 字节对齐契约，并证明未对齐会被拒绝（不挂起任何线程，不写上下文）：

```python
# ctx_probe.py —— 只读校验 CONTEXT 布局与对齐契约，不做 Suspend/SetContext
import ctypes, ctypes.wintypes as wt

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

class CONTEXT64(ctypes.Structure):        # 只声明到 Rip，尾部用 padding 占位
    _fields_ = [
        ("P1Home", ctypes.c_uint64), ("P2Home", ctypes.c_uint64),
        ("P3Home", ctypes.c_uint64), ("P4Home", ctypes.c_uint64),
        ("P5Home", ctypes.c_uint64), ("P6Home", ctypes.c_uint64),
        ("ContextFlags", wt.DWORD), ("MxCsr", wt.DWORD),
        ("SegCs", wt.WORD), ("SegDs", wt.WORD), ("SegEs", wt.WORD),
        ("SegFs", wt.WORD), ("SegGs", wt.WORD), ("SegSs", wt.WORD),
        ("EFlags", wt.DWORD),
        ("Dr0", ctypes.c_uint64), ("Dr1", ctypes.c_uint64),
        ("Dr2", ctypes.c_uint64), ("Dr3", ctypes.c_uint64),
        ("Dr6", ctypes.c_uint64), ("Dr7", ctypes.c_uint64),
        ("Rax", ctypes.c_uint64), ("Rcx", ctypes.c_uint64),
        ("Rdx", ctypes.c_uint64), ("Rbx", ctypes.c_uint64),
        ("Rsp", ctypes.c_uint64), ("Rbp", ctypes.c_uint64),
        ("Rsi", ctypes.c_uint64), ("Rdi", ctypes.c_uint64),
        ("R8", ctypes.c_uint64), ("R9", ctypes.c_uint64),
        ("R10", ctypes.c_uint64), ("R11", ctypes.c_uint64),
        ("R12", ctypes.c_uint64), ("R13", ctypes.c_uint64),
        ("R14", ctypes.c_uint64), ("R15", ctypes.c_uint64),
        ("Rip", ctypes.c_uint64),
        ("Tail", ctypes.c_ubyte * (0x4D0 - 256)),
    ]

print(f"[*] sizeof(CONTEXT)={ctypes.sizeof(CONTEXT64):#x} "
      f"Rsp@{CONTEXT64.Rsp.offset:#x} Rip@{CONTEXT64.Rip.offset:#x} "
      f"Rcx@{CONTEXT64.Rcx.offset:#x}")

raw = (ctypes.c_uint64 * (0x4D0 // 8 + 2))()          # 多留 16 字节，便于手工对齐
base = ctypes.addressof(raw)
aligned = (base + 15) & ~15                          # 契约：必须 16 字节对齐
ctx = ctypes.cast(aligned, ctypes.POINTER(CONTEXT64)).contents

k32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.POINTER(CONTEXT64)]
k32.GetThreadContext.restype = wt.BOOL
k32.GetCurrentThread.restype = wt.HANDLE

# 只取 CONTROL|INTEGER|DEBUG_REGISTERS，不写任何字段
ctx.ContextFlags = 0x00100000 | 0x1 | 0x2 | 0x10
ok = k32.GetThreadContext(k32.GetCurrentThread(), ctypes.byref(ctx))
print(f"[*] GetThreadContext(aligned)={bool(ok)} err={ctypes.get_last_error()}")
print(f"[*] Rip={ctx.Rip:#x} Rsp={ctx.Rsp:#x} EFlags={ctx.EFlags:#x}")

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD)]

mbi = MBI()
if k32.VirtualQuery(ctypes.c_void_p(ctx.Rip), ctypes.byref(mbi), ctypes.sizeof(mbi)):
    print(f"[*] Rip region: State={mbi.State:#x} Protect={mbi.Protect:#x} "
          f"(0x1000=MEM_COMMIT, 0x20=PAGE_EXECUTE_READ)")

# 反例：故意传未对齐地址，预期 FALSE + ERROR_NOACCESS(998)
mis = ctypes.c_void_p(aligned + 4)
ctypes.memset(aligned + 4, 0, 0x4D0)
ctypes.c_uint32.from_address(aligned + 4 + 0x30).value = 0x00100013
bad = k32.GetThreadContext(k32.GetCurrentThread(), ctypes.cast(mis, ctypes.POINTER(CONTEXT64)))
print(f"[*] GetThreadContext(misaligned)={bool(bad)} err={ctypes.get_last_error()} (期望 998)")
```

在本机 23H2（22631.4602）上实测输出：

```text
[*] sizeof(CONTEXT)=0x4d0 Rsp@0x98 Rip@0xf8 Rcx@0x80
[*] GetThreadContext(aligned)=True err=0
[*] Rip=0x7ffd123f22b4 Rsp=0x4b4c5eedd8 EFlags=0x246
[*] Rip region: State=0x1000 Protect=0x20 (0x1000=MEM_COMMIT, 0x20=PAGE_EXECUTE_READ)
[*] GetThreadContext(misaligned)=False err=998 (期望 998)
```

这段输出一次钉死三件事：`CONTEXT` 大小与关键偏移、`Rip` 确实落在一个 `PAGE_EXECUTE_READ` 区域（说明字段没抄错）、未对齐缓冲区会被 `998` 拒绝。把同样的对齐技巧用到 `SetThreadContext` 上，就避开了最常见的「调用成功但字段全错」的坑。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `SetThreadContext` 返回 `TRUE`，目标行为完全没变 | 目标线程在内核等待中，新 `Rip` 被返回路径覆盖 | `Sleep` 后复读 `Rip`；对比 `SuspendThread` 前后两次读数是否稳定 |
| `GetThreadContext` 失败，`GetLastError()` 为 `998` | CONTEXT 缓冲区未 16 字节对齐 | 用 `(addr + 15) & ~15` 手工对齐后再传，见 `ctx_probe.py` 反例段 |
| 恢复后立即 `0xC0000005`，`Rip` 接近 0 | 只改了 `Rip`，`[Rsp]` 处的返回地址是垃圾 | `kb` 看崩溃栈；按 Step 3 铺短栈或改用自旋落点 |
| 线程永久挂死，`ResumeThread` 一次无效 | `SuspendThread` 被调用多次，挂起计数未归零 | 记录 `SuspendThread` 每次返回值，按计数配平 `ResumeThread` |
| `Rip` 写进去了但字段错位，`EFlags`/`SegCs` 全是怪值 | `ContextFlags` 漏了 `CONTEXT_AMD64`，内核按 32 位布局解析 | 打印 `ContextFlags`，确认含 `0x00100000`；用 `dt ntdll!_CONTEXT` 对偏移 |
| WOW64 线程上 `SetThreadContext` 成功但不生效 | 架构视图不匹配，应走 `Wow64SetThreadContext` | 判断目标线程是否 `Wow64`（`NtQueryInformationThread` 的 `Wow64Information`） |
| 函数 `ret` 后在系统 DLL 里 `#GP` | x64 调用约定算错，`Rsp` 未按 16 字节对齐 | 在 `Rip` 落点下断，进函数前看 `Rsp % 16`；按 `sub rsp, 0x28` 重算影子空间 |
| 有 TI 事件却没有 Audit-API 事件（或反之） | 两条遥测覆盖范围不同：TI 偏远程，Audit-API 本地+远程都记 | 按 Step 5 同时挂两个会话，交叉对时间线，别用单条事件下结论 |
| CET 开启线程上恢复后立刻 `#CP` | 影子栈校验失败，`ret` 型落点已不可用 | 查线程的 CET/影子栈状态，改用不返回落点或换线程 |

验证顺序建议：**先验对齐（998 排掉）→ 再验 `ContextFlags`（架构位与选择器）→ 再验栈自洽（`Rsp`/返回地址）→ 最后才验遥测**。前两步是本机就能判死的，别一上来就去抓 ETL。

## 进阶方向

- 在 26100 / 26200 / 26300 / 28000 四个构建上采样 `CONTEXT` 偏移与 `sizeof`，确认 CET 引入后是否新增字段，形成版本对照表替代硬编码。
- 量化「挂起窗口竞态」：对处在不同等待类型的线程测量 `SuspendThread` 到稳定停下的延迟，给出可用/不可用的判据。
- 对比三条改上下文路径（`SetThreadContext`、`NtContinue`、异常返回）在 TI 与 Audit-API 上的事件覆盖矩阵，明确各自的盲区。
- 研究 CET 影子栈下 `Rip` 改写的可行落点集合：哪些落点不需要 `ret`，哪些能保持栈平衡。
- 把等待线程劫持与栈指纹结合：仅凭栈上返回地址与模块区间的距离分布，能否把 WTH 与普通栈溢出区分开。
- 在离线镜像里建「线程上下文异常」检测原型：按线程 `Rip` 的模块归属与 `Rsp` 可读性打分，替代只靠事件的重型方案。

## 参考来源

- [SetThreadContext function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadcontext)（访问于 2026-12-14）
- [SuspendThread function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-suspendthread)（访问于 2026-12-14）
- [CONTEXT structure (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context)（访问于 2026-12-14）
- [Waiting Thread Hijacking — Check Point Research](https://research.checkpoint.com/2025/waiting-thread-hijacking/)（访问于 2026-12-14）
- [hasherezade/waiting_thread_hijacking](https://github.com/hasherezade/waiting_thread_hijacking)（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints — Praetorian](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [CrowdStrike investigates threat of patchless AMSI bypass attacks](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)（访问于 2026-12-14）
- [Kernel-mode Hardware-enforced Stack Protection](https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection)（访问于 2026-12-14）
- [The CONTEXT-Only Attack Surface — Friends & Security](https://blog.fndsec.net/2025/05/16/the-context-only-attack-surface/)（访问于 2026-12-14）
