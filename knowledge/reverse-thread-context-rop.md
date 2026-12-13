---
title: "CTF Reverse - NtContinue 与 SetThreadContext 执行"
categories: ["reverse"]
topics:
  - "CONTEXT 结构与 Rip/Rsp/参数寄存器改写"
  - "NtContinue 的调用契约与主线程复用"
  - "SetThreadContext 的挂起时序与句柄权限"
  - "ROP gadget 选点、栈迁移与 16 字节对齐"
  - "APC/VEH 与上下文改写的组合"
  - "CFG/XFG 与 CET 影栈的拦截边界"
signals:
  - "样本引用 CONTEXT 尺寸 0x4D0 或 ContextFlags 常量 0x0010000B/0x0010001F"
  - "Sysmon EID 10 中 GrantedAccess 同时含 0x0008 与 0x0010（GET/SET_CONTEXT），SourceImage 却不是调试器"
  - "线程在短窗口内反复 SuspendThread/ResumeThread，期间进程写入匿名内存"
  - "线程 Rip 落在 MEM_PRIVATE 的可执行页，模块列表中不存在对应映像"
  - "导入表没有 CreateRemoteThread，却出现 NtContinue/ZwContinue/RtlRestoreContext 的解析或 syscall 桩"
  - "Rsp 被改成堆地址或刚写入的缓冲区，栈回溯在 ntdll 帧处断裂"
load_when: "在样本或题目里发现线程被挂起后改写 Rip/Rsp、解析 NtContinue、或需要判断 CFG/XFG 与 CET 影栈是否会让上下文转移失败时加载本文。"
---

# CTF Reverse - NtContinue 与 SetThreadContext 执行

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631)、24H2 (26100)；主讲 x64，WOW64 单列
> **最后更新**：2026-12-14
> **覆盖**：改写线程上下文（Rip/Rsp/参数寄存器）完成执行转移的原语、CONTEXT 结构与偏移、NtContinue 的校验点、SetThreadContext 的时序、ROP 链落地与 CFG/XFG/CET 的拦截边界；不覆盖内核态线程劫持与跨进程调用栈伪造工程
> **参考**：Microsoft Learn《SetThreadContext》《CONTEXT structure》《Control Flow Guard》；MITRE ATT&CK T1055.003；Windows 硬件强制栈保护文档
> **边界**：调用栈形态（返回地址链、unwind 信息、ETW stackwalk 对抗）归 `knowledge/misc-windows-callstack-spoofing.md`，本文只说明“Rip 换到哪、换完栈长什么样”的验证方法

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

1. **硬编码 `ContextFlags` 值**：看到 `0x0010000B`（CONTEXT_FULL）或 `0x0010001F`（CONTEXT_ALL）立即常量，说明代码在手工拼 `CONTEXT`，而不是走调试器 API。下一步：`rg -a -U "\x0b\x00\x10\x00" payload.bin` 定位常量，再看其后的 `0x4d0` 分配。
2. **`0x4D0` 这个尺寸**：x64 `CONTEXT` 恰好 0x4D0 字节，样本里出现“分配 0x4D0 + 16 字节对齐”的堆块，多半是在准备上下文。下一步：在 IDA 里对 `0x4d0` 的立即数做交叉引用。
3. **`NtContinue` / `ZwContinue` / `RtlRestoreContext` 被解析**：正常业务极少直接导出解析这些名字，出现即代表“内核帮我恢复寄存器”的意图。下一步：`dumpbin /exports C:\Windows\System32\ntdll.dll | findstr /i continue` 确认目标构建的导出名，再看样本是否用哈希串解析。
4. **Sysmon EID 10 `GrantedAccess` 含 `0x0018`**：`0x0008`=THREAD_GET_CONTEXT、`0x0010`=THREAD_SET_CONTEXT，两者同时出现且 `SourceImage` 不是调试器/诊断工具，是上下文改写的强特征；若再加 `0x0002`（SUSPEND_RESUME）则几乎可以定案。下一步：`Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -FilterXPath "*[System[(EventID=10)]]"` 后按 GrantedAccess 过滤。
5. **线程挂起/恢复成对出现但没有任何线程事件**：`SuspendThread` 在 Sysmon 里没有事件，只能靠内核 ETW（`Microsoft-Windows-Kernel-Process` 的线程事件，视构建）或 EDR 线程级遥测。下一步：`wpr -start CPU -filemode` 抓 20 秒，在 WPA 看线程生命周期与栈。
6. **Rip 落在 `MEM_PRIVATE` 的可执行页**：模块外执行，且没有文件后备。下一步：`pe-sieve64.exe /pid <pid> /dmode 3`，看输出里 “private RX” 的 region 与 `Rip` 是否同一页。
7. **Rsp 不在任何线程栈区间**：正常线程 Rsp 一定落在 `MEM_PRIVATE` 但属于栈的 region（`Type=MEM_PRIVATE`、`Protect=PAGE_READWRITE`、`AllocationBase` 为栈基址）。Rsp 指向刚 WriteProcessMemory 写过的堆块，就是手工栈。下一步：用 Python `VirtualQueryEx` 打印 Rsp 所属 region 的 `BaseAddress/RegionSize/State/Protect`。
8. **有 `AddVectoredExceptionHandler` 但没有对应业务异常**：VEH + 上下文恢复的组合，异常由 `int3`/`RaiseException` 制造，handler 里直接 `NtContinue`。下一步：`dumpbin /imports` 看 VEH 导入，再在 handler 下断点确认是否走到 ntdll 的上下文路径。

## 核心知识点

### CONTEXT 结构与执行流改写点

x64 `CONTEXT` 在 `winnt.h` 中按 `M128A` 16 字节对齐排布，`sizeof(CONTEXT) == 0x4D0`。关键偏移（x64，务必按目标构建复核）：

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `ContextFlags` | 0x30 | 必须先设，否则 `NtContinue`/`SetThreadContext` 直接拒绝 |
| `SegCs` / `SegSs` | 0x38 / 0x42 | 用户态必须是 0x33 / 0x2B，内核会校验 |
| `EFlags` | 0x44 | 常用 0x202（IF 置位），改坏会单步或关中断语义异常 |
| `Rax` | 0x78 | 返回值寄存器 |
| `Rcx` / `Rdx` | 0x80 / 0x88 | x64 前两个整型参数，直接决定“调用谁、传什么” |
| `Rsp` | 0x98 | 栈指针，落地时必须指向已提交且可写内存 |
| `Rip` | 0xF8 | 下一条执行指令 |
| `FltSave` | 0x100 | XMM 保存区，`CONTEXT_FULL` 下会被一起恢复 |

最小改写配方：从 `GetThreadContext` 拿一份合法上下文（保证段寄存器、EFlags 合法），只改 `Rip`、`Rsp`，需要参数时再改 `Rcx/Rdx/R8/R9`。不要从零 memset 后填字段——段选择子写错会得到 `STATUS_INVALID_PARAMETER`。

```c
// 只改三个字段：Rip 指向目标函数，Rsp 指向自建栈，Rcx 传第一个参数
ctx.ContextFlags = CONTEXT_FULL;          // 0x0010000B
ctx.Rip = (DWORD64)target_entry;
ctx.Rsp = (DWORD64)fake_stack_top;        // 必须 16 字节对齐后再留 8
ctx.Rcx = (DWORD64)payload_arg;
```

### NtContinue 的调用契约与主线程约束

`NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert)` 是 ntdll 导出、无用户态文档的 syscall 包装。语义是“把这套寄存器装回当前线程，然后返回用户态继续执行”，因此它等价于一次“任意 Rip 控制 + 任意 Rsp 控制”的转移，且**不需要**打开任何进程/线程句柄。

- 第二条参数 `TestAlert=TRUE` 时先投递待处理 APC，异常分发路径（`RtlRestoreContext`、.NET 的 SEH 恢复）会用到；攻击代码通常传 `FALSE`。
- 在**当前线程**上调用最稳：上下文结构可放在自己栈上，内核 `ProbeForRead` 校验可读写即可，没有跨进程句柄、没有 `WriteProcessMemory`。
- 校验点集中在 `KiContinue`：`ContextFlags` 必须含 `CONTEXT_AMD64`，`SegCs/SegSs` 必须是 0x33/0x2B，`Rip` 必须是规范地址（canonical），`EFlags` 保留位不能乱置。任何一项不过返回 `STATUS_INVALID_PARAMETER`（0xC000000D）。
- 副作用：返回后“调用栈”与真实调用链不一致，`RtlVirtualUnwind` 沿栈回溯会走进垃圾；这是 ETW stackwalk 类遥测的抓手，也是必须配 `misc-windows-callstack-spoofing.md` 的原因。
- 它不可能被整体封禁：CLR 异常分发、`RtlUnwindEx`、部分 fiber 切换都走这条路径，安全产品只能对“跨进程 + 匿名可执行目标”的组合下规则。

### SetThreadContext 的挂起时序与句柄权限

跨进程路线只有三句：`SuspendThread` → `GetThreadContext`/改 → `SetThreadContext` → `ResumeThread`。细节全在时序与权限上：

- 句柄权限：`THREAD_GET_CONTEXT`(0x0008)、`THREAD_SET_CONTEXT`(0x0010)、`THREAD_SUSPEND_RESUME`(0x0002)、`THREAD_QUERY_INFORMATION`(0x0040)。常见写法是 `OpenThread(THREAD_ALL_ACCESS, ...)`，`THREAD_ALL_ACCESS` 在 Win10 1809 之后随系统支持的 access mask 扩展而变大（0x1FFFFF 一类），EDR 对“全权限线程句柄”本身就有规则。
- 必须挂起：文档要求目标线程处于挂起状态，否则拿到/写回的上下文与被中断现场的寄存器可能不一致；挂起后线程若正处在内核态，写入的上下文会在返回用户态时生效，这是“挂起即稳”的真正原因。
- 段寄存器不能瞎填：`SetThreadContext` 同样校验 `SegCs/SegSs`，从 `GetThreadContext` 拿原值最安全。
- 受保护进程（PPL/ELAM）拿不到 `THREAD_SET_CONTEXT`，`OpenThread` 直接 `ERROR_ACCESS_DENIED`；PPL 目标只能换路线（同进程内 VEH/APC、或驱动面）。
- 32 位目标：64 位注入器必须用 `Wow64GetThreadContext`/`Wow64SetThreadContext`，结构是 `WOW64_CONTEXT`（`Eip=0xB8`、`Esp=0xC4`、`sizeof=0x2CC`），混用 x64 `CONTEXT` 会写坏栈帧。

### ROP gadget 选点、栈迁移与 16 字节对齐

上下文改写的优雅之处是**参数直接进寄存器**，第一个函数调用不需要 ROP。只有在“要连续调多个函数”或“必须绕开 CFG 的间接调用检查”时才需要 gadget：

- 常见选点：`jmp rax` / `call rax`（把控制流交给刚写入的地址）、`push rax; ret`、`xchg rsp, rax; ret`、`mov rsp, rbp; pop rbp; ret`、`add rsp, 0x??; ret`。
- CFG 只校验**间接 call/jmp**，不校验 `ret`。因此最后一步落地优先用 `ret`：把 shellcode 地址放在栈上，让 gadget `ret` 弹过去。反过来，`call rax` 进入匿名页在 CFG 模块里会 fast fail。
- 栈对齐是硬约束：函数入口处（刚被 `call` 压入返回地址）`Rsp % 16 == 8`。用 `NtContinue`/`SetThreadContext` 直接跳函数入口时，也必须满足 `Rsp % 16 == 8` 且在 `[Rsp]` 放一个“返回地址”（可以是 `ExitThread` 或死循环桩），否则函数内第一条 `movaps [rsp+x], xmm0` 就 `0xC0000005`。
- ASLR 下 gadget 地址需要泄漏或同进程读取；同进程自注入可直接 `GetModuleHandle("ntdll")` 算基址，跨进程则要先读目标模块基址（`EnumProcessModulesEx` 或 PEB 遍历）。
- gadget 搜索：`ROPgadget --binary ntdll.dll --only "ret|jmp|call"`、`ropper --file ntdll.dll --search "jmp rax"`；实际落地优先选 `kernelbase.dll`/`ntdll.dll` 里被 CFG 覆盖但调用点本身走 `ret` 的组合。

### 与 APC/VEH/回调注入的组合关系

- **APC + NtContinue**：把 `NtContinue` 本身作为 APC 例程入队，唯一参数放 `CONTEXT*`。APC 分发只保证第一个参数在 `Rcx`，第二个参数（`TestAlert`）来自分发点的残留寄存器，属于非文档化行为，**必须在目标构建上复测**；稳一点的做法是入队一个自己写的 `stub(context)`，stub 内部再调 `NtContinue(ctx, FALSE)`。
- **Early Bird**：对“刚创建、尚未运行”的进程主线程排队 APC，APC 在加载器初始化期间的 alertable 点触发，此时进程还没执行过任何用户代码，遥测里看不到远程线程创建。
- **VEH + NtContinue**：进程内注册 VEH，用 `int3`/`RaiseException` 制造一次异常，handler 里 `NtContinue` 到载荷。全程没有跨进程写、没有挂起线程，代价是要先在目标进程内有代码（DLL 侧加载、或本身就是被调试的样本）。
- **回调式执行**（`EnumFonts`/`EnumChildWindows` 一类）与上下文改写是两条线：回调靠“系统替我调函数”，上下文改写靠“我改寄存器”。二者可叠加——回调函数里再 `NtContinue`，但收益有限、检测面叠加。
- **线程池/纤程**里做上下文改写会把“线程栈”换成“纤程栈”，`Rsp` 落在纤程栈区间而非 TEB 栈边界，属于 fiber 篇的领域，这里只提醒栈验证脚本要按 `Rsp` 实际 region 判断，不能假设一定是主栈。

### 时效性：当前版本窗口与失效分层

- **依赖的版本面**：`CONTEXT` 布局与 `NtContinue` 校验自 Vista x64 起未变，Win10 22H2 / Win11 23H2·24H2 的 `sizeof(CONTEXT)` 仍是 0x4D0；CFG 自 Win10 1803 起对系统组件默认开启，应用需 `/guard:cf` 才受保护；CET 影栈从 Win11 22H2 起支持，需要 CPU 支持且进程显式选择加入；XFG 在 Win11 的部分系统组件启用，覆盖面随构建扩大。
- **当前状态分层**：原语仍成立（`NtContinue`/`SetThreadContext` 是合法 API，不可能被移除）；需要额外前置条件（目标非 PPL、目标进程未启用影栈、落地点的间接调用目标在 CFG 位图内或改用 `ret`）；已被默认策略封堵的部分（对 CFG 模块发起非法 `call rax`、对启用影栈的进程执行 `ret` 链）。
- **失效原因不是补丁**：没有哪个补丁“修掉”了上下文改写，可见性上升来自三层——CFG/XFG 抬高间接调用门槛、影栈掐死 `ret` 链、EDR 把“跨进程写上下文 + 匿名可执行页”做成组合规则。换句话说，失败点是**落地方式**，不是**转移原语**。
- **近 24 个月（2024–2026）变化**：Win11 24H2 扩大 CFG/XFG 覆盖，系统 DLL 里可用的“裸 `call rax` 落点”变少；消费级 CPU 普遍支持 CET，但默认对普通进程不启用影栈，所以 CTF 环境里 `ret` 落地仍通；EDR 对 `SuspendThread`+`SetThreadContext` 的内核遥测已成标配，实战中该原语从“隐蔽”退化为“免新线程创建”的边际手段。
- **CTF 视角**：题目若给出“线程被挂起/上下文被改”的现场，先确认 `ContextFlags` 与 `Rsp` 对齐，再判断是 CFG 还是影栈导致崩溃——这两类崩溃的退出码与 fast fail 子码不同，是最快的分流点。

## 攻击链与解题流程

### Step 1 判断目标是否可写上下文

**目的**：确认能拿到 `THREAD_SET_CONTEXT`，排除 PPL/受保护进程，选定“跨进程”还是“同进程”路线。

**命令**：

```powershell
Get-Process -Id $pid | Select-Object Name, Id, Path
# 保护级别用 Process Explorer 的 Protection 列，或：
Get-CimInstance Win32_Process -Filter "ProcessId=$pid" | Select-Object Name, ExecutablePath
```

**失败分支**：`OpenThread` 返回 `ERROR_ACCESS_DENIED` 且目标带 PPL 标记 → 放弃跨进程，改走同进程路线（VEH/APC/自身 `NtContinue`），或确认题目是否本来就只给了样本文件（静态分析优先）。

### Step 2 定位线程与稳定点

**目的**：找到处于等待态、栈已稳定的线程，降低“改到一半被抢占”的概率。

**命令**：

```powershell
# 线程列表与等待原因
Get-Process -Id $pid | Select-Object -ExpandProperty Threads |
  Select-Object Id, ThreadState, WaitReason, StartAddress
```

**失败分支**：所有线程都在内核态高频切换（`WaitReason=Executive`）→ 先 `SuspendThread` 再 `GetThreadContext`，以挂起后的上下文为准；仍不稳定则改用 APC 让目标线程自己进入 alertable 点。

### Step 3 构造 CONTEXT 与自建栈

**目的**：产出“Rip 指向落点、Rsp 指向已提交可写页、参数寄存器就位”的上下文，并保证 16 字节对齐。

**命令**（伪代码）：

```c
hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
SuspendThread(hThread);
CONTEXT ctx = {0}; ctx.ContextFlags = CONTEXT_FULL;
GetThreadContext(hThread, &ctx);            // 拿合法段寄存器/EFlags
ctx.Rip = (DWORD64)landing;                 // ret 落点或函数入口
ctx.Rsp = (DWORD64)(stack_top - 8);         // 入口处 Rsp % 16 == 8
*(DWORD64*)(stack_top - 8) = (DWORD64)exit_stub;  // 假返回地址
ctx.Rcx = (DWORD64)arg1;
SetThreadContext(hThread, &ctx);
```

**失败分支**：`SetThreadContext` 返回 0 但 `GetLastError()==87`（`ERROR_INVALID_PARAMETER`）→ `ContextFlags` 或段寄存器不合法；`ResumeThread` 后立刻 `0xC0000005` → `Rsp` 未提交/只读或对齐错。

### Step 4 恢复执行并观察首个异常

**目的**：让线程在新上下文中跑起来，用退出码区分“成功”“CFG 拦截”“影栈拦截”“普通访问违例”。

**命令**：

```powershell
ResumeThread($hThread)
# 崩溃后看退出码与 WER 报告
Get-WinEvent -LogName Application -MaxEvents 20 |
  Where-Object { $_.ProviderName -match 'Windows Error Reporting|Application Error' }
```

**失败分支**：`0xC0000409`（fast fail）且第二参数是 `FAST_FAIL_GUARD_ICALL_CHECK_FAILURE` 一类 → CFG 拦了间接调用，改用 `ret` 落地或换非 CFG 模块；`0xC0000005` 且 `Rip` 在载荷首几条指令 → 栈对齐或假返回地址缺失；进程被安全产品直接终止 → 走 Step 5 的遥测核查，别在检测面上继续加动作。

### Step 5 验证与清理

**目的**：确认“执行确实发生”，并把现场恢复成可继续调试的状态。

**命令**：

```powershell
# 复查线程 Rip 归属：模块内还是私有可执行页
python ctx_triage.py <pid>
```

**失败分支**：`Rip` 仍指回原位置 → 上下文没生效（线程在内核态未返回，或 `SetThreadContext` 打到了错误线程）；`Rip` 在预期位置但业务行为未变 → 目标函数依赖 TLS/初始化状态，需先跑完加载器；验证脚本报“Rip 在 MEM_IMAGE 但无对应模块” → 命中了手动映射的 PE，转内存取证路线。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 跨进程 `SetThreadContext` | 有 `THREAD_SET_CONTEXT`，目标非 PPL | 需要挂起-改-恢复三步 | 线程句柄全权限 + 挂起时序，EDR 线程遥测必看 |
| 同进程 `NtContinue` 自调用 | 已在目标进程内（DLL/注入完成） | 无句柄、无远程写 | 调用栈断裂，stackwalk 类遥测可见 |
| APC 例程 = `NtContinue` | 目标线程会进 alertable 等待 | 由内核在 APC 分发点恢复上下文 | 第二参数语义非文档化，跨构建需复测 |
| Early Bird（新进程主线程 APC） | 能创建挂起进程 | 在加载器初始化前触发 | 进程创建 + APC 队列，内核回调可见 |
| VEH + `NtContinue` | 进程内可注册 handler | 异常驱动，无需挂起线程 | 需要先有代码执行权；异常事件留痕 |
| 仅改参数寄存器（不改 Rip） | 目标已有可调用函数/导出 | 复用既有调用点，不新增可执行页 | 无法执行任意载荷，只能“带参调用” |
| WOW64 上下文 | 目标是 32 位进程 | 换 `WOW64_CONTEXT` 与 `Wow64*` API | 结构偏移不同，混用必崩 |
| 线程池/纤程内改写 | 目标用线程池或纤程 | 栈不在 TEB 栈边界 | 栈验证脚本需按 region 判断，易误报 |

补充两条经验：其一，`RtlRestoreContext` 与 `NtContinue` 在异常分发路径上等价，样本若走 `RtlRestoreContext`，静态上看不到 `NtContinue` 的字符串，但运行时仍落到同一内核路径；其二，改 `Rip` 前先把目标页改成 `PAGE_EXECUTE_READWRITE` 是多余动作——上下文转移不要求目标页可写，只要求可执行，多余的保护变更反而多一条遥测。

## 工具与脚本模板

- **WinDbg (x64)**：`!threads`、`dt ntdll!_CONTEXT`、`!teb`；崩溃后 `!analyze -v` 看 fast fail 子码，是区分 CFG/影栈/访问违例的第一现场。
- **Process Hacker / System Informer**：线程页可看 `StartAddress`、`Rip`、栈区间；“Protection”列直接标 PPL，省掉一次失败的 `OpenThread`。
- **x64dbg**：附加后在线程视图切上下文，`Follow in Memory Map` 判断 Rip 是否在私有页；适合 CTF 现场手工复原。
- **pe-sieve**：`pe-sieve64.exe /pid <pid> /dmode 3`，输出私有 RX region、shellcode 扫描结果与模块异常，定位“模块外执行”。
- **hollows_hunter**：全机扫描版，适合不知道 PID 时先找“有私有可执行页”的进程。
- **ROPgadget**：`ROPgadget --binary ntdll.dll --only "ret|jmp|call"`，批量出 gadget 与偏移，配合基址算运行时地址。
- **ropper**：`ropper --file kernelbase.dll --search "xchg rsp, rax"`，语义化搜栈迁移 gadget。
- **dumpbin**：`dumpbin /headers target.exe | findstr guard` 看是否 `/guard:cf`；`/exports ntdll.dll` 确认 `NtContinue` 导出名。
- **Sysmon**：EID 10 的 `GrantedAccess`/`CallTrace` 是跨进程上下文写入的主证据；`CallTrace` 里出现 `UNKNOWN` 帧往往就是手工栈。
- **Sysinternals Procmon**：过滤 `Process Profiling`/`Thread Create` 不直接给上下文，但能补全“谁在什么时候打开线程句柄”的时间线。
- **API Monitor**：对 `NtSetContextThread`、`NtContinue` 下钩，直接看入参 `CONTEXT` 的 `Rip/Rsp`，验证脚本与样本行为是否一致。
- **Frida**：`Interceptor.attach(Module.getExportByName('ntdll.dll','NtSetContextThread'), ...)` 打印 `args[1]` 指向的上下文，适合动态确认偏移。

下面脚本只做**只读体检**：枚举目标进程线程，挂起后读上下文，报告 `Rip/Rsp` 归属与对齐，不做任何写入。

```python
# ctx_triage.py —— 只读：列出线程 Rip/Rsp，判断是否落在私有可执行页
# 用法: python ctx_triage.py <pid>   （64 位 Python 看 64 位进程；32 位目标需 WOW64）
import ctypes, ctypes.wintypes as wt, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
TH32CS_SNAPTHREAD = 0x00000004
THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION = 0x0008, 0x0040
THREAD_SUSPEND_RESUME = 0x0002
CONTEXT_FULL = 0x0010000B          # CONTEXT_AMD64|CONTROL|INTEGER|FLOATING_POINT
MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE = 0x1000, 0x1000000, 0x20000
EXEC_MASK = (0x10, 0x20, 0x40, 0x80)   # PAGE_EXECUTE / _READ / _READWRITE / _WRITECOPY


class CONTEXT64(ctypes.Structure):
    # 只声明到 Rip，其余用定长占位，保证 sizeof == 0x4D0
    _fields_ = [("pad0", ctypes.c_ubyte * 0x30),
                ("ContextFlags", wt.DWORD),
                ("pad1", ctypes.c_ubyte * 0x64),
                ("Rsp", ctypes.c_uint64),
                ("pad2", ctypes.c_ubyte * 0x58),
                ("Rip", ctypes.c_uint64),
                ("tail", ctypes.c_ubyte * 0x3D0)]


class MBI64(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_uint64), ("AllocationBase", ctypes.c_uint64),
                ("AllocationProtect", wt.DWORD), ("_a1", wt.DWORD),
                ("RegionSize", ctypes.c_uint64), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD), ("_a2", wt.DWORD)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                ("th32ThreadID", wt.DWORD), ("th32OwnerProcessID", wt.DWORD),
                ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                ("dwFlags", wt.DWORD)]


def describe(pid, rip):
    mbi = MBI64()
    if not k32.VirtualQueryEx(pid, ctypes.c_void_p(rip), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        return "unmapped", 0, 0
    kind = {MEM_IMAGE: "MEM_IMAGE", MEM_PRIVATE: "MEM_PRIVATE"}.get(mbi.Type, str(mbi.Type))
    return kind, mbi.Protect, mbi.AllocationBase


def main(pid):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    te = THREADENTRY32(dwSize=ctypes.sizeof(THREADENTRY32))
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            tid = te.th32ThreadID
            h = k32.OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                               False, tid)
            if h:
                k32.SuspendThread(h)
                raw = ctypes.create_string_buffer(0x4D0 + 16)
                # GetThreadContext 要求 16 字节对齐
                addr = (ctypes.addressof(raw) + 15) & ~15
                ctx = ctypes.cast(addr, ctypes.POINTER(CONTEXT64)).contents
                ctx.ContextFlags = CONTEXT_FULL
                if k32.GetThreadContext(h, ctypes.c_void_p(addr)):
                    kind, prot, base = describe(pid, ctx.Rip)
                    pri = "PRIVATE-EXEC" if (kind == "MEM_PRIVATE" and prot in EXEC_MASK) else ""
                    align = "rsp%16=%d" % (ctx.Rsp % 16)
                    print("tid=%-6d rip=0x%016x rsp=0x%016x %-11s prot=0x%02x base=0x%x %s %s"
                          % (tid, ctx.Rip, ctx.Rsp, kind, prot, base, align, pri))
                k32.ResumeThread(h)
                k32.CloseHandle(h)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    k32.CloseHandle(snap)


if __name__ == "__main__":
    main(int(sys.argv[1]))
```

脚本输出里出现 `PRIVATE-EXEC` 且该 `tid` 的 `rip` 与外层“当前线程”不一致，就是上下文被改写的可疑现场；`rsp%16` 不等于 8 又恰好崩溃的样本，多半是栈迁移时漏了假返回地址。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `NtContinue` 返回 `0xC000000D` | `ContextFlags` 缺 `CONTEXT_AMD64`，或 `SegCs/SegSs` 被改坏 | `dt ntdll!_CONTEXT` 对比 `GetThreadContext` 原值，只改 Rip/Rsp 再试 |
| 恢复后第一条指令就 `0xC0000005` | `Rsp` 指向未提交/只读页 | `VirtualQueryEx` 看 `State`/`Protect`，确认 `MEM_COMMIT` + 可写 |
| 目标函数内 `movaps` 崩溃 | `Rsp % 16 != 8` | 打印 `ctx.Rsp % 16`，入口处必须为 8，并确保 `[Rsp]` 是合法返回地址 |
| `0xC0000409` fast fail | CFG 拦下间接 `call/jmp` | `dumpbin /headers` 看 `/guard:cf`；改用 `ret` 落地或换非 CFG 模块 |
| `SetThreadContext` 返回 `ERROR_ACCESS_DENIED` | 缺 `THREAD_SET_CONTEXT` 或目标为 PPL | Process Explorer 看 Protection 列；检查 `OpenThread` 的 access mask |
| 上下文设置成功但行为没变 | 线程在内核态，上下文要等返回用户态才生效 | 挂起后 `GetThreadContext` 复查 `Rip` 是否已是新值 |
| 32 位目标设置后必崩 | 用 x64 `CONTEXT` 打 `WOW64` 线程 | 换 `Wow64GetThreadContext`，核对 `Eip=0xB8`/`Esp=0xC4` |
| 一改就被安全产品终止 | 跨进程上下文写入 + 私有可执行页触发组合规则 | 查 Sysmon EID 10 的 `GrantedAccess`/`CallTrace` 与 EDR 告警时间点 |

验证顺序建议固定为：先确认“上下文写进去了”（挂起后读回 `Rip`），再确认“落地页可执行”（`VirtualQueryEx`），最后才看“载荷是否跑起来”（行为/网络/文件落点）。顺序颠倒会把 CFG 拦截误判成载荷 bug。

## 进阶方向

- **影栈下的非 `ret` 落地**：在启用 CET 影栈的进程里，`jmp` 型转移是否仍可用（`jmp` 不受影栈校验），以及 `call` 进载荷时影栈压入的返回地址如何配对——未验证，需在支持 CET 的 24H2 构建上实测。
- **XFG 覆盖面对 gadget 选择的影响**：Win11 部分系统组件启用 XFG 后，间接调用目标需匹配类型签名，现有 gadget 表里多少比例失效——未验证，建议按目标 DLL 的 guard 标志逐个统计。
- **内核态返回与用户态上下文的时序**：线程在内核态被 `SetThreadContext` 时，写入的 Rip 在 `KiSystemServiceReturn` 之后才生效，具体插入点在 `KTHREAD` 的 trap frame 上，需用内核调试器确认。
- **ETW stackwalk 的可见性边界**：上下文转移后首个 `ret` 之前的栈回溯能走多远、`Microsoft-Windows-Kernel-Process` 线程事件是否记录栈——未验证，取决于 provider 版本。
- **WOW64 下 APC + `NtContinue` 组合**：32 位上下文在 `Wow64` 转接层的恢复路径与 x64 不同，现有公开材料少，属高价值复测点。

## 参考来源

- [SetThreadContext function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setthreadcontext) （访问于 2026-12-14）
- [SuspendThread function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-suspendthread) （访问于 2026-12-14）
- [CONTEXT structure (winnt.h)](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context) （访问于 2026-12-14）
- [Control Flow Guard (Windows)](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) （访问于 2026-12-14）
- [Shadow stacks (Windows)](https://learn.microsoft.com/en-us/windows/win32/secbp/shadow-stacks) （访问于 2026-12-14）
- [MITRE ATT&CK T1055.003 Thread Execution Hijacking](https://attack.mitre.org/techniques/T1055/003/) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
