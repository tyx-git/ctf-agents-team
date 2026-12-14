---
title: CTF Pwn - InstrumentationCallback 回调劫持
categories: ["pwn"]
topics: ["InstrumentationCallback 注册与 bridge 协议", "Trap frame 改写与 rcx/r10 语义", "进程级 hook 的可检测性", "CFG 下的撤销限制", "回调式注入与线程模型"]
signals: ["目标进程所有 syscall 返回都落入同一段私有内存", "syscall 返回处 rcx 不是调用点返回地址", "需要在无驱动条件下绕过用户态 hook", "进程开启 CFG 后被要求撤销回调", "NtSetInformationProcess 出现 0x28 信息类", "WOW64 目标设置回调返回 STATUS_NOT_SUPPORTED", "进程级注入但不创建线程、不装 VEH", "逆向导出 KiSetupForInstrumentationReturn 符号"]
load_when: "当题目要求在已加固的 Windows 进程内隐藏系统调用、伪造返回值，或排查「所有 syscall 都经过一段私有内存」的异常行为时加载。"
---

# CTF Pwn - InstrumentationCallback 回调劫持

> **适用版本**：Windows 10 1809 – Windows 11 24H2/25H2（x64）；IC 本体在更早版本已存在，但本文的 trap frame 细节与「CFG 下无法清零」结论以 Win11 22H2+ 实测为锚点，32 位/WOW64 明确不支持。
> **最后更新**：2026-12-14
> **覆盖**：IC 的内核返程路径、0x28 注册原语、用户态 bridge 的寄存器契约、返回值与栈上出参伪造、可检测性指标、CFG 下的撤销限制与注入式用法。
> **参考**：cirosec 四篇 Instrumentation Callback 系列（2025-11 至 2026-02）、Elastic 内核 ETW 调用栈检测、Praetorian 硬件断点与 ETW-TI 研究（2025-01）。
> **边界**：不涉及内核驱动实现与真实恶意样本；WOW64 侧的替代路径见 [pwn-wow64-heavens-gate.md](pwn-wow64-heavens-gate.md)，异常分发与 VEH 的交互见 [pwn-windows-veh-exception.md](pwn-windows-veh-exception.md)，ETW-TI 侧的字段规避见 [pwn-etw-ti-fields.md](pwn-etw-ti-fields.md)。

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

InstrumentationCallback（下称 IC）是挂在**内核态返回用户态**这条路径上的用户态回调。它不属于任何模块、没有导出表、也不走用户态 API hook，因此「进程里每个 syscall 返回都先经过一段来历不明的内存」几乎就是它的指纹。先按下面这张表把现象翻译成结论，再决定是复现、绕过还是拆除。

- 用调试器在任意 `syscall` 指令后下断，发现 `rip` 落在一段 `MEM_PRIVATE`、无模块背书的页上 → 内核在返程改写了 trap frame 的 `rip` → 下一步：dump 该页属性与写入来源，确认是否只有一条入口。
- `syscall` 返回后 `rcx` 不是「下一条指令地址」，而 `r10` 也不为 0 → 说明存在 IC，且 bridge 没有按约定恢复现场 → 用 `r10`（原返回地址）与栈内容反推 IC 入口，交叉验证调用点。
- `NtQueryInformationProcess(handle, 0x28, ...)` 返回 `0xC0000003`（`STATUS_INVALID_INFO_CLASS`） → 0x28 只有写分支、没有查询分支，用户态无法反查 → 不要在这里继续试类号，改用行为差异判定。
- 对 WOW64 目标设置 IC 拿到 `0xC00000BB`（`STATUS_NOT_SUPPORTED`） → 该路径只为纯 x64 进程实现 → 换 x64 宿主，或转 WOW64 侧的入口点劫持。
- 首次系统调用就崩溃、`rip` 在无栈帧区域 → bridge 没有保存易失寄存器、没有 16 字节对齐栈，或没有以 `jmp r10` 收尾 → 用 VEH 捕获首次异常并打印 `rcx/r10/rsp`。
- 目标开着 CFG，你能把回调换成另一个地址，却无法把回调置回 0 → `MmValidateUserCallTarget(NULL)` 校验失败，清零请求被拒 → 接受「只能热切换到另一个合法目标」这一约束，或在进程启动前完成设置。
- 反汇编里出现 `mov rax, imm64; jmp rax` 的私有页 thunk，且 `imm64` 指向同一页 → 疑似 IC dispatcher → 检查该页是否同时可写可执行，以及是否有心跳式自校验。
- 读取 TEB 偏移 `0x1b8` 的字段非 0 → 线程级 `InstrumentationCallbackDisabled` 被置位（IC 自身或 EDR 常用） → 这个字段本身就是检测特征，不要长期置位。
- 同进程两个线程看到的 syscall 返回路径不同 → 回调是**进程级**，差异只能来自线程级 guard 或额外 hook → 用双线程对拍，排除 bridge 只在部分线程生效的误判。
- 进程不再崩溃，但所有 `NtQueryInformationProcess` 调用都返回反直觉的值 → 回调正在改写返回值 → 逐条比对 syscall 返回码与该 API 的文档语义。

## 核心知识点

### 内核返程：KiSetupForInstrumentationReturn 改写了什么

x64 上，`KiSetupForInstrumentationReturn` 在处理系统调用返回时检查 `KTRAP_FRAME.SegCs == 0x33`（用户态代码段），满足条件且 `KPROCESS.InstrumentationCallback` 非空时，把 trap frame 的 `r10` 写成原来的 `rip`，再把 `rip` 写成回调地址。也就是说，回调运行时：

- `rip` = IC 入口；
- `r10` = 原本应该返回的用户态地址；
- `rcx` 在第 4 环语义里被内核用作「返回地址」暂存，有 IC 时它指向 IC 入口而不是调用点，这也是最廉价的检测点。

返回用户态后并不会自动「返回」到调用点，bridge 必须自己恢复现场并 `jmp r10`。任何「call 完就 ret」的写法都会把 `r10` 覆盖成别的东西，或者在错误的栈上返回。

### 注册原语：NtSetInformationProcess 的 0x28 类

设置 IC 走 `NtSetInformationProcess`，信息类为 `0x28`，入参是 16 字节结构：

```c
typedef struct _PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION {
    ULONG Version;    // 必须为 0
    ULONG Reserved;   // 必须为 0
    PVOID Callback;   // 回调地址，或 NULL 表示撤销
} PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION;
```

权限面要分清：对自己的进程只需要 `PROCESS_SET_INFORMATION`；对**别的进程**设置还需要 `SeDebugPrivilege`（调试权限）。这解释了为什么很多场景里 IC 是「同进程自我安装」而不是跨进程注入。另有两条硬约束：WOW64 目标返回 `STATUS_NOT_SUPPORTED`；`NtQueryInformationProcess` 没有 0x28 分支，所以不存在「查一下有没有 IC」的用户态接口。

### bridge 协议：保存、分派、恢复、jmp r10

回调进入时，`rax` 已含 syscall 返回值，`rcx/r11` 是易失的，`rsp` 还是内核返回时的用户栈。一个能跑通的 bridge 至少做四件事：

1. 保存所有可能被 C 代码破坏的寄存器与标志位（`pushfq` + `push` 易失项 + 对齐到 16 字节）；
2. 调用 C 分派函数，把现场指针传进去；
3. 恢复寄存器与标志位，注意不要覆盖 `r10`；
4. 以 `jmp r10` 结束，让控制流回到「本应返回的位置」。

这里有个容易忽略的递归问题：IC 内部如果再次发起系统调用，会再次进入 IC，形成无限递归。常见做法是把 TEB 偏移 `0x1b8` 的 `InstrumentationCallbackDisabled` 置 1，进入回调后立刻置位、退出前清零。这个字段本来是给 EDR/AC 避免自递归用的，攻击侧借用它等于主动亮明身份。

### 返回值伪造与栈上出参改写

IC 在「内核已经写完返回值、还没回到用户态」的时刻运行，所以能做的事比用户态 hook 多一层：直接改 `rax` 伪造 NTSTATUS，或者按调用约定改栈上的出参。例如把 `NtOpenProcess` 的结果改成 `STATUS_ACCESS_DENIED`（`0xC0000022`），并把栈上的句柄槽位改写，就能让调用方看到「打开失败且句柄无效」。代价是必须精确知道该 syscall 的栈布局：句柄槽位相对返回地址的偏移随调用约定和编译方式变化，写错就是栈破坏。do 这类改写前先用已知调用点对拍偏移，别凭经验硬编码。

### 注册时机：与线程创建、首次 syscall 的顺序

- IC 是进程级状态，注册后对新老线程一律生效，但只在「下一次从内核返回用户态」时体现；已经阻塞在等待里的线程要等唤醒后的那次返回。
- 正确顺序是：bridge 代码页先就绪并可执行 → 注册 → 让线程发起第一条 syscall。反过来的话，注册完成到页可执行之间有一个「回调指向不可执行内存」的窗口，第一次返回就是 AV。
- bridge 本身只碰寄存器和栈，与线程归属无关；但如果 C 分派器用了 TLS 或堆，必须在每个线程首次进入回调前确认这些设施已初始化（运行库的 worker 线程常常没有）。
- 线程池线程、CLR/JS 引擎的 JIT 线程都可能是「注册前就存在」的线程，它们一旦发起 syscall 就会进入 bridge，崩溃现场往往出现在这些线程上而不是主线程。
- 注册动作紧跟一次内存分配，是很有辨识度的时序；把它挪到进程初始化完成之后、或复用已有映像页，可以削掉一部分特征。
- 撤销同样受时序约束：CFG 进程只能热切换，切换窗口内旧线程可能仍在旧目标上执行，需要等一轮 syscall 再判断是否全部生效。

### 回调地址的可检测性：三件互相独立的事

- **模块背书**：回调落在任何已映射模块之外时，`VirtualQuery` 会给出 `MEM_PRIVATE` + 可执行；这是最粗但最有效的筛子。
- **页属性**：正常代码页是 `PAGE_EXECUTE_READ`，bridge 常被写成 RWX 或先 RW 后 RX；RWX 在扫描器里的权重极高。
- **调用目标合法性**：开了 CFG 的进程里，回调地址必须通过调用目标校验；反过来说，「回调地址在合法模块内、却指向非函数入口」同样是一种异常。
- **行为侧**：有 IC 时 `rcx` 指向 IC 而不是调用点，且所有 syscall 的返回都经过同一地址；对拍两个不同调用点即可确认。
- **内核侧**：`KPROCESS.InstrumentationCallback` 字段（Win11 22H2 附近偏移 `0x3d8`）是最权威的判据，但需要驱动或内核调试器。
- **去特征思路**：把 bridge 放进映像的代码洞、用完即换目标、避免长期置位 TEB guard；这些只能降低权重，不能消除「进程级回调」这一事实。

### 时效性：当前版本窗口与失效分层

- **可用（全窗口）**：x64 上注册、bridge、返回值伪造在 Win10 1809 – Win11 24H2/25H2 均可复现；这是内核既有机制，不是漏洞。
- **条件可用（Win11 22H2+）**：撤销 IC。进程开了 CFG 时，`NtSetInformationProcess(0x28, NULL)` 会在写入 `KPROCESS` 前经过调用目标校验，`NULL` 不是合法目标，于是清零失败；只能把回调热切换到另一个合法函数。非 CFG 进程仍可清零。
- **条件可用**：跨进程设置依赖 `SeDebugPrivilege`；WOW64 目标始终返回 `STATUS_NOT_SUPPORTED`，不随版本放宽。
- **已改变（2026-02）**：cirosec Part4 公开了「CFG 下不可撤销」这一性质，同期 EDR 侧开始把 `rcx/r10` 异常与心跳计数纳入检测；把「装了 IC 就能随时干净退出」当默认假设的写法已经过时。
- **被取代**：单纯用 IC 做「隐藏 syscall」的叙事已被「IC + 注入」取代（Part3，2026-01）：不建线程、不装 VEH，用回调本身承载执行，减少了线程创建与异常注册这两类遥测。

## 攻击链与解题流程

### Step 1 建立策略基线，判断能不能设、能不能撤

**目的**：先确认目标架构、CFG 状态与句柄权限，避免在「注定返回 NOT_SUPPORTED」的目标上浪费整个利用窗口。

**命令**：

```powershell
# 架构与 CFG/动态代码策略（只读）
python .\ic_triage.py <pid>
```

脚本会打印 `IsWow64Process2` 结果、`GetProcessMitigationPolicy(ProcessControlFlowGuardPolicy)` 的位，以及对 0x28 的查询返回值。

**失败分支**：如果脚本报 `OpenProcess` 失败（`ERROR_ACCESS_DENIED`），说明连查询权限都没有，跨进程路线直接放弃，改为在目标自身进程内安装；如果 `IsWow64Process2` 显示 32 位，立刻换宿主，不要试图测试 IC。

### Step 2 解析注册原语并构造参数

**目的**：不通过导入表拿到 `NtSetInformationProcess`，降低「导入表 hook 记录到你调用了什么」的暴露面。

**命令**：

```c
// 动态解析 + 调用（伪代码，省略错误处理）
typedef NTSTATUS (NTAPI *pfnNtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);
pfnNtSetInformationProcess f = (pfnNtSetInformationProcess)
    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationProcess");

struct { ULONG Version; ULONG Reserved; PVOID Callback; } info = { 0, 0, bridge };
NTSTATUS st = f(GetCurrentProcess(), 0x28, &info, sizeof(info));
```

**失败分支**：返回 `0xC00000BB` → WOW64 目标；返回 `0xC0000022` → 句柄缺 `PROCESS_SET_INFORMATION`；返回 `0xC000000D`（`STATUS_INVALID_PARAMETER`）→ 结构体大小或前两个字段不是 0，逐项核对。

### Step 3 写 bridge，先做 pass-through

**目的**：在改任何语义之前，先证明「保存 → 调用 → 恢复 → jmp r10」这条链路不破坏进程，否则后续所有现象都无法归因。

**命令**：用汇编桩保存现场，C 分派器只记录 `rax`（syscall 号在 `rax` 里被返回值覆盖前已被使用）与 `r10`，然后原样返回。

```asm
; x64 bridge 骨架：进入时 r10 = 原返回地址
bridge:
    pushfq
    push rcx
    push rdx
    push r8
    push r9
    sub  rsp, 0x28          ; 影子空间 + 16 字节对齐
    mov  rcx, rsp
    call dispatch           ; void dispatch(void)
    add  rsp, 0x28
    pop  r9
    pop  r8
    pop  rdx
    pop  rcx
    popfq
    jmp  r10
```

**失败分支**：进程在第一条 syscall 处崩溃 → 检查是否漏存了 `r11`/`rax`，或 `sub rsp` 后没有保持 16 字节对齐；如果崩溃点在 `jmp r10` 之后，检查 `r10` 是否被 `dispatch` 的调用约定破坏（`r10` 是易失寄存器，不能指望它跨 call 保留）。

### Step 4 在回调内做策略决策

**目的**：把「观察」升级为「干预」——按 syscall 号或调用方决定放行、阻断、改返回值。

**命令**：在 `dispatch` 里维护一张 syscall 号白名单；命中需要伪装的项时直接改 `rax`，需要改出参时按已核对的偏移写栈。

```c
// 关键片段：递归守卫 + 返回值伪造
NTSTATUS __cdecl dispatch(void) {
    PTEB teb = NtCurrentTeb();
    if (teb->InstrumentationCallbackDisabled) return 0; // 已在回调内
    teb->InstrumentationCallbackDisabled = 1;
    /* ... 按 rax 分派 ... */
    teb->InstrumentationCallbackDisabled = 0;
    return 0;
}
```

**失败分支**：整机卡死或栈溢出 → 递归没有挡住，`InstrumentationCallbackDisabled` 的偏移写错（x64 常见 0x1b8，随版本以符号为准），或分派器内部又调用了被拦截的 syscall；进程返回 `STATUS_ACCESS_DENIED` 但句柄仍有效 → 只改了 `rax`，没有改栈上出参。

### Step 5 复原、对拍与残留检查

**目的**：确认回调确实生效过、确实撤掉了，并且没有把 `rcx/r10` 的异常留给后续代码。

**命令**：非 CFG 进程直接以 `NULL` 回调再次调用 0x28；CFG 进程改为「换到另一个合法目标」，然后在新线程上重跑一次 `syscall` 观察 `rcx` 是否恢复为返回地址。

**失败分支**：清零调用返回失败（CFG 校验）→ 只能热切换，不要把「撤销成功」写进结论；`rcx` 仍指向旧 IC → 线程 trap frame 未刷新，需让线程重新进入内核；检测侧报警「回调地址在私有页」→ 把回调放进合法模块的代码洞或已映射映像，而不是新分配的 RWX 页。

## 常见变体与绕过

- **pass-through 观察版**：只记录不修改，用于确认 trap frame 布局与 syscall 号；优点是几乎不改变行为，缺点是本身仍留下「所有 syscall 经过私有页」的指纹。
- **选择性阻断**：按 syscall 号返回 `STATUS_ACCESS_DENIED`，让上层 API 自然失败。适用于需要「某能力被策略禁用」的剧情，不适用于需要静默成功的场景。
- **返回值伪造**：改 `rax` 并同步改栈上出参，可伪造句柄、长度、保护属性；必须逐个核对出参偏移，跨编译器版本会失效。
- **注入式 IC**：用回调承载执行，不创建线程、不注册 VEH（cirosec Part3）。线程创建与异常注册两类遥测同时消失，但 IC 本身的 `rcx/r10` 指纹仍在。
- **与 patchless hook 组合**：IC 负责「所有 syscall 的总闸」，硬件断点/页守卫负责具体函数（Part2）。两者叠加时注意执行顺序，硬件断点异常会在 IC 之后、用户态指令之前触发。
- **CFG 进程内热切换**：撤销被拒后，把回调改到另一个合法调用目标（例如某个以 `jmp` 结尾的 thunk），实现「换实现不摘钩子」。前提是该地址能通过调用目标校验。
- **跨进程安装**：持有 `SeDebugPrivilege` 时对目标进程设置 IC，适合「不落线程」的持久化控制；失效条件是目标为 WOW64、或目标已开 CFG 且你无法提供合法目标。
- **EDR 侧对拍**：反向利用——用「`rcx` 是否等于返回地址」逐线程比对，发现只在部分线程生效的 hook。该检测不依赖内核读取，成本低，但会被「bridge 完整恢复 `rcx`」的写法绕过。
- **延迟注册**：等进程完成初始化、跑过一段正常 syscall 后再注册，规避「启动早期分配 + 注册」的时序特征；代价是初始化窗口内的调用不受控。
- **注册后自检**：注册完主动发一条无害 syscall，用 `rcx/r10` 验证 bridge 是否真的接管；失败立即回滚，避免停在「半接管」状态。

## 工具与脚本模板

- **WinDbg（内核调试）**：`x nt!EtwTiLog*`、`dt nt!_KPROCESS` 观察 `InstrumentationCallback`（Win11 22H2 附近偏移 `0x3d8`，随版本变化）。用于确认「回调存在但用户态看不见」。
- **System Informer / Process Hacker**：查看线程栈与模块列表。若所有线程的用户栈顶都在同一私有地址，优先怀疑 IC。
- **API Monitor**：过滤 `NtSetInformationProcess`，观察是否出现 0x28 信息类；这是注册动作最直接的现场。
- **ctypes 探测脚本**（见下）：不需要符号即可判断架构、CFG 与 0x28 查询状态。
- **PE-sieve / HollowsHunter**：检查私有可执行页与异常线程，IC 的 bridge 常表现为「无模块、可执行、被写入过」。
- **dumpbin / link /dump**：确认目标二进制是否带 CFG（`DLL Characteristics` 中的 Guard CF 位），提前判断能否撤销。
- **SilkETW / ETW 消费者**：抓 `Microsoft-Windows-Threat-Intelligence`，确认注册动作有没有在内存事件里留下伴随痕迹。
- **ProcessMitigations PowerShell 模块**：`Get-ProcessMitigation -Id <pid>` 快速读 CFG/ACG 位，作为脚本结果的交叉验证。
- **Frida**：对比用户态 hook 是否被绕过——IC 生效时，Frida 对 `ntdll` 的 inline hook 仍会被命中，但 syscall 结果已被改写。
- **自建心跳计数器**：在回调里递增计数，主线程定期读取，用于验证「回调还在、还是被换掉了」。

```python
# ic_triage.py -- 只读探测：架构、CFG、0x28 查询分支
# 用法: python ic_triage.py [pid]   （缺省为当前进程）
import ctypes, sys
from ctypes import wintypes

ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
k32   = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ProcessInstrumentationCallback = 0x28        # 只有写分支
ProcessControlFlowGuardPolicy  = 7           # winnt.h 枚举值
STATUS_INVALID_INFO_CLASS = 0xC0000003

class CFG_POLICY(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]

ntdll.NtQueryInformationProcess.restype = ctypes.c_long
ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, wintypes.ULONG,
                                            ctypes.c_void_p, wintypes.ULONG,
                                            ctypes.POINTER(wintypes.ULONG)]

def query_ic(h):
    buf = ctypes.create_string_buffer(16)
    ret = wintypes.ULONG(0)
    st = ntdll.NtQueryInformationProcess(h, ProcessInstrumentationCallback,
                                         buf, 16, ctypes.byref(ret))
    return ctypes.c_ulong(st).value

def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else k32.GetCurrentProcessId()
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        print(f"[!] OpenProcess({pid}) 失败: {ctypes.get_last_error()}")
        return 1
    wow = wintypes.BOOL(0); plat = wintypes.USHORT(0)
    k32.IsWow64Process2(h, ctypes.byref(wow), ctypes.byref(plat))
    pol = CFG_POLICY()
    ok = k32.GetProcessMitigationPolicy(ProcessControlFlowGuardPolicy,
                                        ctypes.byref(pol), ctypes.sizeof(pol))
    st = query_ic(h)
    print(f"pid={pid} wow64={bool(wow.value)} platform=0x{plat.value:04x}")
    print(f"CFG query={'ok' if ok else 'fail'} flags=0x{pol.Flags:08x} "
          f"(guard={pol.Flags & 1}, xfg={(pol.Flags >> 3) & 1})")
    print(f"NtQueryInformationProcess(0x28) = 0x{st:08x}"
          + ("  (无查询分支，符合预期)" if st == STATUS_INVALID_INFO_CLASS else ""))
    print("提示: 0x28 只能写；判定 IC 是否存在请看 rcx/r10 行为差异")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 设置返回成功，但进程一次回调都没有 | 目标实际是 WOW64（`IsWow64Process2` 判 32 位），或设置的是别的进程却只拿了查询权限 | 打印 `IsWow64Process2` 与 `OpenProcess` 拿到的访问掩码；对比自身进程与目标进程的返回码 |
| 第一条 syscall 就崩在私有页 | bridge 未保存易失寄存器、栈未 16 字节对齐，或漏存 `flags` | 在 bridge 入口与 `jmp r10` 前各下断，比对 `rsp` 与 `r10`；用 VEH 打印首次异常上下文 |
| 回调里死循环、栈被耗尽 | IC 内再次发起 syscall，线程级 guard 未生效或偏移写错 | 读 TEB `0x1b8` 是否为 1；在分派器入口打点计数，观察是否指数增长 |
| 清零请求失败 | 进程开了 CFG，`NULL` 不是合法调用目标，写入前校验被拒 | 先读 `ProcessControlFlowGuardPolicy`；再试「改成另一个合法地址」是否成功 |
| 返回 `STATUS_ACCESS_DENIED`，但句柄仍可用 | 只伪造了 `rax`，没有改写栈上的句柄出参 | dump 调用点栈布局，逐个出参核对；用已知失败的 API 做对照 |
| 复原后仍有线程表现异常 | 线程仍持有旧 trap frame 副本，或 `rcx` 未被 bridge 恢复 | 新建线程与旧线程对拍同一 syscall 的 `rcx`；必要时让旧线程重新进内核 |
| 检测侧说有 IC，实际没有 | 其他 hook（硬件断点、页守卫）也改变了 `rcx/r10`，被误判 | 用内核调试器读 `KPROCESS` 字段做最终裁决；比较多个线程的一致性 |
| 把回调放进新分配的页，立刻被标记 | 私有可执行页本身就是扫描器的高危特征 | PE-sieve 看该页是否「无模块 + 可执行 + 被写入」；改用映像内代码洞验证差异 |
| 回调只在部分线程生效 | 这些线程在注册前已进入内核并持有旧 trap frame | 新建线程做对照；用 `rcx` 对拍同一 syscall；必要时唤醒旧线程重新进内核 |

## 进阶方向

- **与 VEH 的执行顺序**：IC 在「返回用户态途中」运行，VEH 在用户态异常分发时运行，两者叠加时谁先谁后决定了能否在异常路径上再做一层改写，见 [pwn-windows-veh-exception.md](pwn-windows-veh-exception.md)。
- **WOW64 的替代入口**：IC 对 WOW64 直接返回 `STATUS_NOT_SUPPORTED`，32 位宿主上需要换 Heaven's Gate 或 32 位侧回调路径，见 [pwn-wow64-heavens-gate.md](pwn-wow64-heavens-gate.md)。
- **CFG/XFG 约束**：热切换目标必须通过调用目标校验，XFG 还要求函数原型哈希匹配，见 [pwn-windows-cfg-bypass.md](pwn-windows-cfg-bypass.md)。
- **ETW-TI 的视角**：IC 的注册不在 Threat-Intelligence 事件模型里，但由它引发的 `ALLOCVM/PROTECTVM` 会留下记录，字段级规避见 [pwn-etw-ti-fields.md](pwn-etw-ti-fields.md)。
- **无线程执行模型**：把 IC 当作「已有线程上的执行载体」，与 APC、threadless injection 的取舍，见 [pwn-apc-variants.md](pwn-apc-variants.md)。
- **扫描器对抗**：私有可执行页、异常线程栈、心跳自校验三类特征如何组合成检测规则，见 [pwn-moneta-evasion.md](pwn-moneta-evasion.md)。
- **线程级 guard 的替代品**：不碰 TEB `0x1b8`，改用回调内的原子标志位控制重入，代价是每个线程需要独立槽位，见 [pwn-windows-userland.md](pwn-windows-userland.md)。

## 参考来源

- [Windows Instrumentation Callbacks（Part 1：机制与返回值伪造）](https://cirosec.de/en/news/windows-instrumentation-callbacks/)（访问于 2026-12-14）
- [Instrumentation Callbacks as Hooks（Part 2：patchless hooking）](https://cirosec.de/en/news/windows-instrumentation-callbacks-hooks/)（访问于 2026-12-14）
- [Instrumentation Callbacks for Injection（Part 3：不建线程、不装 VEH）](https://cirosec.de/en/news/windows-instrumentation-callbacks-injections/)（访问于 2026-12-14）
- [Instrumentation Callbacks Part 4：CFG 下的撤销限制与检测](https://cirosec.de/en/news/windows-instrumentation-callbacks-part-4/)（访问于 2026-12-14）
- [Kernel ETW is the best ETW（内核侧调用栈遥测）](https://www.elastic.co/security-labs/blog/kernel-etw-best-etw)（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints（NtContinue 与上下文事件的缺口）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)（访问于 2026-12-14）
- [Microsoft-Windows-Threat-Intelligence 事件字段清单（jdu2600 维护）](https://github.com/jdu2600/Windows10EtwEvents/blob/main/manifest/Microsoft-Windows-Threat-Intelligence.tsv)（访问于 2026-12-14）
- [GetProcessMitigationPolicy（CFG 位查询）](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocessmitigationpolicy)（访问于 2026-12-14）
