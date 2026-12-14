---
title: "CTF Misc - 回调与线程池执行注入"
categories: ["misc"]
topics:
  - "Enum 家族回调执行与参数契约"
  - "TpAllocWork 与 TpPostWork 线程池执行"
  - "Pool Party 与 worker factory 操纵"
  - "回调地址的模块归属与 CFG 校验"
  - "SetWindowsHookEx 的跨进程约束"
  - "线程池 worker 栈上的非模块帧"
signals:
  - "线程起始地址为 ntdll!TppWorkerThread 但栈上有私有页返回地址"
  - "Sysmon 10 的 GrantedAccess 含 0x1F0FFF 且目标为普通用户进程"
  - "Sysmon 8 缺失但目标进程出现新执行流"
  - "同一未签名 DLL 被注入到多个 GUI 进程"
  - "进程内出现 PAGE_EXECUTE_READWRITE 页且无模块归属"
  - "ETW-TI 出现 KERNEL_THREATINT_TASK_WRITEVM_REMOTE"
  - "回调注册 API 的调用栈顶部不是任何已加载模块"
load_when: "需要在不创建可见远程线程的前提下执行代码、或看到线程池 worker 线程上出现可疑帧时加载，用于选回调 API、判断 CFG/UIPI 会不会拦，并规划检测验证"
---

# CTF Misc - 回调与线程池执行注入

> **适用版本**：Windows 7–Windows 11 24H2（x64 为主，WOW64 差异单列）；CFG 相关结论以 Windows 10 15063+ 默认启用为准
> **最后更新**：2026-12-13
> **覆盖**：回调执行的两种作用域（本进程 / 跨进程）、回调原型与返回值契约、`TpAllocWork` 线程池、Pool Party 的 worker factory 面、CFG/UIPI 边界、ETW-TI 与栈帧检测
> **参考**：Microsoft 线程池 API 与 CFG 文档、SafeBreach Pool Party 研究、ired.team 回调执行笔记、hasherezade/pe-sieve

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

回调注入不是「一种注入」，而是「把地址交给一个迟早会被调用的函数指针」。因此它的遥测特征与 `CreateRemoteThread` 恰好相反：**没有远程线程创建事件，但有远程写内存事件**。Triage 要先分清作用域，再找「谁调用了这个地址」。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 线程 `StartAddress` 是 `ntdll!TppWorkerThread`，但栈回溯里出现私有页返回地址 | 代码运行在线程池 worker 上（`TpAllocWork`/`TpPostWork`） | `!threads` 找该线程，`kb` 看栈；对比 `TppWorkerThread` 到 payload 之间的帧 |
| Sysmon 8 完全没有记录，Sysmon 10 却有高频 `GrantedAccess=0x1F0FFF` | 典型「只写不建线程」：回调/线程池路线 | 记下 `SourceImage`；看它后续是否有 `EnumWindows`/`CertEnum*` 的导入 |
| 同一未签名 DLL 在短时间内被多个 GUI 进程加载 | `SetWindowsHookEx` 全局 hook 的指纹 | Sysmon 7 按 `ImageLoaded` 聚合；`Signed: false` 即高度可疑 |
| 进程新增 `PAGE_EXECUTE_READWRITE` 私有页，且 `GetMappedFileName` 返回空 | payload 页无模块归属（回调落点） | `VMMap`/`!vprot` 复核；`pe-sieve /shellc 1` dump |
| ETW-TI 出现 `KERNEL_THREATINT_TASK_WRITEVM_REMOTE` 而无后续远程线程事件 | 写内存后由目标自身线程「顺手」执行 | 关联同一 `SourceProcessId` 的后续 `PROTECTVM_REMOTE` 或 `QUEUEUSERAPC_REMOTE` |
| 目标进程持有 `TP_WORK`/`TP_TIMER` 类对象但模块列表里没有对应运行时 | 线程池对象被伪造/远程插入 | `!object` 查 `\Sessions\...\BaseNamedObjects` 或内核 `Tp*` 结构 |
| 回调注册 API 的调用栈顶部落在非模块页 | 攻击者自己 hook 了注册函数，或直接用 patch 后的 `EnumWindows` | 用 `RtlCaptureStackBackTrace` 采样，或 ETW 的栈捕获 |
| 进程只有 1 个线程却持续有代码执行 | 复用既有线程（回调/APC）而非创建线程 | `Get-Process | Select Threads`；结合 CPU 时间增量 |
| `GetLastError` 在 `SetWindowsHookEx` 后为 5 | UIPI 拒绝低完整性 → 高完整性 hook | 查两边完整性级别；换同级目标 |

一句判别：**看「谁在跑」而不是「谁被创建」**。回调路线的执行者永远是目标进程里本来就有的线程（主线程、worker、GUI 线程），所以线程计数、`StartAddress`、`CreateRemoteThread` 事件都正常，唯一异常的是「这个线程的栈上出现了不该有的返回地址」。

## 核心知识点

### 回调执行的两种作用域

这是最容易写错的一节：

- **本进程内回调**：`EnumWindows`、`EnumChildWindows`、`EnumPropsExW`、`EnumResourceTypesW`、`EnumFontFamiliesExW`、`CertEnumSystemStore`、`CreateTimerQueueTimer`、`InitOnceExecuteOnce`。这些 API 在**调用者进程**里枚举并回调——`EnumWindows` 枚举的是全屏窗口，但回调函数在本进程执行。因此它们适合「已经在目标进程里、要执行第二段代码但不想建线程」的场景（loader 的第二阶段、shellcode 的自举），**不能**直接用于跨进程注入。
- **跨进程回调**：只有少数机制会让「别人的线程」调用你的地址——`SetWindowsHookEx`（系统把 hook DLL 注入目标并回调）、APC（`NtQueueApcThreadEx`，严格说是 APC 不是回调）、以及线程池对象操纵（Pool Party：往目标的 worker factory 里塞伪造的 `TP_WORK` 或改起始例程）。这三类才是「远程回调注入」。

搞错作用域是最常见的返工原因：在本进程调 `EnumWindows(shellcode, 0)` 只能执行自己，跨进程必须先有写入 + 让对方线程执行的原语。

### 常被借用的回调 API 与参数契约

x64 下前四个参数走 `RCX/RDX/R8/R9`，返回值在 `RAX`。shellcode 不需要关心参数语义，但**必须能容忍参数数量与返回值被检查**：

| API | 回调原型 | 参数个数 | 可控参数 | 返回值语义 |
| --- | --- | --- | --- | --- |
| `EnumWindows` | `BOOL CALLBACK(HWND, LPARAM)` | 2 | 第 2 个（`lParam`，任意 64 位值） | `FALSE` 终止枚举 |
| `EnumChildWindows` | `BOOL CALLBACK(HWND, LPARAM)` | 2 | 第 3 个参数（`lParam`） | `FALSE` 终止 |
| `EnumPropsExW` | `BOOL CALLBACK(HWND, LPCWSTR, HANDLE, ULONG_PTR)` | 4 | 第 4 个 | `FALSE` 终止 |
| `EnumResourceTypesW` | `BOOL CALLBACK(HMODULE, LPWSTR, LONG_PTR)` | 3 | 第 3 个 | `FALSE` 终止 |
| `EnumFontFamiliesExW` | `int CALLBACK(ENUMLOGFONTEX*, NEWTEXTMETRICEX*, DWORD, LPARAM)` | 4 | 第 4 个 | 忽略 |
| `CertEnumSystemStore` | `BOOL CALLBACK(DWORD, void*, void*, void*)` | 4 | 第 2/3 个 | `FALSE` 终止 |
| `CreateTimerQueueTimer` | `VOID CALLBACK(PVOID, BOOLEAN)` | 2 | 第 1 个（`Parameter`） | 无 |
| `TpAllocWork` 的 callback | `VOID CALLBACK(PTP_CALLBACK_INSTANCE, PVOID, PTP_WORK)` | 3 | 第 2 个（`Context`） | 无 |
| `SetWindowsHookExW` | `LRESULT CALLBACK(int, WPARAM, LPARAM)` | 3 | 无（由系统填） | 影响后续消息链 |

实用结论：**参数个数 ≥2 的 API 才适合携带 context**；`EnumResourceTypesW` 的返回值必须是 `TRUE` 才会继续枚举，shellcode 若返回垃圾值会导致枚举提前结束——对「一次性执行」无影响，对「需要被反复调用」的场景要显式 `mov eax, 1; ret`。

### 线程池：TpAllocWork / TpPostWork 与栈特征

本地线程池执行的最小序列（`ntdll` 导出，Win7 起稳定）：

```text
TpAllocPool(&pool, NULL)                       // 可选，NULL 表示默认池
TpAllocWork(&work, WorkCallback, context, NULL)
TpPostWork(work)                               // 入队，worker 线程取走执行
TpReleaseWork(work)
```

Win32 等价物是 `CreateThreadpoolWork` / `SubmitThreadpoolWork` / `CloseThreadpoolWork`。二者的执行线程都是 `ntdll!TppWorkerThread`——这带来一个非常好用的属性：**新线程的起始地址在 ntdll 里**，任何「线程起始地址不在模块内」的规则都失效。

代价是栈：worker 线程执行时会压入 `TppWorkerThread` → `TppWorkCallbackProlog` → `TppExecuteCallbacks` → 你的回调 → payload。EDR 栈回溯时，payload 的返回地址是一个**私有页**，它上下都是合法 ntdll 帧——这是「回调执行」最稳定的检测点，比线程起始地址可靠得多。

版本窗口：`TpAllocWork`/`TpPostWork` 在 Windows 7 到 Windows 11 24H2 上全部可用，**没有被限制的计划**（它是 .NET/Chrome/大量软件的基础设施）。当前状态：**可用**，但要把 payload 放进模块页或做栈伪造才躲得过内存扫描与栈检查。

### Pool Party：跨进程的线程池操纵

跨进程时不能直接调 `TpAllocWork`（那只会作用于本进程）。SafeBreach 2023 的 Pool Party 走的是内核对象：每个进程有一个 worker factory（`NtCreateWorkerFactory` 创建，`EPROCESS->Win32Process` 关联），可以用两个未文档化 API 操作：

- `NtQueryInformationWorkerFactory(handle, class, buf, len, &ret)`：读起始例程、线程计数、队列状态。
- `NtSetInformationWorkerFactory(handle, class, buf, len)`：改起始例程、强制最小线程数（抬 `WorkerFactoryThreadMinimum` 会让内核立刻创建 worker 线程）。

典型两条路线：**改起始例程**（直接让新 worker 线程从 payload 开始跑，等于合法起始地址的远程线程）与**插入伪造 work item**（把在目标进程里构造好的 `TP_WORK` 链进队列，等 worker 取走）。两条都要求先 `WriteProcessMemory` 构造结构体，因此 ETW-TI 的远程写事件仍然会响。

版本窗口：Windows 10 1809–Windows 11 23H2 均公开可复现（Pool Party 原始测试覆盖 Win10 1903–Win11 21H2）；Windows 11 24H2 未见针对性补丁，但 EDR 对 `NtSetInformationWorkerFactory` 的调用已有专门规则。当前状态：**条件可用**。

### 回调地址的模块归属与 CFG 校验

回调能不能跑起来，取决于三个开关：

1. **页可执行**：回调地址必须可执行。`VirtualAlloc(PAGE_EXECUTE_READWRITE)` 最省事，但私有 RWX 页是最响的信号；把 payload 放进签名模块的代码洞（见模块踩踏一文的做法）可以让「页归属」看起来正常。
2. **CFG**：`user32!EnumWindows`、`kernel32!EnumResourceTypesW` 这些系统模块是用 `/guard:cf` 编译的，它们对回调的调用走 `_guard_dispatch_icall`，会校验目标是否在 CFG 位图里。位图在模块加载时按「取过地址的函数」建立，**不包含你新写进去的地址**，于是 fast fail `0xC0000409`。缓解：`SetProcessValidCallTargets(Process, BaseAddress, RegionSize, ...)` 把该页登记（需要目标进程句柄且有 `PROCESS_SET_INFORMATION`），或选调用点未插桩的 API（要实测）。
3. **UIPI/完整性**：跨进程（hook 路线）时，低完整性进程不能把 hook 装进高完整性进程；`SetWindowsHookEx` 返回 `NULL`、`GetLastError() = 5`。这条从 Vista 起就没松过。

补充一个常被误解的点：`SetWindowsHookEx` 的 `WH_KEYBOARD_LL`/`WH_MOUSE_LL` 是低级 hook，回调在**安装者进程**里执行，系统并不会把 DLL 注入别处；只有 `WH_GETMESSAGE`/`WH_CALLWNDPROC`/`WH_CBT` 这类需要 `hMod` 的全局 hook 才会进目标进程，而且必须有一个磁盘上的 DLL 路径。

### Windows 11 上真正变化的三件事

- **CFG 覆盖面扩大**：Windows 11 的系统模块基本全量 `/guard:cf`，回调从「可能被拦」变成「默认被拦」，`SetProcessValidCallTargets` 从可选变成必需（或改用不插桩的调用点）。
- **CET/Shadow Stack 仍是 opt-in**：用户态 shadow stack 到 2026 年仍需应用在清单或 `SetProcessMitigationPolicy` 里显式声明，因此对「直接回调地址」无影响；受影响的只有用 ROP 链构造回调入口的手法（返回地址被 shadow stack 比对）。
- **WDAC / Smart App Control**：对「新出现的未签名模块」更严格，`SetWindowsHookEx` 需要落地的 hook DLL 更容易被 `CodeIntegrity` 3033/3077 拦。Pool Party 属纯用户态，不受 HVCI 影响，但受「远程写内存」遥测影响。

检测分工：Sysmon 7 抓 hook DLL 的多进程加载；Sysmon 10 抓远程写；ETW-TI 抓写/改保护/APC；栈回溯抓「回调帧」；内存扫描抓「无归属可执行页」。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/契约层（回调 API 的作用域、原型与返回值语义是否还成立）｜L2 实现/库层（ntdll 线程池、`NtSetInformationWorkerFactory`、CFG 插桩、UIPI 的具体行为）｜L3 工具/环境层（进程缓解策略、WDAC 与 Smart App Control、Sysmon 与 ETW-TI 配置、CET 开关）｜L4 题型/出题层（题面要你真注入还是判"谁在跑"）；L1 的作用域划分十年未变，L3 的缓解策略每年加一层。
- **L1｜回调的两种作用域**：仍然成立。`EnumWindows`、`EnumChildWindows`、`CertEnumSystemStore`、`CreateTimerQueueTimer`、`InitOnceExecuteOnce` 都在**调用者进程**里回调——`EnumWindows` 枚举全屏窗口但函数在本进程执行，不能用于跨进程；真正跨进程的只有 `SetWindowsHookEx` 全局 hook、APC 与 worker factory 操纵三类，搞错作用域仍是头号返工原因。
- **L1｜回调原型与返回值契约**：仍然成立。x64 前四个参数走 `RCX/RDX/R8/R9`、返回值在 `RAX`；`EnumWindows` 回调返回 `FALSE` 终止枚举，`EnumResourceTypesW` 必须返回 `TRUE` 才继续，`TpAllocWork` 的 callback 是 `VOID(PTP_CALLBACK_INSTANCE, PVOID, PTP_WORK)` 三个参数且第二个可控——这套契约到 Win11 24H2 未改，shellcode 仍要自己 `mov eax,1; ret`。
- **L2｜`TpAllocWork` 与 `TpPostWork`**：仍然成立。`TpAllocPool` → `TpAllocWork` → `TpPostWork` → `TpReleaseWork` 的序列自 Win7 稳定，执行线程起始地址是 `ntdll!TppWorkerThread`，因此"线程起始地址不在模块内"这类规则天然失效；它是 .NET 与 Chrome 的基础设施，2026 年没有被限制的计划。
- **L2｜Pool Party（worker factory 操纵）**：条件可用。`NtQueryInformationWorkerFactory` 读起始例程与线程计数、`NtSetInformationWorkerFactory` 改起始例程或抬 `WorkerFactoryThreadMinimum`，SafeBreach 2023 公开后覆盖 Win10 1903 到 Win11 21H2；24H2 未见针对性补丁，但 EDR 对 `NtSetInformationWorkerFactory` 已有专门规则，且必须先 `WriteProcessMemory` 构造结构体。
- **L2｜CFG 对回调落点的校验**：窗口收窄。Win10 15063 起系统模块默认 `/guard:cf`，Win11 上 `user32`/`kernel32` 基本全量插桩，回调直接落私有页会 fast fail `0xC0000409`；缓解是 `SetProcessValidCallTargets`（需 `PROCESS_SET_INFORMATION`）或把 payload 放进签名模块代码洞，正文"CFG 从可选变必需"的判断成立。
- **L2｜`SetWindowsHookEx` 与 UIPI**：仍然成立。低完整性进程不能把 hook 装进高完整性进程，返回 `NULL` 且 `GetLastError()=5`，这条从 Vista 起未松过；`WH_KEYBOARD_LL`/`WH_MOUSE_LL` 是低级 hook，回调在安装者进程执行、不会把 DLL 注入别处，只有需要 `hMod` 的全局 hook 才进目标进程。
- **L3｜CET 与用户态 Shadow Stack**：条件可用（尚未默认）。到 2026 年用户态 shadow stack 仍需应用在清单或 `SetProcessMitigationPolicy` 里显式声明，因此对"直接把回调地址交给系统 API"无影响；受影响的只有用 ROP 链构造回调入口的手法，返回地址会被 shadow stack 比对。
- **L3｜WDAC 与 Smart App Control**：窗口收窄。Win11 22H2+ 的 SAC 对新出现的未签名模块更严格，`SetWindowsHookEx` 需要落地的 hook DLL 更容易被 CodeIntegrity 3033/3077 拦；Pool Party 属纯用户态、不受 HVCI 影响，但受"远程写内存"遥测影响，两者的失败面完全不同。
- **L3｜Sysmon 7/8/10 与 ETW-TI 的分工**：仍然成立。7 抓 hook DLL 的多进程加载（同一未签名 DLL 进多个 GUI 进程即指纹）、10 抓 `GrantedAccess` 为 `0x1F0FFF` 的远程写、ETW-TI 抓 `KERNEL_THREATINT_TASK_WRITEVM_REMOTE`，"有 10 无 8"是回调路线最稳定的遥测特征，2023 年后未被削弱。
- **L4｜题型**：仍然成立。CTF 里多为"给线程栈或 Sysmon 事件让你判断是回调执行还是 `CreateRemoteThread`"，很少要求真做跨进程注入；判据是线程 `StartAddress` 落在 ntdll 且栈上出现私有页返回地址，而不是有没有新线程。
- **验证**：跑正文 Step 3 的 `callback_probe.py`，确认 `lparam` 原样回传且回调线程号与主线程一致（证明作用域判断正确）；再 `Get-Process -Id $pid | Select -ExpandProperty Threads | Select StartAddress` 看新执行流起始地址是否落在 ntdll，配合 `pe-sieve /shellc 1 /threads` 有无无归属可执行页，三者一致才算当前环境下的结论成立。

## 攻击链与解题流程

### Step 1 确定作用域与目标 API

**目的**：先决定「在本进程执行」还是「在目标进程执行」，这决定了后面所有步骤；选错作用域会白写一遍。

**命令**：

```powershell
# 目标进程的线程与完整性（跨进程路线必须先看这个）
$p = Get-Process -Name explorer | Select-Object -First 1
$p | Select-Object Id, SessionId, @{n='Threads';e={$_.Threads.Count}},
    @{n='StartTime';e={$_.StartTime}}
# 当前会话的完整性级别（低完整性无法向高完整性进程装 hook）
whoami /groups | Select-String -Pattern 'Mandatory Label'
# 目标进程是否启用 CFG / ACG（决定回调能否直接落私有页）
Get-ProcessMitigation -Id $p.Id | Select-String -Pattern 'CFG|DynamicCode|StrictHandle'
```

**失败分支**：`Get-ProcessMitigation` 抛 `Access is denied` 说明连查询权限都没有，跨进程路线直接放弃，改本进程回调（loader 自举）；`Mandatory Label` 显示当前是 `Medium` 而目标是 `High`/`System`，hook 路线一定失败（`SetWindowsHookEx` 返回 5），改同完整性目标。

### Step 2 准备可执行的代码页

**目的**：把「要执行的地址」准备好。本进程用 `VirtualAlloc`，跨进程用 `VirtualAllocEx` + `WriteProcessMemory`。

**命令**：

```powershell
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Cb {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualAlloc(IntPtr a, IntPtr sz, uint t, uint p);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool VirtualFree(IntPtr a, IntPtr sz, uint t);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool VirtualProtect(IntPtr a, IntPtr sz, uint np, out uint old);
}
'@
# 本进程：先 RW 写，再改 RX —— 避免留下 RWX 页（MEM_COMMIT|MEM_RESERVE=0x3000）
$buf = [Cb]::VirtualAlloc([IntPtr]::Zero, [IntPtr]0x1000, 0x3000, 0x04)
# 写入 payload 后：
$old = 0
[Cb]::VirtualProtect($buf, [IntPtr]0x1000, 0x20, [ref]$old) | Out-Null   # PAGE_EXECUTE_READ
```

**失败分支**：`VirtualAlloc` 返回 0 且 `GetLastError()=487`（`ERROR_INVALID_ADDRESS`）说明地址被占，传 `NULL` 让系统选；返回 0 且错误 `5` 且进程开了 ACG，说明动态代码被禁（`STATUS_DYNAMIC_CODE_BLOCKED`），改「写进已有模块页」的路线（模块踩踏）。

### Step 3 校准回调原型与参数

**目的**：确认目标 API 的参数个数、返回值语义、以及 `lParam`/`Context` 能不能带数据；原型不匹配会让 shellcode 读到寄存器垃圾。

**命令**：

```python
# callback_probe.py —— 验证回调在哪个线程、参数怎么传（纯探测，无 payload）
import ctypes, threading
from ctypes import wintypes
user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
seen = []

@WNDENUMPROC
def on_window(hwnd, lparam):
    seen.append((hwnd, lparam, kernel32.GetCurrentThreadId()))
    return len(seen) < 3          # 返回 False 提前终止，验证返回值语义

user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
user32.EnumWindows.restype = wintypes.BOOL
ok = user32.EnumWindows(on_window, 0x41414141)
print("ret=", ok, "main_tid=", kernel32.GetCurrentThreadId())
for h, lp, tid in seen:
    print(f"hwnd={h:#x} lparam={lp:#x} tid={tid} same_thread={tid == kernel32.GetCurrentThreadId()}")
print("期望：lparam 原样回传 0x41414141，tid 与主线程一致，只回调 3 次")
```

**失败分支**：`lparam` 不是 `0x41414141` 说明 `argtypes` 没设对（ctypes 默认按 32 位 int 截断）；回调次数不是 3 说明返回值语义记反了（`TRUE` 才是继续）；若 `EnumWindows` 回调一次都没进，检查是否在无桌面会话（Session 0）里跑。

### Step 4 触发执行（回调 / 线程池两条路线）

**目的**：让地址被调用。本进程用 `TpAllocWork` + `TpPostWork` 最稳；跨进程用 hook 或 worker factory。

**命令**：

```python
# tp_work.py —— 用 ntdll 线程池执行一个只打印线程号的回调（无 payload）
import ctypes
from ctypes import wintypes
ntdll = ctypes.WinDLL("ntdll")
kernel32 = ctypes.WinDLL("kernel32")
WORKCB = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)

@WORKCB
def work_cb(instance, context, work):
    print("work callback tid =", kernel32.GetCurrentThreadId(), "ctx =", hex(context or 0))

ntdll.TpAllocWork.argtypes = [ctypes.POINTER(ctypes.c_void_p), WORKCB,
                              ctypes.c_void_p, ctypes.c_void_p]
ntdll.TpAllocWork.restype = ctypes.c_long
ntdll.TpPostWork.argtypes = [ctypes.c_void_p]
work = ctypes.c_void_p()
st = ntdll.TpAllocWork(ctypes.byref(work), work_cb, ctypes.c_void_p(0xDEADBEEF), None)
print("TpAllocWork status =", hex(st & 0xFFFFFFFF))
ntdll.TpPostWork(work)
print("main tid =", kernel32.GetCurrentThreadId())
import time; time.sleep(1)
print("期望：callback tid 与 main tid 不同，栈顶是 ntdll!TppWorkerThread")
```

**失败分支**：`TpAllocWork` 返回 `0xC000000D`（`STATUS_INVALID_PARAMETER`）说明回调指针被 ctypes 转成了 Python 对象而非函数地址，改用 `ctypes.cast(work_cb, ctypes.c_void_p)`；回调完全不执行说明 `TpPostWork` 的 `work` 句柄被 GC 回收（`c_void_p` 必须保住引用）；跨进程时 `TpAllocWork` 只作用于本进程，必须改用 `NtQuery/SetInformationWorkerFactory`。

### Step 5 验证执行归属与检测面

**目的**：确认「代码跑了」且「遥测留下了什么」——前者验证技术，后者验证隐蔽性。

**命令**：

```powershell
# 线程归属：threadpool worker 的起始地址应在 ntdll
Get-Process -Id $pid | Select-Object -ExpandProperty Threads |
    Select-Object Id, ThreadState, WaitReason, StartAddress, TotalProcessorTime
# 若在调试器里：看栈，payload 帧应夹在 TppWorkerThread 与私有页之间
# !threads  /  ~*kb  /  !stacks 2
# 遥测侧：远程写事件（回调路线必有，远程线程事件不会有）
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=8,10} -MaxEvents 20 |
    Where-Object { $_.Id -eq 10 } | Select-Object TimeCreated, Message
# 内容侧：无归属可执行页
& "$env:TOOLS\pe-sieve64.exe" /pid $pid /shellc 1 /threads
```

**失败分支**：`StartAddress` 为 `0` 说明没有查询权限或线程已退出，用 `Get-Process -Id $pid` 的 `Threads` 换 `System.Diagnostics.ProcessThread.StartAddress` 读；`pe-sieve /threads` 报「suspicious thread」但 `Sysmon` 干净，说明该机器只有内存扫描，回调路线的「无线程创建」优势成立但「无归属页」被抓。

## 常见变体与绕过

1. **`EnumWindows` 本进程回调** → 条件：已有代码执行、要跑第二段 → 差异：最轻，一次 API 调用即可，无写入无新线程；破绽是 `user32` 调用栈 + 私有页回调地址。
2. **`EnumResourceTypesW` / `EnumResourceNamesW` 回调** → 条件：payload 只需执行一次 → 差异：参数少、调用点在 `kernel32`，部分版本上未走 CFG 插桩；返回值必须为 `TRUE` 才会继续枚举。
3. **`CertEnumSystemStore` 家族** → 条件：目标进程加载了 `crypt32.dll` → 差异：`crypt32` 的回调调用点在某些版本上是间接调用但无 CFG 检查（需实测），是绕过 CFG 的常见候选。
4. **`CreateTimerQueueTimer`** → 条件：需要一个「稍后执行」的独立线程 → 差异：系统为定时器队列新建线程，起始地址同样在 ntdll，但有真实线程创建（`NtCreateThreadEx` 内核事件会有）。
5. **`TpAllocWork` + `TpPostWork`** → 条件：进程已加载 ntdll 线程池（所有进程都有） → 差异：复用 worker，零线程创建；`TpAllocWork` 需与 `TpReleaseWork` 配对，否则泄漏 work 对象。
6. **`SetWindowsHookEx` 全局 hook** → 条件：有可落地的签名 DLL、目标同级完整性、目标有消息循环 → 差异：唯一真正跨进程的回调；Sysmon 7 会显示同一 DLL 进入多个进程，指纹极强。
7. **`InitOnceExecuteOnce`** → 条件：需要「只执行一次」的语义 → 差异：回调在首次调用线程上同步执行，连线程池都不涉及；`PINIT_ONCE` 状态被写成已完成后再也无法触发。
8. **VEH + 主动异常** → 条件：能注册 `AddVectoredExceptionHandler` → 差异：无 API 枚举、无任务对象，靠 `RaiseException` 触发；破绽是异常分发路径与 `0xC0000003` 类异常码异常。
9. **`SetUnhandledExceptionFilter` + 崩溃伪造** → 条件：愿意让进程「看起来崩了」 → 差异：回调在未处理异常过滤器里执行，常与反调试组合；进程随后真的退出。
10. **Pool Party（worker factory）** → 条件：有目标进程 `PROCESS_VM_WRITE|PROCESS_VM_READ` → 差异：真正跨进程的线程池执行，`NtSetInformationWorkerFactory` 是全新遥测点。
11. **回调 + 模块踩踏组合** → 条件：目标启用 CFG 或内存扫描严格 → 差异：回调地址落在签名模块的代码洞，页归属与 CFG 位图都更友好。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/版本 |
| --- | --- | --- |
| System Informer | 看线程起始地址、栈、模块归属 | 进程属性 → `Threads`，列选 `Start Address` |
| API Monitor | 观察 `Enum*`/`Cert*` 的调用与回调 | 挂 `user32.dll`/`crypt32.dll` 的 API 组 |
| x64dbg | 手动验证回调时序与寄存器 | 在回调地址下硬件断点，看 `RCX/RDX/R8/R9` |
| WinDbg | 看线程与栈 | `!threads`、`~*kb`、`!stacks 2`、`!address <addr>` |
| pe-sieve | 检测无归属可执行页与可疑线程 | `/pid <pid> /shellc 1 /threads /dmode 3` |
| HollowsHunter | 全机扫可疑线程与回调 | `-r -n 4 --threads --shellcode` |
| Sysmon | 事件 7/8/10 | 10 号看 `GrantedAccess`；8 号看 `StartModule` |
| Process Monitor | 看模块加载与线程创建 | 过滤器 `Operation is Thread Create`、`Load Image` |
| WPR/WPA | 采 ETW 栈 | `wpr -start CPU -start DotNET`，看 `Stack` 列 |
| Volatility 3 | 内存取证复核 | `windows.malfind`、`windows.thrdscan`、`windows.handles` |
| YARA | 静态匹配回调 loader | 规则匹配 `EnumWindows`+`VirtualAlloc` 组合导入 |
| ctypes（Python） | 快速验证回调语义 | 见 Step 3/4 的两段脚本 |

可复制的「回调执行归属」检查脚本（只读进程信息）：

```powershell
# callback-audit.ps1 —— 找出「线程起始地址正常但 CPU 时间持续增长」的进程
# 输入：进程名数组；输出：每个线程的起始地址与 CPU 增量
param([string[]]$Names = @('explorer', 'notepad'))
foreach ($n in $Names) {
    $p = Get-Process -Name $n -ErrorAction SilentlyContinue
    if (-not $p) { continue }
    $before = @{}
    foreach ($t in $p.Threads) { $before[$t.Id] = $t.TotalProcessorTime.TotalMilliseconds }
    Start-Sleep -Seconds 2
    foreach ($t in $p.Threads) {
        $prev = $before[$t.Id]
        if ($null -eq $prev) { continue }
        $delta = $t.TotalProcessorTime.TotalMilliseconds - $prev
        if ($delta -gt 50) {
            [pscustomobject]@{
                Process = $n; Pid = $p.Id; Tid = $t.Id
                StartAddress = ('0x{0:X}' -f $t.StartAddress)
                CpuDeltaMs = [math]::Round($delta, 1)
                State = $t.ThreadState
            }
        }
    }
}
# 判读：StartAddress 落在 ntdll 范围且 CPU 持续增长 => threadpool worker 上跑了活
#       再进 WinDbg 用 !threads + kb 看 worker 帧下方是否有私有页返回地址
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 以为 `EnumWindows` 的回调在「被枚举窗口所属进程」执行 | 注入到 explorer 的代码从未执行，反而在自己进程跑了 | 用 Step 3 的脚本打印 `GetCurrentThreadId()`，与主线程比对 |
| 回调原型参数个数写错 | 回调读到寄存器垃圾，上下文指针无效，崩溃 `0xC0000005` | 对照 `ctypes` 的 `argtypes` 与头文件原型；x64 前 4 参数在 `RCX/RDX/R8/R9` |
| 回调返回 `FALSE` 却期望继续枚举 | 回调只执行一次 | 反汇编回调尾部，确保返回 `TRUE`（`mov eax,1; ret`） |
| 跨进程直接调 `TpAllocWork` | 代码在本进程执行，目标毫无变化 | `Get-Process -Id <target>` 的线程 CPU 无变化；改用 `NtSetInformationWorkerFactory` |
| payload 落在私有 RWX 页 | 执行成功但被内存扫描直接命中 | `pe-sieve /shellc 1`；`VMMap` 看 `Private` + `RWX` |
| 目标启用 CFG 仍直接回调私有页 | 目标 fast fail `0xC0000409`，事件日志有 CFG 违规 | `Get-ProcessMitigation -Id <pid>` 看 `CFG`；改用 `SetProcessValidCallTargets` 或模块代码洞 |
| `SetWindowsHookEx` 返回 NULL 且 `GetLastError()=5` | 低完整性 → 高完整性被 UIPI 拒 | `whoami /groups` 看 `Mandatory Label`；换同级目标 |
| `WH_KEYBOARD_LL` 当成注入手段 | DLL 没进任何目标进程 | Sysmon 7 查 `ImageLoaded`；低级 hook 只在安装者进程执行 |
| `TpAllocWork` 的 `work` 句柄被 GC | 回调不执行，或偶发执行后崩溃 | Python 里保住 `c_void_p` 引用；C 里别放在栈上过早释放 |

## 进阶方向

1. **worker factory 内核结构**：读 `NtCreateWorkerFactory` 与 `NtSetInformationWorkerFactory` 的信息类定义（phnt），搞清 `WorkerFactoryThreadMinimum` 与起始例程的偏移，这是 Pool Party 的根。
2. **CFG 位图与调用点**：用 IDA 看 `user32!EnumWindows` 的内部调用是否走 `_guard_dispatch_icall`，逐个 API 建立「是否插桩」的清单——这直接决定回调路线在开启 CFG 的进程上能不能用。
3. **栈伪造**：回调执行的破绽在栈，不在起始地址；研究 `RtlVirtualUnwind` 与 `UNWIND_INFO`，给回调帧补一个合法的「调用者」，可把 `TppWorkerThread` 之下的私有帧抹掉。
4. **ETW-TI 的写内存语义**：`KERNEL_THREATINT_TASK_WRITEVM_REMOTE` 的字段（`SourceProcessId`、`TargetProcessId`、`BaseAddress`、`Size`）如何与后续回调关联，是 EDR 判定链的核心。

## 参考来源

- [Microsoft Learn — Thread Pool API（`CreateThreadpoolWork`/`SubmitThreadpoolWork`）](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pool-api) （访问于 2026-12-13）
- [Microsoft Learn — Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) （访问于 2026-12-13）
- [Microsoft Learn — SetProcessValidCallTargets](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-setprocessvalidcalltargets) （访问于 2026-12-13）
- [Microsoft Learn — SetWindowsHookExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw) （访问于 2026-12-13）
- [SafeBreach — Pool Party: Thread Pool Injection](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/) （访问于 2026-12-13）
- [ired.team — Shellcode Execution via Callbacks](https://www.ired.team/offensive-security/code-injection-process-injection/shellcode-execution-via-callbacks) （访问于 2026-12-13）
- [hasherezade/pe-sieve — 线程与 shellcode 扫描](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [winsiderss/phnt — 未文档化 NT API 声明](https://github.com/winsiderss/phnt) （访问于 2026-12-13）
