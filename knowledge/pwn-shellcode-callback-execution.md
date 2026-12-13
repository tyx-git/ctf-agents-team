---
title: "CTF Pwn - 回调执行型 Shellcode"
categories: ["pwn"]
topics:
  - "EnumWindows 回调承载执行"
  - "EnumFontFamiliesExW 字体枚举"
  - "CreateTimerQueueTimer 线程池回调"
  - "CertEnumSystemStore 证书存储枚举"
  - "回调签名与参数兼容处理"
  - "回调线程上下文与调用栈"
signals:
  - "调用栈出现 EnumWindows/EnumChildWindows 但进程无对应 UI 行为"
  - "线程起始地址在 ntdll 的 TppWorkerThread 且栈顶帧不在模块内"
  - "进程没有 CreateThread 调用却出现新的执行流"
  - "user32!EnumWindows 之后立刻访问 MEM_PRIVATE 可执行页"
  - "回调地址落在未映射区域，调用栈回溯在 user32 处断裂"
  - "CertEnumSystemStore 出现在无证书操作的进程里"
  - "窗口枚举返回空结果但回调仍被触发多次"
load_when: "需要避免 CreateThread/NtCreateThreadEx 的显式线程创建痕迹、把执行挂到系统回调上时加载；也用于在调试器里解释『线程栈顶是 user32 而 RIP 在匿名页』这种调用栈。"
---

# CTF Pwn - 回调执行型 Shellcode

> **适用版本**：Windows 10 19041–19045 / Windows 11 22621–26100（x64）；Windows Server Core 无桌面会话时多数回调不可用
> **最后更新**：2026-12-13
> **覆盖**：回调原语的注册与触发条件、六个常用回调的签名对照、参数与返回值兼容、线程上下文、调用栈取证、检测侧证据
> **参考**：Microsoft Win32 回调 API 文档、MITRE ATT&CK T1055、PE-sieve 内存扫描实现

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

回调执行的本质是"把自己的地址塞进系统维护的函数指针表，等系统来调"。它不创建线程、不调用 `CreateRemoteThread`，所以 Sysmon 8 与线程创建回调都看不到它——判据必须换成"调用栈"和"谁在调用这个匿名地址"。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 栈顶是 `user32!EnumWindows`，下一帧地址不在任何模块 | 回调指针指向匿名页 | 栈回溯到回调帧，记录 RIP 所在区间的 `Type/Protection` |
| 进程无 `CreateThread` 但执行流变多 | 回调/APC/线程池承载 | 查 `TppWorkerThread` 线程与 `CreateTimerQueueTimer` 调用 |
| 线程起始地址是 `ntdll!TppWorkerThread` | 线程池线程 | 看该线程最近一次回调参数（`rcx`/`rdx` 残留） |
| `EnumWindows` 返回 0 且无窗口 | 当前会话无桌面 | 回调根本没被调用，属失败路径而非成功 |
| `CertEnumSystemStore` 出现在纯计算进程 | 证书枚举被当执行面 | 检查 `crypt32` 调用者与后续可执行页访问 |
| 可执行私有页在 `GetDC`/`EnumFontFamiliesExW` 之后出现 | GDI 回调承载 | 比对调用时间与页创建时间 |
| 同一地址被回调多次（计数 > 1） | 返回值没让枚举停止 | 反汇编回调尾部，看 `eax` 是否为 0 |
| ETW 有 `NtUserBuildHwndList` 但无线程创建事件 | 窗口枚举型 | 保留 ETW 会话，栈帧里找非模块地址 |
| 目标 `SessionId` 为 0，或进程没有桌面与窗口站 | 会话隔离下窗口类回调可能零触发 | `query session` 与 `Get-Process` 的 `SessionId` 属性确认 |

两个补充判据：`EnumWindows` 的回调在**调用者线程**同步执行，所以 `GetCurrentThreadId` 前后一致；`CreateTimerQueueTimer` 的回调在**线程池线程**执行，`GetCurrentThreadId` 与调用者不同，且线程名是 `TppWorkerThread`。这两条能直接把"谁在承载执行"区分开。

## 核心知识点

### 4.1 回调原语的共同结构

所有回调执行都遵循同一个三段式：先用一个 API 注册函数指针，由系统在内部时机调用，调用发生在系统自己的代码路径上。差异只在"触发条件"和"线程上下文"。

| 原语 | 所在模块 | 触发条件 | 执行线程 |
| --- | --- | --- | --- |
| `EnumWindows` | `user32.dll` | 当前桌面至少有一个顶层窗口 | 调用者线程（同步） |
| `EnumChildWindows` | `user32.dll` | 给定父窗口有子窗口 | 调用者线程 |
| `EnumFontFamiliesExW` | `gdi32.dll` | 系统安装了至少一种字体（几乎必然） | 调用者线程 |
| `CreateTimerQueueTimer` | `kernel32.dll` | 定时器到期（可设 0 立即触发） | 线程池 `TppWorkerThread` |
| `CertEnumSystemStore` | `crypt32.dll` | 至少存在一个系统证书存储（几乎必然） | 调用者线程 |
| `EnumDesktopsW` | `user32.dll` | 窗口站存在桌面对象 | 调用者线程 |
| `EnumResourceTypesExW` | `kernel32.dll` | 给定模块有资源 | 调用者线程 |

选择依据很直接：目标进程如果有窗口（GUI 程序、浏览器），`EnumWindows` 最自然；如果没有窗口（服务、后台进程），用 `EnumFontFamiliesExW` 或 `CertEnumSystemStore`；如果要在线程池上下文里跑、让栈帧看起来像正常异步工作，用 `CreateTimerQueueTimer`。

### 4.2 回调签名对照：寄存器里到底是什么

x64 下前四个参数走 `rcx`/`rdx`/`r8`/`r9`，第 5 个起压栈。shellcode 作为回调被调用时，这些寄存器里是系统塞的值，绝不能假设它们是自己的参数。

| 回调 | 原型（x64 寄存器） | 返回值语义 |
| --- | --- | --- |
| `EnumWindowsProc` | `BOOL(HWND rcx, LPARAM rdx)` | `TRUE` 继续，`FALSE` 停止 |
| `EnumChildProc` | `BOOL(HWND rcx, LPARAM rdx)` | 同上 |
| `EnumFontFamExProc` | `int(LOGFONT* rcx, TEXTMETRIC* rdx, DWORD r8d, LPARAM r9)` | 非 0 继续，0 停止 |
| `WaitOrTimerCallback` | `VOID(PVOID rcx, BOOLEAN dl)` | 无返回值 |
| `CertEnumSystemStoreCallback` | `BOOL(void* rcx, DWORD rdx, void* r8, void* r9, void* [rsp+0x20])` | `TRUE` 继续 |
| `EnumResTypeProc` | `BOOL(HMODULE rcx, LPTSTR rdx, LPARAM r8)` | `TRUE` 继续 |

参数兼容的处理原则是"保存但不使用"：入口先 `push rcx; push rdx; push r8; push r9`，需要时再从栈上取；不需要时直接覆盖也无妨，因为它们都是 volatile 寄存器，系统不指望回调保留。

真正必须遵守的是**非易失寄存器**（callee-saved）：`rbx`、`rbp`、`rdi`、`rsi`、`r12`–`r15`，以及 x64 新增的 `xmm6`–`xmm15`。回调是被 `call` 进来的，返回后系统代码继续使用这些寄存器，任何破坏都会在"shellcode 执行完、看似成功"之后崩在 user32 内部，报 `0xC0000005` 而 RIP 完全无关。

```asm
; 回调入口的标准包装：保存非易失寄存器，执行，恢复，返回
BITS 64
callback_entry:
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    sub  rsp, 0x28            ; 阴影空间 + 对齐
    ; ---- 真正的载荷 ----
    ...
    ; ---- 返回 ----
    add  rsp, 0x28
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbp
    pop  rbx
    xor  eax, eax             ; 0 = 停止枚举，保证只执行一次
    ret
```

### 4.3 返回值：只执行一次的关键

`EnumWindows` 的回调返回值是 `BOOL`：返回 `TRUE` 会继续枚举下一个窗口；一台开了浏览器的机器上顶层窗口可能有几十个，shellcode 就跑几十次。如果 shellcode 每次都 `VirtualAlloc` + 起线程，几十个线程瞬间把进程打爆——这是回调执行最常见的翻车方式。

`EnumFontFamiliesExW` 返回 0 停止，返回非 0 继续，系统字体通常 100+ 个，同样会重复执行。`CreateTimerQueueTimer` 的 `WaitOrTimerCallback` 无返回值，但定时器默认周期 0 表示只触发一次（`DueTime` 非 0、`Period` 为 0）。

想要"只执行一次"有三种做法：在内存里放一个标志位（第一次进入置位，后续直接返回 0），或者干脆让回调永远返回 0（枚举在第一次后就停），或者把 `Period` 设为 0。标志位最稳，但要求回调能拿到可写内存——匿名页本身就是可写的，把标志放在回调代码尾部即可。

### 4.4 线程上下文与栈的可写性

回调执行在哪个线程，决定了它能用多大的栈、能否调用需要消息循环的 API。

- **调用者线程**（`EnumWindows`/`EnumFontFamiliesExW`/`CertEnumSystemStore`/`EnumDesktopsW`）：栈就是发起枚举的线程的栈，`rsp` 附近是 user32/gdi32/crypt32 的帧，可写但空间有限；此时调 `Sleep`/阻塞 IO 会把整个枚举卡住。
- **线程池线程**（`CreateTimerQueueTimer`）：栈由线程池预分配，典型 1 MiB 保留；此时线程是 `TppWorkerThread`，栈上没有调用方的帧，反而更像"正常异步任务"。
- **APC**（`QueueUserAPC`）：在目标线程下一次可警报等待（`SleepEx`/`WaitForSingleObjectEx`/`MsgWaitForMultipleObjectsEx`）时执行，线程上下文是目标线程。
- **VEH**（`AddVectoredExceptionHandler`）：在异常发生的线程上执行，需要先制造一次异常。

`SetWindowsHookEx` 常被误列进"回调执行"清单：全局钩子必须提供一个 DLL 路径供系统注入到其他进程，`WH_KEYBOARD_LL`/`WH_MOUSE_LL` 这类低级钩子虽然可以在本进程安装，但回调依赖消息循环（`GetMessage`/`PeekMessage`），而 shellcode 场景通常没有消息泵，装完钩子也不会被调用。结论：`SetWindowsHookEx` 不适合作为 shellcode 的执行面。

栈对齐在回调里同样致命：`call` 进入时 `rsp % 16 == 8`，如果 shellcode 里直接 `call` 一个 Win32 函数而不调整，被调函数里的 `movaps` 会崩。用 4.2 的 `sub rsp, 0x28` 模板即可，`0x28` = 0x20 阴影 + 8 字节对齐修正。

### 4.5 注册序列：从 `GetProcAddress` 到回调触发

以 `EnumFontFamiliesExW` 为例，完整序列是"取 DC → 填 `LOGFONTW` → 传回调地址"。`LOGFONTW` 是 92 字节的结构体（`lfHeight` 在 0x00、`lfCharSet` 在 0x17、`lfFaceName` 在 0x1C），必须把 `lfCharSet` 设为 `DEFAULT_CHARSET`（1），否则枚举可能返回空。

```c
// 注册序列（省略错误检查），sc 是 shellcode 基址
HDC dc = GetDC(NULL);                       // 屏幕 DC，几乎不会失败
LOGFONTW lf = {0};
lf.lfCharSet = DEFAULT_CHARSET;             // 1，否则可能枚举不到
EnumFontFamiliesExW(dc, &lf, (FONTENUMPROCW)sc, 0, 0);  // 第 4 参 lParam 会进 r9
ReleaseDC(NULL, dc);
```

`EnumWindows` 更简单：`EnumWindows((WNDENUMPROC)sc, 0)`，`lParam` 会进 `rdx`。若当前桌面没有任何顶层窗口（Session 0、Server Core、刚启动的容器），回调**一次都不会被调用**，且 `EnumWindows` 仍返回 `TRUE`——"没有报错"不等于"执行了"。

`CreateTimerQueueTimer` 的注册序列是 `CreateTimerQueueTimer(&h, NULL, cb, param, 0, 0, WT_EXECUTEINTIMERTHREAD)`：`DueTime=0` 表示尽快触发，`Period=0` 表示不重复，`Flags` 里的 `WT_EXECUTEINTIMERTHREAD (0x20)` 要求在线程池的定时器线程里执行。

### 4.6 检测侧：调用栈才是主战场

回调执行不留线程创建事件，但留下了一条非常显眼的证据链：**一个不在任何模块内的地址被系统代码 `call` 了**。

| 证据 | 采集方式 | 为什么有效 |
| --- | --- | --- |
| 调用栈含非模块帧 | 栈回溯（ETW stack walk / EDR 的 call stack 采集） | 正常回调一定指向已加载模块的代码段 |
| 帧地址落在 `MEM_PRIVATE` + 可执行页 | `VirtualQuery` 枚举 | 匿名可执行页是核心特征 |
| `TppWorkerThread` 线程的栈顶是匿名帧 | 线程枚举 + 栈回溯 | 线程池回调的正常帧应在 ntdll/kernel32 |
| 无线程创建但出现新执行流 | `PsSetCreateThreadNotifyRoutine` 无事件 | 与"有回调帧"组合即高置信 |
| `NtUserBuildHwndList` 调用后出现匿名页访问 | ETW / user32 埋点 | 窗口枚举型回调用得到 |
| 内存页 `MZ` 头在私有区 | PE-sieve `/dm` | 反射加载 + 回调组合 |

Sysmon 在这里几乎帮不上忙：事件 8 只对应 `CreateRemoteThread`，回调执行不经过它；事件 10 是 `ProcessAccess`，只在跨进程注入时出现。真正有用的是 EDR 的调用栈遥测与内核 ETW 的栈采样，或者手工在调试器里对可疑线程做 `k`/`bt`。

还有一条反直觉的检测点：回调执行通常发生在**已有线程**上，所以线程的 CPU 时间会突增而线程数不变。基于"线程 CPU 时间分布"的启发式（如某些 EDR 的 masquerading 评分）能抓到这种"凭空多出来的计算"。

## 攻击链与解题流程

### Step 1 选回调原语

**目的**：根据目标进程有没有窗口、有没有消息循环、会话是不是 Session 0，选一个必然会被触发的回调。

**命令**：

```powershell
# 看目标进程有没有顶层窗口、会话 ID、是否 GUI 子系统
Get-Process -Id <pid> | Select-Object Id,SessionId,MainWindowHandle,MainWindowTitle
# 看会话与桌面（0 表示服务会话，EnumWindows 基本空）
query session
```

**失败分支**：`MainWindowHandle` 为 0 且 `SessionId` 为 0 → `EnumWindows` 不会触发，改用 `EnumFontFamiliesExW` 或 `CertEnumSystemStore`；进程是控制台程序且无 GDI 初始化 → 优先 `CertEnumSystemStore`（`crypt32` 在几乎所有进程里都可加载）。

### Step 2 写回调适配包装

**目的**：让 shellcode 符合 `BOOL(int...)` 签名，保存非易失寄存器并保证只执行一次。

**命令**：

```bash
nasm -f bin -o cb.bin callback.asm
objdump -D -b binary -m i386:x86-64 -M intel cb.bin | head -25
python3 -c "d=open('cb.bin','rb').read(); print(len(d),'bytes', d[:8].hex())"
```

**失败分支**：反汇编里 `push`/`pop` 数量不配对 → 返回时 `rsp` 错位，系统崩溃在 `ret` 之后；`xor eax,eax` 缺失 → 枚举重复执行；出现 `mov [rsp+...]` 写到阴影空间之外 → 检查 `sub rsp` 的数值是否与压栈数量匹配。

### Step 3 本地验证回调被调用

**目的**：在可控进程里确认回调真的进来了、进来了几次、在哪个线程。

**命令**：

```python
import ctypes
from ctypes import wintypes
u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)
CB = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
calls, tids = [], []
def proc(hwnd, lparam):
    calls.append(hwnd); tids.append(k.GetCurrentThreadId())
    return len(calls) < 3          # 返回 False 停止枚举
u.EnumWindows(CB(proc), 0)
print("calls=%d caller_tid=%d cb_tids=%s" % (len(calls), k.GetCurrentThreadId(), set(tids)))
```

**失败分支**：`calls=0` → 当前会话没有顶层窗口（或 Python 跑在 Session 0），换 `EnumFontFamiliesExW`；`cb_tids` 与 `caller_tid` 不一致 → 说明用错了原语（`EnumWindows` 应同步同线程）；`TypeError: expected ...` → `WINFUNCTYPE` 的签名与 API 不匹配，`LPARAM` 在 64 位下是 `c_longlong`。

### Step 4 注入并确认线程上下文与执行次数

**目的**：确认回调在目标进程里被调用了几次、落在哪个线程、执行后是否崩。

**命令**：

```powershell
# 用调试器附加后，在 system 断点/回调 API 上下断，观察返回时的 rsp
cdb -p <pid> -c "bp user32!EnumWindows; g; k; dd rsp L8; q"
```

**失败分支**：`Couldn't resolve error at 'user32!EnumWindows'` → 该 API 是转发导出，改断 `win32u!NtUserBuildHwndList`；断点命中但回调没进 → 检查 `EnumWindows` 的第一个参数是否真的是可执行地址（`sc` 是否被 ASLR 挪过）；回调进了一次就崩 → 返回 `eax` 非 0 导致后续帧被破坏，或非易失寄存器未保存。

### Step 5 检测侧复核

**目的**：采集"非模块帧"证据，确认这套执行面在目标机上会不会被发现。

**命令**：

```powershell
# 用 ETW 采栈（管理员），然后查 Sysmon 有没有 8/10
wpr -start GeneralProfile -filemode
Start-Sleep -Seconds 5
wpr -stop trace.etl
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 20 |
  Where-Object Id -in 8,10 | Format-Table TimeCreated,Id -AutoSize
```

**失败分支**：`wpr` 报 `The specified file is already in use` → 先 `wpr -cancel`；没有 8/10 事件属正常（回调不产生），此时应转向 EDR 的栈遥测或手工 `cdb -p` 做 `~*k` 全线程栈。

## 常见变体与绕过

1. **`EnumWindows`**：最省事，回调同步在当前线程。适用条件是有顶层窗口；差异是枚举次数 = 窗口数，必须靠返回值限流。
2. **`EnumChildWindows`**：需要先拿到一个父窗口句柄（`FindWindowW`/`GetForegroundWindow`）。差异是回调次数等于子控件数，浏览器进程里可能上千次。
3. **`EnumFontFamiliesExW`**：不依赖窗口，只依赖 GDI。差异是需要 `GetDC`，且在无字体缓存的服务进程里可能只回调几次。
4. **`CreateTimerQueueTimer`**：回调在线程池 `TppWorkerThread`，无窗口要求。差异是线程创建由线程池完成，`PsSetCreateThreadNotifyRoutine` 看到的是 ntdll 的线程，栈顶反而更"干净"。
5. **`CertEnumSystemStore`**：`crypt32` 解决"目标进程没有 user32"的问题。差异是回调次数少（本机存储约 10 个），适合"只执行一次"。
6. **`EnumDesktopsW`**：枚举窗口站里的桌面，回调次数等于桌面数。差异是账户权限不足时窗口站不可枚举，返回 `ERROR_ACCESS_DENIED`。
7. **`EnumResourceTypesExW`**：需要传入一个带资源的模块句柄（`GetModuleHandleW(NULL)`），回调次数等于资源类型数。差异是对"无资源"的进程直接零回调。
8. **`QueueUserAPC`**：不注册回调表，直接往目标线程挂 APC。差异是目标线程必须进入可警报等待，且 `NtQueueApcThread` 本身是可监控的。
9. **`AddVectoredExceptionHandler`**：注册一个异常处理函数，再主动 `int3`/空指针触发。差异是需要制造异常，`0xC0000005` 会被 EDR 的异常监控记录。
10. **线程池 `SubmitThreadpoolWork`**：把 shellcode 包成 `TP_WORK` 的回调，由线程池调度。差异是比定时器更"正常"，但 `NtCreateThreadEx` 仍是线程池内部调用。

## 工具与脚本模板

- **x64dbg**：断在回调 API，`k` 看栈帧；`bp user32!EnumWindows` 后单步进回调。
- **WinDbg / cdb**：`~*k` 全线程栈，`!thread` 看起始地址，`!teb` 看栈范围。
- **Process Hacker / System Informer**：线程页看 `StartAddress`，内存页看 `Type/Protection`。
- **API Monitor**：抓 `EnumWindows`/`EnumFontFamiliesExW` 的参数（回调地址一目了然）。
- **Sysmon 15+**：确认 8/10 事件缺失（这本身就是证据）。
- **wpr / ETW**：`wpr -start GeneralProfile`，离线分析栈采样。
- **PE-sieve**：`/dm` 报 `unmapped` 可执行区，配合回调帧定位。
- **capa**：识别 "execute shellcode" 与 "enumerate windows" 的组合。
- **Ghidra / IDA**：反汇编 `user32!EnumWindows` 看它如何 `call [rsp+...]`。
- **dumpbin**：`/imports` 看目标进程是否导入 `user32`/`gdi32`/`crypt32`，判断哪些原语可用。
- **ctypes**：`WINFUNCTYPE` 快速验证回调签名与线程上下文。
- **Detect It Easy**：看样本是否有回调表相关的导入（`EnumWindows` 等）。

回调上下文验证脚本（Python 3，对比三种原语的执行线程）：

```python
#!/usr/bin/env python3
# 用途：验证 EnumWindows 与 CreateTimerQueueTimer 的回调在哪个线程执行
# 输入：无
# 输出：每次回调的 tid、调用者 tid、是否同线程
import ctypes, threading
from ctypes import wintypes

u = ctypes.WinDLL("user32", use_last_error=True)
k = ctypes.WinDLL("kernel32", use_last_error=True)
caller = k.GetCurrentThreadId()

# --- 1) 窗口枚举：同步、调用者线程 ---
CB = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
seen = []
def on_window(hwnd, lparam):
    seen.append((k.GetCurrentThreadId(), hwnd))
    return len(seen) < 3              # False 停止
u.EnumWindows(CB(on_window), 0)
print("EnumWindows: caller=%d cb_tids=%s same=%s" %
      (caller, sorted({t for t, _ in seen}), all(t == caller for t, _ in seen)))

# --- 2) 定时器队列：异步、线程池线程 ---
TIMER_CB = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, wintypes.BOOLEAN)
done = threading.Event()
pool_tid = []
def on_timer(param, fired):
    pool_tid.append(k.GetCurrentThreadId())
    done.set()
h = ctypes.c_void_p()
# DueTime=0 立即，Period=0 不重复，0x20=WT_EXECUTEINTIMERTHREAD
k.CreateTimerQueueTimer(ctypes.byref(h), None, TIMER_CB(on_timer), None, 0, 0, 0x20)
done.wait(2.0)
print("TimerQueue : caller=%d cb_tids=%s same=%s" %
      (caller, pool_tid, (pool_tid[0] == caller) if pool_tid else "no-call"))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 回调返回值非 0 | shellcode 被执行 N 次，进程线程/句柄暴涨 | 在回调首字节下断，数命中次数；或让尾部 `xor eax,eax` |
| 未保存非易失寄存器 | 执行"成功"后崩在 user32 内部，RIP 无关 | `k` 回溯看崩溃帧是否在 `user32`，检查 `rbx/rbp/rsi/rdi` |
| 假设 `rcx` 是自己的参数 | 行为随机，指针指向 HWND 之类的值 | 回调入口先 dump 四个寄存器，与文档签名比对 |
| 会话 0 用 `EnumWindows` | 零回调且 API 返回成功 | `Get-Process` 看 `SessionId`；改用 `CertEnumSystemStore` |
| 栈未对齐就 `call` | 崩在 `movaps`，RIP 在 `memcpy` 内 | `rsp & 0xF` 在 `call` 前必须为 0 |
| 在回调里阻塞 | 枚举卡住，`EnumWindows` 不返回 | 看调用者线程栈是否停在回调里；改为异步/线程池 |
| `SetWindowsHookEx` 已装但无消息循环 | 钩子装了却永不触发 | 检查线程是否调用 `GetMessage`/`PeekMessage` |
| `LOGFONTW.lfCharSet` 为 0 | `EnumFontFamiliesExW` 回调零次 | 把 0x17 偏移的字节改成 1（`DEFAULT_CHARSET`） |

## 进阶方向

1. **调用栈伪造**：把回调帧伪装成合法模块（`jmp rbx` gadget、栈帧复制），读 "call stack spoofing" 的公开实现（如 SilentMoonwalk 一类），理解 EDR 的栈回溯为何会失效。
2. **线程池载体**：`SubmitThreadpoolWork`/`CreateThreadpoolWait` 与 `TppWorkerThread` 的调度模型，读 `ntdll` 的 `TppWorkerThread` 反汇编。
3. **user32 内部路径**：`EnumWindows` → `NtUserBuildHwndList` → 回调 `call` 的具体指令序列，理解为什么栈帧会断在 user32。
4. **跨会话限制**：Session 0 隔离、窗口站/桌面权限，读 `WinSta0` 与 `OpenWindowStation` 的访问控制。
5. **替代执行面**：`FlsAlloc` 回调、`AddVectoredExceptionHandler`、ETW 回调（`EtwRegister`）等不经过线程创建的执行路径。

## 参考来源

- [Microsoft — EnumWindows 函数文档（回调签名与返回值）](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-enumwindows) （访问于 2026-12-13）
- [Microsoft — EnumFontFamiliesExW](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-enumfontfamiliesexw) （访问于 2026-12-13）
- [Microsoft — CreateTimerQueueTimer](https://learn.microsoft.com/en-us/windows/win32/api/threadpoollegacyapiset/nf-threadpoollegacyapiset-createtimerqueuetimer) （访问于 2026-12-13）
- [Microsoft — CertEnumSystemStore](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certenumsystemstore) （访问于 2026-12-13）
- [Microsoft — SetWindowsHookExW（全局钩子与 DLL 注入）](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw) （访问于 2026-12-13）
- [MITRE ATT&CK — T1055 Process Injection](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-13）
- [hasherezade/pe-sieve — 匿名可执行页检测](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
- [Microsoft — 线程池 API 概览（TppWorkerThread 语义）](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pools) （访问于 2026-12-13）
