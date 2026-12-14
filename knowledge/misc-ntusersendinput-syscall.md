---
title: CTF Misc - NtUserSendInput 直接系统调用注入
categories: ["misc"]
topics: ["win32k", "syscall", "sendinput", "uipi", "etw"]
signals:
  - 进程映像导入表里没有 user32.dll / win32u.dll，却出现输入行为
  - 线程在非模块内存（堆或匿名映射）里执行 syscall 指令
  - Microsoft-Windows-Win32k 提供程序出现输入相关事件，调用者地址不在系统模块内
  - 目标机装有挂钩 user32!SendInput 的 EDR，输入仍然投递成功
  - 事件链上无 SetForegroundWindow 调用，但目标窗口收到按键
  - 进程为 Medium 完整性，却向 Elevated 窗口投递输入成功
  - 服务会话（session 0）里的进程出现输入注入痕迹
  - 同一投递序列只出现在 win32k 侧日志，用户态 API 监控完全空白
load_when: '当怀疑输入注入绕过了用户态 API 钩子、需要判断 win32k 系统调用号是否被手工解析，或 CTF 给出 IAT 与输入证据矛盾时加载本文。'
---

# CTF Misc - NtUserSendInput 直接系统调用注入

> **适用版本**：Windows 10 全系至 Windows 11 25H2、Server 2016 至 2025；`win32u.dll` 的用户态桩形态自 Windows 10 起稳定，系统调用号随 build 变化。
> **最后更新**：2026-12-14
> **覆盖**：`SendInput` → `win32u!NtUserSendInput` → `win32kfull.sys` 的调用链、系统调用号的运行时解析、输入队列与桌面限制、UIPI 与会话隔离、以及只看用户态 API 会漏掉的取证位。
> **参考**：Microsoft Learn 的 `SendInput`/`INPUT` 文档、Win32k 提供程序的 ETW 实践，以及公开的 win32u 桩解析与原子系统调用工具集。
> **边界**：首篇。本文讲「解析号 + 自己发 syscall」这一层；完整的内核驱动级输入注入与 HID 设备仿真不在本文范围。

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

1. **导入表为空**：`dumpbin /imports`（或 PE-bear）显示映像没有 `user32.dll`、没有 `win32u.dll` 导入，但行为上确实投递了输入——这是本条链最硬的静态特征。
2. **非模块内存里的 syscall**：调用栈上 `syscall` 指令的返回地址落在堆、匿名映射或自映射区，而不是 `win32u.dll`/`ntdll.dll` 的代码段。
3. **Win32k 事件有、API 监控无**：`Microsoft-Windows-Win32k` 相关事件记录到输入调用，而 API Monitor/EDR 的用户态钩子（挂在 `user32!SendInput` 上）没有任何记录。
4. **钩子失效**：机器上确认存在 `SendInput` 的内联钩子（`user32!SendInput` 首字节为 `E9`/`FF 25`），输入却照样到达目标窗口。
5. **缺少前置 API**：常规注入要 `SetForegroundWindow`/`AttachThreadInput` 把窗口提到前台，事件链里两者都缺失，却仍收到按键。
6. **完整性级别矛盾**：发送方是 Medium IL，目标窗口属 Elevated 进程，`SendInput` 路径却成功了（普通路径会被 UIPI 丢弃）。
7. **会话错位**：注入痕迹出现在 session 0 的服务进程上，而输入实际到达的是交互会话的窗口。
8. **线程行为异常**：某线程 `StartAddress` 在非模块内存、`WaitReason` 为 `UserRequest`，且生命周期极短（投递一次输入就退出）。
9. **ETW 调用者字段**：Win32k 提供程序事件里的调用者/回栈指向未签名模块或空洞地址，与事件里的进程 ID 对得上。
10. **无键盘驱动事件**：目标窗口收到字符，但系统没有对应的硬件键盘中断/驱动层记录（说明输入来自用户态注入而非物理设备）。

## 核心知识点

### 调用链：SendInput 之下是 win32k 系统调用

用户态看到的 `user32!SendInput` 只是一层薄壳，实际路径是：

```
user32!SendInput
  └─> win32u!NtUserSendInput        （win32u.dll 里的用户态桩，含 syscall 指令）
        └─> syscall  ──> win32kfull.sys!NtUserSendInput   （内核态实现）
              └─> 输入队列（Raw Input Thread / RIT）→ 前台窗口消息队列
```

要点：

- **`win32u.dll` 是导出 `NtUser*` 桩的模块**，桩的固定形态是 `mov r10, rcx` + `mov eax, <SSN>` + `syscall` + `ret`（x64）。前 4 字节是稳定的，第 5–8 字节就是系统调用号。
- **`user32!SendInput` 本身可能只是转发**（或内联了 `win32u` 的桩），所以 hook 点有两个：`user32!SendInput` 与 `win32u!NtUserSendInput`。只挂前者，后者直接调用就绕过了。
- **系统调用号随 build 变化**：硬编码某个 Windows 版本的号，换 build 后大概率命中另一个服务函数（参数语义不同，轻则返回错误，重则内核侧异常）。这就是「必须运行时解析」的原因。
- **号里带表标识位**：x64 上 `eax` 的低位是服务函数号，高位区间还参与选择服务表（win32k 表与 ntdll 表不是同一张）。解析时只取有效位，别把整个立即数当序号。

### 系统调用号的运行时解析

三条常规路线，可靠性递减：

1. **读桩字节**：`GetProcAddress(win32u, "NtUserSendInput")` 拿到桩地址，直接读第 5–8 字节的 `imm32`。最稳，不依赖调试器，不受 ASLR 影响（桩内部是相对调用，读的是当前进程的真实地址）。
2. **反汇编搜索**：在 `win32u.dll` 的 `.text` 里找 `mov r10, rcx` 模式并按导出表顺序对齐，适合桩被打乱或需要批量取号。
3. **硬编码偏移**：从一个已知 build 抄号。**只在完全确定目标 build 时可用**，跨版本必错——这是 CTF 里最常见的翻车点。

号拿到之后还需要一个执行入口：调用桩内部「跳过前 5 字节」的地址（`mov eax` 之后的位置），或者在自建的可执行内存里放 `mov r10, rcx; mov eax, ssn; syscall; ret`。后者不需要 `win32u` 的导入，因此**导入表是干净的**——这也是检测侧唯一能抓的静态线索。

### 输入队列与桌面限制

`NtUserSendInput` 的语义是「把事件插到**调用线程所在桌面的输入队列**」，不是「直接塞给某个窗口」：

- 事件按顺序插到输入流，由 RIT 分发给当时的**前台窗口**。想把按键送到指定窗口，得先让它在前台（`SetForegroundWindow`/`AttachThreadInput`），或改用 `PostMessage(WM_KEYDOWN)` 之类的窗口消息路径（不经输入队列，很多目标不认）。
- **桌面对不上就静默失败**：服务进程常在 `Service-0x0-...\Default` 或不可见桌面，投递进去没有 UI 消费。要投到交互桌面，先用 `OpenInputDesktop` 拿句柄再 `SetThreadDesktop`。
- **会话隔离**：session 0 与用户会话的窗口站/桌面不共享，跨会话必须先把代码放进目标会话（`CreateProcessAsUser` 等在目标会话起进程），不是换一个 syscall 号能解决的。
- **UIPI 仍然生效**：`NtUserSendInput` 走的是同一条 win32k 输入路径，完整性级别检查在内核侧，绕用户态钩子**不等于**绕 UIPI。Medium 发 Elevated 依旧被丢，除非发送方带 UIAccess 或目标降级。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 `win32u!NtUser*` 桩形态 | 仍然成立 | Windows 10 1507 至 Windows 11 25H2 都是 `mov r10, rcx` + `mov eax, imm32` + `syscall`；Server 2016–2025 同构 |
| L2 运行时读号 | 仍然成立 | 读桩字节不依赖符号与调试器，2023–2026 无变化 |
| L3 硬编码号 | 已失效 | 每个功能更新都可能重排；跨 build 复用等于随机调用 |
| L4 绕过用户态钩子 | 条件可用 | 只挂 `user32!SendInput` 的 EDR 会被直达桩或自建 syscall 绕过；但 2024 年后主流 EDR 已增加 win32k 侧回调与回栈校验 |
| L5 跨完整性输入 | 窗口收窄 | UIPI 判定在内核，与调用方式无关；只有 UIAccess 或目标降级才通 |
| L6 跨会话输入 | 仅历史题 | session 0 隔离自 Vista 起就有，靠号或桩都越不过去，必须先换会话 |

判读顺序：先看**会话与桌面**（能不能投到有 UI 的地方），再看**完整性级别**（UIPI 会不会丢），最后才谈钩子绕过。顺序颠倒会得出「技术有效但现场无效」的错误结论。

### 取证面：用户态钩子看不见什么

- **用户态 API 监控的盲区**：只挂 `user32!SendInput` 的方案，对「直达 `win32u` 桩」和「自建 syscall」都无效；两者都不会进入被挂钩的函数体。
- **ETW 的 Win32k 提供程序**：`Microsoft-Windows-Win32k`（Win32kTraceLogging）在输入关键字下记录 `NtUserSendInput` 相关事件，字段含进程/线程标识与调用者信息，可结合回栈定位模块；**字段名、是否默认开启、通道名以版本窗口为准**，取证时先枚举可用提供程序再假设。
- **回栈校验**：内核侧可检查 `syscall` 的返回地址是否落在 `win32u.dll` 的合法区间；落在堆/匿名映射即为异常。这是比 IAT 更可靠的判据。
- **导入表与字符串**：无 `user32`/`win32u` 导入 + 出现 `NtUserSendInput` 字符串或 `mov r10, rcx` 字节模式，是最强的静态组合。
- **进程/线程行为**：短命线程、非模块 `StartAddress`、`WaitReason` 为 `UserRequest`，配合 `NtUserSendInput` 的时间点。

## 攻击链与解题流程

### Step 1 只读侦察：会话、桌面与完整性级别

**目的**：先确认「输入能投到哪」，避免在错误的会话/桌面上做无效注入。

**命令**：

```powershell
# 只读：会话与进程归属
query session 2>&1
Get-Process -Name explorer,winlogon -ErrorAction SilentlyContinue |
  Select-Object Id, ProcessName, SessionId, Path
# 只读：目标进程的令牌完整性（需要脚本，见工具第 12 项）
python win32k_probe.py --pid (Get-Process notepad).Id
```

**失败分支**：

- `query session` 报 `Error 5`（拒绝访问）：非管理员读不到全部会话，改用 `Get-Process | Select SessionId` 聚合。
- 目标进程 `SessionId=0`：服务会话，没有可投递的交互桌面，此路不通，需先换会话。
- 令牌完整性读不到（`GetTokenInformation` 返回 `ERROR_ACCESS_DENIED`，5）：换 `PROCESS_QUERY_LIMITED_INFORMATION` 打开再试。

### Step 2 只读：确认目标模块与导入表

**目的**：判断目标进程有没有 `user32`/`win32u` 导入、桩还在不在，以及现场是否装了 `SendInput` 钩子。

**命令**：

```powershell
# 只读：模块与导出
Get-Process -Id $pid | Select-Object -ExpandProperty Modules |
  Where-Object ModuleName -match 'user32|win32u|ntdll' |
  Select-Object ModuleName, FileName, ModuleMemorySize
```

```powershell
# 只读：检查 user32!SendInput 首字节是否被 inline hook（E9 / FF25）
python win32k_probe.py --hookcheck
```

**失败分支**：

- `win32u.dll` 不在模块列表：进程根本不碰用户态输入路径（或已卸载），直达桩路径也需先 `LoadLibrary`。
- 首字节是 `E9`：存在 inline 跳转钩子，走桩会落进 EDR 逻辑；此时才需要自建 syscall。
- `Get-Process -Id $pid` 打不开模块：目标受保护（PPL）或位数不匹配，换同位数进程复现。

### Step 3 解析系统调用号

**目的**：拿到**当前 build** 的 `NtUserSendInput` 服务号，避免硬编码。

**命令**：

```powershell
# 只读：从 win32u.dll 的桩里读 imm32
python win32k_probe.py --ssn NtUserSendInput
```

```text
# 对照：用调试器在目标机复核（只读反汇编）
x win32u!NtUserSendInput L8
u win32u!NtUserSendInput L4
```

**失败分支**：

- 脚本报 `GetProcAddress failed (127)`：该 build 上导出名不同（大小写/重定向），先用 `dumpbin /exports win32u.dll | findstr NtUser` 列表再对。
- 读出的立即数为 0 或明显越界：桩被重定位/打补丁，改走「反汇编 `.text` 搜 `mov r10, rcx` 模式」。
- 调试器 `x` 找不到符号：未加载私有大符号，改按模块基址 + 导出 RVA 计算。

### Step 4 构造调用并投递输入

**目的**：在不经过 `user32!SendInput` 的前提下，把 `INPUT` 结构送进输入队列，并验证它真的到达目标窗口。

**命令**：

```powershell
# 只读侧：确认目标窗口句柄与前台状态
python win32k_probe.py --windows --filter notepad
# 只读侧：投递后核对输入是否改变目标状态（例如标题/控件文本）
Get-Process -Name notepad | Select-Object Id, MainWindowTitle
```

```text
# 机制骨架（伪代码，非可执行样本）：
# 1) 在可执行内存里构造 mov r10,rcx / mov eax,<runtime SSN> / syscall / ret
# 2) 按 NtUserSendInput(UINT cInputs, LPINPUT pInputs, int cbSize) 传参（x64：rcx/rdx/r8）
# 3) 返回值为 NTSTATUS 或事件数，失败时查 NTSTATUS，不看 GetLastError
```

**失败分支**：

- 返回 `0xC0000005`（`STATUS_ACCESS_VIOLATION`）：`INPUT` 结构与 `cbSize` 不匹配（x86/x64 结构大小不同），或 `pInputs` 不可读。
- 返回 `0xC0000022`（`STATUS_ACCESS_DENIED`）：UIPI 拦截或桌面对不上，先查完整性级别与桌面。
- 返回 0 且 `GetLastError` 仍为 0：syscall 路径不写 Win32 错误，别用 `GetLastError` 判断，改看返回值与目标状态。
- 调用成功但目标无反应：事件进了别的桌面/前台窗口已切换，用 `--windows` 复核前台。

### Step 5 取证对照与收尾

**目的**：把「用户态钩子无记录、win32k 侧有痕迹」这个矛盾固化下来，形成可写入报告的结论。

**命令**：

```powershell
# 只读：列出可用 ETW 提供程序与 Win32k 通道（通道名与字段以版本窗口为准）
logman query providers | Select-String -Pattern 'Win32k'
Get-WinEvent -ListLog *Win32k* -ErrorAction SilentlyContinue |
  Select-Object LogName, IsEnabled, RecordCount
```

```powershell
# 只读：导出导入表与可疑字节模式（静态侧证据）
python win32k_probe.py --imports .\suspect.exe
```

**失败分支**：

- `Get-WinEvent` 报通道不存在：该 build 不默认创建此通道，退化为 `logman` 提供程序枚举 + 现场抓取。
- `logman query providers` 输出被截断（`Select-String` 只取首行）：改用 `-Context 0,6` 或导出到文件再筛。
- 导入表解析失败（非 PE 或加壳）：改在内存里 dump 后比对模块列表，别硬解磁盘文件。

## 常见变体与绕过

### 变体 1：直达 `win32u` 桩

不自己发 syscall，直接 `GetProcAddress(win32u, "NtUserSendInput")` 调用。检测差异：仍无 `user32` 导入，但回栈落在 `win32u.dll` 内，回栈校验会判为合法。

### 变体 2：跳过内联钩子前几字节

从桩内部（`mov eax` 之后）开始执行，绕开挂在函数入口的跳转。检测差异：回栈地址落在 `win32u` 段的中间，偏离正常入口偏移。

### 变体 3：`keybd_event` / `mouse_event`

老 API，内部映射到 `SendInput`。检测差异：仍会进入被挂钩的函数体内，对只挂 `SendInput` 的 EDR 有效，对 `win32u` 侧回调无效。

### 变体 4：`PostMessage(WM_KEYDOWN)`

完全不走输入队列，直接往窗口消息队列塞消息。检测差异：目标窗口收到消息但没有输入队列痕迹，`GetKeyState` 不变，游戏/富控件多不认。

### 变体 5：`AttachThreadInput` 后再投递

把调用线程挂到目标线程的输入队列上。检测差异：多出 `AttachThreadInput` 的调用链，前后台状态改变。

### 变体 6：换桌面（`OpenInputDesktop`）

先切到输入桌面再投递，解决服务进程投不进交互桌面的问题。检测差异：线程的桌面句柄来自 `OpenInputDesktop`，与进程默认桌面不同。

### 变体 7：跨会话搬运

在目标会话里起进程（计划任务/`CreateProcessAsUser`）再调用。检测差异：注入代码与目标在同一 `SessionId`，但进程的父链异常（服务或计划任务）。

### 变体 8：注入到已签名进程

把 syscall 桩写进 `notepad.exe`/`explorer.exe` 一类进程再执行。检测差异：调用者模块与行为不匹配，回栈指向远程分配的内存。

### 变体 9：触摸/笔输入 API

用触摸注入接口（如 `InjectTouchInput`）替代键鼠。检测差异：输入类型是触摸/笔，`INPUT` 结构里 `dwFlags` 走触摸字段，键鼠钩子全程静默。

### 变体 10：号表混淆

不读桩，改用「已知 ntdll 号 + 偏移」推算 win32k 号。检测差异：调用偶发失败或行为漂移，号与 build 不匹配时最典型。

## 工具与脚本模板

1. **dumpbin /exports /imports**：看 `win32u.dll` 导出的 `NtUser*` 列表与样本导入表。
2. **PE-bear / CFF Explorer**：图形化核对导入表、节属性与可执行内存分布。
3. **x64dbg**：单步到 `syscall` 指令，直接读 `eax` 里的号与 `r10` 的传参。
4. **WinDbg / kd**：`u win32u!NtUserSendInput` 反汇编桩，`!thread` 看线程桌面与会话。
5. **SyscallDumper（AtomicSyscall）**：批量 dump `ntdll` + `win32u` 的号，用于跨 build 对照。
6. **API Monitor**：挂钩 `SendInput`/`keybd_event`，作为「用户态侧没记录」的对照证据。
7. **Process Hacker**：看线程 `StartAddress`、模块列表、令牌完整性。
8. **logman / wpr / tracerpt**：枚举与抓取 `Microsoft-Windows-Win32k` 提供程序事件。
9. **Sysmon**：事件 1/8/10 还原进程与线程创建，配合时间线定位短命线程。
10. **icacls / accesschk**：确认目标会话目录与桌面的访问权限（决定 `SetThreadDesktop` 是否可行）。
11. **strings + YARA**：搜 `NtUserSendInput` 字符串与 `mov r10, rcx` 字节模式（静态线索）。
12. **只读脚本**（Python，读桩字节解析号 + 列导入 + 检查入口钩子，全程不写目标进程）：

```python
# 只读：解析 win32u!NtUser<name> 的系统调用号，并检查 user32!SendInput 是否被内联 hook
import ctypes, ctypes.wintypes as w, sys

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.GetModuleHandleW.restype = w.HMODULE
k32.LoadLibraryW.restype = w.HMODULE
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [w.HMODULE, ctypes.c_char_p]

def ssn_of(mod, name):
    h = k32.GetModuleHandleW(mod) or k32.LoadLibraryW(mod)
    if not h:
        raise OSError(f'{mod} not loadable')
    addr = k32.GetProcAddress(h, name.encode())
    if not addr:
        raise OSError(f'{name} not exported (127)')
    head = ctypes.string_at(addr, 8)
    # x64 桩: 4c 8b d1 (mov r10,rcx) + b8 <imm32> (mov eax,ssn)
    if head[:3] != b'\x4c\x8b\xd1':
        raise OSError('unexpected prologue: ' + head[:3].hex())
    return addr, int.from_bytes(head[4:8], 'little')

def hook_check(mod, name):
    h = k32.GetModuleHandleW(mod) or k32.LoadLibraryW(mod)
    addr = k32.GetProcAddress(h, name.encode()) if h else None
    if not addr:
        return 'missing'
    b = ctypes.string_at(addr, 2)
    return 'inline-hook(E9)' if b[0] == 0xE9 else ('jmp-ptr(FF25)' if b == b'\xff\x25' else 'clean')

if __name__ == '__main__':
    args = sys.argv[1:]
    name = args[args.index('--ssn') + 1] if '--ssn' in args else 'NtUserSendInput'
    try:
        addr, ssn = ssn_of('win32u.dll', name)
        print(f'{name}: stub=0x{addr:X} ssn={ssn} (0x{ssn:X})')
    except OSError as e:
        print(f'ssn lookup failed: {e}')
    print('user32!SendInput ->', hook_check('user32.dll', 'SendInput'))
```

> 脚本只 `LoadLibrary` 并读取桩的前 8 个字节，不写任何进程内存、不改页属性；解析结果随目标 build 变化，属于现场证据而非固定常量。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 硬编码系统调用号 | 换 build 后调用崩溃或行为错乱 | 号随功能更新重排 | 用脚本现场读 `imm32` 再比对 |
| 用 `GetLastError` 判断失败 | 错误码恒为 0，误判成功 | syscall 路径返回 NTSTATUS | 看返回值（`0xC0000022` 等） |
| 以为绕过钩子就等于绕过 UIPI | Medium 发 Elevated 无反应 | UIPI 判定在 win32k 内 | 对照两台机的目标 IL 与结果 |
| 在服务会话直接投递 | 调用成功但 UI 无变化 | 投到非交互桌面 | `query session` + `OpenInputDesktop` |
| 结构与 `cbSize` 不匹配 | 返回 `0xC0000005` | x86/x64 `INPUT` 大小不同 | 打印 `sizeof(INPUT)` 与 `cbSize` |
| 认为导入表空就无注入 | 漏判 | 自建 syscall 不需要导入 | 结合回栈与 win32k 事件 |
| 只挂 `user32!SendInput` 做检测 | 现场抓不到 | 直达桩或自建 syscall 不进函数体 | 加 win32k 侧回调或回栈校验 |
| 误把 `PostMessage` 当等价手段 | 目标窗口不响应 | 不走输入队列 | 看 `GetKeyState`/焦点是否变化 |

## 进阶方向

- **桩形态演进**：在不同 build 上枚举 `win32u` 桩的字节模式，找出除 `mov r10, rcx` 之外的变体（重定位、跳板、hotpatch 区）。
- **服务表选择**：研究 `eax` 高位区如何参与服务表选择，解释「号对但表错」时的失败形态。
- **内核侧回栈校验**：从 `win32kfull` 的调用入口逆推它如何确认调用者来自合法模块区间，以及哪些构造能骗过它。
- **ETW 深度**：把 `Microsoft-Windows-Win32k` 的输入事件与用户态 API 记录做时间对齐，量化「钩子盲区」有多大。
- **CTF 出题**：给「导入表 + 线程快照 + win32k 事件 + 目标窗口状态」四份材料，要求选手判断注入是否发生、走的哪一层、为什么目标没反应。

## 参考来源

1. [Microsoft Learn — SendInput function](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput)（访问于 2026-12-14）
2. [Microsoft Learn — INPUT structure](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-input)（访问于 2026-12-14）
3. [Microsoft Learn — KEYBDINPUT structure](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-keybdinput)（访问于 2026-12-14）
4. [Microsoft Learn — User Account Control（UIPI 与完整性级别）](https://learn.microsoft.com/en-us/windows/win32/secauthn/user-account-control)（访问于 2026-12-14）
5. [Microsoft Learn — ChangeWindowMessageFilterEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-changewindowmessagefilterex)（访问于 2026-12-14）
6. [GitHub — daem0nc0re/AtomicSyscall（SyscallDumper 等工具）](https://github.com/daem0nc0re/AtomicSyscall)（访问于 2026-12-14）
7. [Windows syscall 号位域解析笔记](https://hammertux.github.io/win-syscall-re)（访问于 2026-12-14）
8. [Microsoft Learn — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
