---
title: "CTF Misc - ConsoleWindowClass 与 conhost 注入"
categories: ["misc"]
topics: ["控制台宿主 conhost", "ConsoleWindowClass", "AttachConsole", "ConPTY 伪控制台", "句柄继承"]
signals: ["非交互进程突然持有 \\Device\\ConDrv 句柄或非零的 GetConsoleWindow 返回值", "GetConsoleProcessList 返回的 PID 列表里出现与原控制台无关的进程", "ConsoleWindowClass 窗口的线程归属与发起控制台分配的进程不一致", "Sysmon 记录到对 conhost.exe 的 PROCESS_VM_READ|PROCESS_VM_WRITE|THREAD_SET_CONTEXT 访问", "WriteConsoleInput 写入的 INPUT_RECORD 出现在目标控制台输入缓冲，目标程序随即按预设按键行事", "ReadConsoleOutput 或 ReadConsoleOutputCharacter 被非交互进程调用，屏幕内容被整屏读取", "AttachConsole 返回失败且 GetLastError 为 5 或 87，随后出现 FreeConsole 调用", "ConPTY 场景下 CreatePseudoConsole 创建出 HPCON，两条匿名管道的一端出现在无关进程的句柄表里"]
load_when: "遇到通过控制台附件、conhost 进程、ConsoleWindowClass 窗口或伪控制台完成读写与执行的 Misc 题，或需要在内存与句柄层判断控制台是否被劫持时加载。"
---

# CTF Misc - ConsoleWindowClass 与 conhost 注入

> **适用版本**：Windows 7 至 Windows 11 25H2。控制台宿主自 Win7 起由 csrss 迁到独立的 conhost.exe；Win10 1809 起提供 ConPTY（`CreatePseudoConsole`，宿主为 OpenConsole.exe 或 `conhost --headless`）；Win8 起跨进程改 ConsoleWindowClass 的窗口过程被拒。conhost 的父进程、命令行参数与窗口归属随构建版本变化，一切以实测为准。
> **最后更新**：2026-12-14
> **覆盖**：控制台架构从 csrss 到 conhost 再到 ConPTY 的演进；ConsoleWindowClass 与 ConsoleWndProc；`AttachConsole`/`AllocConsole` 的契约与它「不注入也能读写」的能力；伪控制台的句柄继承面；Win32k 消息过滤与 UIPI 边界；三条取证线。
> **参考**：Microsoft Windows Console 文档（AttachConsole、AllocConsole、GetConsoleProcessList、ReadConsoleOutputCharacter、WriteConsoleInput、ConPTY）、ChangeWindowMessageFilterEx、Sysmon 与 pe-sieve 的检测口径。
> **边界**：与 `knowledge/misc-windows-process-injection-modern.md` 分工：该文覆盖 CreateRemoteThread / Early Bird / 线程池等通用注入主线，本文只讲控制台宿主这条专线——控制台附件原语、conhost 进程、ConsoleWindowClass 窗口与 ConPTY；窗口子类化链的通用形态见 `knowledge/misc-propagate-window-subclass.md`。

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

1. **控制台句柄离群**：一个本不该有控制台的进程（服务、注入器、浏览器子进程）持有 `\Device\ConDrv` 句柄，或 `GetConsoleWindow()` 返回非 0。句柄清单比窗口更可靠，因为 ConPTY 场景根本没有窗口。
2. **PID 列表异常**：`GetConsoleProcessList` 返回的进程列表里出现目标程序之外的 PID，说明该控制台被额外进程附加过；正常控制台通常只有宿主 shell 与被启动程序。
3. **宿主进程出现**：进程树里出现 `conhost.exe`（带 `0xffffffff -ForceV1` 之类参数）或 `OpenConsole.exe`，而父进程是新出现的可疑程序；conhost 的父进程字段在不同构建上可能显示 csrss 或发起方，需结合创建时间与命令行判断。
4. **窗口归属不符**：`ConsoleWindowClass` 顶层窗口经 `GetWindowThreadProcessId` 得到的是 conhost 的 PID，而发起分配的是另一个进程；若窗口线程与会话号也和预期不一致，优先怀疑控制台被接管。
5. **进程访问**：Sysmon 事件 10 里对 `conhost.exe` 的 `PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_VM_OPERATION`，或对 conhost 线程的 `THREAD_SET_CONTEXT`；正常软件几乎不开这些权限。
6. **输入被喂**：目标控制台程序没有人工输入却产生了连续按键行为，`WriteConsoleInput` 写入的 `INPUT_RECORD` 序列在输入缓冲里可见；`ENABLE_LINE_INPUT` 打开时还会被行编辑吞掉一部分。
7. **屏幕被读**：非交互进程调用 `ReadConsoleOutput`/`ReadConsoleOutputCharacter`，整屏或大块字符被读走；这类调用在正常程序里极少见。
8. **AttachConsole 失败链**：日志里先出现 `AttachConsole` 失败（`GetLastError()=5` 或 `87`），随后 `FreeConsole` 被调用，再重试成功——这是「先释放自己的控制台再附加目标」的典型动作序列。
9. **伪控制台句柄**：`CreatePseudoConsole` 产出的 `HPCON` 与两条管道的一端出现在无关进程句柄表里（`bInheritHandles=TRUE` 或 `STARTUPINFOEX` 的句柄列表被滥用），宿主是 `OpenConsole.exe` 或 `conhost --headless`。
10. **内存痕迹**：conhost 进程出现 `MEM_PRIVATE` 可执行页，或内存里的 `ConsoleWindowClass` 窗口对象其 `WNDPROC` 指向非模块地址（后者只在旧系统题里成立）。

## 核心知识点

### 控制台架构：从 csrss 到 conhost 再到 ConPTY

控制台在 Win7 之前由 `csrss.exe` 直接承载，之后拆出独立的 `conhost.exe`：控制台应用通过 `\Device\ConDrv` 与宿主通信，宿主负责窗口（`ConsoleWindowClass`）、输入缓冲、屏幕缓冲与字体渲染。这个拆分带来三个可利用的事实：

- **控制台是进程间共享对象**：同一控制台的所有附着进程共享输入缓冲与屏幕缓冲，读写权限由句柄与安全描述符决定，而不是由「谁创建了它」决定。
- **宿主是独立进程**：`conhost.exe` 有自己的地址空间，任何以它为目标的注入/句柄操作都落在宿主上，而不是落在被观察的控制台程序上——检测时看错进程是常见错误。
- **ConPTY 换掉了窗口**：Win10 1809 起，伪控制台用 `CreatePseudoConsole` 建立，宿主是 `OpenConsole.exe` 或 `conhost --headless`，不再有 `ConsoleWindowClass` 窗口，取而代之的是 `HPCON` 加两条匿名管道（一条输入、一条输出）。

### ConsoleWindowClass 与 ConsoleWndProc

`ConsoleWindowClass` 是 conhost 注册的窗口类，窗口过程 `ConsoleWndProc` 负责把 `WM_*` 消息翻译成控制台动作（关闭、最大化、选择文本、粘贴）。它的安全属性有明确分界：

- **`WM_CLOSE`/`WM_PAINT` 这类普通消息**：`PostMessageW` 只要拿到窗口句柄就能投，不需要注入。历史上「给控制台窗口发消息就能伪造按键/读屏」的说法，大多属于此类消息语义的副作用，而不是真正的任意执行。
- **跨进程改窗口过程**：`SetWindowLongPtrW(hWnd, GWLP_WNDPROC, ...)` 对别的进程窗口从 Win8 起被拒；`SetClassLongPtrW(GCLP_WNDPROC)` 同样。因此「改 ConsoleWndProc 劫持 conhost」只在 Win7 及更早成立，属于历史题的解法。
- **UIPI 与消息过滤**：低完整性进程给高完整性窗口发消息会被挡；`ChangeWindowMessageFilterEx` 可以按窗口放行指定消息（需要相应权限），而全局的 `ChangeWindowMessageFilter` 需要管理员。这条决定了「发消息」这种无注入路径的实际可用性。

结论：现代系统上，ConsoleWindowClass 的窗口本身不是好的执行入口，但它是**窗口归属取证**与**消息级干扰**的入口。

### AttachConsole 契约与它「不注入也能读写」的能力

`AttachConsole(dwProcessId)` 把调用进程附到指定进程的控制台上，`ATTACH_PARENT_PROCESS`（`(DWORD)-1`）表示附到父进程。契约要点：

- 调用进程**不能已经拥有控制台**：否则返回 0、`GetLastError() = ERROR_ACCESS_DENIED (5)`。标准动作是先 `FreeConsole()`，再 `AttachConsole(pid)`。
- 目标进程必须真的拥有控制台：否则 `GetLastError() = ERROR_INVALID_PARAMETER (87)`。服务或 GUI 程序通常没有控制台。
- 跨会话、跨登录会话的附加会失败（权限/桌面隔离），错误码视上下文为 `5` 或 `87`；提升完整性级别向下降可以，反向通常不行。
- 附加成功后，`GetStdHandle(STD_OUTPUT_HANDLE)` 等句柄指向目标控制台，可用的原语包括：`GetConsoleProcessList`（列出附着进程）、`ReadConsoleOutput`/`ReadConsoleOutputCharacter`（读屏幕缓冲）、`WriteConsoleInput`（写输入记录）、`GenerateConsoleCtrlEvent`（投 Ctrl+C/Ctrl+Break）、`SetConsoleMode`/`SetConsoleTitleW` 等。

这组原语说明「控制台被劫持」不一定要注入：**读屏 + 注入按键 + 投 Ctrl 事件** 已经足以操控一个交互式程序的输入输出，而进程内存可以完全不动。CTF 里判断「是否发生注入」时，先确认有没有这些调用，再谈 shellcode。

### ConPTY 与句柄继承面

`CreatePseudoConsole`（Win10 1809+）创建一个伪控制台，返回 `HPCON`，输入输出通过两条管道交给宿主进程。典型调用顺序：

```c
HANDLE inRead, inWrite, outRead, outWrite;
CreatePipe(&inRead, &inWrite, &sa, 0);
CreatePipe(&outRead, &outWrite, &sa, 0);
HPCON hpc;
CreatePseudoConsole(size, inRead, outWrite, 0, &hpc);
// 把 hpc 塞进 STARTUPINFOEX 的 PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE，
// 再 CreateProcessW(..., EXTENDED_STARTUPINFO_PRESENT, ...)
```

三个安全面：

- **句柄继承**：`bInheritHandles=TRUE` 时，父进程所有可继承句柄都会进入子进程；`STARTUPINFOEX` 的句柄列表（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`）+ `EXTENDED_STARTUPINFO_PRESENT` 才是白名单式做法。攻击者若拿到管道写端，就能给目标程序喂输入；拿到读端就能截获输出——不需要理解协议，只需要在正确的一端。
- **宿主定位**：伪控制台的宿主是 `OpenConsole.exe` 或 `conhost --headless`，没有窗口可找；抓证据只能靠句柄表、命令行与管道对象。
- **降级路径**：`conhost --headless` 下若程序仍调用 `GetConsoleWindow()`，返回通常是 0 或不可见窗口；依赖窗口句柄的旧技巧在 ConPTY 场景直接失效。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明与锚点 |
| --- | --- | --- |
| L1 AttachConsole 原语 | 仍然成立 | Win7–11 25H2 语义未变；读屏、写输入、投 Ctrl 事件在 2024–2026 仍可用，限制来自会话/完整性级别而非 API |
| L2 控制台窗口消息 | 条件可用 | 同完整性级别、同会话可投；UIPI 拦截时 `PostMessageW` 返回 0，`ChangeWindowMessageFilterEx` 需相应权限 |
| L3 ConPTY 句柄面 | 条件可用 | 1809 之后引入，2024–2026 仍是主流宿主；可用性取决于父进程是否用引句柄列表，滥用 `bInheritHandles` 的程序仍可被截获 |
| L4 改 ConsoleWndProc | 已失效 | Win8 起跨进程写窗口过程被拒，`SetWindowLongPtrW` 返回 0；仅 Win7 及更早的历史题成立 |
| L5 注入 conhost 执行 | 窗口收窄 | conhost 受保护程度提高（PPL/进程缓解策略随构建变化），且 ConPTY 下可能根本没有 conhost 窗口；跨会话/跨完整性基本不可行 |
| 历史结论 | 仅历史题 | 「给 ConsoleWindowClass 发消息即可任意执行」「把 shellcode 写进 conhost 就能控制所有控制台」只在特定旧构建上成立 |

判断口径：先确认目标有没有控制台（`GetConsoleProcessList` 或句柄），再确认会话与完整性级别，最后确认宿主类型（有窗口的 conhost 还是无窗口的 ConPTY）。三步决定走「附件读写」「消息干扰」还是「放弃控制台路径」。

### 取证与检测面

- **进程与命令行**：`conhost.exe`/`OpenConsole.exe` 的创建时间、命令行、父进程与所属会话，是「谁开了控制台」的第一手证据；注意不同构建的父进程字段不同，别把「父进程不是 cmd」当成结论。
- **句柄**：`handle.exe`/System Informer 看目标进程的 `\Device\ConDrv`、`\Device\NamedPipe\...`、`ConIn$`/`ConOut$`；伪控制台下应看到匿名管道而不是设备。
- **输入输出调用**：API Monitor 抓 `ReadConsoleOutput*`/`WriteConsoleInput`/`GenerateConsoleCtrlEvent`，这类调用比内存扫描更直接地说明「有人在操控控制台」。
- **窗口归属**：`ConsoleWindowClass` 窗口的 PID/线程/会话三元组与「谁发起分配」对不上时，是 attach 或消息级干扰的信号。
- **内存**：conhost 私有可执行页、或 `tagWND` 里 `WNDPROC` 指向非模块地址（旧系统）；ConPTY 场景这条通常为空，别因为它为空就下「未注入」的结论。

## 攻击链与解题流程

### Step 1 判定控制台归属与会话

**目的**：确认目标进程有没有控制台、属于哪个会话、宿主是谁，决定走附件路径还是放弃。

**命令**：

```powershell
# 只读：列出所有 conhost / OpenConsole 及其父进程、命令行、会话
Get-CimInstance Win32_Process -Filter "Name='conhost.exe' OR Name='OpenConsole.exe'" |
  Select-Object ProcessId, ParentProcessId, SessionId, CreationDate, CommandLine |
  Format-List
```

```powershell
# 只读：当前进程是否有控制台窗口
Add-Type -Namespace Win32 -Name Con -MemberDefinition @'
[DllImport("kernel32")] public static extern IntPtr GetConsoleWindow();
[DllImport("kernel32")] public static extern uint GetConsoleProcessList(uint[] list, uint count);
'@
[Win32.Con]::GetConsoleWindow()
```

**失败分支**：

- 目标进程不在 conhost 列表里：它是 GUI 或无控制台服务，`AttachConsole` 会返回 0 且 `GetLastError()=87`，改走 ConPTY 或注入路径。
- 目标在会话 0 而自己在交互会话：跨会话附加失败（`5`/`87`），需要在目标会话内起进程或直接放弃。
- 找到 conhost 但命令行显示 `--headless`：宿主是伪控制台，没有 `ConsoleWindowClass` 窗口可找，取证靠句柄与管道。

### Step 2 释放并附加控制台

**目的**：把自己的进程挂到目标控制台上，取得标准输入输出句柄。

**命令**：

```c
// 伪代码：先释放自己的控制台，再附加目标
FreeConsole();
if (!AttachConsole(targetPid)) {
    DWORD err = GetLastError();   // 5 = 已附加/权限，87 = 目标无控制台
    return err;
}
HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
HANDLE hIn  = GetStdHandle(STD_INPUT_HANDLE);
```

**失败分支**：

- `GetLastError() = 5`：自己还挂着控制台（漏了 `FreeConsole`），或跨会话/跨完整性被拒；先 `FreeConsole` 再重试，仍失败则换会话。
- `GetLastError() = 87`：目标 PID 不存在或没有控制台；用 `GetConsoleProcessList` 交叉确认。
- 附加成功但 `GetStdHandle` 返回 `INVALID_HANDLE_VALUE`：标准句柄在启动时已被重定向（常见于被 `STARTF_USESTDHANDLES` 指定的程序），改用 `CreateFileW(L"CONOUT$", ...)` 直接打开。

### Step 3 读取屏幕与注入输入

**目的**：用控制台原语读屏、喂按键，或直接投 Ctrl 事件影响目标程序。

**命令**：

```c
// 伪代码：读屏幕字符（先取缓冲信息拿坐标）
CONSOLE_SCREEN_BUFFER_INFO csbi;
GetConsoleScreenBufferInfo(hOut, &csbi);
COORD origin = {0, 0};
DWORD read = 0;
ReadConsoleOutputCharacterW(hOut, buf, csbi.dwSize.X * csbi.dwSize.Y, origin, &read);

// 写入按键：KEY_EVENT_RECORD 序列塞进输入缓冲
INPUT_RECORD ir = {0};
ir.EventType = KEY_EVENT;
ir.Event.KeyEvent.bKeyDown = TRUE;
ir.Event.KeyEvent.wVirtualKeyCode = VK_RETURN;
WriteConsoleInputW(hIn, &ir, 1, &written);
```

**失败分支**：

- `ReadConsoleOutputCharacterW` 返回 0 且 `GetLastError() = 6`（`ERROR_INVALID_HANDLE`）：句柄是 ConPTY 的管道端，不是屏幕缓冲；伪控制台只能从输出管道读字节流。
- `WriteConsoleInputW` 成功但目标没反应：控制台处于 `ENABLE_LINE_INPUT` 模式，输入被行编辑缓冲，需先 `SetConsoleMode` 关掉行输入，或补一个回车。
- `WriteConsoleInputW` 返回 `ERROR_ACCESS_DENIED`：输入句柄只读，用 `CreateFileW(L"CONIN$", GENERIC_WRITE, ...)` 重新打开。
- 投 `GenerateConsoleCtrlEvent(CTRL_C_EVENT, pid)` 无效：事件只发给进程组，`pid` 必须是组 ID（0 表示当前组），跨组投递需先 `SetConsoleCtrlHandler` 配合并确认进程在同一控制台。

### Step 4 伪控制台路径：管道与句柄

**目的**：在没有窗口的 ConPTY 场景里，从管道一端截获输出或喂入输入。

**命令**：

```powershell
# 只读：列出相关进程的管道句柄（需 Sysinternals handle.exe）
# handle64.exe -p <pid> -a | Select-String "NamedPipe|ConDrv|ConIn|ConOut"
```

```c
// 伪代码：句柄继承写法对比
// 不安全：父进程所有可继承句柄都进子进程
CreateProcessW(app, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
// 白名单：只把 HPCON 与必要的管道端交给子进程
// STARTUPINFOEX + PROC_THREAD_ATTRIBUTE_HANDLE_LIST + EXTENDED_STARTUPINFO_PRESENT
```

**失败分支**：

- 句柄列表里没有管道端：伪控制台创建失败或管道已关闭，`CreatePseudoConsole` 返回的 `HRESULT` 需先检查（常见 `E_INVALIDARG`、`E_OUTOFMEMORY`）。
- 能打开管道但读到 0 字节：另一端没有写入者（宿主已退出），或读的是错误的一端（ConPTY 的输入方向与直觉相反）。
- 继承句柄成功但子进程不读：子进程用 `STARTF_USESTDHANDLES` 显式指定了别的句柄，继承来的管道被忽略。

### Step 5 验证与清理

**目的**：确认读写是否生效、是否有残留句柄与额外 PID，并把自己从控制台摘除。

**命令**：

```powershell
# 只读：再次确认附着进程列表与窗口归属
Get-CimInstance Win32_Process -Filter "Name='conhost.exe'" |
  Select-Object ProcessId, ParentProcessId, SessionId
```

```c
// 收尾：把自己从控制台摘除，避免影响后续操作
FreeConsole();
```

**失败分支**：

- `GetConsoleProcessList` 仍列出自己：`FreeConsole` 未调用或被别的线程重新 attach，逐线程检查。
- 目标程序行为已改变但证据缺失：控制台读写不落盘，只能靠 API 调用记录（API Monitor/ETW）与输入缓冲内容复原。
- 遗留的 conhost 进程不退出：控制台上的进程全部结束后 conhost 才退出，残留说明还有进程附着。

## 常见变体与绕过

### 变体 1：AttachConsole + 读屏

只附加、只读屏幕，拿目标程序的输出（如一次性口令、菜单状态）。检测差异：只有 `ReadConsoleOutput*` 调用，没有内存访问，规则必须看 API 而不是看进程。

### 变体 2：AttachConsole + 写输入

附加后往输入缓冲灌按键，驱动目标程序执行命令。检测差异：`WriteConsoleInput` 调用 + 目标行为与输入流不一致；`ENABLE_LINE_INPUT` 会让部分按键被吞。

### 变体 3：GenerateConsoleCtrlEvent

用 Ctrl+C/Ctrl+Break 事件打断或终止目标进程组。检测差异：没有输入记录，只有控制台事件；跨组投递失败是最常见坑。

### 变体 4：历史 ConsoleWndProc 替换

Win7 及更早，跨进程 `SetWindowLongPtrW(GWLP_WNDPROC)` 改 `ConsoleWindowClass` 的过程，配合 `PostMessage` 触发。检测差异：`GWLP_WNDPROC` 值变化；Win8+ 调用直接失败，属仅历史题。

### 变体 5：消息级干扰

不注入，只 `PostMessageW` 投 `WM_CLOSE`、`WM_KEYDOWN` 一类消息，或 `SetConsoleTitleW` 伪造标题。检测差异：消息投递失败（UIPI）或目标窗口状态变化，无代码执行。

### 变体 6：注入 conhost

以 `conhost.exe` 为目标做远程写 + 建线程/APC。检测差异：攻击面在宿主进程而非控制台程序，进程访问事件指向 conhost；ConPTY 下可能根本没有 conhost。

### 变体 7：伪控制台管道截获

父进程创建 ConPTY 后用 `bInheritHandles=TRUE` 拉起子进程，攻击者从继承的管道端读输出、喂输入。检测差异：宿主是 `OpenConsole.exe` 或 `conhost --headless`，没有窗口，只能看句柄与管道。

### 变体 8：ConPTY 句柄列表滥用

子进程本应只继承 `HPCON`，但攻击者把额外的可继承句柄（文件、令牌）也塞进去。检测差异：句柄表里出现与业务无关的句柄，`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 内容与预期不符。

### 变体 9：控制台重定向 + 命名管道

把目标的标准句柄重定向到命名管道，自己在另一端读写，完全绕开 `AttachConsole`。检测差异：目标是普通管道而非 `\Device\ConDrv`；`GetConsoleProcessList` 里看不到攻击者。

## 工具与脚本模板

1. **Sysinternals handle.exe**：列出进程的 `\Device\ConDrv`、`ConIn$`/`ConOut$`、匿名管道句柄。
2. **System Informer**：进程句柄页与线程页，快速看 conhost 的目标进程与访问掩码。
3. **API Monitor**：抓 `AttachConsole`/`ReadConsoleOutput*`/`WriteConsoleInput`/`GenerateConsoleCtrlEvent` 与返回值。
4. **Process Monitor**：看命名管道与设备对象访问，作为控制台路径的旁证。
5. **Sysmon**：事件 10（ProcessAccess）对 conhost 的访问；事件 1 里 conhost/OpenConsole 的命令行。
6. **WinDbg**：`!handle <pid> 0 f` 看句柄类型与对象名；崩溃时看 conhost 的异常地址。
7. **pe-sieve**：扫 conhost 的私有可执行页，确认是否有 implant。
8. **HollowsHunter**：全量比对注入前后的 conhost 内存区域。
9. **Spy++ / WinSpy**：查看 `ConsoleWindowClass` 窗口的线程、PID 与消息。
10. **Windows Terminal / OpenConsole**：`conhost --headless` 手动复现伪控制台宿主形态。
11. **Volatility 3**：内存镜像里枚举 `_EPROCESS` 的句柄表与管道对象，定位伪控制台的两端。
12. **只读核查脚本**（PowerShell，只枚举不改动）：

```powershell
# 只读：盘点 conhost/OpenConsole、控制台窗口归属与句柄线索
$hosts = Get-CimInstance Win32_Process -Filter "Name='conhost.exe' OR Name='OpenConsole.exe'" |
    Select-Object ProcessId, ParentProcessId, SessionId, CreationDate, CommandLine

$hosts | Format-Table -AutoSize

Add-Type -Namespace Win32 -Name ConApi -MemberDefinition @'
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
[DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("kernel32")] public static extern bool ProcessIdToSessionId(uint pid, out uint sid);
'@

foreach ($h in $hosts) {
    $sid = 0
    [void][Win32.ConApi]::ProcessIdToSessionId([uint32]$h.ProcessId, [ref]$sid)
    [pscustomobject]@{
        Pid        = $h.ProcessId
        Parent     = $h.ParentProcessId
        Session    = $sid
        Headless   = ($h.CommandLine -match '--headless')
    }
} | Format-Table -AutoSize
```

> 脚本只读取进程元数据与窗口归属，不 attach、不发消息、不 open 目标句柄。判定要点是「会话号是否一致」「是否 headless」「父进程是否合理」，三者组合比单看命令行可靠；`ConsoleWindowClass` 窗口数量为 0 而存在 conhost，通常意味着伪控制台。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 不先 `FreeConsole` | `AttachConsole` 返回 0，`GetLastError=5` | 调用进程已有控制台 | 附加前显式 `FreeConsole()` |
| 附加无控制台进程 | `GetLastError=87` | 目标确实没有控制台 | `GetConsoleProcessList` 或句柄表确认 |
| 跨会话附加 | 报 `5`/`87` | 会话/桌面隔离 | 对比 `ProcessIdToSessionId` |
| 把 ConPTY 当有窗口控制台 | 找不到 `ConsoleWindowClass` | 伪控制台无窗口，输出走管道 | 查命令行 `--headless` 与管道句柄 |
| 用输出管道调读屏 API | `ERROR_INVALID_HANDLE (6)` | 管道端不是屏幕缓冲 | 伪控制台只能读字节流 |
| 写了输入但目标无反应 | 无按键生效 | `ENABLE_LINE_INPUT` 行编辑吞输入 | `GetConsoleMode` 后关行输入或补回车 |
| Ctrl 事件无效 | `GenerateConsoleCtrlEvent` 返回 0 | 目标进程组 ID 不匹配 | 用组 ID 而不是会话 ID |
| 把 conhost 父进程当结论 | 误判「可疑父进程」 | 不同构建下父进程字段不同 | 以创建时间、命令行、会话三元组为准 |

## 进阶方向

- **宿主差异测绘**：在 Win10 1809/21H2/22H2、Win11 23H2/24H2/25H2 上分别记录 conhost 的父进程、命令行参数与窗口归属，形成版本对照表，替代「网上抄来的固定命令行」。
- **ConPTY 逆向**：跟踪 `CreatePseudoConsole` 到宿主进程的握手消息，理解管道协议后可以在不注入的情况下合成输入、解析输出。
- **检测工程**：用 ETW 的进程/句柄事件建立「谁打开了 conhost」的基线，量化正常软件对 conhost 的访问掩码，评估 Sysmon 规则的误报。
- **内存取证**：在内存镜像里同时恢复控制台屏幕缓冲与输入缓冲，重建「被喂了什么、看到了什么」的完整时间线。
- **CTF 出题**：给一段只有 conhost 进程与管道句柄的现场，要求判断攻击者是通过 attach、消息还是伪控制台完成的操控。

## 参考来源

1. [Microsoft Learn — AttachConsole](https://learn.microsoft.com/en-us/windows/console/attachconsole)（访问于 2026-12-14）
2. [Microsoft Learn — AllocConsole](https://learn.microsoft.com/en-us/windows/console/allocconsole)（访问于 2026-12-14）
3. [Microsoft Learn — GetConsoleProcessList](https://learn.microsoft.com/en-us/windows/console/getconsoleprocesslist)（访问于 2026-12-14）
4. [Microsoft Learn — ReadConsoleOutputCharacter](https://learn.microsoft.com/en-us/windows/console/readconsoleoutputcharacter)（访问于 2026-12-14）
5. [Microsoft Learn — WriteConsoleInput](https://learn.microsoft.com/en-us/windows/console/writeconsoleinput)（访问于 2026-12-14）
6. [Microsoft Learn — Creating a Pseudoconsole session](https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session)（访问于 2026-12-14）
7. [Microsoft Learn — Console Handles](https://learn.microsoft.com/en-us/windows/console/console-handles)（访问于 2026-12-14）
8. [Microsoft Learn — ChangeWindowMessageFilterEx](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-changewindowmessagefilterex)（访问于 2026-12-14）
