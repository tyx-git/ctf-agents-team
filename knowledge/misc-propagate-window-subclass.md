---
title: "CTF Misc - PROPagate 窗口子类化注入"
categories: ["misc"]
topics: ["窗口子类化", "窗口属性", "explorer 消息泵", "SetProp/GetProp", "跨进程消息触发"]
signals: ["explorer.exe 的 SHELLDLL_DefView 或任务栏窗口上出现 UxSubclassInfo / CC32SubclassInfo 属性且值指向非模块页", "目标进程私有 RW 页里出现 _SUBCLASS_HEADER 布局：uRefs、uAlloc、uCleanup、dwThreadId、pFrameCur 加 CallArray", "CallArray[0].pfnSubclass 指向的地址不属于任何已加载模块，却与窗口过程签名一致", "线程栈出现 DispatchMessageW 之后直接进入非模块地址，且该线程属于 GUI 线程", "攻击进程持有目标窗口所属进程的 PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_VM_OPERATION 句柄", "Sysmon 记录到 explorer.exe 的进程访问但没有任何 CreateRemoteThread 或 APC 排队事件", "同一窗口的属性在两次快照间被替换，窗口类名与样式却完全没变", "explorer 收到 WM_CLOSE / WM_PAINT 后在毫秒级执行非模块代码，随后属性被恢复"]
load_when: "遇到只靠改 explorer 窗口属性就完成执行、日志里没有远程线程也没有 APC、内存中出现 UxSubclassInfo 结构或 DispatchMessage 直落非模块地址的注入题时加载。"
---

# CTF Misc - PROPagate 窗口子类化注入

> **适用版本**：Windows 7 SP1 至 Windows 11 25H2（属性子类化链位于 comctl32/user32 的子类化实现中，`SetProp`/`GetProp` 语义自 NT 未变）；Win8 之后跨进程改窗口过程被拒绝，主路径只能走窗口属性；explorer 的窗口层级与类名随构建版本变化，具体句柄以实测枚举为准。
> **最后更新**：2026-12-14
> **覆盖**：窗口子类化的内部数据结构与调用约定；为什么 PROPagate 改用 `SetProp`；`_SUBCLASS_HEADER/_SUBCLASS_FRAME/_SUBCLASS_CALL` 三段结构；从改属性到 `pfnSubclass` 被调用的完整链路；跨会话/UIPI 边界与内存取证面。
> **参考**：Hexacorn 2017 年公开的 PROPagate 研究、theevilbit 的 PROPagate PoC 实现、ReactOS/Wine 的 comctl32 子类化源码、Microsoft `SetPropW`/`SetWindowLongPtrW` 文档、MITRE ATT&CK T1055.011。
> **边界**：与 `knowledge/misc-windows-callback-injection.md` 分工：该文覆盖窗口过程替换、`SetWindowsHookEx`、`EnumChildWindows` 回调等「回调地址被换掉」的通用形态，本文只讲「通过窗口属性把子类化链的头指针换掉」这条 PROPagate 专线；执行模型与 EDR 可见面的对比参见 `knowledge/misc-windows-process-injection-modern.md`。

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

1. **窗口属性异常**：用 Spy++ 或 `GetPropW` 枚举 explorer 的 `SHELLDLL_DefView`、任务栏、开始菜单窗口，出现 `UxSubclassInfo` 或 `CC32SubclassInfo` 属性，且属性值是 `0x0000...` 形式的裸指针而不是模块内的静态地址。
2. **结构签名**：在目标进程内存里搜到 `_SUBCLASS_HEADER` 的布局特征——前四个 DWORD 是 `uRefs/uAlloc/uCleanup/dwThreadId`，后面紧跟 `pFrameCur` 与 `CallArray[0]`，且整块位于 `MEM_PRIVATE` 页而非 comctl32 映像。
3. **函数指针离群**：`CallArray[i].pfnSubclass` 的地址落在堆、栈或 RWX 私有页；正常子类化里这些指针全部指向 `comctl32!` 或 `user32!` 附近的模块内地址。
4. **消息泵栈形态**：目标 GUI 线程栈上出现 `DispatchMessageW` → `KiUserCallbackDispatcher` → `非模块地址`，或 `SendMessageW` 内联执行时直接跳到私有页。
5. **无远程线程**：Sysmon 事件 8（CreateRemoteThread）与 ETW 的 APC 事件全空，但 explorer 在收到某条消息后出现新行为；线程数不变。
6. **句柄证据**：攻击进程对 `explorer.exe` 持有 `PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_VM_OPERATION` 组合，且伴随 `ReadProcessMemory` 小规模读取（通常是读原 header）。
7. **属性被改又被还原**：两次内存/属性快照之间窗口属性指针变了又变回，窗口类名、样式、`GWLP_WNDPROC` 都没变；还原动作本身是「收尾」特征。
8. **帧链表**：`_SUBCLASS_FRAME` 的 `pHeader` 指回同一块 header，`pFramePrev` 指向主线程栈上的旧帧；异常时 `uDeepestCall` 与 `uCallIndex` 明显不匹配。
9. **私有可执行页**：`pe-sieve /shellc` 报出 explorer 的 `MEM_PRIVATE` 可执行区域，内容小（几百字节），像一段转跳或一段 `LoadLibrary` 壳。
10. **跨进程属性写入**：`SetPropW` 的目标窗口属于另一个进程时，属性值会原样写进系统侧属性表；日志里出现「窗口句柄 + 属性名 + 值」三段且窗口属于其他进程，是强提示。

## 核心知识点

### 参数：窗口过程、子类化与消息泵

窗口过程（`WNDPROC`）由窗口类注册或 `CreateWindowEx` 时指定，消息由拥有该窗口的线程在自己的消息循环里取出，经 `DispatchMessageW` 调用到 `WndProc`。子类化（subclassing）是在不改变窗口类的前提下插入一段新过程，标准入口是 comctl32 的 `SetWindowSubclass`：

```c
BOOL SetWindowSubclass(HWND hWnd, SUBCLASSPROC pfnSubclass, UINT_PTR uIdSubclass, DWORD_PTR dwRefData);
LRESULT CALLBACK SUBCLASSPROC(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam,
                              UINT_PTR uIdSubclass, DWORD_PTR dwRefData);
```

注意 comctl32 的 `SUBCLASSPROC` 比 `WNDPROC` 多两个参数。x64 下前四个参数走 `rcx/rdx/r8/r9`，`uIdSubclass` 与 `dwRefData` 放在栈上（`[rsp+0x28]`、`[rsp+0x30]`）——这一点决定了「换掉 `pfnSubclass` 后新函数从哪里取参数」，也是跨版本最容易写错的地方。

### 为什么 PROPagate 不再改 WNDPROC

历史上的跨进程窗口过程劫持靠 `SetWindowLongPtrW(hWnd, GWLP_WNDPROC, newProc)` 或 `SetClassLongPtrW(hWnd, GCLP_WNDPROC, ...)`。Win8 起这两条对**其他进程**的窗口直接失败（`GetLastError()` 常见 `5`/`87`），理由很直接：让任意进程决定 GUI 线程的执行地址，等价于在该线程上下文里任意执行。

PROPagate 的观察是：**窗口过程被保护了，但窗口属性没有**。`SetPropW`/`GetPropW` 是全系统可见的窗口属性表，跨进程可用；而 comctl32 的子类化实现恰好把「子类化链的头」存在窗口属性里。于是只要替换属性值，就等价于替换了一张「下一次消息分发时会被跟随的指针表」。

### 三段结构：HEADER / FRAME / CALL

comctl32 在属性 `UxSubclassInfo`（主题控件）或 `CC32SubclassInfo`（非主题）里存一个指向 `_SUBCLASS_HEADER` 的指针，头里是可变长数组：

```c
typedef struct _SUBCLASS_CALL {
    SUBCLASSPROC pfnSubclass;   // 真正被调用的函数指针
    UINT_PTR     uIdSubclass;
    DWORD_PTR    dwRefData;
} SUBCLASS_CALL;

typedef struct _SUBCLASS_FRAME {
    UINT              uCallIndex;    // 当前正在处理的下标
    UINT              uDeepestCall;  // 历史最深下标
    struct _SUBCLASS_FRAME *pFramePrev;
    struct _SUBCLASS_HEADER *pHeader;
} SUBCLASS_FRAME;

typedef struct _SUBCLASS_HEADER {
    UINT   uRefs;          // 引用计数
    UINT   uAlloc;         // CallArray 容量
    UINT   uCleanup;       // 清理标志
    DWORD  dwThreadId;     // 所属 GUI 线程
    SUBCLASS_FRAME *pFrameCur;
    SUBCLASS_CALL  CallArray[1];  // 可变长
} SUBCLASS_HEADER;
```

三个约束写在结构里：`dwThreadId` 会参与线程归属校验（跨线程分发会被拒），`uAlloc` 决定 `CallArray` 的可用长度（伪造时不能超过自己分配的大小），`pFrameCur` 指向的帧在每次调用时会更新（伪造 header 必须给一个自洽的帧链，否则回调返回后崩溃）。

### 从 SetProp 到 pfnSubclass 被调用的完整链路

1. 攻击进程在目标里读到原 header（`ReadProcessMemory`，通常几百字节）。
2. 在目标里分配两块内存：RW 的 header 副本（含 `CallArray`）与 RWX 的载荷页。
3. 把 `CallArray[0].pfnSubclass` 改成载荷地址；`uIdSubclass`/`dwRefData` 保持原值或改成载荷需要的上下文。
4. `WriteProcessMemory` 把副本写回目标，只改这几处字节。
5. `SetPropW(hWnd, L"UxSubclassInfo", (HANDLE)newHeader)` 把属性指向副本。跨进程 `SetProp` 成功与否取决于 UIPI 与目标进程完整性级别。
6. 给窗口投一条会被分发的消息（`PostMessage(WM_CLOSE)`、`WM_PAINT`、`WM_TIMER` 都常见）。目标 GUI 线程在 `DispatchMessageW` 里走到 comctl32 的子类化分发，取 `CallArray[0].pfnSubclass` 调用——执行发生**在目标线程、目标进程**，没有新线程。
7. 载荷执行完后，攻击进程把属性指回原 header（或原值），`VirtualFreeEx` 清掉副本。窗口类名与 `GWLP_WNDPROC` 自始至终没变。

这条链的隐蔽点在于：所有「执行地址」都藏在一个属性值里，属性表本身在会话内可见但没人枚举；而 comctl32 只在消息分发时才解引用它，静态扫描窗口结构看不到异常。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明与锚点 |
| --- | --- | --- |
| L1 属性子类化链 | 仍然成立 | Win7–11 25H2 的 comctl32 仍用 `UxSubclassInfo`/`CC32SubclassInfo` 存头部；结构字段顺序在 2024–2026 未见公开变更，动手前仍应用目标 build 实测校验 |
| L2 跨进程 SetProp | 条件可用 | 同会话、同桌面、目标完整性级别不高于调用方时成功；UIPI 拦截表现为 `SetPropW` 返回 0、`GetLastError()=5` |
| L3 explorer 定位 | 窗口收窄 | Win10/11 的 Shell 窗口层级多次调整（`Progman`/`WorkerW`/`Shell_TrayWnd` 分工变化），硬编码 `FindWindowEx` 链在部分 build 上找不到 `SHELLDLL_DefView` |
| L4 直接改 WNDPROC | 已失效 | Win8 起 `SetWindowLongPtrW(GWLP_WNDPROC)`/`SetClassLongPtrW(GCLP_WNDPROC)` 对跨进程窗口被拒，仅历史题可用 |
| L5 通用检测 | 窗口收窄 | 2023 年后的 EDR 已把「窗口属性指向私有页」「explorer 私有可执行页」列为规则；但属性表本身仍无系统级审计 |
| 历史结论 | 仅历史题 | 「PROPagate 对杀软完全不可见」「改属性无需任何目标内存」都只在 2017 年语境成立：header 副本与载荷页仍要落在目标里 |

判断口径：先确认窗口属于同会话、同桌面，再确认目标完整性级别不高于调用方，最后确认目标窗口的属性表里已有 `UxSubclassInfo`（没有属性就没有链可取，得退回变体 3）。三步都过才谈「窗口内」。

### 取证与检测面

- **属性枚举**：Spy++ 的 Properties 页、或 `GetPropW` 逐个名字试探，能看到 `UxSubclassInfo` 的指针值；值落在 `MEM_PRIVATE` 页就是强信号。
- **结构比对**：把内存里的 header 与 comctl32 的期望布局比对，重点看 `dwThreadId` 是否等于窗口所属线程、`uAlloc` 是否与 `CallArray` 实际容量自洽。
- **调用栈**：抓现场时让目标 GUI 线程正处在 `DispatchMessageW` 内，栈上 `KiUserCallbackDispatcher` 之后的第一帧地址就能直接判定。
- **进程访问**：Sysmon 事件 10（ProcessAccess）里对 GUI 进程的 `0x1F0FFF`/`0x1F1FFF` 组合，配合无远程线程，是 PROPagate 的典型侧影。
- **内存扫描**：`pe-sieve` 的 implant 报告会把「私有页 + 可执行 + 无模块归属」列出来，配合 `HollowsHunter` 做全量比对。

## 攻击链与解题流程

### Step 1 侦察：定位窗口与消息泵

**目的**：找到目标进程里挂着子类化链的窗口，确认它确实由目标进程的 GUI 线程泵消息。

**命令**：

```powershell
# 只读：列出 explorer 的顶层窗口与类名（PowerShell P/Invoke）
Add-Type -Namespace Win32 -Name Wnd -MemberDefinition @'
[DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, System.Text.StringBuilder sb, int n);
[DllImport("user32")] public static extern IntPtr GetWindow(IntPtr h, uint cmd);
'@
# 先用 Spy++ 或 System Informer 的窗口页拿到候选 HWND，再用上面三个 API 交叉核对
```

**失败分支**：

- `FindWindow("Progman")` 返回 0：不同 build 的桌面窗口类名不同，改用 `EnumWindows` 全量枚举再按类名过滤。
- 找到窗口但 `GetWindowThreadProcessId` 的 PID 不是 explorer：目标窗口属于别的 shell 宿主（如 `StartMenuExperienceHost`），换目标或改注入点。
- 窗口线程不在消息泵里（`GetGUIThreadInfo` 显示无活动队列）：投递的消息会排队但不分发，需先确认该窗口能收到 `WM_PAINT`/`WM_TIMER`。

### Step 2 读取属性与原始 header

**目的**：确认 `UxSubclassInfo` 存在、取到原 header 指针与内容，作为副本的底稿。

**命令**：

```powershell
# 只读：跨进程读取属性值（需要 PROCESS_VM_READ 与 QueryInformation）
Add-Type -Namespace Win32 -Name Prop -MemberDefinition @'
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern IntPtr GetPropW(IntPtr hWnd, string name);
[DllImport("kernel32")] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
'@
# GetPropW 返回的就是 header 指针（可能为 0，表示该窗口没有子类化链）
```

**失败分支**：

- `GetPropW` 返回 0：该窗口没有被 comctl32 子类化，属性名也不存在；此时要么换窗口，要么走变体 5（自己造属性并找调用点）。
- `ReadProcessMemory` 返回 0 且 `GetLastError() = 299`（`ERROR_PARTIAL_COPY`）：跨位数读取或地址无效，检查调用方与目标是否同为 64 位。
- 读到内容但 `dwThreadId` 与窗口所属线程不符：属性指向的可能是另一线程的链，跨线程分发会被拒。

### Step 3 在目标里构造 header 副本与载荷页

**目的**：把原始 header 复制一份、改掉 `pfnSubclass`，并把载荷放进可执行页。

**命令**：

```c
// 伪代码：副本与载荷都落在目标进程
PVOID hdr = VirtualAllocEx(hTarget, NULL, sizeofHeader, MEM_COMMIT, PAGE_READWRITE);
PVOID code = VirtualAllocEx(hTarget, NULL, codeLen, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
ReadProcessMemory(hTarget, origHeader, localBuf, sizeofHeader, NULL);
localBuf->CallArray[0].pfnSubclass = (SUBCLASSPROC)code;   // 只改这一个指针
WriteProcessMemory(hTarget, hdr, localBuf, sizeofHeader, NULL);
WriteProcessMemory(hTarget, code, sc, codeLen, NULL);
```

**失败分支**：

- `VirtualAllocEx` 返回 NULL 且 `GetLastError() = 5`：目标拒绝 `PROCESS_VM_OPERATION`，换目标或改用目标已提交的私有页。
- header 副本布局错位：`sizeofHeader` 按目标 build 的实际 `uAlloc` 计算，少算会让 `CallArray` 越界；崩溃地址落在 `pfnSubclass` 之后的偏移是典型症状。
- 载荷页为 `PAGE_EXECUTE_READ` 但代码需要写：确认载荷自身不依赖可写数据段，否则另分配一块 RW。

### Step 4 替换属性并触发分发

**目的**：让属性指向副本，再投一条会被分发的消息，使 comctl32 走到 `pfnSubclass`。

**命令**：

```c
// 伪代码：跨进程写属性（UIPI 决定成败）
SetPropW(hWnd, L"UxSubclassInfo", (HANDLE)hdr);
PostMessageW(hWnd, WM_CLOSE, 0, 0);   // 也可用 WM_PAINT / WM_TIMER
```

**失败分支**：

- `SetPropW` 返回 0、`GetLastError() = 5`：UIPI 拦截（目标完整性级别更高）或会话/桌面不同；`ChangeWindowMessageFilterEx` 只影响消息，不影响 `SetProp`，别指望它。
- `SetPropW` 返回非 0 但目标没执行：消息没被分发（窗口不可见、线程不在泵里），换触发消息或用 `SendMessageW` 同步触发。
- 目标进程崩溃 `0xC0000005`、地址在 `pfnSubclass` 附近：`dwThreadId`/`pFrameCur` 不自洽，回调返回时帧链断裂。
- explorer 收到消息后重启：触发消息选得过猛（如 `WM_CLOSE` 关掉了 shell 窗口），换 `WM_PAINT`/`WM_TIMER` 之类的无害消息。

### Step 5 验证、恢复与清理

**目的**：确认执行发生、把属性还原、释放副本，并留下可复核的证据。

**命令**：

```powershell
# 只读：确认属性已还原、目标进程仍在
Add-Type -Namespace Win32 -Name Prop -MemberDefinition @'
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern IntPtr GetPropW(IntPtr hWnd, string name);
'@
[Win32.Prop]::GetPropW([IntPtr]<hwnd>, 'UxSubclassInfo')
```

```powershell
# 只读：目标进程私有可执行页（pe-sieve 或等效）
# pe-sieve64.exe /pid <explorer_pid> /shellc /dmode 3
```

**失败分支**：

- 属性还原失败（`SetPropW` 返回 0）：原 header 指针已丢失，只能靠提前记录的 `origHeader` 再写一次；写不回去时目标窗口的子类化链会一直指向已释放页，下一次消息分发直接崩溃。
- `VirtualFreeEx` 返回 0：副本仍被 comctl32 引用（`uRefs` 未归零），先还原属性再释放。
- 目标进程已重启：explorer 重启后所有窗口重建，属性链与载荷页一起消失，攻击痕迹只剩事件日志里的进程访问。

## 常见变体与绕过

### 变体 1：经典 PROPagate（UxSubclassInfo）

主题控件走 `UxSubclassInfo`，把 `CallArray[0].pfnSubclass` 换成载荷。检测差异：属性名固定，规则可直接按名字匹配，重点是值的页属性。

### 变体 2：CC32SubclassInfo（非主题控件）

comctl32 在非主题路径下用 `CC32SubclassInfo`。检测差异：属性名不同、结构布局相同，只看 `UxSubclassInfo` 的规则会漏。

### 变体 3：历史 WNDPROC 替换

Win8 之前直接 `SetWindowLongPtrW(GWLP_WNDPROC)` 或 `SetClassLongPtrW(GCLP_WNDPROC)` 改别的进程窗口。检测差异：`GWLP_WNDPROC` 值变化本身就是证据；Win8+ 上调用直接失败，只能出现在旧系统题里。

### 变体 4：改 dwRefData 而不是 pfnSubclass

保留原 `pfnSubclass`，只把 `dwRefData` 换成指向伪造对象的指针，让原回调在处理消息时使用攻击者数据。检测差异：函数指针全部合法，只有上下文指针落在私有页，静态规则更难命中。

### 变体 5：自定义属性 + 找调用点

不用 comctl32 的属性名，改用某个第三方库（如某输入法、某壳）自己 `GetProp` 的属性，把载荷塞进它期望的结构。检测差异：属性名未知，需要先逆向目标进程的属性读取代码才能定位。

### 变体 6：复用目标已有 header

不分配新 header，直接改原 header 的 `CallArray[0].pfnSubclass`（原地改 8 字节），省掉属性替换步骤。检测差异：属性值不变，只有 header 内部被改，需要读内存才能发现。

### 变体 7：消息选择

`WM_PAINT`、`WM_TIMER`、`WM_CLOSE`、`WM_NCCALCSIZE` 都能触发子类化分发，选哪个取决于窗口是否可见、是否在泵里。检测差异：触发消息类型不同，行为时间线跟着变。

### 变体 8：批量广播

`EnumWindows` 枚举全部顶层窗口，对每个带子类化链的窗口都替换属性，提高命中率。检测差异：短时间内大量 `SetPropW` 调用，属性表被成片改动。

### 变体 9：时间分离与去重

先改属性，隔一段时间再投消息；`WM_CLOSE` 这类消息只投一次，避免重复执行导致崩溃。检测差异：`SetPropW` 与消息投递的时间差拉开，单点关联规则失效，需要跨时段链条。

## 工具与脚本模板

1. **Spy++**：查看窗口层级、类名、属性页，直接看到 `UxSubclassInfo` 的值。
2. **System Informer**：进程属性页看窗口、线程与私有内存区域，比任务管理器细。
3. **WinDbg**：`dt` 解析 `_SUBCLASS_HEADER` 布局，`!analyze -v` 看崩溃地址是否落在 `pfnSubclass`。
4. **x64dbg**：在 `KiUserCallbackDispatcher` 下断，观察 `DispatchMessageW` 之后的第一跳。
5. **API Monitor**：抓 `SetPropW`/`GetPropW`/`PostMessageW` 的调用与参数。
6. **Process Monitor**：窗口属性本身不出现在文件/注册表事件里，用于排除其他线索。
7. **Sysmon**：事件 10（ProcessAccess）看目标 GUI 进程被谁打开过；事件 8 缺席是「无远程线程」的旁证。
8. **pe-sieve**：`/shellc /dmode 3` 报出目标进程私有可执行页。
9. **HollowsHunter**：全量扫描，对比注入前后的私有页集合。
10. **Volatility 3**：内存镜像里枚举窗口对象与属性，配合 `windows.windowstations` 插件定位会话。
11. **Wine / ReactOS 的 comctl32 子类化实现**：结构与分发逻辑的可读参考，用来校验字段顺序（文件路径随版本变动，以仓库当前布局为准）。
12. **只读核查脚本**（PowerShell，只枚举属性不修改）：

```powershell
# 只读：枚举目标窗口上的属性名与值，标出指向私有页的值
Add-Type -Namespace Win32 -Name PropApi -MemberDefinition @'
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern IntPtr GetPropW(IntPtr hWnd, string lpString);
[DllImport("user32", CharSet=CharSet.Unicode)] public static extern int EnumPropsExW(IntPtr hWnd, PropEnumProcEx proc, IntPtr lParam);
[DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
public delegate int PropEnumProcEx(IntPtr hWnd, string lpString, IntPtr hData, IntPtr lParam);
'@

$names = @('UxSubclassInfo', 'CC32SubclassInfo')
foreach ($n in $names) {
    $v = [Win32.PropApi]::GetPropW([IntPtr]<hwnd>, $n)
    if ($v -ne [IntPtr]::Zero) {
        '{0} -> 0x{1:X}' -f $n, $v.ToInt64()
    }
}
$procId = 0
[void][Win32.PropApi]::GetWindowThreadProcessId([IntPtr]<hwnd>, [ref]$procId)
"window pid=$procId"
```

> `EnumPropsExW` 的回调需要委托，示例只做「按名字取值」，避免回调生命周期问题；取值后应把指针与目标进程模块区间比对——落在私有堆/栈/匿名页的一律可疑，落在 comctl32 映像里的属于正常链。只读取值，不要 `RemovePropW`。

## 易错点与验证

| 易错点 | 现象 | 原因 | 验证方式 |
| --- | --- | --- | --- |
| 以为改 WNDPROC 还能跨进程 | `SetWindowLongPtrW` 返回 0、`GetLastError()=5` | Win8 起对跨进程窗口过程写入被拒 | 直接看返回值与错误码，别在 Win11 上复刻 Win7 步骤 |
| 硬编码 `Progman` 链 | `FindWindowEx` 找不到 `SHELLDLL_DefView` | Shell 窗口层级随 build 变化 | `EnumWindows` 全量枚举后按类名与 PID 过滤 |
| 属性名猜错 | `GetPropW` 返回 0 | 主题/非主题走 `UxSubclassInfo` 或 `CC32SubclassInfo` | 两个名字都试，再枚举属性表 |
| header 副本长度算错 | 崩溃地址在 `pfnSubclass` 之后 | `uAlloc` 与实际 `CallArray` 容量不一致 | 按目标 build 的 `uAlloc` 计算 `sizeofHeader` |
| 伪造帧链不自洽 | 回调返回时 `0xC0000005` | `pFrameCur`/`uDeepestCall` 与调用栈不匹配 | 抓 `KiUserCallbackDispatcher` 现场核对帧指针 |
| 跨线程/跨会话 | `SetPropW` 成功但目标不执行 | `dwThreadId` 校验、桌面隔离 | 对比窗口线程 ID 与会话号 |
| 触发消息被 UIPI 过滤 | `PostMessageW` 返回 0 | 消息被目标窗口的消息过滤器挡掉 | `ChangeWindowMessageFilterEx` 只对消息生效，且需相应权限 |
| 忘记还原属性 | 目标下次消息分发崩溃 | 属性指向已释放副本 | 攻击前后各取一次 `GetPropW` 值做对比 |

## 进阶方向

- **结构语义逆向**：在 `comctl32!DefSubclassProc` 附近下断，实测 `_SUBCLASS_FRAME` 的压栈顺序与 `uCallIndex` 递增时机，形成 build 无关的字段校验清单。
- **多版本窗口定位**：写一个跨 Win10 1809–Win11 25H2 的窗口探测脚本，记录 `Progman`/`WorkerW`/`Shell_TrayWnd` 的层级差异，把「硬编码链」换成自适应枚举。
- **检测工程**：用 ETW 的窗口属性/消息事件建立基线，量化「属性值指向私有页」在正常软件中的出现率，评估误报。
- **内存取证**：在 Volatility 3 里写插件，从 `tagWND` 反查属性表与子类化链，恢复被还原前的 header 副本。
- **CTF 出题**：给一份 explorer 的窗口属性快照与一段崩溃转储，要求判断被替换的指针、触发消息类型与还原时机。

## 参考来源

1. [theevilbit — PROPagate PoC（injection 仓库源码）](https://github.com/theevilbit/injection/blob/master/PROPagate/PROPagate/PROPagate.cpp)（访问于 2026-12-14）
2. [Microsoft Learn — Subclassing Controls](https://learn.microsoft.com/en-us/windows/win32/controls/subclassing-overview)（访问于 2026-12-14）
3. [Microsoft Learn — SetPropW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setpropw)（访问于 2026-12-14）
4. [Microsoft Learn — SetWindowLongPtrW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowlongptrw)（访问于 2026-12-14）
5. [Microsoft Learn — Window Procedures](https://learn.microsoft.com/en-us/windows/win32/winmsg/window-procedures)（访问于 2026-12-14）
6. [Microsoft Learn — SetWindowSubclass](https://learn.microsoft.com/en-us/windows/win32/api/commctrl/nf-commctrl-setwindowsubclass)（访问于 2026-12-14）
7. [MITRE ATT&CK T1055.011 Extra Window Memory Injection](https://attack.mitre.org/techniques/T1055/011/)（访问于 2026-12-14）
8. [pe-sieve — 私有可执行页与 implant 报告](https://github.com/hasherezade/pe-sieve)（访问于 2026-12-14）
