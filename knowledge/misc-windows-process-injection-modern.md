---
title: "CTF Misc - 现代进程注入原语（APC/线程劫持/Early Bird）"
categories: ["misc"]
topics:
  - "注入五要素与访问掩码"
  - "Early Bird 的挂起窗口"
  - "APC 投递与 alertable 状态"
  - "线程劫持的 CONTEXT 偏移"
  - "ETW-TI 注入事件号"
  - "跨会话与完整性限制"
signals:
  - "Sysmon 10 的 GrantedAccess 为 0x143A 或 0x1F0FFF"
  - "Sysmon 8 的 StartModule 为空且 StartAddress 在私有页"
  - "ETW-TI 出现 1/2/4/7 组合事件且目标为同一 PID"
  - "进程创建后 50ms 内出现同 PID 的 APC 投递"
  - "线程 Rip 指向私有页而 StartAddress 仍在 ntdll"
  - "whoami /groups 显示 Mandatory Label 为 Medium"
  - "OpenProcess 返回 ERROR_ACCESS_DENIED 且目标为 lsass"
load_when: "需要在宿主进程执行代码、判断哪种注入在当前 Windows 版本与 EDR 下存活率最高时加载"
---

# CTF Misc - 现代进程注入原语（APC/线程劫持/Early Bird）

> **适用版本**：Windows 10 1809–22H2、Windows 11 21H2–24H2（含 24H2 的 26100）、Windows Server 2019/2022/2025；x64 与 WOW64 分别标注
> **最后更新**：2026-12-13
> **覆盖**：注入五要素与访问掩码、`NtCreateUserProcess` 的 Early Bird 窗口、APC 与 `NtQueueApcThreadEx` 语义、线程劫持的 CONTEXT 偏移与死锁风险、ETW-TI 事件号与 Sysmon 字段
> **参考**：Microsoft Learn 的进程/线程 API 文档、ETW-TI provider 清单、Sysmon 事件 8/10 文档、MITRE ATT&CK T1055 子技术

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

现代注入的"现代"体现在两个方向：一是把执行原语换成更难被用户态 hook 看见的（APC、上下文切换、section 映射），二是把时序压到进程初始化完成之前（Early Bird）。但无论怎么换，**打开进程、分配内存、写入内容、改权限、触发执行**这五件事一件都少不了，只是可以合并或换实现。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| Sysmon 10 `GrantedAccess` 含 `0x1F0FFF` | 请求了全部进程权限，正常程序极少这样 | 看 `CallTrace` 与 `SourceImage` |
| `GrantedAccess` 为 `0x143A` | 典型的 VM_WRITE+VM_OPERATION+CREATE_THREAD 组合 | 对齐同 PID 的 8/25 事件 |
| Sysmon 8 `StartModule` 为空 | 新线程起点不在任何已加载模块 | dump `StartAddress` 前 0x40 字节 |
| `StartAddress` 落在 `MEM_PRIVATE` 页 | 线程从私有内存开始执行 | `VirtualQueryEx` 确认 `Type=0x20000` |
| 进程创建后 <100ms 内出现对同 PID 的 `ProcessAccess` | Early Bird 或 APC 抢跑特征 | 对齐 `ProcessStart` 的时间戳 |
| ETW-TI 事件 1/2/4/7 指向同一 `TargetProcessId` | 分配→改权限→投 APC→写入 的完整链 | 取 `CallStack` 判定发起方 |
| 目标进程无网络行为但存在 `NtMapViewOfSection` 远程映射 | section 注入，绕开了 `WriteProcessMemory` | 查 `TASK_MAP_VIEW_REMOTE`(3) |
| `whoami /groups` 的完整性级别低于目标 | 跨完整性写入会被 MIC 拒绝 | 换同级别宿主或提权 |

按"可见度"给这些原语排序，从高到低大致是：`CreateRemoteThread`（Sysmon 8 + TI 全recorded）、`NtCreateThreadEx` 同前、APC（Sysmon 无事件，只有 TI 4）、线程劫持（无 Sysmon 事件，只有 TI 5）、section 映射（TI 3，无 write 事件）。所以"现代"的第一诉求往往不是"更难写"，而是"少触发一个事件"。

但少触发不等于不可见：TI 的 `*_REMOTE` 系列是按"目标不是自己"来触发的，只要跨进程，就一定会留下至少一条。真正完全不进 TI 的只有进程内自我修改，那已经不是注入而是自解码。

## 核心知识点

### 1. 五要素与当代 API/常量面

打开进程用 `OpenProcess`/`NtOpenProcess`，访问掩码要凑齐：`PROCESS_CREATE_THREAD 0x0002`、`PROCESS_VM_OPERATION 0x0008`、`PROCESS_VM_READ 0x0010`、`PROCESS_VM_WRITE 0x0020`、`PROCESS_QUERY_INFORMATION 0x0400`、`PROCESS_SUSPEND_RESUME 0x0800`。最小可用组合通常是 `0x043A`（写+读+操作+查询）或加 `0x0002` 成 `0x043A|0x0002 = 0x043A`，全权限是 `0x1F0FFF`。

分配用 `VirtualAllocEx`，最终落到 `NtAllocateVirtualMemory`，`flAllocationType = MEM_COMMIT|MEM_RESERVE (0x3000)`，`flProtect` 从 `PAGE_READWRITE (0x04)` 起、写完再 `VirtualProtectEx` 到 `PAGE_EXECUTE_READ (0x20)`，比一步 `PAGE_EXECUTE_READWRITE (0x40)` 少一个"私有 RWX"告警。`NtAllocateVirtualMemoryEx` 多了 `MEM_EXTENDED_PARAMETER` 数组，可以指定 `MemExtendedParameterAddressRequirements` 来要求就近分配（贴着目标模块放，便于相对寻址），Win10 1803 之后可用、1809 后广泛出现在实现里。

写入用 `WriteProcessMemory` → `NtWriteVirtualMemory`；如果不想留"写"事件，可改用 section：`NtCreateSection(SEC_COMMIT, PAGE_EXECUTE_READWRITE)` + `NtMapViewOfSection` 映射到目标进程，此时触发的是 `TASK_MAP_VIEW_REMOTE`(3) 而不是 WRITEVM(7)。

触发执行的三条主路：`CreateRemoteThread`/`NtCreateThreadEx`（新线程，Sysmon 8 必记）、`QueueUserAPC`（无新线程，依赖目标线程 alertable）、`SetThreadContext`（改现有线程的 `Rip`，无新线程也无 APC）。

权限上还要注意 `SeDebugPrivilege`：即使 DACL 允许，跨会话或跨用户打开进程仍需该特权；`whoami /priv` 里显示 `Enabled` 才真正生效，`Disabled` 状态下 `AdjustTokenPrivileges` 打开才管用。

### 2. Early Bird：`NtCreateUserProcess` 的挂起窗口

`NtCreateUserProcess` 的签名是：`(PHANDLE ProcessHandle, PHANDLE ThreadHandle, ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess, POBJECT_ATTRIBUTES ProcessObjectAttributes, POBJECT_ATTRIBUTES ThreadObjectAttributes, ULONG ProcessFlags, ULONG ThreadFlags, PRTL_USER_PROCESS_PARAMETERS ProcessParameters, PPS_CREATE_INFO CreateInfo, PPS_ATTRIBUTE_LIST AttributeList)`。它的关键特性是**返回时进程对象已建立，但主线程还没有执行到用户态的第一条指令**。

`PS_ATTRIBUTE_LIST` 里与注入相关的常用项是 `PsAttributeImageName = 5`（指定映像路径）与 `PsAttributeMitigationOptions = 16`（按位关闭/开启缓解），编号按 `PS_ATTRIBUTE_NUM` 递增，随 build 扩展，跨版本硬编码编号会踩坑。

Early Bird 的做法：在 `NtCreateUserProcess` 返回后立刻 `NtQueueApcThread(ThreadHandle, payload, ...)`，主线程随后在加载器里走 `LdrInitializeThunk` → `LdrpInitialize` → 末尾 `NtTestAlert`，这个调用点会把队列里的 APC 执行掉。因为此时进程的用户态 DLL（包括 EDR 注入的 hook DLL）可能尚未完成初始化，载荷有机会抢在 hook 生效前跑起来。

必须说清这个"抢跑"不是保证：EDR 的 DLL 注入由内核回调在进程创建时发起，注入时机与 `LdrpInitialize` 的进度是竞争关系；在多数商业 EDR 上，`LdrpInitialize` 通知（`Microsoft-Windows-Kernel-Process` 的 `ProcessStart` 之后）早于 APC 执行，所以 Early Bird 在 2020 年之后的实战价值主要是"减少 Sysmon 8 事件"，而不是"绕过 hook"。

版本状态：技术本身在 Win10 1809–Win11 24H2 上仍可用（`NtCreateUserProcess` 未文档化但未被移除），失败形态通常是 APC 未执行导致进程挂起在初始化、或直接 `STATUS_PROCESS_IS_TERMINATING`。

### 3. APC 注入与 ETW-TI 的 `TASK_QUEUEUSERAPC_REMOTE`

`QueueUserAPC(PAPCFUNC pfnAPC, HANDLE hThread, ULONG_PTR dwData)` 只是 `NtQueueApcThread` 的包装。用户态 APC 的投递规则是：只有线程处于 **alertable 等待**（`SleepEx(..., TRUE)`、`WaitForSingleObjectEx(..., TRUE)`、`MsgWaitForMultipleObjectsEx(..., MWMO_ALERTABLE)`、`SignalObjectAndWait`）时才会执行；否则 APC 在队列里排队，直到线程下次进入 alertable 状态。

这解释了经典 APC 注入的前置条件：目标线程必须"可唤醒"。浏览器、Office、资源管理器的主线程通常满足；纯计算线程不满足。工程上的替代是 `NtQueueApcThreadEx`，它多了 `UserApcFlags` 参数，传 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC (1)` 时 APC 不要求 alertable，会在下一个内核→用户转换点被投递。`NtQueueApcThreadEx2` 进一步加了 `ApcRoutine` 与 `ApcArgument` 的分离，Win11 22H2（22621）之后可用。

为什么 Win10 之后这条路变难：内核在 `NtQueueApcThread` 的跨进程分支里调用 TI 的 logger，记录事件 4（`QUEUEUSERAPC_REMOTE`），字段包含 `TargetProcessId`、`TargetThreadId`、`ApcRoutine` 与 `CallStack`。也就是说 APC 注入不再"无事件"，只是"没有 Sysmon 事件"。

还有一个常被忽略的细节：APC 例程的地址必须在目标进程可执行。如果 `ApcRoutine` 指向发起方进程的地址，目标进程执行时会因页不存在直接崩（`0xC0000005`）。所以必须先分配并写入，再排队，顺序不能反。

### 4. 线程劫持：CONTEXT 偏移与死锁风险

线程劫持的三步：`SuspendThread(hThread)` → `GetThreadContext(hThread, &ctx)` → 改 `ctx.Rip`/`ctx.Rsp` → `SetThreadContext` → `ResumeThread`。所需的线程权限是 `THREAD_SUSPEND_RESUME 0x0002`、`THREAD_GET_CONTEXT 0x0008`、`THREAD_SET_CONTEXT 0x0010`，用 `OpenThread` 拿。

x64 `CONTEXT` 的关键偏移必须记准：`ContextFlags` 在 0x30、`Rsp` 在 0x98、`Rbp` 在 0xA0、`Rax` 在 0x78、`Rcx` 在 0x80、`Rip` 在 0xF8，结构体总大小 0x4D0。`ContextFlags` 要设 `CONTEXT_FULL = 0x0010000B`（即 `CONTEXT_AMD64(0x00100000) | CONTEXT_CONTROL(0x1) | CONTEXT_INTEGER(0x2) | CONTEXT_FLOATING_POINT(0x8)`），漏掉 `CONTEXT_CONTROL` 会导致 `GetThreadContext` 返回 `FALSE` 且 `GetLastError` 为 5。

死锁是这条路最常见的失败：被挂起的线程可能正持有 `ntdll` 的 `LdrpLoaderLock`、堆锁或 `kernelbase` 的临界区，直接把 `Rip` 改走等于把锁永久留在手里，目标进程随后任何 `LoadLibrary`/堆操作都会卡死。判断依据是挂起时的等待原因与调用栈：如果栈顶在 `RtlEnterCriticalSection`/`LdrpFindOrMapDll` 附近，就不要劫持这条线程。

另一个边界：`SetThreadContext` 改 `Rip` 后线程的 `StartAddress`（由 `NtQueryInformationThread(ThreadQuerySetWin32StartAddress = 9)` 返回）**不会变**，所以"StartAddress 在模块内"这条判据对劫持无效——真正能看出问题的是 `Rip` 与 `StartAddress` 不一致，以及 `Rsp` 落在非常规栈位置。

### 5. 跨会话、完整性与 PPL 的限制矩阵

跨会话：Windows 的会话隔离让 Session 0 的服务进程无法直接操作交互式会话的进程，`NtOpenProcess` 会返回 `STATUS_ACCESS_DENIED`。判定用 `ProcessIdToSessionId` 比对当前会话；跨会话需要 `SeDebugPrivilege` 且目标 DACL 允许，即使如此也受 `SeTcbPrivilege` 与桌面隔离影响。

完整性级别（MIC）：低完整性进程向中/高完整性进程写内存会被拒，报 `ERROR_ACCESS_DENIED (5)`；同一个可执行文件在"以管理员身份运行"与普通双击下拿到的 IL 不同，注入成功率也不同。`whoami /groups` 里的 `Mandatory Label\Medium Mandatory Level` 就是当前 IL，`icacls` 能看到对象的 mandatory label ACE。

PPL（Protected Process Light）：`lsass.exe`、Defender 的 `MsMpEng.exe` 等以 PPL 运行，`PROCESS_PROTECTION` 信息由 `PsProtectedSigner*` 编码，即使管理员 `OpenProcess(PROCESS_ALL_ACCESS)` 也返回 `ERROR_ACCESS_DENIED`。验证方式是 `OpenProcess` 探测 + 目标 `System Informer` 的 Protection 列，不要用"我是管理员所以能开"这个假设。

AppContainer 与作业对象也会挡：AppContainer 进程的网络与文件能力受限，向其注入需要 `PROCESS_CREATE_PROCESS` 并且目标不能被 job 的 `JOB_OBJECT_LIMIT_*` 阻断子进程。

| 限制 | 触发条件 | 报错/现象 | 绕过方向 |
| --- | --- | --- | --- |
| 会话隔离 | 目标在不同 Session | `STATUS_ACCESS_DENIED` | 在同会话找宿主，或服务化 |
| MIC | 低 IL 写高 IL | `ERROR_ACCESS_DENIED`(5) | 提权到同/更高 IL |
| PPL | 目标是受保护进程 | `ERROR_ACCESS_DENIED` | 放弃，改用户态宿主 |
| AppContainer | 目标是 AC 进程 | 打开成功但写入失败 | 用 AC 内已有句柄 |

### 6. 检测侧：Sysmon、ETW-TI 与扫描节律

Sysmon 事件 8（CreateRemoteThread）字段：`SourceImage`、`TargetImage`、`NewThreadId`、`StartAddress`、`StartModule`、`StartFunction`。`StartModule` 为空是硬信号，但注意 Sysmon 只在能解析符号时才填 `StartFunction`。

Sysmon 事件 10（ProcessAccess）字段：`SourceImage`、`TargetImage`、`GrantedAccess`、`CallTrace`（13.x 起）。`GrantedAccess` 的常见可疑值：`0x1F0FFF`（全权限）、`0x143A`、`0x1410`（读+查询，常出现在凭据转储而非注入）、`0x1010`。仅凭 `0x143A` 不足以定性——很多合法工具（调试器、备份软件）也用这个组合，必须叠加 `CallTrace` 与父子关系。

ETW-TI 事件号（`Microsoft-Windows-Threat-Intelligence`，GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）：1 = `ALLOCVM_REMOTE`、2 = `PROTECTVM_REMOTE`、3 = `MAP_VIEW_REMOTE`、4 = `QUEUEUSERAPC_REMOTE`、5 = `SETTHREADCONTEXT_REMOTE`、6 = `READVM_REMOTE`、7 = `WRITEVM_REMOTE`，编号随 build 向后扩展。事件的 `CallStack` 由内核采集，比用户态 `CallTrace` 更难伪造；provider 只对 PPL/签名消费者开放。

`Microsoft-Windows-Kernel-Process`（GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`）的 `ProcessStart`/`ThreadStart` 提供进程与线程起点，`ThreadStart` 的 `StartAddr` 与模块区间比对，能覆盖 Sysmon 8 拿不到的场景（比如 `NtCreateThreadEx` 带 `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER`）。

扫描节律：EDR 在 `NtProtectVirtualMemory` 返回后通常立即对新页做一次定向扫描（判 PE 头、判 `MZ`/`PE\0\0`、判高熵私有页），这与"写入后马上执行"的注入直接对撞；把写入与执行间隔拉长、或改用 section 映射可降低被即时扫描命中的概率，但会增加 TI 事件数。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（注入五要素、APC 投递与 alertable 语义、`CONTEXT` 与线程环境）｜L2 实现/库层（`VirtualAllocEx`/`WriteProcessMemory`/`NtQueueApcThreadEx`/`NtCreateUserProcess`、Sysmon 8/10 字段）｜L3 工具/环境层（ETW-TI 订阅权限、PPL、MIC、CET 与 24H2 默认缓解）｜L4 题型/出题层（"哪种注入最安静"在 CTF 里是否还是有效出题点）。
- **L1｜五要素与访问掩码**：仍然成立。打开、分配、写入、改保护、触发这五件事一件不少，`0x1F0FFF` 全权限与 `0x043A`（VM_OPERATION|VM_READ|VM_WRITE|QUERY）的掩码语义未变；`VirtualAllocEx` 先 `PAGE_READWRITE` 再 `VirtualProtectEx` 到 `PAGE_EXECUTE_READ` 的顺序仍比一步 RWX 少一条"私有可执行页"告警。
- **L2｜APC 与 alertable 前置条件**：条件可用。`QueueUserAPC` 只在目标线程 alertable 等待时执行，`NtQueueApcThreadEx` 的 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC` 才不要求 alertable（Win10 1809 起），`NtQueueApcThreadEx2` 要 22621 以上；在 24H2 上先 `GetProcAddress` 探测导出是否存在，比按版本号猜更稳。
- **L3｜"APC 注入没有事件"这一说法**：已失效。Win10 之后内核在 `NtQueueApcThread` 的跨进程分支里记 TI 事件 4（`QUEUEUSERAPC_REMOTE`），带 `TargetProcessId`、`ApcRoutine` 与内核 `CallStack`；APC 只是"没有 Sysmon 事件"，对订阅了 ETW-TI 的 EDR 仍留一条，正文按可见度排序的那张表到 2026 年依然成立。
- **L2｜Early Bird 的抢跑价值**：窗口收窄。`NtCreateUserProcess` 返回时进程已建、主线程未执行首条指令的窗口仍在（Win10 1809–Win11 24H2 可用），但 EDR 的 hook DLL 注入通常早于 `LdrpInitialize` 末尾的 `NtTestAlert`，所以 2020 年后它的实际收益是"少一条 Sysmon 8"而不是"绕过 hook"，失败形态是进程挂在初始化。
- **L2｜线程劫持与 `StartAddress` 判据**：仍然成立。`SuspendThread`→`GetThreadContext`→改 `Rip`/`Rsp`→`SetThreadContext` 的路径未变，`ContextFlags` 漏 `CONTEXT_CONTROL` 仍返回 FALSE 且 err=5；关键判据仍是 `Rip` 与 `StartAddress`（`ThreadQuerySetWin32StartAddress=9`）不一致，只改 `Rip` 不会改 `StartAddress`，所以"起点在模块内"证明不了没被劫持。
- **L2｜线程劫持的死锁风险**：仍然成立。被挂起线程若正持 `LdrpLoaderLock`、堆锁或 `kernelbase` 临界区，改走 `Rip` 等于把锁永久留下，目标进程随后任何 `LoadLibrary` 或堆操作都会卡死；挂起前看栈顶是否在 `RtlEnterCriticalSection`/`LdrpFindOrMapDll` 附近，这条经验在 2023–2026 没有变化。
- **L3｜PPL 与 MIC 的限制矩阵**：仍然成立。`lsass.exe`、`MsMpEng.exe` 以 PPL 运行，管理员 `OpenProcess(PROCESS_ALL_ACCESS)` 也返回 `ERROR_ACCESS_DENIED`；低 IL 写高 IL 被 MIC 拒（错误码 `5`），跨 Session 得 `STATUS_ACCESS_DENIED`；24H2 上 Defender 的 PPL 配置更普遍，向受保护进程注入应先从候选里划掉。
- **L3｜CET 与硬件缓解对上下文改写的约束**：窗口收窄。Win11 24H2 上 CET 影子栈在更多进程上生效，直接改 `Rip`/`Rsp` 的线程劫持更容易触发控制流保护而崩溃；在目标进程内自建 `CONTEXT` 后触发 `NtContinue`、或改走 section 映射的变体相对稳，代价是 TI 事件从 5 换成 3。
- **L2｜检测工具与残留判据**：仍然成立。pe-sieve 0.3.9+ 的 `/threads /hooks /shellc /dmode 3` 与 hollows_hunter 全机扫描仍覆盖"线程起点不在模块内"和"私有可执行页"两类痕迹，`Get-InjectedThread` 的模块区间比对思路未变；Sysmon 8 的 `StartModule` 为空依旧是硬信号，但只在能解析符号时才填 `StartFunction`。
- **L4｜题型迁移**：条件可用。2023 年后 CTF 的注入题更常给"一段 Sysmon/ETW-TI 日志加一个 dump"让你判断用了哪种原语，而不是要求现场写注入器；正文那张按可见度排序的表仍是解题主线（`CreateRemoteThread` 最响、section 映射最轻），但答案要落在事件号 1/2/3/4/5/7 的组合上。
- **验证**：先 `whoami /priv` 与 `whoami /groups` 确认 `SeDebugPrivilege` 状态与 Mandatory Label，再用线程起点枚举脚本取 `ThreadQuerySetWin32StartAddress` 与模块区间比对，最后 `Get-WinEvent` 取 Sysmon 8/10 与同一 PID 的 ETW-TI 事件对时间序；三步在 19045/22631/26100 任一台机器上五分钟内可跑完。

## 攻击链与解题流程

### Step 1 建立权限与会话基线

**目的**：先确认手里的令牌有多少特权、目标在哪个会话与完整性级别，避免在"打不开"上浪费时间。

**命令**：

```powershell
whoami /priv | Select-String 'SeDebugPrivilege|SeImpersonatePrivilege|SeTcbPrivilege'
whoami /groups | Select-String 'Mandatory Label'
Get-Process -Name notepad | Select-Object Id, SessionId, Path
# 目标与当前是否同会话
$t = Get-Process -Name notepad | Select-Object -First 1
"self={0} target={1}" -f (Get-Process -Id $PID).SessionId, $t.SessionId
```

**失败分支**：`SeDebugPrivilege` 显示 `Disabled` 时不是没有特权，而是未启用，需要在进程内 `AdjustTokenPrivileges` 打开；`whoami /groups` 里出现 `Mandatory Label\High Mandatory Level` 说明当前已是高完整性，向 Medium 目标写反而可能被拒（方向性限制），改换同 IL 宿主；`Get-Process` 报 `Cannot find a process with the name` 说明名字写错，用 `Get-Process | Select-Object -First 20 Name` 找候选。

### Step 2 探测目标版本上可用的 API 面

**目的**：确认 `NtQueueApcThreadEx`/`NtQueueApcThreadEx2`/`NtAllocateVirtualMemoryEx` 这些"新版才有的"导出是否存在，决定用哪条原语。

**命令**：

```powershell
$sig = @'
using System;
using System.Runtime.InteropServices;
public class Nt {
  [DllImport("kernel32", CharSet=CharSet.Ansi)] public static extern IntPtr GetModuleHandle(string n);
  [DllImport("kernel32", CharSet=CharSet.Ansi)] public static extern IntPtr GetProcAddress(IntPtr h, string p);
}
'@
Add-Type $sig
$h = [Nt]::GetModuleHandle("ntdll.dll")
foreach ($f in 'NtAllocateVirtualMemoryEx','NtQueueApcThreadEx','NtQueueApcThreadEx2','NtCreateUserProcess','NtMapViewOfSectionEx') {
  $p = [Nt]::GetProcAddress($h, $f)
  "{0,-28} {1}" -f $f, $(if ($p -eq [IntPtr]::Zero) { "MISSING" } else { "0x{0:x}" -f $p.ToInt64() })
}
[Environment]::OSVersion.Version
```

**失败分支**：`Add-Type` 报 `The type name 'Nt' already exists` 是先前的会话残留，换类名或新开 PowerShell；某个导出为 `MISSING` 说明该 build 太旧（`NtQueueApcThreadEx2` 需要 22621 以上），退回 `NtQueueApcThreadEx` 或经典 APC；`OSVersion` 在 Windows 11 上仍报 10.0 是正常的，用 `Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' DisplayVersion` 看真实版本。

### Step 3 用无害标记验证远程内存通路

**目的**：只验证"打开-分配-写入-读回-释放"这条链是否通，不涉及执行，用来判断 EDR 是否在写入阶段就拦。

**命令**：

```powershell
$src = @'
import ctypes, sys
from ctypes import wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
pid = int(sys.argv[1])
MARK = b"CTF-PROBE-" + b"A" * 16
h = k32.OpenProcess(0x043A, False, pid)
if not h:
    print("OpenProcess err", ctypes.get_last_error()); sys.exit(1)
addr = k32.VirtualAllocEx(h, None, 0x1000, 0x3000, 0x04)
if not addr:
    print("VirtualAllocEx err", ctypes.get_last_error()); sys.exit(1)
print("alloc at 0x%x" % addr)
n = ctypes.c_size_t(0)
ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), MARK, len(MARK), ctypes.byref(n))
print("write", bool(ok), "bytes", n.value, "err", ctypes.get_last_error())
buf = ctypes.create_string_buffer(0x40)
ok2 = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, len(MARK), ctypes.byref(n))
print("read", bool(ok2), "match", buf.raw[:n.value] == MARK)
print("free", bool(k32.VirtualFreeEx(h, ctypes.c_void_p(addr), 0, 0x8000)))
'@
$src | Set-Content -Encoding UTF8 .\probe.py
python .\probe.py (Get-Process notepad).Id
```

**失败分支**：`OpenProcess err 5` 是 DACL 或 IL 不足，换同用户同 IL 的宿主；`VirtualAllocEx err 5` 说明句柄缺 `PROCESS_VM_OPERATION`，检查掩码是否写成 `0x043A`；`write False err 998` 是目标页不可写（`PAGE_READONLY`），`err 487` 是地址无效，两种情况都说明分配成功了但保护位不对，改用 `PAGE_READWRITE (0x04)` 而不是 `PAGE_EXECUTE_READ (0x20)`。

### Step 4 把事件与时间戳对齐

**目的**：确认 Sysmon 与 ETW-TI 在同一时间窗里是否把这条链记录下来，量出各事件的先后顺序。

**命令**：

```powershell
$t0 = (Get-Date).AddSeconds(-5)
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,8,10; StartTime=$t0
} -ErrorAction SilentlyContinue | ForEach-Object {
  $x = [xml]$_.ToXml()
  $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{
    T = $_.TimeCreated.ToString('HH:mm:ss.fff'); Id = $_.Id
    Src = $d['SourceImage']; Tgt = $d['TargetImage']; Acc = $d['GrantedAccess']
  }
} | Sort-Object T | Format-Table -AutoSize
```

**失败分支**：`Get-WinEvent` 返回空且无报错，说明时间窗内确实没有事件，把 `StartTime` 放宽到 60 秒；报 `The specified channel could not be found` 是 Sysmon 未安装，先装并加载配置；`GrantedAccess` 列为空说明事件是 1（ProcessCreate）而不是 10，属正常，按 `Id` 过滤。

### Step 5 检查残留：线程起点与私有可执行页

**目的**：注入完成后判断"有没有留下可被扫到的痕迹"，同时验证自己的实现是否真的改对了线程。

**命令**：

```powershell
$p = (Get-Process notepad).Id
.\pe-sieve64.exe /pid $p /threads /hooks /shellc /dmode 3 /reports .\reps
Get-ChildItem .\reps\*.json | ForEach-Object {
  $j = Get-Content $_.FullName -Raw | ConvertFrom-Json
  $j.scans | Select-Object pid, @{n='thr';e={($_.threads | Measure-Object).Count}}, @{n='susp';e={$_.suspicious}}
}
```

**失败分支**：`threads` 计数为 0 是 `/threads` 只在同时给 `/shellc` 或 `/data` 时才采集，补参数重跑；`hooks` 段报 `not supported` 是 pe-sieve 版本过旧，升级到 0.3.9 以上；扫出 `suspicious=0` 但仍怀疑有注入，改用 `hollows_hunter` 全机扫描（它会遍历所有进程而不是单个 PID）。

## 常见变体与绕过

1. **`CreateRemoteThread` 经典链** → 目标无 EDR 或 EDR 只做静态 → 与主线差异是必然触发 Sysmon 8，最容易被抓。
2. **`NtCreateThreadEx` 直接调用** → 想绕过用户态 `CreateRemoteThread` 的 hook → 差异是只绕用户态，内核侧 TI 与 Sysmon 8 仍在。
3. **APC 注入（`QueueUserAPC`）** → 目标线程 alertable → 差异是无新线程，但需要目标线程配合。
4. **`NtQueueApcThreadEx` special APC** → 目标线程不 alertable → 差异是不等 alertable，但 `QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC` 是明显的版本特征。
5. **Early Bird（`NtCreateUserProcess` + APC）** → 想抢在用户态 hook 初始化前 → 差异是时序窗口极窄，失败时进程挂在初始化。
6. **线程劫持（`SetThreadContext`）** → 目标已有合适线程且不持锁 → 差异是无新线程无 APC，只有 TI 事件 5。
7. **Section 映射注入** → 不想留 `WriteProcessMemory` → 差异是走 `NtMapViewOfSection`，TI 记 3 而不是 7。
8. **`RtlCreateUserThread` 变体** → 老 API、部分 EDR 对其 hook 较浅 → 差异是内部仍会落到 `NtCreateThreadEx`。
9. **回调/线程池执行（`TpAllocWork`/`EnumWindows`）** → 需要不建线程 → 差异是执行发生在系统工作线程上，栈天然带 `TppWorkerThread`。
10. **跨进程 `NtContinue` 改上下文** → 已有目标线程句柄 → 差异是连 `SetThreadContext` 都不调用，改为在目标进程内构造 `CONTEXT` 后触发 `NtContinue`。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| pe-sieve | 单进程注入痕迹扫描 | `/pid`、`/threads`、`/hooks`、`/shellc`、`/dmode 3` |
| hollows_hunter | 全机批量扫描 | `/min`、`/dmode`、`/reports` |
| Moneta | pe-sieve 系的内存扫描器，输出更细 | 交互式 TUI，按区查看 |
| System Informer | 看线程起点、栈、句柄与保护级别 | Threads 面板、Handles 面板 |
| Process Monitor | 观察 `Process/Thread Create` 与内存操作 | 过滤器 `Operation is CreateRemoteThread` |
| API Monitor | 逐调用观察 ntdll 层参数 | 勾选 `NtAllocateVirtualMemory`/`NtQueueApcThread` |
| WinDbg | 离线分析 dump 里的线程与 `CONTEXT` | `~*k`、`dt _CONTEXT`、`!thread` |
| x64dbg | 动态跟 `NtCreateUserProcess` 的 Early Bird 窗口 | 在 `LdrpInitialize` 下断 |
| Sysmon | 采集 1/8/10/25 事件 | 事件 8 的 `StartModule`、事件 10 的 `GrantedAccess` |
| logman | 起 ETW 会话抓 Kernel-Process | `-p "Microsoft-Windows-Kernel-Process" 0x10` |
| Get-InjectedThread | 快速比对线程起点与模块区间 | 需管理员，PowerShell 脚本 |
| Volatility 3 | dump 后离线找注入 | `windows.malfind`、`windows.vadinfo` |

可复制脚本：枚举目标进程的所有线程，用 `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` 取真实起点，再与 `EnumProcessModules` 的模块区间比对，输出"起点不在任何模块内"的线程。输入一个 PID，输出线程 ID、起点地址与判定结果。

```python
#!/usr/bin/env python3
# threadstart.py <pid>
import ctypes
import sys
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")


class THREADENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ThreadID", w.DWORD),
                ("th32OwnerProcessID", w.DWORD), ("tpBasePri", ctypes.c_long),
                ("tpDeltaPri", ctypes.c_long), ("dwFlags", w.DWORD)]


def modules(pid):
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        return []
    arr = (w.HMODULE * 1024)()
    need = w.DWORD(0)
    if not psapi.EnumProcessModules(h, arr, ctypes.sizeof(arr), ctypes.byref(need)):
        return []
    out = []
    for i in range(need.value // ctypes.sizeof(w.HMODULE)):
        base = ctypes.cast(arr[i], ctypes.c_void_p).value
        if base:
            out.append(base)
    return sorted(out)


def main():
    pid = int(sys.argv[1])
    mods = modules(pid)
    snap = k32.CreateToolhelp32Snapshot(0x00000004, 0)
    te = THREADENTRY32()
    te.dwSize = ctypes.sizeof(te)
    ok = k32.Thread32First(snap, ctypes.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            th = k32.OpenThread(0x0040, False, te.th32ThreadID)
            if th:
                start = ctypes.c_void_p(0)
                ret = w.ULONG(0)
                ntdll.NtQueryInformationThread(th, 9, ctypes.byref(start),
                                               ctypes.sizeof(start), ctypes.byref(ret))
                s = start.value or 0
                inside = any(m <= s < m + 0x10000000 for m in mods)
                print("tid=%5d start=0x%016x %s" % (te.th32ThreadID, s,
                                                    "OK" if inside else "SUSPECT:not-in-module"))
                k32.CloseHandle(th)
        ok = k32.Thread32Next(snap, ctypes.byref(te))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

I/O 说明：只读，需要管理员才能打开其它用户的线程；`0x0040` 是 `THREAD_QUERY_INFORMATION`。模块区间用 `base + 0x10000000` 粗判，精确判定应改用 `GetModuleInformation` 返回的 `SizeOfImage`。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 用 `VirtualAllocEx` 申请 `PAGE_EXECUTE_READ` 后直接写 | `WriteProcessMemory` 返回 `ERROR_NOACCESS`(998) | 先 `PAGE_READWRITE` 写，再 `VirtualProtectEx` 提权 |
| 忘记开 `SeDebugPrivilege` | `OpenProcess` 返回 5 | `whoami /priv` 看状态，进程内 `AdjustTokenPrivileges` |
| APC 投给不 alertable 的线程 | 载荷不执行，进程看似正常 | 查线程 `WaitReason`，或改 `NtQueueApcThreadEx` |
| `ContextFlags` 漏 `CONTEXT_CONTROL` | `GetThreadContext` 返回 FALSE 且 err=5 | 设为 `0x0010000B` 重试 |
| 劫持持锁线程 | 目标进程随后卡死 | 劫持前看栈顶是否在 `RtlEnterCriticalSection` |
| 认为 `StartAddress` 变化能证明劫持 | 判据失效，劫持后 `StartAddress` 不变 | 比对 `Rip` 与 `StartAddress` 而不是只看后者的模块归属 |
| 在 PPL 进程上尝试注入 | 一律 `ERROR_ACCESS_DENIED` | 用 System Informer 看 Protection 列 |
| 以为 APC 注入没有事件 | 漏掉 TI 事件 4，复盘缺环 | 对齐 `TASK_QUEUEUSERAPC_REMOTE` 的目标 PID |

## 进阶方向

- 读 `NtCreateUserProcess` 的 `PS_ATTRIBUTE_LIST` 完整编号表与实际行为，理解"哪些属性可以被用户态指定、哪些会被内核覆盖"，是 Early Bird 类技术的地基。
- 研究 TI provider 的启用条件（PPL + 签名 + 特定 `Etwp` 标志），搞清"为什么我订阅不到事件"，这决定了检测脚本能不能落地。
- 把 `CONTEXT`/`XSAVE` 区域与线程切换的交互读透，线程劫持在 CET 与 `XSTATE`（AVX-512）下的失败模式都藏在这里。
- 反向读注入检测实现（`pe-sieve` 的 `/threads` 与 `hollows_hunter` 的模块比对），推出哪些变体在"少事件"和"少痕迹"之间取到了更优解。

## 参考来源

- [OpenProcess function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess) （访问于 2026-12-13）
- [VirtualAllocEx function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualallocex) （访问于 2026-12-13）
- [QueueUserAPC function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-queueuserapc) （访问于 2026-12-13）
- [GetThreadContext function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext) （访问于 2026-12-13）
- [CONTEXT structure - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-context) （访问于 2026-12-13）
- [CreateRemoteThread function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread) （访问于 2026-12-13）
- [Process Injection, T1055 - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-13）
- [Sysmon - Sysinternals - Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [pe-sieve - GitHub](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
