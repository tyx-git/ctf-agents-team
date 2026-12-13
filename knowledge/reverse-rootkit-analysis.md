---
title: "CTF Reverse - Rootkit 内存驻留分析与检测"
categories: ["reverse"]
topics:
  - "内核回调与钩子类型"
  - "隐藏技术：DKOM 与 IDT/SSDT"
  - "用户态注入与镂空"
  - "检测：交叉视图与内存扫描"
signals:
  - "样本在驱动加载后隐藏进程/文件/端口"
  - "存在 SSDT/IDT/IRP 钩子或 inline patch"
  - "同一实体的枚举结果与内核视图不一致"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - Rootkit 内存驻留分析与检测

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2（内核 6.1–10.0.26100），x64 为主；Volatility 2.6/3.x、WinDbg Preview
> **最后更新**：2026-12-10
> **覆盖**：SSDT 与 IDT 改写、IRP 与回调钩子、DKOM 摘链与 Token 提权、文件端口注册表隐藏、用户态注入与镂空、交叉视图与池扫描检测
> **参考**：Windows Internals 7th Edition、Volatility 插件文档、Microsoft 驱动回调 API 文档、ReactOS 内核源码、MITRE ATT&CK 内核层条目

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

- **判读一**：给的是 `.sys` 驱动或整机内存镜像，而不是用户态可执行文件，直接按内核驻留路线走。
- **判读二**：题目描述里出现"进程列表少了一个""端口看不到""文件删不掉"，说明考的是隐藏面而不是算法。
- **判读三**：有 `sc create`/`New-Service` 的服务安装痕迹且 `ImagePath` 指向非常规目录，先固化加载方式再谈手法。
- **判读四**：同一实体在两套枚举里结果不同（`pslist` 对 `psscan`、`dir` 对原生 API），差异本身就是题目的核心证据。
- **判读五**：样本带合法数字签名却在 `PsLoadedModuleList` 里查不到，说明签名已通过校验而链表被摘，属"白加黑"型驻留。

**信号：驱动加载后目标任务管理器里看不到目标进程。**
`pslist` 与 `psscan` 条目数不等，或 `ActiveProcessLinks` 双向指针自指失败。看到枚举结果比池块数少说明链表被剪，下一步查被摘对象的 `Flink/BLINK` 是否仍能回指自己。

**信号：`fltmc filters` 里出现陌生 minifilter 且高度靠前。**
陌生 filter 挂在 `WdFilter` 之上时基本可以确认存在目录过滤。看到 `IRP_MJ_DIRECTORY_CONTROL` 的 `PreOperation` 非空说明它在改枚举结果，下一步用 `NtQueryDirectoryFile` 直调复测同一目录。

**信号：SSDT 条目指向地址不在 `nt` 的 `[_text, _etext]` 区间。**
这是服务表被劫持最硬的证据。看到条目落在驱动映像或 nonpaged pool 说明目标被重定向，下一步按 `(entry << 4) + KiServiceTable` 复算并反查所属模块。

**信号：`DriverObject->MajorFunction` 里出现非 `nt!IopInvalidDeviceRequest` 的项。**
正常驱动只会设置自己真正实现的那几个槽位。看到 `IRP_MJ_DIRECTORY_CONTROL` 被指向陌生函数说明有 IRP 钩子，下一步 dump 整个数组找同源 patch 与剩余槽位。

**信号：进程 `Token.Privileges.Present` 为 `0xFFFFFFFFFFFFFFFF`。**
普通用户进程不可能持有全部特权位。看到位图全 1 而 `AuthenticationId` 仍是交互登录说明 Token 被就地改写，下一步核对 `_TOKEN.ReferenceCount` 与句柄数是否匹配。

**信号：`netstat -ano` 没有监听端口但 `tcpip` 的 endpoint 链非空。**
端口不是不存在，只是没被枚举出来。看到 endpoint 的 `Owner` 指向 `System`（PID 4）而端口明显属于业务进程，下一步直接遍历 `TcpEndpointList` 比对 PID 与状态。

## 核心知识点

### 1. 钩子类型：SSDT / IDT / IRP / 回调

`KeServiceDescriptorTable` 是 4 项的 `KSERVICE_TABLE_DESCRIPTOR` 数组，每项只有 `ServiceTableBase`、`ServiceCounterTableBase`、`NumberOfServices`、`ParamTableBase` 四个字段；x64 上真正承载实现的是 `nt!KiServiceTable`，描述符里存的是它的指针。
条目不是绝对地址而是 32 位编码：`entry = (target - (ULONG_PTR)KiServiceTable) >> 4`，低 28 位是相对偏移、高 4 位是参数在栈上占的字节数。
改写条目的难点在重算：`target` 必须 16 字节对齐，否则反算会落进邻近函数中段，调用时直接蓝屏；用 `(entry << 4) + base` 复算后还要再走一遍 `0xCC` 边界校验。
判据是遍历 `0 .. NumberOfServices-1`，把每条的 `(entry << 4) + base` 与 `nt` 映像 `[_text, _etext]` 比对，落在驱动映像或 nonpaged pool 的就是 hook。
`KeServiceDescriptorTableShadow` 里多出 `win32k` 的 `W32pServiceTable` 与 `W32pServiceTableLimit`，用户态 `NtUser*`/`NtGdi*` 走它的条目，只校验第一张表必然漏。
IDT 由 `sidt` 取基址，每项是 16 字节 `_KIDTENTRY64`：`OffsetLow`/`OffsetMiddle`/`OffsetHigh` 拼出 64 位处理函数地址，`Selector` 应为 `0x10`、`Type` 应为 `0x8E`。
最常被改的向量是 0（`KiDivideErrorFault`）与 `0x0E`（`KiPageFault`）：前者在无 `__try/__except` 覆盖时必定经过，后者能接管任意缺页上下文。
现代内核把 IDT 所在页设为只读，改写前要清 `CR0.WP` 或用 `MmMapIoSpace` 映射只读别名，漏这一步会以 `SYSTEM_SERVICE_EXCEPTION` 崩掉。
IRP 钩子改的是 `DriverObject->MajorFunction[IRP_MJ_*]` 数组，长度 `IRP_MJ_MAXIMUM_FUNCTION + 1`，默认项都指向 `nt!IopInvalidDeviceRequest`。
高价值槽位是 `IRP_MJ_DIRECTORY_CONTROL`（目录查询）、`IRP_MJ_DEVICE_CONTROL`（IOCTL）、`IRP_MJ_CREATE`（文件打开）与 `IRP_MJ_SHUTDOWN`。
对象回调由 `ObRegisterCallbacks` 注册 `OB_OPERATION_HANDLE_CREATE` 与 `OB_OPERATION_HANDLE_DUPLICATE`，`PreOperation` 能改 `CreateHandleInformation->DesiredAccess`，`PostOperation` 只能观察。
进程回调 `PsSetCreateProcessNotifyRoutineEx` 的回调拿到 `PPS_CREATE_NOTIFY_INFO`，把 `CreationStatus` 写成 `STATUS_ACCESS_DENIED` 即可拒绝创建；`PsSetLoadImageNotifyRoutine` 在映像映射时触发。
注册表回调 `CmRegisterCallbackEx` 按 `REG_NOTIFY_CLASS` 分发，`RegNtPreEnumerateKey` 改返回缓冲、`RegNtPreQueryValueKey` 直接返回 `STATUS_OBJECT_NAME_NOT_FOUND`。
微过滤器靠 `FLT_REGISTRATION` 注册：`Size` 填 `sizeof(FLT_REGISTRATION)`、`Version` 填 `FLT_REGISTRATION_VERSION`、`Operations` 指向 `FLT_OPERATION_REGISTRATION` 数组。
Inline patch 的三种典型序言：`E9 rel32`（5 字节相对跳转）、`FF 25 00000000`（x64 间接跳转）、`48 B8 <imm64> FF E0`（mov rax, imm64 + jmp rax，占 12 字节）。
三类钩子的检测手段互不通用：SSDT/IDT 是表项比对，回调是遍历注册链，inline patch 只能做字节比对。

### 2. DKOM：从 `ActiveProcessLinks` 到 Token

`ActiveProcessLinks` 在 `_EPROCESS` 里的偏移随版本漂移（Win7 约 `0x188`、Win10 1903 约 `0x2e8`、Win11 22H2 约 `0x448`），不要写死，用 `dt nt!_EPROCESS` 或符号反推。
摘链只有四条赋值：`next = links->Flink; prev = links->Blink; prev->Flink = next; next->Blink = prev;`，漏掉后两条中任意一条都会让 `PsActiveProcessHead` 遍历踩到野指针。
摘链后对象并没有被释放：`_EPROCESS` 仍被 `PspCidTable` 与句柄引用，这正是"枚举不到但能打开"的根源。
校验是否被摘链：读 `Flink->Blink` 与 `Blink->Flink`，任一处不回指自己就是被改过。
`UniqueProcessId` 改成 4 的倍数可绕过部分"PID 必须 4 对齐"的启发式；`InheritedFromUniqueProcessId` 不改则父链上会露出孤立节点。
`Token` 字段是 `_EX_FAST_REF`，低 3 位是引用计数，`Token & ~0xF` 才是 `_TOKEN` 指针；直接写 Token 不改计数，退出时 `ObDereferenceObject` 会引到已释放对象。
提权落在 `_TOKEN.Privileges`：`Present`/`Enabled`/`Default` 三张 64 位位图，全置 1 即拿到 `SeDebugPrivilege`、`SeLoadDriverPrivilege` 等全部特权。
但 `AuthenticationId` 仍是原登录会话，位图全 1 与登录类型矛盾，这是最容易被抓的破绽。
更隐蔽的做法是把 `Token` 指向 `SYSTEM` 的 Token 并手工 `InterlockedIncrement` 引用计数，代价是忘记递减就会泄漏引用。
句柄隐藏走 `_HANDLE_TABLE`：`TableCode` 低 2 位是层级（0 一级、1 两级、2 三级），逐层算出 `_HANDLE_TABLE_ENTRY` 后清零 `ObjectPointerBits`，`SystemHandleInformation` 就查不到。
句柄摘除不影响对象本身，于是 `HandleCount` 字段与实际句柄数会对不上，这是第二处交叉视图。
`KdDebuggerEnabled` 与 `KdDebuggerNotPresent` 在 `_KUSER_SHARED_DATA` 里有独立副本，用户态读的是映射页；只清 `nt!KdDebuggerEnabled` 而不动 `SharedUserData+0x2d4`，按共享页判断的检测照旧成立。
`PsInitialSystemProcess` 指向 `System`（PID 4），它的 `ActiveProcessLinks` 是链表头之后第一项，rootkit 与取证工具都以此为锚反查 `PsActiveProcessHead`。
`_EPROCESS.Protection` 是 `_PS_PROTECTION`，`Level` 写 `0x51`（`PsProtectedSignerWinTcb` + `PsProtectedTypeProtectedLight`）能让不少扫描器当受保护进程跳过。
线程级 DKOM 摘的是 `_ETHREAD.ThreadListEntry`：进程还在，但线程枚举为空，除 `KeStackAttachProcess` 外的线程操作全部异常。
DKOM 不动代码段，基于 `.text` 哈希或签名的完整性检查完全抓不到，只有结构遍历与池扫描能露馅。

### 3. 隐藏技术：进程 / 文件 / 端口 / 注册表

`NtQuerySystemInformation` 的 `SystemProcessInformation` 返回一条 `NextEntryOffset` 串联的变长链，inline hook 里把前一项的偏移直接跳过目标块，比伪造字段更难被差集发现。
常被同时过滤的 class 有 `SystemProcessInformation`（0x05）、`SystemModuleInformation`（0x0B）、`SystemHandleInformation`（0x10）、`SystemExtendedProcessInformation`（0x39）。
文件隐藏主力是 minifilter：在 `IRP_MJ_DIRECTORY_CONTROL` 的 `IRP_MN_QUERY_DIRECTORY` 分支里按 `FileInformationClass`（`FileDirectoryInformation`/`FileIdBothDirectoryInformation`）删项，删完必须同步修正 `FileNameLength` 与返回长度。
只 hook `kernel32!FindFirstFileW` 这类用户态 API 最脆弱，`dir /a`、`NtQueryDirectoryFile` 直调、`GetFileAttributesEx` 都能绕过。
端口隐藏有三条路：改 `_TCP_ENDPOINT.Owner`、从 `tcpip!TcpEndpointList` 摘链、或 hook `nsiproxy.sys` 的 `IOCTL_NSI_GETALLPARAM` 分发。
`_TCP_ENDPOINT` 里 `AddrInfo` 存本地与远端地址、`State` 存 TCP 状态、`Owner` 是所属 `_EPROCESS` 指针，把 `Owner` 改指 `System` 会造成端口归属异常这种软信号。
注册表隐藏与文件隐藏同构：`RegNtPreEnumerateKey` 改 `KEY_BASIC_INFORMATION` 数组、`RegNtPreQueryValueKey` 对指定值名返回 `STATUS_OBJECT_NAME_NOT_FOUND`。
inline hook `PsGetCurrentProcess` 返回伪 `_EPROCESS`，能让所有"按调用者做判断"的安全逻辑误判，包括部分驱动的自保护。
模块隐藏从 `PsLoadedModuleList` 摘链后，`SystemModuleInformation` 与 `EnumDeviceDrivers` 同时失效，但 `\Driver` 对象目录仍然完整。
驱动对象隐藏更彻底：摘掉 `DriverObject->DriverSection` 指向的 `_LDR_DATA_TABLE_ENTRY`，链表里彻底消失，设备仍可用 `IoGetDeviceObjectPointer` 打开。
`DriverSection` 与 `DriverObject` 是两个独立入口，只摘一个会出现"设备能开但模块查不到"或反之，这种不一致本身就是检测点。
元数据伪装：把 `_LDR_DATA_TABLE_ENTRY.TimeDateStamp`、`SizeOfImage`、`CheckSum` 对齐到合法驱动，按元数据排序的扫描器会把它排进白名单区。
枚举器自身也会被 hook：`CreateToolhelp32Snapshot` 最终仍走 `NtQuerySystemInformation`，内核层过滤对任务管理器同样生效。
隐藏时不要直接返回 `STATUS_ACCESS_DENIED`，那比藏不住更显眼；成熟样本让枚举自然结束（`STATUS_NO_MORE_FILES`），把"没有"伪装成"到底了"。
排查优先级：先看枚举 API 是否被 inline patch，再看返回链是否被剪，最后才怀疑对象字段被就地改写。

### 4. 用户态部分：注入、镂空与内存映射状态

镂空四步：`NtUnmapViewOfSection` 卸映像 → `VirtualAllocEx` 按 `SizeOfImage` 占位 → `WriteProcessMemory` 写节 → `SetThreadContext` 把 `Rip` 改到 `AddressOfEntryPoint`。
x64 上 `SetThreadContext` 之后首个参数在 `Rcx`；若 payload 是 `DllMain` 风格，还要把 `Rcx` 指向模块基址、`Rdx` 设 `DLL_PROCESS_ATTACH`。
镂空判据：`PEB->ImageBaseAddress` 与磁盘映像基址不一致、内存 `MZ` 头被 payload 覆盖、节表 `VirtualAddress` 与磁盘对不上。
反射加载在内存里不留 `MZ`/`PE` 签名，只剩自解析 shellcode，`VirtualQuery` 会给出 `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` 的组合。
APC 注入用 `QueueUserAPC` 把回调排进目标线程，目标下次进入可告警等待（`NtTestAlert`、`WaitForSingleObjectEx`）时才真正执行。
`Early Bird` 的顺序是 `CreateProcess(SUSPENDED)` → `NtQueueApcThread` → `ResumeThread`，APC 抢在 TLS 回调与主线程初始化之前运行。
`CreateRemoteThread` 与 `NtCreateThreadEx` 同源，后者带 `THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER` 时不出现在调试事件里，但线程创建回调照样能抓。
`Process Doppelgänging` 五步：`NtCreateTransaction` → `CreateFileTransacted` 写恶意映像 → `NtCreateSection(SEC_IMAGE)` → `RollbackTransaction` → `NtCreateProcessEx` 用该 section 建进程。
它的破绽是回滚后磁盘文件为空或合法，`NtQueryInformationProcess` 读到的映像路径与内存 section 内容对不上。
`Process Herpaderping` 是变体：section 建好后再把文件覆盖回合法内容，`PsSetLoadImageNotifyRoutine` 记录的是合法映像，实际执行的是旧内容。
`AtomBombing` 不调用 `WriteProcessMemory`：`GlobalAddAtom` 把 shellcode 塞进全局 atom 表，`NtQueueApcThread` 让目标的 `GlobalGetAtomNameW` 把数据回填到它自己映射的可执行内存。
`SetThreadContext` 改 `Rip` 到 `LoadLibraryA`/`LdrLoadDll` 或某条 gadget，是"不新建线程"的主流注入，专门规避线程创建回调。
`NtMapViewOfSection` 映射远程 section 再 `RtlCreateUserThread` 同样不落 `WriteProcessMemory`，但会留下 `MEM_MAPPED` 可执行段。
内存映射状态判据：合法映像在 `e_lfanew` 处仍有 `PE\0\0`，`SectionAlignment`/`FileAlignment` 与磁盘一致，`SizeOfImage` 到 `MEM_FREE` 的边界与节表对齐。
手工映射的 PE 常丢掉 `.reloc` 段（已重定位）与调试目录，形成"内存有节、磁盘无节"，其 IAT 也全部落在私有可写内存。
`NtCreateProcessEx` 允许把 `ParentProcess` 伪造成任意进程，Doppelgänging 生成的进程因此在 `InheritedFromUniqueProcessId` 上指向一个不相干的父进程。

### 5. 检测：交叉视图 / 池标签 / 字节比对

交叉视图三源：`ZwQuerySystemInformation(SystemProcessInformation)` 的内核链表、`EnumProcesses`/`CreateToolhelp32Snapshot` 的用户态 API、直接走 `PsActiveProcessHead` 的调试器或自制驱动；三者取差集即候选。
离线 dump 先找 `KdDebuggerDataBlock`：签名 `0x4742444B`（`'KDBG'`），其中 `PsActiveProcessHead`、`PsLoadedModuleList`、`KernBase` 都是现成锚点，比硬扫池快一个数量级。
池标签扫描：`Proc`（`_EPROCESS`）、`Thre`（`_ETHREAD`）、`File`（`_FILE_OBJECT`）、`Vad `、`Irp `、`Kldr`，按标签找被摘链但没释放的对象。
SSDT 校验：以 `KiServiceTable` 为基址逐条重算目标，落在 `nt` 的 `[_text, _etext]` 之外的记为 hook，再把目标地址反查到所属驱动。
IRP 校验：把 `DriverObject->MajorFunction[]` 与磁盘 `.sys` 的静态分析结果比对，正常驱动只有 `DriverEntry` 里显式设置过的少数项不是 `nt!IopInvalidDeviceRequest`。
字节比对：从磁盘读 `.sys` 的 `.text`，按同 RVA 与内存 dump 比较，差异超过 5 字节或首字节是 `E9`/`FF 25`/`48 B8` 的优先判定。
IDT 校验：`sidt` 取基址，逐项检查 `Selector == 0x10`、`Type == 0x8E`、目标落在 `nt` 的 `_text` 内，任一不符即被改。
回调枚举：`nt!PspCreateProcessNotifyRoutine` 是 64 项数组，元素为 `_EX_CALLBACK_ROUTINE_BLOCK`，`Function` 字段反查模块；`nt!CmpCallbackListHead` 与对象类型的 `CallbackList` 同理。
这个数组是稀疏的，元素为 `NULL` 的洞要先跳过，否则数出来的回调数永远对不上真实模块数。
用户态内存扫描：`VirtualQueryEx` 遍历 `MEM_PRIVATE` 可执行段，`ReadProcessMemory` 找 `MZ` 头、`PE\0\0` 或已知 shellcode 特征，再回查线程起点。
内核内存扫描：在 dump 里搜 `4D 5A 90 00 03 00 00 00`，以及 `E8 ?? ?? ?? ??` 后紧跟 `MZ` 的模式，定位手工映射的驱动。
时间线对齐：`_EPROCESS.CreateTime`、`_FILE_OBJECT.CreationTime`、`_LDR_DATA_TABLE_ENTRY.LoadTime` 与 7045 事件交叉，能排出"先装服务再隐藏"的顺序。
池块交叉：被摘链的 `_EPROCESS` 池块仍在 `PoolHeader` 链上，`poolscanner` 块数与 `pslist` 条目数的差是最稳的量级信号。
Volatility 的对应关系：`pslist` 走链表、`psscan` 走池扫描、`ssdt` 查服务表、`callbacks` 枚举回调、`modscan` 找未链接模块、`driverscan` 扫驱动对象。
样本若 hook 了上述 API 自身，先做首字节校验再信任结果；拿不到可信 API 时改从 `\Device\PhysicalMemory` 或 DMA 侧读。
结论必须落到"隐藏了什么 + 怎么隐藏 + 证据在哪"三件事，只写"发现 rootkit"对判分没有帮助。

### 6. 实战顺序：内存 dump 里的固定动作

先判 dump 类型：完整内存镜像才能做池扫描与链表走查，内核崩溃 dump 只有部分地址空间，休眠文件要先展开。
走链之前先确定内核版本，用 `windows.info` 拿到 `KDBG` 与 `KernelBase`，再按版本选 `_EPROCESS` 的结构体偏移。
用 `pslist` 与 `psscan` 做差集，对差集里的每个对象用 `windows.handles`/`windows.getsids` 确认仍存活、仍持有句柄。
对候选进程查 `Token.Privileges` 位图与 `AuthenticationId`，位图全 1 而会话是普通用户，基本可判定 Token 被改。
用 `windows.modules` 与 `windows.driverscan` 对比模块链表与驱动对象，未被链接的驱动是隐藏面最大的来源。
用 `windows.ssdt` 打印全表，把目标不在 `nt` 范围的条目连同索引记下，索引对应服务名决定它拦的是哪类调用。
用 `windows.callbacks` 枚举进程、线程、映像、注册表回调，反查每个回调所属模块，与上一步的驱动集合求交。
拿到可疑驱动后回磁盘取原文件，按节表把 `.text` 与内存 dump 同 RVA 比较，定位 patch 起点、长度与跳转目标。
对每个 patch 点反汇编跳转目标，判断是转发回原函数（透明 hook）还是返回伪造结果（过滤型 hook）。
若模块被摘链导致无法定位文件，从 `Kldr` 池标签恢复 `_LDR_DATA_TABLE_ENTRY`，用其中的 `FullDllName` 回磁盘取文件。
对隐藏端口从 `tcpip!TcpEndpointList` 遍历，记录每条的 `LocalAddress`、`LocalPort`、`State` 与 `Owner` 的 PID。
对隐藏文件用 `NtQueryDirectoryFile` 直调复测，同时从 `$MFT`/`File` 池标签恢复目录项，两边条目差就是被过滤的文件名。
最后把隐藏面列成清单：隐藏进程、隐藏文件、隐藏端口、隐藏注册表项、隐藏模块，逐项给出枚举差异证据。
报告里把"内存视图 / 用户态视图 / 磁盘视图"三列并排放，差异行就是结论，不要只贴工具输出。
若题目只给用户态 dump，先用 `VirtualQuery` 的 `MEM_IMAGE` 段还原模块清单，再与 `PEB->Ldr` 链表比对，差集同样是隐藏模块。

## 攻击链与解题流程

### Step 1：识别样本类型与加载方式
**目的**：区分用户态样本、驱动样本与内存镜像题，决定后续工具链。
**命令**：`file sample.sys && objdump -p sample.sys | grep -A2 "Subsystem"`；内存题先跑 `vol -f mem.raw windows.info` 取内核版本与 `KDBG`。
**失败分支**：`file` 只报 `PE32+ executable (native)` 说明是驱动而非 exe，转 Step 2 用服务项确认真实加载点；若 `windows.info` 找不到 `KDBG`，说明 dump 不完整或版本模板缺失，改用 `windows.poolscanner` 做池级定位。

### Step 2：建立两条独立视图
**目的**：拿到内核链表与用户态枚举两份进程/模块清单，为差集做准备。
**命令**：`vol -f mem.raw windows.pslist > a.txt; vol -f mem.raw windows.psscan > b.txt; diff a.txt b.txt`；在线环境用 `tasklist` 与 `!process 0 0` 对照。
**失败分支**：两份清单完全一致时别急着下"无隐藏"结论，改查 `windows.handles` 与 `windows.poolscanner --tag Proc` 的块数，差在对象层而非链表层说明用的是句柄摘除或线程级摘链。

### Step 3：校验服务表与中断表
**目的**：确认是否存在 SSDT/IDT 劫持，并定位被改条目的索引与目标模块。
**命令**：`vol -f mem.raw windows.ssdt --verbose`；在线环境用 `!for_each_service` 或按 `(entry << 4) + KiServiceTable` 手工复算。
**失败分支**：`ssdt` 插件在 x64 上常因模板缺失而空输出，改手工读 `KiServiceTable` 与 `NumberOfServices` 后逐条反算，再拿目标地址回查 `windows.modules` 的区间。

### Step 4：dump 驱动对象与回调链
**目的**：把拦截点归到具体路径（IRP / 回调 / minifilter），为字节比对锁定文件。
**命令**：`vol -f mem.raw windows.callbacks --verbose; vol -f mem.raw windows.driverscan`；在线环境用 `!drvobj <name> 2` 看 `MajorFunction` 全表。
**失败分支**：回调地址落在 `nt` 之外却查不到模块名，说明模块被摘链；改用 `!object \Driver` 枚举设备目录，或从 `Kldr` 池标签恢复 `_LDR_DATA_TABLE_ENTRY`。

### Step 5：磁盘与内存字节 diff 出结论
**目的**：把 hook 落到具体字节偏移，证明是 inline patch 而不是纯数据篡改。
**命令**：`objdump -d disk.sys > d.asm` 与内存 `.text` 反汇编 `m.asm` 做 `radiff2 -C` 比对，或按节表 RVA 逐字节比较。
**失败分支**：只有 dump 没有原始 `.sys` 时，用 `KeServiceDescriptorTableShadow` 的原始条目或同名干净驱动做基线；基线也拿不到就退化为"序言合法性 + 跳转目标归属"两条判定。

## 常见变体与绕过

- **SSDT trampoline**：条目指向 nonpaged pool 里 16 字节对齐的桩，桩内 `E9` 跳回原函数；判据是目标地址属于匿名可执行池块而非任何模块区间。
- **只改 ParamTableBase**：服务地址不动，改参数表让入参被按 32 位截断；判据是条目本身完全正常、但参数个数与实际栈布局不符。
- **IDT 劫持 #PF**：把向量 `0x0E` 换成自定义处理函数做无痕读；判据是缺页不崩溃却返回非预期数据，且 `IDT[0x0E]` 不在 `nt` 内。
- **回调剥权**：`ObRegisterCallbacks` 的 `PreOperation` 去掉 `PROCESS_TERMINATE`，SSDT 与代码字节全干净；判据是 `OpenProcess(PROCESS_TERMINATE)` 返回 `ERROR_ACCESS_DENIED` 而句柄本身可开。
- **minifilter 只过滤目录项**：`IRP_MN_QUERY_DIRECTORY` 删项但不改 `CreateFile` 路径；判据是"目录里没有、按完整路径能打开"。
- **Doppelgänging 型进程**：磁盘上是合法签名程序，内存映像是另一个；判据是 `NtQueryInformationProcess` 的映像路径与 `PsGetProcessImageFileName` 长度或内容不一致。
- **反射加载无 MZ**：内存段里没有 `4D 5A`，入口靠自解析；判据是 `MEM_PRIVATE` 可执行段的线程起点不落在任何已知模块区间。
- **Token 指向 SYSTEM 但引用计数不变**：提权成功且字段看似干净；判据是 `_TOKEN.ReferenceCount` 与句柄数不匹配、`AuthenticationId` 仍是原用户。

## 工具与脚本模板

- **取证侧：内存镜像与结构遍历**
    - Volatility 3：`windows.pslist`/`psscan`/`ssdt`/`callbacks`/`driverscan`，插件统一带 `windows.` 前缀
    - Volatility 2.6：`--profile=Win10x64_19041` 显式指定模板，`psscan`/`ssdt`/`callbacks` 旧名对照
    - `windows.poolscanner --tag Proc`：按池标签找被摘链对象，绕开链表完整性
    - WinDbg Preview：`!process 0 0`、`dt nt!_EPROCESS`、`!for_each_service`、`!object \Driver`
- **在线侧：内核结构与钩子查看**
    - `lm` / `lmv`：确认模块列表与 `DriverSection` 是否可枚举
    - `!drvobj <name> 2`：dump `DriverObject->MajorFunction` 全部槽位，直接看 IRP 钩子
    - `fltmc filters` / `fltmc instances`：列出 minifilter 与挂载高度，陌生 filter 优先怀疑
    - Sysinternals Process Explorer：开签名校验与线程起始地址列，快速分离可疑线程
- **比对与脚本**
    - `radiff2 -C`、`objdump -d`：磁盘与内存 `.text` 的指令级差异，`-C` 输出可读 diff
    - Python + `pefile`：按节表解析 RVA，逐节比较内存 dump，输出偏移与长度
    - `winpmem` / `DumpIt`：在线抓完整内存镜像，供离线复核
    - `capstone` 反汇编差异片段：把 diff 出的字节单独反汇编，区分 patch 与数据误报

按节表逐字节比较的最小脚本：

```python
import pefile
pe = pefile.PE("disk.sys")
mem = open("dump.img", "rb").read()
base = 0x140000000
for s in pe.sections:
    rva, size = s.VirtualAddress, s.Misc_VirtualSize
    disk, live = s.get_data(), mem[base + rva: base + rva + size]
    for i in range(min(len(disk), len(live))):
        if disk[i] != live[i]:
            print(f"patch @ {rva + i:#x}: {disk[i]:02x} -> {live[i]:02x}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `pslist` 与 `psscan` 条目数不等 | `ActiveProcessLinks` 被摘链 | 以 `psscan` 的池扫描结果为准，再读 `Flink/BLINK` 回指验证修复 |
| SSDT 条目地址落在非分页池 | hook 用 trampoline 动态分配 | 记录池块所属驱动，按 `pooltag` 反查分配者 |
| `netstat` 无端口但 endpoint 链非空 | `_TCP_ENDPOINT.Owner` 被改或 NSI 层被拦 | 直接遍历 `tcpip!TcpEndpointList`，比对 `Owner` 的 PID 与状态 |
| `dir /a` 少文件但原生 API 可见 | minifilter 只过滤了 Win32 层 | 用 `NtQueryDirectoryFile` 复测并与 `MFT` 记录比对 |
| 内存 `.text` 与磁盘首字节不同 | inline patch 改了函数序言 | 按节表 RVA 逐函数比对，记录 patch 长度与跳转目标 |
| 驱动能加载但模块链表无记录 | `DriverSection` 被摘链 | 查 `\Driver` 目录与 `Kldr` 池标签，确认模块仍驻留 |

- **验证**：复算出的 SSDT 目标应能对上 `windows.modules` 里某个模块的 `[Base, Base+Size)`，对不上说明 `KiServiceTable` 基址取错。
- **验证**：`psscan` 多出的对象其 `PoolHeader` 标签必须是 `Proc`，标签不符说明是残留碎片而非活对象。
- **验证**：字节 diff 的每一处差异都要能反汇编出合法指令，差异落在数据段而不是 `.text` 时应视为误报。
- **验证**：隐藏端口的 `Owner` 改回真实 PID 后，`netstat` 应立即出现该端口，否则说明链本身被剪而不只是字段被改。
- **验证**：结论里的隐藏模块必须能在内存中定位到映像基址与 `MZ` 头，只有链表差集而无映像的属于误判。

## 进阶方向

1. **PatchGuard 与内核回调的对抗**：Win10 之后 SSDT 与 IDT 受 `PG` 保护，需研究 `KiFilterFiberContext` 之外的可写路径与周期性校验的规避窗口。
2. **HVCI 与 VBS 下的驻留**：开启 HVCI 后内核代码页不可写，inline patch 失效，转向数据面篡改（句柄表、Token、回调链表）的可行性。
3. **ETW Threat-Intelligence 供应者**：内核态注入与跨进程写会被 `Microsoft-Windows-Threat-Intelligence` 记录，研究其覆盖范围以判断哪些手法仍然静默。
4. **对象回调的链式绕过**：多个 `ObRegisterCallbacks` 注册者按 LIFO 执行，研究顺序依赖能否让后注册者覆盖前者的权限裁剪。
5. **池风水与池标签伪造**：分页池块的 `PoolHeader` 可被改写以逃避 `poolscanner`，需要研究 `BigPoolTable` 与 `VaList` 的交叉校验。
6. **DMA 与 VMI 侧取证**：从外部通过 PCIe DMA 或 hypervisor introspection 读取内核结构，可绕开所有内核态 hook，是检测对抗的最终手段。
7. **符号无关的结构体恢复**：没有 `KDBG` 或版本模板时，用 `_EPROCESS` 池块内的自引用指针与 `LIST_ENTRY` 拓扑自动推导字段偏移。
8. **内核回调的顺序劫持**：研究 `ObRegisterCallbacks` 之外，`CmRegisterCallbackEx` 与 `PsSetCreateProcessNotifyRoutineEx` 的执行顺序能否被利用来观察或压制同链上的安全驱动。

## 参考来源

- Windows Internals 7th Edition（Russinovich 等，进程/线程、内核对象与回调章节）
- Volatility 插件文档（`windows.ssdt`、`windows.callbacks`、`windows.poolscanner` 的符号与参数说明）
- Microsoft 驱动开发文档（`ObRegisterCallbacks`、`CmRegisterCallbackEx`、`FLT_REGISTRATION` 的注册流程与结构定义）
- MITRE ATT&CK 内核层技术条目（Rootkit、进程注入与内核回调滥用相关技术描述）
- ReactOS 源码（`ntoskrnl/ps`、`ntoskrnl/ob`、`ntoskrnl/config` 中链表与回调的开放实现）
- Rootkits: Subverting the Windows Kernel（Hoglund & Butler，DKOM 与钩子手法的经典来源）
