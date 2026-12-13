---
title: "CTF Reverse - NtCreateUserProcess 直接进程创建"
categories: ["reverse"]
topics:
  - "NtCreateUserProcess 参数与 PS_ATTRIBUTE_LIST"
  - "RTL_USER_PROCESS_PARAMETERS 手工构造"
  - "父进程句柄伪造与令牌继承"
  - "CreateProcess 与原生创建的遥测差异"
  - "内核回调与 ETW 进程创建可见面"
signals:
  - "Sysmon Event ID 1 里 ParentImage 与子进程语义不匹配、CommandLine 缺失或只有镜像名"
  - "4688 无 CommandLine 字段但进程确实启动（审计策略未开命令行）"
  - "父进程启动时间晚于子进程，或 ParentProcessId 指向已退出进程"
  - "镜像落在 %TEMP%/ProgramData 且没有 Zone.Identifier 标记"
  - "用户态 API hook 日志查不到 CreateProcessInternalW，但进程确实出现"
  - "子进程完整性级别高于父进程"
  - "IFEO 下出现 Debugger 值指向无关镜像"
load_when: "目标样本出现进程创建但用户态 CreateProcess 日志缺失、父子关系可疑、需要判断是否走原生 NtCreateUserProcess 时加载本文"
---

# CTF Reverse - NtCreateUserProcess 直接进程创建

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) · 24H2 (26100)；Server 2019 (17763) / 2022 (20348)。x64 为主体，WOW64 单独标注
> **最后更新**：2026-12-14
> **覆盖**：只讲 `NtCreateUserProcess` 这一条原生创建原语——参数构造、父进程与令牌控制、状态机、与 `CreateProcess*` 的遥测差。不覆盖 shellcode 加载、APC/线程上下文注入、内核回调内部实现
> **参考**：Microsoft Learn《CreateProcessW》《Process Creation Flags》、Sysmon 官方文档、《Windows Internals》7th ed. Ch.3
> **边界**：`knowledge/misc-windows-ppid-spoofing.md` 讲 PPID 伪造的通用手法与样本形态；`knowledge/misc-windows-process-injection-modern.md` 讲注入家族全景与选型；本文只负责原生创建这一个原语本身与它的遥测面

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

1. **Sysmon Event ID 1 的 `ParentImage` 语义错位**：`svchost.exe`、`RuntimeBroker.exe`、`dllhost.exe` 这类进程通常没有 `cmd.exe`/未签名镜像的子进程。看到「安静进程突然有子进程」→ 先怀疑父进程被指定，而不是父进程真的拉起了它 → `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 20 | ? {$_.Id -eq 1} | fl TimeCreated,Message`。
2. **`CommandLine` 为空或与 `Image` 完全相同**：原生调用可以只填 `ImagePathName` 而不填 `CommandLine`，`CreateProcess*` 则会补一份默认命令行。两者不一致即高度可疑 → 对比 `ParentCommandLine` 与子进程 `CommandLine` 的引号风格，原生构造常缺外层引号。
3. **4688 与 Sysmon 的口径差异**：4688 默认不记录命令行（需要「审核进程创建」策略里的「包括命令行」子项）。若 4688 里 `New Process Name` 有而没有任何命令行信息，同时 ETW 侧有完整命令行 → 说明检测只依赖 4688，存在盲区 → `Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled`。
4. **父进程时间倒挂**：`Get-Process -Id <ppid> | Select Id,ProcessName,StartTime` 拿到的启动时间晚于子进程，或 PID 已不存在 → 父进程句柄来自伪造/被复用的 PID → 用 `Get-CimInstance Win32_Process -Filter "ProcessId=<ppid>"` 交叉验证 `CreationDate`。
5. **镜像位置与 MOTW 缺失**：`%TEMP%`、`%APPDATA%\Local\Temp`、`C:\ProgramData\`、`C:\Users\Public\` 下的 PE 执行是常规信号；关键在 `Get-Item <path> -Stream Zone.Identifier` 返回空——原生创建不经过 Attachment Manager，MOTW 只是文件属性，不会阻止执行，但会决定 SmartScreen/Office 的信任判定。
6. **签名与落地时差**：`Get-AuthenticodeSignature <path>` 为 `NotSigned`，且文件 `CreationTime` 与进程 `StartTime` 相差不到 1 秒 → 落盘即跑，典型的 loader 行为，不是安装器行为。
7. **完整性级别跳变**：`whoami /groups | findstr /i "Mandatory Label"` 在子进程上下文里显示 `High`/`System`，而父进程是 `Medium` → 令牌不是继承来的，是 `PsAttributeToken` 塞进去的（或走了 broker）。
8. **用户态 hook 日志缺口**：EDR 的用户态 API 日志里有大量 `CreateProcessInternalW`，唯独这一条没有，但进程对象确实存在 → 调用绕过了 kernel32/kernelbase，直接落到 ntdll 或 syscall → 用 WinDbg `bp ntdll!NtCreateUserProcess` 在复现环境里确认入参。
9. **IFEO 残留**：`reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger` 有值指向非调试器镜像 → 该镜像的每次启动都会被重定向；这是注册表侧的执行面，和 API 调用无关。

## 核心知识点

### 从 CreateProcessW 到 NtCreateUserProcess 的调用链

`kernel32!CreateProcessW` → `CreateProcessInternalW` → `NtCreateUserProcess`。中间的胶水层做了四件直接调用者必须自己做的事：

- 把 `STARTUPINFOEX` 的 `PROC_ST_THREAD_ATTRIBUTE_*` 属性翻译成 `PS_ATTRIBUTE_LIST`；
- 拼 `RTL_USER_PROCESS_PARAMETERS`（含环境块、当前目录、桌面名、标准句柄）；
- 解析 `lpCommandLine` 的第一个 token 作为镜像路径，做搜索路径展开；
- 处理 `DEBUG_PROCESS` / `DEBUG_ONLY_THIS_PROCESS` 对应的 debug object，并在失败时做状态机重试。

直接调 native 的收益只有一条：**参数自由度**。父进程、令牌、mitigation、保护级别、标准句柄全部由属性列表显式给出，不再受 `CreateProcess*` 的默认值约束。代价是上面四件事全部自己做，任何一件漏了都表现为子进程秒退。

可见性上，这条链的每一层都可能被 hook，但**内核侧不受影响**。用户态 hook 面是 `kernel32!CreateProcessW` / `kernelbase!CreateProcessInternalW` / `ntdll!NtCreateUserProcess`；内核面是 `PsSetCreateProcessNotifyRoutineEx` 回调、ETW `Microsoft-Windows-Kernel-Process`、4688 审计——这三处绕不过去，下面单独展开。

### PS_ATTRIBUTE_LIST 与 PS_CREATE_INFO 的构造

```c
typedef struct _PS_ATTRIBUTE {
    ULONG_PTR Attribute;        // 属性号（PS_ATTRIBUTE_NUM）
    SIZE_T    Size;             // Value/ValuePtr 指向内容的大小
    union { ULONG_PTR Value; PVOID ValuePtr; };
    PSIZE_T   ReturnLength;     // 可选，内核回填
} PS_ATTRIBUTE;

typedef struct _PS_ATTRIBUTE_LIST {
    SIZE_T TotalLength;         // = 头部 + N*sizeof(PS_ATTRIBUTE)
    PS_ATTRIBUTE Attributes[1];
} PS_ATTRIBUTE_LIST;
```

常用属性号（内部 `PS_ATTRIBUTE_NUM` 枚举，Win10 1903–Win11 24H2 未见变化，**仍应在目标构建上用 phnt 头文件复测**）：

| 属性号 | 名称 | 用途 | 关键前置 |
| --- | --- | --- | --- |
| 0 | `PsAttributeParentProcess` | 指定父进程句柄 | 对父进程有 `PROCESS_CREATE_PROCESS` |
| 1 | `PsAttributeDebugObject` | 附加调试对象 | 自己作为调试器 |
| 2 | `PsAttributeToken` | 指定子进程主令牌 | `SeAssignPrimaryTokenPrivilege` 或令牌是自身的受限副本 |
| 3 | `PsAttributeClientId` | 回填 PID/TID | 无 |
| 5 | `PsAttributeImageName` | 覆盖镜像名（不改变实际映像） | 无 |
| 10 | `PsAttributeStdHandleInfo` | 标准句柄语义 | 需要控制台时必填 |
| 13 | `PsAttributeHandleList` | 显式句柄继承表 | 与 `INHERIT_HANDLES` 互斥使用 |
| 18 | `PsAttributeMitigationOptions` | 逐项 CFG/ACG/CIG 位 | 传值即覆盖默认，**降低子进程缓解**本身是检测信号 |
| 19 | `PsAttributeProtectionLevel` | 保护级别 | 提级需要签名与 ELAM 认可，普通样本不可行 |
| 30 | `PsAttributeMachineType` | 指定机器类型（ARM64/x64 模拟） | 仅对应 build 支持 |

`TotalLength` 必须按指针大小对齐累加，写小会得到 `STATUS_INVALID_PARAMETER`，写大会越界读栈——这是最常见的崩溃点。

`PS_CREATE_INFO` 是调用前必须初始化的另一块结构，两个字段就够：

```c
PS_CREATE_INFO ci = {0};
ci.Size  = sizeof(ci);
ci.State = PsCreateInitialState;   // 首次调用必须从这里开始
```

返回后必须判 `ci.State`，不能只看 `NTSTATUS`：内核在失败点回填 `PsCreateFailOnFileOpen` / `PsCreateFailOnSectionCreate` / `PsCreateSuccess`，用来区分「打不开文件」和「建不了节」。把 `PsCreateFailOnFileOpen` 当成成功继续跑线程，是新手最常踩的坑——此时 `ProcessHandle` 可能非空，但进程并未初始化完成。

### RTL_USER_PROCESS_PARAMETERS 的字段布局与两种构造路线

x64 上 `_RTL_USER_PROCESS_PARAMETERS` 的前段布局在 19041–22631 上稳定：

```text
0x00 MaximumLength (ULONG)     0x04 Length (ULONG)
0x08 Flags (ULONG)             0x0C DebugFlags (ULONG)
0x10 ConsoleHandle             0x14 ConsoleFlags
0x18 StandardInput             0x20 StandardOutput
0x28 StandardError             0x30 CurrentDirectory (CURDIR)
0x40 DllPath                   0x50 ImagePathName (UNICODE_STRING)
0x60 CommandLine               0x70 Environment
```

往后是 `WindowTitle`/`DesktopInfo`/`ShellInfo`/`RuntimeData`/`RedirectionDllName`/`HeapPartitionName` 等，**24H2 的尾部字段有增补，用 `dt ntdll!_RTL_USER_PROCESS_PARAMETERS` 现取**。

两条构造路线：

```c
// 路线 A：文档化 API（WDK 的 RtlCreateProcessParametersEx）
RTL_USER_PROCESS_PARAMETERS *params = NULL;
UNICODE_STRING image = RTL_CONSTANT_STRING(L"\\??\\C:\\Windows\\System32\\cmd.exe");
NTSTATUS st = RtlCreateProcessParametersEx(&params, &image, NULL, NULL,
                 NULL /*CommandLine，留空则只有镜像名*/, env, NULL, NULL, NULL, NULL,
                 RTL_USER_PROCESS_PARAMETERS_NORMALIZED);
// 路线 B：手工在本地堆上拼，再整体改为目标可读；需要自己维护 MaximumLength/Length
```

`Flags` 至少要有 `RTL_USER_PROCESS_PARAMETERS_NORMALIZED (0x1)`，否则内核按「未规范化」解释指针，表现为创建成功但子进程立刻 `0xC0000142`。

环境块格式别写错：`KEY=VALUE\0KEY=VALUE\0\0`，Unicode，最后两个 `\0` 结束。**必须包含 `SystemRoot` 与 `windir`**，否则子进程加载 DLL 时会大面积失败，而错误看起来像是 payload 的问题。

### create_flags、IFEO 与 DEBUG_PROCESS 的联用

- `PROCESS_CREATE_FLAGS_INHERIT_HANDLES (0x2)`：让子进程继承可继承句柄；与 `PsAttributeHandleList` 二选一，同时用不会报错但后者被忽略。
- `PROCESS_CREATE_FLAGS_BREAKAWAY_FROM_JOB (0x01000000)`：当前进程在 job 内且 job 未设 `JOB_OBJECT_LIMIT_BREAKAWAY_OK` 时，不加这个标志必然 `STATUS_ACCESS_DENIED`。
- `THREAD_CREATE_FLAGS_CREATE_SUSPENDED (0x1)`：先拿挂起的初始线程，写入载荷/改上下文再 `NtResumeThread`。原生创建里这一步很关键，否则线程可能在你完成准备前就跑起来。
- IFEO 的 `Debugger` 重定向在**内核创建路径**上生效，因此原生调用同样会命中；但受保护进程（PPL/ELAM）的 IFEO 项被忽略。`VerifierDlls` 走的是 Application Verifier 的 `GlobalFlag`，只在 `gflags` 打开对应位时注入，触发时机晚于 IFEO。

### 父进程句柄、令牌继承与完整性级别

不传 `PsAttributeToken` 时，子进程拿到的是调用者主令牌的副本，完整性级别、会话、登录会话随之继承。要换身份必须自己 `DuplicateTokenEx` 出一个 **Primary** 令牌（`TokenImpersonation` 会被拒），并且：

- 目标令牌与自身令牌「不同源」时需要 `SeAssignPrimaryTokenPrivilege`；
- 跨会话还要 `SeTcbPrivilege`，且目标会话需要存在；
- 令牌句柄在 `NtCreateUserProcess` 返回后即可关闭，内核已复制。

父进程句柄的错误分支按返回值区分，比猜快：

```text
0xC0000022 STATUS_ACCESS_DENIED        -> 父进程句柄权限不足 / 在 job 内未 BREAKAWAY / 内核回调拒绝
0xC0000061 STATUS_PRIVILEGE_NOT_HELD   -> 换了令牌但缺 SeAssignPrimaryTokenPrivilege
0xC000000D STATUS_INVALID_PARAMETER    -> 属性列表长度或 CreateInfo.Size 不对
0xC0000428 STATUS_INVALID_IMAGE_HASH   -> 镜像签名策略（WDAC/CIG）拒绝
0xC00000C3 STATUS_IMAGE_MACHINE_TYPE_MISMATCH -> 位数不匹配
```

### 内核回调与 ETW：绕不过去的三处

| 面 | 提供者 | 看得到什么 | 能否阻断 |
| --- | --- | --- | --- |
| 内核回调 | `PsSetCreateProcessNotifyRoutineEx` | `ImageFileName`、`CommandLine`、`FileObject`、`ParentProcessId`、`CreatingThreadId` | 能，回填 `CreationStatus` |
| ETW | `Microsoft-Windows-Kernel-Process` 的 ProcessStart 事件 | 镜像路径、PID/PPID、命令行（由消费方决定是否落库） | 不能 |
| 审计 | 4688（需开「审核进程创建」） | 新进程 ID/名、创建者进程 ID、令牌提升类型 | 不能 |

`PsSetCreateProcessNotifyRoutineEx` 的回调在**创建线程的上下文里同步执行**，所以它看到的 `CommandLine` 就是你在 `RTL_USER_PROCESS_PARAMETERS` 里填的那份——原生调用并不能让命令行变干净，只能让它变空。EDR 的阻断也发生在这一层，返回的正是上面表里的 `0xC0000022`。

枚举本机有哪些 provider 在跑，比读文档可靠：

```powershell
logman query providers | Select-String -Pattern 'Kernel-Process|Threat-Intelligence|Kernel-Audit'
```

### 时效性：当前版本窗口与失效分层

- **原语仍成立**：`NtCreateUserProcess` 自 Windows 7 起导出，Win10 22H2 / Win11 23H2·24H2 上签名与语义未变；`PS_ATTRIBUTE_NUM` 的常用项在 1903 之后没有调整。
- **需要额外前置条件**：父进程句柄（`PROCESS_CREATE_PROCESS`）、可执行镜像落地、换令牌时的 `SeAssignPrimaryTokenPrivilege`；现代默认配置下普通用户拿不到后两项。
- **已被默认策略收紧**：`LoadAppInit_DLLs` 默认 0、Secure Boot 下 AppInit 只收签名 DLL；WDAC/CIG 在托管终端上会拦 `STATUS_INVALID_IMAGE_HASH`；Defender 的 ASR 规则（如「阻止源自 PSExec 和 WMI 命令的进程创建」「阻止可执行文件运行，除非它们满足普及率、年龄或受信任列表条件」）在拦截面上与 API 无关，拦的是**来源与文件信誉**。
- **失效的真实原因不是补丁**：没有哪个补丁「禁用」这个 API。变的是遥测覆盖——内核回调早就在，近两年新增的是 ETW-TI 对注入类操作的覆盖与 EDR 对「父进程时间倒挂 + 命令行为空」这类组合特征的规则化。
- **2024–2026 的变化**：Win11 24H2 新装机默认开启更严格的签名/信誉策略（Smart App Control 在部分 SKU 上默认启用）；ARM64 设备上 x64 模拟引入 `PsAttributeMachineType` 的差异化行为；厂商侧普遍把「原生创建」降级为**辅助特征**，主判定仍是父进程链与文件落地。具体构建上的差异需在目标机上复测，本文不给出未经核实的补丁号。

## 攻击链与解题流程

### Step 1 侦察：确认构建、位数与可用特权

**目的**：判断这条路线在目标上是否还有前置条件可满足，避免写完 loader 才发现缺特权。

**命令**：

```powershell
Get-ComputerInfo | Select-Object OsName,OsVersion,OsBuildNumber,OsArchitecture
whoami /priv | Select-String -Pattern 'SeDebugPrivilege|SeAssignPrimaryTokenPrivilege|SeTcbPrivilege'
Get-CimInstance -Namespace root\Microsoft\Windows\Defender -ClassName MSFT_MpPreference -ErrorAction SilentlyContinue |
  Select-Object EnableControlledFolderAccess,AttackSurfaceReductionRules_Ids
```

**失败分支**：`SeAssignPrimaryTokenPrivilege` 不在列表里 → 放弃换令牌，改走「同用户父进程 + 伪造父 PID」；`EnableControlledFolderAccess` 为真 → 落盘目录换到用户目录，或直接改成不落盘的 section 映射路线（见 `knowledge/reverse-section-map-injection.md`）。

### Step 2 选择父进程并拿句柄

**目的**：拿到一个语义合理、会话一致、能开 `PROCESS_CREATE_PROCESS` 的父进程。

**命令**：

```c
HANDLE hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, parent_pid);
if (!hParent) { /* GetLastError: 5 = 权限不足, 87 = PID 不存在 */ }
```

**失败分支**：`ERROR_ACCESS_DENIED` → 换同会话的 `explorer.exe`（用户态进程通常可开）；目标是 PPL/ELAM 保护进程 → `PROCESS_CREATE_PROCESS` 被保护机制拒绝，**换路线**，不要在这一步硬刚；`ERROR_INVALID_PARAMETER` → PID 已退出，重新枚举。

### Step 3 构造参数块与环境

**目的**：让子进程在没有任何 `CreateProcess*` 胶水的情况下正常初始化。

**命令**：

```c
UNICODE_STRING img = RTL_CONSTANT_STRING(L"\\??\\C:\\Users\\Public\\b.exe");
UNICODE_STRING cur = RTL_CONSTANT_STRING(L"C:\\Users\\Public");
void *env = NULL;
RtlCreateEnvironment(TRUE, &env);                       // 复制当前进程环境
RtlSetEnvironmentVariable(&env, &key_systemroot, &val); // 确保 SystemRoot 存在

PRTL_USER_PROCESS_PARAMETERS pp = NULL;
NTSTATUS st = RtlCreateProcessParametersEx(&pp, &img, NULL, &cur, NULL, env,
                 NULL, NULL, NULL, NULL, RTL_USER_PROCESS_PARAMETERS_NORMALIZED);
pp->Flags |= RTL_USER_PROCESS_PARAMETERS_NORMALIZED;
```

**失败分支**：子进程起来就 `0xC0000142`（`STATUS_DLL_INIT_FAILED`）→ 九成是环境块缺 `SystemRoot` 或 `DllPath`；`STATUS_INVALID_PARAMETER` → 检查 `pp->MaximumLength` 是否 ≥ `pp->Length`，以及 `CreateInfo.Size`；参数块分配在本地堆且未改为目标可读 → 内核在复制阶段返回 `STATUS_ACCESS_VIOLATION`。

### Step 4 调用并读状态机

**目的**：区分「创建成功」「文件打不开」「节建不了」三种结局。

**命令**：

```c
PS_CREATE_INFO ci = { .Size = sizeof(ci), .State = PsCreateInitialState };
HANDLE hp = NULL, ht = NULL;
NTSTATUS st = NtCreateUserProcess(&hp, &ht,
                 PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS,
                 NULL, NULL, PROCESS_CREATE_FLAGS_INHERIT_HANDLES,
                 THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
                 pp, &ci, &attrList);
if (st < 0) { /* 打印 0x%08X 与 ci.State */ }
if (ci.State != PsCreateSuccess) { /* 失败点回填，按 State 分支处理 */ }
```

**失败分支**：`0xC0000428` → 是签名/信誉策略，不是参数问题，换兄弟镜像或换执行面；`0xC00000C3` → 位数不匹配，32 位宿主创建 64 位镜像需要匹配的 stub；`ci.State == PsCreateFailOnFileOpen` 但 `st == 0` → 镜像路径前缀写错（`\??\` 与 `\\?\` 不等价于普通路径）。

### Step 5 放行、验证与清理

**目的**：确认子进程进入可用状态，并核对自己在遥测里的样子。

**命令**：

```powershell
Start-Sleep -Milliseconds 300
Get-Process -Id <pid> | Select-Object Id,ProcessName,StartTime,Path,SessionId
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 5 |
  Where-Object Id -eq 1 | Format-List TimeCreated,Message
windbg -p <pid> -c "!peb; dt ntdll!_RTL_USER_PROCESS_PARAMETERS poi(@$peb+0x20); q"
```

**失败分支**：进程在但线程挂起未被恢复 → 忘了 `NtResumeThread`；Sysmon 里 `ParentImage` 仍是真实父进程 → 说明属性列表里父进程句柄没被采纳（`TotalLength` 少算一项）；`ParentImage` 为空 → 父进程在你创建前退出，EDR 会把它标成孤儿进程，反而更显眼。

## 常见变体与绕过

| 变体 | 适用条件 | 与本文主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `CreateProcessW` + `STARTUPINFOEX` | 只需要句柄继承或父进程指定 | 不绕用户态 hook，但属性列表由系统翻译 | 最省事；API 日志完整，父进程伪造受限 |
| `CreateProcessAsUser` | 有 `SeAssignPrimaryTokenPrivilege` | 走 `CreateProcessInternalW` → 原生，令牌来自参数 | 产生 4624/4648；服务上下文里会多一条 SCM 关联 |
| 直接 syscall stub | 需绕用户态 hook | 手写 `mov r10,rcx; mov eax,SSN; syscall; ret` | SSN 随构建变化，必须动态取；内核回调照旧 |
| 父进程伪造 + `BREAKAWAY_FROM_JOB` | 父进程在 job 内 | 只多一个 create flag | job 无 `BREAKAWAY_OK` 时仍失败 |
| `PsAttributeToken` 换令牌 | 有特权或可控 broker | 属性表多一项，令牌需 Primary | 4624 类型 9；完整性级别跳变是强信号 |
| `PsAttributeProtectionLevel` | 目标要 PPL 子进程 | 需签名 + ELAM 认可 | 普通样本必然 `STATUS_ACCESS_DENIED` |
| 跨位数创建（WOW64） | 32 位宿主起 64 位镜像 | 需 `PsAttributeMachineType` 或独立 stub | 失败码 `0xC00000C3`，容易误判为路径问题 |
| `NtCreateProcessEx` + 手工建线程 | 要更晚才决定是否给线程 | 不建初始线程，进程对象先存在 | 更隐蔽但步骤多，`PsSetCreateProcessNotifyRoutineEx` 仍触发 |
| 借服务宿主创建 | 已有服务控制权 | 让 `svchost.exe`/`taskhostw.exe` 当父进程 | 进程树更自然，但服务变更会进 7045/4697 |

## 工具与脚本模板

- **WinDbg / kd**：`dt ntdll!_RTL_USER_PROCESS_PARAMETERS`、`dt ntdll!_PS_ATTRIBUTE_LIST` 取当前构建的真实偏移；`bp ntdll!NtCreateUserProcess` 断入参。
- **Process Monitor (Procmon)**：过滤 `Operation is Process Create`，看 `Parent PID`、`Command Line`、`Integrity`、`Session` 四列即可区分原生与常规创建。
- **System Informer**：进程树按「创建时间」排序，句柄页签查 `PROCESS_CREATE_PROCESS`；`Ctrl+F` 搜 `ALPC Port` 类型顺带做 ALPC 侦察。
- **Sysmon**：Event ID 1 的 `ParentImage`/`ParentCommandLine`/`IntegrityLevel`/`LogonId`/`Hashes`；配置文件里建议开 `ParentImage` 与 `ParentCommandLine` 两个字段。
- **ETW（logman / wpr / PerfView）**：`logman create trace kp -p "Microsoft-Windows-Kernel-Process" 0xffff -o kp.etl -ets`，抓完 `logman stop kp -ets`。
- **API Monitor**：对比进程在 `CreateProcessW`→`CreateProcessInternalW`→`NtCreateUserProcess` 三层的调用序，缺哪一层一目了然。
- **sigcheck / dumpbin**：`sigcheck -a -h -q <path>` 看签名与编译时间戳；`dumpbin /headers` 确认 `machine` 与 `subsystem`，排除位数不匹配。
- **pe-sieve / hollows_hunter**：`pe-sieve64.exe /pid <pid> /shellc /dmode 3` 检查子进程内存里是否已有异常模块。
- **wevtutil / Get-WinEvent**：`wevtutil qe Security /q:"*[System[(EventID=4688)]]" /f:text /c:10` 对比审计侧记录。
- **Python（下面脚本）**：把 Sysmon 导出批量过一遍，按「父进程安静 + 命令行异常 + 路径可疑」打分。

```python
#!/usr/bin/env python3
"""只读解析 Sysmon Event ID 1 的 XML 导出，按「父进程 / 命令行 / 路径 / 完整性」给事件打分。

采集：wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=1)]]" /f:xml /c:500 > sysmon1.xml
wevtutil 输出是并列的多个 <Event>，没有单一根节点，读入前补一层根元素。
"""
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SUSPECT_DIR = ("\\temp\\", "\\appdata\\local\\temp\\", "\\programdata\\", "\\users\\public\\")
QUIET_PARENT = ("svchost.exe", "runtimebroker.exe", "dllhost.exe", "taskhostw.exe", "wmiprvse.exe")

def load(path):
    raw = open(path, "rb").read()
    body = raw.split(b"?>")[-1]           # 去掉 XML 声明
    return ET.fromstring(b"<Events>" + body + b"</Events>")

def field(ev, name):
    for d in ev.iter(NS + "Data"):
        if d.get("Name") == name:
            return (d.text or "").strip()
    return ""

def score(ev):
    hits, img = [], field(ev, "Image").lower()
    parent = field(ev, "ParentImage").lower()
    cmd = field(ev, "CommandLine")
    ppid = field(ev, "ParentProcessId")
    pid = field(ev, "ProcessId")
    if any(s in img for s in SUSPECT_DIR):
        hits.append("镜像在可写目录")
    if parent.endswith(tuple(QUIET_PARENT)) and cmd.lower().endswith(".exe"):
        hits.append("安静父进程+纯镜像名命令行")
    if not cmd or cmd.lower() == img:
        hits.append("命令行缺失")
    if field(ev, "IntegrityLevel") == "High" and field(ev, "ParentIntegrityLevel") != "High":
        hits.append("完整性级别跳变")
    if ppid and ppid == pid:
        hits.append("自引用 PID")
    return hits

def main(path):
    root = load(path)
    rows = []
    for ev in root.iter(NS + "Event"):
        hits = score(ev)
        if hits:
            rows.append((field(ev, "UtcTime"), field(ev, "Image"),
                         field(ev, "ParentImage"), ",".join(hits)))
    rows.sort(reverse=True)
    print(f"{'时间':<24}{'镜像':<38}{'父进程':<30}命中")
    for t, img, par, h in rows[:40]:
        print(f"{t:<24}{img[-38:]:<38}{par[-30:]:<30}{h}")
    print(f"\n共 {len(rows)} 条可疑，源事件 {len(list(root.iter(NS + 'Event')))} 条")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python triage_sysmon1.py sysmon1.xml")
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 创建返回 0 但子进程立刻 `0xC0000142` | 环境块缺 `SystemRoot`，或 `DllPath` 为空导致依赖解析失败 | `windbg -p <pid> -c "!peb;q"` 看 Environment；或用 `RtlSetEnvironmentVariable` 补键后复测 |
| `STATUS_INVALID_PARAMETER` (0xC000000D) | `PS_ATTRIBUTE_LIST.TotalLength` 未按指针大小累加；`CreateInfo.Size` 写成了 0 | 打印 `sizeof(PS_ATTRIBUTE_LIST) + (n-1)*sizeof(PS_ATTRIBUTE)` 与实际值比对 |
| 父进程指定了但 Sysmon 的 `ParentImage` 仍是真实父进程 | 属性列表项没被采纳（长度算错），或检测方用自身进程表重建父子关系 | 同时看 Sysmon 与 4688 的 `Creator Process ID`，两者口径不同 |
| 子进程令牌仍是当前用户 | `DuplicateTokenEx` 用了 `TokenImpersonation`，或根本忘了填属性 2 | `GetTokenInformation(hToken, TokenType)` 必须返回 `TokenPrimary` |
| 创建失败返回 `0xC0000022` 但父句柄正常 | EDR 在 `PsSetCreateProcessNotifyRoutineEx` 里回填了 `CreationStatus` | 看 EDR 控制台的 block 记录；把父进程换成 `explorer.exe` 复测 |
| 在服务或计划任务里创建失败 | 进程在 job 内，job 未设 `JOB_OBJECT_LIMIT_BREAKAWAY_OK` | `IsProcessInJob(GetCurrentProcess(), NULL, &b)` 确认，再加 `PROCESS_CREATE_FLAGS_BREAKAWAY_FROM_JOB` |
| 32 位宿主创建 64 位镜像失败 | 位不匹配，且未走 `PsAttributeMachineType` 或独立 stub | `dumpbin /headers` 看 `machine`；改用同位数 stub 复测 |

## 进阶方向

1. **`PsAttributeMachineType` 在 ARM64 上的实际语义**：Win11 ARM64 的 x64 模拟层对这个属性的处理与 x64 宿主不同，未验证在 24H2 上是否能靠它直接拉起 x64 子进程。
2. **内核回调阻断的返回值一致性**：不同 EDR 在 `PsSetCreateProcessNotifyRoutineEx` 里回填的 `CreationStatus` 是否统一为 `STATUS_ACCESS_DENIED`，还是部分产品直接终止线程——需多产品对照，当前未验证。
3. **`NtCreateProcessEx` 路径的事件覆盖**：不建初始线程时，`Microsoft-Windows-Kernel-Process` 是否仍产生 ProcessStart，各构建可能不同，需用 ETW 实测。
4. **管理员令牌隔离机制的影响**：Windows 后续版本对提权模型的收紧会改变「父进程句柄从哪来」，对依赖 `SeDebugPrivilege` 打开的父进程路径影响最大，未验证。

## 参考来源

- [CreateProcessW function (processthreadsapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) （访问于 2026-12-14）
- [Process Creation Flags](https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags) （访问于 2026-12-14）
- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [About Event Tracing](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) （访问于 2026-12-14）
- [DuplicateTokenEx function (securitybaseapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-duplicatetokenex) （访问于 2026-12-14）
- [PsSetCreateProcessNotifyRoutineEx (ntddk.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex) （访问于 2026-12-14）
- [phnt - Windows Native API headers](https://github.com/winsiderss/phnt) （访问于 2026-12-14）
- [T1055 Process Injection - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
