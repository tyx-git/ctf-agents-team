---
title: "CTF Reverse - Module Overloading 模块重载"
categories: ["reverse"]
topics:
  - "SEC_IMAGE 节映射与节内容覆盖"
  - "Module Stomping / Overloading / Phantom 的时序差异"
  - "节窗口计算与宿主 DLL 选择"
  - "模块信息残留分层与内存取证"
signals:
  - "Sysmon 25 报 Image is replaced"
  - "MEM_MAPPED 页内容与磁盘 DLL 哈希不一致"
  - "合法 DLL 内出现非导出的线程起点"
  - "目标进程多出不可解释的 image 映射"
  - "跨进程句柄含 PROCESS_VM_WRITE 与 VM_OPERATION"
  - "GetMappedFileName 返回系统 DLL 路径但节内容不符"
load_when: "在目标进程里看到合法签名 DLL 的节内容与磁盘不一致，或需要判断这属于模块重载、节覆盖还是幽灵映射时加载本文"
---

# CTF Reverse - Module Overloading 模块重载
> **适用版本**：Windows 10 22H2（19045）/ Windows 11 23H2（22631）、24H2（26100），x64 为主线，WOW64 差异单列
> **最后更新**：2026-12-14
> **覆盖**：把磁盘上的合法 DLL 以 `SEC_IMAGE` 映射进目标进程、覆盖其节内容并从节内转移执行的完整链路，以及对应的取证与遥测面；不覆盖内核态、不覆盖托管程序集 IL 覆盖
> **参考**：Microsoft PE Format 规范、Windows Sysinternals Sysmon 文档、hasherezade 的 pe-sieve 与 module_overloading
> **边界**：与 `knowledge/misc-windows-module-stomping.md` 的分工是「模块信息从哪来」——该文讲覆盖目标进程**已加载**模块的节，本文讲从磁盘**新映射一份**再覆盖，两者在取证口径上只在「内存节与磁盘节比对」这一步汇合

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

下面九条按取证强度排列，前三条基本可以定性「内存里的这份 PE 不是磁盘上的那份」，后几条用来确认「这份 PE 是哪条路线造出来的」。

1. **`pe-sieve` 输出里出现 `replaced`**
   `replaced` 表示该模块在内存中的 PE 与磁盘同名文件不是同一份；`hdr_modified` 表示头被改，`unreachable_ep` 表示入口点落在任何可执行节之外。
   下一步：`pe-sieve /pid <PID> /dmode 3 /modules` 记下被标记模块的基址，再与磁盘文件逐节比对 `VirtualAddress/VirtualSize`。

2. **`GetMappedFileName` 返回系统 DLL 路径，但该 DLL 不在 `EnumProcessModules` 结果里**
   这是手工 `SEC_IMAGE` 映射的典型形态：内核知道这段视图的 backing file，loader 却从没登记过这个模块。
   下一步：`Get-Process -Id <PID> | ForEach-Object { $_.Modules }` 对照；或 Volatility 3 `windows.ldrmodules` 看 `InLoad/InInit/InMem` 三列。

3. **某模块 `.text` 页的 `Protect` 是 `PAGE_EXECUTE_READWRITE`**
   正常 loader 按节属性给 `PAGE_EXECUTE_READ`，只有「写入后忘了恢复」或「覆盖私有节」才会出现 RWX。
   下一步：`VirtualQueryEx` 遍历，或 Process Hacker 的 Memory 页按 Protection 排序看异常项。

4. **Sysmon EID 8 的 `StartModule` 是无关系统 DLL，但 `StartAddress` 不等于该 DLL 的入口点**
   `StartModule` 由 Sysmon 按起点所属模块解析，重载路线会把它写成好看的模块名；`StartAddress` 与 `AddressOfEntryPoint` 对不上就是破绽。
   下一步：`Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=8}`，取 `StartAddress`/`StartModule` 两列。

5. **Sysmon EID 25 的 `Type=Image is replaced`**
   这是「内存镜像与磁盘不一致」的粗粒度告警，不区分镂空、重载、幽灵映射；出现它说明对方已经在做镜像比对。
   下一步：用事件里的 `Image` 定位进程，再用 pe-sieve 找具体被替换的模块。

6. **EID 10 的 `GrantedAccess` 含 `0x0020|0x0008`，且 `SourceImage` 不是调试器**
   `PROCESS_VM_WRITE|PROCESS_VM_OPERATION` 是跨进程写内存的前置；`CallTrace` 首帧若直接是 `ntdll!NtWriteVirtualMemory`，说明调用方绕过了 `kernel32!WriteProcessMemory`。
   下一步：看完整 `CallTrace`，栈上是否有未解析的匿名页（栈欺骗的伴生迹象）。

7. **同一 DLL 路径在地址空间出现两个基址**
   一份在 loader 链表里由正常加载产生，一份只有 section 支持。这是「重复映射」，与「覆盖」的结论不同，取证时要分开记。
   下一步：枚举 `MEM_MAPPED` 区域按设备路径分组，统计每个路径的映射次数。

8. **image 区域里出现 `MEM_PRIVATE` 页**
   覆盖写入触发写时复制，页从 file-backed 变成私有页；`QueryWorkingSetEx` 的 `Shared` 位会翻成 0。
   下一步：`!address` 或 `VirtualQueryEx` 交叉看 `Type` 与 `Protect`，私有页 + 可执行是最强组合。

9. **进程在入口处崩 `0xC0000005`，且写入长度大于目标节 `VirtualSize`**
   这是最常见的「自己把自己写崩」：载荷溢出到下一节，把另一段代码或零填充边界踩了。
   下一步：`dumpbin /headers <dll>` 核对每节 `VirtualSize`，把载荷限制在 `[VA, VA+VirtualSize)` 窗口内。

10. **EDR 的 hook 日志里 `NtMapViewOfSection` 的 `TargetProcessId` 与 `SourceProcessId` 不同**
    正常加载只在进程自己内部映射视图；「A 进程把 section 映射进 B」本身就不是常规行为，哪怕没有后续写入也值得单列。
    下一步：看同一进程对的 `NtCreateSection` 与 `NtWriteVirtualMemory` 是否成组出现，三条连起来就是完整链路。

## 核心知识点

### 原语五步：建节、映射、改权、写入、起线程

```c
// 伪代码：只保留顺序与关键参数，省略全部错误处理
HANDLE hFile = CreateFileW(dllPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
HANDLE hSec  = NULL;
NtCreateSection(&hSec, SECTION_MAP_READ | SECTION_MAP_EXECUTE, NULL, NULL,
                PAGE_READONLY, SEC_IMAGE, hFile);          // SEC_IMAGE：内核按节表展开
PVOID base = VirtualAllocEx(hProc, NULL, SizeOfImage, MEM_RESERVE, PAGE_NOACCESS);
NtMapViewOfSection(hSec, hProc, &base, 0, 0, NULL, &viewSize,
                   ViewUnmap, 0, PAGE_READONLY);           // 视图权限继承节属性
NtProtectVirtualMemory(hProc, &target, &len, PAGE_READWRITE, &old);
NtWriteVirtualMemory(hProc, target, payload, payloadLen, NULL);
NtProtectVirtualMemory(hProc, &target, &len, PAGE_EXECUTE_READ, &old);
CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)target, NULL, 0, NULL);
```

- `SEC_IMAGE` 让内核按 PE 节表建节，`SizeOfImage`、每节权限、`AddressOfEntryPoint` 全由文件决定；映射完成即具备执行权，不需要额外 `VirtualProtect`。
- `SEC_IMAGE` 时 `NtCreateSection` 的 `MaximumSize` 必须为 `NULL`，传值会得到 `STATUS_INVALID_PARAMETER`。
- 先 `VirtualAllocEx(MEM_RESERVE)` 占位、再把这个地址当 `BaseAddress` 传进去，可以避免内核自选地址造成的 `STATUS_CONFLICTING_ADDRESSES`。
- 写 image 页必须先 `NtProtectVirtualMemory`；一步到 `PAGE_EXECUTE_READWRITE` 会被多数 EDR 直接命中，分两步 RW→RX 更像正常加载器。
- 线程起点用 `base + 节.VirtualAddress`，不要用 `AddressOfEntryPoint`——那是原 DLL 的入口，会去跑它的 `DllMain` 而不是你的载荷。

### 时序差异：Stomping、Overloading、Phantom

| 维度 | Module Stomping | Module Overloading | Phantom DLL Hollowing |
| 模块信息来源 | 目标进程已加载的合法模块 | 磁盘上的合法 DLL，新映射进目标 | 先映射一个「幽灵」DLL，再镂空 |
| 是否产生 ImageLoad 事件 | 否，复用已有加载 | 手工映射不产生；远程 `LoadLibrary` 会产生 | 手工映射不产生 |
| 覆盖对象 | 已加载模块的节 | 新映射视图的节 | 自身镜像或幽灵映射 |
| 主要残留 | 节哈希不符 | 节哈希不符 + backing file 指向磁盘 DLL | 模块列表与内存映射互相矛盾 |

三者的共同点是「执行页挂在 image 上」，区别只在模块信息的来源。因此取证的第一动作永远是同一句：把内存里的节和磁盘上的节做哈希比对，再问「这个模块是谁加载的」。

### 写入窗口：SectionAlignment、VirtualSize 与 slack

- `SizeOfImage = align(最后一节.VirtualAddress + 最后一节.VirtualSize, SectionAlignment)`，映射长度就是它，越过即 `STATUS_INVALID_PARAMETER`。
- 每节的可用窗口是 `[VirtualAddress, VirtualAddress + VirtualSize)`；`VirtualSize` 到下一节 `VirtualAddress` 之间的空洞由 `SectionAlignment` 对齐产生，通常不可执行。
- `SizeOfRawData > VirtualSize` 的部分（文件尾部 slack）**不会进入内存映射**——这与静态隐写的直觉相反：文件里能塞的地方，内存里看不见。
- `SizeOfRawData < VirtualSize` 时剩余部分由 loader 零填充；覆盖这段可行，但写入会让「共享零页」立刻变成私有页，是扫描器的强信号。
- 选宿主 DLL 的三条硬指标：`.text` 的 `VirtualSize` 不小于载荷长度、目标进程没有加载它、位数与 loader 一致。
- 落点一律用绝对地址：`target = (BYTE*)base + 节.VirtualAddress`；`NtWriteVirtualMemory` 与 `CreateRemoteThread` 都不接受 RVA，混用会直接写到目标进程的非法地址。

### 模块信息的残留分层

- 层一（loader）：PEB 的 `Ldr` 三个链表。手工映射完全不登记，`EnumProcessModules` 与 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE)` 都看不到它。
- 层二（内核）：`NtQueryVirtualMemory(MemoryMappedFilenameInformation)` 直接返回 section 的文件对象名，形如 `\Device\HarddiskVolume3\Windows\System32\propsys.dll`。**这一层躲不掉**，除非改用匿名节——那就退化成私有内存，换另一套检测。
- 层三（签名与版本资源）：`WinVerifyTrust` 只验磁盘文件，签名、公司名、版本资源都来自磁盘那份，所以「看起来合法」是成立的。
- 结论：重载的伪装收益集中在「没有新的 ImageLoad 事件 + 模块路径合法」，代价是层二把 backing file 暴露给任何肯做内存比对的扫描器。

### 遥测面：谁看得见这次映射

- 用户态 hook：`ntdll!NtCreateSection`、`NtMapViewOfSection`、`NtProtectVirtualMemory`、`NtWriteVirtualMemory` 都在 EDR 的 hook 清单内；直接 `syscall` 指令可绕过用户态钩子。
- 内核回调：`PsSetLoadImageNotifyRoutine` 只在 loader 路径触发，手工映射不触发；`ObRegisterCallbacks` 在 `OpenProcess` 阶段按 `GrantedAccess` 决定是否放行。
- ETW-TI（`Microsoft-Windows-Threat-Intelligence`）：具备 MapView、ProtectVM、WriteVM、AllocVM 一类事件类；事件 ID 随构建变化，采集前用 `logman query providers` 在目标机上核对。
- Sysmon：EID 7 仅覆盖 loader 路径；真正有效的是 EID 8 的 `StartAddress`/`StartModule`、EID 10 的 `GrantedAccess`/`CallTrace`、EID 25 的 `Type`。
- 一句话概括：**原语层的可见性来自「谁发起了 syscall」，检测层的可见性来自「内存与磁盘是否一致」。**

### 执行转移的三条落点

重载只解决「代码在哪」，不解决「怎么开始跑」。三条常见落点与各自的暴露面：

- `CreateRemoteThread(hProc, NULL, 0, base + rva, NULL, 0, NULL)`：最直白，Sysmon EID 8 必记，`StartAddress` 与 `StartModule` 都落在宿主 DLL 上，看起来像「该 DLL 自己起了个线程」。
- `RtlCreateUserThread(hProc, NULL, TRUE, 0, 0, 0, start, arg, &hThread, &cid)`：走 `ntdll` 的未导出路径，少一层 `kernel32` 校验；`CreateSuspended` 传 `TRUE` 时可先挂起、改完上下文再恢复。
- `NtCreateThreadEx`：可指定 `ThreadAttributeList`、`CreateFlags` 与任意 `StartAddress`，是 EDR 的重点 hook 点，也是唯一能直接对目标进程设置线程属性的入口。
- 线程劫持路线（`SuspendThread` + `SetThreadContext` + `ResumeThread`）不产生新线程，`StartModule` 仍是被劫持线程原来的模块，反而更隐蔽；但 `SetThreadContext` 在 ETW-TI 里有独立事件类，且必须先挂起。

共同约束：x64 下被调用的入口要按调用约定预留 32 字节影子空间；线程函数签名是 `DWORD WINAPI f(LPVOID)`，首个参数从 `rcx` 传入，若载荷只想「无参启动」，入口开头自行 `sub rsp, 0x28` 再对齐即可。

### 时效性：当前版本窗口与失效分层

- 依赖：只需 `PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|PROCESS_CREATE_THREAD`，同会话、同完整性、非 PPL 目标即可；不需要管理员，不需要驱动。
- Win10 22H2 与 Win11 23H2、24H2 上原语仍成立，`SEC_IMAGE` 映射语义未变；WOW64 目标需要 32 位宿主 DLL 与 32 位 loader。
- 条件可用：目标是 PPL/ELAM、跨会话、或 EDR 已对 `NtMapViewOfSection` 做用户态阻断时，需要在目标构建上复测改用直接 syscall 或换原语。
- 失效的是「隐蔽性」而不是「可行性」：Sysmon 25、内存镜像比对、ETW-TI 的 MapView/ProtectVM 在 2024–2026 成为默认采集项，「模块路径合法」不再能解释一次节内容变更。
- 近 24 个月的变化集中在检测侧：判定逻辑从「拦 API 序列」转向「比对内存与磁盘」，所以这个技术今天的价值是绕过基于匿名内存与 API 序列的检测，而不是躲过全部检测。

## 攻击链与解题流程

前提条件先摆清楚：对目标有 `PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_VM_READ|PROCESS_CREATE_THREAD`，同会话、同完整性；`SeDebugPrivilege` 只影响能否打开更高完整性或其它会话的进程，不改变下面任何一步的 API 语义。五步里前两步是取证，后三步才是动作——顺序反了就会出现「写进去但说不清为什么被看见」。

### Step 1 建立模块基线

**目的**：确认目标进程已加载哪些模块，决定走「覆盖已加载」还是「新映射一份」。
**命令**：

```powershell
Get-Process -Id <PID> | ForEach-Object { $_.Modules } |
  Select-Object ModuleName, BaseAddress, ModuleMemorySize, FileName
```

**失败分支**：`Modules` 抛 `Access is denied` 说明目标是受保护进程或跨会话，换同完整性进程；`ModuleName` 有而 `FileName` 为空说明已经有手工映射的残留，先记下来再决定。

### Step 2 选宿主 DLL 并算窗口

**目的**：找到 `.text` 足够大、未被目标加载、位数一致的签名 DLL。
**命令**：

```powershell
python section_window.py C:\Windows\System32\propsys.dll
dumpbin /headers C:\Windows\System32\propsys.dll | findstr /i "virtual size"
```

**失败分支**：候选都被加载 → 换更冷门的系统 DLL；`VirtualSize` 不够 → 换到 `.data` 节或换 DLL；`dumpbin` 不可用 → 用工具节的 pefile 脚本代替。

### Step 3 映射到预留地址

**目的**：把磁盘 DLL 以 `SEC_IMAGE` 展开进目标进程，得到「合法路径 + 可执行」的视图。
**命令**：上面伪代码的第 1–4 行；地址先用 `VirtualAllocEx(MEM_RESERVE)` 占好再传入。
**失败分支**：`STATUS_CONFLICTING_ADDRESSES` → 预留地址被占，重占一次；`STATUS_INVALID_IMAGE_FORMAT` → 位数不符或文件不是 PE；`STATUS_ACCESS_DENIED` → 句柄权限不足或目标是 PPL。

### Step 4 覆盖并恢复保护

**目的**：把载荷写进节窗口内，再恢复到与正常节一致的 RX。
**命令**：`NtProtectVirtualMemory(PAGE_READWRITE)` → `NtWriteVirtualMemory` → `NtProtectVirtualMemory(PAGE_EXECUTE_READ)`，三段都检查返回的 `NumberOfBytesWritten`。
**失败分支**：`STATUS_INVALID_PAGE_PROTECTION` → 直接要 RWX 被拒，改两步；写入后崩溃 → 长度越过 `VirtualSize`；只写了一部分 → 检查是否跨页边界。

### Step 5 转移执行并自检

**目的**：从节内 RVA 起线程，同时用取证工具确认「对方会看到什么」。
**命令**：

```powershell
CreateRemoteThread(hProc, NULL, 0, base + rva, NULL, 0, NULL);
pe-sieve /pid <PID> /dmode 3 /shellcode
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=25}
```

**失败分支**：线程立刻退出 → 载荷非位置无关，或 x64 入口未按调用约定预留 32 字节影子空间；pe-sieve 报 `replaced` → 说明伪装只到事件层，检测层已能定性，改走不覆盖节的路线。

## 常见变体与绕过

变体按「模块信息从哪来」和「执行流经过哪」两个维度展开。前四行改变的是模块信息的来源，后五行改变的是执行落点；代价列写的是「多出了哪个可观测字段」，而不是「能不能免杀」——这两件事在 2024 年之后的检测模型里已经分开计分。

| 变体 | 适用条件 | 与主线的差异 | 代价与检测面 |
| 远程 `LoadLibrary` 后覆盖 | 目标允许 `CreateRemoteThread` 且 DLL 可加载 | 模块进 loader 链表，`EnumProcessModules` 可见 | EID 7 直接记录 `ImageLoaded`，`StartModule` 指向该 DLL |
| 手工 `SEC_IMAGE` 映射后覆盖（主线） | 有 `PROCESS_VM_*` 句柄 | 不产生 ImageLoad 事件 | `GetMappedFileName` 暴露 backing file |
| `LoadLibraryEx(DONT_RESOLVE_DLL_REFERENCES)` | 只在本进程验证节布局 | 加载但不初始化，可安全探测 | 不能跨进程，仅作探测 |
| `SEC_IMAGE_NO_EXECUTE` 预映射 | 想先得到一段不可执行的合法映射 | Win8 起提供，之后单独给目标页加执行权 | 仍需一次 `NtProtectVirtualMemory`，多一个可见调用 |
| 覆盖 `.data`/`.rdata` 再跳到 `.text` gadget | `.text` 太小，或想保留原入口 | 执行流经过合法节内的既有指令 | gadget 选点与 CFG 的兼容性需在目标构建上复测 |
| 覆盖 `.pdata` 隐藏栈回溯 | 目标有栈回溯检测 | 改写 unwind 信息，栈上帧消失 | 异常处理会崩，需精确重写 `RUNTIME_FUNCTION` |
| 双映射（一份伪装、一份执行） | 想同时骗过两套扫描口径 | image 视图不执行，私有页执行 | 私有 RX 页仍是扫描器首要目标 |
| WOW64 目标 | 目标是 32 位进程 | 需要 32 位宿主 DLL 与 32 位 loader | `ViewSize` 与节对齐按 32 位算，极易算错 |
| 覆盖托管 DLL 的 IL | 目标已加载 CLR 与目标程序集 | 改的是 IL 而非机器码 | CLR 的 Assembly 加载事件仍在，JIT 后页会被重新保护 |

## 工具与脚本模板

1. **pe-sieve**（hasherezade）—— `/pid <PID> /dmode 3 /shellcode /modules`；输出 `replaced`/`hdr_modified`/`unreachable_ep` 标记，是本技术最直接的自检工具。
2. **hollows_hunter**（hasherezade）—— 全进程扫描并自动 dump，用来找「哪几个进程的镜像被替换」，适合先扫一遍再定点。
3. **System Informer（Process Hacker）** —— Memory 页可直接看每段 `Type`/`Protect`/backing file，验证 `MEM_MAPPED + RX` 最快。
4. **Process Explorer**（Sysinternals）—— `View → Lower Pane → DLLs` 看模块路径与公司名，配合 `Ctrl+D` 的映像页看签名。
5. **Sysmon** —— 重点配 EID 7/8/10/25；`StartModule`、`GrantedAccess`、`CallTrace`、`Type` 四个字段是这个技术的判据来源。
6. **PE-bear / CFF Explorer** —— 查 `SizeOfImage`、节表 `VirtualSize`/`SizeOfRawData`/`Characteristics`，选宿主时必看。
7. **dumpbin**（VS Build Tools）—— `/headers` 看节窗口，`/imports` 看依赖，脚本化时配 `findstr`。
8. **WinDbg** —— `lm` 列模块、`!address <addr>` 看区域类型、`!dh <base>` 解内存里的 PE 头，判断「头是否被改」。
9. **Volatility 3** —— `windows.ldrmodules`（`InLoad/InInit/InMem` 三列）与 `windows.malfind`，适合离线镜像取证。
10. **pefile**（Python）—— 解析节表与目录，做候选 DLL 排序与自检脚本的主力库。
11. **YARA** —— 对内存 dump 扫 `MZ` + 节名 + 特征序列，用于批量筛 dump。
12. **API Monitor** —— 观察 `NtMapViewOfSection`/`NtProtectVirtualMemory` 的调用顺序与参数，验证「分两步改权」是否真的生效。

下面的脚本只做体检：读 PE 头、打印每节的可覆盖窗口，不写内存、不执行任何载荷。把它当 Step 2 的量化依据。

```python
# section_window.py —— 列出候选宿主 DLL 每节的可覆盖窗口（只读，不写入、不执行）
# 用法: python section_window.py C:\Windows\System32\propsys.dll
import sys
import pefile


def main(path: str) -> int:
    pe = pefile.PE(path, fast_load=True)
    machine = pe.FILE_HEADER.Machine
    if machine != 0x8664:                       # 0x8664 = AMD64，只接受 x64 宿主
        print(f"[!] 非 x64 镜像: 0x{machine:04x}")
        return 2
    opt = pe.OPTIONAL_HEADER
    print(f"ImageBase=0x{opt.ImageBase:x} SizeOfImage=0x{opt.SizeOfImage:x} "
          f"SectionAlignment=0x{opt.SectionAlignment:x}")
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        va, vs, rs = s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData
        # 可覆盖上界是 VirtualSize：越过它就会落进下一节或对齐空洞
        window = vs - 0x10 if vs > 0x10 else 0
        flags = []
        if not s.IMAGE_SCN_MEM_EXECUTE:
            flags.append("no-exec")
        if rs < vs:
            flags.append("zero-filled-tail")   # 尾部由 loader 零填充，写入会变私有页
        print(f"{name:8s} VA=0x{va:08x} VS=0x{vs:06x} RAW=0x{rs:06x} "
              f"window={window:<6d} {' '.join(flags)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| 映射成功但 `EnumProcessModules` 里没有这个模块 | 手工映射不登记 loader 链表 | `GetMappedFileName` 能返回路径即为正常，不要误判成失败 |
| `GetMappedFileName` 返回 `\Device\HarddiskVolume3\...` | 内核返回的是设备路径，不是盘符路径 | 用 `QueryDosDevice` 或 `GetFinalPathNameByHandle` 归一化后再比对 |
| `NtMapViewOfSection` 返回 `STATUS_CONFLICTING_ADDRESSES` | 预留地址与已有映射冲突 | 先 `VirtualAllocEx(MEM_RESERVE)` 再把它当 `BaseAddress` 传入 |
| 写入后进程在入口处 `0xC0000005` | 载荷长度超过 `VirtualSize`，踩到下一节 | `dumpbin /headers` 核对窗口，按 `VirtualSize` 截断 |
| 恢复 RX 时报 `STATUS_INVALID_PAGE_PROTECTION` | image 节不允许 RWX，只能回到节原本权限 | 分两步 RW→RX，目标权限取节的 `Characteristics` |
| 线程起来立刻退出 | 载荷非位置无关，或没预留影子空间 | 反汇编入口看有无 `sub rsp, 0x28`；起点用 `base + rva` |
| Sysmon 完全没有 EID 7 | 手工映射不走 loader 路径 | 不是失败；改看 EID 8/10/25 与内存扫描 |
| 目标进程里同名 DLL 两个基址 | 目标本来加载过该 DLL，你又映射了一份 | 先做 Step 1 基线，已加载就换 DLL 或转 stomping |
| pe-sieve 报 `unreachable_ep` 但程序运行正常 | 入口点被有意改到节内的非入口位置 | 用 `!dh <base>` 核对内存里的 `AddressOfEntryPoint` 与线程起点是否一致 |
| 覆盖 `.data` 后 `GetProcAddress` 突然失败 | 把已解析的导入表或 `.rdata` 字符串踩了 | 对比覆盖前后 `.rdata` 哈希，确认写入窗口没有跨节 |

## 进阶方向

- 用 `SEC_IMAGE_NO_EXECUTE` 先映射、再只对单页提权，观察是否能把「RWX 页」的扫描口径降下来（未验证于 24H2）。
- 覆盖 `.pdata` 隐藏栈回溯，与 callstack spoofing 组合后是否仍能被 ETW 的栈回溯抓到（未验证）。
- WOW64 进程中重载 32 位 DLL 的 `ViewSize` 与对齐误差来源，需要在 32 位 loader 上实测。
- 目标进程启用 CFG 时，线程起点落在节内是否真的绕过 CFG 的间接调用校验（争议点，需在 23H2/24H2 复测）。
- 用匿名节替代 `SEC_IMAGE` 以抹掉 backing file，代价是页变成私有内存，二者的检测权重需实测比较（未验证）。

## 参考来源

- [PE Format — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [ZwCreateSection — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwcreatesection) （访问于 2026-12-14）
- [ZwMapViewOfSection — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-zwmapviewofsection) （访问于 2026-12-14）
- [VirtualQueryEx — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex) （访问于 2026-12-14）
- [Sysmon — Windows Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [pe-sieve — hasherezade](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [module_overloading — hasherezade](https://github.com/hasherezade/module_overloading) （访问于 2026-12-14）
- [Process Injection, T1055 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
