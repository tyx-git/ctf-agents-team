---
title: "CTF Reverse - NtMapViewOfSection 跨进程节映射注入"
categories: ["reverse"]
topics:
  - "节对象与跨进程视图映射"
  - "SEC_IMAGE 与普通节的语义差"
  - "两步映射与无 WriteProcessMemory 路径"
  - "重定位与导入表修补"
  - "MEM_IMAGE 痕迹与内存扫描面"
signals:
  - "目标进程出现不在模块链表里的 MEM_IMAGE 区域"
  - "目标进程出现基址与模块表不匹配的可执行私有内存"
  - "Sysmon EventID 7 与 EDR 的 image-load 遥测里找不到对应加载记录"
  - "线程起始地址落在任何已加载模块之外"
  - "对目标进程出现 PROCESS_VM_OPERATION 句柄打开记录"
  - "短时间窗口内出现 NtCreateSection + NtMapViewOfSection + 线程创建"
  - "映射区 backing file 指向临时目录或用户可写路径"
load_when: "样本对目标进程没有 WriteProcessMemory/CreateRemoteThread 但仍出现可执行内存，需要判断是否走节映射路线时加载本文"
---

# CTF Reverse - NtMapViewOfSection 跨进程节映射注入

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) · 24H2 (26100)；Server 2019/2022 同构。x64 为主，x86 的 section 大小上限单独提示
> **最后更新**：2026-12-14
> **覆盖**：节对象的建立、`NtMapViewOfSection` 的跨进程映射、`SEC_IMAGE` 与普通节的差别、映射后的重定位/导入修补、目标侧痕迹。不覆盖 APC/线程上下文注入的细节，也不覆盖 .NET 程序集加载
> **参考**：Microsoft Learn《CreateFileMappingW》《MapViewOfFile》《PE Format》、Windows Internals 7th ed. Ch.5（Memory Management）、pe-sieve 项目文档
> **边界**：`knowledge/misc-windows-process-injection-modern.md` 给出注入家族的全景与选型矩阵；`knowledge/pwn-shellcode-memory-permission.md` 讲内存权限与 shellcode 页属性。本文只负责「节映射」这一条原语及其内存侧证据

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

1. **VAD 里有 `MEM_IMAGE`，模块链表里没有**：这是最硬的信号。`windbg -p <pid> -c "!vad;q"` 或 pe-sieve 的 `image not in loader list` 输出；正常加载的模块必然同时出现在 `PEB->Ldr` 与 VAD 中，手工映射只满足后者 → `pe-sieve64.exe /pid <pid> /dmode 3`。
2. **`MEM_IMAGE` 但 `AllocationBase` 不对齐**：映射时可以指定 `ZeroBits` 与基址建议，但 `SEC_IMAGE` 的分配基址必须是 64KB 对齐；出现非对齐的可执行区，说明是普通节而不是镜像节 → `windbg -c "!address"` 看 `Type` 与 `Protect` 两列。
3. **可执行私有内存**：`Type == MEM_PRIVATE` 且 `Protect` 含 `EXECUTE`，多见于 pagefile 支撑的普通节或 `VirtualAlloc`。它不是本文主线的产物，但常与本文路线混用，需要分开归因 → `Volatility 3` 的 `malfind` 会同时给出两类。
4. **模块加载遥测缺失**：`PsSetLoadImageNotifyRoutine` 驱动的加载事件（Sysmon EventID 7、多数 EDR 的 image-load）不会因手工映射触发。若目标进程内存出现 PE 结构但加载日志为空，基本可以定性 → `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | ? {$_.Id -eq 7}` 对比时间窗。
5. **线程起始地址悬空**：`Get-Process -Id <pid> | Select-Object -ExpandProperty Threads` 看不到地址，得用 WinDbg `!threads` 或 `!teb`；起始地址不落在任何模块区间是典型特征 → `windbg -p <pid> -c "!threads;q"`。
6. **句柄打开审计**：开启对象访问审计后，4656 会记录对目标进程的 `PROCESS_VM_OPERATION` 请求。`NtCreateThreadEx` 需要 `PROCESS_CREATE_THREAD`，而纯映射只需要 `PROCESS_VM_OPERATION`——**只出现前者不出现后者**，恰恰说明走的是映射而不是远程写 → `Get-WinEvent -LogName Security | ? {$_.Id -eq 4656}`。
7. **调用序指纹**：短时间内 `NtCreateSection` → `NtMapViewOfSection`（目标进程）→ `NtMapViewOfSection`（自身，可写视图）→ `NtUnmapViewOfSection`，这四步是双视图写法的固定节奏 → API Monitor 或 ETW 用户态 provider 抓序。
8. **backing file 可疑**：`MemoryMappedFilenameInformation`（`NtQueryVirtualMemory` 的 2 号类）能拿到映射区的文件名。指向 `%TEMP%`、`C:\ProgramData`、`C:\Users\Public` 的 `MEM_IMAGE` 几乎只可能来自手工映射 → 见下方脚本。
9. **映射后紧跟保护变更**：`NtProtectVirtualMemory` 把远端新增区域从 `RW` 改成 `RX`，本身不是罪证，但「新增区域 + 立即改保护 + 立即建线程」三件事在同一 PID 上出现，是很强的组合特征 → ETW 用户态 hook 日志里按 PID 聚合。

## 核心知识点

### 节对象的三条来源与句柄权限

`NtCreateSection` 的 `FileHandle` 参数决定节的三种形态：

| 来源 | `FileHandle` | 结果 | 典型用途 |
| --- | --- | --- | --- |
| 磁盘文件 | 有效句柄 + `SEC_IMAGE` | 按 PE 展开的镜像节，页属性来自节表 | 映射合法 DLL / 载荷 DLL |
| 磁盘文件 | 有效句柄，无 `SEC_IMAGE` | 文件内容的原样映射，页属性由 `Protect` 决定 | 读数据、大文件 |
| 页面文件 | `NULL` | 匿名节，`MEM_MAPPED`，可任意大小 | 无落盘的载荷暂存 |

三条都要求 `SECTION_*` 访问权；跨进程映射时**目标进程句柄只需要 `PROCESS_VM_OPERATION`**（外加 `PROCESS_QUERY_INFORMATION` 用于查基址），不需要 `PROCESS_VM_WRITE`——这正是「不落 `WriteProcessMemory`」的根因。

```c
// 从磁盘建立镜像节：SEC_IMAGE 让内存管理器按 PE 头展开
HANDLE hFile = CreateFileW(path, GENERIC_READ | GENERIC_EXECUTE,
                           FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
HANDLE hSec = NULL;
LARGE_INTEGER sz = {0};
NtCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, &sz /*0=按文件大小*/,
                PAGE_EXECUTE_READ, SEC_IMAGE, hFile);
```

`SEC_IMAGE` 要求文件句柄带 `GENERIC_EXECUTE`，且文件必须是合法 PE；`SEC_IMAGE_NO_EXECUTE`（Win8+）能映射但不给执行权，适合先校验后改保护。

### NtMapViewOfSection 的参数与映射语义

```c
NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle,
                            PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize,
                            PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize,
                            SECTION_INHERIT InheritDisposition,   // ViewShare / ViewUnmap
                            ULONG AllocationType, ULONG Win32Protect);
```

四个容易写错的点：

- `ViewSize` 传 0 表示「映射到节末尾」，内核回填实际大小；传了一个非 0 的小值，映射区就只有那么大，后续按 PE 布局访问会踩到未映射页。
- `BaseAddress` 是**输入输出**：给了建议值，`SEC_IMAGE` 会尽量满足；不满足时以返回值为准，不要假设等于建议值。
- `InheritDisposition` 用 `ViewUnmap (2)`，`ViewShare` 会让子进程继承视图，几乎没有正当用途。
- `Win32Protect` 只对**非镜像节**生效；`SEC_IMAGE` 的保护来自 PE 节表，你传 `PAGE_EXECUTE_READWRITE` 也会被节表覆盖。

普通节 + 远端 `PAGE_EXECUTE_READWRITE` 是最省事的组合，但它同时给了扫描器「RWX 私有可执行页」这一条现成特征。

### 两步映射：本地 RW 视图写，远端视图执行

「两步」不是必须调两次 `NtMapViewOfSection` 到同一个进程，而是**同一个节映射出两个视图**：

```text
步骤 1  本地: NtMapViewOfSection(hSec, GetCurrentProcess(), ..., PAGE_READWRITE)
步骤 2  写入: memcpy(localView, payload, size)   // 直接写共享页，不经 WriteProcessMemory
步骤 3  远端: NtMapViewOfSection(hSec, hTarget, ..., PAGE_EXECUTE_READ)
步骤 4  清理: NtUnmapViewOfSection(GetCurrentProcess(), localView)
```

读写的可见性来自节对象的页缓存是**同一份物理页**：本地写入后远端视图立刻可见，无需 `FlushViewOfFile`（后者只对文件支撑的节有意义，用于把脏页写回磁盘）。

顺序反过来也可以（先建远端视图再建本地可写视图），但先写后映射更安全：远端视图一出现就是最终内容，不存在「先 RW 后 RX」这个中间态，`NtProtectVirtualMemory` 调用序列也省了。

代价是**多一个可写视图**这件事本身可被审计：同一节的 `Section` 对象引用计数为 2，且映射方包括调用者自身。

### SEC_IMAGE 与普通节：映射即执行的条件

`SEC_IMAGE` 的语义是「内存管理器按 PE 头把节展开」：对齐、节权限、`SizeOfImage` 的保留区都对，**但不做加载器的三件事**——不应用重定位、不解析导入表、不调用 `DllMain`。所以「映射即执行」只在下面三种情况下成立：

1. 镜像是**位置无关**的（编译期 `/FIXED` 且加载基址与首选基址相同）；
2. 你**自己**做完重定位与导入修补；
3. 你只需要执行镜像里的**一段纯位置无关代码**，从节里直接算出入口偏移跳过去。

反过来，普通节（无 `SEC_IMAGE`）拿到的是文件原始字节，PE 头、节表、对齐全都要自己处理——这就是手写 manual mapper 的路线，代码量比 `SEC_IMAGE` 大一个量级。

一个反直觉的点：`SEC_IMAGE` 的节是**文件缓存页**，对它的写操作会修改系统文件缓存。用可写视图去 patch 一个已映射的镜像节，会影响同机其他进程对同一文件的映射——这在稳定性上是灾难，也是「映射后不要写」这条纪律的来源。

### 重定位与导入修补：SEC_IMAGE 之后还差什么

```text
IMAGE_DIRECTORY_ENTRY_BASERELOC  -> 若 ImageBase != 实际映射基址，逐块应用 delta
IMAGE_DIRECTORY_ENTRY_IMPORT     -> 解析 IAT，LoadLibrary + GetProcAddress 填地址
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT -> 可选，缺了会在首次调用时崩
IMAGE_DIRECTORY_ENTRY_TLS        -> 手工映射不跑 TLS 回调，依赖 TLS 的 CRT 初始化会异常
```

重定位的遍历按 4KB 块走，每块头是 `IMAGE_BASE_RELOCATION`，后跟 16 位项，高 4 位是类型（`IMAGE_REL_BASED_DIR64` 最常见，`ABSOLUTE` 表示填充跳过）。写错类型的处理，表现是「入口能跑、某个全局指针偏了」——比直接崩溃难查得多。

导入修补要注意 `IAT` 里原有值不是 0，而是「首选基址下的 RVA 伪装」；不覆盖会在调用时跳到无效地址。延迟导入更隐蔽：`IMAGE_DELAYLOAD_DESCRIPTOR` 的 `DllName` 是 RVA，不在 `ImageBase` 下就要按新基址换算。

### MEM_IMAGE 的痕迹与内存扫描面

| 观察点 | 正常加载 | 手工映射 | 可被谁看到 |
| --- | --- | --- | --- |
| `PEB->Ldr` 模块链表 | 有 | 无 | 进程内 API、模块枚举 |
| VAD 的 `MEM_IMAGE` | 有 | 有 | 内核遍历、`VirtualQueryEx` |
| `PsSetLoadImageNotifyRoutine` | 触发 | 不触发 | EDR 内核回调、Sysmon 7 |
| 映像节权限 | 来自节表 | 来自节表（`SEC_IMAGE`） | 内存扫描 |
| 文件映射名 | 指向系统目录 | 指向载荷路径 | `NtQueryVirtualMemory` |
| 线程起始地址 | 模块内 | 模块外 | 线程枚举 |

扫描器的判定逻辑基本是「VAD 有镜像、模块表没有、文件路径可疑」三件套，pe-sieve 把这类叫 `unreachable image` / `image not in loader list`。想削弱这条特征只能往「让模块表也有」的方向走，那是 module overloading/stomping 的领域，不是本节原语能解决的。

### 时效性：当前版本窗口与失效分层

- **原语仍成立**：`NtCreateSection` / `NtMapViewOfSection` 在所有受支持版本上可用，`SEC_IMAGE`、`SEC_IMAGE_NO_EXECUTE`、`NtMapViewOfSectionEx` 均未废弃；Win11 24H2 未改动语义。
- **需要额外前置条件**：目标进程句柄的 `PROCESS_VM_OPERATION`；目标不是 PPL/ELAM 保护进程；若要走 `SEC_IMAGE`，磁盘上必须存在该文件（否则退回页面文件支撑的普通节，失去 PE 展开）。
- **被默认策略压制的部分**：CIG（Code Integrity Guard）与 WDAC 的用户态策略只约束**加载器**路径，手工映射绕过它们——所以这不是「被拦」，而是「策略覆盖不到」，检测只能落到内存扫描上。HVCI 只约束内核模式代码页，对用户态映射无直接影响。
- **失效原因是检测面成熟，不是补丁**：近两年 EDR 普遍把「VAD 遍历 + 模块表比对 + 加载事件缺口」做成常驻规则；pe-sieve、hollows_hunter、Volatility 的 `malfind` 把这类检测平民化，CTF 题里也常直接以内存镜像形式给证据。
- **2024–2026 的变化**：内核侧对 VAD 信息的查询接口没有收紧（`NtQueryVirtualMemory` 仍能拿 `MemoryMappedFilenameInformation`，只是跨进程需要 `PROCESS_QUERY_INFORMATION`）；变化主要在检测侧——「映射 + 改保护 + 建线程」的时间窗聚合成为主流规则，单看某一步已经很难定性。具体产品策略需在目标环境实测，本文不给未核实的版本号。

## 攻击链与解题流程

### Step 1 侦察：目标能不能被映射

**目的**：确认句柄可拿、没有被保护机制挡住，再决定用镜像节还是普通节。

**命令**：

```powershell
Get-Process -Id <pid> | Select-Object Id,ProcessName,SessionId,Path
Get-CimInstance Win32_Process -Filter "ProcessId=<pid>" | Select-Object Name,ExecutablePath
wevtutil qe Security /q:"*[System[(EventID=4656)]]" /f:text /c:5
```

**失败分支**：`OpenProcess(PROCESS_VM_OPERATION)` 返回 5 → 目标是 PPL 或跨会话受限，映射路线整体作废，改走「让目标自己映射」（传递 section 句柄）或换目标；目标会话为 0 而你在会话 1 → 映射本身没问题，但线程会在会话 0 里跑，界面类载荷会失效。

### Step 2 建节：镜像节还是普通节

**目的**：选一条与载荷形态匹配的节来源。

**命令**：

```c
// 镜像节（要求磁盘有文件、文件是合法 PE）
NtCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_EXECUTE_READ, SEC_IMAGE, hFile);
// 普通节（无落盘，页文件支撑，大小自定）
LARGE_INTEGER maxSize = { .QuadPart = payloadLen };
NtCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, &maxSize, PAGE_EXECUTE_READWRITE, SEC_COMMIT, NULL);
```

**失败分支**：`STATUS_INVALID_IMAGE_FORMAT` → 文件不是合法 PE，或 `SEC_IMAGE` 与文件大小/节表冲突；`STATUS_ACCESS_DENIED` → 文件句柄缺 `GENERIC_EXECUTE`；`STATUS_INVALID_PARAMETER` → `SEC_IMAGE` 与 `SEC_COMMIT` 同时给了。

### Step 3 写内容：本地可写视图

**目的**：在不触发 `WriteProcessMemory` 的前提下把载荷放进共享页。

**命令**：

```c
PVOID local = NULL; SIZE_T vs = 0;
NtMapViewOfSection(hSec, GetCurrentProcess(), &local, 0, 0, NULL, &vs,
                   ViewUnmap, 0, PAGE_READWRITE);
memcpy(local, payload, len);
// 镜像节不要在这里 patch 代码段：会污染文件缓存
NtUnmapViewOfSection(GetCurrentProcess(), local);
```

**失败分支**：`STATUS_CONFLICTING_ADDRESSES` → 建议基址被占，换 `NULL` 让内核自选；写镜像节的只读节触发 `STATUS_ACCESS_VIOLATION` → 该页是只读缓存页，改保护或用普通节；`vs` 明显小于预期 → `CommitSize` 给了非 0 值限制了视图。

### Step 4 远端映射并修补

**目的**：让目标地址空间里出现可执行视图，并补齐加载器本该做的事。

**命令**：

```c
PVOID remote = NULL; SIZE_T rvs = 0;
NtMapViewOfSection(hSec, hTarget, &remote, 0, 0, NULL, &rvs,
                   ViewUnmap, 0, PAGE_EXECUTE_READ);
// 若 remote != ImageBase：按 BASERELOC 应用 delta，再按 IMPORT 填 IAT
```

**失败分支**：`STATUS_ACCESS_DENIED` → 目标句柄缺 `PROCESS_VM_OPERATION`；`remote` 与 `ImageBase` 差异很大且没做重定位 → 入口第一跳就 `0xC0000005`；IAT 未填 → 崩在第一个外部调用，栈上返回地址还在模块内，容易误判。

### Step 5 执行与自查

**目的**：把控制流送进去，并用检测视角复核自己的痕迹。执行原语二选一：新建远程线程（需 `PROCESS_CREATE_THREAD`），或劫持目标已有线程的上下文。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /dmode 3 /shellc
windbg -p <pid> -c "!vad; !address; !threads; q"
```

**失败分支**：线程创建成功但立即退出 → 入口点算错（`AddressOfEntryPoint` 是 RVA，要加映射基址，不是加 `ImageBase`）；pe-sieve 报 `unreachable image` → 这正是预期痕迹，若题目要求隐蔽，需要转到 overloading 路线；`!vad` 里看不到新区域 → 映射到了别的进程，或视图已被 `NtUnmapViewOfSection` 撤掉（映射生命周期跟句柄无关，只有显式 unmap 或进程退出才消失）。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 双视图写入（本文主线） | 本地可写 + 远端可执行 | 无 `WriteProcessMemory` | 同节引用计数为 2，可被审计 |
| 远端先 RW 再 `NtProtectVirtualMemory` | 不想在本地建视图 | 多一次保护变更 | 新增「RW→RX」调用序列 |
| 只做本地视图 + 传句柄 | 目标自己有映射能力 | 目标需能 `NtMapViewOfSection` | 依赖目标行为，通用性差 |
| `SEC_IMAGE` 映射合法 DLL | 需要「像模块」的外观 | 节权限来自节表，更自然 | 仍是 `MEM_IMAGE` 不在模块表 |
| 页面文件普通节 + 手写展开 | 完全不落盘 | 要自己做 PE 展开与修补 | 代码量大；`MEM_MAPPED` 同样可疑 |
| `\KnownDlls` 抢占 | 有管理员权限 | 改共享节名指向 | 系统级影响，极易被发现 |
| `SEC_IMAGE_NO_EXECUTE` 预映射 | 需先校验后执行 | 先无执行权，再改保护 | 多一步 `NtProtectVirtualMemory` |
| `NtMapViewOfSectionEx` + 扩展参数 | 需要大页/NUMA/placeholder | 参数结构带 `MEM_EXTENDED_PARAMETER` | 仅新构建支持，兼容性受限 |
| 跨会话映射 | 目标是会话 0 服务 | 句柄可开即可映射 | 线程在目标会话运行，交互面丢失 |
| 映射 + 线程劫持 | 目标有现成可挂起线程 | 不建新线程，改 `CONTEXT` | 见 `reverse-thread-context-rop`，痕迹不同 |

## 工具与脚本模板

- **pe-sieve**：`pe-sieve64.exe /pid <pid> /dmode 3 /shellc /data 3`，重点看 `unreachable image`、`image not in loader list`、`patched` 三类输出。
- **hollows_hunter**：`hollows_hunter64.exe /d <dir>` 全量扫，适合批量筛内存镜像证据。
- **WinDbg**：`!vad` 看 VAD 树，`!address` 看区域类型与保护，`!peb` 看 `Ldr`，三者交叉即可定性。
- **System Informer**：进程属性的「内存」页签按类型过滤 `Image`/`Mapped`/`Private`，比 WinDbg 快。
- **Process Monitor**：过滤 `Operation is Load Image`，手工映射不会产生该事件，可用作对照。
- **API Monitor**：抓 `NtCreateSection`/`NtMapViewOfSection` 的参数与返回，确认 `Win32Protect` 与 `ViewSize`。
- **ETW（wpr / logman）**：`logman create trace img -p "Microsoft-Windows-Kernel-Process" 0xffff -o img.etl -ets`，用「有进程事件、无 image-load 事件」的缺口定性。
- **Volatility 3**：`vol -f mem.raw windows.malfind`，对导出内存镜像做同类判定，`windows.vadinfo` 可列出 VAD 类型。
- **capa**：`capa -v <sample>` 的 `inject` 能力标签能快速区分映射类与 APC 类。
- **dumpbin / link /dump**：`dumpbin /headers /imports <dll>` 确认 `ImageBase`、`DllCharacteristics`（`DYNAMIC_BASE` 决定是否必须重定位）。
- **sigcheck**：`sigcheck -a -h <path>` 确认映射源文件的签名，签名为空时 `MEM_IMAGE` 的可疑度直接拉满。
- **Python（下面脚本）**：只读对比模块表与 `MEM_IMAGE` 区域，定位「映射了但没进模块表」的区间。

```python
#!/usr/bin/env python3
"""体检：对比目标进程的模块链表与 MEM_IMAGE 区域，找出「映射了但不在模块表」的区间。

用法：python vad_mismatch.py <pid>
只读：需要 PROCESS_QUERY_INFORMATION | PROCESS_VM_READ，不写目标内存。
"""
import ctypes
import sys
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE = 0x1000000, 0x40000, 0x20000
PAGE_EXEC = (0x10, 0x20, 0x40, 0x80)          # EXECUTE / EXECUTE_READ / EXECUTE_READWRITE / WRITECOPY


class MBI(ctypes.Structure):
    """x64 布局带 PartitionId（Win10 1803+），x86 无此字段。"""
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", w.DWORD), ("PartitionId", w.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", w.DWORD),
                ("Protect", w.DWORD), ("Type", w.DWORD)]


def modules(proc):
    needed = w.DWORD()
    psapi.EnumProcessModulesEx(proc, None, 0, ctypes.byref(needed), 0x03)  # LIST_MODULES_ALL
    buf = (ctypes.c_void_p * (needed.value // ctypes.sizeof(ctypes.c_void_p)))()
    if not psapi.EnumProcessModulesEx(proc, buf, needed, ctypes.byref(needed), 0x03):
        return set()
    return {int(h) for h in buf if h}


def walk(proc):
    mods = modules(proc)
    addr, mbi = 0, MBI()
    while k32.VirtualQueryEx(proc, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize or 0)
        if size == 0:
            break
        if mbi.State == 0x1000 and mbi.Type == MEM_IMAGE and int(mbi.AllocationBase) not in mods:
            yield base, size, mbi.Protect
        addr = base + size


def main(pid):
    proc = k32.OpenProcess(0x0410, False, pid)   # QUERY_INFORMATION | VM_READ
    if not proc:
        sys.exit(f"OpenProcess 失败，GetLastError={ctypes.get_last_error()}")
    print(f"pid={pid}  模块数={len(modules(proc))}")
    hits = list(walk(proc))
    for base, size, prot in hits:
        flag = "  <-- 可执行" if prot in PAGE_EXEC else ""
        print(f"  {base:#018x}  size={size:#x}  protect={prot:#x}{flag}")
    print(f"\n可疑 MEM_IMAGE 区间: {len(hits)}")
    print("说明：正常加载的模块同时出现在模块表与 VAD；只出现在 VAD 即为手工映射。")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python vad_mismatch.py <pid>")
    main(int(sys.argv[1]))
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 映射后入口立即 `0xC0000005` | `SEC_IMAGE` 未做重定位，映射基址 ≠ `ImageBase` | `dumpbin /headers` 看 `ImageBase` 与 `DYNAMIC_BASE`；WinDbg `lm` 对比实际基址 |
| 第一个外部调用就崩 | IAT 未填，`IAT` 里仍是首选基址下的伪 RVA | `dt ntdll!_IMAGE_IMPORT_DESCRIPTOR` 对照，或 dump 该地址前后 16 字节 |
| 用可写视图 patch 后其他进程异常 | `SEC_IMAGE` 的节是文件缓存页，写入污染全局缓存 | 复现时观察同机其他进程对该 DLL 的行为 |
| `NtMapViewOfSection` 返回 `0xC0000022` | 目标句柄缺 `PROCESS_VM_OPERATION`，或目标是 PPL | `OpenProcess` 请求的 access mask 打印出来；对 PPL 目标改用句柄传递 |
| 远端视图大小比预期小 | `CommitSize` / `ViewSize` 给了非 0 值 | 打印返回的 `rvs`，与 `SizeOfImage` 对比 |
| `!vad` 里查不到新区域 | 映射到了错误进程，或已被 `NtUnmapViewOfSection` 撤销 | 校验 `hTarget` 的 PID；映射生命周期与句柄无关 |
| 普通节映射后一执行就崩 | 没有 PE 展开，入口 RVA 不能直接当偏移用 | 手工解析节表算出真实偏移，再 `NtProtectVirtualMemory` |
| x86 进程映射大镜像失败 | 用户态地址空间 2GB 上限，`SEC_IMAGE` 需连续保留 | 换 64 位宿主，或拆成普通节分段映射 |

## 进阶方向

1. **VAD 侧证据的对抗面**：把镜像节映射到「看起来正常」的地址区间（贴近模块区）是否能降低 pe-sieve 评分，未验证；当前扫描器主要靠模块表比对，地址邻近性影响有限。
2. **`NtMapViewOfSectionEx` 的 placeholder 语义**：Win10 后段版本引入的 `MEM_PRESERVE_PLACEHOLDER` 能否用于预占地址再替换，未验证其在 24H2 上的实际行为。
3. **跨会话映射的稳定性**：会话 0 → 用户会话的映射在交互式载荷下的行为（窗口站、桌面句柄）未见系统性实测。
4. **与 module overloading 的组合**：先用 `SEC_IMAGE` 映射合法签名 DLL 占位，再覆盖其节内容，是否同时消掉「模块表缺失」与「加载事件缺失」两条特征，需在 pe-sieve 上对照测试。
5. **HVCI 与用户态映射的边界**：HVCI 只保护内核代码页，但内核在映射时是否会因策略拒绝 `SEC_IMAGE`（例如 WDAC 的 kernel-mode 规则误伤），未验证。

## 参考来源

- [CreateFileMappingW function (memoryapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw) （访问于 2026-12-14）
- [MapViewOfFile function (memoryapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-mapviewoffile) （访问于 2026-12-14）
- [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-14）
- [Section Objects and Views](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/section-objects-and-views) （访问于 2026-12-14）
- [pe-sieve - github](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [phnt - Windows Native API headers](https://github.com/winsiderss/phnt) （访问于 2026-12-14）
- [T1055 Process Injection - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
- [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
