---
title: "CTF Misc - Process Hollowing 与 Doppelgänging 家族"
categories: ["misc"]
topics:
  - "挂起进程与映像卸载"
  - "PEB ImageBaseAddress 与映像类型"
  - "重定位表的 delta 修补"
  - "x64 入口劫持改 Rcx"
  - "Doppelgänging 的 transacted section"
  - "Sysmon 25 与映像一致性检测"
signals:
  - "PEB 记录的映像基址所在区域 Type 为 MEM_PRIVATE"
  - "进程映像的 GetMappedFileNameW 返回空路径"
  - "Sysmon 25 的 Type 为 Image is replaced"
  - "fsutil transaction list 出现残留 TxF 事务"
  - "进程内存节与磁盘同节 hash 不一致"
  - "进程启动后立即出现跨进程 VirtualAllocEx"
  - "Image 路径存在但磁盘文件 hash 与内存节内容不符"
load_when: "遇到进程映像被整体替换、需要判断 Hollowing/Doppelgänging/Herpaderping 哪一支，或要写映像一致性检测脚本时加载"
---

# CTF Misc - Process Hollowing 与 Doppelgänging 家族

> **适用版本**：Windows 7 SP1–Windows 11 24H2（含 26100）、Windows Server 2012 R2–2025；x64 主线，WOW64 与 32 位单列
> **最后更新**：2026-12-13
> **覆盖**：Hollowing 的五步骨架与顺序约束、PEB `ImageBaseAddress` 偏移、`.reloc` 的 delta 修补、x64 用 `Rcx` 劫持入口、Doppelgänging 的 transacted section 与回滚、Herpaderping/Ghosting/Reimaging 的边界、Sysmon 25 与内存一致性检测
> **参考**：Microsoft Learn 的 `CreateProcessW`/`UnmapViewOfSection`/`GetMappedFileNameW` 文档、PE 格式规范、Sysmon 事件 25 文档、MITRE T1055.012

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

Hollowing 的本质是"进程壳 + 外来映像"：进程对象、`EPROCESS`、PID、命令行、令牌都是合法的，只有内存里的映像内容不是磁盘上那个文件。所有检测手段最终都收敛到同一个问题——**内核记录的映像来源，与用户态看到的进程内容是否一致**。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 映像基址区域 `Type = MEM_PRIVATE (0x20000)` | 主映像不是 `SEC_IMAGE` 映射，而是手工分配的私有页 | 几乎可判定 Hollowing |
| `GetMappedFileNameW(base)` 返回 0 且错误为 6 | 该地址没有内核 section 后备 | 与 PEB 里的 `ImagePathName` 比对 |
| Sysmon 25 `Type: Image is replaced` | Sysmon 13.00 起的 ProcessTampering 事件 | 取 `ProcessId` 对齐事件 1 的 `Hashes` |
| Sysmon 25 `Type: Image is locked for access` | 映像文件被写锁占用，Doppelgänging 类特征 | 查事务与 `NtCreateSection` |
| 父进程在 `CreateProcess` 后立即 `VirtualAllocEx`/`WriteProcessMemory` | 写入目标正是挂起子进程 | 对齐 Sysmon 1 与 10 的时间 |
| 内存节与磁盘节 hash 大面积不一致 | 映像被覆盖或重定位过 | 看 diff 是稀疏还是连续 |
| `Image` 路径存在但文件已被删除 | Ghosting，磁盘后备被 `FILE_FLAG_DELETE_ON_CLOSE` 摘掉 | `Test-Path` 与 `fsutil file queryextents` |
| 进程 `StartAddress` 在映像入口而非 `RtlUserThreadStart` 链上 | 直接改过 `Rip` 的粗劣实现 | 取线程栈看返回地址 |

区分几条支路时先看"磁盘上的文件有没有被动过"：文件原样 → Hollowing（内存替换）或 Reimaging（内核指针重定向）；文件被改过又改回 → Herpaderping；文件根本不存在但进程在跑 → Ghosting；磁盘文件与进程映像都合法而映像内容来自内存中的事务页 → Doppelgänging。

再补一个容易忽略的观察点：Hollowing 往往伴随"父进程与子进程生命周期不一致"——父进程写完就退出，子进程长期存活且没有正常的 `ImageLoad` 记录（Sysmon 7 中该 PID 的 `ImageLoaded` 事件里没有主映像）。这在事件日志里比内存扫描更容易先看到。

## 核心知识点

### 1. Hollowing 的五步骨架与顺序约束

顺序是硬约束，任何一步换位置都会给出不同的失败形态：

1. `CreateProcessW(..., CREATE_SUSPENDED (0x00000004), ...)`，`PROCESS_INFORMATION` 拿到 `hProcess`/`hThread`，主线程挂起计数为 1，`Rip` 尚未进入映像。
2. `NtQueryInformationProcess(hProcess, ProcessBasicInformation = 0, &pbi, 0x30, &ret)`，取 `pbi.PebBaseAddress`。
3. `ReadProcessMemory(peb + 0x10, &imageBase, 8, ...)` 读 `PEB.ImageBaseAddress`；同时读本机磁盘 PE 的 `OptionalHeader.SizeOfImage`（PE32/PE32+ 都在偏移 0x38）。
4. `NtUnmapViewOfSection(hProcess, (PVOID)imageBase)` 卸载原映像，返回 `NTSTATUS`，`0` 为成功。
5. `VirtualAllocEx(hProcess, (LPVOID)imageBase, sizeOfImage, MEM_COMMIT|MEM_RESERVE (0x3000), PAGE_EXECUTE_READWRITE (0x40))` 在原地址重建；若返回地址不等于 `imageBase`，说明原址已被占，必须做重定位并回写 `PEB.ImageBaseAddress`。
6. 逐节 `WriteProcessMemory(base + VirtualAddress, local + PointerToRawData, min(VirtualSize, SizeOfRawData))`，先写 PE 头（`SizeOfHeaders` 字节）再写各节。
7. 处理 `.reloc`（delta 不为 0 时），改 `CONTEXT.Rcx`，`ResumeThread(hThread)`。

版本状态：主流程在 Win7 SP1–Win11 24H2 全版本可用；启用 HVCI/CI 或较严的 `ProcessMitigation` 策略时，`NtUnmapViewOfSection` 对主映像可能返回 `STATUS_ACCESS_DENIED (0xC0000022)`，此时只能改走"不卸载、直接覆盖节"的变体。当前检测率：Sysmon 25 + pe-sieve 默认配置即可命中，属**高可见度原语**。

### 2. PEB 与 ImageBaseAddress 的偏移

x64 下 `PROCESS_BASIC_INFORMATION` 大小为 0x30：`ExitStatus` @0x0、`PebBaseAddress` @0x8、`AffinityMask` @0x10、`BasePriority` @0x14、`UniqueProcessId` @0x20、`InheritedFromUniqueProcessId` @0x28。

`PEB` 里常用的三个字段：`ImageBaseAddress` @0x10、`ProcessParameters` @0x20、`BeingDebugged` @0x2。顺着 `ProcessParameters` 拿到 `RTL_USER_PROCESS_PARAMETERS`，`ImagePathName`（`UNICODE_STRING`）在 x64 的 @0x60、`CommandLine` @0x70。

这些偏移跨 build 稳定度较高，但**不要硬信**：写代码前用 WinDbg `dt ntdll!_PEB`、`dt ntdll!_RTL_USER_PROCESS_PARAMETERS` 现查一次，比记数字稳。32 位进程里 `PEB.ImageBaseAddress` @0x8、`ProcessParameters` @0x10。

关键语义：`PEB.ImageBaseAddress` 只是"进程自己记的账"，改它能骗过读 PEB 的检查，但骗不过内核——`NtQueryVirtualMemory(MemoryMappedFilenameInformation)` 走的是 VAD 与 section，与 PEB 无关。这就是为什么现代 Reimaging 必须动内核对象。

### 3. 重定位与 `.reloc` 的 delta 修补

PE32+ 的 `OptionalHeader.ImageBase` 在 0x18（8 字节），PE32 在 0x1C（4 字节）。装载到非首选基址时，`delta = actualBase - ImageBase`。

`.reloc` 节由一串 `IMAGE_BASE_RELOCATION { DWORD VirtualAddress; DWORD SizeOfBlock; }` 组成，块后紧跟 `(SizeOfBlock - 8) / 2` 个 16 位项：高 4 位是类型，低 12 位是页内偏移（页粒度 0x1000，故一个块最多覆盖 0x1000 字节）。`IMAGE_REL_BASED_DIR64 = 10` 表示该处存的是 8 字节绝对地址，修补为 `*(uint64_t*)(base + rva) += delta`；`IMAGE_REL_BASED_HIGHLOW = 3` 用于 32 位；`IMAGE_REL_BASED_ABSOLUTE = 0` 是填充项，跳过。

`SizeOfBlock` 为 0 或超出节边界时必须停止遍历，否则会读越界。修补只作用于目标进程的内存副本，磁盘文件不动——这也意味着**同样的文件被重新加载到同一基址时会得到不同字节**，给 hash 比对制造假阳性。

实践上优先让 `VirtualAllocEx` 请求原 `ImageBase`，delta 为 0 就能整段跳过重定位，既省事又少一处崩点。申请失败常见于原址被 ASLR 之后的其它模块占用。

### 4. x64 的入口劫持：改 `Rcx` 而不是 `Rip`

新进程主线程的初始寄存器状态是：`Rip = ntdll!RtlUserThreadStart`、`Rcx = &kernel32!BaseThreadInitThunk`、`Rdx = lpThreadParameter`。`RtlUserThreadStart` 会在建立 SEH 与线程环境后调用 `BaseThreadInitThunk(Rcx, Rdx)`。

因此把 `CONTEXT.Rcx` 改成 `imageBase + AddressOfEntryPoint`（`OptionalHeader.AddressOfEntryPoint` @0x10），保持 `Rip`/`Rsp` 不变，`ResumeThread` 之后载荷会带着 `ntdll` 的正常返回链被执行。对照实验能看出差别：改 `Rip` 的实现，载荷一开始执行时栈上没有 `RtlUserThreadStart` 的返回地址，`Rsp` 也不指向线程启动时的栈底附近，这一点在 dump 里很显眼。

`CONTEXT` 偏移（x64）：`ContextFlags` @0x30、`Rcx` @0x80、`Rsp` @0x98、`Rip` @0xF8；结构体总大小 0x4D0。`ContextFlags` 必须含 `CONTEXT_CONTROL (0x1) | CONTEXT_INTEGER (0x2)`，直接写 `CONTEXT_FULL = 0x0010000B` 更省事。

32 位载荷注入 32 位进程用 `Wow64GetThreadContext`/`Wow64SetThreadContext`，对应寄存器是 `Ecx`；64 位进程里的 WOW64 线程有两套上下文，跨架构直接改 `Rcx` 不会生效。

### 5. Doppelgänging 与事务家族

Doppelgänging 的核心是**用事务让"磁盘上的文件"和"被映射成映像的文件"分叉**，链长这样：`CreateTransaction()` → `CreateFileTransactedW(path, GENERIC_READ|GENERIC_WRITE, 0, ...)`（`dwShareMode = 0` 即允许全部共享）→ 向事务文件写入伪装内容 → `NtCreateSection(&hSec, SECTION_ALL_ACCESS, NULL, NULL, PAGE_READONLY, SEC_IMAGE (0x01000000), hFile)` → `NtCreateProcessEx(&hProc, PROCESS_ALL_ACCESS, NULL, GetCurrentProcess(), 0, hSec, NULL, NULL, 0)` → `RtlCreateProcessParametersEx` 造参数并写入目标 PEB → `NtCreateThreadEx` → `NtRollbackTransaction(hTx)`。

因为用了 `SEC_IMAGE`，内核按 PE 语义完成节映射与重定位，**不需要 `NtUnmapViewOfSection`，也不需要逐节 `WriteProcessMemory`**——这是它相对 Hollowing 最大的差异，也是 TI 事件里少掉 1/7 的原因。回滚之后磁盘文件恢复原样，而 image section 仍引用事务里的内存页，于是"文件无异常、进程有异常"。

状态窗口：TxF 自 Windows 8 起被微软标注 deprecated 并公布过移除计划，`CreateFileTransactedW` 在 Win10/11 上仍可调用，但在 Windows 11 24H2 / Server 2025 的部分构建上需实测。验证方式是 `fsutil transaction list`：报 `The request is not supported (50)` 说明该构建已禁用 TxF，Doppelgänging 整条链失效，只能退回 Hollowing 或 Herpaderping。

同族的三支要分清：

- **Herpaderping**：写入恶意内容并建 image section → 创建进程 → 把文件内容覆盖回良性版本 → resume。事后磁盘扫描看到的是良性文件。Sysmon 25 报 `Image is locked for access`。
- **Ghosting**：用 `FILE_FLAG_DELETE_ON_CLOSE` 建文件并 `NtCreateSection`，关闭句柄后文件消失，进程仍跑在内存页上。`GetMappedFileNameW` 会返回一个已不存在的路径，`Test-Path` 为 False。
- **Process Reimaging**：改内核 `EPROCESS` 里的 `SectionObject`/`FileObject` 指针，指向磁盘上合法文件，让所有走内核的查询都返回合法路径。用户态无法完成，且需要绕过 PPL/KASLR，属于内核级技术。

### 6. 检测侧：Sysmon 25、区域类型与扫描节律

Sysmon 事件 25（ProcessTampering）自 Sysmon 13.00 引入，`Type` 字段有两个取值：`Image is replaced`（Hollowing 类整体替换）与 `Image is locked for access`（映像文件被写入锁定）。它是最直接的一条日志，但依赖 Sysmon 在目标机上运行且配置未被削弱。

事件 1（ProcessCreate）的 `Hashes` 与 `Image` 提供"磁盘版本"，事件 7（ImageLoad）提供"被映射的模块清单"——Hollowing 的进程在这两处会出现缺口：主映像没有对应的 `ImageLoad`，或者 `ImageLoaded` 路径与 `Image` 不一致。

ETW-TI（`Microsoft-Windows-Threat-Intelligence`，GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）在 Hollowing 上记录的组合通常是 1（`ALLOCVM_REMOTE`）+ 7（`WRITEVM_REMOTE`）+ 2（`PROTECTVM_REMOTE`）+ 5（`SETTHREADCONTEXT_REMOTE`），四个事件的 `TargetProcessId` 相同、时间跨度在毫秒级。`NtUnmapViewOfSection` 的跨进程调用没有独立事件号，但它必然夹在 `CreateProcess` 与第一条 `ALLOCVM_REMOTE` 之间，用时间序就能定位。

`Microsoft-Windows-Kernel-Process`（GUID `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`）的 `ProcessStart`/`ThreadStart` 提供进程与线程建立时刻，把 `ProcessStart` 与映像入口的首次执行时间放在一起比较，能看出"进程建好到跑代码"之间的空窗。

扫描节律：内存扫描器一般按固定周期（常见 30 秒到 5 分钟）遍历进程，对每个进程做三件事——读 `PEB.ImageBaseAddress`、`VirtualQueryEx` 看区域类型、把内存节与磁盘节做 hash 比对。把映像分片写到多个不连续区域、或让主映像仍为 `MEM_IMAGE` 而载荷藏在其它节，都是在跟这个节律抢时间。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（PE 映像映射与 `.reloc` delta 修补、`SEC_IMAGE` section 语义、PEB 与 `PROCESS_BASIC_INFORMATION` 结构）｜L2 实现/库层（`CreateProcessW`/`NtUnmapViewOfSection`/`NtCreateProcessEx`、TxF、`CONTEXT` 偏移）｜L3 工具/环境层（HVCI 与 CI 策略、Sysmon 25、pe-sieve 与内存扫描节律）｜L4 题型/出题层（Hollowing/Doppelgänging 在 CTF 里还以什么形式出现）。
- **L1｜Hollowing 五步骨架**：仍然成立但条件更多。`CREATE_SUSPENDED` → `NtQueryInformationProcess(ProcessBasicInformation=0)` → 读 `PEB+0x10` → `NtUnmapViewOfSection` → 原址 `VirtualAllocEx` 的路径在 Win7 SP1 到 Win11 24H2 全版本语义未变；变的是第 4 步在启用 HVCI/CI 或较严 `ProcessMitigation` 时可能返回 `STATUS_ACCESS_DENIED (0xC0000022)`。
- **L3｜HVCI 对主映像卸载的拦截**：窗口收窄。Win11 22H2 起 HVCI 在更多消费级机器上默认开启，24H2 延续，主映像 `NtUnmapViewOfSection` 被拒的概率上升；被拒后只能退回"不卸载直接覆盖节"，此时主映像仍是 `MEM_IMAGE`、Sysmon 25 可能不触发，判据要从区域类型换成节 hash 与入口点异常。
- **L2｜PEB 与 `ImageBaseAddress` 偏移**：仍然成立。x64 下 `PEB+0x10`、`ProcessParameters+0x20`、`ImagePathName+0x60`、`CommandLine+0x70` 跨 build 稳定度较高，但正文"写代码前用 `dt ntdll!_PEB` 现查"仍是唯一可靠做法；32 位进程对应 `+0x8`/`+0x10`，跨位宽读错会崩在 `ERROR_PARTIAL_COPY (299)`。
- **L2｜Doppelgänging 的 TxF 依赖**：已失效（在部分构建上）。`CreateFileTransactedW` 自 Windows 8 被标注 deprecated，Win10/11 仍可调用，但 Windows 11 24H2 与 Server 2025 的部分构建已禁，`fsutil transaction list` 报 `The request is not supported (50)`、`CreateTransaction` 返回 `ERROR_CALL_NOT_IMPLEMENTED (120)`；拿不到 TxF 就整条链失效，只能退 Hollowing 或 Herpaderping。
- **L1｜`.reloc` 的 delta 修补**：仍然成立。`IMAGE_BASE_RELOCATION` 块结构、`DIR64=10`/`HIGHLOW=3`/`ABSOLUTE=0` 的语义与 PE32/PE32+ 的 `ImageBase` 偏移（0x1C/0x18）未变；`SizeOfBlock` 为 0 或越界必须停止遍历仍是"写完必崩"的分水岭，优先让 `VirtualAllocEx` 拿到原基址把 delta 压成 0 依然最省事。
- **L2｜x64 用 `Rcx` 劫持入口**：条件可用。`Rip=RtlUserThreadStart`、`Rcx=&BaseThreadInitThunk` 的初始状态与 `CONTEXT` 偏移（`Rcx 0x80`、`Rsp 0x98`、`Rip 0xF8`、总大小 0x4D0）在 2023–2026 未变；开了 CET 影子栈的进程上直接改 `Rip` 更容易触发控制保护，改 `Rcx` 仍是更稳的写法。
- **L2｜Doppelgänging 与 Herpaderping/Ghosting 的边界**：仍然成立（技术形态）。`SEC_IMAGE` 让内核按 PE 语义映射，省掉卸载与逐节写；Herpaderping 靠"创建进程后回写良性文件"骗事后扫描，Ghosting 靠 `FILE_FLAG_DELETE_ON_CLOSE` 让磁盘无残留；24H2 上不依赖 TxF 的只有后两条，优先级应反过来排。
- **L3｜Sysmon 25 与扫描节律**：仍然成立。事件 25（ProcessTampering，Sysmon 13.00 起）的 `Image is replaced`/`Image is locked for access` 两个取值仍是 Hollowing 类最直接的日志，配合事件 1 的 `Hashes` 与事件 7 的 `ImageLoad` 缺口可交叉定位；pe-sieve 0.3.9+ 与 hollows_hunter 默认配置仍能命中，属高可见度原语。
- **L4｜题型迁移**：条件可用。这类题从"复现 Hollowing"转向"给一份 dump 或 Sysmon 日志判断用了哪一支"，出题点集中在 `MEM_PRIVATE` 主映像、`GetMappedFileNameW` 返回空、以及"磁盘文件合法但节 hash 不符"这三条判据；正文 Step 2 的 PEB 探针与 Step 3 的逐节 hash 比对仍是得分主线。
- **验证**：对目标进程跑一次 PEB 探针读 `PEB.ImageBaseAddress` 并 `VirtualQueryEx` 看 `Type`，`0x20000` 即 Hollowing 硬证据；再 `GetMappedFileNameW` 确认返回空（err=6），最后 `fsutil transaction list` 判断 TxF 是否可用；三点在一台 26100 机器上五分钟内可跑完。

## 攻击链与解题流程

### Step 1 采集受害进程的磁盘与内存基线

**目的**：先拿到"应该是谁"的基准（路径、hash、基址、映像大小），后面所有判定都相对它做差。

**命令**：

```powershell
$t = Get-Process -Name notepad | Select-Object -First 1
$t | Select-Object Id, SessionId, Path, StartTime
Get-FileHash -Algorithm SHA256 -LiteralPath $t.Path | Select-Object Hash
$m = ([System.Diagnostics.Process]::GetProcessById($t.Id)).MainModule
"base=0x{0:x} size=0x{1:x}" -f $m.BaseAddress.ToInt64(), $m.ModuleMemorySize
```

**失败分支**：`MainModule` 抛 `Access is denied` 说明权限不足，用管理员或 PPL 感知的工具（System Informer）替代；`Get-FileHash` 报 `Could not find file` 而进程还活着，直接命中 Ghosting 分支；`StartTime` 早于当前会话登录时间往往意味着进程被"复活"或伪造了时间，需要继续查父进程。

### Step 2 读 PEB 与映像区域类型

**目的**：确认主映像是否仍由 section 承载。`Type` 从 `MEM_IMAGE (0x1000000)` 变成 `MEM_PRIVATE (0x20000)` 是 Hollowing 的硬证据。

**命令**：

```powershell
@'
import ctypes, sys
from ctypes import wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

class PBI(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_void_p), ("PebBaseAddress", ctypes.c_void_p),
                ("AffinityMask", ctypes.c_void_p), ("BasePriority", w.LONG),
                ("pad", w.LONG), ("UniqueProcessId", ctypes.c_void_p),
                ("InheritedFromUniqueProcessId", ctypes.c_void_p)]

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", w.DWORD), ("pad", w.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", w.DWORD),
                ("Protect", w.DWORD), ("Type", w.DWORD), ("pad2", w.DWORD)]

def rd(h, addr, n):
    buf = ctypes.create_string_buffer(n); got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        raise OSError(ctypes.get_last_error(), "ReadProcessMemory")
    return buf.raw

pid = int(sys.argv[1])
h = k32.OpenProcess(0x0410, False, pid)          # QUERY_INFORMATION | VM_READ
pbi = PBI(); ret = w.ULONG(0)
ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret))
img = int.from_bytes(rd(h, pbi.PebBaseAddress + 0x10, 8), "little")
mbi = MBI(); k32.VirtualQueryEx(h, ctypes.c_void_p(img), ctypes.byref(mbi), ctypes.sizeof(mbi))
name = ctypes.create_unicode_buffer(520)
n = k32.GetMappedFileNameW(h, ctypes.c_void_p(img), name, 520)
print("peb=0x%x imagebase=0x%x type=0x%x protect=0x%x" % (pbi.PebBaseAddress, img, mbi.Type, mbi.Protect))
print("mapped_file=%s" % (name.value if n else "<none, err=%d>" % ctypes.get_last_error()))
'@ | Set-Content -Encoding UTF8 .\peb_probe.py
python .\peb_probe.py (Get-Process notepad).Id
```

**失败分支**：`NtQueryInformationProcess` 返回非 0 且 `ReadProcessMemory` 抛 299（`ERROR_PARTIAL_COPY`）说明进程正在退出或位宽不符（32 位 Python 读 64 位进程要换 64 位解释器）；`type=0x20000` 且 `mapped_file=<none>` 就是 Hollowing；`type=0x1000000` 但 `mapped_file` 指向的路径不存在，转 Ghosting 分支；`GetMappedFileNameW` 报 6（`ERROR_INVALID_HANDLE`）说明句柄缺 `PROCESS_VM_READ`。

### Step 3 逐节比对内存与磁盘，定位被替换范围

**目的**：确认映像内容与磁盘文件的差异分布——连续差异指向整体覆盖，稀疏差异指向重定位改写。

**命令**：

```powershell
@'
import ctypes, hashlib, sys
from ctypes import wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

def rd(h, addr, n):
    buf = ctypes.create_string_buffer(n); got = ctypes.c_size_t(0)
    k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got))
    return buf.raw[:got.value]

pid, base, disk = int(sys.argv[1]), int(sys.argv[2], 16), sys.argv[3]
h = k32.OpenProcess(0x0410, False, pid)
hdr = rd(h, base, 0x1000)
lf = int.from_bytes(hdr[0x3C:0x40], "little")
assert hdr[lf:lf+4] == b"PE\0\0", "image base 上没有 PE 头"
nsec = int.from_bytes(hdr[lf+0x6:lf+0x8], "little")
opt = int.from_bytes(hdr[lf+0x14:lf+0x18], "little")
soi = int.from_bytes(hdr[lf+0x18+0x38:lf+0x18+0x3C], "little")
data = open(disk, "rb").read()
print("sections=%d size_of_image=0x%x" % (nsec, soi))
st = lf + 0x18 + opt
for i in range(nsec):
    s = hdr[st+i*40: st+i*40+40]
    name = s[:8].rstrip(b"\0").decode("latin1")
    vsz = int.from_bytes(s[0x08:0x0C], "little")
    va = int.from_bytes(s[0x0C:0x10], "little")
    rsz = int.from_bytes(s[0x10:0x14], "little")
    rp = int.from_bytes(s[0x14:0x18], "little")
    n = min(vsz, rsz) if vsz else rsz
    if n == 0 or rp + n > len(data):
        print("%-10s skip (n=0x%x)" % (name, n)); continue
    a = hashlib.sha256(rd(h, base + va, n)).hexdigest()[:16]
    b = hashlib.sha256(data[rp:rp+n]).hexdigest()[:16]
    print("%-10s va=0x%06x n=0x%06x mem=%s disk=%s %s" % (name, va, n, a, b, "DIFF" if a != b else "same"))
'@ | Set-Content -Encoding UTF8 .\sectdiff.py
$ib = (python .\peb_probe.py (Get-Process notepad).Id | Select-String 'imagebase=0x(\w+)').Matches.Groups[1].Value
python .\sectdiff.py (Get-Process notepad).Id $ib C:\Windows\System32\notepad.exe
```

**失败分支**：`assert` 失败说明基址取错（把 `ImageBaseAddress` 与 `AllocationBase` 搞混）；`size_of_image=0x0` 说明 PE 头还没写全或已被卸载，回到 Step 2 重读；所有节都 `DIFF` 且 `.reloc` 也在列，多半是 delta 不为 0 的正常重定位，改看"差异是否连续成块"——连续 0x1000 以上整页覆盖才是替换，零散 8 字节差异是重定位。

### Step 4 关联事件、事务与文件状态

**目的**：把内存侧结论落到日志与文件系统上，形成可复现的证据链。

**命令**：

```powershell
fsutil transaction list
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,7,25
} -MaxEvents 60 -ErrorAction SilentlyContinue | ForEach-Object {
  $x = [xml]$_.ToXml(); $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  [pscustomobject]@{ T=$_.TimeCreated.ToString('HH:mm:ss.fff'); Id=$_.Id
    Image=$d['Image']; Type=$d['Type']; Loaded=$d['ImageLoaded']; Hash=$d['Hashes'] }
} | Sort-Object T | Format-Table -AutoSize
```

**失败分支**：`fsutil` 报 `The request is not supported (50)` 说明该构建已禁用 TxF，Doppelgänging 分支排除；`Get-WinEvent` 报 `No events were found` 时把 `MaxEvents` 提到 500 或改 `StartTime`；`Type` 列为空说明事件是 1 或 7，按 `Id` 过滤即可；若完全无 Sysmon 日志，改用 `wevtutil qe Microsoft-Windows-Kernel-Process/Analytic` 或直接内存取证。

### Step 5 固化现场并清理

**目的**：在杀进程前留下可复盘的 dump，避免结论无法二次验证。

**命令**：

```powershell
$t = Get-Process -Name notepad | Select-Object -First 1
.\procdump64.exe -accepteula -ma $t.Id .\hollow.dmp
python -m volatility3 -f .\hollow.dmp windows.malfind --pid $t.Id
python -m volatility3 -f .\hollow.dmp windows.vadinfo --pid $t.Id | Select-String 'Private|Mapped'
Stop-Process -Id $t.Id -Force
```

**失败分支**：`procdump` 报 `Access denied` 说明目标受保护，先在 System Informer 里确认 Protection 列；`volatility3` 报 `Unable to find a suitable symbol table` 是符号包没下（需 `volatility3/symbols/windows` 放对应 PDB），可改用 `windows.info` 先确认版本；`vadinfo` 没有 `Private` 行而内存里确实有替换，说明 dump 是在进程退出后做的，重来一次并先挂起（`Suspend-Process`）。

## 常见变体与绕过

1. **经典 Hollowing（Unmap + Alloc + 逐节写）** → 有 `SeDebugPrivilege`、目标进程可挂起 → 与主线一致，事件上最"响"。
2. **不卸载直接覆盖节** → `NtUnmapViewOfSection` 被拒（HVCI/CI 策略） → 差异是主映像仍为 `MEM_IMAGE`，只有节内容变了，Sysmon 25 可能不触发。
3. **Module Stomping** → 想复用已加载模块的合法映像 → 差异是不新建私有可执行页，载荷写在某 DLL 的 slack space，检测靠节 hash 与入口点异常。
4. **Doppelgänging（transacted section + `NtCreateProcessEx` + 回滚）** → TxF 可用 → 差异是无需卸载与写入，事件里少 1/7，文件事后一致。
5. **Transacted Hollowing** → 想同时要 `SEC_IMAGE` 的自动映射与自定义入口 → 差异是先把恶意 PE 写进事务文件再 `NtCreateSection(SEC_IMAGE)`，比纯 Doppelgänging 多一次映像写入。
6. **Herpaderping** → 需要在扫描时看到良性文件 → 差异是创建进程后回写文件，`Image` 的 hash 与内存不符。
7. **Ghosting** → 想让磁盘上没有残留文件 → 差异是 `FILE_FLAG_DELETE_ON_CLOSE`，`GetMappedFileNameW` 返回不存在的路径。
8. **Process Reimaging** → 有内核读写能力 → 差异是改 `EPROCESS` 的 `SectionObject`/`FileObject`，用户态检测全部被骗过。
9. **`NtCreateUserProcess` + `PS_ATTRIBUTE_IMAGE_NAME`** → 想一步指定映像路径 → 差异是跳过 `CreateProcessW` 的审计点，但仍在 Sysmon 1 留痕。
10. **Fork/Clone 型（`NtCreateProcess` 共享 section）** → 想让父子进程共享同一映像 → 差异是子进程无独立磁盘后备，`MappedFileName` 指向父进程的路径。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| pe-sieve | 单进程映像比对与 shellcode 扫描 | `/shellc /dmode 3 /imp 3 /reports` |
| hollows_hunter | 全机扫描 Hollowing/替换类 | `/min`、`/dmode`、`/reports` |
| System Informer | 看模块基址、区域类型、线程栈 | Memory 面板的 `Type` 列、Threads 面板 |
| Process Monitor | 观察挂起进程后的写内存与文件操作 | 过滤 `Operation is Process Create` |
| API Monitor | 逐调用看 `NtUnmapViewOfSection` 参数 | 勾选 `NtQueryInformationProcess`/`NtUnmapViewOfSection` |
| WinDbg | 离线看 `_PEB`、VAD、线程上下文 | `dt ntdll!_PEB`、`!vad`、`~*k` |
| x64dbg | 在 `ResumeThread` 前断住看寄存器 | 父进程断点 + 子进程 attach |
| Sysmon | 采集 1/7/25，抓映像替换 | 事件 25 的 `Type` 字段 |
| fsutil | 查残留 TxF 事务 | `fsutil transaction list` |
| PE-bear / CFF Explorer | 读节表、`SizeOfImage`、`.reloc` | 手动核对 OptionalHeader |
| procdump | 抓完整内存 dump | `-ma`、`-accepteula` |
| Volatility 3 | dump 离线分析 | `windows.malfind`、`windows.vadinfo` |

可复制脚本：从 Sysmon 日志按 PID 聚合进程创建与篡改事件，输出 CSV 与嫌疑清单。输入是最近 N 小时的 Sysmon 日志，输出 `hollow_report.csv` 加终端摘要。

```powershell
# hollow_evtx.ps1 —— 按 PID 聚合 Sysmon 1/25，标出映像被替换的进程
param([int]$Hours = 24, [string]$Out = ".\hollow_report.csv")
$since = (Get-Date).AddHours(-$Hours)
$ev = Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,25; StartTime=$since
} -ErrorAction SilentlyContinue
$rows = foreach ($e in $ev) {
  $x = [xml]$e.ToXml(); $d = @{}
  foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  if ($e.Id -eq 1) {
    [pscustomobject]@{ T=$e.TimeCreated; Id=1; PID=$d['ProcessId']; Image=$d['Image']
      Parent=$d['ParentImage']; Type='create'; Hash=$d['Hashes'] }
  } else {
    [pscustomobject]@{ T=$e.TimeCreated; Id=25; PID=$d['ProcessId']; Image=$d['Image']
      Parent=''; Type=$d['Type']; Hash='' }
  }
}
$rows | Sort-Object T | Export-Csv -Path $Out -NoTypeInformation -Encoding UTF8
"written: $Out ($((@($rows)).Count) rows)"
foreach ($g in ($rows | Where-Object { $_.Id -eq 25 } | Group-Object PID)) {
  $c = $rows | Where-Object { $_.PID -eq $g.Name } | Sort-Object T
  "PID {0}: {1} 次篡改, 类型={2}, 首次创建={3}, 映像={4}" -f $g.Name, $g.Count,
    (($g.Group.Type | Select-Object -Unique) -join ','),
    ($c | Where-Object { $_.Id -eq 1 } | Select-Object -First 1).T, $c[-1].Image
}
```

I/O 说明：只读日志，不修改系统状态；`$Out` 可换成任意可写路径。没有事件 25 时输出只有 CSV 与 `0 rows`，说明该机上 Sysmon 未启用 ProcessTampering 或版本低于 13.00。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 卸载后不检查 `NTSTATUS` | 老映像未卸，后续写入与残留节混合 | 卸载后用 `VirtualQueryEx` 确认 `Type` 已是 `MEM_PRIVATE` |
| 用节 `SizeOfRawData` 之和当分配大小 | 最后一节写入返回 998（`ERROR_NOACCESS`） | 分配用 `OptionalHeader.SizeOfImage`（@0x38） |
| delta 不为 0 却跳过重定位 | 访问全局变量时崩在 `0xC0000005` 且 `Rip` 落在 `.text` 内 | 比较 `ImageBase` 与 `VirtualAllocEx` 返回值，不等就遍历 `.reloc` |
| x64 改 `Rip` 当入口 | 载荷不在 `RtlUserThreadStart` 的调用链上，栈布局异常 | 断在 `BaseThreadInitThunk`，确认第一参数走 `Rcx` |
| Doppelgänging 打开文件时只给 `FILE_SHARE_READ` | `NtCreateSection` 返回 `STATUS_SHARING_VIOLATION (0xC0000043)` | 打开时 `dwShareMode = FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE` |
| 改 PEB 的 `ImagePathName` 以为能骗过检测 | 现代检测走 `NtQueryVirtualMemory`，PEB 伪造无效 | 用 `GetMappedFileNameW` 对比内核返回的路径 |
| 在 delta≠0 的进程上做全节 hash 比对 | 大量 `DIFF` 误判为被替换 | 看差异是否连续整页；或先在同基址重载做基线 |
| TxF 已禁用的构建上跑 Doppelgänging | `CreateTransaction` 返回 `ERROR_CALL_NOT_IMPLEMENTED (120)` | `fsutil transaction list` 能否执行 |

## 进阶方向

- 读 `EPROCESS` 里 `SectionObject`/`FileObject`/`ImageSectionObject` 的引用关系，理解 Reimaging 为什么必须在内核层完成，以及为什么 `NtQueryVirtualMemory` 比读 PEB 可靠。
- 在 WinDbg 里对 Hollowing 目标进程做 `!vad`，看 VAD 树中主映像节点缺失后的形态——这是所有用户态扫描器的判定基础，也是设计"分片映像"绕过的起点。
- 对比 `SEC_IMAGE` 与 `SEC_COMMIT` 两种 section 在 `NtCreateProcessEx` 下的行为差异，能解释 Doppelgänging 与普通 section 注入在事件面上的区别。
- 研究 Windows 11 24H2 之后的文件锁与缓存行为（herpaderping 依赖的时序窗口是否收窄），以及 HVCI 对 `NtUnmapViewOfSection` 主映像的具体拦截条件。

## 参考来源

- [CreateProcessW function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) （访问于 2026-12-13）
- [UnmapViewOfSection function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-unmapviewofsection) （访问于 2026-12-13）
- [NtQueryInformationProcess function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess) （访问于 2026-12-13）
- [GetMappedFileNameW function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getmappedfilenamew) （访问于 2026-12-13）
- [CreateFileTransactedW function - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfiletransactedw) （访问于 2026-12-13）
- [PE Format - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [Process Hollowing, T1055.012 - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/012/) （访问于 2026-12-13）
- [Sysmon - Sysinternals - Microsoft Learn](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [hollows_hunter - GitHub](https://github.com/hasherezade/hollows_hunter) （访问于 2026-12-13）
