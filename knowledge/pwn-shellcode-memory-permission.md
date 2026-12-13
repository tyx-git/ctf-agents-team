---
title: "CTF Pwn - 内存权限切换与 RX 执行"
categories: ["pwn"]
topics:
  - "VirtualAlloc/VirtualProtect 参数与对齐"
  - "W^X 与 RW→RX 两步法"
  - "MEM_IMAGE 与 MEM_PRIVATE 的检测差异"
  - "映射文件与 image 段执行"
  - "Linux mprotect 与 memfd 执行"
signals:
  - "内存区域 Protect 从 0x04 变成 0x20（PAGE_READWRITE → PAGE_EXECUTE_READ）"
  - "出现 PAGE_EXECUTE_READWRITE（0x40）且无文件后备的私有区域"
  - "VirtualAlloc 返回 STATUS_DYNAMIC_CODE_BLOCKED 0xC0000604"
  - "NtProtectVirtualMemory 的调用栈顶端落在非模块页"
  - "/proc/<pid>/maps 中出现 rwxp 或 r-xp 的匿名映射"
  - "PE-sieve 报告 private_rx 或 implanted_shc"
  - "memfd_create 之后紧跟 execveat/fexecve，且 /proc/<pid>/exe 指向 memfd:"
load_when: "需要把写入的载荷变成可执行、或要判断直接 RWX 与 RW→RX 哪条路更能过内存扫描与 ETW 审计时加载"
---

# CTF Pwn - 内存权限切换与 RX 执行

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2（ACG 自 Win10 1507 起）；Linux 2.6 至 6.x（memfd 相关特性 6.3 起）；Android 10+ 与 SELinux 强制模式
> **最后更新**：2026-12-13
> **覆盖**：页粒度与保护常量、Nt 层参数、W^X 与 ACG/CIG、三类内存属性的检测差异、文件与 image 映射、Linux execmem 策略、页权限变化的检测面
> **参考**：Microsoft Learn 的 VirtualAlloc/VirtualProtect/内存保护常量文档、`memfd_create(2)`、hasherezade/pe-sieve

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

"能写"和"能执行"是两件事，绝大部分利用在第二步卡住。判断当前环境允许哪条路径，看的是四个可观测事实：页大小与分配粒度、目标页的当前保护属性、进程有没有开 ACG/CIG、以及内存扫描器会不会因为 `MEM_PRIVATE` 而优先看这里。前两项决定 API 参数怎么填，后两项决定选 RWX 还是 RW→RX、选新分配还是踩模块。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| 页大小 0x1000 / 分配粒度 0x10000 | `VirtualProtect` 按页取整，`VirtualAlloc` 按 64KB 对齐基址 | `GetSystemInfo` 读 `dwPageSize` 与 `dwAllocationGranularity` |
| 当前 Protect 值 | 0x04 可写不可执行，0x20 可执行可读，0x40 全开 | `VirtualQuery` 或 `vmmap` 逐段确认 |
| ACG（DynamicCodePolicy） | 开启后新建可执行私有页返回 `0xC0000604` | `Get-ProcessMitigation` 看 `DynamicCode` |
| CIG（BinarySignaturePolicy） | 开启后未签名镜像加载失败 `0xC0000603` | 同上，看 `BinarySignature` |
| 内存 Type | `MEM_IMAGE`(0x1000000) 有文件后备，`MEM_PRIVATE`(0x20000) 没有 | 决定是否值得做模块踩踏 |
| 是否有已存在的可执行段 | 模块的 `.text`、JIT 的 RWX 区都可以直接复用 | 枚举模块基址与 `SizeOfImage` |
| 架构：x86 / x64 / ARM64 | 指令缓存一致性不同，x64 需 `FlushInstructionCache`，ARM64 必须 | 看 `IMAGE_FILE_MACHINE` |
| Linux 侧 `execmem` 策略 | SELinux 的 `deny_execmem` 会拒绝匿名可执行映射 | `getsebool deny_execmem` |
| 挂载选项 | `/tmp` 或 `/dev/shm` 带 `noexec` 时文件映射不可执行 | `mount \| grep -E 'noexec'` |
| seccomp 过滤 | 可能直接拒绝 `mprotect(PROT_EXEC)` | `grep Seccomp /proc/<pid>/status` |
| 是否被扫描 | 私有 RX 是扫描器第一优先级 | 先跑 `pe-sieve /shellc` 或 `/proc/maps` 自查 |

判定顺序建议固定为：先看有没有现成的可执行页（有就不申请），再看 ACG 是否开启（开了就只能复用），然后看 Type 是否必须是 `MEM_IMAGE`（要过某些扫描器就必须），最后才考虑 Linux 侧的 `execmem` 与 `noexec`。把这四步反过来做，最常见的结局是"分配成功、改权限失败、进程被杀"。

## 核心知识点

### 页粒度、保护常量与 VirtualAlloc 家族

Windows 的内存管理有两套粒度：页 4KB（`dwPageSize`），分配粒度 64KB（`dwAllocationGranularity`）。`VirtualAlloc` 的 `lpAddress` 若为非 NULL，必须按 64KB 对齐，否则返回 `ERROR_INVALID_ADDRESS`（487）；`dwSize` 会向上取整到页。`VirtualProtect` 则相反：`lpAddress` 只需落在已提交区域内，函数自己向下取整到页边界，`dwSize` 向上取整。

| 常量 | 值 | 用途 |
| --- | --- | --- |
| `PAGE_NOACCESS` | 0x01 | 任何访问都触发异常，常用于 guard |
| `PAGE_READONLY` | 0x02 | 只读数据 |
| `PAGE_READWRITE` | 0x04 | 写入阶段用这个 |
| `PAGE_EXECUTE` | 0x10 | 只执行，不能读（x64 上读也会 fault） |
| `PAGE_EXECUTE_READ` | 0x20 | 最终态首选，静态分析友好度最低 |
| `PAGE_EXECUTE_READWRITE` | 0x40 | 一步到位，也是扫描器最爱的特征 |
| `PAGE_EXECUTE_WRITECOPY` | 0x80 | 镜像 `.text` 的默认映射方式，写入触发 COW |
| `PAGE_GUARD` | 0x100 | 与上面任一值按位或，首次访问抛 `STATUS_GUARD_PAGE_VIOLATION` |
| `MEM_COMMIT` | 0x1000 | 真正分配物理页 |
| `MEM_RESERVE` | 0x2000 | 只占地址空间 |
| `MEM_RELEASE` | 0x8000 | 释放整段，`dwSize` 必须为 0 |
| `MEM_PRIVATE` / `MEM_MAPPED` / `MEM_IMAGE` | 0x20000 / 0x40000 / 0x1000000 | `MEMORY_BASIC_INFORMATION.Type` 的取值 |

`PAGE_EXECUTE_WRITECOPY` 这一项值得单独记：PE 加载器把镜像的 `.text` 段映射成它，所以对模块代码页的任何写入都会触发 copy-on-write，产生一个私有的脏页——这正是"热补丁"与"模块踩踏"在内存里留下痕迹的机制，也是 PE-sieve 能通过"与磁盘文件比对"发现差异的原因。

### Nt 层参数与 0x28 影子空间

绕过 kernel32 直接调 ntdll 时，参数布局必须按 x64 的 fastcall 来摆：前四个参数在 `RCX/RDX/R8/R9`，第五、第六个在栈上 `[rsp+0x28]` 与 `[rsp+0x30]`（0x20 影子空间 + 8 字节返回地址）。

```text
NtAllocateVirtualMemory(
  RCX = ProcessHandle          ; -1 表示当前进程
  RDX = &BaseAddress           ; 传入建议地址，返回实际地址
  R8  = ZeroBits               ; 通常 0
  R9  = &RegionSize            ; 传入/返回，按页取整
  [rsp+0x28] = AllocationType  ; MEM_COMMIT | MEM_RESERVE = 0x3000
  [rsp+0x30] = Protect         ; PAGE_READWRITE = 0x04
)
NtProtectVirtualMemory(
  RCX = ProcessHandle, RDX = &BaseAddress, R8 = &NumberOfBytes,
  R9 = NewProtect, [rsp+0x28] = &OldProtect
)
```

这两组参数里最容易错的是"指针的指针"：`BaseAddress` 与 `RegionSize` 都是 `PVOID*`/`PSIZE_T`，传值会直接 `0xC0000005`。另外 `NtAllocateVirtualMemory` 成功时返回 `STATUS_SUCCESS`（0），失败返回 NTSTATUS（高位为 1），不要用 `GetLastError` 判断——那是 kernel32 包装层的语义。

### W^X、ACG 与 RW→RX 两步法

W^X 的含义是"一个页不同时可写且可执行"。它有两层实现：硬件层（NX/XD 位）与策略层（ACG）。硬件层只要求页表项里 `W` 与 `X` 不同时置位，软件完全可以先写后改；策略层则由内核直接拒绝"把私有页改成可执行"这个动作。

ACG 通过 `SetProcessMitigationPolicy(ProcessDynamicCodePolicy, ...)` 打开，结构是三个位域：`ProhibitDynamicCode:1`、`AllowThreadOptOut:1`、`AllowRemoteDowngrade:1`。开启后：

- `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)` 失败，`NTSTATUS = 0xC0000604`（`STATUS_DYNAMIC_CODE_BLOCKED`）。
- 对私有页 `VirtualProtect(..., PAGE_EXECUTE_*)` 同样失败。
- 对**已有镜像页**（`MEM_IMAGE`）的 `PAGE_EXECUTE_READ` 不改保护，是允许的。

所以"RW→RX 两步法"在 ACG 关闭时是标准做法（先 `PAGE_READWRITE` 写入，再 `PAGE_EXECUTE_READ` 执行），在 ACG 开启时直接失效，只能走"模块踩踏"——把载荷写进一个已加载 DLL 的可执行段。代价是必须处理 COW：写 `.text` 会产生私有脏页，PE-sieve 一比对磁盘就能发现。

验证 ACG 状态的命令很直接：`Get-ProcessMitigation -Name <exe>` 输出里 `DynamicCode` 为 `ON` 即开启。在自己的进程里也可以用 `GetProcessMitigationPolicy(ProcessDynamicCodePolicy)` 读回同一个结构。

### MEM_IMAGE / MEM_MAPPED / MEM_PRIVATE 的检测差异

`MEMORY_BASIC_INFORMATION.Type` 把内存分成三类，扫描器对三类的态度完全不同：

| Type | 值 | 典型来源 | 扫描器态度 |
| --- | --- | --- | --- |
| `MEM_IMAGE` | 0x1000000 | `LoadLibrary`、`NtMapViewOfSection(SEC_IMAGE)` | 先看是否与磁盘一致，再看不一致处是否有代码特征 |
| `MEM_MAPPED` | 0x40000 | 文件映射、共享内存、pagefile 后备 | 检查映射文件名，无名映射提高优先级 |
| `MEM_PRIVATE` | 0x20000 | `VirtualAlloc`、堆、栈 | 直接进入可疑队列，RX 属性优先级最高 |

`MEM_IMAGE` 的隐蔽性来自"它本来就应该在那里"：一个进程有几十个模块，每个模块都有 `.text`，扫描器不可能对每个可执行页都做深度反汇编，只能先用"与磁盘文件哈希比对"筛一遍。这也是模块踩踏有效的根本原因，以及它必然被 PE-sieve 的 `replaced`/`patched` 字段抓住的原因——比对是廉价的，而踩踏必然造成差异。

反过来，`MEM_PRIVATE` + `PAGE_EXECUTE_READ` 的组合在正常程序里几乎只出现在 JIT 引擎（.NET、V8、LuaJIT）里，而这些进程的 JIT 区通常有稳定的地址范围与调用者。所以一个"孤立的私有 RX 页 + 没有模块调用栈"是极强的信号。

### 映射文件与 image 段执行

不走 `VirtualAlloc` 也能拿到可执行内存，而且拿到的 Type 不是 `MEM_PRIVATE`：

1. **`CreateFileMapping` + `MapViewOfFile`**：文件映射对象必须以 `PAGE_EXECUTE_READWRITE` 创建，`MapViewOfFile` 也要传可执行保护。得到 `MEM_MAPPED`，无文件名（如果句柄来自 `INVALID_HANDLE_VALUE` 则是 pagefile 后备）。要求目标文件系统没有 `noexec` 类策略（Windows 上不存在这个概念，Linux 上有）。
2. **`NtCreateSection(SEC_IMAGE)` + `NtMapViewOfSection`**：把磁盘上的一个合法 PE 作为 image 段映射进来，得到 `MEM_IMAGE`。约束很硬：文件必须是完整合法的 PE，必须能完成重定位与导入；`SectionOffset` 需要按 64KB 对齐；映射后再改 `.text` 依旧触发 COW。
3. **覆盖已有模块的 `.text`**：不需要新映射，直接 `VirtualProtect` 成 `PAGE_READWRITE`（或 `PAGE_EXECUTE_READWRITE`）后写入。这是成本最低、也最容易被磁盘比对抓到的一种。

`NtMapViewOfSection` 的一个实用细节：它的 `Protect` 参数与 `AllocationType` 语义和 `VirtualAlloc` 不同，`ViewShare`/`ViewUnmap` 决定是否与其他进程共享；`SEC_IMAGE` 段映射出来的页保护由 PE 的节属性决定，想改成可写必须再调一次 `NtProtectVirtualMemory`。

### Linux 侧：mprotect、memfd 与 execmem 策略

Linux 的等价路径有三条，限制各不同：

- **`mprotect`**：`addr` 必须页对齐，`len` 会向上取整。把 `PROT_READ|PROT_WRITE` 改成 `PROT_READ|PROT_EXEC` 在裸内核上永远成功，但在 SELinux 强制模式下会被 `deny_execmem` 拒绝（`EACCES`），PaX/grsecurity 的 MPROTECT 也会拦截"先写后执行"。
- **`memfd_create` + `fexecve`/`execveat`**：得到一个匿名文件，写入后用 `execveat(fd, "", ..., AT_EMPTY_PATH)` 执行。6.3 起新增 `MFD_NOEXEC_SEAL`（0x0008）与 `MFD_EXEC`（0x0010）两个标志，以及 `vm.memfd_noexec` sysctl（0/1/2 三档），发行版可以默认禁止 memfd 执行。`/proc/<pid>/exe` 会显示 `memfd:name (deleted)`，这是最直接的行迹。
- **复用 JIT 区**：某些运行时（JVM、V8）自己有 RWX 区，把代码写进去不产生新的可执行映射。代价是要先找到这块区域，且它通常受运行时自身的写保护检查。

```bash
# 三条自查命令：策略、映射、挂载
getsebool deny_execmem 2>/dev/null; sysctl vm.memfd_noexec 2>/dev/null
grep -E 'rwx|r-x' /proc/self/maps
mount | grep -E 'noexec'
```

Android 10 起对 targetSdk ≥ 29 的应用强制 W^X：匿名可执行映射与"先写后执行"都会被 SELinux 拒绝（`execmod`），这是移动端利用必须先解决的前置条件。

### 检测侧：页权限变化与私有可执行内存

改权限这个动作本身是内核可见的，问题只在于有没有人订阅：

- **ETW-TI**：`Microsoft-Windows-Threat-Intelligence` 提供 `PROTECTVM`、`ALLOCVM`、`MAPVIEW` 等事件，带调用栈与目标进程。需要 ELAM 驱动订阅，普通进程拿不到这个 provider。
- **Sysmon**：EID 8（`CreateRemoteThread`）、EID 10（`ProcessAccess`，`GrantedAccess` 为 `0x1F0FFF`/`0x1FFFFF` 表示全权限）、EID 25（`ProcessTampering`，镜像被替换/卸载）。单纯的本进程 `VirtualProtect` 不产生事件，跨进程才有。
- **Defender / EDR**：行为链"分配 → 写入 → 改权限 → 执行"是标准关联规则；`Microsoft-Windows-Windows Defender/Operational` 的 1116/1117 是检测与处置事件。ASR 与内存完整性（HVCI）只影响内核侧，不阻止用户态 RWX。
- **内存扫描**：PE-sieve 的 `private_rx`、`implanted_shc`、`replaced`、`patched` 四个字段覆盖了本文所有路径；Moneta 的 `scan_private_rx`、`scan_image`、`scan_threads` 提供更细的开关。它们的共同前提都是"遍历 `VirtualQuery` 区域 → 按 Type/Protect 过滤 → 读内容匹配"。
- **Linux**：`/proc/<pid>/maps` 里的 `rwxp` 是静态可见的；`auditd` 可以挂 `-a always,exit -F arch=b64 -S mprotect`；`perf trace -e mprotect` 能实时看到 `PROT_EXEC` 的授予。seccomp 可以在 `mprotect` 上直接返回 `EPERM`。

一个常被忽略的检测点是**时间相关性**：`VirtualAlloc(RW)` 与 `VirtualProtect(RX)` 之间通常只隔几毫秒，这种"同一地址、短间隔、成对改权限"的模式比单次 RWX 更容易被关联规则命中。

## 攻击链与解题流程

### Step 1 确认可执行页从哪来
**目的**：在写任何载荷之前确定"执行发生在哪块内存"，这决定了后续所有 API 与检测面。
**命令**：

```bash
# Linux：看现有映射里有没有可复用的 r-x 区
cat /proc/$(pgrep chall)/maps | awk '$2 ~ /x/ {print}'
# Windows：枚举模块基址与大小（PowerShell 侧）
python - <<'PY'
import ctypes, ctypes.wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.GetModuleHandleW.restype = ctypes.c_void_p
for name in ("kernel32.dll", "ntdll.dll", "kernelbase.dll"):
    print(name, hex(k32.GetModuleHandleW(name)))
PY
```

**失败分支**：没有可复用可执行区且 `VirtualAlloc(PAGE_EXECUTE_*)` 返回 `0xC0000604`，说明 ACG 开着，转模块踩踏；如果 `maps` 里连 `r-x` 都没有（极简静态二进制），只能走 ROP 或 `mprotect` 后再执行。

### Step 2 计算对齐并写出正确的保护常量
**目的**：避免 `ERROR_INVALID_ADDRESS`（487）与"改权限只改了半页"这类低级失败。
**命令**：

```bash
python - <<'PY'
import os
PAGE = os.sysconf("SC_PAGE_SIZE")
print("page =", PAGE)
addr, size = 0x1234, 0x3000
print("aligned addr =", hex(addr & ~(PAGE - 1)))
print("aligned size =", hex((size + PAGE - 1) & ~(PAGE - 1)))
PY
```

**失败分支**：`VirtualProtect` 返回 487 说明 `lpAddress` 不在已提交区域（传了未 `MEM_COMMIT` 的地址）；返回 5（`ERROR_ACCESS_DENIED`）在 ACG 场景下对应 `0xC0000604` 的上层映射，此时不要重试同样的参数。

### Step 3 写入载荷并保证指令一致性
**目的**：确认"写进去的字节"与"CPU 取到的指令"一致，尤其在 ARM64 或跨核场景。
**命令**：

```bash
# x64：写入后必须刷新指令缓存（x86 硬件一致，但 API 语义要求）
python - <<'PY'
import ctypes
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
buf = ctypes.create_string_buffer(b"\x90\x90\xc3", 3)
k32.FlushInstructionCache(ctypes.c_void_p(-1), ctypes.byref(buf), 3)
print("flushed, last_error =", ctypes.get_last_error())
PY
```

**失败分支**：在 ARM64 上不调 `FlushInstructionCache` 会出现"跳过去执行旧指令"的现象（I-cache 与 D-cache 不连贯），表现为随机崩溃或执行到上一版载荷；x86/x64 上即使不调通常也能跑，但属于未定义行为，不要依赖。

### Step 4 处理异常展开与栈对齐
**目的**：让载荷在抛异常时不会把整个进程带走，同时保证调用 API 前的栈满足 ABI。
**命令**：

```bash
# 用 dumpbin/objdump 检查生成代码里 call 前的 rsp 修正量
objdump -D -b binary -m i386:x86-64 -M intel stage2.bin | grep -E 'sub +rsp|add +rsp'
# 观察是否注册了函数表（正常情况下应为 0，载荷一般不带）
python - <<'PY'
print("RtlAddFunctionTable 需要 UNWIND_INFO，载荷若无 .pdata 则异常不可展开")
PY
```

**失败分支**：载荷里出现 `call` 但栈未按 16 字节对齐时，崩点会在 ntdll 的 `movaps` 上，异常地址与载荷无关，容易误判；给载荷注册函数表失败（返回 0）说明 `.pdata` 的 `UNWIND_INFO` 版本或 `Flags` 不合法，退回"不抛异常"的写法。

### Step 5 过检测自检
**目的**：确认页属性变化有没有被记录、载荷有没有被内存扫描器标记。
**命令**：

```powershell
.\pe-sieve64.exe /pid (Get-Process chall).Id /shellc /dmode 3 /json /out .\scan.json
Get-Content .\scan.json | Select-String -Pattern 'private_rx|implanted|replaced|patched'
```

```bash
# Linux：确认没有 rwxp，且 mprotect 有审计
grep -c 'rwxp' /proc/$(pgrep chall)/maps || true
auditctl -l | grep mprotect
```

**失败分支**：`pe-sieve` 报 `private_rx` 但 `dmode 3` 没能 dump 出内容，说明扫描时页已被改成 RW（扫描器只读到了数据），这仍是命中，需转分片或休眠方案；Linux 侧 `grep -c rwxp` 返回 0 却仍然被拦，说明拦截发生在 `mprotect` 而非映射阶段，去看 `dmesg` 里的 SELinux 拒绝记录。

## 常见变体与绕过

1. **一步 RWX**：`VirtualAlloc(MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` → 适用条件：ACG 关闭、无内存扫描 → 差异是代码最短，但私有 RWX 是所有扫描器的第一优先级。
2. **RW→RX 两步**：先 `PAGE_READWRITE` 写入，再 `PAGE_EXECUTE_READ` → 适用条件：ACG 关闭 → 差异是多一次 API 调用与一次 PROTECTVM 事件，换来"没有 RWX 页"这一项。
3. **模块踩踏（module stomping）**：`LoadLibrary` 一个不常用 DLL，把 `.text` 改成可写后覆盖 → 适用条件：ACG 开启、允许加载镜像 → 差异是 Type 变成 `MEM_IMAGE`，但 COW 造成与磁盘不一致，PE-sieve 的 `replaced` 直接命中。
4. **Section 映射合法 PE**：`NtCreateSection(SEC_IMAGE)` + `NtMapViewOfSection` 把磁盘上的 PE 映射进来 → 适用条件：能落盘一个合法 PE → 差异是完全没有"写代码页"的动作，代价是需要重定位与导入解析。
5. **pagefile 后备的文件映射**：`CreateFileMapping(INVALID_HANDLE_VALUE, ..., PAGE_EXECUTE_READWRITE)` + `MapViewOfFile` → 适用条件：不想落盘 → 差异是 Type 为 `MEM_MAPPED` 且映射名为空，Moneta 的 `scan_mapped` 会重点看无名映射。
6. **堆上执行**：`HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)` 后从堆块执行 → 适用条件：目标进程本来就大量用堆 → 差异是 Type 仍是 `MEM_PRIVATE`，但地址落在堆段范围内，扫描器需要额外判断"堆里的可执行页"。
7. **栈上执行**：`VirtualProtect` 栈页为 `PAGE_EXECUTE_READWRITE` 后 `jmp rsp` → 适用条件：没有 NX 或能改栈页属性 → 差异是页属性变化落在栈范围，`maps` 里会出现一个孤立的 `rwxp` 栈页，特征极强。
8. **复用 JIT 区**：找 .NET/CLR 或 V8 的 RWX 区写入 → 适用条件：宿主是托管运行时 → 差异是没有新映射、没有改权限，但 JIT 区通常有运行时自己的校验与代码页哈希。
9. **Linux memfd + `execveat`**：`memfd_create` 写入 ELF 后 `execveat(fd, "", AT_EMPTY_PATH)` → 适用条件：`vm.memfd_noexec=0` 且未禁用 → 差异是完全不碰 `mprotect`，但 `/proc/<pid>/exe` 指向 `memfd:` 是硬行迹。
10. **只映射入口页为 RX**：把大块载荷留在 RW，只把第一条跳转指令所在页设为 RX → 适用条件：载荷执行时会逐页触发 → 差异是可执行页面积最小化，代价是每次跨页都要改权限，PROTECTVM 事件数量反而上升。

## 工具与脚本模板

| 工具 | 用途 | 关键参数 |
| --- | --- | --- |
| `VirtualQuery` / `vmmap` | 看区域 Type 与 Protect | `vmmap`（pwndbg）、`VirtualQuery` 手写 |
| `Process Hacker` | 图形化看每个区域的保护与后备文件 | `Memory` 标签页按 `Protect` 排序 |
| `PE-bear` | 看节属性与 `SectionAlignment` | `Section Headers` 的 `Characteristics` |
| `dumpbin` | 看 `DllCharacteristics`（含 CFG/ASLR） | `/headers` |
| `Get-ProcessMitigation` | 读 ACG/CIG/CFG 开关 | `-Name <exe>` |
| `pe-sieve` | 扫私有 RX、注入、模块替换 | `/pid N /shellc /dmode 3 /json` |
| `moneta` | 细粒度内存扫描 | `--pid N --option scan_private_rx` |
| `x64dbg` | 断在 `VirtualProtect` 看返回值 | `bp VirtualProtect`，看 `NTSTATUS` |
| `API Monitor` | 记录 API 调用序列与参数 | 过滤 `VirtualAlloc/Protect/Map` |
| `checksec` | 快速看 NX/PIE/RELRO | `--file=<elf>` |
| `getsebool` / `sestatus` | 查 SELinux 的 execmem 策略 | `getsebool deny_execmem` |
| `perf trace` | 实时看 `mprotect` 调用 | `-e mprotect -p <pid>` |

下面这个脚本把"分配 → 写入 → 改权限 → 执行"四步完整跑一遍，每一步都打印返回值与 `GetLastError`，可以直接用来判断目标机器上哪一步会失败：

```python
#!/usr/bin/env python3
# rx_probe.py —— 验证当前进程能否完成 RW->RX 的两步法（Windows）
# 输入：无（可选 --size 指定字节数，默认 0x1000）
# 输出：四步的返回值；最后一步执行一个 ret 桩，证明页确实可执行
import argparse, ctypes
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]

MEM_COMMIT, MEM_RESERVE, MEM_RELEASE = 0x1000, 0x2000, 0x8000
PAGE_READWRITE, PAGE_EXECUTE_READ = 0x04, 0x20

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--size", type=lambda s: int(s, 0), default=0x1000)
    args = ap.parse_args()

    # 1) 分配：RW，不直接要执行权限
    p = k32.VirtualAlloc(None, args.size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
    print(f"[1] VirtualAlloc -> {p!r} err={ctypes.get_last_error()}")
    if not p:
        return 1

    # 2) 写入：一个 ret 桩（0xC3），只用于证明可执行，不含任何载荷逻辑
    ctypes.memmove(p, b"\xc3", 1)
    print("[2] wrote 1 byte (ret stub)")

    # 3) 改权限：RW -> RX，ACG 开启时这一步会拿到 0xC0000604
    old = wintypes.DWORD()
    ok = k32.VirtualProtect(p, args.size, PAGE_EXECUTE_READ, ctypes.byref(old))
    print(f"[3] VirtualProtect -> {bool(ok)} old=0x{old.value:x} err={ctypes.get_last_error()}")
    if not ok:
        k32.VirtualFree(p, 0, MEM_RELEASE)
        return 2

    # 4) 执行：调用 ret 桩应立即返回
    fn = ctypes.CFUNCTYPE(None)(p)
    fn()
    print("[4] executed ret stub, page is RX")
    k32.VirtualFree(p, 0, MEM_RELEASE)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
```

脚本输出四行，分别对应四个阶段：第 1 行失败说明连地址空间都拿不到（配额或参数问题）；第 3 行失败且 `err=0` 而 `ok=False`，说明是 NTSTATUS 层面的拒绝（ACG），需要改走模块踩踏；第 4 行崩溃说明页虽然标了 RX 但硬件层仍有 NX（极少见，通常是平台差异）。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| `VirtualAlloc` 基址未按 64KB 对齐 | 返回 NULL，`GetLastError()=487` | `GetSystemInfo` 读 `dwAllocationGranularity`，用 `addr & ~(gran-1)` |
| 只改了一页却传了整个缓冲区长度 | 跨页部分仍是 RW，执行到第二页崩 | `VirtualQuery` 复查每页的 `Protect` |
| x64 调 `NtProtectVirtualMemory` 传值而非指针 | `0xC0000005`，崩在 ntdll 内部 | 断点看 `RDX` 是否是栈上地址而非基址本身 |
| 忘记 `FlushInstructionCache`（ARM64） | 执行到旧指令或随机崩溃 | 在写入与跳转之间加一次调用并打日志 |
| 在 ACG 下反复重试 `VirtualProtect` | 每次都 `0xC0000604`，浪费时间 | `Get-ProcessMitigation` 先查状态再决定路线 |
| 踩踏模块后没恢复 `Protect` | 模块后续调用自身代码时异常 | 写入后立刻改回 `PAGE_EXECUTE_READ` 并 `VirtualQuery` 确认 |
| Linux `mprotect` 地址未页对齐 | 返回 `EINVAL`（22） | `addr & ~(sysconf(_SC_PAGESIZE)-1)` 后再调用 |
| 文件映射执行时目标分区带 `noexec` | `mmap(PROT_EXEC)` 成功但执行 `SIGSEGV` | `mount \| grep noexec`，改到 `/dev/shm` 或 `memfd` |

前三项属于"参数级"错误，症状都是崩溃点远离自己的代码；后五项属于"策略级"错误，症状是明明调用成功却执行不了。调试时先分清是哪一类：如果 `GetLastError`/`errno` 有明确错误码，是参数级；如果所有调用都成功但一跳就崩，是策略级，去查 ACG、SELinux、`noexec` 这三个开关。

## 进阶方向

1. **COW 与私有脏页**：研究 `PAGE_EXECUTE_WRITECOPY` 的复制时机，理解为什么模块踩踏一定会在内存里留下与磁盘不一致的页。
2. **ACG 的线程级豁免**：`AllowThreadOptOut` 位允许特定线程继续 JIT，读 `SetThreadInformation(ThreadDynamicCodePolicy)` 的语义能解释为什么某些进程开了 ACG 仍能执行动态代码。
3. **ETW-TI 的事件字段**：对照 `PROTECTVM` 事件里的 `BaseAddress`/`RegionSize`/`ProtectionMask`，理解检测侧如何区分"正常 JIT"与"注入后改权限"。
4. **Linux 的 `memfd` 收紧**：跟踪 `vm.memfd_noexec` 三个档位的实际行为差异，以及各发行版的默认值（本文未验证具体发行版默认值）。
5. **ARM64 的指令缓存维护**：读 `FlushInstructionCache` 在 ARM64 上的实现路径（`__clear_cache` → `IC IVAU`），理解为什么跨架构移植时这一步不能省。

## 参考来源

- [VirtualAlloc - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc) （访问于 2026-12-13）
- [VirtualProtect - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect) （访问于 2026-12-13）
- [Memory Protection Constants - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants) （访问于 2026-12-13）
- [PROCESS_MITIGATION_DYNAMIC_CODE_POLICY - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_dynamic_code_policy) （访问于 2026-12-13）
- [FlushInstructionCache - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-flushinstructioncache) （访问于 2026-12-13）
- [memfd_create(2) - Linux man page](https://man7.org/linux/man-pages/man2/memfd_create.2.html) （访问于 2026-12-13）
- [mprotect(2) - Linux man page](https://man7.org/linux/man-pages/man2/mprotect.2.html) （访问于 2026-12-13）
- [pe-sieve - GitHub](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-13）
