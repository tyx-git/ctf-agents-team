---
title: "CTF Forensics - Windows 内存镜像结构化分析（KDBG/EPROCESS/VAD/分页）"
categories: ["forensics"]
topics:
  - "KDBG 定位、KernBase 与 KASLR 偏移换算"
  - "EPROCESS/ETHREAD 遍历与 DKOM 隐藏判据"
  - "VAD 树、模块列表与注入内存的交叉验证"
  - "CR3/页表四级遍历与自引用条目"
  - "Volatility3 插件链、ISF 符号与崩溃转储差异"
signals:
  - "镜像头部 0x00 为 'PAGE'、0x04 为 'DU64' 或 'DUMP' 的转储头"
  - "镜像中出现 KDBG 字符串与 ntkrnlmp.pdb GUID 片段"
  - "文件名为 .vmem/.vmss/.dmp/hiberfil.sys 或 MEMORY.DMP"
  - "windows.info 报 Unable to locate the kernel in memory 或 Symbols 为空"
  - "strings 命中 \\Device\\HarddiskVolume 与 UTF-16 命令行"
  - "镜像里大量 16 字节对齐位置出现池 tag Proc / Thre"
  - "镜像大小恰为 256 KiB、1 GiB 或等于物理内存容量"
load_when: "目标出现上述信号、需要从内存镜像取进程/注入/凭据，或排查 Volatility 符号与转储类型问题时加载本文"
---

# CTF Forensics - Windows 内存镜像结构化分析（KDBG/EPROCESS/VAD/分页）

> **适用版本**：Windows 7 SP1 – Windows 11 24H2 / Server 2008 R2–2025；Volatility3 2.0–2.26，Volatility2 2.6 作为兜底
> **最后更新**：2026-12-13
> **覆盖**：KDBG 与 KernBase 定位、EPROCESS/ETHREAD 池扫描与摘链判据、VAD 树与模块三表交叉、CR3 四级页表遍历、插件链与转储形态差异
> **参考**：Volatility3 文档与源码、Microsoft 内核转储文档、Windows Internals、Volatility Foundation 符号包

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

**判读：看到 X 说明 Y**

- 看到 offset 0 是 `50 41 47 45`（`PAGE`）、offset 4 是 `44 55 36 34`（`DU64`）：64 位 Windows 崩溃转储；`DUMP` 是 32 位头。头后面紧跟 `DirectoryTableBase` 与 `PsActiveProcessHead`，转储不是"纯物理内存"，只含转储策略覆盖的页。
- 看到 offset 0 是 `50 41 47 45 44 55 36 34` 且文件大小接近 RAM：完整转储（complete dump），可当全镜像用，`windows.pslist` 能跑全进程。
- 看到文件大小恰好 256 KiB：小内存转储（small dump），只有 bugcheck 上下文与崩溃线程的内核栈，**不存在**进程列表，别浪费时间找 `pslist`。
- 看到镜像里出现 `KDBG` 与 `ntkrnlmp.pdb`：内核符号仍可解析；`ntkrnlmp.pdb` 后面的 GUID+age 必须与 ISF 文件名匹配，否则 Volatility 报符号缺失。
- 看到 `windows.info` 有 `Kernel Base`、`DTB`、`Symbols` 三行且 `Symbols` 非空：符号链正常，可以直接上 `pslist`/`psscan`。
- 看到大量 16 字节对齐位置的 `Proc`（进程）或 `Thre`（线程）池 tag：可做池扫描，即使 `ActiveProcessLinks` 被摘也能捞回对象。
- 看到 `csrss.exe` 出现两次：正常（session 0 与 session 1 各一个）；出现三个以上或 `smss.exe` 两个、`lsass.exe` 两个，才是异常信号。
- 看到进程 `CreateTime` 早于 `windows.info` 给出的启动时间：时间戳被改过，或系统时钟被回拨，不能直接拿来排时间线。
- 看到 `malfind` 输出里 VAD 标记 `PAGE_EXECUTE_READWRITE` + `PrivateMemory` + 页首 `4D 5A`：反射加载/手动映射 PE 的强判据；页首是 shellcode 特征（如 `fc 48 83 e4`）则更像注入的 beacon。
- 看到 `.vmem` 与 `.vmss` 成对出现：VMware 挂起快照，`vmem` 是物理内存、`vmss` 是 CPU/设备状态；只有 `vmem` 也能跑多数插件，但缺页信息会让 `memmap` 出现更多空洞。
- 看到 `hiberfil.sys` 且开头是 `hibr`：休眠文件，内容是压缩后的物理内存，必须先解压；BitLocker 卷上的 `hiberfil.sys` 是加密的，得先解锁卷。

**决策：看到 X → 下一步做什么**

- 有 `PAGE` 头 → 先按 `_DMP_HEADER64` 读出 DTB/`PsLoadedModuleList`/`PsActiveProcessHead`/BugCheckCode，判断转储类型再决定插件，别直接 `pslist` 撞运气。
- `windows.info` 报 `Unable to locate the kernel in memory` → 检查是不是小转储或数据被截断；再用 `banners.Banners` 或在物理层搜 `MZ`+`PE\0\0`+`Machine==0x8664` 找 ntoskrnl。
- 符号缺失 → 先确认镜像 build 号（`windows.info` 的 `Version`/`NtBuildLab`），再补对应 ISF；离线环境把 `windows.zip` 解到 `--symbols` 目录。
- 怀疑隐藏进程 → `pslist` 与 `psscan` 做集合差，`pstree` 看父子关系，`PspCidTable`/`handles` 做第三份交叉。
- `cmdline` 为空 → 进程可能擦过 PEB，改用 `envars`、`windows.cmdscan` 思路的 UTF-16 扫描、或从 `conhost` 的历史缓冲里找。
- 怀疑注入 → `malfind` 定位区间 → `vadinfo --pid` 看来源 → `dlllist` 看是否在模块链 → `memmap --dump` 落盘再静态分析。
- 要凭据 → `hashdump`（SAM）、`lsadump`（LSA secrets）、`cachedump`（缓存域凭据），顺序按题目提示走。
- 要文件 → `filescan` 拿 `\Device\HarddiskVolume*` 的文件对象，`dumpfiles --virtaddr` 或 `--physaddr` 落盘。

**按序补测清单（命中即止）**

1. `xxd -l 64 mem.dmp`：确认是 `PAGE/DU64` 崩溃转储、`hibr` 休眠文件还是裸内存。
2. `vol.py -f mem.dmp windows.info`：拿到 Kernel Base、DTB、版本、符号状态。
3. `vol.py -f mem.dmp windows.psscan | head -50`：不依赖链表先看全量对象，确认池扫描可用。
4. `vol.py -f mem.dmp windows.pslist windows.pstree`：与 psscan 做差集，标记可疑 PID。
5. `vol.py -f mem.dmp windows.malfind | head -80`：拿注入候选，再逐个 `vadinfo`/`dlllist` 验证。
6. `vol.py -f mem.dmp windows.hashdump windows.lsadump`：拿到凭据或证明"不需要凭据"。

## 核心知识点

### 1. KDBG：内核定位的唯一可靠锚点

- KDBG 即 `KDDEBUGGER_DATA64`，开头 4 字节是 ASCII `KDBG`，Volatility 的 KDBG 扫描器就是"在物理层搜这 4 字节 → 校验后续指针是否像内核地址"。
- 结构里关键成员：`KernBase`（ntoskrnl 装载基址）、`PsLoadedModuleList`（模块链）、`PsActiveProcessHead`（进程链）、`PspCidTable`（CID 句柄表）、`KiWaitNever`/`KiWaitAlways`（用于校验自旋锁）、`NtBuildNumber`（build 号）、`KdVersionBlock`。
- `KernBase` 是符号解析的基准：所有 `nt!xxx` 的 RVA 加上 KernBase 才是内存地址；KASLR 只改变 KernBase，不改变 RVA。
- 手工自检 slide 的方法：在 KernBase 处读 PE 头（`MZ` + `e_lfanew` + `PE\0\0`），取 `OptionalHeader.ImageBase`，`delta = KernBase - ImageBase`；把任一导出函数的 RVA 加上 KernBase，结果必须落在 `[KernBase, KernBase + SizeOfImage)` 内，否则说明 KernBase 认错了。
- 偏移随版本漂移：`KDBG` 之后各指针的位置在 Win7/Win8.1/Win10 之间不同，**不要硬编码**，用 ISF 里的 `_KDDEBUGGER_DATA64` 定义，或直接依赖 `windows.info` 的输出。
- `nt!KdDebuggerDataBlock` 符号指向的就是这块结构；如果镜像里 `KDBG` 出现多次（常见于页缓存残留），优先选后续指针都指向合法内核 VA 的那一份。
- 判据：`KernBase` 必须以 `0xfffff8` 或 `0xfffff` 开头（x64 内核空间），且低 12 位为 0（页对齐）；不满足就是误命中。
- 判据：`NtBuildNumber` 与 `windows.info` 的 Build 一致，才能确认这套符号与镜像匹配。

```python
import struct
img = open("mem.raw", "rb").read()
i, hits = img.find(b"KDBG"), []
while i != -1:
    # KDBG 之后各指针偏移跨版本不同，这里只做"像不像内核地址"的粗筛
    for off in range(0x8, 0x60, 8):
        v, = struct.unpack("<Q", img[i + off:i + off + 8])
        if 0xfffff80000000000 <= v < 0xffffffffffff0000 and v & 0xfff == 0:
            hits.append((hex(i), hex(off), hex(v)))
    i = img.find(b"KDBG", i + 1)
print(len(hits), hits[:10])
```

### 2. EPROCESS / ETHREAD：链表遍历与池扫描

- `pslist` 走 `PsActiveProcessHead` 的双向链表（`EPROCESS.ActiveProcessLinks`）；摘链（DKOM）后该进程从链表消失，但对象本身还在池里。
- `psscan` 不依赖链表：按池头里的 tag 扫 `Proc`（进程）与 `Thre`（线程）。x64 池头就在对象之前（通常 0x10 字节），因此 tag 命中位置减去池头长度才是对象起点。
- 池扫描的假阳性率不低，必须用对象自描述字段验收：`_KPROCESS.Header.Type == 3`（ProcessObject）、`Header.Size` 等于 `sizeof(EPROCESS)`（同一 build 内固定，Win10 常见 0x6xx–0xA00）、`UniqueProcessId` 为 4 的倍数、`ActiveProcessLinks.Flink/Blink` 互为对方。
- `ImageFileName[15]` 只有 15 字节，长名字会被截断（`svchost.exe` 刚好 11 字符没事，`TrustedInstaller.exe` 会截成 `TrustedInstalle`），别拿它做全名匹配。
- `EPROCESS.Token` 指向 `_EX_FAST_REF`，低 4 位是引用计数，取值前要 `& ~0xF`；直接读会把计数当成指针偏移，得到错误令牌。
- `EPROCESS.Pcb.DirectoryTableBase` 就是 CR3（DTB），做进程内存 dump 时用它；`UniqueProcessId == 4` 的 System 进程 DTB 等于内核 DTB。
- `EPROCESS.Protection`（Win8.1+）是 `_PS_PROTECTION` 位域（Level/Signer），用来识别 PPL：`lsass.exe` 常见 `Signer = Lsa`、`Level = Lsa`；`csrss.exe` 是 `WinTcb`。进程被提成 PPL 是持久化技巧。
- `EPROCESS.VadRoot` 是 VAD 树的根；`EPROCESS.Peb` 指向用户态 PEB，反射加载/进程空洞化的进程 PEB 常被改小或指向伪造块。
- ETHREAD 的 `Tcb` 在偏移 0（`_KTHREAD`），`Cid.UniqueProcess/UniqueThread` 给出归属，`ThreadListEntry` 挂进 `EPROCESS.ThreadListHead`，`StartAddress`/`Win32StartAddress` 是判断"线程从哪开始执行"的关键。
- 隐藏线程的判据：`ThreadListEntry` 被摘但 `PspCidTable` 里仍有对应 CID；或者 `StartAddress` 不在任何已加载模块的 `[DllBase, DllBase+SizeOfImage)` 区间内。
- 三表交叉是核心方法论：`PsActiveProcessHead`（链表）、池扫描（对象）、`PspCidTable`（句柄表）三者数量与成员不一致，差额就是 DKOM 的痕迹。

```bash
vol.py -f mem.raw windows.pslist  > pslist.txt
vol.py -f mem.raw windows.psscan  > psscan.txt
vol.py -f mem.raw windows.pstree  > pstree.txt
# 取两边的 PID 列做差：psscan 有而 pslist 无 => 疑似摘链
awk 'NR>2{print $1}' psscan.txt | sort -u > a.txt
awk 'NR>2{print $1}' pslist.txt | sort -u > b.txt
comm -23 a.txt b.txt
```

### 3. VAD 树：内存布局的唯一可信视图

- VAD（virtual address descriptor）描述进程每一段虚拟内存的来源与权限；`EPROCESS.VadRoot` 在 Win10 是 `_RTL_AVL_TREE`，节点是 `_MMVAD_SHORT`（无文件后端）或 `_MMVAD`（有 `Subsection`）。
- 节点字段：`StartingVpn`/`EndingVpn`（Win7 起用 VPN，乘 0x1000 才是地址；较新内核把高位拆到独立字节字段，跨版本必须按符号解析，硬编码会在 >16 TiB 地址上算错）。
- `u.VadFlags` 里 `Protection` 是 3 位枚举：0 NOACCESS、1 READONLY、2 READWRITE、3 WRITECOPY、4 EXECUTE、5 EXECUTE_READ、6 EXECUTE_READWRITE、7 EXECUTE_WRITECOPY；`PrivateMemory` 表示私有提交页，`VadType` 0 私有、1 设备物理内存、2 映像映射、3 AWE、4 WriteWatch、5 大页。
- `_MMVAD.Subsection -> ControlArea -> FilePointer -> _FILE_OBJECT.FileName` 能还原"这段内存映射自哪个文件"，是判断 DLL 侧加载/进程空洞化的决定性证据。
- `malfind` 的判据本质是"VAD 权限含 EXECUTE + PrivateMemory + 页内容像 PE/shellcode"；三条件缺一都可能误报（JIT、.NET、浏览器沙箱都有 RWX 私有页）。
- 判据：VAD 里出现 `\Windows\Temp\`、`\Users\Public\`、`\ProgramData\` 下的 image map，且该 DLL 不在 `PsLoadedModuleList` 里 → 侧加载或手动映射。
- 判据：同一路径在 VAD 里映射的 `SizeOfImage` 与磁盘 PE 的 `SizeOfImage` 不一致 → 内存镜像被改（inline hook 或模块替换）。
- 判据：VAD 覆盖范围与 `memmap` 实际可读页不一致（VAD 有、页表不 Present）→ 页被换出到 pagefile，需要 pagefile 才能补全。
- `vadinfo` 输出里的 `File` 列为空但权限是 EXECUTE_READWRITE，且 `CommitCharge` 很大：典型的手工 `VirtualAlloc` + 解密后执行，CTF 里就是 shellcode 暂存区。
- 进程空洞化（process hollowing）的判据：主模块 VAD 仍是 `\Windows\System32\svchost.exe`，但入口点字节已被替换、`PE` 头里 `AddressOfEntryPoint` 指向的节区权限是 RWX，且 `dlllist` 的 `LoadTime` 异常。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 反射加载 DLL | VAD 私有 + RWX + 页首 `MZ`，但不在模块链 | `memmap --pid --dump` 落盘，按 PE 解析导出/字符串 |
| shellcode 注入 | VAD 私有 + RWX，页首无 `MZ`，`StartAddress` 不在模块内 | dump 后反汇编入口，看是否有 `VirtualAlloc`/`LoadLibrary` 调用序 |
| 模块摘链 | 模块链里没有，但 VAD image map 有，`TimeDateStamp` 不一致 | 从 VAD 的 `FilePointer` 取路径，再 `dumpfiles` 还原 |
| 进程空洞化 | 主模块路径正常但入口字节异常、节区 RWX | dump 主模块，比对磁盘文件哈希与节表 |
| 隐藏进程 | psscan 有、pslist 无，对象字段自洽 | 用 DTB 手工 `memmap`，再 `cmdline`/`handles` 取证据 |
| 页被换出 | VAD 有区间但页表不 Present，dump 出现大段 0 | 结合 pagefile/`hiberfil` 补页，或标注"不可恢复" |

### 4. CR3、四级页表与物理↔虚拟换算

- x64 四级分页：PML4 → PDPT → PD → PT，每级 512 项 × 8 字节。VA 分解：bits 0–11 页内偏移、12–20 PT 索引、21–29 PD 索引、30–38 PDPT 索引、39–47 PML4 索引，48–63 必须等于 bit 47（符号扩展）。
- PTE 位：Present(0)、RW(1)、User(2)、PWT(3)、PCD(4)、Accessed(5)、Dirty(6)、PS(7，PD 项为 1 表示 2 MiB 大页)、Global(8)、NX(63)；物理页帧号在 bits 12–51。
- CR3 低 12 位可能是 PCID 标志，取页表物理基址前必须 `& ~0xFFF`；不掩掉会把 PCID 当页表项偏移，读出乱码。
- 大页陷阱：PD 项的 PS=1 时直接映射 2 MiB，页内偏移用 VA 的低 21 位，不能继续走 PT；漏判会把大页数据全算错。
- 自引用条目：若 PML4 的某一项指向 CR3 自身所在页帧，该索引就是自引用索引。经典 Windows x64 的 `PTE_BASE = 0xfffff68000000000` 对应索引 `0x1ED`（`0xFFFFF68000000000 >> 39 & 0x1FF`）。
- 验证自引用：`pml4[0x1ED] & 0x000FFFFFFFFFF000 == cr3 & ~0xFFF`；相等才说明这套基址可用，否则说明该 build 改了 PTE 基址（新版本有随机化）。
- 有了自引用就能反查 PTE：`pte_va = PTE_BASE + (va >> 12) * 8`，`pte = *(u64*)pte_va`，`pa = (pte & 0x000FFFFFFFFFF000) | (va & 0xFFF)`。
- `windows.memmap --pid X --dump` 就是"VAD 区间 + DTB 逐页翻译"的产物；未 Present 的页填 0，因此 dump 里的 0 区既可能是真 0 也可能是换出页。
- 判据：同一 VA 在 `memmap` 与手工 PTE 翻译下结果不一致 → 页表被篡改（Shadow Walker 类 rootkit）或 DTB 取错。
- 判据：`DTB` 的高位（bits 52–63）应为保留值；出现非零说明读到了错误位置（把别的结构当 EPROCESS）。

```python
import struct
def read_phys(img, pa, n=8):
    img.seek(pa); return img.read(n)

def va_to_pa(img, va, cr3):
    pml4 = cr3 & ~0xfff
    e = struct.unpack("<Q", read_phys(img, pml4 + ((va >> 39) & 0x1ff) * 8))[0]
    if not e & 1: return None
    pdpt = e & 0x000ffffffffff000
    e = struct.unpack("<Q", read_phys(img, pdpt + ((va >> 30) & 0x1ff) * 8))[0]
    if not e & 1: return None
    if e & 0x80: return (e & 0x000ffffffffff000) | (va & 0x3fffffff)
    pd = e & 0x000ffffffffff000
    e = struct.unpack("<Q", read_phys(img, pd + ((va >> 21) & 0x1ff) * 8))[0]
    if not e & 1: return None
    if e & 0x80: return (e & 0x000ffffffffff000) | (va & 0x1fffff)
    pt = e & 0x000ffffffffff000
    e = struct.unpack("<Q", read_phys(img, pt + ((va >> 12) & 0x1ff) * 8))[0]
    if not e & 1: return None
    return (e & 0x000ffffffffff000) | (va & 0xfff)
```

### 5. 模块列表、符号与 Volatility3 插件链

- `KDBG.PsLoadedModuleList` → `_LDR_DATA_TABLE_ENTRY`：`DllBase`、`SizeOfImage`、`FullDllName`、`BaseDllName`、`EntryPoint`、`TimeDateStamp`、`LoadCount`。驱动与 DLL 共用这条链。
- 三份交叉：`PsLoadedModuleList`（模块链）、VAD 的 image map（映射）、`\KnownDlls`/`\Windows\System32` 的 section 对象。任一缺失都是可疑点，但"不在模块链"比"不在 VAD"更严重。
- `TimeDateStamp` 与磁盘 PE 头不一致 → 内存镜像被改写（inline hook、模块替换、手工映射后伪造头）。
- Volatility3 依赖 ISF（Intermediate Symbol Format）符号：文件名形如 `ntkrnlmp.pdb/<GUID><age>.json.xz`，GUID/age 必须与镜像里的 PDB 记录完全一致，否则报 `Symbol table index file not found`。
- 离线环境把 `windows.zip`（Volatility Foundation 符号包）解压到 `--symbols` 指定目录即可；同一目录可混放多个 build 的 ISF，工具按 GUID 选。
- 常见报错：`Unable to validate the plugin requirements: ['plugins.windows.pslist.PhysicalLayer']`（层没配好）、`Unsatisfied requirement plugins.Info.kernel`（KDBG 没找到）、`Cannot find a suitable page map`（DTB 缺失，多半是转储不完整）。
- 插件链顺序建议：`windows.info` → `pslist`/`psscan` → `pstree` → `cmdline`/`envars` → `dlllist`/`vadinfo` → `malfind` → `handles`/`netscan` → `registry.hivelist`/`printkey` → `filescan`/`dumpfiles`。
- 输出控制：`-r json`/`-r csv` 便于脚本消费，`-o outdir` 落盘，`--pid`/`--virtaddr` 精确限定，`-vvv` 打开符号与层调试日志。
- 版本兼容：Vol3 对 Win7–Win11 主流 build 都有 ISF，但最新 24H2 小版本可能需要更新到 2.2x；`psscan` 依赖池扫描常量，老版本 Vol3 在新 build 上会漏扫。
- 无符号兜底：`banners.Banners` 找系统 banner，`strings -el` 找 UTF-16 命令行，`filescan` 依赖对象池扫描不依赖符号表（但依赖池常量）。

### 6. 镜像形态差异：全镜像 / 崩溃转储 / 休眠文件

| 形态 | 头特征 | 可用内容 | 首选工具 |
| --- | --- | --- | --- |
| 裸物理内存（dd/LiME/WinPmem/DumpIt） | 无特殊头，大小≈RAM | 全部物理页，含用户态 | Vol3 全插件 |
| 小内存转储 | `PAGE`+`DUMP`/`DU64`，256 KiB | 崩溃线程内核栈、bugcheck 参数 | 手工解析栈，无进程链 |
| 内核转储 | `PAGE`+`DU64`，大小≈内核占用 | 内核态页、崩溃进程内核栈 | `pslist` 部分可用 |
| 完整转储 | `PAGE`+`DU64`，大小≈RAM | 等价全镜像 | Vol3 全插件 |
| VMware 挂起 | `.vmem` + `.vmss` | `.vmem` 物理内存，`.vmss` 设备/CPU 状态 | Vol3 VMware 层 |
| hiberfil.sys | `hibr` + `PO_MEMORY_IMAGE` | 压缩后的全部物理内存 | 先解压再当全镜像 |

- `_DMP_HEADER64` 关键字段顺序：`Signature`(0x00)、`ValidDump`(0x04)、`MajorVersion`(0x08)、`MinorVersion`(0x0C)、`DirectoryTableBase`(0x10)、`PfnDataBase`(0x18)、`PsLoadedModuleList`(0x20)、`PsActiveProcessHead`(0x28)、`MachineImageType`(0x30)、`NumberProcessors`(0x34)、`BugCheckCode`(0x38)、`BugCheckParameter1..4`(0x40 起)。
- `DumpType` 字段在头尾部（不同版本位置有出入，32 位与 64 位头长度也不同），不要用固定偏移硬读，先用 `PAGE/DU64` 与文件大小交叉判断形态。
- 休眠文件：XNU 不涉及，Windows 侧是 `hibr` 块压缩（Xpress Huffman），解压后页帧与物理内存一一对应；BitLocker 开启时文件内容加密，需先 `manage-bde -unlock` 或拿到 FVEK。
- 判据：完整转储与裸内存的差别只在头 0x1000 字节左右，`windows.info` 两者都能读；若 `info` 报 DTB 为 0 但文件很大，多半是"转储头 + 不完整数据"的拼接产物。
- 判据：`.vmem` 单文件分析时 `memmap` 出现大量 0 页，补上 `.vmss` 后恢复，说明缺的是被换出/未捕获的页，不是分析错误。

## 攻击链与解题流程

### Step 1：识别镜像形态与可用范围

**目的**：先回答"这是全内存还是残片"，避免在小转储上硬跑 `pslist` 得出"没有进程"的错结论。
**命令**：`file mem.img; xxd -l 64 mem.img; python3 -c "import os;print(hex(os.path.getsize('mem.img')))"`
**失败分支**：开头是 `hibr` → 先解压（`hiberfil_to_raw` 或 Volatility2 的 hibernation 层）再分析；开头是 `PAGE` 且大小 256 KiB → 只做 bugcheck 与内核栈分析，转 Step 5 的"证据提取"改为读崩溃栈；无头且大小诡异 → 检查是否 `vmss` 或 `pagefile` 被误当内存镜像。

### Step 2：建立符号与 baseline

**目的**：拿到 Kernel Base、DTB、build 号与符号状态，后面所有插件都依赖这一步。
**命令**：`vol.py -f mem.img windows.info; vol.py -f mem.img --symbols ./symbols windows.info`
**失败分支**：`Unable to locate the kernel` → 用 `banners.Banners` 与 `strings -a | grep -m5 KDBG` 确认内核是否在镜像里；`Symbol table index file not found` → 从 `windows.info` 的 `NtBuildLab` 找对应 GUID，补 ISF 到 `--symbols`。

### Step 3：进程与线程全量盘点（三表交叉）

**目的**：得到"链表 / 池 / CID"三份名单，差额就是隐藏对象候选。
**命令**：`vol.py -f mem.img windows.pslist windows.pstree windows.psscan windows.cmdline windows.envars`
**失败分支**：`cmdline` 大部分为空 → 改看 `envars`（环境块常残留），再退到 `strings -el mem.img | grep -i "cmd.exe"`；`psscan` 输出为 0 → 池常量与该 build 不匹配，升级 Volatility3 或改用 Volatility2 对应 profile。

### Step 4：异常进程深挖与落盘

**目的**：把"可疑"变成"可读的 PE/shellcode 文件"，并定位其持久化方式。
**命令**：`vol.py -f mem.img windows.malfind --pid <PID>; vol.py -f mem.img windows.vadinfo --pid <PID>; vol.py -f mem.img windows.memmap --pid <PID> --dump; vol.py -f mem.img windows.dlllist --pid <PID>`
**失败分支**：dump 出来的"PE"头部无效 → 用 `vadinfo` 的 `Start VPN` 手工 `dd` 物理段再修补节表；`malfind` 全是 JIT 误报 → 加 `--dump` 后按熵与导入表过滤，或改用 `windows.handles` 看该进程是否持有可疑文件/注册表句柄。

### Step 5：证据提取与 flag 落地

**目的**：从内存里取凭据、注册表键、文件内容与时间线，闭环题目问题。
**命令**：`vol.py -f mem.img windows.hashdump; vol.py -f mem.img windows.lsadump; vol.py -f mem.img windows.registry.printkey --key "ControlSet001\Services\<name>"; vol.py -f mem.img windows.filescan | grep -i flag`
**失败分支**：`hashdump` 报找不到 hives → 用 `registry.hivelist` 拿 hive 虚拟地址再 `dumpfiles --virtaddr`；`filescan` 找不到目标文件 → 用 `strings -el` 直接搜 flag 形态（`flag{`、`CTF{`）在物理层碰运气，或从进程 dump 里搜。

## 常见变体与绕过

- **进程摘链（DKOM）**：把 `ActiveProcessLinks` 从链表摘掉；判据是 `psscan` 有该对象而 `pslist` 无，且对象字段（Type/Size/PID）自洽。
- **线程隐藏**：只摘 `ThreadListEntry` 不摘进程；判据是进程线程数与 `PspCidTable` 计数不符，或 `csrss` 里出现不属于任何进程的 CID。
- **进程空洞化**：合法宿主进程加载恶意映像；判据是主模块 VAD 路径正常但入口点字节与磁盘 PE 不一致，节区权限 RWX。
- **反射加载/手动映射**：不经过 `LoadLibrary`，模块链里没有；判据是 VAD 私有 RWX + 页首 `MZ`，`dlllist` 无记录。
- **PPID 伪造 + 时间戳篡改**：父进程 PID 指向无关进程、`CreateTime` 早于系统启动；判据是 `pstree` 里父子时间倒挂，或 `CreateTime` 早于 `windows.info` 的 boot time。
- **模块摘链 + inline hook**：`PsLoadedModuleList` 里没有该驱动/DLL，但 VAD 有映射、代码段被改；判据是 VAD image map 的 `FilePointer` 路径不在模块链，且 `TimeDateStamp` 与磁盘不一致。
- **PTE 重映射（Shadow Walker）**：同一 VA 在 `pslist`/`memmap` 与手工翻译下内容不同；判据是两次读取的字节不一致，且 DTB 一致。
- **令牌替换（DKOM 到 Token）**：进程 `Token` 指向 SYSTEM 令牌；判据是进程映像名与令牌的 `AuthenticationId`/`User SID` 不匹配，且 `CreateTime` 与登录会话对不上。
- **会话隔离隐藏**：恶意进程跑在 session 0；判据是 `pslist` 的 Session 列与用户交互会话不一致，且父进程是服务宿主。
- **转储不完整导致的"假隐藏"**：小/内核转储里用户态页缺失；判据是 `windows.info` 的 DumpType 与镜像大小，先确认形态再谈隐藏。
- **BitLocker/休眠加密**：`hiberfil.sys` 在加密卷上是密文；判据是解压后熵仍接近 8 且无 `PO_MEMORY_IMAGE` 有效字段，需要先解锁卷再取。

## 工具与脚本模板

- `vol.py -f <img> windows.info`：baseline，拿 Kernel Base/DTB/版本/符号状态，一切分析的前置。
- `vol.py -f <img> banners.Banners`：无符号时识别 OS banner 与版本。
- `vol.py -f <img> windows.pslist|psscan|pstree`：链表/池/树三视图，专门用于找摘链进程。
- `vol.py -f <img> windows.cmdline --pid N` / `windows.envars --pid N`：命令行与环境变量，PEB 被擦时互为备份。
- `vol.py -f <img> windows.dlllist --pid N`：模块装载记录（含 `LoadTime`），判断侧加载。
- `vol.py -f <img> windows.vadinfo --pid N`：VAD 区间、权限、来源文件，malfind 的"证据层"。
- `vol.py -f <img> windows.malfind --pid N --dump`：注入候选并落盘，`--dump` 直接产出可分析文件。
- `vol.py -f <img> windows.memmap --pid N --dump`：按页表导出进程线性内存，用于 carv 或重放。
- `vol.py -f <img> windows.handles --pid N`：句柄表，找被打开的文件/注册表键/互斥体。
- `vol.py -f <img> windows.netscan`：连接与监听端口，定位 C2 与横向移动。
- `vol.py -f <img> windows.registry.hivelist` / `printkey --key ...`：注册表 hive 与键值，找 Run/服务/IFEO 持久化。
- `vol.py -f <img> windows.hashdump|lsadump|cachedump`：SAM/LSA/缓存凭据，横向移动证据。
- `vol.py -f <img> windows.filescan` + `windows.dumpfiles --virtaddr 0x...`：从内存恢复文件内容。
- `strings -el <img> | grep -iE "flag\\{|CTF\\{"`：最后的兜底，UTF-16 字符串在物理层通常还在。

最小脚本（只依赖 python3 标准库）：从完整转储头取 DTB 与进程链头，再用 `_DMP_HEADER64` 校验形态。

```python
import struct, sys
d = open(sys.argv[1], "rb").read(0x100)
sig, valid = d[0:4], d[4:8]
maj, minor = struct.unpack("<II", d[8:16])
dtb, pfn_db, mods, procs = struct.unpack("<QQQQ", d[0x10:0x30])
machine, ncpu, bug = struct.unpack("<III", d[0x30:0x3C])
print("sig=%r valid=%r ver=%d.%d" % (sig, valid, maj, minor))
print("DTB=%#x PfnDataBase=%#x PsLoadedModuleList=%#x PsActiveProcessHead=%#x"
      % (dtb, pfn_db, mods, procs))
print("Machine=%#x CPUs=%d BugCheck=%#x" % (machine, ncpu, bug))
assert sig == b"PAGE" and valid in (b"DU64", b"DUMP", b"PAGEDUMP"[:4])
```

依赖：`python3`。要点是先 `xxd` 核对 `PAGE`/`DU64` 再跑，偏移在不同 major 版本可能微调，脚本只用于快速判型，正式分析仍交给 Volatility。

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `windows.info` 报找不到内核 | 拿到的是小转储或镜像被截断 | 先看文件大小与头，改做崩溃栈分析或向出题人要全镜像 |
| `pslist` 输出为空但 `psscan` 有 | 链表头被改/摘链，或符号只匹配结构不匹配链表 | 以 `psscan` 为基准，手工跟 `PsActiveProcessHead` 验证 |
| `symbols` 一直缺失 | GUID/age 与镜像 build 不匹配 | 用 `windows.info` 的 `NtBuildLab` 找对应 ISF，不要用近似版本 |
| `psscan` 出现大量明显假阳性 | 池常量不匹配或镜像含大量同类字符串 | 用 Type/Size/PID 三字段验收，跨版本换 Vol3 版本 |
| `malfind` 满屏 JIT | .NET/浏览器 JIT 页天然 PWX 私有 | 结合 `dlllist`、导入表、熵值过滤，不要只看权限 |
| `memmap` dump 大段 0 | 页未 Present（换出/未捕获） | 结合 pagefile/`vmem` 补页，或在报告中标注缺口 |
| `hashdump` 找不到 hive | 转储只含内核页，用户 hive 不在 | 改用 `registry.hivelist` + `dumpfiles`，或从磁盘镜像取 SAM |
| 时间线全乱 | 进程 `CreateTime` 被改/系统时钟回拨 | 用 `windows.info` 的 boot time 交叉，标注不可信时间 |

- 验证：`windows.info` 的 `Kernel Base` 处能读出 `MZ`+`PE\0\0` 且 `SizeOfImage` 合理，才算 KDBG 定位正确。
- 验证：`psscan` 与 `pslist` 的差集里，每个候选都能通过 `Type==3`、`Size` 合理、`PID%4==0` 三项，才算"真隐藏进程"而非误报。
- 验证：`malfind` 落盘的样本在 `file` 下被识别为 PE，且 `objdump -h` 能列出节表，才算"取到了完整映像"。
- 验证：`hashdump` 输出能通过 `impacket-secretsdump` 的格式校验（`user:rid:lm:nt:::`），才算取到可用哈希。
- 验证：手工页表翻译与 `memmap` 对同一 VA 的字节一致，才算页表未被篡改。

## 进阶方向

- 用 KDBG 的 `KiWaitNever`/`KiWaitAlways` 做"内核指纹"：把这两个常量与 build 号组成指纹库，用于符号缺失时反推版本。
- 构造 PTE 重映射实验：在 VM 中写一个只改 PTE 不改进程链的 rootkit，量化 `memmap` 与 `vadinfo` 的输出差异，形成检测规则。
- 量化 `psscan` 假阳性：统计不同 build 上 tag 命中数与被 Type/Size 过滤后的比例，给出"最小验收字段集"。
- 研究 `windows.cmdline` 的 PEB 依赖：构造 PEB 被擦的样本，比较 `envars`、`conhost` 缓冲、UTF-16 物理扫描三种兜底的召回率。
- 把 `.vmss` 纳入分析：验证补上 `.vmss` 后 `memmap` 空洞减少的比例，给出"只给 vmem 时哪些插件不可信"的清单。
- 对 hiberfil 的 Xpress Huffman 解压做独立实现，验证解压后页帧与 `windows.info` 的 DTB 是否能互相印证。
- 研究 Volatility3 的 ISF 生成链（pdb → json），尝试为自定义 build 生成符号并验证插件可用性。

## 参考来源

- Volatility3 官方文档：https://volatility3.readthedocs.io/（访问于 2026-12-13）
- Volatility3 源码仓库：https://github.com/volatilityfoundation/volatility3（访问于 2026-12-13）
- Volatility Foundation 符号包（Windows ISF）：https://downloads.volatilityfoundation.org/volatility3/symbols/windows.zip（访问于 2026-12-13）
- Microsoft 内核模式转储文件说明：https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/kernel-mode-dump-files（访问于 2026-12-13）
- Microsoft 公共符号服务器（msdl.microsoft.com/download/symbols，未附链接）
- LiME（Linux 内存采集，用于对比采集格式）：https://github.com/504ensicsLabs/LiME（访问于 2026-12-13）
- WinPmem（Windows 内存采集）：https://github.com/Velocidex/WinPmem（访问于 2026-12-13）
- "The Art of Memory Forensics"（Ligh/Casey/Levy/Walters，2014，方法论与结构偏移参考）
- "Windows Internals, 7th Edition"（Russinovich 等，EPROCESS/VAD/分页语义参考）
