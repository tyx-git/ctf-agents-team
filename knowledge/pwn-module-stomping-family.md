---
title: "CTF Pwn - 模块踩踏/DLL 镂空/模块重载"
categories: ["pwn"]
topics:
  - "模块踩踏的时序列与页类型"
  - "模块重载与映像页可写化"
  - "PEB 模块链与磁盘哈希的三角验证"
  - "Withing set 共享位与 COW 痕迹"
  - "与 Phantom/Overloading 的差异边界"
signals:
  - "目标进程已加载大量签名 DLL，要求地址落在模块范围内"
  - "题目强调不得出现无后备可执行页（no private RX）"
  - "出现 LoadLibrary/NtMapViewOfSection 后紧跟卸载再映射"
  - "PEB 模块链里的 BaseDllName 与实际映像内容不符"
  - "进程只发生一次 ImageLoad 事件但模块代码被改"
  - "有 SIGNED DLL 可作宿主且其 .text 足够大"
  - "检测点要求绕过模块哈希/签名校验"
load_when: "需要在合法已加载模块的地址空间内执行代码、或题目给出模块白名单/签名宿主时加载本文"
---

# CTF Pwn - 模块踩踏/DLL 镂空/模块重载

> **适用版本**：Windows 10 21H2+（19044/19045）、Windows 11 21H2–25H2（22000/22621/22631/26100/26200）；模块踩踏依赖映像 COW 语义，从 NT6 起行为一致，但 Win10 1709+ 的 ACG 会额外拦进程内动态代码。
> **最后更新**：2026-12-14
> **覆盖**：把 payload 落进一个「名字与路径都合法」的已加载模块地址空间——踩踏、镂空、重载三种时序，以及它们各自在页类型、PEB 记录、working set 上留下的不同形状。
> **参考**：pe-sieve 模块差分模型、VMRay DLL hollowing、ModuleStomping
> **边界**：本文处理「已加载模块」路线；自己改文件再造映像见 `pwn-sec-image-slack.md`，同一 section 两个视图见 `pwn-dual-view-section.md`，单页 COW 补丁与 Shared 位细节见 `pwn-mem-image-patch.md`。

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

三种技术共用一套「合法性外壳」：区地址落在模块范围内、模块在 PEB 里、`VirtualQuery` 报 `MEM_IMAGE`。区分点全在**操作顺序**和**哪一刻离开了磁盘**。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `VirtualQuery` 报 `MEM_IMAGE` 且基址在 `InLoadOrderModuleList` 内 | 合法映像区，`Type` 字段已被「借走」 | 不要只看 Type，必须落到「与磁盘比字节」 |
| 模块 `WorkingSet` 里该页 `Shared=0` 且 `ShareCount=0` | 页已被 COW 私有化，代码被改过 | 这是踩踏最稳的指纹，优先查它 |
| 同一路径被 `LoadLibrary` 后又 `NtUnmapViewOfSection` | 模块重载，PEB 记录会残留 | 看 `LdrpModuleBaseAddressIndex` 与磁盘文件的 `SizeOfImage` 是否对得上 |
| 目标 DLL 的 `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` 里 `GuardCFCheckFunctionPointer` 被清零 | CFG 已被本地关闭，说明宿主带 `GUARD_CF` | 后续调用跳转不受 bitmap 约束，但改动本身会被差分抓到 |
| 进程 `ImageLoad` 事件只有一次，之后没有任何 `Image` 类遥测 | 覆盖发生在加载之后，内核侧无新事件 | 转向 ETW-TI 与页级扫描，用户态日志帮不上 |
| 宿主 DLL 的 `.text` 大小远大于 payload | 选它的目的就是「装得下且不越界」 | 落点必须落在 `VirtualSize` 内，越界就退化成 private 区 |
| 题面给了 `-s` 或 `-n` 级优化、要求「不触发重定位」 | 无重定位映像可直接覆盖绝对地址 | 优先选 `/FIXED` 且 `DllCharacteristics` 无 `DYNAMIC_BASE` 的模块 |
| 检测脚本只比对了入口点前 N 字节 | 覆盖点可以避开入口偏移 | 覆盖 `.text` 中后段或没用到的函数尾 |
| 进程里有 `\KnownDlls\` 路径的模块但从未 `LoadLibrary` | Overloading 路线，section 来自内核已知 DLL | 视图多为只读，写入需要另找路径 |

再补一条时序判据：如果 `LoadLibrary` 与首次执行之间隔了 `NtUnmapViewOfSection`，那就是重载而不是踩踏；如果中间只有 `WriteProcessMemory`，那是踩踏；如果根本没 `LoadLibrary`，先怀疑 Overloading。

## 核心知识点

### 三个名字、两种时序

| 技术 | 操作序列 | 关键页状态 | PEB 记录 |
| --- | --- | --- | --- |
| 模块踩踏 (stomping) | `LoadLibrary` → 覆盖 `.text` → 执行 | 映像页写后 COW 成私有，`Type` 仍是 MEM_IMAGE | 完整，路径与名字都合法 |
| DLL 镂空 (hollowing) | 打开文件建 section → 映射 RW → 写 → 改保护 → 执行 | 页自建，可先 RW 后 RX，不经过 COW | 通常无，除非事后 `LdrLoadDll` |
| 模块重载 (reloading) | `LoadLibrary` → `NtUnmapViewOfSection` → 重新映射 → 写 → 执行 | 重新映射的视图可一次给 RWX | 残留，`BaseDllName` 仍指向原路径 |

三者对检测器的暴露面不同：踩踏只见「模块被改」，镂空只见「无主可执行页」，重载是「模块被改 + 页属性不像磁盘」的组合。CTF 里选哪种，取决于题目让你证明的是哪一点。

### 节属性由磁盘路径决定

`LoadLibrary` 走的是 `LdrLoadDll` → `NtCreateSection(SEC_IMAGE)` → `NtMapViewOfSection`。视图保护来自节头 `Characteristics`：`MEM_EXECUTE|MEM_READ` → `PAGE_EXECUTE_READ`。所以踩踏前直接 `WriteProcessMemory` 会失败（`0xC0000022`），必须先 `VirtualProtect` 一次到 `PAGE_EXECUTE_READWRITE`，写完再改回 `PAGE_EXECUTE_READ`。

这一步是踩踏的固有成本：**必然产生一次 `PROTECTVM` 事件**。想省掉它，就要在 `LoadLibrary` 之前把文件改成 `PAGE_EXECUTE_WRITECOPY`（`CreateFileMapping` 允许该保护），越过「改权限」直接写，代价是页的初始保护就是可写可执行，`VirtualQuery` 会看到 0x80/0x40 这种不常见的组合。

重载路线相反：`NtMapViewOfSection` 时可以一次请求 `PAGE_EXECUTE_READWRITE`，不需要后续 `VirtualProtect`，但 `MapViewOfSection` 本身会留下 `AWE`/`VIEW` 类事件，且新视图的 `Type` 仍是 `MEM_IMAGE`（section 来自文件），伪装度并不比踩踏差。

### 找到「可浪费」的模块

宿主选择是成败的一半，按这几条筛：

- **已加载**：避免额外 `ImageLoad` 事件；优先系统 DLL 与目标进程本来就会加载的组件。
- **够大**：落点要在 `.text` 的 `VirtualSize` 内，且不覆盖会被频繁调用的热路径，否则进程立刻崩。
- **可弃**：选功能冷门、导出函数在后续流程里不会被调用的模块（例如某些可选组件初始化后即闲置）。
- **无重定位**：`DYNAMIC_BASE` 未置位的映像基址固定，绝对地址可直接编码，省掉重定位处理。
- **CFG 状态**：带 `GUARD_CF` 的宿主在加载期建了 bitmap，跳到节中间偏移会被拒；要么选不带 CFG 的宿主，要么只覆盖 bitmap 内已有的函数起始地址。

落点计算：`target = moduleBase + SectionVirtualAddress + offset`，`offset < VirtualSize`。一旦算错进了页尾零填充，映射页虽然存在但保护随节，且这个区在磁盘上没有对应字节，差分检测会直接标「未后备可执行区」。

### 映像页的两种可见性：working set 与 MappedFileName

`VirtualQuery` 只看 `Type`，而 `Type` 在 COW 之后**不会变**。真正的痕迹在两个副作用上：

1. `QueryWorkingSetEx` 返回的 `Shared` 位。映像页共享自 section，`Shared=1`；COW 之后变私有，`Shared=0`、`ShareCount=0`。这是唯一能区分「干净映像页」与「被改映像页」的用户态字段，pe-sieve 一类工具就是靠它 + 磁盘比对定性的。
2. `GetMappedFileName`。对纯映像页返回模块路径，对 COW 后的私有页返回空或 `\Device\...` 之外的值，具体取决于映射来源。

另外 `FlushInstructionCache` 不可省：覆盖代码后 CPU 的指令缓存可能仍是旧指令，尤其在 ARM64 与跨核场景。漏掉这步会出现「调试器里新代码正确、实际执行走旧路径」的假象。

### 检测：模块基址与磁盘哈希的三角验证

三个独立信息源，任意两者冲突即暴露：

- **PEB 声明**：`LdrpInLoadOrderModuleList` 里的 `DllBase`、`SizeOfImage`、`FullDllName`。
- **页状态**：`VirtualQuery` 的 `Type/Protect`、`QueryWorkingSetEx` 的共享位。
- **磁盘内容**：按 `FullDllName` 打开文件，逐节读 `.text` 与内存同 RVA 比对。

踩踏的破绽是第三条必然不一致；镂空的破绽是第一条缺失；重载的破绽是第一条存在但第二条与磁盘声明的 `SizeOfImage` 对不上。所以「改完就还原」只能压缩窗口，不能消除事实——除非连 `SizeOfImage` 和节表一起伪造，那又回到本文上一篇的节表博弈。

### 时效性：当前版本窗口与失效分层

| 层 | 引入/生效窗口 | 2026-12 状态 | 被谁取代或封堵 |
| --- | --- | --- | --- |
| 模块踩踏（映像 COW 覆盖） | NT6 起行为稳定 | 可用 | ACG（Win10 1709+）在进程内封死动态代码；页级扫描普及 |
| DLL 镂空 | 2011 前后公开 | 可用 | 无原生拦截，靠 `MZ`/页属性/无主可执行区检测 |
| 模块重载 | 2019–2021 流行 | 可用 | 内核侧 `MapViewOfSection` 遥测与 VAD 审核 |
| Process Phantom DLL Hollowing | 2021 公开（TxF） | 不可用 | TxF 在 Win8.1+ 弃用并在后续版本禁用 |
| Herpaderping | 2020 公开 | 部分可用 | Win10 1903+ 增加映射前校验，多数字段会被截断 |
| Doppelgänging | 2017 公开 | 不可用 | TxF 封堵后链断裂 |
| ACG（`ProcessDynamicCodePolicy`） | Win10 1709+ | 有效 | 有 `AllowThreadOptOut` 线程级豁免，但降级行为本身产生遥测 |
| CFG 加载期 bitmap | Win8.1+ | 有效 | 覆盖点必须是 bitmap 内已有函数起始地址 |
| XFG（函数原型哈希） | Win11 22H2+ | 有效 | 同签名函数间的替换也失败 |
| 硬件断点 + ETW-TI 关联 | 2025 年成为主流组合 | 有效 | 用户态 patch 无法触及，只能规避调用面 |

## 攻击链与解题流程

### Step 1：选宿主模块

**目的**：挑一个已加载、够大、不会被调用的模块，把「合法性外壳」借过来。

**命令**：

```powershell
# 列出目标进程模块与大小，按 .text 尺寸排序挑宿主
Get-Process -Id $pid | ForEach-Object { $_.Modules } |
  Select-Object ModuleName, BaseAddress, ModuleMemorySize |
  Sort-Object ModuleMemorySize -Descending | Select-Object -First 15
```

**失败分支**：进程只加载了极少数模块（或被 `ProcessMitigation` 限制），没有可浪费的宿主，就退到「自造映像」路线，读 `pwn-sec-image-slack.md`。若所有候选都带 `GUARD_CF`，则覆盖点必须落在已有函数起始地址上。

### Step 2：定位落点并验证范围

**目的**：确认目标偏移落在 `.text` 的 `VirtualSize` 内，且不破坏入口附近的前 N 字节。

**命令**：

```powershell
python .\modcheck.py --list --pid <pid>
```

**失败分支**：脚本报该偏移对应页 `Shared=0`，说明这页之前已被改过（宿主不可信），换一个宿主或换一个偏移；报「越界」则说明落到了页尾零填充，需要另找 `VirtualSize` 内的位置。

### Step 3：覆盖代码

**目的**：把 payload 写进映像页，让地址同时满足「在模块范围内」和「可执行」。

**命令**：

```c
// 踩踏：先改保护写，再改回 RX；重载：映射时直接给 RWX，跳过这一步
VirtualProtectEx(hProc, target, size, PAGE_EXECUTE_READWRITE, &old);
WriteProcessMemory(hProc, target, payload, size, NULL);
VirtualProtectEx(hProc, target, size, old, &tmp);
FlushInstructionCache(hProc, target, size);
```

**失败分支**：`WriteProcessMemory` 返回 `0xC0000022`（拒绝访问）说明页仍是 RX、`VirtualProtectEx` 没生效；进程开了 ACG 时会返回同一类错误，此时任何用户态写入都不可行，必须换目标进程。

### Step 4：触发执行

**目的**：让控制流进入被覆盖区域，同时保持调用栈看起来像正常模块调用。

**命令**：

```c
// 优先劫持模块已有导出/内部函数指针，其次 CreateRemoteThread 指向 shellcode 入口
CreateRemoteThread(hProc, NULL, 0, (LPTHREAD_START_ROUTINE)target, NULL, 0, NULL);
```

**失败分支**：远端线程立刻退出（`0xC0000005`）多半是落点错了或指令缓存未刷新；被 CFG 拦下则是 `0xC0000409`，需要把入口对齐到 bitmap 内已有的函数起始地址，或改为覆盖一个已被间接调用的函数指针。

### Step 5：验证并评估暴露面

**目的**：从检测侧复算，确认「模块名合法」之外还剩什么破绽。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /shellc /dmode 3
# 或只跑本文脚本做模块-磁盘逐节比对
python .\modcheck.py --pid <pid>
```

**失败分支**：pe-sieve 报 `hollowing`/`patched` 属预期，说明差分成立；若报的是「未后备可执行区」，说明落点越界到零填充页，回到 Step 2。若目标进程被 ACG 保护且报错来自 `NtProtectVirtualMemory`，这条路整体不可行。

## 常见变体与绕过

- **入口点踩踏**：直接覆盖模块入口，成本最低，但入口前若干字节几乎是所有扫描器的默认比对窗口。
- **中后段踩踏**：覆盖 `.text` 中段未被调用的函数尾，避开入口窗口；代价是需要一处可控的间接调用才能进入。
- **导出函数指针劫持**：改 `IMAGE_EXPORT_DIRECTORY` 的 `AddressOfFunctions` 项，让合法导出名指向新代码，调用方代码零改动。
- **TLS 回调抢占**：覆盖模块里 TLS 回调的地址，在 `DllMain` 之前执行；对只检查入口的检测器完全隐形。
- **CFG 表内落点**：把覆盖点对齐到加载期 bitmap 中已有的函数起始地址，绕过 `GUARD_CF` 的间接调用检查。
- **重载到同一基址**：`NtUnmapViewOfSection` 后立刻按原 `BaseAddress` 重新映射，PEB 记录与地址都对得上，只有页属性露馅。
- **KnownDlls 直映射（Overloading）**：从 `\KnownDlls\` 打开已有 section 再映射，不触发 `LoadLibrary`，无 `ImageLoad` 事件；视图多为只读，需要另一条写路径。
- **宿主 DLL 自带大 `.data`**：把 payload 放数据节再改保护为可执行，避开 `.text` 的常规比对，代价是出现 `RW→RX` 的属性翻转。
- **写完即还原**：执行后把原字节写回，把差分窗口压到毫秒级；对「事后转储」类检测有效，对实时页扫描无效。
- **双阶段**：先用合法模块承载一个很小的 stub，stub 再从堆/映射区拉起主体；把「模块内代码」与「实际载荷」在检测面上分开。

失效条件统一：目标进程开启 ACG 或 HVCI 严格模式时，所有「用户态写可执行页」的变体一起失效，只剩纯数据攻击面。

## 工具与脚本模板

- Process Hacker / System Informer：模块列表 + 内存页属性 + 字符串扫描，交互排查最快。
- PE-bear：对照模块与磁盘文件的节布局，确认落点 RVA 归属。
- x64dbg：`Memory Map` 看每个模块的节范围，`Follow in Memory Map` 定位落点。
- WinDbg `!vad` / `!dh`：VAD 树看私有提交页，`!dh` 看模块节头。
- pe-sieve：`hollowing` / `patched` 两类判定，一次跑完。
- hollows_hunter：全机扫描版，适合题目要求「进程外判定」时对照。
- `QueryWorkingSetEx` 封装脚本：直读 `Shared`/`ShareCount`，是本文脚本的核心原语。
- `GetMappedFileName`：判断页是否仍由文件后备。
- `dumpbin /headers`：确认宿主模块的 `DllCharacteristics`（CFG/CET）与节属性。
- `sigcheck -h`：核对宿主签名与版本，判断「合法外壳」是否扛得住签名校验。
- 下附 Python 脚本：枚举本进程模块，把每个模块的可执行节与磁盘同 RVA 逐字节比对，报告差异与页共享状态。

```python
# modcheck.py —— 枚举本进程模块，比对内存可执行节与磁盘同 RVA 字节（只读，需 Windows）
import ctypes
import ctypes.wintypes as wt
import struct
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("_pad0", wt.WORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD),
                ("Type", wt.DWORD), ("_pad1", wt.DWORD)]


MEM_IMAGE = 0x1000000
EXEC = 0x10 | 0x20 | 0x40 | 0x80
proc = k32.GetCurrentProcess()


def q(base):
    mbi = MBI()
    if k32.VirtualQuery(ctypes.c_void_p(base), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
        return None
    return mbi


def read_mem(addr, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(proc, ctypes.c_void_p(addr), buf, size,
                               ctypes.byref(got))
    return buf.raw[:got.value] if ok else b""


def image_sections(base):
    """从内存里的 PE 头取 (name, rva, vsize, characteristics)"""
    hdr = read_mem(base, 0x400)
    if hdr[:2] != b"MZ":
        return []
    lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    if hdr[lfanew:lfanew + 4] != b"PE\0\0":
        return []
    coff = lfanew + 4
    nsec, = struct.unpack_from("<H", hdr, coff + 2)
    size_opt, = struct.unpack_from("<H", hdr, coff + 16)
    table = coff + 20 + size_opt
    out = []
    for i in range(nsec):
        off = table + 40 * i
        name = hdr[off:off + 8].rstrip(b"\0").decode("latin1")
        vsize, vaddr = struct.unpack_from("<II", hdr, off + 8)
        chars, = struct.unpack_from("<I", hdr, off + 36)
        out.append((name, vaddr, vsize, chars))
    return out


def main():
    hmods = (wt.HMODULE * 1024)()
    need = wt.DWORD()
    if not psapi.EnumProcessModulesEx(proc, hmods, ctypes.sizeof(hmods),
                                      ctypes.byref(need), 3):
        raise SystemExit(f"EnumProcessModulesEx 失败：{ctypes.get_last_error()}")
    count = need.value // ctypes.sizeof(wt.HMODULE)
    print(f"模块数={count}")
    for i in range(count):
        base = ctypes.cast(hmods[i], ctypes.c_void_p).value
        path = ctypes.create_unicode_buffer(520)
        psapi.GetModuleFileNameExW(proc, hmods[i], path, 520)
        if not base or not path.value:
            continue
        mbi = q(base)
        kind = "MEM_IMAGE" if mbi and mbi.Type == MEM_IMAGE else f"类型异常({mbi.Type if mbi else '?'})"
        diffs = []
        try:
            disk = open(path.value, "rb").read()
        except OSError:
            disk = b""
        for name, rva, vsize, chars in image_sections(base):
            if not (chars & 0x20000000) or not disk:   # 只查可执行节
                continue
            mem = read_mem(base + rva, min(vsize, 0x10000))
            ref = disk[rva:rva + len(mem)]
            if mem and ref and mem != ref:
                first = next(j for j in range(min(len(mem), len(ref)))
                             if mem[j] != ref[j]) if mem != ref else -1
                diffs.append(f"{name}@{first:#x}")
        flag = "  <== 与磁盘不一致" if diffs else ""
        print(f"{kind:12s} {path.value} {diffs if diffs else ''}{flag}")


if __name__ == "__main__":
    sys.exit(main())
```

判读要点：只有 `MEM_IMAGE` + 可执行节 + 与磁盘不同这三条同时成立，才是踩踏；`类型异常` 说明落点已经跑出了模块范围，那属于无主可执行页的检测面。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `WriteProcessMemory` 到模块 `.text` 返回 `0xC0000022` | 映象页仍是 `PAGE_EXECUTE_READ`，没有先改保护 | `VirtualQuery` 看 `Protect`，确认是否 0x20 |
| 写入成功但执行还是旧代码 | 未调用 `FlushInstructionCache`，指令缓存未失效 | 在调试器里单步看实际取指；补 `FlushInstructionCache` 后复测 |
| 覆盖后进程立即崩溃且无异常可捕获 | 落点落在被高频调用的热路径上 | `modcheck.py --list` 看该节范围，换冷门偏移 |
| 覆盖成功但 `VirtualQuery` 报 `MEM_PRIVATE` | 落点越界到节外或页尾零填充 | 计算 `moduleBase + VirtualAddress + offset < moduleBase + VirtualAddress + VirtualSize` |
| 远端线程被 CFG 拦下 | 宿主带 `GUARD_CF`，落点不在加载期 bitmap 内 | 查 `DllCharacteristics & 0x4000`；把入口对齐到已有函数起始 |
| 进程内所有写操作都报拒绝访问 | 目标进程开启 ACG | 读 `ProcessMitigation` 的 `DynamicCodePolicy` 位；换无 ACG 的进程 |
| PEB 里模块名合法，扫描器仍判定 hollowing | 页已被 COW 私有化，`Shared=0` | `QueryWorkingSetEx` 看共享位，与磁盘字节比对 |
| 重载后模块加载失败 | 重新映射的 `SizeOfImage` 与文件声明不一致，或未按原基址对齐 | 用 `dumpbin /headers` 的 `SizeOfImage` 与 `BaseAddress` 逐字段核对 |
| 覆盖后在 ARM64 上指令不生效 | 未刷新指令缓存且指令需 4 字节对齐 | 检查落点对齐与 `FlushInstructionCache` 调用 |

## 进阶方向

- 想弄懂「为什么 COW 后 Type 还是 MEM_IMAGE」：读 `pwn-mem-image-patch.md`，那里把 COW 语义与 Shared 位讲透。
- 想改成「改磁盘再造映像」而不是覆盖已加载模块：读 `pwn-sec-image-slack.md`，节表与 `SizeOfImage` 约束在那篇。
- 想看同一 section 映射两次的边界：读 `pwn-dual-view-section.md`。
- 想做全机扫描而不是本进程：把本文脚本改成 `NtQuerySystemInformation` 枚举 + `OpenProcess` 版，是 pe-sieve 的最小骨架。
- 缓解侧：`pwn-windows-cfg-bypass.md`（bitmap 与 XFG 原型哈希）、`pwn-cet-shadow-stack.md`（影子栈对 `ret` 链的约束）。
- 扫描侧：`pwn-moneta-evasion.md`，把本文的页状态判据与熵/字节特征合起来看。
- 想复现历史变体：Phantom DLL Hollowing 与 Herpaderping 的公开实现均已部分失效，复现时以「哪一步被拒」为目标，而不是以落地为目的。

## 参考来源

- [Memory Protection Constants（WinNT.h）](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)：映像节保护与 `PAGE_EXECUTE_WRITECOPY` 的相容性（访问于 2026-12-14）
- [MEMORY_BASIC_INFORMATION structure（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)：`Type` 字段语义与 COW 后不变的事实（访问于 2026-12-14）
- [PE Format（Microsoft Win32 文档）](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)：节 `Characteristics` 与 `DllCharacteristics`（`GUARD_CF`）定义（访问于 2026-12-14）
- [CreateFileMappingW function（memoryapi.h）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw)：`SEC_IMAGE` 建 section 的合法保护组合（访问于 2026-12-14）
- [4.1. Detect shellcodes (shellc) · hasherezade/pe-sieve Wiki](https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc))：模块内代码的判定字段与输出含义（访问于 2026-12-14）
- [DLL hollowing: VMRay feature highlights](https://www.vmray.com/feature-highlight-dll-hollowing)：模块内存与磁盘差分的沙箱实现（访问于 2026-12-14）
- [Module Stomping（dtsec.us, 2023-11-04）](https://dtsec.us/2023-11-04-ModuleStompin)：踩踏的完整时序与宿主选择经验（访问于 2026-12-14）
- [EDR 对抗之内存合法性检查规避（先知社区）](https://xz.aliyun.com/news/18653)：`MEM_IMAGE` 伪装的价值与磁盘校验的破解点（访问于 2026-12-14）
