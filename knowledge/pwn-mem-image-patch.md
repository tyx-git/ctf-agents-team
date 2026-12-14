---
title: "CTF Pwn - MEM_IMAGE 伪装与 .text 补丁"
categories: ["pwn"]
topics:
  - "文件后备映像与代码页 COW"
  - "VirtualProtect 与页属性的可见代价"
  - "躲 private RX 特征的边界"
  - "共享位与映像页 hash 检测"
  - "等长替换与热补丁区"
signals:
  - "题目要求在无私有可执行页的前提下修改代码"
  - "出现 VirtualProtect 到 PAGE_EXECUTE_READWRITE 的痕迹"
  - "扫描结果里 private RX 区被列为告警"
  - "需要改一个函数返回值或跳过一处校验"
  - "目标函数只有 5 字节空间、不够放跳转"
  - "检测点比对映像页 hash 与磁盘文件"
  - "进程开启了 ACG 或 CFG"
load_when: "需要在不新增私有可执行页、保持 MEM_IMAGE 型的前提下对已映射代码做最小改动时加载本文"
---

# CTF Pwn - MEM_IMAGE 伪装与 .text 补丁

> **适用版本**：Windows 10 21H1+（19043/19044/19045）、Windows 11 21H2–25H2（22000/22621/22631/26100/26200）、Server 2022/2025；COW 语义自 NT6 稳定，`QueryWorkingSetEx` 的共享位字段自 Win8.1 起布局固定。
> **最后更新**：2026-12-14
> **覆盖**：在已由文件后备的映像页上做少量字节替换（含原地等长改、热补丁区、IAT 指针改），以及每一步在页属性、共享位、映像 hash 上留下的代价。
> **参考**：Memory Protection Constants、pe-sieve 差分模型、ETW-TI 硬件断点
> **边界**：本文只做「已映射代码页上的小改动」；整节替换与新造映像见 `pwn-sec-image-slack.md`，宿主模块选择与重载时序见 `pwn-module-stomping-family.md`，双视图别名见 `pwn-dual-view-section.md`。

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

「MEM_IMAGE 伪装」听起来像一句话，实际是三个可独立取舍的决定：**改哪里**（代码页 / 指针表 / 数据）、**怎么改**（原地替换 / 跳板）、**要不要动保护**。三个决定组合出完全不同的检测面。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 题目强调「不得出现 private RX 区」 | 扫描器只看页类型与提交来源，不看内容 | 允许改映像页，但绝不能 `VirtualAlloc` 新页 |
| 目标页 `Protect` 已是 `0x04`（`PAGE_READWRITE`） | 落在 `.data`/`.rdata` 节，写它无需改保护 | 优先打指针表（IAT/EAT/vtable）而不是代码 |
| 目标函数头只有 5 字节可用空间 | 放不下 12 字节绝对跳转 | 用相对 `jmp rel32`（5 字节）或改热补丁区 |
| 改动后 `QueryWorkingSetEx` 的 `Shared` 变 0 | 页已被 COW 私有化，映像身份只剩 `Type` | 判断检测器是否读共享位，再决定是否需要还原 |
| 进程内有 `PAGE_EXECUTE_WRITECOPY`(0x80) 的映像页 | 有人预先改了节属性以省掉 `VirtualProtect` | 这种页写入不触发保护变更事件，但初始保护本身异常 |
| 扫描报告只给出「模块与磁盘 hash 不一致」 | 检测深度停在节级比对 | 改完后是否还原决定窗口大小 |
| 题目给的是导出函数校验、无内存扫描 | 只需语义正确 | 直接改返回值，改动面压到 1–2 字节 |
| 题面给了内存 dump，且某节与磁盘只差 3–5 字节 | 典型补丁型 hook 形状（`jmp rel32` 或条件跳转翻转） | 定位差异偏移，反汇编该处反推被改指令 |

一条硬判据：**只要出现过一次 `PROTECTVM`，无论之后怎么还原，事件都已经产生**。所以要真正「零保护变更」，必须要么预先用 `PAGE_EXECUTE_WRITECOPY` 建映像，要么只改本来就可写的页。

## 核心知识点

### 补丁的三条落点与各自的页属性代价

| 落点 | 典型节 | 初始保护 | 需要改保护吗 | 副作用 |
| --- | --- | --- | --- | --- |
| 代码字节（原地等长替换） | `.text` | `PAGE_EXECUTE_READ` (0x20) | 是 | 一次 `PROTECTVM` + 页 COW |
| 代码字节（跳板到别处） | `.text` | 同上 | 是 | 同上，且新增一处跳转目标 |
| 函数指针表 | `.rdata` / `.data` | `PAGE_READONLY` (0x02) / `PAGE_READWRITE` (0x04) | 看节属性 | 不改代码页，熵与字节分布几乎不变 |
| 全局变量/标志位 | `.data` | `PAGE_READWRITE` | 否 | 完全无保护变更，`Type` 仍是 MEM_IMAGE |
| 导入表项（IAT） | `.rdata` | 通常 `PAGE_READONLY` | 是（写一次） | 只影响该模块的调用，不改任何代码 |

CTF 里最容易被忽略的是第四、五行：改 `.data` 里的开关、改 IAT 指针，都能实现「逻辑绕过」而完全不碰可执行页。检测器如果只盯 private RX，这类改动从页属性上完全不可见，只在与磁盘逐字节比对时才暴露。

### COW 语义：写下去到底发生了什么

映像页由 section 后备。写一个只读的映像页时，内存管理器分配一个私有物理页、把原内容拷过来、改页表指向新页——这就是 COW。写完之后：

- 虚拟地址不变，`VirtualQuery` 的 `Type` 仍是 `MEM_IMAGE`，`AllocationBase` 仍是模块基址。
- 物理页变成进程私有，`QueryWorkingSetEx` 的 `Shared` 位从 1 变 0、`ShareCount` 归 0。
- 磁盘文件一个字节都没变，所以「内存 vs 磁盘」比对必然不一致。

如果 section 是以 `PAGE_EXECUTE_WRITECOPY`(0x80) 建的，页初始保护就是 0x80，第一次写同样触发 COW，但**内存管理器按文档会把私有页标为 `PAGE_EXECUTE_READWRITE`**——也就是页在写完之后成了 RWX。这解释了为什么「不改保护的写入」并不免费：它把页属性从可疑的「RX + 私有」换成了更可疑的「RWX」。

### 保护属性与页表：改的是 PTE 还是 VAD

`VirtualProtect` 改的是 VAD 里该区域的保护描述，并让相关 PTE 失效后重建。它有两个观察点：

1. `NtProtectVirtualMemory` 是内核导出的系统调用，可以被内核回调与 ETW-TI 捕获——这就是 `PROTECTVM` 事件的来源。
2. 保护变更会让该页的 PTE 重写，`QueryWorkingSetEx` 返回的 `Win32Protection` 字段随之改变，事后能看出「这页曾经是 RXW」。

对比之下，`NtMapViewOfSection` 时一次给 `PAGE_EXECUTE_READWRITE` 不产生 `PROTECTVM`，但会产生映射事件，且页从一开始就是 RWX。想同时避开两者，只剩「只写本来就可写的页」与「`PAGE_EXECUTE_WRITECOPY` 预置」两条路。

### 躲 private RX 特征的边界

private RX 的定义是：`Type == MEM_PRIVATE` 且 `Protect` 含执行位。它是最经典的无主代码判据，成因是 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 后写完再改成 `PAGE_EXECUTE_READ`。踩踏与补丁路线之所以被拿来做免杀，就是因为它们不产生这种页。

但边界很清楚：

- **静态扫描器**只看页类型时，改映像页确实隐形。
- **差分扫描器**（pe-sieve / HollowsHunter）会把模块内存与磁盘逐节比对，改动必然暴露；它的判定字段里 `patched` 与 `hollowing` 就是为此设计的。
- **共享位扫描器**只看 `Shared=0` 的映像页，比差分轻量，也能抓到。
- **映像 hash 扫描器**对每个模块算运行时的节 hash 与已知清单比对，等价于差分。
- **硬件断点 + ETW-TI**：把执行断点下在目标函数上，命中即记录，与页属性无关；这类检测在 2025 年成为主流组合，用户态补丁无法触及。

所以「MEM_IMAGE 伪装」真实的上限是：**躲开只看页类型的检测，躲不开任何做过内容比对的检测**。CTF 题目若把「无 private RX」写进验收条件，通常意味着检测器只到页类型这一层。

### 检测：Shared 位、映像页 hash、时序

三种深度递进的检测，成本依次上升：

- 页级：`VirtualQuery` 找 `MEM_IMAGE` 且保护含 R 但无 X 的映像页中的异常值；`QueryWorkingSetEx` 找 `Shared=0` 的映像页。
- 节级：按节表读内存与磁盘同 RVA 比对，差异数超过阈值即判定被改。
- 页哈希级：对每个映像页算 hash 并与同版本系统文件的已知 hash 表比对（微软符号/补丁库可做参考），能抓到「节表被改小以隐藏尾部」的伪造。

时序上还有一层：补丁通常在目标函数被调用之前落，如果检测点设在「模块加载后、业务代码执行前」的窗口里，任何写操作都还没发生，此时扫描干净——但 `PROTECTVM` 事件与随后的一模一样。

### 时效性：当前版本窗口与失效分层

| 层 | 引入/生效窗口 | 2026-12 状态 | 被谁取代或封堵 |
| --- | --- | --- | --- |
| 映像页 COW 写只读代码页 | NT6 起 | 可用 | 需先 `VirtualProtect`，产生 `PROTECTVM` 事件 |
| `PAGE_EXECUTE_WRITECOPY` 预置 | NT6 起，`CreateFileMapping` 明确支持 | 可用 | 免 `PROTECTVM`，但页写后变 RWX，共享位归零 |
| 改 `.data` 标志/返回值 | 与映像映射同期 | 可用 | 页属性无变化，只与磁盘内容比对才暴露 |
| IAT/EAT 指针改写 | 与映像映射同期 | 可用 | CFG 有效时间接调用会被校验，非法目标被拒 |
| EAT 指向非函数起点 | — | 条件可用 | XFG（Win11 22H2+）按函数原型哈希校验 |
| private RX 判据 | 长期有效 | 仍被大量扫描器使用 | 差分与共享位检测已普遍覆盖 |
| ETW-TI + 硬件断点关联 | 2025 年主流化 | 有效 | 用户态补丁无从规避，只能避免被下断点 |
| ACG（`ProcessDynamicCodePolicy`） | Win10 1709+ | 有效 | 阻止一切新建可执行内存，含线程级豁免 |
| 内核 shadow stack | Win11 24H2 起公开 | 有效 | 用户态 `WRSS`/`INCSSP` 成为新的确认边界 |
| 用户态 patchless AMSI 思路 | 2025-06 CrowdStrike 分析 | 部分可用 | 与硬件断点检测强相关，需额外规避调用面 |

## 攻击链与解题流程

### Step 1：确定要改的那一个字节

**目的**：把「绕过某处校验」翻译成最小改动，通常是条件跳转、返回值、或指针表一项。

**命令**：

```powershell
dumpbin /disasm .\target.exe | Select-String -Pattern 'test|cmp|call' -Context 0,2
```

**失败分支**：反汇编里找不到单点判断（例如校验分散在多处），说明需要改的字节不止一个，转 Step 2 选更稳的落点（改 IAT 或 `.data` 标志）。

### Step 2：读页属性，判断是否需要改保护

**目的**：在动手前知道这次写入会不会产生 `PROTECTVM`。

**命令**：

```powershell
python .\pwn_shared_scan.py --pid <pid>
```

**失败分支**：脚本报目标页不在任何 `MEM_IMAGE` 区，说明地址算错或模块已被重载；报该页 `Shared=0` 说明此前已被改过，先按原字节还原再重打，避免二次 COW 叠加。

### Step 3：落补丁

**目的**：写入字节，随后立刻恢复保护，把异常窗口压到最小。

**命令**：

```c
DWORD old;
VirtualProtectEx(hProc, addr, len, PAGE_EXECUTE_READWRITE, &old);
WriteProcessMemory(hProc, addr, patch, len, NULL);
VirtualProtectEx(hProc, addr, len, old, &old);
FlushInstructionCache(hProc, addr, len);
```

**失败分支**：`VirtualProtectEx` 返回 `0xC0000022` 且进程开了 ACG，则任何写可执行页的路径都不可行，改为写 `.data`/IAT；`WriteProcessMemory` 部分成功说明 `len` 跨了页边界，需要按页拆分。

### Step 4：验证语义与指令缓存

**目的**：确认改的是「实际会被执行的那份代码」，而不是缓存或另一份副本。

**命令**：

```powershell
# 在调试器里对比运行时字节与期望补丁
x64dbg> db <addr> L<len>
x64dbg> r
```

**失败分支**：反汇编窗口显示仍是旧指令但内存字节已变，说明没有 `FlushInstructionCache` 或该模块被映射了第二份；反汇编显示已变但行为未变，检查是否命中了 `hotpatch` 预留区导致的入口修正。

### Step 5：复算暴露面

**目的**：确认剩下的破绽只有「内容不同」这一条。

**命令**：

```powershell
pe-sieve64.exe /pid <pid> /shellc /dmode 3
python .\pwn_shared_scan.py --pid <pid> --report
```

**失败分支**：出现 `patched` 属预期；若同时报「RWX 映像页」，说明走了 `WRITECOPY` 路线，页属性这一层也暴露了，需要回到 Step 2 重新权衡。

## 常见变体与绕过

- **原地等长替换**：把 `jz` 改成 `jnz`、把 `call` 改成 `nop`，字节数不变、无跳转目标，熵与节大小零变化。
- **5 字节相对跳转**：`jmp rel32` 刚好塞进函数头预留空间，跳板放在同节未使用区域，避免新增页。
- **热补丁区利用**：编译器 `/hotpatch` 会在函数前留 5 字节 `nop` 与 2 字节对齐指令，官方入口修正逻辑允许在两处打补丁，改这里不破坏指令对齐。
- **函数中段落点**：函数头被扫描器重点比对时，改函数尾的 `ret` 前的指令或异常处理分支。
- **IAT 改写**：只改导入表中的函数指针，让某个 API 调用改道；不动任何可执行页，且改动落在 `.rdata`。
- **EAT 改写**：改导出地址表让合法导出名指向新逻辑；受 XFG 按原型哈希校验约束。
- **`.data` 开关**：把 `g_licensed`、`g_debug` 一类标志从 0 改 1，完全在可写页，零保护变更。
- **改立即数/字符串**：把比较用的常量改掉，改动面 1–4 字节，节 hash 只变一点，靠阈值判定的检测器可能漏。
- **跨页补丁拆分**：补丁跨越 4KB 边界时，两页保护可能不同，必须分别 `VirtualProtect`，否则后半段写失败。
- **写完还原（time-of-check）**：语义生效后立即回写原字节，把节级差分窗口压到毫秒级，代价是补丁不可重复生效。

统一失效条件：目标环境把「模块内容与磁盘一致」作为硬不变量（每次调用前校验），则所有内容型补丁一起失效，只能转向不改代码的指针表与数据面。

## 工具与脚本模板

- x64dbg：`Memory Map` 看页属性，`db` 校验运行时字节，命令行补丁一步到位。
- WinDbg `!vad` / `!pte`：看 VAD 保护与 PTE，判断页是否已被 COW。
- Process Hacker / System Informer：模块页属性 + `Strings`，交互确认落点。
- PE-bear：对照磁盘节的 `VirtualSize`/`SizeOfRawData`，确认补丁偏移归属。
- dumpbin `/disasm` / `/headers`：静态确认指令边界与节属性。
- pe-sieve：`patched` 判定与页属性汇总。
- `QueryWorkingSetEx` 封装脚本：共享位是一手判据，本文脚本实现。
- `VirtualQueryEx` + `ReadProcessMemory`：跨进程复现脚本的最小组合。
- `sigcheck -h`：确认模块签名状态，判断内容改动是否影响可加载性。
- ETW 查看器（`wpr`/`wpa` 或 `logman`）：确认 `PROTECTVM` 与 `ImageLoad` 事件是否被记录。
- 下附 Python 脚本：扫描本进程所有 `MEM_IMAGE` 区，逐页读共享位，列出「映像页却已私有化」的页。

```python
# pwn_shared_scan.py —— 扫描本进程 MEM_IMAGE 区，找出共享位为 0 的映像页（只读）
import ctypes
import ctypes.wintypes as wt
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                ("_pad0", wt.WORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD),
                ("Type", wt.DWORD), ("_pad1", wt.DWORD)]


class WS_EX(ctypes.Structure):
    _fields_ = [("VirtualAddress", ctypes.c_void_p), ("Flags", ctypes.c_size_t)]


MEM_IMAGE = 0x1000000
PAGE_SIZE = 0x1000
proc = k32.GetCurrentProcess()


def flags_of(addr):
    info = WS_EX(ctypes.c_void_p(addr), 0)
    if not psapi.QueryWorkingSetEx(proc, ctypes.byref(info), ctypes.sizeof(info)):
        return None
    return info.Flags


def decode(flags):
    """Win8.1+ 布局：bit0 Valid，bit1-3 ShareCount，bit4-14 保护，bit15 Shared"""
    return {
        "valid": flags & 1,
        "share_count": (flags >> 1) & 0x7,
        "protection": (flags >> 4) & 0x7FF,
        "shared": (flags >> 15) & 1,
    }


def main():
    addr, hits = 0, 0
    limit = 0x7FFF_FFFF_FFFF
    while addr < limit:
        mbi = MBI()
        if k32.VirtualQuery(ctypes.c_void_p(addr), ctypes.byref(mbi),
                            ctypes.sizeof(mbi)) == 0:
            break
        base, size = mbi.BaseAddress or 0, mbi.RegionSize
        if mbi.State == 0x1000 and mbi.Type == MEM_IMAGE:   # MEM_COMMIT
            page = base
            while page < base + size:
                f = flags_of(page)
                if f is not None:
                    d = decode(f)
                    # 映像页理应 Shared=1；为 0 说明被 COW 私有化过
                    if d["valid"] and not d["shared"]:
                        hits += 1
                        print(f"页 {page:#x} 保护={d['protection']:#x} "
                              f"share_count={d['share_count']} <== 已私有化")
                page += PAGE_SIZE
        nxt = base + size
        if nxt <= addr:
            break
        addr = nxt
    print(f"命中 {hits} 页")


if __name__ == "__main__":
    sys.exit(main())
```

判读要点：正常进程里也会出现少量「已私有化」的映像页（运行时热补丁、IAT 绑定回填、某些 CRT 自改），所以要看**数量与所在模块**——集中在某个第三方模块且数量与改动长度吻合，才是补丁。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 补丁写入成功但逻辑没变 | 改的是只读副本或磁盘文件，执行的是另一份映像 | `!vad` 确认执行地址所属 section，再对比运行时字节 |
| 补丁后页变成 RWX | 走了 `PAGE_EXECUTE_WRITECOPY` 路径，私有页按文档被标可读写执行 | `VirtualQuery` 看 `Protect` 是否 0x40 |
| 只改 1 字节却触发整页 COW | COW 以页为粒度，任何写入都会复制整页 | `QueryWorkingSetEx` 看 `Shared` 归零；这是语义必然，不是 bug |
| 恢复保护后补丁被还原 | 写回顺序错，先 `VirtualProtect` 恢复再写 | 保证「改保护 → 写 → 恢复 → `FlushInstructionCache`」顺序 |
| 跨页补丁后半段写失败 | 两页保护不同且只对首页调了 `VirtualProtect` | 按 `PAGE_SIZE` 边界拆分，逐页处理 |
| 修改后目标进程崩在无关位置 | 改坏了相邻指令的立即数或指令边界 | 用 `dumpbin /disasm` 确认指令长度，按边界落笔 |
| 差分扫描报告整个模块被替换 | 节 `VirtualSize` 被改小，比对脚本按节遍历越界 | 按 `SectionAlignment` 反推应有大小，与节表声明对照 |
| 每次运行可疑页数量不同 | IAT 绑定、延迟加载、CRT 自改都会产生私有化页 | 取基线：干净进程跑一遍，只关注差额 |

## 进阶方向

- 想彻底消除 `PROTECTVM`：读 `pwn-dual-view-section.md`，那里讨论「同一 section 两个视图」为何难以真正共享物理页。
- 想改的不是几字节而是整节：读 `pwn-sec-image-slack.md`，节表与 `SizeOfImage` 的约束在那篇。
- 想在已加载模块里换宿主：读 `pwn-module-stomping-family.md`，重载时序能把 RWX 视图一次性建好。
- 缓解侧：`pwn-windows-cfg-bypass.md`（IAT 改写与 CFG bitmap 的冲突）、`pwn-cet-shadow-stack.md`（补丁型控制流迁移在影子栈下的限制）。
- 扫描侧：`pwn-moneta-evasion.md`，把共享位判据与字节特征合起来，是接近商业 EDR 的模型。
- 想验证真实时序：用 `wpr` 抓 `Microsoft-Windows-Kernel-Audit-API-Calls` 与内存类 provider，确认一次补丁到底产生几条事件。
- 想做工具：把本文脚本扩成「基线差分」版（先存干净进程的私有化页集合，再比对新进程），是判断补丁最省事的实践。

## 参考来源

- [Memory Protection Constants（WinNT.h）](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)：`PAGE_EXECUTE_WRITECOPY` 写入后私页被标 `PAGE_EXECUTE_READWRITE` 的原文（访问于 2026-12-14）
- [MEMORY_BASIC_INFORMATION structure（winnt.h）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)：`Type`/`Protect` 字段与 `MEM_IMAGE` 的判定依据（访问于 2026-12-14）
- [CreateFileMappingW function（memoryapi.h）](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-createfilemappingw)：文件映射对象可用的保护组合（访问于 2026-12-14）
- [PE Format（Microsoft Win32 文档）](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)：节属性与映像尺寸约束，差分脚本的解析依据（访问于 2026-12-14）
- [4.1. Detect shellcodes (shellc) · hasherezade/pe-sieve Wiki](https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc))：`patched`/`hollowing` 判定与输出字段（访问于 2026-12-14）
- [ETW Threat Intelligence and Hardware Breakpoints（Praetorian, 2025-01-23）](https://www.praetorian.com/blog/etw-threat-intelligence-and-hardware-breakpoints/)：硬件断点检测与补丁型规避的边界（访问于 2026-12-14）
- [Patchless AMSI bypass 分析（CrowdStrike, 2025-06-17）](https://www.crowdstrike.com/en-us/blog/crowdstrike-investigates-threat-of-patchless-amsi-bypass-attacks/)：不改代码页的绕过思路与它的检测关联（访问于 2026-12-14）
- [EDR 对抗之内存合法性检查规避（先知社区）](https://xz.aliyun.com/news/18653)：映像页合法性与磁盘校验的取舍（访问于 2026-12-14）
