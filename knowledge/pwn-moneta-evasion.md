---
title: "CTF Pwn - Moneta 扫描规避"
categories: ["pwn"]
topics:
  - "Moneta 的区域级判定模型与 suspicion 来源"
  - "private RX、thread start 与引用闭包三条信号"
  - "过滤器与扫描模式造成的检测盲区"
  - "区域属性、分配基址与权限统计的对抗"
  - "与 PE-sieve 结论不一致时的裁决方法"
signals:
  - "题目扫描器是 Moneta，输出按区域列出 suspicion 项"
  - "要求私有可执行区（private RX）不出现，或出现也不带 suspicion"
  - "线程入口地址落在无模块归属的区域内"
  - "内存里有 MZ 头但不在模块列表中"
  - "扫描结果里区域被按 allocation base 合并统计"
  - "Moneta 输出被 --filter 过滤后仍然命中你的区域"
  - "题目同时给 PE-sieve 与 Moneta，要求两边都干净"
  - "权限统计（statistics）显示你的区域是分布中的离群点"
load_when: "当扫描器是 Moneta、输出按内存区域列 suspicion，需要把 private RX、thread start 与引用关系三类信号拆开，并针对具体扫描模式选择规避路线时加载本文"
---

# CTF Pwn - Moneta 扫描规避
> **适用版本**：Windows 10 1809（17763）– Windows 11 24H2（26100），x64 与 WOW64；Moneta v1.0（2020）与 PE-sieve 0.4.1.1
> **最后更新**：2026-12-14
> **覆盖**：Moneta 的区域级判定模型、三类主要 suspicion、扫描模式与过滤器语义，以及对应的规避原语
> **参考**：Moneta v1.0、PE-sieve 0.4.1.1、HollowsHunter
> **边界**：本文只处理「区域被 Moneta 判为可疑」这一面；区域里放的是 shellcode 还是 PE 由 `pwn-pe-sieve-evasion.md` 负责，模块内的一致性由 `pwn-image-mismatch-evasion.md` 负责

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

Moneta 与 PE-sieve 的根本差别：PE-sieve 以「模块」和「文件」为基准，Moneta 以「区域」为基准。它不问「这块内存是不是被改过」，而问「这块内存的属性组合在正常进程里合不合理」。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 输出里某个区域被标 `private` 且权限含执行位 | 最经典的 private RX，Moneta 的第一优先级信号 | 先确认这块区是不是你自己的；用 `--option from-base` 看父区域 |
| 同一 allocation base 下多个子区域被合并列出 | 你只改了子区域的属性，父区域仍是原样 | 从父区域视角重新审视整块分配 |
| 区域被标 RWX | 可写可执行是 Moneta 的另一条强信号，比 private RX 更容易被误报 | 检查是否为了省事一次给了 RWX |
| 区域首部出现 `MZ` 但不在模块列表 | 「私有内存里的 PE」是独立 suspicion，与你是否执行无关 | 去掉头，或让区域归属真实模块 |
| 某个线程的 start address 落在可疑区域 | thread start 检查，专打远程线程与线程池注入 | 把入口放到模块内，或改用不创建线程的执行方式 |
| 区域被判「被可疑区域引用」 | 引用闭包：即使区域本身干净，被谁引用也会牵连 | 断开引用关系，别让干净区指向脏区 |
| 用 `-m ioc` 时什么都不显示、用 `-m *` 时全在 | `ioc` 只输出带 suspicion 的区域，`*` 输出全部 | 先用 `-m *` 摸清全貌，再用 `ioc` 判定成败 |
| 输出被 `--filter *` 过滤后仍命中 | `*` 的语义是「只显示恶意与未知误报」，你的区域被归入未知类 | 换具体 filter 值观察哪些类别能把你隐藏 |
| `-v detail` 才出现的字段 | surface 视图只给结论，detail 才给判定依据 | 永远用 detail 做调试，用 surface 做验收 |
| 32 位与 64 位版本结论不同 | 跨位宽扫描时区域枚举与结构体解析路径不同 | 按被测进程位宽选 exe，不要用 64 位扫 WOW64 |

补充两条判据：Moneta 的 suspicion 是「可累加」的，一个区域同时命中多条会排得更前；因此「只消掉最强的那一条」往往不够，输出顺序并不等于严重度。另外，题目若把 `--filter` 固定成某个值，先搞清那个值排除了哪些类别——被排除的类别就是你的生存空间。

## 核心知识点

### 判定单位：region 与 allocation base

Moneta 遍历的是已提交（committed）的虚拟内存区域，但报告粒度有两个：

- **region**：`VirtualQueryEx` 返回的一段属性一致的内存，最小的判定单位。
- **allocation base**：`VirtualAlloc` 那一层，一个 base 下面可以有多个属性不同的子 region。
- `--option from-base` 会把同一分配基址下的所有子区域一起选中，用于回答「这块内存整体是什么」而不是「这一页是什么」。
- 对抗含义：只把某个子区域改成非可执行，父区域与兄弟区域仍暴露整体形状；反过来，把整块分配都做成「像数据」的样子成本更高，但更难被逐层追问。

### private RX：最强信号，但不是唯一信号

私有加可执行之所以排第一，是因为正常程序极少需要「不属于任何模块的可执行私有内存」：

- 正常的可执行内存要么来自 image（模块代码），要么来自 JIT（会被单独归类，.NET/CLR 有专门过滤器）。
- private RX 的判定只看两个字段：`Type == MEM_PRIVATE` 与 `Protect` 含执行位，成本极低，所以它几乎不可能被配置关掉。
- 但它不是唯一信号：同一个区域还可能因为 RWX、带 MZ 头、被引用、被线程入口指向而单独命中。
- 规避的正确顺序是先改 `Type`（让它归属 image 或 mapped），再谈 `Protect`；只改 `Protect` 会让区域变成 private RW——仍可能因「私有且大」或「被引用」被列出。

### thread start：线程入口的归属检查

- 每个线程有一个起始地址，Moneta 会检查它落在哪个区域、该区域是否属于模块、是否有执行权限。
- 远程线程注入、线程池投递、APC 投递的共同后果是「入口地址不属于任何模块」，这一条与区域内容无关，改编码没用。
- 2025 年的 threadless injection 与 PoolParty 一类手法正是在回避这条检查：不新建线程、复用已有线程的执行上下文，从而不产生新的线程入口。
- 对抗含义：如果要执行私有区代码，要么让入口落在模块内，要么接受线程入口这条信号并想办法让它不可见（例如复用既有线程队列），后者属于另一个课题。

### 引用关系与栈回溯

- `-m referenced` 会选中「被指定区域引用到的区域」，也就是从一块内存出发做引用闭包。
- 这条信号的设计意图是：即使你的代码区伪装得很好，只要某个「干净」区域里存着指向它的指针，就能顺着指针找到它。
- 栈上的返回地址是最常见的引用源：一次 `call` 就会在栈上留下指向代码区的地址。
- 因此「区域干净」与「引用干净」是两件事，很多部署只查前者，但 2025 年之后的检测思路明显在往调用栈与引用图迁移。

### 过滤器与扫描模式决定盲区

Moneta 的过滤器本身就是一份「误报豁免清单」，理解它比理解扫描算法更有用：

- `--filter *` 的自我描述是「只显示恶意与未知误报」，也就是说它已经替你排除了若干已知类别（未签名模块、元数据模块、CLR 堆、CLR 私有区、WOW64 初始化区等）。
- 把区域做成某个被过滤类别的样子，就能从输出里消失——但这是「被归类」而不是「被判干净」，换一个 filter 值就会重现。
- `-m region` 配合 `--address` 与 `--region-size` 可以做定点审查，适合在调试时确认「这一块到底怎么被判的」。
- `-m *` 是唯一能给出全貌的模式，任何验收都必须至少跑一次，否则你不知道自己被过滤掉了多少。

### 时效性：当前版本窗口与失效分层

- **Moneta v1.0（2020）**：README 标注的公开版本，判定模型以 2020 年的两篇文章为准；此后 Windows 的内存管理语义没有根本变化，所以这套「属性组合 + 引用」的判定仍然成立。
- **Windows 11 22H2 起的 XFG 与 Win10 20H1 起的 CET 支持**：它们约束的是「能不能跳到某地址」，不改变区域属性，因此不替代 Moneta 的检查，也不会让 private RX 变合法。
- **Threadless injection（2025-05）与 PoolParty（2025-06）**：明确针对「新建线程 = 新入口」这条检查，说明 thread start 这条线在 2025 年仍是有效检测面。
- **Moonwalk++（2025-12）**：把「区域不可见」做成时序能力，对应本文的「改存在性」路线，而不是改属性。
- **调用栈归因（2025 年多项公开研究）**：检测重心从「区域像不像」转向「谁在调用它」，这使得「区域干净」的收益在下降。
- **当前分层**：private RX 层「改 Type 可解，改 Protect 不彻底」；thread start 层「需改执行方式，成本最高」；引用层「需要断链，最容易被忽略」；过滤层「可借用但不可依赖」；存在性层「可用且彻底，但留下时间线」。
- **被谁取代**：单靠「换个内存属性」已不足以过现代部署，主流转向「不产生可疑区域」（threadless/PoolParty 一类）与「区域在扫描时刻不存在」（Moonwalk++ 一类）。

## 攻击链与解题流程

遇到 Moneta 类题目，正确姿势不是先写 payload，而是先用它自己的视角把「我这块内存长什么样」打印出来，再逐条消。

### Step 1：拿全貌

**目的**：先看 `-m *` 的全量输出，知道自己有多少块区域会被列出。
**命令**：`Moneta64.exe -m * -p <pid> -v detail`
**失败分支**：若进程打不开（受保护进程或位数不符），换 `Moneta32.exe` 或改用同位数宿主；打不开不等于干净。
**判据**：输出里必须能看到你自己的区域，看不到说明扫描没覆盖到（权限/位数/进程选择问题）。

### Step 2：逐条读 suspicion

**目的**：把「被列出」拆成具体是哪一条判定，避免盲目改属性。
**命令**：`Moneta64.exe -m ioc -p <pid> -v detail`，对照 Step 1 的输出逐区域比对。
**失败分支**：若 `ioc` 为空而 `*` 里有你的区域，说明你的区域没有触发任何 suspicion，此时问题不在 Moneta 这一面，去看 PE-sieve。
**判据**：每个区域至少要能说出「它因为哪个字段被判」，说不出就是还没读懂输出。

### Step 3：按类型反推属性

**目的**：把 suspicion 映射回可改的属性（Type / Protect / 归属 / 引用 / 线程入口）。
**命令**：用工具节的 `region_audit.py` 枚举同进程区域，打印 base/size/type/protect 与 suspicion 标签，与 Moneta 输出对齐。
**失败分支**：若两边对不上（Moneta 有、脚本没有），先怀疑枚举起点或权限差异，别急着改 payload。
**判据**：脚本输出的标签集合应当能覆盖 Moneta 给你的每一条 suspicion。

### Step 4：改属性或改存在性

**目的**：让区域不再满足任何一条判定，或让它在扫描时刻不存在。
**命令**：改完后再跑 `Moneta64.exe -m * -p <pid> -v detail`，并加 `--option from-base` 复查父区域。
**失败分支**：若 `from-base` 下父区域仍被列出，说明你只改了子区域；若 `--option statistics` 显示你的区域仍是权限分布离群点，说明形状问题没解决。
**判据**：`-m ioc` 输出为空，且 `-m *` 下你的区域不带任何 suspicion 标签。

### Step 5：交叉验证

**目的**：Moneta 过不代表 PE-sieve 过，两个模型正交，必须都过。
**命令**：`pe-sieve64.exe /pid <pid> /shellc 3 /json /out ./cross`，对比 `workingset_scan` 与 Moneta 的区域结论。
**失败分支**：若 PE-sieve 亮而 Moneta 不亮，问题在「区域内容像代码」；反过来则是「区域属性不合理」，两条解法不同。
**判据**：两个工具都不列出你的区域，且 `scan_report.scanned.errors` 为空。

## 常见变体与绕过

1. **`-m *`（全区域）**：最严格的全貌视图，无法靠过滤器隐藏；只能让区域本身不满足判定。
2. **`-m ioc`（只看可疑）**：验收常用模式；被 filter 归类掉的区域不会出现，存在可利用空间。
3. **`-m region --address X --region-size N`**：定点审查，适合逆向对方的判定逻辑，不适合作为验收。
4. **`-m referenced`**：引用闭包，顺着指针找你的代码区；断链比改属性更重要。
5. **`--option from-base`**：按分配基址合并，专治「只改子区域」；把整块分配做成一致属性才能过。
6. **`--option statistics`**：输出权限分布统计；如果你的区域是全进程唯一的 private RX，统计上就是离群点。
7. **`--filter *`**：默认口径，只显示恶意与未知误报；让区域落进已知类别即可消失，但换 filter 会重现。
8. **`--filter unsigned-module` 等具体值**：逐类试探哪些类别能把你隐藏，是逆向过滤器语义的最快方法。
9. **`-v surface` / `detail` / `debug`**：surface 只给结论，debug 给内部判定过程；调试用 detail，验收用 surface。
10. **`-d`（dump 选中区域）**：会强制读取不可访问区域，把「不可读」变成「可读但可疑」，别指望用不可读页逃避。
11. **PPL / 受保护进程**：`-p` 打不开时输出为空，这不是「干净」而是「不可观测」；换一个能打开的宿主才有结论。
12. **只扫单个 allocation（`--address` 定点）**：能精确验证某块区域的判定，但看不到同一进程里其它区域的相对位置，验收不能只用它。

## 工具与脚本模板

| 工具 | 用法要点 |
| --- | --- |
| `Moneta64.exe` / `Moneta32.exe` | `-m {*|region|referenced|ioc} -p {*|PID}`；`-v`、`-d`、`--option`、`--filter` 见正文 |
| `pe-sieve64.exe` | 正交验证；`/shellc`、`/json` 看区域内容面 |
| `hollows_hunter64.exe` | 批量扫全进程，验证「换进程后仍干净」 |
| `System Informer` | 看 Type/Protect/Backing file，人工确认属性组合 |
| `VMMap` | 权限与提交分布的图形视图，`statistics` 的直观对照 |
| `WinDbg` | `!address -f:PRV` 过滤私有区，`!vprot` 看保护位 |
| `Volatility3` | 离线镜像上的 `windows.malfind`，等价思路的取证版 |
| `capstone` | 反汇编可疑区，判断「像不像代码」 |
| `pefile` | 解析可疑区里的 PE 痕迹（MZ/PE 头） |
| `ctypes` / `VirtualQueryEx` | 自己枚举区域，做自动化回归 |
| `ripgrep` | 在 Moneta 文本输出里按 base 地址快速定位 |

下面脚本用 `VirtualQueryEx` 枚举目标进程的区域，并按 Moneta 的几条主要 suspicion 打标签。它只读、只枚举，不修改目标进程，适合放进回归流程里做「改完再测」。

```python
#!/usr/bin/env python3
# region_audit.py — 按 Moneta 的怀疑点自查进程内存区域
# 用法: python region_audit.py [pid]      # 省略 pid 表示当前进程
# 依赖: 仅标准库（ctypes）；只读，不修改目标进程
import ctypes
import struct
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE = 0x20000, 0x40000, 0x1000000
EXEC_PROTECTS = (0x10, 0x20, 0x40, 0x80)   # E / ER / ERW / EWC
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
MBI_SIZE = 48                               # x64 下 MEMORY_BASIC_INFORMATION 大小

k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
k32.OpenProcess.restype = ctypes.c_void_p


def open_target(pid):
    """拿到目标进程句柄；pid 为 0 时用当前进程的伪句柄"""
    if pid == 0:
        return ctypes.c_void_p(-1)
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid)
    if not h:
        raise SystemExit("OpenProcess 失败，检查权限或位数")
    return ctypes.c_void_p(h)


def regions(handle):
    """枚举所有已提交区域，产出 (base, alloc_base, size, state, protect, type)"""
    buf = ctypes.create_string_buffer(MBI_SIZE)
    addr = 0
    while True:
        n = k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), buf,
                               ctypes.c_size_t(MBI_SIZE))
        if not n:
            return
        base, alloc = struct.unpack_from("<QQ", buf.raw, 0)
        size = struct.unpack_from("<Q", buf.raw, 24)[0]
        state, protect, mtype = struct.unpack_from("<III", buf.raw, 32)
        yield base, alloc, size, state, protect, mtype
        addr = base + (size or 0x1000)


def labels(protect, mtype, size):
    """把一条区域映射成 Moneta 风格的可疑标签"""
    out = []
    base_prot = protect & 0xFF
    if base_prot in EXEC_PROTECTS and mtype == MEM_PRIVATE:
        out.append("private-RX")          # 最强信号
    if base_prot in (0x40, 0x80):
        out.append("writable-exec")       # RWX / EWC
    if mtype == MEM_PRIVATE and size >= 0x10000:
        out.append("large-private")
    if protect & PAGE_GUARD:
        out.append("guard")
    return out or ["-"]


def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    handle = open_target(pid)
    hits = 0
    for base, alloc, size, state, protect, mtype in regions(handle):
        if state != MEM_COMMIT:
            continue
        tags = labels(protect, mtype, size)
        if tags != ["-"]:
            hits += 1
        print(f"0x{base:012x} base=0x{alloc:012x} size=0x{size:08x} "
              f"type=0x{mtype:08x} prot=0x{protect:04x} {' '.join(tags)}")
    print(f"\n非干净区域数={hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

跑法：`python region_audit.py`，用它自己的进程先看一遍基线（正常进程里只应出现少量 `large-private` 与 `guard`，出现 `private-RX` 就是异常），再用 `python region_audit.py <pid>` 看目标进程。标签集合与 Moneta 输出对齐后，就可以把它接进自动化回归。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 改了 `Protect` 后仍被列为可疑 | `Type` 仍是 `MEM_PRIVATE`，private RX 判定不成立但「私有加执行」的其它组合仍中 | 打印 `type` 字段，确认是否仍为 `0x20000` |
| `-m ioc` 为空但 `-m *` 里有你 | 区域没触发 suspicion，被列只是因为它存在 | 对比两份输出，确认是否需要继续改 |
| `from-base` 下父区域仍被列出 | 只改了子区域，父区域属性没动 | 加 `--option from-base` 复扫，看父区域标签 |
| 区域被标 `large-private` | 大小超过阈值，与是否可执行无关 | 换一块更小的分配，或拆成多块 |
| 线程入口指向可疑区 | 入口不在任何模块内 | 用 WinDbg `~*kb` 看每个线程的起始地址 |
| 输出里同 base 出现多条 | 报告粒度是 region，一个 allocation 下多个子区域 | 用 `from-base` 合并视角重读 |
| 32 位进程扫不出结果 | 用 64 位 Moneta 扫 WOW64 进程 | 换 `Moneta32.exe`，或按位宽选择宿主 |
| dump 之后区域反而更可疑 | `-d` 会强制读取并留下痕迹 | 看 `-d` 前后的 suspicion 差异，不要把它当探测手段 |

## 进阶方向

- 把「区域属性」换到「执行方式」：threadless 与 PoolParty 一类手法的核心是不产生新的线程入口，这条线比改属性更能应对新一代检测，见 `pwn-windows-veh-exception.md` 里的异常分发路径。
- 引用面可以继续深挖：`-m referenced` 只做一层闭包，多层引用图与栈回溯的组合是 2025 年检测研究的主线（Elastic 的调用栈归因、IBM 的反射调用栈检测）。
- 想理解 Moneta 为什么这样判，读 Forrest Orr 的两篇文章比读代码快；Part II 明确讨论了「如何用误报掩盖恶意内存」。
- 模块内的一致性仍是绕不开的一环：即使 Moneta 通过，`pwn-image-mismatch-evasion.md` 讲的文件比对仍会亮。
- 时间维度是最后一块拼图：Moonwalk++（2025-12）把「扫描时刻区域是否存在」变成一等公民，本文的「改存在性」只覆盖了最朴素的一版。

## 参考来源

1. [Moneta — live usermode memory analysis](https://github.com/forrest-orr/moneta)（访问于 2026-12-14）
2. [Masking Malicious Memory Artifacts – Part II: Blending in with False Positives](https://www.forrest-orr.net/post/masking-malicious-memory-artifacts-part-ii-insights-from-moneta)（访问于 2026-12-14）
3. [PE-sieve Wiki: 3.3. JSON reports](https://github.com/hasherezade/pe-sieve/wiki/3.3.-JSON-reports)（访问于 2026-12-14）
4. [HollowsHunter](https://github.com/hasherezade/hollows_hunter)（访问于 2026-12-14）
5. [VirtualQueryEx function](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)（访问于 2026-12-14）
6. [VirtualAlloc function](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualalloc)（访问于 2026-12-14）
7. [Memory Protection Constants (WinNT.h)](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants)（访问于 2026-12-14）
8. [WinDbg !address command](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-address)（访问于 2026-12-14）
