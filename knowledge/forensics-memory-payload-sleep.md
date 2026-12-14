---
title: "CTF Forensics - 内存载荷加密与 sleep 混淆的证据窗口"
categories: ["forensics"]
topics:
  - "sleep 混淆的加密与解密窗口"
  - "定时器与 APC 的唤醒来路"
  - "页级熵图与保护属性翻转"
  - "唤醒窗口捕获与连续扫描"
  - "高熵页误判的排除方法"
signals:
  - "同一区间在 PAGE_EXECUTE_READWRITE 与 PAGE_READWRITE 之间周期性切换"
  - "私有页熵高于 7.8 且无 MZ 头，但线程栈上存在指向该区的返回地址"
  - "线程起始地址落在 ntdll!NtContinue，CONTEXT 指针指向堆"
  - "windows.timers 列出的回调地址不在任何已加载模块内"
  - "PE-sieve 连续两次扫描同一 PID 的植入计数不一致"
  - "进程 CPU 时间呈与固定间隔对齐的尖峰"
  - "堆区出现 RC4 S-box 初始化常量或 SystemFunction032 的导入引用"
  - "ETW-TI 记录到线程上下文异常切换，但同一时刻没有 image load 事件"
load_when: "内存镜像里出现无法解释的高熵私有页、保护位周期翻转或 NtContinue/定时器异常，需要判断是否为 sleep 混淆并定位唤醒窗口时加载"
---

# CTF Forensics - 内存载荷加密与 sleep 混淆的证据窗口

> **适用版本**：Windows 10 1809 – Windows 11 25H2；Ekko（2022）/ Cronos（2023）/ Foliage（2024）三代原语及其衍生实现
> **最后更新**：2026-12-14
> **覆盖**：载荷在睡眠期被加密后内存里还剩什么、三类唤醒原语各留下哪些内核对象、页级熵与保护位如何组合成判据、静态镜像与活体扫描的分工
> **参考**：文末 8 条，含三个原语仓库、Volatility 插件文档与公开检测工具
> **边界**：`knowledge/pwn-sleep-obfuscation-current` 从利用侧写实现与参数，`knowledge/misc-windows-edr-telemetry` 写遥测字段全集；本文只写「睡眠期与唤醒期的证据差异，以及取证方如何把窗口抢回来」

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

sleep 混淆（sleep obfuscation / sleep mask）的目标是让载荷在**不执行的时间段**里不可读：加密页面、降保护位、必要时改回可执行。它天然把证据切成两段——「睡着的镜像」与「醒着的行为」。CTF 的内存镜像默认落在前者，因此判据必须能在静态数据上成立。

| # | 判据 | 说明 | 首选手法 |
|---|---|---|---|
| 1 | 私有页高熵且无 PE 头 | 加密后的载荷页看起来像随机数据，`malfind` 找不到 MZ | 页级熵图 |
| 2 | 高熵区旁边有低熵的「小尾巴」 | 未加密的 stub 持有密钥、配置与调用 `NtContinue` 的代码 | 熵图 + 反汇编 |
| 3 | 线程栈上有指向高熵区的返回地址 | 载荷执行时的栈残留，睡眠期不清栈 | `windows.threads` + `memmap` |
| 4 | 线程起始地址在 `ntdll!NtContinue` | ROP/回调式唤醒的典型落点 | `windows.suspicious_threads` |
| 5 | 存在定时器对象且回调不在模块内 | Ekko/Cronos 依赖定时器，回调指向堆 | `windows.timers` |
| 6 | 保护位在 dump 里是 RW 而区段本应可执行 | 睡眠期把 RX/RWX 降成 RW，dump 抓到的是降级后的状态 | `windows.vadinfo` |
| 7 | 同一区间出现多份「相似但不同」的页 | 加密-解密往返后，页内容留有两个版本的痕迹 | 逐页哈希聚类 |
| 8 | 进程 CPU 时间与墙钟不匹配 | 睡眠时 CPU 时间为 0，唤醒时突增；`_KTHREAD` 的累计周期可佐证 | `windows.pslist` + 采样 |
| 9 | 导入表里有 `SystemFunction032`/`RtlEncryptMemory` | 用系统 RC4 加密内存的实现常直接导入 | `pefile` 导入目录 |
| 10 | ETW-TI 有上下文切换异常但无 image load | 载荷从未作为模块加载，全部靠内存映射 | 事件侧补证 |

Triage 顺序：先做 1+2 的熵图（成本低、覆盖面广），再用 3+4+5 把「疑似加密页」钉到「具体线程与唤醒机制」，最后用 9+10 补实现指纹与行为。只做 1 会被 `.rsrc` 里的压缩资源骗，只做 5 会被正常程序的定时器（如浏览器）淹没。

## 核心知识点

### 三种唤醒原语的差异

三代原语的共同点是把「解密 → 执行 → 重新加密」这段逻辑挂到某个**异步回调**上，让载荷在线性代码里看不到 `VirtualProtect` 调用。差异在于回调挂在哪里，这直接决定 dump 里留下什么内核对象：

- **定时器队列（Ekko，2022）**：`RtlCreateTimerQueue` + `RtlCreateTimer` 注册回调，回调是 `NtContinue`，参数是一个伪造的 `CONTEXT`，指向 ROP 链；加密用 `SystemFunction032`（RC4）。残留：`_KTIMER`/定时器队列对象、堆上的 `CONTEXT`、栈上的 ROP 链残片。
- **可等待定时器（Cronos，2023）**：`CreateWaitableTimerEx` + `SetWaitableTimer`，同样用 `NtContinue` 恢复上下文，但把 ROP 链改成更完整的调用序列，支持 `Sleep` 参数与自定义加密算法。残留：可等待定时器对象（`_KTIMER` 挂在 `_KDPC` 上）、APC 对象。
- **APC（Foliage / AceLdr，2024）**：`NtQueueApcThread` 往当前线程队一个 APC，回调仍是 `NtContinue`；因为用的是 APC 而非定时器，**不产生定时器对象**，但会在 `_KTHREAD` 的 APC 队列里留下 `_KAPC`。残留更隐蔽，检测要转向线程状态与栈。
- **线程挂起型（DeathSleep，2023）**：不开定时器，直接 `NtSuspendThread` 挂起其他线程，加密后自身也挂起，靠外部/自身恢复。残留：线程 `SuspendCount` 非零、`_KTHREAD` 状态异常。

这四类的差别在静态镜像里非常具体：有定时器对象而无 APC → 偏 Ekko/Cronos；有 APC 无定时器 → 偏 Foliage；两者都无但线程 `SuspendCount` 异常 → 偏 DeathSleep。

### 加密期的内存形态

睡眠期 dump 出来的东西有三个稳定特征：

1. **页内容高熵**：RC4/AES/ChaCha 加密后的页接近均匀分布，单页香农熵通常 7.6–7.99。但**只有熵不够**——`.rsrc` 里的 JPEG/PNG、.NET 的编译后资源、aPLib 压缩壳都能达到同样水平。
2. **PE 头消失**：多数实现把整个映像（含 DOS/NT 头与节表）一起加密，因此 `malfind` 的 MZ 扫描完全落空。少数实现保留头部只加密节区，这类能看到 MZ 但节表指向的原始数据是密文。
3. **保护位降级**：睡眠期页面通常被改成 `PAGE_READWRITE`（可读写不可执行），唤醒前再改回 `PAGE_EXECUTE_READWRITE` 或 `PAGE_EXECUTE_READ`。因此 dump 里看到的保护位是**降级后的快照**，不能用它反推执行期权限。

对应的「未加密部分」同样稳定：stub（解密器）通常是一个独立的小分配，位于高熵区之前或之后若干页，熵值低（代码+字符串），里面有密钥派生、`SystemFunction032` 的地址、`NtContinue` 的解析结果。找到这个 stub 的地址，就找到了载荷的元数据。

### 页级熵图与判读阈值

单页 4KB 的香农熵在 Python 里几十行可算，关键是阈值与组合条件：

- 阈值：`H > 7.5` 记为高熵；`H > 7.8` 记为强高熵。低于 7.0 的基本是代码或结构化数据。
- 组合条件（同时满足才算候选）：私有 VAD（`PrivateMemory=1`）+ 非映像映射 + 页数 ≥ 8 + 无 MZ/PE 头 + 相邻存在低熵控制页。
- 排除项：`.rsrc` 节（有文件背衬、节名可查）、JIT 区（`clr.dll`/`jscript9.dll` 在模块列表里）、堆上的压缩缓存（`ntdll!RtlCompressBuffer` 的产物，通常有 `COMP` 头）。

实际判读时先画「地址-熵」折线：载荷区是一条平坦的高熵带，边界陡峭；压缩资源则是离散的块。**陡峭的连续高熵带 + 旁边一小段低熵**几乎就是 sleep mask 的签名。

### 唤醒窗口的捕获条件

唤醒窗口的长度等于「解密 → 执行 → 重新加密」的耗时，通常几十毫秒到几秒；睡眠间隔由实现决定，常见 5–60 秒。要抓住它，采集侧的采样周期必须显著小于窗口宽度，而单次全量扫描（PE-sieve 扫一个进程约数百毫秒到数秒）往往比窗口还长，于是出现「扫的时候正好在睡」的系统性偏差。

可行的四类策略：

1. **对齐周期采样**：先从 CPU 时间或定时器对象估出睡眠间隔，再按 `T/2` 采样，命中概率最高。
2. **API 侧拦截**：在 `NtProtectVirtualMemory` 上下条件断点（保护位从 RW 变 RWX 时断），断下即 dump。注意这不是「读内存」，而是抓调用时刻。
3. **连续扫描器**：`hollows_hunter`/PE-sieve 的循环模式，代价是 CPU 占用高且会拖慢目标。
4. **被动等待**：目标执行 C2 回调或落地文件时抓，属于行为侧而非内存侧。

静态镜像题没有窗口可抓，只能用「睡眠期形态」判「存在 sleep mask」，再用 stub 与定时器对象判「是哪一代」。报告里要明确写「本次镜像处于睡眠期，载荷为密文，IOC 不可直接提取」——这句比硬编一个错误结论有价值。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| Ekko（2022） | 定时器队列 + `NtContinue` + `SystemFunction032` | 仍可用；定时器对象是最稳的静态判据 |
| Cronos（2023） | 可等待定时器 + ROP，支持自定义加密 | 仍可用；对象更多，反而更好查 |
| Foliage / AceLdr（2024） | APC + `NtContinue`，无定时器对象 | 仍可用；静态判据退化到线程状态与栈 |
| DeathSleep（2023） | 线程挂起 + 自加密 | 仍可用；`SuspendCount` 与线程状态异常 |
| Hunt-Sleeping-Beacon（2022） | 按 beacon 行为识别睡眠 | 对无 C2 的 CTF 载荷无效 |
| PE-sieve `--shellcode` / 连续扫描 | 页面级植入检测 | 单次扫描仍会漏；需多次采样 |
| Volatility 3 `windows.timers` | 枚举定时器对象与回调 | 2.28.x 可用；对 APC 型无效 |
| Volatility 3 `windows.suspicious_threads`（2.8.0） | 起始地址不在模块内的线程 | 对 `NtContinue` 起点有直接命中 |
| Windows 11 24H2/25H2 的 CET/CFG | 间接调用保护 | 不阻止 ROP 式 `NtContinue`，因为目标是合法导出函数 |

结论：**原语没有失效，只是每一代都主动削减了内核对象**。Ekko 留下定时器，Cronos 留下更多对象，Foliage 把对象压到只剩 APC，趋势是「越新越依赖线程态而非内核对象」。取证侧的对策随之从「枚举对象」转向「枚举线程与栈」。

## 攻击链与解题流程

### Step 1 建立页级基线

**目的**：把「正常进程该长什么样」固定下来——模块列表、线程列表、每个 VAD 的保护位与文件背衬。后面所有异常都是相对这条基线说的。

**命令**：

```bash
python3 vol.py -f mem.raw windows.pslist
python3 vol.py -f mem.raw windows.dlllist --pid 5120 > out/dll_5120.txt
python3 vol.py -f mem.raw windows.vadinfo --pid 5120 > out/vad_5120.txt
python3 vol.py -f mem.raw windows.threads --pid 5120 > out/threads_5120.txt
```

**失败分支**：`dlllist` 为空 → 进程可能是 `psscan` 出的残留对象，换 PID 或改用 `windows.handles` 反查；`vadinfo` 报结构不符 → 符号版本与镜像不匹配，先修符号再继续。

### Step 2 画熵图并筛候选区

**目的**：在几十万页里找出「连续高熵 + 私有 + 无文件背衬」的带状区域，把搜索空间从整镜像压到几 MB。

**命令**：

```bash
# 先按 VAD 把可疑进程的私有区导出来
python3 vol.py -f mem.raw windows.memmap --pid 5120 --dump --output-dir out/mem

# 再对导出的区间做页级熵图
python3 scripts/page_entropy.py out/mem/5120.dmp --page 4096 --threshold 7.5
```

**失败分支**：导出文件巨大（进程映射了数 GB）→ 先按 `vadinfo` 的起止地址分段导；熵值普遍偏低但确信有加密 → 可能是分块加密且块间有结构，改用 512 字节窗口而非 4KB。

### Step 3 线程与调用栈核对

**目的**：把高熵区与「谁在执行它」绑定。睡眠期虽然代码被加密，但线程对象、栈、TEB 都还在。

**命令**：

```bash
python3 vol.py -f mem.raw windows.suspicious_threads --pid 5120
python3 vol.py -f mem.raw -r json windows.threads --pid 5120 > out/threads.json

# 对可疑线程 dump 栈，找指向高熵区的返回地址
python3 vol.py -f mem.raw windows.memmap --pid 5120 --dump
```

**失败分支**：`suspicious_threads` 无输出但线程明显异常 → 检查线程是否处于 `Waiting` 且 `StartAddress` 在 `ntdll` 内（合法导出函数不会出现在这里作为起点）；栈已换出 → 从 `pagefile` 补页。

### Step 4 枚举唤醒原语留下的对象

**目的**：判定「哪一代 sleep mask」。定时器对象、APC、线程挂起计数分别对应不同实现，结论直接影响后续能不能在镜像里找到 stub。

**命令**：

```bash
python3 vol.py -f mem.raw windows.timers
python3 vol.py -f mem.raw windows.handles --pid 5120 --object-type Timer
python3 vol.py -f mem.raw windows.handles --pid 5120 --object-type Event
python3 vol.py -f mem.raw windows.callbacks | head -60
```

**失败分支**：`windows.timers` 在该版本不可用 → 用 `poolscanner` 扫 `_KTIMER` 标签；对象被清理（进程退出）→ 转 Step 2 的页级判据，只做「存在 sleep mask」的弱结论。

### Step 5 抓窗口或离线验证

**目的**：拿到明文或至少证明密文可解。活体环境抓窗口，静态镜像做离线验证（对候选区尝试已知算法与已知密钥派生）。

**命令**：

```bash
# 活体：在保护位翻转处下断，断下即 dump
# x64dbg 条件断点（伪代码，按实际调试器语法调整）
#   bp NtProtectVirtualMemory
#   条件：新保护 == PAGE_EXECUTE_READWRITE 且 BaseAddress 落在高熵区

# 静态：对候选区做已知明文攻击的可行性检查（找 RC4 常量、密钥材料）
python3 scripts/entropy_scan.py out/mem/5120.dmp --window 512 --top 20
strings -a -n 8 out/mem/5120.dmp | grep -E "SystemFunction032|NtContinue|RtlEncryptMemory"
```

**失败分支**：条件断点被反调试检测 → 改用 ETW-TI 被动收集；离线解密失败（密钥在寄存器/栈上已丢失）→ 结论停在「睡眠期密文」，并在报告里给出 stub 地址与算法指纹，不要伪造明文。

## 常见变体与绕过

1. **仅加密节区**：保留 PE 头，`malfind` 能看到 MZ，但节数据是密文；判据从「无 PE 头」改为「节熵异常 + 节哈希与文件不符」。
2. **分块加密 + 每块独立密钥**：整页熵不再均匀，而是块内高、块间有低熵分隔；用 512B 窗口扫描才会显出规律。
3. **只降保护位不加密**：页内容仍是明文，但被改成 `PAGE_READWRITE`；靠 `vadinfo` 的保护位与「本该可执行的节」矛盾来判。
4. **`PAGE_NOACCESS` 掩码**：睡眠期把页设为不可访问，任何读取触发异常；dump 工具会跳过或填空页，形成「大段 0」的假空洞。
5. **双缓冲**：准备两份内存，轮流加密，任何时刻都有一份明文；静态镜像里表现为两个高相似度的区，逐页哈希聚类可发现。
6. **APC 型（Foliage）**：无定时器对象，只剩 `_KAPC`；检测转向线程 `Alertable` 状态与 APC 队列。
7. **线程挂起型（DeathSleep）**：不开任何定时器，靠 `NtSuspendThread`；判据是 `SuspendCount` 与「所有线程同时不可运行」。
8. **反调试叠加**：在解密路径上检查 `BeingDebugged`、硬件断点寄存器（`Dr0`–`Dr3`），命中则跳过解密，让窗口永不出现。
9. **加密后立即 `NtUnmapViewOfSection`**：连高熵页都不留，只保留 stub；判据退化为 stub 的导入与线程栈。
10. **把 stub 也加密，密钥藏在注册表/文件**：内存里没有任何明文，只能靠外部配置反推；属于「跨层证据」题。

## 工具与脚本模板

| 工具/命令 | 用途 | 局限 |
|---|---|---|
| `windows.malfind` | 私有可执行页与 MZ 扫描 | 加密后完全失效 |
| `windows.vadinfo` | 保护位与文件背衬 | 只是 dump 时刻快照 |
| `windows.timers` | 枚举定时器对象与回调 | 对 APC 型无效 |
| `windows.suspicious_threads` | 起始地址异常的线程 | 2.8.0 起 |
| `windows.threads` | TID/状态/栈指针 | 不含调用栈语义 |
| `windows.handles` | Timer/Event/APC 相关句柄 | 句柄可能已关闭 |
| `windows.memmap` | 按 VAD 导内存 | 大进程耗时 |
| `windows.poolscanner` | 按标签扫内核对象 | 需正确的标签名 |
| `pe-sieve` | 页级植入与 shellcode 检测 | 单次扫描漏窗口 |
| `hollows_hunter` | 全系统循环扫描 | 噪声与开销大 |
| `Hunt-Sleeping-Beacon` | 按 beacon 行为识别睡眠 | 依赖 C2 特征 |
| `x64dbg` + 条件断点 | 在保护位翻转处截获 | 可被反调试绕过 |
| `API Monitor` | 观察 `NtProtectVirtualMemory` 调用 | 只适用于活体 |
| `YARA` | 对 stub 与算法常量做规则匹配 | 需自建规则 |
| `strings` | 找导入名与算法指纹 | 加密区无输出 |

下面的脚本对任意二进制切片做页级熵统计，输出连续高熵带与边界，用于快速定位载荷区。只读文件，不修改输入。

```python
#!/usr/bin/env python3
"""page_entropy.py — 只读计算二进制切片的页级香农熵，输出连续高熵带。

用法：
  python3 page_entropy.py out/mem/5120.dmp --page 4096 --threshold 7.5

输出：
  每页一行（entropy >= threshold 时），以及按连续性聚合后的「高熵带」摘要。
脚本不写文件，不做解密，只帮助定位候选区。
"""
import argparse
import math
from collections import Counter


def entropy(buf):
    """单页香农熵，单位 bit/byte，范围 0..8。"""
    if not buf:
        return 0.0
    counts = Counter(buf)
    total = len(buf)
    acc = 0.0
    for n in counts.values():
        p = n / total
        acc -= p * math.log2(p)
    return acc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--page", type=int, default=4096)
    ap.add_argument("--threshold", type=float, default=7.5)
    ap.add_argument("--min-run", type=int, default=8, help="连续高熵页数下限")
    ap.add_argument("--top", type=int, default=0, help="只打印最靠前的 N 个带")
    args = ap.parse_args()

    bands = []          # [(start_page, end_page, avg_entropy)]
    cur_start = None
    cur_vals = []

    with open(args.path, "rb") as fh:
        page_no = 0
        while True:
            buf = fh.read(args.page)
            if not buf:
                break
            h = entropy(buf)
            if h >= args.threshold:
                if cur_start is None:
                    cur_start = page_no
                cur_vals.append(h)
            else:
                if cur_start is not None:
                    bands.append((cur_start, page_no - 1, sum(cur_vals) / len(cur_vals)))
                    cur_start, cur_vals = None, []
            page_no += 1
        if cur_start is not None:
            bands.append((cur_start, page_no - 1, sum(cur_vals) / len(cur_vals)))

    bands = [b for b in bands if (b[1] - b[0] + 1) >= args.min_run]
    if args.top:
        bands = bands[: args.top]

    if not bands:
        print(f"[*] 未发现 >= {args.min_run} 页的连续高熵带（阈值 {args.threshold}）")
        return 0

    print(f"{'起始页':>10} {'结束页':>10} {'页数':>6} {'起始偏移':>12} {'平均熵':>7}")
    for start, end, avg in bands:
        print(f"{start:>10} {end:>10} {end - start + 1:>6} "
              f"{start * args.page:>12} {avg:>7.3f}")

    print("\n[!] 高熵≠加密：先排除 .rsrc 压缩资源、JIT 区与堆上压缩缓存，")
    print("    再结合 vadinfo 的 PrivateMemory 与保护位判定。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把高熵等同加密 | `.rsrc`、JIT、压缩缓存也高熵 | 查 VAD 是否有文件背衬、模块列表是否有 `clr.dll` |
| 用 dump 时刻的保护位推断执行期权限 | 睡眠期已降为 RW | 看是否有 `PAGE_EXECUTE_*` 的历史痕迹或 stub 里的 `NtProtectVirtualMemory` 调用 |
| 单次 PE-sieve 扫描即下结论 | 扫描窗口落在睡眠期 | 连续多次采样，比较植入计数 |
| 把定时器当恶意特征 | 浏览器/更新程序也有定时器 | 必须「回调地址不在模块内」或「回调落在私有页」 |
| 忽略换出页 | 高熵区中间出现整段 0 | 从 `pagefile.sys` 按 PTE 补页 |
| 在加密区找 IOC 字符串 | `strings` 无输出 | 转 stub 区或行为侧 |
| 把 `NtContinue` 当异常 | 正常异常分发也会用它 | 结合 `CONTEXT` 指向堆 + 线程起点判定 |
| 忘记镜像可能是唤醒后状态 | 熵低、PE 头在，误判「没有混淆」 | 看是否有残留的定时器/APC 对象与 stub |

## 进阶方向

1. 用 `_KTHREAD` 的 `WaitReason`/`WaitTime` 反推睡眠间隔，为周期采样定相位（未验证在 25H2 上的字段稳定性）。
2. 对 stub 做符号执行，恢复密钥派生路径，从而对密文区做离线解密。
3. 比较「加密-解密往返」后页的脏位与哈希，判断某页是否只被读过而未被写过（双缓冲实现的破绽）。
4. 在 ETW-TI 侧建立 `NtContinue` + 异常 `CONTEXT` 的检测规则，并用误报率校准（未验证规则的召回）。
5. 研究 HVCI 开启后内核对象布局变化对 `windows.timers` 解析的影响。

## 参考来源

- [Ekko — Cracked5pider（定时器队列 + `NtContinue` + RC4）](https://github.com/Cracked5pider/Ekko) （访问于 2026-12-14）
- [Cronos — Idov31（可等待定时器 + ROP 链）](https://github.com/Idov31/Cronos) （访问于 2026-12-14）
- [AceLdr — Kyle Avery（Foliage：APC 型 sleep obfuscation）](https://github.com/KyleAvery/AceLdr) （访问于 2026-12-14）
- [Avoiding Memory Scanners — Kyle Avery（睡眠期扫描与检测视角）](https://kyleavery.com/posts/avoiding-memory-scanners) （访问于 2026-12-14）
- [Hunt-Sleeping-Beacon — thefLink](https://github.com/thefLink/Hunt-Sleeping-Beacon) （访问于 2026-12-14）
- [pe-sieve — hasherezade（页级植入与 shellcode 扫描）](https://github.com/hasherezade/pe-sieve) （访问于 2026-12-14）
- [DeathSleep — janoglezcampos（线程挂起型）](https://github.com/janoglezcampos/DeathSleep) （访问于 2026-12-14）
- [Volatility 3 `windows.timers` 模块文档](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.timers.html) （访问于 2026-12-14）
