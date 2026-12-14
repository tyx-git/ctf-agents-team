---
title: CTF Forensics - ETHREAD 线程断链与 SystemThread 伪装
categories: ["forensics"]
topics:
  - ETHREAD
  - ThreadListHead
  - SystemThread 标志
  - 线程池 worker
  - 池标签扫描
  - CrossThreadFlags
signals:
  - windows.threads 的线程数少于 thrdscan 的池扫描结果
  - EPROCESS 偏移 0x380 的 ActiveThreads 与链表长度不一致
  - ETHREAD 偏移 0x578 的 ThreadListEntry 自环或邻居不回指
  - _KTHREAD.MiscFlags(0x74) 的 SystemThread 位 0x400 置位但 Teb(0xf0) 非空
  - 线程 Win32StartAddress(0x560) 不落在任何模块区间
  - orphan_kernel_threads 报出无主内核线程
  - Cid(0x508) 的 UniqueProcess 与所属进程不一致
  - 线程已置 Terminated 位但仍挂在 ThreadListHead 上
load_when: 遇到内存镜像中 threads 与 thrdscan 数量不一致、ActiveThreads 计数对不上、或需要判断线程是被摘链、伪装成系统线程还是线程池 worker 被劫持时加载。
---

# CTF Forensics - ETHREAD 线程断链与 SystemThread 伪装

> **适用版本**：Windows 7–Windows 11 26H2 的 x64 内核；偏移以 Windows 11 25H2（26200，Germanium R2）为基准，`windows.info` 的 build 不同必须换符号重取。
> **最后更新**：2026-12-14
> **覆盖**：`_ETHREAD`/`_KTHREAD` 的线程归属结构、ThreadListEntry 摘链的四个前置条件、SystemThread 标志(`MiscFlags` bit 10)的语义与伪装破绽、线程池 worker 旁路、栈与 IRP 残留的补洞方法。
> **参考**：Vergilius Project 25H2 `_ETHREAD`/`_KTHREAD`/`_EPROCESS`、Volatility 3 2.28.2 插件索引、Microsoft Windows 11 release information。
> **边界**：本文只写线程对象层面的断链与伪装；进程级断链见 `forensics-dkom-process-unlink`，VAD 隐藏见 `forensics-vad-private-rx-hiding`，模块表伪装见 `forensics-peb-ldr-unlink`，回调与内核注入面见 `misc-windows-callback-injection`，镜像与符号基础见 `forensics-windows-memory` 与 `misc-volatility3`。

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

线程比进程更难藏，因为**调度器不看链表**：被摘链的线程照样被调度、照样消耗 CPU、照样有内核栈。所以判据的核心是「链表之外还有多少结构承认它」。

| # | 判据 | 取法 | 说明 |
|---|------|------|------|
| 1 | 数量不一致 | `windows.threads` vs `windows.thrdscan` | 池扫描多出来的就是被摘链的 |
| 2 | 计数矛盾 | `ActiveThreads`(`0x380`) vs 链表长度 | 摘链忘减计数，或减了没摘 |
| 3 | 自环/邻居断裂 | `ETHREAD+0x578` 的 Flink/Blink | 摘链脚本写法粗糙的直接指纹 |
| 4 | 系统线程标志矛盾 | `MiscFlags`(`0x74`) bit 10 | 置位却带 `Teb`、带用户态起始地址 |
| 5 | 起始地址悬空 | `Win32StartAddress`(`0x560`) | 不落在任何模块的映像区间 |
| 6 | 无主线程 | `windows.orphan_kernel_threads` | 线程的 `Process` 指向不在进程表 |
| 7 | Cid 不一致 | `Cid.UniqueProcess`(`0x508`) vs 所属 EPROCESS | 跨进程挂链或改字段 |
| 8 | 僵而不死 | `Terminated` 位仍置 1 且挂在链上 | 正常退出会摘链，不摘就是人为的 |
| 9 | 线程池异常 | `PEB.TppWorkerpList`(`0x390`) 的 worker 数对不上 | worker 被摘链但池仍持有 |

操作顺序：

1. `windows.threads` 与 `windows.thrdscan` 同时跑，按 TID 求差集。
2. 差集 TID 用 `windows.poolscanner --tag Thre` 定位 ETHREAD 对象，核 `Cid` 与 `Process`。
3. 对每个可疑线程看 `MiscFlags`：SystemThread 位 + `Teb` 非空 = 伪装。
4. 用 `windows.suspicious_threads` 与 `windows.orphan_kernel_threads` 做交叉。

## 核心知识点

### 线程的三重归属结构

一个 `_ETHREAD`（25H2 `sizeof` 为 `0x798`，`0x0` 起是 `_KTHREAD`，占 `0x4c0`）同时被至少三个结构承认：

| 结构 | 偏移 | 作用 |
|------|------|------|
| `_EPROCESS.ThreadListHead` | `0x370` | 进程的线程链表头，`windows.threads` 走它 |
| `_ETHREAD.ThreadListEntry` | `0x578` | 挂在上面那个链表上的节点 |
| `_EPROCESS.ActiveThreads` | `0x380` | 线程计数，独立维护 |
| `_ETHREAD.Cid` | `0x508` | `UniqueProcess`(0x508) / `UniqueThread`(0x50c) |
| `_KTHREAD.Process` | `0x220` | 指回所属 `_KPROCESS` |
| `_KTHREAD.ThreadListEntry` | `0x2f8` | **同名但不是同一个字段**，摘错等于没摘 |

这里有个经典陷阱：`_KTHREAD` 和 `_ETHREAD` 各有一个叫 `ThreadListEntry` 的 `LIST_ENTRY`。内核遍历 `EPROCESS.ThreadListHead` 时用的是 **`_ETHREAD` 的 `0x578`**；对着 `0x2f8` 做摘链，链表长度一点没变，脚本却以为成功。

除此之外，每个线程在 `PspCidTable` 里有一项（TID 同样是 4 的倍数），调度器通过 `_KPRCB` 的就绪队列与 `_KTHREAD` 指针直接访问线程，**完全不依赖任何链表**。这就是「线程藏不住」的根本原因。

### 摘链原语与四个前置条件

```c
// 摘的是 _ETHREAD.ThreadListEntry(0x578)，不是 _KTHREAD 的同名字段
Fl = E->ThreadListEntry.Flink;
Bl = E->ThreadListEntry.Blink;
Fl->Blink = Bl;
Bl->Flink = Fl;
E->ThreadListEntry.Flink = E;    // 或保留，决定残留形态
E->ThreadListEntry.Blink = E;
P->ActiveThreads--;               // 0x380，独立计数，必须同步
```

四个前置条件：

1. **有内核写**，且知道 `EPROCESS` 与 `ETHREAD` 的地址对。用户态线程可以通过 `EPROCESS` 反查，但改内核结构仍需驱动或漏洞。
2. **必须减 `ActiveThreads`**，否则「链表长度 5、计数 6」立刻暴露；但减了不减对、或链表摘了没减，也是矛盾——两种都能被交叉检验抓到。
3. **不能释放 `_ETHREAD`**。调度器持有 `_KTHREAD` 指针，释放后只要该线程被调度一次就是 use-after-free，直接蓝屏。所以 ETHREAD 池块一定留在内存里，池扫描必然命中。
4. **不能同时清 `PspCidTable` 项而不处理引用**。清了 TID 可被复用，出现两个 ETHREAD 同 TID；不清则 `PsLookupThreadByThreadId` 仍能查到，「链表没有、按 TID 查得到」本身就是证据。

留下的矛盾点很固定：**池块在、内核栈在、Cid 在、调度器在，只有链表不在**。取证方只要能枚举池块或按 TID 查询，就能把缺口补上。

### SystemThread 标志的语义与伪装破绽

`_KTHREAD.MiscFlags`（25H2 偏移 `0x74`，也常被称作 `LongFlags`）是一个位域，其中：

| 位 | 值 | 含义 |
|----|----|------|
| 8 | `0x100` | `SecureThread` |
| 9 | `0x200` | `TimerActive` |
| 10 | `0x400` | **`SystemThread`** |
| 21 | `0x200000` | `BypassProcessFreeze` |

`PsIsSystemThread` 一类的判定就是看这一位。攻击者把普通用户线程的这一位置 1，很多基于「是否系统线程」的启发式就会把它当内核线程放过。

但真正的系统线程有一整套自洽的属性，伪装只改一位必然留下矛盾：

| 属性 | 真系统线程 | 置位伪装的用户线程 |
|------|------------|--------------------|
| `Teb`(`0xf0`) | 为 NULL | 非 NULL，指向用户态 TEB |
| `Win32StartAddress`(`0x560`) | 通常为 NULL 或内核地址 | 指向用户模块（如 `kernel32!BaseThreadInitThunk`） |
| `Cid.UniqueProcess`(`0x508`) | 指向 System 进程 | 指向自己的用户进程 |
| `_KTHREAD.Process`(`0x220`) | `PsInitialSystemProcess` | 用户进程的 `_KPROCESS` |
| 内核栈内容 | `PsCreateSystemThread` 的返回路径 | 用户态 `NtCreateThreadEx` 的返回路径 |

所以判据不是「这一位是否置 1」，而是「这一位与其余四个属性是否自洽」。这是本文最值钱的一条。

### 线程池 worker 是旁路证据

线程池 worker 是「系统帮你创建的线程」，它们的 `Win32StartAddress` 指向 `ntdll!TppWorkerThread`，而池自己在 `_PEB.TppWorkerpList`（25H2 偏移 `0x390`）里维护一份 worker 清单。

这份清单的价值：

- 它**不经过 `ThreadListHead`**，摘链不影响它。
- worker 与线程的对应关系可以反查：清单里登记了 worker 就一定有对应线程，线程链表里找不到就是被摘了。
- 线程池被劫持（worker 起始地址被改、或 pool 里塞了非预期回调）会同时污染「起始地址」与「池清单」两个视角，容易看出不一致。

局限：`TppWorkerpList` 在进程 PEB 里，PEB 被改或进程被摘链时会一起失效；而且它只覆盖默认线程池，`CreateThreadpool` 的自定义池有各自的清单。

### 栈与 IRP 残留：不依赖任何链表

`_ETHREAD` 里有一批字段记录「这个线程正在做什么」，它们与链表无关：

| 字段 | 偏移 | 残留价值 |
|------|------|----------|
| `Cid` | `0x508` | TID/ PID，按句柄表可反查 |
| `IrpList` | `0x540` | 挂起的 I/O 请求，内含设备与文件对象 |
| `Win32StartAddress` | `0x560` | 用户态起始地址，落点可判模块归属 |
| `CreateTime` | `0x4c0` | FILETIME，可与事件日志对齐 |
| `ActiveTimerListHead` | `0x4f8` | 定时器链表，被摘链的线程仍在等定时器 |
| `ReaperLink` | `0x4e8` | 线程回收链表，已终止未回收的线索 |
| `CrossThreadFlags` | `0x5a0` | `Terminated`(bit0)、`ThreadInserted`(bit1)、`HideFromDebugger`(bit2) |

栈本身也是证据：内核栈（`_KTHREAD.KernelStack` `0x58`，栈顶 `StackBase` `0x38`）里保存着调用链，即使线程被摘链，栈上的返回地址仍指向它调用过的模块。用 `windows.memmap` 或直接按虚拟地址 dump 内核栈，可以看到 `TppWorkerThread`、`NtCreateThreadEx` 之类的帧，从而判断这个线程的来历。

### 检测侧补洞：五个视角对上账

| 视角 | 依赖 | 摘链后 | 说明 |
|------|------|--------|------|
| `windows.threads` | `EPROCESS.ThreadListHead` | 消失 | 与进程链表同源 |
| `windows.thrdscan` | 池标签 `Thre` | 命中 | 最可靠的单点补洞 |
| `windows.orphan_kernel_threads` | 线程的 `Process` 回指 | 命中 | 进程被摘时尤其有效 |
| `windows.suspicious_threads` | 起始地址 vs 模块 | 命中 | 只看地址归属，不看链表 |
| `windows.suspended_threads` | 挂起状态 | 可能命中 | 配合 `KTHREAD` 状态位 |
| 线程池清单 | `PEB.TppWorkerpList` | 命中 | 仅默认池 |

对上账的方法很机械：

1. `thrdscan` 的 TID 集合减去 `threads` 的 TID 集合 → 候选。
2. 候选线程的 `Cid.UniqueProcess` 必须能在 `psscan` 里找到对应 EPROCESS，否则是「进程也一起被摘」。
3. 候选线程的 `MiscFlags`/`Teb`/`Win32StartAddress` 三者决定它是「被摘的用户线程」「伪装系统线程」还是「内核线程」。
4. `ActiveThreads` 与链表长度、池扫描数量三者一起看，任何两个对不上都要解释。

事件侧：Sysmon EID 8（CreateRemoteThread）与 EID 10（ProcessAccess）记录跨进程线程创建，EID 25（ProcessTampering）覆盖部分注入行为；线程创建/退出的 ETW 事件（`Microsoft-Windows-Kernel-Process` 提供者）按 TID 关联，具体 EventID 编号需用 `wevtutil gp` 在目标机上核对，不要凭记忆写。**有创建记录、没有退出记录，而线程对象仍在内存里**，就是断链的时间线证据。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
|-------------|------|-------------|
| Windows 7 / 2008 R2 | `_ETHREAD` 更小，`MiscFlags` 与 `ThreadListEntry` 偏移不同 | 老镜像仍可用，偏移必须换 |
| Windows 10 1607–22H2 | `MiscFlags 0x74`、`ThreadListEntry 0x578` 稳定，`orphan_kernel_threads` 等插件可用 | CTF 主力镜像 |
| Windows 11 24H2（26100） | `_ETHREAD`/`_KTHREAD` 尺寸与 25H2 可能不同 | 按 24H2 符号取偏移 |
| Windows 11 25H2（26200） | 本文基准：`_ETHREAD 0x798`、`_KTHREAD 0x4c0`、`Cid 0x508`、`ThreadListEntry 0x578`、`MiscFlags 0x74` | GA 2025-09-30，2026 主流 |
| Windows 11 26H2（26300） | 新分支，结构可能再变 | GA 2026-09-29；偏移未验证，禁止套用 |
| HVCI / VBS | 保护内核代码页，不阻止对 ETHREAD 的数据写 | 手法可行，进入门槛抬高 |
| PatchGuard | 不监控线程链表 | 摘链不触发，但账实不符仍会被取证抓 |
| 线程池（默认池） | `TppWorkerpList` 在 PEB 内，2026 年仍是稳定旁路 | 自定义线程池不受此覆盖 |
| Volatility 3 2.28.2 | `threads`/`thrdscan`/`orphan_kernel_threads`/`suspicious_threads` 均可用 | 2026-09-17 发布，Python ≥3.8 |

结论：**线程断链是这四种手法里性价比最低的一种**。线程被调度器直接引用，池块无法释放，TID 也无法轻易抹掉——攻击者付出内核写的代价，换来的只是「`threads` 少一行」。检测方只要不依赖单一线程链表，基本不会漏。

## 攻击链与解题流程

### Step 1 建立线程基线与计数

**目的**：拿到 `threads`、池扫描、`ActiveThreads` 三份数据。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.info
python vol.py -f win11_25h2.raw windows.threads --pid 4321 > threads.txt
python vol.py -f win11_25h2.raw windows.thrdscan > thrdscan.txt
awk 'NR>2 {print $1}' threads.txt | sort -n | uniq > tids_threads.txt
awk 'NR>2 {print $1}' thrdscan.txt | sort -n | uniq > tids_scan.txt
comm -13 tids_threads.txt tids_scan.txt
```

**失败分支**：`threads` 输出的 TID 列位置随版本不同，先用 `head -3` 确认列语义再 awk；`thrdscan` 在 24H2 上无输出是池标签或池头表不匹配，改用 `poolscanner --tag Thre` 并接受更长耗时。

### Step 2 检查链表自洽性

**目的**：区分「没摘干净」与「摘干净了但池里还在」。

**命令**：

```bash
# 逐个线程读 0x578 的前后指针（地址以 threads 输出为准）
python vol.py -f win11_25h2.raw windows.poolscanner --tag Thre --physaddr 0x1a2b0000
```

**失败分支**：`ThreadListEntry` 指到未映射页（邻居已被释放），说明摘链时邻居也处理过，属于「双摘」，直接把对象地址写进结论；若指针全为 0，是清空而非摘链，语义不同（进程退出时会清）。

### Step 3 池侧补齐与归属确认

**目的**：确认候选线程属于哪个进程、TID 是否与 Cid 一致。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.orphan_kernel_threads
python vol.py -f win11_25h2.raw windows.pstree
python vol.py -f win11_25h2.raw windows.handles --pid 4321 | grep -i thread
```

**失败分支**：`orphan_kernel_threads` 报大量内核线程，通常是符号缺失导致 `Process` 解析失败，不是真的孤儿；先修符号再看。

### Step 4 判定 SystemThread 伪装

**目的**：用四个属性互相矛盾来证明「标志位是人为改的」。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.suspicious_threads
python vol.py -f win11_25h2.raw windows.threads --pid 4321 -v | grep -i -E "teb|start"
python vol.py -f win11_25h2.raw windows.suspended_threads
```

**失败分支**：插件不打印 `Teb` 字段时，用自写脚本按 `0x74`、`0xf0`、`0x560` 三个偏移直接读；如果连 `_KTHREAD` 都无法定位，退回 `poolscanner` 的原始输出手工解析。

### Step 5 栈与时间线收尾

**目的**：用内核栈帧确认线程来历，与事件日志对齐时间。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.memmap --pid 4 --dump > kernel_pages.txt
python vol.py -f win11_25h2.raw windows.strings --string-file strings.txt
grep -i "TppWorkerThread" strings.txt | head
```

**失败分支**：内核栈已被回收或覆盖，拿不到帧信息，此时只用 `Cid`/`CreateTime`/`Win32StartAddress` 三件套下结论，并注明「栈证据缺失」。

## 常见变体与绕过

1. **只摘链不减计数**：`ActiveThreads` 比链表长，一眼看穿。
2. **减计数但没摘链**：反方向矛盾，常见于脚本中途失败。
3. **摘链但保留 CidTable 项**：`PsLookupThreadByThreadId` 仍能查到，按 TID 一查就露。
4. **摘链并清 CidTable 项**：TID 可复用，出现两个 ETHREAD 同 TID；对象泄漏，池块永久存在。
5. **只置 SystemThread 位**：`Teb` 非空、起始地址在用户模块、`Cid.UniqueProcess` 指向用户进程，四点全矛盾。
6. **伪装成线程池 worker**：把 `Win32StartAddress` 改成 `ntdll!TppWorkerThread`，但 `TppWorkerpList` 里没有它，池清单对不上。
7. **跨进程挂链**：把线程挂到另一个进程的 `ThreadListHead`，`Cid.UniqueProcess` 与链表所属进程不一致。
8. **进程被摘、线程保留**：`orphan_kernel_threads` 命中，线程的 `Process` 指向不在进程表的 EPROCESS。
9. **僵尸线程**：置 `Terminated` 位但不摘链，看起来像「正在退出」。正常退出会摘链，长期挂着就是人为的。

## 工具与脚本模板

| 工具 / 插件 | 用途 | 备注 |
|-------------|------|------|
| `windows.threads` | 走 `ThreadListHead` 枚举 | 与进程链表同源，被摘即缺 |
| `windows.thrdscan` | 池扫描 `Thre` 标签 | 最可靠的单点补洞 |
| `windows.poolscanner` | 任意池标签扫描 | `--tag Thre`，可定位到物理地址 |
| `windows.orphan_kernel_threads` | 找无主内核线程 | 进程被摘时特别有效 |
| `windows.suspicious_threads` | 起始地址不在模块内 | 只看地址归属 |
| `windows.suspended_threads` | 挂起态线程 | 配合状态位判断 |
| `windows.handles` | 线程句柄 | 反查谁持有该线程 |
| `windows.pstree` | 进程树 | 定位所属进程 |
| `windows.memmap` | 按页表 dump | 抓内核栈内容 |
| `windows.strings` | 全镜像字符串 | 找 `TppWorkerThread` 等特征 |
| WinDbg `!thread` / `dt nt!_ETHREAD` | 结构级核对 | 与插件互证 |

下面脚本只读，按池标签 `Thre` 扫 ETHREAD 候选，用 Cid、链表指针、内核栈、创建时间四重弱判据过滤。偏移按 25H2 写死，换 build 必须改常量。

```python
#!/usr/bin/env python3
# 只读脚本：在原始内存镜像中按池标签 Thre 找 ETHREAD 候选
# 用法: python scan_thre.py <image>
# 判据：TID 是 4 的倍数 + ThreadListEntry 对齐 + 内核栈指针在高半区 + 创建时间合理
import sys, struct, datetime

TAG_OFF = 0x0C           # 池标签在池头+0x4，池头在对象前 0x10
TAG = b"Thre"
CHUNK = 1 << 24
TAIL = 0x1000
EPOCH = 11644473600

def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]

def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]

def check(buf, o):
    """o 指向 ETHREAD 起点，返回 (tid, pid, ctime) 或 None"""
    pid = u32(buf, o + 0x508)                       # Cid.UniqueProcess
    tid = u32(buf, o + 0x50C)                       # Cid.UniqueThread
    if tid == 0 or tid % 4 or tid > 0x200000:
        return None
    if pid and pid % 4:
        return None
    for off in (0x578, 0x580):                      # ThreadListEntry.Flink/Blink
        p = u64(buf, o + off)
        if p and (p & 7):
            return None
    stack_base = u64(buf, o + 0x38)                 # KTHREAD.StackBase（内核栈）
    if stack_base < 0xFFFF800000000000:
        return None
    ft = u64(buf, o + 0x4C0)                        # CreateTime
    try:
        ctime = datetime.datetime.utcfromtimestamp(ft / 10**7 - EPOCH)
        if not (1990 <= ctime.year <= 2035):
            return None
    except (ValueError, OSError, OverflowError):
        return None
    return tid, pid, ctime

def main():
    path = sys.argv[1]
    base, tail, seen = 0, b"", set()
    with open(path, "rb") as f:                     # 只读打开，绝不写回
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = tail + chunk
            i = 0
            while True:
                i = buf.find(TAG, i)
                if i < 0:
                    break
                i += 1
                o = i - TAG_OFF - 1
                if o < 0 or o + 0x7A0 > len(buf):
                    continue
                r = check(buf, o)
                if r and (r[0], o) not in seen:
                    seen.add((r[0], o))
                    print("tid=%-6d pid=%-6d create=%s off=0x%x"
                          % (r[0], r[1], r[2].isoformat(), base + o))
            base += len(chunk)
            tail = buf[-TAIL:]

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|--------|------|----------|
| 把系统线程当异常 | 报告里几百个 PID 4 线程 | 系统线程本来就存在，先按 `Cid.UniqueProcess` 分类 |
| 只跑 `threads` 不跑 `thrdscan` | 摘链线程完全漏掉 | 两个集合求差集是基本动作 |
| 拿 `_KTHREAD.ThreadListEntry`(`0x2f8`) 摘链 | 链表长度不变，脚本却「成功」 | 必须用 `_ETHREAD` 的 `0x578` |
| 把线程池 worker 当注入 | 误报大量正常线程 | worker 起始地址是 `TppWorkerpList` 可解释的 |
| 忽略 `ActiveThreads` | 数量矛盾没解释 | 链表长度与计数必须同时看 |
| 用 `StartAddress`(`0x4e0`) 代 `Win32StartAddress`(`0x560`) | 起始地址判断全错 | 前者是内核态入口，后者是用户态入口 |
| 把已终止线程当隐藏 | 误报 | 看 `CrossThreadFlags` 的 `Terminated` 位 |

## 进阶方向

- **调度器侧枚举**：从 `_KPRCB` 的就绪队列与等待队列反查 `_KTHREAD`，完全不经过任何链表，理论上能找回所有被摘链的线程（结构随 build 变化大，未验证可行性）。
- **线程池 worker 全量还原**：默认池看 `TppWorkerpList`，自定义池要解析 `_TP_POOL`/`_TP_WORKER` 结构，能补上「池清单也不可信」的场景。
- **ETW 线程事件对齐**：把 `CreateTime`(`0x4c0`) 与 `Microsoft-Windows-Kernel-Process` 的线程创建事件按 TID 对齐，量化「事件有、链表无」的时间窗。
- **内核栈符号化**：用 `windows.memmap --pid 4` 抓内核栈后做返回地址回溯，可以还原线程的创建路径（`PsCreateSystemThread` vs `NtCreateThreadEx`），是区分真假系统线程最硬的证据。

## 参考来源

- [Vergilius Project — _ETHREAD (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_ETHREAD) （访问于 2026-12-14）
- [Vergilius Project — _KTHREAD (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_KTHREAD) （访问于 2026-12-14）
- [Vergilius Project — _EPROCESS (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS) （访问于 2026-12-14）
- [Vergilius Project — _POOL_HEADER (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_POOL_HEADER) （访问于 2026-12-14）
- [Volatility 3 — 插件索引（含 threads / thrdscan / orphan_kernel_threads / suspicious_threads）](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.html) （访问于 2026-12-14）
- [PyPI — volatility3 版本历史](https://pypi.org/project/volatility3/) （访问于 2026-12-14）
- [Microsoft Learn — Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) （访问于 2026-12-14）
