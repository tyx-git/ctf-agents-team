---
title: CTF Pwn - 侧信道与盲利用
categories: ["pwn"]
topics:
  - cache side channel
  - timing attack
  - flush reload
  - prime probe
  - spectre
  - meltdown
  - blind rop
  - crash oracle
  - page fault oracle
signals:
  - timing
  - cache
  - flush+reload
  - page fault
  - spectre
  - oracle
  - blind
  - BROP
  - clflush
  - rdtsc
  - prime+probe
  - crash
load_when: 题目没有回显、只给成功/失败或崩溃信号，或需要靠共享缓存页逐字节泄露敏感数据时加载本文。
---

# CTF Pwn - 侧信道与盲利用

> **适用版本**: x86-64 Linux（5.x–6.x）、glibc 2.31–2.39、gcc 11–13、pwntools 4.x
> **最后更新**: 2026-11-29
> **覆盖**: 崩溃/时间/页错误 oracle、Flush+Reload、Prime+Probe、Evict+Time、逐字节爆破与统计、盲 ROP/BROP、Spectre 简化利用、远程噪声处理
> **参考**: NorzhCTF 2021 S1de Ch4nnel 题解、spectreattack.com、BROP 原始论文、ctf-wiki

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [缓存侧信道的基本模型](#缓存侧信道的基本模型)
  - [Flush 与 Reload 实现](#flush-与-reload-实现)
  - [Prime 与 Probe 和 Evict 与 Time](#prime-与-probe-和-evict-与-time)
  - [崩溃 oracle 与页错误 oracle](#崩溃-oracle-与页错误-oracle)
  - [时间 oracle 与逐字节爆破](#时间-oracle-与逐字节爆破)
  - [盲 ROP 与 BROP](#盲-rop-与-brop)
  - [Spectre 与 Meltdown 简化模型](#spectre-与-meltdown-简化模型)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

侧信道题的第一特征不是「有漏洞」，而是「**没有正常输出**」：程序只返回 `OK`/`FAIL`、只打印一个 `Correct!`、或者干脆什么都不打印，连崩溃都不一定是可见的。题目可能给你一个共享内存段、一个 `/dev/xxx`、一个可以反复连接的远程服务，或者一个本地可执行文件加一个「受害者」进程。

识别信号：

| 现象 | 类型 | 先验证什么 |
|---|---|---|
| 只回 `Correct` / `Wrong` | 布尔 oracle | 能否用崩溃与否区分 |
| 每次连接都重启，地址随机 | 盲利用 | 是否需要 BROP |
| 附件里有 `mmap` 同一文件到两个进程 | 共享页侧信道 | 页是否同名同物理页 |
| 题面强调「不许读内存」「没有输出」 | 缓存/时间信道 | 是否有 `rdtsc`、`clflush` 可用 |
| 给了 `perf_event_open` 或统计脚本 | 硬件计数器 | 事件类型与权限 |
| 只能传地址、返回时间 | 页错误 oracle | 映射边界 |
| 程序会 sleep / 计算量随输入变化 | 时间 oracle | 噪声水平 |

五分钟判断：本地跑一遍，`strace -f` 看它是否 `mmap(MAP_SHARED)` 了某个文件；`objdump -d` 搜 `rdtsc`、`clflush`、`prefetch`；如果程序读取 `/proc/self/maps` 并把结果用于分支，基本就是地址相关 oracle。

## 核心知识点

### 缓存侧信道的基本模型

CPU 缓存以 64 字节 cache line 为单位，L1 命中约 4 周期，L3 命中约 40 周期，内存约 200–300 周期。**访问时间差**就是信道：

- **Flush+Reload**：攻击者把共享页的某行 `clflush` 掉，等受害者访问，再自己访问并计时。快 = 受害者刚访问过（命中）。
- **Prime+Probe**：攻击者先用自己的数据填满某个 cache set（prime），等受害者跑，再测自己哪一行被挤掉（probe）。不需要共享内存，但需要地址映射知识。
- **Evict+Time**：攻击者驱逐目标行，测量受害者整体耗时变化。

CTF 里 90% 是 Flush+Reload，因为题目通常让两个进程 `mmap` 同一个文件（或 `shm_open`），共享物理页，攻击者能 `clflush` 共享地址。

### Flush 与 Reload 实现

```c
#include <stdint.h>
#include <x86intrin.h>

static inline uint64_t rdtsc_begin(void) {
    unsigned lo, hi;
    _mm_lfence();
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
static inline uint64_t rdtsc_end(void) {
    unsigned lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    _mm_lfence();
    return ((uint64_t)hi << 32) | lo;
}
static inline void maccess(void *p) { __asm__ volatile("movq (%0), %%rax" :: "r"(p) : "rax"); }
static inline void flush(void *p)   { __asm__ volatile("clflush 0(%0)" :: "r"(p)); }

uint64_t time_access(void *p) {
    uint64_t t1 = rdtsc_begin();
    maccess(p);
    return rdtsc_end() - t1;
}
```

典型判据：命中 < 100 周期，未命中 > 250 周期；实际阈值用本地标定，不要写死。统计上取多次的**中位数**，或取「最快的一次」作为命中证据（最快样本受调度噪声污染最小）。

NorzhCTF 2021 的 S1de Ch4nnel 是标准模板：受害者 `victim_function(x)` 在 `x < 100` 时访问 `the_array[baby_array[x] * PAGE_SIZE]`，`baby_array` 只有 16 字节，flag 就放在 `baby_array + 48`（越界读），`the_array` 是 256 页的只读常量。攻击者 `mmap` 同一个 chall 文件（`PROT_READ, MAP_SHARED`，大小 `0x24ec8`），共享物理页后：

1. `clflush` 全部 256 个候选页（`PAGE_SIZE = 512`，`OFFSET_TO_THE_ARRAY = 0x2020`）。
2. 让受害者处理一个字节 `x`。
3. 遍历 256 页，测访问时间，最快的那页下标就是 `baby_array[x]`。
4. 对每个字节重复 10 次取众数，抗噪声。

因为遍历顺序会被编译器优化，题解把下标打散成 `i = ((j * 167) + 13) & 0xff`，避免硬件预取把相邻页带进缓存。

### Prime 与 Probe 和 Evict 与 Time

没有共享内存时用 Prime+Probe：

```c
/* 简化：同一 cache set 的 8 路，用 8 个 4KB 页的同一偏移做 prime */
for (int i = 0; i < 8; i++) maccess(prime_buf + i * 4096);
victim();
for (int i = 0; i < 8; i++)
    if (time_access(prime_buf + i * 4096) > THRESH)  /* 该行被挤掉 */;
```

要点：

- 需要知道物理地址到 cache set 的映射（虚拟地址低位通常够用，L1/L2 用虚拟索引；L3 需要物理地址或大页）。
- 页着色（page coloring）与透明大页（THP）会破坏可控性，题目若限制 `mmap` 大小要留意。
- Evict+Time 更粗：只测「整体变慢」与否，适合判断「受害者是否访问了某个大数组」。

### 崩溃 oracle 与页错误 oracle

**崩溃 oracle**：攻击者只能观察「进程是否崩溃/连接是否断」。典型利用是部分覆盖指针：把返回地址的低 1–2 字节爆改成某个值，猜错就崩、猜对就继续，从而盲推 gadget 地址。每次只能泄露少量 bit，但配合多进程重连可积累。

**页错误 oracle**：让受害者读你给的地址，通过它是否触发 SIGSEGV、或 syscall 耗时是否明显变长，判断该页是否映射。变体：

```c
/* 攻击者侧：用 userfaultfd 或计时区分 mapped / unmapped */
uint64_t t = time_syscall(read, fd, addr, 1);   /* addr 由题目传入受害者 */
if (t > PAGE_FAULT_THRESHOLD) mapped = 0; else mapped = 1;
```

更稳的方式是 `mincore()`（自映射）或用 `sigsetjmp` 捕获取舍；跨进程时用户态捕获不到，只能靠时间差或对方的返回值。

页错误也可以泄漏**数据**而非地址：让受害者用「索引 = 秘密字节 × 4096」访问一个大数组，攻击者用 `mincore`/计时判断哪页被触碰——这就是 Meltdown/Spectre 的经典接收端，只不过在 CTF 里往往被简化成「共享数组 + clflush」。

### 时间 oracle 与逐字节爆破

没有缓存共享时，退化成纯时间攻击：

1. **先测噪声**：同一输入重复 100 次，算均值与标准差；若 std/mean > 0.3，远程网络噪声可能淹没信号。
2. **构造差值**：让正确前缀多做一点工作（多比较一个字节、多 memcmp 一次），使时间差 ≥ 10 µs 才可远程利用。
3. **逐字节**：对每个位置枚举 256 个候选，每个候选测 N 次取中位数，选最大者；N 从 20 起，命中率不足就加到 200。
4. **确认**：用已知前缀做对照，若「正确前缀」不比「错误前缀」慢，说明信号不存在，换 oracle。
5. **回溯**：某字节全候选无显著差异时，允许回退一位重测，防止早期错误累积。

统计判据示例（Mann-Whitney U 或简单均值差）：

```python
import statistics
def pick(cands, samples=50):
    scores = {}
    for c in cands:
        ts = [measure(c) for _ in range(samples)]
        scores[c] = statistics.median(sorted(ts)[5:-5])  # 去极值
    best = max(scores, key=scores.get)
    return best, scores
```

远程时用 `time.perf_counter_ns()` 包住 `send/recv`，每次重新连接以排除连接复用影响；TCP_NODELAY 打开，避免 Nagle 合并导致毫秒级抖动。

### 盲 ROP 与 BROP

BROP（Blind Return-Oriented Programming）针对「没有二进制、每次崩溃后重启、只能观察是否存活」的服务。核心构件：

| 构件 | 作用 | 找法 |
|---|---|---|
| stop gadget | 让程序挂起不崩，作为「猜测成功」的探针 | 返回地址指向它时连接保持 |
| probe gadget | 在栈上弹出若干值后返回 | 配合 stop gadget 扫描 |
| BROP gadget | 形如 `pop rdi; pop rsi; ...; ret` 的万能片段 | 在 `__libc_csu_init` 附近 |
| write@plt | 泄露内存 | 逐个试 plt 项，观察是否输出数据 |
| strcmp@plt | 逐字节比较 | 用于爆破字符串 |

标准流程：

1. 用栈溢出长度探测（发送递增长度，看何时崩溃）确定偏移。
2. 扫描返回地址空间（通常从 `0x400000` 起按 0x10 步进），找到一个「不崩且能继续交互」的地址，即 stop gadget。
3. 用「ret 到 addr，栈上跟 6 个 0」的模式找 probe gadget；只有 probe 会吃掉这些 0 并回到 stop。
4. 用 BROP gadget 布置 `rdi/rsi/rdx`，再找 `write` 或 `puts` 的 PLT，泄露 GOT 里的 libc 地址。
5. 算出 `system`，把 `/bin/sh` 写进 `.bss`，最后 `ret2system`。

CTF 里更常见的是**半盲**：给了 binary 但不开 ASLR/PIE 信息不全，或者只允许一次崩溃。此时可以直接用 pwntools 的 `ROP` + 已知偏移，不必完整 BROP。

### Spectre 与 Meltdown 简化模型

- **Meltdown**：乱序执行越过权限检查读取内核/其他进程内存，异常被抑制后通过缓存侧信道取回值。现代内核有 KPTI，CTF 里几乎只作为「越界读 + 缓存」的思想来源。
- **Spectre v1**：训练分支预测器，使 `if (x < len)` 被预测为真，瞬态执行 `secret = array2[array1[x] * 4096]`，再 Flush+Reload 还原 `array1[x]`。
- **Spectre v2**：污染 BTB，让间接跳转瞬态跳到 gadget。

CTF 简化版骨架（同进程内）：

```c
/* 受害函数（题目给） */
if (idx < array1_size)
    tmp = array2[array1[idx] * 4096];   /* 瞬态执行时越界 */

/* 攻击者 */
for (int i = 0; i < 30; i++) train(idx < array1_size);   /* 训练预测器 */
flush_all(array2, 256);
victim(secret_offset);                                    /* 瞬态读 */
for (int i = 0; i < 256; i++)
    if (time_access(array2 + i * 4096) < THRESH) leaked = i;
```

多数 CTF 题把 `maccess`/`clflush` 直接给你，只要写出训练循环与还原逻辑；真正的难点是阈值与重复次数。

## 攻击链与解题流程

1. **确定 oracle 类型**：崩溃 / 返回布尔 / 时间 / 缓存。分别写一个最小探测脚本，确认信号可重复。
2. **建立基线**：测量「正确」与「错误」两类输入的分布，画直方图或用中位数比较；信号差 < 2σ 就先解决噪声。
3. **构造原语**：缓存题先拿到共享页与偏移；时间题先确定哪个操作随秘密变化；盲 ROP 先找 stop gadget。
4. **逐字节/逐 bit 泄露**：每次只改一个未知量，其余固定；失败重试与回溯。
5. **拼装结果**：把泄露的字节按序拼接，处理结束符与编码（flag 常为 ASCII）。
6. **验证**：用泄露结果直接提交，或用它构造二次利用（如泄露 canary 后打 ROP）。
7. **稳定性**：远程跑 3 次，成功率 > 80% 才算可交付；否则增加重复次数或改用更强 oracle。

## 常见变体与绕过

- **共享页不在同一虚拟地址**：`mmap` 同一文件即可共享物理页，虚拟地址不同不影响 Flush+Reload；用 `clflush` 的是你自己的映射地址。
- **`clflush` 被禁用**（容器的 CPU 特性屏蔽）：改用 `prefetch` 或 `clflushopt`；再不行用 Prime+Probe。
- **缓存被其他进程污染**：每轮重新 flush 全部候选，并随机化遍历顺序；用 `sched_setaffinity` 绑核减少迁移。
- **远程时间被网络抖动淹没**：改用「请求-响应字节数」或「连接是否被关闭」当 oracle；或在同一 TCP 连接内多次采样。
- **只允许一次尝试**：把爆破改成「一次性泄露多字节」，例如用不同页偏移编码多个字节。
- **KPTI/SMEP/SMAP 开启**：Meltdown 路线基本失效，转向应用层 Spectre 或纯逻辑 oracle。
- **题目要求 root**：侧信道只负责泄露，提权另配合 [linux-privesc.md](linux-privesc.md)。

## 工具与脚本模板

本地标定阈值：

```c
/* 编译: gcc -O0 -o calib calib.c */
for (int i = 0; i < 1000; i++) {
    flush(p); uint64_t a = time_access(p);
    maccess(p); uint64_t b = time_access(p);
    /* 记录 a(未命中) 与 b(命中) 的分布 */
}
```

远程逐字节（pwntools）：

```python
from pwn import *
import time, statistics
context.log_level = 'error'

def probe(prefix, cand):
    io = remote(HOST, PORT)
    io.recvuntil(b'> ')
    io.send(prefix + bytes([cand]))
    t0 = time.perf_counter_ns()
    io.recvline(timeout=2)
    dt = time.perf_counter_ns() - t0
    io.close()
    return dt

flag = b''
for pos in range(64):
    best, bscore = None, -1
    for c in range(32, 127):
        ts = sorted(probe(flag, c) for _ in range(20))[2:-2]
        m = statistics.median(ts)
        if m > bscore: best, bscore = c, m
    flag += bytes([best]); print(flag)
```

页错误探测（`mincore` 版）：

```c
unsigned char vec;
mincore((void *)(addr & ~0xfff), 0x1000, &vec);
/* vec & 1 == 1 表示已映射 */
```

## 易错点与验证

| 坑 | 现象 | 处理 |
|---|---|---|
| 阈值写死 | 换机器后全判为命中 | 每次运行先标定命中/未命中中位数 |
| 未 flush 就测 | 全命中 | 每轮先 `clflush` 全部候选 |
| 编译器把循环优化掉 | 时间恒定 | `volatile` 指针、`-O0` 或内联汇编 |
| rdtsc 乱序 | 时间出现负值 | 前后加 `lfence` |
| 忽略 CPU 迁移 | 噪声巨大 | `sched_setaffinity` 绑核 |
| 远程样本太少 | 结果随机 | 每字节 ≥ 20 次，取中位数 |
| 盲 ROP 地址空间大 | 扫描太慢 | 先确定 PIE/非 PIE，再缩范围 |
| 崩溃后连接未重置 | 后续全失败 | 每次探测都重连 |

验证顺序：本地复现已知 flag → 打印每字节的分数分布 → 多跑几轮看稳定性 → 远程。

## 进阶方向

- 读 Spectre 论文与 `meltdown`/`spectre` PoC 仓库，理解训练与恢复的细节。
- 练手顺序：NorzhCTF S1de Ch4nnel（共享页 Flush+Reload）→ Pwn2Win Stolen Backdoor（COW 时间差）→ 自建 Spectre 靶。
- 与 [pwn-race-condition.md](pwn-race-condition.md) 对照：竞态也是时间窗口问题，但利用的是状态而非缓存。
- 硬件计数器（`perf_event_open`）能直接读 `cache-misses`，在允许的环境里比 `rdtsc` 更稳。

## 参考来源

- [NorzhCTF 2021 - S1de Ch4nnel writeup](https://richard-ac.github.io/posts/NORZH-sidechannel/) — 访问于 2026-11-29
- [Spectre Attacks: Exploiting Speculative Execution](https://spectreattack.com/spectre.pdf) — 访问于 2026-11-29
- [Meltdown (paper)](https://meltdownattack.com/meltdown.pdf) — 访问于 2026-11-29
- [Pwn2Win 2020 - Stolen Backdoor writeup](https://ctftime.org/writeup/21173) — 访问于 2026-11-29
- [BROP: Blind Return Oriented Programming (Stanford 论文 PDF)](https://www.scs.stanford.edu/brop/bittau-brop.pdf) — 访问于 2026-11-29
- [ctf-wiki: 侧信道（硬件 CPU）](https://ctf-wiki.org/pwn/hardware/cpu/side-channel/prefetch/) — 访问于 2026-11-29
