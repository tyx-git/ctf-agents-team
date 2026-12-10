---
title: "CTF Pwn - Android Scudo：分配器一侧的利用面"
categories: ["pwn"]
topics:
  - "Scudo 分配器"
  - "Android 堆"
  - "元数据破坏"
  - "隔离区"
signals:
  - "目标为 Android native/JNI，libc.so 符号表里能查到 scudo_malloc、scudo_free、SCUDO_ALLOCATOR"
  - "/proc/<pid>/maps 出现多段 [anon:scudo:primary] rw-p，或 [anon:scudo:secondary] 紧跟一段 ---p 守护页"
  - "崩溃栈落在 scudo::Allocator::allocate/deallocate 或 Chunk::loadHeader，文案为 header corruption、invalid chunk state"
  - "用户指针前 8 字节的 u64 高 16 位随机、低 32 位形如 0x00010101 / 0x00020202（classid、state、size 位域）"
  - "malloc_usable_size 返回 class 大小而非请求大小，且 free 后不进入 tcache 那套链表"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Android Scudo：分配器一侧的利用面

> **适用版本**：Android 10–16（bionic 内置 Scudo）、compiler-rt scudo standalone 14–21；与 glibc/musl 无关
> **最后更新**：2026-12-10
> **覆盖**：size class 与 primary/secondary 边界、chunk 头位域与 checksum、隔离区与 MTE、元数据伪造路径、观测与题型
> **参考**：LLVM Scudo 文档、compiler-rt standalone 源码、bionic、lolcads 与 Synacktiv 的 Scudo 系列分析

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

先判断「这是不是 Scudo」，再判断「能不能碰元数据」。默认按 glibc 的 `tcache`、`unsorted bin` 去套 Android 堆，通常只会得到一句 `Scudo ERROR: invalid chunk state`。

**信号：符号与链接器**。`readelf -s libc.so | grep -i scudo` 出现 `scudo_malloc`、`scudo_free`、`SCUDO_ALLOCATOR`，或 `strings libc.so | grep -i scudo` 命中，即确认。Android 11 起 bionic 默认分配器就是它，静态链接 `-fsanitize=scudo` 的桌面程序同样适用。

**信号：maps 形态**。`[anon:scudo:primary]` 是多段、大小按 class 递增的 `rw-p`；`[anon:scudo:secondary]` 往往是一段 `rw-p` 紧跟一段 `---p`，后者是守护页。glibc 的 `[heap]` 只有一段，这个差别一眼可辨。
如果只看到一段 `rw-p` 的 `[heap]` 或 `[anon:libc_malloc]`，那目标不是 bionic，别浪费时间找 scudo 头。

**信号：头的样子**。在 `free` 断点上看 `Ptr-0x10`：`malloc(0x20)` 常见的 u64 低 32 位是 `0x00020202`——`ClassId=2`、`State=1`、`SizeOrUnusedBytes=0x20`。高 16 位是 checksum，看起来像随机数，正是它挡掉了大多数「改一位就跑」的尝试。

**判读：崩溃文案**。`header corruption` 是 checksum 对不上；`invalid chunk state` 是 `State != Allocated`（double free 或伪造）；`misaligned pointer` 是块首不在 16 字节边界；`invalid chunk state (recycling)` 来自隔离区回收路径。三种文案对应三条不同的失败分支。

**判读：尺寸语义**。`malloc_usable_size(0x18)` 返回 0x30 这类 class 值，说明走 primary；返回页对齐的大数说明走 secondary。拿这个反推目标实际用的 class 表，比背阈值可靠。
差值也有信息：`usable_size` 减请求值稳定在 0x10，说明类表按 16 字节粒度切；差值更大说明这个 class 本身带 padding，别把它当块尾空洞。

**信号：GWP-ASan 报告**。崩溃打出 `GWP-ASan` 字样、maps 里出现 `[anon:gwp-asan]`，说明命中采样保护页而非普通堆损坏；重跑前先确认 `GWP_ASAN_SampleRate`，别把采样崩溃当成利用失败。

## 核心知识点

### 1. 两级结构：SizeClass、Region 与 Secondary 边界

Scudo 把分配劈成两条路，判据只看**需要多少字节**，不看请求值本身。

- **Primary**（`SizeClassAllocator32/64`）：按 size class 切块。Android 64 位用 `AndroidSizeClassMap`，表里 32 个 class，从 0x20 起步到 0x10010 封顶，`SizeDelta = 16` 表示每块预留头与对齐。
- **Secondary**（`MapAllocator`）：超过最大 class 的请求单独 `mmap`，块尾接守护页，释放时 `munmap` 或进一段小 LRU 缓存。
- 真正参与判定的是 `NeededSize = roundUp(size, 16) + 0x10`；`getClassIdBySize(NeededSize)` 若超过最大 class，就落到 Secondary，此时头里 `ClassId = 0` 作哨兵。

因此「多大走 mmap」不是固定常数：Android 64 位实测阈值在 0x10000 附近，desktop 默认 `DefaultSizeClassMap` 到 0x20000，个别版本或厂商配置还会把表拉高。**不要背 256KB 这个数**，用 `__scudo_print_stats` 或按 class 表自己算，误差一个 class 就会让「越界写邻块」变成「写到另一个 region」。

把边界算准的两个例子：`malloc(0x10000)` 的 `NeededSize` 正好是最大 class 0x10010，仍留在 primary；`malloc(0x10001)` 上取整后是 0x10020，必然走 secondary。头里 `SizeOrUnusedBytes` 记的始终是原始请求值，`SizeDelta` 只加在块尺寸上，不会改写这个字段。

- **class 号怎么来**：Android 的 `TableSizeClassMap` 内部是一张按 `MaxSizeLog - MidSizeLog` 展开的表，直接查；desktop 的 `DefaultSizeClassMap` 走 `scaledLog2` 位运算。两套算出来的号不能互相套用，跨平台搬 exploit 时这是第一个坑。
- **region 与段长**：maps 里看到的段长只是已提交页，预留的虚拟区间更大，用段长反推 class 表会得到错误结论。
- **头在哪一级上**：primary 的块头由 `SizeClassAllocator` 在用户区前预留，secondary 由 `MapAllocator` 写在 mmap 段起点；两边 `free` 走不同代码，但都用 `Ptr - 0x10` 找头。
- **32 位的差别**：`SizeClassAllocator32` 用 region 起点加 32 位压缩指针，头长度仍是 0x10，region 按 `RegionSizeLog` 分级，class 表更短。
- **阈值实测**：`__scudo_print_stats` 给出 primary/secondary 计数，再用 `malloc(0x10000)` 与 `malloc(0x10001)` 各一次试探，就能定位这台机器的边界。

### 2. 隔离与加固：Quarantine、MADV_DONTNEED 与地址随机化

- **状态机**：`free` 先把头里的 `State` 从 `Allocated(1)` 写成 `Quarantined(2)`，块交给 per-thread 的 quarantine cache；攒够一批后 `drain` 到全局队列，回收时 `recycle` 把状态改回 `Available(0)` 再真正还给 primary。
- **默认值很关键**：`quarantine_size_kb` 与 `thread_local_quarantine_size_kb` 两个 flag 默认都是 **0**，即多数默认构建根本不开隔离区；`canQuarantine` 还额外要求尺寸落在 `quarantine_max_chunk_size` 以内。看到 `State = 2`，说明这台的 options 被显式打开过，别想当然。
- **关掉隔离的办法**：`BypassQuarantine` 的判据是 `(Size - 1) >= QuarantineMaxChunkSize`，`Size = 0` 会下溢成真；伪造头时把 20 位尺寸字段写成 0，块就直接回 backend，完全跳过隔离区。
- **按批而非按个**：隔离队列由 `QuarantineBatch` 串成链表，一批攒满才挂到全局；所以「free 完立刻再 free」不一定落在同一批里，能不能复用要看批量与 `drain` 时机。
- **回收也验状态**：`recycle` 时若头里不是 `Quarantined`，报的是 `invalid chunk state (recycling)`，这是隔离区独有的文案，可以用来区分「隔离队列里被改写」和「普通释放路径被改写」。
- **归还 OS**：`release_to_os_interval_ms` 默认 5000，到期对空闲页 `madvise(MADV_DONTNEED)`。表现为 maps 里该段还在、`smaps` 的 `Rss` 掉下去；`MemoryGroup` 按固定粒度记账哪些 group 已释放，避免对同一页重复 madvise。把该值设成负数则完全关闭主动归还。
- **类型检查的默认档**：`dealloc_type_mismatch` 默认 false，`delete_size_mismatch` 默认 true。也就是说 `new[]` 配 `delete` 在默认配置下不一定报错，但带尺寸的 `delete` 传错大小会当场 abort。
- **地址随机化**：primary 的 region 基址不是固定常量，同 class 的块在批量返还时会被 shuffle，所以「两次分配相邻」只能当概率事件处理，跨 class 的相邻更是靠运气。
- **MTE**：arm64 上 `allocatorSupportsMemoryTagging()` 为真时，`free` 会给整块重打随机 tag 并刻意避开上一个 tag，UAF 立刻变成 `SEGV_MTESERR`；secondary 的块只打固定 tag 2，共享页边界仍是薄弱点。
- **可观测面**：`allocation_ring_buffer_size` 默认 32768 条，分配/释放栈轨迹落进 `[anon:scudo:stack_depot]` 映射，崩溃报告里能直接看到调用栈——这既是取证材料，也是题目的泄露源。
- **`QuarantineMaxChunkSize` 也是 flag**：设 0 等于让 `(Size-1) < 0` 恒假，只有极小请求才可能进隔离区；设很大则大块也被隔离，命中率与性能一起掉。
- **两层 cache 要分清**：全局隔离区之外还有 per-thread 的 size class cache，判断「free 后会不会复用」至少要做两次同 class 分配，第一次很可能拿到线程缓存里更旧的块。
- **选项反推**：maps 里有 `[anon:scudo:stack_depot]` 就说明 ring buffer 在记分配栈，崩溃报告会带调用栈；没有这一段则说明该选项被关掉了。

### 3. 元数据破坏：16 位校验、状态位与块起点换算

每个块的元数据只有 8 字节；Android 上因为 `MinAlignment = 16`，用户指针前实际留出 16 字节：`[Ptr-0x10, Ptr-0x8)` 是头，`[Ptr-0x8, Ptr)` 是空洞（8 字节头 + 8 字节对齐填充）。

```c
struct UnpackedHeader {        // 8 字节，小端打包成 u64
  u64 ClassId : 8;             // 0..7    0 = Secondary，其余为 class 号
  u64 State : 2;               // 8..9    0 Available / 1 Allocated / 2 Quarantined
  u64 OriginOrWasZeroed : 2;   // 10..11  0 malloc / 1 new / 2 new[] / 3 memalign
  u64 SizeOrUnusedBytes : 20;  // 12..31  primary 存请求大小，secondary 存尾部空洞
  u64 Offset : 16;             // 32..47  对齐分配时的块内偏移，单位 16 字节
  u64 Checksum : 16;           // 48..63  CRC32 折叠出的校验
};
```

- **校验算法**：`computeHeaderChecksum(Cookie, Ptr, Header)` 以 32 位随机 `Cookie` 为种子，对「用户指针」和「Checksum 置零后的 8 字节头」跑 CRC32（Android 的 libc 走硬件 CRC32 指令），最后 `crc ^ (crc >> 16)` 折成 16 位；没有 CRC32 的构建退回 BSD checksum。所以 `0xafaf`、`0xbeef` 这类固定常量永远不是通用解。
- **校验点**：凡是要读头的入口（`free`、`realloc`、`malloc_usable_size`）都会先 `loadHeader` 复核；对不上直接 `reportHeaderCorruption` 并 abort。改 `ClassId`、`State`、`SizeOrUnusedBytes` 任何一位，都必须同时重算 checksum。
- **安静版本**：`isValid` 与 `loadHeader` 算同一个校验，但不 abort，只返回真假；调试用的块遍历（`getChunkFromBlock`）靠它判断某个地址上是不是合法块。自己写扫描脚本时可以先跟一遍这个逻辑。
- **16 位的强度**：随机改头有 1/65536 概率蒙过，但校验失败立刻 abort，单进程内没有重试机会；靠重启进程刷概率在远程题里代价太高，实战不如老老实实泄露 Cookie 再算。
- **原子写**：头是 8 字节原子读写（`atomic_u64`），实现里先算 checksum 再整体写一次，读端永远看到自洽值；并发 free 读到撕裂值同样被判成 corruption，多线程题要先排除这条噪声。想用「先改字段、后补校验」的两次写制造窗口，在单线程题里没有意义。
- **块起点换算**：`getBlockBegin(Ptr) = Ptr - 0x10 - (Offset << 4)`。`Offset` 只在对齐分配（`memalign`、`aligned_alloc`）时非零，此时块首两个 u32 被写成 `BlockMarker = 0x44554353` 与偏移值。改 `ClassId` 不会让块首漂移（它只由 `Offset` 决定），只会让这块被错误大小地复用。Scudo 没有 hardened_malloc 那种尾部 canary，能当哨兵的只有这个 marker 和 16 位 checksum。
- **Secondary 的头**：`ClassId = 0` 时块前是 0x30 字节的 `LargeBlock::Header`（`MapBase`/`MapSize`/`CommitBase`/`CommitSize`/`Prev`/`Next`），用户指针在其后 0x40 处（0x30 大块头 + 8 块头 + 8 空洞）。这份结构是普通数据，没有 checksum 保护。
- **Cookie 的来源**：进程初始化时 `getRandom` 取 32 位，随机源失效则退回「单调时钟异或 allocator 地址」。Android 上 `SCUDO_ALLOCATOR` 是 libc 的全局对象，Zygote fork 出的所有 app 共享同一个 Cookie，直到下次重启才变。
- **指针参与校验**：checksum 的输入里有用户指针，所以把块 `memcpy` 到别处再 `free`，旧头一定对不上；「复制结构体后顺手释放」这类崩溃多半就是这条。

### 4. 利用路径：从 UAF 到伪造 chunk

Scudo 的目标不是「不可利用」，而是「把可利用面推到必须先泄露」。能走的路大致六条，按性价比排：

1. **UAF / 立即复用**（隔离区关闭时的常态）：`free` 后块直接回 class cache，下一次同 class 的 `malloc` 拿回同一地址，且内容不清零（`FillContents = NoFill`）。这条最稳，不碰元数据，直接把旧对象内容当新对象用。
2. **主分配器投毒**：若能把伪指针交给 `free`（例如接口里出现 `free(buf + 0x10)`），配合伪造头和正确 checksum，可让任意地址以任意 class 进入 cache，随后 `malloc` 返回它。前提是拿到该指针和一个可用 `Cookie`。
3. **class 错配**：头的 `ClassId` 决定块回哪个 cache，与块真实大小无关。把 0x30 的块写成 `ClassId = 1`，它会以 0x20 的身份被再分配，造成 0x10 字节重叠写。
4. **Secondary 缓存投毒**：secondary 用 LRU 缓存复用 mmap 段，`CommitBase`/`CommitSize` 来自块内数据且无校验；伪造后 `malloc(big)` 返回 `CommitBase + 0x40`，等于把下一次大分配的用户指针变成受控地址，附带一次约 16 字节的写。
5. **尺寸字段膨胀**：primary 的 `getSize` 直接返回 `SizeOrUnusedBytes`，改大即可让 `malloc_usable_size`/`realloc` 认为块更大；`realloc` 原地复用后在旧边界之外留下可读写区间。
6. **double free 本身**：第二次 `free` 时头里 `State` 已是 `Available` 或 `Quarantined`，`deallocate` 直接报 `invalid chunk state`。想复用必须先有一份「把 `State` 写回 1 且 checksum 自洽」的原语，否则 double free 只是稳定的 abort 触发器。

两个常见误判要提前掐掉：隔离队列满并不会「溢出」成可利用状态，它只会提前 `drain`、把块变回 `Available` 再归还 primary，状态检查照旧；`realloc` 在原地缩容时只改头，块尾旧数据仍在，之后扩回 `UsableSize` 以内会原样返回同一个指针，等于拿到一块「声明小、实际大」的区域。

所有伪造路径的共同门槛是 checksum：要么泄露一个真实头加一个 Cookie 反推（32 位空间离线暴力可行），要么利用 Cookie 在 Zygote fork 后被所有 app 继承这一事实，一次泄露全局复用。
- **伪块要过的三关**：`Offset` 指向真实块首、`BlockMarker` 为 `0x44554353` 且后随偏移、`State = 1` 且 checksum 自洽；少一条就分别撞上 `misaligned pointer`、`header corruption`、`invalid chunk state`。
- **secondary 的 `MapSize` 必须页对齐**：拿非页对齐的 `MapBase`/`MapSize` 去 `munmap` 会被 `CHECK` 拦下，伪造前先 round 到 0x1000。
- **投毒不保证一次命中**：class cache 的返还顺序随版本变化，脚本里要写「循环分配直到返回值等于目标地址」，而不是只分配一次。

### 5. 观测手段：把分配器状态读出来

- **maps 指纹**：`[anon:scudo:primary]` 是主分配器 region，`[anon:scudo:secondary]` 后跟 `---p` 是守护页，`[anon:scudo:stack_depot]` 与 `[anon:scudo:ring_buffer]` 说明开了栈轨迹。
- **崩溃帧交叉**：`ndk-stack` 符号化后先看崩在 `scudo_free+0x..` 还是 `scudo_malloc+0x..`。前者是释放路径（头被写坏或状态不对），后者是分配路径（cache 里的块地址非法），两条线的下一步完全不同。
- **gdb 读头**：不必找符号，直接在块前 0x10 处按位拆最快；x86_64 用 `$rdi`，arm64 换成 `$x0`：

```text
set $h = *(unsigned long*)($rdi - 0x10)
p/x $h & 0xff              # ClassId
p/x ($h >> 8) & 0x3        # State: 0 Available 1 Allocated 2 Quarantined
p/x ($h >> 12) & 0xfffff   # SizeOrUnusedBytes
p/x ($h >> 32) & 0xffff    # Offset
p/x ($h >> 48) & 0xffff    # Checksum
```

- **符号**：`readelf -s libc.so | grep -i scudo` 能定位 `scudo_malloc`/`scudo_free`；断点下在 `scudo_free` 的偏移，可在每次释放前 dump 头与块内容，也能确认崩溃到底发生在哪一步检查。
- **统计接口**：`__scudo_print_stats`（或 `malloc_info`、`mallinfo`）打印每个 class 的缓存块数、region 使用量，用来确认目标真实使用的 class 表与 primary 上限。
- **选项**：`SCUDO_OPTIONS` 环境变量与 `__scudo_default_options` 符号都能改 flag；Android 上还可 `setprop libc.debug.malloc.options "quarantine_size_kb=64"`，但前提是 `ro.debuggable=1`，正式包上只能靠题目自带的默认选项。
- **smaps 对照**：隔 5 秒抓两次 `smaps`，`Rss` 掉而 `Size` 不变就说明发生了 `MADV_DONTNEED`，即块真的回了 OS 而不是被 cache 持有。
- **`scudo_free` 的偏移怎么找**：`scudo_malloc`/`scudo_free` 是 `SCUDO_ALLOCATOR` 的 thunk，`objdump -d` 看它跳到 `Allocator::deallocate`，断在跳转后的第一条指令即可读到 `Ptr`。
- **`malloc_info` 与 `smaps` 要一起看**：前者是 class 维度的缓存量，后者是页维度的 `Rss`，差额就是「被 cache 持有但已 `MADV_DONTNEED` 掉的页」。
- **填充模式是探针**：`pattern_fill_contents` 打开后新块填固定图案，free 后再分配看到残留图案，就能确认复用次数以及是否被清零。

### 6. 常见题型：Android native 层的堆题长什么样

- **UAF + 同 class 复用**：`delete` 不置空、`show` 用旧指针，隔离区关闭时下一次同尺寸分配直接落在原地址，改对象字段就能打。这是 Android CTF 里出现频率最高的一类。
- **伪造 `State = 2` 骗过 double-free 检查**：目标是让第二次 `free` 看到 `Allocated`。纯文本改写会被 checksum 拦下，必须配合泄露到的头与 Cookie 重算，或利用接口里自带的「写头」原语。
- **越界写打 Secondary 邻区**：大块按页对齐、块尾是守护页，看似难写；但 secondary 的 LRU 缓存会让相邻 mmap 段复用，`CommitBase` 落在可控数据里时可用一次大分配换一次受控写。
- **class 篡改造成尺寸错配**：把块声明成更小的 class，再分配时与真实对象重叠；或声明成更大 class，让 `realloc` 认为原地可容纳更大尺寸。
- **隔离区打开的变体**：`State` 会走 `Quarantined`，UAF 窗口被拉长但块被挪进隔离队列；此时更常见的是打隔离区元数据或等 `drain` 后的复用，别死等「下一次 malloc 就是原地址」。
- **MTE 设备上的题**：tag 检查让 UAF 必崩，出题人通常只对特定接口关 tag，或干脆把漏洞放在 secondary（固定 tag 2）与跨映射边界上。
- **只给一次释放机会的题**：常见「删两次就 exit」，逼你在一次 `free` 里完成伪造；这时优先选 secondary 路线，它的块内头不需要 checksum。
- **JNI 缓冲区越界**：`GetByteArrayElements`/`GetStringUTFChars` 返回的缓冲区由 scudo 分配，长度取自 Java 侧字段；把长度字段改大就能把 Java 层的越界读写成 native 堆溢出。
- **多线程竞态**：per-thread cache 让 UAF 的命中率与线程绑定，双线程题要按 TSD 归属布局，必要时把分配都压到同一个线程。
- **C++ 容器题**：`std::string`/`std::vector` 的 SSO 缓冲区很小，常落在最小 class；覆写 `_M_p` 就能让下一次写落到任意地址。
- **共享内存冒充堆**：题目把 `ashmem`/`mmap` 段当堆用，块头不在 scudo 管辖内，`free` 它必然崩——先确认指针来源，再谈堆手法。
- **`%s` 泄露配 UAF**：释放后内容不清零，用 `printf("%s")` 打印旧指针就能拿到 mmap 地址，是 secondary 路线最常见的入口。

## 攻击链与解题流程

Android 堆题的顺序和 glibc 题不同：先证分配器，再证尺寸，最后才谈伪造。下面五步按「先观测、后构造」排列，任一步证不出来就退回上一步换假设。

### Step 1：确认分配器、ABI 与保护

**目的**：把「glibc 直觉」换成 scudo 模型，确定 32/64 位与 target SDK，避免用错头长度。
**命令**：`file libfoo.so`；`readelf -d libfoo.so | grep NEEDED`；`readelf -s libc.so | grep -i scudo`；`adb shell getprop ro.build.version.sdk`；`checksec --file=libfoo.so`。
**失败分支**：符号被 strip 就改看 `[anon:scudo:*]` 映射与 `scudo_free` 的崩溃偏移；若 maps 里只有 `[heap]`，说明目标根本不是 bionic，转 glibc/musl 路线。

### Step 2：定位漏洞点与对象尺寸

**目的**：把业务里的 `malloc(n)` 映射到 class 号，算出块头在哪、能溢出多远。
**命令**：IDA/Ghidra 里交叉引用 `malloc`/`free`/`operator new`；对每个 n 手算 `NeededSize = roundUp(n,16) + 0x10`；用 `__scudo_print_stats` 打印的 class 表核对。
**失败分支**：算出的 class 与实际断点看到的 `ClassId` 不一致时，以断点为准（`Ptr-0x10` 的低字节），并检查是否有厂商自定义 class 表或 `SizeDelta`。

### Step 3：先拿泄露，再谈伪造

**目的**：拿到一个真实头、一个堆指针、以及 Cookie 或等价信息，否则任何头部改写都会 abort。
**命令**：在 `show`/越界读里 dump `Ptr-0x10` 起的 0x20 字节；用已知头与指针离线暴力 Cookie（32 位空间，多线程几秒量级）；或从同设备另一进程继承的 Cookie 直接复用。
**失败分支**：拿不到指针时先做「不碰头」的路线（UAF 复用、对象字段覆写）；拿不到 Cookie 又必须伪造时，改打 secondary，它的 `LargeBlock::Header` 没有校验。

### Step 4：构造原语

**目的**：把「能写」升级成「任意地址分配」或「任意地址写」。
**命令**：写一个 `free(fake_ptr)` 原语把伪块塞进目标 class（primary poisoning）；或伪造 `CommitBase`/`CommitSize` 让下一次大分配返回受控地址；`Offset` 非零时记得补 `BlockMarker` 与偏移。
**失败分支**：块被别的线程偷走就改成单线程复现；`recycling` 报错说明 `State` 没写对；`misaligned pointer` 说明伪指针没落在 16 字节边界。

### Step 5：控制流或数据面收尾

**目的**：在 full RELRO、无 `__free_hook` 的 bionic 上找到可用落点。
**命令**：优先打活对象里的函数指针、C++ 虚表、JNI 回调表；其次打线程栈上的返回地址；`ROPgadget --binary libc.so` 找 `setcontext`/`sigreturn` 一类跳板。
**失败分支**：写 GOT 被 RELRO 拦下就换对象内指针；Android 的 SELinux 与 seccomp 会限制 `execve`，拿 shell 前先确认沙箱边界，必要时只做任意读写回传 flag。

走完五步仍失败时，回头看 Step 2：多数「利用不稳」其实是 class 表算错了一个号，块落到了相邻但不相邻内存的 class cache 里，表现为「偶尔命中、偶尔崩」。

**路线选择**：手里有泄露又能改头，走 primary poisoning；只有越界写，走 secondary 的 `CommitBase`；两者都没有，就先做纯 UAF 的对象复用，别急着碰元数据。

**收尾判据**：拿到写原语后优先找不依赖 libc 版本的落点（对象内函数指针、JNI 回调表、`std::function` 的虚表指针）；libc 内部偏移在不同 build id 上经常漂移。

## 常见变体与绕过

- **隔离区被显式打开**：`State` 变 `Quarantined`，块不立即复用。→ 改打「等 `drain` 后批量复用」或用 `Size = 0` 下溢绕过 `canQuarantine`。
- **`zero_contents` / `pattern_fill_contents` 打开**：分配时内容被清零或填图案，UAF 读到的不再是旧数据。→ 改为在释放前布局，或利用填充模式判断配置。
- **MTE 开启（arm64）**：UAF 触发 `SEGV_MTESERR`，tag 校验在 `load`/`store` 上。→ 转打 secondary（固定 tag 2）或跨映射边界，或找显式关 tag 的接口。
- **32 位 `SizeClassAllocator32`**：块地址是 region 内 32 位压缩偏移，头长度与对齐仍按 16 字节，但 region 划分与 64 位不同。→ 先 `printMap` 确认 class 表再算偏移。
- **GWP-ASan 采样**：少量分配被 guard page 保护，随机崩溃。→ 重跑多次或调低 `GWP_ASAN_SampleRate`，别把采样崩溃当成利用失败。
- **`may_return_null = true`**：超大或非法请求返回 NULL 而不 abort，业务侧可能空指针解引用。→ 这种崩溃也可作为可控原语。
- **静态链接 `-fsanitize=scudo`**：分配器被编进可执行文件，符号在主程序里。→ 改在 `main` 二进制里找 `scudo_free`，头布局与 Android 一致但 `MinAlignment` 可能是 8。
- **`realloc` 跨 class**：扩大超过 `UsableSize` 时走「新分配 + 拷贝 + 释放旧的」，拷贝长度取 `min(NewSize, UsableSize)`。→ 可借此把受控数据搬进新块，旧块则按正常路径进隔离区。

## 工具与脚本模板

- `adb` + `ndk-stack`：抓 tombstone 并符号化，先把崩溃帧对到 `scudo_free`/`Chunk::loadHeader`，再谈利用。
- `checksec`：看 RELRO、Canary、NX、PIE；Android 的 `.so` 通常 full RELRO + BIND_NOW，GOT 改写基本不可行。
- `gdb-multiarch` + `pwndbg`：`target remote` 连 `gdbserver`，在 `Ptr-0x10` 手写位域解析，比找 `scudo::Chunk` 符号快。
- `readelf -s libc.so | grep -i scudo`：定位 `scudo_malloc`/`scudo_free`/`SCUDO_ALLOCATOR`，算断点偏移。
- `frida`：hook `malloc`/`free` 打印尺寸与返回地址，快速建立「请求大小 → class」映射表。
- `angr`：对 Cookie 反推或校验和路径做符号执行，替代盲目暴力。
- `/proc/<pid>/maps` 与 `smaps`：确认 `[anon:scudo:*]` 段、守护页、`Rss` 变化，判断隔离区与归还行为。
- `__scudo_print_stats` / `malloc_info`：打印 class 表与缓存统计，校准阈值与 class 号。
- `libc.debug.malloc.options`（`setprop`）：在可调试进程上开隔离区、填充、类型检查，复现线上配置。
- `simpleperf` / `/proc/<pid>/task/*/stat`：确认分配落在哪个线程，per-thread cache 决定了 UAF 该在哪个线程上触发。
- `ASAN`（`-fsanitize=address`）：与 Scudo 互斥，二者都自带分配器；Android 上优先用 HWASan，且 ASan 程序不能跑在普通 app 进程里。
- `ROPgadget` / `ropper`：在 `libc.so` 里找栈迁移与 `setcontext` 跳板，配合任意写收尾。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 套用 tcache/fastbin 偏移后写坏相邻对象 | Scudo 没有 tcache，块间无 fd/bk | 先 dump 头，按 class 表算块大小与间距 |
| 在 `Ptr-8` 找头，读到的字段全错 | Android `MinAlignment = 16`，头在 `Ptr-0x10` | 用 `x/gx $p-0x10` 核对，桌面构建再试 8 |
| 改了 `ClassId` 后 free 直接 abort | checksum 覆盖整个头 | 同时重算 16 位 CRC，或先泄露真实头反推 |
| 以为一定有隔离区 | `quarantine_size_kb` 默认 0 | 看 `State` 是否出现 2，或 smaps/复用行为验证 |
| 把 0x20000 的分配当 primary | 超过最大 class 就走 mmap | 看 `[anon:scudo:secondary]` 与守护页，按页对齐算 |
| 背 256KB 阈值导致 class 算错 | 各版本/厂商 class 表不同 | 用 `printMap`/`__scudo_print_stats` 实测 |

验证要点：

- 在 `free` 断点手动拆 `Ptr-0x10` 的 u64，确认 `ClassId` 与请求尺寸的换算关系，再写任何利用脚本。
- 对同一个 class 连续分配两次，观察两次 `ClassId` 与 `SizeOrUnusedBytes` 是否一致，先确认自己算的 class 表与实际相符。
- 连续两次 `free` 同一指针，确认崩溃文案是 `invalid chunk state` 而不是 `header corruption`，以此区分「状态位」与「校验和」两条线。
- 用两次 `smaps` 的 `Rss` 对比确认 `MADV_DONTNEED` 是否发生，验证块有没有真的回 OS。
- 伪造头前先在本地同版本 `libc.so` 上跑通一次 `free(fake_ptr)`，确认 `Offset`、`BlockMarker`、`State` 三者一致。

## 进阶方向

- MTE 的 tag 传播细节与未打 tag 的路径（secondary、跨映射边界、`realloc` 缩容）。
- Zygote 继承 Cookie 的利用面：一次泄露跨进程复用，以及容器/多用户下的差异。
- primary region 内 `MemoryGroup` 的释放粒度与页复用，能否把「已 madvise 的页」重新拿回。
- `realloc` 原地缩容后的残留数据与 `malloc_usable_size` 不一致，构造稳定的越界读写。
- GWP-ASan 采样与真实漏洞的区分，以及采样率对利用成功率的影响。
- 与 Binder、ashmem 的跨进程堆对象生命周期，UAF 能否跨进程触发。
- Android 15/16 上 MTE 默认开关与 `PROP` 覆盖 options 的优先级差异。
- hardened_malloc 的对比：chunk canary、隔离 size class 与 Scudo 的取舍差异。

## 参考来源

- LLVM 官方文档《Scudo Hardened Allocator》
- compiler-rt `lib/scudo/standalone` 源码（`chunk.h`、`combined.h`、`primary64.h`、`secondary.h`、`flags.inc`）
- Android bionic libc 源码与 `libc.debug.malloc` 相关属性说明
- lolcads 技术博客《Scudo, the Allocator》系列（Part 1 讲头伪造与 primary/secondary 投毒）
- Synacktiv《Behind the Shield: Unmasking Scudo's Defenses》
- DAMN Vulnerable App（Android JNI 漏洞练习靶场）