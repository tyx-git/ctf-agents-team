---
title: "CTF Pwn - tcache stashing、House of Botcake 与 2.31+ 堆加固绕过"
categories: ["pwn"]
topics:
  - "tcache stashing 与 tcache 双重释放"
  - "House of Botcake 的合并技巧"
  - "safe-linking 的加解密与泄漏"
  - "tcache_key 与 2.34+ 的改动"
signals:
  - "glibc 2.31/2.35/2.39 下 tcache 双自由直接报 double free detected"
  - "只能溢出到相邻 chunk 的 size 字段或 next 指针"
  - "程序可多次 malloc/free 且 chunk 大小集中在 tcache 范围"
  - "给了堆地址泄漏或可读 UAF 输出"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - tcache stashing、House of Botcake 与 2.31+ 堆加固绕过

> **适用版本**：glibc 2.31–2.41（Ubuntu 20.04 / 22.04 / 24.04 自带版本）；2.32 起默认 safe-linking，2.34 起移除 malloc hook，具体以 `ldd --version` 与 `strings libc.so.6 | grep "GNU C Library"` 实测为准
> **最后更新**：2026-12-10
> **覆盖**：tcache 内部布局、stashing 机制、botcake 合并链、safe-linking 计算、2.32–2.41 的检测点变化
> **参考**：glibc 官方 malloc.c、how2heap 仓库、libc-alpha 邮件列表、CTF Wiki tcache 章节、glibc 2.32 release notes

**与既有文章的分工**：`pwn-heap-glibc.md` 讲 unsorted/smallbin/largebin 的整体布局与通用 unlink，本文只钻 tcache 这一层（槽位、key、stashing、编码指针）；拿到任意分配后的 FSOP 收尾见 `pwn-io-file-fsop.md`。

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

**信号一：报错文本直指 tcache**：`free(): double free detected in tcache 2` 说明第二次 free 仍命中 tcache 的 key 查重路径（`e->key` 与链表逐项比对）。看到这条不要继续无脑 `free` 两次，先确认 tcache 是否已满、`key` 是否可控。

**信号二：溢出只够到相邻 chunk 的头部**：能改 `size` 字段或 user 区前 16 字节（`next` / `key`）时，tcache poisoning 仍是最短路径；若只能改 `size`，优先考虑把它改出 tcache 尺寸区间，让 `free` 走 unsorted，从而绕过 key 查重。

**信号三：chunk 尺寸集中在 0x20–0x410**：这是 tcache 的默认覆盖范围（64 个 bin，单 bin 上限 7）。此时所有 free 默认先进 tcache，unsorted 布局要靠"先填满"才能制造，Botcake 正是为此而生。

**信号四：有堆泄漏或可读 UAF**：能读出已释放块的 `next` 即可解开 safe-linking（尾项明文是 NULL，密文就是 `pos >> 12`）。没有泄漏但题目是 fork 型服务时，可以靠部分覆盖 + 重连爆破。

**信号五：libc 版本已过 2.34**：`__free_hook` 写入无效、`__malloc_hook` 符号只剩空壳，说明收尾必须换 `_IO_list_all` / `__exit_funcs` / `tls_dtor_list`，中间的重叠块构造方式不变。

Triage 决策（按序命中即停）：

1. 能读已释放 chunk 且能改 `next` → tcache poisoning（先解 safe-linking）。
2. 能 free 两次且 tcache 有空槽 → 改 `key` 后双自由（仅 2.31 稳定可行）。
3. tcache 常满、只能 free 相邻两块 → House of Botcake。
4. smallbin 有同尺寸块且有任意写 → tcache stashing unlink（2.31）。
5. 以上都拿不到执行 → 先做 unsorted/`stdout` 泄漏，再回第 1 步。

## 核心知识点

### 1. tcache_perthread_struct 与 tcache_entry 的字段布局

每个线程第一次 `malloc` 时，`tcache_init` 会用 `__libc_malloc` 分配一个 `tcache_perthread_struct`，它是堆上的第一个 chunk（chunk 大小 0x290、user 区 0x240），因此 `heap_base + 0x10` 就是 `tcache` 指针，`tcache + 0x40` 是 `entries` 数组起点。

`counts` 与 `entries` 是两套独立数据：计数决定"能不能取"，链表决定"取到哪"。`tcache_entry` 只有两个字段——`next` 与 `key`，二者正好占满被释放块 user 区的前 16 字节，所以可读 UAF 一次能同时拿到链表指针和防重标记。

bin 索引按 `tc_idx = (chunksize - 0x20) / 0x10` 换算，默认 64 个 bin 覆盖 0x20–0x410 的 chunk，`counts[0]` 对应 0x20 的 chunk。请求超过 0x410 时 `tc_idx >= mp_.tcache_bins`，整条 tcache 路径被跳过，块只能进 unsorted/smallbin。

2.32 起 `next` 不再存明文，而是 `PROTECT_PTR(&e->next, ptr)`，即 `(pos >> 12) ^ ptr`；`pos` 是 `next` 字段自身地址（等于 `chunk2mem`），不是目标地址。`REVEAL_PTR` 用同一式子，异或自反。因此 `entries[idx] == NULL` 才是空链表，编码后的 0 不是 0。

在 gdb 里看到 `entries` 是一串"随机大数"属正常现象，那是编码值而非链表损坏；要还原真实地址必须先知道 `pos`，这也是没有堆泄漏时 tcache 链只能部分覆盖的原因。

```c
/* glibc 2.31 布局；较新版本 key 改为 uintptr_t 随机值 */
typedef struct tcache_entry {
  struct tcache_entry *next;    /* 2.32+ 存 (pos >> 12) ^ ptr */
  struct tcache_perthread_struct *key; /* 2.31: 指回 tcache 用于查重 */
} tcache_entry;

typedef struct tcache_perthread_struct {
  char counts[TCACHE_MAX_BINS];           /* 64 个 bin 的计数 */
  tcache_entry *entries[TCACHE_MAX_BINS]; /* 64 个链表头 */
} tcache_perthread_struct;
/* 2.32+ 写入：e->next = ((size_t)&e->next >> 12) ^ entries[idx] */
```

失败分支：若 `p tcache` 显示 `counts` 全 0 但 `entries` 非空，说明计数与链表已失配，此时按计数判断"取不到"是错的，应以 `entries[idx]` 实际值为准。

### 2. tcache stashing：`_int_malloc` 里的余量搬运

触发点在 `_int_malloc` 处理 smallbin 时：拿到请求的那一块后，若该尺寸的 tcache 未满（`counts[tc_idx] < mp_.tcache_count`，默认 7），它会把 bin 里剩余的同尺寸块逐个 `tcache_put` 进 tcache。这是"stashing"，搬运完全发生在分配器内部。

它绕过的是 free 侧的前置条件，而不是单次上限：这些块从未经过 `_int_free`，因此不会触发 `e->key` 查重，也不受"tcache 满则必须改走 unsorted"的约束。只要 smallbin 里有货、计数未满，tcache 就会被重新灌满——所以判断某个尺寸还剩几个槽位时不能只数应用调用了几次 `free`。

还要注意 `tcache_put` 自身不做边界校验，只做 `e->key = ...; e->next = entries[idx]; entries[idx] = e; ++counts[idx]`；上限检查在调用点（`__libc_free` 的快路径与 stashing 循环条件）。也就是说是否继续塞只由 `counts` 的当前值决定，不看链表实际长度——把计数改低后，stashing 会把已经在链表里的块再挂一遍。

同款 stashing 代码在 largebin 的精确命中分支里也有一份（从 bin 尾 `last(bin)` 取块），因此一次大块请求也可能顺手把某个小 bin 灌满。做多尺寸布局时要预判这层副作用，否则会解释不了"自己没 free 过为什么 tcache 满了"。

```python
SZ = 0x100
fill = [malloc(SZ) for _ in range(7)]
sb = [(malloc(SZ), malloc(0x20)) for _ in range(3)]  # 夹 guard，阻止相邻合并
for p in fill: free(p)        # tcache 满（7/7），后续同尺寸 free 只能进 unsorted
for p, g in sb: free(p)       # 三块各自进 unsorted（guard 挡住合并）
malloc(0x500)                 # 非 tcache 尺寸，触发 unsorted 归位到 smallbin
for _ in range(7): malloc(SZ) # 抽干 tcache，counts 归零
malloc(SZ)                    # 走 smallbin：1 块返回，余下 2 块 stashing 进 tcache
```

失败分支：若最后一步后 `counts` 仍为 0，说明这次 `malloc` 走了 tcache 快路径根本没进 `_int_malloc`——务必先把 tcache 抽干，或用一个不等于 `SZ` 的请求去触发 smallbin 路径。

### 3. House of Botcake：先合并、再从 tcache 取回

目标：让同一个 chunk 同时挂在 tcache 与 unsorted bin 的合并块里，随后从合并块切出一块覆盖它，形成可控的重叠写。

前置是"tcache 满"：7 个同尺寸块把槽位占满，之后的 `free(victim)` 才无处可去、落进 unsorted。`prev` 必须与 `victim` 物理相邻且位于低地址，`free(prev)` 时才能向后合并成 `0x220` 的大块（此处按 0x100 请求、0x110 chunk 计算，实际按题调）。

合并后 `free(victim)` 之所以能过查重，是因为 victim 已不在 tcache 链表中（第一次 free 去了 unsorted），遍历比对自然找不到它；再先 `malloc` 一次腾出槽位，它就顺利成了 tcache 头。此后从合并块切出的块覆盖 victim 的 user 区，写它就等于改受害块的 `next`。

```python
SZ = 0x100
fill = [malloc(SZ) for _ in range(7)]
prev = malloc(SZ); victim = malloc(SZ); guard = malloc(SZ)  # 相邻 + 隔离 top
for p in fill: free(p)                   # ① tcache 7/7
free(victim)                             # ② 无处可去 -> unsorted
free(prev)                               # ③ 与 victim 合并成 0x220
malloc(SZ)                               # ④ 取走一块，counts = 6
free(victim)                             # ⑤ 链表里搜不到 -> 查重通过
b = malloc(0x120)                        # ⑥ 切分合并块，b 覆盖 victim 头部
edit(b, b"A" * 0x110 + p64(enc))         # ⑦ 写 victim->next（2.32+ 需编码）
p = malloc(SZ)                           # 返回 victim
target = malloc(SZ)                      # 返回被伪造的 next
```

失败分支：若第 ③ 步报 `double free or corruption (!prev)`，通常是 `prev` 与 `victim` 不连续，或 `victim` 之后已有空闲块导致合并方向不对；用 `x/4gx` 核对两个 chunk 头地址差是否为 0x110。

2.32+ 上第 ⑦ 步写的是编码值：没有堆泄漏时先按第 4 节的尾项密文法拿页号，再回来构造 `p64(enc)`；2.31 则直接写 `p64(target)`，两版脚本不要混用。

### 4. safe-linking 的泄漏要求与爆破

公式只有一条：`enc = (pos >> 12) ^ ptr`，解密同式。`pos` 取 `&e->next`（chunk 的 user 起始地址），所以编码依赖堆地址，而不是目标地址。

泄漏有三条常用路：程序用 `%p` 打印堆指针；读 UAF 的 `next`——链表尾项明文是 NULL，密文直接等于 `pos >> 12`，左移 12 位再加页内偏移就是堆基址；或者读 unsorted 的 `fd` 拿 libc（但它解不了 safe-linking，因为 `pos` 仍未知）。

为什么可以爆破：堆按页对齐，`pos >> 12` 把低 12 位的页内偏移整个移出，所以"改写低 12 位"完全不需要知道堆基址，只需部分覆盖 1–2 字节。真正要猜的只是跨页时页号的高位差；fork 型服务在父进程里只 roll 一次 ASLR，所有子进程共享同一布局，猜错只崩当前连接，因此 4 bit（16 种）的偏差可以在十几次重连内枚举完。前提是每次失败只断一条连接、且不触发全局计数（需实测确认服务模型）。

失败分支：若 `REVEAL_PTR` 后得到非 16 字节对齐的地址，一定是 `pos` 传错——用了目标地址或 chunk 头地址；`pos` 只能是 `next` 字段自身地址。

### 5. 2.34+ 的收尾：hook 移除之后打哪里

2.34 移除了 `__free_hook` / `__malloc_hook` 的调用点，符号可能仍作为兼容导出存在（`nm -D libc.so.6 | grep hook` 可查），但写入不再被触发。此前的"任意写 hook → system"路线整体报废，中间的重叠块/任意分配构造不受影响。

主流替代有三条：`_IO_list_all` 伪造 FILE 链，配合 `_wide_data` 与 `_IO_wfile_jumps` 过 `_IO_vtable_check`；`__exit_funcs` 的 `exit_function_list`，注意 2.34+ 的 `PTR_DEMANGLE` 指针校验；`tls_dtor_list`，由 `__call_tls_dtors` 在退出时遍历，同样受 `PTR_DEMANGLE` 保护（guard 取自 TLS，需要先泄漏或爆破）。

`_IO_list_all` 路线在 2.35/2.39 上依然可用，瓶颈是 vtable 必须落在 `__libc_IO_vtables` 段内，所以普遍用 `_IO_wfile_jumps` 做跳板而不是自造 vtable。`setcontext` 系列（`setcontext+61` 一类的 `rsp` 恢复点）在 2.34+ 也仍可用，但偏移与寄存器约定随版本变化，必须按题给 libc 反汇编核对。

失败分支：若 `__exit_funcs` 写入后退出无反应，先确认程序是否真的走 `exit()`（`main` 返回会经 `__libc_start_call_main` 调 `exit`），再确认写入位置是否被 `PTR_DEMANGLE` 校验拦下。

### 6. 检测与验证：查重在源码里的位置

`_int_free` 的 tcache 快路径先算 `tc_idx = csize2tidx(size)`，在 `tcache && tc_idx < mp_.tcache_bins` 时取 `e = chunk2mem(p)`，比较 `e->key`：2.31 比 `tcache` 指针，较新的 2.34/2.35 系列改为比进程级随机 `tcache_key`（具体以题给 libc 的 `malloc.c` 或反汇编为准）。命中后顺序遍历 `tcache->entries[tc_idx]`，指针相等才 `malloc_printerr("free(): double free detected in tcache 2")`。

因此绕过要点是让"key 不匹配"且"链表里搜不到"同时成立：改掉 key、或借 unsorted 合并让 key 被 `fd/bk` 覆盖，再配合腾出槽位。反过来，调试时若这条 `malloc_printerr` 没触发却仍崩，问题就在后续的 `unaligned tcache chunk` 或 size 一致性检查。

本地复现可用 `MALLOC_CHECK_=3` 打开保守一致性检查，确认是否被检测；线上题一般不设该变量，不要以本地表现替代对题给 libc 的实测。

取块侧也要对齐核对：`tcache_get` 会先做 `aligned_OK(e)`（2.32+），再把 `key` 清 0 并递减计数。因此"取出来再 free"能重新进 tcache 而不触发查重，前提是槽位未满；这也是 Botcake 第 ④ 步必须真取一次、而不是只改计数的原因。

```gdb
p tcache                  # heap_base + 0x10 处的 per-thread 结构
p &tcache->entries[0]     # entries 数组首地址 = tcache + 0x40
p tcache->counts[2]       # 索引 2 对应 0x40 chunk 的当前计数
x/8gx tcache              # 直接看 counts 与 entries 原始内存
p ((tcache_entry*)tcache->entries[2])->key
tcachebins                # pwndbg/gef 的链表视图（2.32+ 显示已解码值）
```

失败分支：若 `p tcache` 报 `No symbol "tcache"`，说明 libc 被 strip；改用 `x/70gx heap_base+0x10` 按布局硬读，或先 `p/x *(void**)(heap_base+0x10)` 确认结构起点。

## 攻击链与解题流程

### Step 1：定版本与检测点

**目的**：确认 `key` 的比较对象、`next` 是否被编码、hook 是否还存在。
**命令**：`strings libc.so.6 | grep -E "GNU C Library|double free"`，`nm -D libc.so.6 | grep -E "__free_hook|__malloc_hook"`
**失败分支**：libc 被 strip 且无版本串时，用 `ldd --version`、运行后 `/proc/<pid>/maps` 的 libc 路径，或题目 Dockerfile 里的基础镜像反推。

### Step 2：先做泄漏

**目的**：safe-linking 编码需要 `pos >> 12`；收尾需要 libc 基址。
**命令**：读 tcache 尾项的 `next`（密文即页号），或 free 一个超出 tcache 范围的块读 unsorted 的 `fd`：`x/2gx <freed_ptr>`
**失败分支**：输出被 `%s` 以 `\x00` 截断时，改用 `%p`、`write(1, buf, n)`，或先 `setbuf(stdout, NULL)` 关缓冲。

### Step 3：制造重叠块

**目的**：让同一地址既可被分配又可被写，摆脱"只能改已释放块"的限制。
**命令**：按 Botcake 七步执行；若目标允许两次 `free` 且 key 可控，可直接双自由。
**失败分支**：出现 `free(): double free detected in tcache 2` 时回到 Step 1，先改 key 或改走 unsorted 合并路径。

### Step 4：把重叠升级为任意分配

**目的**：改 tcache 链头的 `next` 指向目标，连续两次 `malloc` 命中目标地址。
**命令**：`edit(victim, p64((victim_addr >> 12) ^ target))`，2.31 则直接 `p64(target)`。
**失败分支**：`malloc(): unaligned tcache chunk detected` 说明目标未 16 字节对齐；返回垃圾说明 `pos` 用错或 `counts` 已与链表失配。

### Step 5：升级为执行

**目的**：任意分配/任意写落到控制流上。
**命令**：写 `_IO_list_all`、`__exit_funcs`、`tls_dtor_list`，或改 `setcontext` 所需的栈与寄存器。
**失败分支**：写进去了但退出不触发，先确认程序是否调用 `exit()`，再确认 vtable 是否被 `_IO_vtable_check` 拦下。

## 常见变体与绕过

- **tcache stashing unlink（2.31）**：smallbin 里至少两块、tcache 未满时，篡改尾块 `bk`，stashing 循环中的 `bck->fd = bin` 会把 bin 地址写到目标；2.32 起该路径加了 `bck->fd` 一致性校验，能否走通按题给 libc 反汇编确认。
- **改 key 型双自由**：free 后立刻把 user 区前 8 字节改掉再 free；2.31 可过，key 改成随机值之后的版本要猜 `tcache_key`，实际不可行，改走 Botcake。
- **fastbin dup**：2.32+ fastbin 的 `fd` 同样被 safe-linking 保护，且 `_int_malloc` 会校验取出的 chunk size 与对齐，老 exp 必须重算编码。
- **改 size 出 tcache 区间**：把 victim 的 `size` 改大，让 `free` 直接进 unsorted/smallbin，绕过 tcache 的 key 查重；注意 2.29+ 的 `prev_size` 与 `size` 一致性校验。
- **unsorted 直接改 fd/bk**：2.31+ 对 `bck->fd == victim` 有校验，裸写目标地址会崩，必须配合合并或切分使用。

## 工具与脚本模板

第一段是 gdb 观察脚本，适用于有符号的 libc 调试环境。`define tc` 注册自定义命令；`counts[2]@8` 一次打印 8 个 bin 的计数；`entries` 打印的是 2.32+ 的编码值，需用 `REVEAL_PTR` 才能还原。

```gdb
set pagination off
define tc
  p tcache
  p tcache->counts[2]@8
  set $i = 0
  while $i < 8
    printf "bin[%d] = %p\n", $i, tcache->entries[$i]
    set $i = $i + 1
  end
end
```

第二段是 pwntools 的编码/毒化助手。`pos` 必须传 `next` 字段自身地址（即 `chunk2mem`）；`target` 需 16 字节对齐；2.31 直接写明文，`enc` 两个函数保持原样即可复用。

```python
from pwn import *
def enc(pos, ptr):                 # pos = &e->next，不是目标地址
    return (pos >> 12) ^ ptr
def dec(pos, val):                 # 与 enc 同式，异或自反
    return (pos >> 12) ^ val
def poison(chunk, target):          # chunk 为已释放块的 user 地址
    edit(chunk, p64(enc(chunk, target)))
    malloc(SZ); return malloc(SZ)   # 第二次 malloc 才拿到 target
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 用明文地址写 `next` | 2.32+ 后崩在 `unaligned tcache chunk` 或返回垃圾 | 先算 `(chunk >> 12) ^ target`，`pos` 用 user 地址 |
| 只填 6 个块就 free victim | victim 进了 tcache，永远等不到 unsorted | 必须 7 个同尺寸块占满 `mp_.tcache_count` |
| `prev` 与 `victim` 不相邻 | `free(prev)` 报 `double free or corruption (!prev)` | 连续 `malloc` 保证相邻，且两 chunk 头地址差等于 chunk size |
| 第二次 `free(victim)` 前没腾槽位 | victim 直接进 unsorted，tcache 里没有它 | 先从 tcache `malloc` 一次，让 counts 从 7 降到 6 |
| 目标地址未 16 字节对齐 | `malloc(): unaligned tcache chunk detected` | 选对齐地址，或改打目标 ±8 后的对齐位置 |
| 2.34+ 仍去写 `__free_hook` | 符号存在但程序行为毫无变化 | 改用 `_IO_list_all` / `__exit_funcs` / `tls_dtor_list` |

## 进阶方向

- 2.42 起 `glibc.malloc.tcache_max` 把大块纳入 tcache，原有 unsorted 布局会整体前移，需要重排"填满槽位"的尺寸。
- `_IO_wfile_jumps` + `_wide_data` 的完整 FSOP 链，包含 `_IO_vtable_check` 的绕过细节。
- `PTR_DEMANGLE`（`__exit_funcs`、TLS dtor）的 guard 来源与 fork 场景下的爆破可行性。
- `tcache_thread_shutdown` 与 `malloc_consolidate` 在多线程、线程退出路径上的行为差异（按题给 libc 实测）。
- 直接攻击 `tcache_perthread_struct` 自身（堆首 chunk）以同时控制 64 个 bin 的计数与链表。

## 参考来源

1. GNU C Library 官方源码 `malloc/malloc.c`（tcache 与 `_int_malloc` 实现） https://sourceware.org/git/?p=glibc.git;a=tree;f=malloc;hb=HEAD 访问于 2026-12-10
2. how2heap 堆利用技巧仓库（`house_of_botcake.c`、`tcache_stashing_unlink_attack.c`） https://github.com/shellphish/how2heap 访问于 2026-12-10
3. libc-alpha 邮件列表归档（safe-linking 提案与讨论线程） https://sourceware.org/pipermail/libc-alpha/ 访问于 2026-12-10
4. CTF Wiki 仓库（tcache 与堆利用章节源文件） https://github.com/ctf-wiki/ctf-wiki 访问于 2026-12-10
5. glibc 2.32 Release Notes（safe-linking 与指针混淆变更） https://sourceware.org/glibc/wiki/Release/2.32 访问于 2026-12-10
6. glibc 2.34 Release Notes（移除 malloc hook、tcache key 改动） https://sourceware.org/glibc/wiki/Release/2.34 访问于 2026-12-10