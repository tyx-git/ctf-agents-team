---
title: "CTF Pwn - 堆风水与分配器行为"
categories: ["pwn"]
topics:
  - "glibc malloc 分配路径与 bin 层级判据"
  - "tcache_perthread_struct 布局与 key 字段检测"
  - "fastbin 上限、LIFO 与 dup into stack 条件"
  - "堆风水：确定性布置、合并方向与 mmap 阈值"
  - "malloc_info / pwndbg vis 等观测手段"
signals:
  - "题目二进制在 malloc/free 前后有大量可控分配，地址随机但不是完全不可预测"
  - "反编译里出现 calloc、realloc，或分配大小集中落在 0x20~0x410"
  - "需要判断某次 malloc 究竟从 tcache、fastbin 还是 unsorted bin 返回"
  - "exp 本地打通、远程不通，怀疑 libc 版本或分配器行为差异"
  - "老套路（__malloc_hook、unsorted bin attack）在新 libc 上失效"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 堆风水与分配器行为

> **适用版本**：glibc 2.23 / 2.27 / 2.31 / 2.35 / 2.39（Ubuntu 16.04 ~ 24.04 默认）；具体小版本行为差异标注为「需实测」
> **最后更新**：2026-12-08
> **覆盖**：分配路径判据、tcache/fastbin/unsorted/largebin 数据结构、堆风水确定性布置、观测手段、版本安全变更、musl/jemalloc/NT heap 对照
> **参考**：glibc 源码 `malloc/malloc.c`、how2heap、pwndbg 文档（详见文末）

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

先判断「这题到底考不考分配器行为」，再决定要不要花时间做风水。以下信号按优先级排列。

**信号一：分配规模与可控性。** 如果程序允许你指定 malloc 的 size（哪怕只有几档），并且 free 的时机/顺序部分可控，那么 bin 的链表顺序就是可利用的状态机。反之，如果 size 全部硬编码且只 free 一次，题目大概率考的是别的漏洞。

**信号二：是否存在 calloc / realloc。** `calloc` 会走 `_int_malloc` 而**跳过 tcache**（它要求清零，不能直接返回脏 chunk），这是绕开 tcache 计数限制的经典入口。`realloc` 在扩大时可能原地扩展、也可能搬移，搬移会 free 旧块，产生意料之外的 bin 状态。

**信号三：地址泄露的形态。** 泄露出的堆地址末位十六进制数字能反推 chunk 大小对齐（0x10 对齐），泄露出的 libc 地址与 `main_arena` 的偏移能反推 libc 版本。若题目只给一个堆地址，通常意味着预期解法是「相对偏移 + 风水」，而不是「绝对地址写」。

**信号四：libc 版本。** 拿不到 libc 时，用泄露的 `main_arena` 相关地址低位反查（如 unsorted bin 的 `fd` 指向 `main_arena+0x60` 附近），或用 `libc-database` 思路按符号偏移匹配。版本决定后面所有套路是否成立。

**第一步动作**：`checksec` + `file`，确认 PIE/Full RELRO；再 `strings` 找 libc 版本串；最后跑一次 `ldd`。不要在这一步就开始写 exp。

## 核心知识点

### 1. glibc 分配路径速查

`__libc_malloc(size)` 的实际顺序（2.26 之后带 tcache）：

1. `size` 加上 `SIZE_SZ`（请求大小转 chunk 大小），并做 `checked_request2size`；
2. 若 `tcache` 可用且 `tc_idx < mp_.tcache_bins`，走 `tcache_get`——**这一步在 `__libc_malloc` 里，不在 `_int_malloc` 里**；
3. 否则进 `_int_malloc`：先 `fastbin`（仅当 size 落在 fastbin 范围），再 `smallbin`（精确大小，FIFO 取出，触发 `unlink`），再 `unsorted bin`（扫描、分类、可能顺带切割），再 `largebin`（best-fit），最后 `top`；
4. `top` 不够则 `sysmalloc`，走 `brk` 扩展或 `mmap`。

判据速记：`fastbin` 命中要求 `size <= global_max_fast` 且 exact idx；`smallbin` 要求 `size < 0x400` 且对应 bin 非空；`unsorted` 是「先来先服务」的中转站，任何一次 malloc 都会先清空它到只剩最后一个。

**从返回地址判断来源**：

- 返回地址落在 `heap` 段低地址、且与已知 tcache chunk 距离为 0x10 的整数倍 → 大概率 `tcache_get`；
- 返回地址与 `main_arena` 的偏移为 `main_arena+0x60` 附近某个固定值 → 说明该 chunk 刚从 unsorted bin 摘除但 `fd/bk` 未被覆盖（残留指针），可用来泄露 libc；
- 返回地址紧邻 `top_chunk` → 由 `top` 切分，`top` 会随之上移；
- 返回地址不在 `heap` 段（例如 `0x7f...`）→ `mmap` 分配，`free` 后直接 `munmap`，不进入任何 bin。

`main_arena` 是 `malloc_state` 全局变量，位于 libc 的 `.data`/`.bss`，符号不一定导出；pwndbg 里 `p &main_arena` 可直接取。`main_arena+0x60` 是 `bins[0]`（unsorted bin 头）的常见说法，实际偏移随版本/结构体字段变化，**需实测**。

### 2. tcache 详规

`tcache_perthread_struct` 在第一次 malloc 时由 `_int_malloc` 分配（大小约 0x250，取决于 `TCACHE_MAX_BINS`），结构为：

```
typedef struct tcache_perthread_struct {
  uint16_t counts[TCACHE_MAX_BINS];      // 2.30+ 为 uint16_t，早期为 char
  tcache_entry *entries[TCACHE_MAX_BINS];
} tcache_perthread_struct;
```

- `TCACHE_MAX_BINS = 64`（默认），对应 `tcache_max` 约为 `0x410`（即最大可缓存 chunk 大小；请求 size ≤ 0x408 时可入 tcache，**需实测**具体边界）；
- 每个 bin 上限 `mp_.tcache_count = 7`，满 7 后 `free` 退回 fastbin/smallbin；
- `counts` 数组位置在结构体最前面，`entries` 紧随其后；因此 tcache 结构体本身被 overflow 时，先破坏 `counts` 再破坏 `entries`；
- 2.29 起每个 `tcache_entry` 增加 `key` 字段（实际是复用 `e->key` 存 `tcache_perthread_struct` 指针），`tcache_get` 时校验 `e->key == tcache`，`tcache_put` 时写入 `e->key = tcache`——这是 double-free 检测的核心；到 2.32 引入 safe-linking 后，`key` 与 `next` 两层保护并存，此时 `e->next` 是加密的而 `key` 是明文；
- `tcache_get` 的写法近似为：`tcache_entry *e = tcache->entries[tc_idx]; tcache->entries[tc_idx] = REVEAL_PTR(e->next); tcache->counts[tc_idx]--;`，2.32+ 的 `REVEAL_PTR` 是 safe-linking 解保护。

关键点：tcache **不做 size 校验**（只按 idx 索引），所以把 chunk 塞进错误 idx 的 tcache 链表后，下次该 idx 的 malloc 会直接返回它——这是 tcache poisoning 不需要伪造 size 的原因。

### 3. fastbin

- 上限 `global_max_fast`，默认 `0x80`（即 chunk size ≤ 0x80，请求 ≤ 0x78）；2.27+ 提供 `set_max_fast()`，可在运行时调大（某些题目会调）；
- 单链表，`fd` 指向下一个 chunk，**LIFO**：最后 free 的最先被 malloc；
- `size` 字段低三位：`PREV_INUSE(0x1)`、`IS_MMAPPED(0x2)`、`NON_MAIN_ARENA(0x4)`；fastbin 中的 chunk 在 `free` 时 `PREV_INUSE` 保持置位，因此不会与前一 chunk 合并；
- `fastbin dup`：连续两次 free 同一个 chunk。由于 fastbin 只在 `free` 时检查「顶部是否同一个 chunk」（2.27+ 的 `_int_free` 有 `if (old == p) malloc_printerr("double free or corruption (fasttop)")`），插入第三个 chunk 后再 free 一次可绕过；
- `fastbin_dup_into_stack`：在 fastbin 中制造 `A -> B -> A` 后，把 `A->fd` 伪造成目标地址（需目标地址+0x10 处有合法 size 字段），要求该地址可写且大小匹配 idx。

`free` 顺序影响合并：`free(A); free(B)` 时若 `B` 与 `A` 相邻且 `A` 已 free，`B` 会向后合并 `A`（`_int_free` 的 `nextchunk` 检查），合并后进 unsorted bin。想保留独立 chunk 就必须避免相邻空闲。

### 4. unsorted bin / largebin / smallbin

- `main_arena.bins[]` 是 128 个 `malloc_chunk` 头（成对 `fd/bk`），`bins[0]` 为 unsorted，`bins[1..64]` 为 smallbin，`bins[65..127]` 为 largebin；
- 一个空闲 chunk 在 unsorted bin 时，`fd`/`bk` 指向 `main_arena` 的对应 bin 头，所以**泄露 `fd` 即泄露 libc**；`main_arena+0x60` 之类偏移是定位基准；
- smallbin 精确匹配，取出时触发 `unlink`（2.27+ 有 `fd->bk == p && bk->fd == p` 校验，2.31+ 更严）；
- largebin 内部按大小**降序**排列，且多一层 `fd_nextsize`/`bk_nextsize` 维护「不同大小」的跳表；同一大小内按 `fd/bk` 链；
- `unsorted bin attack`：把 unsorted chunk 的 `bk` 改成目标地址-0x10，malloc 分类时执行 `bck->fd = unsorted_chunks(av)`，从而把 `main_arena+88` 写到目标。2.29+ 增加了 `if (bck->fd != victim)` 校验，该攻击基本失效，只剩 DoS 价值。

### 5. 堆风水（heap grooming）

风水的目标是**把随机变成确定**：让「下一次 malloc 返回的地址」可预测或至少可枚举。

- **建立空洞**：连续分配 N 个同大小 chunk，再 free 其中间隔的几个，形成固定间距的空洞；后续同大小 malloc 按 LIFO 从最近 free 的开始填；
- **顺序推断**：glibc 在 `top` 上分配是**地址递增**；从 bin 中取出是**链表顺序**（fastbin/tcache LIFO，smallbin FIFO）。因此「分配顺序 ≠ 地址顺序」，exp 里必须按实际 bin 语义推算，不能假设 `malloc` 顺序等于地址升序；
- **calloc 绕过 tcache**：`calloc` 不走 tcache，直接从 `_int_malloc` 拿，常用于在 tcache 满 7 后仍想拿到特定 chunk；
- **realloc 搬移**：`realloc(p, bigger)` 在 `p` 后方空间不足时会 `malloc` 新块 + `memcpy` + `free(p)`，这个隐式 `free` 会改变 bin 状态，是很多「莫名多出一个 chunk」的原因；
- **合并方向**：`free` 时用 `PREV_INUSE` 判断前块是否空闲，用 `prev_size` 定位前块；向后合并看 `nextchunk->size` 的 `PREV_INUSE`。想阻止合并，就让相邻块保持 allocated；
- **mmap 阈值**：`mp_.mmap_threshold` 默认 `0x20000`（128KB），超过则 `mmap` 独立映射，`free` 后 `munmap`，**不进入任何 bin**。想用大 chunk 做「永不干扰 bin 的填充块」时用这个阈值以上的分配。

### 6. 观测手段

- `malloc_info(0, stdout)`：输出 XML，含每个 arena 的 bin 统计（`sizes`/`free`/`fastbins`），适合脚本化解析；
- `malloc_stats()`：打印 arena 摘要（`system bytes`、`in use bytes`），快速看是否有 mmap 泄漏；
- pwndbg：`vis`（堆可视化，直观看到 chunk 与 bin 的连接）、`bins`（列出所有 bin 内容）、`heap`（heap 段信息）、`p *main_arena`（直接读 bin 头）；
- `gdb` 断点：`b _int_malloc` 后单步看走了哪个 `if` 分支；`b tcache_get`/`b _int_free` 观察命中；
- `ltrace -e malloc+free ./bin`：不启动 gdb 时快速看调用序列与返回值，适合确认「第几次 malloc 拿到哪个地址」。

判断「这次 malloc 从哪拿的」最可靠的方法是**在 gdb 里看返回值与 bin 的前后差异**：命中的 bin 链表头会变化，`top` 命中则 `top` 上移。

### 7. 版本差异

| 版本 | 关键变更 | 对老套路的影响 |
| --- | --- | --- |
| 2.27 | tcache 引入；`__malloc_hook` 仍在 | tcache poisoning 成为主流；hook 覆盖仍可用 |
| 2.29 | unsorted bin attack 加 `bck->fd` 校验；`tcache` double-free 检查加强 | unsorted attack 失效；需转向 tcache |
| 2.31 | `__malloc_hook`/`__free_hook` 仍存在；`unlink` 与 `_int_free` 校验继续收紧（具体条目需实测） | hook 仍是首选目标之一 |
| 2.32 | safe-linking（`PROTECT_PTR`）保护 tcache/fastbin 的 `fd`；`tcache key` 字段 | 直接写 `fd` 失效，需泄露 heap 基址做异或 |
| 2.34 | `__malloc_hook`/`__free_hook` **移除** | 转向 `exit_funcs`、`_IO_list_all`、`__printf_function_table` 等 |
| 2.35 | `_IO` 结构体与 vtable 校验加强（`_IO_vtable_check`） | FSOP 需绕过 vtable 检查 |
| 2.39 | 进一步收紧 `_int_free` 的 size/对齐校验，tcache 相关硬化 | 伪造 size 的容错空间变小，**需实测** |

safe-linking 的公式：`PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr`，即存储值 = 右移 12 位的自身地址异或真实指针。恢复时需要 `pos`（存储位置）或堆基址。

### 8. 与其它分配器的对照

- **musl mallocng**：以「group」为单位管理，按 size class 分组，group 内有 bitmap 标记占用；空闲链表是 group 级的，不存在 glibc 那种跨 size 的 bin 链。**换了 musl，tcache/fastbin 套路全部失效**，需要重新找 group 元数据溢出。
- **jemalloc**：size class 分级（small/large/huge），每个 arena 有 `run` 与 `bin`，元数据与用户数据分离且有冗余校验；`free` 后元数据写 `fd/bk` 的经典利用困难。
- **Windows NT heap**：`LFH`（Low Fragmentation Heap）按 bucket 管理，bucket 内有 `_HEAP_ENTRY` 头与 `UserBlocks` 双向链；还存在 `encoded` 指针（`EncodePointer`），直接覆写链表需先泄露 cookie。**Linux 堆题 exp 不能直接搬到 Windows**。

## 攻击链与解题流程

### Step 1：确认 libc 版本与分配器能力

- **目的**：确定 tcache 是否存在、`__malloc_hook` 是否还在、safe-linking 是否生效——这三件事决定后面所有路线。
- **命令**：`./libc.so.6` 不存在时用 `strings ./bin | grep -i "glibc"`；有 libc 则 `readelf -s libc.so.6 | grep -E "tcache|__malloc_hook|__free_hook"`。
- **失败分支**：若符号被 strip 且无版本串，改用泄露地址低位匹配 libc-database；仍失败则按「无 hook + 有 safe-linking」的最坏假设推进，先用泄露验证。

### Step 2：用泄露确定堆基址与 libc 基址

- **目的**：safe-linking 需要堆地址做异或，FSOP 需要 libc 基址。
- **命令**：在 gdb 中 `p/x $rebase(0x...)` 或跑一次程序看输出；pwndbg 里 `vis` 确认 chunk 相对位置。
- **失败分支**：若泄露只有一次且被后续操作覆盖，需在泄露后立刻 `printf`/`write` 落地；若完全无泄露，考虑 `partial overwrite`（只改低 12 位，绕过 ASLR）。

### Step 3：构造 bin 状态（风水）

- **目的**：让目标 chunk 处在「下一次 malloc 必然返回它」的位置。
- **命令**：脚本化 `alloc(n)`/`free(i)` 序列，gdb 里每步 `bins` 对比。
- **失败分支**：若实际返回值与预期不符，检查是否被 tcache 截胡（`counts[idx]` 是否已满 7）、是否发生合并（相邻块是否空闲）、是否走了 mmap（size 是否超 0x20000）。

### Step 4：写入目标（poisoning / 覆写）

- **目的**：把「下一次 malloc 的返回地址」改成目标结构（`__free_hook`、`exit_funcs`、`_IO_list_all`、栈上返回地址）。
- **命令**：`p &__free_hook` 或 `p &_IO_list_all` 取偏移；脚本里 `target = libc_base + offset`。
- **失败分支**：2.32+ 写 `fd` 前必须先 `PROTECT_PTR`；若目标地址未对齐或 size 字段非法，`malloc` 会直接 abort（`malloc(): unaligned chunk` 之类）。

### Step 5：触发与稳定化

- **目的**：让程序走到被覆写的函数指针，且不因堆破坏提前崩溃。
- **命令**：先本地跑 10 次确认稳定，再远程跑；`set MALLOC_CHECK_=0` 排除环境干扰。
- **失败分支**：远程崩溃但本地正常，优先怀疑 libc 小版本差异（tcache 上限、校验强度）；其次怀疑远程开了 `MALLOC_PERTURB_` 或 ASLR 更强。

## 常见变体与绕过

| 变体 | 触发条件 | 关键点 | 失效版本 |
| --- | --- | --- | --- |
| tcache poisoning | 可写 freed chunk 的 `next` | 不需伪造 size，直接改 `next` | 2.32+ 需 safe-linking 解保护 |
| tcache dup | 同一 idx 被 free 两次 | 2.29+ 有 `key` 校验，需先清 `key` | 2.29+ |
| fastbin dup | fastbin 范围内 double free | 插入第三个 chunk 绕过 top 检查 | 一直可用（需 size 合法） |
| fastbin dup into stack | 可得栈地址 | 目标地址需有合法 size 字段 | 需栈泄露 |
| unsorted bin attack | 可改 unsorted chunk 的 `bk` | 写 `main_arena+88` 到目标 | 2.29+ 基本失效 |
| largebin attack | 可改 largebin chunk 的 `bk_nextsize` | 写堆地址到目标，常用于改 `_IO_list_all` | 2.31+ 校验增强，需精确布局 |
| house of spirit | 可伪造 fake chunk 并 free | 需满足 size 与 `nextchunk` 校验 | 2.31+ 更严 |
| FSOP (`_IO_FILE`) | 可写 `_IO_list_all` 链 | 伪造 vtable / `_chain` | 2.35+ vtable 校验 |
| `exit_funcs` 覆写 | 可写 libc 数据段 | `__run_exit_handlers` 调用链 | 2.34+ 结构体指针加密（`PTR_MANGLE`） |
| `__free_hook` 覆写 | hook 仍存在 | 需一次 `free()` 触发 | 2.34+ 已移除 |

## 工具与脚本模板

| 工具 | 版本/说明 | 用途 |
| --- | --- | --- |
| pwndbg | 2023+ 任意版本 | `vis`/`bins`/`heap` 可视化 |
| pwntools | 4.10+ | `process`/`remote`/`ELF`/`ROP` |
| glibc 源码 | 对应版本 `malloc/malloc.c` | 查 `_int_malloc` 分支 |
| libc-database | 最新 | 按符号偏移反查 libc 版本 |
| how2heap | 最新 | 每个技巧的最小复现 |
| `ltrace` | 系统自带 | 观察 malloc/free 序列 |

```python
from pwn import *
context.binary = elf = ELF("./chall")
libc = ELF("./libc.so.6")
p = process("./chall")

def alloc(idx, size, data=b"A"):
    p.sendlineafter(b"> ", b"1")
    p.sendlineafter(b"idx: ", str(idx).encode())
    p.sendlineafter(b"size: ", str(size).encode())
    p.sendafter(b"data: ", data)

def free(idx):
    p.sendlineafter(b"> ", b"2")
    p.sendlineafter(b"idx: ", str(idx).encode())

# 风水模板：先铺 16 个 0x60，再按间隔 free 制造空洞
for i in range(16):
    alloc(i, 0x58)
for i in range(1, 16, 2):
    free(i)
```

```python
# safe-linking 下的 tcache poisoning（2.32+）
def protect(pos, ptr):
    return (pos >> 12) ^ ptr

heap_leak = 0x555555559000          # 需实测拿到
target = libc.address + libc.sym["__free_hook"]   # 2.34+ 换 exit_funcs
encoded = protect(chunk_addr, target)
edit(0, p64(encoded))
```

```bash
# gdb 观测：断在 _int_malloc，看走了哪个分支
gdb -q ./chall -ex "b _int_malloc" -ex "run" \
    -ex "p/x chunksize" -ex "p/x av->top" -ex "bins"
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 | 修正 |
| --- | --- | --- | --- |
| 以为 malloc 按地址升序返回 | 地址与预期不符 | `vis` 看 chunk 实际位置 | 按 bin 语义（LIFO/FIFO）推算 |
| 忽略 tcache 先截胡 | free 后未进 fastbin | `p tcache->counts[idx]` | 先把 tcache 填满 7 个 |
| 忘记 tcache 上限 7 | 第 8 个 free 行为突变 | 数 `counts` | 用 calloc 或换 idx |
| 相邻 chunk 合并 | 空洞消失、size 变大 | `bins` 看 unsorted 里的大块 | 保留中间 chunk allocated |
| size 未加 `SIZE_SZ` | 请求 0x60 实际 chunk 0x70 | `p/x chunk_size` | 按 chunk size 而非请求 size 索引 |
| mmap 阈值误判 | 大 chunk 不进 bin | `p mp_.mmap_threshold` | 超过 0x20000 改用别的策略 |
| safe-linking 未解保护 | `malloc` 返回野地址 | 打印编码前后值 | `PROTECT_PTR` 正反算 |
| 远程 libc 不同 | 本地通远程崩 | `ldd` 对比 / 泄露偏移 | 用目标 libc 重跑 |
| `realloc` 隐式 free | 多出未知空闲块 | `ltrace` 看调用 | 把 realloc 当 malloc+free 建模 |
| hook 已被移除 | `libc.sym[...]` 为 None | 2.34+ 检查符号 | 改 `exit_funcs`/FSOP |

## 进阶方向

- **读 `_int_malloc` 源码的 unsorted 扫描循环**：理解「为什么一次 malloc 会把 unsorted 清空到只剩一个」，这是很多风水失败的根因。
- **largebin 的 `fd_nextsize` 跳表**：掌握后可以做 largebin attack 写任意堆地址，配合 `_IO_list_all` 完成 FSOP。
- **`exit_funcs` 的 `PTR_MANGLE`**：2.34+ 的指针加密依赖 `fs:[0x30]` 的 guard，研究其泄露路径。
- **`_IO_FILE` 的 vtable 校验绕过**：2.35+ 的 `_IO_vtable_check` 与 `__libc_IO_vtables` 段布局。
- **跨分配器迁移**：把同一道题在 musl / jemalloc 下重做，理解「哪些结论是 glibc 特有」。
- **自动化风水**：用符号执行或约束求解搜索 alloc/free 序列，而非手工试。

## 参考来源

### 1. glibc 源码 `malloc/malloc.c`
https://sourceware.org/git/?p=glibc.git;a=blob;f=malloc/malloc.c —— 分配路径与 bin 结构的唯一权威。访问于 2026-12-08

### 2. how2heap（shellphish）
https://github.com/shellphish/how2heap —— 每个技巧的最小复现代码，按 libc 版本分目录。访问于 2026-12-08

### 3. pwndbg 文档
https://github.com/pwndbg/pwndbg —— `vis`/`bins`/`heap` 命令说明。访问于 2026-12-08

### 4. glibc wiki - MallocInternals
https://sourceware.org/glibc/wiki/MallocInternals —— arena、bin、chunk 的官方图解。访问于 2026-12-08

### 5. libc-database
https://github.com/niklasb/libc-database —— 按符号偏移反查 libc 版本。访问于 2026-12-08

### 6. pwntools 文档
https://docs.pwntools.com/en/stable/ —— `ELF`/`process`/`remote` 与打包工具。访问于 2026-12-08

### 7. CTF Wiki - 堆溢出
https://ctf-wiki.org/pwn/linux/user-mode/heap/overview/ —— 中文入门到进阶的堆利用索引。访问于 2026-12-08

### 8. jemalloc 文档
https://jemalloc.net/jemalloc.3.html —— size class 与 arena 设计。访问于 2026-12-08

### 9. musl libc 源码
https://git.musl-libc.org/cgit/musl/tree/src/malloc —— `mallocng` 的 group 管理实现。访问于 2026-12-08
