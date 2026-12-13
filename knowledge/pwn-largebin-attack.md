---
title: "CTF Pwn - Large Bin Attack 与 unsorted bin 细节"
categories: ["pwn"]
topics:
  - "largebin 的 fd_nextsize/bk_nextsize 排序链"
  - "unsorted bin 扫描与排序窗口"
  - "glibc 2.30/2.31/2.35 的检查演进"
  - "单写原语与二次利用（tcache/global_max_fast/FSOP）"
  - "崩溃定位与 gdb 观测"
signals:
  - "chunk 整块尺寸 ≥0x400（64 位）后，fd_nextsize/bk_nextsize 非空且指向自身或同 bin 的块"
  - "free 后 chunk 的 fd/bk 等于 main_arena+0x60 附近的 arena 地址，可直接泄 libc"
  - "libc 版本串命中 GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9.x) / 2.35-0ubuntu3.x"
  - "malloc 报 malloc(): corrupted double-linked list (not small) 或 malloc(): largebin double linked list corrupted"
  - "同尺寸 tcache 计数已满 7，free 仍不落 unsorted bin（被 tcache 优先截获）"
  - "nm -D libc.so.6 中 __free_hook/__malloc_hook 无输出（2.34+ 已移除）"
  - "checksec 显示 Full RELRO + PIE，但堆上存在 off-by-one/溢出可改到 nextsize 字段"
load_when: "目标 glibc 为 2.23–2.41 且存在大 chunk 的 UAF/溢出，出现上述信号、需要判断 largebin 写原语是否可用时加载本文"
---

# CTF Pwn - Large Bin Attack 与 unsorted bin 细节

> **适用版本**：glibc 2.23–2.41；重点 2.26（tcache 引入）、2.29（tcache key）、2.30（largebin 摘链检查）、2.31、2.32（safe-linking）、2.34（hooks 移除）、2.35、2.39+
> **最后更新**：2026-12-13
> **覆盖**：largebin 索引与 nextsize 链、unsorted→largebin 排序窗口、2.30/2.31/2.35 检查演进、单写变体与二次利用、tcache 协同、崩溃定位
> **参考**：glibc MallocInternals、how2heap、glibc 源码 `malloc/malloc.c`、CTF Wiki ptmalloc2、pwndbg 文档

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

### 判读：看到 X 说明 Y

- **看到 chunk 的 `size & ~7` ≥ 0x400（64 位）**：说明它属于 largebin 区间（`in_smallbin_range()` 为假），`fd_nextsize`/`bk_nextsize` 才有意义。
- **看到 free 后 chunk 的 `fd` 指向 `main_arena+0x60` 附近**：说明它在 unsorted bin（`bins[0]` 的地址），这是最直接的 libc 泄漏源。
- **看到 free 后 chunk 的 `fd_nextsize == bk_nextsize == 自身`**：说明它是 largebin 里唯一的块，刚完成首次插入；此时再插入同 bin 的块才会走排序写回。
- **看到 `__free_hook` 有符号**：说明 glibc ≤2.33，largebin 写可以一步到位把堆指针写进 hook，再配合 tcache 投毒。
- **看到 `__free_hook` 无符号**：说明 2.34+，必须换目标：`_IO_list_all`、`mp_.tcache_bins`、`global_max_fast`、`exit_funcs`、`tls_dtor_list`。
- **看到报错 `corrupted double-linked list (not small)`**：说明命中了 2.30+ 的 largebin 摘链回指校验，当前写法在"移除"路径而非"插入"路径。
- **看到报错 `largebin double linked list corrupted (nextsize)`**：说明目标版本在插入路径也加了校验，经典单写已被封，需要换 bin 或降级目标。
- **看到 tcache `counts[i] == 7`**：说明该尺寸的 tcache 已满，第 8 次 free 才会进 unsorted/largebin；没满时所有"free 到 unsorted"的脚本都会失效。
- **看到 `global_max_fast` 被写成一个大值**：说明 fastbin 的 size 上限被放大，可以构造超大 fastbin chunk 做任意地址分配。
- **看到 checksec 是 Full RELRO + PIE**：说明 GOT 不可写，只能打 libc 内部结构，largebin 的写入目标要重新选。

### 决策：看到 X → 下一步

- 看到目标 size 落在 tcache 范围且 tcache 未满 → 下一步：先 malloc 同尺寸 7 次再 free，把 tcache 填满，否则 chunk 永不进 unsorted。
- 看到 unsorted 里已有大 chunk → 下一步：在溢出里只改 `bk_nextsize` 为目标减 0x20，保持 `fd/bk` 合法，减少触发 `unsorted double linked list corrupted` 的概率。
- 看到目标地址是 `__free_hook`（≤2.33）→ 下一步：确认写入值是堆指针后，用 tcache 投毒把 `free_hook` 改成 `system`，再 free 一个内容为 `/bin/sh` 的块。
- 看到目标地址是 libc 只读段 → 下一步：放弃直接写，改选可写数据段（`_IO_list_all`/`mp_`/`__exit_funcs`）或先做 mprotect 类原语。
- 看到 largebin 里只有一个块 → 下一步：再 free 一个同尺寸大块制造"非空 bin"，否则走空 bin 分支不产生目标写。
- 看到 2.30 以下（2.23–2.29）→ 下一步：可以放心用"摘链 + nextsize"的旧变体，写两个地址；2.30 以上只走插入路径。
- 看到 2.32+ 且要动 tcache → 下一步：先泄露堆地址做 safe-linking 解码（`PROTECT_PTR` 用 `pos >> 12` 异或）。
- 看到 2.35 且要 FSOP → 下一步：改用 `_IO_wfile_jumps` + `_wide_data` 的 house of apple 2 布局，`_IO_file_jumps` 的老偏移多半失效。

### 补测清单（按序执行，命中即止）

1. `strings -a libc.so.6 | grep 'GNU C Library'`：先钉死版本，所有偏移由此决定。
2. `readelf -sW libc.so.6 | grep -E 'main_arena|__free_hook|_IO_list_all|global_max_fast'`：确认符号是否存在。
3. gdb 里 `p &main_arena`、`p main_arena.bins[64]`：确认 bins 布局与 `fd_nextsize` 字段可达。
4. `p tcache`（pwndbg）或 `p *(tcache_perthread_struct*)$tcache`：确认 counts 是否已满 7。
5. `heap`/`vis_heap_chunks`（pwndbg）：确认目标大 chunk 的 `size` 与相邻块状态。
6. 在 `_int_malloc` 下断，`p victim`、`p fwd`、`p bck`：确认实际走的分支。

## 核心知识点

### chunk 字段与 largebin 索引

- 64 位下 `p` 指向 chunk 起始（`prev_size`），`p+0x8` 是 `size`，用户区从 `p+0x10` 开始：`p+0x10`/`p+0x18` 是 `fd`/`bk`，`p+0x20`/`p+0x28` 是 `fd_nextsize`/`bk_nextsize`，写 payload 时按这组偏移算。
- 32 位下整体减半：`prev_size`/`size` 各 4 字节，`fd`/`bk` 在用户区起点，`fd_nextsize`/`bk_nextsize` 紧随其后。
- `size` 低 3 位是标志：`PREV_INUSE=1`、`IS_MMAPPED=2`、`NON_MAIN_ARENA=4`；`chunksize(p) = size & ~7`（32 位 `& ~7` 同样适用，因为对齐是 16/8）。
- largebin 从 1024 字节整块尺寸开始（`in_smallbin_range(sz) = sz < 1024`），`smallbin` 是 64 个精确尺寸 bin，largebin 是 64 个范围 bin。
- 同一个 largebin 内的块按 size **降序**排列；`fd_nextsize` 从大到小串成环，`bk_nextsize` 反向；`fd`/`bk` 仍维持普通双向链。
- `bin->fd_nextsize` 指向该 bin 最大块，`bin->bk_nextsize` 指向最小块；空 bin 时两者都指向 bin 自身。
- `largebin_index_64` 是位运算映射，尺寸落在哪个 bin 决定了"能不能凑到同一个 bin 里排序"。
- 用户区指针 = chunk 地址 + 0x10（64 位）/ + 0x8（32 位）；写 payload 时所有偏移都要减这个头长度再算。
- `malloc_usable_size()` 返回 `chunksize - 0x8`（64 位），不要用它反推 chunk 起始。

```c
/* glibc 2.31 malloc/malloc.c 的 largebin 索引（节选，随版本可能微调） */
#define largebin_index_64(sz)                                              \
  (((((unsigned long) (sz)) >> 6) <= 48) ? 48 + (((unsigned long) (sz)) >> 6) \
   : ((((unsigned long) (sz)) >> 9) <= 20) ? 91 + (((unsigned long) (sz)) >> 9) \
   : ((((unsigned long) (sz)) >> 12) <= 10) ? 110 + (((unsigned long) (sz)) >> 12) \
   : ((((unsigned long) (sz)) >> 15) <= 4) ? 119 + (((unsigned long) (sz)) >> 15) \
   : ((((unsigned long) (sz)) >> 18) <= 2) ? 124 + (((unsigned long) (sz)) >> 18) \
   : 126)
```

| 尺寸（64 位整块） | 区间 | 能否被 largebin attack 用 |
|---|---|---|
| 0x20–0x400 | tcache/smallbin | 不行，需先抬到 ≥0x400 |
| 0x410–0x430 | largebin 64–65 | 常用（一个 bin 覆盖 0x40 步长） |
| 0x800–0xc00 | largebin 中段 | 常用，注意与 tcache 峰值错开 |
| >0x10000 | largebin 尾部范围 bin | 一个 bin 覆盖极大区间，排序遍历代价高 |

### unsorted bin 到 largebin 的排序窗口

- `free` 一个大块先进 unsorted bin（`bins[0]`），此时它的 `fd`/`bk` 都指向 `main_arena+0x60`，这就是泄漏窗口。
- 下一次 `malloc` 会从 `unsorted_chunks(av)->bk` 开始扫描，把不匹配的块"归位"到 smallbin 或 largebin，归位过程就是攻击窗口。
- 排序窗口的判据：free 后 `fd_nextsize` 还是旧值（通常为 0），一旦执行过任何一次会触发排序的 `malloc`，它就被写成自身或同 bin 的块。
- 触发排序最省事的请求：`malloc(size_just_larger)`，只要大于该 chunk 的尺寸就会把它从 unsorted 挤到 largebin。
- tcache 在 2.26+ 会截获 free：同尺寸 tcache 未满时块根本不进 unsorted，脚本表现为"free 了但 fd 还是旧值"。
- 未排序块被归位前，对它的 `bk_nextsize` 写入不会被任何检查发现——这是 largebin attack 只改一个字段就能生效的原因。
- `unsorted_chunks(av)->bk = bck; bck->fd = unsorted_chunks(av);` 这两行是 unsorted bin attack 的写点，与 largebin attack 是两条不同的路，别混用。
- 排序会按"从大到小"遍历 `fd_nextsize` 找插入点，如果 `fd_nextsize` 被写成野指针，崩溃点在 `_int_malloc` 的遍历循环里，而不是在写回处。

### 单写原语的精确路径

- 目标代码行是 `victim->bk_nextsize->fd_nextsize = victim;`，等价于 `*(bk_nextsize + 0x20) = victim`。
- 所以攻击者只需要把某个"将要参与排序的块"的 `bk_nextsize` 改成 `target - 0x20`，目标地址就会被写入 `victim` 的堆地址。
- 前提是目标 bin 非空（`fwd != bck`），否则走空 bin 首插分支，只做自指，不产生外部写。
- 另一个前提是该块能通过前面的 unsorted 校验（`bck->fd == victim`），所以 `bk` 不能乱改；只改 `bk_nextsize` 最稳。
- 写入值固定是 `victim` 的地址，不能写任意值；想写 `system` 必须先有"把堆指针变成函数指针"的二次步骤。
- 二次步骤一：写 `__free_hook`（≤2.33）得到"hook 指向堆"，再用堆上的 tcache 投毒把 hook 内容改成 `system`。
- 二次步骤二：写 `_IO_list_all` 得到"链表头指向堆上的 fake FILE"，配合 FSOP 走 `_IO_str_overflow`/`_wide_data`。
- 二次步骤三：写 `global_max_fast`，把 fastbin 上限抬到极大，随后任意尺寸都能走 fastbin，绕开 largebin 的校验。
- 二次步骤四：写 `mp_.tcache_bins`（2.30+），把 tcache 覆盖范围从 0x410 扩到更大，之后同尺寸 free 直接进 tcache，任意写更简单。

```c
/* glibc 2.31 _int_malloc：非空 largebin 的插入分支（节选） */
victim->fd_nextsize = fwd;
victim->bk_nextsize = fwd->bk_nextsize;          /* 关键：从这里取 attacker 可控值 */
fwd->bk_nextsize = victim;
victim->bk_nextsize->fd_nextsize = victim;       /* *(bk_nextsize + 0x20) = victim */

/* 若 victim 比 bin 里最小的块还小，则走另一支： */
fwd = bck;
bck = bck->bk;
victim->fd_nextsize = fwd->fd;
victim->bk_nextsize = fwd->fd->bk_nextsize;
fwd->fd->bk_nextsize = victim->bk_nextsize->fd_nextsize = victim;
```

| 写入目标 | 版本 | 写入值 | 触发方式 |
|---|---|---|---|
| `__free_hook` | ≤2.33 | 堆指针 | free 一个可控块 |
| `_IO_list_all` | 全版本 | 堆指针 | `exit`/`fflush` 遍历 FILE 链 |
| `global_max_fast` | 全版本 | 堆指针（巨大值） | 下一次 free 走 fastbin |
| `mp_.tcache_bins` | 2.30+ | 堆指针（巨大值） | 下一次 free 进 tcache |
| `__exit_funcs`/`initial` | 全版本 | 堆指针 | `exit()` 遍历 |

### 版本演进与检查

- 2.23–2.29：摘链时没有 `fd_nextsize`/`bk_nextsize` 回指校验，旧变体可以一次写两个地址。
- 2.26：tcache 引入，所有 free 先走 tcache，largebin 攻击必须先填满 7 个槽。
- 2.29：tcache 增加 `key` 字段（`e->key = tcache`），double-free 检测上线，earlier 的直接双 free 失效。
- 2.30：`unlink_chunk()` 增加大块回指校验：`p->fd_nextsize->bk_nextsize != p || p->bk_nextsize->fd_nextsize != p` 报 `corrupted double-linked list (not small)`；封的是"摘链"变体，插入路径仍可用。
- 2.31：仍是 largebin attack 的黄金版本，`main_arena` 偏移与 2.27 不同，必须用 `libc.sym['main_arena']` 动态取。
- 2.32：safe-linking 上线，tcache/fastbin 的 `fd` 变成 `(pos >> 12) ^ ptr`；largebin 写的是未编码的堆指针，反而成了"绕过 safe-linking 的地址泄漏"。
- 2.34：`__malloc_hook`/`__free_hook`/`__realloc_hook`/`__memalign_hook` 全部移除，目标转向 `_IO_list_all`、`mp_`、`__exit_funcs`。
- 2.35：`main_arena`/`_IO_2_1_stdout_` 偏移与 2.31 不同；FSOP 需按 `_wide_data` 布局重做，`_IO_file_jumps` 老用法失效。
- 2.39+：`_IO` 相关校验继续加强，house of apple 系列要在目标 libc 上逐字段核对，不能照抄博客偏移。

| 版本 | 新增检查 | 对 largebin attack 的影响 | 替代目标 |
|---|---|---|---|
| 2.26 | tcache | 需先填满 7 槽 | `__free_hook` |
| 2.29 | tcache key | 直接双 free 失效 | unsorted/largebin 路径 |
| 2.30 | 大块摘链回指校验 | 旧"摘链"变体失效，插入写仍可用 | 插入路径、`global_max_fast` |
| 2.32 | safe-linking | 只影响 tcache/fastbin fd | 用 largebin 泄漏原始堆指针 |
| 2.34 | hooks 移除 | 不能写 hook | `_IO_list_all`、`mp_`、`exit_funcs` |
| 2.35 | `_wide_data` 布局变化 | FSOP 偏移全部重算 | house of apple 2 |

### 崩溃排查与 gdb 观测

- 崩在 `_int_malloc` 的 `fd_nextsize` 遍历循环 → `fd_nextsize` 被写成野指针或未对齐地址，先把它指回自身或合法块。
- 报 `malloc(): corrupted unsorted chunks` → 改 `bk` 时破坏了 `bck->fd == victim`，只改 `bk_nextsize`，或把 `bk` 指回 arena。
- 报 `corrupted double-linked list (not small)` → 走了 2.30+ 的摘链路径，说明你要的块被 `malloc` 精确命中并被 `unlink_chunk`，换一个尺寸或换触发方式。
- 报 `malloc(): largebin double linked list corrupted (nextsize)` → 插入路径也加了校验，检查 `fwd->bk_nextsize->fd_nextsize == fwd` 是否成立（通常不成立，说明该版本已封）。
- 目标地址没变但程序正常 → 走了空 bin 首插分支，或 `tcache` 截获导致根本没进 unsorted；用 gdb 断点确认 `victim` 与 `fwd`。
- 写完目标后下一次 `malloc` 崩 → 写入值（堆指针）被当成链表指针使用，检查该目标是否要求合法指针。
- gdb 观测命令：`p main_arena.bins[64]`、`x/8gx &main_arena.bins[64]`、`p *(mchunkptr)(main_arena.bins[64].fd)`。

## 攻击链与解题流程

### Step 1：钉死版本与目标 bin

**目的**：先确定 largebin 写是否可用、写到哪个地址、tcache 会不会截胡。
**命令**：`strings -a libc.so.6 | grep 'GNU C Library'`；`readelf -sW libc.so.6 | grep -E 'main_arena|__free_hook|_IO_list_all|global_max_fast'`；`pwn checksec ./chal`。
**失败分支**：libc 无版本串 → 用 `readelf -n libc.so.6` 取 build-id，去 libc-database 反查；2.34+ 无 `__free_hook` 则直接把目标改成 `_IO_list_all` 或 `mp_`。

### Step 2：把大块送进 unsorted

**目的**：制造一个"尚未排序"的大 chunk，作为后续写字段的载体。
**命令**：pwntools 里 `[malloc(0x428) for _ in range(8)]` 填满同尺寸 tcache，再 `free(chunk)`；gdb 里 `p/x *(unsigned long*)(chunk+0x10)` 确认 fd 指向 arena。
**失败分支**：free 后 fd 不变 → tcache 未满，补 malloc+free 到 7 个；若 `size` 落进 smallbin 范围 → 把请求抬到 ≥0x400 整块。

### Step 3：泄漏 libc 与 heap

**目的**：拿到 `main_arena` 地址与堆基址，才能算出目标绝对地址。
**命令**：读被 free 块的 `fd`，`libc_base = leaked - libc.sym['main_arena'] - 0x60`；堆地址用同块相邻 chunk 或 `fd_nextsize` 泄漏。
**失败分支**：泄漏被 `\x0a`/`\x00` 截断 → 改用 `puts` 或 `printf("%s")`；没有输出原语 → 用 partial overwrite 或先打 `stdout` 结构造泄漏。

### Step 4：改 nextsize 并触发排序

**目的**：让 `*(target) = victim` 真正发生。
**命令**：`edit(idx, p64(0) + p64(target - 0x20))` 只覆盖 `bk_nextsize`；再 `malloc(0x500)` 触发排序；gdb 在 `_int_malloc` 断点看 `victim->bk_nextsize`。
**失败分支**：目标未变 → 检查是否空 bin（补一个同尺寸块）、是否被 tcache 截获、`target-0x20` 是否对齐；报 `not small` → 说明块被摘链，换尺寸重新触发。

### Step 5：二次利用拿 shell

**目的**：把"堆指针写入"变成控制流。
**命令**：≤2.33 用 tcache 投毒把 `__free_hook` 改成 `system` 并 free 含 `/bin/sh` 的块；2.34+ 伪造 fake FILE 挂到 `_IO_list_all`，或改 `global_max_fast` 后走 fastbin 任意地址分配。
**失败分支**：hook 写不进去（只读/已移除）→ 换 FSOP；FSOP 崩在 vtable 校验 → 换 `_IO_wfile_jumps`+`_wide_data` 的 house of apple 2；全失败则回退到栈上返回地址覆盖。

## 常见变体与绕过

- **单写插入变体**：只改 `bk_nextsize`，靠一次排序插入把 `victim` 写到 `target`；判据是 `target` 处出现一个堆区间内的指针，且与 `victim` 相等。
- **双写变体（2.29 及以前）**：连续两次插入分别命中两个目标，或利用摘链时的两条赋值各写一处；判据是两个目标同时被写成堆指针。
- **unsorted bin attack 混淆变体**：改 `bk` 让 `bck->fd = unsorted_chunks(av)` 生效，写入的是 arena 指针而非堆指针；判据是目标值落在 libc 映射区间。
- **largebin + tcache 投毒**：先用 largebin 把堆指针写到 `__free_hook`，再用 tcache 把 hook 改成 `system`；判据是 `x/gx &__free_hook` 先变成堆地址、后变成 libc 地址。
- **global_max_fast 放大**：把 `global_max_fast` 写成堆指针（巨大值），之后任意尺寸 free 都进 fastbin；判据是 `p global_max_fast` 变成 0x7f... 级数值。
- **mp_.tcache_bins 放大（2.30+）**：把 tcache 覆盖范围扩大，超大块 free 也进 tcache；判据是 free 后 `tcache->counts` 在原本不该有的索引上 +1。
- **house of orange 无 free 变体**：改 top size 触发 `sysmalloc`，把旧 top 免费送进 unsorted，再做 largebin 写；判据是没有任何显式 `free` 调用却出现 unsorted 块。
- **2.35 FSOP 变体**：把堆指针写进 `_IO_list_all` 后伪造 `_IO_wfile_jumps` + `_wide_data`；判据是崩溃点在 `_IO_wfile_overflow`/`_IO_wdoallocbuf` 而不是 `_IO_file_overflow`。
- **32 位变体**：所有偏移减半，`main_arena` 泄漏点是 `+0x38` 一类的不同值，必须按本地结构体实测；判据是泄漏值减去符号后能对上映射基址。
- **写 tcache_perthread_struct**：把堆指针写到 tcache 的 `entries` 数组，直接获得任意地址分配；判据是下一次同尺寸 `malloc` 返回目标地址。

## 工具与脚本模板

- `pwntools`：`ELF`/`libc.sym`/`p64`/`flat`，以及 `process`/`remote` 统一交互。
- `pwndbg`：`bins`、`largebins`、`heap`、`vis_heap_chunks`、`tcachebins`，直接看 nextsize 链。
- `gef`：`heap chunks`、`bins`，与 pwndbg 二选一。
- `pwninit`：自动补 `ld.so` 与 libc，保证本地堆布局与远程一致。
- `patchelf --set-interpreter ./ld.so --set-rpath .`：手工换运行时。
- `libc-database`：`./find build-id <id>` 或 `./find printf <低 12 位>` 反查 libc。
- `glibc-all-in-one`：`python3 download 2.31-0ubuntu9.9` 批量取版本。
- `one_gadget`：拿到控制流后选 gadget（详见同批 one_gadget 一篇）。
- `ROPgadget`/`ropper`：`--search "pop rdi"` 找二次利用所需 gadget。
- `readelf -sW`/`nm -D`：确认符号与 hook 是否存在。
- `gdb` 的 `p main_arena.bins[i]`：手工验证 bin 链，不依赖插件。
- `how2heap` 对应版本目录：`glibc_2.31/large_bin_attack.c` 可直接编译复现。

```python
#!/usr/bin/env python3
# 依赖：pwntools；本地需与远程同版本 libc
from pwn import *
context.update(arch='amd64', os='linux', log_level='debug')
libc = ELF('./libc.so.6', checksec=False)
io = process('./chal')
# io = remote('127.0.0.1', 9999)

def add(size, data=b''):
    io.sendlineafter(b'> ', b'1')
    io.sendlineafter(b'size: ', str(size).encode())
    io.sendafter(b'data: ', data)

def delete(idx):
    io.sendlineafter(b'> ', b'2')
    io.sendlineafter(b'idx: ', str(idx).encode())

def edit(idx, data):
    io.sendlineafter(b'> ', b'3')
    io.sendlineafter(b'idx: ', str(idx).encode())
    io.sendafter(b'data: ', data)

# 1) 填满 tcache 后把大块 free 进 unsorted，读 fd 泄 libc
# 2) 只改 bk_nextsize = target - 0x20
# 3) malloc 一个更大的块触发排序，*(target) = victim
# 4) 用 tcache 投毒把 hook 换成 system（≤2.33）
```

```gdb
# 观察 largebin 链与排序写回
set pagination off
break _int_malloc
commands
  silent
  printf "victim=%p size=%#lx\n", victim, chunksize(victim)
  if (victim->bk_nextsize)
    printf "bk_nextsize=%p -> fd_nextsize=%p\n", victim->bk_nextsize, victim->bk_nextsize->fd_nextsize
  end
  continue
end
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| free 后 fd 仍指向原值，目标未变 | 同尺寸 tcache 未满，块根本没进 unsorted | 先 malloc 7 次同尺寸填满 tcache |
| 目标地址被写成 arena 指针而非堆指针 | 走的是 unsorted bin attack 的 `bck->fd` 写点 | 只改 `bk_nextsize`，不要动 `bk` |
| 报 `corrupted double-linked list (not small)` | 块被 `unlink_chunk` 摘链，命中 2.30+ 校验 | 换尺寸让目标块走插入而非摘链 |
| 目标没变但程序正常 | bin 为空，走了首插自指分支 | 先 free 一个同尺寸块制造非空 bin |
| 崩溃在 `_int_malloc` 的 nextsize 遍历 | `fd_nextsize` 被写成野指针或未对齐值 | 把 `fd_nextsize` 指回自身或合法块 |
| 写完后再 malloc 立刻崩 | 写入值（堆指针）被当成合法链表指针使用 | 选不要求指针合法性的目标，或先做伪造结构 |
| 2.34+ 找不到 `__free_hook` | hooks 已被移除 | 改 `_IO_list_all`/`mp_`/`exit_funcs` |
| safe-linking 解出的 fd 是乱码 | 2.32+ tcache fd 编码为 `(pos>>12)^ptr` | 用堆地址做异或解码，别直接当指针 |

- **验证：** 只有在 gdb 里看到 `victim->bk_nextsize == target - 0x20` 且写入后 `x/gx target` 等于 `victim`，才算单写成立。
- **验证：** 只有在 `p main_arena.bins[i]` 里找到目标块、且 `fd_nextsize` 链降序，才算布局建模正确。
- **验证：** 只有 `free` 后 `fd` 落在 libc 映射区间、减去 `main_arena` 偏移后是页对齐基址，才算泄漏有效。
- **验证：** 只有在本地同版本 libc 上完整跑通一次，才把偏移用到远程；远程 libc 换了就重测 `main_arena`。
- **验证：** 只有在触发排序的那次 `malloc` 前后各断一次点、确认 `fwd != bck`，才算真的走了排序分支。
- **验证：** 只有 `x/gx &global_max_fast` 与脚本写入值一致，才算放大成功，而不是被别的写覆盖。

## 进阶方向

- 在 2.35/2.39 上复现"largebin 写 `_IO_list_all` + house of apple 2"，逐字段核对 `_wide_data` 与 `_mode`，形成可复用模板。
- 研究插入路径新增 `(nextsize)`/`(bk)` 校验的版本边界，用同一份 PoC 在多版本 libc 上跑，画出"可用/不可用"版本表。
- 用 largebin 覆盖 `tls_dtor_list`（2.35+ 的 TLS 攻击），验证 `__call_tls_dtors` 的调用时机与栈状态。
- 写一个自动化脚本：给定目标地址与 chunk 尺寸，自动计算 `bk_nextsize`、选择触发尺寸、并在 gdb 里校验写回。
- 对比 32 位与 64 位的 `main_arena` 泄漏偏移，建立两套 `libc_base` 计算公式并交叉验证。
- 用 unsorted bin attack 与 largebin attack 做同一目标的 A/B 测试，量化哪种在目标版本上更稳。
- 研究 `mp_.tcache_bins` 放大后 tcache 与 largebin 的交互，寻找"一次写两次收益"的组合。

## 参考来源

- glibc MallocInternals Wiki：https://sourceware.org/glibc/wiki/MallocInternals （访问于 2026-12-13）
- glibc 源码 `malloc/malloc.c`（elixir 浏览）：https://elixir.bootlin.com/glibc/latest/source/malloc/malloc.c （访问于 2026-12-13）
- glibc 官方 git 仓库：https://sourceware.org/git/?p=glibc.git （访问于 2026-12-13）
- how2heap 各版本 large bin attack 示例：https://github.com/shellphish/how2heap （访问于 2026-12-13）
- CTF Wiki ptmalloc2 堆利用：https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/ （访问于 2026-12-13）
- pwndbg 文档：https://github.com/pwndbg/pwndbg （访问于 2026-12-13）
- libc-database：https://github.com/niklasb/libc-database （访问于 2026-12-13）
- glibc-all-in-one：https://github.com/matrix1001/glibc-all-in-one （访问于 2026-12-13）
- pwntools 文档：https://docs.pwntools.com/en/stable/ （访问于 2026-12-13）
