---
title: "CTF Pwn - SLUB freelist 加固与绕过（FREELIST_HARDENED/RANDOM）"
categories: ["pwn"]
topics:
  - "SLUB freelist 指针混淆"
  - "CONFIG_SLAB_FREELIST_RANDOM 的熵评估"
  - "double-free 检测与绕过"
  - "cross-cache 释放的时机"
signals:
  - "目标内核开启 CONFIG_SLAB_FREELIST_HARDENED=y"
  - "堆溢出只能改到 freelist 指针低字节"
  - "多次 free 同一对象没有立刻 panic"
  - "需要把 kmalloc-32 的块搬到 kmalloc-1k"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - SLUB freelist 加固与绕过（FREELIST_HARDENED/RANDOM）

> **适用版本**：Linux 5.10–6.12 常见 CTF 内核，SLUB 为主；6.1 起 `struct slab` 从 `struct page` 中独立，6.5 中 `c->freelist` 已是指向 freepointer 的 `void **`，更早版本是 `void *`
> **最后更新**：2026-12-10
> **覆盖**：SLUB 分配器结构、freelist 混淆公式与反解、RANDOM 熵评估与序列预测、double-free 检测点、cross-cache 释放时机、sysfs 与 drgn 验证
> **参考**：kernel.org MM 文档、KSPP 加固清单、`mm/slub.c` 源码、CTF Wiki、drgn 官方文档

**与既有文章的分工**：`pwn-kernel-heap-cross-cache.md` 讲页级复用之后落到哪里（`msg_msg`、`pipe_buffer`、Dirty Pagetable），本文只讲页被归还之前 freelist 这一层发生了什么——编码怎么反解、排列怎么预测、重复释放怎么绕开检测。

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

**信号一：配置里出现 `CONFIG_SLAB_FREELIST_HARDENED=y`**
从 `/proc/config.gz`、`extract-ikconfig bzImage` 或题目给的 `.config` 里读到该项，说明空闲对象开头存的不是裸指针，直接把目标地址写进去会在下一次分配时 GPF 或 `slab_err`。
此时先判断能否拿到一对「编码值 + 该编码值的存储地址」：拿得到就反解 `s->random`，拿不到就退到同页 partial overwrite。

**信号二：越界写只够到 freelist 指针的低 1–2 字节**
题目的写原语很短，或目标字段前面隔着不可越过的结构，只能做部分覆盖。
编码是纯 XOR 且 `swab(ptr_addr)` 对同一地址是常量，所以只改低字节时明文与密文的低字节变化量相同，同页内跳转仍然可算。

**信号三：同一个对象 free 两次没有立刻 panic**
说明第二次 free 时它已不是 `c->freelist` 的头，中间有别的分配打断了连续性；这是"对象既在链表上又在使用者手里"的入口，比一次干净的 UAF 更好用。
如果反而 panic 了，先检查中间是否漏了一次分配，而不是立刻判定路线不通。

**信号四：漏洞对象在 kmalloc-32，可利用对象在 kmalloc-1k**
同 cache 内找不到能改控制流或能写任意地址的对象时，只能把整块 slab 还给 buddy 再让目标 cache 接管。
先确认 `/sys/kernel/slab/kmalloc-32/slabs` 能随释放下降，否则 cross-cache 的前提不成立。

**信号五：`/sys/kernel/slab` 可读且能绑定 CPU**
能读 `objs_per_slab`、`order`、`cpu_partial`，就能精确算出几个对象填满一个 slab，也能验证页是否真的归还。
读不到也不致命，但要改用"分配计数 + 已知偏移"反推，误差容忍度更低。

Triage 决策（按序命中即停）：

1. 已有 `s->random` 泄漏，或能在同一地址上读到编码值 → 直接反解，走同 cache 的 freelist 投毒。
2. 只能改不能读，但能改低字节 → 同页 partial overwrite，把 next 指到同 slab 内另一个对象。
3. 同 cache 无可控对象但有整页可控数据 → 走 cross-cache，整 slab 归还后抢页。
4. double-free 未被检测 → 先插一次分配打断连续性，构造"分配 A、改 A 的 freepointer"的链。
5. 以上都不成立 → 放弃 freelist 投毒，转数据-only 目标（`modprobe_path`、`core_pattern`、`cred`）。

## 核心知识点

### 1. freelist 的两处存放：slab->freelist 与 c->freelist

`struct kmem_cache` 是 cache 级描述符：`size`（含元数据的对象跨度）、`object_size`、`offset`（freepointer 在对象内的偏移）、`oo`（order）、`random`（仅 HARDENED 存在）、`cpu_slab`（per-cpu 数组）、`node[]`（per-node partial 链）；`struct slab` 记录本 slab 的 `freelist`、`inuse`、`objects`、`frozen`、`slab_cache`；`frozen=1` 表示它被某个 CPU 独占，此时 `slab->freelist` 不可信，真实链表在 `c->freelist`。
分配快路径 `slab_alloc_node()` 直接取 `c->freelist`，空了才进 `___slab_alloc()` 走慢路径去翻 `c->slab`、`c->partial`、node partial 和 buddy；释放路径 `do_slab_free()` 与之对称；利用上的分野：改 `c->freelist` 能直接命中下一次同 CPU 分配，但它位于 per-cpu 区；改 `slab->freelist` 要等慢路径或该 slab 解冻才生效，而 `struct slab` 在 vmemmap 里偏移稳定，更容易被"邻近对象越界写"够到。

```c
struct kmem_cache_cpu {          /* per-cpu，快路径从这里取 */
	void **freelist;         /* 新版指向 freepointer 位置，更早版本是 void * */
	unsigned long tid;
	struct slab *slab;
	struct slab *partial;
};
struct slab {                    /* 6.1 起独立，旧版复用 struct page */
	struct kmem_cache *slab_cache;
	void *freelist;
	unsigned long counters;  /* inuse:16 / objects:15 / frozen:1 */
};
```

失败分支：只改到 `slab->freelist` 却发现下一次分配没变化——目标 slab 仍是当前 CPU 的活跃 slab（`frozen=1`），必须先把 `c->slab` 换掉或让它解冻，改动才会被读到。

### 2. HARDENED 的编码公式与反解

写入用 `set_freepointer()`，把编码结果存到 `object + s->offset`；读取用 `get_freepointer()`，用同一地址解码。`ptr_addr` 是"编码值所在地址"，不是下一个对象的地址。
公式为 `enc = next ^ s->random ^ swab(ptr_addr)`，三项缺一不可，`swab` 是 64 位字节序反转；最省事的反解对象是 freelist 尾节点：它的 `next == NULL`，于是 `enc == s->random ^ swab(ptr_addr)`，读到这个值直接异或即可恢复 `s->random`，不需要知道任何堆地址。
从 oops 恢复的思路：`general protection fault` 或 `slab_err` 会打印出错对象地址（形如 `Object 0xffff8880... at offset 0`），配上一次越界读拿到的编码值就凑齐了一对已知量；若没有读原语，就在 4K 页内按对象对齐枚举 `next`，用第二对数据交叉过滤。
`s->random` 每个 cache 一个，一次泄露通用于该 cache 的所有 slab；`kmalloc-32` 与 `kmalloc-1k` 的 `random` 不同，只有 cache 被合并（`aliases` 非空）时才共享。

```c
static inline void *freelist_ptr(const struct kmem_cache *s, void *ptr,
                                 unsigned long ptr_addr) {
#ifdef CONFIG_SLAB_FREELIST_HARDENED
	return (void *)((unsigned long)ptr ^ s->random ^
	                swab((unsigned long)ptr_addr));
#else
	return ptr;
#endif
}
```

失败分支：把 A 对象读到的编码值原样写进 B 对象的 freepointer——解码时 `ptr_addr` 变成 B 的地址，`swab` 项不同，解出的 next 是垃圾，下一次分配就 GPF；编码值只对同一个地址槽有效。

### 3. FREELIST_RANDOM：熵从哪来、又是怎么被降掉的

目的：新 slab 初始化时不让对象按地址顺序进入 freelist，阻断"知道一个对象地址就能推出下一个"。
实现上由 `shuffle_freelist()` 按一个排列重串链表，随机源是内核 RNG（`get_random_u32()`）；早期版本把排列缓存在 `s->random_seq` 里，在 cache 创建时生成一次。
关键差异：6.5/6.6 用 `s->random_seq` 缓存排列，它是 cache 级、每个新 slab 完全复用；是否改成按 slab 重新取随机，需按目标 `mm/slub.c` 里 `shuffle_freelist()` 的实现核对。cache 级复用时"推断一次、全 cache 通用"就是主要降熵点。
熵评估：一个 slab 内 n 个对象的排列理论上有 `n!` 种，8/16/32/64 个对象分别约 15.3/44.3/117.7/296.0 bit；但真正被泄掉的是复用性 + 首个对象位置可观测 + `cpu_partial` 的确定性，实际可用的熵往往是"一次观测"而不是每 slab 重新抽签。
分配顺序推断：连续分配并把可识别标记写进对象，再通过越界读或 `msg_msg` 链表字段读出地址，就能记录"第 k 次分配落在哪个偏移"；同一 cache 的下一个 slab 排列相同，可以直接套用。
fork 之后：内核堆不随 `fork()` 复制，父进程预热出的 slab 与排列被子进程原样继承；若包装器还用着未 `reseed` 的 `rand()`，用户态掩码与偏移也一致，"多开几次连接"就成了可重复实验，随机化被摊成枚举。

```python
import math
for n in (8, 16, 32, 64):
    bits = math.log2(math.factorial(n))
    print(f"n={n:3d} 排列熵≈{bits:6.1f} bit")
```

失败分支：假设每次连接都独立随机、于是每次都重新 groom——老内核上所有 slab 排列一致，groom 一次即可复用；反复重灌只会把已被 `cpu_partial` 缓存的 slab 弄乱。

### 4. double-free 的检测点与打断方式

唯一的硬检测在 `set_freepointer()` 里：`BUG_ON(object == fp)`，即"正要释放的对象恰好是当前 freelist 头"。
于是 `free(A); free(A);` 必炸（第二次 `fp == A`），而 `free(A); alloc(); free(A);` 不炸（`fp` 已换成别的对象），这一步恰好让 A 既回到链表又留在使用者手里，形成真正的重叠原语。
打开 `CONFIG_SLUB_DEBUG` 后还有 `free_debug_processing()`：`on_freelist()` 线性扫描该 slab 的空闲链，命中就报 `Object already free` 并 `slab_err()`；启动参数 `slub_debug=F` 就是打开这个检查。
HARDENED 本身不增加 double-free 检测，它只保护指针编码；拦住重复释放的是上面的 `BUG_ON` 与 debug 选项，两者不要混为一谈。
打断的成本要算清：中间那次分配必须真的来自同一 cache，且不能把 A 又发回来，否则 A 重新变成在用对象，第二次 free 依旧触发 `BUG_ON`。

```c
static inline void set_freepointer(struct kmem_cache *s, void *object, void *fp) {
	unsigned long freeptr_addr = (unsigned long)object + s->offset;

	BUG_ON(object == fp);   /* 只抓“释放的正是 freelist 头” */
	*(void **)freeptr_addr = freelist_ptr_encode(s, fp, freeptr_addr);
}

/* 绕过：free(A); alloc_other(); free(A); 第二次 free 时 fp != A，A 同时留在链表与使用者手里 */
```

失败分支：以为两次 free 之间插任意一次 `malloc` 就安全——如果那次分配又返回了 A，第二次 free 仍然 `object == fp`，`BUG_ON` 照炸；要显式断言返回值不是 A。

### 5. cross-cache：页什么时候才真的回到 buddy

空 slab 回收的条件：`slab->inuse == 0`、`slab->frozen == 0`、且不在 `c->partial` 与 node partial 链上，然后才轮到 `discard_slab()` → `free_slab()` → `__free_pages()`。
`frozen` 最常被忽略：只要这块 slab 还是某个 CPU 的 `c->slab` 或挂在 `c->partial` 上，它就 `frozen=1`，`inuse` 归零也不会被回收。
释放顺序因此是：`sched_setaffinity` 绑单核 → 用同 cache 分配把当前 `c->slab` 填满换掉 → 释放目标 slab 的全部对象 → 制造 `cpu_partial` 溢出或触发 `deactivate_slab`，把它挤回 node partial 再挤回 buddy。
抢页时机：页回到 buddy 后先被谁拿走取决于 order 与空闲链顺序；先喷同 order 的页把空链占掉，再让 `kmalloc-1k` 增长，命中率明显提高。`kmalloc-1k` 的 order 常见为 2 或 3（16 或 32 个对象），以 `/sys/kernel/slab/kmalloc-1k/order` 为准。
经典落点：`msg_msg` 头 0x30、`msg_msgseg` 按段大小落到对应 cache、`pipe_buffer` 数组（16 × 40 = 640B）落在 kmalloc-1k、`sk_buff` 头约 0x100，结构体大小随版本变化需实测；页级复用之后的打法见 `pwn-kernel-heap-cross-cache.md`。

```c
/* 6.x 节选：空 slab 真正回到 buddy 的路径 */
static void discard_slab(struct kmem_cache *s, struct slab *slab)
{
	dec_slabs_node(s, slab_nid(slab), slab->objects);
	free_slab(s, slab, false);
}
/* 能被调用的前提：slab->inuse == 0 && slab->frozen == 0，
 * 且不在 c->partial / node partial 上；否则只能等下一次 flush */
```

失败分支：把对象全 free 掉就以为页已归还——`c->partial` 里还挂着 frozen 的空 slab，`slabs` 计数不降，此时 kmalloc-1k 喷再多也拿不到那块物理页。

### 6. 调试与验证：sysfs 计数、slub_debug、crash 与 drgn

`/sys/kernel/slab/<cache>/` 下：`objects` 是在用对象数，`total_objects` 是容量（约等于 `objs_per_slab × slabs`），`slabs` 是 slab 数，`partial` 与 `cpu_slabs` 反映 per-cpu 与 partial 链上的缓存量；页真的归还时 `slabs` 与 `total_objects` 会同时下降。`sanity_checks`、`red_zone`、`poison`、`store_user` 这些文件只在 `slub_debug` 生效时存在，它们本身就是加固是否开启的旁证。
`slub_debug=FZPU` 的四项各有代价：`F` 打开 sanity check（对象被改写或重复释放立刻 `slab_err` 并 BUG）；`Z` 加 red zone，可能把 `s->offset` 挪到对象末尾；`P` 用 `0x6b` 填充空闲对象，把 freelist 编码一起盖掉；`U` 记录分配栈。看到启动参数带 `slub_debug` 要先确认是 `F`、`U` 还是 `-`（关闭），它直接决定泄漏还成不成立。
`crash` 适合现场验证：`p ((struct kmem_cache *)0xffff888007a1c000)->random` 看编码密钥，`kmem -S kmalloc-64` 列 slab 分布，前提是 vmlinux 带符号。
`drgn` 适合离线批量：按符号遍历 `kmalloc_caches`，把每个 cache 的 `random`、`offset`、`oo` dump 成表，与泄漏值比对后再算 payload。

```bash
C=/sys/kernel/slab/kmalloc-32
for f in objects slabs partial cpu_slabs total_objects objs_per_slab order; do
  printf '%-14s %s\n' "$f" "$(cat $C/$f 2>/dev/null)"
done
ls $C | grep -E 'sanity_checks|red_zone|poison|store_user|trace'
```

失败分支：拿 `objects` 判断页是否归还——它是在用对象数，全释放后本来就归零，但 slab 可能仍旧 frozen；判据要 `slabs`、`total_objects`、`partial` 一起看。

## 攻击链与解题流程

### Step 1：确认加固开关与对象几何

**目的**：确定走反解、走排列推断还是直接 cross-cache。
**命令**：`zcat /proc/config.gz | grep -E 'FREELIST|SLUB|RANDOM_KMALLOC|INIT_ON'`，再 `cat /sys/kernel/slab/kmalloc-64/{objs_per_slab,order,cpu_partial}`。
**失败分支**：`/proc/config.gz` 不存在时改用 `extract-ikconfig bzImage`，或从 vmlinux 的 `IKCFG_ST` 段手工提取；都失败就看 `strings bzImage | grep CONFIG_SLAB_FREELIST`。

### Step 2：拿到同一 cache 的泄漏

**目的**：为反解 `s->random` 准备好一对「编码值 + 地址」。
**命令**：用越界读或 UAF 读回空闲对象首 8 字节，同时从 oops 的寄存器转储或另一个泄漏里记下该对象地址。
**失败分支**：读回全零说明被 `CONFIG_INIT_ON_FREE_DEFAULT_ON` 或 `slub_debug=P` 清掉了，改从 `msg_msg` 的链表字段或 `pipe_buffer` 的页指针取地址。

### Step 3：反解 random 并交叉验证

**目的**：确认公式、`s->offset` 与 `ptr_addr` 的取法都对。
**命令**：`random = enc ^ next ^ swab(addr)`，优先用 `next == NULL` 的尾节点，再用第二对数据验证。
**失败分支**：算出的 random 解出的 next 不在同一页内，说明 `s->offset` 不是 0 或 `ptr_addr` 取成了对象地址；改用 `object + s->offset` 重算。

### Step 4：构造 freelist 投毒

**目的**：让某次分配返回目标地址。
**命令**：把 `enc' = target ^ random ^ swab(obj_addr + off)` 写进空闲对象的 freepointer，随后连续两次分配，第一次拿回该对象，第二次拿到 target。
**失败分支**：只成功一次就失步，说明走的是 `c->freelist` 快路径且被 `tid` 校验打断；补一次分配逼出慢路径，或改投 `slab->freelist`。

### Step 5：验证落地并提权

**目的**：确认对象重叠或页接管成立，再落数据-only 目标。
**命令**：从堆里读回被改写字段（如 `pipe_buffer->flags`、`msg_msg->m_ts`），并用 `/sys/kernel/slab/kmalloc-1k/slabs` 观察接管。
**失败分支**：页被别的 order 抢走，改用更大的页级喷法，或先耗尽 buddy 同 order 空闲链再触发目标 cache 增长。

## 常见变体与绕过

- `CONFIG_RANDOM_KMALLOC_CACHES`（6.6+）按调用点把 kmalloc 分成多组 `kmalloc-rnd-*`：跨调用点的 groom 失效，但同一调用点的分配仍落在同一 cache，先在同调用点内做布局。
- `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` / `INIT_ON_FREE_DEFAULT_ON`：分配或释放时清零，编码值读不到；改为只依赖写原语做 partial overwrite，或在释放前用越界读取走内容。
- `slub_debug=FZPU`：poison 破坏编码、red zone 移动 `s->offset`、sanity check 直接 BUG；确认参数后能关就关，关不掉就换数据-only 路线。
- 只能改低 1–2 字节：编码是纯 XOR，同一 `ptr_addr` 下低字节改写与明文等价，可把 next 指向同页内另一个 16 字节对齐偏移。
- `cpu_partial` 干扰：空 slab 被 per-cpu 队列缓存，看起来"没还给 buddy"；换 CPU、切换活跃 slab 或制造 `cpu_partial` 溢出即可。
- cache 合并（`aliases` 非空）：自定义 cache 与 `kmalloc-*` 合并后共享同一个 `s->random` 与排列，统计时要按合并后的名字算，别按大小猜。

## 工具与脚本模板

三段都是只读工具，不需要 root，能读 sysfs 与 vmlinux 即可。

**① 摸清目标 cache 的几何参数**（shell，先跑这段再决定释放次数）：

    for c in kmalloc-32 kmalloc-64 kmalloc-1k; do
      d=/sys/kernel/slab/$c; [ -d "$d" ] || continue
      printf '%s order=%s objs_per_slab=%s cpu_partial=%s slabs=%s objects=%s\n' \
        "$c" "$(cat $d/order)" "$(cat $d/objs_per_slab)" \
        "$(cat $d/cpu_partial 2>/dev/null)" "$(cat $d/slabs)" "$(cat $d/objects)"
    done

`order` 与 `objs_per_slab` 决定"几个对象填满一页"；`cpu_partial` 是 flush 之前能攒多少空闲对象，也就是要把空 slab 挤出 per-cpu 至少需要制造多少次释放；只有 `slabs` 下降才说明页真的回了 buddy。

**② 离线反解 `s->random`**（Python，标准库即可，靠第二对数据过滤）：

    import math
    def swab(x): return int.from_bytes(x.to_bytes(8, "little"), "big")
    def recover(enc, addr, base, span=0x1000, step=0x20):
        # enc: freepointer 里的 8 字节；addr: 该 freepointer 的地址
        # base: slab 页基址；返回 [(next, random)] 候选
        return [(base + off, enc ^ (base + off) ^ swab(addr))
                for off in range(0, span, step)]

`step` 取对象的实际跨度（kmalloc-32 常见 0x20、64 常见 0x40，含元数据时以 `s->size` 为准）；`base` 拿不到时按页对齐枚举 4K 范围内的高位，再用第二对数据筛到唯一解。

**③ 用 drgn 直接读 cache 的 `random` 与 `offset`**（`drgn -k` 交互环境，`prog` 由 CLI 注入）：

    for shift in (5, 6, 10):                  # kmalloc-32 / 64 / 1024
        c = prog["kmalloc_caches"][1][shift][0]
        print(shift, hex(c.random), c.offset, c.oo)

第一维是 `kmalloc_type`（NORMAL/RECLAIM/DMA），第二维是 `KMALLOC_SHIFT_*`；索引与字段名在 6.x 有调整，先用 `p/x kmalloc_caches` 核对布局再断言。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
|---|---|---|
| 认为 `s->random` 是全局一个 | 换 cache 后公式立刻失效 | `random` 每个 `kmem_cache` 一个，`kmalloc-32` 与 `kmalloc-1k` 不通用 |
| 把 `ptr_addr` 当成下一个对象地址 | 解出的 next 全是垃圾 | `ptr_addr` 是编码值自身的存储地址，即 `object + s->offset` |
| 以为 double-free 必然 panic | 反复重试也打不响 | `BUG_ON(object == fp)` 只抓头部重复，插一次分配即可绕过 |
| 只 free 不换活跃 slab | `slabs` 计数始终不降 | 该 slab 仍是 `c->slab`（`frozen=1`），先填满换掉或解冻 |
| 假设 RANDOM 每次分配都重排 | groom 无法复现、白调参 | 老内核排列按 cache 固定，子进程继承同一状态，可复现 |
| 用 `objects` 判断页是否归还 | 数字归零但页没回来 | `objects` 是在用对象数，判据要看 `slabs`、`total_objects`、`partial` |

## 进阶方向

- 无任意读的 `s->random` 恢复：只靠两次 partial overwrite 的差分，利用 `swab` 的字节位置关系反推密钥。
- 较新内核的 `c->freelist` 是 `void **`（指向 freepointer 位置），投毒目标从"对象首地址"变成"槽地址"，值得单独推一遍原语差异。
- Dirty Pagetable：把归还的页变成 PTE 页，直接改页表绕过 freelist 与各类 slab 防护。
- 针对 `CONFIG_RANDOM_KMALLOC_CACHES` 的调用点分组做 cache 探测与分配点指纹，量化实际熵。
- 在靶机上用 kprobe 或 eBPF hook `set_freepointer` 观察编码值，把"盲投毒"变成"带反馈的投毒"（需 CAP_BPF 或 root）。

## 参考来源

1. SLUB 分配器文档（kernel.org）— https://docs.kernel.org/mm/slub.html — 访问于 2026-12-10
2. KSPP 推荐的内核加固配置 — https://kspp.github.io/Recommended_Settings — 访问于 2026-12-10
3. Linux 内核源码 `mm/slub.c` — https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/slub.c — 访问于 2026-12-10
4. CTF Wiki：Linux 内核漏洞利用 — https://ctf-wiki.org/pwn/linux/kernel-mode/ — 访问于 2026-12-10
5. drgn 官方文档 — https://drgn.readthedocs.io/ — 访问于 2026-12-10
6. slab 的 sysfs ABI 说明 — https://docs.kernel.org/ABI/testing/sysfs-kernel-slab — 访问于 2026-12-10
