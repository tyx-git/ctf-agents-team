---
title: "CTF Pwn - 透明大页与 zram：内存压缩侧的页生命周期"
categories: ["pwn"]
topics:
  - "THP 的 huge zero page 与 split 语义（MADV_HUGEPAGE/NOHUGEPAGE）"
  - "folio 与 compound page 的引用计数差异"
  - "zram 的 zsmalloc 池与压缩/解压路径"
  - "swap 与 zram 下页回收的时序窗口"
  - "页表与 huge page 的 PTE/PMD 混用错误；由页回收触发的 UAF 与 double free 观测"
signals:
  - "/sys/kernel/mm/transparent_hugepage/enabled 为 always 或 madvise"
  - "/dev/zram0 存在且 /sys/block/zram0/disksize 可写"
  - "目标用 mmap(MADV_HUGEPAGE) 或 swapon zram"
  - "内核 uname -r 为 5.16 以上，/proc/meminfo 的 AnonHugePages 非零、/sys/block/zram0/mm_stat 首列 orig_data_size 为次列 compr_data_size 的 2–4 倍"
  - "dmesg 出现 split_huge_page、Bad page state 或 refcount_t 下溢的输出"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 透明大页与 zram：内存压缩侧的页生命周期

> **适用版本**：Linux 5.10–6.12 x86-64（5.16 起 folio 化，字段与接口名有差异）；zram 与 zsmalloc 默认配置；QEMU 单机靶机
> **最后更新**：2026-12-10
> **覆盖**：THP 三态与拆分语义、folio 与 compound 的计数差异、zram 压缩路径、swap 回收时序窗口、PTE/PMD 混用与页级 UAF 观测
> **参考**：见文末「参考来源」；本文只讲 struct page 的生命周期，slab 堆风水不在范围内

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

**信号：先读 THP 的三态开关**

`cat /sys/kernel/mm/transparent_hugepage/enabled` 的输出用方括号标出生效值：`[always]` 全量折叠、`[madvise]` 只认 `VM_HUGEPAGE`、`[never]` 全关。这一行决定后续页表是 PMD 还是 PTE 形态，必须第一个读。

**判读：匿名与 shmem 是两套开关**

`/sys/kernel/mm/transparent_hugepage/shmem_enabled` 单独控制 tmpfs 与共享匿名映射，取值 `always`、`within_size`、`advise`、`never`、`force`。题目把缓冲 mmap 在 tmpfs 上时只看 anon 开关会漏判，`force` 甚至能让 `MADV_NOHUGEPAGE` 失效。

**信号：AnonHugePages 与 thp_ 计数在动**

`/proc/meminfo` 的 `AnonHugePages` 每折叠 2MB 涨 2048 KB；`/proc/vmstat` 的 `thp_fault_alloc` 与 `thp_collapse_alloc` 区分「缺页直接给大页」和「khugepaged 事后折叠」，`thp_split_page` 是拆分次数，三个计数一起看才有意义。

**信号：zram 已 swapon 且压缩在生效**

`/proc/swaps` 里出现 `/dev/zram0`，`/sys/block/zram0/mm_stat` 首列 `orig_data_size` 与次列 `compr_data_size` 拉开差距说明压缩在工作；`/sys/kernel/debug/zsmalloc/zram0/classes` 直接给出每个 size_class 的 zspage 数与空闲对象数。

**判读：受害对象是 struct page 而不是 slab 对象**

只有驱动里缓存的页（`get_page` 持有、`sg` 表、`bio_vec`、`pipe_buffer->page`）才走本文；如果是 `kmalloc` 出来的一块内存，那是 SLUB 的战场。先分清对象身份，再选路线，这一步错了后面全是白工。

## 核心知识点

### 1. THP 三态、huge zero page 与缺页路径

`/sys/kernel/mm/transparent_hugepage/enabled` 把全局策略写进 `transparent_hugepage_flags`：`always` 置 `THP_ENABLED`，`madvise` 只保留 VMA 级的 `VM_HUGEPAGE`。判断某个 VMA 有没有资格拿大页看的是 `hugepage_vma_check(vma, vm_flags, ...)`：匿名私有映射、长度覆盖 2MB 对齐区间、没有被 `MADV_NOHUGEPAGE` 打上 `VM_NOHUGEPAGE`，三条缺一不可。

缺页路径只有两条。第一条是首次访问直接给：`do_huge_pmd_anonymous_page()` 调 `alloc_pages_vma()`（gfp 带 `GFP_TRANSHUGE_LIGHT`）拿一个 order-9 页，失败就回落成普通 4KB 页，全程不需要 `khugepaged`。第二条是事后折叠：`collapse_huge_page()` 要求区间内页都在 LRU、引用计数干净、没有 GUP pin，任何一条不满足就跳过，这是「开了 always 却始终没有大页」最常见的原因。

`huge_zero_page` 是全局共享的 2MB 只读零页，`is_huge_zero_page()` 用来认它。只在读缺页且 VMA 允许写时映射它；一旦发生写，`do_huge_pmd_wp_page()` 分配一个新大页并清零，绝不原地改共享零页。所以「读到全零、写进去又没崩」往往只是打到了这张共享页。

| 形态 | `pmd_trans_huge()` | 页表页 | 写它的后果 |
|---|---|---|---|
| 首次缺页给大页 | 真，PS=1 | 不存在 | 写自己的数据页 |
| huge zero page | 真，`is_huge_zero_page` | 不存在 | 触发 COW，写到新大页 |
| 大页被拆之后 | 假 | 存在 | 按 PTE 落到 4KB 页 |

`MAP_HUGETLB` 与 hugetlbfs 是另一套机制：池子是启动时预留的静态大页，池空时 `mmap` 直接返回 `ENOMEM`，与 THP 的动态折叠毫无关系。题目里看到预留大页数就去查 `/proc/meminfo` 的 `HugePages_Total`，别把它当 THP。

`defrag` 是第三个开关：`/sys/kernel/mm/transparent_hugepage/defrag` 为 `always` 时，缺页会同步做内存整理，一次访存可能停几十毫秒。竞态型 exploit 会把它改成 `madvise` 或 `defer`，否则时间窗全被整理过程抹平，测出来的延迟毫无参考价值。

对利用而言，THP 改变的是「页的身份与边界」：一个 `struct page *` 背后可能是 512 个 subpage，也可能在拆分后变成 512 个独立页。所有按「一页一个对象」建立的假设，在 THP 下都要重新验证一遍。

### 2. split 语义：PMD 何时退回 PTE

拆页入口是 `split_huge_page(page)`，真正干活的是 `split_huge_page_to_list()`；虚拟地址一侧由 `__split_huge_pmd()` 负责。5.x 的顺序是：先 `pte_alloc_one(mm)` 备一张 PTE 页，再 `pmdp_invalidate()` 用 `pmd_mkinvalid()` 把 PMD 改成非 present 的 invalid 项，最后 `__split_huge_pmd_locked()` 铺满 512 个 PTE。

`pte_alloc_one` 这一步最值得盯：拆分本身要新分配一个 order-0 页，分配失败就是 `-ENOMEM`，访问当场 `SIGBUS`。如果这页恰好落在你控制过释放的物理页上，页表与数据页就互换了身份——这是页表类路线与 THP 的交点，也是「拆分后立刻失效」的第一嫌疑。

触发拆分的现实动作：`mprotect()` 或 `munmap()` 只覆盖大页的一部分、`madvise(MADV_DONTNEED)` 打在同一区间、`mremap()` 挪动、`fork()` 之后写入触发 COW、以及 `MADV_PAGEOUT` 把页推进 swap。全区间 `munmap` 走的是 `zap_huge_pmd()`，不拆、直接整页释放，后果与拆分完全不同。

```c
/* 先确认 PMD 形态，再决定拆还是整页走 */
pmd_t *pmdp = pmd_offset(pudp, addr);
if (pmd_trans_huge(*pmdp) && !pmd_devmap(*pmdp))
    split_huge_page(pmd_page(*pmdp));   /* -EBUSY：有 pin 或在 swapcache */
```

`-EBUSY` 是这条路上最有信息量的 errno：页上有额外引用、页还在 swapcache、或者被 GUP pin 住时都会返回它。拿到 `-EBUSY` 就该去查「谁还握着这页」，而不是加大喷量硬碰。

拆分是不可逆的身份变化：拆完之后同一块物理内存由「一个 order-9 页 + 一张 PTE 页」变成「512 个 order-0 页 + 一张 PTE 页」，`compound_order()`、`PageTransHuge()` 的判断全部翻转。缓存过页指针的代码要么在拆之前重取一次，要么只能在拆之后重走一遍 walk。

拆分之后引用计数的粒度变了：head 的 `_refcount` 从整张 folio 的一份，变成由 512 个 PTE 各自的 mapcount 支撑。任何在拆分前后跨越的缓存指针，都要重新确认它指向的是 head 还是某个 tail。

### 3. folio 与 compound page 的引用计数差异

5.16 起内核用 `struct folio` 描述「一组页」，`page_folio(page)` 通过 `compound_head()` 把任意 subpage 归到 head。引用计数只记在 head 上：`folio_ref_count(folio)` 读的是 `folio->_refcount`，`folio_get()`、`folio_put()`、`folio_ref_add()`、`folio_ref_sub()` 全部作用在这个字段。

`get_page()` 是这条规则的执行者：传进去的即使是 tail，也会先 `page_folio()` 归到 head 再加一。于是 tail 的 `_refcount` 常年是 0，用 `page_count(tail)` 判断「这页还有没有人用」会读到 0，进而误判可释放——这是页级 UAF 里最经典的误判来源。

`put_page()` 同样归到 head。对两个不同 tail 各放一次，减的是 head 两次；head 归零的瞬间整张 folio 进 buddy，而另一个 tail 的持有者还以为自己握着有效页。「double free 一次崩得莫名其妙、两次才崩」的差别，多半出在这一层。

映射计数与引用计数不是一回事：`_mapcount` 数的是 PTE 条数，`folio_mapcount()` 在部分 unmap 之后不再等于「还有几个 VMA 在用」，`page_mapped()` 对大页读的是整张 folio 的计数，只能告诉你「还有人映射」，说不出具体几个。拆页时内核要把 512 个 subpage 的映射记账逐个搬走，搬完之前任何基于 `page_mapped()` 的判断都不可信。

| 操作 | 记到谁头上 | 变化 |
|---|---|---|
| `get_page()` 传 tail | head 的 `_refcount` | +1，tail 不单独记账 |
| `put_page()` 传 tail | head 的 `_refcount` | -1，放掉的是整张 folio |
| `folio_put()` 归零 | 回 buddy | 整张 folio 一次性释放 |

`CONFIG_DEBUG_VM` 与 `CONFIG_PAGE_POISONING` 会把这类错误变成 `dmesg` 里的 `refcount_t: underflow` 或 `BUG: Bad page state`，崩溃点前移，反而比生产内核更好定位。

`page_count()` 这类薄封装在不同版本里对 compound 的处理并不一致：有的先 `compound_head()`，有的直接读 `_refcount`，有的已经改成 `folio_ref_count()`。写 exploit 前用 `pahole` 对一遍字段偏移、用 `objdump` 对一遍调用点，比照抄某篇博客里的宏定义可靠。

还有个容易忽略的细节：`VM_BUG_ON_PAGE` 这类断言在非调试内核里是空操作，同一份 exploit 在调试内核上炸、在题目内核上静默，属于预期行为，别因此怀疑思路。

### 4. zram 的 zsmalloc 池与压缩/解压路径

`/dev/zram0` 是用内存伪装的块设备：先往 `disksize` 写字节数才有容量，再 `swapon` 把它当交换区。块层进来的 bio 落到 `zram_submit_bio()`，按 `bio_for_each_segment` 逐段调 `zram_bvec_rw(zram, bvec, index, offset, op)`，其中 `index = sector >> (PAGE_SHIFT - 9)` 就是 slot 号，一个 slot 对应一个 4KB 逻辑页。

写路径：`zram_bvec_write()` 先试 `zcomp_compress()`（算法由 `comp_algorithm` 选，常见 lzo-rle 与 lz4），结果小于一页就 `zs_malloc()` 拿 handle 存进 `zram->table[index].element`；压缩不划算时按整页塞进最大 size_class，开了 writeback 则打 `ZRAM_WB` 标记把页挪到后端块设备。读路径对称：`zram_bvec_read()` 取 handle、`zs_map_object()` 映射、`zcomp_decompress()`、`zs_unmap_object()` 收尾。

zsmalloc 按 size_class 管理，一个 `zspage` 由 `pages_per_zspage` 个物理页拼成，`zspage->inuse` 是已用对象数、`zspage->freeobj` 是空闲链表、`zspage->objects` 是总槽数。因为一个压缩对象可能横跨页边界，访问必须经 `zs_map_object()` 落到 per-CPU 映射区，用完 `zs_unmap_object()`；中断上下文里同时映射的数量有限，这也是 zram 写路径上 `zs_malloc()` 用 `GFP_ATOMIC` 的原因之一。

```c
/* zram 写路径与 slot 状态位（5.x） */
zram_slot_lock(zram, index);                 /* bit_spin_lock(ZRAM_LOCK) */
if (!(zram->table[index].flags & (ZRAM_SAME | ZRAM_WB))) {
    handle = zram_get_handle(zram, index);
    zs_free(zram->mem_pool, handle);
}
ret = zram_bvec_write(zram, bvec, index, offset);
zram_slot_unlock(zram, index);
```

slot 的状态位是判断生命周期的抓手：`ZRAM_LOCK` 用 bit 自旋锁保护，`ZRAM_SAME` 表示整页同一个字节（此时 `element` 直接存字节值而不是 handle），`ZRAM_WB` 表示页已被写回后端。对同一个 slot 重复 `zs_free()` 会把 `inuse` 减两次，`freeobj` 越过 `objects` 之后两个 slot 指向同一块压缩内存——压缩域里的别名，读出来一样、写进去互相覆盖。

`zs_free()` 只在 `zspage->inuse` 归零时把整个 zspage 还给 buddy，所以「少减」只是泄漏，「多减」才会破坏结构。排查时先数 `inuse` 与 `objects`，再谈溢出。

### 5. swap 与 zram 下的回收时序窗口

匿名页回收走 `shrink_folio_list()`：`add_to_swap()` 先分配一个 `swp_entry_t` 并 `add_to_swap_cache()`，`try_to_unmap()` 把 PTE 改写成 swap entry（`swp_entry_to_pte()`），`pageout()` 调 `swap_writepage()` 交给块层，最终由 zram 压缩进 slot，写完后 `__remove_mapping()` 摘除、`folio_put()` 归零、页回 buddy。

窗口一：PTE 已经是 swap entry，页却还在 swapcache。此时任何一次 `do_swap_page()` 都会从 zram 解压出内容相同的新页，新旧两个 page 对象内容一致却不是同一个——「同内容、不同身份」，对 exploit 等于一次免费的页级内容复制。

窗口二：`__remove_mapping()` 之后引用归零，页回 buddy，随时被别的分配抢走。驱动如果只存了裸 `struct page *` 而没有 `get_page()`，此刻写它就是写进别人的页，页级任意写最常见的一步。

窗口三：引用计数大于 1 时 `try_to_unmap()` 干脆不 unmap，页留在 LRU，回收失败。这条路径看着是坏事，实际是稳定性来源：只要还有一个持有者，页就不会走，可利用窗口反而更长。

读回一侧同样有时序：`do_swap_page()` 先 `swap_cache_get_folio()` 查 swapcache，命中就直接建 PTE，未命中才 `__read_swap_cache_async()` → `swap_readpage()` → zram 解压。两个线程同时换入同一个 `swp_entry_t` 时，后到的会在 `add_to_swap_cache()` 上拿到 `-EEXIST`，然后共用已在缓存里的那一页——这条竞态本身就值得单独做一次实验。

zram 特有的时序是 slot 不会提前复用：`swapon` 期间 slot 一直被占着，直到 `zram_free_page()` 在 `swapoff` 或写回完成时清掉。`swapoff -a` 会把所有 slot 读回内存再统一释放，一次大批量的页复活，既是泄漏的好时机，也是把布局打乱最快的操作。

`MADV_PAGEOUT` 是用户态唯一定向驱动这套流程的接口：`madvise(addr, len, MADV_PAGEOUT)` 直接对指定区间调 `shrink_folio_list()`，不必等内存压力上来。

swp 与 zram 的对应关系是可以精确算的：`swapon` 时内核按块设备容量建 `swap_info_struct`，`swp_offset` 以页为单位，而 zram 的 slot 号正是设备内的页序号，两者一一对应。泄漏一个 `swp_entry_t` 就等于泄漏一个 slot 编号，接下来能直接去读那一 slot 的压缩内容。

- `add_to_swap()` 失败（交换区满）时走 `activate_locked`，页被放回 LRU，本轮回收白做。
- `try_to_unmap()` 返回 `SWAP_FAIL`（`mlock` 或被 pin）时页不回收，`-EBUSY` 会出现在后续拆分里。
- zram 的 `mem_limit` 打满时压缩写失败，页面停在 swapcache，回收链在中途断掉。

### 6. PTE/PMD 混用与页回收期的破坏点

混用一：`pte_offset_map()` 的前提是 PMD 指向一张 PTE 页。对 `pmd_trans_huge()` 的 PMD，`pmd_page()` 返回的是数据大页本身，`pte_offset_map()` 给出的指针落进用户数据区——写进去改的是用户数据；映射到 `huge_zero_page` 时改的是全局共享零页。这是「明明写对了页表却什么都没发生」的第一嫌疑。

混用二：拆分中的 PMD 是 `pmd_mkinvalid()` 出来的非 present 项，也可能短暂呈现 `pmd_migration_entry`。`pmd_trans_unstable()` 会把这些形态统一判成不稳定，必须先用它挡一道再取 `pmd_page()`；直接取到的是垃圾值，`pmd_none()` 与 `pmd_bad()` 都发现不了。

混用三：devmap 的 PMD 同样置了 PS 位，`pmd_trans_huge()` 是靠额外排除 DEVMAP 位才不会把它当大页：`pmd_val(pmd) & (_PAGE_PSE | _PAGE_DEVMAP)` 只有等于 `_PAGE_PSE` 才算真大页。自己写判定时漏掉 DEVMAP 这一项，就会把设备页当匿名大页去拆。

混用四：拆页之后旧 PTE 页不复存在，任何缓存过 `pmd_page()` 值的代码都指向已释放的页——这与「页被回收」是同一类 bug 的两种写法，一个在页表层，一个在数据层。

混用五：`pte_offset_map()` 与 `pte_unmap()` 必须成对。x86-64 上两者接近空操作，但接口契约还在，漏掉 `pte_unmap()` 在开启了高内存映射的架构上会把 kmap 槽耗光，表现成莫名其妙的 `-ENOMEM`。

观测面：`/sys/kernel/debug/kernel_page_tables`（需要 `CONFIG_X86_PTDUMP_CORE`）能直接看到某段虚拟地址在页表里是 PMD 还是 PTE；`dmesg` 里 `BUG: Bad page state`、`BUG: Bad rss-counter state`、`refcount_t: underflow`、`kernel BUG at mm/huge_memory.c` 各自对应引用计数、mapcount、拆页三类错误。

还有一类间接证据：`/proc/pagetypeinfo` 里 order-9 空闲块的数量。折叠成功时它在减、拆分时它在增，和 `thp_split_page` 一起看，能判断 THP 动作发生在你预期的时刻，还是被后台线程抢了先。

- `Bad page state`：释放时仍被映射，或 `_mapcount` 不为 -1，去查 rmap 的加减是否配平。
- `refcount_t: underflow`：多放了一次，顺着 `put_page` 的调用点往回找，重点看 tail。
- `Bad rss-counter state`：进程退出时 mm 的 RSS 记账与页表对不上，多半是 PTE 被手工改过。

## 攻击链与解题流程

### Step 1：确认 THP 与 zram 的实际状态

**目的**：把三态开关、shmem 开关、zram 容量与压缩比一次读全，确定页会以 PMD 还是 PTE 形态出现。
**命令**：`cat /sys/kernel/mm/transparent_hugepage/enabled`；`grep -E 'AnonHugePages|SwapTotal' /proc/meminfo`；`grep -E 'thp_(fault|collapse|split)' /proc/vmstat`；`cat /sys/block/zram0/mm_stat`。
**失败分支**：`enabled` 是 `never` 时 `MADV_HUGEPAGE` 无效，直接转 zram 的 slot 生命周期；`mm_stat` 打不开说明 zram 没上线，先 `echo $((64*1024*1024)) > /sys/block/zram0/disksize` 再 `swapon /dev/zram0`。

### Step 2：确认受害页的引用来源

**目的**：分清驱动是 `get_page()` 持有、`kmap` 映射，还是只存了裸指针或物理地址，据此判断页被回收后还有没有合法访问路径。
**命令**：`pahole -C <驱动对象> vmlinux` 看字段类型；在内核源码里 `grep -n 'get_page\|put_page\|page_folio'` 对应驱动；`cat /proc/kallsyms | grep <符号>` 确认符号与版本。
**失败分支**：只存裸指针时没有天然的回收后读窗口，只能靠竞态；有 `get_page()` 时页不会回 buddy，先查 `-EBUSY` 再谈 UAF。

### Step 3：把目标页推进窗口

**目的**：主动触发拆分或回收，让目标页进入 swapcache、buddy 或 zsmalloc 的确定状态。
**命令**：`madvise(addr, len, MADV_NOHUGEPAGE)` 后对半区间 `munmap`；`madvise(addr, len, MADV_PAGEOUT)`；必要时 `swapoff /dev/zram0 && swapon /dev/zram0` 做一次全量复活。
**失败分支**：`split_huge_page()` 返回 `-EBUSY` 说明页被 pin 或在 swapcache，先 `MADV_DONTNEED` 或等写回完成；`MADV_PAGEOUT` 不生效先确认页在 LRU 且未被 `mlock`。

### Step 4：在窗口内重占或读取

**目的**：用新分配把刚空出来的页抢回来，或者从 swapcache 里读出旧内容。
**命令**：`mmap` 大区间后逐页写入触发缺页；或用 `pipe` 让 `pipe_buffer->page` 持有页；或写 zram 让 zspage 复用刚释放的槽。
**失败分支**：抢不到时减小喷量并绑核，页分配对 per-CPU 页表敏感；内容不对先怀疑读到的是交换出来的副本而不是原页。

### Step 5：验证与收尾

**目的**：确认破坏发生在页级而不是 slab 级，并让复现稳定下来。
**命令**：`dmesg -w` 盯 `refcount_t` 与 `Bad page state`；看 `/sys/kernel/debug/page_owner` 的归属；`taskset -c 0` 绑核；`echo 3 > /proc/sys/vm/drop_caches` 清文件页噪声。
**失败分支**：只有 slab 类报错说明对象身份判错了；随机崩又无告警，先把 `swapoff` 关掉让页不被回收，再逐步加回。

## 常见变体与绕过

- 变体：`enabled` 是 `madvise`，目标区间没有 `VM_HUGEPAGE` → 应对：自己调 `madvise(addr, len, MADV_HUGEPAGE)`，再让缺页或 `khugepaged` 折叠。
- 变体：`shmem_enabled=force`，tmpfs 上的 `MADV_NOHUGEPAGE` 失效 → 应对：别指望 madvise 拆页，改用部分 `munmap` 走 `zap_huge_pmd`。
- 变体：大页被 GUP pin 住，`split_huge_page()` 恒返回 `-EBUSY` → 应对：pin 是 VMA 级的，换一个没被 pin 的 VMA 重建同样布局，或改走回收路线。
- 变体：zram 开了 writeback，页被打上 `ZRAM_WB` 挪到后端设备 → 应对：在写回前后各读一次 slot，比较 `element` 的含义，别把它当成 handle。
- 变体：zram 的 `mem_limit` 打满，压缩写失败 → 应对：先 `echo 0 > /sys/block/zram0/mem_limit` 解除限制，或把目标页做成 `ZRAM_SAME` 快速路径。
- 变体：内核 6.x 把回收与 folio 接口重命名 → 应对：按 `uname -r` 对源码，认 folio 版本，别再按 `page` 找函数。
- 变体：`CONFIG_DEBUG_VM` 打开，手工构造的 PMD 直接被断言拦下 → 应对：改用真实缺页产生的大页，不要伪造 pmd 项。
- 变体：题目把 THP 的 sysfs 设成只读 → 应对：没有 root 改不了全局开关，但 `MADV_HUGEPAGE` 在 `madvise` 模式下照样可用。

## 工具与脚本模板

- `/sys/kernel/mm/transparent_hugepage/enabled`：读三态，配合同目录下的 `shmem_enabled`，确定页会以 PMD 还是 PTE 出现。
- `/proc/meminfo` 与 `/proc/vmstat`：`AnonHugePages` 看存量，`thp_fault_alloc`、`thp_collapse_alloc`、`thp_split_page` 看增量与拆分次数。
- `madvise` 三件套：`MADV_HUGEPAGE` 主动要、`MADV_NOHUGEPAGE` 主动拆、`MADV_PAGEOUT` 主动回收，全在用户态可控。
- `/sys/block/zram0/mm_stat` 与 `io_stat`：前者看压缩比、`same_pages`、`pages_compacted`，后者看读写次数与失败计数。
- `zramctl`：`--output NAME,DISKSIZE,ALGORITHM,DATA,COMPR` 一行确认容量与压缩算法，省去手拼 sysfs 路径。
- `/sys/kernel/debug/zsmalloc/zram0/classes`：每个 size_class 的 zspage 与空闲对象数，池有没有被打满一眼可见。
- `page_owner`：内核带 `CONFIG_PAGE_OWNER` 且启动加 `page_owner=on` 时，能打出每页的分配栈，确认旧页曾经属于谁。
- `pahole`：`pahole -C folio vmlinux` 拿 `_refcount` 与 `_mapcount` 的偏移，写 exploit 前先对本内核的字段布局。
- `crash`：`crash vmlinux /proc/kcore` 之后 `kmem <page_addr>` 看页 flags 与两个计数，配合 `bt` 找持有者。
- `dmesg -w`：`Bad page state`、`refcount_t: underflow`、`Bad rss-counter state` 三行各自指向不同的破坏点。
- `taskset`：绑单核减少 per-CPU 页表与 zsmalloc per-CPU 缓存的抖动，是稳定复现的第一步。
- `QEMU -s -S` 加 gdb stub：用 `monitor gva2gpa` 验证某个 VA 落在 PMD 还是 PTE，比在 gdb 里手算快。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 读回全零但访问不崩 | 映射到了 `huge_zero_page`，写只触发 COW | 先 `madvise(MADV_NOHUGEPAGE)`，或写一字节确认拆分发生 |
| `split_huge_page()` 恒返回 `-EBUSY` | 页被 GUP pin 住，或仍在 swapcache | 换未被 pin 的 VMA 重建布局；或等 `swapoff` 走完 |
| 改了 PTE 却改了用户数据 | `pte_offset_map()` 作用在 `pmd_trans_huge()` 的 PMD 上 | 先 `pmd_trans_unstable()` 挡一道，拆完再取 PTE |
| 页释放后偶发 `Bad page state` | 在 tail 上做 `put_page()`，head 被多减 | 统一用 `folio_put()`，只对 head 记账 |
| zram 槽被重复 `zs_free()` | `zspage->inuse` 多减，`freeobj` 越过 `objects` | 用 `ZRAM_LOCK` 保护 slot，释放前先判 `ZRAM_SAME` |
| `swapoff -a` 后大批页复活 | 所有 slot 被读回内存再统一释放 | 把清理放到利用之后，或先 `zram reset` 再重配容量 |

验证要点：

- 每次拆分前后各读一次 `/proc/vmstat` 的 `thp_split_page`，确认拆分真的发生，而不是被 `zap_huge_pmd` 整页跳过。
- 用 `page_owner` 的分配栈确认目标页的前一个主人，比看内容猜归属可靠得多。
- 先用带 `CONFIG_DEBUG_VM` 的内核跑一遍，让内核替你报警，再换到题目内核上复现时序。
- zram 侧确认 handle 的唯一性：同一 slot 读写前后 `mem_used_total` 的变化应当能解释清楚。
- 记录 `id`、`/proc/swaps` 与 `mm_stat` 的初始值，收尾时对照，避免把环境差异当成利用成功。

## 进阶方向

- 把拆分时的 `pte_alloc_one()` 当成可控分配点：控制触发拆分的线程与 CPU，让新 PTE 页落在预期的物理页上。
- 研究 `khugepaged` 的折叠条件（LRU、计数干净、无 pin），构造「只能折叠、不能拆分」的页来稳住布局。
- 量化 `ZRAM_SAME` 快速路径：整页同一字节时 slot 不占压缩内存，可以用来做零成本的页别名。
- 对比 zswap 与 zram：两者共用 zsmalloc 池，但 zswap 的页仍挂在 swapcache，回收时序完全不同。
- 跟进 folio 化的迁移：`folio_put` 之后 `page` 的生命周期语义变了，老 PoC 的计数要对齐到新接口。
- 核对 `CONFIG_TRANSPARENT_HUGEPAGE_ALWAYS` 的编译期默认与 sysfs 覆盖关系，靶机与宿主可能不同。
- 把页生命周期观测脚本化：`thp_*` 计数、`mm_stat`、`page_owner` 三条数据流合到同一条时间轴上。

## 参考来源

1. Linux 内核文档 admin-guide 下的 transparent hugepage 与 zram 章节：三态开关、`mm_stat` 字段与 `disksize` 语义。
2. Linux 源码 `mm/huge_memory.c`、`mm/khugepaged.c`：`do_huge_pmd_anonymous_page`、`__split_huge_pmd`、`collapse_huge_page` 的实际顺序。
3. Linux 源码 `mm/vmscan.c`、`mm/swap_state.c`、`mm/swap.c`：`shrink_folio_list`、`add_to_swap`、`__remove_mapping` 的回收时序。
4. Linux 源码 `drivers/block/zram/zram_drv.c` 与 `mm/zsmalloc.c`：`zram_submit_bio`、`zs_malloc`、`zs_free` 与 zspage 结构。
5. 内核文档 driver-api 的 zram 与 zsmalloc 说明，以及 admin-guide 块设备章节里 zram 的 sysfs 字段表。
6. Mel Gorman 的《Understanding the Linux Virtual Memory Manager》页面回收章节：LRU、反向映射与回收判定。
