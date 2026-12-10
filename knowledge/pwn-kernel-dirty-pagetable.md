---
title: "CTF Pwn - Dirty Pagetable：PTE 覆写与物理内存任意读写"
categories: ["pwn"]
topics:
  - "Dirty Pagetable"
  - "PTE 覆写与页表页复用"
  - "物理内存任意读写"
  - "内核 UAF 堆风水"
signals:
  - "UAF 受害对象大小恰为 0x1000，落在 kmalloc-4k（objsize 4096、8 obj/slab、order-3），对象天然页对齐"
  - "释放后 /proc/slabinfo 的 kmalloc-4k slabs 数下降，同时 /proc/meminfo 的 PageTables 上涨"
  - "题目 hint 出现 pgtable/PTE，或 /proc/kallsyms 里能查到 init_top_pgt、swapper_pg_dir"
  - "PTE 物理地址掩码为 0x000FFFFFFFFFF000，泄漏值的低 12 位呈 0x067（P|RW|US|A|D）"
  - "CONFIG_PAGE_TABLE_ISOLATION=y 与 CONFIG_RANDOMIZE_MEMORY=y 同时打开，ret2usr 与 __va() 两条老路都被堵死"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Dirty Pagetable：PTE 覆写与物理内存任意读写

> **适用版本**：Linux 5.4–6.12 x86-64 四级页表；QEMU 8.x 内核靶机；glibc 2.31+ 与 pwntools 4.13
> **最后更新**：2026-12-10
> **覆盖**：页表页 UAF 的识别、PTE 覆写取物理内存任意读写、TLB 与 THP 稳定性处理、观测与验证工具链
> **参考**：见文末「参考来源」；与 Dirty Pipe 的页缓存路线区分，本文只走页表路线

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

**信号：受害对象是整页大小**

`kmalloc-4k` 的 objsize 正好 4096，SLUB 每 slab 8 个对象、8 页（order-3），每个对象天然页对齐；`kmalloc-2k` 每页两个对象，必须两个都释放才可能整页归还。判据：`pahole` 看结构体尺寸，`/proc/slabinfo` 确认 objsize 与 objperslab，别凭题目给的 `malloc(0x1000)` 猜。

**判读：释放之后页表紧跟着长出来**

释放对象后立刻 `mmap` 2MB 对齐区间并逐区间 touch 一页，此时 `/proc/slabinfo` 的 `kmalloc-4k` slabs 数下降、`/proc/meminfo` 的 `PageTables` 上涨。再用 UAF 读回 4KB：若除一个 8 字节项外全为零，该页已经变成 PTE 页。

**信号：读回内容呈"一个非零项 + 全零"**

这一项的低 12 位通常是 `0x067`（P|RW|US|A|D），高位带 NX，PFN 段非零。它既是命中判据，也是一次不需要 `CAP_SYS_ADMIN` 的 PFN 泄漏——比 `pagemap` 更好用。

**判读：/proc/self/pagemap 读不出 PFN**

4.0 起非 `CAP_SYS_ADMIN` 读到的 PFN 恒为 0，容器题尤其常见。此时直接改用 UAF 读回的 PTE 自解 PFN，`pagemap` 降级为 root 环境下的交叉验证。

**信号：THP 已开或 khugepaged 在跑**

`/sys/kernel/mm/transparent_hugepage/enabled` 为 `[always]` 时，touch 2MB 区间可能直接折叠成 PMD 大页，PTE 页当场释放。判据：命中后读回内容很快变回普通空闲页，或页表项从 PTE 形态变成 PMD 的 PS 项。

**判读：题目给 `/proc/kallsyms` 或 vmlinux**

能拿到符号就能把"物理盲扫"降级成"符号 + slide 计算"。注意 `modprobe_path` 是数据符号，需要 `CONFIG_KALLSYMS_ALL` 才会导出；给了 `vmlinux` 就用 `nokaslr` 起靶机做地址对照。

## 核心知识点

### 1. 页表结构与 PTE 位域

x86-64 四级页表把 48 位虚拟地址切成四段索引，每级一张 4KB 表，表项固定 8 字节、512 项。索引公式 `idx = (va >> shift) & 0x1ff`，shift 依次是 39、30、21、12，页内偏移取低 12 位。这个"每级正好一页"的尺寸，是 Dirty Pagetable 成立的物理前提：页表页与 `kmalloc-4k` 的对象都是 order-0 的一整页。

| 层级 | 索引位 | 单项覆盖 | 表项指向 |
|---|---|---|---|
| PGD（PML4） | 47:39 | 512 GB | 下一级 PUD 页的物理地址 |
| PUD（PDPT） | 38:30 | 1 GB | PMD 页；PS=1 时本身是 1 GB 页 |
| PMD（PD） | 29:21 | 2 MB | PTE 页；PS=1 时本身是 2 MB 页 |
| PTE（PT） | 20:12 | 4 KB | 最终页帧与权限位 |

每级表页由 `pte_alloc_one()` 一路走到 `alloc_pages(GFP_PGTABLE_USER, 0)`，是带 `__GFP_ZERO` 的 order-0 页，不进 slab。也就是说：只要一个 `kmalloc-4k` 的 slab 整页归还给 buddy，下一次缺页建表就可能拿到同一物理页；此后通过 UAF 写这块"对象"，实际写的就是页表项。

PTE 位定义（`arch/x86/include/asm/pgtable_types.h`）：bit0 PRESENT、bit1 RW、bit2 USER、bit3 PWT、bit4 PCD、bit5 ACCESSED、bit6 DIRTY、bit7 在叶级是 PAT、在非叶级是 PS、bit8 GLOBAL。位 51:12 是物理页帧，掩码 `0x000FFFFFFFFFF000`；位 62:59 是 pkey，位 63 是 NX；位 9–11 留给软件，位 55–57 被 soft-dirty、devmap、uffd-wp 占用。

中间级表项的惯用值是 `_PAGE_TABLE = PRESENT|RW|USER|ACCESSED|DIRTY`（用户页表）与去掉了 USER 的 `_KERNPG_TABLE`（内核页表）。四级 U/S 是"与"的关系：任意一级 U/S=0，CPL3 访问就 #PF，所以伪造用户映射时只能改本级叶项，别去动父级。

最后一条容易踩：PFN 字段里超过 MAXPHYADDR（常见 39 或 46 位）的位是保留位，置 1 会触发 RSVD 型 #PF 而不是读到高地址。写新表项前先 `pte & ~0x000FFFFFFFFFF000` 清干净，再把目标 PFN 按位或进去。

### 2. 触发路线：从 UAF 到"对象即 PTE 页"

可用的 UAF 载体要满足两条：单次分配就是 4KB 整页，且释放后仍能通过漏洞读写。常见三种：`msg_msg`/`msg_msgseg`（`MSGMAX` 分段天然 4KB）、`setxattr` 的 value 缓冲（4KB 走 kmalloc，配合 `userfaultfd` 卡在拷贝中途）、`add_key` 的 `user_key_payload`（`datalen` 到 4KB 时同档）。选哪个只看题目给了哪条读写口。

这套"让更高价值的对象重占刚释放的槽"的思路与 DirtyCred 同源：DirtyCred 用 `file` 换掉 `cred`，这里用页表页换掉数据对象；区别是重占者不是同尺寸 slab 对象，而是一整页的页表。

1. 铺满：同一 CPU 上喷 8×N 个 4KB 对象，让受害对象独占一页，且同 slab 的另外 7 个对象也在你手里。
2. 整页归还：把整个 slab 的 8 个对象一起释放，SLUB 走 `discard_slab` → `free_slab` → `__free_pages(order-3)`，buddy 把它拆成 8 个 order-0 页。只放一个对象永远不会归还整页，这是失败率最高的一步。
3. 占位：`mmap` 若干 2MB 对齐区间，逐区间 `madvise(MADV_NOHUGEPAGE)` 后只 touch 一页；每 touch 一次分配一张 PTE 页。
4. 判读：用 UAF 读回 4KB。命中的页表页只有一个槽非零（就是你 touch 的那页），其余全零。
5. 定向：在同页里挑一个从未 touch 的槽，写入目标 PFN，对应 VA 立即可用。

```c
uint64_t *pt = (uint64_t *)uaf_buf;          /* 4KB 读回 */
for (int i = 0; i < 512; i++)
    if (pt[i] && (pt[i] & 0xfff) == 0x067)   /* P|RW|US|A|D */
        hit = i;                             /* 对应 VA = base + i*0x1000 */
```

命中判据之所以硬，是因为 `__GFP_ZERO`：新页表页除已建项外全是 0，不会像 slab 复用那样残留旧数据。若读回的是旧对象内容，说明整页没归还；若读回多个非零项，说明同一个 PTE 页里有两个槽被 touch 过，按索引避开即可。另注意 `kmalloc-cg-4k` 与 `kmalloc-4k` 是两个 cache，喷与放必须同组。

### 3. 覆写策略：PTE 指向哪一页

第一步只改一个槽：`new_pte = (target_phys & 0x000FFFFFFFFFF000) | 0x067`。RW 必须置 1，否则对该页的写会走 `do_wp_page` 的 COW 路径，内核会新分配一页、把目标物理页的内容拷走再改你的 PTE，窗口当场失效；ACCESSED/DIRTY 一起置上，省掉首次访问的 A/D 更新。

目标是"用户态一触发就生效"的全局量，按性价比排：

- `modprobe_path`：在 `.data` 里，物理扫描找 `/sbin/modprobe` 的 14 字节特征串，整页改成 `/tmp/x`，再 `execve` 一个未知格式文件让 `search_binary_handler` 调 `request_module`。
- `core_pattern`：改成 `|/tmp/x %p`，随后让任意进程 `abort()`，coredump 走 usermode helper。
- `init_cred`：改 uid/gid 为 0 只对"内核把 init_cred 交给你"的路径有意义；要提自己的权，得先定位当前 `task_struct->cred`，或配合一次控制流劫持走 `commit_creds`。
- 自查页表：把 PFN 指向当前 PTE 页自身，能读出"哪一级的哪一项"，用来反推 `mm->pgd` 与父级布局。

要扫物理内存时，别用一个槽反复改：一次把 512 个槽写成 `PFN = base + i`，2MB 连续物理窗口就落在同一个 2MB 虚拟区间里，线性扫即可。命中 PMD 页时更省事：置 PS=1、PFN 取 `0x000FFFFFFFE00000` 掩码，一次映射 2MB。

`/proc/self/pagemap` 只在有 `CAP_SYS_ADMIN` 时给 PFN（4.0 起非特权恒 0），所以它主要用来复核"我映射的 VA"与"我读到的数据"是否同一个物理页。真正好用的是 UAF 读回的 PTE——那一项里就带着 PFN，不需要任何权限。

写表项时要把 8 字节一次性写进去，别先清 present 再置位：中间那条全零项是一个可被访问的空窗，任何一核踩进去都是 SIGSEGV。

还有一条与 KASLR 有关的换算：`nokaslr` 起靶机时，`phys = virt - 0xffffffff80000000 + phys_base`，`phys_base` 默认取 `CONFIG_PHYSICAL_START`（常见 0x1000000）可以直接用；KASLR 打开后物理基址也随机，只能扫特征串。`CONFIG_RANDOMIZE_MEMORY` 随机的是 direct map/vmemmap/vmalloc 的虚拟基址，与"物理页 → 用户 VA"这条链无关，这正是本路线相对 `__va()` 路线最值钱的地方。

### 4. 稳定性：TLB、THP 与回收顺序

TLB 是第一杀手。改一个从未访问过的槽最稳：没有 TLB 项，CPU 首次 walk 必然读到你写的值。复用同一 VA 就必须显式失效，用户态唯一可靠的手段是对该区间做一次 `mprotect` 权限切换——`change_pte_range` 用 `pte_modify` 改权限、保留 PFN，再 `flush_tlb_range` 发 IPI，等于免费拿到一次定向刷新。

- `madvise(MADV_DONTNEED)` 不要用来刷新：它走 `zap_pte_range`，会把伪造 PTE 指向的物理页当普通页 `put_page`，引用计数当场打坏。
- `munmap`/`mremap` 同理，而且 `free_pgtables` 会把这张 PTE 页回收；若模块随后再 kfree 一次，就是 buddy 级双重释放。
- `fork()` 会复制页表并把私有映射的 PTE 写成只读（COW），既抢走刚归还的页，又让后续写触发拷页；利用期间不要 fork。
- 线程迁移会让 `mm_cpumask` 扩散到多核，`flush_tlb_mm_range` 的 IPI 只发给 mask 里的 CPU；`sched_setaffinity` 绑单核最省心。

THP 是第二杀手：`khugepaged` 把 2MB 区间折叠成 PMD 大页时，PTE 页被释放，你的对象瞬间变成空闲页。对策是 `mmap` 后逐区间 `madvise(MADV_NOHUGEPAGE)`，并把 `/sys/kernel/mm/transparent_hugepage/enabled` 设为 `never`。反过来，命中 PMD 页时主动置 PS=1 是"把坏事变好事"的 2MB 窗口。

SLUB 一侧还有一层：空 slab 可能先挂在 per-CPU partial 上，`discard_slab` 要等 partial 满或显式 flush 才发生。稳妥做法是多制造几个空 slab 把 partial 顶满，再一次性放掉；顺序上让"释放整 slab"紧挨着"touch 页表"，中间不插入任何 `open` 或大块 `mmap`。

VA 布局要自己钉死：`mmap` 时带 `MAP_FIXED` 指到预留区间，别让 ASLR 把 2MB 对齐打乱，否则 `(va >> 12) & 0x1ff` 的槽位每轮都不一样。

还有一类隐蔽问题：写 PTE 的线程与访问该 VA 的线程不在同一 CPU 时，`flush_tlb_range` 的 IPI 到达顺序无法保证。把 exploit 收敛成单线程单核，或每步都先 `mprotect` 再访问，能省掉大量偶发失败。

最后是生命周期：页表页此刻被 `mm->pgd` 引用着，UAF 对象的释放路径必须停在你控制之内。模块在 `close()` 里 kfree 的，命中后绝不能再 close；进程退出时内核会统一回收，别让模块抢先释放。

### 5. 观测手段：怎么确认"这页真是页表"

页表页"看不见"是这类题最大的障碍：它既不是你 mmap 出来的用户页，也不在 slab 里。几条互相独立的证据链能把它钉死：UAF 读回的内容形态、`PageTables` 计数、`page_owner` 的分配栈、以及 QEMU/gdb 看到的翻译结果。

- `/proc/self/pagemap`：每个 VA 一项 8 字节，bit63 present、bit62 swapped、bit61 文件/共享、bit56 独占、bit55 soft-dirty，位 54:0 是 PFN；需要 `CAP_SYS_ADMIN` 与 `CONFIG_PROC_PAGE_MONITOR`。
- `/proc/kpageflags`：按 PFN 索引，`PG_slab`、`PG_table`（较新内核才导出）、`PG_head` 能区分这页是 slab、页表还是大页头，同样要 root。
- `/sys/kernel/debug/page_owner`：`CONFIG_PAGE_OWNER=y` 且启动参数带 `page_owner=on` 时，每页能打出分配栈；栈里出现 `pte_alloc_one`/`__pte_alloc` 就坐实了页表身份。
- crash：`crash vmlinux /proc/kcore` 起 live 会话，`ptov <phys>` 把物理地址转成 direct map 虚拟地址，`vtop <pid> <va>` 反查某进程 VA 的物理页，`vm <pid>` 看 VMA 与页表。
- QEMU：`-s -S` 起 gdb stub 后，monitor 的 `info mem` 列有效映射、`info tlb` 看 TLB 项、`gva2gpa <va>` 做单次翻译，比在 gdb 里手算四级索引快得多。
- pwndbg：`pt` 沿当前 CR3 打页表 walk，`vmmap` 看 VMA 归属，`p2p <phys>` 把物理地址翻成可读的 direct map 地址。
- `/proc/kallsyms`：`grep -w 'init_top_pgt\|modprobe_path'`；`kptr_restrict=1` 时非 root 读到全 0，数据符号还需要 `CONFIG_KALLSYMS_ALL`。
- 符号对齐：`nm vmlinux | grep -w _text` 与 kallsyms 的 `_text` 相减得 slide，所有符号加同一个值；内核镜像是整体平移，不存在每符号独立随机。
- 物理直读：QEMU monitor 的 `xp /8gx <phys>` 直接按物理地址读内存，用来验证 PTE 里的 PFN 是否真的落到你预期的页上。

事后复盘时，把 `-s -S` 的靶机跑起来、在 gdb 里对命中 VA 执行一次 `pt`，再对照 guest 内 `pagemap` 的 present 与 PFN，三份数据能对上就说明你没有把"对象地址"和"页表地址"搞混。

### 6. 常见题型

- UAF → 页表 → 覆写 `modprobe_path`：最标准的一类，题目给一个 `kmalloc-4k` 的 UAF 读写，flag 放在 root 才能读的位置；拿到物理窗口后扫字符串改路径，`execve` 触发。
- KPTI 下的 ROP 替代：ret2usr 被 KPTI 废掉、SMEP/SMAP 拦用户页执行与访问；本技术是纯数据面，既不执行用户代码也不解引用用户指针，KPTI/SMEP/SMAP/CFI 全都不参与判定。
- 容器内 `CAP_SYS_ADMIN` 受限：页表是每进程的，容器里照样能改自己的 PTE；`modprobe_path` 是全局的，usermode helper 在初始命名空间以 root 执行，因此这条链天然是容器逃逸。
- `CONFIG_RANDOMIZE_MEMORY` 下的物理盲打：direct map 基址未知不影响本链；但内核 image 的物理基址随机后，只能扫 `/sbin/modprobe` 一类特征串，或从 `vmlinux` 的 `.data` 布局估算偏移。
- UAF 对象与页表"同源"的判据：不是"同 cache"，而是三条同时成立——对象占满整页、所在 slab 能被整页归还、释放与建表落在同一 CPU 的分配序列里；缺一条就会读回旧数据。
- `msg_msg` 二次分配型：`msg_msgseg` 释放后可被 `setxattr` 或另一条消息抢回，用来做对象互换；页表页抢到后，原来的消息读接口就是 PTE 读接口。
- 只能读不能写：把 PTE 页当"物理地址泄漏器"，读回 PTE 拿 PFN 与页表页物理地址，再配合另一条写原语（`msg_msg` 覆写、改 `pipe_buffer` 的页指针）完成最后一击。

落地时别急着起 shell：`/tmp/x` 里写 `chmod 777 /flag` 或 `cat /flag > /dev/console`，一次 `execve` 就收工，root 进程存活时间越短越不容易被挤掉。

与 Dirty Pipe 的分界要记牢：Dirty Pipe 篡改的是 `pipe_buffer` 的标志位，写进的是文件页缓存，受害对象是文件；本技术篡改的是页表项，写进的是任意物理页，受害对象是地址翻译。前者要求目标文件可读，后者完全不需要文件，也不需要任何内核符号。

判题型只问三件事：能不能整页归还、泄漏里能不能看到 PTE 形态、目标全局量是否可由用户态触发。三问都"是"就直接走本链，不必再考虑 ROP。

## 攻击链与解题流程

### Step 1：确认原语与对象尺寸

**目的**：确认 UAF 是读、写还是读写，对象真实尺寸与 slab 归属，避免拿 2k 对象去等一个整页。
**命令**：`pahole -C <obj> vmlinux`；`grep -E '^kmalloc(-cg)?-(2k|4k)' /proc/slabinfo`；`cat /proc/meminfo | grep PageTables`。
**失败分支**：尺寸对不上时按"2k 两对象/页"重算预算；只能读不能写时改走"先泄漏 PFN、再另找写点"的组合。

### Step 2：风水与整页归还

**目的**：让受害对象独占一页，并让整个 slab 在你选定的时刻被 `discard_slab` 归还 buddy。
**命令**：`taskset -c 0 ./exp` 绑核；喷 8×N 个 4KB 对象填满 slab；整组释放后立刻 `mmap` 2MB 区间并 touch。
**失败分支**：`slabinfo` 里 slabs 数不降说明同 slab 还有活对象；`SLAB_FREELIST_RANDOM` 只打乱对象顺序，不影响整页归还，别在这上面调参。

### Step 3：喷页表并判读命中

**目的**：用 PTE 页重占刚归还的物理页，并从 UAF 读回内容里找出自己那张表的槽位。
**命令**：`mmap(NULL, n*0x200000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0)`；每 2MB `MADV_NOHUGEPAGE` 后写一字节；UAF 读 4KB 找 `& 0xfff == 0x67` 的项。
**失败分支**：读回全零说明页被别的分配抢走，加大喷量或换 `kmalloc-cg-4k`；读回旧数据说明 slab 没归还，退回 Step 2；出现多个非零项就按索引挑没碰过的槽。

### Step 4：改 PTE 建立物理窗口

**目的**：把未触碰的槽指向目标物理页，得到用户态可直接读写的 4KB 窗口。
**命令**：`new = (target_phys & 0x000FFFFFFFFFF000) | 0x067`，经 UAF 写回槽位；扫内存时把 512 个槽写成连续 PFN，拼出 2MB 窗口。
**失败分支**：访问即 SIGSEGV 说明父级 U/S 或 PRESENT 被改坏，回读四级表项；读到全 `0xff` 说明 PFN 越界或保留位置 1，清高位重写；数据不对先怀疑 TLB 旧项。

### Step 5：落到提权与 flag

**目的**：用物理窗口改一个"用户态可触发"的内核全局量，拿 root 或直接读出 flag。
**命令**：扫物理内存找 `/sbin/modprobe` 改成 `/tmp/x`，再 `execve` 一个未知格式文件；或把 `core_pattern` 改成 `|/tmp/x` 后 `abort()`。
**失败分支**：`CONFIG_STATIC_USERMODEHELPER` 打开时 `modprobe_path` 无效，改打 `core_pattern` 或 `uevent_helper`；写不进去就确认写的是物理窗口而不是内核虚拟地址。

## 常见变体与绕过

- 变体：UAF 落在 PMD 页而不是 PTE 页 → 应对：置 PS=1，PFN 掩码换成 `0x000FFFFFFFE00000`，VA 必须 2MB 对齐，一次换 2MB 物理窗口。
- 变体：UAF 落在 PUD 页 → 应对：掩码 `0x000FFFFFC0000000`、1GB 对齐，只有 `MAP_HUGETLB` 的 1GB 页或特殊布局才用得上，优先退回 4K/2M。
- 变体：只有读原语没有写原语 → 应对：把 PTE 页当物理地址泄漏器，读出 PFN 与页表物理地址，再用 `msg_msg` 覆写或 `pipe_buffer` 页指针篡改补最后一刀。
- 变体：开了 `SLAB_FREELIST_HARDENED` 与 `SLAB_FREELIST_RANDOM` → 应对：这两项只影响 slab 内对象顺序，不影响整页归还；按整页喷、整页放，别去算对象偏移。
- 变体：内核带页表检查（`CONFIG_PAGE_TABLE_CHECK`、`CONFIG_DEBUG_VM`）→ 应对：zap 页表时可能直接 BUG，命中后不要 unmap、不要退出前清理，先看 dmesg 定位检查点。
- 变体：`kptr_restrict=1` 看不到 kallsyms 地址 → 应对：完全放弃符号，用 UAF 自解 PFN + 物理扫特征串，这条链本来就不依赖 KASLR 泄漏。
- 变体：题目压 `RLIMIT_AS`，喷不了大区间 → 应对：自己 `setrlimit` 抬上限，或用 `MAP_NORESERVE` 分批 touch，只保留真正建过表的区间。
- 变体：命中后过一阵又失效 → 应对：`khugepaged` 折叠或内存回收把页表页放掉了，逐区间 `MADV_NOHUGEPAGE` 并把 THP 设为 `never`。

## 工具与脚本模板

- 启动靶机
    - QEMU：`qemu-system-x86_64 -m 256M -smp 2 -kernel bzImage -initrd rootfs.cpio.gz -append "console=ttyS0 nokaslr" -nographic -s -S`，`nokaslr` 让 kallsyms 与 vmlinux 地址直接对齐，`-s -S` 留出 gdb stub。
    - 共享目录：`-virtfs local,path=./share,mount_tag=host0,security_model=none`，exp 与输出走 9p 进出，不必反复重打 initramfs。
- 调试与地址翻译
    - gdb + pwndbg：`target remote :1234` 之后用 `pt` 打页表 walk、`vmmap` 看 VMA、`p2p <phys>` 把物理地址翻成 direct map 虚拟地址。
    - QEMU monitor：`info mem` 列有效映射、`info tlb` 看 TLB 项、`gva2gpa <va>` 做单次翻译，比手算四级索引快。
    - crash：`crash vmlinux /proc/kcore` 起 live 会话，`ptov <phys>` 物理转虚拟、`vtop <pid> <va>` 虚拟转物理、`vm <pid>` 看 VMA 与页表。
- 页表解析脚本（标准库，逐行照抄即可）
    - 取回与判读：`buf = uaf_read(0x1000)`；`pt = struct.unpack("<512Q", buf)`；`hit = [i for i, v in enumerate(pt) if v & 0xfff == 0x67]`，正常长度应为 1。
    - 解 PFN 与权限：`pfn = (pt[hit[0]] & 0x000FFFFFFFFFF000) >> 12`，`rw = (pt[hit[0]] >> 1) & 1`。
    - 造新表项：`new = (target_phys & 0x000FFFFFFFFFF000) | 0x067 | (1 << 63)`，写回另一个未触碰的槽。
    - pagemap 复核：`seek((va >> 12) * 8)` 读 8 字节，`pfn = e & ((1 << 55) - 1)`，`present = e >> 63`，`swapped = (e >> 62) & 1`。
- 符号与辅助
    - `/proc/kallsyms` 对齐：`nm vmlinux | grep -w _text` 与 `grep -w _text /proc/kallsyms` 相减得 slide，数据符号另查 `CONFIG_KALLSYMS_ALL`。
    - ROPgadget：`ROPgadget --binary vmlinux --only "pop|ret"`，只在需要"改 PTE 之外还要劫持控制流"时才用；纯数据面路线可以完全不碰。
    - syzkaller：用 `syz-manager`/`syz-execprog` 复现竞态型 UAF，`syz-repro` 缩用例；触发条件不稳定时先用它把 crash 钉住。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| UAF 读回仍是旧对象内容 | 同 slab 还有活对象，整页没归还 buddy | 把该 slab 的 8 个对象全释放，或换独占页的喷法 |
| 读回全零但访问即 SIGSEGV | 命中页是页表页，但改的槽父级 U/S=0 | 只改本级叶项，父级权限交给原有映射 |
| 改完 PTE 行为不变 | 该槽以前被 touch 过，TLB 里还有旧项 | 换未触碰的槽，或 `mprotect` 切权限强制刷新 |
| 命中几分钟后又失效 | `khugepaged` 折叠成 PMD 大页，PTE 页被释放 | 逐区间 `MADV_NOHUGEPAGE`，THP 设为 never |
| 进程退出时 oops | 页表页被模块二次 kfree，buddy 双重释放 | 命中后不再 close/释放对象，让进程退出统一回收 |
| 写了 `modprobe_path` 不生效 | 写的是内核虚拟地址，或 `STATIC_USERMODEHELPER` 已开 | 用物理窗口写；换 `core_pattern` 或 `uevent_helper` |

验证要点：

- 命中判据必须是"一个非零 PTE + 其余全零"，出现两个以上就先怀疑同一页被复用了两次。
- 每次改 PTE 后先用 `mprotect` 刷一次再读，把"没写进去"和"TLB 没刷"两类失败分开。
- 用 `PageTables` 与 `slabinfo` 双计数确认：页表真的在涨、slab 真的在降，二者对不上说明换错了 cache。
- 物理扫描时先读 PFN 0 附近的 `0x55aa`/MBR 特征，确认窗口映射正确，再去找 `/sbin/modprobe`。
- 提权前记录 `id` 与 `/proc/self/status` 的 Cap 基线，确认改的是目标全局量而不是自己进程的副本。

## 进阶方向

- 把 512 个 PTE 槽做成 2MB 滑动窗口，写一个物理内存扫描器，按 ELF 头与字符串特征定位内核 image 与 `.data`。
- 命中 PMD 页时用 PS=1 做 2MB 大页映射，扫描吞吐提高两个数量级，代价是 2MB 对齐与 PUD 权限约束。
- 系统梳理哪些加固只防控制流（SMEP/SMAP/CFI/KPTI）、哪些也防数据面（页表检查、只读页表），据此判断本链的适用边界。
- 与 Dirty Pipe 对照：页缓存路线改的是文件内容、受 page cache 与文件系统约束；页表路线改的是地址翻译，对只读文件系统与只读页都不受阻挡。
- 用 `page_owner` 的分配栈给不同内核版本的 `pte_alloc_one` 建指纹，作为"这页是不是页表"的旁证。
- 多核下的 shootdown 时序：量化 `flush_tlb_mm_range` 的 IPI 延迟与 exploit 线程绑核的关系，找跨核命中的最小喷量。
- 容器场景继续下钻：user namespace 里 `CAP_SYS_ADMIN` 的真实边界，以及为什么改 `modprobe_path` 仍然是宿主机 root。
- 跟踪页表检查类加固的检测点，研究"先改回原 PTE 再让 mm 正常回收"的收尾顺序能不能躲过校验。

## 参考来源

1. Linux 内核文档的 proc 文件系统与 admin-guide/mm 章节：`pagemap`、`kpageflags`、`page_owner` 的位定义与权限要求。
2. Linux 源码 `arch/x86/include/asm/pgtable_types.h`、`arch/x86/mm/pgtable.c`、`mm/memory.c`：PTE 位、页表分配与 `change_pte_range` 的行为。
3. Intel SDM Volume 3A 第 4 章 Paging：四级页表、U/S 与保留位规则。
4. 文章《Dirty Pagetable: A Novel Exploitation Technique to Rule Linux Kernel》（2023）：本技术的公开来源与原始 PoC 思路。
5. `crash` 工具白皮书与 `pwndbg` 文档：`ptov`/`vtop`/`vm` 与 `pt`/`vmmap`/`p2p` 的用法。
6. QEMU 文档的 GDB stub 与 HMP 命令、syzkaller 文档的 `syz-repro` 流程：靶机调试与 UAF 复现。