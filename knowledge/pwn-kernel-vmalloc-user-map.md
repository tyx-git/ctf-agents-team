---
title: "CTF Pwn - vmalloc 与用户映射：内核页暴露面"
categories: ["pwn"]
topics:
  - "vmalloc 区语义与 vmalloc_to_page"
  - "remap_pfn_range 的 pfn 越界与 vm_pgoff 校验"
  - "vm_insert_page / remap_vmalloc_range 的引用计数"
  - "DMA 一致性映射与 IOMMU 下的 dma_addr"
  - "物理页双映射与内核代码页改写"
signals:
  - "驱动 mmap 把 vma->vm_pgoff 左移 12 位后直送 remap_pfn_range，未见与设备长度比较"
  - "源码出现 vmalloc_user 或 dma_mmap_coherent，mmap 回调缺 VM_DONTEXPAND"
  - "x86_64 四级页表下 vmalloc 地址形如 0xffffc900xxxxxxxx，与直接映射 0xffff8880 起明显分离"
  - "/proc/iomem 非零可读，首段 System RAM 从 00000000 起大段连续"
  - "题目只给一个 /dev/xxx 字符设备，ioctl 走 copy_from_user，mmap 用同一结构体的 phys 与 size"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - vmalloc 与用户映射：内核页暴露面

> **适用版本**：Linux 5.4–6.12（vm_map_pages 自 5.0，VM_USERMAP 语义长期稳定），x86_64 四级/五级页表与 arm64 4 KiB 页，QEMU 8.x；vmalloc 起址、结构体布局与 DMA 后端随版本和配置变化
> **最后更新**：2026-12-10
> **覆盖**：三类内核页到用户态的映射语义、驱动 mmap 的缺陷模式、任意物理读写原语、DMA 与 IOMMU 交叉、观测手段与常见题型
> **参考**：Linux 内核文档 MM API 与 DMA-API-HOWTO、man 2 mmap、QEMU edu 设备规范、mm/memory.c 与 kernel/dma/mapping.c

**本文边界**：只讨论"内核页被映射进用户地址空间"这一条面。堆对象 UAF、cross-cache 与 page-level 喷溅属于另一条线，本文不展开，也不假设读者已经拿到堆原语。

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

**信号：mmap 回调里出现 remap_pfn_range**
打开驱动的 `file_operations`，`mmap` 非空且函数体里有 `remap_pfn_range`、`io_remap_pfn_range` 或 `dma_mmap_coherent`，先把"任意物理页映射"列为首选路线，而不是继续找堆漏洞。

**信号：vm_pgoff 直接参与运算**
`vma->vm_pgoff` 左移 `PAGE_SHIFT` 后与设备基址相加，却没和 `dev->size >> PAGE_SHIFT` 比较。offset 只能按页对齐，但攻击者仍能给出接近 2^64 的页号，上溢或越界都落在物理地址空间。

**信号：vmalloc 与用户映射同时出现**
驱动里有 `vmalloc_user`、`remap_vmalloc_range`，或"`vmalloc_to_page` + `vm_insert_page`"的循环，说明它主动把非连续物理页交给用户态；重点转向长度校验与引用计数，而不是 pfn 上界。

**信号：/proc/iomem 给出真实地址**
4.8 之后非 root 多数只看到全零占位，能读到 `00000000-0009fbff : System RAM` 这类真实区间，说明题目给了 root 或降了限制，可以直接定位内核镜像的物理落点。

**信号：字符设备 + ioctl + mmap 三件套**
题目只暴露一个 `/dev/xxx`，`ioctl` 用 `copy_from_user` 取结构体、`mmap` 用同一结构体里的 `phys` 与 `size`，这种共字段写法几乎必然有一处 offset 或长度校验缺口。

**判读顺序**
先看 mmap 是否存在，再看 offset 有无上界，最后看释放路径是否与 VMA 生命周期脱钩。三点全中时不需要内存破坏漏洞就能拿到任意物理读写；只中前两点时不稳定，要配合 KASLR 泄露或物理特征扫描。

## 核心知识点

### 1. 三种映射语义：谁认识 vmalloc 地址

- `remap_pfn_range(vma, addr, pfn, size, prot)` 只认 PFN：它把 `pfn` 起的物理页按 `vma->vm_page_prot` 逐页填进用户页表，并自行补上 `VM_IO|VM_PFNMAP|VM_DONTEXPAND|VM_DONTDUMP`，全程不查 `pfn_valid`，也不问这块内存归谁。
- 因此把 `vmalloc` 返回的指针对它用是错的：`virt_to_pfn` 走 `__pa` → `__phys_addr`，只对直接映射区成立；vmalloc 地址不在 physmap 内，开 `CONFIG_DEBUG_VIRTUAL` 会直接打印 "virt_to_phys used for non-linear address"。
- 正确姿势是 `vmalloc_to_page` 逐页取 `struct page *`，再 `vm_insert_page` 或批量 `vm_map_pages`（5.0 起在 mm/memory.c）。`vm_insert_page` 要求 `page_count(page) != 0`，并自行把 VMA 标成 `VM_MIXEDMAP`。
- `vm_map_pages(vma, pages, num)` 与 `vm_map_pages_zero` 是批量版：`pages` 是 `struct page *` 数组，起点由 `vma->vm_pgoff` 决定，长度取 `vma_pages(vma)`，驱动只需保证数组与页数对得上，越界同样会 `-EINVAL`。
- 内核已封装好这条路：`remap_vmalloc_range(vma, addr, pgoff)` 内部就是 `vmalloc_to_page` 加 `vm_insert_page` 的循环，但它要求 `find_vm_area(addr)` 命中，且该 area 带 `VM_USERMAP`。
- `vmalloc_user()` 存在的意义就是打 `VM_USERMAP` 标；驱动里出现它，几乎等于承认后面有一次用户态映射，顺着 `file_operations->mmap` 就能找到攻击面。
- `dma_mmap_coherent()` 是第三种：`dma_addr_t` 是总线地址，非 IOMMU 时等于物理地址，IOMMU 打开后是 IOVA；实现里用 `PFN_DOWN(dma_addr)` 还是 `page_to_pfn(virt_to_page(cpu_addr))` 取决于 DMA 后端。
- 语义差别决定了"谁做检查"：`remap_pfn_range` 路径里 `vm_pgoff` 由驱动自己解释，内核不做任何校验；`remap_vmalloc_range` 路径里由被调函数解释，至少还有一层 area 命中检查。
- 记忆锚点：`remap_pfn_range` 不需要 `struct page`，`vm_insert_page` 必须有 `struct page`，`remap_vmalloc_range` 只需要 vmalloc 虚拟地址——三者对"页"的认知粒度逐级升高。
- 数组越界：`vm_map_pages` 的 `num` 若大于实际数组长度，内核照样逐页 `vm_insert_page`，越界读到的是驱动栈上的 `struct page *`，崩溃点会落在看似无关的页上。

```c
/* 三种写法语义完全不同，混用是绝大多数 crash 的来源 */
remap_pfn_range(vma, start, pfn, size, prot);        /* 只认 PFN，自动置 VM_PFNMAP */
vm_insert_page(vma, start, vmalloc_to_page(kva));    /* 认 struct page，加引用 */
remap_vmalloc_range(vma, kva, vma->vm_pgoff);        /* 需要 area 带 VM_USERMAP */
```

### 2. 缺陷模式：四处常见的漏检

- `vm_pgoff` 不设上界：正确写法是 `if (vma->vm_pgoff + vma_pages(vma) > dev->npages) return -EINVAL;`，缺这一行，页对齐的 offset 就能把映射窗口推到任意物理页，包括内核 `.text` 所在页。
- `size` 不取整：`remap_pfn_range` 以 `addr < addr + size` 循环，最后一页整页映射，比设备缓冲多出至多 4095 字节，等于白送一页相邻物理内存；反向地，`size` 小于 vma 长度时剩余 PTE 为空，访问触发 SIGBUS。
- `vm_flags` 缺位：走 `remap_pfn_range` 时内核替调用者补 `VM_IO|VM_PFNMAP|VM_DONTEXPAND|VM_DONTDUMP`，走 `vm_insert_page` 的路径则不会；缺 `VM_DONTEXPAND` 时 `mremap` 能把映射拉长，缺 `VM_DONTDUMP` 时 coredump 会把内核页写进磁盘。
- 引用计数不持有：`remap_pfn_range` 不给页加引用，驱动 `vfree` 或 `__free_pages` 之后 PTE 仍指向已归还伙伴系统的物理页。这是最省事的一类 UAF 映射——不需要堆喷，等页被页表页或 `pipe_buffer` 复用即可。
- 生命周期与设备脱钩：`release()` 里释放缓冲但 mmap 出的 VMA 还活着（fd 已关、映射仍有效），或反过来先 `munmap` 再让驱动以为映射还在，两个方向都能造出悬垂 PTE。

```c
/* 典型的有洞写法：offset 直接透传，size 也不校验 */
static int dev_mmap(struct file *f, struct vm_area_struct *vma)
{
	unsigned long off = vma->vm_pgoff << PAGE_SHIFT;
	if (off + (vma->vm_end - vma->vm_start) > dev->size)
		return -EINVAL;                 /* 缺这一行即任意物理映射 */
	return remap_pfn_range(vma, vma->vm_start, dev->phys + off,
			       vma->vm_end - vma->vm_start, vma->vm_page_prot);
}
```

### 3. 利用：从一页物理内存到 root

- 低物理内存：`remap_pfn_range` 不调用 `devmem_is_allowed`（那个检查只在 `/dev/mem` 的 mmap 里），pfn 0 也能映射；只要返回的用户 VA 不为 0 就绕开 `mmap_min_addr`，读到的是 real-mode IVT 与 BIOS 数据区。
- 定位内核镜像：KASLR 下物理加载地址以 2 MiB 对齐、在 1 GiB 窗口内浮动，但内容特征稳定；按 2 MiB 步长扫 `/sbin/modprobe` 字符串比先算 `_text` 基址更省事。
- 更稳的锚点：`linux_banner` 里带 "Linux version" 与编译时间，`linux_proc_banner` 同理；命中后按 `_text` 与 `linux_banner` 的固定偏移（同一 vmlinux 内）反推代码段物理基址。
- 代码页改写：内核直接映射里 `.text` 是只读 PTE，但 `remap_pfn_range` 建的是用户 PTE，权限由 `vma->vm_page_prot` 决定，U/S=1 且可写；CR0.WP 只约束内核态写，所以用户态能直接改内核代码页。
- 别名与 SMAP：同一物理页在 physmap 与用户 VMA 各有一份 PTE，用户写走 U/S=1 的路径；SMAP 约束的是内核态访问用户页，与这个方向无关，能挡住的是内核态写 rodata，不是用户态写。
- 缓存别名：VIVT 缓存（早期 armv7、部分 MIPS）下同一物理页经不同虚拟地址访问会撞 cache 行，用户写可能被内核侧脏行覆盖，需要 `flush_dcache_page` 或非缓存映射；x86 与 arm64 是 PIPT，别把这套顾虑当通用前提。
- `modprobe_path` 路线：定位到含 `/sbin/modprobe` 的页后整页映射，把字符串改成 `/tmp/x`，再执行一个魔数未知的文件触发 `request_module`，内核就以 root 跑 `/tmp/x`；改动长度不要超过原数组，避免踩到相邻变量。
- `core_pattern` 备选：默认值是短字符串 `core`，扫描容易误命中，但写成 `|/tmp/x` 后触发段错误即可；需要 `RLIMIT_CORE` 不为 0 且 `kernel.core_pattern` 未被 systemd 覆盖。
- `cred` 路线：需要 `task_struct` 的物理地址，通常先用映射泄露 `current`，再沿 `init_task` 链表找自己，成本明显高于字符串扫描，只在没有可写字符串时用。
- `.rodata` 里的 ops 表：`file_operations`、`seq_operations` 等常驻 rodata，物理页可被用户 PTE 改写；但改完要立刻触发对应调用，且注意 `CONFIG_STRICT_KERNEL_RWX` 只影响内核态写。
- 风险控制：跨 `System RAM` 边界读会触发 MCE 或返回全 `0xff`；扫描前用 `/proc/iomem` 限定范围，跳过 `reserved` 与 `ACPI` 段，步长先大后小。
- 稳定性：改完内核数据立刻 `execve` 或 `exit`，不要继续走被改动的代码路径；调试阶段先只读验证，确认页归属后再开写。
- 复用判据：写完立刻被 free 又拿回，说明该页在伙伴系统里被多类对象竞争，需要降频重试或换目标页；稳定命中通常意味着页已被独占。
- 页内偏移分开算：`target_phys & 0xfff` 与页对齐的 `off` 是两件事，混在一起会整体差一页，读到的特征串恰好错位。
- KASLR 关闭时：物理基址常见为 0x1000000，直接把 `_text` 起点当常量用，扫描范围可以缩到几 MiB，调试阶段优先关掉随机化。
- 读优先于写：先确认目标页内容与预期一致（例如 `_text` 首字节序列），再整页覆盖；直接写会毁掉尚未验证的页，把可复现的题变成一次性。
- 备份与回滚：改 `.data` 前把原 16 字节存下来，失败时写回；改代码页则不要指望回滚，直接换目标，或先确认没有 alternatives 覆盖。

### 4. 与 DMA 的交叉：dma_addr 不是 pfn

- `dma_alloc_coherent` 返回 CPU 虚拟地址与 `dma_addr_t`。非 IOMMU 的 direct 后端里 `dma_addr` 就是物理地址，但 `dma_common_mmap` 实际用 `page_to_pfn(virt_to_page(cpu_addr))` 取 pfn，两者相等只是巧合。
- IOMMU 打开后 `dma_addr` 是 IOVA，`iommu_dma_mmap` 用 `PFN_DOWN(dma_addr)` 当 pfn 往下传；只有 `dma_alloc_coherent` 保证 IOVA 连续、且与物理页一一对应时这条才成立。
- 后端判断：`dmesg | grep -i -E "DMAR|SMMU"` 看固件表，`/sys/class/iommu` 看注册的 IOMMU 实例，`/sys/bus/pci/devices/*/iommu_group` 看设备是否被接管；三者都空时按 direct 后端处理。
- `dma_mmap_attrs` 的 off 校验：`dma_common_mmap` 里是 `if (off >= count || user_count > count - off) return -ENXIO;`，`count` 来自驱动的 `size`，`user_count` 来自 `vma_pages(vma)`，两者任一被用户控制就能越界。
- `dma_map_sg`：散列表每项有 `sg_page(sg)`、`sg->offset`、`sg_dma_address`、`sg_dma_len`，正确做法是逐段 `sg_page` 加 `vm_insert_page`（`vb2_dma_sg_mmap` 就是范例），且页内偏移必须加 `sg->offset`。
- `sg_dma_address` 误用：把它当连续物理基址只在单段且 direct 后端时成立；多段散列表的 IOVA 各不相同，直接 `PFN_DOWN` 会映射到错误页甚至空洞。
- BAR 映射：`io_remap_pfn_range` 与 `remap_pfn_range` 的差别只在 `VM_IO` 语义与架构钩子，拿到的是 MMIO 窗口而非 RAM；BAR 里若混有固件描述符或预置数据，读 BAR 就是读内核内存。
- IOVA 连续性：`dma_alloc_coherent`/`dma_alloc_attrs` 保证，`dma_map_single` 通常也连续，`dma_map_sg` 不保证；拿 `dma_map_sg` 的首段地址去映射整块缓冲是最常见的错误。
- 版本差异：部分后端提供 `dma_mmap_pages` 一类直接吃 `struct page` 的接口，绕过 pfn 换算；老内核只有 `dma_mmap_attrs`，`iommu` 后端的行为在 5.x 期间改过多次，结论要按目标源码复核。
- 攻击面：IOMMU 关闭且驱动按 `dma_addr` 建 pfn 时，映射实际等价于 physmap 直映，BAR 之外还能碰到 RAM；IOMMU 打开时只能碰到该设备 IOVA 覆盖的页。
- 观测：`/sys/kernel/debug/dma_buf/bufs` 需要 `CONFIG_DMA_SHARED_BUFFER` 与 debugfs，能看到 dma-buf 的尺寸与 exporter，判断映射是否走了 dma-buf 路径。
- 判据：驱动里 `dma_alloc_coherent` 的返回值被拆成"cpu 地址给 memcpy、dma 地址给 mmap"两路时，要确认 mmap 用的是哪个；用错的那个往往就是漏洞点。
- CMA 与预留区：`CONFIG_DMA_CMA` 下大块 coherent 分配落在 CMA，`/sys/kernel/debug/cma` 能看到用量；映射越界时就落到 CMA 之外的页，读到的是空洞或他人数据。
- 单位陷阱：`dma_mmap_attrs` 的 `vma->vm_pgoff` 是页号，驱动若拿 ioctl 传进来的字节偏移直接比较，边界判断会差 4096 倍。
- 快速定位：`/sys/bus/pci/devices/*/resource` 给出 BAR 的起止与 flags，比反推驱动结构体里的 `phys` 字段快，也比 `/proc/iomem` 细。
- `sg->offset` 常被忽略：映射第 0 段时若不加这个偏移，用户看到的是页首而不是数据起点，据此得出的"数据不对齐"结论全是假的。
- IOMMU 打开时 `dma_addr` 不能当物理地址扫：它只是 IOVA，读写要走设备 DMA 或映射后的 CPU 地址，把 IOVA 当 PA 用会读到无意义内存。

### 5. 观测手段：从 iomem 到 crash

- `/proc/iomem` 是物理布局入口，看 `System RAM`、`Kernel code`、`Kernel data`、`Kernel bss` 四段的起止；KASLR 打开时整体平移，`Kernel code` 的起点就是 `_text` 的物理地址。
- `/proc/vmallocinfo` 权限 0400，root 可读，逐条列出 area 的起止、大小、调用者与 `phys=` 页号；能确认 `vmalloc_user` 的缓冲落在哪、是否带 `user` 标志。
- `/proc/kallsyms`：`kptr_restrict=0` 直接给符号地址，为 1 时非 root 全零，为 2 时谁都全零；`/proc/sys/kernel/kptr_restrict` 可读不可写时，说明题目在提示换泄露路线。
- `/proc/self/pagemap`：每项 8 字节，bit 63 为 present，低 55 位为 pfn；非 root 读到全零，需要 `CAP_SYS_ADMIN`，是验证映射落点最直接的用户态手段。
- arm64 的 `/sys/kernel/debug/kernel_page_tables`（`CONFIG_ARM64_PTDUMP_DEBUGFS`）能 dump 页表，直接看 U/S 与 AP 位；x86 同名文件依赖 `CONFIG_X86_PTDUMP`，新版内核已移除，先看文件是否存在再谈。
- `mmiotrace`（`CONFIG_MMIOTRACE`）只追 `ioremap` 出来的 MMIO 访问，适合确认 BAR 读写序列，不能追 System RAM；`/sys/kernel/debug/tracing/current_tracer` 写 `mmiotrace` 即可。
- `bpftrace` 挂 `kprobe:remap_pfn_range` 打印 `pfn` 与 `size`，挂 `kretprobe:vm_insert_page` 看返回值，是把内核侧入参直接摊开的最快方式。
- `ftrace`/`perf probe` 对 `vm_insert_page` 计数，能判断 `mmap` 时到底插了几页；与 `vma_pages(vma)` 对比就能发现循环边界被谁控制。
- gdb：`p *(struct vm_area_struct *)addr` 看 `vm_start`、`vm_end`、`vm_pgoff`、`vm_flags`、`vm_ops`；用户态侧用 `info proc mappings` 对照，两边地址不一致就是映射没生效。
- `vm_flags` 位解读：`0x400000` 附近的 `VM_IO`、`VM_PFNMAP`、`VM_DONTEXPAND`、`VM_MIXEDMAP` 各自含义不同，读出来先确认是哪种映射，再谈能不能 `mremap` 或 `fork`。
- crash：`vm <pid>` 列 VMA，`vtop <vaddr>` 把虚拟地址翻成物理地址再 `rd`，是验证"用户页到底指向哪一页"最快的手段。
- `CONFIG_DEBUG_WX`：启动时打印 W+X 映射列表，驱动把 RAM 映射成可执行会在这里露出来，是扫"可疑映射"的现成清单。
- `page_owner`：`CONFIG_PAGE_OWNER` 加启动参数 `page_owner=on` 后，`/sys/kernel/debug/page_owner` 给出每页的分配调用栈，用来判断 UAF 映射的页被谁拿走。
- `pahole` 与 BTF：先用 `pahole -C vm_area_struct vmlinux` 钉死 `vm_pgoff`、`vm_flags` 的偏移，`CONFIG_` 变体（如 `CONFIG_ANON_VMA_NAME`）会改变结构体大小，别按记忆里的偏移猜。
- `/proc/meminfo` 的 `VmallocTotal` 与 `VmallocUsed` 只给总量，能判断 vmalloc 区是否吃紧，定位具体 area 仍然只能靠 vmallocinfo。
- `dmesg` 里 `vmalloc: allocation failure` 说明走了 `__vmalloc_node_range` 的慢路径，日志顺带给出申请尺寸，是猜缓冲大小的第一条线索。
- `kmem:mm_page_alloc` 事件能追页分配，配合 `filter` 限定 `order`，可判断 UAF 映射的页被哪个尺寸的分配拿走，比盲猜 `pipe_buffer` 更靠谱。

### 6. 常见题型：三种映射各自的考法

- offset 未校验 → 任意物理读写：题面给一个"只读调试"的 mmap 加一个无害 ioctl，先用映射扫出 `modprobe_path` 所在页，再用未知 binfmt 触发提权。
- vmalloc 缓冲区 UAF 后映射常驻：驱动 `vfree` 后 VMA 仍可写，等目标物理页被页表页或 `msg_msg` 复用，用户态一写就是任意写；关键是判断页何时被回收，而不是找堆喷尺寸。
- `io_remap_pfn_range` 映射 PCI BAR：BAR 里混有内核预置描述符时读 BAR 就是读内核内存；配合设备 DMA 能把 BAR 当跳板，往任意物理地址写。
- `/dev/mem` 与 `CONFIG_STRICT_DEVMEM`：开了 strict 只能碰非 RAM 的 IO 区，`CONFIG_IO_STRICT_DEVMEM` 再把已被驱动 claim 的区域也挡掉；允许 `/dev/mem` 且 strict 关闭时，直接 mmap 比找驱动漏洞快。
- `userfaultfd` 与 mmap 结合的 TOCTOU：`copy_from_user` 的源页被 UFFD 挂起时另一线程改 `size`/`phys`/`offset`，或先触发 mmap 再放行拷贝；5.11 起非特权 `vm.unprivileged_userfaultfd=0`，只能用 `UFFD_USER_MODE_ONLY`。
- 只读设备却接受 `PROT_WRITE`：`vma->vm_page_prot` 直接来自用户 `prot`，驱动若不收窄 `vm_flags`，`mmap(PROT_READ|PROT_WRITE)` 就能写只读缓冲，题面写的"只读"只是文档承诺。
- 长度由用户决定：驱动用 `vma_pages(vma)` 而不是设备侧计数做循环上限，传入 0 长度或超大长度可造整数溢出或空映射，随后 `remap_pfn_range` 的起始地址被算歪。
- ioctl 泄露物理地址 + mmap 组合：ioctl 返回 `phys`、`size`，mmap 只负责映射，两接口拼起来就是任意物理读写；这类题不需要内存破坏，纯"功能组合"。
- 驱动自己 `__pa(vmalloc 地址)` 得到假 phys：`CONFIG_DEBUG_VIRTUAL` 下必崩，未开时得到一个无意义 pfn，映射后读到的是随机页，可作为区分调试内核与生产内核的特征。
- reserved memory 加 `memremap`：设备树或命令行 `memmap=` 预留一段，驱动 `memremap` 后 mmap，`/proc/iomem` 里那段 `reserved` 尺寸与题目 buff 相符就是它。
- 判据：题面出现 `phys_addr`、`BAR`、`reserved` 字样，或 `dmesg` 里有 `vmalloc: allocation failure` 之类的分配痕迹，都指向本文路线。
- 判据：mmap 的 offset 语义是"字节"还是"页号"要先确认，驱动若写成 `vma->vm_pgoff` 却按字节用，偏移会被放大 4096 倍，反而更难命中目标页。
- 判据：`mmap` 成功但 `pagemap` 里 present 为 0，说明 VMA 建了却没填 PTE，属于按需映射路径，要触发一次缺页再看。

## 攻击链与解题流程

拿到题目后先判断是"真映射"还是"假映射"：真映射会在 `mmap` 时就填 PTE，假映射要等第一次访问才走 `fault`。两者的利用节奏完全不同，先分清再动手。

还有一个容易忽略的量纲问题：内核的 `vm_pgoff` 永远以 4 KiB 为单位，而 `mmap` 的 offset 在 32 位用户态是 `off_t`、在 64 位是 `off_t` 的 64 位扩展，跨越 4 GiB 以上的物理地址必须用 `mmap64` 或确保 libc 走 64 位路径，否则高位被截断，映射到的页与预期差出几个 GiB。

### Step 1：定位映射入口
**目的**：确认题目真的把内核页映射进用户态，而不是只在内核里拷贝数据。
**命令**：`grep -n "\.mmap" driver.c`；`objdump -d driver.ko | grep -A20 "<.*mmap>"`；`strace -e trace=mmap ./exp` 看 fd 上的 mmap 是否成功。
**失败分支**：返回 `-ENODEV` 说明 `file_operations->mmap` 为空；返回 `-EINVAL` 多为 offset 未页对齐或 pgoff 超界，先对齐再试。

### Step 2：量出物理基址与长度
**目的**：把驱动的 `phys`、`size`、`npages` 与用户可控的 offset 边界钉死，算出能触达的物理区间。
**命令**：`cat /proc/iomem`；`dmesg | grep -i -E "vmalloc|mmap|bar"`；gdb `p *(struct vm_area_struct *)$vma` 读 `vm_pgoff` 与 `vm_flags`。
**失败分支**：`/proc/iomem` 全零时改用 `/sys/bus/pci/devices/*/resource`（root 可读）或题目自带的 debugfs 节点。

### Step 3：构造越界 offset
**目的**：用页对齐的 pgoff 把映射窗口推到目标物理页，例如内核代码段或低端内存。
**命令**：`mmap(NULL, 0x1000, PROT_READ|PROT_WRITE, MAP_SHARED, fd, off)`，其中 `off = target_phys - dev_phys`，且必须是 0x1000 的倍数。
**失败分支**：`off` 为负时不要直接传负值（内核按无符号页号处理），改成 2^64 回绕值；驱动若用 `unsigned int` 承接会截断，先确认字段宽度。

### Step 4：确认命中并读特征
**目的**：验证映射到的确实是目标页，避免读到 MMIO 空洞后把噪声当数据。
**命令**：先读前 16 字节找特征（`/sbin/modprobe`、`Linux version`、`_text` 首指令），再用 `/proc/self/pagemap` 反查 pfn 与预期比对。
**失败分支**：读到全 `0xff` 多为未解码的 MMIO 空洞；机器卡死或 `Machine Check` 说明踩到保留区，换区间并缩小步长。

### Step 5：改写与收尾
**目的**：在拿到稳定读写后选数据-only 路线（`modprobe_path`、`core_pattern`、`cred`）或代码页改写，并保证不立刻崩。
**命令**：`memcpy(map + (target_phys & 0xfff), payload, len)`；随后 `printf '\xff\xff\xff\xff' > /tmp/x; chmod +x /tmp/x; /tmp/x` 触发 modprobe。
**失败分支**：改完 `modprobe_path` 不生效，先查 `CONFIG_STATIC_USERMODEHELPER` 是否覆盖路径；改 .text 后立刻 panic，多半改到了 alternatives 或 checksum 区。

收尾检查：改动是否被写保护回滚（`mark_rodata_ro` 之后再映射无效）、目标页是否在 `reserve_memtype` 的记录里、以及 exp 退出时映射是否还活着。三者都确认，再判断这一步是稳定原语还是一次性运气。

## 常见变体与绕过

- **vmalloc_user 加 remap_vmalloc_range**：驱动把 pgoff 直接透传，`find_vm_area` 只保证落进某个 vmalloc area，不保证是设备那一块 → 先核对 area 的 `VM_USERMAP` 与 size，再用相邻分配做文章。
- **vm_insert_page 循环按 vma_pages() 走**：页数取自用户 VMA 而非设备计数，超出部分 `vmalloc_to_page` 返回 NULL 被 `-EINVAL` 挡住；若循环不判空就直接解引用，则是内核崩而非利用。
- **dma_mmap_coherent 的 count 来自用户 size**：`count = PAGE_ALIGN(size) >> PAGE_SHIFT` 一旦由 ioctl 传入，就能把上界撑大，映射越过 coherent 缓冲进入相邻页。
- **/dev/mem 被 strict 挡住**：改用 PCI BAR 的 resource 节点或驱动自己的 mmap；`CONFIG_STRICT_DEVMEM` 只挡 System RAM，不挡未被 claim 的 IO 区。
- **VMA 生命周期错位**：`release()` 先 `vfree` 再 `munmap`，或 mmap 后 `dup` fd 再关原 fd，前者是 UAF 映射，后者让映射活过设备释放。
- **PROT_WRITE 被拒**：`mmap` 返回 `-EACCES` 说明驱动显式检查了 `VM_WRITE` 且缓冲只读；改用 `mprotect` 不行就回到 ioctl 写路径。
- **缓存别名失效**：VIVT 架构上写完发现内核读到旧值，补 `flush_dcache_page` 或改非缓存映射；PIPT 架构没有这个问题，别乱加屏障。
- **物理扫描被 KASLR 打散**：不要假设 `_text` 在 0x1000000，按 2 MiB 步长扫特征串；`/proc/iomem` 给了 `Kernel code` 段就直接用。

## 工具与脚本模板

    - **QEMU 教学设备**：`qemu-system-x86_64 -device edu` 提供 1 MiB MMIO BAR、DMA 与中断，配内核示例驱动练 `ioremap` 与 BAR 映射。
    - **QEMU 直通**：`-device vfio-pci,host=0000:00:1f.2` 或 `ivshmem-plain`，把真实 BAR 交给 guest，观察 pfn 的来源。
    - **mmap 骨架**：`fd=open("/dev/x",O_RDWR); p=mmap(NULL,0x1000,PROT_READ|PROT_WRITE,MAP_SHARED,fd,off);` 失败时打印 errno，区分 EINVAL 与 ENODEV。
    - **pread 对照**：同一 fd 用 `pread(fd,buf,16,0)` 读寄存器，与 mmap 结果比对，判断映射的是 RAM 还是 MMIO。
    - **iomem 解析**：`awk '/System RAM|Kernel code|Kernel data/' /proc/iomem`，把 Kernel code 起点当作 `_text` 物理地址。
    - **vmalloc_to_page 模块**：`vzalloc(0x4000)` 后逐页 `vmalloc_to_page` 打印 `page_to_pfn`，验证 vmalloc 页确实散落在不同 pfn。
    - **映射验证模块**：把上一步的 pfn 交给 `remap_pfn_range` 映射给用户，用 pagemap 反查，确认用户 PTE 指向同一物理页。
    - **gdb**：`p *(struct vm_area_struct *)$vma`、`p/x $vma->vm_flags`、`p/x $vma->vm_pgoff`，配 `b do_mmap` 看内核侧入参。
    - **crash**：`crash> vm <pid>` 列 VMA，`crash> vtop <user_va>` 得物理地址，`crash> rd <phys>` 直接读物理内存。
    - **mmiotrace**：`echo mmiotrace > /sys/kernel/debug/tracing/current_tracer`，`cat trace_pipe` 看 BAR 访问序列。
    - **pagemap 反查**：每项 8 字节，bit 63 为 present，低 55 位为 pfn；非 root 读到的 pfn 全零，需要 `CAP_SYS_ADMIN`。
    - **VOLATILITY 对照**：物理镜像里用 vtop 等价逻辑把用户 VA 翻成 PA，再与题目给出的映射结果比对，确认是否真映射了内核页。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| mmap 返回 -EINVAL | offset 未按 0x1000 对齐，或 pgoff 超出驱动自检 | 把 off 对齐到页，再二分上界 |
| 映射成功但读到全 0 | 目标物理页未映射，或读的是空洞 | 换区间并缩小步长，先用 iomem 确认范围 |
| 映射成功但写不进去 | `vma->vm_page_prot` 无写位，驱动按用户 prot 建 PTE | 带 `PROT_WRITE` 重新 mmap，并检查 `VM_WRITE` 判断 |
| 改完内核页立刻 panic | 改到 .text 的 alternatives 或 checksum 区 | 只改数据段字符串，改完立刻触发不回头的路径 |
| 页内容隔一会变了 | 底层页被伙伴系统回收复用 | 确认引用计数：`vm_insert_page` 持有引用，`remap_pfn_range` 不持有 |
| vmalloc 地址传给 remap_pfn_range 全崩 | `virt_to_pfn` 对非直接映射地址无效 | 改 `vmalloc_to_page` 加 `vm_insert_page`，或用 `remap_vmalloc_range` |

验证要点：

- 用 `vtop` 与 `/proc/self/pagemap` 两条路各算一次 pfn，结果必须一致，否则映射根本没落在你以为的那一页。
- 写一个已知值进映射页，再从内核模块里读同一 vmalloc 缓冲，双向可见才算拿到真映射。
- panic 之后用 crash 看 `vm` 与 `vtop`，确认 VMA 没被 `mremap` 拉长、也没在 `release` 后被回收。
- `dmesg` 出现 `BUG: unable to handle` 或 `Bad pagetable` 说明 pfn 非法，是踩空而非利用失败。
- 同一份 exp 在开 `CONFIG_DEBUG_VIRTUAL` 的内核上跑一遍，能提前暴露 `virt_to_pfn` 一类的语义错误。

## 进阶方向

- `vmf_insert_pfn_prot` 与 `vmf_insert_mixed`：前者给 `VM_PFNMAP` 做按需缺页，`vmf->pgoff` 同样要校验；后者是 `VM_MIXEDMAP` 的按需路径，两条都绕开了 `remap_pfn_range` 的一次性映射。
- `remap_vmalloc_range` 的 pgoff 界限：`find_vm_area` 的匹配逻辑决定"越界到相邻 area"能否成立，值得按目标版本逐行核对，而不是照抄结论。
- `get_user_pages` 与 `pin_user_pages`：拿到的是 `struct page *`，与 pfn 路线互为镜像，COW 语义与 `FOLL_FORCE` 的差异是许多 UAF 的根源。
- `iommu` 与 `dma-buf`：`dma_buf_mmap` 走 `dmabuf->ops->mmap`，`udmabuf` 直接把用户页导出成 dma-buf，反过来也能把内核页"合法"地交给用户。
- `CONFIG_STRICT_DEVMEM` 的边界：`devmem_is_allowed` 只允许 IO 区，`iomem_is_exclusive` 再挡驱动占用区，两条策略的组合决定 `/dev/mem` 还剩多少空间。
- `userfaultfd` 的竞态窗口：`UFFDIO_COPY` 与 `copy_from_user` 交错可构造"校验后改值"，在 ioctl 与 mmap 共用结构体的驱动里尤其有效。
- 32 位 highmem 的 kmap 缓存：`kmap_atomic` 的槽位复用让同一物理页出现多个别名，需要 `kunmap` 语义与 cache flush 配合，x86_64 上没有这条路径。
- 页表页攻击：把用户 PTE 所在的页表页当作目标物理页映射后改写，等价于"任意虚拟地址任意写"，比逐页映射更稳也更快。

## 参考来源

1. Linux 内核文档 MM API 一章（Direct Mapping、vmalloc、mmap 相关小节）
2. Linux 内核文档 DMA-API-HOWTO 与 DMA 属性章节
3. man 2 mmap 与 man 5 proc（`/proc/iomem`、`pagemap` 条目）
4. Linux 源码 mm/memory.c、mm/vmalloc.c、kernel/dma/mapping.c 中的映射辅助函数
5. QEMU 源码树中的 edu 教学设备规范
6. LWN 上关于 `remap_pfn_range`、`VM_PFNMAP` 与 `vm_insert_page` 的讨论文章

检索顺序建议：先读 man 2 mmap 里 `MAP_SHARED` 与 `VM_*` 相关段落，再读 mm/memory.c 中 `remap_pfn_range`、`vm_insert_page` 的实现，最后看 DMA 文档确认后端差异；顺序颠倒最容易把"物理地址"与"总线地址"记混。