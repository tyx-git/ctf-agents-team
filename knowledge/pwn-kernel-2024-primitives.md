---
title: "CTF Pwn - 2024–2025 内核堆新原语：SLUBStick、DirtyCred、StackRot、PageJack"
categories: ["pwn"]
topics:
  - "SLUBStick 的时序侧信道"
  - "DirtyCred 的凭据替换"
  - "StackRot 的页表回收竞态"
  - "PageJack 的脏页复用"
signals:
  - "内核 6.1+ 且开启 CONFIG_SLAB_FREELIST_RANDOM/HARDENED 与 init_on_free"
  - "常规 cross-cache 被页表隔离挡住"
  - "题目只给一次 UAF 读或一次写，没有二次分配机会"
  - "出题人明确禁用 msg_msg 路线"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 2024–2025 内核堆新原语：SLUBStick、DirtyCred、StackRot、PageJack

> **适用版本**：Linux 5.15–6.12 主线；SLUBStick 在 5.19/6.2 验证，StackRot 仅影响 6.1–6.4，PageJack 在 5.13/5.16 演示，对象偏移与时序需实测
> **最后更新**：2026-12-10
> **覆盖**：四个新原语的前提、触发条件、CTF 可简化程度、失败模式，以及 init_on_free、debug_pagealloc、slub_debug 等检测开关
> **参考**：USENIX Security '24、ACM CCS '22、Black Hat USA '22/'24、Phrack 71、lore.kernel.org、kernel.org 文档、Project Zero 博客

**与既有文章的分工**：`pwn-kernel-heap-cross-cache.md` 讲 SLUB 结构、整 slab 释放与 Page Spray/Dirty Pagetable 的通用流程；本文只讨论四个具名原语在 2024–2025 的前提、触发时机与 CTF 简化，基础布局仍以该文为准。这些原语来自真实漏洞研究，CTF 里常被简化为单向 UAF + 对象替换，不要把论文的完整条件当成题目条件。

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

**信号一：内核 6.1–6.4 且 VMA 树是 maple tree**：`uname -r` 落在这个区间，且启动配置里没有关闭 VMA 相关特性，优先怀疑 StackRot。6.5 之后该竞态已被修复，看到 6.5+ 就直接排除。CTF 若给出 6.1.x 的 bzImage，通常就是冲它来的。

**信号二：SLUB freelist 随机化与硬化全开，但只给一次 UAF**：`CONFIG_SLAB_FREELIST_RANDOM`、`CONFIG_SLAB_FREELIST_HARDENED` 同时打开时，经典 LIFO 与同 cache 喷对象都不稳。若漏洞能反复 alloc/free 同一尺寸对象，SLUBStick 的分配计时可以替代页级 feng shui，成功率往往比硬猜高一个量级。

**信号三：出题人禁用 msg_msg 或 cross-cache 喷不进**：题目说明里出现"禁止 msg_msg""只允许 pipe""不给二次分配"这类限制，说明出题人封死了 `pwn-kernel-heap-cross-cache.md` 的常规路线。此时看漏洞是否能改 `pipe_buffer->page` 一类页指针，能改就走 PageJack；只能错误释放就走 DirtyCred。

**信号四：只有一次错误释放，没有二次 UAF 写**：DirtyCred 和 PageJack 都只需要"一次错误释放 + 一次占位"，不要求第二次 UAF。若漏洞表现为 double-free、悬垂 fd、或能 free 掉凭证对象，优先考虑这两者；反过来，若只有一次越界读，四个原语都很难直接落地。

**信号五：dmesg 已经出现页级报错**：`BUG: Bad page state`、`Bad pagetable`、`kernel BUG at mm/slub.c` 说明已经踩到页或 freelist 校验。先判断是"错误 free"还是"检测开关在起作用"，再决定继续调还是换原语；不要看到报错就以为利用成功。

Triage 决策（按序命中即停）：

1. 读 `uname -r` 与 `/proc/config.gz`：6.1–6.4 且 VMA 迭代慢，评估 StackRot；否则跳到第 2 条。
2. 漏洞能反复 alloc/free 同尺寸对象：用 SLUBStick 的计时侧信道做 cross-cache；不能则看第 3 条。
3. 有"错误释放凭证或含凭证指针对象"的能力：走 DirtyCred 的 cred/file 互换；否则看第 4 条。
4. 有一次越界写或单 bit 写能碰到 `pipe_buffer->page`/`iov_iter` 页指针：走 PageJack。
5. 以上都不满足：回到 `pwn-kernel-heap-cross-cache.md` 的通用 cross-cache/Dirty Pagetable，不要硬套具名原语。

## 核心知识点

### 1. SLUBStick：用分配计时替代页级 feng shui

- 真实来源：USENIX Security '24，作者来自 Graz TU；在 v5.19/v6.2 上用合成 double-free 与 9 个真实 CVE 验证，最终把有限堆漏洞升级为 PUD 页表操纵，得到任意物理读写。
- 不碰 freelist：它不伪造 freepointer，也不依赖 LIFO，而是利用 slab 页在 CPU 间迁移、换手的时间窗口做跨缓存类型混淆；`CONFIG_SLAB_FREELIST_RANDOM/HARDENED` 因此不构成障碍。
- 计时信号：新 slab 的首次分配明显更慢（实测约 2000 对 1100 TSC 量级），且每 `objs_per_slab` 次出现一次尖峰（kmalloc-192 约 21，kmalloc-96 约 42，随内核变化，需实读）。
- 释放节奏：先按 `objs_per_slab` 的倍数把 victim slab 释放成整页，再按计时尖峰确认页已回 buddy、并被目标 cache 占回；不要凭固定次数猜。
- 绑核与 preempt：用 `sched_setaffinity` 固定单核可减少 per-CPU partial 迁移与中断噪声；`CONFIG_PREEMPT` 打开后分配路径可被抢占，尖峰变宽、阈值需重标，关闭 PREEMPT 的 kCTF 内核反而更好测。
- 失败模式：噪声大时尖峰不可分；slab 还挂在 partial 上未回 buddy；页被 PCP 以不同 order 缓存；`init_on_free` 或 debug 选项改变 free 耗时；成功率还受 cache 的 `objs_per_slab`、CPU 数与中断频率影响。

```c
for (int i = 0; i < N; i++) {
    t0 = rdtsc(); alloc_one(); t1 = rdtsc();
    if (t1 - t0 > THRESHOLD)   /* 新 slab 更慢 */
        found = i;             /* 尖峰约每 objs_per_slab 次 */
}
```

失败分支：计时尖峰不稳定或页始终不回 buddy 时，退回整 slab 释放加多 cache 喷的通用流程，不要在 CTF 里死磕论文的 99% 实验室条件。

### 2. DirtyCred：换凭证而不是改控制流

- 论文（ACM CCS '22，Lin/Wu/Xing）的核心是"交换"而非"篡改"：让低权限 `cred` 或可写 `file` 先被错误释放，再让高权限 `cred` 或只读 `file` 占同一槽；旧指针仍被 task 或 fd 引用，于是"做权限检查的对象"和"实际被写入的对象"不是同一个。
- cred 变体：任务的 cred 指针被换成 root cred，触发点可以是 exec SUID（su、ping、sudo、mount、pkexec）、sshd 会话、内核 workqueue 或 usermode helper。
- file 变体：先打开可写文件，在写权限检查后暂停；free 掉 `struct file`，再 open `/etc/passwd`（O_RDONLY）占位；恢复写入后 `write` 落到只读文件。
- 绕 SMEP/SMAP/KASLR：没有 ROP、没有函数指针劫持、也不需要 infoleak，CFI 同样不触发；论文在 24 个真实 CVE 上评估，16 个成功（8 个 OOB/UAF，8 个 double-free 全部成功）。
- 需要的 UAF 写：能错误释放一个凭证对象，或把同 cache 对象里的凭证指针低 2 字节改成 0 制造第二个引用；double-free 版本还要 cross-cache 到 `cred_jar`。仅有越界读不够。
- 时间窗与退化：权限检查与实际写之间要暂停；5.11+ 非特权 `userfaultfd` 默认关闭，CTF 里改用 FUSE、文件锁或大 `writev` 拖时间；拿不到 `/dev/fuse` 就退化成 UAF 加 cred 喷。
- CTF 简化：题目常只给一次 UAF 写，做法是释放 `cred_jar` 整页后用 `pipe_buffer`/`msg_msg` 占位，再借悬垂指针改 uid；反向也可先 free `file`/`pipe_buffer` 槽让 root cred 落入。这已不是论文的严格互换，但保留了"不碰控制流"的核心。

```c
struct cred *c = current->cred;   /* task 仍持有 */
buggy_free(c);                    /* 漏洞给的一次错误释放 */
execve("/bin/su", argv, envp);    /* 触发特权 cred 分配 */
/* file 变体：free 可写 file 后 */
/* open("/etc/passwd", O_RDONLY) 占位 */
```

失败分支：特权对象喷不进同一槽、时间窗关不上，或 SUID/只读文件路径被 `nosuid`、`STATIC_USERMODEHELPER` 砍掉时，改用 PageJack 或经典 cred 喷；不要假设 `su` 一定把 cred 分配到目标页。

### 3. StackRot：栈扩展与 maple tree 的 RCU 竞态

- 真实漏洞是 CVE-2023-3269，影响 Linux 6.1–6.4；6.1 把 VMA 树从红黑树换成 maple tree，`maple_range_64` 节点 256 字节、16 slot/15 pivot（改造补丁见 lore，利用代码见 https://github.com/lrh2000/StackRot ）。
- 触发条件：两个相邻 VMA 都带 `VM_GROWSDOWN`，没有 guard gap；扩展时 gap 被删除，触发节点替换（`mas_wr_node_store`），旧节点经 `call_rcu` → `mt_free_rcu` → `kmem_cache_free` 回收。
- 为什么是 UAF：另一线程拿 MM read lock 迭代 VMA（例如读 `/proc/[pid]/maps`），但不在 RCU 读临界区；RCU grace period 结束后它可能仍握着旧节点指针，形成 UAFBR。
- 利用链：用超深目录路径的 `/proc/[pid]/maps` 拖长迭代，另一核触发扩展；`membarrier(MEMBARRIER_CMD_GLOBAL)` 推动 `synchronize_rcu`；再 fork/clone 造多个 maple node，留 1 个/slab、释放其余，把整页还给 buddy，用 `msgsnd` 占回。
- 原版收尾：改 VMA 指针做泄露（CVE-2023-0597 的 cpu_entry_area 未随机化可泄露 IDT），再劫持 `vma->vm_ops->name` 走 ROP，`commit_creds(prepare_kernel_cred(&init_task))`，最后 `switch_task_namespaces` 逃容器。
- 简化复现：两线程，一个反复 `mmap`/`mprotect` 制造相邻 growdown VMA 并触发缺页，另一个循环读 `/proc/self/maps`；6.1.x、2 vCPU、无 PREEMPT 也能触发，作者在 kCTF 6.1.25 bzImage 上验证过。CTF 简化版常把收尾换成"页 UAF → 占成页表页 → 改 PTE 重映射"，省去 VMA 伪造与 ROP。

```c
mmap(base - 0x2000, 0x1000, PROT_READ | PROT_WRITE,
     MAP_PRIVATE | MAP_ANON | MAP_GROWSDOWN | MAP_FIXED, -1, 0);
/* 线程 A：反复访问栈下方，触发 expand_downwards */
/* 线程 B：读超深路径的 /proc/self/maps，拉长迭代 */
/* 线程 A：membarrier(MEMBARRIER_CMD_GLOBAL) 等 RCU */
```

失败分支：单核或迭代太快时 RCU 窗口卡不住；先把 `/proc/pid/maps` 路径加深、加 `membarrier` 重试，再考虑直接用 `pwn-race-condition.md` 的双线程模板，不要把它当成稳定单次 UAF。

### 4. PageJack：bridge object 的页级 UAF

- Black Hat USA '24 与 Phrack 71 的《A novel page-UAF exploit strategy》把它系统化：`pipe_buffer->page`、`pipe_inode_info->tmp_page`、`bio_vec->bv_page`、`skb_shared_info` 的 frags、`address_space->i_pages` 都含 `struct page *`，`pipe_buffer`/`iov_iter` 则是页级 UAF 的常见引用者；这些结构统称 bridge object，腐蚀其指针就能把"对象 UAF"转成"整页 UAF"。
- 触发：用一次 OOB 或单 bit 写让两个 bridge object 指向同一个 `struct page`；关掉一个 pipe，`free_pages` 释放这 4KB，另一个 pipe 仍持有悬垂 page 指针，仍可读写整页。
- 占回：先耗尽目标专有 cache 的 partial，让 `struct file`（filp）、`cred`（cred_jar）或只读文件的 page cache 页拿到该页；按目标字段偏移预写 pipe 长度做对齐（5.13 的 `file->f_mode` 在 0x44，需实测），再写即可改权限。
- 与 Dirty Pipe 的差异：Dirty Pipe 是 `PIPE_BUF_FLAG_CAN_MERGE` 残留导致对 page cache 的合并写，不释放页、不改页归属，通常不置脏；PageJack 是"页先释放、再被另一个 owner 占回"，所以能打只读映射背后的 page cache，也能直接打 slab 对象。
- 脏页写回与成功率：若目标页随后被置脏，改动可能经文件系统写回落盘，是否发生取决于文件系统、`msync` 与挂载选项，需实测；论文分析 26 个 CVE，18 个可利用，8 个端到端 exploit 覆盖 4 个 CVE，CVE-2022-0995 与 CVE-2022-0185 各跑 10 次成功率 90–100%，且无需先泄露 KASLR。

```c
struct pipe_buffer *b1 = ..., *b2 = ...;
b1->page = b2->page;          /* 1 byte OOB / 单 bit flip */
close(pipe1);                 /* free_pages 释放 4KB */
write(pipe2, payload, 0x1000);/* pipe2 仍指向该页 */
```

失败分支：两个 pipe 没有指向同一页、页没有回 buddy，或目标 cache 的 partial 没耗尽时都会喷不中；先用唯一标记读回校验，再重试，不要盲写。

### 5. CTF 取舍：哪些能跑、值不值得跑

- 四个原语都不要求真实 root 才能触发；要求的是漏洞能力：能错误释放凭证对象、能改页指针、能反复 alloc/free，或能制造竞态。需要 root 的是"事后读 flag"这一步，不是原语本身。
- 版本与配置：StackRot 只对 6.1–6.4；SLUBStick 在 5.19/6.2 验证，6.6+ 的 `RANDOM_KMALLOC_CACHES` 会改变 cache 名与计时目标；PageJack 的偏移随内核版本变；DirtyCred 依赖 `cred_jar`/`filp` 与可用的特权分配路径。
- unprivileged user namespace：`unshare -Ur` 只给 userns 内的 root，不会把 init namespace 的 cred 变成 0；若题目禁用 userns、`nosuid` 或只读根，DirtyCred 的 SUID 与 `/etc/passwd` 路线直接断，PageJack 打 page cache 更稳。
- 时间预算与稳定性（经验值，需实测）：SLUBStick 要标定阈值，StackRot 要卡 RCU 窗口，调试成本高，适合 4–8 小时的长题；PageJack 与 DirtyCred 的简化版常在 1–2 小时内打通，稳定性排序约为 PageJack ≈ DirtyCred > SLUBStick > StackRot。
- 选择顺序：先看漏洞能力（free 凭证 → DirtyCred；改 page 指针 → PageJack；可反复 alloc/free → SLUBStick；6.1–6.4 竞态 → StackRot），再看配置开关；不要为了用新原语而硬套。

```bash
uname -r; nproc
zcat /proc/config.gz | grep -E "MAPLE|PREEMPT|DEBUG_PAGEALLOC|INIT_ON_FREE|USERFAULTFD"
sysctl kernel.unprivileged_userns_clone vm.unprivileged_userfaultfd 2>/dev/null
```

失败分支：配置或漏洞能力不匹配时，直接退回 `pwn-kernel-heap-cross-cache.md` 的通用路线；CTF 里"能打通"比"用上新论文"重要。

### 6. 检测开关：init_on_free、debug_pagealloc、slub_debug

- `init_on_free=1`（或 `CONFIG_INIT_ON_FREE_DEFAULT_ON`）：释放即清零，悬垂读拿不到旧 `cred`/`file` 字段，DirtyCred 的简化利用失败；同时 free 变慢，SLUBStick 的计时阈值要重标。
- `CONFIG_DEBUG_PAGEALLOC`/`debug_pagealloc=on`：释放页即 unmap 或 poison，任何悬垂页访问立刻 fault；PageJack、StackRot 的页级 UAF 在这一层就被抓住，通常直接放弃。
- `slub_debug=FZPU`：F 校验 freepointer，Z 加 redzone，P 做 poison，U 做分配/释放追踪；对象尺寸与布局都会变，`objs_per_slab`、偏移、喷量全部要重算。
- 分配侧：`page_poison=1` 与 `init_on_alloc=1` 覆盖"新分配对象被读到旧内容"的路径；`CONFIG_SLAB_FREELIST_HARDENED/RANDOM` 对 SLUBStick 影响小，但会让经典 LIFO 与 cross-cache 布局失效。
- dmesg 判读：`BUG: Bad page state` 来自 `free_pages_prepare()`/`bad_page()`，表示页 refcount、flags 或 mapping 不一致（重复释放、释放仍被引用的页）；紧跟的 `page dumped because:` 与 `bad because of flags:` 给出原因；`Bad pagetable` 是页表页被当普通页释放；`kernel BUG at mm/slub.c` 多为 freelist/对象校验失败。
- 旁证：Project Zero 的《Exploiting the Linux kernel via packet sockets》也展示过按 slab 大小与页复用做布局，可作为页级思路的参考，详见文末第 6 条。

```bash
qemu-system-x86_64 ... -append "console=ttyS0 init_on_free=1 slub_debug=FZPU"
dmesg | grep -E "Bad page state|Bad pagetable|kernel BUG at mm/slub"
```

失败分支：开关一开就崩，说明原语依赖的窗口被检测抓住；换数据-only 目标或改用不触发页回收的路线，不要在生产内核上反复试。

## 攻击链与解题流程

### Step 1：读版本、配置与 CPU

**目的**：先确定四个原语里哪些在目标内核上根本不可能。
**命令**：`uname -r; nproc; zcat /proc/config.gz | grep -E "MAPLE|PREEMPT|DEBUG_PAGEALLOC|INIT_ON_FREE|SLAB_FREELIST|USERFAULTFD"`
**失败分支**：`/proc/config.gz` 不存在时改读 `/boot/config-$(uname -r)` 或从 `vmlinux` 的 IKCONFIG 段提取；都没有就按发行版默认值并标注"需实测"。

### Step 2：把漏洞归类成"能力"而不是"名字"

**目的**：判断它给的是错误释放、页指针腐蚀、可反复 alloc/free，还是竞态，而不是先入为主套原语。
**命令**：`grep -n "kfree\|free_pages\|put_page\|copy_from_user" module.c`，再配 `pahole` 或 gdb 看对象布局。
**失败分支**：只有 `.ko` 时用 `objdump -d` 找 `kfree` 调用点与 ioctl 分支；仍定位不到就上动态跟踪，不要凭题面猜。

### Step 3：先做最小验证（一次 free 或一次写）

**目的**：确认漏洞能稳定触发且不立刻 panic，再谈原语与占位。
**命令**：`dmesg -w` 配合单线程重复触发 100 次，记录 `Bad page state`、`general protection fault` 或 refcount 报错。
**失败分支**：一触发就崩，说明释放的不是预期对象；先用 `slub_debug` 与 `pahole` 核对 cache、偏移，或缩小写入长度。

### Step 4：按能力选原语并压测

**目的**：在 PageJack、DirtyCred、SLUBStick、StackRot 中选一条，用 20 次运行统计成功率。
**命令**：`for i in $(seq 20); do ./exp; done`，每次记录是否拿到 flag、是否 panic、耗时。
**失败分支**：成功率低于 30% 时不要硬调时序；换更简单的原语（PageJack 换 DirtyCred）或退回通用 cross-cache。

### Step 5：固化结果并清理调试痕迹

**目的**：确认提权结果可重复、不依赖调试器或临时开关，整理 writeup。
**命令**：`id; cat /flag; dmesg | tail -20`，把关键偏移、`objs_per_slab`、计时阈值写进 exp 注释。
**失败分支**：只在 gdb 或 `-s` 下成功，说明断点改变了时序；去掉断点重跑，必要时加 `sched_setaffinity` 与 `membarrier` 重试。

## 常见变体与绕过

- 6.6+ 的 `RANDOM_KMALLOC_CACHES` 把同尺寸对象分散到多个 `kmalloc-rnd-*`，SLUBStick 的计时目标要按实际 cache 名重选，PageJack 的 bridge object 若落在 `kmalloc-cg-*` 还要注意 `GFP_KERNEL_ACCOUNT`。
- `CONFIG_INIT_ON_FREE_DEFAULT_ON` 让"换凭证/换页"读不到旧内容，DirtyCred 的 cred 字段可能被清零；改走 PageJack 直接打 page cache，或改 `file->f_mode` 这类不依赖旧值的字段。
- `SLAB_FREELIST_HARDENED` 加 `RANDOM` 对 SLUBStick 影响小，却会让经典 cross-cache 与 `msg_msg` 布局失效；先读 `/sys/kernel/slab` 再决定喷量，不要照抄旧 exp 的常数。
- 无 `userfaultfd`（`vm.unprivileged_userfaultfd=0`）时，DirtyCred 的时间窗改用 FUSE、文件锁或大 `writev`；`/dev/fuse` 也没有时退化成 cred 喷加重试。
- `STATIC_USERMODEHELPER`、`nosuid`、只读根会让 DirtyCred 的 SUID 与 `/etc/passwd` 路线失效；改走 PageJack 打 page cache，或用 SLUBStick 打页表。
- 只有 1 vCPU 时 StackRot 的 RCU 窗口基本卡不住；换单核也能跑的 PageJack/DirtyCred，或给 QEMU 加 `-smp 2`。

## 工具与脚本模板

### 模板一：计时侧信道标定（SLUBStick 最小版）

    import os, time
    os.sched_setaffinity(0, {0})          # 固定 CPU，减少迁移噪声
    N, base = 4096, 0
    for i in range(N):
        t0 = time.perf_counter_ns()
        alloc_one()                       # 换成 msgsnd/open/setxattr
        dt = time.perf_counter_ns() - t0
        if dt > 3 * base:                 # 阈值先跑 200 次取中位数再定
            print("new slab spike at", i)

说明：`sched_setaffinity` 固定核；`alloc_one` 必须走目标 cache；阈值用中位数乘 3 起步，再按 `objs_per_slab` 的周期性尖峰复核。

### 模板二：PageJack 的双 pipe 校验

    import os
    a, b = os.pipe(), os.pipe()
    os.write(a[1], b"A" * 0x100)
    os.write(b[1], b"B" * 0x100)
    # 触发 OOB/bit flip 之后读回比对
    if os.read(a[0], 0x100) == os.read(b[0], 0x100):
        print("same page, page-UAF ready")

说明：先写唯一标记再腐蚀，读回相同说明两个 `pipe_buffer` 指向同一页；`fcntl(F_SETPIPE_SZ)` 可把 `pipe_buffer` 数组调到目标 cache（如 kmalloc-192），关闭其中一个 pipe 即释放页。

### 模板三：配置与 dmesg 采集

    zcat /proc/config.gz > /tmp/cfg 2>/dev/null || cp /boot/config-$(uname -r) /tmp/cfg
    grep -E "INIT_ON_FREE|DEBUG_PAGEALLOC|SLUB_DEBUG|SLAB_FREELIST|MAPLE|USERFAULTFD" /tmp/cfg
    dmesg | grep -E "Bad page state|Bad pagetable|BUG: kernel|mm/slub" | tail -20

说明：第一条兼容没有 `/proc/config.gz` 的发行版；第二条只筛与原语相关的开关；第三条保留最近 20 条页/slab 报错，用来判断是 free 侧还是 access 侧。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 SLUBStick 当成"不需要漏洞" | 直接跑计时脚本却拿不到 UAF | 它只提升 cross-cache 命中率，前提仍是可反复 alloc/free 的堆漏洞 |
| 忽略 `objs_per_slab` 随内核变化 | 本地算 21、远程是 42，尖峰对不上 | 从靶机 `/sys/kernel/slab/<cache>/objs_per_slab` 实读，按实际值分组释放 |
| DirtyCred 把 `cred` 当普通 kmalloc 对象 | 喷 `msg_msg` 进不去 `cred_jar` | `cred` 在专有 cache，需整页 cross-cache 或走 `file` 变体；先 `pahole` 核对 |
| PageJack 只改 page 指针不校验 | 写穿到无关页，直接 panic | 先用两个 pipe 的唯一标记读回确认同页，再 close 释放 |
| StackRot 在 6.5+ 上复现 | 竞态窗口不存在 | 只对 6.1–6.4；先 `uname -r`，并确认 VMA 树为 maple tree |
| 把 `Bad page state` 当唯一判据 | 看到报错就以为成功 | 它只说明页状态不一致；结合 `page dumped because` 与发生位置判断是 double free 还是检测开关 |

## 进阶方向

- 把 SLUBStick 的计时侧信道做成通用插件：按 cache 自动标定 `objs_per_slab` 与阈值，适配 6.6+ 的 `RANDOM_KMALLOC_CACHES`。
- PageJack 与 DirtyCred 组合：先用 page-UAF 改 `file->f_mode` 拿到写权限，再换 cred，减少对 SUID 的依赖。
- 把 StackRot 的 UAFBR 通用化：研究 `call_rcu` 密集且读者不在 RCU 临界区的子系统（VMA、epoll、网络）。
- 检测对抗：在 `init_on_free`/`debug_pagealloc` 下寻找不依赖 stale 内容的原语，例如直接改 page cache 或 PTE 的 data-only 路径。
- 向 6.6+ 迁移：评估 `RANDOM_KMALLOC_CACHES`、`SLAB_BUCKETS`、`CONFIG_PER_VMA_LOCK` 对四个原语成功率与布局的影响，整理一张版本-原语矩阵。

## 参考来源

1. SLUBStick: Arbitrary Memory Writes through Practical Software Cross-Cache Attacks within the Linux Kernel（USENIX Security '24）— https://www.usenix.org/conference/usenixsecurity24/presentation/maar-slubstick — 访问于 2026-12-10
2. DirtyCred: Escalating Privilege in Linux Kernel（ACM CCS '22）— https://dl.acm.org/doi/10.1145/3548606.3560585 — 访问于 2026-12-10
3. Linux 内核 maple tree VMA 改造补丁系列（StackRot 背景）— https://lore.kernel.org/lkml/20220906194824.2110408-1-Liam.Howlett@oracle.com/ — 访问于 2026-12-10
4. PageJack: A Powerful Exploit Technique With Page-Level UAF（Black Hat USA '24）— https://i.blackhat.com/BH-US-24/Presentations/US24-Qian-PageJack-A-Powerful-Exploit-Technique-With-Page-Level-UAF-Thursday.pdf — 访问于 2026-12-10
5. Linux 内核命令行参数（init_on_free、slub_debug、debug_pagealloc）— https://docs.kernel.org/admin-guide/kernel-parameters.html — 访问于 2026-12-10
6. Project Zero: Exploiting the Linux kernel via packet sockets — https://projectzero.google/2017/05/exploiting-linux-kernel-via-packet.html — 访问于 2026-12-10
