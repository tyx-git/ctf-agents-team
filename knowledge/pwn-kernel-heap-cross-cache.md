---
title: Linux 内核堆 cross-cache 与页级利用
categories: ["pwn"]
topics:
  - SLUB/SLAB 与 kmalloc cache
  - freelist hardening 与 random
  - msg_msg/msg_msgseg
  - pipe_buffer 与 sk_buff
  - 整 slab 释放与页级复用
  - Page Spray 与 Dirty Pagetable
  - userfaultfd 限制与替代
signals:
  - 附件含 bzImage/vmlinux/initramfs 与 qemu 启动脚本
  - 题目给 .ko 内核模块与 ioctl 接口
  - dmesg 出现 SLUB、Freelist、general protection fault
  - /sys/kernel/slab 可读，能看到 kmalloc-* 目录
  - checksec 显示 KASLR/SMEP/SMAP 开启
load_when: 内核题出现 UAF/越界写，且同 cache 内难以稳定布局、需要跨 cache 重叠对象时加载。
---

# Linux 内核堆 cross-cache 与页级利用

> **适用版本**: Linux 5.10–6.12 常见 CTF 内核；SLUB 为主，兼顾 SLAB 与 6.6+ 的 RANDOM_KMALLOC_CACHES
> **最后更新**: 2026-11-29
> **覆盖**: SLUB/SLAB 结构、kmalloc cache 尺寸、freelist 编码与随机化、msg_msg/msg_msgseg、pipe_buffer、sk_buff、整 slab 释放、Page Spray、Dirty Pagetable、userfaultfd 限制、modprobe_path/core_pattern
> **参考**: 见文末「参考来源」

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 附件是 `bzImage`/`vmlinux`/`initramfs.cpio.gz` 加 `run.sh`，基本就是内核 pwn；先看启动参数里的 `kaslr`、`smep`、`smap`、`pti`。
- 题目给 `.ko` 与 `/dev/xxx` ioctl：漏洞通常在模块的 copy_from_user、锁与引用计数，先找 UAF/越界写原语。
- `dmesg` 出现 `SLUB: Unable to allocate memory`、`Freelist`、`general protection fault`：说明已踩到 slab 元数据或 freelist 编码。
- `checksec`/启动日志显示 KASLR、SMEP、SMAP 全开：需要先泄露内核基址，并准备 ROP 或数据-only 提权。

### 5 分钟检查清单

```bash
file bzImage vmlinux initramfs.cpio.gz
strings bzImage | grep -m1 "Linux version"
# 靶机内（或解包 initramfs 后）
zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_SLUB|CONFIG_SLAB|FREELIST|RANDOM_KMALLOC|USERFAULTFD|STATIC_USERMODEHELPER|KASLR"
ls /sys/kernel/slab/ | grep -E "kmalloc|msg_msg|pipe|skbuff"
for d in /sys/kernel/slab/kmalloc-64 /sys/kernel/slab/kmalloc-1024; do
  echo "$d: $(cat $d/objs_per_slab) objs, order=$(cat $d/order), partial=$(cat $d/cpu_partial 2>/dev/null)"
done
readelf -h vmlinux | grep -E "Type|Entry"
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| `slabinfo` 里 `kmalloc-*` 的 `objs_per_slab` 与预期不同 | 目标内核 order/对象尺寸不同 | 以靶机 sysfs 为准，重算整 slab 对象数 |
| free 后立刻再分配，拿不回同一地址 | freelist 随机化或 per-cpu 缓存 | 用整 slab 释放 + 跨 cache 喷，不要只做单对象 LIFO |
| 越界写 0x20 就触发 `Freelist` 报错 | `SLAB_FREELIST_HARDENED` 开启 | 先泄露 `s->random` 或改走数据-only 目标 |
| `userfaultfd` 返回 EPERM | `vm.unprivileged_userfaultfd=0` | 改用 `UFFD_USER_MODE_ONLY`、FUSE、或纯堆喷 |
| KASLR 每次地址变 | 未泄露内核基址 | 先找 `seq_operations`/`pipe_buffer`/`msg_msg` 的泄露路径 |

## 核心知识点

### 1. SLUB 结构与 kmalloc cache

- `struct kmem_cache` 描述一个 cache，含 `size`、`object_size`、`oo`（order）、`cpu_slab`（per-cpu）、`node[]`（per-node partial）。
- `struct slab`（旧版 `struct page` 复用）记录 `freelist`、`inuse`、`objects`、`frozen`；`struct kmem_cache_cpu` 有 `freelist`、`slab`、`partial`。
- 分配路径：per-cpu `freelist` → per-cpu `slab` → per-node partial → buddy 新页；释放路径反过来，满的 slab 进 partial。
- 对象数：`objs_per_slab = slab_size / s->size`，`slab_size = PAGE_SIZE << oo`；`order` 由对象尺寸与 `slub_min_objects`/`slub_max_order` 决定，常见 order 0–3。
- CTF 常用 cache：`kmalloc-32/64/128/192/256/512/1024/2048/4096/8192`；`seq_operations` 在 kmalloc-32，`msg_msg` 头 0x30，`pipe_buffer` 约 0x28，`sk_buff` 头约 0x100（具体偏移需实测）。

### 2. freelist 编码与随机化

- `CONFIG_SLAB_FREELIST_HARDENED` 会编码 free 对象的 next 指针，当前主线为 `ptr ^ s->random ^ swab(addr)`；旧版/厂商补丁可能不同，以目标源码 `freelist_ptr_encode` 为准（需实测）。
- `CONFIG_SLAB_FREELIST_RANDOM` 在 slab 创建时打乱初始 freelist 顺序，单对象 LIFO 不再可靠。
- `CONFIG_RANDOM_KMALLOC_CACHES`（6.6+）为每个尺寸建多份 `kmalloc-rnd-*`，按随机数选 cache；同尺寸喷的对象可能落在不同 cache，cross-cache 命中率下降。
- `CONFIG_SLAB_BUCKETS`（较新内核）把随机化扩展到 bucket 层；老 exp 直接套会失效（需核对目标 config）。
- 结论：不要写死“free 完下一个就是它”；先读 `/sys/kernel/slab`，再用整 slab + 大量喷来压过随机化。

### 3. msg_msg 与 msg_msgseg

```c
struct msg_msg {
    struct list_head m_list;   // 0x00
    long m_type;               // 0x10
    size_t m_ts;               // 0x18
    struct msg_msgseg *next;   // 0x20
    void *security;            // 0x28
    char data[];               // 0x30
};
struct msg_msgseg { struct msg_msgseg *next; };  // 0x08
```

- `DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)`（4K 页为 0xfd0）；`DATALEN_SEG = PAGE_SIZE - sizeof(struct msg_msgseg)`（0xff8）。
- `msgsnd` 的 payload 超过 `DATALEN_MSG` 时自动分段，每段一个 `msg_msgseg`，因此可同时占用多个 cache。
- `msgrcv` 的 `MSG_COPY` 可在不 unlink 的情况下读取消息（需 `CONFIG_CHECKPOINT_RESTORE`），常用于 UAF 泄露；没有该配置就只能靠越界读或其它对象。
### 4. pipe_buffer 与 sk_buff

- `pipe_buffer` 常见字段：`page`、`offset`、`len`、`ops`、`flags`、`private`；`ops` 指向 `pipe_buf_operations`，劫持后可控制函数调用。字段偏移随内核版本/配置变化，用 `pahole` 或 gdb `ptype` 复核（需实测）。
- 一个 pipe 默认 16 个 buffer，可 `fcntl(F_SETPIPE_SZ)` 扩容，是稳定的喷/占位工具。
- `sk_buff` 头在 `skbuff_head_cache`，数据区通过 `kmalloc_reserve` 分配；`sendmsg`/`socketpair` 可制造大量同尺寸 data 分配，适合页级喷。
- 用 `pipe_buffer->ops` 劫持时，注意 `pipe_buf_operations` 在只读段，不能直接改；需要伪造表并让指针指向可控内存（SMAP 下仍需内核地址）。

### 5. cross-cache：把对象 UAF 变成页 UAF

单 cache 内对象被随机化/硬化后，稳定重叠变难；cross-cache 改打“整 slab 归还 buddy，再用目标 cache 占同一物理页”。

1. 读目标 cache 的 `objs_per_slab`、`order`、`cpu_partial`（`/sys/kernel/slab/<cache>/`）。
2. 分配 `objs_per_slab * (cpu_partial + 1)` 个 victim 对象，再分配 1 个新对象建立新的 active slab。
3. 释放“整 slab”的对象：偶数 slab 全 free，奇数 slab 只 free 1 个，避免连续页被 buddy 合并成高阶页。
4. 当 per-cpu partial 链表满、且 slab 不是 active 时，整 slab 才会还给 buddy；此时原对象指针成为悬垂页引用。
5. 立刻用目标 cache 喷同 order 的对象（`seq_operations`、`pipe_buffer`、`msg_msg`、页表页），占回该物理页；UAF 写即可改目标对象。

```c
// 观察值示例：objs_per_slab=8, cpu_partial=52 -> 先分配 8*53+1 个
// 具体数值必须从靶机 /sys/kernel/slab 读取，不要照抄
```

前提：有 UAF/越界写，且能大量分配/释放同类对象；失败分支：slab 仍是 active、partial 未满、或对象跨页，页不会归还。改道：加大分配量、先耗尽 partial、或改用 Page Spray。

### 6. Page Spray、Dirty Pagetable 与 userfaultfd

- Page Spray（USENIX Security 24）把利用单位从“同 cache 对象”提升到“物理页”：先释放整页，再用页表页/管道页等占回；论文给出 `\sys` 模型与调用点分析。
- Dirty Pagetable 五步：UAF 释放 victim slab 全部对象 → slab 归还 page allocator → 用末级用户页表占页 → 用 victim 写 PTE → 改 PTE 指向内核物理地址，patch `setresuid/setresgid` 提权。需要 TLB/页表缓存 flush，`mlock` 防止换出。
- `userfaultfd`：`vm.unprivileged_userfaultfd` 默认 0；普通用户可用 `UFFD_USER_MODE_ONLY` 只捕获用户态缺页；捕获内核缺页需 `CAP_SYS_PTRACE` 或 sysctl=1；`/dev/userfaultfd` + `USERFAULTFD_IOC_NEW` 可按文件权限授予。
- 没有 userfaultfd 时，用 FUSE、`mmap` 缺页、或纯堆喷 + `sched_setaffinity` 固定 CPU 来稳定竞态。

## 攻击链与解题流程

### Step 1：确认原语与 cache

```bash
# 靶机内
cat /sys/kernel/slab/kmalloc-1024/objs_per_slab
cat /sys/kernel/slab/kmalloc-1024/order
cat /sys/kernel/slab/kmalloc-1024/cpu_partial
```

前提：能读 sysfs；失败分支：容器屏蔽 `/sys`，就从 vmlinux 的 `kmem_cache` 符号与源码推算，标“需实测”。

### Step 2：把对象整理成整 slab

```python
# 伪代码：victim cache 的对象句柄数组
N = objs_per_slab * (cpu_partial + 1) + 1
objs = [alloc_victim() for _ in range(N)]
# 最后 1 个建立新 active slab；前面的按 slab 分组
```

前提：分配不失败、对象同尺寸；失败分支：`kmalloc` 返回 NULL 说明内存不足或 cache 合并，减少数量或换 cache。

### Step 3：释放整 slab 并观察页回收

- 偶数索引 slab 全 free；奇数索引只 free 第一个，防止 buddy 合并。
- 用 `slabinfo`/`/sys/kernel/slab/.../slabs` 观察 `objects`/`slabs` 变化；若 `slabs` 不降，说明还没归还。
- 失败分支：partial 未满，继续分配其它 cache 的对象把 partial 挤满；或先 `sched_setaffinity` 固定 CPU。

### Step 4：喷目标 cache 占页

```python
# 以 seq_operations 为例：打开大量 /proc/self/stat 触发 single_open
fds = [open('/proc/self/stat', 'r') for _ in range(0x400)]
# 或 pipe_buffer：创建大量 pipe 并写入 1 字节
```

前提：目标对象与 victim 同 order；失败分支：喷不中同一页，扩大喷量、换 `msg_msg`/`sk_buff`，并核对 `order`。

### Step 5：泄露 KASLR 并提权

- 用 UAF 读 `seq_operations->show` 或 `pipe_buffer->ops` 泄露内核基址；再用 UAF 写替换函数指针。
- 数据-only 路线：改 `modprobe_path`（`/proc/sys/kernel/modprobe`）或 `core_pattern`，触发未知格式执行；`STATIC_USERMODEHELPER` 开启时该路线失效。
- ROP 路线：`commit_creds(prepare_kernel_cred(0))`，或 `setresuid(0,0,0)` patch；SMAP 下不能直接读用户栈，需 `swapgs_restore_regs_and_return_to_usermode` 对齐。

```c
// 触发 modprobe_path 的经典方式
// echo -ne '\xff\xff\xff\xff' > /tmp/x; /tmp/x
```

### Step 6：验证提权与稳定性

- 在 `commit_creds`/`modprobe_path` 写点下断点，确认参数与写值；连续跑 20 次统计成功率。

## 常见变体与绕过

- **SLAB 而非 SLUB**：老内核/定制内核可能是 SLAB，`/sys/kernel/slab` 不存在；改用 `slabinfo` 与源码，cross-cache 的 partial 逻辑不同（需实测）。
- **`RANDOM_KMALLOC_CACHES`**：同尺寸对象分散到多份 cache；先读 `/sys/kernel/slab/ | grep rnd`，按实际 cache 名喷，或改用页级 Page Spray。
- **`SLAB_FREELIST_HARDENED`**：不能直接伪造 next；先泄露 `s->random`，或只改对象内容不碰 freelist。
- **userfaultfd 被禁**：用 `UFFD_USER_MODE_ONLY` 只做用户态竞态；内核缺页需 `CAP_SYS_PTRACE`，CTF 里通常拿不到。
- **`STATIC_USERMODEHELPER`**：`modprobe_path`/`core_pattern` 失效；改走 `commit_creds` ROP 或 Dirty Pagetable 直接 patch 内核 text。
- **KASLR 泄露失败**：改用 `pipe_buffer->ops`、`msg_msg` 的 `m_ts` 越界读，或 `/proc/kallsyms`（受限）。

## 工具与脚本模板

### QEMU 启动与调试

```bash
qemu-system-x86_64 \
  -m 256M -kernel bzImage -initrd initramfs.cpio.gz \
  -append "console=ttyS0 kaslr smep smap pti=on" \
  -nographic -s -S
# 另一个终端
gdb-multiarch vmlinux -ex "target remote :1234" -ex "b commit_creds"
```

### 读 cache 参数

```python
from pathlib import Path
for c in ['kmalloc-64', 'kmalloc-1024', 'msg_msg', 'skbuff_head_cache']:
    p = Path('/sys/kernel/slab') / c
    if p.exists():
        print(c, 'objs=', (p/'objs_per_slab').read_text().strip(),
              'order=', (p/'order').read_text().strip(),
              'partial=', (p/'cpu_partial').read_text().strip())
```

### 稳定性脚本

```python
import os
os.sched_setaffinity(0, {0})   # 固定 CPU，减少 per-cpu 干扰
# 之后再做 alloc/free 序列
```

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 用固定 `objs_per_slab` | 本地通、远程不重叠 | 靶机 sysfs 实读；不同内核 order 不同 |
| 忘了 active slab | 整 slab free 后页不回收 | 先多分配 1 个建立新 active，再 free 旧 slab |
| 连续页被 buddy 合并 | 喷同 order 也占不回 | 奇偶交错释放，避免相邻整页同时空 |
| `msg_msg` 尺寸算错 | 落到错误 cache | 用 `0x30 + payload` 对齐到目标 cache；分段看 `DATALEN_MSG` |
| `MSG_COPY` 不可用 | `msgrcv` 返回 EINVAL | 查 `CONFIG_CHECKPOINT_RESTORE`；改用其它泄露 |
| `pipe_buffer` 偏移照抄 | 写 `ops` 写偏 | `pahole`/gdb `ptype` 复核，标“需实测” |
| 不提 KASLR 就 ROP | 跳飞 | 先泄露 `seq_operations`/`pipe_buffer->ops` |

## 进阶方向

- Dirty Pagetable：把 UAF 页直接做成 PTE，绕过 SMEP/SMAP 与 CFI；注意 `mlock`、TLB flush、页表层级（PGD/P4D/PUD/PMD/PTE）。
- Page Spray 的系统化：统计目标内核中 `alloc_pages` 的调用点，选择可控且稳定的页类型（页表、pipe、sk_buff）。
- 6.6+ 随机 cache 的对抗：以 `kmalloc-rnd-*` 实际分布为准，做多 cache 同时喷。
- 与 io_uring/nftables 等真实漏洞结合：先拿 UAF，再按本节做 cross-cache。

## 参考来源

- [Cross-cache attack 实战笔记](https://r1ru.github.io/posts/1/) — 访问于 2026-11-29
- [Page Spray: Exploiting Page-Level UAF Vulnerabilities in Linux Kernel](https://arxiv.org/abs/2406.02624) — 访问于 2026-11-29
- [Dirty Pagetable](https://yanglingxi1993.github.io/dirty_pagetable/dirty_pagetable.html) — 访问于 2026-11-29
- [userfaultfd 官方文档](https://docs.kernel.org/admin-guide/mm/userfaultfd.html) — 访问于 2026-11-29
- [Slab Allocation 内核文档](https://docs.kernel.org/mm/slab.html) — 访问于 2026-11-29
- [Linux 内核 SLUB 源码](https://raw.githubusercontent.com/torvalds/linux/master/mm/slub.c) — 访问于 2026-11-29
