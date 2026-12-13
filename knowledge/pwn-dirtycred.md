---
title: "CTF Pwn - DirtyCred 与内核凭证替换"
categories: ["pwn"]
topics:
  - "cred 结构布局与 cred_jar 缓存"
  - "同缓存替换与 cross-cache 页回收"
  - "root 凭证的制造与占位时机"
  - "DirtyPipe 与 DirtyCred 的路线差异"
  - "SLUB 加固下的堆喷与稳定性"
signals:
  - "/proc/slabinfo 出现 cred_jar 且 objsize 为 192"
  - "内核 UAF 但题目未提供 cred 字段覆写的写原语"
  - "uname -r 落在 5.4–6.8 且 /boot/config 中 CONFIG_SLUB=y"
  - "find / -perm -4000 存在 su/sudo/mount 等 setuid 程序"
  - "/proc/sys/vm/unprivileged_userfaultfd 读出 1"
  - "崩溃栈落在 free_cred/put_cred_rcu 且地址属 cred_jar"
  - "dmesg 出现 slab-out-of-bounds 且缓存名为 cred_jar"
  - "unshare(CLONE_NEWUSER) 成功且 uid_map 可写"
load_when: "遇到内核 UAF/释放后重用但没有直接写 cred 字段的写原语，需要判断能否用对象整体替换而非字段覆写时加载本文"
---

# CTF Pwn - DirtyCred 与内核凭证替换

> **适用版本**：Linux 4.14–6.8 主线；`cred_jar` 自 2.6.x 起独立缓存，`usage` 字段在 6.6 前后由 `atomic_t` 改为 `atomic_long_t`；默认分配器为 CONFIG_SLUB
> **最后更新**：2026-12-13
> **覆盖**：cred 字段偏移、cred_jar 缓存隔离、cross-cache 页回收、root 凭证触发时机、DirtyPipe 对比、检测与加固
> **参考**：Linux kernel `include/linux/cred.h` 与 `kernel/cred.c`、DirtyCred（CCS 2022）、kernelCTF 公开复现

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

先分清题目要你"改 cred 字段"还是"换 cred 对象"。前者只要一个能写到 `task->cred` 的任意写；后者是 DirtyCred：不写内核内存，只利用一次释放 + 一次占位，让合法的 root 凭证落到自己进程的 slot 里。判读顺序如下。

- 看到 `/proc/slabinfo` 中 `cred_jar` 的 objsize 是 192、`active_objs` 随 fork 线性增长 → 说明凭证对象独占一个 kmem_cache，任何 `kmalloc-*` 漏洞都打不进去，必须做 cross-cache。
- 看到 `/boot/config-$(uname -r)` 里 `CONFIG_SLAB_FREELIST_HARDENED=y` → 说明 freelist 指针被 `ptr ^ random ^ swab(addr)` 混淆，别想直接改 next，改走整页回收。
- 看到 `CONFIG_DEBUG_CREDENTIALS=y` → 说明 cred 带 `subscribers`/`put_addr`/`magic`（CRED_MAGIC 0x43736564），整体替换会在 `validate_creds()` 的 magic 断言上崩，先确认能否关掉该选项。
- 看到崩溃栈里 `free_cred` → `put_cred_rcu` → `kmem_cache_free`，且 faulting address 落在 cred_jar 的 slab 页 → 说明释放路径已把 cred 还给缓存，替换窗口成立。
- 看到 `find / -perm -4000` 有 `su`/`sudo`/`mount`/`fusermount3` → 说明存在"合法制造 root cred"的触发源，这是 DirtyCred 的核心前提，比有没有任意写更关键。
- 看到 `/proc/sys/vm/unprivileged_userfaultfd` 为 1 → 说明可以用缺页阻塞把"释放→占位"窗口拉到毫秒级，成功率显著上升。
- 看到 `dmesg` 里 `general protection fault` 的 RIP 在 `__slab_free`/`free_cred` 附近 → 说明对象被二次释放，先解决重复释放，再谈对象替换。
- 看到 `/proc/self/status` 的 `CapEff` 非零但 `Uid` 是 1000 → 说明进程是 file capability 而非 setuid，制造出的 cred 只有 cap 没有 uid 0，替换后要打 cap 而不是 uid。
- 看到题目给的是 kernel module 的 `copy_from_user` 堆溢出、对象大小 32/64/128 → 说明默认路线是 kmalloc 缓存内的 msg_msg/skb 布局，DirtyCred 需要额外的整页回收，成本要重新评估。
- 看到内核 5.11–6.2 且允许非特权 userns，同时存在 overlayfs → 说明可能有比写内核堆更便宜的现成 LPE（CVE-2021-3493/CVE-2023-0386），先横向比较。
- 看到 `CONFIG_MEMCG_KMEM=y` 且 cred_jar 带 `SLAB_ACCOUNT` → 说明对象被 memcg 记账，跨 memcg 的回收行为不同，跨容器做 cross-cache 会更难。
- 看到 rootfs 中存在 `/etc/cron.d`、`systemd` timer 或 `atd` → 说明即使没有 setuid 程序，也能周期性产生 root cred，可作为触发源。

对应的决策路径：

- 已有稳定任意写 → 直接改 `modprobe_path` 或 `core_pattern`，不要碰 DirtyCred，后者成本高一个数量级。
- UAF 对象本身就在 `cred_jar`（罕见，通常是 `override_creds` 或 `prepare_kernel_cred` 的误用）→ 走同缓存替换，`execve` 一个 setuid 程序即可把 root cred 塞进同一 slot。
- UAF 在 `kmalloc-*` 且对象小于一页 → 走 cross-cache；先验证"整页能退回 buddy"，再做对象占位。
- 内核 < 5.11 且允许 userns → 先试 overlayfs 现成链，别自己写页回收。
- 有 `CAP_SYS_ADMIN` 无 root、cgroup v1 可写 → 先试 `release_agent`，稳定性远高于内核堆利用。
- SLUB 的 `cpu_partial` 很大（cred_jar 默认 30 个对象）→ 必须 `sched_setaffinity` 绑核，否则页回收发生在别的 CPU 的 freelist 上。
- 目标内核开了 KASAN → 本地调试可用，但 quarantine 会打乱页回收，成功率不能外推到线上。

按序执行的补测清单（命中即止）：

```bash
id; uname -a; cat /proc/version
grep -E 'CONFIG_(SLUB|SLAB_FREELIST_RANDOM|SLAB_FREELIST_HARDENED|DEBUG_CREDENTIALS|MEMCG_KMEM)=' /boot/config-$(uname -r)
awk '/cred_jar|kmalloc-192|kmalloc-256/ {print $1,$4,$5,$15}' /proc/slabinfo
cat /proc/sys/vm/unprivileged_userfaultfd /proc/sys/kernel/unprivileged_userns_clone
find / -perm -4000 -type f 2>/dev/null | head
cat /proc/self/status | grep -E 'Uid|Gid|CapEff|NoNewPrivs|Seccomp'
```

## 核心知识点

### cred 对象的字段与生命周期

- `cred` 由 `prepare_creds()` 复制、`commit_creds()` 通过 `rcu_assign_pointer(current->cred, new)` 安装；旧对象在 `put_cred_rcu()` 的 RCU 回调里 `kmem_cache_free(cred_jar, cred)`，所以"引用归零"与"真正可见为空闲"之间隔着一个 grace period。
- 首字段是 `usage`（`atomic_t`，6.6 起为 `atomic_long_t`），随后是 8 个 `kuid_t/kgid_t`：uid、gid、suid、sgid、euid、egid、fsuid、fsgid，再是 `securebits` 与 5 组 `kernel_cap_t`。
- 无 `CONFIG_DEBUG_CREDENTIALS` 时，x86_64 上典型偏移是 usage 0x00、uid 0x04、gid 0x08、euid 0x14、fsuid 0x1c、securebits 0x24、cap_permitted 0x30、cap_effective 0x38、cap_bset 0x40、cap_ambient 0x48。
- 打开 `CONFIG_DEBUG_CREDENTIALS` 后插入 `subscribers`/`put_addr`/`magic`，其后所有字段整体后移 0x10；硬编码偏移的 exp 会写到兄弟字段上。
- 内核 6.6 把 `usage` 换成 `atomic_long_t`，其后全部字段 +4，这是新旧 exp 最常见的翻车点。
- `cred_jar` 以 `SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_ACCOUNT` 创建，`sizeof(struct cred)` 约 0xa8，按 cache line 对齐后对象 192 字节；因为带 `SLAB_ACCOUNT`，它不参与 slab 合并，和 `kmalloc-192` 是两个缓存。
- `copy_creds()`：`CLONE_THREAD` 时 `get_cred()` 共享同一个 cred；普通 `fork()` 走 `prepare_creds()` 复制一份，所以 fork 出来的进程各自持有 cred 对象，线程共享。
- `commit_creds()` 不只换 uid，还会更新 `cap_ambient`、`securebits`、`session_keyring`；伪造 cred 时这些字段留 0 最稳。
- 用户态观测点：`/proc/<pid>/status` 的 `Uid:`/`Gid:`/`CapEff:`，以及 `getresuid()`、`capget()`、`getgroups()`。
- 释放是异步的：`put_cred()` 递减 `usage`，归零后 `call_rcu(&cred->rcu, put_cred_rcu)`；`synchronize_rcu()` 只有在能进内核模块时才调得到。

```c
struct cred {
    atomic_t usage;                 /* 0x00 */
    kuid_t   uid;                   /* 0x04 */
    kuid_t   gid;                   /* 0x08 */
    kuid_t   suid, sgid;            /* 0x0c 0x10 */
    kuid_t   euid, egid;            /* 0x14 0x18 */
    kuid_t   fsuid, fsgid;          /* 0x1c 0x20 */
    unsigned securebits;            /* 0x24 */
    kernel_cap_t cap_inheritable;   /* 0x28 */
    kernel_cap_t cap_permitted;     /* 0x30 */
    kernel_cap_t cap_effective;     /* 0x38 */
    kernel_cap_t cap_bset;          /* 0x40 */
    kernel_cap_t cap_ambient;       /* 0x48 */
    struct user_struct *user;       /* 0x50 起为指针区 */
    struct user_namespace *user_ns;
    struct group_info *group_info;
    /* ... security / keyring / rcu ... */
};
```

实测偏移永远以目标内核为准，不要抄上面这张表：

```bash
# 现场确认真实布局（需要 vmlinux 带 DWARF，或模块构建目录）
pahole -C cred vmlinux | sed -n '1,40p'
pahole -C cred -s vmlinux      # 打印 sizeof
# 无 pahole 时用 gdb + 内核符号
gdb -q vmlinux -ex 'ptype /o struct cred' -ex 'p sizeof(struct cred)' -ex quit
```

### cred_jar 与 cross-cache 页回收

- 页级 UAF 三段式：让目标 slab 里的对象全部被释放 → 空 slab 从 kmem_cache 的 partial 链退回 buddy → 另一种分配从 buddy 拿到同一物理页。
- 192 字节对象在 order-0 页里放 21 个（4096/192 向下取整），要整页回收就得同时控制 21 个对象，这是成功率的主要瓶颈。
- `cpu_partial` 决定每个 CPU 缓存多少半空 slab：SLUB 默认按对象大小取值，<256 字节取 30；`/sys/kernel/slab/cred_jar/cpu_partial` 可读，root 可写来调小。
- `SLAB_FREELIST_RANDOM` 只打乱 slab 内对象顺序，不打乱页级复用，所以 cross-cache 仍然可用，但对象级"精确占位"不可用。
- 退回 buddy 的页会被 `init_on_free=1` 在部分内核上清零（实际是 `CONFIG_INIT_ON_FREE_DEFAULT_ON`），靠残留指针猜布局会失败。
- 反过来，从 buddy 拿页的分配必须能与 cred_jar 的单页 slab 对齐：`mmap` 的 PTE 页、`msg_msg` 大块、`pipe_buffer` 的 `pipe_page` 都能当"接页者"。
- 观测手段：连续采样 `/proc/slabinfo` 的 `cred_jar` 的 `slabs` 列与目标缓存的 `active_objs`，一降一升即说明页被改嫁。
- KASAN 的 quarantine 会把释放的对象扣住一段时间，本地调页回收要在内核命令行加 `kasan=off` 或关掉 quarantine。
- 跨 memcg 时 `SLAB_ACCOUNT` 让 cred_jar 的页属于某个 memcg，buddy 回收要该 memcg 的 charge 先降下来，容器题要特别小心。

```bash
# 页回收前后对比：slabs 数下降 = 空 slab 已退回 buddy
watch -n0.2 "grep -E '^cred_jar|^kmalloc-192' /proc/slabinfo | awk '{print \$1,\$2,\$3,\$15,\$16}'"
# 看单个缓存的调参项
ls /sys/kernel/slab/cred_jar/ | grep -E 'cpu_partial|min_partial|objects|slabs'
```

### 制造 root 凭证的触发源

- setuid 程序是最可控的源：`execve("/bin/su")` 后内核在 `bprm_fill_uid()` 里按文件 setuid 位重写 `euid`，`commit_creds()` 随即安装一份 euid=0 的 cred。
- 常见候选：`su`、`sudo`、`mount`/`umount`、`passwd`、`chsh`、`pkexec`、`fusermount3`、`newuidmap`。
- 内核态源：`call_usermodehelper()` 拉起 `/sbin/modprobe`、`/sbin/hotplug` 时用的是 root cred，可被 `request_module()` 触发。
- 定时任务源：`cron`、`systemd timer`、`atd`，即使没有 setuid 文件也能周期性地造出 root 进程。
- 服务源：`sshd` 的 preauth 子进程、`nginx` worker、`dbus-daemon` 的激活进程。
- 抛开机时：目标进程必须在 UAF slot 空闲的窗口内完成 `commit_creds`，并被 `sleep`/`read`/`pause` 钉住，否则 cred 很快被释放。
- 观测：`ps -eo pid,ruid,euid,comm` 与 `/proc/<pid>/status` 配合，确认"哪个 pid 在什么时候持有 root cred"。
- 半初始化 cred：`cred_alloc_blank()` 造出的对象（overlayfs override、nfs）字段不全，替换后要检查 `cap_effective` 与 `user_ns` 是否为空指针。
- 如果触发源是 `execve`，注意它会把进程映像换掉，UAF 的持有者必须在另一个进程里，否则一 exec 就丢了布局。

### 与 DirtyPipe 的路线差异

- DirtyPipe（CVE-2022-0847）根因是 `pipe_buffer.flags` 残留 `PIPE_BUF_FLAG_CAN_MERGE`，`splice()` 之后 `write()` 能写进 page cache 的只读页，属于"页缓存可写"，完全不碰对象生命周期。
- DirtyCred 不写任何内核内存，只做"释放 + 占位"，特权对象由合法 root 动作产生，属于"对象替换"。
- 共同点：都不需要任意写原语，都把漏洞当成"生命周期控制"而不是"内存破坏"。
- 版本面：DirtyPipe 只影响 5.8 到修复版（5.16.11 / 5.15.25 / 5.10.102）之间；DirtyCred 不限版本，只看缓存能否对齐、有没有 root 触发源。
- 效果面：DirtyPipe 改的是文件内容，可持久化改 `/etc/passwd`；DirtyCred 改的是当前进程身份，进程退出即失效。
- 痕迹面：DirtyPipe 几乎无 crash，只是 page cache 与磁盘不一致；DirtyCred 常伴随 slab 统计异常、double free 或 RCU 报错。
- 组合面：DirtyPipe 常用来改 `/etc/passwd` 或注入 `authorized_keys`；DirtyCred 常用来给 `nsenter`/`unshare` 后的进程提权以逃出容器。

### 稳定性：CPU 亲和、RCU 与噪声

- `sched_setaffinity(0, ...)` 绑核是硬要求：SLUB 的 freelist 与 `cpu_slab` 都是 per-CPU 的，跨核操作等于把对象丢到另一个池子。
- RCU grace period 无法从用户态直接等，常用手法是制造上下文切换（`sched_yield()`、短暂 `nanosleep`、阻塞式 `read`）后重试。
- 判断时机不要用 `usleep` 猜，用 `eventfd`/`timerfd`/`pipe` 做同步点，把"释放完成"信号化。
- 多轮重试要在子进程里做，失败 `_exit(1)` 让父进程重开，避免失败轮次污染父进程的堆与 fd 表。
- `prctl(PR_SET_PDEATHSIG, SIGKILL)` 防父进程被杀后子进程留在沙箱里；测试机加 `panic_on_oops=0` 防一次失败就重启。
- 关闭用户态噪声：`setrlimit(RLIMIT_NOFILE)` 固定 fd 数、避免 `printf` 触发 `malloc` 扰动 glibc 堆。
- 记录每轮的关键统计（slabinfo 差值、占位对象地址），失败时才有数据判断是"没释放"还是"没占上"。

### 检测特征与加固

- `cred_jar` 独立缓存本身就是对 slab 合并攻击的加固；跨缓存的代价正是 DirtyCred 需要解决的核心问题。
- `CONFIG_DEBUG_CREDENTIALS` 的 `CRED_MAGIC` 校验、`put_addr` 记录与 `subscribers` 计数能在 `validate_creds()` 处直接抓出整对象替换。
- `CONFIG_RANDOM_KMALLOC_CACHES`（6.6+）把 kmalloc 拆成多个随机缓存，对象级占位更难，但页级回收不受影响。
- `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 让新分配对象清零，凭空对象指针的写法失效。
- LSM 把安全上下文放在 `cred->security`；整体替换会丢掉 LSM blob，`security_cred_free()` 可能访问已释放指针而 panic。
- 检测侧可 kprobe `commit_creds` 统计"非预期路径的身份跃迁"；也可比对 `task->real_cred != task->cred` 的异常状态。

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| 只有 kmalloc UAF | slabinfo 中 cred_jar 与漏洞缓存不同 | 先做页回收，再对象占位 |
| UAF 在 cred 本身 | 崩溃栈含 `free_cred`/`put_cred_rcu` | 同缓存替换，`execve(su)` 占位 |
| 内核 6.6+ | `pahole` 显示 usage 为 8 字节 | 重算全部偏移，别用旧脚本 |
| 有 setuid 但无任意写 | `find -perm -4000` 命中 | 直接走 DirtyCred 主路线 |
| 容器内无 setuid | `/proc/1/root` 可读、cgroup v1 | 先试容器逃逸而非内核利用 |

## 攻击链与解题流程

### Step 1 环境测绘与路线选择

**目的**：确认内核版本、分配器加固、cred 缓存形态与可用的 root 触发源，决定是"改字段"还是"换对象"。

**命令**：

```bash
uname -r; cat /proc/version
zcat /proc/config.gz 2>/dev/null | grep -E 'SLUB|FREELIST|DEBUG_CRED|MEMCG|INIT_ON'
awk '/cred_jar|kmalloc-192/' /proc/slabinfo
find / -perm -4000 -type f 2>/dev/null
```

**失败分支**：`/proc/config.gz` 不存在时用 `scripts/extract-ikconfig vmlinux` 或 `strings bzImage | grep CONFIG_SLUB`；两者都拿不到就按"默认 SLUB + FREELIST_HARDENED"假设设计 exp，并在 Step 3 用 slabinfo 差值反证。

### Step 2 确认释放路径与对象归属

**目的**：在 qemu/gdb 里证明漏洞确实把某个 cred 或某个可回收对象还给了缓存，并拿到对象地址。

**命令**：

```bash
qemu-system-x86_64 -kernel bzImage -initrd rootfs.cpio -append "console=ttyS0 nokaslr" -s -S -nographic
gdb -q vmlinux -ex 'target remote :1234' \
  -ex 'b put_cred_rcu' -ex 'b kmem_cache_free' -ex c
```

**失败分支**：没有符号时改用 `crash` 或 `System.map` + 手工基址换算；若断点打不中，先确认 `nokaslr` 生效（`cat /proc/cmdline`），再确认漏洞路径不是 softirq 上下文（softirq 里断点会改变时序）。

### Step 3 缓存对齐与整页回收

**目的**：把漏洞对象所在的 slab 页退回 buddy，再让目标缓存从同一页拿内存。

**命令**：

```bash
./exp --stage=groom --slabs=8 --per-slab=21   # 先观察 cred_jar 的 slabs 计数
grep -E '^cred_jar|^kmalloc-192' /proc/slabinfo
taskset -c 0 ./exp --stage=drain --cpu=0      # 绑核，逐页排空
```

**失败分支**：slabs 计数不降说明 `cpu_partial` 还扣着半空 slab，改用"填满再一次性释放"而不是"逐个释放"；仍不降则检查是否开了 memcg 记账，需要先在容器内降 charge 或换到 host 命名空间。

### Step 4 触发 root 凭证并占位

**目的**：在窗口内让 `su`/`sudo` 或定时任务产生 euid=0 的 cred，并确保它落在刚回收的 slot 上。

**命令**：

```bash
# 窗口打开后并发触发，目标进程必须阻塞住，别立刻退出
./exp --stage=free & sleep 0.2
setsid su -c 'sleep 3' < /dev/null > /dev/null 2>&1 &
./exp --stage=spray --count=64
```

**失败分支**：占位后 `Uid` 仍是 1000，说明 cred 被别处复用或占了旧页，改为"先喷 cred 再喷漏洞对象"的顺序；若 `su` 直接失败（无 tty），换 `sudo -n`、`pkexec` 或用 cron 写一个 root 脚本作为触发源。

### Step 5 验证与控制权收尾

**目的**：确认替换生效、拿到 root shell，并清理会暴露的临时文件与残留进程。

**命令**：

```bash
cat /proc/self/status | grep -E 'Uid|Gid|CapEff'
ls -l /proc/self/ns/*; capsh --print | head
id
```

**失败分支**：`CapEff` 有值但 `Uid` 非 0 说明命中的是 file capability cred，改为直接在占位后执行 `setuid(0)` 或读 flag 而不是起 shell；`CapEff` 全 0 说明对象没换成功，回到 Step 3 采样 slabinfo 复判。

## 常见变体与绕过

- **同缓存 cred 替换**：漏洞对象与 cred 同属 cred_jar，直接 refill；判据是崩溃栈出现 `put_cred_rcu` 且 slabinfo 中 cred_jar 的 `active_objs` 出现 1 的回落。
- **cross-cache 到 cred_jar**：页级回收后整页转给 cred 缓存；判据是 `cred_jar` 的 `slabs` 减少而某 kmalloc 缓存的 `active_objs` 增加。
- **PTE 页接页（Dirty Pagetable 变体）**：把回收页变成页表页再写 PTE，绕过 cred 布局；判据是 `mmap` 后 `/proc/self/pagemap` 的 PFN 出现异常跳变。
- **msg_msg 占位**：用 `msgsnd` 的 0x30 头 + 数据块占住 slot，适合先做任意读再换目标；判据是 `msgrcv` 读到超出预期长度的数据。
- **sk_buff 占位**：`sendmsg` 到 AF_UNIX/UDP socket 让数据区落在目标缓存；判据是 `ss -m` 的 skb 计数与 slabinfo 同步上涨。
- **文件对象替换**：把 `struct file` 换成 root 打开的同类型对象以获得写权限；判据是对只读文件 `write()` 返回成功但 `stat` 的 mtime 不变。
- **定时任务触发**：用 cron/at 制造 root cred，规避无 setuid 的环境；判据是 `ps -eo pid,euid,comm` 里周期性出现 euid=0 的短命进程。
- **FUSE 扩大窗口**：用 FUSE 读阻塞替代 userfaultfd，在禁 UFFD 的内核上同样能拉长窗口；判据是 `mount -t fuse` 后目标进程的 `D` 状态持续时间可控。
- **DEBUG_CREDENTIALS 绕过**：不整体替换，只伪造 `usage` 与 uid 字段并保留 magic，规避 `validate_creds()`；判据是 `dmesg` 无 `Bad cred` 但 uid 已变。
- **多 cred 喷洒**：一次 fork 出数百个进程分摊占位概率，再用 `pidfd` 逐个检查；判据是某个子进程的 `/proc/<pid>/status` 出现 Uid 0。

## 工具与脚本模板

| 工具 | 用途与关键参数 |
| --- | --- |
| `pahole -C cred vmlinux` | 打印 cred 真实偏移与 sizeof，替代手抄偏移表 |
| `gdb vmlinux` + `lx-symbols` | 断 `commit_creds`/`put_cred_rcu`，看 cred 指针与 `usage` |
| `crash vmlinux vmcore` | 无符号环境下遍历 `init_task` 的 cred 链 |
| `/proc/slabinfo` + `slabtop -o` | 观测 cred_jar 的 slabs/active_objs 变化，判断页回收 |
| `qemu-system-x86_64 -s -S` | 起内核并暴露 gdbstub，配合 `nokaslr` 调试 |
| `bpftrace` | kprobe `commit_creds` 打点，统计身份跃迁 |
| `taskset -c 0` | 绑核，保证 SLUB per-CPU 行为可复现 |
| `syzkaller` repro | 拿到可复现的触发器，再改造成稳定利用 |
| `kernelCTF` 公开 exp | 对照同 CVE 的 cross-cache 实现，抄页回收节奏 |
| `capsh --print` | 确认 `CapEff`/`CapBnd`，区分 uid 提权与 cap 提权 |
| `msgget/msgsnd/msgrcv` | 对象占位与任意读的经典三件套 |
| `pidfd_open` + `/proc/<pid>/status` | 批量检查喷洒出来的子进程是否拿到 root cred |

最小可复制脚本（依赖 python3 与标准库，跑在目标机或 qemu 内）：

```python
#!/usr/bin/env python3
# 轮询观察 cred 分配与目标进程身份，用于验证"占位是否发生"
import os, time, subprocess

def cred_stat():
    with open("/proc/slabinfo") as f:
        for line in f:
            if line.startswith("cred_jar"):
                p = line.split()
                return int(p[1]), int(p[2]), int(p[14])  # active, num, slabs
    return None

def euid(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("Uid:"):
                    return int(line.split()[2])  # effective
    except FileNotFoundError:
        return None

base = cred_stat()
p = subprocess.Popen(["su", "-c", "sleep", "3"], stdin=subprocess.DEVNULL)
for _ in range(200):
    s = cred_stat()
    if s and base and s[0] - base[0] >= 0:
        print("cred_jar active/slabs:", s, "euid:", euid(p.pid))
    time.sleep(0.01)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 替换后 `Uid` 还是 1000 | 换的是 fork 出来的副本或 `real_cred` 而非 `cred` | 用 `task->cred` 与 `real_cred` 都核对，必要时两个都换 |
| 一触发就 panic `Bad rss-counter` | 页回收后旧引用仍在使用 | 保证对象在整页回收前没有其他活跃引用 |
| `slabinfo` 里 cred_jar 对象数不涨 | 线程共享 cred，或进程没真正 fork | 用 `fork()` 起独立进程，检查 `/proc/<pid>/status` 的 Tgid |
| 偏移与 pahole 不符 | `CONFIG_DEBUG_CREDENTIALS` 或 6.6 的 `atomic_long_t` | 现场 `pahole` 重算，别用固定宏 |
| cross-cache 后写到随机数据 | `SLAB_FREELIST_RANDOM` 打乱对象顺序 | 改成页级喷 + 多轮重试，不追求单次精确 |
| 只在部分 CPU 生效 | SLUB per-CPU freelist | `taskset` 绑核，全流程同核 |
| `execve` 后布局全丢 | exec 替换进程映像，UAF 持有者被换掉 | UAF 放在父进程，exec 放到兄弟进程 |
| 提权后立刻掉回普通用户 | cred 被 RCU 释放或子进程继承的是旧 cred | 提权后立刻 `setuid(0)` 固化并起 shell |

验证判据（可证伪）：

- 验证：`/proc/self/status` 的四个 Uid 全为 0、`CapEff` 为 `000001ffffffffff`，才算拿到完整 root cred，仅 `CapEff` 非零不算。
- 验证：`/proc/slabinfo` 中 `cred_jar` 的 `slabs` 在排空阶段下降、在占位阶段回升，才证明页级回收真的发生。
- 验证：`dmesg` 中没有 `Bad cred`/`CRED_MAGIC` 报错，说明没有触发 `CONFIG_DEBUG_CREDENTIALS` 的断言。
- 验证：连续 20 轮里至少 15 轮提权成功，才算稳定；单次成功只能说明思路通。
- 验证：`ps -eo pid,euid,comm` 里能对上"哪个进程在窗口内持有 root cred"，否则只是碰巧。
- 验证：提权进程 `execve("/bin/sh")` 后 `id` 仍为 uid=0，说明身份已固化而非短暂窗口。

## 进阶方向

- 在 6.6+ 内核上复现：`usage` 变宽 4 字节后，重新标定 `cap_effective` 偏移并用 `pahole` 交叉验证。
- 量化 cross-cache 成功率：固定 `cpu_partial`、对象数、绑核后，统计 100 轮里整页回收的比例，找出与 `min_partial` 的关系。
- 用 `CONFIG_RANDOM_KMALLOC_CACHES=y` 的内核重跑，验证页级回收是否仍能命中 cred_jar，给出该加固的实际防护边界。
- 把替换目标从 cred 换成 `struct file` 或 `pipe_buffer`，验证"同思路换对象"是否比提权更容易拿到任意读写。
- 用 eBPF 写一个检测器，统计单位时间内 `cred_jar` 的分配/释放比，评估 DirtyCred 在生产环境中的可检出性。
- 研究 `cred_alloc_blank()` 路径产生的半初始化 cred，验证替换后 `user_ns` 为空时 `capable()` 的判定行为。
- 在开启 SELinux 的发行版上验证：整体替换 cred 后 LSM blob 丢失会以什么形式暴露（panic 还是静默降权）。

## 参考来源

- Linux 内核源码 `include/linux/cred.h`：<https://elixir.bootlin.com/linux/latest/source/include/linux/cred.h>（访问于 2026-12-13）
- Linux 内核源码 `kernel/cred.c`（cred_jar 创建与 `put_cred_rcu`）：<https://elixir.bootlin.com/linux/latest/source/kernel/cred.c>（访问于 2026-12-13）
- Linux 内核文档总入口（分配器与内存管理章节）：<https://docs.kernel.org/>（访问于 2026-12-13）
- `userfaultfd(2)` 手册页（缺页窗口拉长手法）：<https://man7.org/linux/man-pages/man2/userfaultfd.2.html>（访问于 2026-12-13）
- `user_namespaces(7)` 手册页（容器内 unshare 前提）：<https://man7.org/linux/man-pages/man7/user_namespaces.7.html>（访问于 2026-12-13）
- `capabilities(7)` 手册页（file capability 与 `CapEff` 解读）：<https://man7.org/linux/man-pages/man7/capabilities.7.html>（访问于 2026-12-13）
- kernelCTF 公开利用集（页回收与对象占位实例）：<https://github.com/google/security-research/tree/master/pocs/linux/kernelctf>（访问于 2026-12-13）
- DirtyCred 论文（CCS 2022，作者 Zhenpeng Lin 等）：<https://dl.acm.org/doi/10.1145/3548606.3560586>（访问于 2026-12-13）
- oss-security 邮件列表（内核漏洞披露原文与修复讨论）：<https://www.openwall.com/lists/oss-security/>（访问于 2026-12-13）
