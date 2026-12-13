---
title: "CTF Pwn - userfaultfd 利用与内核配置"
categories: ["pwn"]
topics:
  - "userfaultfd 注册与缺页协议"
  - "vm.unprivileged_userfaultfd 与 UFFD_USER_MODE_ONLY"
  - "缺页窗口驱动的竞态与 UAF"
  - "FUSE 作为 userfaultfd 替代"
  - "Dirty Pagetable 与页级回收"
signals:
  - "/proc/sys/vm/unprivileged_userfaultfd 读出 0 或 1"
  - "ctypes 调 userfaultfd(0) 返回 EPERM"
  - "ioctl UFFDIO_API 返回 EINVAL 或 EPERM"
  - "内核版本 5.11 以上且存在 UFFD_USER_MODE_ONLY 标志"
  - "容器内 /dev/fuse 可打开且 fusermount3 带 setuid"
  - "崩溃栈出现 handle_userfault 或 __handle_mm_fault"
  - "题目描述含 page fault、race window、uffd 关键字"
  - "目标进程在 copy_from_user 路径上能长时间阻塞"
load_when: "需要在 syscall 的 copy_from_user 路径上制造可控阻塞窗口，或 userfaultfd 被禁用需要寻找 FUSE 等替代方案时加载本文"
---

# CTF Pwn - userfaultfd 利用与内核配置

> **适用版本**：Linux 4.3（首次引入）–6.8；`vm.unprivileged_userfaultfd` 自 5.2 起存在，`UFFD_USER_MODE_ONLY` 自 5.11 起；`UFFDIO_CONTINUE` 5.13+、`UFFDIO_POISON` 6.7+、`UFFDIO_MOVE` 6.8+
> **最后更新**：2026-12-13
> **覆盖**：注册与协议、权限模型与 sysctl、竞态利用范式、FUSE 替代、Dirty Pagetable、稳定性与检测
> **参考**：`userfaultfd(2)`/`ioctl_userfaultfd(2)` 手册页、内核 `Documentation/admin-guide/mm/userfaultfd.rst`、`fs/userfaultfd.c`、libfuse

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

userfaultfd 在 CTF 里几乎只有一个用途：把"内核正在访问用户内存"这件事暂停住，让另一个线程去释放/重分配对象，制造 UAF 或 TOCTOU。判断能不能用，比判断怎么用更重要。

- 看到 `/proc/sys/vm/unprivileged_userfaultfd` 为 `0` → 说明非特权进程只能用 `UFFD_USER_MODE_ONLY`，内核态触发的缺页（`copy_from_user`）不会被投递，传统的"卡住 syscall"手法失效。
- 看到该文件为 `1` → 说明任意用户可注册完整 uffd，`copy_from_user` 的缺页会进事件队列，这是最舒服的环境。
- 看到 `syscall(323, 0)` 返回 `-1/EPERM`（x86_64 的 `__NR_userfaultfd` 是 323）→ 说明被 sysctl 或 seccomp 拦了，换 FUSE 或换思路。
- 看到 `syscall(323, 1)`（`O_CLOEXEC`）成功但 `syscall(323, 0)` 失败 → 说明是权限模型问题而非 seccomp，确认能否加 `UFFD_USER_MODE_ONLY`（`1 << 7` 位）再试。
- 看到内核 < 5.11 且 sysctl 为 1 → 说明没有 `UFFD_USER_MODE_ONLY` 的区分，所有缺页都能拦，老题目最常见的环境。
- 看到容器里 `mount -t fusectl` 或 `/dev/fuse` 可读、`fusermount3` 有 setuid 位 → 说明 UFFD 被禁时还有 FUSE 路线，可用阻塞式 `read()` 制造同级窗口。
- 看到崩溃栈里有 `handle_userfault` 或 `__handle_mm_fault` 且 ERR 是 `VM_FAULT_SIGBUS` → 说明缺页没被处理（多半是 uffd 关闭或未注册该 VMA），不是漏洞本身的问题。
- 看到题目在 `setsockopt`/`write`/`msgsnd` 的入参上做 `copy_from_user` → 说明存在"用户缓冲区"这个可控停顿点，正是 uffd 的用武之地。
- 看到 `dmesg` 有 `userfaultfd: ...` 或 `BUG: Bad page state` → 说明窗口操作已经生效，只是对象状态没维护好。
- 看到内核配置 `CONFIG_USERFAULTFD=n` → 说明该功能被裁掉，`syscall(323)` 直接 `ENOSYS`，必须转 FUSE。
- 看到题目要求"单线程、无 fork" → 说明多线程 uffd 处理模型不适用，改用信号/`SIGSEGV` + `userfaultfd` 的 `UFFD_EVENT_REMOVE` 之类特性，或干脆换思路。
- 看到 `/proc/self/status` 的 `Seccomp: 2` 且 `unshare` 也被拦 → 说明沙箱收得很紧，先枚举允许的 syscall 再谈利用。

决策路径：

- sysctl=1 或目标是 root/有 `CAP_SYS_PTRACE` → 直接用完整 uffd，成本最低。
- sysctl=0 且有 `/dev/fuse` → 走 FUSE：把"缺页"换成"文件读阻塞"，语义等价。
- 两者都不可用 → 考虑"自然竞态"（`userfaultfd` 的替代是放大窗口的 `sched_setaffinity` + `nanosleep`），或放弃竞态改打确定性漏洞。
- 漏洞本身是确定性的（无竞态）→ 不要引入 uffd，白白增加复杂度和失败面。
- 需要页级回收 → 用 `mmap` 大量页触发 PTE 分配（Dirty Pagetable），uffd 只负责把窗口撑开。
- 目标是 6.7+ 内核 → 检查 `UFFDIO_MOVE` 是否可用，它能直接把页搬到另一个 VMA，比 `UFFDIO_COPY` 更适合做"页迁移"原语。

按序补测清单（命中即止）：

```bash
uname -r
cat /proc/sys/vm/unprivileged_userfaultfd
grep -E '^CONFIG_USERFAULTFD=|^CONFIG_FUSE_FS=' /boot/config-$(uname -r) 2>/dev/null
python3 -c 'import ctypes,os;print(ctypes.CDLL(None).syscall(323,0), ctypes.get_errno())'
ls -l /dev/fuse /usr/bin/fusermount3 2>/dev/null
cat /proc/self/status | grep -E 'Seccomp|NoNewPrivs'
```

## 核心知识点

### 注册、事件与 UFFDIO 协议

- 入口是 `syscall(__NR_userfaultfd, flags)`，`flags` 只接受 `O_CLOEXEC`、`O_NONBLOCK` 与 5.11 起新增的 `UFFD_USER_MODE_ONLY`；返回值是一个可 `poll`/`read` 的 fd。
- 创建后必须先 `ioctl(fd, UFFDIO_API, &api)` 协商版本，`api.api` 填 `UFFD_API`（0xAA），`api.features` 是输出参数，告诉你内核支持哪些特性。
- `UFFDIO_REGISTER` 把 `[start, start+len)` 的 VMA 挂到该 fd 上，`mode` 取 `UFFDIO_REGISTER_MODE_MISSING`（缺页）、`_WP`（写保护）、`_MINOR`（page cache 小缺页）三者之一或组合。
- 注册要求区间的 VMA 连续且属性一致，跨 `MAP_PRIVATE`/`MAP_SHARED` 边界会 `EINVAL`；`_WP` 还要求 VMA 可写。
- 事件由 fd 读出，结构是 `struct uffd_msg`，`msg.event == UFFD_EVENT_PAGEFAULT` 时 `msg.arg.pagefault.address` 给出缺页地址、`flags` 给出读写属性。
- 解决方式：`UFFDIO_COPY`（把用户缓冲区的内容填进该页，可带 `UFFDIO_COPY_MODE_DONTWAKE`）、`UFFDIO_ZEROPAGE`（填零页）、`UFFDIO_CONTINUE`（5.13+，用于 minor fault，页已在 page cache）。
- `UFFDIO_COPY` 是原子的：在拷贝完成前，触发缺页的线程一直停在 `handle_userfault` 里，这正是"窗口"的来源。
- `UFFDIO_WAKE` 可显式唤醒；配合 `DONTWAKE` 能把多个页的解决批量延后，用于放大竞态。
- `UFFDIO_WRITEPROTECT` 与 `_WP` 模式配合，可在"写"发生前拿到事件，适合做只读快照与写前的状态比对。
- fd 可以 `poll`，多线程模型一般是"一个 handler 线程 `poll`+`read`，主线程跑触发 syscall"。
- `features` 里若没有 `UFFD_FEATURE_EVENT_FORK`，子进程不会继承 uffd，fork 后窗口会消失。

```c
/* 最小注册片段：只处理 MISSING，忽略错误码，便于嵌入 exp */
#include <linux/userfaultfd.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <poll.h>
#include <string.h>

int uffd_open(size_t len, void *addr) {
    int fd = syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    struct uffdio_api api = { .api = UFFD_API };
    if (ioctl(fd, UFFDIO_API, &api) < 0) return -1;
    struct uffdio_register reg = {
        .range = { .start = (unsigned long)addr, .len = len },
        .mode  = UFFDIO_REGISTER_MODE_MISSING,
    };
    if (ioctl(fd, UFFDIO_REGISTER, &reg) < 0) return -1;
    return fd;   /* 之后 poll(fd) + read(uffd_msg) + UFFDIO_COPY/UFFDIO_ZEROPAGE */
}
```

### 权限模型：sysctl 与 UFFD_USER_MODE_ONLY

- `vm.unprivileged_userfaultfd` 只有两个取值：`0` 表示非特权用户被限制（需要 `CAP_SYS_PTRACE` 才能开完整 uffd），`1` 表示任意用户可开。
- 5.11 引入 `UFFD_USER_MODE_ONLY` 作为折中：非特权用户可以开，但只接收用户态触发的缺页；内核态（`copy_from_user` 等）触发的缺页走默认处理，通常是 `SIGBUS`。
- 这个折中恰好掐掉了内核利用的关键点：我们要拦的正是 `copy_from_user` 在 syscall 内部产生的缺页，所以 `MODE_ONLY` 对内核利用基本无用。
- 判断内核态与用户态的依据是缺页时的 CPU 特权级（`user_mode(regs)`），不是"地址是否属于用户空间"，这点最容易被误解。
- 因此 `sysctl=0` 时，只有拿到 `CAP_SYS_PTRACE`（或 root）才能开完整 uffd；容器里通常没有，于是转向 FUSE。
- 检查顺序应该是：`sysctl` 值 → 能否 `syscall(323, 0)` → 能否 `syscall(323, UFFD_USER_MODE_ONLY)` → 若都失败再考虑 seccomp。
- `seccomp` 可以在 `userfaultfd` 这一条 syscall 上直接返回 `EPERM`，与 sysctl 的报错完全一样，必须用 `strace -f -e trace=userfaultfd` 区分。
- 内核 6.x 的发行版（Debian/Ubuntu/Google COS）常把该 sysctl 设为 0，所以"新内核题默认没有 uffd"应作为第一假设。
- `kernel.unprivileged_userns_clone` 与 uffd 无关，别把两者混为一谈；前者是 Debian/Ubuntu 的 userns 补丁项。
- `UFFD_USER_MODE_ONLY` 的值是 `1 << 7`（0x80），与 `O_CLOEXEC`（0x80000）不冲突，可同时置位。
- 5.11 之前没有这个标志，`sysctl=0` 就是彻底禁用，非特权用户没有折中路线。

| 环境 | 判据 | 结论 |
| --- | --- | --- |
| sysctl=1 | `cat /proc/sys/vm/unprivileged_userfaultfd` 为 1 | 完整 uffd 可用，直接做竞态 |
| sysctl=0 + CAP_SYS_PTRACE | `capsh --print` 含 `cap_sys_ptrace` | 完整 uffd 可用，注意别被杀 |
| sysctl=0 + 无 cap | 打开返回 EPERM | 只能 `MODE_ONLY`，对内核利用无效 |
| CONFIG_USERFAULTFD=n | `syscall(323)` 返回 ENOSYS | 必须换 FUSE |
| `/dev/fuse` 可用 | `open("/dev/fuse")` 成功 | FUSE 阻塞路线可行 |

### 利用范式：把 syscall 停在中途

- 基本模型三段：注册一块 `PROT_READ|PROT_WRITE` 区域但不给页 → 主线程调用目标 syscall 并把这块地址传进去 → 内核 `copy_from_user` 触发缺页 → handler 线程收到事件后先不解决，主线程趁机释放/重分配对象 → 解决缺页，syscall 继续用旧指针。
- 窗口的宽度由 handler 决定，可以做到任意长（只要不 `UFFDIO_COPY` 就一直挂着），这是它比 `nanosleep` 竞态强的地方。
- 典型目标：`setsockopt(SO_...)` 的可变长选项、`msgsnd` 的消息体、`write` 到 socket 的缓冲区、`sendmsg` 的 iovec 数组（数组本身也能被 uffd 卡住，用于 double-fetch）。
- `iovec` 数组被卡住时，内核已经算好 `iov_iter` 的长度，后续换掉 iovec 指向的页就能让"校验的地址"与"拷贝的地址"不一致，这是很多 CVE 的标准打法。
- 释放侧要保证对象真的回到缓存：`close`/`free` 之后还要等 RCU 或 `kfree_rcu` 的回调，必要时用 `msleep(1)` 或 `rcu_barrier` 的替代（`membarrier` 不保证）。
- 时序上必须"先停住再释放"，反了就是正常释放后再用，内核可能已经清空指针。
- handler 线程要绑到另一个 CPU，否则主线程被 `handle_userfault` 阻塞时调度器可能把 handler 也排在同一个 CPU 上。
- `UFFDIO_COPY` 的源缓冲区不能与被注册区域重叠，否则 `EINVAL`；常见错误是把 handler 的栈地址传进去。
- 若目标 syscall 在 `copy_from_user` 之前就做了权限判断，窗口再宽也没用，先确认检查点与使用点的先后。
- 多轮重试时每轮都要重新注册新区域，旧区域的页已填充，不会再触发缺页。

```c
/* handler 线程核心循环（省略错误处理） */
for (;;) {
    struct pollfd pfd = { .fd = uffd, .events = POLLIN };
    if (poll(&pfd, 1, -1) <= 0) continue;
    struct uffd_msg msg;
    if (read(uffd, &msg, sizeof(msg)) != sizeof(msg)) continue;
    if (msg.event != UFFD_EVENT_PAGEFAULT) continue;
    unsigned long page = msg.arg.pagefault.address & ~0xfffUL;
    if (phase == PHASE_HOLD) {
        /* 不解决：主线程此时释放对象 */
        usleep(window_us);
    }
    struct uffdio_copy cp = {
        .dst = page, .src = (unsigned long)fill, .len = 0x1000,
    };
    ioctl(uffd, UFFDIO_COPY, &cp);
}
```

### FUSE 作为替代方案

- FUSE 的缺页发生在文件 read/mmap 上：内核对 FUSE 文件做 `read()` 时会把请求转给用户态 daemon，daemon 不回应，`read()` 就一直阻塞。
- 把它套进内核利用：把目标 syscall 的用户缓冲区映射到 FUSE 文件的 `mmap` 区域，`copy_from_user` 触发的是文件页缺页，于是与 uffd 等价地停住。
- 挂载 FUSE 需要 `/dev/fuse` 与 `fusermount3`（setuid）或已有 `CAP_SYS_ADMIN`；容器里通常两者之一可用。
- 最小实现不需要完整文件系统：实现 `getattr`/`open`/`read` 三个回调即可，`read` 里 `sleep` 就能控窗口。
- 与 uffd 的差异：FUSE 的阻塞发生在"文件页"层面，粒度是页；uffd 可以精确到单次缺页并区分读写。
- 另一个差异：FUSE 需要挂载点，某些沙箱禁 `mount` 就断掉；此时可考虑 `open` 已存在的 FUSE 挂载（如 `/dev/fuse` 直连自建 daemon 需要 mount 权限）。
- 兼容性：libfuse2 与 libfuse3 的 API 不同，`fuse_main` 的签名在 3.x 变化，写 exp 时按目标机安装的版本选头文件。
- 性能：每次缺页都走一次 daemon 往返，延迟在几十微秒到毫秒，做多轮竞态时比 uffd 慢，但窗口可任意长。
- 调试：`strace -f -e trace=read,write` 只能看到 daemon 的 fd 活动，看不到内核侧；用 `cat /sys/fs/fuse/connections/*/waiting` 观察排队。

### Dirty Pagetable 与页级回收

- 核心思想：不抢对象，而抢"页表页"。让一个 slab 页退回 buddy，再用 `mmap` 触发内核分配 PTE 页，同一物理页就变成了页表。
- 一旦页表归你控制，写 PTE 就能把任意物理地址映射进用户空间，绕开所有对象布局与 KASLR 之外的限制。
- 前提是页级 UAF：必须能把整页对象全部释放（跨对象）、让 SLUB 把空 slab 还给 buddy，而不是停在 `cpu_partial` 上。
- 分配 PTE 的手段：`mmap` 一大段 `PROT_READ|PROT_WRITE` 的匿名内存并逐页写，内核按需分配 PTE 页；也可以用 `mremap` 触发。
- 判定 PFN：读 `/proc/self/pagemap`（需要 `CAP_SYS_ADMIN`，或 4.0 之后限制的 `pagemap` 读取权限），看目标虚拟页的 PFN 是否等于已知的页表物理页。
- 典型利用：PTE 指向物理地址 0 附近的低内存，改 `modprobe_path` 所在页的映射；或者直接映射内核代码页，跳过写保护需要另找 CR0 原语。
- 与 uffd 的关系：uffd 只负责把"释放→再分配"的窗口撑开，Dirty Pagetable 本身不需要 uffd，两者常组合使用。
- 失败模式：`CONFIG_INIT_ON_ALLOC_DEFAULT_ON` 会在分配时清零，导致刚拿到的页表被清空；此时要先写入再触发下一轮。
- 检测：PTE 页被用户态写坏后，进程访问该区域会触发 `Bad pagetable` 或直接 panic，是最典型的失败信号。

### 稳定性、时序与检测

- 绑核：主线程与 handler 必须分属两个 CPU（`sched_setaffinity`），否则 `handle_userfault` 的阻塞会把 handler 也饿死。
- 同步：不要用 `usleep` 猜窗口，用 `eventfd`/`pipe` 在"已停住"与"已释放"两个时刻各发一次信号。
- 重试：每轮 fork 一个子进程做尝试，失败 `_exit(0)`，父进程收集退出码判断，避免污染。
- 噪声：关闭 `printf`、避免 `malloc` 抖动，必要时用静态缓冲区。
- 观测：`/proc/<pid>/stack`（需 root）能看到阻塞在 `handle_userfault` 的内核栈，确认窗口真的存在。
- 检测侧：频繁 `userfaultfd` + `UFFDIO_REGISTER` 是明显指纹；`bpftrace` 可以按进程统计 `handle_userfault` 的调用次数。
- 加固：`vm.unprivileged_userfaultfd=0` + seccomp 拦 `userfaultfd` + 关闭非特权 userns，三件套能挡掉绝大多数此类利用。
- 注意 KASAN 的 quarantine 会改变窗口内的对象复用行为，本地用 KASAN 校准的时序不能直接搬到线上。

## 攻击链与解题流程

### Step 1 确认 uffd 可用性与权限模型

**目的**：判断用完整 uffd、`MODE_ONLY`，还是必须转 FUSE。

**命令**：

```bash
cat /proc/sys/vm/unprivileged_userfaultfd
uname -r
strace -f -e trace=userfaultfd ./probe 2>&1 | tail -5
capsh --print | grep -i ptrace
```

**失败分支**：`strace` 显示 `ENOSYS` 说明内核没编 `CONFIG_USERFAULTFD`；显示 `EPERM` 时分别试 `syscall(323,0)` 与 `syscall(323,0x80)`，只有后者成功就确认是权限模型而非 seccomp；两者都失败直接跳 Step 4 的 FUSE 路线。

### Step 2 注册区域并验证窗口

**目的**：证明 `copy_from_user` 能在指定地址上被停住，且 handler 能收到事件。

**命令**：

```bash
gcc -O2 -o probe probe.c -lpthread
./probe --addr 0x7f0000000000 --len 0x1000 --hold-ms 300
cat /proc/$(pgrep -n probe)/stack 2>/dev/null | head -5
```

**失败分支**：`poll` 一直不返回说明缺页没触发——检查注册区间是否与传入的缓冲区完全重合、VMA 是否已被 `MAP_POPULATE` 预填；收到事件但 `msg.arg.pagefault.address` 不对，说明注册时 `range.start` 没对齐到页。

### Step 3 构造释放与重分配

**目的**：在窗口内把目标对象释放并让同尺寸对象占位，形成可控的 UAF。

**命令**：

```bash
# 主线程：进入会 copy_from_user 的 syscall，阻塞在 uffd
./exp --stage=trigger --hold 1 &
# handler 收到事件后，主线程另一侧执行释放
./exp --stage=free --obj=msg_msg --count=32
./exp --stage=spray --size=0x400 --count=128
```

**失败分支**：释放后 `dmesg` 出现 `use-after-free` 说明顺序反了（先释放后停住）；占位失败时用 `/proc/slabinfo` 比较目标缓存的 `active_objs` 前后差值，差值不为正说明尺寸算错或走了另一个 kmalloc 缓存。

### Step 4 无 uffd 时切换 FUSE

**目的**：在 `sysctl=0` 的环境里用 FUSE 得到等价的可控阻塞。

**命令**：

```bash
mkdir -p /tmp/fusemnt
./fuse_block /tmp/fusemnt &        # 自实现 daemon，read 回调里 sleep
exec 3</tmp/fusemnt/block          # 打开即会阻塞在内核 read
```

**失败分支**：`fusermount3: mount failed: Operation not permitted` 说明无 `CAP_SYS_ADMIN` 且 `fusermount3` 不 setuid，改在已有容器内找现成 FUSE 挂载；`open` 不阻塞说明内核有页缓存，`echo 3 > /proc/sys/vm/drop_caches` 或换一个从未读过的文件。

### Step 5 从原语到提权并验证

**目的**：把 UAF 转成任意读写或直接改 cred，最后确认 root 与稳定性。

**命令**：

```bash
./exp --stage=leak        # 泄露 KASLR 基址或堆地址
./exp --stage=write --target=modprobe_path
cat /proc/self/status | grep -E 'Uid|CapEff'
id
```

**失败分支**：泄露失败时改走 `msg_msg` 的 `m_ts` 越界读；写到 `modprobe_path` 无效说明 `CONFIG_STATIC_USERMODEHELPER` 开着，改用 `core_pattern` 或直接改 cred；`id` 不是 0 但 `CapEff` 有值，说明只是 cap 提权，补一次 `setuid(0)`。

## 常见变体与绕过

- **完整 uffd 卡 copy_from_user**：注册缺页区并无限期 hold；判据是 `/proc/<pid>/stack` 显示阻塞在 `handle_userfault`。
- **UFFD_USER_MODE_ONLY 折中**：只能拦用户态缺页，做用户态竞态可以，拦内核 syscall 不行；判据是内核态触发时进程收到 `SIGBUS`。
- **FUSE 阻塞替代**：用 daemon 不回 read 来停住内核；判据是 `cat /sys/fs/fuse/connections/*/waiting` 计数上升。
- **UFFDIO_WRITEPROTECT 前置拦截**：在写入前拿事件做状态快照；判据是 `msg.arg.pagefault.flags` 带 `FAULT_FLAG_WRITE`。
- **UFFDIO_CONTINUE minor fault**：页已在 page cache，只做映射而不拷贝，避免额外分配；判据是注册 `MODE_MINOR` 后事件地址直接可用。
- **双缓冲 double-fetch**：注册两块区域，先校验后替换，让 check 与 use 看到不同内容；判据是两次 `read` 得到的事件地址不同。
- **Dirty Pagetable**：页级 UAF 后把页变成 PTE 页；判据是 `/proc/self/pagemap` 的 PFN 与已知页表物理页一致。
- **跨进程窗口**：handler 在子进程、触发在父进程，`UFFD_FEATURE_EVENT_FORK` 决定子进程是否继承；判据是 fork 后子进程的 fd 仍能收到事件。
- **改用 mprotect 造缺页**：无 uffd 时用 `mprotect(PROT_NONE)` + `SIGSEGV` handler 模拟停顿；判据是 `si_code` 为 `SEGV_ACCERR` 且能恢复执行。
- **自然竞态放大**：绑核 + `sched_yield` + 大页填充放大窗口；判据是多轮成功率从千分之一升到百分之一量级。

## 工具与脚本模板

| 工具 | 用途与关键参数 |
| --- | --- |
| `userfaultfd(2)` 手册页 | 查 `flags`、`UFFDIO_*` 语义与错误码 |
| `ioctl_userfaultfd(2)` 手册页 | 查每个 ioctl 的入参结构与模式位 |
| 内核 `tools/testing/selftests/vm/userfaultfd.c` | 官方参考实现，可直接改造成 exp 骨架 |
| `strace -f -e trace=userfaultfd,ioctl` | 区分 `EPERM` 来自 sysctl 还是 seccomp |
| `bpftrace -e 'kprobe:handle_userfault'` | 统计缺页处理次数与进程分布 |
| `/proc/<pid>/stack` | 确认线程卡在 `handle_userfault`，验证窗口存在 |
| `libfuse`（`fuse_main`/低层 API） | 实现阻塞式 `read` 的替代方案 |
| `/sys/fs/fuse/connections/*/waiting` | 观察 FUSE 请求排队，判断阻塞是否生效 |
| `pagemap` 读取工具 | 读 PFN，验证 Dirty Pagetable 是否命中 |
| `gdb` + vmlinux | 断 `handle_userfault`/`do_user_addr_fault` 看调用栈 |
| `taskset -c 0/1` | 把主线程与 handler 分核，避免互相饿死 |
| `syzkaller` repro | 拿到可复现的竞态序列再改造成稳定版 |

最小可复制脚本（依赖 python3，仅用于探测环境，无第三方库）：

```python
#!/usr/bin/env python3
"""探测 userfaultfd 可用性：完整 / MODE_ONLY / 完全不可用。"""
import ctypes, os, platform

libc = ctypes.CDLL(None, use_errno=True)
NR = {"x86_64": 323, "aarch64": 282}.get(platform.machine(), 323)
UFFD_USER_MODE_ONLY = 0x80

def try_open(flags):
    ctypes.set_errno(0)
    fd = libc.syscall(NR, ctypes.c_long(flags))
    return (fd, ctypes.get_errno()) if fd >= 0 else (-1, ctypes.get_errno())

def sysctl(path, default="n/a"):
    try:
        return open(path).read().strip()
    except OSError:
        return default

print("kernel :", os.uname().release)
print("sysctl :", sysctl("/proc/sys/vm/unprivileged_userfaultfd"))
full_fd, err = try_open(os.O_CLOEXEC)
print("full   :", full_fd, "errno", err)
only_fd, err2 = try_open(os.O_CLOEXEC | UFFD_USER_MODE_ONLY)
print("modeonly:", only_fd, "errno", err2)
if full_fd >= 0:
    print("verdict: FULL_OK")
elif only_fd >= 0:
    print("verdict: KERNEL_FAULT_BLOCKED (needs FUSE)")
else:
    print("verdict: UNAVAILABLE")
for fd in (full_fd, only_fd):
    if fd >= 0:
        os.close(fd)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `userfaultfd` 返回 `EPERM` 但 sysctl 为 1 | seccomp 在该 syscall 上返回 EPERM | `strace` 看是否被 seccomp 拦截，换 FUSE |
| 程序永远不阻塞 | 缓冲区已被 `MAP_POPULATE` 或提前写满 | 去掉预填，注册后不要先写该区域 |
| 阻塞了但 handler 收不到事件 | 事件被 `O_NONBLOCK` 下的 `read` 漏掉 | 改用 `poll` 再 `read`，或循环读到 `EAGAIN` |
| `UFFDIO_COPY` 报 `EINVAL` | 源缓冲区与目标区间重叠或未对齐 | 用独立页做源，`dst`/`len` 按页对齐 |
| `MODE_ONLY` 下触发就崩 | 内核态缺页走了默认处理，收到 `SIGBUS` | 该模式只能做用户态竞态，内核用不了 |
| 释放后内核直接崩溃 | 对象仍被引用，属于确定性 UAF 而非窗口 | 先证明窗口存在再释放，别把顺序写反 |
| Dirty Pagetable 页表被清零 | `CONFIG_INIT_ON_ALLOC_DEFAULT_ON` | 分配后立刻写 PTE，不要等下一轮 |
| 多轮复用同一区域失败 | 页已被 `UFFDIO_COPY` 填充，不再缺页 | 每轮 `madvise(MADV_DONTNEED)` 或重新 mmap |

验证判据（可证伪）：

- 验证：`/proc/<pid>/stack` 显示 `handle_userfault` 且时间戳持续数毫秒，才算窗口真的打开。
- 验证：`strace` 里 `userfaultfd` 之后紧跟 `UFFDIO_REGISTER` 成功，且 `poll` 返回 `POLLIN`，才算协议走通。
- 验证：释放前后 `/proc/slabinfo` 目标缓存的 `active_objs` 一降一升，才算对象真的被重分配。
- 验证：同一轮里 handler 的 `UFFDIO_COPY` 返回 0，且被阻塞的 syscall 随后返回预期值，才算窗口闭合正确。
- 验证：连续 10 轮至少 7 轮不 panic，才算时序可控；否则先降并发再谈成功率。

## 进阶方向

- 在 6.7/6.8 上验证 `UFFDIO_POISON` 与 `UFFDIO_MOVE`：能否用它们替代 `UFFDIO_COPY` 做出更隐蔽的页迁移原语。
- 量化 `MODE_ONLY` 的边界：写一个用户态 `copy_from_user` 与内核态 `copy_from_user` 的对照实验，给出精确的判定条件。
- 用 eBPF 统计 `handle_userfault` 的调用者栈，评估"uffd 指纹"在生产环境中的可检出率。
- 把 FUSE 方案的延迟与窗口长度做成可调参数，比较它与 uffd 在不同竞态窗口下的成功率曲线。
- 在开启 `CONFIG_RANDOM_KMALLOC_CACHES` 的内核上重做 Dirty Pagetable，验证页级回收是否仍能稳定命中 PTE 页。
- 研究 `UFFD_FEATURE_EVENT_FORK` 缺失时的跨进程方案，给出不依赖 fork 继承的窗口共享实现。
- 验证 seccomp 过滤 `userfaultfd` 但放行 `io_uring_register` 时，是否存在等价的阻塞原语可用。

## 参考来源

- `userfaultfd(2)` 手册页（syscall 与 flags）：<https://man7.org/linux/man-pages/man2/userfaultfd.2.html>（访问于 2026-12-13）
- `ioctl_userfaultfd(2)` 手册页（UFFDIO 协议与模式位）：<https://man7.org/linux/man-pages/man2/ioctl_userfaultfd.2.html>（访问于 2026-12-13）
- 内核文档 userfaultfd 管理指南：<https://docs.kernel.org/admin-guide/mm/userfaultfd.html>（访问于 2026-12-13）
- 内核文档 vm sysctl（`unprivileged_userfaultfd` 语义）：<https://docs.kernel.org/admin-guide/sysctl/vm.html>（访问于 2026-12-13）
- 内核源码 `fs/userfaultfd.c`（`handle_userfault` 与模式判断）：<https://elixir.bootlin.com/linux/latest/source/fs/userfaultfd.c>（访问于 2026-12-13）
- `fuse(4)` 手册页（FUSE 协议与挂载前提）：<https://man7.org/linux/man-pages/man4/fuse.4.html>（访问于 2026-12-13）
- libfuse 官方仓库（高/低层 API 与版本差异）：<https://github.com/libfuse/libfuse>（访问于 2026-12-13）
- kernelCTF 公开利用集（uffd/FUSE 窗口的实际写法）：<https://github.com/google/security-research/tree/master/pocs/linux/kernelctf>（访问于 2026-12-13）
- `mmap(2)` 手册页（页表分配与 `MAP_POPULATE` 行为）：<https://man7.org/linux/man-pages/man2/mmap.2.html>（访问于 2026-12-13）
