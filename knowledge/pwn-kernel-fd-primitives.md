---
title: "CTF Pwn - 描述符原语：signalfd/timerfd/pidfd/eventfd"
categories: ["pwn"]
topics:
  - "signalfd4：sigmask 的强制位与 8 字节写入点"
  - "timerfd：内嵌 hrtimer 与回调时序"
  - "pidfd：struct pid 引用与 CLONE_PIDFD"
  - "eventfd：count 边界与等待队列"
  - "五种描述符对象的 kmalloc 堆风水"
signals:
  - "seccomp 白名单只剩 signalfd4(282)、timerfd_create(283)、pidfd_open(434) 一类描述符调用"
  - "需要不依赖 open/read 的泄漏或写入，/proc/self/fd 里堆满 anon_inode 匿名 inode"
  - "连续开 eventfd 后 /proc/slabinfo 的 kmalloc-64 或 kmalloc-128 active 线性上涨"
  - "kmalloc-* 的分配点附近出现 hrtimer 回调或 wait_queue_head，对象在中断上下文被访问"
  - "题目放行 clone3(435) 或 CLONE_PIDFD，或 fdinfo 里能看到 eventfd-count 字段"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 描述符原语：signalfd/timerfd/pidfd/eventfd

> **适用版本**：Linux 5.6–6.6 主线（`pidfd_getfd` 需 5.6+，`clone3` 需 5.3+）；对象尺寸与字段偏移随内核配置浮动，落地前一律用 pahole 对目标 vmlinux 复核
> **最后更新**：2026-12-10
> **覆盖**：eventfd/signalfd/timerfd/pidfd 四种对象的内核布局，epoll 的注册结构，五种对象在 kmalloc 与专用 cache 上的分布，以及它们在 seccomp 受限场景下的原语化路径
> **参考**：man 2 eventfd、man 2 timerfd_create、man 2 signalfd、man 2 pidfd_open、man 2 pidfd_getfd、man 2 clone3、Linux 内核源码 fs/ 与 kernel/pid.c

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

**信号：seccomp 白名单只剩描述符类 syscall**：`seccomp-tools dump` 出来的允许列表若只剩 `eventfd2(290)`、`signalfd4(282)`、`timerfd_create(283)`、`epoll_create1(291)`，而 `open`/`openat`/`read`/`write` 全被砍，说明出题人把常规 ORW 堵死，指向"用对象本身当读写"的路线。先把每个放行的号抄成一张表，标出哪些能创建对象、哪些只能操作已有 fd。

**判读：/proc/self/fd 里全是匿名 inode**：`ls -l /proc/self/fd` 出现 `anon_inode:[eventfd]`、`anon_inode:[timerfd]`、`anon_inode:[signalfd]`、`anon_inode:[pidfd]` 时，说明目标程序或驱动在用这些对象做生命周期控制。数量本身就是原语强度：每个 fd 对应一个可数的内核对象，且 `close` 与 `dup` 都能精确控制它的生死。

**信号：需要不依赖 open/read 的泄漏**：题目给了任意读或 UAF，但 seccomp 拦了 `read`，或 `read` 只对白名单 fd 放行。此时 eventfd 的 8 字节读、`/proc/<pid>/fdinfo/<n>` 的文本回吐、`timerfd_gettime` 写回的 `itimerspec` 都是合法泄漏通道，代价是必须先把 fd 变成目标对象的别名。

**判读：kmalloc 计数随 syscall 漂移**：连续 `eventfd2(0,0)` 之后 `/proc/slabinfo` 的 `kmalloc-64`/`kmalloc-128` active 单调上涨，而 `pid`、`eventpoll_epi`、`filp` 这类专用 cache 不动，可反推该内核里 `eventfd_ctx` 的真实落点。这比背尺寸表可靠，也能一眼看出加固配置把对象放大到了哪个 cache。

**信号：clone3 带 CLONE_PIDFD**：题目或白名单放行 `clone3(435)`，且 `struct clone_args` 的 `flags` 允许 `CLONE_PIDFD`(0x1000)，就能在 `clone_args.pidfd` 回填处拿到子进程 pidfd。注意它只免掉"按 pid 查进程"的竞态，`pidfd_send_signal` 仍要过 `kill_pid_info` 的权限检查，越权进程照样返回 `EPERM`。

**判读：堆对象里带定时器或信号结构**：`gdb p *(struct timerfd_ctx*)` 能看到 `struct hrtimer tmr`、`wait_queue_head_t wqh` 时，说明该对象会被内核在中断上下文里主动访问。这是"释放之后仍有内核代码来碰"的天然 UAF 触发器，比靠用户态反复 syscall 撞窗口稳得多。

判读决策（按序命中即停）：

1. 三个创建号只放行一个：把路线直接定死，别再去凑第二个对象，因为跨对象组合至少要两个可控分配点。
2. 放行两个以上却没有任何读通道：优先 `eventfd`，它的 8 字节读写成对，长度硬性为 8，最容易过白名单。
3. 有 `pidfd_getfd` 且目标可 ptrace：这条路最短，先去确认有没有可附着的 flag 进程，再谈堆。
4. 只剩 `epoll_create1`：没有独立对象面，回到堆溢出或竞态，别在描述符上耗时间。

## 核心知识点

### 1. 五个对象的真实布局与落点

```c
struct signalfd_ctx { sigset_t sigmask; };      /* 8 B → kmalloc-8/16 */
struct eventfd_ctx {                            /* 0x30-0x38 B */
    struct kref kref;                           /* put 到 0 即释放 */
    wait_queue_head_t wqh;                      /* spinlock + 等待链表 */
    __u64 count;                                /* 唯一数据字段 */
    unsigned int flags; int id;
};
struct timerfd_ctx {                            /* 0xc0-0x100 B */
    struct hrtimer tmr;                         /* 首字段，内嵌 function */
    ktime_t tintv, moffs; struct rcu_head rcu;  /* 释放走 kfree_rcu */
};
```

- `eventfd_ctx` 裸结构约 0x30–0x38，默认配置落 kmalloc-64；但 `CONFIG_DEBUG_SPINLOCK`/`LOCKDEP` 会把 `spinlock_t` 撑大，多数 CTF 内核实测落 kmalloc-128。别背"128"这个数，用 pahole 或 slabinfo 增量确认。
- `timerfd_ctx` 因为内嵌 `struct hrtimer`（含 `timerqueue_node`、`ktime_t`、函数指针）通常在 0xc0–0x100，落 kmalloc-256。它是五种对象里唯一自带函数指针的，也因此是唯一能直接做控制流劫持的。
- `signalfd_ctx` 只有 8 字节，是 kmalloc 最小档之一。它单独用没有价值，价值在于"内容完全由一次 syscall 决定"的小块，天然适合打相邻对象的低 4 字节或引用计数。
- `struct pid` 不在 kmalloc：`pidfd_open` 拿到的是 `anon_inode` 文件加一个 `get_pid()` 引用，结构体本身来自专用 `pid` cache（slabinfo 里名字就是 `pid`）。喷它只能靠 fork 潮，kmalloc 喷再多也碰不到。
- `epitem` 同样来自专用 `eventpoll_epi` cache，`eppoll_entry` 来自 `pwq_cache`；只有 `eventpoll` 本体是 `kzalloc`。所以 epoll 的正确角色是"注册关系与等待队列注入"，不是堆喷。
- 真正能进 kmalloc 喷的只有 `eventfd_ctx`、`signalfd_ctx`、`timerfd_ctx`，外加 `struct file`（`filp` 专用 cache，且带 `SLAB_ACCOUNT`）。混用时要分别核对 cache，别把 filp 的增长算到 kmalloc 上。
- `struct file` 上最值钱的两个字段是 `private_data` 与 `f_op`：前者就是四种对象的入口指针，改它等于换掉整个对象的身份；后者被改则是直接的控制流劫持。
- `eventpoll` 本体是 `kzalloc(sizeof(struct eventpoll))`，约 0x100，落 kmalloc-256，与 `timerfd_ctx` 同档。这是少见的"epoll 与 timerfd 互为占位"组合，喷一个既能当定时器又能当 epoll 头。

### 2. eventfd：count 的边界与加减写原语

```c
int fd = syscall(SYS_eventfd2, 0, EFD_NONBLOCK | EFD_CLOEXEC);
uint64_t one = 1, v;
write(fd, &one, 8);        /* count += 1 */
read(fd, &v, 8);           /* 返回 count 并清零；SEMAPHORE 时减 1 */
write(fd, &big, 8);        /* ULLONG_MAX - count < ucnt 时 EINVAL */
```

- `write` 的语义是"对 `ctx->count` 做 64 位无符号加法"，边界在 `ULLONG_MAX - ctx->count < ucnt` 处返回 `EINVAL`，所以用户态无法直接把它加溢出。真正值钱的是这个语义本身：只要能改 `ctx` 指针或换掉对象内容，`write` 就退化成 add-what-where。
- `read` 的语义是"回吐 count 并清零"，`EFD_SEMAPHORE` 时改成减 1 并回吐 1。两种模式给出一对互补原语：加任意值、减固定 1，后者可当原子递减打引用计数。
- `write` 的长度必须恰好 8 字节，`read` 也必须 ≥8，否则 `EINVAL`。这条硬性长度让它在 seccomp 里格外好过：不需要任何可访问的用户 buffer 布局，一个 u64 就够。
- `eventfd_signal()` 是内核内部（io_uring、KVM、vhost）用的加计数入口，边界检查比用户态 `write` 松，历史上多处缺检查。目标内核是否如此必须按源码版本核实，不要假设回绕一定成立。
- 边界值 `0xfffffffffffffffe` 让后续所有 `eventfd_signal` 返回 `-EAGAIN`，可把上层完成通知永久卡死。这是一条纯粹的时序原语：让某条内核路径停在你想要的时刻，再去释放它的对象。
- `eventfd_show_fdinfo` 打印 `eventfd-count: %016llx`、`eventfd-id`、`eventfd-semaphore`。count 本身不含指针，但 UAF 后若对象被别的数据占据，fdinfo 就是一条不改状态的文本泄漏，且不消耗 count。
- `EFD_NONBLOCK` 决定 count 为 0 时 `read` 返回 `EAGAIN` 还是睡眠。睡眠路径会把一个栈上的 `wait_queue_entry` 挂进 `wqh`，等于免费在目标对象上插一个等待节点，是 epoll 之外的另一条等待队列注入点。
- `EFD_CLOEXEC` 与阻塞读一起用时注意：阻塞在 `read` 上的线程被 `execve` 拖走会留下半挂的等待节点，反过来可用它制造"对象已换、等待者还在"的错位状态。

- `count` 是 `__u64`，但它前面紧邻 `wait_queue_head_t`，所以一次 8 字节写只能覆盖相邻的 8 字节范围，做不了长距离搬运；写原语的价值在"反复加同一个值"，靠多次累加把目标变量一点点推到位。
- 无 `EFD_SEMAPHORE` 时读会清零，等于读一次毁一次现场；要多次观测同一个 ctx 只能走 `fdinfo`（不改 count），或者写完立刻重建一个新 ctx 继续。

### 3. timerfd：内嵌 hrtimer、回调上下文与 UAF 触发

```c
/* 回调只拿一个参数：rdi = &ctx->tmr，而 tmr 是 ctx 的首字段 */
void timerfd_tmrproc(struct hrtimer *tmr) {
    struct timerfd_ctx *ctx = container_of(tmr, struct timerfd_ctx, tmr);
    ctx->ticks++;                        /* 到期计数，可从 gettime 读回 */
    wake_up_locked_poll(&ctx->wqh, EPOLLIN);
}
```

- `timerfd_create(clockid, flags)` 的 `clockid` 取 `CLOCK_REALTIME`/`MONOTONIC`/`BOOTTIME`，`timerfd_settime` 收 `itimerspec`。`it_interval` 为 0 是一次性定时器，非 0 则每次到期自动重新入队，等于周期性回调。
- `ctx->tmr` 由 `hrtimer_init(&ctx->tmr, clockid, HRTIMER_MODE_ABS)` 初始化，没有 `HRTIMER_MODE_SOFT` 位，因此回调在硬中断上下文执行：不能睡眠、不能拿可能睡眠的锁、栈是 IRQ 栈。
- 回调用 `container_of` 反推 `ctx`，而 `tmr` 是结构体首字段，所以传进来的指针就是 `ctx` 的地址。改 `tmr.function` 就得到一次"以 `ctx` 为首参的任意调用"，且 rdi 指向一块内容部分可控的块。
- 因为 rdi 就是 `ctx`，栈迁移到 `ctx` 内部是可行路线：把 `ctx` 当假栈，`xchg rsp` 类 gadget 直接落到 `ctx+0x??` 的 ROP 链上。这是 timerfd 在利用链里最贵的一点。
- 释放路径是 `hrtimer_cancel(&ctx->tmr)` 后 `kfree_rcu(ctx, rcu)`。cancel 会等正在跑的回调退出，所以"先 close 再等回调"不成立；要么让回调在 close 之前已经进入，要么用别的手段对已释放对象重新 `hrtimer_start`。
- `kfree_rcu` 决定释放要等一个 grace period 才还给 slab。这既给了 UAF 窗口，也让"喷—放—再喷"的节奏必须插 `usleep` 或 `membarrier`，否则拿回的还是旧块。
- `TFD_TIMER_ABSTIME` 让 `it_value` 按绝对时间解释；`TFD_TIMER_CANCEL_ON_SET` 只对 `CLOCK_REALTIME` 有效，系统时间被 `settimeofday` 跳变时会取消定时器并唤醒读者——这是"外部事件驱动内核回调"的现成开关。
- `timerfd_gettime` 把 `ticks` 与 `it_value` 写回用户，`timerfd_settime` 的 `old_value` 同理。这是 seccomp 只放行描述符调用时少数还能读内核状态的接口。
- `ctx->expired` 在回调里置位、在 `read` 里被消费；把它改坏会让 `read` 的返回值与真实到期次数脱钩，是最便宜的一致性检查点——改完立刻 `read` 一次就能判断写入是否真的落到了目标偏移。

- `hrtimer` 的回调是单参 `enum hrtimer_restart (*)(struct hrtimer *)`，5.x 到 6.x 签名没变；但 `struct hrtimer` 内部字段顺序随 `CONFIG_HIGH_RES_TIMERS`、`CONFIG_TIME_LOW_RES` 变化，`function` 的偏移每次都得 pahole 现取。
- 一个 `timerfd_ctx` 只有一条定时器；想要多条并发回调就开多个 fd，每个 fd 各自一个独立 `hrtimer`，这给了"按 fd 号索引回调"的可控性。

### 4. signalfd：8 字节写入点与不能随便写的位

- `signalfd4(fd, &mask, 8, flags)` 要求 `sizemask` 恰好等于 `sizeof(sigset_t)`，否则直接 `EINVAL`，所以能写的永远只有 8 字节，不多不少。
- `do_signalfd4` 在拷贝 mask 之后会执行 `sigdelsetmask(&sigmask, sigmask(SIGKILL) | sigmask(SIGSTOP))`：SIGKILL(9) 对应 bit 8（byte1 的 0x01）、SIGSTOP(19) 对应 bit 18（byte2 的 0x04）被强制清零，部分版本还会 `signotset` 取反后存储。
- 结论很硬：这**不是**一块可以写任意 8 字节的区域。把它当"低 4 字节覆写"用之前，必须先 `gdb` 断在 `do_signalfd4` 之后 dump 一次真实存储值，再设计能容忍这两位被清的值。
- 老代码用 `kmalloc` 而非 `kzalloc`，但结构体只有 `sigmask` 一个字段且必被赋值，所谓"sigmask 未初始化"在语义上并不成立。真正能利用的是写入时机：`ufd != -1` 时 `signalfd4` 走更新路径，可对同一块反复写。
- 每次更新都会在 `sighand->signalfd_wqh` 上 `wake_up`；`signalfd_cleanup` 在 `__cleanup_sighand` 里清队列。这条路径与进程退出、`execve` 强耦合，是少数不需要额外对象就能触发的内核侧回调。
- `read` 出来的是 `struct signalfd_siginfo`，固定 128 字节，字段含 `ssi_signo`、`ssi_pid`、`ssi_uid`、`ssi_utime`、`ssi_addr`。seccomp 只放行 `signalfd4` 与 `read` 时，这是唯一能一次拿到 128 字节内核填充结构的读通道。
- `dup` 同一个 sfd 得到两个 fd 共享一个 `signalfd_ctx`，用 `signalfd4(dupfd, ...)` 更新 mask 会同时改掉原 fd 的行为。这个别名关系在 UAF 里很值钱：先关一个 fd 再留一个，对象引用计数与"看起来还活着"的表象脱钩。
- 落点 8 字节意味着它只能撞 kmalloc-8/16 的邻居，或靠 UAF 把 fd 私有数据指向任意地址后当定点写。不要指望它自带溢出，也不要指望它提供任意读。
- `strace -e signalfd4` 会把 mask 参数打成十六进制，与内存实际值对比，是验证上面两条位规则最快的办法；`signalfd` 还必须先让信号真的 pending（常规做法是 `sigprocmask` 屏蔽），否则 `read` 永远 `EAGAIN`。

- `signalfd_ctx` 的释放没有 RCU 保护，`close` 之后立即 `kfree`；所以它比走 `kfree_rcu` 的 `timerfd_ctx` 更适合做"关了马上复用"的精确占位。
- `SFD_NONBLOCK` 只影响 `read` 的行为，不改变对象布局；`signalfd4(-1, ...)` 与 `signalfd4(fd, ...)` 的差别只在"新建还是更新"，两者动的都是同一块 `signalfd_ctx`。

### 5. pidfd：struct pid 的引用、CLONE_PIDFD 与跨进程偷 fd

- `pidfd_open(pid, 0)` 走 `pidfd_create`，最终是 `anon_inode_getfd("[pidfd]", &pidfd_fops, get_pid(pid), O_RDWR|O_CLOEXEC)`：文件私有数据是一个 `struct pid *`，同时把它的 `count` 加一。
- `struct pid` 的形态是 `refcount_t count` + `unsigned int level` + `spinlock_t lock` + `struct hlist_head tasks[PIDTYPE_MAX]` + `numbers[]`。`tasks[]` 里挂的是各 `task_struct` 的反向指针，`numbers[]` 里是 `(nr, ns)` 对。
- `level` 决定 `numbers[]` 的有效长度：宿主机上多为一到两层的 pid namespace，容器里 `level` 可能更高。按错误的 `level` 去读 `numbers[level]` 就是跨 namespace 的越界读。
- 生命周期只有一个出口：`put_pid` 减到 0 → `free_pid` → `kmem_cache_free(pid_cachep)`。`pidfd_release` 是关 fd 时的唯一 `put_pid`，所以"fd 还开着"就等于"`struct pid` 不会被回收"，这是最稳的一条保活。
- `CLONE_PIDFD` 走 `clone3`：`clone_args.flags |= CLONE_PIDFD`，内核在 `clone_args.pidfd` 处回填 fd。它不给任何额外权限，`pidfd_send_signal` 仍按 `kill_pid_info` 判定，所以"拿到 fd 也 kill 不动"是权限问题，不是设计缺陷。
- `pidfd_getfd(pidfd, targetfd, 0)`（5.6+）能把目标进程的 fd 复制到自己进程：先 `ptrace_may_access(task, PTRACE_MODE_ATTACH_REALCREDS)`，再过 `security_file_receive`。`flags` 必须为 0，非 0 直接 `EINVAL`。
- 复制完成后两边各自持一份 `struct file` 引用，关掉原 fd 不影响副本；反过来，目标进程退出也不会把副本带走。这是"偷到 flag fd 之后不再依赖目标存活"的原因。
- `waitid(P_PIDFD, pidfd, &si, WEXITED)` 是 pidfd 最正统的用法：等退出而不占 pid 号，也不怕 pid 复用。在利用里它是"确认 victim 进程已死、内核已完成清理"的同步点。
- `pidfd_open` 对不存在或已被回收的 pid 返回 `ESRCH`，对僵尸进程却能成功（`find_get_pid` 只看 `struct pid` 是否还在），所以它也是"某个 pid 是否仍被引用"的探针。
- 攻击面集中在 `count` 与 `numbers[]`：refcount 被改或被 UAF 换内容后，`pidfd_send_signal` 会解引用 `pid->numbers[pid->level].ns` 与 `nr`，可控即等于任意 pid。但改 refcount 需要一个写 `struct pid` 的原语，pidfd 本身只提供访问点，不提供写点。

- `pidfd_fops` 没有 `read` 也没有 `write`，所以它只能当"引用与信号入口"，不能当数据通道；绕 seccomp 时别指望拿它当读写口。
- `pidfd_open` 内部按 `pid_has_task(pid, PIDTYPE_TGID)` 判定，只接受线程组 leader 的 tid；传非 leader 线程的 tid 直接 `EINVAL`，这是排查"进程明明在却打不开"的第一条。

### 6. 堆风水：fd 表扩容、批量关闭与观测副作用

```c
/* 释放是升序的 → SLUB LIFO：最后 free 的（最大 fd）排在 freelist 头 */
for (int i = 0; i < N; i++) efd[i] = syscall(SYS_eventfd2, 0, 0);
syscall(SYS_close_range, 3, ~0U, 0);       /* 一次批量释放全部 fd */
int victim = syscall(SYS_eventfd2, 0, 0);  /* 拿到的是 efd[N-1] 那一块 */
```

- 每开一个描述符对象至少是两次分配：`struct file`（`filp` 专用 cache）+ 对象本体（kmalloc 或专用 cache）。两者数量比是 1:1，所以 slabinfo 上 `filp` 的增量可以直接当作"开了几个 fd"的计数器。
- `dup(fd)` 只增加 `struct file` 的引用计数，不复制对象本体：dup 一百次 eventfd 会让 `filp` 的 refcount 涨一百，`kmalloc-*` 一个块都不多。这条最常被误当成"喷对象"。
- fd 表扩容走 `alloc_fd` → `expand_fdtable` → `alloc_fdtable(nr)` 的 `kvmalloc_array(nr, sizeof(void*))`：64 槽是 512 字节（kmalloc-512），1024 槽是 8KB（超出 kmalloc，落到 vmalloc 的连续页）。`dup`/`dup2` 把 fd 号顶过当前上限时会触发一次整表重分配，旧表 `kvfree`。
- `close_range(3, ~0U, 0)` 一次释放全部 fd，内核在 `__close_range` 里循环 `filp_close`，是"同一瞬间批量 free"最干净的手段，比用户态循环 `close` 少了每轮的系统调用间隔，喷与放的时序可控性高一个数量级。
- 释放顺序是升序（从低位 fd 到高位 fd）。SLUB 的 LIFO 让最后释放的对象排在 freelist 头，也就是**最大 fd** 那个块会被下一个分配拿走。想让某个对象先被复用，就把它的 fd 号开到最大。
- `O_CLOEXEC` 与 `SFD_CLOEXEC` 让 `execve` 时的 `do_close_on_exec` 做一次隐式批量释放，但它发生在 exec 路径里，失败回滚与时序都不好控，不如显式 `close_range`。
- `/proc/self/fdinfo/<n>` 有真实副作用：`open` 一次会 `seq_open` 分配 `struct seq_file`，再 `seq_buf_alloc` 出一页缓冲，读的过程中还会短暂持 `wqh.lock`（eventfd 读 count 要加锁）。做精确风水时，观测必须全部前置到喷之前。
- `fdinfo` 的通用字段 `pos`、`flags`、`mnt_id`、`ino` 对所有 fd 都有，`ino` 就是匿名 inode 的编号，可当"同一种对象"的指纹，把 `[eventfd]` 与其他 anon_inode 分开。
- `epoll_ctl(EPOLL_CTL_ADD)` 会分配 `epitem`（`eventpoll_epi`）与 `eppoll_entry`（`pwq_cache`），并把 `eppoll_entry->wait` 挂到目标 file 的 poll 队列上——对 eventfd 就是挂进 `wqh`，`wait.func` 指向 `ep_poll_callback`。这是少数能在别人对象里插一个函数指针并保持到显式 DEL 的机制。
- `EPOLL_CTL_DEL` 摘掉 `epitem` 并把 `eppoll_entry` 从等待队列移除，但 `struct file*` 的引用要到 `ep_remove` 末尾才 `fput`，DEL 与 `close` 之间存在一个"file 还活着、对象已摘链"的短暂窗口。
- 顺序建议：先喷 kmalloc 目标对象 → 再用 `epoll_ctl` 挂关系 → 最后 `close_range` 批量清场。反过来会让 `eventpoll`（`kzalloc` 进 kmalloc）和 `seq_file` 插进你辛苦排好的空洞里，把页内偏移全部打乱。

- `expand_fdtable` 之后旧表被 `kvfree`，`fd[]` 的地址变了；依赖数组地址的布局假设要跟着重做，别拿扩容前的观测当结论。
- `CLOSE_RANGE_UNSHARE`（值 2）会先 `unshare_fd` 复制一整张 fd 表再关，等于额外一次 `kmalloc` 加一次全表拷贝；不需要隔离时别带这个 flag，否则释放时机和喷量都对不上。

## 攻击链与解题流程

### Step 1：从 seccomp 白名单反推对象面

**目的**：确定哪几个描述符 syscall 真能用，把"能创建对象"的和"只能操作对象"的分成两组。
**命令**：`seccomp-tools dump ./chall` 取 BPF 并抄号；`strace -f -e trace=eventfd2,timerfd_create,signalfd4,pidfd_open,epoll_create1 ./chall` 看真实调用；`ls -l /proc/self/fd` 数匿名 inode。
**失败分支**：dump 出来是"未知号返回 `ENOSYS`"而非 kill，说明只是伪装黑名单，换 `--format raw` 复核；号表对不上时先确认目标架构，`signalfd4` 在 x86_64 是 282，不是 280。

### Step 2：用 slabinfo 校准每个对象的落点

**目的**：不背尺寸表，直接测出本内核里 `eventfd_ctx`/`timerfd_ctx`/`signalfd_ctx` 各进哪个 cache。
**命令**：循环 `eventfd2(0,0)` 上千次，前后各 `grep -E "kmalloc-(64|128|256|512)" /proc/slabinfo` 求差值；对 `pid`、`eventpoll_epi`、`filp` 三个专用 cache 用 `fork`/`epoll_ctl`/`dup` 做同样的增量。
**失败分支**：`RANDOM_KMALLOC_CACHES` 打开时计数散进 `kmalloc-rnd-*`，要先 `ls /sys/kernel/slab | grep kmalloc` 列全再求和；slabinfo 不可读时退到 bpftrace 统计分配次数。

### Step 3：把对象转成可用的原语

**目的**：在"泄漏、写、触发"三类里，选出这个对象真能给出的那一个，别硬凑。
**命令**：eventfd → 8 字节加减加 `fdinfo` 文本泄漏；timerfd → 改 `tmr.function` 做回调劫持；signalfd → 8 字节定点写；pidfd → `pidfd_getfd` 偷 fd 或打 `struct pid` 的 refcount。
**失败分支**：拿不到任何地址时先别做 UAF，先把 `fdinfo`、`timerfd_gettime`、`poll` 的 `revents` 这几条只读通道跑一遍，把堆地址定下来再回头喷。

### Step 4：堆风水把 victim 排到可控位置

**目的**：让目标块与溢出源相邻，或让释放顺序把 victim 顶到 freelist 头。
**命令**：先开 N 个 eventfd 铺满 slab → `close_range` 或 `dup2` 造洞 → 喷溢出源 → 再开对象占洞；需要整表重分配时把 fd 号顶过 64 触发 `expand_fdtable`。
**失败分支**：空洞被 `seq_file`/`eventpoll` 抢走时，把 `/proc` 观测与 epoll 建表全部前置；`SLAB_FREELIST_RANDOM` 下同页相邻性不保证，改成"整页占满 + 页内偏移撞"。

### Step 5：落到提权或直接读 flag

**目的**：把原语变成 `commit_creds(prepare_kernel_cred(0))`、写 `modprobe_path`，或者干脆复制 flag 进程的 fd。
**命令**：回调劫持走 `tmr.function` 加栈迁移；写原语打 `modprobe_path` 或 `core_pattern`；有 pidfd 且可 ptrace 时直接 `pidfd_getfd` 复制目标 fd 再读。
**失败分支**：`STATIC_USERMODEHELPER` 或 `modprobe_path` 只读时改打 `uevent_helper`；`pidfd_getfd` 被 Yama 拦时回到 `struct pid` 的 refcount 路线，或改用 `SECCOMP_IOCTL_NOTIF_ADDFD` 由 supervisor 注入。

## 常见变体与绕过

- 变体：白名单只给 `eventfd2` 与 `epoll_create1`，没有任何可写的用户 buffer 入口 → 应对：数据面全部走内核自己操作，用 `epoll_ctl(ADD/MOD)` 驱动 `ep_poll_callback`，用 `eventfd` 的 8 字节读做最小回吐，避免任何需要大 buffer 的调用。
- 变体：`signalfd4` 可用但 `rt_sigprocmask` 被拦 → 应对：`signalfd` 要求信号处于 pending，常规做法是先屏蔽；屏蔽不了就只能放弃 signalfd 路线，因为未屏蔽的信号会先按默认动作投递（`SIGUSR1` 直接杀进程）。
- 变体：`timerfd_create` 只给 `CLOCK_REALTIME`，而容器时间被冻结或频繁改动 → 应对：换 `CLOCK_MONOTONIC` 重建；`CLOCK_REALTIME` 下 `moffs` 参与计算，系统时间一跳就可能算出永不触发的定时器。
- 变体：seccomp 用 `SECCOMP_RET_USER_NOTIF` 把 syscall 交给 supervisor → 应对：`SECCOMP_IOCTL_NOTIF_ADDFD` 可以让 supervisor 把自己的 fd 注入目标进程，这是不需要 ptrace 权限的"偷 fd"路径，容器运行时里已大量使用。
- 变体：`clone3` 存在但 `CLONE_PIDFD` 不生效 → 应对：`clone_args.size` 必须等于内核认识的 `sizeof(struct clone_args)`，`set_tid` 加入后结构体变长，尺寸不匹配直接 `EINVAL`；老内核退回 `clone` 再 `pidfd_open`。
- 变体：对象落在 `kmalloc-cg-*` 而非 `kmalloc-*` → 应对：`struct file`、`epitem` 带 `SLAB_ACCOUNT`，开了 cgroup 计费的内核会在 cache 名后加 `-cg`；喷之前先 `ls /sys/kernel/slab | grep -- '-cg'` 确认要数哪一组。
- 变体：只给 `pidfd_open` 不给 `pidfd_getfd` → 应对：单 pidfd 的价值是"稳定持有 `struct pid` 引用"，可用来钉住某个 pid 防回收，或在大规模 fork 时把目标 pid 的引用计数固定在已知值上，给后续 refcount 操作做基准。
- 变体：`/proc` 被 unmount 或挂载时带 `hidepid` → 应对：fdinfo 通道没了，退到 `poll` 的 `revents` 位做 1-bit 泄漏、`timerfd_gettime` 的 `ticks` 做计数器读数，这两条都不依赖 `/proc`。

## 工具与脚本模板

- 识别与探测
    - `seccomp-tools dump ./chall`：把 BPF 反编译成白名单，重点看 `eventfd2(290)`、`signalfd4(282)`、`timerfd_create(283)`、`pidfd_open(434)`、`epoll_create1(291)` 是否放行，以及被拦时返回 `ENOSYS` 还是 `EPERM`。
    - `strace -f -e trace=eventfd2,timerfd_create,signalfd4,pidfd_open,epoll_ctl,close_range ./chall`：看真实调用序列、`initval`、`clockid`、mask 的十六进制与 fd 号分配顺序。
    - `ls -l /proc/<pid>/fd`：数 `anon_inode:[eventfd]`/`[timerfd]`/`[signalfd]`/`[pidfd]` 的条数，确认对象面与保活数量。
- 观测
    - `/proc/<pid>/fdinfo/<n>`：`eventfd-count`/`eventfd-id`/`eventfd-semaphore`、timerfd 的 `clockid`/`ticks`/`it_value`；`awk '/eventfd-count/{print $2}'` 取十六进制计数，先读后喷。
    - `grep -E "^(kmalloc-64|kmalloc-128|kmalloc-256|pid|filp|eventpoll_epi) " /proc/slabinfo`：喷前喷后各一次，差值就是对象数与落点。
    - `pahole -C eventfd_ctx -C timerfd_ctx -C signalfd_ctx vmlinux`：把尺寸、偏移、`tmr.function` 的实际位置钉死，别用本文的估价。
    - `gdb vmlinux` 里 `p *(struct eventfd_ctx*)$rdi`、`p/x ((struct timerfd_ctx*)addr)->tmr.function`：断在 `eventfd_write` 或 `timerfd_tmrproc` 上直接看对象。
- 动态追踪
    - `bpftrace -l 'kprobe:*eventfd*'`：先列可用函数名（`eventfd_alloc`/`eventfd_signal` 在部分版本被内联，名字必须按版本核对），再 `bpftrace -e 'kprobe:eventfd_alloc { @[comm] = count(); }'` 看谁在喷。
    - `bpftrace -e 'kprobe:timerfd_tmrproc { @[cpu] = count(); }'`：确认回调在多 CPU 上并发触发，且处于硬中断上下文（该上下文里不能调用会睡眠的 helper）。
    - `bpftrace -e 'kprobe:__close_range { @ = hist(arg1 - arg0); }'`：量一次批量关闭覆盖多少个 fd，验证 `close_range` 的释放规模与你的喷量是否同量级。
- 脚本骨架
    - pwntools 号表骨架：`context.arch='amd64'; libc.syscall(290, 0, 0)` 建 eventfd、`libc.syscall(282, -1, p64(mask), 8, 0)` 建 signalfd、`libc.syscall(283, 1, 0)` 建 timerfd；`pwnlib.constants` 里缺的号手写补上。
    - 批量清场：`libc.syscall(436, 3, 0xffffffff, 0)`（`close_range` 号 436，flags=0），比循环 `close` 少一个数量级的用户态扰动，释放时刻几乎落在同一条指令流里。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| 开 eventfd 后 `kmalloc-128` 不涨而 `kmalloc-64` 涨 | 该内核没开 lockdep，`eventfd_ctx` 只有 0x30 | 按实测 cache 反推尺寸，别照抄"128" |
| `signalfd4` 写入的 mask 与内存里的值对不上 | `sigdelsetmask` 清了 SIGKILL(bit 8) 与 SIGSTOP(bit 18)，部分版本还取反 | 先 dump 真实存储值，再设计能容忍这两位被清的值 |
| 改完 `tmr.function` 却从不触发 | release 里 `hrtimer_cancel` 等回调结束，`it_value` 为 0 或定时器已过期 | 用周期定时器，或在 close 之前让回调已经进入执行 |
| `pidfd_getfd` 恒返回 `EPERM` | `ptrace_may_access` 未通过，或 Yama 的 `ptrace_scope=1` 只允许父进程 | 让目标成为自己的子进程，或先在目标侧 `prctl(PR_SET_PTRACER)` |
| `epoll_ctl(ADD)` 之后堆排布全乱 | `eventpoll` 本体是 `kzalloc` 进 kmalloc，`seq_file` 同样落在 kmalloc | 把 epoll 与 `/proc` 观测全部前置到 kmalloc 喷之前 |
| `close_range` 后下一个分配拿不到最小 fd 的对象 | 释放是升序，SLUB LIFO 让最大 fd 的块排在 freelist 头 | 按"想复用的对象给最大 fd 号"来规划开 fd 的顺序 |

验证要点：

- 每假设一个尺寸，就用一次 slabinfo 增量交叉验证：`eventfd2` 前后 `kmalloc-*` 增量应为 1、`filp` 增量应为 1，二者对不上说明对象被合并或计费 cache 改名。
- 断在 `eventfd_write` 读 `ctx->count`，先写 `0xfffffffffffffffe` 再写 2，应得 `EINVAL`；这一步能证明边界语义与该内核版本一致。
- 断在 `do_signalfd4` 返回前 dump `ctx->sigmask`，用 `0xffffffffffffffff` 与 `0x0` 两批输入各试一次，确认哪几位被强制改写。
- 用 `bpftrace -l 'kprobe:timerfd_*'` 确认回调符号存在；若被内联，改用 `kprobe:hrtimer_interrupt` 加寄存器判断，别对着不存在的符号空等。
- 每次关掉一个假设就顺手记一次 `slabinfo` 的 active 与 objects 差值，收尾时用它解释"为什么第三次喷没占到洞"。

## 进阶方向

- `eventfd` 与 io_uring 的 `IORING_REGISTER_EVENTFD`：注册后完成事件由内核直接 `eventfd_signal` 加计数，count 的增长节奏完全由内核控制，是把 count 从"用户可控"变成"时序可控"的入口。
- `timerfd_tmrproc` 的栈迁移：rdi 等于 `ctx` 首地址，研究 `xchg rsp` 类 gadget 与 `ctx` 内可控字节的配合，可把一次回调变成完整 ROP。
- `struct pid` 的跨 cache 攻击：`tasks[]` 的反向指针与 `numbers[].ns` 都在解引用路径上，一旦能写 8 字节，`pidfd_send_signal`、`waitid(P_PIDFD)`、`pidfd_getfd` 三条路径都值得逐一过。
- `SECCOMP_RET_USER_NOTIF` 加 `SECCOMP_IOCTL_NOTIF_ADDFD`：supervisor 主动注入 fd 的能力，等价于无需 ptrace 的 `pidfd_getfd`，容器逃逸与沙箱绕过研究里已大量出现。
- `epoll` 的 `EPOLL_CTL_MOD` 与 `EPOLLEXCLUSIVE`：`ep_insert`/`ep_modify` 对 `eppoll_entry` 的复用与重挂，是把等待队列当"可重入链表写"用的少数接口。
- `signalfd` 与 `sighand_struct` 生命周期：`signalfd_cleanup` 在 `__cleanup_sighand` 里被调用，进程退出路径上会 `wake_up` 所有挂着的 fd，可作为"进程退出即触发"的时机源。
- fd 表本身作为目标：`expand_fdtable` 在 1024 槽时给出 8KB 连续页，改 `fdtable->fd[]` 里的一项就是一次"任意 `struct file*` 注入"，配合 `dup2` 的原子替换可做成稳定的 fd 劫持。
- `timerfd` 的 `clockid` 迁移：`CLOCK_BOOTTIME` 会在挂起/恢复时跳变，把定时器到期时刻与系统状态绑定，是"跨容器暂停/恢复仍能触发"的少见原语。

## 参考来源

1. man 2 eventfd：count 语义、`EFD_SEMAPHORE` 与 `EFD_NONBLOCK` 的行为边界。
2. man 2 timerfd_create / timerfd_settime / timerfd_gettime：`clockid` 取值范围与 `itimerspec` 语义。
3. man 2 signalfd：`sizemask` 必须等于 `sizeof(sigset_t)`，以及 SIGKILL/SIGSTOP 的特殊处理。
4. man 2 pidfd_open / pidfd_getfd / pidfd_send_signal 与 man 2 clone3：`CLONE_PIDFD` 与 `clone_args` 的版本差异。
5. Linux 内核源码 fs/eventfd.c、fs/timerfd.c、fs/signalfd.c、fs/eventpoll.c 与 kernel/pid.c：结构体定义、释放路径与回调上下文。
6. man 7 seccomp 与 seccomp_unotify：`SECCOMP_RET_USER_NOTIF`、`SECCOMP_IOCTL_NOTIF_ADDFD` 的协议细节。