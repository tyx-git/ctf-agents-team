---
title: "CTF Pwn - timerfd/signalfd/eventfd 驱动对象攻击面"
categories: ["pwn"]
topics:
  - "timerfd_ctx 与 hrtimer 回调"
  - "signalfd_ctx 与 sigqueue 缓存"
  - "eventfd_ctx 引用计数"
  - "epoll 关联与竞态"
signals:
  - "目标可调用 timerfd_create/signalfd/eventfd 系统调用"
  - "内核版本 5.x–6.x 且开启了 CONFIG_TIMERFD/CONFIG_SIGNALFD"
  - "崩溃点落在 hrtimer 回调或 sighand_struct 附近"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - timerfd/signalfd/eventfd 驱动对象攻击面

> **适用版本**：Linux 主线 5.4–6.12；`timerfd_ctx`/`eventfd_ctx` 的字段随版本增删，偏移一律以目标 vmlinux 的 pahole 输出为准，`_NSIG` 以目标架构的 `asm/signal.h` 为准
> **最后更新**：2026-12-13
> **覆盖**：`timerfd_ctx` 布局与 `hrtimer` 回调、`timerfd` 释放/poll/read/fdinfo 的竞态面、`signalfd_ctx` 与信号队列、`eventfd_ctx` 引用计数与 epoll 关联、三者共用的"建对象-触发-释放"范式、从 UAF 到控制流劫持的落点与验证
> **参考**：man 2 timerfd_create、man 2 signalfd、man 2 eventfd、内核源码 fs/timerfd.c 与 kernel/signal.c、内核文档 hrtimers 与 KASAN 调试章节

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

- **判读一**：题目放出 `timerfd_create`/`signalfd`/`eventfd` 且同时放行 `epoll_ctl`、`dup`、`fork`，先按"对象生命周期错位"建模，不要去字段溢出里找洞。
- **判读二**：崩溃 `RIP` 落在 `__run_hrtimer`/`hrtimer_interrupt` 软中断路径，且 `dmesg` 的 `BUG: unable to handle page fault` 里 `CR2` 指向 `kmalloc-192` 区间，基本可锁定 `timerfd_ctx` 被释放后回调仍被调度。
- **判读三**：KASAN 报 `slab-use-after-free`，分配栈出现 `do_timerfd_settime` 或 `__x64_sys_timerfd_create`，说明对象不是没释放，而是"释放了还有人在排定时器"。
- **判读四**：崩溃栈里同时出现 `__send_signal`/`complete_signal`/`signalfd_read`，且 KASAN 命中的 cache 是 `sigqueue` 或 `kmalloc-256`，往 `sighand_struct` 与信号队列方向查。
- **判读五**：`dmesg` 出现 `refcount_t: underflow` 或 `refcount_t: saturated`，且调用点是 `eventfd_release`/`eventfd_signal`，说明 `kref` 与 `epoll`/`file` 的持有关系失衡，先数引用再谈喷射。

看到 `CONFIG_TIMERFD=y` 且 `/proc/slabinfo` 里 `kmalloc-192` 的 `active_objs` 只涨不落，说明有 `hrtimer` 仍挂在 CPU 队列上、对象被 RCU 延后回收，下一步查 `/sys/kernel/slab/kmalloc-192/objects` 与 `slabs` 两个计数是否背离。

看到 `read(signalfd)` 恒返回 `-EAGAIN` 而 `/proc/<pid>/status` 的 `SigPnd`/`ShdPnd` 非零，说明 ctx 里的 mask 与 pending 集合不相交或 mask 被写坏，下一步用 `fdinfo` 把 `sigmask` 读回来比对。

看到 `eventfd` 的 `write` 返回 `-EINVAL` 且 `fdinfo` 里 `count` 贴着 `ULLONG_MAX-1`，说明累加已顶到上限而不是参数错误，下一步换 `EFD_SEMAPHORE` 逐 1 递减再测。

看到 `timerfd` 的 `read` 返回 8 字节但内容是堆指针样式，说明 `ctx` 已被同尺寸对象复用、`ticks` 字段落到了指针高 8 字节，下一步用同 cache 的可控对象喷一遍确认可写。

看到 oops 发生在 `__wake_up_common` 而 `RSP` 指向的 `wait_queue_entry` 内容像用户数据，说明 `wqh` 链表节点被伪造，下一步按 `func`/`private` 的完整偏移重喷并核对 `list_head` 的自指关系。

Triage 按序命中即停，别同时铺三条线：

1. 只有 `timerfd` 且崩溃在软中断栈 → 打 `timerfd_ctx`，重点是 `release` 与 `hrtimer_start` 的先后。
2. 只有 `signalfd` 且 `read` 行为异常 → 打 `sigmask` 覆盖与 `sizemask` 错配，别去追 `sigqueue`。
3. 有 `eventfd` 且有 `epoll`/`io_uring`/`aio` → 打 `kref` 与裸指针缓存，先数引用再谈喷射。
4. 三个都在且题目改了 `release` → 优先看 `kfree_rcu` 与 `hrtimer_cancel` 的调用顺序，这是最标准的考点。
5. 三条都不成立 → 退回通用内核堆路线，别硬把这套范式往上套。

## 核心知识点

### 1. `timerfd_ctx` 布局与 `hrtimer` 回调

- 关键字段：`struct hrtimer tmr`、`ktime_t tintv`、`u64 ticks`、`struct wait_queue_head wqh`、`struct rcu_head rcu`、`struct file *file`、`clockid_t clockid`、`enum hrtimer_mode moffs`、`bool might_cancel`。
- 尺寸：64 位内核上主体约 0xa8 字节，常规配置落 `kmalloc-192`；开启调试字段或版本新增成员后会滑到 `kmalloc-256`，喷射前必须读 `object_size`。
- 分配路径：`timerfd_create` → `anon_inode_getfile` 拿匿名 inode 文件 → `kzalloc(sizeof(*ctx), GFP_KERNEL)`，ctx 挂 `file->private_data`，fd 本身不占磁盘也不占 inode 缓存槽。
- flags 语义：`TFD_NONBLOCK`/`TFD_CLOEXEC` 只写 `file->f_flags`，不改变 ctx 布局，别把它们当校验点；真正影响行为的是 `clockid`。
- `timerfd_settime`：`TFD_TIMER_ABSTIME` 让 `it_value` 按绝对时钟解释；`TFD_TIMER_CANCEL_ON_SET` 仅在 `CLOCK_REALTIME`/`CLOCK_REALTIME_ALARM` 下合法，其余时钟传它会直接 `EINVAL`。
- 时间换算：`it_interval` 写进 `ctx->tintv`，`it_value` 非零则 `hrtimer_start(&ctx->tmr, tim, HRTIMER_MODE_ABS/REL)`；`it_value` 为零是"取消"而不是"立即触发"。
- 回调 `timerfd_tmrproc`：硬中断上下文，只做 `ctx->ticks++` 与 `wake_up_locked_poll(&ctx->wqh, EPOLLIN)`，不 `kmalloc`、不睡眠、不取 `mutex`。
- 因此该回调不会在栈上长时间持有对象，攻击面不在"回调里越界写"，而在"回调跑的时候 ctx 已经不是自己的了"。
- 周期语义：`it_interval` 非零时回调里 `hrtimer_forward_now` 重新入队，一次错误的释放会持续被触发，复现率比一次性定时器高得多。
- 另一条加 `ticks` 的路径：时钟被 `settimeofday` 跳变时 `timerfd_clock_was_set` 遍历 `cancel_list`，把 `ctx->moffs` 置 `KTIME_MAX` 并 `ticks++`，这是唯一不在回调里自增的入口。
- `might_cancel` 决定 ctx 是否挂进全局 `cancel_list`；只有带 `TFD_TIMER_CANCEL_ON_SET` 的对象才挂链，所以这条路径只对特定 flag 的题目有效。
- 判读：oops 栈顶是 `__hrtimer_run_queues` → `timerfd_tmrproc`，而 `ctx` 已从 slab 摘除，就是 `release` 与回调的竞态窗口。
- 防御视角：`CONFIG_DEBUG_OBJECTS_TIMERS` 会在 `hrtimer_start` 时检查对象是否仍挂队列，CTF 内核通常关掉它，这正是 UAF 能稳定复现的前提。

### 2. `timerfd_release`、`poll`、`read` 与 fdinfo

- `timerfd_release`：`hrtimer_cancel(&ctx->tmr)` → `kfree_rcu(ctx, rcu)`；`hrtimer_cancel` 会等回调退出，正常路径安全，前提是取消发生在 `hrtimer_start` 之前或回调之内。
- 竞态来源一：线程 A 在 `hrtimer_start` 之前被抢占，线程 B `close(fd)` 走到 `release` 并释放 ctx，A 恢复后对已释放对象调 `hrtimer_start`，直接写坏 `timer->node` 的红黑树指针。
- 竞态来源二：`timerfd_settime` 里 `ctx->tintv` 与 `hrtimer_start` 之间没有对 `release` 的互斥，`file` 的引用计数只在 `fdget` 期间有效，`fdput` 之后的 ctx 裸指针就是悬垂的。
- 生命周期工具：`fork` 后父子共享同一 `struct file`，`release` 只在最后一个引用关闭时触发；`dup` 拉长 `file` 引用链，可以精确选择释放时刻而不改变 ctx 的 `kref`（ctx 本身没有 kref）。
- `kfree_rcu` 意味着真正回到 slab 还要等一个 grace period，KASAN 的 UAF 报告时间点会明显晚于 `close`，别把"还没报"当成"没复现"。
- `timerfd_poll`：`poll_wait(file, &ctx->wqh, wait)` 把 `eppoll_entry` 挂到 `wqh`，`EPOLLIN` 的判据就是 `ctx->ticks != 0`；`epoll_ctl(ADD)` 之后 `wqh` 上必然残留节点。
- `timerfd_read`：一次读 `u64 ticks` 并清零，`count < sizeof(u64)` 返回 `-EINVAL`；`count > 8` 也只拷 8 字节，多出来的用户缓冲区不会被写。
- 清零是 `xchg` 语义：`ticks` 在 `read` 与中断之间的交换没有额外锁，`ctx` 若在 `read` 内被释放，读到的就是复用者的内容。
- fdinfo 路径：`/proc/self/fdinfo/<fd>` 走 `timerfd_show`，输出 `clockid`、`ticks`、`it_value`/`it_interval`；`clockid` 经 `clockid_to_name` 转字符串，越界值打印 `UNKNOWN`，本身不构成泄露。
- 可利用点：只要让复用的同尺寸对象在 `ticks`/`tintv` 字段上留下可识别数据，`fdinfo` 就是一个无特权的读取窗口（前提是题目允许读自身 fdinfo）。
- `read` 返回值恒为 8、内容却像指针，说明 `ctx` 被重用且 `ticks` 偏移正好压在复用对象的前 8 字节。
- 锁语义：`timerfd_settime` 在 `ctx->wqh.lock` 下改 `tintv` 并起定时器，而 `timerfd_release` 不取这把锁、只做 `hrtimer_cancel` + `kfree_rcu`，两者缺少统一的互斥点，这就是竞态的根。
- 第二个窗口：`poll` 注册的 `poll_table_entry` 要等 `poll_freewait` 才摘链，若 `close` 先发生，摘链就是对已释放 `wqh` 的一次写。
- 就绪位只有 `EPOLLIN`：`timerfd` 没有写路径，`EPOLLOUT` 永不置位，在 `epoll` 里等可写是常见的写错点。
- `count` 边界三连测：传 0 返回 `-EINVAL`、传 7 也 `-EINVAL`、传 8 成功；传 4096 也成功但只写 8 字节，用这三个长度就能判断题目动没动这段校验。
- `release` 里还有一步 `cancel_list` 摘链：若 ctx 挂过 `cancel_list`，释放前必须 `list_del_rcu`，漏掉就是"对象已回收但全局链表还指着它"，这是改源码题的常见考点。
- `fdinfo` 的 `it_value` 是"剩余时间"而非设定值，`timerfd_get_remaining` 每次读都重算，两次读数不同不代表被篡改。
- 判读：`epoll_ctl(EPOLL_CTL_DEL)` 之后仍能在 `dmesg` 看到 `timerfd_tmrproc` 访问 `wqh`，说明 `eppoll_entry` 已摘链但 `hrtimer` 还没停，两条路径的清理顺序被题目改了。

### 3. `signalfd_ctx` 与 `sigset_t` 边界

- `struct signalfd_ctx { sigset_t sigmask; }`，x86_64 上 `_NSIG = 64`、`_NSIG_WORDS = 1`，`sigset_t` 只有 8 字节，ctx 落 `kmalloc-16`，不是 `kmalloc-32`。
- `_NSIG` 随架构变化：mips 等架构是 128 位信号集，ctx 变 16 字节、落 `kmalloc-16`/`kmalloc-32`；写题时先 `grep _NSIG` 确认，别套 x86_64 结论。
- `signalfd(fd, mask, sizemask)`：内核只在 `sizemask != _NSIG/8` 时返回 `-EINVAL`，不做"至少 8 字节"的兼容，也不读 `mask` 之外的内容。
- 覆盖语义：`sigmask` 是整体替换而非追加，想"多加一个信号"必须先把旧 mask 读回再或；漏读回会顺手解除先前屏蔽的信号，制造可观测的行为差异。
- 32 位兼容层的经典坑：用户态传 4 字节 `sizemask`，内核按 8 字节读取，栈上后 4 字节的残留会被当成高 32 位信号位，能把 `SIGKILL` 之外的任意信号加进屏蔽集。
- 快路径：`read` 命中 `sighand->sigpending` 里被 mask 覆盖的信号时直接取走并填 `struct signalfd_siginfo`，一次只返回一个信号。
- `struct signalfd_siginfo` 固定 128 字节：`ssi_signo`/`ssi_errno`/`ssi_code`/`ssi_pid`/`ssi_uid` 来自 `siginfo`，`ssi_addr`/`ssi_ptr`/`ssi_int` 是联合体，泄露点通常在 `ssi_addr`。
- `read` 的 `count` 必须 ≥128，否则 `EINVAL`；返回 128 表示成功，返回 `-EAGAIN` 表示当前没有满足 mask 的 pending。
- 生命周期：ctx 在 `signalfd_create` 时分配一次，`close` 释放；信号本体存在 task 的 `pending` 链表里，与 ctx 完全解耦。
- 所以攻击面不在"读 ctx"，而在"信号归属"：`signalfd` 只对调用线程自己的 pending 生效，跨线程投递要靠 `SIGEV_THREAD_ID`、`tgkill` 或 `pthread_kill`。
- ctx 内无指针字段：溢出 `sigmask` 只能改写相邻 slab 对象，不能直接劫持控制流；真正的价值是"改写相邻对象 8 字节"这种小原语。
- `fdinfo` 里 `signalfd_show_fdinfo` 会打印 `sigmask: 0000000000000002` 形式的内容，是读回 ctx 的最省事手段，也是验证 mask 是否被写坏的第一个证据。
- 判读：`read` 返回 `-EAGAIN` 但 `SigPnd` 有位，先比对 `SigBlk` 与 fdinfo 里的 `sigmask`，再看是不是 32 位兼容层把高 32 位写成了垃圾。
- 前提条件常被忽略：`signalfd` 要生效，信号必须先用 `sigprocmask`/`pthread_sigmask` 阻塞；没屏蔽的信号会直接走 handler 或默认动作，`read` 读不到，这是"读不到"的第一种原因。
- `signalfd` 的 `poll` 同样只报 `EPOLLIN`，就绪条件就是 `pending` 与 `sigmask` 有交集，等 `EPOLLOUT` 永远超时。
- 清空语义：读走一个信号只摘一条 `sigqueue`，实时信号可多次排队，必须循环读到 `-EAGAIN` 才算清空。
- 线程归属：`task->pending` 是 per-task 的，`signal->shared_pending` 是线程组共享的；`tgkill`/`SIGEV_THREAD_ID` 投到前者，`kill` 投到后者，同一 mask 的多个 `signalfd` 会争抢共享队列里的同一条信号。

### 4. 信号路径：`__send_signal` 到 `sigqueue`

- 发送链：`sys_kill`/`sys_tgkill`/`sys_tkill` → `do_send_sig_info` → `__send_signal_locked` → `prepare_signal` → `sigqueue_alloc` → `__send_signal` 摘 `sighand->siglock` 后入链。
- `sigqueue_alloc` 从专用缓存 `sigqueue_cachep` 取对象，`struct sigqueue` 里含 `list_head` 与 128 字节 `siginfo_t`，总大小约 0x90，和普通 `kmalloc` 不是一套账。
- 入链：`list_add_tail(&q->list, &pending->list)`；`signalfd_read` 侧用 `list_first_entry` + `list_del_init`，两边都在 `sighand->siglock` 下，正常无竞态。
- 特判一：`SIGKILL`/`SIGSTOP` 走 `sig_kernel_only`，`prepare_signal` 的 `force` 分支只改 task 状态标志，不会把 `sigqueue` 排进普通 pending，因此 `signalfd` 永远读不到它们。
- 特判二：`SIGSTOP` 经 `do_signal_stop` 让整个线程组进 `TASK_STOPPED`，`SIGKILL` 经 `complete_signal` 直接置 `SIGNAL_GROUP_EXIT`，两者都不需要"排队-读取"这一步。
- 这解释了"为什么 `signalfd` 挡不住 `kill`"：它不是漏了某个信号，而是这两类信号根本不经过它处理的队列。
- `sigqueue` 数量受 `RLIMIT_SIGPENDING`（默认通常 1024/用户）约束，超限后 `sigqueue_alloc` 失败并回退为"只置位不排队"，`signalfd` 读到的是 `SI_USER` 的无队列信号。
- `SIGEV_THREAD_ID`：`timer_create`/`mq_notify` 用它把信号精确投递给某个线程，配合 `siginfo` 的 `_sigev_thread` 字段即可跨线程组投递，用来"给工作线程制造一条可读信号"。
- `SA_ONSTACK` + `sigaltstack`：处理函数切到用户提供的栈，`ss_sp` 若指向堆上对象，处理函数里的栈溢出会直接改写堆布局，这是把信号机制接进堆利用的常用跳板。
- `siginfo` 的 `si_code` 决定内容来源：`SI_USER`/`SI_TKILL` 由内核填 `si_pid`/`si_uid`，`SI_QUEUE` 才带用户 `sigval`，只有后者能让用户控制 `sigqueue` 里的部分字节。
- `dequeue_signal` 是 `signalfd` 与 `get_signal` 的公共出口，两者差异只在"填 `siginfo`"还是"填 `signalfd_siginfo`"，所以漏洞常常在共同的待处理链表上，而不在某个具体读取函数里。
- `next_signal` 从位图里取编号最小的待处理信号，因此 `signalfd` 的读取顺序由信号编号决定、不由发送顺序决定；用这一点可以在多信号场景下推出内核的 pending 状态。
- `struct sigqueue` 的布局是 `list_head` + `flags` + 128 字节 `siginfo` + `user`，越界写会先踩 `list` 而不是 `siginfo` 尾部，读 oops 里的 `next`/`prev` 就能判断是哪种越界。
- `force_sig`/`send_sig` 走 `SEND_SIG_PRIV` 路径，不分配 `sigqueue`，`signalfd` 读到的是 `si_code` 为内核值、`si_pid` 为 0 的空壳 `siginfo`；判据是 fd 读得到但 `sigqueue` cache 计数不涨。
- `SIGCONT` 会被 `prepare_signal` 特殊处理：唤醒进程、撤销挂起的 stop 信号，所以 `signalfd` 能读到 `SIGCONT`，却读不到被它顺手清掉的 `SIGSTOP`。
- `sigaltstack` 的 `SS_AUTODISARM` 在进入 handler 时自动 disarm，避免嵌套信号重入同一块栈；看到这个标志说明"每个 handler 只有一次机会"，利用要按单次设计。
- `sighand_struct` 生命周期：`copy_process` 里 `copy_sighand` 在 `CLONE_SIGHAND` 时共享引用，最后一个 task 退出时 `__cleanup_sighand` 释放，越界写常落在这块 `kmalloc-256`。
- 判读：KASAN 报 `slab-out-of-bounds` 且分配栈是 `sigqueue_alloc`，说明写穿了 `siginfo` 的 128 字节，先查调用方是不是把拷贝长度写成了 `_NSIG` 或 `sizeof(sigset_t)`。

### 5. `eventfd_ctx` 引用计数与中断侧唤醒

- 布局：`struct kref kref`、`wait_queue_head_t wqh`、`__u64 count`、`unsigned int flags`、`int id`，64 位下约 0x40 字节，落 `kmalloc-64`。
- 尺寸提醒：它和 `timerfd_ctx` 的 `kmalloc-192` 不是同一个 cache，跨对象类型混淆时必须分别喷射，不能指望"一个喷子通吃"。
- `eventfd(initval, flags)`：`EFD_SEMAPHORE` 让 `read` 每次只减 1 而不是清零，`EFD_NONBLOCK` 让空读返回 `-EAGAIN`，`EFD_CLOEXEC` 只影响 `execve`。
- `initval` 是 `unsigned int`，内核用 `(u64)initval` 存进 `count`，不会因符号扩展越界。
- `count` 上限：`eventfd_write` 在 `ULLONG_MAX - 1 - ctx->count < ucnt` 时返回 `-EINVAL`，所以最大可写 `ULLONG_MAX-1`，`ULLONG_MAX` 是保留哨兵。
- `eventfd_signal`：`count += n`，到顶则饱和并返回 `-EAGAIN`；允许在中断上下文调用，是内核里最常用的"通知用户态"原语。
- 唤醒与 `timerfd` 同构：`wake_up_locked_poll(&ctx->wqh, EPOLLIN)`，`epoll` 在 `wqh` 上挂 `eppoll_entry`，所以两套对象的悬垂模式可以互相套用。
- 引用计数：`eventfd_ctx_fdget`/`eventfd_ctx_fileget` 做 `kref_get`，`eventfd_release` 做 `kref_put(&ctx->kref, eventfd_free_ctx)`，只有归零才 `kfree`。
- 悬垂一：`epoll_ctl(ADD)` 只持有 `struct file` 引用；若调用方把裸 `ctx` 指针缓存进了别处（`io_uring` 注册、`aio` 的完成通知、`vhost` 的 kick 事件），`close` 让 `kref` 归零而缓存仍在使用。
- 悬垂二：`fork` 后子进程继承 fd，`eventfd_release` 要等子进程退出才 `kref_put`，用 `fork` + 定向 `close` 能造出"父进程以为已释放、其实子进程仍持有一份"的错位。
- 悬垂三：`kref_put` 只在 0 时释放，若某条错误路径多调一次 `kref_get` 而不配对的 `put`，就是永久泄漏；反之少一次 `get` 就是提前 UAF，两种表现要在 `slabinfo` 里区分。
- 正确用法对照：驱动侧要长期持有 ctx 必须走 `eventfd_ctx_fileget`（内部 `kref_get`），直接把 `file->private_data` 存下来就是裸指针，`close` 之后必炸。
- `EFD_SEMAPHORE` 的验证价值：每次 `read` 只减 1，可以精确控制 `count` 的下降节奏，用它反推唤醒次数与 `kref` 计数是否一一对应。
- `count` 的读侧：`eventfd_read` 在 `EFD_SEMAPHORE` 下取 1，否则取全部，用 `xchg`/`cmpxchg` 更新并返回 8 字节 `u64`；`count` 为 0 且非阻塞时返回 `-EAGAIN`。
- `poll` 两端都能等：`count > 0` 报 `EPOLLIN`，`count < ULLONG_MAX-1` 报 `EPOLLOUT`，这让 `epoll` 能精确控制唤醒发生的那一刻，比轮询 `read` 稳。
- 天然竞态点：`write` 加、`read` 减，父子进程共享同一 `count` 时会不断重试 `cmpxchg`，用它可以放大中断上下文里 `eventfd_signal` 的重入次数。
- 判读：`refcount_t: underflow`/`saturated` 直接指向 `eventfd_release` 的 `kref_put`，先数 `dup`/`fork`/`epoll`/驱动缓存各持有几个引用再动手。

### 6. 利用与验证：三对象共用的范式

- 共同模式：系统调用建对象 → `epoll`/`read` 触发回调 → `release` 释放；所有可用的漏洞都是这三步的顺序被题目打乱。
- 路线 A（引用计数）：`dup` 两次 + `fork` 一次，让 `file` 的引用数与 ctx 的 `kref` 预期错位，`close` 一个不释放、`close` 两个就悬垂；测法是对释放后的 fd 做 `epoll_ctl`。
- 路线 B（定时器竞态）：循环 `timerfd_settime` + `close`，用 `userfaultfd` 在 `copy_from_user` 处卡住线程，或用 `io_uring` 的固定文件表把 `fdget` 与 `fdput` 的间隔拉长到毫秒级。
- 路线 C（信号队列）：先用 `sigqueue` 把 `sigqueue_cachep` 填满再释放，配合 `fork` 让子进程的 `pending` 指向已释放节点；投递端用 `SIGEV_THREAD_ID` 保证精确。
- 路线 D（跨对象混淆）：`eventfd_ctx`（64）与 `timerfd_ctx`（192）不在同一 cache，但可分别与 `msg_msg`、`pipe_buffer`、`sk_buff`、`tty_struct` 对齐，先量 `object_size` 再挑喷子。
- 检测释放：`/sys/kernel/slab/kmalloc-192/objects` 与 `/proc/slabinfo` 的 `active_objs` 对比，空洞会出现明显阶梯；`kfree_rcu` 的延迟会让阶梯滞后一到两个分配批次。
- 验证可写：释放后立刻用同尺寸对象写入 `0x4141414141414141` 图案，再让 `timerfd_tmrproc` 跑一次，看 `dmesg` 的 `RIP` 是否落在可控值上。
- 提权落点：`wqh` 里的 `spinlock` 与 `list_head` 可伪造 `wait_queue_head` 链表，`timerfd_ctx->file` 可换成伪造的 `struct file`，两条都通向 `__wake_up_common` 的间接调用。
- 落点二：`signalfd` 的小原语（改相邻 8 字节）适合改 `cred` 指针或 `modprobe_path` 这类"差一点就能用"的目标，别硬凑控制流。
- 规避 KASAN 的思路：不要在竞态窗口里 `kfree`，反过来利用 `kfree_rcu` 的 grace period（过期前读写仍合法），或换 `SLAB_TYPESAFE_BY_RCU` 的缓存做对象池。
- 内核 6.x 收紧点：匿名 inode 的 `f_op` 校验与 `anon_inode_getfile` 的 file 类型检查更严，跨对象混淆要先过 `f_op` 一致性，否则 `read`/`poll` 直接 `-EINVAL`。
- 泄露收尾：`msg_msg` 的 `MSG_COPY` 能在不摘链的前提下把消息体读回，把 `ctx` 复用成消息体后，`read(fd)` 与 `MSG_COPY` 互为交叉验证。
- 时间线记录：把 `close`/`settime`/`read` 的时间戳用 `clock_gettime(CLOCK_MONOTONIC)` 打到 `stderr`，复现失败时靠它判断窗口是太窄还是根本没重叠。
- 原语分级：先拿"8 字节任意读"（`read`/`fdinfo`），再拿"有限写"（`settime`/`write`），最后才谈控制流；跳级是复现失败的主因。
- 调试节奏：先用 `userfaultfd` 版本拿到稳定 oops，再逐项换回真实竞态；一次改两个变量会分不清是窗口问题还是喷射问题。
- 判读：`objects` 在 `close` 后不降先别下"没释放"的结论，等 `rcu_barrier` 或起压力线程再读一次，两次差值才说明问题。

## 攻击链与解题流程

整条链固定五步：先证对象可分配，再量尺寸，再制造重叠，再确认可读写，最后换控制流。任何一步拿不到证据就退回上一步，别靠"应该能打"往下推。

### Step 1：确认攻击面与内核配置

**目的**：判定题目到底暴露 timerfd/signalfd/eventfd 中的哪几个，以及哪些选项会影响对象布局与调试行为。
**命令**：`grep -E 'TIMERFD|SIGNALFD|EVENTFD|DEBUG_OBJECTS_TIMERS|KASAN' /boot/config-$(uname -r)`，再 `grep -E 'timerfd_tmrproc|eventfd_signal|signalfd_read' /proc/kallsyms`
**失败分支**：config 被发行版剥离、kallsyms 又只有 `0000000000000000`（`kptr_restrict`）时，改用 `pahole -C timerfd_ctx vmlinux` 与 `strings vmlinux | grep timerfd` 双重确认；两者都空说明该路线不成立。

### Step 2：量对象尺寸并选喷射物

**目的**：拿到 `timerfd_ctx`/`eventfd_ctx`/`signalfd_ctx` 的真实字段偏移与 `object_size`，决定用哪类堆对象占位。
**命令**：`for d in /sys/kernel/slab/kmalloc-*; do echo "$(basename $d) $(cat $d/object_size)"; done | sort -k2 -n`，配合 `pahole -C timerfd_ctx vmlinux`
**失败分支**：`/sys/kernel/slab` 未挂载（容器内常见）时退到 `/proc/slabinfo` 的 `objsize` 列；`pahole` 因无 BTF 失败时改用 `gdb vmlinux -ex 'ptype struct eventfd_ctx'`。

### Step 3：构造释放与回调的重叠

**目的**：让 `release` 与 `timerfd_tmrproc`/`eventfd_signal` 在时间上重叠，把理论 UAF 变成可观测 oops。
**命令**：`taskset -c 0 ./poc --op=settime --delay-us=1 & taskset -c 0 ./poc --op=close --dup=2; wait`，或用 `sched_setaffinity` 把两条线程钉在同一核上抢时间片。
**失败分支**：绑单核后概率仍为 0，说明 `hrtimer_cancel` 的等待把窗口关死了；改绑两核、改 `TFD_TIMER_ABSTIME` 让定时器在 `close` 前一刻到期，或用 `userfaultfd` 卡住 `copy_from_user`。

### Step 4：确认 UAF 可读写并取信息泄露

**目的**：证明释放后的 slab 被新对象复用，且能通过 `read(fd)`/`fdinfo` 读回受控内容。
**命令**：`./poc --spray=msg_msg --pattern=4141414141414141 --size=192 --count=64`，随后 `cat /proc/self/fdinfo/3` 与 `timerfd` 的 `read` 结果对照
**失败分支**：读回全 0 或 `EINVAL`，先补 `sleep 1` 等 `kfree_rcu` 的 grace period，再核对喷射对象的实际尺寸是否等于 `object_size`（差 8 字节就会落到相邻 cache）。

### Step 5：把 UAF 转成控制流或凭据改写

**目的**：用被复用的 `wqh`/`hrtimer` 伪造链表或函数指针，在回调路径拿到 PC 控制，或直接改 `cred`。
**命令**：`./exp --mode=wqh-list --fake-wq=/tmp/wq.bin --target=__wake_up_common`，本地先用 `gdb` 在 `__wake_up_common` 下断核对 `func`/`private` 偏移
**失败分支**：`RIP` 落在 `__wake_up_common` 但 `RSP` 不可控，说明只覆盖了 `wait_queue_entry` 头部；按整结构（`flags`/`private`/`func`/`entry`）重喷，并确认 `entry.next` 与 `entry.prev` 同时指向自身以通过 `list_empty` 检查。

## 常见变体与绕过

- **变体：`timerfd` + `epoll` 双持有**：`epoll_ctl(ADD)` 持 `file` 引用、ctx 自身无 kref，`close` 顺序错位就留下悬垂 `wqh`；判据是 `EPOLL_CTL_DEL` 之后 `dmesg` 仍出现 `timerfd_tmrproc` 访问已释放 `wqh`。
- **变体：`signalfd` 跨线程投递**：`SIGEV_THREAD_ID` 把信号送给工作线程、主线程用 `signalfd` 去读，mask 与 pending 不交会静默漏读；判据是 `read` 恒 `-EAGAIN` 而 `status` 的 `SigPnd` 非零。
- **变体：`eventfd` 与 `io_uring` 注册**：`IORING_REGISTER_EVENTFD` 把 ctx 存进 ring，`close(fd)` 后 ring 仍持裸指针；判据是提交 SQE 后崩溃在 `eventfd_signal`，或返回 `-EBADF` 但 ring 未清理。
- **变体：`eventfd` 与 `aio` 完成通知**：`io_setup` + `eventfd` 做完成事件，`kiocb` 的完成回调在中断里碰 ctx；判据是 `aio_complete` 附近的 UAF 且 `kref` 计数从 1 直接归零。
- **变体：`TFD_TIMER_CANCEL_ON_SET` 与 `cancel_list`**：`settimeofday` 触发 `timerfd_clock_was_set` 遍历 `cancel_list`，若 `release` 已摘链但 RCU 未过就是链上 UAF；判据是崩溃正好落在 `timerfd_clock_was_set`。
- **变体：`sizemask` 传错长度**：`sizeof(int)` 触发 `EINVAL` 只是表面，真正可用的是 32 位兼容层只写 4 字节、内核按 8 字节读的栈残留；判据是 `sigmask` 的高 32 位为可预测的栈数据。
- **变体：`timerfd` 与 `fork`/`vfork` 共享 file**：`vfork` 的 `CLONE_VM` 让父子同地址空间，回收顺序更可控；判据是 `close` 的返回值与 `slabinfo` 的回落不同步。
- **变体：`eventfd` 计数饱和做拒绝服务**：把 `count` 顶到 `ULLONG_MAX-1` 让 `write` 永久 `EINVAL`，用来卡住依赖该 `write` 的 watchdog；判据是 `fdinfo` 的 `count` 贴着上限且 `EPOLLOUT` 恒不置位。

## 工具与脚本模板

先用下面几条把对象面钉死，再决定要不要写喷子；每条输出都存盘，竞态题的第二次复现往往靠对比第一次的 slab 计数。

- 观测面
    - `dmesg -wT`：实时盯 oops，重点取 `RIP`、`CR2`、`BUG:` 后的 slab 名与对象地址。
    - `cat /proc/slabinfo`：看 `kmalloc-64`/`kmalloc-192`/`sigqueue` 的 `active_objs`/`num_objs`，用差值判断释放与复用。
    - `ls /sys/kernel/slab/kmalloc-192/`：读 `object_size`、`objs_per_slab`、`slabs`、`objects`，决定喷射粒度与批次。
    - `pahole -C timerfd_ctx -C eventfd_ctx -C signalfd_ctx vmlinux`：一次拿三个结构体的偏移与总大小，配合 `-F dwarf` 保证准确。
- 调试与埋点
    - `gdb vmlinux`：`b timerfd_tmrproc` / `b eventfd_release`，断下后 `p *(struct timerfd_ctx*)$rdi` 与 `x/32gx` 对照 slab 内容。
    - `crash`/`drgn`：在 vmcore 或活内核上枚举 `timerfd_ctx`，统计 `ticks` 与 `wqh` 是否指向已释放地址。
    - `bpftrace -e 'kprobe:timerfd_release { ... } kretprobe:timerfd_tmrproc { ... }'`：统计 release 与回调的交错次数，先量化窗口再写 PoC。
    - `strace -f -e trace=timerfd_settime,eventfd2,epoll_ctl,close`：把系统调用拉成时间线，定位 `close` 与 `settime` 的真实先后。
- 造时序与复现
    - `taskset -c 0` / `sched_setaffinity`：绑核把竞态从"概率"变成"固定时间片竞争"。
    - `userfaultfd` 辅助线程：在 `copy_from_user` 处制造页错误，把 `fdget` 到 `fdput` 的间隔拉长到毫秒。
    - `mmap` + `madvise(MADV_DONTNEED)`：反复制造缺页，低成本拉长内核态停留时间。
    - 题目自带的 `run.sh`：改 `-smp 2 -cpu kvm64,+smep,+smap` 开双核复现竞态，并保留 `-append oops=panic` 方便抓栈。

```c
static int tfd;
static void *spam(void *a) {                 /* 反复对同一 fd 排定时器 */
    struct itimerspec its = {0};
    its.it_value.tv_nsec = 1;
    while (1) timerfd_settime(tfd, 0, &its, NULL);
}
int main(void) {
    tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    pthread_t th; pthread_create(&th, NULL, spam, NULL);
    usleep(1000); close(tfd);                /* 与 spam 里的 fdget 交错 */
    pause();
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `read` 恒返回 `-EAGAIN` | 定时器未启动，或 `ticks` 已被同一 fd 的另一次 `read` 清零 | 先 `timerfd_settime` 再 `poll`，用 fdinfo 的 `ticks` 确认已置位 |
| KASAN 报 UAF 但复现率极低 | 竞态窗口被 `hrtimer_cancel` 的等待语义收窄 | 绑核、`fork` 拉长引用链、`userfaultfd` 卡住拷贝 |
| `slabinfo` 的 `active_objs` 不回落 | `kfree_rcu` 还在等 grace period，或对象被别的 cache 复用 | 起 RCU 压力线程或 `sleep 1` 后再读，别急着判"没释放" |
| `eventfd` 的 `write` 返回 `-EINVAL` | `count` 累加超过 `ULLONG_MAX-1` 上限 | 改用 `EFD_SEMAPHORE` 逐 1 递减，或先 `read` 清零再写 |
| `signalfd` 读不到 `SIGKILL` | 该信号走 `sig_kernel_only`，不入普通 pending 队列 | 换 `SIGUSR1`/`SIGRTMIN+n` 验证链路，别在 kill 上耗 |
| 崩溃在 `__wake_up_common` 却不可控 | 只覆盖了 `wait_queue_entry` 的头 8 字节 | 按 `flags`/`private`/`func`/`entry` 的完整布局重喷 |

- 验证：`/proc/self/fdinfo/<fd>` 里 `ticks` 在每次 `read` 后归零、`it_value` 随 `settime` 变化，确认读路径与定时器状态一致。
- 验证：`close` 后立刻 `epoll_ctl(ADD)` 返回 `EBADF`，且 `dmesg` 无新 oops，确认这次释放没有留下悬垂节点。
- 验证：两次 `fork` 加三次 `close` 之后 `slabinfo` 的 `active_objs` 与手算引用计数一致，确认所有权模型没算错。
- 验证：在开了 `CONFIG_DEBUG_OBJECTS_TIMERS` 的内核上 `hrtimer_start` 报 `ODEBUG: active object`，确认定时器确实未取消，这就是可打的窗口。
- 验证：同样 PoC 在 `CONFIG_KASAN` 关闭的内核上只崩不报，说明结论依赖检测而非运气，回报时把两个内核的结果都写上。

## 进阶方向

- 深挖 `timerfd_clock_was_set` 与 `release` 的 `cancel_list` 摘链顺序，确认是否存在"已摘链但仍被遍历"的 RCU 窗口。
- 研究 `io_uring` 的 `IORING_OP_TIMEOUT` 与 `timerfd` 是否复用同一 `hrtimer` 缓存，找可替换的到期时序。
- 对照 `pidfd` 与 `signalfd` 对 `struct pid` 的引用，判断跨 pid namespace 投递是否绕过 `sighand` 检查。
- 分析 `eventfd_ctx` 在 `vhost`/`kvm` 里的裸指针缓存，找未配 `kref_get` 的注册点。
- 用 `drgn` 在活内核上枚举 `timerfd_ctx`，统计 `ticks` 分布，验证 fdinfo 泄露的可利用性。
- 研究 `SLAB_TYPESAFE_BY_RCU` 的 `file` 缓存与匿名 inode 复用，判断能否绕过 6.x 的 `f_op` 校验。
- 对比 arm64 与 mips 的 `_NSIG` 差异，构造 `sizemask` 长度错配导致的栈越界。
- 把三个对象的 `wqh` 统一建模成"可伪造链表节点"，写一个通用的 `wait_queue_entry` 喷子模板复用到其他子系统。

## 参考来源

- Linux 内核源码 `fs/timerfd.c`、`fs/signalfd.c`、`fs/eventfd.c` 的实现与注释
- Linux 内核源码 `kernel/signal.c` 中 `__send_signal_locked`、`sigqueue_alloc`、`dequeue_signal`
- Linux man-pages 的 `timerfd_create(2)`、`signalfd(2)`、`eventfd(2)` 手册页
- Linux 内核文档 `Documentation/timers/hrtimers.rst` 与 `Documentation/dev-tools/kasan.rst`
- Linux 内核文档 `Documentation/core-api/refcount-vs-atomic.rst`
- syzkaller 的 `syz-repro`/`syz-execprog` 用法说明与竞态复现经验
