---
title: "CTF Pwn - POSIX 消息队列：mqueue 对象生命周期与优先级堆"
categories: ["pwn"]
topics:
  - "mq_open/mq_send/mq_receive 的对象模型与 syscall 号"
  - "mqueue inode 与 mqueue_filesystem 的 superblock 交互"
  - "msg 优先级堆与 mqueue_insert 的边界"
  - "SIGEV_THREAD 通知与 mq_notify 的竞态"
  - "mqueue 与 user namespace 的 quota/root 校验，以及对象的 UAF 与引用计数观测"
signals:
  - "/dev/mqueue 存在或 mq_open 成功返回非负"
  - "目标导入 mq_notify 且参数含 sigevent 结构"
  - "dmesg 出现 mqueue 相关 KASAN 报告"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - POSIX 消息队列：mqueue 对象生命周期与优先级堆

> **适用版本**：Linux 5.10–6.19 主线 `ipc/mqueue.c`；`mqueue_inode_info` 与 `msg_msg` 的字段随版本增删，所有偏移以目标 vmlinux 的 pahole 输出为准
> **最后更新**：2026-12-10
> **覆盖**：六个 `mq_*` syscall 的对象模型与号段，mqueuefs 的 inode/superblock 生命周期，优先级树 `msg_insert`/`msg_get` 的边界，`SIGEV_THREAD` 的 netlink cookie 与竞态，namespace 配额与 UAF 观测点
> **参考**：man 2 mq_open、man 2 mq_notify、man 7 mqueue、内核源码 `ipc/mqueue.c`、`ipc/msgutil.c`、`include/linux/ipc_namespace.h`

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

**信号：题目给了 `ipc/mqueue.c` 的 diff**：先看 hunk 落在哪个函数——`do_mq_timedsend`（入队与 `node_cache` 预分配）、`do_mq_timedreceive`（`msg_get`）、`do_mq_notify`（cookie 与 `notify_owner`）、`__do_notify`（一次性投递）、`mqueue_evict_inode`（清空队列）。漏一次 `put_pid` 是引用计数泄漏，漏一次 `free_msg` 是 `msg_msg` 泄漏，`mq_curmsgs` 与树不一致则是越界或重复取。

**信号：seccomp 放行 `mq_*` 一组**：`mq_open` 到 `mq_getsetattr` 是连续六个号（x86_64 是 240–245），过滤器里很少只放一半；一旦看到这组被放行，考点基本锁定在队列对象本身。注意 mqueue 的 `file_operations` 没有 `.write`，数据只能走 syscall，`read(2)` 只把状态打印成一行文本。

**信号：`/dev/mqueue` 可写可挂**：`mqueue_fs_type.fs_flags` 带 `FS_USERNS_MOUNT`，在 user namespace 里 `mount -t mqueue` 能自建一份挂载点，`mqueue_init_fs_context` 又会把 `fc->user_ns` 换成 `ipc_ns->user_ns`；能自己 mount 就说明"造队列"这一步不受限，剩下的只有 `RLIMIT_MSGQUEUE` 与队列数配额。

**信号：`mq_notify` 参数里有 `sigevent`**：`SIGEV_THREAD` 模式下 `sigev_signo` 不是信号号而是 netlink fd，用户态必须先 `socket(AF_NETLINK, SOCK_RAW, ...)`；题面出现 `socket` 加 `mq_notify` 的组合，考的就是"通知只能挂一个""空到非空只投一次"这两条约束的时序。

**信号：崩溃栈落在 mqueue 相关符号**：`msg_insert`/`msg_get`/`msg_tree_erase` 说明踩的是树与 `node_cache`；`wq_sleep`/`__pipelined_op`/`MQ_BARRIER` 说明踩的是等待者 task 的生命期；`mqueue_flush_file` 说明踩的是 `close` 摘通知那条路。三种栈对应三套完全不同的补丁面。

**判读：KASAN 报告里的 slab 名决定打哪一层**：`mqueue_inode_cache` 是 `struct mqueue_inode_info` 本体（专用缓存、`SLAB_ACCOUNT`）；`kmalloc-64` 多是 `posix_msg_tree_node`（48 字节）或 `msg_msgseg`；`kmalloc-cg-*` 上是 `msg_msg` 的 0x30 头加正文；`sk_buff` 开头的是 `mq_notify` 的 32 字节 cookie。名字不同，跨 cache 策略就不同。

**判读：题目有没有给 `/dev/mqueue` 目录**：给了说明 mqueuefs 已经挂上、`mq_open` 一定可用；只给了 `mq_open` 但目录不存在，就要自己用 `mknod`/`mount` 造挂载点，或者确认 `/proc/sys/fs/mqueue` 里那五个数是否可读——可读就说明 `CONFIG_POSIX_MQUEUE_SYSCTL` 还在，配额能算得出来。

Triage 决策按序命中即停，别同时铺三条线：

1. 补丁只改一处 → 直接读 hunk，按函数名选对象面，跳过整题逆向。
2. 只有 open/send/receive、没有 notify → 打 `msg_msg` 正文与优先级树，别碰 netlink。
3. 有 `mq_notify` 且能自建 netlink socket → 先做"注册/撤销/close"的时序，再谈 UAF。
4. 能拿 `CAP_SYS_RESOURCE` 或换 user namespace → 先把 `mq_maxmsg`/`mq_msgsize` 顶到 hard 上限，喷量按新尺寸重算。
5. 三条都不成立 → 换题或退回通用内核堆路线，别硬凑原语。

## 核心知识点

### 1. 对象模型：一个队列一个 inode 与六个 syscall 号

一个队列就是 `mqueuefs` 上的一个 inode：`struct mqueue_inode_info` 把 `struct inode vfs_inode` 内嵌在结构体里，`MQUEUE_I(inode)` 用 `container_of` 反推，所以 inode 的生存期就是这块结构的生存期，没有第二个可打的对象。它来自专用 cache `mqueue_inode_cache`（`kmem_cache_create(..., SLAB_HWCACHE_ALIGN|SLAB_ACCOUNT, init_once)`），分配走 `alloc_inode_sb`、释放走 `kmem_cache_free`。

- 同一队列被 open 两次产生两个 `struct file`，但队列状态只有一份：`attr`、`msg_tree`、`e_wait_q[2]` 全在 inode 里，fd 只是入口。
- `mq_attr` 是 `{mq_flags, mq_maxmsg, mq_msgsize, mq_curmsgs, __reserved[4]}`，共 64 字节；`mq_getsetattr`（245）传入的 `mq_flags` 只允许 `O_NONBLOCK` 位、多一位就 `-EINVAL`，读回时 `mq_flags` 里的 `O_NONBLOCK` 会被清掉，`mq_maxmsg`/`mq_msgsize` 创建后只读，`mq_curmsgs` 恒由内核维护。
- `e_wait_q` 是长度 2 的 `ext_wait_queue` 数组，`e_wait_q[SEND]` 与 `e_wait_q[RECV]` 各是一条等待链表，`wait_q` 则是给 `poll` 与 `__do_notify` 末尾 `wake_up` 用的通用队列头——两个方向分开排，是"发送者与接收者不会互相唤醒"的原因。
- 消息本体不是专用结构，而是 SysV 那套 `struct msg_msg`：0x30 字节头（`m_list`/`m_type`/`m_ts`/`next`/`security`）加紧随的正文；正文超过 `DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)` 才用 `msg_msgseg` 续链，分配走 `GFP_KERNEL_ACCOUNT`，所以 mqueue 与 SysV 消息落在同一批 `kmalloc-cg` 块里，这是跨子系统复用的第一落点。
- `mqueue_file_operations` 只有 `.flush`/`.poll`/`.read`/`.llseek`，**没有 `.write`**：往队列 fd 上 `write(2)` 永远失败，`read(2)` 只是 `mqueue_read_file` 把状态打印成一行，别指望用它搬数据。
- `mq_unlink`（241）走的是 dentry 删除，队列不存在报 `-ENOENT`；它删名字不删 inode，已经 open 的 fd 仍能继续收发，直到最后一个引用还清。
- syscall 号必须按架构核对，写死 x86_64 的 240 到 i386 上会打开别的东西：

```c
/* arch/x86/entry/syscalls/syscall_64.tbl */
240 mq_open  241 mq_unlink  242 mq_timedsend  243 mq_timedreceive
244 mq_notify  245 mq_getsetattr
/* i386 277-282，time64 418/419；arm 274-279；mips o32 271-276；n64 230-235 */
/* asm-generic/unistd.h 180-185；x32 的 mq_notify 走 compat_sys_mq_notify = 527 */
```

### 2. mqueue inode 与 mqueue_fill_super 的交互

- `MQUEUE_MAGIC` 是 `0x19800202`；`mqueue_fill_super` 里 `sb->s_iflags |= SB_I_NOEXEC|SB_I_NODEV`、`s_op = &mqueue_super_ops`，根 inode 是 `S_IFDIR|S_ISVTX|S_IRWXUGO`，整棵树挂 `DCACHE_DONTCACHE`，所以队列 dentry 用完即回收。
- superblock 以 `ipc_namespace` 为键：`mqueue_get_tree` 走 `get_tree_nodev(newns)` 或 `get_tree_keyed(fc, mqueue_fill_super, ctx->ipc_ns)`，每个 ipc_ns 恰好一份 sb 并被 `ns->mq_mnt` 持有；`mq_clear_sbinfo` 在 ns 销毁时把 `s_fs_info` 置 NULL，此后任何还活着的挂载都会撞空指针。
- `mqueue_init_fs_context` 把 `fc->user_ns` 换成 `ctx->ipc_ns->user_ns`：挂载的权限判定落在 ipc_ns 的 owner 上，不是 current 的 userns，这条是 userns 题里最容易判错的一句。
- 三个 inode 钩子分工清楚：`mqueue_alloc_inode` 只分配不初始化，`mqueue_free_inode` 直接还 cache，`mqueue_evict_inode` 才是清空点——`while ((msg = msg_get(info))) free_msg(msg);` 之后 `kfree(info->node_cache);`，`node_cache` 全内核只有一个回收点。
- `mqueue` 的目录 inode ops 只有 `lookup`/`create`/`unlink` 三项（`mqueue_create` 再转发到 `mqueue_create_attr`），文件 inode 的 `i_fop` 就是 `mqueue_file_operations`：文件系统这层几乎没有逻辑，全部语义都在 syscall 层。
- `mq_open` 的 fd 由内核强制 `O_CLOEXEC`（`do_mq_open` 里直接 `FD_ADD(O_CLOEXEC, mqueue_file_open(...))`），`mqd_t` 永远不会越过 `execve`；跨进程只能靠 `SCM_RIGHTS` 传 fd，或者在对端重新 `mq_open` 同名队列。
- 文件层的 `.flush` 是 `mqueue_flush_file`：`task_tgid(current) == info->notify_owner` 时才 `remove_notification`，所以 `close` 能顺带撤销通知，但把 fd 传给别的进程再关就撤不掉。
- inode 的 `i_size` 跟踪队列字节数（`qsize`），`/dev/mqueue` 里的 `QSIZE` 正是它；`st_size`、`QSIZE`、`attr.mq_curmsgs` 三个数对不上，说明内存已被写坏。

### 3. 优先级树：msg_insert 与被误称的 mqueue_insert

先把名字摆正：主线里没有 `mqueue_insert` 这个符号，实现叫 `msg_insert`；两代实现也都不是二叉堆——2.6 到 3.4 是"排序数组 + 反向移位"（`struct msg_msg **messages`，插入时 `while (k >= 0 && messages[k]->m_type >= ptr->m_type)` 逐个后移），3.5 起才换成红黑树加每优先级一条链表。"优先级堆"只是按优先级排序的通俗说法，看到三个字先确认目标版本。

```c
struct posix_msg_tree_node {   /* 48 字节，落 kmalloc-64 */
    struct rb_node rb_node;    /* 0x00 */
    struct list_head msg_list; /* 0x18：同优先级消息的 FIFO */
    int priority;              /* 0x28：等于 msg_msg.m_type */
};
/* msg_insert：命中 priority 就尾插；否则先复用 node_cache 再退到
   kmalloc(GFP_ATOMIC)；leaf->priority 赋值后 rb_insert_color 染色 */
info->attr.mq_curmsgs++;  list_add_tail(&msg->m_list, &leaf->msg_list);
```

- 上限在 `do_mq_timedsend` 里卡：`if (u_msg_prio >= MQ_PRIO_MAX) return -EINVAL;`，`MQ_PRIO_MAX` 是 32768，合法值只有 0..32767，`mq_send(..., 32768)` 直接 `-EINVAL`，别去树里找溢出；`msg->m_type` 是 `long` 而 `msg_prio` 是 `unsigned int`，传负数会变成 `0xffffffff` 被同一行挡掉，负数 `m_type` 只能来自伪造的 `msg_msg`，这是"内核里有人改了消息头"的旁证。
- `node_cache` 是锁外预分配的产物：`do_mq_timedsend` 先 `kmalloc(GFP_KERNEL)` 一个叶子塞进去，`msg_insert` 消费不到才走 `GFP_ATOMIC`；队列里最多留一个空闲叶子，48 字节的 `kmalloc-64` 悬垂指针就藏在这儿。
- 删除走 `msg_tree_rightmost`（最大优先级）→ `msg_get`：空树但 `mq_curmsgs` 非零会打 `pr_warn_once("Inconsistency in POSIX message queue, ...")` 并归零计数；叶子链表空而树还挂着，会打 `"empty leaf node but we haven't implemented lazy leaf delete!"` 再 `msg_tree_erase`。dmesg 里出现任一条，先怀疑补丁动了 `mq_curmsgs` 或 `qsize`。
- `pipelined_send` 会把消息直接交给正在 `wq_sleep(RECV)` 的等待者而不入树，`mq_curmsgs` 因此不涨——测树行为必须让接收方缺席；`wq_add` 又按 `walk->task->prio <= current->prio` 插队、`wq_get_first_waiter` 取 `list.prev`，等待者按调度优先级排序而不是 FIFO，实时优先级能把普通线程饿死。

### 4. SIGEV_THREAD：mq_notify 的 netlink cookie 与竞态

`struct sigevent` 固定 64 字节（`SIGEV_MAX_SIZE`）：`sigev_value` 在 0x00、`sigev_signo` 在 0x08、`sigev_notify` 在 0x0c、union 在 0x10（`_pad[12]`）。`mq_notify` 只认 `SIGEV_SIGNAL=0`、`SIGEV_NONE=1`、`SIGEV_THREAD=2`，`SIGEV_THREAD_ID=4` 传进去是 `-EINVAL`。

`SIGEV_THREAD` 下 `sigev_signo` 是 netlink fd：内核 `netlink_getsockbyfd` 取 `struct sock`，`alloc_skb(NOTIFY_COOKIE_LEN=32, GFP_KERNEL)` 后从 `sigev_value.sival_ptr` `copy_from_user` 32 字节当 cookie，`netlink_attachskb` 挂到该 sock 的接收队列——这一整段都发生在 `fd_empty` 与 `f_op` 校验之前。

```c
/* do_mq_notify：校验 sigevent 之后、fd 校验之前就动的三件事 */
alloc_skb(NOTIFY_COOKIE_LEN, GFP_KERNEL);              /* 32 字节 */
copy_from_user(skb->data, sigev_value.sival_ptr, 32);  /* -EFAULT */
sock = netlink_getsockbyfd(sigev_signo);               /* THREAD 模式 */
ret = netlink_attachskb(sock, skb, &timeo, NULL);       /* 1 = retry */
/* 之后才 fd_empty / f_op 校验，再持 info->lock 判 EBUSY */
```

- 加锁后的三种分支：`notification == NULL` 且 `notify_owner == task_tgid(current)` → `remove_notification` 撤销自己；`notify_owner != NULL` → `-EBUSY`（一个队列同时只允许一个通知者）；否则登记 `notify_owner = get_pid(task_tgid(current))`、`notify_user_ns = get_user_ns(current_user_ns())`。竞态面一：`mqueue_flush_file` 比对的是同一句 `task_tgid(current)`，fd 传给别人再 `close` 不会摘通知，队列上仍挂着 `get_pid` 的引用，直到队列销毁。
- `__do_notify` 的门槛是 `notify_owner && attr.mq_curmsgs == 1`，即"空→非空"的一次跳变；投递后立刻 `put_pid`/`put_user_ns` 并把 `notify_owner` 置 NULL，通知一次性，想再收必须重新注册。竞态面二：`SIGEV_SIGNAL` 分支有 `task->self_exec_id == info->notify_self_exec_id` 的检查（防 exec 后误投），`SIGEV_THREAD` 分支没有，exec 前后仍会 `netlink_sendskb`。
- `set_cookie` 只写 `((char *)skb->data)[NOTIFY_COOKIE_LEN - 1]`，即第 32 字节；前 31 字节是用户拷进去的，所以这 32 字节整体可控——`recv` 出来既能当送达凭证，也能当堆喷标记。
- 竞态面三：失败路径必须 `netlink_detachskb(sock, nc)`，它把 `kfree_skb` 与 `sock_put` 成对做完；早期实现里 attach/detach 不对称的写法曾直接构成 `struct sock` 的 UAF，审补丁先看错误分支有没有漏 detach。

### 5. quota、user namespace 与 root 校验

- 三组默认值：`mq_queues_max = DFLT_QUEUESMAX = 256`、`mq_msg_max = DFLT_MSGMAX = 10`、`mq_msgsize_max = DFLT_MSGSIZEMAX = 8192`，`mq_msg_default`/`mq_msgsize_default` 同为 10 与 8192，四个数都挂在 `ipc_namespace` 上而不是进程上。
- 硬上限是 `HARD_MSGMAX = 65536` 与 `HARD_MSGSIZEMAX = 16 MiB`；只有 `capable(CAP_SYS_RESOURCE)` 才能把 `mq_maxmsg`/`mq_msgsize` 顶到硬上限，否则被 `ipc_ns` 的两个 max 卡住，超了报 `-EINVAL` 而不是 `-EPERM`。
- 队列数配额在 `mqueue_create_attr`：`mq_queues_count >= ns->mq_queues_max && !capable(CAP_SYS_RESOURCE)` → `-ENOSPC`；计的是 `ipc_namespace` 的全局数，不是本进程开了几个。
- 内存账在 `mqueue_get_inode`：`mq_treesize = mq_maxmsg * sizeof(struct msg_msg) + min(mq_maxmsg, MQ_PRIO_MAX) * sizeof(struct posix_msg_tree_node)`，`mq_bytes = mq_maxmsg * mq_msgsize + mq_treesize`；加法溢出报 `-EOVERFLOW`，`inc_rlimit_ucounts(ucounts, UCOUNT_RLIMIT_MSGQUEUE, mq_bytes)` 失败报 `-EMFILE`。所以真正的按进程上限只有 `RLIMIT_MSGQUEUE`（默认 819200 字节），一条默认队列就要记约 80 KiB。
- 打开路径的错误码要背准：负 dentry 且不带 `O_CREAT` → `-ENOENT`；已存在再带 `O_CREAT|O_EXCL` → `-EEXIST`；`(oflag & O_ACCMODE) == (O_RDWR|O_WRONLY)`（低两位 `0b11`）→ `-EINVAL`；`u_attr` 不可读 → `-EFAULT`。
- `mq_open` 的名字最终落在 mqueuefs 的 dentry 上，`DCACHE_DONTCACHE` 让它 close 后立刻可回收，但最后一个引用没还时 `O_CREAT|O_EXCL` 仍会 `-EEXIST`——想拿新 inode 必须 `mq_unlink`。
- 由于 `mq_curmsgs`/`qsize` 由内核维护且 `mq_getsetattr` 改不了，`/dev/mqueue` 里 `QSIZE` 与 `NOTIFY_PID` 自相矛盾时只有一个解释：这两个字段已经被写到内存外面去了。

### 6. UAF 与引用计数观测

- `struct mqueue_inode_info` 走专用 cache `mqueue_inode_cache`（`SLAB_HWCACHE_ALIGN|SLAB_ACCOUNT`），同 cache 的住户只有别的队列，想换成 `msg_msg` 只能做页级跨 cache；更划算的是打它内嵌的 `msg_tree` 节点——那是 48 字节的通用 `kmalloc-64`。
- `msg_msg` 与 SysV 共享 `kmalloc-cg`：`DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg)`、`DATALEN_SEG = PAGE_SIZE - sizeof(struct msg_msgseg)`，超出部分挂 `seg` 链；一条消息回收后立刻可被另一条同尺寸消息覆盖，这是最稳的占位。
- 引用计数只有两处：`notify_owner` 的 `get_pid` 与 `notify_user_ns` 的 `get_user_ns`，都在 `__do_notify`/`remove_notification` 里成对 `put`；漏一次就是 `struct pid` 泄漏，能把对应 slab 整页拖住，属于"延迟释放"型原语。
- 等待者侧的生命期由 `MQ_BARRIER` 兜底：`__pipelined_op` 先 `list_del`、再 `get_task_struct`、然后 `smp_store_release(&state, STATE_READY)` 配合 `wake_q_add_safe`，源码注释直接写了这一步就是为了避免 task 的 UaF；补丁把 `get_task_struct` 挪到释放之后，`schedule_hrtimeout_range_clock` 返回前 task 就可能已经退出。
- 阻塞语义也要看穿：`wq_sleep` 用 `schedule_hrtimeout_range_clock(..., CLOCK_REALTIME)`，`signal_pending` 返回 `-ERESTARTSYS`、超时返回 `-ETIMEDOUT`；`-ERESTARTSYS` 是"可被信号打断"，做竞态时正好用来把线程卡在半路。
- 观测一：`/proc/sys/fs/mqueue/` 下五个数（`queues_max`/`msg_max`/`msgsize_max`/`msg_default`/`msgsize_default`）加 `ulimit -q`，喷之前先抄下来，配额往往比漏洞更早挡住 PoC。
- 观测二：`cat /dev/mqueue/<名字>` 打 `QSIZE:%-10lu NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d`，`NOTIFY` 是 `sigev_notify`，`SIGNO` 在 THREAD 模式下显示的是 netlink fd 号而不是 sock 地址。
- 观测三：`grep mqueue /proc/slabinfo` 看 `mqueue_inode_cache` 的 active/total；`bpftrace -e 'kprobe:msg_insert { @[arg1] = count(); }'` 与 `kprobe:msg_get` 的地址差集，就是"还在树里"的消息。
- 观测四：KASAN 的 `Freed by` 落在 `mqueue_evict_inode` 说明整个队列被销毁，落在 `free_msg` 说明只是消息本体，落在 `kmem_cache_free` 且 slab 名是 `mqueue_inode_cache` 则是 inode 结构没了——三种修复方向完全不同。

## 攻击链与解题流程

五步按序推进，前一步没验证过就别进下一步；mqueue 题最常见的翻车不是原语错，而是配额与尺寸假设从一开始就不成立。

### Step 1：确认 syscall 面与对象可达

**目的**：先确认目标放行 `mq_*` 且真能造出队列，再谈后面的对象面，否则一整晚都在写打不出去的原语。
**命令**：`grep -n "CONFIG_POSIX_MQUEUE" /boot/config-$(uname -r)`，再 `strace -f -e trace=mq_open,mq_notify,mq_timedsend,mq_timedreceive ./probe`，最后 `cat /dev/mqueue/*` 看状态行。
**失败分支**：`mq_open` 一直 `-ENOSYS` 说明 `CONFIG_POSIX_MQUEUE` 被裁，换题；`-ENOSPC` 是队列数到顶，先清旧队列或抬 `queues_max`；`-EMFILE` 是 `RLIMIT_MSGQUEUE` 不够，`ulimit -q` 抬到 hard 值再试。

### Step 2：把配额与名字边界打通

**目的**：让 `mq_maxmsg`/`mq_msgsize` 落在预期值上，否则后面所有尺寸假设都是错的。
**命令**：`mq_open(name, O_CREAT|O_RDWR, 0600, &attr)` 且 `attr = {.mq_maxmsg = 10, .mq_msgsize = 8192}`，随后 `mq_getsetattr` 读回 `mq_curmsgs` 验证。
**失败分支**：`-EINVAL` 说明超了 `ipc_ns` 的上限（非 root 默认 10 与 8192），要么降下来要么拿 `CAP_SYS_RESOURCE`；`-EEXIST` 是名字还在，先 `mq_unlink` 再建。

### Step 3：复现优先级树的行为边界

**目的**：确认"同优先级 FIFO、跨优先级取最大"在目标版本成立，并数清 `node_cache` 的复用次数。
**命令**：依次发 `prio=1,5,5,3` 四条，再 `mq_receive` 四次，期望收到 `5,5,3,1`；同时 `bpftrace -e 'kprobe:msg_insert { @c[arg1] = count(); }'` 数叶子分配。
**失败分支**：顺序不对先看 `u_msg_prio` 是否被截断（`unsigned int` 传负数直接 `-EINVAL`）；若 dmesg 出现 "empty leaf node" 告警，说明补丁改坏了 `msg_tree_erase`，转去打这个函数的漏删而不是喷堆。

### Step 4：搭出 mq_notify 的时序

**目的**：把"空→非空只投一次"与"close 摘通知"变成可复现的双线程交错，而不是靠运气。
**命令**：主线程 `mq_notify(fd, {.sigev_notify = SIGEV_THREAD, .sigev_signo = nlfd, .sigev_value.sival_ptr = cookie})`，辅线程 `mq_timedsend` 一条，第三线程 `close(fd)`，循环一万次。
**失败分支**：`-EBUSY` 说明队列上已有通知者（可能是同进程之前注册的），先 `mq_notify(fd, NULL)` 撤销；`recv(nlfd)` 一直收不到 32 字节说明 `__do_notify` 没跑，检查 send 之前 `mq_curmsgs` 是否已非零（必须从空队列开始）。

### Step 5：从 UAF 到 root

**目的**：把悬垂的 `mqueue_inode_info`、`msg_msg` 或 `sk_buff` 换成可控内容，接一条已有的写原语。
**命令**：`mq_unlink` 加 `close` 释放队列 → 立刻用同尺寸 `msg_msg` 喷回去 → 用 `/dev/mqueue` 的 `QSIZE` 字段或 `mq_timedreceive` 读回验证字节。
**失败分支**：喷不进去说明 `mqueue_inode_cache` 是专用 cache（同 cache 只有别的队列），改走页级跨 cache；SMAP 挡住用户页时，把假结构放核内（`msg_msg` 正文或 `pipe_buffer->private`）再接 ROP。

## 常见变体与绕过

下面每条都按「变体特征 → 应对」组织，命中就换路线，别在原路上加补丁。

- 只有 `mq_open`/`mq_send`/`mq_receive`、没有 `mq_notify`：放弃 netlink 面，转打 `msg_msg` 正文与树预留账——`mq_treesize` 里 `min(mq_maxmsg, MQ_PRIO_MAX) * 48` 那段是白算不用的堆布局。
- 有 `mq_notify` 但没 `socket`：`SIGEV_SIGNAL` 下 `sigev_signo` 是信号号、走 `do_send_sig_info`，只有 `SIGEV_THREAD` 才需要 netlink fd，两条路的错误码与检查项不同，别混着写。
- 目标裁掉 `CONFIG_POSIX_MQUEUE` 但保留 SysV：`msg_msg` 结构体与 `kmalloc-cg` 是共用的，只用 SysV 也能覆盖大半堆原语，换子系统不换手法。
- `mq_msgsize` 被压到 `MIN_MSGSIZEMAX = 128`：单条消息只占一个 `kmalloc-cg-128`，喷量与占位都要按小对象重算，别沿用 8192 的经验值。
- 开了 `SLAB_FREELIST_RANDOM`：同 cache 复用不可靠，`node_cache` 那 48 字节也不稳，改等整页回收再做跨 cache。
- userns 里 `mount -t mqueue` 失败：说明 `ipc_ns` 的 owner 不是你，`get_tree_keyed` 这条挂载路走不通，退回用题目自带的 `/dev/mqueue`。
- `CONFIG_POSIX_MQUEUE_SYSCTL` 被关：`/proc/sys/fs/mqueue/*` 不存在，只能靠 `/dev/mqueue` 的文件内容判断状态，别把脚本写成依赖 sysctl。
- 补丁把 `msg_insert` 的 `GFP_ATOMIC` 改成 `GFP_KERNEL`：锁外预分配就没了、`node_cache` 恒空、`-ENOMEM` 分支变成可睡眠点，这是最少见也最容易被忽略的一行。
- 补丁把 `__do_notify` 里 `notify_owner = NULL` 挪到 `netlink_sendskb` 之后：通知变成可重入，同一队列能连投多次，`recv` 端会收到超过 32 字节的重复 cookie，这是最直观的复现特征。
- 题目只给 `mq_getsetattr` 与 `/dev/mqueue` 读权限：没有写面，改打文件读取里的 `snprintf` 与 80 字节栈缓冲，看 `QSIZE` 是否能把宽度撑出界。

顺序建议：先确认对象面（有 inode、有树节点还是有 skb），再确认时序面（能否控制注册与 close 的顺序），最后才挑原语；反过来做，多数时候是在错误的 cache 上喷一整晚。

## 工具与脚本模板

先用下面几条把对象面钉死，再决定要不要写喷子；每条输出都存盘，配额与 slab 计数的对比往往比靠崩溃更早给出答案。

- 复现环境
    - `unshare -Ur -m`：拿到自己的 user 加 mount namespace，`mount -t mqueue none /dev/mqueue` 自建挂载点，同时把 `RLIMIT_MSGQUEUE` 的账本换一份
    - `pahole -C mqueue_inode_info vmlinux`：打印 `lock`/`msg_tree`/`node_cache`/`e_wait_q` 的真实偏移，本文的 0x28 只当索引
    - `pahole -C msg_msg vmlinux`：确认头部仍是 0x30（`security` 字段在部分加固配置下被裁）
    - `pahole -C posix_msg_tree_node vmlinux`：核对 48 字节与 `msg_list` 的 0x18，跨 cache 的尺寸假设全靠这一步
- 观测与埋点
    - `cat /dev/mqueue/<名字>`：`QSIZE`/`NOTIFY`/`SIGNO`/`NOTIFY_PID` 四字段，判断通知是否还挂着
    - `grep mqueue /proc/slabinfo`：`mqueue_inode_cache` 的 active 与 total，配 `slabtop -o` 看实时增长
    - `bpftrace`：`kprobe:msg_insert` 数叶子分配、`kprobe:msg_get` 记取出，骨架见下
    - `dmesg | grep -i mqueue`：两条 `pr_warn_once` 的一致性告警只在这里出现
- 造时序
    - `strace -f -e trace=mq_open,mq_notify,mq_timedsend,close`：先看清真实调用序，再决定把窗口开在哪
    - `sched_setaffinity`：把 send 与 close 钉在不同 CPU，`MQ_BARRIER` 那套 smp 语义才有意义
    - `ulimit -q 1048576`：先把 `RLIMIT_MSGQUEUE` 抬上去，否则喷到一半就 `-EMFILE`，白跑

一段能直接跑的最小埋点，两个 map 的地址差集就是仍挂在树上的消息：

```bash
bpftrace -e '
kprobe:msg_insert { @ins[arg1] = count(); }
kprobe:msg_get    { @pop[arg1] = count(); }
interval:s:5      { print(@ins); print(@pop); exit(); }'
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `mq_send` 返回 `EINVAL` | 优先级 ≥ `MQ_PRIO_MAX`（32768），或长度超了 `mq_msgsize` | 优先级只取 0..32767；长度按创建时的 `mq_msgsize` 算，不是默认 8192 |
| `mq_receive` 返回 `EMSGSIZE` | 接收缓冲小于 `mq_msgsize`，这里的比较方向与 send 相反 | 接收缓冲必须 ≥ 队列的 `mq_msgsize`，别把 `sizeof(buf)` 写小 |
| `mq_open` 返回 `ENOSPC` | `ipc_ns` 的 `mq_queues_count` 到顶且无 `CAP_SYS_RESOURCE` | 清旧队列或抬 `queues_max`，userns 里要看 ipc_ns 的计数而不是自己的 |
| `mq_open` 返回 `EMFILE` | `RLIMIT_MSGQUEUE` 不够，默认只有 819200 字节 | `ulimit -q` 抬到 hard 值；一条默认队列按约 80 KiB 记账 |
| `mq_notify` 返回 `EBUSY` | 队列上已有通知者，且不是你（不是你则无权撤销） | 先 `mq_notify(fd, NULL)` 撤销自己的注册，再重新注册 |
| dmesg 出现 "empty leaf node" | `msg_tree_erase` 与 `mq_curmsgs` 不一致，`node_cache` 也可能被重复放回 | 先打 `msg_get` 的 `try_again` 分支，别急着喷堆 |

验证要点：

- 先跑 `pahole -C mqueue_inode_info` 与 `pahole -C posix_msg_tree_node`，把本文的 0x18/0x28/48 换成目标值，再看任何与偏移有关的结论；结构体带 `spinlock_t`，裁剪内核的锁实现会让整体偏移再变一次。
- `grep -n "MQ_PRIO_MAX\|mq_msg_max\|mq_msgsize_max" ipc/mqueue.c`，确认上限检查与 hard 上限的分支都在，再决定能不能靠超大 `mq_maxmsg` 制造布局。
- 用 `bpftrace` 跑一轮"建队列 → 发 N 条 → 删队列"，看 `msg_insert` 与 `msg_get` 的地址能否一一对应，对不上的那些就是仍挂在树上的空洞。
- `cat /proc/sys/fs/mqueue/*` 与 `ulimit -q` 一起算可用总量，喷量按 `mq_bytes = mq_maxmsg * mq_msgsize + mq_treesize` 反推，别凭经验值。
- 想确认通知是否真的只投一次，在 `__do_notify` 前后各打一个 kprobe，数 `mq_curmsgs == 1` 的命中次数；多投一次就说明补丁动了 `notify_owner` 的置空位置。
- 最后核对 `mqueue_file_operations` 是否真的没有 `.write`，有写面的内核版本不是主线语义，前面所有"只能走 syscall"的结论都要重来。

## 进阶方向

- `SIGEV_THREAD` 的 cookie 生命周期：32 字节 `sk_buff` 在 `recv` 之后才被释放，而 `remove_notification` 里是 `set_cookie(NOTIFY_REMOVED)` 后再 `netlink_sendskb`，两笔写落在同一块 skb 上，值得单独审。
- `notify_self_exec_id` 只保护 `SIGEV_SIGNAL`：把这条不对称与 `execve` 的时间窗结合起来，可以做"通知跨 exec 存活"的测试用例，也能用来验证补丁是否只补了一半。
- `posix_msg_tree_node` 的 `node_cache` 是少见的"内核自己缓存空闲对象"的设计，它把一次 `kmalloc-64` 的 UAF 窗口从微秒拉长到整个队列生命周期，是本题族里最值钱的悬垂指针。
- `pipelined_send`/`pipelined_receive` 让消息可以完全不进树就完成传递，这条快路径掩盖了 `mq_curmsgs` 的变化，做状态机验证时必须先排除它。
- `wq_add` 的调度优先级排序：实时线程可以持续插队，把 `mq_timedreceive` 的等待者饿到超时，这条在只有 `mq_*` 没有其它原语的题里可以当 DoS 交差。
- 页级跨 cache 的 memcg 细节：`mqueue_inode_cache` 与 `msg_msg` 都是 `SLAB_ACCOUNT`，页归还依赖 objcg 与 `memory.max`，能不能跨成通常卡在这里而不是代码本身。
- 用 `slub_debug=FZPU` 复现：`F` 抓 double free、`Z` 抓红区越界、`P` 抓 poison，比 KASAN 更接近线上内核，也方便给远程题做本地校准。
- 把 `msg_msg` 的 `seg` 链当可控读：`m_ts` 被改大后 `store_msg` 会沿链多读，比 mqueue 自带的接口更适合做泄露，两者常常搭配出现。

## 参考来源

1. Linux 内核源码 `ipc/mqueue.c`：`do_mq_open`、`do_mq_timedsend`、`do_mq_timedreceive`、`do_mq_notify`、`__do_notify`、`msg_insert`/`msg_get`/`msg_tree_erase`、`mqueue_evict_inode` 的权威实现
2. Linux 内核源码 `ipc/msgutil.c` 与 `include/linux/msg.h`：`struct msg_msg`、`DATALEN_MSG`/`DATALEN_SEG`、`load_msg`/`store_msg` 的分配与拷贝语义
3. Linux 内核源码 `include/linux/ipc_namespace.h` 与 `ipc/mqueue.c` 的 sysctl 部分：`DFLT_*`、`HARD_*`、`MIN_*` 三组常量的含义与默认值
4. man 2 mq_open、man 2 mq_notify、man 2 mq_timedreceive、man 7 mqueue：`mq_attr`、`sigevent` 与各 errno 的用户态契约
5. 内核 UAPI 头 `include/uapi/linux/mqueue.h` 与 `include/uapi/asm-generic/siginfo.h`：`MQ_PRIO_MAX`、`NOTIFY_COOKIE_LEN`、`SIGEV_*` 的数值定义
6. 各架构 syscall 表（`arch/x86/entry/syscalls`、`arch/arm/tools`、`arch/mips/kernel`、`include/uapi/asm-generic/unistd.h`）：`mq_*` 号段与 time64 变体的来源
