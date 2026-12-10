---
title: "CTF Pwn - epoll 与等待队列：epitem 生命周期与嵌套攻击"
categories: ["pwn"]
topics:
  - "eventpoll、epitem、eppoll_entry 三层对象的所有权"
  - "ep_poll_callback 与 ep_remove 的并发窗口"
  - "dup 语义下 file 与 epitem 的错位"
  - "嵌套 epoll 的环检测与递归边界"
  - "epitem UAF 的跨 cache 复用与任意写"
signals:
  - "目标内核 5.10–6.6 且题目附带 fs/eventpoll.c 的补丁"
  - "题目出现 epoll_ctl(EPOLL_CTL_ADD/EPOLL_CTL_MOD) 与 EPOLLEXCLUSIVE"
  - "崩溃栈含 ep_poll_callback、ep_remove 或 ep_unregister_pollwait"
  - "可用系统调用含 eventfd/timerfd/signalfd，且放行 dup 或 clone"
  - "KASAN 报告的 slab 名为 eventpoll_epi 或 eventpoll_pwq，对象 0x80 与 0x60"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - epoll 与等待队列：epitem 生命周期与嵌套攻击

> **适用版本**：Linux 5.10–6.6 主线；`epitem` 与 `eventpoll` 的字段随版本增删，所有偏移以目标 vmlinux 的 pahole 输出为准
> **最后更新**：2026-12-10
> **覆盖**：三层对象的分配与释放路径，`ep_insert` 到 `ep_remove` 的完整生命周期，嵌套 epoll 的环检测与深度保护，`epitem`/`eppoll_entry` UAF 的四类原语
> **参考**：man 2 epoll_ctl、man 2 epoll_wait、内核源码 fs/eventpoll.c 与 include/linux/eventpoll.h、LWN 关于 epoll 实现与可扩展性的文章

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

**信号：题目给了 `fs/eventpoll.c` 的 diff**：先看 hunk 落在 `ep_insert`、`ep_remove`、`ep_poll_callback` 还是 `ep_unregister_pollwait`——漏一次 `list_del` 是 UAF，漏一次 `kmem_cache_free` 是泄露，把 `nwait` 的比较写反则是重复挂/漏摘 waitqueue。只看这一个函数，别急着逆全文件。

**信号：seccomp 同时放行 `epoll_*` 与 `dup`**：`dup` 是"同一个 `struct file` 对应多个 `epitem`"的开关，题目给 `dup` 基本等于把 fd 与 file 的对应关系写在考点上；再叠加 `fork` 或 `SCM_RIGHTS` 就是"额外引用延长生命周期"的变体。

**信号：唤醒源是 `eventfd`/`timerfd`/`signalfd`**：这三者都自带 `wait_queue_head`，且唤醒时机由用户态精确控制（`write`、`timerfd_settime`、`raise`），用来把 `ep_poll_callback` 与 `ep_remove` 的交错做成确定性时序，比靠 `read` 就绪碰运气稳得多。

**判读：崩溃栈的函数名决定打哪个对象**：出现 `ep_poll_callback` 是唤醒路径踩到已释放的 `epitem` 或 `eppoll_entry`；出现 `ep_unregister_pollwait` 说明清理阶段遍历的 `pwqlist` 已坏，优先怀疑 `eppoll_entry`；出现 `ep_free`/`ep_eventpoll_release` 则是 `eventpoll` 本体被提前释放。

**判读：KASAN 报告里的 cache 名**：`eventpoll_epi` 对应 `epitem`（约 0x80），`eventpoll_pwq` 对应 `eppoll_entry`（约 0x60），两者都是 `SLAB_ACCOUNT` 的专用缓存；若报告落在 `kmalloc-128`/`kmalloc-96`，说明目标裁掉了专用缓存，占位与跨 cache 策略都要换。

Triage 决策按序命中即停，别同时铺三条线：

1. 补丁只改一处 → 直接读 hunk，按函数名选对象，跳过整题逆向。
2. 有 `dup` 或 `fork` → 先把同一 file 多 epitem 的计数走通，再谈竞态。
3. 唤醒源可控 → 用 `eventfd` 把回调时机钉死，优先复现 `ep_remove` 与回调的交错。
4. 栈里有 `ep_unregister_pollwait` → 转打 `eppoll_entry`，别在 `epitem` 上耗。
5. 三条都不成立 → 换题或退回通用内核堆路线，别硬凑原语。

## 核心知识点

### 1. 三层对象与内存布局

一个 `epoll_create1` 只产生一个 `struct eventpoll`：`rbr` 是 `rb_root_cached`，键是 `(file, fd)`；`rdllist` 是就绪链表；`ovflist` 是回调重入时的溢出单链；`wq` 供 `epoll_wait` 睡眠，`poll_wait` 供被别人 epoll 监听。每个被监听的 `(file, fd)` 一个 `epitem`，每条目标 waitqueue 一个 `eppoll_entry`，三者的所有权彼此独立，这就是所有错位的根。

```c
struct epitem {                 /* 约 0x80，专用缓存 eventpoll_epi */
    union { struct rb_node rbn; struct rcu_head rcu; };  /* 0x00 */
    struct list_head rdllink;   /* 0x18，就绪链表节点，UAF 后最值钱 */
    struct epitem *next;        /* 0x28，ovflist 的单链指针 */
    struct epoll_filefd ffd;    /* 0x30，{file*, int fd} 打包 */
    int nwait;                  /* 0x3c，挂了几条 waitqueue */
    struct list_head pwqlist;   /* 0x40，串起 eppoll_entry */
    struct eventpoll *ep;       /* 0x50，回调里 list_add 的目标 */
    struct list_head fllink;    /* 0x58，挂进 file->f_ep_links */
    struct epoll_event event;   /* 0x70，events + 8 字节 data */
};
```

- `eppoll_entry` 的 `base` 指回 `epitem`，`whead` 指回目标 waitqueue 头，`wait` 才是真正插进队列的节点，其 `func` 被固定成 `ep_poll_callback`。
- `struct ep_pqueue` 只活在 `ep_insert` 的栈上，把 `poll_table` 与 `epitem` 绑一次，`ep_ptable_queue_proc` 靠 `container_of` 从 `pt` 取回 `epi`；它不进堆，别在 slab 里找它。
- 主线给 `epitem` 与 `eppoll_entry` 建了 `eventpoll_epi`、`eventpoll_pwq` 两个专用缓存，所以"按 kmalloc-128 找块"只对裁剪内核成立；先 `grep eventpoll /proc/slabinfo` 再决定喷点。
- `struct eventpoll` 本体约 0x100 出头，走 `kzalloc` 落 `kmalloc-256` 或 `kmalloc-512`，是"关一个 epoll fd 就还一块"的可控大对象，数量和 fd 数严格一一对应。
- `ffd` 带 `__attribute__((packed))`，`fd` 只占 4 字节，`nwait` 才紧跟着落在 0x3c；若目标内核拿掉了 packed，后面所有偏移整体后移 4 字节，先跑 pahole 再套本文的表。

### 2. 注册路径：从 ep_insert 到 ep_poll_callback

`epoll_ctl(ADD)` 在 `ep->mtx` 下进 `ep_insert`：先 `ep_find(ep, tfile, fd)` 去重（file 指针与 fd 同时相等才算重复），再分配 `epitem`，然后 `ep_item_poll(epi, &epq.pt, 1)`。`ep_item_poll` 下发 `vfs_poll(file, pt)`，也就是 `file->f_op->poll(file, pt)`；驱动在里面调 `poll_wait(file, whead, pt)`，`poll_wait` 再调 `pt->_qproc`，即 `ep_ptable_queue_proc`。

回调本身短得可怜，短到所有竞态都只能在别处解决：

```c
static int ep_poll_callback(wait_queue_entry_t *wait, unsigned mode,
                            int sync, void *key)
{
    struct epitem *epi = ep_item_from_wait(wait);  /* container_of(wait) */
    struct eventpoll *ep = epi->ep;               /* 第一次解引用 epi */
    __poll_t pollflags = key_to_poll(key);
    if (!ep_is_linked(epi))
        list_add_tail_lockless(&epi->rdllink, &ep->rdllist);
    if (pollflags & EPOLLWAKEUP) ep_pm_stay_awake_rcu(epi);  /* ws 解引用 */
    if (pwake) ep_poll_safewake(&ep->poll_wait);
    return 1;
}
```

- `ep_ptable_queue_proc` 为每条 waitqueue 分配一个 `eppoll_entry`，`init_waitqueue_func_entry(&pwq->wait, ep_poll_callback)`，`add_wait_queue(whead, &pwq->wait)`（`EPOLLEXCLUSIVE` 时换 exclusive 版本），再 `list_add_tail` 进 `pwqlist` 并 `nwait++`；一个文件挂三条 waitqueue 就是三个 `eppoll_entry`，这是 `nwait` 的由来。
- 唤醒侧由 `__wake_up_common` 遍历队列，对每个节点调 `curr->func(curr, mode, wake_flags, key)`；`ep_poll_callback` 只做三件事：算 `pollflags`、`list_add_tail_lockless(&epi->rdllink, &ep->rdllist)`、`ep_poll_safewake(&ep->poll_wait)` 唤醒睡在 `epoll_wait` 的人。
- 回调跑在中断/软中断上下文并持 `ep->lock`，不能睡眠也不能分配，所以只插链不清理；`epitem` 在回调里没有任何引用计数保护，释放方只能靠 `ep->mtx` 与 `ep->lock` 双锁把它排空。
- `EPOLLET` 只决定是否重复入队（`ep_is_linked` 为真就不再插）；`EPOLLONESHOT` 在投递后把 `event.events` 清到只剩 `EP_PRIVATE_BITS`，必须 `MOD` 重新武装，回调开头检查该掩码后直接返回。
- `EPOLLEXCLUSIVE` 改的是 waitqueue 节点的排他标志，让同一队列上的多个 epoll 只醒一个；它只能出现在 `ADD`，与 `EPOLLONESHOT` 互斥，`MOD` 里带它返回 `EINVAL`。

### 3. 生命周期：三条所有权链上的七个雷区

- 雷区一：`ep_remove` 与 `ep_poll_callback` 并发。`ep_remove` 拿 `ep->mtx` 后再 `write_lock(&ep->lock)` 摘 `rdllink`，回调只拿 `ep->lock`；临界区能保护"判断 + 入链"的原子性，保护不了"`epi` 已经被归还"这件事——只要释放方在 `ep->lock` 之外完成归还，回调就会往已释放的 `rdllink` 上写。
- `ovflist` 是重入的现场证据：当回调发生在 `ep_scan_ready_list` 已持锁遍历 `rdllist` 期间，新就绪项被插进 `ep->ovflist`（用 `epi->next` 串单链），遍历完再合并；`ovflist` 非空说明 nests 变了。
- 雷区二：`ep_unregister_pollwait` 遍历 `epi->pwqlist`，对每条 `remove_wait_queue(pwq->whead, &pwq->wait)`，最后把 `eppoll_entry` 批量还回 `eventpoll_pwq`。循环条件是 `list_empty(&epi->pwqlist)`，不看 `nwait`；所以 `nwait` 被写坏不会阻止清理，只会让 `ep_ptable_queue_proc` 在下次注册时因 `nwait < 0` 放弃挂队列，留下"登记了但没挂上"的半成品。
- 雷区三：`dup` 之后 file 与 epitem 不再一一对应。epoll 不持有被监听 file 的引用计数，它靠 `file->f_ep_links` 在 `__fput` 的 `eventpoll_release` 里统一清理；`dup` 让 `f_count > 1`，`close` 任何一个副本都不会触发这条路径，而 `EPOLL_CTL_DEL` 按 `(file, fd)` 精确匹配，只能摘掉其中一个 `epitem`。
- 于是标准手法是：`dup` 出 N 个 fd 全部 `ADD` 进同一个 epoll（`ep_find` 允许同 file 不同 fd）→ `close` 掉其中一部分 → 这些项的 `ffd.fd` 已失效、`ffd.file` 仍有效，按 fd 找不到、按 file 却还在，正是补丁最容易漏清理的形态。
- 雷区四：嵌套 epoll 的 `whead` 指向内层 `eventpoll->poll_wait`。外层清理时若内层 `eventpoll` 已被释放，`remove_wait_queue` 就写到已释放的头上；正常顺序由 `__fput` 里"先 `eventpoll_release` 摘消费者、再 `->release` 释放自己"保证，任何额外引用（`SCM_RIGHTS`、`pidfd_getfd`、`dup`）都会把这段顺序拉长成可利用窗口。
- 雷区五：`ep_loop_check` 只在 `ADD` 且目标是 epoll 时做 DFS，命中环返回 `-ELOOP`，访问标记用 `eventpoll->gen` 去重，深度受 `EP_MAX_NESTS`（4）约束；`MOD` 与 `DEL` 不重跑这段检查，所以"深链 + 并发 ADD"比"直接建环"更值得试。
- 还有一条容易被忽略的：`close` 到 `__fput` 之间隔着 task_work，`eventpoll_release` 要等返回用户态才跑；这段窗口里 `epitem` 仍挂在 rbr 上，是很多"明明关了 fd 却还在 fdinfo 里"现象的来源。
- 雷区六：`ep_free` 只对非空 `rdllist` 报 `WARN_ON`，不负责清链表。若释放 `eventpoll` 时仍有项挂在就绪链上，随后任意一次 `ep_poll_callback` 都会往已归还的 `ep->rdllist` 上做 `list_add`，崩溃点看起来在回调，根因却在 `ep_free` 的释放顺序。
- 雷区七：`EPOLL_CTL_DEL` 先 `fdget` 目标 fd，失败直接返回 `-EBADF`，根本走不到 `ep_remove`。所以"用已 close 的 fd 去 DEL"永远是空转，想摘掉那条 `epitem` 只能等最后一次 `fput` 触发批量清理——这也是 dup 题里 `DEL` 看起来"不生效"的原因。
- 锁序背一遍就够：目标 waitqueue 的 `lock` → `ep->lock` → `ep->poll_wait.lock`（`ep_poll_safewake` 里才拿）。`ep->mtx` 在这些自旋锁之外，只负责把 `epoll_ctl` 串行化，所以它挡得住"两个 ctl 并发"，挡不住"ctl 与唤醒并发"。
- `remove_wait_queue` 只摘链、不等回调返回：它和唤醒侧共用队列自旋锁，能保证"要么回调还没进临界区、要么已经挂好 `rdllink`"，真正危险的是回调返回之后、另一个线程把 `eppoll_entry` 还回缓存的那段时间。

### 4. 原语：从 UAF 到任意写与可控调用

- 第一原语是 `eppoll_entry.wait.func`。`__wake_up_common` 对队列上每个节点无条件调 `curr->func(curr, mode, wake_flags, key)`，而 `func` 本该是 `ep_poll_callback`；一旦 `eppoll_entry` 被释放后复用，`func` 就是可控的 8 字节，`rdi` 指向的正是这块受控内存，直接给栈迁移，省掉一次堆地址泄露（KASLR 仍需单独绕）。
- 第二原语是 `epitem->rdllink` 的 unlink。`__ep_remove` 里 `if (ep_is_linked(epi)) list_del_init(&epi->rdllink)`，展开就是 `prev->next = next; next->prev = prev`，两个指针都来自被复用的假 `epitem`，即两次 8 字节写。
- 把 `prev` 设成 `target`、`next` 设成 `value`，就得到 `*target = value`；第二笔写落在 `value + 8`，所以 `value` 必须本身是可写地址（函数指针表、`modprobe_path`、`core_pattern` 一类），不能是任意立即数。
- 第三原语是 `epi->ffd.file`。`ep_item_poll` 无条件下发 `vfs_poll(ffd.file, pt)`，等于 `file->f_op->poll(file, pt)`；`ffd` 是打包结构，`file` 在偏移 0，改起来最省事。SMAP 下要让它指向内核里的假 `struct file`（`msg_msg`、`user_key_payload`、`pipe_buffer->private` 都能承载），因此通常接在泄露之后。
- 第四原语在清理路径：假 `pwq->whead` 可控时，`remove_wait_queue` 会对该头做 `list_del_init` 并 `wake_up`，同样是 unlink 写；好处是**不需要任何唤醒**，一次 `EPOLL_CTL_DEL` 就能触发。
- 复用落点要分两种情况：`epitem` 在 `eventpoll_epi` 专用缓存里，同 cache 只能被另一个 `epitem` 占据；想换成 `msg_msg`/`pipe_buffer`/`tty_struct` 必须做页级跨 cache——把一整页 `epitem` 全部释放还给 buddy，再让目标对象把这页要回来。
- 判断能不能跨：`grep -E "kmalloc-cg|eventpoll" /proc/slabinfo`，存在 `kmalloc-cg-*` 的内核里 accounted 与普通分配分家，页级回收要过 memcg 才能成。
- `nwait` 本身不直接给原语，但它控制注册守卫：写坏后要么"登记了没挂上"，要么"挂上了没登记"，两种都会在 `ep_remove` 时留下没人清理的 `eppoll_entry`，而那正是第一原语的原料。
- 原语优先级排个序：能改 `wait.func` 就先用它（一次唤醒即触发，不需要竞态）；其次是假 `pwq->whead`（一次 `DEL` 即触发）；再次是 `rdllink` 的 unlink（要求对象仍挂在链上）；`ffd.file` 放最后，因为它必须先有内核里的假 `struct file`。
- 还有一个只用于验证的通道：`ep_send_events_proc` 把 `epi->event.data` 原样 `__put_user` 到用户缓冲。假 `epitem` 的 `data` 可控时，`epoll_wait` 就是你往已知用户地址回写 8 字节的确认手段，适合在喷完之后证明"控制权已经到手"，别拿它当稳定泄露。
- `ffd.file` 给的是受控调用而不是受控读：`vfs_poll` 的返回值会被截成 32 位掩码再投递给用户，真正值钱的是那次间接跳转，不是拿回来的几位 `POLL*`。
- 想要直接的内存读写，还是走 `pipe_buffer`/`msg_msg` 那条跨 cache 的线。epoll 在题里的价值是"释放时机可控 + 回调次数无限"，不是它自带 read/write 原语。

### 5. 观测手段

- `/proc/<pid>/fdinfo/<epfd>` 是最便宜的真相来源：每个 `epitem` 一行 `tfd:`，另有 `events:`（十六进制掩码）、`data:`、`pos:`。出现重复 `tfd` 说明同一 fd 被 ADD 多次，`events` 少了 `EPOLLONESHOT` 位说明该项已被投递过。
- slab 侧：`grep -E "eventpoll_epi|eventpoll_pwq" /proc/slabinfo` 看 active 与 total，`slabtop -o | grep eventpoll` 看实时增长；喷 N 个 epoll 加 N 个 ADD，active 涨没涨、一次涨几个，直接告诉你对象落在哪个 cache。
- 动态追踪：`perf probe -a 'ep_poll_callback wait=%di'`、`perf probe -a 'ep_remove epi=%si'`，再 `perf record -e probe:ep_remove`；主线没有 epoll 的 tracepoint，`trace-cmd record -e epoll` 只在带自定义 tracepoint 的内核上成立。
- `bpftrace` 更直接：`kprobe:ep_insert { printf("%lx\n", arg1); }` 打出每个新 `epitem` 的地址，`kprobe:ep_remove { @freed[arg1] = count(); }` 记录释放；两边的地址做差集，就是还没被回收的悬垂项。
- gdb 里读结构：`p *(struct eventpoll*)ep` 看 `rdllist`/`rbr`/`ovflist`，`p ((struct epitem*)epi)->ffd` 看目标 file，`p ((struct eppoll_entry*)$wq)->whead` 看它挂在哪条队列；反推时记住 `rdllink` 在 0x18、`ffd` 在 0x30，但最终以 pahole 为准。
- 崩溃栈要读两段：KASAN 的 "Allocated by" 给出对象出生地，"Freed by" 给出真正的释放函数；两段一对比就知道是"谁先放、谁后碰"，比只盯 faulting 函数有效。
- `/sys/kernel/slab/eventpoll_epi/` 下的 `objects`、`slabs`、`objects_partial` 比 `/proc/slabinfo` 更细；`objects` 除 `slabs` 得到每页对象数，再对照 `objs_per_slab`，就能判断整页是否已经全空、能不能被 buddy 收走。
- `perf probe` 也能挂清理路径：`perf probe -a 'ep_unregister_pollwait epi=%si'`，命中后 `p ((struct epitem*)epi)->pwqlist` 看清理前后的链表状态，比在 `ep_remove` 里下断点更贴近雷区二。
- gdb 里先核对容器关系：`p &((struct epitem*)0)->rdllink` 拿偏移，再用 `container_of` 手算，确认 0x18/0x30/0x70 与目标 vmlinux 一致；断点优先下在 `ep_poll_callback` 入口，`bt` 一眼就能区分中断上下文与进程上下文。
- KASAN 的 cache 名就是第一手线索：`eventpoll_epi` 报错必是 `epitem`，`eventpoll_pwq` 必是 `eppoll_entry`，`kmalloc-256` 起步的报错优先怀疑 `eventpoll` 本体；三类对象的修复方向完全不同，别混着查。

### 6. 常见题型

- 题型一：`dup` + `close` 造半悬垂 `epitem`。特征是 fdinfo 里的 `tfd` 与 `/proc/self/fd` 对不上；解法是 `dup` 铺 N 个 fd、全部 `ADD`、再 `close` 一部分，最后用 `MOD` 把这些项拉回活跃状态。
- 题型二：`EPOLL_CTL_MOD` 竞态。`ep_modify` 在 `ep->mtx` 下改 `event` 并重新 `ep_item_poll`，但"改掩码"与"目标 file 最后一次 `close`"分属两个线程时，`ffd.file` 可能在 `vfs_poll` 前一刻失效；验法是双线程反复 MOD/close，看 KASAN 是否在 `vfs_poll` 里报 UAF。
- 题型三：嵌套 epoll 的环与深度。A 监听 B、B 监听 A 会被 `ep_loop_check` 挡成 `-ELOOP`；但若 DFS 的 `gen` 标记或深度判断被补丁改坏，唤醒时 `ep_scan_ready_list` 会沿嵌套链递归，试卷表现是栈上反复出现 `ep_scan_ready_list` 直到 `stack guard page`。
- 题型四：`epitem` 跨 cache 变 `pipe_buffer` 拿任意读。整页释放后用 `pipe` 的 ring 占回来，`pipe_buffer->page` 就成了可控的 `struct page*`，配合改 `page` 或 `ops` 做 Dirty Pagetable；判断点是 `eventpoll_epi` 的 active 计数一次掉一整页。
- 题型五：`io_uring` 与 epoll 混用。`IORING_OP_EPOLL_CTL` 让 `epoll_ctl` 在 io-wq 里异步执行，与用户态 `epoll_ctl` 并发碰同一个 `epitem`；同时 `io_uring` 自己的 poll 也往目标 waitqueue 挂节点，两条释放路径交叉时就是双释放。是否成立取决于该版本对 `ep->mtx` 的覆盖范围。
- 题型六：`EPOLLEXCLUSIVE` 的语义坑。它只能 `ADD` 且与 `EPOLLONESHOT` 互斥，题目用它做"只醒一个"的同步；若误当 ONESHOT 用，会把本该醒的 epoll 漏掉，表现为 PoC 卡死而不是崩溃，浪费时间。
- 题型七：`eventfd` 当双唤醒信号源。同一个 `eventfd` 同时被两个 epoll 监听，一次 `write` 会走两遍 `ep_poll_callback`；让其中一条的 `epitem` 正在被 `DEL`，这是最干净的"回调 vs 摘链"竞态复现器，比 `timerfd` 好控。
- 题型八：`pidfd`/`signalfd` 当"无写入"唤醒源。对端进程退出或信号投递即可触发回调，用户态一个字节都不用写，时序由内核调度决定；适合做只崩一次的确定性 PoC，也适合在对手进程里制造唤醒。
- 题型九：双 epoll 共享目标。同一个 fd 同时 `ADD` 进两个 epoll，`close` 目标 fd 时 `eventpoll_release_file` 会沿 `file->f_ep_links` 把两条链上的 `epitem` 一起摘；若另一线程正在 `DEL` 其中一个 epoll，`f_ep_links` 与 `rbr` 的遍历就并发，补丁漏掉任一侧都是 UAF。

判断题型只做一件事：先看崩溃点落在哪条所有权链上——`file->f_ep_links`、`ep->rbr`、`ep->rdllist`、`waitqueue->pwqlist`，四条链对应四种完全不同的打法。

## 攻击链与解题流程

### Step 1：定位对象与漏洞类别

**目的**：从补丁和崩溃栈判断打的是 `epitem`、`eppoll_entry` 还是 `eventpoll` 本体，别一上来就写喷子。
**命令**：`grep -n "kmem_cache_alloc\|kmem_cache_free\|list_del\|nwait" fs/eventpoll.c`，再对照 KASAN 的 "Allocated by" 与 "Freed by" 两段栈。
**失败分支**：报告落在 `kmalloc-128` 而不是 `eventpoll_epi`，说明目标裁了专用缓存，复用要按 kmalloc 的规则来，跨 cache 难度也随之变化。

### Step 2：把候选窗口写成可复现时序

**目的**：把"理论上并发"变成"跑一万次能中一次"。
**命令**：`unshare -Ur ./poc -n 10000`，用 `eventfd` 做唤醒源，主线程 `EPOLL_CTL_DEL`，辅线程 `write(eventfd)` 触发回调。
**失败分支**：一次都不崩，先用 `strace -f -e trace=epoll_ctl,epoll_wait,close` 看实际顺序；若 `DEL` 总在 `write` 之后，把 `DEL` 提到 `epoll_wait` 返回的瞬间执行，窗口更窄但更确定。

### Step 3：确认对象真的被释放并可复用

**目的**：验证 UAF 真发生，而不是逻辑错误导致的普通崩溃。
**命令**：`bpftrace -e 'kprobe:ep_remove { @freed[arg1] = count(); }'` 记录释放地址，再用 gdb 读该地址看是否已被改写；同时 `slabtop -o | grep eventpoll` 看 active 是否下降。
**失败分支**：地址一直原样，说明对象还在 `call_rcu` 的宽限期里，加 `usleep` 或推进 grace period 再读。

### Step 4：跨 cache 占位并建立读写

**目的**：把悬垂对象换成内容可控的住户，拿到稳定原语。
**命令**：关掉一整批 epoll fd 释放整页 → 立刻用 `msg_msg` 或 `pipe_buffer` 喷同页 → 用 `epoll_wait` 或 `read` 验证字节是否被改写。
**失败分支**：喷不进去说明页没还给 buddy（同页还有残留对象），用 `/proc/slabinfo` 的 active 确认整页归零后再喷。

### Step 5：从原语到 root

**目的**：把可控调用或 unlink 写变成提权。
**命令**：`wait.func` 换成栈迁移 gadget 后 ROP 到 `commit_creds(prepare_kernel_cred(0))`；或 unlink 写 `modprobe_path`、`core_pattern`。
**失败分支**：SMAP/SMEP 挡住用户页，改走核内 fake `file` 加 `f_op->poll`；KASLR 未泄露时先补一条泄露，别硬猜基址。

## 常见变体与绕过

下面每条都按「变体特征 → 应对」组织，命中就换路线，别在原路上加补丁。

- 只有 epoll 没有 dup：用 `fork` 共享 file table，父子各持一份 fd，`close` 一侧不减少 `f_count`；或者用 `SCM_RIGHTS` 把 fd 传到另一个进程再关。
- 目标文件不调 `poll_wait`：没有 `eppoll_entry` 就没有 `wait.func` 原语，改打 `epitem` 本体或换成 `timerfd`/`signalfd` 这类必然挂队列的源。
- `EPOLLONESHOT` 把项从 `rdllist` 摘掉后不重装：悬垂项不在链表上，`epoll_wait` 走不到它，改用 `MOD` 重新武装或直接让 `ep_remove` 去碰。
- 开了 `SLAB_FREELIST_RANDOM` 与 `CONFIG_MEMCG_KMEM`：同 cache 复用不可靠，必须整页跨 cache；`kmalloc-cg-*` 存在时 accounted 对象与普通对象分家，喷点要跟着换。
- 环检测挡得太死：`-ELOOP` 出现就说明检测有效，改打深链而不是环；长链能把 `EP_MAX_NESTS` 的深度判断逼到边界，比建环更容易触发实现缺陷。
- `EPOLLEXCLUSIVE` 被当成同步原语：它只保证"唤醒一个"，不保证"只处理一次"，与 `EPOLLONESHOT` 同置会直接 `EINVAL`，别在这里浪费时间。
- 内核把 `CONFIG_EPOLL` 裁成只留 `epoll_create`：`epoll_ctl` 直接 `ENOSYS`，换题；用 `grep epoll /proc/kallsyms` 十秒确认。
- `io_uring` 可用时：把 `epoll_ctl` 挪进 io-wq，竞态窗口从用户态转到内核线程，配合 `IORING_SETUP_SQPOLL` 还能把提交也异步化；代价是时序更难观测。

顺序建议：先确认对象面（是否存在 `eppoll_entry`），再确认时序面（能否控制唤醒），最后才挑原语；反过来做，多数时候是在错误的 cache 上喷一整晚。

## 工具与脚本模板

先用下面几条把对象面钉死，再决定要不要写喷子；每条输出都存盘，竞态题的第二次复现往往靠对比第一次的 slab 计数。

- 复现环境
    - `unshare -Ur`：在 user namespace 里跑 PoC，绕开非特权限制，并换一份新的 `user_struct`，把 `max_user_watches` 的已用计数清零
    - `syz-repro`：直接重放 syzkaller 的 crash，`-a` 指定架构、`-repeat` 拉高竞态命中率
    - `pahole`：`pahole -C epitem vmlinux` 打印字段与偏移，别背本文的表
- 观测与埋点
    - `gdb`：`p *(struct eventpoll*)ep` 看 `rdllist`/`rbr`/`ovflist`，`p ((struct epitem*)epi)->ffd` 看目标 file
    - `bpftrace`：`kprobe:ep_insert` 数分配、`kprobe:ep_poll_callback` 打 `epi` 地址，脚本见下
    - `trace-cmd record -e epoll`：仅带自定义 tracepoint 的内核可用，主线换成 `-e probe:ep_poll_callback`（先用 `perf probe -a` 注册）
    - `/proc/slabinfo`：`grep eventpoll` 定位 `eventpoll_epi` 与 `eventpoll_pwq`，用 awk 取 active/total 算增长
    - `/proc/<pid>/fdinfo/<epfd>`：逐行读 `tfd`/`events`/`data`，是唯一免工具的 epitem 清单
- 造时序
    - `eventfd`/`timerfd`：把唤醒时机握在手里，`write` 或 `settime` 与 `EPOLL_CTL_DEL` 交错
    - `strace -f -e trace=epoll_ctl,epoll_wait,close,dup3`：先看清真实调用序，再动手写竞态
    - `sched_setaffinity`：把两条线程钉死在不同 CPU 上，别让调度器把"并发"变成"串行"，竞态命中率有一半靠这个

一段能直接跑的最小埋点，`arg1` 是 `ep_insert(struct eventpoll *ep, struct epitem *epi, ...)` 的第二个参数，两表一减就是还没回收的悬垂项：

```bash
bpftrace -e '
kprobe:ep_insert { @alloc[comm] = count(); printf("epi=%lx\n", arg1); }
kprobe:ep_remove { @freed[arg1] = count(); }
interval:s:5 { print(@alloc); exit(); }'
```

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `epoll_ctl` 返回 `EEXIST` | 同一 `(file, fd)` 已有 `epitem`，`ep_find` 命中 | 改走 `MOD`，或 `dup` 出新 fd 再 `ADD` |
| `epoll_ctl` 返回 `ELOOP` | 目标 epoll 已经（间接）监听当前 epoll | 拆环：先 `DEL` 内层那条边，再按 DAG 顺序重建 |
| `epoll_ctl` 返回 `EINVAL` | `EPOLLEXCLUSIVE` 与 `EPOLLONESHOT` 同置，或 `MOD` 里带 exclusive | 两标志互斥，exclusive 只能出现在 `ADD` |
| 关掉 fd 后 epitem 仍在 fdinfo 里 | `dup` 让 `f_count > 0`，`__fput` 没跑 | 追 `f_count`：所有副本都关掉才会触发清理 |
| `epoll_wait` 返回的 `data` 不对 | `epitem` 已被复用，`event.data` 读到新住户的字节 | 只把"能读回"当控制权验证，别当稳定泄露 |
| 崩溃在 `__wake_up_common` 而非 `ep_poll_callback` | `eppoll_entry` 被释放后 `wait.func` 被改写 | 先查 `eventpoll_pwq` 的 active 计数，再谈 `epitem` |

验证要点：

- 先跑 `pahole -C epitem` 与 `pahole -C eppoll_entry`，把本文的 0x18/0x30/0x70 换成目标值，再看任何与偏移有关的结论。
- `grep -n "EP_MAX_NESTS\|ep_call_nested\|ep_loop_check" fs/eventpoll.c`，确认环检测与深度保护是否完整，再决定要不要打嵌套。
- `bpftrace` 跑一次"喷—放"循环，看 `ep_insert` 与 `ep_remove` 的地址能否一一对应，对不上的那些就是可复用的空洞。
- `cat /proc/sys/fs/epoll/max_user_watches` 算单用户上限，`unshare -Ur` 换新 `user_struct` 重置已用计数，喷量按这个数配。
- 想确认嵌套深度上限，写脚本逐层 `ADD` 内层 epoll，`EP_MAX_NESTS` 之前 `ctl` 一直成功，第一次返回 `-ELOOP` 或失败就是边界，别凭猜。

## 进阶方向

- `epitem` 的引用计数改造：较新版本给 `epitem` 加了 `refs` 与 `gen` 一类字段，UAF 窗口被压缩，先确认目标属于哪一代实现再选原语。
- `EPOLLWAKEUP` 与 `wakeup_source`：`epi->ws` 是另一个会被 UAF 解引用的指针，`ep_pm_stay_awake_rcu` 与 `ep_pm_stay_awake` 的调用点值得单独审。
- `io_uring` 的双路径：`IORING_OP_EPOLL_CTL` 与 `io_poll` 让目标 waitqueue 上同时挂 `eppoll_entry` 与 `io_kiocb` 节点，释放顺序本身就是一道题。
- `pidfd` 与 `signalfd` 的唤醒时机：前者绑 task 生命周期、进程退出即触发，适合做确定性唤醒，替代靠定时器碰运气。
- 整页回收的 memcg 细节：`SLAB_ACCOUNT` 让 `eventpoll_epi` 的页归还依赖 objcg 与 `memory.max`，能否跨成往往卡在这里而不是代码。
- 用 `slub_debug=FZPU` 复现：`F` 抓 double free、`Z` 抓红区越界、`P` 抓 poison，比 KASAN 更接近线上内核，也更适合做远程题的本地校准。
- `rdllist` 的顺序侧信道：`epoll_wait` 的返回顺序泄露插入顺序，可当堆布局的旁路观测，用来判断两项是否落在同一页。
- `epoll` 配 `userfaultfd` 放大窗口：把目标 file 的 `poll` 换成会睡眠的用户态实现，`ep_insert` 里的 `vfs_poll` 会停在缺页上，注册窗口从微秒拉到秒级，是单人调试竞态最省力的手段。

## 参考来源

1. Linux 内核源码 fs/eventpoll.c 与 include/linux/eventpoll.h：`ep_insert`、`ep_poll_callback`、`ep_unregister_pollwait`、`ep_loop_check` 的权威实现
2. man 2 epoll_ctl、man 2 epoll_wait、man 7 epoll：`EPOLLEXCLUSIVE` 与 `EPOLLONESHOT` 的语义边界与错误码
3. Linux 内核文档 Documentation 目录下的 epoll 说明与 sysctl 条目：`max_user_watches` 的计量方式
4. LWN.net 关于 epoll 实现、可扩展性与嵌套唤醒的系列文章：`ovflist` 与 `ep_call_nested` 的设计动机
5. 《Linux Kernel Development》与《Understanding the Linux Kernel》：waitqueue 与 poll 回调的基础语义
6. syzkaller 项目仓库及其文档：`syz-repro`、`syz-execprog` 的用法与崩溃去重流程
