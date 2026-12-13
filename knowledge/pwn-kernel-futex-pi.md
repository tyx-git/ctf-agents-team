---
title: "CTF Pwn - futex 与优先级继承：等待队列、robust list 与 PI 链"
categories: ["pwn"]
topics:
  - "futex 的 hash bucket、等待队列与 futex_q 生命周期"
  - "robust futex 的 list_op 与 PI 状态机"
  - "PI 链（rt_mutex）与 deadlock 检测的对象关系"
  - "futex_waitv/requeue 的拷贝与长度校验"
signals:
  - "目标调用 futex(0xca11ab1e, FUTEX_WAIT_PRIVATE, ...) 或 /proc/<pid>/status 显示 robust_list 相关字段"
  - "内核版本 5.15–6.6 且 dmesg 里出现 futex 相关 WARN，或 slabinfo 有 futex_q/futex_pi_state"
  - "程序用 pthread_mutex 的 PTHREAD_PRIO_INHERIT 属性，或 FUTEX_LOCK_PI=6/FUTEX_WAIT_REQUEUE_PI=11 出现在 strace"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - futex 与优先级继承：等待队列、robust list 与 PI 链

> **适用版本**：Linux 5.4–6.6（`kernel/futex/` 拆分布局），glibc 2.34 以上的 nptl 低层锁实现
> **最后更新**：2026-12-10
> **覆盖**：hash bucket 与等待队列、futex_key 与地址域、robust list 退出处理、PI 链与死锁检测、waitv 与 requeue 的长度校验、利用原语与竞态条件
> **参考**：futex(2)、futex(7)、Linux 内核 futex 文档、rt-mutex 设计说明、glibc nptl 实现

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

四条判读先过一遍，任何一条成立就把时间压到 futex 面上：

- 进程侧：无 I/O 时 `voluntary_ctxt_switches` 暴涨，`strace -f` 出现成对 `FUTEX_WAIT`/`FUTEX_WAKE`，说明瓶颈在用户态锁而不是系统调用本身。
- 内核侧：`dmesg` 有 futex 相关 WARN，或 `slabinfo` 里 `futex_q`、`futex_pi_state` 的 active_objs 只增不减。
- 版本侧：5.15–6.6 的 `futex_waitv` 与 requeue 改动集中在 `kernel/futex/waitwake.c`，先确认发行版是否 backport 了上游修复。
- 利用侧：二进制里出现 `0xca11ab1e` 这类哨兵值，通常是题目有意给出的“用户可控 futex word”地址。

信号到动作的对照：

- 看到目标调用 `futex(0xca11ab1e, FUTEX_WAIT_PRIVATE, ...)`，说明题目主动暴露了一个 futex word，下一步查它落在堆、栈还是全局数据段，以及等待窗口内谁有权写它。
- 看到 `/proc/<pid>/status` 的 `SigBlk` 被清空且线程名前缀是 `pi-`，说明启用了 `PTHREAD_PRIO_INHERIT`，下一步读 `/proc/<pid>/task/*/status` 的 `TracerPid` 与调度策略。
- 看到 `strace` 里 `FUTEX_LOCK_PI`(6) 与 `FUTEX_WAIT_REQUEUE_PI`(11) 成对出现，说明对象走 PI 路径，下一步确认 `pi_state` 里的 owner 能否被用户态数据影响。
- 看到 `slabinfo` 的 `futex_q` 与线程数线性增长且不回落，说明等待队列没清理，下一步查 `futex_waitv` 提前返回的分支有没有出链。

判定优先级：栈上 `futex_q` 优先找竞态 UAF；堆上 `pi_state` 优先找引用计数错误；纯 PI 链优先做死锁 DoS 或链深放大。

## 核心知识点

### 1. 基础结构：hash bucket、futex_q 与唤醒上限

futex 的全部状态挂在 `struct futex_hash_bucket` 上：每个 bucket 只有一把 `spinlock_t lock` 和一个 `struct plist_head chain`，同 key 的等待者按优先级挂在 chain 上，bucket 数组按 CPU 数静态分配，因此同一 word 的竞争最终变成同一把 spinlock 的竞争。

`struct futex_q` 是等待者登记项：

```c
struct futex_q {
    struct plist_node list;   /* 入链位置，普通等待退化 FIFO */
    struct task_struct *task; /* 等待线程，唤醒时 try_to_wake_up */
    spinlock_t *lock_ptr;     /* 当前 bucket 锁，跨桶 requeue 用 */
    union futex_key key;      /* 哈希 + 二次比对键 */
    struct rt_mutex_waiter *rt_waiter; /* 仅 PI 等待非空 */
    union futex_key *requeue_pi_key;   /* 仅 WAIT_REQUEUE_PI */
};
```

- `list` 是 plist 节点，普通 `FUTEX_WAIT` 走 FIFO 语义，只有 `FUTEX_LOCK_PI` 才真正按优先级排序。
- `rt_waiter` 是 rt_mutex 与 futex 之间唯一的连接指针，释放时机错了就是悬垂指针。
- `requeue_pi_key` 由 requeue 端逐字段比对，不相等直接拒绝迁移，所以伪造它属于纯用户态可控面。

入队路径是 `futex_wait_queue_me`：`futex_wait_setup` 里先 `get_futex_key` 算 key、取 bucket、再校验 `uaddr` 仍等于 `val`，随后 `futex_q` 入链、置 `TASK_INTERRUPTIBLE` 并 `schedule()`。超时由 hrtimer 兜底，`FUTEX_CLOCK_REALTIME` 与单调时钟走不同的绝对时间换算。

`futex_wake` 的 `nr_wake` 上限是 `INT_MAX`，传 `INT_MAX` 是“唤醒全部”的惯用写法；实际最多唤醒该 bucket 链上的全部等待者，超出部分静默忽略、不返回错误，因此不能用返回值判断有没有遗漏。

### 2. key 与地址：both.word/both.ptr、PRIVATE_FLAG 与跨 mm

`union futex_key` 同时提供三种视图：`shared` 是 `{i_seq, pgoff, offset}`，`private` 是 `{mm, address, offset}`，`both` 把前若干字节重解释成 `u64 ptr` 与 `u32 word`。

bucket 哈希只取 `both.word`，而 `match_futex` 比对整个 union，所以“哈希相同但 key 不同”是正常现象，链上二次比较才是正确性来源。

`FUTEX_PRIVATE_FLAG = 128`（0x80）只改 key 的构造方式，不改调用语义：置位时私钥由 `current->mm` 与页对齐地址生成，完全不涉及文件对象；不置位时走共享路径，`get_futex_key` 先 `get_user_pages_fast` 把页钉住，再从 `vma->vm_file` 取 inode 与 `pgoff`。

- 被钉住的页让 key 在“unmap 与 requeue 并发”的窗口里仍然有效，这也是共享 futex 比私钥更容易留下引用泄漏的原因。
- 私钥把 mm 写进 key，使 `futex_exit_recursive` 在 `do_exit` 时只清理本 mm 的 PI 状态，不会误伤其他进程的共享对象。
- 引用计数由 `get_futex_key_refs`/`put_futex_key` 成对维护，泄漏时表现为 `mm_users` 或临时文件引用只增不减。
- fork 之后父子共享同一个 word，但私钥按 mm 不同而不同，于是 `FUTEX_WAIT_PRIVATE` 在两端各睡各的，这是“明明有人 wake 却不醒”的头号误判来源。
- 私钥与非私钥的 key 不相等，`futex_requeue` 跨两者直接失败，不会做任何隐式转换。

`uaddr` 未按 4 字节对齐或不可访问时，`get_futex_key` 直接返回 `-EFAULT`/`-EINVAL`，请求在入队前就被拒掉，不会产生任何残留节点。

- 共享 futex 的 `i_seq` 是 inode 序列号，用来防止 inode 回收复用造成的 ABA：同一个 inode 号被复用后 `i_seq` 一定不同。
- `both.ptr` 在 64 位上承载 mm 指针（共享视图下是前两个字段拼出的值），调试时打印它就能看出请求命中了哪个 mm。
- `FUTEX_WAIT_PRIVATE` 与 `FUTEX_PRIVATE_FLAG` 是同一个常量的两种写法，源码混用不影响行为，但对着反汇编比对时很容易看漏。
- 页被 `mremap` 移走后 key 里的 `address` 仍指向旧页框，wake 端按新地址计算只会得到另一个 key，表现为“唤醒丢失”。
- `get_futex_key` 在 `strace` 里没有任何可见输出，定位失败只能靠 `-EFAULT` 与 `/proc/<pid>/maps` 交叉比对。

调试时把 key 的三个字打出来最省事：`both.ptr` 与 `both.word` 一旦在两次调用间变化，说明页被重映射，原等待者已经挂在错误的 bucket 上。

### 3. robust list：退出遍历与 owner_died 位

robust list 是给“持锁线程突然死亡”准备的兜底机制，入口是 `set_robust_list`，长度必须等于 `sizeof(struct robust_list_head)`，否则 `-EINVAL`。

`head` 指向链表首项，`futex_offset` 是“链表节点地址到 futex word”的偏移，`list_op_pending` 记录正在执行 unlock、尚未从链上摘除的项。

退出时 `futex_robust_exit` 沿 `head->list` 逐项遍历，对每一项用 `futex_offset` 算出 futex word 地址，读出当前值后判断 `(uval & FUTEX_TID_MASK) == task->pid`，成立才做 cmpxchg。

- `FUTEX_TID_MASK = 0x3fffffff`，低 30 位存 tid，高位是两个状态位。
- `FUTEX_OWNER_DIED = 0x40000000`，表示 owner 已死，新来者可以直接接管。
- `FUTEX_WAITERS = 0x80000000`，表示有等待者，unlock 必须走 futex wake 而不是简单清零。
- 写回值是 `FUTEX_OWNER_DIED | (uval & FUTEX_TID_MASK)`，即保留 tid 只补状态位，正是这个“只改高位”的语义让它成为受限的任意地址写原语。
- 非 PI 路径由 `futex_robust_exit` 处理，PI 路径另有 `exit_pi_state_list` 走 rt_mutex 清理，两条路的锁序不同，混用就死锁。

- `head->list.next` 的最低位被内核借用来标记 PI，解引用前必须先掩掉这一位。
- 退出遍历对每一项都重新读 word，若期间被别的线程改成新 tid，cmpxchg 失败就放弃该项，不做任何隐式重试。
- `futex_offset` 允许为负，只要算出来的地址可写，这就是构造任意地址写的自由度来源之一。
- `set_robust_list` 每线程一份，`clone` 出的线程各自注册，父线程退出不会替子线程清理链表。
- 遍历从 `head` 出发沿 next 走，回到 `head` 结束，环形结构缺一环就是死循环而不是报错。

`list_op_pending` 解决的是 unlock 与线程退出同时发生时的竞态：unlock 先把它填上，退出遍历发现该项被标记就跳过，避免同一条目被处理两次。

`requeue_pi_key` 的匹配发生在 `futex_requeue` 里：源 key 必须与目标 futex 上挂的 `requeue_pi_key` 完全相等，不等则整次 requeue 失败，已迁移的部分不回滚，这个“半成品状态”是竞态题的常见切入点。

### 4. PI 链：rt_mutex 的三角与锁序

PI 路径的对象模型只有三个角色：`rt_mutex.owner` 指向持锁者，`wait_list` 是按优先级排好的等待者树，`pi_se`（scheduler entity）承载被临时抬高的优先级。

`futex_lock_pi` 先走 `try_to_take_rt_mutex`：futex word 为 0 时用 cmpxchg 直接写入 tid 成功；非 0 则登记 `rt_waiter` 并挂到 owner 的 `wait_list`。

- 挂上之后触发 `task_blocks_on_rt_mutex`，把 waiter 的优先级沿 `rt_mutex_adjust_prio_chain` 向 owner 传播。
- 如果 owner 自己也阻塞在另一把 rt_mutex 上，传播继续向上，形成一条可以任意长的链。
- 链走查的深度由 `max_lock` 一类上限约束，优先级取值域受 `MAX_RT_PRIO`（100）限制，越界会提前终止并回卷。
- 死锁检测在走查时维护已访问集合，一旦回到已访问节点即返回 `-EDEADLK`，`futex_lock_pi` 原样把它交给用户态，glibc 的错误检查型 mutex 因此能报 `EDEADLK` 而不是永久阻塞。
- 链越深，`rt_mutex_adjust_prio_chain` 的走查开销越大，且每次唤醒/解锁都可能重走一遍，这是优先级反转型 DoS 的物理来源。

- 链走查先取当前锁再 `trylock` 父锁，父锁抢不到就整体回卷重来，这套顺序是防止与调度路径互锁的前提。
- 只有当 waiter 的优先级确实高于链上下一个 owner 时抬高才有意义，否则走查提前止步，链不会无限延长。
- `pi_se` 在解链后必须回滚到原始优先级，回滚遗漏会让线程永久保持被抬高的优先级。
- 同一个 task 上的走查可能被重入，`orig_waiter` 与 `top_task` 两个参数就是用来终止重复遍历的。
- 等待者被信号打断时会从 `wait_list` 摘除并释放 `rt_waiter`，此后任何仍持有该指针的路径都会悬垂。
- `FUTEX_LOCK_PI` 对用户态唯一可见的结果是 futex word 里的 tid，链上所有调整只能靠调度行为反推。

把 owner 优先级抬高时不会修改用户态可见的任何字段，唯一的副作用是调度器里的 prio 数值，所以 PI 类漏洞通常“无内存破坏、只有状态机错乱”，很难用常规 UAF 视角找。

检测 PI 问题时的最小验证：两个线程、一把 `PTHREAD_PRIO_INHERIT` 锁、`chrt -f 50` 抬其中一个线程，看另一个线程能否在预期时间内拿到锁。

### 5. 拷贝与校验：waitv 的次数与 requeue 的上限

`futex_waitv` 是批量等待接口，`nr_futexes` 上限为 `FUTEX_WAITV_MAX = 128`，为 0 或超限都返回 `-EINVAL`，这个检查发生在任何拷贝之前。

- 结构数组由 `copy_from_user` 整体拷入内核侧临时缓冲，每项 32 字节：`u64 val`、`u64 uaddr`、`u32 flags`、`u32 __reserved`。
- `__reserved` 必须为 0，非 0 直接拒绝，这是唯一能在拷贝阶段被用户态影响的分支。
- 任一项 key 计算失败都会让整批回滚，已入队的项逐个出链，顺序与入队相反。
- `nr_futexes` 是 `unsigned int`，但要和实际 `copy_from_user` 成功的字节数一起看，短拷贝会返回 `-EFAULT`。

`futex_requeue` 的两个计数都来自参数：`nr_wake` 决定唤醒多少，`nr_requeue` 决定迁移多少，两者之和才是本次操作的消耗上限；返回值是实际迁移数量，比 `nr_requeue` 小是常态。

- `FUTEX_CMP_REQUEUE` 用 `val3` 做二次比对，比对失败返回 `-EAGAIN` 而不是 `-EINVAL`。
- `FUTEX_CMP_REQUEUE_PI` 先比对再做 PI 迁移，比对与迁移不是原子整体，中间可以插入 wake。
- 负的 `nr_wake`/`nr_requeue` 会先被符号检查拦下，走不到队列操作。

- `flags` 只认 `FUTEX_32` 与私有标志一类的位，未知位置位返回 `-EINVAL`，不会静默忽略。
- 批量等待的入队顺序与数组下标一致，知道下标就能推测各等待者在 bucket 链上的相对位置。
- `FUTEX_WAITV` 的 timeout 是整批共享的一个绝对时间，任何一项到时都让整批退出等待。
- `futex_requeue` 返回 0 不代表失败，只代表当前没有任何等待者被唤醒或迁移。
- `FUTEX_CMP_REQUEUE` 的比对读与迁移之间不持跨越两个 bucket 的锁，长链上可以稳定观察到中间态。

超时参数用 `timespec64` 校验：`tv_nsec` 必须落在 `[0, NSEC_PER_SEC)`，`tv_sec` 不能为负，32 位兼容路径走 `get_old_timespec32`，任何越界都返回 `-EINVAL`；`FUTEX_CLOCK_REALTIME` 只对带绝对超时的等待与加锁生效，可与 `FUTEX_PRIVATE_FLAG` 叠加。

### 6. 利用原语：从栈上 futex_q 到受限写

原语按可控性排序，从高到低依次是栈上 `futex_q` 竞态、`rt_waiter` 悬垂、robust 伪造写、`FUTEX_WAKE_OP` 条件写。

- 栈上 `futex_q`：`futex_wait` 的 `struct futex_q q` 是栈变量，超时返回与 wake/requeue 并发时，`q` 已出作用域但节点仍在链上，后续函数调用覆盖这段栈，plist 指针随即失控。
- `rt_waiter` 悬垂：requeue 把 `q->rt_waiter` 迁移到目标锁，源路径若提前返回并释放 waiter，目标锁后续解链会踩到已回收对象。
- 链深放大：人为制造长 PI 链并配合 `SCHED_FIFO`，可让高优先级线程长期拿不到锁，构成稳定的 DoS。
- `FUTEX_WAKE_OP` 条件写：op 编码为 `(op << 28) | (cmp << 24) | (oparg << 12) | cmparg`，`OP_SET/ADD/OR/ANDN/XOR/AND` 六种原子操作作用于 `uaddr2`，参数宽度受 12 位限制，配合比较条件可做“满足条件才写”的受限写。
- 双重释放：`futex_requeue` 与 `futex_wake` 同时遍历同一条链，重复 `list_del_init` 会触发 slub 的双重释放检测，堆布局可控时可直接换成任意对象。
- robust 伪造：`set_robust_list` 接受任意 head 指针，退出时对 `head->list->next` 命中的地址做 cmpxchg，值被 TID 与两个高位约束，适合做“置位型”写。
- `list` 是 `plist_node`，即使不排序也带 prio 字段，覆盖它相当于送给攻击者一次写 4 字节 prio 的机会。
- PI 路径上 `futex_q` 会被 requeue 到目标锁的等待树，此时 `key` 已被替换成目标 key，源 bucket 上的残留节点带着过期 key。
- `FUTEX_WAKE_OP` 的原子操作发生在取 key 之后，若 `uaddr2` 与 `uaddr` 同页，操作与等待会共享同一把 bucket 锁。
- 拿不到任意写时，可以先用 robust 退出把 `FUTEX_OWNER_DIED` 打到目标对象状态字段上，做“改一个 bit”的利用。
- 竞态窗口与 bucket 数量负相关：CPU 越多桶越散，同一 word 的竞争时间反而更短，绑核往往比加线程有效。
- 栈上 `futex_q` 被覆盖后若 `task` 仍指向存活线程，唤醒路径会直接对其 `try_to_wake_up`，表现为没有受害者的唤醒风暴。

判据：能在等待窗口内改 word 值的题优先考虑 requeue 竞态；能控制链表项的题优先考虑 robust 退出写；两者都不行再看 PI 链做 DoS。

## 攻击链与解题流程

### Step 1：确认版本与调用面

**目的**：把内核版本、glibc 版本和 futex 调用序列对齐，判断题目落在等待队列、robust 退出还是 PI 链。
**命令**：`uname -r; ldd --version | head -1; strace -f -e trace=futex ./target 2>&1 | head -60`
**失败分支**：若只看到 `FUTEX_WAKE_PRIVATE` 没有 WAIT，说明用户态锁是自旋实现，改查哨兵 word 的写入点。

### Step 2：定位可控 futex word

**目的**：确认 `0xca11ab1e` 这类地址落在堆、栈还是数据段，以及谁能在等待期间修改它。
**命令**：`gdb -q ./target -ex 'p/x &*(unsigned int*)0xca11ab1e' -ex 'info proc mappings' -ex 'bt'`
**失败分支**：地址不可写时说明只是唤醒放行用的键，转去分析持有 `futex_q` 的那条路径。

### Step 3：构造最小竞态复现

**目的**：用两个线程把 wake 压进 wait 的入队窗口，稳定复现一次出链错误。
**命令**：`gcc -O0 -pthread -o race race.c && for i in $(seq 1 2000); do timeout 2 ./race || break; done`
**失败分支**：全部一次跑过说明窗口太窄，改用 `sched_setaffinity` 绑定单核并加 `FUTEX_WAITV` 放大批量入队时间。

### Step 4：把原语接到对象上

**目的**：用 `rt_waiter` 悬垂或 robust 退出写把控制流引到可观测的崩溃点。
**命令**：`sudo dmesg -w | grep -Ei 'futex|slub|general protection'`
**失败分支**：只有 slub 报错没有控制流命中，说明释放后没被立刻复用，改用 `msg_msg` 或 `pipe_buffer` 做占位。

### Step 5：稳定化与取 flag

**目的**：把竞态成功率提到可重复，再走提权或直接读 flag。
**命令**：`for i in $(seq 1 200); do ./exploit && break; done; cat /flag`
**失败分支**：成功率低于 1/50 时回到 Step 2 收紧堆布局，不要在 Step 4 上盲目加线程。

## 常见变体与绕过

- **PI 锁死 DoS**：构造自环的 requeue 让两个 owner 互等，触发 `-EDEADLK` 后线程退出；判据是 strace 中 `FUTEX_LOCK_PI` 返回 `EDEADLK`。
- **robust 伪造写**：伪造 `robust_list_head` 让退出遍历对任意地址做 cmpxchg；判据是 `set_robust_list` 的入参长度恰好等于 head 大小。
- **requeue_pi_key 伪造**：目标 futex 上的 key 由用户态内存控制，requeue 端逐字段相等即可通过；判据是 requeue 前目标 word 已被写入构造值。
- **waitv 批量绕过**：用 128 项数组把入队时间拉长，把 wake 塞进中间；判据是单次 `FUTEX_WAITV` 后 `futex_q` 数量跳变。
- **共享 futex 跨进程**：用 `mmap(MAP_SHARED)` 让两个进程共用 word，避开私钥的 mm 隔离；判据是私钥改非私钥后调用立刻返回 `-EINVAL` 变为成功。
- **unmap 竞态**：等待期间 `munmap` 目标页，让 key 指向失效 VMA，迫使 `get_futex_key` 重算；判据是 `-EFAULT` 出现在 wake 而不是 wait 上。
- **io_uring 异步提交**：把 futex 等待塞进 `IORING_OP_FUTEX_WAIT`，让等待发生在内核工作线程而非调用者线程；判据是 `/proc/<pid>/task` 中出现 `iou-wrk-` 线程。
- **clone 后 mm 变化**：用 `CLONE_VM` 复制 mm 后再 `execve`，让私钥里的 mm 指针失效；判据是两线程 key 的 `both.ptr` 不同但 word 相同。

## 工具与脚本模板

    - `strace -f -e trace=futex -e abbrev=none ./target`：先看 op 码、uaddr 与返回值，把 WAIT/WAKE/LOCK_PI 三类分开统计。
    - `cat /proc/slabinfo | grep -E 'futex_q|futex_pi_state'`：看 active_objs 是否随线程数线性增长而不回落。
    - `grep -E 'SigBlk|TracerPid|voluntary' /proc/<pid>/task/*/status`：确认线程是否被调试、是否可被信号打断。
    - `chrt -f 50 ./worker`：把线程抬到实时优先级，放大 PI 链的优先级反转效果。
    - `gdb -q ./target -ex 'p *(struct futex_q*)$rsp' -ex 'p $rsp'`：在 `futex_wait` 断点处直接读栈上的 `futex_q`。
    - `pahole -C futex_q ./vmlinux`：确认目标内核里 `futex_q` 的真实字段偏移与对齐。
    - `perf record -g -e sched:sched_switch ./target`：观察等待者被谁唤醒，链路比 strace 清楚。
    - `echo w > /proc/sysrq-trigger`：卡死时 dump 全部阻塞任务，能直接看到 futex 等待栈。
    - `gcc -fsanitize=kernel-address`（配合内核 KASAN 构建）：复现时读 KASAN 报告里的 freed-by 栈定位释放点。
    - `pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT)`：最小 PI 复现的开关，先确认行为再谈利用。

```c
#include <pthread.h>
static pthread_mutex_t m;
int main(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&m, &a);
    pthread_mutex_lock(&m);
    return 0;
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `futex_wait` 返回 `-EAGAIN` 但 word 没变 | `futex_wait_setup` 的两次读之间存在 wake 竞态 | 用 cmpxchg 循环重试，别把 `-EAGAIN` 当致命错误 |
| `FUTEX_WAIT_PRIVATE` 跨进程永远不醒 | 私钥绑定 `current->mm`，父子进程 key 天然不等 | 改用非私钥的共享 futex，或 `MAP_SHARED` 加无私有标志 |
| `FUTEX_LOCK_PI` 返回 `-EDEADLK` | 链走查时检测到自环，属于设计内行为 | 先用 `pthread_mutex_trylock` 复现确认，再判断是否可利用 |
| requeue 后目标队列的等待者变少 | `nr_wake` 与 `nr_requeue` 拆分了同一 bucket | 分别统计返回值，`nr_wake + nr_requeue` 才是消耗上限 |
| 伪造 robust head 后进程一退出就崩 | `exit_robust_list` 对非法指针执行了 cmpxchg | 保证 head 与 `list_op_pending` 都在可写且 4 字节对齐处 |
| slab 里 `futex_q` 数量不回落 | 等待者被信号打断但走了不出链的分支 | 检查 `-ERESTARTSYS` 分支是否调用了 `unqueue_me` |

- 验证：同一 word 上先 `FUTEX_WAIT_PRIVATE` 再从不带私有标志的进程 wake，必须一个都不醒，否则说明 key 计算不是按 mm 走的。
- 验证：把 `nr_futexes` 拉到 129，`FUTEX_WAITV` 必须返回 `-EINVAL` 且 `futex_q` 数量不变。
- 验证：写一个自环 PI 链，`FUTEX_LOCK_PI` 应在有限步内返回 `-EDEADLK` 而不是挂住。
- 验证：`FUTEX_WAKE_OP` 在比较条件不成立时 `uaddr2` 必须一位都不变，成立时才按 `OP_*` 改。
- 验证：`strace` 中同时出现 `FUTEX_WAIT_REQUEUE_PI` 与 `FUTEX_CMP_REQUEUE_PI` 且两者 uaddr 不同，才说明是跨对象迁移。

## 进阶方向

- 私有 futex 的 key 里 `both.ptr` 的高位在 5.15 之后是否随 mm 结构体布局变化，能否用来做跨进程探测。
- `rt_mutex` 的等待树从 plist 换成 `rb_root_cached` 之后，优先级相同节点的插入顺序如何影响链走查的终止条件。
- `futex_requeue` 的“部分成功不留回滚”在什么条件下能让目标队列出现既不在源链也不在目标链的孤立节点。
- `FUTEX_WAKE_OP` 的 12 位 `oparg` 限制下，能否用多次叠加把任意 32 位值写进目标地址。
- robust list 遍历与 `execve` 并发时，`list_op_pending` 的清理顺序是否留下可复用的窗口。
- `io_uring` 的 futex 请求在 workqueue 线程里执行时，`current->mm` 是提交者的 mm 还是工作线程的 mm。
- PI 链的最大长度在内核里由哪个常量或运行时上限决定，超限时是回卷还是直接返回 `-EDEADLK`。

## 参考来源

- futex(2) 系统调用手册
- futex(7) 概览手册
- Linux 内核文档中的 futex 设计与实现说明
- rt-mutex 设计说明（内核 Documentation 中的 PI 章节）
- glibc nptl 的低层锁与 robust mutex 实现
- Linux 内核 `kernel/futex/` 源码目录下的 core、waitwake、pi 三部分
