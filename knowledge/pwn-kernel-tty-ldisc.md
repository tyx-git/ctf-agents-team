---
title: "CTF Pwn - TTY 线路规程与 N_TTY：缓冲区与竞态攻击面"
categories: ["pwn"]
topics:
  - "tty_struct/tty_port/ldisc 三层结构与分配来源"
  - "N_TTY 的 read_buf 与 echo 缓冲区生命周期"
  - "TIOCSETD/TIOCGETD 切换 ldisc 的校验缺口"
  - "LDISC_IOCTL 钩子与 n_tty_ioctl_helper"
  - "伪终端 pty 对与 pty_unix98 的引用计数；tty 关闭竞态与 UAF 的经典窗口"
signals:
  - "目标有 /dev/ptmx 且可 open 成功"
  - "存在 ioctl(TIOCSETD) 调用或 ldisc 名字字符串"
  - "dmesg 出现 tty 相关 KASAN 或 warn"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - TTY 线路规程与 N_TTY：缓冲区与竞态攻击面

> **适用版本**：Linux 4.19–6.12，glibc 2.31+；`tty_struct`/`tty_ldisc`/`n_tty_data` 的尺寸与字段顺序随版本变化，开了 `CONFIG_RANDSTRUCT` 后还要按 build seed 重排，偏移一律在目标 vmlinux 上用 `pahole` 实测
> **最后更新**：2026-12-10
> **覆盖**：tty 三层对象模型与分配来源、N_TTY 环形缓冲的生命周期、`TIOCSETD` 切换 ldisc 的校验缺口、ldisc ioctl 钩子分发、pty 引用计数、关闭竞态到 UAF 与函数指针劫持
> **参考**：Linux 内核 `drivers/tty/` 与 `include/linux/tty.h`、`Documentation/tty/`、`ioctl_tty(2)`、syzkaller tty 语料

**与既有文章的分工**：本文只讲 file → `tty_struct` → ldisc → `tty_port` 这条链上的对象、缓冲与竞态；对象释放后的跨 cache 占位、整页归还与 Dirty Pagetable 见内核堆系列卡，纯并发语义与自旋放大见竞态专题卡，`msg_msg`/`user_key_payload` 的喷法见内核堆进阶卡。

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

**信号：`/dev/ptmx` 可 open，而且 `TIOCGPTN` 能取到从设备号** 说明 unix98 pty 的整条装配链（`ptmx_open` → `tty_init_dev` → `pty_unix98_install`）在目标上可用。
`TIOCSPTLCK` 解锁后 `open("/dev/pts/N")` 也成功，才算同时握住了 master 与 slave 两个 `tty_struct`，后续所有窗口都要靠这对 fd 制造。

**信号：二进制或脚本里出现 `TIOCSETD`、`0x5423` 或 ldisc 名字** `strings` 命中 `n_tty`、`n_null`、`n_gsm0710`，或反编译里出现 `0x5423` 立即数，说明换规程是题目设计的一部分。
注意 ioctl 号常以裸十六进制出现而不是符号名，`0x5424` 是配对的 `TIOCGETD`，两者同时出现基本就是切换 + 回读的组合。

**信号：`dmesg` 里有 tty 相关 KASAN 报告或 WARN** 报告栈里出现 `tty_set_ldisc`、`n_tty_close`、`tty_ldisc_put`、`release_tty` 之类帧，可以直接锁定本文这条链。
没有 KASAN 时找 `WARNING` 里的 `tty_paranoia_check` 或 `bad tty magic`，那说明对象已经被复用。

**信号：题目给了现成 fd 而不是自己开 pty** 程序通过继承的 fd、`open("/dev/tty")`、或 `/proc/<pid>/fd` 拿到 tty，攻击入口仍然是 `tty_ioctl`/`tty_read`。
这类题拿不到 `TIOCGPTN`，只能靠 `TIOCGETD` 的返回值推断当前规程号，但也省掉了 devpts 挂载与解锁的麻烦。

**信号：目标里有并发或信号驱动** 出现 `pthread_create`、`SIGIO`、`epoll` 与 tty fd 同时使用，说明竞态窗口是设计点而非巧合。
单线程题同样能打：只要它在 hangup 之后还拿着 `disc_data` 用，那就是确定性 UAF，不需要跑赢时序。

**信号：`/proc/tty/ldiscs` 只列出 `n_tty` 一行** 说明别的规程都没编进内核，`TIOCSETD` 除 0 以外全返回 `-EOPNOTSUPP`，替换路线当场死掉。
此时别在 `TIOCSETD` 上继续试 num，把注意力转到 hangup 与 `read_buf` 越界——那两条不依赖可切换的规程。

Triage 决策（按序命中即停）：

1. 能开 pty 且 `/proc/tty/ldiscs` 里有多个规程 → 走 `TIOCSETD` 替换路线，先把 `tty_ldisc`（16 字节）当第一目标。
2. 只能切 `N_TTY`（其余 `-EOPNOTSUPP`）→ 放弃替换，改打 hangup 与 `TIOCSTI` 注入。
3. 内核开了 `RANDSTRUCT` 且拿不到 vmlinux → 只能用 magic 做锚点的动态定位，先做泄漏再谈写。
4. 单线程、无并发 → 找"close 之后仍被解引用"的确定性路径，别把时间花在 race 上。
5. 上述都不成立 → 题目大概率不在 tty，回到字符设备或 ioctl 分发表本身。

## 核心知识点

### 1. tty_struct/tty_port/ldisc 三层结构与分配来源

- `tty_struct` 是会话级对象：`alloc_tty_struct()` 里 `kzalloc(sizeof(struct tty_struct), GFP_KERNEL)` 并写入 `magic = TTY_MAGIC`（`0x5401`），`free_tty_struct()` 在最后一个 `tty->kref` 归零时 `kfree`；x86_64 上约 0x2b8–0x320 字节，落 `kmalloc-1024`，是整条链里最值钱的 target。
- `tty_port` 是驱动侧状态：内嵌 `struct tty_bufhead buf`、`tty`/`itty` 双回指、`count`/`blocked_open`、`mutex`；多数驱动把它静态内嵌在私有结构里，生命周期由 `tty_port_get()/tty_port_put()` 的 `kref` 管，通常不落通用 slab，别按 spray 目标对待。
- `struct tty_ldisc` 是策略层句柄，只有 `ops` 与 `tty` 两个指针（16 字节 → `kmalloc-16`）；`tty_ldisc_get()` 分配、`tty_ldisc_put()` 释放，`tty->ldisc` 指向它，替换动作在 `tty->ldisc_sem` 写锁下完成。
- `disc_data` 是 ldisc 私有数据挂点：N_TTY 挂 `n_tty_data`，`n_null` 挂 NULL；`n_tty_open()` 用 `kvzalloc`/`vzalloc` 一类的零初始化大块分配拿到它，`n_tty_close()` 里 `kvfree` 后置 NULL，之后所有读写都穿过这一个指针。

```c
struct tty_struct {                     /* kzalloc -> kmalloc-1024 */
        int magic;                      /* +0x00  TTY_MAGIC == 0x5401 */
        struct kref kref;               /* 最后一个引用归零才 kfree */
        const struct tty_operations *ops; /* +0x18 改它 = 一次受控调用 */
        struct ld_semaphore ldisc_sem;  /* 保护下面对指针的替换 */
        struct tty_ldisc *ldisc;        /* -> kmalloc-16 的 {ops, tty} */
        void *disc_data;                /* -> n_tty_data 或驱动私有 */
};
```

失败分支：`tty_struct` 声明里带 `__randomize_layout`，若 `pahole` 出来的 `ops` 不在 +0x18，说明目标开了 `CONFIG_RANDSTRUCT`，此前的偏移分析全部作废，先解决"如何在目标上定位 `ops`"再谈利用。

### 2. N_TTY 的 read_buf 与 echo 缓冲区生命周期

- `n_tty_data` 的 `sizeof` 约 0x22e0（8.9KB），其中 `read_buf` 与 `echo_buf` 各 4096 字节；4K 页 + SLUB 的 `KMALLOC_MAX_CACHE_SIZE` 只到 8KB，所以它走 `kmalloc_large`（order-2 页）或 vmalloc，**不在具名 slab cache 里**。
- 环形记账全靠计数器：生产者写 `read_head`，消费者写 `read_tail`，`read_cnt` 是两者差值；`put_tty_queue()` 在 `read_cnt >= N_TTY_BUF_SIZE` 时直接丢字符，边界是记账式的，不是硬件保护。
- 生产者侧第一道闸是 `tty->receive_room`：`n_tty_receive_buf_common()` 用它截断 `count`，而它由 `n_tty_set_room()` 按 `N_TTY_BUF_SIZE - read_cnt` 重算；只要有一次没重算、或 `read_cnt` 被并发读改坏，`__receive_buf()` 就会越过 4KB 的 `read_buf`。
- 对象内布局是线性相邻的：`read_buf`(0x1000) → `process_char_map`(0x20) → `read_flags`(0x200) → `echo_buf`(0x1000)；从 `read_buf` 起点算，第 0x1220 字节处就是 `echo_buf`，中间只隔 0x220 字节的位图。
- echo 侧独立记账：`echo_head`/`echo_commit`/`echo_cnt`，`commit_echoes()` 把 `echo_head` 交给 `process_echoes()`，后者在 `output_lock` 下把字节写回对端再清计数。溢出 echo 环形等于"内核替你往对端缓冲写任意字节"。
- 读侧阻塞条件由 VMIN/VTIME 折成 `minimum_to_wake`，`n_tty_read()` 在 `read_cnt < minimum_to_wake` 时睡在 `read_wait`；`canon_head` 标行尾，一旦它与 `read_cnt` 不一致，读出的长度就可能超过缓冲区内真实数据。
- `read_buf` 的大小在编译期固定为 `N_TTY_BUF_SIZE`(4096)，不随 `winsize` 或 `termios` 变；想在输入侧堆更多字节只能靠上游 `port->buf` 的 flip 缓冲，这也是"灌队列"与"溢出 `read_buf`"的分界。

```c
char read_buf[N_TTY_BUF_SIZE];               /* 0x1000 输入环形 */
DECLARE_BITMAP(process_char_map, 256);       /* 0x020 本行要处理哪些字符 */
DECLARE_BITMAP(read_flags, N_TTY_BUF_SIZE);  /* 0x200 每字节的边界标记 */
unsigned char echo_buf[N_TTY_BUF_SIZE];      /* 0x1000 待回显队列 */
/* 从 read_buf 起 0x1220 处即 echo_buf，中间 0x220 是两块位图 */
```

失败分支：`read_cnt` 若被验证为可复现地改大，先别急着写 `echo_buf`；往 `read_buf` 后 0x220 字节处落的是 `read_flags`，那只是让某几个字符被当成行分隔符，不一定能变成任意写。

### 3. TIOCSETD/TIOCGETD 切换 ldisc 的校验缺口

- ioctl 号：`TIOCSETD` = `0x5423`，`TIOCGETD` = `0x5424`；参数按值传，`tty_ioctl()` 直接把它交给 `tty_set_ldisc(tty, disc)`，不是指针。
- 登记表是 `tty_ldiscs[NR_LDISCS]`，`NR_LDISCS` = 30：`N_TTY`=0、`N_SLIP`=1、`N_PPP`=3、`N_HDLC`=13、`N_NULL`=27。老版本 `N_TTY` 之外的东西还要 `CAP_SYS_ADMIN` 才能用，5.x 之后统一成"只要模块在册就能切"。
- `tty_ldisc_get()` 只做两道检查：`disc < N_TTY || disc >= NR_LDISCS` → `-EINVAL`；`tty_ldiscs[disc] == NULL` → `-EOPNOTSUPP`（部分版本是 `-EINVAL`）。它**不检查**调用者身份，也不检查这个 tty 是否允许换规程。
- 切换序列：`tty_ldisc_lock()` 取 `ldisc_sem` 写锁 → `tty_ldisc_halt()` 置 `TTY_LDISC_HALTED` 并 `cancel_work_sync(&port->buf.work)` → 旧 `ops->close()` → `tty_ldisc_put()` 释放旧 `tty_ldisc` → `tty->ldisc = ld` → 新 `ops->open()`。
- 缺口一：写锁只挡新来的读者，挡不住已经 `tty_ldisc_ref()` 拿到读锁的线程。若某条路径先把 `disc_data` 存进局部变量**再**取引用，close 之后那次使用就是 UAF。
- 缺口二：5.x 的 `tty_ioctl()` 里 `TIOCGETD` 直接返回 `tty->ldisc->ops->num`，不取 `ldisc_sem`；与 `TIOCSETD` 并发时，`tty_ldisc`（16 字节）可能已被归还，读到的是悬挂数据（6.x 已收紧，按目标版本确认）。
- 缺口三：`tty_ldisc_halt()` 只取消 work，不清空 `port->buf` 里已 commit 的 flip 数据；切回 `N_TTY` 时 `n_tty_open()` 新建一份全零的 `n_tty_data`，历史字节随后灌进新缓冲，长度与 `read_cnt` 从零起算。
- 换完之后还会回调驱动的 `tty->ops->set_ldisc()`；pty 的 `tty_operations` 没实现它，所以 pty 上的切换不经过任何驱动层确认，只有核心层那两道登记检查。
- 与 `TCSETS` 的竞争：`tty_set_termios()` 持 `termios_rwsem` 回调 `ld->ops->set_termios()`；若 `TIOCSETD` 在此期间把 ldisc 换掉，旧回调醒来后摸的是新 ldisc 的 `disc_data`，两套私有数据就此串线。
- `tty->ldisc_sem` 是 per-tty 的 `ld_semaphore`：`tty_ldisc_ref()` 用 `ldsem_down_read_trylock`，拿不到就返回 NULL 让调用方走 `hung_up_*` 分支；只有 `tty_ldisc_ref_wait()` 才阻塞等锁。
- 后果比机制更值得记：既然 halt 不清 `port->buf`，切换前后就别指望"旧数据被丢弃"——`flush_to_ldisc()` 会把切换前 commit 的字节交给新 ldisc，而新 `n_tty_data` 的 `read_cnt` 从 0 起算，长度记账与数据来源就此错位。
- 返回值当指纹：`TIOCGETD` 的返回值就是 `ld->ops->num`，切到 27 后立刻回读应得 27；若仍是 0，说明切换失败而用户态没查返回值，后续窗口全建立在错误前提上。
- 打点验证：在 `tty_set_ldisc()` 的 `tty->ldisc = ld` 前后各插一条 `pr_info`，跑一遍竞态后比对日志顺序，比读源码推断"free 与 use 谁先"快得多。

失败分支：`ioctl(fd, 0x5423, &n)` 恒返回 `-EINVAL` 时别怀疑权限，是"按值传"被当成了指针——`disc` 变成栈地址，越界检查直接拦下；改成传整数常量即可。

### 4. LDISC_IOCTL 钩子与 n_tty_ioctl_helper

- `struct tty_ldisc_ops` 的字段顺序可当指纹：`num`、`name`、`open`、`close`、`flush_buffer`、`chars_in_buffer`、`read`、`write`、`ioctl`、`compat_ioctl`、`set_termios`、`poll`、`receive_buf`、`receive_buf2`、`hangup`；`ioctl` 签名是 `int (*)(struct tty_struct *, unsigned int, unsigned long)`。
- 分发链固定：`tty_ioctl()` → `tty_ldisc_ref_wait()` → `ld->ops->ioctl()`；返回 `-ENOIOCTLCMD`（515）表示"不归我管"，才继续落到 `tty_mode_ioctl()`，最终仍不认识就返回 `-ENOTTY`（25）。
- `n_tty_ioctl()` 先处理本层命令：`TCFLSH`(0x540B)、`TCXONC`(0x540A)、`TIOCOUTQ`(0x5411)、`FIONREAD`(0x541B)、`TIOCSTI`(0x5412)；其余转 `n_tty_ioctl_helper()`，由它补 `TIOCMGET`/`TIOCMSET`(0x5415/0x5418)、`TIOCGWINSZ`/`TIOCSWINSZ`(0x5413/0x5414)。
- `TIOCSTI` 是最直接的注入原语：从用户取一个字节 `tty_insert_flip_char(&tty->port->buf, ch, TTY_NORMAL)` 塞进输入队列，完全绕过 termios 与行规程；闸门有两道——默认要求"当前进程的控制终端就是这个 tty"，否则要 `CAP_SYS_ADMIN`，5.6+ 另有 `/proc/sys/dev/tty/legacy_tiocsti`，置 0 后一律要 `CAP_SYS_ADMIN`，用户态只看到 `-EPERM`。
- `TIOCINQ`/`FIONREAD` 回读 `read_cnt`（或 `tty_chars_in_buffer`），是判断"队列里还剩多少字节"的免费探针；UAF 场景里它常是第一个用来确认对象是否被替换的调用。
- 钩子风险集中在一句：`ld->ops->ioctl()` 在 `tty_ldisc_ref_wait()` 保护下调用，但 `ld` 只有 16 字节且来自 `kmalloc-16`；只要 `tty->ldisc` 或 `ld->ops` 被改，一次 ioctl 就是一次 `call [ops+offset]`。

```c
ld = tty_ldisc_ref_wait(tty);                  /* 拿不到走 hung_up 分支 */
if (ld->ops->ioctl)                            /* 每个 ldisc 只认自己的命令 */
        retval = ld->ops->ioctl(tty, cmd, arg);
if (retval == -ENOIOCTLCMD)                    /* 515：不归它管 */
        retval = tty_mode_ioctl(tty, cmd, arg); /* 再不认识则 -ENOTTY(25) */
```

失败分支：`ld->ops->ioctl` 返回 `-ENOIOCTLCMD` 而 `tty_mode_ioctl()` 也返回 `-ENOTTY`，说明命令根本没被任何一层实现；此时别在 ioctl 上继续试，改从 `write()`/`read()` 路径触发同一对象的回调。

### 5. 伪终端 pty 对与 pty_unix98 的引用计数

- `/dev/ptmx` 是字符设备 (5,2)，`ptmx_open()` 先 `devpts_new_index()` 拿 index，再 `tty_init_dev(ptm_driver, index)` 一次建出 master 与 slave 两个 `tty_struct`，`tty->link` 互指，slave 的 devpts inode 缓存在 `tty->link->driver_data` 里。
- 计数分散在至少四处：`tty->kref`（对象本身）、`tty->count`（open 次数）、`tty_port->count`/`blocked_open`（驱动打开状态）、`tty_port->kref`。`release_tty()` 只在 `tty->count == 0` 且 kref 归零时跑，顺序是 `tty_ldisc_release()` → 驱动 `cleanup` → `free_tty_struct()`。
- master 侧 ioctl 只有四个：`TIOCGPTN`(0x80045430) 取号、`TIOCSPTLCK`(0x40045431) 解锁、`TIOCGPTPEER`(0x5441) 直接换 slave fd、`TIOCSIG`(0x40045436) 向 slave 发信号；`pty_unix98_ioctl()` 之外一律转 `tty_ioctl()`。
- `TIOCGPTPEER` 走 `ptm_open_peer()`，靠 `tty->link` 与 `pty_cleanup()` 之前就绪的 slave inode 去 `dentry_open()`；它绕开常规的 `open("/dev/pts/N")` 直接用缓存 inode，而 `pty_cleanup()` 会把这份缓存清空——`tty->link` 与 inode 的寿命并不一致。
- `TIOCSIG` 把 `arg` 指定的信号投给 slave 侧的前台进程组；它不依赖 hangup 自然发生，可以当"定时器"用，在关掉 master 的同一条指令流里安排一次对端 wakeup。
- `pty_close()` 在 `tty->count == 1` 时给对端置 `TTY_OTHER_CLOSED` 并 `tty_vhangup(tty->link)`；hangup 走 workqueue（`tty->hangup_work`），close 返回时对端 ldisc 往往还没拆完，这半拍就是窗口。
- 复现姿势：`open("/dev/ptmx")` N 次拿 N 对 tty，`TIOCGPTN` 记号；一对用来"关 master 触发 hangup"，其余对用于同尺寸 spray——每次 open 都新分配 `tty_struct` 与 `tty_ldisc`，天然落在 `kmalloc-1024`/`kmalloc-16`。

```c
#define TIOCGPTN    0x80045430  /* _IOR('T', 0x30, unsigned int) */
#define TIOCSPTLCK  0x40045431  /* _IOW('T', 0x31, int) */
#define TIOCGPTPEER 0x5441      /* _IO('T', 0x41) */
#define TIOCSIG     0x40045436  /* _IOW('T', 0x36, int) */
/* 参数不是这四个之一时返回 -ENOTTY，不会静默成功 */
```

失败分支：`TIOCGPTN` 返回 `-ENOTTY` 说明这个 fd 不是 pty master（可能是 `/dev/tty` 或别的字符设备），后续 pty 特有的引用计数分析全部不成立，先确认 fd 的真实类型。

### 6. tty 关闭竞态与 UAF 的经典窗口

- 关闭链：`close(fd)` → `tty_release()` → `tty_ldisc_hangup()`（持写锁）→ `ld->ops->close()` → `n_tty_close()` 释放 `n_tty_data` → `tty_ldisc_release()`，最后 `release_tty()` 里 `free_tty_struct()`。
- 窗口 A（ldisc 替换）：线程 1 循环 `ioctl(fd, TIOCSETD, 27)` 再切回 0，线程 2 循环 `read()` 或 `ioctl(fd, TIOCGETD)`；KASAN 报的多是 `kmalloc-16` 的 `tty_ldisc`，栈里能看到 `tty_set_ldisc` 与 `tty_ldisc_put`。
- 窗口 B（hangup 与 poll）：`tty_poll()` 取引用后调 `ld->ops->poll()`；若 `n_tty_poll()` 先取 `tty->disc_data` 再判断 `TTY_OTHER_CLOSED`，hangup 之后的那次判断就是对着已释放的 `n_tty_data`。
- 窗口 C（link 悬垂）：master 关闭后 `tty->link` 仍指 slave，反向亦然；`pty_write()`、`pty_chars_in_buffer()` 都经 `tty->link` 取对端 `port`，对端若已被回收就是跨对象读写。
- 窗口 D（hangup work 与 release）：`tty_hangup()` 把 `hangup_work` 排进 workqueue，`release_tty()` 里的 `cancel_work_sync` 只在正常路径生效；若 `free_tty_struct()` 与 work 的执行交错，work 里对 `tty->ldisc` 的解引用就落在已释放的 `tty_struct` 上。
- 原语转化：UAF 读 → 在 `tty_struct` 的 `ops` 处读出 `ptm_unix98_ops` 的内核地址完成 KASLR 泄漏；UAF 写 → 换掉 `ops` 或 `ldisc` 指针，把下一次 `ioctl`/`write` 变成受控调用，`rdi` 恒为 `tty`。
- `TTY_MAGIC` 检查是双刃剑：`tty_paranoia_check()` 会校验 `magic == 0x5401`，不匹配就打印 `bad tty magic` 并返回 NULL；它挡住了盲目的对象复用，但日志本身是"你已经占到这个对象"的确认信号。
- 窗口 E（hangup 回调只负责唤醒）：ldisc 的 `hangup` 回调只把等待者从 `read_wait` 上唤醒，真正释放 `disc_data` 的 `close` 排在其后；被唤醒的读者正好跑在"已判定可读、尚未真正读"的最后一刻。
- 提高命中率的工程手段：两个线程绑到同一物理核的两个超线程、循环里插 `sched_yield()`、把 `TIOCSETD` 的两次切换压成最短指令流，通常能把窗口从"几乎不可能"拉到"几秒一次"。
- 窗口的可观测代理：竞态循环期间盯住 `/proc/slabinfo` 里 `kmalloc-16` 的 `active_objs`，它持续抖动说明 `tty_ldisc` 在反复分配与归还；先把这个抖动做出来，再挂 `read` 线程。
- 别把 `WARNING` 当失败：`dmesg` 里若出现 `refcount_t: underflow` 或 `use-after-free` 却只有告警没有 panic，说明引用计数已经错乱、对象只是还没被复用，这已经是可利用信号，该加 spray 了。

失败分支：KASAN 报的是 `slab-out-of-bounds` 而不是 `use-after-free`，说明命中的是缓冲越界（`read_buf`/`echo_buf`）而非对象释放链，两条路的原语完全不同，别拿 UAF 的 spray 策略硬套。

## 攻击链与解题流程

### Step 1：确认 tty 通路与可用 ldisc

**目的**：确定目标给了哪种 tty 入口，以及 `TIOCSETD` 能切到哪些规程。
**命令**：`open("/dev/ptmx", O_RDWR)`；`ioctl(fd, TIOCGPTN, &n)`；`cat /proc/tty/ldiscs`；`ioctl(fd, TIOCGETD, 0)` 的返回值即当前 num。
**失败分支**：`/dev/ptmx` 返回 `-ENOENT`/`-EACCES` 说明 devpts 没挂或权限不足，改从继承的 fd 或 `/proc/<pid>/fd` 入手；`/proc/tty/ldiscs` 只有 `n_tty` 就放弃替换路线。

### Step 2：锁定版本与结构偏移

**目的**：拿到 `tty_struct`、`tty_ldisc`、`n_tty_data` 的真实尺寸与字段偏移，并确认 `RANDSTRUCT`、`KASAN`、`SLAB_FREELIST_HARDENED` 的开关状态。
**命令**：`uname -r`；`zcat /proc/config.gz | grep -E "RANDSTRUCT|KASAN|SLAB_FREELIST"`；`pahole -C tty_struct -C tty_ldisc -C n_tty_data ./vmlinux`。
**失败分支**：没有 `config.gz` 也没有 vmlinux 时，只能按 banner 版本对源码，结论标注"未验证"；`RANDSTRUCT=y` 就直接放弃固定偏移，改用 `TTY_MAGIC` 做锚点现场定位。

### Step 3：构造最小触发

**目的**：先求"必崩"——用 `TIOCSETD` 与读侧并发命中 ldisc 替换窗口，或者用单线程 close 后的解引用命中确定性 UAF。
**命令**：线程 A 循环 `ioctl(fd, 0x5423, 27)` 再 `ioctl(fd, 0x5423, 0)`；线程 B 循环 `read(fd, buf, 1)`；`dmesg -w` 盯 KASAN；确定性路线则 `close(master)` 后立刻在 slave 上 `poll()`/`read()`。
**失败分支**：跑几万次无报告说明窗口被 `ldisc_sem` 关死，改打 hangup 窗口（关 master，同时 slave 侧 `poll`）；若 `dmesg` 有 `slab-out-of-bounds` 而无 UAF，转去量 `read_buf` 的越界长度。

### Step 4：把崩溃翻成原语

**目的**：确认被复用的是哪个 cache、读/写各能控多少字节、`ops` 或 `disc_data` 是否落在可控位置。
**命令**：`dmesg | grep -A40 KASAN`；对照 `pahole` 的偏移；gdb 里 `x/64gx <obj>`；`bpftrace -e 'kprobe:tty_ldisc_put { @[kstack] = count(); }'` 看释放路径。
**失败分支**：复用的是 `kmalloc-16` 的 `tty_ldisc` 但内容不可控 → 只能做 4 字节读泄漏或指针替换，别指望线性写；`n_tty_data` 是 order-2 页，喷不中时改用 pty 自喷（再 open 若干 ptmx）。

### Step 5：提权与验证

**目的**：把函数指针劫持落成 root，并证明不是"只读到 flag"。
**命令**：假 `ops` 表 → 触发 `ioctl`/`write` → 栈迁移后 `commit_creds(prepare_kernel_cred(0))`；数据-only 路线改 `modprobe_path` 或 `core_pattern`；收尾 `id`、`cat /proc/self/status | grep Cap`。
**失败分支**：SMEP/SMAP 挡住用户页上的假表 → 把表放进内核可控内存（`n_tty_data` 内的字节或 msg_msg）；KPTI 下 ret2usr 失效 → 纯 ROP；`CONFIG_STATIC_USERMODEHELPER=y` → 放弃 `modprobe_path`。

## 常见变体与绕过

- 变体：`/proc/tty/ldiscs` 只列 `n_tty`，别的规程全 `-EOPNOTSUPP` → 应对：放弃替换路线，改打 hangup 与 `TIOCSTI` 注入，或找驱动自己注册的私有 ldisc。
- 变体：`legacy_tiocsti=0`，非 root 的 `TIOCSTI` 直接 `-EPERM` → 应对：改从写端 `write(master, ...)` 灌字节，效果等价于往 slave 输入队列塞数据，且不经过该闸门。
- 变体：目标开了 `RANDSTRUCT`，`ops` 不在 +0x18 → 应对：用 UAF 读把整个 `tty_struct` dump 出来，以 `magic == 0x5401` 为锚点反推其余字段，再据此构造假表。
- 变体：调试内核带 KASAN，对象尾部下毒且 `n_tty_data` 走大块分配 → 应对：偏移与 spray 尺寸全部按该内核重算，生产内核的数字一个都别搬。
- 变体：`SLAB_FREELIST_RANDOM`/`HARDENED` 让单次 free 后不保证命中 → 应对：批量 free 再批量 alloc 做同尺寸对冲，用 `slabinfo` 的 active 差值确认占位率。
- 变体：`msg_msg` 单条上限 4096 字节，打不了 8.9KB 的 `n_tty_data` → 应对：改用 `add_key` 的 `user_key_payload`（上限 32767），或继续用 pty 自身喷同尺寸对象。
- 变体：`TIOCGPTPEER` 返回 `-EINVAL`（内核太老或 devpts 非 unix98 挂载）→ 应对：退回 `open("/dev/pts/N")`，但要自己处理 `TIOCSPTLCK` 解锁与取号竞态。
- 变体：容器里没有 `/dev/ptmx` → 应对：从 `/proc/<pid>/fd` 拿现成 tty fd，或直接用 `/dev/tty` 走控制终端那条路。

## 工具与脚本模板

- 识别与探测
    - `cat /proc/tty/ldiscs`：列出已注册规程的 num 与 name，直接决定 `TIOCSETD` 的可用集合，比翻源码快。
    - `strace -f -e trace=ioctl,openat ./chall`：看真实调用序列与 fd 分配顺序，重点确认 `0x5423`/`0x5424` 是否出现、参数是按值还是按指针。
    - `ioctl(fd, TIOCGPTN, &n)` 与 `ioctl(fd, TIOCSPTLCK, &zero)`：确认 pty 通路完整；前者失败说明 fd 不是 master，后者失败说明从设备还锁着。
- 结构体与偏移
    - `pahole -C tty_struct ./vmlinux`：取 `magic`、`kref`、`ops`、`ldisc`、`disc_data` 的真实偏移，RANDSTRUCT 下必做。
    - `pahole -C n_tty_data ./vmlinux`：确认 `read_buf` 到 `echo_buf` 的距离（正常应为 0x1220），以及 `sizeof` 是否仍超 8KB。
    - `pahole -C tty_ldisc ./vmlinux`：确认它仍是 16 字节二元组；若被扩展，`kmalloc-16` 的喷法要重算。
- 触发与观测
    - `ioctl(fd, 0x5423, 27)`：切到 `N_NULL`，参数按值传；传 `&n` 会因越界检查返回 `-EINVAL`。
    - `dmesg -w | grep -E "KASAN|BUG:|tty"`：触发时实时看栈，`tty_set_ldisc`/`n_tty_close`/`tty_ldisc_put` 三个帧能直接定位窗口。
    - `bpftrace -e 'kprobe:tty_ldisc_put { @[kstack] = count(); }'`：统计释放路径与频率，判断替换是否真的把旧 ldisc 还回去了。
- 复现与利用
    - 批量 `open("/dev/ptmx", O_RDWR)`：同尺寸 spray，每次一分配 `tty_struct`（1KB）与 `tty_ldisc`（16B），也顺带分配一份 `n_tty_data`。
    - `syz-execprog` 跑 syzkaller 的 `syz repro`：拿最小触发串，比手搓竞态快，尤其适合 hangup 与 ioctl 交错。
    - `qemu -s -S` 加 gdb 断在 `tty_set_ldisc`：单步看 `tty->ldisc` 替换与 `tty_ldisc_put` 的先后，确认窗口是否真存在。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `ioctl(fd, 0x5423, &n)` 恒返回 `-EINVAL` | 参数按值传，`&n` 被当成 `disc`，越界检查直接拦下 | 传整数常量或 `(unsigned long)n`，别用指针 |
| `TIOCSETD` 返回 `-EOPNOTSUPP`(95) | 目标规程没编进内核，`tty_ldiscs[disc] == NULL` | 先 `cat /proc/tty/ldiscs`，只用列出来的 num |
| KASAN 报 `kmalloc-16` 的 UAF 却写不进内容 | 复用的是 `struct tty_ldisc`，只有 `ops`/`tty` 两个指针 | 只做 4/8 字节泄漏或指针替换，别指望线性写 |
| spray 后对象尺寸对不上 | `n_tty_data` 8.9KB 走 order-2 页，`msg_msg` 单条只有 4096 | 改 pty 自喷或 `add_key`；先 `pahole` 量准 `sizeof` |
| 竞态跑几万次不崩 | `tty_set_ldisc` 的写锁挡住了所有持引用的路径 | 改打 hangup/workqueue 窗口，或找没取引用的 ioctl 路径 |
| `dmesg` 刷 `bad tty magic` | 对象已被复用，`magic != 0x5401` | 这是"占位成功"的正信号，用它确认 spray 是否命中 |

验证要点：

- KASAN 报告里的 cache 名与对象尺寸，必须和 `pahole` 的 `sizeof` 对得上；对不上说明命中的是别的对象，别急着写利用。
- 泄漏出的 `ops` 应落在内核 `.data` 段（高 16 位为 `0xffff`），且减去已知符号偏移后与 KASLR 基址自洽，两次运行基址不同才算真泄漏。
- 提权后 `id` 为 0，且 `cat /proc/self/status | grep CapEff` 显示满权限；只读到 flag 不算通过。
- PoC 在 `nokaslr` 与开 KASLR 两种启动参数下各跑一次，偏移结论只在后者上成立才算可移植。
- 把竞态 PoC 再跑一遍 `panic_on_warn=1` 的内核：任何 `WARNING` 或 refcount 告警都会立刻停机，用来证明"只有告警没有崩溃"的那一帧确实出现过，而不是被日志刷掉了。

## 进阶方向

- `n_tty_data` 里的 `atomic_read_lock`/`output_lock`：改 mutex 的 `owner` 字段能在 `mutex_unlock` 路径上换一次写原语，比改 `ops` 隐蔽得多。
- `tty_buffer` 的 flip 链：`tty_insert_flip_char()` 走 `port->buf`，块大小是 `sizeof(struct tty_buffer) + 2*size`，首个 size 常为 256 → 约 544 字节落 `kmalloc-1024`，之后倍增；把 `head`/`tail` 指向伪造节点能让 `flush_to_ldisc()` 从任意地址取数据。
- `tty_operations` 的 `.compat_ioctl`：32 位兼容入口的参数宽度与主路径不同，常漏一次 `copy_from_user` 校验，混用 32/64 位进程打能绕开主路径的检查。
- `vt`/`console` 侧：`TIOCLINUX` 与 `KD*` 系列命令在 `console_callback` 里改 `vc_data`，与 pty 共享部分 `tty_struct` 字段，是同一对象的另一条入口。
- 引用计数建模：把 `tty->kref`、`tty->count`、`port->kref`、`port->count` 四者画成状态机，"两个计数不同步"的边就是候选 UAF，比逐条读源码高效。
- 与 `io_uring`/`epoll` 组合：`IORING_OP_READ` 持 fd 引用但不持 tty 引用，hangup 之后提交的读请求可能落在已释放的 `disc_data` 上。
- 冷门规程：`N_GSM0710`、`N_HDLC`、`N_SLCAN` 的实现比 `N_TTY` 粗糙得多，`TIOCSETD` 切过去再切回常留下未清理的状态，值得单独 fuzz。
- `devpts` 生命周期这一侧：把卸载（`umount /dev/pts`）与 `TIOCGPTPEER` 交错跑，看 `tty->link` 与缓存的 slave inode 谁先失效，是"文件系统 × 字符设备"混合题的常见起点。

## 参考来源

1. Linux 内核源码 `drivers/tty/`（`tty_io.c`、`tty_ioctl.c`、`tty_ldisc.c`、`n_tty.c`、`pty.c`）与 `include/linux/tty.h`：结构体定义、分配与释放路径。
2. Linux 内核文档 `Documentation/tty/`：tty 分层模型、线路规程注册与 `tty_buffer` 语义。
3. `ioctl_tty(2)` 与 `termios(3)` man 页：`TIOCSETD`、`TIOCGETD`、`TIOCGPTN`、`TIOCSPTLCK`、`TIOCGPTPEER`、`TIOCSTI` 的命令语义与参数方向。
4. `pahole`（dwarves 项目）与 BTF 文档：结构体布局、`__randomize_layout` 与 `CONFIG_RANDSTRUCT` 的影响。
5. syzkaller 仓库与 `syz repro` 工作流：tty/pty 的 crash 语料与最小触发串生成。
6. 《Linux Kernel Development》与《Understanding the Linux Kernel》中的 tty/字符设备章节：三层模型的历史来源。
